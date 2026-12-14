//! Live collaboration broadcaster.
//!
//! Loopback-only, line-delimited JSON. All peer edits go through the host's
//! review queue. Disconnect clients that exceed the input or queue budget.
//! This is a live session with no replay or authentication.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

const MAX_CLIENTS: usize = 16;
const MAX_LINE_BYTES: usize = 64 * 1024;
const QUEUE_SIZE: usize = 256;
const EVENTS_PER_FRAME: usize = 32;

/// One published event. The shape is open-ended so callers can stream renames,
/// comments, type edits, or anything else without server-side schema changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollabEvent {
    /// Logical event kind (e.g. `"rename"`, `"comment"`, `"snapshot"`).
    pub kind: String,
    /// Originator identifier (user/agent name).
    pub author: String,
    /// Monotonic sequence number, populated by the broadcaster.
    pub seq: u64,
    /// Free-form payload — typically the JSON form of the underlying mutation.
    pub payload: serde_json::Value,
}

/// Handle to a running broadcaster. Drop the handle to ask the worker to exit
/// at the next event boundary; the underlying TCP listener will close.
pub struct CollabBroadcaster {
    tx: SyncSender<Vec<u8>>,
    next_seq: Mutex<u64>,
    inbound_rx: Mutex<Receiver<CollabEvent>>,
    bound: std::net::SocketAddr,
    shutdown: Arc<Mutex<bool>>,
    worker: Option<JoinHandle<()>>,
}

impl CollabBroadcaster {
    /// Bind a listener and spawn the accept/broadcast worker.
    pub fn bind<A: ToSocketAddrs>(addr: A) -> std::io::Result<Self> {
        let local = addr
            .to_socket_addrs()?
            .find(|a| a.ip().is_loopback())
            .ok_or_else(|| std::io::Error::other("Collaboration requires a loopback address"))?;
        let listener = TcpListener::bind(local)?;
        let bound = listener.local_addr()?;
        // Non-blocking accept lets the worker poll for shutdown between
        // connections without holding a thread hostage on `accept`.
        listener.set_nonblocking(true)?;

        let (tx, rx) = sync_channel(QUEUE_SIZE);
        let (inbound_tx, inbound_rx) = sync_channel::<CollabEvent>(QUEUE_SIZE);
        let shutdown = Arc::new(Mutex::new(false));
        let shutdown_clone = shutdown.clone();
        let worker = std::thread::spawn(move || {
            run_worker(listener, rx, inbound_tx, shutdown_clone);
        });

        Ok(Self {
            tx,
            next_seq: Mutex::new(1),
            inbound_rx: Mutex::new(inbound_rx),
            bound,
            shutdown,
            worker: Some(worker),
        })
    }

    /// The address the listener bound to. Useful when the caller passed
    /// `127.0.0.1:0` to let the OS pick a free port.
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.bound
    }

    /// Publish without blocking the GUI when the worker is busy.
    pub fn publish(&self, mut event: CollabEvent) -> crate::Result<()> {
        use crate::Error;
        let mut next = self
            .next_seq
            .lock()
            .map_err(|_| Error::Internal("Collaboration sequence unavailable".into()))?;
        event.seq = *next;
        // Bound both the encoded message and the queued allocation, including
        // JSON string escaping and the newline delimiter.
        let mut bytes = [0; MAX_LINE_BYTES];
        let mut writer = &mut bytes[..];
        serde_json::to_writer(&mut writer, &event)
            .map_err(|_| Error::Analysis("Collaboration event exceeds 64 KiB".into()))?;
        writer
            .write_all(b"\n")
            .map_err(|_| Error::Analysis("Collaboration event exceeds 64 KiB".into()))?;
        let used = MAX_LINE_BYTES - writer.len();
        self.tx
            .try_send(bytes[..used].to_vec())
            .map_err(|_| Error::Internal("Collaboration queue full or worker stopped".into()))?;
        *next += 1;
        Ok(())
    }

    /// Drain any events sent *back* by viewers (bidirectional collab). Each
    /// event is one line of JSON received on a client socket. Non-blocking;
    /// callers should invoke this once per UI frame.
    pub fn drain_inbound(&self) -> Vec<CollabEvent> {
        let mut out = Vec::new();
        let Ok(rx) = self.inbound_rx.lock() else {
            return out;
        };
        for e in rx.try_iter().take(EVENTS_PER_FRAME) {
            out.push(e);
        }
        out
    }
}

impl Drop for CollabBroadcaster {
    fn drop(&mut self) {
        if let Ok(mut s) = self.shutdown.lock() {
            *s = true;
        }
        // Wake a waiting worker without blocking on a full outbound queue.
        let _ = self.tx.try_send(Vec::new());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Per-client state held by the worker — the socket plus a partial-line buffer
/// for accumulating incoming data across read calls.
struct Client {
    stream: TcpStream,
    rx_buf: Vec<u8>,
}

fn receive_chunk(buf: &mut Vec<u8>, bytes: &[u8], tx: &SyncSender<CollabEvent>) -> bool {
    for chunk in bytes.split_inclusive(|&byte| byte == b'\n') {
        if chunk.len() > MAX_LINE_BYTES - buf.len() {
            return false;
        }
        buf.extend_from_slice(chunk);
        if chunk.ends_with(b"\n") {
            if let Ok(event) = serde_json::from_slice::<CollabEvent>(buf)
                && tx.try_send(event).is_err()
            {
                return false;
            }
            buf.clear();
        }
    }
    true
}

fn run_worker(
    listener: TcpListener,
    rx: Receiver<Vec<u8>>,
    inbound_tx: SyncSender<CollabEvent>,
    shutdown: Arc<Mutex<bool>>,
) {
    let mut clients: Vec<Client> = Vec::new();
    let mut read_buf = [0u8; 4096];

    loop {
        if shutdown.lock().map(|s| *s).unwrap_or(true) {
            return;
        }
        // Bound accepts per tick, including when all slots are occupied.
        for _ in 0..MAX_CLIENTS {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nodelay(true);
                    if clients.len() >= MAX_CLIENTS || stream.set_nonblocking(true).is_err() {
                        continue;
                    }
                    clients.push(Client {
                        stream,
                        rx_buf: Vec::new(),
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        // Drain inbound bytes from each client; complete lines become events.
        clients.retain_mut(|client| {
            // One chunk per client per tick keeps shutdown and peers responsive.
            match client.stream.read(&mut read_buf) {
                Ok(0) => false,
                Ok(n) => receive_chunk(&mut client.rx_buf, &read_buf[..n], &inbound_tx),
                Err(e) => e.kind() == std::io::ErrorKind::WouldBlock,
            }
        });

        // Poll sockets even when there are no outbound edits.
        let line = match rx.recv_timeout(std::time::Duration::from_millis(10)) {
            Ok(line) if !line.is_empty() => line,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            _ => return,
        };
        clients.retain_mut(|client| client.stream.write_all(&line).is_ok());
    }
}

/// Read a single JSON line from a connected client stream. Useful for tests
/// and lightweight viewer clients.
pub fn read_event(stream: &mut TcpStream) -> std::io::Result<CollabEvent> {
    let mut reader = BufReader::new(stream).take(MAX_LINE_BYTES as u64 + 1);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.len() > MAX_LINE_BYTES || !line.ends_with('\n') {
        return Err(std::io::Error::other("Invalid collaboration frame"));
    }
    serde_json::from_str(line.trim()).map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_frames_and_backpressure() {
        let (tx, rx) = sync_channel(1);
        let mut buf = Vec::new();
        let event = b"{\"kind\":\"comment\",\"author\":\"a\",\"seq\":0,\"payload\":null}\n";
        assert!(receive_chunk(&mut buf, &event[..3], &tx));
        assert!(receive_chunk(&mut buf, &event[3..], &tx));
        assert!(!receive_chunk(&mut buf, event, &tx));
        assert_eq!(rx.try_recv().unwrap().author, "a");
        buf.clear();
        assert!(receive_chunk(&mut buf, &vec![b'a'; MAX_LINE_BYTES], &tx));
        assert!(!receive_chunk(&mut buf, b"b", &tx));
        assert_eq!(buf.len(), MAX_LINE_BYTES);
    }

    #[test]
    fn inbound_event_from_client_is_drained() {
        let bcast = CollabBroadcaster::bind("127.0.0.1:0").unwrap();
        let addr = bcast.local_addr();

        // Connect a "viewer" and send an event back to the host.
        let mut stream = None;
        for _ in 0..20 {
            if let Ok(s) = TcpStream::connect(addr) {
                stream = Some(s);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let mut stream = stream.expect("connect failed");
        let event = CollabEvent {
            kind: "rename".into(),
            author: "viewer".into(),
            seq: 0,
            payload: serde_json::json!({"address": "0x1000", "name": "main"}),
        };
        let line = serde_json::to_string(&event).unwrap() + "\n";
        stream.write_all(line.as_bytes()).unwrap();

        // Wait for the worker to pick it up.
        let mut received = Vec::new();
        for _ in 0..50 {
            received = bcast.drain_inbound();
            if !received.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(received.len(), 1, "expected one inbound event");
        assert_eq!(received[0].kind, "rename");
        assert_eq!(received[0].author, "viewer");
    }

    #[test]
    fn oversized_outbound_events_and_non_loopback_bind_are_rejected() {
        assert!(CollabBroadcaster::bind("0.0.0.0:0").is_err());
        let bcast = CollabBroadcaster::bind("127.0.0.1:0").unwrap();
        let event = CollabEvent {
            kind: "comment".into(),
            author: "local".into(),
            seq: 0,
            payload: serde_json::json!({"text":"\n".repeat(MAX_LINE_BYTES/2)}),
        };
        assert!(bcast.publish(event).is_err());
    }

    #[test]
    fn broadcasts_to_subscriber() {
        let bcast = CollabBroadcaster::bind("127.0.0.1:0").unwrap();
        let addr = bcast.local_addr();

        // Spawn the subscriber on a thread and wait for one event.
        let recv = std::thread::spawn(move || {
            // Retry briefly while the broadcaster sets up its accept loop.
            let mut stream = None;
            for _ in 0..20 {
                if let Ok(s) = TcpStream::connect(addr) {
                    stream = Some(s);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let mut stream = stream.expect("subscriber failed to connect");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_event(&mut stream).unwrap()
        });

        // Give the broadcaster's accept loop time to register the subscriber.
        std::thread::sleep(std::time::Duration::from_millis(150));

        bcast
            .publish(CollabEvent {
                kind: "rename".into(),
                author: "alice".into(),
                seq: 0,
                payload: serde_json::json!({ "address": "0x1000", "name": "main" }),
            })
            .unwrap();

        let received = recv.join().unwrap();
        assert_eq!(received.kind, "rename");
        assert_eq!(received.author, "alice");
        assert_eq!(received.seq, 1);
    }
}
