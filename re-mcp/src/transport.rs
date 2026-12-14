//! Size budgets for newline-delimited JSON-RPC and the JSON text inside MCP responses.
use serde::Serialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};

pub const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_WIRE_BYTES: usize = 2 * MAX_TEXT_BYTES + MAX_REQUEST_BYTES;

pub struct Buffer<const LIMIT: usize>(pub Vec<u8>);

impl<const LIMIT: usize> Write for Buffer<LIMIT> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > LIMIT - self.0.len() {
            return Err(io::Error::other(
                "Response exceeds size limit (8 MiB of text). Use a smaller page or CLI export.",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn json_text(data: &impl Serialize) -> serde_json::Result<String> {
    let mut buffer = Buffer::<MAX_TEXT_BYTES>(Vec::new());
    serde_json::to_writer(&mut buffer, data)?;
    Ok(String::from_utf8(buffer.0).expect("JSON serialization produces UTF-8"))
}

pub fn serve(
    mut input: impl BufRead,
    mut output: impl Write,
    mut handle: impl FnMut(Value) -> Value,
) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        // Drain the remainder of an oversized frame without allocating it.
        if input
            .by_ref()
            .take(MAX_REQUEST_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        let response = if line.len() > MAX_REQUEST_BYTES {
            if !line.ends_with(b"\n") {
                input.skip_until(b'\n')?;
            }
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Request exceeds 1 MiB"}})
        } else {
            match serde_json::from_slice(&line) {
                Ok(request) => handle(request),
                Err(e) => {
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":format!("Parse error: {e}")}})
                }
            }
        };
        if response.is_null() {
            continue;
        }
        // Never send a partial frame if escaping expands a response too far.
        let mut frame = Buffer::<MAX_WIRE_BYTES>(Vec::new());
        if serde_json::to_writer(&mut frame, &response).is_err() {
            let error = json!({"jsonrpc":"2.0","id":response["id"],"error":{"code":-32002,"message":"Encoded response exceeds limit"}});
            serde_json::to_writer(&mut output, &error)?;
        } else {
            output.write_all(&frame.0)?;
        }
        output.write_all(b"\n")?;
        output.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_request_is_discarded_without_losing_the_next_frame() {
        let input = format!("{}\n{{\"id\":7}}\n", "x".repeat(MAX_REQUEST_BYTES + 100));
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output, |v| v).unwrap();
        let replies: Vec<Value> = output
            .lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["error"]["code"], -32600);
        assert_eq!(replies[1]["id"], 7);
    }

    #[test]
    fn encoded_json_is_limited_before_returning_text() {
        assert!(json_text(&"\n".repeat(MAX_TEXT_BYTES / 2)).is_err());
    }
}
