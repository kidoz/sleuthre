# Share a live session

sleuthre can publish every project mutation over a local TCP connection. The wire format is one
JSON object per line, so a viewer can be as small as `nc`, a script, or another GUI.

## Start the server

1. Open a project.
2. Choose **Tools → Start Collab Server…**.
3. Set a port, or leave `0` to let the operating system choose a free port.
4. Click **Start**.

The server binds to `127.0.0.1` only. A toast and the **Tools** menu show the address it is
listening on, for example `127.0.0.1:54321`. Choose **Tools → Stop Collab Server** to stop
publishing.

## What is published

Every new `UndoCommand` executed by the project is published after the local edit succeeds. That
covers renames, comments, bookmarks, tags, struct candidates, and other undoable mutations. Each
event is one line:

```json
{"kind":"rename","author":"local","seq":7,"payload":{"address":"0x401000","new_name":"parse_header","old_name":"sub_401000"}}
```

| Field | Meaning |
|---|---|
| `kind` | Event type: `rename`, `comment`, `set_local_type`, `add_bookmark`, `remove_bookmark`, `add_tag`, `remove_tag`, `accept_struct_candidate`, `set_candidate_status`, `patch` |
| `author` | Originator label; the GUI publishes local edits as `local` |
| `seq` | Monotonic sequence number assigned by the broadcaster |
| `payload` | Event-specific JSON object |

## What a viewer can send back

The GUI queues inbound renames, comments, local types, bookmarks, tags and struct-candidate
edits in **File → Review changes…**. Each proposal displays the peer's stated name. Approving
an edit records the local value for undo and avoids sending the proposal back to the peer.
The GUI ignores inbound `patch` events.

The connection has no authentication and no encryption. Treat it as a same-machine collaboration
channel. Do not expose the port through a proxy or bind it to a public interface.

## Reconnect behavior

The broadcaster accepts up to 16 local viewers. Frames are limited to 64 KiB including
the newline, with 256 queued events per direction. The GUI processes up to 32 inbound
events per frame. A client exceeding the inbound limits is disconnected.

Opening another project closes the session. Start sharing again for the new project.
Viewers receive live changes only. For asynchronous work, use
[Merge project edits](merge-project-edits.md).

## Related

- [Collaboration and review model](../explanation/collaboration-and-review.md)
- [MCP and trust boundaries](../explanation/mcp-and-trust.md)
- [Review AI proposals](review-ai-proposals.md)
