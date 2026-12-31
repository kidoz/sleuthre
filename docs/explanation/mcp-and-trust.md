# MCP and trust boundaries

sleuthre processes hostile inputs. Binaries are untrusted, MCP clients are semi-trusted, and user
scripts are trusted. The design applies different controls to each.

## Trust levels

| Input | Trust | Control |
|---|---|---|
| Binary bytes | Untrusted | Bounds checks, size limits, panic containment in the GUI worker |
| MCP client requests | Semi-trusted | Proposals for analyst state, confined save paths, output limits |
| Live collaboration peers | Semi-trusted | Loopback-only binding, peer proposals for edits, no authentication |
| User Rhai scripts | Trusted | Execution limits only; local code with application privileges |
| PDB and symbol files | Semi-trusted | Path restrictions, bounded parsing |

## Binary handling

The loader and parsers treat every field as hostile:

- Segment and section sizes are checked against the file and against allocation limits before
  memory is reserved.
- Offsets and lengths are validated before slicing.
- Disassembly and memory searches operate on the mapped address space and stop at unmapped
  addresses.
- The GUI runs analysis on a worker and catches panics so a malformed input cannot wedge the
  interface.

This is defensive parsing, not a sandbox. The analysis engine runs in-process with the user's
privileges. A bug in a parser is still a bug; the goal is to make malformed input fail closed and
predictably.

## MCP boundaries

The MCP server exchanges one JSON object per line on stdin/stdout. At launch it resolves
`SLEUTHRE_WORKSPACE` or the current directory as its workspace. Binary and explicit PDB
inputs must be regular files inside that root. Keep the workspace private to trusted users.
Path checks do not isolate the application from concurrent changes by other local processes.

| Tool | Effect |
|---|---|
| `submit_rename`, `add_comment`, `rewrite_il`, `add_bookmark` | Queue a proposal for GUI approval |
| `detect_patterns` | Lists possible library matches |
| `save_project` | Writes a revision-checked project or creates a new file |
| `load_pdb` | Applies debug metadata when the host sets `SLEUTHRE_ALLOW_PDB_IMPORT=1` |
| `diff_against_source` | Runs the host C compiler and leaves an object file in the workspace |

### Save path confinement

Project saves require a `.slre` filename. Relative paths resolve against the opened image's
directory. The canonical parent directory must be inside both the workspace and the image's
directory. A final symlink is rejected. Saving to a different destination requires a new file.

### Limits

Each request line can contain up to 1 MiB including the newline. Tool and resource text is
limited to 8 MiB. The encoded response budget is 17 MiB. Use [pagination](../reference/mcp-server.md#pagination) for large lists.
Disassembly and memory searches each return at most 1000 entries per request. The project
review queue holds up to 1024 proposals across all origins.

### PDB path handling

Automatic sibling-PDB discovery accepts only a portable leaf name and opens a regular file
without following links. Explicit PDB import is disabled by default because it can change
names and types directly. Enable it only for clients trusted to import metadata.

## Live collaboration exposure

The live server binds to `127.0.0.1`. It has no authentication, encryption, or authorization, and
any local process that can reach the port can connect and send events. Supported peer edits require approval in the GUI.
Switching projects closes the session. Treat the port as a same-machine convenience,
do not proxy it, and stop the server when the session ends.

## Script exposure

The Rhai console can read arbitrary files (`open_binary`, `open_archive`, `archive_extract`,
`parse_symbol_file`, `import_symbols`) and the plugin runner can push renames and comments. Both
are intended for analyst-authored code. Only run scripts you trust.

## Snapshot reads and native dependencies

CLI replay, CLI project decompilation and MCP project reads use read-only SQLite
snapshots. Only the desktop project loader migrates compatible older schemas.
A project stores the original file identity for replay. A reopened project requires
an explicitly selected input for debug extraction or replay.

The [workspace manifest](../../Cargo.toml) selects the Capstone backends and bundled
SQLite. The [lockfile](../../Cargo.lock) records registry sources and checksums for
the native wrapper crates. For this dependency set, Capstone 0.14 uses
`capstone-sys` 0.18.0 and rusqlite 0.44 uses `libsqlite3-sys` 0.41.0.
These numbers identify the Rust packages. Review the bundled C source versions
separately when upgrading. Verify the resolved paths and enabled features with
`cargo tree --frozen -e features -i capstone-sys` and
`cargo tree --frozen -e features -i libsqlite3-sys`.

## Operational guidance

- Open untrusted samples in the GUI or CLI, not in a privileged environment.
- Set the MCP workspace to a dedicated sample directory.
- Use proposals for AI-generated edits and review them before saving.
- Do not expose the collaboration port beyond loopback.
- Prefer the plugin runner for scripts that only need the project snapshot; prefer the console only
  for trusted analysis automation.

## Related

- [Architecture](architecture.md)
- [Collaboration and review model](collaboration-and-review.md)
- [MCP server](../reference/mcp-server.md)
- [Review AI proposals](../how-to/review-ai-proposals.md)
