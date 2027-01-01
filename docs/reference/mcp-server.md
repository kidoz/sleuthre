# MCP server

`re-mcp` is a headless Model Context Protocol server. It speaks JSON-RPC 2.0 over stdin/stdout,
one JSON object per line, and keeps a single analyzed project in memory.

```sh
cargo run -p re-mcp
```

The server does not open a network port. Configure your MCP client to launch the command and
exchange line-delimited messages on its standard streams.

## Workspace

The server fixes its workspace at startup. By default it uses the launch directory. Set
`SLEUTHRE_WORKSPACE` to an existing directory to select another root. Binary, project and PDB
paths resolve relative to this root. Absolute paths must resolve inside it. Inputs must be
regular files. Binary and PDB inputs are limited to 1 GiB each. Opening a different image
keeps the same root.

For example, from the repository root, run the following command and use `triage.pe` as the path.

```sh
SLEUTHRE_WORKSPACE="$PWD/re-core/tests/fixtures" cargo run -p re-mcp
```

Set `SLEUTHRE_ALLOW_PDB_IMPORT=1` at launch only for clients trusted to import debug
metadata directly. Automatic sibling PDB discovery during PE analysis is unchanged.

## Protocol

| Method | Behavior |
|---|---|
| `initialize` | Returns protocol version `2024-11-05`, tool and resource capabilities, and server name `sleuthre-core` |
| `notifications/initialized` | Ignored |
| `ping` | Returns an empty result object, even before a project is loaded |
| `tools/list` | Returns the 27 tools below with JSON schemas |
| `tools/call` | Invokes a tool by name |
| `resources/list` | Returns the seven project resources |
| `resources/templates/list` | Returns a URI template for each resource with optional `offset` and `limit` |
| `resources/read` | Reads one resource by URI |

Use `"jsonrpc":"2.0"`, a string method and a string or integer ID for each request.
The server ignores notifications (messages without an ID), including ID-less tool calls.
When present, `params` and `tools/call` arguments must be objects.

A minimal exchange with the fixture workspace follows.

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"open_binary","arguments":{"path":"triage.pe"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_disasm","arguments":{"address":"0x140001000","count":3}}}
```

## Tools

Pass `address` and the `function` argument of `rewrite_il` as unsigned 64-bit integers or
hex strings with a `0x` or `0X` prefix and 1–16 hex digits. You can reuse addresses from
bookmarks and cross-references directly. Prefer strings when your client rounds large integers.
Counts, offsets and raw mapping fields still use JSON integers.

Tools return text content blocks. Most contain JSON. Listings, pseudocode and status messages
are plain text.

### Loading and saving

| Tool | Parameters | Behavior |
|---|---|---|
| `open_binary` | `path` (required), `raw` (optional) | Loads ELF, PE, Mach-O, or a raw image and runs normal analysis. Replaces any previously open project. |
| `open_project` | `path` (required) | Reads a saved `.slre` snapshot with analyst corrections. For older schemas, open and save in the desktop app first. |
| `save_project` | `path` (required) | Saves a `.slre` file under the opened binary or snapshot directory. After `open_project`, choose a new filename to preserve the original snapshot. |
| `get_triage_report` | `format` (`json` or `markdown`, default `json`) | Returns the original report captured at load time. Reports over 8 MiB are rejected. |

The raw mapping object accepted by `open_binary` is:

```json
{
  "arch": "mips",
  "byte_order": "little",
  "entry_point": 32769,
  "regions": [
    {"name": "low", "file_offset": 0, "length": 4, "start": 4096},
    {"name": "high", "file_offset": 4, "length": 4, "start": 32768}
  ]
}
```

`arch` and at least one region are required. `byte_order` defaults to the architecture's order;
`entry_point` defaults to the first region's virtual start.

### Disassembly and control flow

| Tool | Parameters | Returns |
|---|---|---|
| `get_disasm` | `address`, `count` (default 10, max 1000) | Instruction listing at the address |
| `get_cfg` | `address` | `{"blocks":[{"start","end","instruction_count"}],"edge_count":N}` for the function starting at the address |
| `get_decompilation` | `address` | C-like pseudocode text for the function starting at the address |
| `get_microcode` | `address`, `tier` (`llil` or `mlil`, default `mlil`) | Textual IL for the function starting at the address |
| `get_ssa_form` | `address` | Array of SSA variables with `name`, `version`, instruction `sites` and optional `phi_inputs` |
| `get_variable_uses` | `address`, `variable`, `version` (optional unsigned 32-bit integer) | SSA variables filtered by name and optional version |

`get_cfg` builds blocks starting at `address` and returns `-32002` if construction fails.
`get_decompilation`, `get_microcode`, `get_ssa_form`, and `get_variable_uses` look up the function
by its start address and return `-32004` when no function starts there.

### Analysis data

| Tool | Parameters | Returns |
|---|---|---|
| `get_xrefs` | `address`, `direction` (`to`, `from`, `both`; default `both`) | Array of `{from,to,type,direction}` |
| `get_strings` | `filter` (substring), `limit` (default 100) | Discovered strings |
| `get_imports` | `filter` (substring) | Imported functions |
| `get_exports` | `filter` (substring) | Exported functions |
| `search_memory` | `pattern` (hex bytes with `??` wildcards), `limit` (default 50, max 1000) | Array of matching addresses |
| `detect_patterns` | none | Lists built-in matches for the current architecture. Use `submit_rename` to propose a name. |
| `run_analysis_passes` | none | Runs the built-in suspicious-name pass and returns findings |
| `get_bookmarks` | none | Array of `{address,note}` |

### Pagination

`get_xrefs`, `get_strings`, `get_imports`, `get_exports` and `get_bookmarks` accept a
zero-based integer `offset` and an integer `limit` from 0 to 1000. Filtering happens before
pagination. Omitting the limit preserves the previous defaults of 100 strings or the full
result for other lists, subject to the 8 MiB text limit. For resources, append a query such
as `?offset=100&limit=50` to the URI. Keep the same project open and unchanged between pages.

### Symbol and debug information

| Tool | Parameters | Behavior |
|---|---|---|
| `load_pdb` | `path` | With host permission, loads a PDB, adds its types, signatures, globals, and locals, and renames functions that still have `sub_` names |
| `get_source_line` | `address` | Returns source file/line information if present |
| `get_function_signature` | `address` | Returns the typed signature if present |

`load_pdb` uses the opened image's architecture and load base. A mismatched PDB loads mostly
nothing rather than failing.

### Proposals (require GUI approval)

| Tool | Parameters | Proposal |
|---|---|---|
| `submit_rename` | `address`, `name`, `rationale` (default `AI Suggestion`) | Rename a function |
| `add_comment` | `address`, `text` | Add or replace a comment; empty text removes it |
| `add_bookmark` | `address`, `note` (optional) | Add or replace a bookmark |
| `rewrite_il` | `function`, `variable`, `type` | Set a local variable's type |

Each successful call queues a pending action and returns a message telling the caller to save the
project and review it in the GUI. The queue holds up to 1024 pending actions.

### Verification and merge

| Tool | Parameters | Returns |
|---|---|---|
| `diff_against_source` | `address` | Recompiles the decompiled C with the system C compiler and returns original/recompiled instruction-category histograms, per-category deltas, `l1_norm`, `divergence_ratio`, the artifact path, and compiler stderr |
| `merge_jsonl_3way` | `base`, `left`, `right` (JSONL strings) | `{"merged","conflicts","left_adds","right_adds","shared_changes"}` |

`diff_against_source` requires a C compiler on `PATH` (it looks for `cc`). It writes the compiler inputs and output in the workspace, removes the temporary C file and returns the object path. The comparison measures instruction mix.

`merge_jsonl_3way` does not resolve conflicts. The merged text contains `kind:"conflict"` records
for divergent edits. See [Merge project edits](../how-to/merge-project-edits.md).

## Resources

| URI | Contents |
|---|---|
| `sleuthre://project/functions` | All functions |
| `sleuthre://project/strings` | All discovered strings |
| `sleuthre://project/xrefs` | All cross-references |
| `sleuthre://project/comments` | Address-to-comment map |
| `sleuthre://project/imports` | Imported functions |
| `sleuthre://project/exports` | Exported functions |
| `sleuthre://project/bookmarks` | Address/note pairs |

Resources return `application/json` text. Missing or unopened projects return error `-32000`.

## Limits and errors

| Condition | Error code |
|---|---|
| Invalid request envelope or request above 1 MiB including the newline | `-32600` |
| Parse failure | `-32700` |
| Unknown method, tool, or resource | `-32601` |
| Invalid or missing parameter | `-32602` |
| Tool or resource data could not be serialized as JSON text | `-32603` |
| No project loaded | `-32000` |
| Binary or project could not be opened | `-32001` |
| Internal analysis or disassembly failure | `-32002` |
| Save or proposal-queue failure | `-32003` |
| No function at the requested address | `-32004` |
| PDB import disabled or failed | `-32005` |
| Analysis pass failure | `-32006` |

Tool and resource text is capped at 8 MiB. The encoded response is capped at 17 MiB
including the JSON envelope and escaping. Oversized responses return an error without
partial data. Disassembly and memory searches return at most 1000 entries per request.
The project accepts up to 1024 pending proposals.

## Related

- [Review AI proposals](../how-to/review-ai-proposals.md)
- [MCP and trust boundaries](../explanation/mcp-and-trust.md)
- [Triage report](triage-report.md)
