# Architecture

sleuthre is a Cargo workspace with a single analysis engine and three front ends.

```text
re-gui ─┐
re-mcp ─┼──> re-core
re-cli ─┘
```

| Crate | Role | Error style |
|---|---|---|
| `re-core` | Loaders, memory map, disassembly, analysis, IL, decompiler, project database, collaboration, debugger transport | `thiserror` |
| `re-gui` | egui/eframe desktop application | Toasts and output log |
| `re-mcp` | JSON-RPC over stdio for MCP clients | `anyhow` at application boundaries |
| `re-cli` | Batch analysis commands | `anyhow` at application boundaries |

The dependency direction is deliberate: `re-core` never depends on a front end, so every engine
feature is testable headlessly and available to all three interfaces.

## Inside `re-core`

| Module | Responsibility |
|---|---|
| `loader` | Detect and map ELF, PE, Mach-O, and raw images into a `MemoryMap` |
| `memory` | Segments, permissions, address lookup, bounded byte search |
| `disasm` | Capstone-backed decoding, endianness, architecture traits |
| `analysis` | Function discovery, CFG, xrefs, strings, constants, vtables, entropy, triage, pipeline |
| `il` | LLIL, MLIL, SSA, HLIL, structuring, per-architecture lifters |
| `project` | Project state, annotations, undo/redo, proposals, review history, JSONL, merge |
| `db` | SQLite persistence for projects |
| `types`, `typelib`, `debuginfo` | Compound types, bundled type libraries, DWARF/PDB extraction |
| `signatures` | FLIRT-style signature database and matching |
| `plugin`, `scripting` | Analysis pass registry, Rhai engine, plugin discovery, worker runner |
| `collab` | Local TCP broadcast of project events |
| `debuggers` | GDB Remote Serial Protocol client |
| `formats` | Archive, image, and bytecode format helpers |

## The project as the center of gravity

Every front end manipulates a `Project`. It owns:

- The memory map and extracted evidence (functions, xrefs, strings, constants, imports, exports).
- Analyst state (names, comments, bookmarks, tags, types, overlays, candidates).
- The undo/redo stacks.
- Pending proposals and review history.
- The saved triage report and the project database handle.

The project database stores the memory map bytes as well as analysis, which is why a `.slre` file
can be reopened without the original executable. It also means a project is a snapshot: reopening
it shows the analysis and annotations that were saved, not a fresh interpretation of the binary.
Use **Re-Analyze** when you want the pipeline to run again.

### Editing and derived state

`Project::with_arch` initializes decoding and type layout for one target.
Use `Project::patch_memory` to capture old bytes and record an undoable edit.
Patch, undo and redo rescan affected instruction spans in both reference indexes.
Patches clear the decompiler cache and its dependency graph together because
changes to data can also affect jump tables. The original triage report stays fixed.

Use `Project::rename_function`, `set_comment`, `set_bookmark` and `set_tag` for direct edits.
They capture the previous value for undo. Unchanged values preserve redo history.
Use `comments()`, `bookmarks()` and `tags()` for read-only access. An empty note
keeps a bookmark, while `set_bookmark(address, None)` removes it. The annotation
methods live in `project/annotations.rs`. Snapshot loading, saving and revision
checks live in `project/persistence.rs`.
The command implementation lives in `project/edits.rs`. Review decisions go
through `review_action`, and `review_history()` exposes the recorded decisions.

Direct JSONL imports update only supplied keys. Merge reviews can also delete
records. Both validate the complete batch before changing the project, including
the combined layout when types or overlays change. A changed batch starts a new
undo history, clears cached pseudocode and advances the edit generation once.
Failed or unchanged imports preserve history and caches. Import counts report
changed records after normalizing addresses and combining duplicate keys.

Use `follow_reference(origin, destination)` for a jump and `navigate_to_visit`
to revisit a zero-based index. The read-only `nav_history()` includes forward
entries. The current `nav_position()` is one-based, or zero before the first visit.

The project owns the edit stacks. Use `applied_edits()` and `undone_edits()` for
read-only access, or `history_entry(index)` to read across both in chronological
order. Use `cached_decompilation(address)` for a cached result and
`invalidate_decompilation(address)` to discard it and its dependencies together.
CLI and MCP use `decompile_function` for known entries. The GUI can also use
`decompile_at` to preview a mapped snippet.

Symbol imports from dialogs and scripts use `read_symbol_file` and
`Project::import_symbols`. The GUI keeps worker coordination in `app/analysis.rs`,
commands in `layout/commands.rs`, collaboration review in `layout/collaboration.rs`
and scripts in `layout/scripts.rs`. MCP dispatch uses separate modules for
the catalog, tools, resources and transport.

## Threading model

The GUI file worker builds the debugger unwinder from the same bytes used for
analysis and streams 256-byte entropy windows before handing the result to the UI.
The worker checks for cancellation every 256 samples. It computes the average and
maximum over all samples and retains at most 4,096 peaks for the chart. The
navigation band has a separate 4,096-column address index to preserve gaps.
Each visible bar shows the highest value in its group. Hover and click use
the same sample address. Core callers can still collect every window with
`compute_entropy_map`.

The UI installs these results together when it accepts the project. Each thread creates
its own disassembler because Capstone handles do not implement `Send`. Per-function IL
lifting and the xref scan use worker threads with per-thread Capstone handles and merge results in
range order to keep output deterministic.

Save, Save As and autosave transfer the open project to a single worker at
the end of the frame. The worker owns the SQLite connection, mapped image and
undo history until it returns the project. During that interval the GUI paints
progress and defers editing, project switches and exit. It updates the saved
generation and recent files only on success. A recovery save still requires
Save As. On failure the project returns with its edits and undo history intact.

Autosave uses egui's monotonic clock. After five minutes it waits for two
seconds without input. Open dialogs and focused editors also count as active.
The maximum delay for input or focus is 30 seconds. A manual save or
pending project transition takes priority. A successful save starts a
new interval. The worker still has exclusive access while it writes, so
large initial saves can pause editing longer than subsequent saves.

MCP and CLI run analysis synchronously in their own process. The MCP server keeps one project in
memory and processes requests one line at a time.

## Checking edit performance

Run `cargo bench --frozen -p re-core --bench analysis -- project/ --sample-size 20 --warm-up-time 1 --measurement-time 3`
to measure patch and undo together, repeated saves, and read-only snapshot loads.
The fixture has 4,096 functions in a 64 KiB segment. The annotated cases add
a comment, bookmark and tag to each function before timing. Each save still commits
a complete snapshot in one revision-checked transaction. New projects write all
rows. For an existing project, `db/snapshot.rs` compares the stored keys and
values with one analysis or annotation collection at a time. It removes missing
keys and writes new or changed rows. This catches direct mutations to public
collections without maintaining a second project copy or relying on edit history.
It still scans the tables and serializes JSON fields on each save. The temporary
index scales with the largest table. Explicit listing overrides still require
rebuilding the classified ranges.

On the first save, SQLite enforces the cross-reference primary key as rows
arrive. It builds the two secondary indexes on source and destination addresses
after the inserts, inside the same revision transaction. A rollback removes
the new indexes along with the rows. Opening an existing project for editing
still creates any missing indexes during schema initialization. Subsequent
saves maintain the indexes incrementally. The database adapter in
`db/xrefs.rs` borrows the stored type name and compares compact enum values
without copying a string per edge. An unknown legacy name still loads as
a call, but remains distinct during comparison so a resave normalizes it.

Mapped bytes use SQLite incremental BLOB I/O. Saves compare existing segments in
64 KiB blocks and write only blocks that differ. A save still reads the full
mapped image because callers can change bytes outside the undo history. New,
resized or renamed segments and permission changes replace the whole segment.
Deleted segments disappear in the same transaction. On load, SQLite reads each
BLOB into its final buffer after checking declared lengths and the total size.

For local comparisons append `--save-baseline before` on the first run and
`--baseline before` on the second. Use the same hardware, toolchain and fixture
for both runs. Compare annotated saves against the plain save control and
record the confidence intervals alongside the point estimates.

To time ten successive single-comment edits on the annotated fixture, run
`cargo bench --locked -p re-core --bench large_inputs -- dense`. The process
reopens the file and checks the edited comments and table counts. The manual
[Project performance workflow](../../.github/workflows/project-performance.yml)
runs the database regression tests and the `dense`, `snapshots` and `xrefs` cases on
Linux, Windows and macOS. Compare revisions on the same OS, filesystem and
toolchain. Hosted runner timings are observations and have no pass threshold.

The workflow compares against a baseline ref (default `v0.8.3`) using the
same benchmark source in both checkouts. It alternates which executable runs
first over five pairs. For each operation it reports the median of the per-run
medians and the percentage change. Positive changes indicate slower saves.

For a local comparison, pass two separate workspaces with identical
`re-core/benches/large_inputs.rs` files, or two prebuilt benchmark paths.

```sh
python3 .github/scripts/compare_saves.py ../baseline . --pairs 5
```

By default the comparison reports timings and fails on missing samples,
invalid measurements or a failed reopen. On controlled hardware,
`--max-regression PERCENT` also fails when an operation exceeds that limit.

To isolate the cross-reference cost, run
`cargo bench --frozen -p re-core --bench large_inputs -- xrefs`. The fixture
saves 300,000 calls to 8,192 destinations, changes one comment, saves again
and verifies every edge on reopen. The timers exclude fixture construction and
reopening. The `snapshots` case reports the initial 32 MiB image write separately
from the later comment and byte edits.

Five alternating pairs on macOS ARM64 with Rust 1.101.0 gave the following
local baseline. Each run used a fresh process and database. Both binaries
used the same benchmark source, with the original database code from
`302ee00` as the control. Values show median milliseconds and the full range.

| Operation | Indexes maintained during insertion | Indexes built after insertion |
|---|---:|---:|
| Initial cross-reference save | 1,455 (1,411–1,559) | 677 (660–747) |
| One comment edit | 85.7 (82.0–88.4) | 86.7 (83.1–87.7) |

Use paired runs because storage load can dominate elapsed time. The follow-up
save still compares all cross-references. The GUI continues to defer edits
while the worker owns the project.

The same workflow checks a project written by 0.8.2 and recovers a SQLite
transaction interrupted in a child process. It also builds and extracts the
release archives, compares CLI and MCP output after a project round trip and
checks that the Windows GUI opens and closes cleanly. The macOS archive only
contains the GUI, so the CLI and MCP checks use its build directory.
Run the local check from the repository root with
`python3 .github/scripts/check_candidate.py target/release VERSION`, replacing
`VERSION` with the workspace version. Native Windows verification uses the
Windows runner's default MSVC toolchain.

## Checking large inputs

Run each 32 MiB workload separately for process-level peak memory measurements.
For example, build with `cargo bench --frozen -p re-core --bench large_inputs --no-run`,
then use the executable path Cargo prints with `/usr/bin/time -l` on macOS or
`/usr/bin/time -v` on Linux. Pass one of `strings`, `entropy` or `snapshots` as
the executable's argument. To run all three for timing and correctness, use

```sh
cargo bench --frozen -p re-core --bench large_inputs -- strings entropy snapshots
cargo test --frozen -p re-gui large_entropy_chart_bounds_frame_geometry -- --nocapture
```

The string fixture contains a single long UTF-16LE run. The entropy fixture
cycles through every byte value. The snapshot case times five comment saves and
five single-byte saves, then reopens the project to verify the changes. The GUI
test checks a 960-point panel and reports the time to construct eight headless
egui frames after warm-up. It excludes GPU rendering and the initial scan.

For a headless GUI smoke test on a local executable, run `cargo build --frozen --release -p re-cli`
followed by `SLEUTHRE_TEST_BINARY="$PWD/target/release/re-cli" cargo test --frozen -p re-gui worker_load_renders`.
Without the variable the test uses the checked-in PE fixture. It runs the file
worker, renders an egui frame, saves a temporary project and renders it after reopening.

## Why four crates

Splitting the front ends from the engine keeps binary parsing and analysis free of UI and protocol
dependencies, makes the engine usable in tests and scripts, and lets the CLI and MCP server share
exactly the same loaders, analysis pipeline, and project format as the GUI. The cost is a larger
workspace and a project model that must satisfy all three consumers; the model stays in `re-core`
rather than leaking into each front end.

## Related

- [Analysis pipeline](analysis-pipeline.md)
- [IL and decompiler](il-and-decompiler.md)
- [MCP and trust boundaries](mcp-and-trust.md)
