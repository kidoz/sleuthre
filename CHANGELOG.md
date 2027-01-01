# Changelog

## [Unreleased]

## [0.8.4-rc.1] - 2027-01-01

### Added

- MCP clients can discover paginated resources through `resources/templates/list` and reuse hexadecimal addresses returned by tools. Integer addresses remain supported.

### Changed

- Allow an open dialog or focused editor to defer autosave for up to 30 seconds. Draft text stays in the editor until the user applies it.
- Compare stored cross-reference types without allocating a string per row on incremental saves.
- Build the two SQLite cross-reference lookup indexes after inserting the rows on a project's first save. Both indexes commit with the snapshot. Existing projects keep their indexes and file format.

### Fixed

- Ignore MCP notifications without calling tools or queuing proposals. Distinguish invalid JSON-RPC requests from invalid parameters and reject incorrectly typed optional arguments instead of silently using defaults.

## [0.8.3] - 2027-01-01

### Changed

- Update only new, changed or removed analysis and annotation rows when saving an existing project.
- Run desktop saves and autosaves on a worker. Editing pauses while the save is in progress, and pending project switches and exits wait for the result.
- At each five-minute autosave, wait for two seconds without input. Continuous input can delay the save by up to 30 seconds.
- Save changed blocks of mapped segments and load segment data directly into its final buffer, keeping the existing project format.
- Reduce memory use when scanning long UTF-16 strings and loading symbol tables.
- Speed up 256-byte entropy scans and show peak values across the full width of the entropy view. Hovering and clicking a bar use the peak's address.
- Reuse SQLite statements when saving comments, bookmarks, and tags.
- Read project annotations, navigation, and review history through accessors in `re-core`. Direct edits now share the project's undo and cache handling.
- Apply JSONL imports as a single batch. A changed import starts a new undo history. Import counts reflect changed records after combining duplicate keys.

### Fixed

- Report missing rename targets in the console and scripts, and preserve punctuation in inline Rhai expressions.
- Leave edits, history, and cached pseudocode intact when an import fails. Avoid duplicate tags when addresses use different number formats.

## [0.8.2] - 2027-01-01

### Added

- Lift and render AArch64 NEON register moves, byte fills, bitwise operations, bit selection, byte arithmetic, multiply-accumulate and subtract, min/max, and comparisons in pseudocode.
- Resolve AArch64 byte-vector page references and infer vector results across separate conditional returns.

### Changed

- Prepare entropy and debugger views on the file-loading worker, skip autosaves when there are no new edits, and reuse prepared database statements when saving snapshots.
- Use the same symbol importer for scripts and dialogs. Imports require regular UTF-8 files of at most 16 MiB and 250,000 lines. A failed import clears the previous preview.
- Read project snapshots without migrating the database during CLI replay. CLI and MCP decompilation now apply the same function entry checks.
- Require Linux and Windows workspace checks before packaging a release.
- Update workspace dependencies (`uuid` 1.30, `rhai` 1.28, `flate2` 1.2) and inherit crate metadata.

### Fixed

- Refresh cross-references near memory patches and invalidate affected pseudocode after project edits.
- Preserve user annotations that coincide with structure overlays when reopening a project.
- Use the target architecture for type layout and read debug information from the selected original binary during re-analysis.
- Distinguish signed AArch64 byte comparisons below zero from comparisons at or below zero.
- Update `zbus` to 5.19.3 to address RUSTSEC-2026-0752.

## [0.8.1] - 2026-12-24

### Added

- Replay saved analysis snapshots in Triage or with `re-cli replay`, checking the original input and comparing reports without applying changes.
- Read saved `.slre` project snapshots with `re-cli decompile --project` and the MCP `open_project` tool, keeping analyst corrections and exposing corrected pseudocode and SSA form.
- Track register SSA through direct branches and loops with phi predecessors, and navigate from pseudocode operands to their defining instructions or inspect the instructions merged into a value.
- Trace recovered register arguments to their definitions and preview hypothetical register values within one block.
- Recover structure layouts from inference evidence, preview and accept grouped arrays, nested records, and union views, edit accepted fields in Structures, and propagate reviewed structure types through calls and signatures on re-analysis.
- Reopen struct candidates for review when their access evidence changes, retaining the previous evidence and materialized types.
- Infer return and parameter types across calls from register copies, stack and fixed-address memory transfers, stack-passed and spilled arguments, and call results, including across branches, loops, and wrappers; report scored signature evidence and refresh inferences when evidence changes.
- Recover floating-point and narrowed integer signatures, including scalar conversions, rounding, fixed-point conversions, `float`/`double` precision changes, and AArch64 `STP`/`LDP` scalar pair spills, rendering generated helpers, guarded casts, and math-based conversions in pseudocode.
- Edit listings to mark mapped code, data, or undefined ranges, manage function boundaries by creating, ending, splitting, or merging functions, and define per-call prototypes for Win64, System V AMD64, and AArch64 AAPCS.
- Edit pseudocode operands and operators, simplify or expand calculations, and split reused stack slots into separately named variables, with review and clearing of applied edits.
- AArch64 direct branch references for `BL`, `B`, `B.cond`, `CBZ`, `CBNZ`, `TBZ`, and `TBNZ` resolved in analysis and lifted in decompilation.
- AArch64 page-relative data references from `ADR` and `ADRP` tracked through immediate adjustments, register copies, unsigned-offset loads and stores, paired `LDP`/`STP`, and unscaled `LDUR`/`STUR` transfers, folded into decompiled address expressions.
- AArch64 literal loads from constant pools resolved as data references and lifted, preserving single- and double-precision floating-point bit patterns.
- AArch64 128-bit `Q`-register transfers lifted and rendered as 16-byte `sleuthre_vec128` values with `memcpy` semantics, using native byte vectors for GCC and Clang.
- AArch64 scalar lifting and signature recovery for arithmetic and logical flags, shifted and extended comparisons, comparison chains (`CCMP`/`CCMN`), conditional floating-point comparisons (`FCCMP`/`FCCMPE`), floating-point comparisons and selection, conditional arithmetic selects, scalar rounding, fixed-point conversions, integer conversions, and zero-test and bit-test branches.
- AArch64 `W`-register copies truncated to 32 bits and immediate adds and subtractions lifted at 32-bit width.

### Changed

- Improve pseudocode for Windows x64 calls, unreachable trailing instructions and simple loops returning an accumulator.
- Type propagation follows incoming arguments and call results across branches, loops, and wrappers, keeps calls on their original branch, and leaves conflicting evidence slots unknown.
- Cache invalidation targets dependent functions after renames and type edits, and listing and call-site edits clear cached pseudocode.
- Generated pseudocode keeps intermediate `float`/`double` casts visible, and AArch64 decompilation preserves partial-width accesses to declared globals and copies known misaligned integer accesses with `memcpy`.

### Fixed

- Signature recovery ignores AArch64 floating-point literal loads and unflagged `W`-register adds and subtractions.
- Straight-line leaf decompilation preserves both values of a swapped scalar register pair.

## [0.8.0] - 2026-12-20

### Added

- User documentation under `docs/` organized into tutorials, how-to guides, reference, and explanation sections, covering the GUI, CLI, MCP server, project formats, and analysis design
- Exact function ranges recovered from PE x64 `.pdata` exception tables, so functions are bounded precisely even without prologue patterns
- Jump-table dispatches recover `Switch` case targets instead of dropping computed jumps
- Raw binary mapping across the GUI, CLI, and MCP: one or more named file-backed regions with gaps, per-region source offsets, explicit byte order, overlap and bounds validation, and persistence in saved projects; triage reports include the mappings and whole-file SHA-256 and entropy
- Reproducible load-time triage reports in JSON and Markdown for the GUI, `re-cli triage`, and the MCP server, captured from the original file bytes, saved with projects, and restored on reopen
- **Review changes** and **Review JSONL merge…** workflows: peer and agent edits carry origins, confidence, before/applied values, and persisted decisions, and three-way JSONL merges are prepared for per-conflict review before applying
- Persistent workspace state in `~/.sleuthre/workspace.json` remembers recent projects, recovery copies, theme, Inspector and Compact rows, and per-project function filters and column widths; reopening restores the last viewed address, the empty workspace offers open and load actions, edited projects are autosaved and closing or switching prompts to save, discard, or cancel, with **Save Project As** and revision-checked writes
- Linked Disassembly, Pseudocode, and Graph navigation: shared instruction selection, compare layouts via Shift+F5 or **Compare with graph**, pseudocode statement mapping from HLIL instruction origins, selectable graph instructions with Enter or double-click follow, **Back/Forward** history, **Locate**, and a three-pane compare layout
- Disassembly previews and editing: jump-target previews in the command bar and inspector, followable branch references, clickable incoming/outgoing reference counts with a searchable **X** reference dialog, inline instruction comments with undo, selectable and copyable instruction rows, and address labels and previews for strings, imports, exports, globals, and comments
- Interactive graph controls: pan and zoom around the pointer, a minimap with click, drag, and automatic placement, foldable blocks with **Locate** and **Expand all**, block overview zoom, layered longest-path layout with side-routed back and bypass edges, and selectable taken/fallthrough branch labels
- Color-coded instruction operands shared by Disassembly and Graph, covering registers, immediates, memory operands, and branch targets per semantic role
- Reworked **Functions** panel with ranked search over names and addresses, combined category, tag, and bookmark filters, sortable columns, a bookmark ribbon with bookmark and tag actions, undoable bookmark note edits, reveal-in-list behavior, and per-project saved options
- Searchable data browsers: **Strings** with sorting, encoding, length, and reference columns, filters, match highlighting, previews, and first-reference navigation; **Imports** and **Exports** with library and section grouping, previews, and pinned groups; **Cross References** with address scopes, direction and kind filters, and source-instruction previews; and project-wide paginated search across functions, imports, exports, strings, hex patterns, and addresses
- **Annotations** browser for comments, tags, and bookmarks with address ordering, filtering, inline edit and remove, undoable single-address tag renames shared with collaboration, and a **Bookmarks/History** browser with previews, filtered navigation history, forward-history preservation, and editable bookmark notes
- Reworked **Structures** into a searchable type browser with field, variant, value, and offset filtering, layout previews including overlay bytes, inline field/variant/enum editing with offset and type validation, new struct and enum dialogs, and type renames that update nested references and class base metadata
- Reworked **Data Inspector** into an expandable field browser showing live values, pointer following, and overlay editing for adding, editing, removing, and reopening overlays
- Undoable type and overlay edits with a dockable **Edit History** view showing applied and undone edits in order, searchable and filterable, with before/after values, single and confirmed range undo/redo, invocation via Ctrl+Shift+U, and cache invalidation after each edit
- Expanded **Hex View** with hex and ASCII range selection, copy as hex or text, endian-aware numeric interpretation, segment-local text and wildcard hex search, validated inline byte editing, and responsive 4, 8, and 16-byte row layouts
- Persistent **Workspace Layouts** with **Analysis**, **Debugging**, **Data inspection**, and **Default** presets on Ctrl+1/2/3, save, rename, delete, and reset dialogs, capture and restoration of dock splits, floating windows, panel sizes, Inspector, Output, and pinned tabs, plus bounded 32-step layout undo and redo (`Undo Layout Change`, `Redo Layout Change`)
- Menu and command-palette layout previews summarizing panes, tabs, floating windows, pinned tabs, Inspector, and Output, with the active pane highlighted and live previews for split, move, dock-in-main, swap-pane, and equalize actions
- **Focus Mode** on F11 or **Focus this view** temporarily maximizes the active view while preserving its dock placement, with a view picker, command bar, restore action, and automatic exit on compare or layout changes
- Workspace tab management: a most-recently-used view switcher on Ctrl+Tab with tap-toggle and hold-to-cycle behavior, **Recently Closed** views restored with address, listing position, hex selection, evidence, and dock placement, per-layout pinned tabs protected from closing, close-other/right/unpinned actions, split-right/below, move-to-pane, pane swapping, and pane equalization, plus recovery when a dock becomes empty

### Changed

- RIP-relative memory operands resolve to their absolute targets, producing data and call xrefs and folded operands in the x86 lifter instead of opaque `rip`-relative expressions
- String scan skips executable segments by default, keeping code bytes out of the strings view
- Signature matching: generic prologue shapes dropped from the built-in signature databases, and prologue patterns only match at decoded instruction starts
- Dependencies upgraded to their latest releases: rusqlite 0.44, `egui`/`eframe` 0.38, egui_dock 0.23, object 0.41, rfd 0.18, rhai 1.27, uuid 1.29, bitflags 2.13, and flate2 1.1, plus compatible patch updates throughout; benchmarks moved to criterion 0.8; PDB parsing uses `pdb2`, Capstone is built only with supported architectures, and unused workspace dependencies are removed
- Decompilation now runs in the project layer so the GUI, CLI, and MCP server share the same decompiled output and caches
- Interface readability and responsiveness: stronger light, dark, and Solarized contrast for controls, links, selection, and instruction mnemonics; grouped view menus; compact inspector rows; and toolbars, data tables, and inspector panels that adapt to narrow window widths
- Project edit tracking now increments an edit generation counter used to invalidate derived caches and refresh dependent views, distinguishes persistent edits made outside undo history, and reports only signature renames that actually changed
- GUI editing shortcuts act on the selected address and are suppressed while a text field has focus
- Raw images honor their recorded byte order consistently across loading, analysis, CLI commands, scripting, and recompilation diffing
- Peer and agent edits now enter through the proposal review queue with origin and decision tracking instead of being applied directly to the open project
- `cargo-deny` checks licenses, advisories, and sources in CI, and release jobs require the audit to pass

### Fixed

- Recursive descent no longer stalls or stops early on nop padding, so all direct call targets are discovered
- Segment bases no longer leak into struct-pointer folding and parameter detection
- The decompiler no longer inverts branch conditions or mis-structures shared-return if/else branches
- Mach-O cstring literals stored beside code are discovered by the string scanner
- Malformed hex search patterns are rejected instead of being parsed partially
- Plugin findings stay in sync with the latest analysis run instead of retaining stale results
- Recompile-diff validation checks compiler output before reporting divergence from the original binary
- Cancelling reanalysis invalidates cached decompilation so stale pseudocode is not shown
- Merging changes into the project clears undo history when the merge modifies project state
- Switching projects discards pending plugin results and stops active live sharing
- Debug information and debug profile updates are applied through a shared, revision-checked project path so stale edits cannot overwrite newer state

### Security

- Binary reads from the loader, analysis pipeline, scripting, CLI, and GUI accept only regular files and are capped at 1 GiB
- PE, DWARF, archive, and raw-image parsers validate lengths, offsets, overlap, and allocation bounds against hostile inputs, and PDB lookup and archive extraction reject unsafe file names
- MCP tools confine file access to the workspace, enforce output size budgets, cap memory-search results, reject out-of-range limits, and route project mutations through reviewable edits
- Live collaboration listens only on loopback and enforces strict frame-size and queue limits
- Project loading validates untrusted stored data, saves verify the loaded revision before writing, and peer and agent edits are staged for review before they reach the project

## [0.7.1] - 2026-08-14

### Fixed

- Analysis of a large binary was quadratic in function count: the import-thunk naming pass rescanned the entire cross-reference map once per function. Xref origins are now indexed once and each function's range located by binary search — on a stripped 8 MB x86-64 PE with 10,639 functions that stage drops from 6.3s to 0.4s
- Type propagation retained every function's lifted IL for the whole inference run and re-walked all of it on each of up to eight rounds. Each function's IL is now summarized into compact call-flow facts (the only thing backward inference reads) and dropped immediately, cutting peak memory on the same binary from 2.5 GB to 176 MB and the stage from 2.6s to 0.3s
- `DefUse::reaching_def` scanned every definition of a register to find the latest one before a site, though the definition list is already in program order; it binary-searches instead
- `control_flow_between` scanned a whole function's IL per inference candidate rather than only the statements between the two sites, and the propagator's `find_containing_function` walked every function on every call xref instead of seeking with a range query

### Changed

- Loading a binary is roughly 7x faster end to end and uses 14x less memory (10.2s / 2.5 GB → 1.5s / 176 MB on the 8 MB PE above), with `analyze`, `functions`, `strings`, `imports`, `exports`, `info`, `plugins`, and decompiler output byte-identical to 0.7.0
- Function IL lifting and the cross-reference scan run across worker threads, each with its own Capstone handle since Capstone is `!Send`; per-chunk results are merged in range order, so the output and its ordering stay deterministic
- Analysis passes that never read instruction groups decode with Capstone's detail mode off, and the recursive-descent walkers classify instructions from a borrowed decode instead of allocating an owned `Instruction` per instruction
- Instruction text is lowercased without allocating when it is already lowercase, which it always is coming from Capstone

## [0.7.0] - 2026-08-13

### Added

- **Struct/field inference evidence (roadmap 0.7).** Struct-pointer inference now records the concrete evidence behind every inferred field — each access site's address, direction (read/write), and width — instead of a single prose finding. A new **Inference Evidence** panel lists candidates with their fields, access sites, and confidence, and an analyst can accept (materializing a struct type whose `field_<offset>` names match the pseudocode, and retyping the matching ABI parameter to point at it), reject, or reset each one. Accept/reject go through the undo command stack, so they are undoable, cache-invalidating, and replicated over collaboration; review decisions survive re-analysis and are persisted with the project. The decompiler's "inferred signature" badge and the disassembly/pseudocode context menus link into the panel
- **Debug-info import breadth (roadmap 0.7).** DWARF: DWARF-5 `DW_FORM_addrx` addresses (clang's default, which previously yielded no functions at all), `DW_AT_specification`/`DW_AT_abstract_origin` chains for C++ out-of-line definitions, linkage names, calling conventions, locals from arbitrarily nested lexical blocks, `DW_OP_bregN`/`DW_OP_addrx` locations, namespace/class qualification (`ns::Class::fn`), class types with base-class edges, references and pointer-to-member as pointers, multidimensional arrays, `DW_AT_data_bit_offset` and exprloc member locations, and stable offset-derived names for anonymous types. PDB: local variables with block scoping (previously none at all), real parameter names from frame symbols, variadics, calling conventions, line tables (so source-level stepping works on Windows targets), globals-stream data and thread-local variables, bitfields, typedefs, forward-referenced classes resolved to their defining record, and base classes
- Imported debug-info locals are applied to the decompiler's recovered stack slots, so pseudocode uses the original source variable names and types instead of synthetic `var_<offset>` names; register- and address-located locals are declared as well
- Golden regression tests pin real decompiler output for six hand-assembled functions (arithmetic, if/else, loop, register call arguments, struct field access, stack locals), with an `UPDATE_GOLDEN=1` refresh workflow and a determinism test that re-decompiles each case many times per process. A generated-C gate now compiles real decompiler output rather than a synthetic IL tree, and `SLEUTHRE_REQUIRE_CC=1` in CI turns a missing C compiler into a hard failure so the compile gates cannot silently go dark
- Evidence-based function naming: a function whose body is a single imported call (`jmp [IAT]`) is named after that import
- Lightweight struct recovery in the decompiler: a variable dereferenced at multiple distinct offsets renders as `base->field_<offset>` instead of raw pointer arithmetic, even when no concrete struct type is known

### Changed

- Dependencies upgraded: `egui`/`eframe` 0.34 → 0.36 (panels now `show` instead of `show_inside`, tooltip and screen-rect APIs migrated), `egui_dock` 0.19 → 0.21, `gimli` 0.33 → 0.34, `object` 0.39 → 0.40, plus lockfile-wide semver-compatible updates
- Stack variables are named from their location instead of a discovery counter (`var_18`, `arg_0`, `var_s10`), so names are stable across re-analysis and unrelated edits no longer renumber every later variable; frame slots are classified by base register and offset, so saved frame-pointer/return-address slots and sp-relative locals stop being reported as arguments
- Parameter ordering and return-register detection follow the function's detected calling convention through the shared ABI model rather than a duplicated x86-64/ARM64 table: Win64 binaries order `rcx, rdx, r8, r9` instead of the SysV sequence, and ARM32/RISC-V get argument ordering they previously lacked
- Struct overlays applied to an address now project into a typed, named global, so an overlay actually reaches the decompiler instead of being persisted and ignored; removing the overlay retracts exactly what it added, and a global from debug info is never displaced
- Import signatures resolve through undecorated symbol spellings (`_VirtualAlloc@16`, `@fn@8`, `__imp_CreateFileW`, `_malloc`, `memcpy@@GLIBC_2.14`, ANSI/wide `…A`/`…W` variants), so decorated PE and Mach-O imports match the bundled type libraries
- PE imports resolve to their real IAT slot address (the address call sites dereference), so import calls render as direct calls (`GetVersion()`) and import-call resolution works
- Read-before-written registers are recovered as named parameters using the body's display name, so incoming values bind to the signature instead of appearing as uninitialized locals
- Decompiler folds conditional branches back into relational expressions (`cmp a,b; jl` → `a < b`; `test eax,eax; je` → `eax == 0`) instead of leaking opaque `flag_*` pseudo-variables
- Registers, parameters, and return values are typed by the target word size (`int32_t` on 32-bit x86) instead of always `int64_t`; a bare integer literal no longer forces `uint64_t`
- LIFO stack simulation reconstructs stack operations: callee-saved save/restore boilerplate elided, `push x; pop reg` folds to `reg = x`, and stack-passed (cdecl/stdcall) call arguments render as `f(a, b, c)` instead of orphaned `push` statements
- Uses are versioned to their reaching definition; constant/copy propagation with folding and version-aware dead-store elimination collapse register churn; unreachable code after `return`/`goto` is pruned
- Register-passed call arguments recovered for x86-64 (SysV) and ARM64 (AAPCS); x86 `thiscall`/`fastcall` callees get their implicit `ecx` (`this`) / `ecx`,`edx` arguments from the detected calling convention
- MLIL canonicalizes sub-registers to their widest alias (`eax`→`rax`, `cl`→`rcx`, `w3`→`x3`) so dead-store elimination sees through mixed-width def/use chains and argument recovery matches the dominant `mov edi, imm` staging form
- Zero/sign extension modeled end-to-end: x86 `movzx`/`movsx`/`movsxd` and ARM64 `ldrsw` lower to a new MLIL `Cast` expression that survives the dataflow passes, folds on constants, and renders as a C cast (`(int8_t)x`)
- Debugger thread enumeration and backtrace are cached per stop instead of issuing RSP round-trips on every rendered frame

### Fixed

- Virtual dispatch was never resolved in practice: field folding ran first and rewrote the `*(obj + offset)` call target into a synthetic `obj->field_<offset>`, which the vtable resolver could no longer match. Vtable resolution now runs before folding, and the resolver handles the `this->vtbl` field-access base its documentation already claimed
- Stack slots whose base register kind disagrees between the disassembly scan (`[ebp-0xc]`) and the lifted expression (`sp - 0xc`) lift to their named local again instead of leaking as raw pointer arithmetic; a genuinely ambiguous offset recorded under both bases stays distinct
- DWARF locals with an undecodable location expression are skipped instead of being recorded at a fabricated stack offset 0, where they were indistinguishable from a real slot-0 local
- Decompiler eliminates gotos that target the immediately-following statement (`if (c) {..} else { goto L } L:` collapses), removing the dominant branch-structuring goto noise
- MLIL dataflow soundness: uses with no known reaching definition carry a sentinel version, so dead-store elimination keeps branch-side assignments feeding a join and value propagation can no longer rewrite a use with a definition that follows it
- Unlifted instructions survive as an `Unimplemented` dataflow barrier (rendered as a pseudocode comment) instead of being erased to `Nop`; remaining silent skips (zero-statement lifts, 1-operand `imul`, unknown ALU arities) are surfaced the same way
- Dead-store elimination's return-register allowlist covers ARM32 (`r0`), MIPS (`v0`/`v1`), RISC-V (`a0`/`a1`), and ARM64 `w0`
- ARM32: conditional branches keep their condition (previously flattened to unconditional jumps), direct branch targets parse capstone's `#0x…` form (previously collapsed to 0), cmp/cmn/tst define the `__flags` register MLIL folds on, and `push`/`pop` track the stack pointer with one slot per register (`pop {…, pc}` is a return)
- ARM64: pre/post-index addressing (`stp x29, x30, [sp, #-16]!`, `ldp x29, x30, [sp], #16`) writes the base register back, fixing stack tracking through prologues/epilogues
- ARM64: shifted-register ALU forms (`add x0, x1, x2, lsl #2`) lift as shift expressions instead of disappearing, `movz` applies its `lsl` shift (previously wrong by up to 2^48), and PC-relative literal `ldr` loads the value at the printed address instead of the address itself
- ARM64 flag-setting ALU forms (`adds`/`subs`/`ands`) define flags so `subs x2, x0, #1; b.ne` folds like `cmp`; the fold invalidates itself when a pending flag operand is redefined or a call intervenes, instead of folding a stale value
- CFG construction classifies ARM/ARM64/RISC-V branch/call/return mnemonics correctly instead of treating everything non-x86 as conditional; indirect unconditional branches no longer get a fabricated fall-through edge
- Re-analysis no longer overwrites the lowest-address function with a fresh `entry_point` stub — user renames and detected conventions survive
- x86 stdcall heuristic considers only the function's own first `ret`, so a neighbor's `ret imm` inside the flat decode window no longer reclassifies it; the thiscall/fastcall heuristic ignores `push ecx` stack-slot reservations and register zeroing/initialization
- Xref scan continues past early returns in multi-exit functions
- GDB resume waits (`c`/`s`) no longer inherit the 5-second socket read timeout, so a long-running continue no longer fails spuriously and desynchronizes the protocol; the UI polls for the stop reply instead of waiting for an input event
- `Z`/`z` breakpoint packets send architecture-correct kinds (4 for ARM/AArch64/MIPS/RISC-V instead of a hardcoded x86 `1`, which gdbserver rejects)
- Watchpoints can be removed from the debugger breakpoint list (removal previously tried only the execute kinds, leaving `Z2..Z4` armed in the stub)

### Security

- Crafted ELF (`p_filesz > p_memsz`) and Mach-O (`filesize > vmsize`) segment headers could panic the loader on open; copies are clamped to the allocation, with adversarial fixtures pinning both
- A panic in a background analysis worker no longer destroys the open project or wedges the loading state (workers catch unwinds; the polls handle a dead worker)
- Fixed a char-boundary panic on a hostile GDB stub's non-ASCII `qXfer` marker byte; a scripted RSP-stub test covers the handshake, breakpoint wire format, and resume replies over a real socket
- DWARF/PDB type resolution is depth-capped against crafted deep type chains (stack-overflow abort), and a 9-byte SLEB128 no longer overflows in debug builds; the fuzz-smoke harness now exercises debug-info extraction
- Rhai script execution is bounded with operation and data-size caps so a runaway console script or plugin can't hang or OOM the app
- MCP `save_project` writes are confined to the opened binary's workspace and the `.slre` extension

## [0.6.0] - 2026-05-31

### Added

- **GDB Remote debugger (roadmap 0.6).** Register and memory writes (`P`/`M`,
  honouring per-register width), shared-library/module enumeration
  (`qXfer:libraries-svr4`), Step Into / Step Over (call-aware) / Step Out, and a
  Stop button that interrupts a running inferior via a socket-sharing handle even
  while a blocking continue runs on a worker thread. Attach-to-PID, local launch
  (spawns and owns a `gdbserver` child on Linux), clickable backtrace frames, and
  a `file:line` source readout at the PC. Per-project saved debug profiles
  (sensitive launch args optionally kept off disk; attach PIDs never persisted).
  RSP reply decoding handles run-length encoding and `}`-escapes.
- **Backward (interprocedural) type inference.** Recovers untyped functions'
  return and parameter types by following values across calls — built on a new IL
  substrate (arch-dispatched lifting, an ABI register model, MLIL call-effect
  modelling, and a def-use index) — iterated to a fixpoint across call chains.
  Inferred signatures are provenance-tagged and shown as lower-confidence in the
  decompiler.
- **CFG switch/jump-table recovery:** indirect `jmp [reg*scale + base]` now yields
  `Switch` edges to recovered (executable) case targets.
- **x86 calling-convention detection** in the pipeline (stdcall via callee
  stack-cleanup; Microsoft x64 vs SysV by binary format), persisted per function.
- **RISC-V (rv32/rv64) ELF loading.**
- Background re-analysis with a cancel button, quick/normal/deep mode presets, and
  command-palette actions.
- A deterministic no-panic fuzz-smoke harness for the untrusted-input parsers.

### Changed

- **Dependency upgrades with API migrations:** egui/eframe 0.33 → 0.34 and
  egui_dock 0.18 → 0.19 (unified `Panel` API, `App::ui` replacing `App::update`);
  gimli 0.31 → 0.33; rusqlite 0.33 → 0.40 (explicit `u64 <-> i64` at the DB
  boundary); plus goblin 0.10, capstone 0.14, object 0.39, petgraph 0.8, rfd 0.17.
- Project files now persist the binary architecture/format, image base, and each
  function's calling convention and stack-frame size; a stamped schema version is
  checked on load and newer files are rejected.
- Removed the legacy mock-debugger UI surfaces; the menu opens the real debugger
  panel. Removed orphaned source files. The CFG is rebuilt with leader-based basic
  blocks so mid-block branch targets split correctly.

### Fixed

- **Decompiler dropped live code:** dead-store elimination keyed on SSA versions
  the (definition-only) SSA pass never matched; it is now name-based.
- **Reopened projects decoded as x86_64:** the architecture/format were not
  persisted.
- PDB symbol addresses were section-relative offsets; they are now mapped to
  virtual addresses via the PDB address map + image base.
- Lifters silently dropped unhandled instructions (MIPS, RISC-V) — now surfaced as
  `Unimplemented`. MIPS `addi`/`addiu` and negative immediates now lift (stack
  prologues), and ARM `movs`/`muls`/`bics`/`lsls` are no longer mangled away.
- Jump-table recovery is restricted to executable targets, and backward type
  inference requires straight-line flow to avoid branch-induced mis-links.
- The `cargo clippy -- -D warnings` gate is green.

### Security

- Hardened untrusted-input parsing (the project's primary safety rule):
  - Fixed an RSP stop-reply char-boundary panic and a PCX out-of-bounds index on
    malformed input.
  - Capped image (`width * height * 4`) and binary-segment allocations, and bounded
    RSP packet size and thread-enumeration rounds against a hostile stub.
  - Validated TGA bit-depth/pixel bounds and segment ordering on load; capped the
    MCP `get_disasm` request count.

## [0.4.0] - 2026-04-20

### Added

- GDB Remote Serial Protocol debugger backend with software/hardware breakpoints, read/write/access watchpoints, multi-thread support, interrupt, and stop-reply parsing
- Debugger panel in the GUI with async continue/step, run-to-cursor, per-thread BP scope, disassembly context menu, and auto-jump to PC on stop
- DWARF `.eh_frame` + `.debug_frame` stack unwinder with frame-pointer fallback, source-line stepping, and per-thread breakpoints
- DWARF location expression evaluator exposed for `.debug_loc` consumers
- Watchpoint stop replies expose the faulting data address and auto-scroll the hex view
- `WatchpointHit` and `StopReason::Watchpoint` in the public debugger API
- Live collaboration broadcaster over TCP with bidirectional `UndoCommand` streaming
- 3-way JSONL merge for git-friendly project collaboration
- JSON-Lines project export for git-friendly diffs
- Rhai plugin discovery, hot-reload, and async runner so scripts never block the UI
- Bundled Rhai example plugins (`rename_alloc_funcs`, `find_xor_loops`) with plugin API README
- Rhai archive, bytecode, and symbol import APIs (`open_archive`, `archive_entries`, `archive_extract`, `disassemble_bytecode`, `import_symbols`)
- FLIRT PAT signature importer
- ARM / Thumb-2 lifter (minimum viable)
- C++ vtable resolution for indirect calls, with `ClassInfo` persisted in SQLite and auto-linked to declared classes
- MSVC pattern recognition analysis pass
- Struct overlay persistence
- Compilable C output from the decompiler, with FP arithmetic rendered using C operators and indirect calls rendered as function-pointer casts
- Recompile-diff harness to verify decompiler semantics
- Cache dependency graph for surgical decomp invalidation
- MCP tools for MLIL, SSA form, IL rewrite, variable uses, source diff, and JSONL merge
- Decompilation cache reused through the MCP `get_decompilation` path
- Data inspector, source compare, and tabular views in the GUI
- Binary Ninja `.bndb` symbol / function rename / comment importer
- Auto-detect PDB sidecar files for PE binaries (embedded path, sibling directory, basename fallback)
- Multi-binary `Workspace` scaffolding (library-only API) with cross-binary symbol and import resolution
- Criterion benchmark harness for analysis hot paths
- Linux and Windows release jobs plus `bench-compile` in CI

### Changed

- `parse_type_str` promoted into `re-core` so scripting and MCP share one parser
- `formats`, `import`, and `vtable` modules wired through the `re-core` public surface
- Class metadata now lives in `TypeManager` alongside other type definitions

### Fixed

- Temporary breakpoints cleared automatically once the debugger stops
- Disassembly view jumps to the current PC when the inferior reports a stop

## [0.3.0] - 2026-03-26

### Added

- Struct inference pass that promotes pointer-to-blob arguments into named structs
- Bundled Win32 and DirectX struct type definitions for better Windows analysis
- `BinaryFile` scripting API exposing raw bytes, sections, and memory ranges to Rhai
- x86 `thiscall` / `fastcall` calling-convention detection
- x87 FPU instruction support in the x86 disassembler and lifter
- macOS ARM64 release job in CI

### Fixed

- Save path consistency across project open/save; the write is now wrapped in a single SQLite transaction
- `cargo fmt` drift across the workspace
- Functions panel layout glitches
- CI tag trigger and release asset upload

### Changed

- Added initial integration tests for `re-gui` and `re-mcp`

## [0.2.0] - 2026-03-23

### Added

- RISC-V architecture support (disassembly + function discovery)
- Global-variable resolution pass that names data references
- Binary diff view and entropy visualization
- Screenshot in README and release badge
- `justfile` with common dev shortcuts

### Changed

- Binary loading moved into a shared pipeline so GUI and CLI share one analysis path
- UI responsiveness improvements (background work off the main thread)
- Analysis performance improvements on the function-discovery hot path
- Graph view refresh

### Fixed

- Disassembler handling of empty/zero-length instruction streams

## [0.1.0-alpha] - 2026-02-17

### Added

- Binary format support: ELF, PE, Mach-O, and raw binaries
- Multi-architecture disassembly: x86, x86_64, ARM, ARM64, MIPS, MIPS64 (via Capstone)
- Function discovery with prologue pattern matching and recursive descent
- Control flow graph construction with basic block identification
- Cross-reference indexing: call, jump, data read/write with bidirectional lookup
- String extraction: ASCII, UTF-16LE, UTF-16BE with configurable minimum length
- Constant detection: CRC32 tables, AES S-boxes, pointer tables
- Basic decompiler with pseudo-C output
- FLIRT-like byte pattern signature matching
- SQLite-backed project persistence (save/load analysis state)
- Desktop GUI (`re-gui`) with egui/eframe:
  - Disassembly, graph, hex, strings, decompiler, imports, exports, structures, call graph views
  - Command bar with fuzzy search (Ctrl+G)
  - Navigation band with visual memory map
  - Function renaming, comments, bookmarks
  - Hex patching
  - Undo/redo
  - Dark/light theme
- MCP server (`re-mcp`) for AI agent integration:
  - 20 tools for binary analysis, annotation, and project management
  - 7 resource endpoints for project state queries
  - AI approval queue for rename suggestions
- CLI tool (`re-cli`) for headless batch analysis
