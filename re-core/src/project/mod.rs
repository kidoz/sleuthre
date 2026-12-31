mod decompile;
mod expressions;
pub use expressions::{ExpressionChange, ExpressionEdit, ExpressionTarget};
mod pseudocode;
pub use pseudocode::PseudocodeEdit;
mod listing;
pub use listing::{CallPrototype, FunctionChange, ListingEdit, ListingKind};
mod merge;
mod replay;
mod review;
mod symbols;
pub use replay::{AnalysisRecipe, Replay, ReplayOutcome};
mod type_edits;
pub use merge::{MergeConflict, MergeResult, MergeReview, MergeSide, merge_jsonl_3way};
pub use type_edits::TypeEdit;

use crate::Result;
use crate::analysis::constants::ConstantScanner;
use crate::analysis::functions::FunctionManager;
use crate::analysis::strings::StringsManager;
use crate::analysis::struct_inference::{EvidenceStatus, StructCandidate};
use crate::analysis::triage::TriageReport;
use crate::analysis::xrefs::XrefManager;
use crate::arch::{Architecture, Endianness};
use crate::db::Database;
use crate::error::Error;
use crate::loader::{BinaryFormat, Export, Import, RawFileMapping, Symbol};
use crate::memory::MemoryMap;
use crate::typelib::TypeLibraryManager;
use crate::types::TypeManager;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

const DECOMPILER_CACHE_VERSION: &str = "55";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ActionKind {
    Bookmark {
        address: u64,
        note: Option<String>,
    },
    Tag {
        address: u64,
        tag: String,
        present: bool,
    },
    AcceptCandidate {
        #[serde(default)]
        grouped: bool,
        function: u64,
        base: String,
        type_name: String,
    },
    CandidateStatus {
        function: u64,
        base: String,
        status: EvidenceStatus,
    },
    Rename {
        address: u64,
        new_name: String,
        old_name: String,
    },
    Comment {
        address: u64,
        new_comment: String,
    },
    SetLocalType {
        function: u64,
        variable: String,
        type_name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAction {
    pub id: uuid::Uuid,
    pub kind: ActionKind,
    pub rationale: String,
    pub confidence: Option<f32>,
    #[serde(default)]
    pub origin: ProposalOrigin,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalOrigin {
    #[default]
    Unknown,
    Analysis,
    Mcp,
    Peer(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewDecision {
    Accepted,
    Rejected,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReviewedAction {
    pub proposal: PendingAction,
    pub decision: ReviewDecision,
    /// The local value immediately before the analyst decided.
    pub before: Option<String>,
    /// Value actually applied on acceptance (also absent for a comment removal).
    pub applied_value: Option<String>,
}

/// A reversible command for the undo/redo system.
#[derive(Debug, Clone)]
pub enum UndoCommand {
    Pseudocode(Box<PseudocodeEdit>),
    Listing(Box<ListingEdit>),
    TypeEdit(Box<TypeEdit>),
    SetBookmark {
        address: u64,
        before: Option<String>,
        after: Option<String>,
    },
    Rename {
        address: u64,
        old_name: String,
        new_name: String,
    },
    Comment {
        address: u64,
        old_comment: Option<String>,
        new_comment: Option<String>,
    },
    SetLocalType {
        function: u64,
        variable: String,
        old: Option<crate::types::VariableInfo>,
        new: crate::types::VariableInfo,
    },
    AddBookmark {
        address: u64,
        note: String,
    },
    RemoveBookmark {
        address: u64,
        note: String,
    },
    PatchMemory {
        address: u64,
        old_bytes: Vec<u8>,
        new_bytes: Vec<u8>,
    },
    RenameTag {
        address: u64,
        before: String,
        after: String,
    },
    AddTag {
        address: u64,
        tag: String,
    },
    RemoveTag {
        address: u64,
        tag: String,
    },
    /// Accept a struct-inference candidate: mark it accepted and materialize
    /// the struct type built from its evidence (unless a type with that name
    /// already existed — then `materialized` is empty and undo keeps it).
    /// When the candidate's base register is an ABI argument register with a
    /// known signature parameter, that parameter is retyped to point at the
    /// struct; `param_retype` holds the parameter index and its old type.
    AcceptStructCandidate {
        function: u64,
        base: String,
        type_name: String,
        old_status: EvidenceStatus,
        previous_type: Option<String>,
        grouped: bool,
        materialized: Vec<crate::types::CompoundType>,
        param_retype: Option<(usize, crate::types::TypeRef)>,
    },
    /// Change a struct-inference candidate's review status (reject / reset).
    SetCandidateStatus {
        function: u64,
        base: String,
        old_status: EvidenceStatus,
        new_status: EvidenceStatus,
    },
}

/// Raw loader settings attached to the saved segment data. Older projects
/// have no record of their source offsets or original entry point.
#[derive(Debug, Serialize, Deserialize)]
pub struct RawImageMapping {
    pub source: RawFileMapping,
    pub entry_point: u64,
    pub endianness: Endianness,
}

impl RawImageMapping {
    fn validate(&self, project: &Project) -> Result<()> {
        let segments = &project.memory_map.segments;
        if project.binary_format != BinaryFormat::Raw
            || self.endianness != project.endianness
            || segments.is_empty()
            || self.source.file_offsets.len() != segments.len()
        {
            return Err(Error::Database(
                "Raw mapping does not match the project's segments".into(),
            ));
        }
        for segment in segments {
            let offset = self
                .source
                .file_offsets
                .get(&segment.start)
                .ok_or_else(|| {
                    Error::Database(format!(
                        "Missing raw file offset for segment '{}' at {:#x}",
                        segment.name, segment.start
                    ))
                })?;
            if segment.size == 0
                || offset
                    .checked_add(segment.size)
                    .is_none_or(|end| end > self.source.file_size)
            {
                return Err(Error::Database(format!(
                    "Invalid raw file range for segment '{}' at offset {offset:#x} with length {:#x} in a {:#x}-byte file",
                    segment.name, segment.size, self.source.file_size
                )));
            }
        }
        Ok(())
    }
}

pub struct Project {
    pub name: String,
    pub path: PathBuf,
    /// Only populated from a file selected in this session. Never serialized.
    pub(crate) analysis_source: Option<PathBuf>,
    pub memory_map: MemoryMap,
    pub functions: FunctionManager,
    pub xrefs: XrefManager,
    pub strings: StringsManager,
    pub constants: ConstantScanner,
    pub comments: HashMap<u64, String>,
    pending_actions: Vec<PendingAction>,
    pub review_history: Vec<ReviewedAction>,
    db: Option<Database>,
    saved_revision: Option<String>,
    edit_generation: u64,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub symbols: Vec<Symbol>,
    pub libraries: Vec<String>,
    pub types: TypeManager,
    pub bookmarks: BTreeMap<u64, String>,
    pub tags: BTreeMap<u64, Vec<String>>,
    decompilation_cache: HashMap<u64, crate::il::hlil::DecompiledCode>,
    /// Dependency graph for surgical decompile-cache invalidation.
    cache_deps: CacheDependencyGraph,
    pub nav_history: Vec<u64>,
    pub nav_position: usize,
    undo_stack: Vec<UndoCommand>,
    redo_stack: Vec<UndoCommand>,
    pub type_libs: TypeLibraryManager,
    pub arch: Architecture,
    pub endianness: Endianness,
    pub binary_format: BinaryFormat,
    pub raw_mapping: Option<RawImageMapping>,
    /// Immutable evidence captured from the original file, including unmapped bytes.
    pub triage_report: Option<Arc<TriageReport>>,
    decisions: BTreeMap<u64, pseudocode::Decisions>,
    listing: listing::Listing,
    pub analysis_recipe: Option<AnalysisRecipe>,
    /// PE load/image base (0 for non-PE); used to relate PDB/external symbol
    /// offsets to the loaded segment addresses.
    pub image_base: u64,
    /// Preferred address when reopening the project in the UI.
    pub view_address: Option<u64>,
    pub struct_overlays: Vec<StructOverlay>,
    debug_profiles: Vec<DebugProfile>,
    /// Struct-pointer inference evidence, reviewable in the UI. Statuses
    /// survive re-analysis (merged by function + base register) and saves.
    pub struct_candidates: Vec<StructCandidate>,
    /// Snapshot of the last type propagation pass. Never used as input.
    pub signature_evidence:
        BTreeMap<u64, Vec<crate::analysis::type_propagation::SignatureEvidence>>,
    /// Global-variable addresses synthesized from [`Self::struct_overlays`],
    /// tracked so a removed overlay can retract exactly what it added.
    /// The flag records whether the accompanying annotation is also ours.
    overlay_derived_globals: BTreeMap<u64, bool>,
}

/// Tracks which functions a cached decompilation depends on so a single edit
/// invalidates exactly the affected entries.
///
/// Two relationships are tracked:
///   * `func_to_called` — function F called callee G; renaming G invalidates F.
///   * `func_to_types` — function F referenced type T; editing T invalidates F.
///
/// The reverse direction (`called_to_funcs`, `type_to_funcs`) is maintained in
/// parallel so invalidation lookups are O(1).
#[derive(Debug, Clone, Default)]
pub struct CacheDependencyGraph {
    func_to_called: HashMap<u64, std::collections::HashSet<u64>>,
    called_to_funcs: HashMap<u64, std::collections::HashSet<u64>>,
    func_to_types: HashMap<u64, std::collections::HashSet<String>>,
    type_to_funcs: HashMap<String, std::collections::HashSet<u64>>,
}

impl CacheDependencyGraph {
    /// Replace the dependency set for a function in one shot, keeping the
    /// reverse indexes consistent.
    pub fn set_dependencies(
        &mut self,
        func: u64,
        callees: std::collections::HashSet<u64>,
        types: std::collections::HashSet<String>,
    ) {
        // Remove old reverse edges first.
        if let Some(old_callees) = self.func_to_called.remove(&func) {
            for c in old_callees {
                if let Some(set) = self.called_to_funcs.get_mut(&c) {
                    set.remove(&func);
                }
            }
        }
        if let Some(old_types) = self.func_to_types.remove(&func) {
            for t in old_types {
                if let Some(set) = self.type_to_funcs.get_mut(&t) {
                    set.remove(&func);
                }
            }
        }
        // Insert new edges.
        for c in &callees {
            self.called_to_funcs.entry(*c).or_default().insert(func);
        }
        for t in &types {
            self.type_to_funcs
                .entry(t.clone())
                .or_default()
                .insert(func);
        }
        self.func_to_called.insert(func, callees);
        self.func_to_types.insert(func, types);
    }

    /// Drop everything tracked for this function (e.g. when its cache entry is
    /// evicted independently of an edit).
    pub fn forget(&mut self, func: u64) {
        if let Some(callees) = self.func_to_called.remove(&func) {
            for c in callees {
                if let Some(set) = self.called_to_funcs.get_mut(&c) {
                    set.remove(&func);
                }
            }
        }
        if let Some(types) = self.func_to_types.remove(&func) {
            for t in types {
                if let Some(set) = self.type_to_funcs.get_mut(&t) {
                    set.remove(&func);
                }
            }
        }
    }

    /// Functions that should be re-decompiled when `callee` is renamed or has
    /// its signature changed. Includes `callee` itself.
    pub fn dependents_of_function(&self, callee: u64) -> std::collections::HashSet<u64> {
        let mut out = self
            .called_to_funcs
            .get(&callee)
            .cloned()
            .unwrap_or_default();
        out.insert(callee);
        out
    }

    /// Functions that should be re-decompiled when type `name` is renamed,
    /// has fields edited, or is deleted.
    pub fn dependents_of_type(&self, name: &str) -> std::collections::HashSet<u64> {
        self.type_to_funcs.get(name).cloned().unwrap_or_default()
    }
}

/// A named struct/type applied to a memory address, optionally as an array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructOverlay {
    pub address: u64,
    pub type_name: String,
    pub count: usize,
    pub label: String,
}

/// How a [`DebugProfile`] reaches its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DebugTransport {
    /// Connect to an already-running GDB Remote stub at `address`.
    GdbRemote,
    /// Spawn a local `gdbserver` child for `exe_path` (+ `args`) and connect to
    /// it. Linux-only; the GUI degrades gracefully elsewhere.
    LocalLaunch,
}

/// A saved debugger launch/attach configuration. Persisted per-project so an
/// analyst can re-run the same target without retyping the transport details.
///
/// Note on safety: an attach PID is **never** stored here (PIDs are reused
/// across runs, so persisting one is meaningless and misleading) — attach is a
/// transient action in the UI. Command-line `args` may contain secrets, so
/// they are only written to disk when `save_args` is set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebugProfile {
    pub name: String,
    pub transport: DebugTransport,
    /// `host:port` for [`DebugTransport::GdbRemote`].
    pub address: String,
    /// Executable path for [`DebugTransport::LocalLaunch`].
    pub exe_path: String,
    /// Launch arguments for [`DebugTransport::LocalLaunch`].
    pub args: Vec<String>,
    /// Optional architecture-name override; `None` uses the project's arch.
    pub arch_override: Option<String>,
    /// When `false`, `args` are not written to disk (treat as sensitive).
    pub save_args: bool,
}

impl Project {
    /// Use the image byte order for both container and raw inputs.
    pub fn disassembler(&self) -> Result<crate::disasm::Disassembler> {
        crate::disasm::Disassembler::with_endianness(self.arch, self.endianness)
    }

    pub fn new(name: String, path: PathBuf) -> Self {
        Self::with_arch(name, path, Architecture::default())
    }

    /// Initialize the decoder and type layout for the same target.
    pub fn with_arch(name: String, path: PathBuf, arch: Architecture) -> Self {
        Self {
            name,
            path,
            analysis_source: None,
            memory_map: MemoryMap::default(),
            functions: FunctionManager::default(),
            xrefs: XrefManager::new(),
            strings: StringsManager::default(),
            constants: ConstantScanner::default(),
            comments: HashMap::new(),
            pending_actions: Vec::new(),
            review_history: Vec::new(),
            db: None,
            saved_revision: None,
            edit_generation: 0,
            imports: Vec::new(),
            exports: Vec::new(),
            symbols: Vec::new(),
            libraries: Vec::new(),
            types: TypeManager {
                arch,
                ..Default::default()
            },
            bookmarks: BTreeMap::new(),
            tags: BTreeMap::new(),
            decompilation_cache: HashMap::new(),
            cache_deps: CacheDependencyGraph::default(),
            nav_history: Vec::new(),
            nav_position: 0,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            type_libs: TypeLibraryManager::default(),
            arch,
            endianness: Endianness::Little,
            binary_format: BinaryFormat::Raw,
            raw_mapping: None,
            triage_report: None,
            decisions: Default::default(),
            listing: Default::default(),
            analysis_recipe: None,
            image_base: 0,
            view_address: None,
            struct_overlays: Vec::new(),
            debug_profiles: Vec::new(),
            struct_candidates: Vec::new(),
            signature_evidence: BTreeMap::new(),
            overlay_derived_globals: BTreeMap::new(),
        }
    }

    /// Apply trusted analysis metadata and invalidate decompilations that may
    /// contain old names or types.
    pub fn apply_debug_info(&mut self, di: &crate::debuginfo::DebugInfo) {
        self.clear_decompilations();
        for ty in &di.types {
            self.types.add_type(ty.clone());
        }
        for (&addr, sig) in &di.function_signatures {
            self.types.function_signatures.insert(addr, sig.clone());
            if let Some(func) = self.functions.functions.get_mut(&addr)
                && func.name.starts_with("sub_")
            {
                func.name.clone_from(&sig.name);
            }
        }
        for (&addr, var) in &di.global_variables {
            self.types.global_variables.insert(addr, var.clone());
        }
        for (&addr, vars) in &di.local_variables {
            self.types.local_variables.insert(addr, vars.clone());
        }
        for (&addr, line_info) in &di.source_lines {
            self.types.source_lines.insert(addr, line_info.clone());
        }
        for (name, class_info) in &di.classes {
            self.types.classes.insert(name.clone(), class_info.clone());
        }
    }

    /// During re-analysis fill missing information without replacing analyst
    /// definitions, local corrections or previously accepted type decisions.
    pub(crate) fn merge_debug_info(&mut self, mut info: crate::debuginfo::DebugInfo) {
        info.types
            .retain(|ty| self.types.get_type(ty.name()).is_none());
        info.function_signatures.retain(|addr, _| {
            self.types
                .function_signatures
                .get(addr)
                .is_none_or(|sig| sig.source.is_inferred())
        });
        info.global_variables
            .retain(|addr, _| !self.types.global_variables.contains_key(addr));
        info.local_variables
            .retain(|addr, _| !self.types.local_variables.contains_key(addr));
        info.classes
            .retain(|name, _| !self.types.classes.contains_key(name));
        self.apply_debug_info(&info);
    }

    /// In-memory change counter for editors. Navigation and cache fills are not edits.
    pub fn edit_generation(&self) -> u64 {
        self.edit_generation
    }

    /// Record a persistent edit made outside the undo command path.
    pub fn mark_edited(&mut self) {
        self.edit_generation = self.edit_generation.wrapping_add(1);
    }

    /// Execute a command and push it onto the undo stack, clearing redo.
    /// Returns a description for the output log.
    pub fn execute(&mut self, cmd: UndoCommand) -> String {
        self.try_execute(cmd)
            .unwrap_or_else(|error| format!("Edit failed: {error}"))
    }

    fn try_execute(&mut self, cmd: UndoCommand) -> Result<String> {
        let desc = self.apply_command(&cmd, false)?;
        self.undo_stack.push(cmd);
        self.redo_stack.clear();
        Ok(desc)
    }

    /// Undo the most recent command. Returns a description for the output log.
    pub fn undo(&mut self) -> Option<String> {
        let cmd = self.undo_stack.pop()?;
        let Ok(desc) = self.apply_command(&cmd, true) else {
            self.undo_stack.push(cmd);
            return None;
        };
        self.redo_stack.push(cmd);
        Some(desc)
    }

    /// Redo the most recently undone command.
    pub fn redo(&mut self) -> Option<String> {
        let cmd = self.redo_stack.pop()?;
        let Ok(desc) = self.apply_command(&cmd, false) else {
            self.redo_stack.push(cmd);
            return None;
        };
        self.undo_stack.push(cmd);
        Some(desc)
    }

    /// Applied commands in chronological order, also used to publish new edits.
    pub fn applied_edits(&self) -> &[UndoCommand] {
        &self.undo_stack
    }

    /// Undone commands in stack order. The next redo is last.
    pub fn undone_edits(&self) -> &[UndoCommand] {
        &self.redo_stack
    }

    /// Look up an edit in chronological order, including the redo branch.
    pub fn history_entry(&self, index: usize) -> Option<&UndoCommand> {
        self.undo_stack.get(index).or_else(|| {
            let offset = index.checked_sub(self.undo_stack.len())?;
            self.redo_stack.iter().rev().nth(offset)
        })
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// Apply a command forward (undo=false) or in reverse (undo=true).
    fn apply_command(&mut self, cmd: &UndoCommand, undo: bool) -> Result<String> {
        let description = match cmd {
            UndoCommand::Pseudocode(edit) => self.apply_decision(edit, undo),
            UndoCommand::Listing(edit) => self.apply_listing(edit, undo),
            UndoCommand::TypeEdit(edit) => self.apply_type_edit(edit, undo),
            UndoCommand::Rename {
                address,
                old_name,
                new_name,
            } => {
                let name = if undo { old_name } else { new_name };
                if let Some(f) = self.functions.functions.get_mut(address) {
                    f.name = name.clone();
                }
                // Invalidate exactly the function and any cached entry that
                // recorded a dependency on it; the dep-graph is more precise
                // than the xref-walk fallback because it understands inlined
                // names that don't carry call xrefs (e.g. function-pointer
                // tables).
                let mut to_invalidate = self.cache_deps.dependents_of_function(*address);
                if let Some(xrefs) = self.xrefs.to_address_xrefs.get(address) {
                    for xref in xrefs {
                        if xref.xref_type == crate::analysis::xrefs::XrefType::Call
                            && let Some((&caller_addr, _)) = self
                                .functions
                                .functions
                                .range(..=xref.from_address)
                                .next_back()
                        {
                            to_invalidate.insert(caller_addr);
                        }
                    }
                }
                for addr in to_invalidate {
                    self.invalidate_decompilation(addr);
                }

                if undo {
                    format!("Undo rename at {:08X}", address)
                } else {
                    format!("Renamed {:08X} → {}", address, new_name)
                }
            }
            UndoCommand::Comment {
                address,
                old_comment,
                new_comment,
            } => {
                let comment = if undo { old_comment } else { new_comment };
                match comment {
                    Some(c) => {
                        self.comments.insert(*address, c.clone());
                    }
                    None => {
                        self.comments.remove(address);
                    }
                }
                self.invalidate_decompilation(*address);
                if undo {
                    format!("Undo comment at {:08X}", address)
                } else {
                    format!("Comment at {:08X}", address)
                }
            }
            UndoCommand::SetLocalType {
                function,
                variable,
                old,
                new,
            } => {
                let locals = self.types.local_variables.entry(*function).or_default();
                let replacement = if undo { old.as_ref() } else { Some(new) };
                let index = locals.iter().position(|v| v.name == *variable);
                match (index, replacement) {
                    (Some(i), Some(v)) => locals[i] = v.clone(),
                    (None, Some(v)) => locals.push(v.clone()),
                    (Some(i), None) => {
                        locals.remove(i);
                    }
                    (None, None) => {}
                }
                self.invalidate_decompilation(*function);
                format!("Updated type of {variable} at {function:#x}")
            }
            UndoCommand::SetBookmark {
                address,
                before,
                after,
            } => {
                if let Some(value) = if undo { before } else { after } {
                    self.bookmarks.insert(*address, value.clone());
                } else {
                    self.bookmarks.remove(address);
                }
                format!("Updated bookmark at {address:#x}")
            }
            UndoCommand::AddBookmark { address, note } => {
                if undo {
                    self.bookmarks.remove(address);
                    format!("Undo bookmark at {:08X}", address)
                } else {
                    self.bookmarks.insert(*address, note.clone());
                    format!("Bookmarked {:08X}", address)
                }
            }
            UndoCommand::RemoveBookmark { address, note } => {
                if undo {
                    self.bookmarks.insert(*address, note.clone());
                    format!("Undo remove bookmark at {:08X}", address)
                } else {
                    self.bookmarks.remove(address);
                    format!("Removed bookmark at {:08X}", address)
                }
            }
            UndoCommand::PatchMemory {
                address,
                old_bytes,
                new_bytes,
            } => {
                let bytes = if undo { old_bytes } else { new_bytes };
                let expected = if undo { new_bytes } else { old_bytes };
                if bytes.is_empty()
                    || bytes.len() != expected.len()
                    || self.memory_map.get_data(*address, bytes.len()) != Some(expected.as_slice())
                {
                    return Err(Error::Analysis(
                        "Patch does not match the current bytes".into(),
                    ));
                }
                self.apply_patch(*address, bytes)?;
                if undo {
                    format!("Undo patch at {:08X} ({} bytes)", address, old_bytes.len())
                } else {
                    format!("Patched {:08X} ({} bytes)", address, new_bytes.len())
                }
            }
            UndoCommand::RenameTag {
                address,
                before,
                after,
            } => {
                let (from, to) = if undo {
                    (after, before)
                } else {
                    (before, after)
                };
                if let Some(tags) = self.tags.get_mut(address)
                    && !tags.contains(to)
                    && let Some(tag) = tags.iter_mut().find(|t| *t == from)
                {
                    tag.clone_from(to);
                    format!("Renamed tag '{from}' to '{to}' at {address:08X}")
                } else {
                    format!("Tag '{from}' unchanged at {address:08X}")
                }
            }
            UndoCommand::AddTag { address, tag } => {
                if undo {
                    if let Some(tags) = self.tags.get_mut(address) {
                        tags.retain(|t| t != tag);
                        if tags.is_empty() {
                            self.tags.remove(address);
                        }
                    }
                    format!("Undo tag '{}' at {:08X}", tag, address)
                } else {
                    self.tags.entry(*address).or_default().push(tag.clone());
                    format!("Tagged {:08X} '{}'", address, tag)
                }
            }
            UndoCommand::RemoveTag { address, tag } => {
                if undo {
                    self.tags.entry(*address).or_default().push(tag.clone());
                    format!("Undo remove tag '{}' at {:08X}", tag, address)
                } else {
                    if let Some(tags) = self.tags.get_mut(address) {
                        tags.retain(|t| t != tag);
                        if tags.is_empty() {
                            self.tags.remove(address);
                        }
                    }
                    format!("Removed tag '{}' at {:08X}", tag, address)
                }
            }
            UndoCommand::AcceptStructCandidate {
                function,
                base,
                type_name,
                old_status,
                previous_type,
                grouped: _,
                materialized,
                param_retype,
            } => {
                if let Some(c) = self
                    .struct_candidates
                    .iter_mut()
                    .find(|c| c.function == *function && c.base == *base)
                {
                    if undo {
                        c.status = *old_status;
                        c.accepted_type.clone_from(previous_type);
                    } else {
                        c.status = EvidenceStatus::Accepted;
                        c.accepted_type = Some(type_name.clone());
                    }
                }
                let mut to_invalidate = self.cache_deps.dependents_of_type(type_name);
                for ty in materialized {
                    to_invalidate.extend(self.cache_deps.dependents_of_type(ty.name()));
                    if undo {
                        self.types.types.remove(ty.name());
                    } else {
                        self.types.add_type(ty.clone());
                    }
                }
                if let Some((idx, old_type)) = param_retype
                    && let Some(sig) = self.types.function_signatures.get_mut(function)
                    && let Some(param) = sig.parameters.get_mut(*idx)
                {
                    param.type_ref = if undo {
                        old_type.clone()
                    } else {
                        crate::types::TypeRef::Pointer(Box::new(crate::types::TypeRef::Named(
                            type_name.clone(),
                        )))
                    };
                }
                to_invalidate.insert(*function);
                for addr in to_invalidate {
                    self.invalidate_decompilation(addr);
                }
                if undo {
                    format!(
                        "Undo accept struct candidate '{}' at {:08X}",
                        base, function
                    )
                } else {
                    format!(
                        "Accepted struct candidate '{}' at {:08X} as {}",
                        base, function, type_name
                    )
                }
            }
            UndoCommand::SetCandidateStatus {
                function,
                base,
                old_status,
                new_status,
            } => {
                let status = if undo { old_status } else { new_status };
                if let Some(c) = self
                    .struct_candidates
                    .iter_mut()
                    .find(|c| c.function == *function && c.base == *base)
                {
                    c.status = *status;
                }
                self.invalidate_decompilation(*function);
                let verb = match status {
                    EvidenceStatus::Proposed => "Reset",
                    EvidenceStatus::Accepted => "Accepted",
                    EvidenceStatus::Rejected => "Rejected",
                };
                format!("{} struct candidate '{}' at {:08X}", verb, base, function)
            }
        };
        self.mark_edited();
        Ok(description)
    }

    /// Project each struct overlay into a typed, named global variable and a
    /// type annotation, so an overlay actually reaches the decompiler: a bare
    /// constant at the overlay address renders as its label instead of a raw
    /// number, carrying the overlay's type.
    ///
    /// Overlays only ever *add* globals — an address already carrying a global
    /// from debug info keeps it, since debug info is the stronger source.
    /// Stale entries from removed overlays are dropped by tracking which
    /// addresses this projection owns.
    ///
    /// Invalidates cached pseudocode, since existing output may render the
    /// affected addresses as bare constants.
    pub fn sync_overlay_globals(&mut self) {
        self.derive_overlay_globals(false);
        self.clear_decompilations();
    }

    /// The projection itself, without cache invalidation — used on load, where
    /// the restored cache was already produced with these overlays applied.
    fn derive_overlay_globals(&mut self, legacy_annotations: bool) {
        use crate::types::{TypeAnnotation, TypeRef, VariableInfo, VariableLocation};

        // Drop globals/annotations previously derived from overlays.
        let owned = std::mem::take(&mut self.overlay_derived_globals);
        for (addr, owns_annotation) in owned {
            if let Some(global) = self.types.global_variables.remove(&addr)
                && owns_annotation
                && self
                    .types
                    .annotations
                    .get(&addr)
                    .is_some_and(|ann| ann.name == global.name && ann.type_ref == global.type_ref)
            {
                self.types.annotations.remove(&addr);
            }
        }

        for overlay in &self.struct_overlays {
            if self.types.global_variables.contains_key(&overlay.address) {
                continue; // a stronger source already named this address
            }
            let base = TypeRef::Named(overlay.type_name.clone());
            let type_ref = if overlay.count > 1 {
                TypeRef::Array {
                    element: Box::new(base),
                    count: overlay.count,
                }
            } else {
                base
            };
            self.types.global_variables.insert(
                overlay.address,
                VariableInfo {
                    name: overlay.label.clone(),
                    type_ref: type_ref.clone(),
                    location: VariableLocation::Address(overlay.address),
                },
            );
            // Only legacy snapshots require inferring ownership by value.
            let owned = match self.types.annotations.entry(overlay.address) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(TypeAnnotation {
                        address: overlay.address,
                        type_ref,
                        name: overlay.label.clone(),
                    });
                    true
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    legacy_annotations
                        && slot.get().name == overlay.label
                        && slot.get().type_ref == type_ref
                }
            };
            self.overlay_derived_globals.insert(overlay.address, owned);
        }
    }

    /// Build the command that accepts a struct-inference candidate, capturing
    /// everything undo needs (whether the type is newly materialized, and the
    /// old parameter type when the base register maps to a signature
    /// parameter). Returns `None` for an unknown or already-accepted
    /// candidate. Shared by the UI and by collab event replication so both
    /// sides compute the same state from their own project.
    pub fn build_accept_struct_candidate(
        &self,
        function: u64,
        base: &str,
        type_name: &str,
    ) -> Option<UndoCommand> {
        self.build_layout_acceptance(function, base, type_name, false)
    }

    pub(super) fn build_layout_acceptance(
        &self,
        function: u64,
        base: &str,
        type_name: &str,
        grouped: bool,
    ) -> Option<UndoCommand> {
        let cand = self
            .struct_candidates
            .iter()
            .find(|c| c.function == function && c.base == base)?;
        if cand.status == EvidenceStatus::Accepted
            || pseudocode::validate_name(type_name).is_err()
            || self
                .types
                .get_type(type_name)
                .is_some_and(|ty| !matches!(ty, crate::types::CompoundType::Struct { .. }))
        {
            return None;
        }
        let materialized = if grouped {
            let definitions = cand.grouped_layout(type_name)?;
            if definitions.iter().any(|ty| {
                self.types.get_type(ty.name()).is_some()
                    || pseudocode::validate_name(ty.name()).is_err()
            }) {
                return None;
            }
            definitions
        } else {
            cand.layout_size()?;
            if self.types.get_type(type_name).is_none() {
                vec![cand.materialize_type(type_name)]
            } else {
                vec![]
            }
        };
        let param_retype = self.candidate_param_index(function, base).and_then(|idx| {
            self.types
                .function_signatures
                .get(&function)
                .and_then(|sig| sig.parameters.get(idx))
                .map(|p| (idx, p.type_ref.clone()))
        });
        Some(UndoCommand::AcceptStructCandidate {
            function,
            base: base.to_string(),
            type_name: type_name.to_string(),
            old_status: cand.status,
            previous_type: cand.accepted_type.clone(),
            grouped,
            materialized,
            param_retype,
        })
    }

    /// Accept a struct-inference candidate (undoable). Returns the log
    /// description, or `None` if the candidate is unknown or already accepted.
    pub fn accept_struct_candidate(
        &mut self,
        function: u64,
        base: &str,
        type_name: &str,
    ) -> Option<String> {
        let cmd = self.build_accept_struct_candidate(function, base, type_name)?;
        Some(self.execute(cmd))
    }

    /// Approve the grouped alternative as one reversible edit. All generated
    /// definitions must have unused names. Never replace an unrelated type.
    pub fn accept_grouped_layout(
        &mut self,
        function: u64,
        base: &str,
        type_name: &str,
    ) -> Option<String> {
        let cmd = self.build_layout_acceptance(function, base, type_name, true)?;
        Some(self.execute(cmd))
    }

    /// Build the command that sets a candidate's review status. `None` when
    /// the candidate is unknown or already has that status.
    pub fn build_set_candidate_status(
        &self,
        function: u64,
        base: &str,
        new_status: EvidenceStatus,
    ) -> Option<UndoCommand> {
        let cand = self
            .struct_candidates
            .iter()
            .find(|c| c.function == function && c.base == base)?;
        if cand.status == new_status {
            return None;
        }
        Some(UndoCommand::SetCandidateStatus {
            function,
            base: base.to_string(),
            old_status: cand.status,
            new_status,
        })
    }

    /// Set a candidate's review status (undoable). Returns the log
    /// description, or `None` if nothing changed.
    pub fn set_struct_candidate_status(
        &mut self,
        function: u64,
        base: &str,
        new_status: EvidenceStatus,
    ) -> Option<String> {
        let cmd = self.build_set_candidate_status(function, base, new_status)?;
        Some(self.execute(cmd))
    }

    /// Map a candidate's base register to the function's ABI argument-register
    /// position, if it has one under the detected calling convention.
    pub(crate) fn candidate_param_index(&self, function: u64, base: &str) -> Option<usize> {
        let cc = self
            .functions
            .functions
            .get(&function)
            .map(|f| f.calling_convention)
            .unwrap_or_default();
        let abi = crate::analysis::abi::abi_registers(self.arch, cc, self.binary_format)?;
        let canon = crate::il::mlil::canonical_register(base);
        abi.arg_regs
            .iter()
            .position(|r| crate::il::mlil::canonical_register(r) == canon)
    }

    /// Get all unique tags used across the project.
    pub fn all_tags(&self) -> Vec<String> {
        let mut set = std::collections::BTreeSet::new();
        for tags in self.tags.values() {
            for t in tags {
                set.insert(t.clone());
            }
        }
        set.into_iter().collect()
    }

    pub fn navigate_to(&mut self, address: u64) {
        // Trim forward history when navigating to a new address
        if self.nav_position < self.nav_history.len() {
            self.nav_history.truncate(self.nav_position);
        }
        self.nav_history.push(address);
        self.nav_position = self.nav_history.len();
    }

    /// Revisit an existing entry by its zero-based index, preserving forward history.
    pub fn navigate_to_visit(&mut self, index: usize) -> Option<u64> {
        let address = *self.nav_history.get(index)?;
        self.nav_position = index + 1;
        Some(address)
    }

    pub fn navigate_back(&mut self) -> Option<u64> {
        self.navigate_to_visit(self.nav_position.checked_sub(2)?)
    }

    pub fn navigate_forward(&mut self) -> Option<u64> {
        self.navigate_to_visit(self.nav_position)
    }

    /// Autosave only to the database owned by this session. For a newly
    /// analyzed binary reserve a distinct recovery file before the first save.
    pub fn autosave(&mut self) -> Result<PathBuf> {
        if let Some(db) = &self.db {
            let path = db.path().to_owned();
            self.save(&path)?;
            return Ok(path);
        }
        let path = self
            .path
            .with_extension(format!("recovery-{}.slre", uuid::Uuid::new_v4()));
        self.save_new(&path)?;
        Ok(path)
    }

    /// Create a new project snapshot without replacing an existing file.
    pub fn save_new(&mut self, path: &std::path::Path) -> Result<()> {
        self.save_snapshot(path, true)
    }

    pub fn analysis_source(&self) -> Option<&std::path::Path> {
        self.analysis_source.as_deref()
    }

    pub fn database_path(&self) -> Option<&std::path::Path> {
        self.db.as_ref().map(Database::path)
    }

    pub fn debug_profiles(&self) -> &[DebugProfile] {
        &self.debug_profiles
    }

    pub fn save_debug_profile(&mut self, profile: DebugProfile) -> Result<()> {
        if let Some(db) = &self.db {
            self.saved_revision =
                Some(db.write_revision(self.saved_revision.as_deref(), || {
                    db.save_debug_profile(&profile)
                })?);
        } else {
            self.mark_edited();
        }
        self.debug_profiles.retain(|p| p.name != profile.name);
        self.debug_profiles.push(profile);
        Ok(())
    }

    pub fn delete_debug_profile(&mut self, name: &str) -> Result<bool> {
        if !self.debug_profiles.iter().any(|p| p.name == name) {
            return Ok(false);
        }
        if let Some(db) = &self.db {
            self.saved_revision =
                Some(db.write_revision(self.saved_revision.as_deref(), || {
                    db.delete_debug_profile(name)
                })?);
        } else {
            self.mark_edited();
        }
        self.debug_profiles.retain(|p| p.name != name);
        Ok(true)
    }

    fn validate_triage_report(&self) -> Result<()> {
        let Some(report) = &self.triage_report else {
            return Ok(());
        };
        if report.schema_version != TriageReport::SCHEMA_VERSION {
            return Err(Error::Database(format!(
                "Unsupported triage report version {}",
                report.schema_version
            )));
        }
        if report.format != self.binary_format
            || report.architecture != self.arch.display_name()
            || report.sha256.len() != 64
            || !report.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || !(0.0..=8.0).contains(&report.entropy)
        {
            return Err(Error::Database("Invalid triage report header".into()));
        }
        Ok(())
    }

    /// Only overwrite the destination whose revision we own.
    pub fn save(&mut self, db_path: &std::path::Path) -> Result<()> {
        if self.database_path() == Some(db_path) {
            self.save_snapshot(db_path, false)
        } else {
            self.save_new(db_path)
        }
    }

    fn save_snapshot(&mut self, db_path: &std::path::Path, create: bool) -> Result<()> {
        if let Some(mapping) = &self.raw_mapping {
            mapping.validate(self)?;
        }
        self.validate_triage_report()?;
        let new_db = if create {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(db_path)?;
            Some(Database::open(db_path)?)
        } else {
            None
        };
        let db = new_db
            .as_ref()
            .or(self.db.as_ref())
            .ok_or_else(|| Error::Database("No open project database".into()))?;
        let expected = if create {
            None
        } else {
            self.saved_revision.as_deref()
        };
        let revision = db.write_revision(expected, || {
            db.clear_all()?;
            db.set_metadata(
                "pending_actions",
                &serde_json::to_string(&self.pending_actions)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "review_history",
                &serde_json::to_string(&self.review_history)
                    .map_err(|e| Error::Database(format!("Cannot save review history: {e}")))?,
            )?;
            db.set_metadata("decompiler_version", DECOMPILER_CACHE_VERSION)?;
            if let Some(address) = self.view_address {
                db.set_metadata("view_address", &address.to_string())?;
            }

            for seg in &self.memory_map.segments {
                db.save_segment(seg)?;
            }
            for func in self.functions.functions.values() {
                db.save_function(func)?;
            }
            for (&addr, text) in &self.comments {
                db.set_comment(addr, text)?;
            }

            // Persist xrefs
            for xrefs in self.xrefs.to_address_xrefs.values() {
                for xref in xrefs {
                    db.save_xref(xref)?;
                }
            }

            // Persist strings
            for s in &self.strings.strings {
                db.save_string(s)?;
            }

            // Persist constants
            for c in &self.constants.constants {
                db.save_constant(c)?;
            }

            // Persist imports/exports/symbols
            for import in &self.imports {
                db.save_import(import)?;
            }
            for export in &self.exports {
                db.save_export(export)?;
            }
            for sym in &self.symbols {
                db.save_symbol(sym)?;
            }

            // Persist types
            for ty in self.types.types.values() {
                db.save_type(ty)?;
            }
            // Older snapshots stored overlay-generated annotations alongside
            // user annotations. New snapshots can reconstruct the former exactly.
            db.set_metadata("annotation_storage", "explicit")?;
            for ann in self.types.annotations.values() {
                if self.overlay_derived_globals.get(&ann.address) == Some(&true)
                    && self
                        .types
                        .global_variables
                        .get(&ann.address)
                        .is_some_and(|global| {
                            global.name == ann.name && global.type_ref == ann.type_ref
                        })
                {
                    continue;
                }
                db.save_type_annotation(ann)?;
            }

            // Persist bookmarks
            for (&addr, note) in &self.bookmarks {
                db.save_bookmark(addr, note)?;
            }

            // Persist tags
            for (&addr, tags) in &self.tags {
                for tag in tags {
                    db.save_tag(addr, tag)?;
                }
            }

            // Persist function signatures
            for (&addr, sig) in &self.types.function_signatures {
                db.save_function_signature(addr, sig)?;
            }

            // Persist global variables. Entries derived from struct overlays
            // are skipped — they are re-derived on load, so persisting them
            // would strand copies when the overlay is later removed.
            for (&addr, var) in &self.types.global_variables {
                if self.overlay_derived_globals.contains_key(&addr) {
                    continue;
                }
                db.save_global_variable(addr, var)?;
            }

            // Persist local variables
            for (&addr, vars) in &self.types.local_variables {
                db.save_local_variables(addr, vars)?;
            }

            // Persist source lines
            for (&addr, info) in &self.types.source_lines {
                db.save_source_line(addr, info)?;
            }

            // Persist decompilation cache
            for (&addr, code) in &self.decompilation_cache {
                db.save_decompiled_code(addr, code)?;
            }

            // Persist struct overlays
            for overlay in &self.struct_overlays {
                db.save_struct_overlay(overlay)?;
            }

            // Persist struct-inference candidates (evidence + review status)
            for cand in &self.struct_candidates {
                db.save_struct_candidate(cand)?;
            }

            // Persist class metadata (vtable address + base class).
            for (name, info) in &self.types.classes {
                db.save_class(name, info)?;
            }

            // Persist debugger launch/attach profiles.
            for profile in &self.debug_profiles {
                db.save_debug_profile(profile)?;
            }

            // Persist the binary's architecture and format so a reopened project
            // disassembles/decompiles correctly (otherwise it defaults to x86_64).
            db.set_metadata(
                "arch",
                &serde_json::to_string(&self.arch).map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "binary_format",
                &serde_json::to_string(&self.binary_format)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "endianness",
                &serde_json::to_string(&self.endianness)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata("image_base", &self.image_base.to_string())?;
            db.set_metadata(
                "raw_mapping",
                &serde_json::to_string(&self.raw_mapping)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "triage_report",
                &serde_json::to_string(&self.triage_report.as_deref())
                    .map_err(|e| Error::Database(format!("Cannot save triage report: {e}")))?,
            )?;
            db.set_metadata(
                "analysis_recipe",
                &serde_json::to_string(&self.analysis_recipe)
                    .map_err(|e| Error::Database(format!("Cannot save analysis recipe: {e}")))?,
            )?;
            db.set_metadata(
                "pseudocode_edits",
                &serde_json::to_string(&self.decisions)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "listing_edits",
                &serde_json::to_string(&self.listing)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "signature_evidence",
                &serde_json::to_string(&self.signature_evidence)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata("schema_version", &Database::SCHEMA_VERSION.to_string())?;

            Ok(())
        })?;
        if let Some(db) = new_db {
            self.db = Some(db);
        }
        self.saved_revision = Some(revision);
        Ok(())
    }

    pub fn load(db_path: &std::path::Path) -> Result<Self> {
        Self::load_database(db_path, Database::open_existing(db_path)?, true)
    }

    /// Detached snapshot for headless readers. Never migrate or create tables.
    pub fn read_snapshot(db_path: &std::path::Path) -> Result<Self> {
        Self::load_database(db_path, Database::read_only(db_path)?, false)
    }

    fn load_database(db_path: &std::path::Path, db: Database, attached: bool) -> Result<Self> {
        db.begin_read_transaction()?;
        if !attached
            && db
                .get_metadata("schema_version")?
                .and_then(|v| v.parse().ok())
                != Some(Database::SCHEMA_VERSION)
        {
            return Err(Error::Database(
                "Open and save this project in the desktop app before reading a snapshot".into(),
            ));
        }

        let arch = match db.get_metadata("arch")? {
            Some(value) => serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid architecture: {e}")))?,
            None => Architecture::default(),
        };
        let mut project = Project::with_arch(
            db_path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string(),
            db_path.to_path_buf(),
            arch,
        );

        for seg in db.load_segments()? {
            if seg.size != seg.data.len() as u64 {
                return Err(Error::Database(format!(
                    "Invalid segment '{}' in project database: declared size 0x{:x} but data length is 0x{:x}",
                    seg.name,
                    seg.size,
                    seg.data.len()
                )));
            }
            project.memory_map.add_segment(seg)?;
        }
        for func in db.load_functions()? {
            project.functions.add_function(func);
        }
        project.comments = db.load_comments()?;

        // Restore xrefs
        for xref in db.load_xrefs()? {
            project.xrefs.add_xref(xref);
        }

        // Restore strings
        project.strings.strings = db.load_strings()?;

        // Restore constants
        project.constants.constants = db.load_constants()?;

        // Restore imports/exports/symbols
        project.imports = db.load_imports()?;
        project.exports = db.load_exports()?;
        project.symbols = db.load_symbols()?;

        // Restore types
        for ty in db.load_types()? {
            project.types.add_type(ty);
        }
        for ann in db.load_type_annotations()? {
            project.types.annotate(ann);
        }

        // Restore bookmarks
        project.bookmarks = db.load_bookmarks()?;

        // Restore tags
        project.tags = db.load_tags()?;

        // Restore function signatures
        project.types.function_signatures = db.load_function_signatures()?;
        if let Some(data) = db.get_metadata("signature_evidence")? {
            project.signature_evidence = serde_json::from_str(&data)
                .map_err(|e| Error::Database(format!("Invalid signature evidence: {e}")))?;
        }

        // Restore global variables
        project.types.global_variables = db.load_global_variables()?;

        // Restore local variables
        project.types.local_variables = db.load_local_variables()?;

        // Restore source lines
        project.types.source_lines = db.load_source_lines()?;

        // Restore decompilation cache
        if db.get_metadata("decompiler_version")?.as_deref() == Some(DECOMPILER_CACHE_VERSION) {
            project.decompilation_cache = db.load_decompilation_cache()?;
            for (&address, code) in &project.decompilation_cache {
                let (callees, types) = code.dependencies();
                project.cache_deps.set_dependencies(address, callees, types);
            }
        }

        // Restore struct overlays
        project.struct_overlays = db.load_struct_overlays()?;

        // Restore struct-inference candidates
        project.struct_candidates = db.load_struct_candidates()?;

        // Re-derive overlay globals (they are deliberately not persisted).
        project.derive_overlay_globals(db.get_metadata("annotation_storage")?.is_none());

        // Restore class metadata.
        project.types.classes = db.load_classes()?;

        // Restore debugger profiles.
        project.debug_profiles = db.load_debug_profiles()?;

        if let Some(v) = db.get_metadata("binary_format")?
            && let Ok(format) = serde_json::from_str(&v)
        {
            project.binary_format = format;
        }
        project
            .type_libs
            .load_for_platform(&crate::analysis::pipeline::platform_string(
                project.arch,
                project.binary_format,
            ));
        if let Some(value) = db.get_metadata("raw_mapping")? {
            let mapping: Option<RawImageMapping> = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid raw mapping: {e}")))?;
            if let Some(mapping) = mapping {
                project.raw_mapping = Some(mapping);
            }
        }
        // Older projects only recorded byte order for raw mappings.
        project.endianness = match db.get_metadata("endianness")? {
            Some(value) => serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid byte order: {e}")))?,
            None => project
                .raw_mapping
                .as_ref()
                .map_or(Endianness::Little, |m| m.endianness),
        };
        if let Some(mapping) = &project.raw_mapping {
            mapping.validate(&project)?;
        }
        if let Some(value) = db.get_metadata("triage_report")? {
            let report: Option<TriageReport> = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid triage report: {e}")))?;
            project.triage_report = report.map(Arc::new);
            project.validate_triage_report()?;
        }
        if let Some(value) = db.get_metadata("analysis_recipe")? {
            project.analysis_recipe = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid analysis recipe: {e}")))?;
        }
        if let Some(v) = db.get_metadata("image_base")?
            && let Ok(base) = v.parse::<u64>()
        {
            project.image_base = base;
        }
        project.view_address = db
            .get_metadata("view_address")?
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|&address| project.memory_map.contains_address(address));
        if project.binary_format == BinaryFormat::MachO && !project.strings.strings.is_empty() {
            project.strings.scan_macho_cstrings(&project.memory_map);
        }

        if let Some(value) = db.get_metadata("pseudocode_edits")? {
            project.decisions = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid pseudocode edits: {e}")))?;
            project.validate_decisions()?;
        }
        if let Some(value) = db.get_metadata("listing_edits")? {
            project.listing = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid listing edits: {e}")))?;
            project.validate_listing()?;
        }
        project.saved_revision = db.get_metadata("revision")?;
        if let Some(history) = db.get_metadata("review_history")? {
            project.review_history = serde_json::from_str(&history)
                .map_err(|e| Error::Database(format!("Invalid review history: {e}")))?;
        }
        if let Some(actions) = db.get_metadata("pending_actions")? {
            project.restore_proposals(&actions)?;
        }
        db.commit_transaction()?;
        if attached {
            project.db = Some(db);
        }
        Ok(project)
    }

    /// Export the project's analyst-authored state as deterministic JSON Lines
    /// so that changes can be diffed and merged via git.
    ///
    /// Each line is an independent JSON document tagged with a `kind`. Lines
    /// are emitted in a stable order (addresses ascending, names alphabetical)
    /// so that semantically identical projects produce byte-identical output.
    /// Only human-editable data is exported — reproducible analysis artifacts
    /// (functions, xrefs, strings) are intentionally omitted so the export
    /// stays small and focused on user intent.
    pub fn export_jsonl(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();

        // 1. Metadata header (stable first line).
        let meta = serde_json::json!({
            "kind": "meta",
            "name": self.name,
            "arch": self.arch.display_name(),
            "format": format!("{:?}", self.binary_format),
            "version": 1,
        });
        let _ = writeln!(out, "{}", meta);

        // 2. Comments, ordered by address.
        let mut comments: Vec<_> = self.comments.iter().collect();
        comments.sort_by_key(|(a, _)| **a);
        for (&address, text) in comments {
            let rec = serde_json::json!({
                "kind": "comment",
                "address": format!("0x{:x}", address),
                "text": text,
            });
            let _ = writeln!(out, "{}", rec);
        }

        // 3. Function renames (only those diverging from auto-generated names).
        let mut funcs: Vec<_> = self.functions.functions.values().collect();
        funcs.sort_by_key(|f| f.start_address);
        for func in funcs {
            let auto = format!("sub_{:x}", func.start_address);
            if func.name != auto {
                let rec = serde_json::json!({
                    "kind": "rename",
                    "address": format!("0x{:x}", func.start_address),
                    "name": func.name,
                });
                let _ = writeln!(out, "{}", rec);
            }
        }

        // 4. Bookmarks.
        for (&address, note) in self.bookmarks.iter() {
            let rec = serde_json::json!({
                "kind": "bookmark",
                "address": format!("0x{:x}", address),
                "note": note,
            });
            let _ = writeln!(out, "{}", rec);
        }

        // 5. Tags.
        for (&address, tags) in self.tags.iter() {
            let mut sorted = tags.clone();
            sorted.sort();
            for tag in sorted {
                let rec = serde_json::json!({
                    "kind": "tag",
                    "address": format!("0x{:x}", address),
                    "tag": tag,
                });
                let _ = writeln!(out, "{}", rec);
            }
        }

        // 6. Struct overlays.
        let mut overlays = self.struct_overlays.clone();
        overlays.sort_by(|a, b| a.address.cmp(&b.address).then(a.label.cmp(&b.label)));
        for overlay in &overlays {
            let rec = serde_json::json!({
                "kind": "overlay",
                "address": format!("0x{:x}", overlay.address),
                "type_name": overlay.type_name,
                "count": overlay.count,
                "label": overlay.label,
            });
            let _ = writeln!(out, "{}", rec);
        }

        // 7. User-defined types, alphabetical.
        let mut type_names: Vec<&String> = self.types.types.keys().collect();
        type_names.sort();
        for name in type_names {
            if let Some(ty) = self.types.types.get(name) {
                let rec = serde_json::json!({
                    "kind": "type",
                    "name": name,
                    "definition": ty,
                });
                let _ = writeln!(out, "{}", rec);
            }
        }

        out
    }

    /// Import analyst-authored state from the JSON Lines format produced by
    /// [`export_jsonl`]. Unknown `kind` values are silently skipped so the
    /// format can grow forward-compatibly.
    pub fn import_jsonl(&mut self, content: &str) -> Result<ImportStats> {
        let mut stats = ImportStats::default();
        for (line_no, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let record: serde_json::Value = serde_json::from_str(line).map_err(|e| {
                crate::Error::Database(format!("jsonl line {}: {}", line_no + 1, e))
            })?;
            let kind = record.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let parse_addr = |value: Option<&serde_json::Value>| {
                value.and_then(|v| v.as_str()).and_then(|s| {
                    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                        u64::from_str_radix(rest, 16).ok()
                    } else {
                        s.parse().ok()
                    }
                })
            };
            match kind {
                "meta" => {}
                "comment" => {
                    if let (Some(address), Some(text)) = (
                        parse_addr(record.get("address")),
                        record.get("text").and_then(|v| v.as_str()),
                    ) {
                        self.comments.insert(address, text.to_string());
                        stats.comments += 1;
                    }
                }
                "rename" => {
                    if let (Some(address), Some(name)) = (
                        parse_addr(record.get("address")),
                        record.get("name").and_then(|v| v.as_str()),
                    ) && let Some(func) = self.functions.functions.get_mut(&address)
                    {
                        func.name = name.to_string();
                        stats.renames += 1;
                    }
                }
                "bookmark" => {
                    if let (Some(address), Some(note)) = (
                        parse_addr(record.get("address")),
                        record.get("note").and_then(|v| v.as_str()),
                    ) {
                        self.bookmarks.insert(address, note.to_string());
                        stats.bookmarks += 1;
                    }
                }
                "tag" => {
                    if let (Some(address), Some(tag)) = (
                        parse_addr(record.get("address")),
                        record.get("tag").and_then(|v| v.as_str()),
                    ) {
                        self.tags.entry(address).or_default().push(tag.to_string());
                        stats.tags += 1;
                    }
                }
                "overlay" => {
                    if let (Some(address), Some(type_name), Some(count), Some(label)) = (
                        parse_addr(record.get("address")),
                        record.get("type_name").and_then(|v| v.as_str()),
                        record.get("count").and_then(|v| v.as_u64()),
                        record.get("label").and_then(|v| v.as_str()),
                    ) {
                        self.struct_overlays.push(StructOverlay {
                            address,
                            type_name: type_name.to_string(),
                            count: count as usize,
                            label: label.to_string(),
                        });
                        stats.overlays += 1;
                    }
                }
                "type" => {
                    if let Some(def) = record.get("definition")
                        && let Ok(ty) =
                            serde_json::from_value::<crate::types::CompoundType>(def.clone())
                    {
                        self.types.add_type(ty);
                        stats.types += 1;
                    }
                }
                _ => {}
            }
        }
        Ok(stats)
    }
}

/// Summary of an [`import_jsonl`] run. Useful for surfacing progress in UI.
#[derive(Debug, Clone, Default)]
pub struct ImportStats {
    pub comments: usize,
    pub renames: usize,
    pub bookmarks: usize,
    pub tags: usize,
    pub overlays: usize,
    pub types: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::functions::{CallingConvention, Function};

    fn test_project() -> Project {
        let mut p = Project::new("test".into(), PathBuf::from("/tmp/test"));
        p.functions.add_function(Function {
            start_address: 0x1000,
            end_address: Some(0x1100),
            name: "sub_1000".into(),
            calling_convention: CallingConvention::default(),
            stack_frame_size: 0,
        });
        p
    }

    #[test]
    fn revisiting_history_preserves_repeated_addresses_and_forward_entries() {
        let mut p = test_project();
        for address in [0x1000, 0x1010, 0x1000, 0x1020] {
            p.navigate_to(address);
        }
        assert_eq!(p.navigate_to_visit(0), Some(0x1000));
        assert_eq!(p.navigate_back(), None);
        assert_eq!(p.navigate_forward(), Some(0x1010));
        assert_eq!(p.navigate_to_visit(2), Some(0x1000));
        assert_eq!(p.navigate_to_visit(usize::MAX), None);
        assert_eq!(p.navigate_forward(), Some(0x1020));
        assert_eq!(p.navigate_forward(), None);
        assert_eq!(p.navigate_back(), Some(0x1000));
        p.navigate_to(0x1030);
        assert_eq!(p.nav_history, [0x1000, 0x1010, 0x1000, 0x1030]);
    }

    #[test]
    fn profile_writes_advance_revision_and_reject_stale_changes() {
        let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
        {
            let mut first = test_project();
            first.save_new(&path).unwrap();
            let mut stale = Project::load(&path).unwrap();
            let profile = DebugProfile {
                name: "local".into(),
                transport: DebugTransport::GdbRemote,
                address: String::new(),
                exe_path: String::new(),
                args: vec![],
                arch_override: None,
                save_args: false,
            };
            first.save_debug_profile(profile.clone()).unwrap();
            assert!(stale.autosave().is_err());
            assert!(stale.save_debug_profile(profile).is_err());
            assert!(stale.debug_profiles().is_empty());
            let mut second = Project::load(&path).unwrap();
            assert_eq!(second.debug_profiles()[0].name, "local");
            assert!(first.delete_debug_profile("local").unwrap());
            assert!(second.delete_debug_profile("local").is_err());
            assert_eq!(second.debug_profiles().len(), 1);
            assert!(second.autosave().is_err());
            first.autosave().unwrap();
            assert!(Project::load(&path).unwrap().debug_profiles().is_empty());
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn opening_missing_or_future_project_never_initializes_tables() {
        let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
        assert!(Project::load(&path).is_err());
        assert!(!path.exists());
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT);
            INSERT INTO metadata VALUES('schema_version','9999');",
        )
        .unwrap();
        drop(conn);
        let before = std::fs::read(&path).unwrap();
        assert!(Project::load(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn proposal_capacity_and_identity_are_shared_across_origins() {
        let mut p = test_project();
        let mut proposal = PendingAction {
            id: uuid::Uuid::new_v4(),
            kind: ActionKind::Comment {
                address: 16,
                new_comment: "test".into(),
            },
            rationale: String::new(),
            confidence: None,
            origin: ProposalOrigin::Analysis,
        };
        p.enqueue_proposal(proposal.clone()).unwrap();
        assert!(p.enqueue_proposal(proposal.clone()).is_err());
        p.approve_action(proposal.id).unwrap();
        assert!(p.enqueue_proposal(proposal.clone()).is_err());
        for _ in 0..Project::MAX_PENDING_ACTIONS {
            proposal.id = uuid::Uuid::new_v4();
            p.enqueue_proposal(proposal.clone()).unwrap();
        }
        for origin in [
            ProposalOrigin::Mcp,
            ProposalOrigin::Analysis,
            ProposalOrigin::Peer("test".into()),
        ] {
            proposal.id = uuid::Uuid::new_v4();
            proposal.origin = origin;
            assert!(p.enqueue_proposal(proposal.clone()).is_err());
        }
        assert_eq!(p.pending_actions().len(), Project::MAX_PENDING_ACTIONS);
        let mut saved = p.pending_actions().to_vec();
        saved.push(proposal);
        let mut restored = test_project();
        let err = restored
            .restore_proposals(&serde_json::to_string(&saved).unwrap())
            .unwrap_err();
        assert!(err.to_string().contains("queue is full"));
        assert_eq!(
            restored.pending_actions().len(),
            Project::MAX_PENDING_ACTIONS
        );
    }

    #[test]
    fn failed_approval_stays_pending_and_retries_do_not_duplicate_history() {
        let mut project = test_project();
        let id = uuid::Uuid::new_v4();
        project.pending_actions.push(PendingAction {
            id,
            kind: ActionKind::Rename {
                address: 0x2000,
                old_name: "original".into(),
                new_name: "chosen".into(),
            },
            origin: ProposalOrigin::Mcp,
            confidence: None,
            rationale: String::new(),
        });
        assert!(project.approve_action(id).is_err());
        assert_eq!(project.pending_actions.len(), 1);
        assert!(project.review_history.is_empty());
        assert!(project.undo_stack.is_empty());
        project.functions.add_function(Function {
            start_address: 0x2000,
            end_address: None,
            name: "current".into(),
            calling_convention: CallingConvention::default(),
            stack_frame_size: 0,
        });
        project.approve_action(id).unwrap();
        assert!(project.review_action(id, ReviewDecision::Rejected).is_err());
        project.undo();
        assert_eq!(project.functions.functions[&0x2000].name, "current");
        assert_eq!(project.review_history.len(), 1);
        let record = &project.review_history[0];
        assert_eq!(record.before.as_deref(), Some("current"));
        assert_eq!(record.applied_value.as_deref(), Some("chosen"));
    }

    #[test]
    fn fresh_autosave_preserves_sidecar_and_save_as_uses_exact_name() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        {
            let mut project = test_project();
            project.path = dir.join("program.exe");
            let sidecar = dir.join("program.slre");
            let mut existing = test_project();
            existing.comments.insert(0x1000, "reviewed".into());
            existing.save(&sidecar).unwrap();

            let recovery = project.autosave().unwrap();
            assert_ne!(recovery, sidecar);
            assert_eq!(project.autosave().unwrap(), recovery);
            assert_eq!(
                Project::load(&sidecar).unwrap().comments[&0x1000],
                "reviewed"
            );
            let named = dir.join("program.review.slre");
            project.save(&named).unwrap();
            assert_eq!(project.path, dir.join("program.exe"));
            assert!(project.save(&dir.join("missing/subdir.slre")).is_err());
            assert_eq!(project.autosave().unwrap(), named);
            assert_eq!(Project::load(&named).unwrap().autosave().unwrap(), named);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn undo_redo_rename() {
        let mut p = test_project();
        p.execute(UndoCommand::Rename {
            address: 0x1000,
            old_name: "sub_1000".into(),
            new_name: "main".into(),
        });
        assert_eq!(p.functions.functions[&0x1000].name, "main");
        assert!(p.can_undo());
        assert!(!p.can_redo());

        p.undo();
        assert_eq!(p.functions.functions[&0x1000].name, "sub_1000");
        assert!(!p.can_undo());
        assert!(p.can_redo());

        p.redo();
        assert_eq!(p.functions.functions[&0x1000].name, "main");
    }

    fn candidate_fixture() -> StructCandidate {
        use crate::analysis::struct_inference::{AccessKind, AccessSite, FieldEvidence};
        StructCandidate {
            function: 0x1000,
            function_name: "sub_1000".into(),
            base: "rdi".into(),
            fields: vec![
                FieldEvidence {
                    offset: 8,
                    size: 8,
                    accesses: vec![AccessSite {
                        address: 0x1002,
                        kind: AccessKind::Read,
                        size: 8,
                    }],
                },
                FieldEvidence {
                    offset: 0x10,
                    size: 4,
                    accesses: vec![AccessSite {
                        address: 0x1006,
                        kind: AccessKind::Write,
                        size: 4,
                    }],
                },
            ],
            confidence: 0.7,
            status: EvidenceStatus::Proposed,
            prior_review: None,
            accepted_type: None,
        }
    }

    #[test]
    fn accept_struct_candidate_materializes_type_and_retypes_param() {
        use crate::types::{
            FunctionParameter, FunctionSignature, PrimitiveType, SignatureSource, TypeRef,
        };
        let mut p = test_project();
        p.struct_candidates.push(candidate_fixture());
        p.types.function_signatures.insert(
            0x1000,
            FunctionSignature {
                name: "sub_1000".into(),
                return_type: TypeRef::Primitive(PrimitiveType::I64),
                parameters: vec![FunctionParameter {
                    name: "a".into(),
                    type_ref: TypeRef::Primitive(PrimitiveType::I64),
                }],
                calling_convention: String::new(),
                is_variadic: false,
                source: SignatureSource::Manual,
            },
        );

        // x86_64 + unknown cc + Raw format resolves to SysV: rdi is arg 0.
        let desc = p
            .accept_struct_candidate(0x1000, "rdi", "struct_test")
            .unwrap();
        assert!(desc.contains("struct_test"));

        let ty = p.types.get_type("struct_test").expect("type materialized");
        let crate::types::CompoundType::Struct { fields, .. } = ty else {
            panic!("expected struct");
        };
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "field_8");
        let sig = &p.types.function_signatures[&0x1000];
        assert_eq!(
            sig.parameters[0].type_ref,
            TypeRef::Pointer(Box::new(TypeRef::Named("struct_test".into())))
        );
        assert_eq!(p.struct_candidates[0].status, EvidenceStatus::Accepted);
        assert_eq!(
            p.struct_candidates[0].accepted_type.as_deref(),
            Some("struct_test")
        );
        // Accepting again is a no-op.
        assert!(
            p.accept_struct_candidate(0x1000, "rdi", "struct_test")
                .is_none()
        );

        p.undo();
        assert!(p.types.get_type("struct_test").is_none());
        assert_eq!(
            p.types.function_signatures[&0x1000].parameters[0].type_ref,
            TypeRef::Primitive(PrimitiveType::I64)
        );
        assert_eq!(p.struct_candidates[0].status, EvidenceStatus::Proposed);
        assert_eq!(p.struct_candidates[0].accepted_type, None);

        p.redo();
        assert!(p.types.get_type("struct_test").is_some());
        assert_eq!(p.struct_candidates[0].status, EvidenceStatus::Accepted);
    }

    #[test]
    fn changed_evidence_and_existing_layout_survive_reopen() {
        let mut p = test_project();
        p.struct_candidates.push(candidate_fixture());
        p.accept_struct_candidate(0x1000, "rdi", "Existing")
            .unwrap();
        let mut new = vec![candidate_fixture()];
        new[0].fields[0].accesses[0].address += 1;
        crate::analysis::struct_inference::merge_candidate_statuses(&mut new, &p.struct_candidates);
        p.struct_candidates = new;
        let path =
            std::env::temp_dir().join(format!("changed_evidence_{}.slre", uuid::Uuid::new_v4()));
        p.save_new(&path).unwrap();
        drop(p);
        let reopened = Project::load(&path).unwrap();
        let candidate = &reopened.struct_candidates[0];
        assert_eq!(candidate.status, EvidenceStatus::Proposed);
        let prior = candidate.prior_review.as_ref().unwrap();
        assert_eq!(prior.type_name.as_deref(), Some("Existing"));
        assert_ne!(candidate.fields, prior.fields);
        assert!(reopened.types.get_type("Existing").is_some());
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn reject_struct_candidate_is_undoable() {
        let mut p = test_project();
        p.struct_candidates.push(candidate_fixture());

        let desc = p
            .set_struct_candidate_status(0x1000, "rdi", EvidenceStatus::Rejected)
            .unwrap();
        assert!(desc.contains("Rejected"));
        assert_eq!(p.struct_candidates[0].status, EvidenceStatus::Rejected);
        // Same status again is a no-op.
        assert!(
            p.set_struct_candidate_status(0x1000, "rdi", EvidenceStatus::Rejected)
                .is_none()
        );

        p.undo();
        assert_eq!(p.struct_candidates[0].status, EvidenceStatus::Proposed);
    }

    #[test]
    fn struct_overlays_become_typed_globals() {
        use crate::types::{TypeRef, VariableLocation};
        let mut p = test_project();
        p.add_struct_overlay(StructOverlay {
            address: 0x404000,
            type_name: "POINT".into(),
            count: 1,
            label: "g_origin".into(),
        });
        let g = &p.types.global_variables[&0x404000];
        assert_eq!(g.name, "g_origin");
        assert_eq!(g.type_ref, TypeRef::Named("POINT".into()));
        assert!(matches!(g.location, VariableLocation::Address(0x404000)));
        assert_eq!(p.types.annotations[&0x404000].name, "g_origin");

        // An array overlay carries its count into the type.
        p.add_struct_overlay(StructOverlay {
            address: 0x405000,
            type_name: "POINT".into(),
            count: 4,
            label: "g_quad".into(),
        });
        assert_eq!(
            p.types.global_variables[&0x405000].type_ref,
            TypeRef::Array {
                element: Box::new(TypeRef::Named("POINT".into())),
                count: 4,
            }
        );

        // Removing an overlay retracts exactly its derived global.
        p.remove_struct_overlay(0);
        assert!(!p.types.global_variables.contains_key(&0x404000));
        assert!(p.types.global_variables.contains_key(&0x405000));
    }

    #[test]
    fn overlay_globals_never_displace_debug_info_globals() {
        use crate::types::{PrimitiveType, TypeRef, VariableInfo, VariableLocation};
        let mut p = test_project();
        p.types.global_variables.insert(
            0x404000,
            VariableInfo {
                name: "real_name".into(),
                type_ref: TypeRef::Primitive(PrimitiveType::I32),
                location: VariableLocation::Address(0x404000),
            },
        );
        p.add_struct_overlay(StructOverlay {
            address: 0x404000,
            type_name: "POINT".into(),
            count: 1,
            label: "g_origin".into(),
        });
        // The stronger source wins and is not retracted by overlay removal.
        assert_eq!(p.types.global_variables[&0x404000].name, "real_name");
        p.remove_struct_overlay(0);
        assert_eq!(p.types.global_variables[&0x404000].name, "real_name");
    }

    #[test]
    fn accept_does_not_clobber_existing_type_on_undo() {
        use crate::types::CompoundType;
        let mut p = test_project();
        p.struct_candidates.push(candidate_fixture());
        // A type with the target name already exists (user-defined).
        p.types.add_type(CompoundType::Struct {
            name: "struct_test".into(),
            fields: Vec::new(),
            size: 4,
        });

        p.accept_struct_candidate(0x1000, "rdi", "struct_test")
            .unwrap();
        p.undo();
        // The pre-existing type must survive the undo.
        assert!(p.types.get_type("struct_test").is_some());
    }

    #[test]
    fn undo_redo_comment() {
        let mut p = test_project();
        p.execute(UndoCommand::Comment {
            address: 0x1000,
            old_comment: None,
            new_comment: Some("entry point".into()),
        });
        assert_eq!(p.comments[&0x1000], "entry point");

        p.undo();
        assert!(!p.comments.contains_key(&0x1000));

        p.redo();
        assert_eq!(p.comments[&0x1000], "entry point");
    }

    #[test]
    fn undo_redo_bookmark() {
        let mut p = test_project();
        p.execute(UndoCommand::AddBookmark {
            address: 0x1000,
            note: "interesting".into(),
        });
        assert_eq!(p.bookmarks[&0x1000], "interesting");

        p.undo();
        assert!(!p.bookmarks.contains_key(&0x1000));

        p.redo();
        assert_eq!(p.bookmarks[&0x1000], "interesting");
    }

    #[test]
    fn history_stays_chronological_across_undo_and_redo() {
        let mut p = test_project();
        for address in 1..=3 {
            p.execute(UndoCommand::AddBookmark {
                address,
                note: String::new(),
            });
        }
        p.undo().unwrap();
        p.undo().unwrap();
        for i in 0..3 {
            assert!(
                matches!(p.history_entry(i), Some(UndoCommand::AddBookmark {address, ..}) if *address == i as u64 + 1)
            );
        }
        assert!(p.history_entry(usize::MAX).is_none());
        p.redo().unwrap();
        assert_eq!(p.applied_edits().len(), 2);
        assert_eq!(p.undone_edits().len(), 1);
    }

    #[test]
    fn new_command_clears_redo_stack() {
        let mut p = test_project();
        p.execute(UndoCommand::Comment {
            address: 0x1000,
            old_comment: None,
            new_comment: Some("first".into()),
        });
        p.undo();
        assert!(p.can_redo());

        // New command should clear redo
        p.execute(UndoCommand::Comment {
            address: 0x1000,
            old_comment: None,
            new_comment: Some("second".into()),
        });
        assert!(!p.can_redo());
        assert_eq!(p.comments[&0x1000], "second");
    }

    #[test]
    fn undo_redo_tag() {
        let mut p = test_project();
        p.execute(UndoCommand::AddTag {
            address: 0x1000,
            tag: "crypto".into(),
        });
        assert_eq!(p.tags[&0x1000], vec!["crypto"]);

        p.execute(UndoCommand::AddTag {
            address: 0x1000,
            tag: "suspicious".into(),
        });
        assert_eq!(p.tags[&0x1000], vec!["crypto", "suspicious"]);

        p.undo();
        assert_eq!(p.tags[&0x1000], vec!["crypto"]);

        p.redo();
        assert_eq!(p.tags[&0x1000], vec!["crypto", "suspicious"]);

        p.execute(UndoCommand::RemoveTag {
            address: 0x1000,
            tag: "crypto".into(),
        });
        assert_eq!(p.tags[&0x1000], vec!["suspicious"]);

        p.undo();
        assert_eq!(p.tags[&0x1000], vec!["suspicious", "crypto"]);
    }

    #[test]
    fn rename_tag_is_one_reversible_edit_at_one_address() {
        let mut p = test_project();
        p.tags.insert(0x1000, vec!["check".into(), "init".into()]);
        p.tags.insert(0x2000, vec!["check".into()]);
        p.execute(UndoCommand::RenameTag {
            address: 0x1000,
            before: "check".into(),
            after: "done".into(),
        });
        assert_eq!(p.tags[&0x1000], ["done", "init"]);
        p.undo().unwrap();
        assert_eq!(p.tags[&0x1000], ["check", "init"]);
        p.redo().unwrap();
        assert_eq!(p.tags[&0x1000], ["done", "init"]);
        assert_eq!(p.tags[&0x2000], ["check"]);
    }

    #[test]
    fn all_tags_returns_unique_sorted() {
        let mut p = test_project();
        p.tags
            .insert(0x1000, vec!["crypto".into(), "network".into()]);
        p.tags.insert(0x2000, vec!["crypto".into(), "vuln".into()]);
        let tags = p.all_tags();
        assert_eq!(tags, vec!["crypto", "network", "vuln"]);
    }

    #[test]
    fn undo_empty_returns_none() {
        let mut p = test_project();
        assert!(p.undo().is_none());
        assert!(p.redo().is_none());
    }

    #[test]
    fn jsonl_merge_detects_and_resolves_changes() {
        // Base has a single comment; left renames a function; right adds a bookmark.
        // No conflict — the merge should pick up both divergent edits.
        let base = "\
{\"kind\":\"comment\",\"address\":\"0x1000\",\"text\":\"entry\"}\n";
        let left = "\
{\"kind\":\"comment\",\"address\":\"0x1000\",\"text\":\"entry\"}\n\
{\"kind\":\"rename\",\"address\":\"0x1000\",\"name\":\"main\"}\n";
        let right = "\
{\"kind\":\"comment\",\"address\":\"0x1000\",\"text\":\"entry\"}\n\
{\"kind\":\"bookmark\",\"address\":\"0x1020\",\"note\":\"check\"}\n";
        let result = merge_jsonl_3way(base, left, right).unwrap();
        assert_eq!(result.conflict_count, 0);
        assert_eq!(result.left_adds, 1);
        assert_eq!(result.right_adds, 1);
        assert!(result.merged.contains("\"name\":\"main\""));
        assert!(result.merged.contains("\"note\":\"check\""));
    }

    #[test]
    fn jsonl_merge_emits_conflict_on_divergent_edit() {
        let base = "\
{\"kind\":\"comment\",\"address\":\"0x1000\",\"text\":\"orig\"}\n";
        let left = "\
{\"kind\":\"comment\",\"address\":\"0x1000\",\"text\":\"from left\"}\n";
        let right = "\
{\"kind\":\"comment\",\"address\":\"0x1000\",\"text\":\"from right\"}\n";
        let result = merge_jsonl_3way(base, left, right).unwrap();
        assert_eq!(result.conflict_count, 1);
        assert!(result.merged.contains("\"kind\":\"conflict\""));
        assert!(result.merged.contains("from left"));
        assert!(result.merged.contains("from right"));
    }

    #[test]
    fn cache_dep_graph_invalidates_dependents() {
        let mut g = CacheDependencyGraph::default();
        // Function 0x1000 calls 0x2000 and references type Player.
        g.set_dependencies(
            0x1000,
            std::collections::HashSet::from([0x2000]),
            std::collections::HashSet::from(["Player".to_string()]),
        );
        // Function 0x1100 calls 0x2000 too.
        g.set_dependencies(
            0x1100,
            std::collections::HashSet::from([0x2000]),
            std::collections::HashSet::new(),
        );

        // Renaming 0x2000 should invalidate 0x1000, 0x1100, and 0x2000 itself.
        let dep = g.dependents_of_function(0x2000);
        assert!(dep.contains(&0x1000));
        assert!(dep.contains(&0x1100));
        assert!(dep.contains(&0x2000));

        // Editing Player should invalidate only 0x1000.
        let dep = g.dependents_of_type("Player");
        assert_eq!(dep.len(), 1);
        assert!(dep.contains(&0x1000));

        // After forgetting 0x1000 the type-side index is empty.
        g.forget(0x1000);
        assert!(g.dependents_of_type("Player").is_empty());
    }

    #[test]
    fn jsonl_merge_accepts_shared_change() {
        let base = "\
{\"kind\":\"comment\",\"address\":\"0x1000\",\"text\":\"orig\"}\n";
        let same = "\
{\"kind\":\"comment\",\"address\":\"0x1000\",\"text\":\"renamed\"}\n";
        let result = merge_jsonl_3way(base, same, same).unwrap();
        assert_eq!(result.conflict_count, 0);
        assert_eq!(result.shared_changes, 1);
        assert!(result.merged.contains("\"text\":\"renamed\""));
    }

    #[test]
    fn jsonl_export_import_roundtrip() {
        let mut src = test_project();
        src.comments.insert(0x1000, "entry point".into());
        src.bookmarks.insert(0x1020, "check me".into());
        src.tags.insert(0x1000, vec!["hot".into(), "crypto".into()]);
        src.struct_overlays.push(StructOverlay {
            address: 0x2000,
            type_name: "Player".into(),
            count: 4,
            label: "player_table".into(),
        });
        src.execute(UndoCommand::Rename {
            address: 0x1000,
            old_name: "sub_1000".into(),
            new_name: "main".into(),
        });
        let jsonl = src.export_jsonl();

        // Deterministic ordering: exporting the same project twice yields
        // byte-identical output.
        assert_eq!(jsonl, src.export_jsonl());

        // Reimport into a fresh project and verify every field round-trips.
        let mut dest = test_project();
        let stats = dest.import_jsonl(&jsonl).unwrap();
        assert_eq!(stats.comments, 1);
        assert_eq!(stats.renames, 1);
        assert_eq!(stats.bookmarks, 1);
        assert_eq!(stats.tags, 2);
        assert_eq!(stats.overlays, 1);

        assert_eq!(dest.comments.get(&0x1000), Some(&"entry point".to_string()));
        assert_eq!(dest.bookmarks.get(&0x1020), Some(&"check me".to_string()));
        assert_eq!(dest.functions.functions[&0x1000].name, "main");
        assert_eq!(dest.struct_overlays.len(), 1);
        assert_eq!(dest.struct_overlays[0].label, "player_table");
    }

    #[test]
    fn load_rejects_segment_size_mismatch() {
        let path = std::env::temp_dir().join(format!(
            "sleuthre_bad_project_{}.slre",
            uuid::Uuid::new_v4()
        ));
        drop(Database::open(&path).unwrap());
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO segments (name, start, size, data, permissions) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params!["bad", 0x1000i64, 8i64, vec![0x90u8; 4], 1u8],
        )
        .unwrap();
        drop(conn);

        let err = match Project::load(&path) {
            Ok(_) => panic!("malformed segment should fail to load"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("declared size"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn load_rejects_overlapping_segments() {
        let path = std::env::temp_dir().join(format!(
            "sleuthre_overlap_project_{}.slre",
            uuid::Uuid::new_v4()
        ));
        drop(Database::open(&path).unwrap());
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO segments (name, start, size, data, permissions) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params!["a", 0x1000i64, 8i64, vec![0x90u8; 8], 1u8],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO segments (name, start, size, data, permissions) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params!["b", 0x1004i64, 8i64, vec![0x90u8; 8], 1u8],
        )
        .unwrap();
        drop(conn);

        let err = match Project::load(&path) {
            Ok(_) => panic!("overlapping segments should fail to load"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("overlaps"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn debug_refresh_preserves_existing_definitions_and_adds_missing_ones() {
        use crate::types::CompoundType;
        let mut p = test_project();
        let record = |name: &str, size| CompoundType::Struct {
            name: name.into(),
            size,
            fields: vec![],
        };
        p.types.add_type(record("Edited", 32));
        p.merge_debug_info(crate::debuginfo::DebugInfo {
            types: vec![record("Edited", 8), record("New", 4)],
            ..Default::default()
        });
        assert_eq!(p.types.types["Edited"].size(p.arch), 32);
        assert_eq!(p.types.types["New"].size(p.arch), 4);
    }

    #[test]
    fn undo_redo_patch_memory() {
        use crate::memory::{MemorySegment, Permissions};

        let mut p = test_project();

        // Set up a memory segment with known data
        let seg = MemorySegment {
            name: "text".to_string(),
            start: 0x1000,
            size: 8,
            data: vec![0x90; 8],
            permissions: Permissions::READ | Permissions::WRITE | Permissions::EXECUTE,
        };
        p.memory_map.add_segment(seg).unwrap();

        // Execute a patch command
        p.execute(UndoCommand::PatchMemory {
            address: 0x1000,
            old_bytes: vec![0x90, 0x90],
            new_bytes: vec![0xCC, 0xCC],
        });

        // Memory should contain patched bytes
        assert_eq!(p.memory_map.get_data(0x1000, 2).unwrap(), &[0xCC, 0xCC]);
        assert!(p.can_undo());

        // Undo should restore original bytes
        let msg = p.undo().unwrap();
        assert!(msg.contains("Undo"));
        assert_eq!(p.memory_map.get_data(0x1000, 2).unwrap(), &[0x90, 0x90]);
        assert!(p.can_redo());

        // Redo should re-apply the patch
        let msg = p.redo().unwrap();
        assert!(msg.contains("Patched"));
        assert_eq!(p.memory_map.get_data(0x1000, 2).unwrap(), &[0xCC, 0xCC]);
    }

    #[test]
    fn save_load_preserves_arch_format_and_view_address() {
        use crate::arch::Architecture;
        use crate::loader::BinaryFormat;

        let path =
            std::env::temp_dir().join(format!("sleuthre_arch_{}.slre", uuid::Uuid::new_v4()));
        let mut p = Project::new("t".into(), PathBuf::from("/tmp/t"));
        // Non-default values: load must not silently fall back to x86_64 / Raw.
        p.arch = Architecture::Arm64;
        p.binary_format = BinaryFormat::Elf;
        p.image_base = 0x1_4000_0000;
        p.memory_map
            .add_segment(crate::memory::MemorySegment {
                name: ".text".into(),
                start: p.image_base,
                size: 16,
                data: vec![0; 16],
                permissions: crate::memory::Permissions::READ | crate::memory::Permissions::EXECUTE,
            })
            .unwrap();
        p.view_address = Some(p.image_base + 4);
        p.save(&path).unwrap();

        let loaded = Project::load(&path).unwrap();
        assert_eq!(loaded.arch, Architecture::Arm64);
        assert_eq!(loaded.binary_format, BinaryFormat::Elf);
        assert_eq!(loaded.image_base, 0x1_4000_0000);
        assert_eq!(loaded.view_address, Some(0x1_4000_0004));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_newer_schema_version() {
        let path =
            std::env::temp_dir().join(format!("sleuthre_schema_{}.slre", uuid::Uuid::new_v4()));
        let mut p = Project::new("t".into(), PathBuf::from("/tmp/t"));
        p.save(&path).unwrap();
        // Saved at the current version → loads fine.
        assert!(Project::load(&path).is_ok());

        // Stamp a future schema version; load must now refuse it.
        {
            let db = crate::db::Database::open(&path).unwrap();
            db.set_metadata("schema_version", "9999").unwrap();
        }
        let err = match Project::load(&path) {
            Ok(_) => panic!("a newer schema version should be rejected"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("newer than supported"),
            "got: {err}"
        );
        let _ = std::fs::remove_file(&path);
    }
}
