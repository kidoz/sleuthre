mod analysis;

use eframe::egui;
use re_core::analysis::cfg::ControlFlowGraph;
use re_core::analysis::pipeline::{AnalysisCancellation, AnalysisMode};
use re_core::analysis::triage::TriageReport;
use re_core::disasm::Disassembler;
use re_core::plugin::{AnalysisFinding, PluginManager};
use re_core::project::{ActionKind, PendingAction, Project};
use uuid::Uuid;

use crate::theme::{SyntaxColors, ThemeMode};
use crate::views::functions::FunctionOptions;
use re_core::analysis::passes::{MsvcPatternPass, SuspiciousNamePass};

pub(crate) struct SleuthreApp {
    pub(crate) workspace: crate::workspace::Workspace,
    pub(crate) cfg_target: Option<u64>,
    pub(crate) decompiled_target: Option<u64>,
    pub(crate) last_edit: u64,
    pub(crate) deferred_tab: Option<Tab>,
    pub(crate) edit_focus: bool,
    pub(crate) disasm_error: Option<String>,
    pub(crate) function_widths: [f32; 3],
    pub(crate) project: Option<Project>,
    pub(crate) disasm: Option<Disassembler>,
    pub(crate) current_cfg: Option<ControlFlowGraph>,
    pub(crate) output: String,
    pub(crate) revealed_function: Option<u64>,
    pub(crate) string_browser: crate::views::strings::Browser,
    pub(crate) active_tab: Tab,
    pub(crate) dock_state: egui_dock::DockState<Tab>,
    pub(crate) current_address: u64,

    pub(crate) rename_address: Option<u64>,
    pub(crate) rename_input: String,
    pub(crate) comment_address: Option<u64>,
    pub(crate) comment_input: String,
    pub(crate) xref_address: Option<u64>,
    pub(crate) focused_address: Option<u64>,

    pub(crate) approval_queue_open: bool,
    pub(crate) decompiled_code: re_core::il::hlil::DecompiledCode,
    pub(crate) value_probe: crate::views::decompiler::ValueProbe,
    pub(crate) trigger_decompile: bool,
    pub(crate) compare_requested: Option<CodeComparison>,
    pub(crate) revealed_graph: Option<u64>,
    pub(crate) reveal_disassembly: bool,
    pub(crate) revealed_pseudocode: Option<u64>,
    /// When set, focus/open the Inference Evidence tab on the next frame.
    /// Cross-links inside tab UIs must defer: during tab rendering
    /// `dock_state` is swapped for a placeholder, so a direct
    /// `focus_or_open_tab` call there would be silently overwritten.
    pub(crate) trigger_inference_view: bool,

    pub(crate) command_input: String,
    pub(crate) import_browser: crate::views::symbols::Browser,
    pub(crate) address_index: crate::views::preview::AddressIndex,
    pub(crate) export_browser: crate::views::symbols::Browser,

    pub(crate) goto_active: bool,
    pub(crate) goto_input: String,

    pub(crate) bookmark_address: Option<u64>,
    pub(crate) bookmark_input: String,

    pub(crate) search: crate::dialogs::search::Search,
    pub(crate) annotations: crate::dialogs::annotations::Annotations,
    pub(crate) locations: crate::dialogs::locations::Locations,

    pub(crate) edit_history: crate::views::edit_history::History,
    pub(crate) structures: crate::views::structures::Browser,
    pub(crate) call_graph_filter: String,
    pub(crate) xref_browser: crate::views::xrefs::Browser,
    pub(crate) xref_popup: crate::views::xrefs::Browser,

    // Graph view state
    pub(crate) graph_view: crate::views::graph_navigation::GraphView,
    pub(crate) call_graph_view: crate::views::graph_navigation::GraphView,
    pub(crate) graph_options: GraphOptions,

    // Theme
    pub(crate) theme_mode: ThemeMode,
    pub(crate) syntax: SyntaxColors,
    pub(crate) theme_changed: bool,

    // Plugins
    pub(crate) plugin_manager: PluginManager,
    pub(crate) plugin_findings: Vec<AnalysisFinding>,
    pub(crate) show_findings_window: bool,

    // Keep the report visible while the analysis worker owns the project.
    pub(crate) triage: Option<std::sync::Arc<TriageReport>>,
    pub(crate) replay: crate::views::triage::ReplayState,
    pub(crate) triage_export: Option<std::sync::mpsc::Receiver<std::io::Result<()>>>,
    pub(crate) pending_triage_finding: Option<usize>,
    pub(crate) hex_evidence: Option<std::ops::Range<u64>>,
    pub(crate) scroll_to_evidence: bool,

    pub(crate) hex_view: crate::views::hex::State,

    // Hex view editing
    pub(crate) hex_selected_addr: Option<u64>,
    pub(crate) hex_edit_buffer: String,
    pub(crate) hex_edit_focus: bool,

    // Toasts
    pub(crate) toasts: Vec<Toast>,

    // Scripting
    pub(crate) script_engine: re_core::scripting::ScriptEngine,
    pub(crate) script_input: String,

    // Auto-save
    pub(crate) last_save_time: f64,

    // Output panel
    pub(crate) output_panel_visible: bool,

    pub(crate) function_options: FunctionOptions,
    pub(crate) cached_function_options: FunctionOptions,
    pub(crate) cached_function_tags: Vec<String>,
    pub(crate) cached_bookmarks: Vec<u64>,

    // Navigation band layer
    pub(crate) nav_band_layer: NavBandLayer,

    // Tags
    pub(crate) tag_address: Option<u64>,
    pub(crate) tag_input: String,

    // Cached sorted/filtered function list (addresses only).
    // Rebuilt only when filter/sort/type changes or functions are modified.
    pub(crate) cached_func_list: Vec<u64>,
    pub(crate) cached_func_list_dirty: bool,
    // Snapshot of the inputs that produced the cache, for invalidation.
    pub(crate) cached_func_count: usize,

    // Cached disassembly for the visible window
    pub(crate) disasm_cache: Vec<re_core::disasm::Instruction>,
    pub(crate) disasm_cache_base: u64,

    // Command bar
    pub(crate) command_bar_input: String,
    pub(crate) command_bar_results: Vec<CommandBarResult>,
    pub(crate) command_bar_selected: usize,
    pub(crate) command_bar_active: bool,

    pub(crate) merge_dialog: Option<crate::dialogs::merge::MergeDialog>,
    pub(crate) pseudocode_dialog: Option<crate::dialogs::pseudocode::PseudocodeDialog>,
    pub(crate) listing_dialog: Option<crate::dialogs::listing::ListingDialog>,
    pub(crate) raw_dialog: Option<crate::dialogs::raw_image::RawImageDialog>,

    // Background analysis work
    pub(crate) load_receiver: Option<std::sync::mpsc::Receiver<LoadProgress>>,
    pub(crate) load_stage: Option<String>,
    pub(crate) load_cancel: Option<AnalysisCancellation>,
    pub(crate) reanalysis_receiver: Option<std::sync::mpsc::Receiver<ReanalysisProgress>>,
    pub(crate) analysis_mode: AnalysisMode,

    // Entropy
    pub(crate) entropy_map: Option<re_core::analysis::entropy::EntropyMap>,

    // Re-analysis
    pub(crate) reanalyze_active: bool,
    pub(crate) reanalyze_config: re_core::analysis::pipeline::AnalysisConfig,

    // Binary diff
    pub(crate) diff_project_b: Option<re_core::project::Project>,
    pub(crate) diff_result: Option<re_core::analysis::diff::DiffResult>,
    pub(crate) diff_filter: String,
    pub(crate) diff_selected: Option<usize>,
    pub(crate) diff_lines: Vec<re_core::analysis::diff::DiffLine>,

    // Signature manager
    pub(crate) user_sig_db: re_core::signatures::SignatureDatabase,
    pub(crate) sig_filter: String,
    pub(crate) new_sig_name: String,
    pub(crate) new_sig_pattern: String,
    pub(crate) new_sig_library: String,

    // Archive browser
    pub(crate) archive_registry: re_core::formats::archive::FormatRegistry,
    pub(crate) archive_image_registry: re_core::formats::image::ImageDecoderRegistry,
    pub(crate) archive_data: Option<Vec<u8>>,
    pub(crate) archive_dir: Option<re_core::formats::archive::ArchiveDirectory>,
    pub(crate) archive_format: Option<String>,
    pub(crate) archive_selected: Option<usize>,
    pub(crate) archive_preview: Option<Vec<u8>>,
    pub(crate) archive_image_texture: Option<(egui::TextureHandle, f32, f32)>,
    pub(crate) archive_filter: String,

    // Data inspector (struct overlays)
    pub(crate) data_inspector: crate::views::data_inspector::Inspector,

    // Inference evidence panel
    pub(crate) inference_filter: String,
    pub(crate) inference_signatures: bool,
    pub(crate) signature_conflicts_only: bool,
    pub(crate) inference_show_rejected: bool,
    pub(crate) inference_min_confidence: f32,
    /// Candidates expanded in the evidence panel, keyed by (function, base register).
    pub(crate) inference_expanded: std::collections::HashSet<(u64, String)>,
    /// Editable type-name overrides for pending accepts, keyed like `inference_expanded`.
    pub(crate) inference_type_names: std::collections::HashMap<(u64, String), String>,
    /// Deferred accept/reject/reset from the evidence panel's scroll-area
    /// closure — it can't call `&mut self` project methods while the
    /// candidate list is borrowed, so clicks stash intent here.
    pub(crate) pending_inference_action: Option<crate::views::inference_evidence::InferenceAction>,

    // Source compare
    pub(crate) source_compare_dir: Option<std::path::PathBuf>,
    pub(crate) source_compare_files: Vec<(String, String)>,
    pub(crate) source_compare_mappings: Vec<SourceMapping>,
    pub(crate) source_compare_selected: Option<usize>,
    pub(crate) source_compare_scroll_y: f32,

    // Tabular viewer
    pub(crate) tabular_data: Option<TabularData>,
    pub(crate) tabular_filter: String,
    pub(crate) tabular_sort_col: Option<usize>,
    pub(crate) tabular_sort_asc: bool,

    // Import symbols dialog
    pub(crate) import_symbols_active: bool,
    pub(crate) import_symbols_path: String,
    pub(crate) import_symbols_preview: Option<(
        re_core::import::symbols::SymbolFormat,
        Vec<re_core::import::symbols::ImportedSymbol>,
    )>,

    // Image preview pane
    pub(crate) image_preview_slots: Vec<ImagePreviewSlot>,
    pub(crate) image_preview_selected: Option<usize>,
    pub(crate) image_zoom: f32,
    pub(crate) image_pan: egui::Vec2,

    // Bytecode view
    pub(crate) bytecode_registry: re_core::formats::bytecode::BytecodeFormatRegistry,
    pub(crate) bytecode_bytes: Option<Vec<u8>>,
    pub(crate) bytecode_opcodes: Vec<re_core::formats::bytecode::OpcodeDefinition>,
    pub(crate) bytecode_insns: Vec<re_core::formats::bytecode::BytecodeInstruction>,
    pub(crate) bytecode_format_name: Option<String>,

    // Class editor
    pub(crate) class_edit_active: bool,
    pub(crate) class_edit_target: String,
    pub(crate) class_edit_base: String,
    pub(crate) class_edit_vtable_label: String,
    pub(crate) class_edit_vtable_addr: String,

    // Plugin registry (Rhai scripts hot-reloaded from a user directory).
    pub(crate) plugins: re_core::scripting::PluginRegistry,
    /// Jobs belonging to the current project. Job IDs are unique for the app lifetime.
    pub(crate) plugin_jobs: std::collections::HashSet<u64>,
    pub(crate) plugin_runner: re_core::scripting::AsyncPluginRunner,

    // Live collaboration broadcaster.
    pub(crate) collab_broadcaster: Option<re_core::collab::CollabBroadcaster>,
    pub(crate) collab_status: Option<String>,
    pub(crate) collab_dialog_active: bool,
    pub(crate) collab_port_input: String,
    /// High-water mark of `project.applied_edits()` indices already published over
    /// the collab broadcaster.
    pub(crate) last_published_undo_idx: usize,

    // Debugger panel
    pub(crate) debugger_remote: Option<re_core::debuggers::GdbRemoteDebugger>,
    pub(crate) debugger_addr_input: String,
    pub(crate) debugger_regs: std::collections::HashMap<String, u64>,
    pub(crate) debugger_mem_addr: String,
    pub(crate) debugger_mem_size: u32,
    pub(crate) debugger_mem_data: Option<Vec<u8>>,
    pub(crate) debugger_bp_input: String,
    pub(crate) debugger_last_stop: Option<re_core::StopReason>,
    /// Async operation currently in flight on the debugger; the handle is
    /// borrowed to a worker thread and returned via the channel when the
    /// blocking RSP exchange completes.
    pub(crate) debugger_pending: Option<PendingDebuggerOp>,
    /// Deferred breakpoint set from a disassembly context-menu click — the
    /// scroll-area closure can't call `&mut self` methods directly so the
    /// click stashes intent here for the post-closure handler.
    pub(crate) pending_bp_set: Option<(u64, bool)>,
    /// Active thread ID selected in the debugger panel; `None` until the
    /// user picks one from the thread selector.
    pub(crate) debugger_active_thread: Option<u64>,
    /// DWARF stack-unwinder built once when a binary is loaded; used by the
    /// debugger panel to walk frames without requiring frame pointers.
    pub(crate) debugger_unwinder: Option<re_core::debuginfo::unwind::StackUnwinder>,
    /// Software breakpoints set transiently by step-source / step-over and
    /// removed on the next stop reply.
    pub(crate) debugger_temp_breakpoints: Vec<u64>,
    /// When `true`, the next BP set targets only `debugger_active_thread`.
    pub(crate) debugger_bp_scope_thread: bool,
    /// Editable mirror of `debugger_regs` (register name -> hex text), so the
    /// user can type a new value and commit it with `P`. Repopulated on every
    /// register refresh.
    pub(crate) debugger_reg_edit: std::collections::HashMap<String, String>,
    /// Hex bytes the user wants to write at `debugger_mem_addr` via `M`.
    pub(crate) debugger_mem_write_input: String,
    /// Transient attach PID — never persisted (PIDs are reused across runs).
    pub(crate) debugger_attach_pid: String,
    /// Transport selected in the connection bar / for a new profile.
    pub(crate) debugger_transport: re_core::project::DebugTransport,
    /// Local-launch executable path and raw argument string (whitespace-split).
    pub(crate) debugger_launch_exe: String,
    pub(crate) debugger_launch_args: String,
    /// Optional architecture override; `None` uses the project's arch.
    pub(crate) debugger_arch_override: Option<re_core::arch::Architecture>,
    /// Name buffer for "save current connection as a profile".
    pub(crate) debugger_profile_name: String,
    /// When saving a profile, whether to persist launch `args` (they may carry
    /// secrets). Defaults to on.
    pub(crate) debugger_profile_save_args: bool,
    /// Live `gdbserver` child spawned by a local launch; killed + reaped on
    /// disconnect and on drop so it never outlives the session.
    pub(crate) debugger_child: Option<std::process::Child>,
    /// Socket-sharing interrupt handle, captured while a blocking debugger op
    /// runs on the worker thread so the Stop button can still halt the inferior
    /// (the debugger handle itself is moved out during that window).
    pub(crate) debugger_interrupt: Option<re_core::debuggers::gdb_remote::InterruptHandle>,
    /// Loaded modules `(name, base)` cached at the last refresh, so the panel
    /// doesn't issue a `qXfer` round-trip every repaint.
    pub(crate) debugger_modules: Vec<(String, u64)>,
    /// Thread ids cached at the last refresh (one `qfThreadInfo` walk per
    /// stop, not per repaint).
    pub(crate) debugger_threads: Vec<u64>,
    /// Backtrace frames cached at the last refresh — unwinding issues `m`
    /// memory reads per frame, which must never run on the render path —
    /// plus the strategy label ("DWARF .eh_frame" / "frame-pointer").
    pub(crate) debugger_backtrace: Vec<u64>,
    pub(crate) debugger_backtrace_source: &'static str,
}

/// Async operation in flight on the debugger.
pub(crate) struct PendingDebuggerOp {
    pub(crate) op: crate::views::debugger::DebuggerOp,
    pub(crate) rx: std::sync::mpsc::Receiver<(
        re_core::debuggers::GdbRemoteDebugger,
        re_core::Result<re_core::StopReason>,
    )>,
}

pub(crate) use crate::views::image_preview::ImagePreviewSlot;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceMatchStatus {
    Matched,
    Divergent,
    Unmatched,
}

#[derive(Clone)]
pub(crate) struct SourceMapping {
    pub(crate) address: u64,
    pub(crate) binary_name: String,
    pub(crate) source_function: Option<String>,
    pub(crate) source_file: Option<String>,
    pub(crate) status: SourceMatchStatus,
}

#[derive(Clone, Default)]
pub(crate) struct TabularData {
    pub(crate) headers: Vec<String>,
    pub(crate) rows: Vec<Vec<String>>,
    pub(crate) source_name: String,
}

pub(crate) struct Toast {
    pub(crate) kind: ToastKind,
    pub(crate) message: String,
    pub(crate) expires_at: f64,
}

#[derive(PartialEq, Clone, Copy)]
pub(crate) enum ToastKind {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum Tab {
    Disassembly,
    Graph,
    Decompiler,
    HexView,
    Strings,
    Imports,
    Exports,
    Structures,
    CallGraph,
    Xrefs,
    Entropy,
    Signatures,
    Diff,
    Archives,
    DataInspector,
    SourceCompare,
    Tabular,
    ImagePreview,
    Bytecode,
    Debugger,
    InferenceEvidence,
    Triage,
    EditHistory,
}

impl std::fmt::Display for Tab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Tab::Disassembly => write!(f, "Disassembly"),
            Tab::Graph => write!(f, "Graph"),
            Tab::Decompiler => write!(f, "Pseudocode"),
            Tab::HexView => write!(f, "Hex View"),
            Tab::Strings => write!(f, "Strings"),
            Tab::Imports => write!(f, "Imports"),
            Tab::Exports => write!(f, "Exports"),
            Tab::Structures => write!(f, "Structures"),
            Tab::CallGraph => write!(f, "Call Graph"),
            Tab::Xrefs => write!(f, "Cross References"),
            Tab::Triage => write!(f, "Triage"),
            Tab::EditHistory => write!(f, "Edit History"),
            Tab::Entropy => write!(f, "Entropy"),
            Tab::Signatures => write!(f, "Signatures"),
            Tab::Diff => write!(f, "Binary Diff"),
            Tab::Archives => write!(f, "Archives"),
            Tab::DataInspector => write!(f, "Data Inspector"),
            Tab::SourceCompare => write!(f, "Source Compare"),
            Tab::Tabular => write!(f, "Tabular"),
            Tab::ImagePreview => write!(f, "Images"),
            Tab::Bytecode => write!(f, "Bytecode"),
            Tab::Debugger => write!(f, "Debugger"),
            Tab::InferenceEvidence => write!(f, "Inference Evidence"),
        }
    }
}

#[derive(PartialEq, Clone, Copy)]
pub(crate) enum NavBandLayer {
    Segments,
    Functions,
    AnalysisState,
    Entropy,
}

#[derive(PartialEq, Clone, Copy)]
pub(crate) enum CodeComparison {
    Pair,
    WithGraph,
}

#[derive(PartialEq, Clone, Copy)]
pub(crate) enum GraphLayoutMode {
    Hierarchical,
    Compact,
}

#[derive(PartialEq, Clone, Copy)]
pub(crate) struct GraphOptions {
    pub(crate) layout_mode: GraphLayoutMode,
    pub(crate) show_edge_labels: bool,
    pub(crate) show_minimap: bool,
}

#[derive(Clone)]
pub(crate) struct CommandBarResult {
    pub(crate) label: String,
    pub(crate) address: u64,
    pub(crate) kind: CommandBarResultKind,
}

#[derive(Clone, PartialEq)]
pub(crate) enum CommandBarResultKind {
    Address,
    Function,
    Import,
    Export,
    StringRef,
    View(Tab),
    Layout(String),
    Action(CommandAction),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseTabs {
    Others,
    Right,
    Unpinned,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaneAction {
    Split(egui_dock::Split),
    MoveTo(Tab),
    SwapWith(Tab),
    Equalize,
    DockInMain,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommandAction {
    OpenBinary,
    OpenRawImage,
    SaveProject,
    Search,
    Annotations,
    Bookmarks,
    History,
    Reanalyze,
    Decompile,
    CompareCode,
    CompareWithGraph,
    ToggleFocus,
    SwitchView,
    ReopenView,
    TogglePin,
    CloseTabs(CloseTabs),
    ArrangeTab(PaneAction),
    LayoutStep(crate::workspace::layouts::LayoutStep),
    ToggleOutput,
    Findings,
}

pub(crate) enum LoadProgress {
    Stage(String),
    Done(
        std::result::Result<
            Box<(re_core::analysis::pipeline::AnalysisResult, TriageReport)>,
            String,
        >,
    ),
}

pub(crate) enum ReanalysisProgress {
    Stage(String),
    Done {
        project: Box<Project>,
        findings: std::result::Result<Vec<AnalysisFinding>, String>,
    },
}

impl Drop for SleuthreApp {
    fn drop(&mut self) {
        // Never orphan a gdbserver child we launched.
        if let Some(mut child) = self.debugger_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Default for SleuthreApp {
    fn default() -> Self {
        Self {
            workspace: Default::default(),
            cfg_target: None,
            decompiled_target: None,
            last_edit: 0,
            deferred_tab: None,
            edit_focus: false,
            disasm_error: None,
            function_widths: [90.0, 48.0, 44.0],
            project: None,
            disasm: None,
            current_cfg: None,
            output: concat!(
                "Sleuthre v",
                env!("CARGO_PKG_VERSION"),
                " started.\n\
                 Analysis subsystem has been initialized.\n"
            )
            .to_owned(),
            revealed_function: None,
            string_browser: Default::default(),
            active_tab: Tab::Disassembly,
            dock_state: crate::workspace::layouts::new_dock(Tab::Disassembly),
            current_address: 0,
            rename_address: None,
            rename_input: String::new(),
            comment_address: None,
            comment_input: String::new(),
            xref_address: None,
            focused_address: None,
            approval_queue_open: false,
            decompiled_code: re_core::il::hlil::DecompiledCode {
                text: "// Press F5 to decompile".to_string(),
                annotations: vec![],
            },
            value_probe: Default::default(),
            trigger_decompile: false,
            compare_requested: None,
            revealed_graph: None,
            reveal_disassembly: false,
            revealed_pseudocode: None,
            trigger_inference_view: false,
            command_input: String::new(),
            import_browser: Default::default(),
            address_index: Default::default(),
            export_browser: Default::default(),
            goto_active: false,
            goto_input: String::new(),
            bookmark_address: None,
            bookmark_input: String::new(),
            search: Default::default(),
            annotations: Default::default(),
            locations: Default::default(),
            edit_history: Default::default(),
            structures: Default::default(),
            call_graph_filter: String::new(),
            xref_browser: Default::default(),
            xref_popup: Default::default(),
            graph_view: Default::default(),
            call_graph_view: Default::default(),
            graph_options: GraphOptions {
                layout_mode: GraphLayoutMode::Hierarchical,
                show_edge_labels: true,
                show_minimap: true,
            },
            theme_mode: ThemeMode::Dark,
            syntax: SyntaxColors::for_theme(ThemeMode::Dark),
            theme_changed: true, // Apply on first frame
            plugin_manager: {
                let mut pm = PluginManager::default();
                pm.register_analysis_pass(Box::new(SuspiciousNamePass));
                pm.register_analysis_pass(Box::new(MsvcPatternPass));
                pm
            },
            plugin_findings: Vec::new(),
            show_findings_window: false,
            triage: None,
            replay: Default::default(),
            triage_export: None,
            pending_triage_finding: None,
            hex_evidence: None,
            scroll_to_evidence: false,
            hex_selected_addr: None,
            hex_view: Default::default(),
            hex_edit_buffer: String::new(),
            hex_edit_focus: false,
            toasts: Vec::new(),
            script_engine: re_core::scripting::ScriptEngine::new(),
            script_input: String::new(),
            last_save_time: 0.0,
            output_panel_visible: false,
            function_options: Default::default(),
            cached_function_options: Default::default(),
            cached_function_tags: Vec::new(),
            cached_bookmarks: Vec::new(),
            nav_band_layer: NavBandLayer::Segments,
            tag_address: None,
            tag_input: String::new(),
            cached_func_list: Vec::new(),
            cached_func_list_dirty: true,
            cached_func_count: 0,
            disasm_cache: Vec::new(),
            disasm_cache_base: u64::MAX,
            command_bar_input: String::new(),
            command_bar_results: Vec::new(),
            command_bar_selected: 0,
            command_bar_active: false,
            merge_dialog: None,
            pseudocode_dialog: None,
            listing_dialog: None,
            raw_dialog: None,
            load_receiver: None,
            load_stage: None,
            load_cancel: None,
            reanalysis_receiver: None,
            analysis_mode: AnalysisMode::Normal,
            entropy_map: None,
            diff_project_b: None,
            diff_result: None,
            diff_filter: String::new(),
            diff_selected: None,
            diff_lines: Vec::new(),
            reanalyze_active: false,
            reanalyze_config: re_core::analysis::pipeline::AnalysisConfig::default(),
            user_sig_db: re_core::signatures::SignatureDatabase::new(),
            sig_filter: String::new(),
            new_sig_name: String::new(),
            new_sig_pattern: String::new(),
            new_sig_library: "user".into(),
            archive_registry: re_core::formats::archive::default_registry(),
            archive_image_registry: re_core::formats::image::default_image_registry(),
            archive_data: None,
            archive_dir: None,
            archive_format: None,
            archive_selected: None,
            archive_preview: None,
            archive_image_texture: None,
            archive_filter: String::new(),
            data_inspector: Default::default(),
            inference_filter: String::new(),
            inference_signatures: false,
            signature_conflicts_only: false,
            inference_show_rejected: false,
            inference_min_confidence: 0.0,
            inference_expanded: std::collections::HashSet::new(),
            inference_type_names: std::collections::HashMap::new(),
            pending_inference_action: None,
            source_compare_dir: None,
            source_compare_files: Vec::new(),
            source_compare_mappings: Vec::new(),
            source_compare_selected: None,
            source_compare_scroll_y: 0.0,
            tabular_data: None,
            tabular_filter: String::new(),
            tabular_sort_col: None,
            tabular_sort_asc: true,
            import_symbols_active: false,
            import_symbols_path: String::new(),
            import_symbols_preview: None,
            image_preview_slots: Vec::new(),
            image_preview_selected: None,
            image_zoom: 1.0,
            image_pan: egui::Vec2::ZERO,
            bytecode_registry: re_core::formats::bytecode::default_bytecode_registry(),
            bytecode_bytes: None,
            bytecode_opcodes: Vec::new(),
            bytecode_insns: Vec::new(),
            bytecode_format_name: None,
            class_edit_active: false,
            class_edit_target: String::new(),
            class_edit_base: String::new(),
            class_edit_vtable_label: String::new(),
            class_edit_vtable_addr: String::new(),
            plugins: {
                let mut reg = re_core::scripting::PluginRegistry::new();
                if let Some(dir) = re_core::scripting::PluginRegistry::default_user_dir() {
                    reg.set_dir(dir);
                    let _ = reg.reload_changed();
                }
                reg
            },
            plugin_jobs: Default::default(),
            plugin_runner: re_core::scripting::AsyncPluginRunner::new(),
            collab_broadcaster: None,
            collab_status: None,
            collab_dialog_active: false,
            collab_port_input: String::new(),
            last_published_undo_idx: 0,
            debugger_remote: None,
            debugger_addr_input: "127.0.0.1:1234".into(),
            debugger_regs: std::collections::HashMap::new(),
            debugger_mem_addr: "0x0".into(),
            debugger_mem_size: 64,
            debugger_mem_data: None,
            debugger_bp_input: "0x0".into(),
            debugger_last_stop: None,
            debugger_pending: None,
            pending_bp_set: None,
            debugger_active_thread: None,
            debugger_unwinder: None,
            debugger_temp_breakpoints: Vec::new(),
            debugger_bp_scope_thread: false,
            debugger_reg_edit: std::collections::HashMap::new(),
            debugger_mem_write_input: String::new(),
            debugger_attach_pid: String::new(),
            debugger_transport: re_core::project::DebugTransport::GdbRemote,
            debugger_launch_exe: String::new(),
            debugger_launch_args: String::new(),
            debugger_arch_override: None,
            debugger_profile_name: String::new(),
            debugger_profile_save_args: true,
            debugger_child: None,
            debugger_interrupt: None,
            debugger_modules: Vec::new(),
            debugger_threads: Vec::new(),
            debugger_backtrace: Vec::new(),
            debugger_backtrace_source: "",
        }
    }
}

impl SleuthreApp {
    pub(crate) fn add_toast(&mut self, kind: ToastKind, message: String) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        self.toasts.push(Toast {
            kind,
            message,
            expires_at: now + 5.0, // Default 5 seconds
        });
    }

    pub(crate) fn remember_view_address(&mut self) {
        let address = self.cursor();
        if let Some(project) = &mut self.project
            && project.memory_map.contains_address(address)
        {
            project.view_address = Some(address);
        }
    }

    pub(crate) fn load_project(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Sleuthre Project", &["slre"])
            .pick_file()
        {
            self.request_transition(crate::workspace::Transition::Load(path));
        }
    }

    pub(crate) fn load_project_from_path(&mut self, path: &std::path::Path) {
        match Project::load(path) {
            Ok(project) => {
                self.add_toast(
                    ToastKind::Success,
                    format!("Project loaded from '{}'", path.display()),
                );
                self.output
                    .push_str(&format!("Project loaded from '{}'.\n", path.display()));
                self.disasm = project.disassembler().ok();
                self.current_address = project_start_address(&project).unwrap_or_default();
                self.entropy_map = None;
                self.set_project(project);
                self.remember_loaded_project(path);
            }
            Err(e) => {
                self.add_toast(ToastKind::Error, format!("Load error: {}", e));
                self.output.push_str(&format!("Load error: {}\n", e));
            }
        }
    }

    fn set_project(&mut self, mut project: Project) {
        self.leave_focus();
        self.inference_signatures =
            project.struct_candidates.is_empty() && !project.signature_evidence.is_empty();
        self.signature_conflicts_only = false;
        self.inference_filter.clear();
        self.workspace.switcher = Default::default();
        self.workspace.closed_views.clear();
        self.workspace.layouts.clear_history();
        if project.memory_map.contains_address(self.current_address) {
            project.navigate_to(self.current_address);
        }
        self.value_probe = Default::default();
        self.replay = Default::default();
        self.triage.clone_from(&project.triage_report);
        self.reanalyze_config.extract_debug_info = project.analysis_source().is_some()
            && re_core::analysis::pipeline::AnalysisConfig::for_mode(self.analysis_mode)
                .extract_debug_info;
        self.plugin_jobs.clear();
        self.collab_broadcaster = None;
        self.collab_status = None;
        self.collab_dialog_active = false;
        self.last_published_undo_idx = 0;
        self.workspace.named = project.database_path().is_some();
        self.workspace.saved_generation = project.edit_generation();
        self.workspace.recovery_generation = None;
        self.last_edit = project.edit_generation();
        self.last_save_time = 0.0;
        self.approval_queue_open = !project.pending_actions().is_empty();
        self.restore_function_options(&project);
        self.revealed_function = None;
        self.command_bar_active = false;
        self.command_bar_input.clear();
        self.command_bar_results.clear();
        self.tag_address = None;
        self.tag_input.clear();
        self.import_symbols_active = false;
        self.class_edit_active = false;
        self.reanalyze_active = false;
        self.address_index = crate::views::preview::AddressIndex::new(&project);
        self.project = Some(project);
        self.debugger_unwinder = None;
        self.deferred_tab = None;
        self.compare_requested = None;
        self.graph_view = Default::default();
        self.call_graph_view = Default::default();
        self.workspace.layouts.dialog = None;
        if !self.workspace.layouts.pending_restore
            && self.dock_state.iter_all_tabs().next().is_none()
        {
            self.focus_or_open_tab(Tab::Disassembly);
        }
        self.merge_dialog = None;
        self.pseudocode_dialog = None;
        self.listing_dialog = None;
        self.raw_dialog = None;
        self.pending_triage_finding = None;
        self.hex_selected_addr = None;
        self.plugin_findings.clear();
        self.cached_func_list_dirty = true;
        self.rename_address = None;
        self.comment_address = None;
        self.bookmark_address = None;
        self.reset_xrefs();
        self.string_browser = Default::default();
        self.import_browser = Default::default();
        self.export_browser = Default::default();
        self.hex_view = Default::default();
        self.search = Default::default();
        self.edit_history = Default::default();
        self.structures = Default::default();
        self.data_inspector = Default::default();
        self.annotations = Default::default();
        self.locations = Default::default();
        self.reset_navigation_views();
    }

    pub(crate) fn cursor(&self) -> u64 {
        self.focused_address.unwrap_or(self.current_address)
    }

    /// An unknown function end must not extend across segments or into data.
    pub(crate) fn function_at_cursor(&self) -> Option<u64> {
        let p = self.project.as_ref()?;
        let cursor = self.cursor();
        let segment = p.memory_map.segment_at(cursor)?;
        if !p.is_code_address(cursor) {
            return None;
        }
        p.functions
            .find_function_containing(cursor)
            .filter(|&start| start >= segment.start)
    }

    pub(crate) fn code_target(&self) -> Option<u64> {
        let address = self.selected_address()?;
        self.project
            .as_ref()?
            .is_code_address(address)
            .then(|| self.function_at_cursor().unwrap_or(address))
    }

    pub(crate) fn select_instruction(&mut self, address: u64) {
        self.focused_address = Some(address);
        // An explicit re-selection also locates the row after manual scrolling.
        self.revealed_graph = None;
        self.revealed_pseudocode = None;
        self.hex_selected_addr = None;
        self.hex_view.clear_selection();
        self.hex_evidence = None;
        self.scroll_to_evidence = true;
    }

    /// Selecting a row in another code view should keep the listing and history intact.
    pub(crate) fn select_and_reveal_instruction(&mut self, address: u64) {
        if self.disasm_cache_base != self.current_address
            || self
                .disasm_cache
                .binary_search_by_key(&address, |insn| insn.address)
                .is_err()
        {
            self.current_address = address;
        }
        self.select_instruction(address);
        self.reveal_disassembly = true;
    }

    pub(crate) fn reset_navigation_views(&mut self) {
        self.revealed_graph = None;
        self.reveal_disassembly = false;
        self.revealed_pseudocode = None;
        self.hex_view.clear_selection();
        self.hex_evidence = None;
        self.hex_selected_addr = None;
        self.scroll_to_evidence = true;
        self.focused_address = None;
        self.disasm_cache_base = u64::MAX;
        self.disasm_cache.clear();
        self.current_cfg = None;
        self.cfg_target = None;
        self.decompiled_code = Default::default();
        self.decompiled_target = None;
    }

    pub(crate) fn ensure_cfg(&mut self) {
        let target = self.code_target();
        if self.cfg_target == target {
            return;
        }
        // A raw snippet has no function record. Keep its graph while selecting
        // instructions already in it, including branches back to earlier blocks.
        if let Some(address) = self.focused_address
            && target == Some(address)
            && self.function_at_cursor().is_none()
            && self.current_cfg.as_ref().is_some_and(|cfg| {
                cfg.graph
                    .node_weights()
                    .any(|block| block.instructions.contains(&address))
            })
        {
            return;
        }
        self.revealed_graph = None;
        self.cfg_target = target;
        self.current_cfg = None;
        if let (Some(project), Some(disasm), Some(entry)) = (&self.project, &self.disasm, target) {
            let mut cfg = ControlFlowGraph::new();
            if cfg
                .build_filtered(&project.memory_map, disasm, entry, |a, b| {
                    project.accepts_instruction(entry, a, b)
                })
                .is_ok()
            {
                self.current_cfg = Some(cfg);
            }
        }
    }

    pub(crate) fn jump_to(&mut self, destination: u64) {
        self.follow_reference(self.cursor(), destination);
    }

    pub(crate) fn selected_address(&self) -> Option<u64> {
        let address = self.focused_address.unwrap_or(self.current_address);
        self.project
            .as_ref()?
            .memory_map
            .contains_address(address)
            .then_some(address)
    }

    pub(crate) fn follow_reference(&mut self, origin: u64, destination: u64) {
        let Some(project) = &mut self.project else {
            return;
        };
        let current = project
            .nav_history
            .get(..project.nav_position)
            .and_then(|history| history.last());
        if current != Some(&origin) {
            project.navigate_to(origin);
        }
        if destination != origin {
            project.navigate_to(destination);
        }
        self.current_address = destination;
        self.reset_navigation_views();
    }

    pub(crate) fn open_rename(&mut self, address: u64) {
        let Some(start) = self
            .function_at_cursor()
            .filter(|_| address == self.cursor())
            .or_else(|| {
                self.project
                    .as_ref()?
                    .functions
                    .functions
                    .contains_key(&address)
                    .then_some(address)
            })
        else {
            self.add_toast(ToastKind::Warning, "Select a function to rename.".into());
            return;
        };
        self.rename_address = Some(start);
        self.rename_input = self
            .project
            .as_ref()
            .and_then(|p| p.functions.functions.get(&start))
            .map(|f| f.name.clone())
            .unwrap_or_default();
        self.edit_focus = true;
    }

    pub(crate) fn open_comment(&mut self, address: u64) {
        if self.comment_address.is_some() {
            return;
        }
        self.comment_address = Some(address);
        self.edit_focus = true;
        self.comment_input = self
            .project
            .as_ref()
            .and_then(|project| project.comments.get(&address))
            .cloned()
            .unwrap_or_default();
    }

    pub(crate) fn decompile_current_function(&mut self) {
        let target = self.code_target();
        if target.is_some() && target == self.decompiled_target {
            return;
        }
        // Raw code can have no function record. Selecting a mapped statement
        // inside that snippet should keep the existing decompilation visible.
        if self.decompiled_target.is_some()
            && self.focused_address.is_some()
            && let Some(address) = target
            && address == self.cursor()
            && self.function_at_cursor().is_none()
            && self.decompiled_code.annotations.iter().any(|a| {
                matches!(a.kind,
                re_core::il::hlil::AnnotationKind::Instruction(origin)
                | re_core::il::hlil::AnnotationKind::Argument { definition: origin, .. } if origin == address) || matches!(&a.kind,re_core::il::hlil::AnnotationKind::Expression{producers,..} if producers.contains(&address))
            })
        {
            return;
        }
        self.decompiled_target = target;
        self.revealed_pseudocode = None;
        self.decompiled_code = Default::default();
        let (Some(project), Some(disasm), Some(entry)) = (&mut self.project, &self.disasm, target)
        else {
            return;
        };
        if let Some(cached) = project.cached_decompilation(entry) {
            self.decompiled_code = cached.clone();
            return;
        }
        match project.decompile_at(disasm, entry) {
            Ok(code) => self.decompiled_code = code,
            Err(error) => self.decompiled_code.text = error.to_string(),
        }
    }

    pub(crate) fn run_ai_naming_heuristics(&mut self) {
        let current_addr = self.function_at_cursor().unwrap_or_else(|| self.cursor());
        let mut toast = None;
        if let Some(ref mut project) = self.project {
            let sig_db = re_core::signatures::SignatureDatabase::builtin(project.arch);
            let mut queued = 0;
            for hit in sig_db.scan(&project.memory_map) {
                let Some(func) = project.functions.get_function(hit.address) else {
                    continue;
                };
                if !func.name.starts_with("sub_") && !func.name.starts_with("fcn_") {
                    continue;
                }
                let proposal = PendingAction {
                    id: Uuid::new_v4(),
                    kind: ActionKind::Rename {
                        address: hit.address,
                        old_name: func.name.clone(),
                        new_name: hit.signature_name,
                    },
                    rationale: format!("Signature match in {}", hit.library),
                    confidence: None,
                    origin: re_core::project::ProposalOrigin::Analysis,
                };
                if let Err(e) = project.enqueue_proposal(proposal) {
                    self.add_toast(ToastKind::Warning, e.to_string());
                    return;
                }
                self.approval_queue_open = true;
                queued += 1;
            }
            if queued > 0 {
                toast = Some((
                    ToastKind::Success,
                    format!("Proposed {queued} library names."),
                ));
            }

            // Only suggest a name for a real function referencing the string.
            if let Some(func) = project.functions.get_function(current_addr)
                && let Some(s) = project.strings.strings.iter().find(|s| {
                    (s.value.contains("Bink") || s.value.contains("Smack"))
                        && project
                            .xrefs
                            .to_address_xrefs
                            .get(&s.address)
                            .is_some_and(|refs| {
                                refs.iter().any(|r| {
                                    r.from_address >= current_addr
                                        && func.end_address.is_some_and(|end| r.from_address < end)
                                })
                            })
                })
            {
                if let Err(e) = project.enqueue_proposal(PendingAction {
                    id: Uuid::new_v4(),
                    kind: ActionKind::Rename {
                        address: current_addr,
                        new_name: "decode_bink_frame".to_string(),
                        old_name: func.name.clone(),
                    },
                    rationale: format!(
                        "Function at {:X} references string '{}'",
                        current_addr, s.value
                    ),
                    confidence: Some(0.9),
                    origin: re_core::project::ProposalOrigin::Analysis,
                }) {
                    self.add_toast(ToastKind::Warning, e.to_string());
                    return;
                }
                self.approval_queue_open = true;
            }
        }

        if let Some((kind, msg)) = toast {
            self.add_toast(kind, msg);
        }
    }

    pub(crate) fn any_modal_active(&self) -> bool {
        self.workspace.pending.is_some()
            || self.workspace.switcher.active()
            || self.workspace.layouts.dialog.is_some()
            || self.is_loading()
            || self.structures.editing(self.active_tab)
            || self.reanalyze_active
            || self.data_inspector.editing()
            || self.import_symbols_active
            || self.class_edit_active
            || self.collab_dialog_active
            || self.workspace.show_shortcuts
            || self.merge_dialog.is_some()
            || self.pseudocode_dialog.is_some()
            || self.listing_dialog.is_some()
            || self.raw_dialog.is_some()
            || self.rename_address.is_some()
            || self.comment_address.is_some()
            || self.xref_address.is_some()
            || self.approval_queue_open
            || self.goto_active
            || self.bookmark_address.is_some()
            || self.search.active
            || self.annotations.active
            || self.locations.active
            || self.tag_address.is_some()
    }

    pub(crate) fn focus_or_open_tab(&mut self, tab: Tab) {
        if self.workspace.focus_origin.is_some() {
            self.active_tab = tab;
            return;
        }
        self.workspace.closed_views.retain(|view| view.tab != tab);
        if let Some(path) = self.dock_state.find_tab(&tab) {
            self.dock_state
                .set_focused_node_and_surface(path.node_path());
            let _ = self.dock_state.set_active_tab(path);
        } else {
            self.dock_state.push_to_focused_leaf(tab);
        }
        self.active_tab = tab;
    }
}

fn project_start_address(project: &Project) -> Option<u64> {
    project
        .view_address
        .or_else(|| {
            let mut mapped = project
                .functions
                .functions
                .values()
                .filter(|function| project.memory_map.is_executable(function.start_address));
            mapped
                .clone()
                .find(|function| matches!(function.name.as_str(), "main" | "_main" | "_start"))
                .or_else(|| mapped.next())
                .map(|function| function.start_address)
        })
        .or_else(|| {
            let segments = &project.memory_map.segments;
            segments
                .iter()
                .find(|segment| {
                    segment
                        .permissions
                        .contains(re_core::memory::Permissions::EXECUTE)
                })
                .or_else(|| segments.first())
                .map(|segment| segment.start)
        })
}

#[cfg(test)]
mod tests;
