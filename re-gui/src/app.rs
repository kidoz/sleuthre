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
    /// High-water mark of `project.undo_stack` indices already published over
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

/// Best-effort extraction of a panic payload's message for user display.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".into())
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

    pub(crate) fn open_binary(&mut self, ctx: &eframe::egui::Context) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Executables", &["elf", "exe", "dll", "so", "bin", "pe"])
            .pick_file()
        else {
            return;
        };

        self.start_file_load(ctx, path, re_core::loader::load_binary_from_bytes);
    }

    pub(crate) fn start_file_load(
        &mut self,
        ctx: &egui::Context,
        path: std::path::PathBuf,
        load: impl FnOnce(&[u8]) -> re_core::Result<re_core::loader::LoadedBinary> + Send + 'static,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx_clone = ctx.clone();
        let mode = self.analysis_mode;
        let cancellation = AnalysisCancellation::new();
        let worker_cancellation = cancellation.clone();

        std::thread::spawn(move || {
            // Hostile binaries can still find panics in analysis; a panic
            // must not unwind past this thread without a Done message, or
            // the UI stays wedged in the loading state.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                re_core::analysis::pipeline::analyze_file_with_triage(
                    &path,
                    mode,
                    Some(&worker_cancellation),
                    |stage| {
                        let _ = tx.send(LoadProgress::Stage(stage.to_string()));
                        ctx_clone.request_repaint();
                    },
                    load,
                )
            }));
            let payload = match result {
                Ok(r) => r.map(Box::new).map_err(|e| e.to_string()),
                Err(p) => Err(format!("analysis panicked: {}", panic_message(&p))),
            };
            let _ = tx.send(LoadProgress::Done(payload));
            ctx_clone.request_repaint();
        });

        self.load_receiver = Some(rx);
        self.load_stage = Some(format!("Loading with {} analysis...", self.analysis_mode));
        self.load_cancel = Some(cancellation);
    }

    /// Poll the background loader for progress/completion.
    pub(crate) fn poll_load(&mut self) {
        let Some(ref rx) = self.load_receiver else {
            return;
        };

        loop {
            let msg = match rx.try_recv() {
                Ok(msg) => msg,
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    // Worker died without a Done message — clear the loading
                    // state instead of showing the spinner forever.
                    self.add_toast(ToastKind::Error, "Load worker died unexpectedly.".into());
                    self.load_receiver = None;
                    self.load_stage = None;
                    self.load_cancel = None;
                    return;
                }
            };
            match msg {
                LoadProgress::Stage(s) => {
                    self.load_stage = Some(s);
                }
                LoadProgress::Done(Ok(result)) => {
                    self.raw_dialog = None;
                    if self.has_edits() {
                        self.request_transition(crate::workspace::Transition::Replace(result));
                    } else {
                        self.install_analysis(*result);
                    }
                    self.load_receiver = None;
                    self.load_stage = None;
                    self.load_cancel = None;
                    return;
                }
                LoadProgress::Done(Err(e)) => {
                    if let Some(dialog) = &mut self.raw_dialog {
                        dialog.error = Some(e.clone());
                    }
                    if e.contains("Analysis cancelled") {
                        self.add_toast(ToastKind::Warning, "Analysis cancelled.".into());
                        self.output.push_str("Analysis cancelled.\n");
                    } else {
                        self.add_toast(ToastKind::Error, format!("Load error: {}", e));
                        self.output.push_str(&format!("Error: {}\n", e));
                    }
                    self.load_receiver = None;
                    self.load_stage = None;
                    self.load_cancel = None;
                    return;
                }
            }
        }
    }

    pub(crate) fn start_reanalysis(&mut self, ctx: &eframe::egui::Context) {
        if self.project.is_none() || self.is_loading() {
            return;
        }

        self.leave_focus();
        let Some(mut project) = self.project.take() else {
            return;
        };
        let config = self.reanalyze_config.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx_clone = ctx.clone();
        let cancellation = AnalysisCancellation::new();
        let worker_cancellation = cancellation.clone();

        std::thread::spawn(move || {
            // The user's project (with all annotations) moved into this
            // thread — a panic in analysis must not destroy it. catch_unwind
            // borrows `project` mutably, so even on panic we still own it
            // afterwards and can ship it back (possibly part-analyzed, but
            // alive) instead of dropping it and wedging the loading state.
            let analysis = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                re_core::analysis::pipeline::reanalyze_with_cancellation(
                    &mut project,
                    &config,
                    Some(&worker_cancellation),
                    |stage| {
                        let _ = tx.send(ReanalysisProgress::Stage(stage.to_string()));
                        ctx_clone.request_repaint();
                    },
                )
            }));
            let findings = match analysis {
                Ok(r) => r.map_err(|e| e.to_string()),
                Err(p) => Err(format!("re-analysis panicked: {}", panic_message(&p))),
            };

            let _ = tx.send(ReanalysisProgress::Done {
                project: Box::new(project),
                findings,
            });
            ctx_clone.request_repaint();
        });

        self.reanalysis_receiver = Some(rx);
        self.load_stage = Some("Re-analyzing...".into());
        self.load_cancel = Some(cancellation);
    }

    /// Poll the background re-analysis worker for progress/completion.
    pub(crate) fn poll_reanalysis(&mut self) {
        let Some(ref rx) = self.reanalysis_receiver else {
            return;
        };

        loop {
            let msg = match rx.try_recv() {
                Ok(msg) => msg,
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    // Should be unreachable now that the worker catches
                    // panics, but never leave the UI wedged if it happens.
                    self.add_toast(
                        ToastKind::Error,
                        "Re-analysis worker died unexpectedly.".into(),
                    );
                    self.reanalysis_receiver = None;
                    self.load_stage = None;
                    self.load_cancel = None;
                    return;
                }
            };
            match msg {
                ReanalysisProgress::Stage(s) => {
                    self.load_stage = Some(s);
                }
                ReanalysisProgress::Done { project, findings } => {
                    let mut project = *project;
                    project.mark_edited();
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
                    self.address_index = crate::views::preview::AddressIndex::new(&project);
                    self.project = Some(project);
                    self.disasm = self
                        .project
                        .as_ref()
                        .and_then(|project| project.disassembler().ok());
                    match findings {
                        Ok(findings) => {
                            self.plugin_findings = findings;
                            self.add_toast(ToastKind::Success, "Re-analysis complete.".into());
                        }
                        Err(e) if e.contains("Analysis cancelled") => {
                            self.add_toast(ToastKind::Warning, "Re-analysis cancelled.".into());
                            self.output.push_str("Re-analysis cancelled.\n");
                        }
                        Err(e) => {
                            self.add_toast(ToastKind::Error, format!("Re-analysis error: {}", e));
                            self.output.push_str(&format!("Re-analysis error: {}\n", e));
                        }
                    }
                    self.cached_func_list_dirty = true;
                    self.reset_navigation_views();
                    self.reanalysis_receiver = None;
                    self.load_stage = None;
                    self.load_cancel = None;
                    return;
                }
            }
        }
    }

    pub(crate) fn is_loading(&self) -> bool {
        self.load_receiver.is_some() || self.reanalysis_receiver.is_some()
    }

    pub(crate) fn install_analysis(
        &mut self,
        result: (re_core::analysis::pipeline::AnalysisResult, TriageReport),
    ) {
        let (mut result, report) = result;
        // Create a fresh Disassembler on the main thread
        // (Capstone is !Send so it cannot come from the worker)
        self.disasm = result.project.disassembler().ok();
        self.current_address = project_start_address(&result.project).unwrap_or(result.entry_point);
        if !result.findings.is_empty() {
            self.add_toast(
                ToastKind::Success,
                format!("Analysis found {} items", result.findings.len()),
            );
        }
        self.add_toast(
            ToastKind::Success,
            format!("Loaded '{}'", result.project.name),
        );
        self.output.push_str(&result.summary);
        self.output.push('\n');
        result.project.triage_report = Some(std::sync::Arc::new(report));
        self.set_project(result.project);
        self.plugin_findings = result.findings;
        // Compute entropy map
        if let Some(ref project) = self.project {
            self.entropy_map = Some(re_core::analysis::entropy::compute_entropy_map(
                &project.memory_map,
                256,
                256,
            ));
        }
        // Build the DWARF stack-unwinder from the binary so the
        // debugger panel can walk frames without requiring frame
        // pointers. Best-effort: a binary without `.eh_frame`
        // simply leaves the option as `None`.
        self.debugger_unwinder = None;
        if let Some(ref project) = self.project
            && project.raw_mapping.is_none()
            && let Ok(bytes) = re_core::loader::read_binary(&project.path)
        {
            self.debugger_unwinder = re_core::debuginfo::unwind::StackUnwinder::from_bytes(&bytes);
        }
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
        self.plugin_jobs.clear();
        self.collab_broadcaster = None;
        self.collab_status = None;
        self.collab_dialog_active = false;
        self.last_published_undo_idx = 0;
        self.workspace.named = project.database_path().is_some();
        self.workspace.saved_generation = project.edit_generation();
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
        if let Some(cached) = project.decompilation_cache.get(&entry) {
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
mod tests {
    use super::*;

    fn fixture() -> SleuthreApp {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../re-core/tests/fixtures/triage.pe");
        let result = re_core::analysis::pipeline::analyze_binary_with_triage(
            &path,
            AnalysisMode::Normal,
            None,
            |_| {},
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(LoadProgress::Done(Ok(Box::new(result)))).unwrap();
        let mut app = SleuthreApp::default();
        app.load_receiver = Some(rx);
        app.poll_load();
        app
    }

    fn draw(
        app: &mut SleuthreApp,
        ctx: &egui::Context,
        width: f32,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        use eframe::App;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, 560.0),
            )),
            events,
            ..Default::default()
        };
        let mut frame = eframe::Frame::_new_kittest();
        let mut output = ctx.run_ui(input, |ui| app.ui(ui, &mut frame));
        output.textures_delta.clear();
        output
    }

    fn click(app: &mut SleuthreApp, ctx: &egui::Context, text: &str) {
        click_at_width(app, ctx, 800.0, text);
    }

    fn click_at_width(app: &mut SleuthreApp, ctx: &egui::Context, width: f32, text: &str) {
        draw(app, ctx, width, vec![]);
        let frame = draw(app, ctx, width, vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == text => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {text}"));
        click_at(app, ctx, width, pos);
    }

    fn click_at(app: &mut SleuthreApp, ctx: &egui::Context, width: f32, pos: egui::Pos2) {
        for pressed in [true, false] {
            draw(
                app,
                ctx,
                width,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        pressed,
                        button: egui::PointerButton::Primary,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
    }

    #[test]
    fn symbol_and_string_links_open_the_selected_address() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        crate::setup_fonts(&ctx);
        app.focus_or_open_tab(Tab::Imports);
        click(&mut app, &ctx, "OutputDebugStringA");
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert_eq!(app.cursor(), 0x140003038);
        app.focus_or_open_tab(Tab::Strings);
        // Byte 80 is inside a multi-byte character.
        app.project.as_mut().unwrap().strings.strings[0].value = format!("{}界", "a".repeat(79));
        click(&mut app, &ctx, "14000304A");
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.cursor(), 0x14000304a);
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(0x140003038)
        );
    }

    #[test]
    fn symbol_groups_and_xrefs_follow_the_preview_without_moving_the_cursor() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        app.project
            .as_mut()
            .unwrap()
            .imports
            .push(re_core::loader::Import {
                name: "MessageBoxW".into(),
                library: "USER32.dll".into(),
                address: 0x140003088,
            });
        app.focus_or_open_tab(Tab::Imports);
        click(&mut app, &ctx, "▼   KERNEL32.dll");
        let folded = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&folded, "OutputDebugStringA").is_none());
        assert!(graph_text(&folded, "MessageBoxW").is_some());
        click(&mut app, &ctx, "Expand all");
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowUp)]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::X)]);
        assert_eq!(app.xref_address, Some(0x140003038));
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        click(&mut app, &ctx, "Referenced");
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "1 of 2 imports").is_some());
        assert!(graph_text(&frame, "MessageBoxW").is_none());
        let source = graph_text(&frame, "14000100B  call").unwrap();
        click_at(&mut app, &ctx, 800.0, source + egui::vec2(12.0, 6.0));
        assert_eq!(app.cursor(), 0x14000100b);
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(0x140003038)
        );
    }

    #[test]
    fn symbol_search_uses_export_sections_and_does_not_consume_typed_x() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.project.as_mut().unwrap().exports = vec![
            re_core::loader::Export {
                name: "Initialize".into(),
                address: 0x140001004,
            },
            re_core::loader::Export {
                name: "Constants".into(),
                address: 0x140002000,
            },
        ];
        app.focus_or_open_tab(Tab::Exports);
        draw(&mut app, &ctx, 1100.0, vec![]);
        let frame = draw(&mut app, &ctx, 1100.0, vec![]);
        let input = graph_text(&frame, "Name, section").unwrap();
        click_at(&mut app, &ctx, 1100.0, input + egui::vec2(12.0, 6.0));
        let result = draw(
            &mut app,
            &ctx,
            1100.0,
            vec![press(egui::Key::X), egui::Event::Text(".TeXt".into())],
        );
        assert!(app.xref_address.is_none());
        assert!(graph_text(&result, "1 of 2 exports").is_some());
        assert!(graph_text(&result, "Constants").is_none());
        draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert_eq!(app.cursor(), 0x140001004);
    }

    #[test]
    fn symbol_preview_does_not_open_unresolved_or_unmapped_imports() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        app.project.as_mut().unwrap().imports = [0, u64::MAX]
            .into_iter()
            .map(|address| re_core::loader::Import {
                name: format!("unknown_{address:X}"),
                library: String::new(),
                address,
            })
            .collect();
        app.focus_or_open_tab(Tab::Imports);
        click(&mut app, &ctx, "unknown_0");
        for key in [
            egui::Key::Enter,
            egui::Key::X,
            egui::Key::ArrowDown,
            egui::Key::Enter,
            egui::Key::X,
        ] {
            let frame = draw(&mut app, &ctx, 800.0, vec![press(key)]);
            assert!(graph_text(&frame, "No mapped address").is_some());
            assert!(graph_text(&frame, "Group by library").is_none());
            assert_eq!(app.active_tab, Tab::Imports);
            assert!(app.xref_address.is_none());
            assert_eq!(app.cursor(), origin);
        }
    }

    #[test]
    fn symbol_sort_and_filter_controls_handle_library_names_and_hex_addresses() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.project
            .as_mut()
            .unwrap()
            .imports
            .push(re_core::loader::Import {
                name: "Alpha".into(),
                library: "USER32.dll".into(),
                address: 0x140003080,
            });
        app.focus_or_open_tab(Tab::Imports);
        click(&mut app, &ctx, "Group by library");
        let width = 1150.0;
        let frame = draw(&mut app, &ctx, width, vec![]);
        let column = |frame: &egui::FullOutput, title: &str| {
            frame
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == title && t.pos.x > 350.0 => {
                        Some(t.visual_bounding_rect().center())
                    }
                    _ => None,
                })
                .unwrap()
        };
        click_at(&mut app, &ctx, width, column(&frame, "Name"));
        let sorted = draw(&mut app, &ctx, width, vec![]);
        assert!(
            graph_text(&sorted, "Alpha").unwrap().y
                < graph_text(&sorted, "OutputDebugStringA").unwrap().y
        );
        click_at(&mut app, &ctx, width, column(&sorted, "Xrefs"));
        let sorted = draw(&mut app, &ctx, width, vec![]);
        assert!(
            graph_text(&sorted, "OutputDebugStringA").unwrap().y
                < graph_text(&sorted, "Alpha").unwrap().y
        );
        let input = graph_text(&sorted, "Name, library").unwrap();
        click_at(&mut app, &ctx, width, input + egui::vec2(12.0, 6.0));
        let frame = draw(
            &mut app,
            &ctx,
            width,
            vec![egui::Event::Text("user32".into())],
        );
        assert!(graph_text(&frame, "Alpha").is_some());
        assert!(graph_text(&frame, "OutputDebugStringA").is_none());
        draw(&mut app, &ctx, width, vec![press(egui::Key::Escape)]);
        let frame = draw(
            &mut app,
            &ctx,
            width,
            vec![egui::Event::Text("0X140003038".into())],
        );
        assert!(graph_text(&frame, "OutputDebugStringA").is_some());
        assert!(graph_text(&frame, "Alpha").is_none());
        let clear = graph_text(&frame, "Clear filters").unwrap();
        click_at(&mut app, &ctx, width, clear + egui::vec2(12.0, 6.0));
        let cleared = draw(&mut app, &ctx, width, vec![]);
        assert!(graph_text(&cleared, "Alpha").is_some());
    }

    #[test]
    fn strings_preview_follows_keys_and_opens_references_at_the_preview_address() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        app.focus_or_open_tab(Tab::Strings);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::X)]);
        assert_eq!(app.xref_address, Some(0x14000304a));
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(app.xref_address.is_none());
        click(&mut app, &ctx, "Referenced");
        click(&mut app, &ctx, "Xrefs (2)");
        assert_eq!(app.xref_address, Some(0x140002000));
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert_eq!(app.cursor(), 0x140001004);
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(0x140002000)
        );
    }

    #[test]
    fn strings_search_handles_typed_shortcuts_and_enter_opens_the_match_in_hex() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::Strings);
        let width = 1280.0;
        draw(&mut app, &ctx, width, vec![]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        let input = graph_text(&frame, "Search strings").unwrap();
        click_at(&mut app, &ctx, width, input + egui::vec2(12.0, 6.0));
        let single = draw(
            &mut app,
            &ctx,
            width,
            vec![press(egui::Key::X), egui::Event::Text("x".into())],
        );
        assert!(app.xref_address.is_none());
        assert!(graph_text(&single, "1 of 3 strings").is_some()); // fixture
        let none = draw(&mut app, &ctx, width, vec![egui::Event::Text("x".into())]);
        assert!(graph_text(&none, "No matching strings").is_some());
        draw(&mut app, &ctx, width, vec![press(egui::Key::Escape)]);
        let matched = draw(
            &mut app,
            &ctx,
            width,
            vec![egui::Event::Text("tRiAge".into())],
        );
        assert!(graph_text(&matched, "1 of 3 strings").is_some());
        draw(&mut app, &ctx, width, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.cursor(), 0x140002000);
    }

    #[test]
    fn strings_encoding_and_sort_controls_update_the_visible_rows() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::Strings);
        click(&mut app, &ctx, "All encodings");
        click(&mut app, &ctx, "UTF-16 BE");
        let filtered = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&filtered, "No matching strings").is_some());
        click(&mut app, &ctx, "Clear filters");
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        let address_header = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.pos.x > 350.0 && t.galley.text() == "Address ↑" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        click_at(&mut app, &ctx, 800.0, address_header);
        let sorted = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(
            graph_text(&sorted, "140003064").unwrap().y
                < graph_text(&sorted, "140002000").unwrap().y
        );
        click(&mut app, &ctx, "sleuthre triage fixture");
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.cursor(), 0x140002000);
    }

    fn structures_fixture() -> SleuthreApp {
        use re_core::types::{CompoundType, StructField, parse_type_str};
        let mut app = fixture();
        let p = app.project.as_mut().unwrap();
        p.types.add_type(CompoundType::Struct {
            name: "Header".into(),
            size: 12,
            fields: [("id", 0, "uint32_t"), ("résumé", 4, "char*")]
                .into_iter()
                .map(|(name, offset, ty)| StructField {
                    name: name.into(),
                    offset,
                    type_ref: parse_type_str(ty),
                    bit_size: None,
                    bit_offset: None,
                })
                .collect(),
        });
        p.types.add_type(CompoundType::Enum {
            name: "Mode".into(),
            size: 4,
            variants: vec![("Visible".into(), 1)],
        });
        p.add_struct_overlay(re_core::project::StructOverlay {
            address: 0x140002000,
            type_name: "Header".into(),
            count: 1,
            label: "sample".into(),
        });
        app.focus_or_open_tab(Tab::Structures);
        app
    }

    #[test]
    fn structures_filter_expands_matched_field_and_hex_jump_preserves_origin() {
        let mut app = structures_fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        click(&mut app, &ctx, "Find type, field, variant or offset…");
        let filtered = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("RÉSUMÉ".into())],
        );
        assert!(graph_text(&filtered, "1 of 2 types").is_some());
        assert!(graph_text(&filtered, "Overlay + 0x4").is_some());
        assert!(graph_text(&filtered, "74 68 72 65").is_some());
        assert_eq!(app.cursor(), origin);
        click(&mut app, &ctx, "140002004");
        draw(&mut app, &ctx, 800.0, vec![]);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.cursor(), 0x140002004);
        assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
    }

    #[test]
    fn signature_badge_opens_scored_evidence_and_filters_conflicts() {
        use re_core::analysis::type_propagation::{SignatureAnchor, SignatureEvidence};
        use re_core::types::SignatureSource;
        let mut app = fixture();
        let ctx = egui::Context::default();
        let entry = 0x140001000;
        let width = 1280.;
        let anchor = SignatureAnchor {
            function: entry + 32,
            parameter: None,
            source: Some(SignatureSource::Manual),
            type_name: "uint32_t".into(),
            promoted_to: None,
        };
        let row = SignatureEvidence {
            parameter: None,
            confidence: 90,
            transfers: 1,
            sources: 1,
            anchor: anchor.clone(),
            conflict: None,
            applied: true,
        };
        app.project.as_mut().unwrap().signature_evidence.insert(
            entry,
            vec![
                row.clone(),
                SignatureEvidence {
                    parameter: Some(1),
                    anchor: SignatureAnchor {
                        parameter: Some(0),
                        type_name: "int8_t".into(),
                        promoted_to: Some("int32_t".into()),
                        ..anchor.clone()
                    },
                    ..row.clone()
                },
                SignatureEvidence {
                    parameter: Some(0),
                    confidence: 0,
                    sources: 2,
                    applied: false,
                    conflict: Some(SignatureAnchor {
                        type_name: "char*".into(),
                        function: entry + 64,
                        ..anchor
                    }),
                    ..row
                },
            ],
        );
        app.current_address = entry;
        app.focus_or_open_tab(Tab::Decompiler);
        click_at_width(&mut app, &ctx, width, "⚠ signature conflict");
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert_eq!(app.active_tab, Tab::InferenceEvidence);
        assert!(app.inference_signatures);
        assert_eq!(app.inference_filter, format!("{entry:#x}"));
        assert!(graph_text(&frame, "90/100").is_some());
        assert!(graph_text(&frame, "int8_t → int32_t · manual 0x140001020 arg0").is_some());
        assert!(graph_text(&frame, "uint32_t · manual 0x140001020 return vs char*").is_some());
        click_at_width(&mut app, &ctx, width, "Conflicts only");
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert!(graph_text(&frame, "90/100").is_none());
        assert!(graph_text(&frame, "arg0").is_some());
        click_at_width(&mut app, &ctx, width, "Open 0x140001000");
        draw(&mut app, &ctx, width, vec![]);
        assert_eq!(app.active_tab, Tab::Decompiler);
        assert_eq!(app.current_address, entry);
    }

    #[test]
    fn grouped_layout_preview_and_edit_select_the_correct_union_view() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let entry = 0x140001000;
        let width = 1280.;
        let p = app.project.as_mut().unwrap();
        let bytes = [0x89, 0x11, 0x66, 0x89, 0x11, 0xc3];
        p.memory_map.write_data(entry, &bytes).unwrap();
        p.edit_function(
            entry,
            re_core::project::FunctionChange::Resize(entry + bytes.len() as u64),
        )
        .unwrap();
        p.struct_candidates = re_core::analysis::struct_inference::infer_struct_candidates(
            &p.memory_map,
            &p.functions,
            p.arch,
        );
        p.struct_candidates.retain(|c| c.function == entry);
        let key = (entry, "rcx".into());
        app.inference_expanded.insert(key.clone());
        app.inference_type_names.insert(key.clone(), "A".repeat(64));
        app.focus_or_open_tab(Tab::InferenceEvidence);
        draw(&mut app, &ctx, width, vec![]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert!(graph_text(&frame, "Suggested layout").is_some());
        assert!(graph_text(&frame, "Accept grouped layout").is_none());
        app.inference_type_names.insert(key, String::new());
        draw(&mut app, &ctx, width, vec![]);
        click_at_width(&mut app, &ctx, width, "Accept grouped layout");
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert!(graph_text(&frame, "view_0.u16").is_some());
        assert!(graph_text(&frame, "view_0.u32").is_some());
        click_at_width(&mut app, &ctx, width, "Edit field");
        assert_eq!(app.active_tab, Tab::Structures);
        draw(&mut app, &ctx, width, vec![]);
        draw(&mut app, &ctx, width, vec![egui::Event::Text("low".into())]);
        click_at_width(&mut app, &ctx, width, "Save field");
        let p = app.project.as_mut().unwrap();
        let ds = p.disassembler().unwrap();
        let code = p.decompile_at(&ds, entry).unwrap().text;
        assert!(
            code.contains("->view_0.low =") && code.contains("->view_0.u32 ="),
            "{code}"
        );
        p.undo().unwrap();
        assert!(
            p.decompile_at(&ds, entry)
                .unwrap()
                .text
                .contains("->view_0.u16")
        );
    }

    #[test]
    fn edit_a_recovered_member_from_the_evidence_panel() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let entry = 0x140001000;
        let width = 1280.;
        let p = app.project.as_mut().unwrap();
        let bytes = [0x8b, 1, 0x89, 0x41, 8, 0xc3];
        p.memory_map.write_data(entry, &bytes).unwrap();
        p.edit_function(
            entry,
            re_core::project::FunctionChange::Resize(entry + bytes.len() as u64),
        )
        .unwrap();
        p.struct_candidates = re_core::analysis::struct_inference::infer_struct_candidates(
            &p.memory_map,
            &p.functions,
            p.arch,
        );
        p.struct_candidates.retain(|c| c.function == entry);
        app.inference_expanded.insert((entry, "rcx".into()));
        app.focus_or_open_tab(Tab::InferenceEvidence);
        click_at_width(&mut app, &ctx, width, "Accept");
        click_at_width(&mut app, &ctx, width, "Edit field");
        assert_eq!(app.active_tab, Tab::Structures);
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert!(graph_text(&frame, "Save field").is_some());
        draw(
            &mut app,
            &ctx,
            width,
            vec![egui::Event::Text("total".into())],
        );
        click_at_width(&mut app, &ctx, width, "Save field");
        let p = app.project.as_mut().unwrap();
        let ds = p.disassembler().unwrap();
        let code = p.decompile_at(&ds, entry).unwrap().text;
        assert!(
            code.contains("->total") && code.contains("->field_8 ="),
            "{code}"
        );
        p.undo().unwrap();
        assert!(
            p.decompile_at(&ds, entry)
                .unwrap()
                .text
                .contains("->field_0")
        );
    }

    #[test]
    fn structures_inline_edit_and_cancel_keep_the_exact_field_target() {
        let mut app = structures_fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        draw(&mut app, &ctx, 1100.0, vec![]);
        draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::ArrowDown)]);
        draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::F2)]);
        let frame = draw(&mut app, &ctx, 1100.0, vec![]);
        assert!(graph_text(&frame, "Save field").is_some());
        draw(
            &mut app,
            &ctx,
            1100.0,
            vec![egui::Event::Text("summary".into())],
        );
        draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
        assert!(!app.any_modal_active());
        click(&mut app, &ctx, "Edit field");
        draw(&mut app, &ctx, 800.0, vec![]);
        let frame = draw(&mut app, &ctx, 800.0, vec![egui::Event::Text("id".into())]);
        assert!(graph_text(&frame, "Field name already exists.").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert!(app.any_modal_active());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(!app.any_modal_active());
        assert_eq!(app.cursor(), origin);
        let p = app.project.as_mut().unwrap();
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = dir.path().join("type-edit.slre");
        p.save(&file).unwrap();
        let loaded = Project::load(&file).unwrap();
        let re_core::types::CompoundType::Struct { fields, .. } = &loaded.types.types["Header"]
        else {
            panic!()
        };
        assert_eq!(fields[0].name, "id");
        assert_eq!(fields[1].name, "summary");
        assert_eq!(fields[1].type_ref.display_name(), "char*");
    }

    #[test]
    fn structures_can_create_first_enum_and_edit_a_variant() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::Structures);
        click(&mut app, &ctx, "+ New Enum");
        click(&mut app, &ctx, "Create");
        click(&mut app, &ctx, "Edit variant");
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("Ready".into())],
        );
        click(&mut app, &ctx, "Save variant");
        click(&mut app, &ctx, "+ New Enum");
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "Choose an unused type name.").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        let p = app.project.as_ref().unwrap();
        let re_core::types::CompoundType::Enum { variants, .. } = &p.types.types["NewEnum"] else {
            panic!()
        };
        assert_eq!(variants, &[("Ready".into(), 0)]);
    }

    #[test]
    fn structures_rename_preserves_overlay_and_adds_at_declared_size() {
        let mut app = structures_fixture();
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Rename");
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("Packet".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        click(&mut app, &ctx, "+ Add Field");
        click(&mut app, &ctx, "uint16_t");
        click(&mut app, &ctx, "Save field");
        let p = app.project.as_ref().unwrap();
        assert_eq!(p.struct_overlays[0].type_name, "Packet");
        assert_eq!(
            p.types.global_variables[&0x140002000]
                .type_ref
                .display_name(),
            "Packet"
        );
        let re_core::types::CompoundType::Struct { fields, size, .. } = &p.types.types["Packet"]
        else {
            panic!()
        };
        assert_eq!((*size, fields[2].offset), (14, 12));
        assert_eq!(fields[2].type_ref.display_name(), "uint16_t");
    }

    fn data_inspector_fixture() -> SleuthreApp {
        use re_core::types::{CompoundType, StructField, TypeRef, parse_type_str};
        let mut app = structures_fixture();
        let p = app.project.as_mut().unwrap();
        p.remove_struct_overlay(0);
        let field = |name: &str, type_ref, offset| StructField {
            name: name.into(),
            type_ref,
            offset,
            bit_size: None,
            bit_offset: None,
        };
        p.types.add_type(CompoundType::Struct {
            name: "Message".into(),
            size: 16,
            fields: vec![
                field("header", TypeRef::Named("Header".into()), 0),
                field(
                    "colors",
                    TypeRef::Array {
                        element: Box::new(parse_type_str("uint16_t")),
                        count: 2,
                    },
                    12,
                ),
            ],
        });
        p.add_struct_overlay(re_core::project::StructOverlay {
            address: 0x140002000,
            type_name: "Message".into(),
            count: 2,
            label: "messages".into(),
        });
        app.focus_or_open_tab(Tab::DataInspector);
        app
    }

    #[test]
    fn data_inspector_tracks_nested_array_from_hex_and_selects_exact_field_bytes() {
        let mut app = data_inspector_fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::HexView);
        app.jump_to(0x14000201f);
        click(&mut app, &ctx, "Inspect fields");
        let preview = draw(&mut app, &ctx, 800.0, vec![]);
        assert_eq!(app.active_tab, Tab::DataInspector);
        assert!(graph_text(&preview, "[1]").is_some());
        assert!(graph_text(&preview, "14000201E").is_some());
        assert_eq!(app.cursor(), 0x14000201f);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowUp)]);
        assert_eq!(app.cursor(), 0x14000201c);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        let hex = draw(&mut app, &ctx, 800.0, vec![]);
        assert_eq!(app.active_tab, Tab::HexView);
        assert!(graph_text(&hex, "14000201C – 14000201D").is_some());
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(0x14000201f)
        );
    }

    #[test]
    fn data_inspector_expansion_pointer_and_live_value_use_selected_element() {
        let mut app = data_inspector_fixture();
        let ctx = egui::Context::default();
        let target = 0x140002000_u64;
        let addr = target + 20;
        draw(&mut app, &ctx, 800.0, vec![]);
        click(&mut app, &ctx, "▶");
        assert_eq!(app.cursor(), target + 16);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowRight)]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
        assert_eq!(app.cursor(), addr);
        let p = app.project.as_mut().unwrap();
        p.execute(re_core::project::UndoCommand::PatchMemory {
            address: addr,
            old_bytes: p.memory_map.get_data(addr, 8).unwrap().to_vec(),
            new_bytes: target.to_le_bytes().to_vec(),
        });
        let after = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&after, "0x0000000140002000").is_some());
        click(&mut app, &ctx, "Follow pointer");
        assert_eq!(app.cursor(), target);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(addr));
    }

    #[test]
    fn data_inspector_can_edit_reopen_and_remove_overlay_without_changing_bytes() {
        let mut app = structures_fixture();
        let ctx = egui::Context::default();
        let address = 0x140002000;
        app.focus_or_open_tab(Tab::DataInspector);
        click(&mut app, &ctx, "Edit overlay");
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("banner".into())],
        );
        click(&mut app, &ctx, "Save overlay");
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = dir.path().join("overlay.slre");
        let p = app.project.as_mut().unwrap();
        assert_eq!(p.struct_overlays.len(), 1);
        assert_eq!(p.types.global_variables[&address].name, "banner");
        p.save(&file).unwrap();
        app.set_project(Project::load(&file).unwrap());
        assert_eq!(
            app.project.as_ref().unwrap().struct_overlays[0].label,
            "banner"
        );
        app.focus_or_open_tab(Tab::DataInspector);
        click(&mut app, &ctx, "Edit overlay");
        click(&mut app, &ctx, "Remove…");
        click(&mut app, &ctx, "Confirm removal");
        let p = app.project.as_ref().unwrap();
        assert!(p.struct_overlays.is_empty());
        assert!(!p.types.global_variables.contains_key(&address));
        assert_eq!(p.memory_map.get_data(address, 8).unwrap(), b"sleuthre");
    }

    #[test]
    fn data_inspector_apply_from_structures_pins_address_and_rejects_duplicate() {
        let mut app = structures_fixture();
        let ctx = egui::Context::default();
        app.jump_to(0x140002000);
        click(&mut app, &ctx, "Apply overlay…");
        draw(&mut app, &ctx, 800.0, vec![]);
        app.focused_address = Some(0x140001000);
        let invalid = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("sample".into())],
        );
        assert!(graph_text(&invalid, "That label already exists").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert!(app.any_modal_active());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(!app.any_modal_active());
        click(&mut app, &ctx, "Apply overlay…");
        click(&mut app, &ctx, "Apply overlay");
        let p = app.project.as_ref().unwrap();
        assert_eq!(p.struct_overlays.len(), 2);
        assert_eq!(p.struct_overlays[1].address, 0x140001000);
        assert_eq!(p.struct_overlays[1].type_name, "Header");
        assert_eq!(app.active_tab, Tab::DataInspector);
    }

    #[test]
    fn data_inspector_marks_padding_and_applies_at_the_start_of_a_hex_selection() {
        let mut app = structures_fixture();
        let ctx = egui::Context::default();
        let p = app.project.as_mut().unwrap();
        let Some(re_core::types::CompoundType::Struct { size, .. }) =
            p.types.types.get_mut("Header")
        else {
            panic!()
        };
        *size = 16;
        app.focus_or_open_tab(Tab::HexView);
        app.jump_to(0x14000200e);
        click(&mut app, &ctx, "Inspect fields");
        let preview = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&preview, "No field covers 14000200E").is_some());
        assert!(graph_text(&preview, "Open in Hex View").is_none());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
        assert_eq!(app.cursor(), 0x140002000);
        app.focus_or_open_tab(Tab::HexView);
        app.jump_to(0x140002020);
        let mut extend = press(egui::Key::ArrowRight);
        if let egui::Event::Key { modifiers, .. } = &mut extend {
            *modifiers = egui::Modifiers::SHIFT;
        }
        draw(&mut app, &ctx, 800.0, vec![extend]);
        assert_eq!(app.cursor(), 0x140002021);
        click(&mut app, &ctx, "Apply overlay…");
        click(&mut app, &ctx, "Apply overlay");
        assert_eq!(
            app.project.as_ref().unwrap().struct_overlays[1].address,
            0x140002020
        );
    }

    #[test]
    fn narrow_graph_and_toolbars_keep_actions_visible() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        crate::setup_fonts(&ctx);
        for (tab, action) in [
            (Tab::Graph, "Fit"),
            (Tab::CallGraph, "Go"),
            (Tab::Structures, "+ New Enum"),
            (Tab::Signatures, "Scan Binary"),
            (Tab::Signatures, "Add"),
            (Tab::Bytecode, "Load Opcode Table (JSON)..."),
            (Tab::Debugger, "Attach"),
            (Tab::Debugger, "Delete"),
        ] {
            app.focus_or_open_tab(tab);
            for width in [800.0, 960.0] {
                draw(&mut app, &ctx, width, vec![]);
                let frame = draw(&mut app, &ctx, width, vec![]);
                let visible = |label: &str| {
                    frame.shapes.iter().find_map(|s| match &s.shape {
                        egui::Shape::Text(t)
                            if t.galley.text() == label
                                && s.clip_rect.contains_rect(t.visual_bounding_rect()) =>
                        {
                            Some(t.visual_bounding_rect().center())
                        }
                        _ => None,
                    })
                };
                let pos =
                    visible(action).unwrap_or_else(|| panic!("{tab} at {width} clips {action}"));
                if tab == Tab::Graph {
                    assert!((pos.y - visible("Reset").unwrap().y).abs() < 2.0);
                }
            }
        }
    }

    #[test]
    fn hex_ascii_click_and_reverse_drag_select_without_editing() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        crate::setup_fonts(&ctx);
        app.workspace.inspector = false;
        app.focus_or_open_tab(Tab::HexView);
        app.jump_to(0x14000304a);
        draw(&mut app, &ctx, 1280.0, vec![]);
        let frame = draw(&mut app, &ctx, 1280.0, vec![]);
        let point = |line: &str, i| {
            let text = frame
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text().contains(line) => Some(t),
                    _ => None,
                })
                .unwrap();
            let x = text
                .galley
                .pos_from_cursor(egui::text::CCursor::new(i))
                .left();
            text.pos + egui::vec2(x + 3.0, 6.0)
        };
        let start = point(".Output", 10);
        let end = point("DebugStringA", 11);
        click_at(&mut app, &ctx, 1280.0, end);
        assert_eq!(app.cursor(), 0x14000305b);
        assert!(app.hex_selected_addr.is_none());
        drag_pointer(&mut app, &ctx, end, start);
        let selected = draw(&mut app, &ctx, 1280.0, vec![]);
        assert!(graph_text(&selected, "18 bytes").is_some());
        assert_eq!(app.cursor(), 0x14000304a);
        assert!(!app.has_edits());
        assert!(app.hex_selected_addr.is_none());
        app.jump_to(0x140003060);
        let next = draw(&mut app, &ctx, 1280.0, vec![]);
        assert!(graph_text(&next, "1 byte").is_some());
    }

    #[test]
    fn hex_search_selects_matches_and_preserves_history_on_misses() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::HexView);
        app.jump_to(0x140003000);
        draw(&mut app, &ctx, 1100.0, vec![]);
        let frame = draw(&mut app, &ctx, 1100.0, vec![]);
        let search = graph_text(&frame, "Find bytes").unwrap();
        click_at(&mut app, &ctx, 1100.0, search + egui::vec2(12.0, 6.0));
        draw(
            &mut app,
            &ctx,
            1100.0,
            vec![egui::Event::Text("4F ?? 74 70".into())],
        );
        let found = draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.cursor(), 0x14000304a);
        assert!(graph_text(&found, "4 bytes").is_some());
        assert!(app.hex_selected_addr.is_none());
        draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
        let wrapped = draw(&mut app, &ctx, 1100.0, vec![]);
        assert!(graph_text(&wrapped, "Wrapped").is_some());
        draw(
            &mut app,
            &ctx,
            1100.0,
            vec![egui::Event::Text(" FF FF".into())],
        );
        draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
        let missed = draw(&mut app, &ctx, 1100.0, vec![]);
        assert!(graph_text(&missed, "No match in segment").is_some());
        assert_eq!(app.cursor(), 0x14000304a);
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(0x140003000)
        );
    }

    #[test]
    fn hex_inspector_respects_byte_order_and_segment_end() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::HexView);
        app.jump_to(0x14000304a);
        draw(&mut app, &ctx, 800.0, vec![]);
        let little = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&little, "30031").is_some());
        click(&mut app, &ctx, "Big endian");
        let big = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&big, "20341").is_some());
        let segment = app
            .project
            .as_ref()
            .unwrap()
            .memory_map
            .segment_at(app.cursor())
            .unwrap();
        app.jump_to(segment.start + segment.data.len() as u64 - 1);
        let tail = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&tail, "—").is_some());
        assert!(!app.has_edits());
    }

    #[test]
    fn hex_keyboard_extends_selection_and_copies_only_selected_bytes() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::HexView);
        app.jump_to(0x14000304a);
        draw(&mut app, &ctx, 800.0, vec![]);
        let mut event = press(egui::Key::ArrowRight);
        if let egui::Event::Key { modifiers, .. } = &mut event {
            *modifiers = egui::Modifiers::SHIFT;
        }
        let selected = draw(&mut app, &ctx, 800.0, vec![event]);
        assert_eq!(app.cursor(), 0x14000304b);
        assert!(graph_text(&selected, "2 bytes").is_some());
        for (label, expected) in [("Copy hex", "4F 75"), ("Copy text", "Ou")] {
            let frame = draw(&mut app, &ctx, 800.0, vec![]);
            let pos = graph_text(&frame, label).unwrap() + egui::vec2(8.0, 6.0);
            let button = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            draw(
                &mut app,
                &ctx,
                800.0,
                vec![egui::Event::PointerMoved(pos), button(true)],
            );
            let copied = draw(&mut app, &ctx, 800.0, vec![button(false)]);
            assert!(
                copied.platform_output.commands.iter().any(
                    |cmd| matches!(cmd, egui::OutputCommand::CopyText(text) if text == expected)
                )
            );
        }
        let moved = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowLeft)]);
        assert!(graph_text(&moved, "1 byte").is_some());
        assert_eq!(app.cursor(), 0x14000304a);
        assert!(!app.has_edits());
    }

    #[test]
    fn project_search_shortcut_previews_groups_and_opens_the_selected_match() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        let mut shortcut = press(egui::Key::F);
        if let egui::Event::Key { modifiers, .. } = &mut shortcut {
            *modifiers = egui::Modifiers::COMMAND;
        }
        draw(&mut app, &ctx, 1100.0, vec![shortcut]);
        assert!(app.search.active);
        let found = draw(
            &mut app,
            &ctx,
            1100.0,
            vec![egui::Event::Text("dEbUg".into())],
        );
        assert!(graph_text(&found, "2 matches").is_some());
        assert!(found.shapes.iter().any(|s| match &s.shape {
            egui::Shape::Text(t) => t.galley.job.sections.iter().any(|part| {
                part.format.background != egui::Color32::TRANSPARENT
                    && t.galley.text().contains("OutputDebugStringA")
            }),
            _ => false,
        }));
        let preview = draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::ArrowDown)]);
        assert!(graph_text(&preview, "ASCII string").is_some());
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
        assert!(!app.search.active);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.cursor(), 0x14000304a);
        assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
    }

    #[test]
    fn project_search_opens_a_byte_range_and_escape_preserves_the_cursor() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.search.open();
        click(&mut app, &ctx, "Hex pattern");
        let matches = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("4F ?? 74 70".into())],
        );
        assert!(graph_text(&matches, "1 match").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.hex_evidence, Some(0x14000304a..0x14000304e));
        app.search.open();
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(!app.search.active);
        assert_eq!(app.cursor(), 0x14000304a);
        assert!(app.hex_selected_addr.is_none());
    }

    #[test]
    fn project_search_click_previews_and_xrefs_target_the_result() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        app.search.open();
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("OutputDebug".into())],
        );
        click(&mut app, &ctx, "14000304A");
        assert_eq!(app.cursor(), origin);
        assert!(app.search.active);
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        let button = frame
            .shapes
            .iter()
            .rev()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "Xrefs" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        click_at(&mut app, &ctx, 800.0, button);
        assert_eq!(app.xref_address, Some(0x14000304a));
        assert!(!app.search.active);
        assert_eq!(app.cursor(), origin);
    }

    #[test]
    fn project_search_reveals_offscreen_hits_and_resets_after_a_query_change() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        app.project.as_mut().unwrap().exports = (0..100)
            .map(|i| re_core::loader::Export {
                address: 0x140001000 + i,
                name: format!("Match_{i:03}"),
            })
            .collect();
        app.search.open();
        draw(&mut app, &ctx, 650.0, vec![]);
        draw(
            &mut app,
            &ctx,
            650.0,
            vec![egui::Event::Text("Match_".into())],
        );
        for _ in 0..4 {
            draw(&mut app, &ctx, 650.0, vec![press(egui::Key::PageDown)]);
        }
        let mut scrolled = draw(&mut app, &ctx, 650.0, vec![]);
        for _ in 0..20 {
            scrolled = draw(&mut app, &ctx, 650.0, vec![]);
        }
        let visible = scrolled
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t)
                    if t.galley.text().starts_with("Match_")
                        && s.clip_rect.contains(t.visual_bounding_rect().center()) =>
                {
                    Some(t.galley.text())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let current = visible.last().unwrap();
        assert_ne!(*current, "Match_000");
        assert!(visible.iter().filter(|name| *name == current).count() >= 2);
        assert_eq!(app.cursor(), origin);
        let reset = draw(&mut app, &ctx, 650.0, vec![egui::Event::Text("002".into())]);
        assert!(graph_text(&reset, "1 match").is_some());
        draw(&mut app, &ctx, 650.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert_eq!(app.cursor(), 0x140001002);
    }

    #[test]
    fn project_search_invalid_address_does_not_navigate() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        app.search.open();
        draw(&mut app, &ctx, 800.0, vec![]);
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        let address = frame
            .shapes
            .iter()
            .rev()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "Address" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        click_at(&mut app, &ctx, 800.0, address);
        let invalid = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("0xdeadbeef".into())],
        );
        assert!(graph_text(&invalid, "This address is outside").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert!(app.search.active);
        assert_eq!(app.cursor(), origin);
        click(&mut app, &ctx, "Clear");
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("140001004".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.cursor(), 0x140001004);
        assert!(!app.search.active);
    }

    #[test]
    fn hex_rows_keep_ascii_and_selection_visible_when_resizing() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        crate::setup_fonts(&ctx);
        app.workspace.inspector = true;
        app.focus_or_open_tab(Tab::HexView);
        let target = app.current_address + 0x180;
        app.jump_to(target);
        for (width, theme) in [
            (1280.0, ThemeMode::Dark),
            (960.0, ThemeMode::Light),
            (800.0, ThemeMode::Solarized),
            (1280.0, ThemeMode::Light),
        ] {
            app.theme_mode = theme;
            app.theme_changed = true;
            draw(&mut app, &ctx, width, vec![]);
            let frame = draw(&mut app, &ctx, width, vec![]);
            let mut selected = false;
            let mut ascii = false;
            for shape in &frame.shapes {
                if let egui::Shape::Text(t) = &shape.shape {
                    let text = t.galley.text().trim();
                    let rect = t.visual_bounding_rect();
                    if rect.left() < 350.0 || !shape.clip_rect.contains(rect.center()) {
                        continue;
                    }
                    if text == format!("{target:X}") {
                        selected = true;
                    }
                    if text.len() >= 4 && text.chars().all(|c| c == '.') {
                        assert!(
                            rect.right() <= shape.clip_rect.right() + 1.0,
                            "clipped ASCII at {width}"
                        );
                        ascii = true;
                    }
                }
            }
            assert!(
                selected && ascii,
                "width {width}, selected {selected}, ASCII {ascii}"
            );
            assert_eq!(app.workspace.inspector_fits, width == 1280.0);
            assert!(app.workspace.inspector);
        }
    }

    #[test]
    fn hex_edit_escape_then_enter_and_undo_use_the_clicked_byte() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        crate::setup_fonts(&ctx);
        app.focus_or_open_tab(Tab::HexView);
        let address = app.current_address + 1;
        let byte = |app: &SleuthreApp| {
            app.project
                .as_ref()
                .unwrap()
                .memory_map
                .get_data(address, 1)
                .unwrap()[0]
        };
        let key = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        for exit in [egui::Key::Escape, egui::Key::Enter] {
            click(&mut app, &ctx, "83");
            assert_eq!(app.cursor(), address);
            draw(&mut app, &ctx, 800.0, vec![]);
            draw(&mut app, &ctx, 800.0, vec![egui::Event::Text("AB".into())]);
            assert_eq!(app.hex_edit_buffer, "AB");
            draw(&mut app, &ctx, 800.0, vec![key(exit)]);
            assert_eq!(app.hex_selected_addr, None);
            if exit == egui::Key::Escape {
                assert_eq!(byte(&app), 0x83);
                assert!(!app.has_edits());
            }
        }
        assert_eq!(byte(&app), 0xab);
        assert!(app.has_edits());
        app.project.as_mut().unwrap().undo().unwrap();
        assert_eq!(byte(&app), 0x83);
    }

    fn press(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    #[test]
    fn jump_preview_preserves_selection_until_confirmed() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![press(egui::Key::G), egui::Event::Text("g".into())],
        );
        assert!(app.command_bar_active);
        assert!(app.command_bar_input.is_empty());
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("14000100B".into())],
        );
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(
            frame
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t)
            if t.galley.text().starts_with("call ") && t.galley.text().contains("rip")))
        );
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(!app.command_bar_active);
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::G)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("14000100B".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.cursor(), 0x14000100b);
        assert!(!app.command_bar_active);
    }

    #[test]
    fn ambiguous_and_unmapped_references_do_not_auto_follow() {
        use crate::views::preview;
        use re_core::analysis::xrefs::{Xref, XrefType};
        let mut app = fixture();
        let project = app.project.as_mut().unwrap();
        let origin = 0x14000100b;
        let mut reference = Xref {
            from_address: origin,
            to_address: 0x140003038,
            xref_type: XrefType::DataRead,
        };
        project.xrefs.add_xref(reference);
        assert_eq!(preview::target(project, origin), Some(reference.to_address));
        reference.to_address = 0x140001000;
        project.xrefs.add_xref(reference);
        assert_eq!(preview::target(project, origin), None);
        reference.from_address = 0x140001011;
        reference.to_address = u64::MAX;
        project.xrefs.add_xref(reference);
        assert_eq!(preview::target(project, reference.from_address), None);
    }

    #[test]
    fn function_ribbon_toggles_without_jumping_and_updates_filtered_rows() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let address = 0x140001000;
        app.focused_address = Some(address + 4);
        let ribbon = |app: &mut SleuthreApp| {
            draw(app, &ctx, 800.0, vec![]);
            let frame = draw(app, &ctx, 800.0, vec![]);
            let pos = frame
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Path(p)
                        if p.closed && p.points.len() == 5 && p.points[0].x < 32.0 =>
                    {
                        Some(egui::Rect::from_points(&p.points).center())
                    }
                    _ => None,
                })
                .expect("function bookmark ribbon");
            click_at(app, &ctx, 800.0, pos);
        };
        ribbon(&mut app);
        assert!(
            app.project
                .as_ref()
                .unwrap()
                .bookmarks
                .contains_key(&address)
        );
        click(&mut app, &ctx, "Bookmarked");
        assert_eq!(app.cached_func_list, [address]);
        ribbon(&mut app);
        draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.cached_func_list.is_empty());
        assert_eq!(app.cursor(), address + 4);
        app.project.as_mut().unwrap().undo().unwrap();
        draw(&mut app, &ctx, 800.0, vec![]);
        assert_eq!(app.cached_func_list, [address]);
        assert_eq!(app.cached_bookmarks, [address]);
    }

    #[test]
    fn tag_dialog_keeps_the_row_target_and_rejects_duplicates() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let address = 0x140001000;
        app.focused_address = Some(address + 4);
        for duplicate in [false, true] {
            app.tag_address = Some(address);
            app.tag_input = "review".into();
            app.edit_focus = true;
            let before = app.project.as_ref().unwrap().edit_generation();
            draw(&mut app, &ctx, 800.0, vec![]);
            draw(&mut app, &ctx, 800.0, vec![]);
            draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
            let project = app.project.as_ref().unwrap();
            assert_eq!(project.tags[&address], ["review"]);
            assert_eq!(project.edit_generation() == before, duplicate);
            assert_eq!(app.tag_address.is_some(), duplicate);
            assert_eq!(app.cursor(), address + 4);
        }
    }

    fn location_shortcut(key: egui::Key) -> egui::Event {
        let mut event = press(key);
        if let egui::Event::Key { modifiers, .. } = &mut event {
            *modifiers = egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT);
        }
        event
    }

    #[test]
    fn edit_history_filtered_range_requires_confirmation_and_preserves_cursor() {
        use re_core::project::UndoCommand;
        let mut app = fixture();
        let ctx = egui::Context::default();
        let address = app.cursor();
        let p = app.project.as_mut().unwrap();
        p.create_type(re_core::types::CompoundType::Struct {
            name: "Résumé".into(),
            fields: vec![],
            size: 0,
        });
        p.execute(UndoCommand::Comment {
            address,
            old_comment: None,
            new_comment: Some("review".into()),
        });
        p.execute(UndoCommand::AddTag {
            address,
            tag: "seen".into(),
        });
        draw(&mut app, &ctx, 800.0, vec![location_shortcut(egui::Key::U)]);
        assert_eq!(app.active_tab, Tab::EditHistory);
        click(&mut app, &ctx, "Find edit, name, address or value…");
        let filtered = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("RÉSUMÉ".into())],
        );
        assert!(graph_text(&filtered, "1 of 3 edits").is_some());
        click(&mut app, &ctx, "Undo 3 edits…");
        click(&mut app, &ctx, "Cancel");
        assert_eq!(app.project.as_ref().unwrap().undo_stack.len(), 3);
        click(&mut app, &ctx, "Undo 3 edits…");
        click(&mut app, &ctx, "Confirm undo");
        let p = app.project.as_ref().unwrap();
        assert_eq!(p.redo_stack.len(), 3);
        assert!(!p.types.types.contains_key("Résumé"));
        assert!(!p.comments.contains_key(&address));
        click(&mut app, &ctx, "Redo this edit");
        assert!(
            app.project
                .as_ref()
                .unwrap()
                .types
                .types
                .contains_key("Résumé")
        );
        click(&mut app, &ctx, "Redo next");
        assert_eq!(app.project.as_ref().unwrap().comments[&address], "review");
        assert_eq!(app.cursor(), address);
    }

    #[test]
    fn edit_history_shortcuts_restore_field_and_overlay() {
        let mut app = structures_fixture();
        let ctx = egui::Context::default();
        let size = |app: &SleuthreApp| {
            let re_core::types::CompoundType::Struct { size, .. } =
                &app.project.as_ref().unwrap().types.types["Header"]
            else {
                panic!()
            };
            *size
        };
        click(&mut app, &ctx, "+ Add Field");
        click(&mut app, &ctx, "uint16_t");
        click(&mut app, &ctx, "Save field");
        assert_eq!(size(&app), 14);
        draw(&mut app, &ctx, 800.0, vec![]);
        let mut undo = press(egui::Key::Z);
        if let egui::Event::Key { modifiers, .. } = &mut undo {
            *modifiers = egui::Modifiers::COMMAND;
        }
        draw(&mut app, &ctx, 800.0, vec![undo.clone()]);
        assert_eq!(size(&app), 12);
        draw(&mut app, &ctx, 800.0, vec![location_shortcut(egui::Key::Z)]);
        assert_eq!(size(&app), 14);
        app.focus_or_open_tab(Tab::EditHistory);
        click(&mut app, &ctx, "Find edit, name, address or value…");
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("Header".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![undo]);
        assert_eq!(size(&app), 14);
        click(&mut app, &ctx, "Undo last");
        click(&mut app, &ctx, "Undo last");
        assert!(app.project.as_ref().unwrap().struct_overlays.is_empty());
        click(&mut app, &ctx, "Redo next");
        let p = app.project.as_ref().unwrap();
        assert_eq!(p.types.global_variables[&0x140002000].name, "sample");
        assert_eq!(size(&app), 12);
    }

    #[test]
    fn edit_history_new_edit_replaces_redo_and_saved_project_reopens_without_history() {
        let mut app = structures_fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::EditHistory);
        click(&mut app, &ctx, "Undo last");
        click(&mut app, &ctx, "Undone 1");
        let p = app.project.as_mut().unwrap();
        p.rename_type("Header", "Packet");
        assert!(p.redo_stack.is_empty());
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "Undone 0").is_some());
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = dir.path().join("history.slre");
        app.project.as_mut().unwrap().save(&file).unwrap();
        let loaded = Project::load(&file).unwrap();
        assert!(loaded.types.types.contains_key("Packet"));
        assert!(loaded.undo_stack.is_empty() && loaded.redo_stack.is_empty());
        app.set_project(loaded);
        app.focus_or_open_tab(Tab::EditHistory);
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "No undoable edits yet.").is_some());
    }

    #[test]
    fn annotations_preview_each_kind_and_open_only_the_selected_destination() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let start = app.cursor();
        let data = 0x140002000;
        let p = app.project.as_mut().unwrap();
        p.comments.insert(start, "Read greeting".into());
        p.tags.insert(start, vec!["startup".into()]);
        p.bookmarks.insert(data, "Greeting".into());
        let history = p.nav_history.clone();
        draw(&mut app, &ctx, 650.0, vec![location_shortcut(egui::Key::A)]);
        assert!(app.annotations.active);
        let frame = draw(&mut app, &ctx, 650.0, vec![press(egui::Key::ArrowDown)]);
        assert!(graph_text(&frame, "Edit tag").is_some());
        let filtered = draw(
            &mut app,
            &ctx,
            650.0,
            vec![egui::Event::Text("GReet".into())],
        );
        assert!(graph_text(&filtered, "2 of 3 annotations").is_some());
        assert!(graph_text(&filtered, "Edit comment").is_some());
        let frame = draw(&mut app, &ctx, 650.0, vec![press(egui::Key::ArrowDown)]);
        assert!(graph_text(&frame, "Open in Hex View").is_some());
        assert_eq!(app.cursor(), start);
        assert_eq!(app.project.as_ref().unwrap().nav_history, history);
        draw(&mut app, &ctx, 650.0, vec![press(egui::Key::Enter)]);
        assert!(!app.annotations.active);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.cursor(), data);
        assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(start));
    }

    #[test]
    fn annotations_inline_comment_edit_refreshes_filter_and_undo_restores_the_match() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let start = app.cursor();
        let address = start + 4;
        app.project
            .as_mut()
            .unwrap()
            .comments
            .insert(address, "Check résumé".into());
        app.annotations.open();
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("RÉSUMÉ".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::F2)]);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("Reviewed".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "No matches.").is_some());
        assert_eq!(app.project.as_ref().unwrap().comments[&address], "Reviewed");
        app.project.as_mut().unwrap().undo().unwrap();
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "1 of 1 annotation").is_some());
        assert_eq!(app.cursor(), start);
    }

    #[test]
    fn annotations_tag_edit_rejects_duplicate_and_escape_cancels_only_the_edit() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let start = app.cursor();
        let p = app.project.as_mut().unwrap();
        p.tags.insert(start, vec!["pending".into(), "init".into()]);
        p.comments.insert(start, "Message".into());
        let before = p.edit_generation();
        app.annotations.open();
        click(&mut app, &ctx, "Tags");
        click(&mut app, &ctx, "Edit tag");
        draw(&mut app, &ctx, 800.0, vec![]);
        let frame = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text(" init ".into())],
        );
        assert!(graph_text(&frame, "This function already has that tag.").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(app.annotations.active);
        assert_eq!(app.project.as_ref().unwrap().edit_generation(), before);
        click(&mut app, &ctx, "Edit tag");
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text(" checked ".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        let p = app.project.as_mut().unwrap();
        assert_eq!(p.tags[&start], ["checked", "init"]);
        p.undo().unwrap();
        assert_eq!(p.tags[&start], ["pending", "init"]);
    }

    #[test]
    fn annotations_stale_editor_cannot_replace_a_newer_comment() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let address = app.cursor();
        app.project
            .as_mut()
            .unwrap()
            .comments
            .insert(address, "First".into());
        app.annotations.open();
        click(&mut app, &ctx, "Edit comment");
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("Draft".into())],
        );
        app.project
            .as_mut()
            .unwrap()
            .execute(re_core::project::UndoCommand::Comment {
                address,
                old_comment: Some("First".into()),
                new_comment: Some("Newer".into()),
            });
        let frame = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert!(graph_text(&frame, "The project changed.").is_some());
        assert_eq!(app.project.as_ref().unwrap().comments[&address], "Newer");
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "Edit comment").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(!app.annotations.active);
    }

    #[test]
    fn annotations_unmapped_bookmark_allows_empty_note_and_undoable_removal() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        app.project
            .as_mut()
            .unwrap()
            .bookmarks
            .insert(u64::MAX, "Old".into());
        app.annotations.open();
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.cursor(), origin);
        click(&mut app, &ctx, "Edit note");
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Backspace)]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.project.as_ref().unwrap().bookmarks[&u64::MAX], "");
        click(&mut app, &ctx, "Edit note");
        click(&mut app, &ctx, "Remove");
        let p = app.project.as_mut().unwrap();
        assert!(!p.bookmarks.contains_key(&u64::MAX));
        p.undo().unwrap();
        assert_eq!(p.bookmarks[&u64::MAX], "");
        p.undo().unwrap();
        assert_eq!(p.bookmarks[&u64::MAX], "Old");
    }

    #[test]
    fn locations_history_revisits_the_selected_occurrence_and_keeps_forward_entries() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        for address in [0x14000100b, 0x140002000, 0x14000100b, 0x140001020] {
            app.jump_to(address);
        }
        let history = app.project.as_ref().unwrap().nav_history.clone();
        draw(
            &mut app,
            &ctx,
            1100.0,
            vec![location_shortcut(egui::Key::H)],
        );
        assert!(app.locations.active);
        let frame = draw(
            &mut app,
            &ctx,
            1100.0,
            vec![egui::Event::Text("0X14000100B".into())],
        );
        assert!(graph_text(&frame, "2 of 5 visits").is_some());
        draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::ArrowDown)]);
        assert_eq!(app.cursor(), 0x140001020);
        assert_eq!(app.project.as_ref().unwrap().nav_position, 5);
        draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
        assert!(!app.locations.active);
        assert_eq!(app.cursor(), 0x14000100b);
        assert_eq!(app.project.as_ref().unwrap().nav_position, 2);
        assert_eq!(app.project.as_ref().unwrap().nav_history, history);
        click(&mut app, &ctx, "→");
        assert_eq!(app.cursor(), 0x140002000);
        click(&mut app, &ctx, "←");
        assert_eq!(app.cursor(), 0x14000100b);
    }

    #[test]
    fn locations_editing_a_bookmark_preserves_the_filter_and_undo_restores_the_note() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        let address = 0x140002000;
        app.project
            .as_mut()
            .unwrap()
            .bookmarks
            .extend([(origin, "Start".into()), (address, "Banner title".into())]);
        click(&mut app, &ctx, "Browse…");
        let filtered = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("bAnNeR".into())],
        );
        assert!(graph_text(&filtered, "1 of 2 bookmarks").is_some());
        click(&mut app, &ctx, "Edit note");
        assert_eq!(app.bookmark_address, Some(address));
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("Banner updated".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert!(app.bookmark_address.is_none());
        let resumed = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&resumed, "1 of 2 bookmarks").is_some());
        assert_eq!(
            app.project.as_ref().unwrap().bookmarks[&address],
            "Banner updated"
        );
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(!app.locations.active);
        let p = app.project.as_mut().unwrap();
        p.undo().unwrap();
        assert_eq!(p.bookmarks[&address], "Banner title");
    }

    #[test]
    fn locations_history_can_bookmark_a_preview_without_navigating() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        app.jump_to(0x140002000);
        app.locations.open(crate::dialogs::locations::List::History);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
        click(&mut app, &ctx, "Bookmark…");
        assert_eq!(app.bookmark_address, Some(origin));
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("Saved visit".into())],
        );
        // The toolbar also has a Save button. Select the one in the topmost dialog.
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        let save = frame
            .shapes
            .iter()
            .rev()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "Save" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        click_at(&mut app, &ctx, 800.0, save);
        assert!(app.bookmark_address.is_none());
        assert_eq!(
            app.project.as_ref().unwrap().bookmarks[&origin],
            "Saved visit"
        );
        click(&mut app, &ctx, "Edit note");
        click(&mut app, &ctx, "Remove");
        assert_eq!(app.cursor(), 0x140002000);
        let p = app.project.as_mut().unwrap();
        assert!(!p.bookmarks.contains_key(&origin));
        assert_eq!(p.nav_history, [origin, 0x140002000]);
        p.undo().unwrap();
        assert_eq!(p.bookmarks[&origin], "Saved visit");
    }

    #[test]
    fn locations_search_supports_sections_symbols_and_unmapped_notes() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let start = app.cursor();
        app.project.as_mut().unwrap().bookmarks.extend([
            (start, String::new()),
            (0x140003038, "Output".into()),
            (u64::MAX, "Unavailable".into()),
        ]);
        draw(&mut app, &ctx, 650.0, vec![location_shortcut(egui::Key::D)]);
        assert!(app.locations.active);
        assert!(app.bookmark_address.is_none());
        let miss = draw(
            &mut app,
            &ctx,
            650.0,
            vec![egui::Event::Text("Unavailable".into())],
        );
        assert!(
            graph_text(&miss, "Unmapped address").is_some()
                || graph_text(&miss, "FFFFFFFFFFFFFFFF  ·  Unmapped").is_some()
        );
        draw(&mut app, &ctx, 650.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.cursor(), start);
        assert!(app.locations.active);
        click(&mut app, &ctx, "Clear");
        let found = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("debugstring".into())],
        );
        assert!(graph_text(&found, "1 of 3 bookmarks").is_some());
        click(&mut app, &ctx, "Clear");
        let found = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text(".idata".into())],
        );
        assert!(graph_text(&found, "1 of 3 bookmarks").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.cursor(), 0x140003038);
        assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(start));
    }

    #[test]
    fn undoing_a_bookmark_note_edit_restores_the_original_note() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let address = 0x140001000;
        app.project
            .as_mut()
            .unwrap()
            .bookmarks
            .insert(address, "original".into());
        app.bookmark_address = Some(address);
        app.bookmark_input = "revised".into();
        app.edit_focus = true;
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        let project = app.project.as_mut().unwrap();
        assert_eq!(project.bookmarks[&address], "revised");
        project.undo().unwrap();
        assert_eq!(project.bookmarks[&address], "original");
    }

    #[test]
    fn function_search_enter_navigates_and_escape_clears() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focused_address = Some(0x140001004);
        click(&mut app, &ctx, "Search name or hex address…");
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("0x140001000".into())],
        );
        assert_eq!(app.cursor(), 0x140001004);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.cursor(), 0x140001000);
        click(&mut app, &ctx, "0x140001000");
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(app.function_options.query.is_empty());
        assert_eq!(app.cursor(), 0x140001000);
    }

    #[test]
    fn jumping_reveals_offscreen_function_without_changing_filters() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let project = app.project.as_mut().unwrap();
        let template = project.functions.functions.values().next().unwrap().clone();
        for index in 1..=90 {
            let mut f = template.clone();
            f.name = format!("worker_{index}");
            f.start_address += index;
            f.end_address = Some(f.start_address + 1);
            project.functions.add_function(f);
        }
        app.function_options.query = "worker".to_owned();
        draw(&mut app, &ctx, 800.0, vec![]);
        app.jump_to(template.start_address + 84);
        let mut visible = false;
        for _ in 0..35 {
            let frame = draw(&mut app, &ctx, 800.0, vec![]);
            visible = frame.shapes.iter().any(|s| matches!(&s.shape, egui::Shape::Text(t)
                if t.galley.text() == "worker_84" && s.clip_rect.contains(t.visual_bounding_rect().center())));
            if visible {
                break;
            }
        }
        assert!(visible);
        assert_eq!(app.function_options.query, "worker");
    }

    #[test]
    fn listing_comment_is_editable_cancelable_and_undoable() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let addr = app.cursor();
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![press(egui::Key::Semicolon), egui::Event::Text(";".into())],
        );
        assert_eq!(app.comment_address, Some(addr));
        assert!(app.comment_input.is_empty());
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("note λ".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.comment_address, None);
        assert_eq!(app.project.as_ref().unwrap().comments[&addr], "note λ");
        click(&mut app, &ctx, ";");
        assert_eq!(app.comment_address, Some(addr));
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("abandoned".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert_eq!(app.comment_address, None);
        let project = app.project.as_mut().unwrap();
        assert_eq!(project.comments[&addr], "note λ");
        project.undo().unwrap();
        assert!(!project.comments.contains_key(&addr));
        project.redo().unwrap();
        assert_eq!(project.comments[&addr], "note λ");
        assert_eq!(app.cursor(), addr);
    }

    #[test]
    fn xref_keyboard_scrolls_to_an_offscreen_row_and_ignores_unmapped_destinations() {
        use re_core::analysis::xrefs::{Xref, XrefType};
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = 0x140001000;
        let project = app.project.as_mut().unwrap();
        for to_address in (origin + 1..=origin + 24).chain([u64::MAX]) {
            project.xrefs.add_xref(Xref {
                from_address: origin,
                to_address,
                xref_type: XrefType::Jump,
            });
        }
        app.xref_address = Some(origin);
        draw(&mut app, &ctx, 800.0, vec![]);
        let first = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&first, "FFFFFFFFFFFFFFFF  Jump").is_none());
        for _ in 0..24 {
            draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
        }
        let mut visible = false;
        for _ in 0..35 {
            let frame = draw(&mut app, &ctx, 800.0, vec![]);
            visible = frame.shapes.iter().any(|s| {
                matches!(&s.shape,egui::Shape::Text(t)
                if t.galley.text().starts_with("FFFFFFFFFFFFFFFF  Jump")
                    && s.clip_rect.contains(t.visual_bounding_rect().center()))
            });
            if visible {
                break;
            }
        }
        assert!(visible);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.xref_address, Some(origin));
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowUp)]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.cursor(), origin + 24);
    }

    #[test]
    fn xref_keyboard_previews_without_jumping_then_opens_code_and_keeps_origin() {
        use re_core::analysis::xrefs::{Xref, XrefType};
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = 0x14000100b;
        app.focused_address = Some(origin);
        for from_address in [0x140001011, 0x140001004] {
            app.project.as_mut().unwrap().xrefs.add_xref(Xref {
                from_address,
                to_address: 0x140001000,
                xref_type: XrefType::Jump,
            });
        }
        app.focus_or_open_tab(Tab::Xrefs);
        click(&mut app, &ctx, "Incoming (2)");
        let frame = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
        assert!(graph_text(&frame, "lea ").is_some());
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert_eq!(app.cursor(), 0x140001011);
        assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
    }

    #[test]
    fn xref_address_scope_and_filter_open_data_in_hex() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = 0x140001004;
        app.focused_address = Some(origin);
        app.focus_or_open_tab(Tab::Xrefs);
        click(&mut app, &ctx, "Address");
        click(&mut app, &ctx, "Filter by address, name or type…");
        let frame = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("String".into())],
        );
        assert!(graph_text(&frame, "Outgoing (1)").is_some());
        assert!(graph_text(&frame, "140002000  String").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.cursor(), 0x140002000);
        assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
    }

    #[test]
    fn xref_popup_escape_clears_search_then_closes_without_moving() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = 0x140001004;
        app.focused_address = Some(origin);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![press(egui::Key::X), egui::Event::Text("x".into())],
        );
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "Outgoing (2)").is_some());
        let frame = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("missing_ref".into())],
        );
        assert!(graph_text(&frame, "No matching references").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert_eq!(app.xref_address, Some(origin));
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "Outgoing (2)").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(app.xref_address.is_none());
        assert_eq!(app.cursor(), origin);
    }

    #[test]
    fn listing_badge_opens_both_reference_directions_and_follows_exact_origin() {
        use re_core::analysis::xrefs::{Xref, XrefType};
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = 0x140001004;
        let target = 0x140002000;
        let project = app.project.as_mut().unwrap();
        project.xrefs.add_xref(Xref {
            from_address: 0x140001000,
            to_address: origin,
            xref_type: XrefType::Jump,
        });
        assert_eq!(
            app.address_index.label(project, target).as_deref(),
            Some("\"sleuthre triage fixture\"")
        );
        let width = 1450.0;
        draw(&mut app, &ctx, width, vec![]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        let center = |frame: &egui::FullOutput, prefix: &str| {
            frame
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text().starts_with(prefix) => {
                        Some(t.visual_bounding_rect().center())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing {prefix}"))
        };
        click_at(&mut app, &ctx, width, center(&frame, "1 in · 2 out"));
        assert_eq!(app.xref_address, Some(origin));
        assert_eq!(app.cursor(), origin);
        draw(&mut app, &ctx, width, vec![]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        center(&frame, "Incoming (1)");
        center(&frame, "Outgoing (2)");
        click_at(&mut app, &ctx, width, center(&frame, "140002000  String"));
        assert_eq!(app.xref_address, None);
        assert_eq!(app.cursor(), target);
        assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
    }

    #[test]
    fn click_then_enter_or_double_click_follows_a_reference() {
        for double_click in [false, true] {
            let mut app = fixture();
            let ctx = egui::Context::default();
            draw(&mut app, &ctx, 800.0, vec![]);
            let frame = draw(&mut app, &ctx, 800.0, vec![]);
            let row = frame
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text().starts_with("140001004 ") => {
                        Some(t.galley.text().to_owned())
                    }
                    _ => None,
                })
                .unwrap();
            click(&mut app, &ctx, &row);
            assert_eq!(app.cursor(), 0x140001004);
            if double_click {
                click(&mut app, &ctx, &row);
            } else {
                draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
            }
            assert_eq!(app.cursor(), 0x140002000, "double_click={double_click}");
            assert_eq!(
                app.project.as_mut().unwrap().navigate_back(),
                Some(0x140001004)
            );
        }
    }

    #[test]
    fn graph_toggle_and_follow_return_to_selected_instruction() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = 0x14000100b;
        app.focused_address = Some(origin);
        draw(&mut app, &ctx, 1280.0, vec![]);
        for tab in [Tab::Graph, Tab::Disassembly] {
            draw(&mut app, &ctx, 1280.0, vec![press(egui::Key::Space)]);
            assert_eq!(app.active_tab, tab);
            assert_eq!(app.cursor(), origin);
            let mut release = press(egui::Key::Space);
            if let egui::Event::Key { pressed, .. } = &mut release {
                *pressed = false;
            }
            draw(&mut app, &ctx, 1280.0, vec![release]);
        }
        draw(&mut app, &ctx, 1280.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.cursor(), 0x140003038);
        assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
    }

    #[test]
    fn jump_results_accept_clicks_and_scoped_queries() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::G)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![press(egui::Key::Space), egui::Event::Text("@graph".into())],
        );
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert!(
            app.command_bar_results
                .iter()
                .all(|r| matches!(r.kind, CommandBarResultKind::View(_)))
        );
        click(&mut app, &ctx, "Graph");
        assert_eq!(app.active_tab, Tab::Graph);
        assert!(!app.command_bar_active);
    }

    fn layout_key(key: egui::Key) -> egui::Event {
        let mut event = press(key);
        if let egui::Event::Key { modifiers, .. } = &mut event {
            *modifiers = egui::Modifiers::COMMAND;
        }
        event
    }

    fn switch_key(key: egui::Key, reverse: bool) -> egui::Event {
        let mut event = press(key);
        if let egui::Event::Key { modifiers, .. } = &mut event {
            modifiers.ctrl = true;
            modifiers.shift = reverse;
        }
        event
    }

    fn switcher_fixture(ctx: &egui::Context) -> SleuthreApp {
        let mut app = fixture();
        for tab in [
            Tab::Disassembly,
            Tab::Strings,
            Tab::HexView,
            Tab::EditHistory,
        ] {
            app.focus_or_open_tab(tab);
            draw(&mut app, ctx, 800.0, vec![]);
        }
        app
    }

    fn tab_click(
        app: &mut SleuthreApp,
        ctx: &egui::Context,
        tab: Tab,
        button: egui::PointerButton,
    ) {
        let title = app.workspace.layouts.tab_title(tab);
        draw(app, ctx, 800.0, vec![]);
        let frame = draw(app, ctx, 800.0, vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == title => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {tab} tab"));
        for pressed in [true, false] {
            draw(
                app,
                ctx,
                800.0,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        pressed,
                        button,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
    }

    fn close_view(app: &mut SleuthreApp, ctx: &egui::Context, tab: Tab) {
        tab_click(app, ctx, tab, egui::PointerButton::Middle);
        assert!(app.dock_state.find_tab(&tab).is_none(), "{tab} still open");
    }

    fn pane_command(app: &mut SleuthreApp, ctx: &egui::Context, query: &str) {
        draw(app, ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(app, ctx, 800.0, vec![egui::Event::Text(query.into())]);
        assert!(
            matches!(
                app.command_bar_results.first().map(|r| &r.kind),
                Some(CommandBarResultKind::Action(CommandAction::ArrangeTab(_)))
            ),
            "{query}"
        );
        draw(app, ctx, 800.0, vec![press(egui::Key::Enter)]);
    }

    #[test]
    fn arrange_tab_swap_keeps_whole_groups_and_focus_without_closing_tabs() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        close_view(&mut app, &ctx, Tab::HexView);
        app.workspace.layouts.toggle_pin(Tab::Strings);
        let root = egui_dock::NodeIndex::root();
        app.dock_state
            .main_surface_mut()
            .split_below(root, 0.62, vec![Tab::Imports, Tab::Exports]);
        app.focus_or_open_tab(Tab::Exports);
        app.focus_or_open_tab(Tab::EditHistory);
        let cursor = app.cursor();
        let history = app.project.as_ref().unwrap().nav_history.clone();
        let groups = |app: &SleuthreApp| {
            app.dock_state
                .iter_leaves()
                .map(|(_, leaf)| (leaf.tabs.clone(), leaf.active))
                .collect::<Vec<_>>()
        };
        let before = groups(&app);
        let ratio = |app: &SleuthreApp| match &app.dock_state.main_surface()[root] {
            egui_dock::Node::Vertical(split) => split.fraction,
            _ => panic!("missing split"),
        };
        tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
        let fraction = ratio(&app);
        click(&mut app, &ctx, "Swap Panes");
        click(&mut app, &ctx, "Docked");
        draw(&mut app, &ctx, 800.0, vec![]);
        assert_eq!(groups(&app), [before[1].clone(), before[0].clone()]);
        assert_eq!(ratio(&app), fraction);
        assert_eq!(app.active_tab, Tab::EditHistory);
        assert!(app.workspace.layouts.is_pinned(Tab::Strings));
        assert_eq!(app.workspace.closed_views.len(), 1);
        assert_eq!(app.workspace.closed_views[0].tab, Tab::HexView);
        assert_eq!(app.cursor(), cursor);
        assert_eq!(app.project.as_ref().unwrap().nav_history, history);
    }

    #[test]
    fn arrange_tab_swap_between_windows_round_trips_with_layout() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = dir.path().join("workspace.json");
        let ctx = egui::Context::default();
        let mut app = fixture();
        app.restore_workspace(file.clone());
        app.focus_or_open_tab(Tab::Strings);
        let window = app.dock_state.add_window(vec![Tab::Imports, Tab::HexView]);
        app.dock_state
            .get_window_state_mut(window)
            .unwrap()
            .set_position(egui::pos2(230.0, 170.0))
            .set_size(egui::vec2(440.0, 300.0));
        draw(&mut app, &ctx, 800.0, vec![]);
        pane_command(&mut app, &ctx, "swap imports");
        draw(&mut app, &ctx, 800.0, vec![]);
        let check = |app: &SleuthreApp| {
            assert!(
                app.dock_state
                    .find_tab(&Tab::Imports)
                    .unwrap()
                    .surface
                    .is_main()
            );
            assert!(
                app.dock_state
                    .find_tab(&Tab::HexView)
                    .unwrap()
                    .surface
                    .is_main()
            );
            assert_eq!(
                app.dock_state.find_tab(&Tab::Strings).unwrap().surface,
                window
            );
            assert_eq!(
                app.dock_state.find_tab(&Tab::Disassembly).unwrap().surface,
                window
            );
            assert_eq!(app.active_tab, Tab::Strings);
            assert!(app.workspace.closed_views.is_empty());
        };
        check(&app);
        app.store_workspace();
        let mut restored = fixture();
        restored.restore_workspace(file);
        draw(&mut restored, &egui::Context::default(), 800.0, vec![]);
        check(&restored);
    }

    #[test]
    fn arrange_tab_equalize_weights_nested_panes_independently_per_window() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        let root = egui_dock::NodeIndex::root();
        let tree = app.dock_state.main_surface_mut();
        tree.split_right(root, 0.55, vec![Tab::Strings, Tab::Imports]);
        tree.split_right(root.right(), 0.65, vec![Tab::HexView]);
        let surface = app.dock_state.add_window(vec![Tab::EditHistory]);
        app.dock_state[surface].split_below(root, 0.7, vec![Tab::Exports]);
        app.dock_state
            .get_window_state_mut(surface)
            .unwrap()
            .set_position(egui::pos2(360.0, 170.0))
            .set_size(egui::vec2(390.0, 340.0));
        app.focus_or_open_tab(Tab::Disassembly);
        let floating_ratio = |app: &SleuthreApp| match &app.dock_state[surface][root] {
            egui_dock::Node::Vertical(split) => split.fraction,
            _ => panic!("missing floating split"),
        };
        click_at_width(&mut app, &ctx, 1320.0, "Windows");
        let initial = floating_ratio(&app);
        click_at_width(&mut app, &ctx, 1320.0, "Equalize Pane Sizes");
        draw(&mut app, &ctx, 1320.0, vec![]);
        let widths: Vec<_> = app
            .dock_state
            .iter_leaves()
            .filter(|(p, _)| p.surface.is_main())
            .map(|(_, leaf)| leaf.rect().width())
            .collect();
        assert_eq!(widths.len(), 3);
        assert!(
            widths.iter().all(|w| (w - widths[0]).abs() < 5.0),
            "{widths:?}"
        );
        assert_eq!(floating_ratio(&app), initial);
        assert_eq!(app.active_tab, Tab::Disassembly);
        app.focus_or_open_tab(Tab::EditHistory);
        pane_command(&mut app, &ctx, "equalize");
        assert_eq!(floating_ratio(&app), 0.5);
        assert_eq!(app.active_tab, Tab::EditHistory);
    }

    #[test]
    fn arrange_tab_equalize_preview_can_be_canceled() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        let root = egui_dock::NodeIndex::root();
        app.dock_state
            .main_surface_mut()
            .split_below(root, 0.67, vec![Tab::Strings]);
        app.focus_or_open_tab(Tab::Strings);
        let ratio = |app: &SleuthreApp| match &app.dock_state.main_surface()[root] {
            egui_dock::Node::Vertical(split) => split.fraction,
            _ => panic!("missing vertical split"),
        };
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![]);
        let before = ratio(&app);
        assert_ne!(before, 0.5);
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("equalize".into())],
        );
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        let rect = app.dock_state.main_surface()[root].rect().unwrap();
        let (top, bottom) = rect.split_top_bottom_at_fraction(0.5);
        for expected in [top, bottom] {
            assert!(frame.shapes.iter().any(|s| matches!(&s.shape,
                egui::Shape::Rect(r) if r.stroke.color == app.syntax.link && r.rect == expected.shrink(2.0))));
        }
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert_eq!(ratio(&app), before);
        assert_eq!(app.active_tab, Tab::Strings);
    }

    #[test]
    fn arrange_tab_equalize_compact_preview_matches_final_panes() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        let root = egui_dock::NodeIndex::root();
        let tree = app.dock_state.main_surface_mut();
        tree.split_right(root, 0.55, vec![Tab::Strings]);
        tree.split_right(root.right(), 0.65, vec![Tab::HexView]);
        app.focus_or_open_tab(Tab::Disassembly);
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("equalize".into())],
        );
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        draw(&mut app, &ctx, 800.0, vec![]);
        for (_, leaf) in app.dock_state.iter_leaves() {
            let expected = leaf.rect().shrink(2.0);
            assert!(
                frame.shapes.iter().any(|s| matches!(&s.shape,
                egui::Shape::Rect(r) if r.stroke.color == app.syntax.link
                    && r.rect.min.distance(expected.min) < 4.0
                    && r.rect.max.distance(expected.max) < 4.0)),
                "{expected:?}"
            );
        }
    }

    #[test]
    fn arrange_tab_split_pinned_background_tab_and_restore_layout() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = dir.path().join("workspace.json");
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        app.restore_workspace(file.clone());
        app.workspace.layouts.toggle_pin(Tab::Strings);
        close_view(&mut app, &ctx, Tab::HexView);
        app.focus_or_open_tab(Tab::EditHistory);
        let cursor = app.cursor();
        let history = app.project.as_ref().unwrap().nav_history.clone();
        tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
        click(&mut app, &ctx, "Split Right");
        draw(&mut app, &ctx, 800.0, vec![]);
        let check = |app: &SleuthreApp| {
            assert!(matches!(
                app.dock_state.main_surface().root_node(),
                Some(egui_dock::Node::Horizontal(_))
            ));
            let right = app.dock_state.find_tab(&Tab::Strings).unwrap();
            assert_eq!(right.node, egui_dock::NodeIndex::root().right());
            assert_eq!(app.dock_state.iter_all_tabs().count(), 3);
            assert!(app.workspace.layouts.is_pinned(Tab::Strings));
            assert_eq!(app.active_tab, Tab::Strings);
        };
        check(&app);
        assert_eq!(app.workspace.closed_views.len(), 1);
        assert_eq!(app.workspace.closed_views[0].tab, Tab::HexView);
        assert_eq!(app.cursor(), cursor);
        assert_eq!(app.project.as_ref().unwrap().nav_history, history);
        app.store_workspace();
        let mut restored = fixture();
        restored.restore_workspace(file);
        draw(&mut restored, &egui::Context::default(), 800.0, vec![]);
        check(&restored);
    }

    #[test]
    fn arrange_tab_windows_split_below_and_move_last_tab_back() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        click(&mut app, &ctx, "Windows");
        click(&mut app, &ctx, "Split Below");
        assert!(matches!(
            app.dock_state.main_surface().root_node(),
            Some(egui_dock::Node::Vertical(_))
        ));
        assert_eq!(
            app.dock_state.find_tab(&Tab::EditHistory).unwrap().node,
            egui_dock::NodeIndex::root().right()
        );
        assert_eq!(app.active_tab, Tab::EditHistory);
        tab_click(
            &mut app,
            &ctx,
            Tab::EditHistory,
            egui::PointerButton::Secondary,
        );
        click(&mut app, &ctx, "Move to Another Pane");
        click(&mut app, &ctx, "Docked");
        assert_eq!(app.dock_state.iter_leaves().count(), 1);
        assert_eq!(app.active_tab, Tab::EditHistory);
        assert_eq!(app.dock_state.find_tab(&Tab::EditHistory).unwrap().tab.0, 3);
        assert!(app.workspace.closed_views.is_empty());
    }

    #[test]
    fn arrange_tab_palette_moves_between_floating_and_docked_panes() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        let surface = app.dock_state.add_window(vec![Tab::Strings]);
        app.dock_state
            .get_window_state_mut(surface)
            .unwrap()
            .set_position(egui::pos2(230.0, 170.0))
            .set_size(egui::vec2(440.0, 300.0));
        app.focus_or_open_tab(Tab::Disassembly);
        pane_command(&mut app, &ctx, "move strings");
        assert!(app.dock_state.main_surface().is_empty());
        assert_eq!(
            app.dock_state.find_tab(&Tab::Disassembly).unwrap().surface,
            surface
        );
        pane_command(&mut app, &ctx, "split below");
        assert_eq!(app.dock_state.iter_leaves().count(), 2);
        pane_command(&mut app, &ctx, "move main");
        assert!(
            app.dock_state
                .find_tab(&Tab::Disassembly)
                .unwrap()
                .surface
                .is_main()
        );
        assert_eq!(app.active_tab, Tab::Disassembly);
        app.focus_or_open_tab(Tab::Strings);
        pane_command(&mut app, &ctx, "move disassembly");
        assert_eq!(app.dock_state.surfaces_count(), 1);
        assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
        assert_eq!(app.active_tab, Tab::Strings);
        assert!(app.workspace.closed_views.is_empty());
    }

    #[test]
    fn arrange_tab_preview_and_escape_leave_the_dock_unchanged() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        let before = app
            .dock_state
            .main_surface()
            .root_node()
            .unwrap()
            .rect()
            .unwrap();
        let mut expected = before;
        expected.min.x = before.center().x;
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("split right".into())],
        );
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(frame.shapes.iter().any(|s| matches!(&s.shape,
            egui::Shape::Rect(r) if r.stroke.color == app.syntax.link && r.rect == expected.shrink(2.0))));
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert_eq!(app.dock_state.iter_leaves().count(), 1);
        assert_eq!(app.active_tab, Tab::EditHistory);
        assert!(app.workspace.closed_views.is_empty());
    }

    #[test]
    fn arrange_tab_omits_unavailable_palette_actions() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        let actions = |app: &mut SleuthreApp| {
            draw(app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
            let count = app
                .command_bar_results
                .iter()
                .filter(|r| {
                    matches!(
                        r.kind,
                        CommandBarResultKind::Action(CommandAction::ArrangeTab(_))
                    )
                })
                .count();
            draw(app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
            count
        };
        assert_eq!(actions(&mut app), 0);
        app.focus_or_open_tab(Tab::Strings);
        assert_eq!(actions(&mut app), 2);
        focus_key(&mut app, &ctx, 800.0);
        assert!(app.workspace.focus_origin.is_some());
        assert_eq!(actions(&mut app), 0);
        assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
    }

    #[test]
    fn close_tabs_other_uses_clicked_tab_preserves_pins_and_reopens_in_order() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        let cursor = app.cursor();
        let history = app.project.as_ref().unwrap().nav_history.clone();
        let order = |app: &SleuthreApp| {
            app.dock_state
                .iter_all_tabs()
                .map(|(_, t)| *t)
                .collect::<Vec<_>>()
        };
        let original = order(&app);
        app.workspace.layouts.toggle_pin(Tab::HexView);
        tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
        click(&mut app, &ctx, "Close Other Tabs");
        assert_eq!(order(&app), [Tab::Strings, Tab::HexView]);
        assert_eq!(app.active_tab, Tab::Strings);
        assert_eq!(app.workspace.closed_views.len(), 2);
        for tab in [Tab::Disassembly, Tab::EditHistory] {
            reopen_key(&mut app, &ctx);
            assert_eq!(app.active_tab, tab);
        }
        assert_eq!(order(&app), original);
        assert!(app.workspace.layouts.is_pinned(Tab::HexView));
        assert_eq!(app.cursor(), cursor);
        assert_eq!(app.project.as_ref().unwrap().nav_history, history);
    }

    #[test]
    fn close_tabs_to_right_skips_pins_and_other_panes() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        app.dock_state.main_surface_mut().split_below(
            egui_dock::NodeIndex::root(),
            0.55,
            vec![Tab::Imports, Tab::Exports],
        );
        app.focus_or_open_tab(Tab::Disassembly);
        app.workspace.layouts.toggle_pin(Tab::HexView);
        tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
        click(&mut app, &ctx, "Close Tabs to the Right");
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert_eq!(app.workspace.closed_views.len(), 1);
        assert_eq!(app.workspace.closed_views[0].tab, Tab::EditHistory);
        assert_eq!(app.dock_state.iter_all_tabs().count(), 5);
        assert!(app.dock_state.find_tab(&Tab::HexView).is_some());
        tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
        click(&mut app, &ctx, "Close Tabs to the Right");
        assert_eq!(app.workspace.closed_views.len(), 1);
        assert_eq!(app.workspace.closed_views[0].tab, Tab::EditHistory);
        assert!(app.workspace.layouts.is_pinned(Tab::HexView));
        assert_eq!(app.dock_state.iter_all_tabs().count(), 5);
    }

    #[test]
    fn close_tabs_windows_menu_only_closes_unpinned_tabs_in_the_active_window() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        let surface = app
            .dock_state
            .add_window(vec![Tab::Strings, Tab::HexView, Tab::EditHistory]);
        app.dock_state
            .get_window_state_mut(surface)
            .unwrap()
            .set_position(egui::pos2(230.0, 170.0))
            .set_size(egui::vec2(440.0, 300.0));
        app.workspace.layouts.toggle_pin(Tab::HexView);
        app.focus_or_open_tab(Tab::Strings);
        click(&mut app, &ctx, "Windows");
        click(&mut app, &ctx, "Close Tabs");
        click(&mut app, &ctx, "Close Unpinned Tabs");
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
        assert!(app.dock_state.find_tab(&Tab::Disassembly).is_some());
        for tab in [Tab::Strings, Tab::EditHistory] {
            reopen_key(&mut app, &ctx);
            assert_eq!(app.dock_state.find_tab(&tab).unwrap().surface, surface);
        }
    }

    #[test]
    fn close_tabs_palette_recovers_from_an_empty_workspace() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("close unpinned".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.workspace.closed_views.len(), 4);
        assert!(app.dock_state.iter_all_tabs().next().is_none());
        click(&mut app, &ctx, "Reopen Disassembly");
        assert!(app.dock_state.find_tab(&Tab::Disassembly).is_some());
        close_view(&mut app, &ctx, Tab::Disassembly);
        click(&mut app, &ctx, "Browse Views…");
        draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.command_bar_active);
        assert_eq!(app.command_bar_input, "@");
    }

    #[test]
    fn close_tabs_palette_omits_unavailable_actions_and_focus_mode() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        let commands = |app: &mut SleuthreApp| {
            draw(app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
            draw(app, &ctx, 800.0, vec![egui::Event::Text("close".into())]);
            let result = app
                .command_bar_results
                .iter()
                .filter(|r| {
                    matches!(
                        r.kind,
                        CommandBarResultKind::Action(CommandAction::CloseTabs(_))
                    )
                })
                .count();
            draw(app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
            result
        };
        assert_eq!(commands(&mut app), 2);
        app.focus_or_open_tab(Tab::Disassembly);
        assert_eq!(commands(&mut app), 3);
        focus_key(&mut app, &ctx, 800.0);
        assert_eq!(commands(&mut app), 0);
        assert!(app.workspace.closed_views.is_empty());
    }

    #[test]
    fn pinned_tab_context_menu_protects_a_background_tab_without_changing_focus() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        let cursor = app.cursor();
        tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
        click(&mut app, &ctx, "Pin Tab");
        assert!(app.workspace.layouts.is_pinned(Tab::Strings));
        assert_eq!(app.active_tab, Tab::EditHistory);
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "📌 Strings").is_some());
        tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Middle);
        assert!(app.dock_state.find_tab(&Tab::Strings).is_some());
        assert!(app.workspace.closed_views.is_empty());
        tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
        click(&mut app, &ctx, "Unpin Tab");
        close_view(&mut app, &ctx, Tab::Strings);
        assert_eq!(app.workspace.closed_views.len(), 1);
        assert_eq!(app.cursor(), cursor);
    }

    #[test]
    fn pinned_tabs_block_group_close_in_docked_and_floating_panes() {
        for floating in [false, true] {
            let ctx = egui::Context::default();
            let mut app = fixture();
            if floating {
                let surface = app.dock_state.add_window(vec![Tab::Strings, Tab::HexView]);
                app.dock_state
                    .get_window_state_mut(surface)
                    .unwrap()
                    .set_position(egui::pos2(230.0, 130.0))
                    .set_size(egui::vec2(440.0, 300.0));
            } else {
                app.focus_or_open_tab(Tab::Strings);
            }
            app.focus_or_open_tab(Tab::HexView);
            click(&mut app, &ctx, "Windows");
            click(&mut app, &ctx, "Pin Active Tab");
            assert!(app.workspace.layouts.is_pinned(Tab::HexView));
            app.focus_or_open_tab(Tab::Strings);
            draw(&mut app, &ctx, 800.0, vec![]);
            let path = app.dock_state.find_tab(&Tab::HexView).unwrap();
            let rect = app.dock_state.leaf(path.node_path()).unwrap().rect();
            let close = rect.right_top() + egui::vec2(-12.0, 13.0);
            click_at(&mut app, &ctx, 800.0, close);
            assert!(app.dock_state.find_tab(&Tab::HexView).is_some());
            assert!(app.dock_state.find_tab(&Tab::Strings).is_some());
            assert!(app.workspace.closed_views.is_empty());
            app.workspace.layouts.toggle_pin(Tab::HexView);
            draw(&mut app, &ctx, 800.0, vec![]);
            click_at(&mut app, &ctx, 800.0, close);
            assert!(
                app.dock_state.find_tab(&Tab::HexView).is_none(),
                "floating = {floating}"
            );
            assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
        }
    }

    #[test]
    fn pinned_tab_palette_and_layout_restoration_keep_pins_local_to_each_layout() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = dir.path().join("workspace.json");
        let ctx = egui::Context::default();
        let mut app = fixture();
        app.restore_workspace(file.clone());
        let run = |app: &mut SleuthreApp, query: &str| {
            draw(app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
            draw(app, &ctx, 800.0, vec![egui::Event::Text(query.into())]);
            draw(app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        };
        run(&mut app, "pin active tab");
        assert!(app.workspace.layouts.is_pinned(Tab::Disassembly));
        app.switch_layout("Analysis", &ctx);
        assert!(!app.workspace.layouts.is_pinned(Tab::Disassembly));
        app.switch_layout("Default", &ctx);
        let mut restored = fixture();
        restored.restore_workspace(file);
        draw(&mut restored, &ctx, 800.0, vec![]);
        assert!(restored.workspace.layouts.is_pinned(Tab::Disassembly));
        run(&mut restored, "unpin active tab");
        assert!(!restored.workspace.layouts.is_pinned(Tab::Disassembly));
    }

    fn reopen_key(app: &mut SleuthreApp, ctx: &egui::Context) {
        let key = switch_key(egui::Key::T, true);
        let mut release = key.clone();
        if let egui::Event::Key { pressed, .. } = &mut release {
            *pressed = false;
        }
        draw(app, ctx, 800.0, vec![key, release]);
    }

    #[test]
    fn reopen_view_recovers_the_last_tab_selected_instruction_and_back_destination() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        let base = app.current_address;
        app.select_instruction(base + 4);
        close_view(&mut app, &ctx, Tab::Disassembly);
        app.jump_to(base + 11);
        reopen_key(&mut app, &ctx);
        assert!(app.dock_state.find_tab(&Tab::Disassembly).is_some());
        assert_eq!(app.current_address, base);
        assert_eq!(app.cursor(), base + 4);
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(base + 11)
        );
        assert!(app.workspace.closed_views.is_empty());
    }

    #[test]
    fn reopen_view_preserves_tab_order_hex_selection_and_list_navigation() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        let tabs = |app: &SleuthreApp| {
            app.dock_state
                .iter_all_tabs()
                .map(|(_, t)| *t)
                .collect::<Vec<_>>()
        };
        let before = tabs(&app);
        let addr = app.cursor();
        app.focus_or_open_tab(Tab::HexView);
        app.hex_view.anchor = Some(addr + 3);
        close_view(&mut app, &ctx, Tab::HexView);
        close_view(&mut app, &ctx, Tab::Strings);
        app.jump_to(addr + 11);
        let history = app.project.as_ref().unwrap().nav_history.clone();
        reopen_key(&mut app, &ctx);
        assert_eq!(app.active_tab, Tab::Strings);
        assert_eq!(app.cursor(), addr + 11);
        assert_eq!(app.project.as_ref().unwrap().nav_history, history);
        reopen_key(&mut app, &ctx);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.cursor(), addr);
        assert_eq!(app.hex_view.anchor, Some(addr + 3));
        assert_eq!(tabs(&app), before);
    }

    #[test]
    fn reopen_view_menu_restores_floating_window_and_palette_skips_open_tabs() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        app.focus_or_open_tab(Tab::Strings);
        close_view(&mut app, &ctx, Tab::Strings);
        app.dock_state.add_window(vec![Tab::Structures]);
        close_view(&mut app, &ctx, Tab::Structures);
        click(&mut app, &ctx, "Windows");
        click(&mut app, &ctx, "Reopen Closed View");
        assert_eq!(app.active_tab, Tab::Structures);
        assert!(
            !app.dock_state
                .find_tab(&Tab::Structures)
                .unwrap()
                .surface
                .is_main()
        );
        app.focus_or_open_tab(Tab::Disassembly);
        app.focus_or_open_tab(Tab::HexView);
        close_view(&mut app, &ctx, Tab::HexView);
        app.focus_or_open_tab(Tab::HexView);
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("reopen".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::Strings);
        assert!(app.workspace.closed_views.is_empty());
        assert_eq!(app.dock_state.iter_all_tabs().count(), 4);
    }

    #[test]
    fn reopen_view_rebuilds_an_intact_split_from_focus_mode() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        app.dock_state.main_surface_mut().split_left(
            egui_dock::NodeIndex::root(),
            0.35,
            vec![Tab::HexView],
        );
        app.focus_or_open_tab(Tab::Disassembly);
        let ratio = |app: &SleuthreApp| match app.dock_state.main_surface().root_node() {
            Some(egui_dock::Node::Horizontal(split)) => split.fraction,
            _ => panic!("expected horizontal split"),
        };
        // The dock constrains the requested size to fit the available width.
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![]);
        let before = ratio(&app);
        close_view(&mut app, &ctx, Tab::HexView);
        focus_key(&mut app, &ctx, 800.0);
        assert!(app.workspace.focus_origin.is_some());
        reopen_key(&mut app, &ctx);
        assert!(app.workspace.focus_origin.is_none());
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(
            app.dock_state.find_tab(&Tab::HexView).unwrap().node,
            egui_dock::NodeIndex::root().left()
        );
        let after = ratio(&app);
        assert!((after - before).abs() < 0.01, "{before} vs {after}");
    }

    #[test]
    fn reopen_view_recently_closed_selects_an_older_entry() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        close_view(&mut app, &ctx, Tab::Strings);
        close_view(&mut app, &ctx, Tab::HexView);
        click(&mut app, &ctx, "Windows");
        click(&mut app, &ctx, "Recently Closed");
        click(&mut app, &ctx, "Strings");
        assert_eq!(app.active_tab, Tab::Strings);
        assert_eq!(app.workspace.closed_views.len(), 1);
        assert_eq!(app.workspace.closed_views[0].tab, Tab::HexView);
        reopen_key(&mut app, &ctx);
        assert_eq!(app.active_tab, Tab::HexView);
    }

    #[test]
    fn reopen_view_guards_input_and_clears_on_layout_and_project_changes() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        close_view(&mut app, &ctx, Tab::Strings);
        click(&mut app, &ctx, "Find edit, name, address or value…");
        reopen_key(&mut app, &ctx);
        assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        app.open_comment(app.cursor());
        reopen_key(&mut app, &ctx);
        assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        app.switch_layout("Analysis", &ctx);
        assert!(app.workspace.closed_views.is_empty());
        close_view(&mut app, &ctx, Tab::Graph);
        assert_eq!(app.workspace.closed_views.len(), 1);
        app.set_project(Project::new("other".into(), "other.bin".into()));
        assert!(app.workspace.closed_views.is_empty());
    }

    #[test]
    fn view_switcher_quick_taps_toggle_recent_views_and_skip_closed_tabs() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        let cursor = app.cursor();
        let history = app.project.as_ref().unwrap().nav_history.clone();
        let order: Vec<_> = app.dock_state.iter_all_tabs().map(|(_, t)| *t).collect();
        for expected in [Tab::HexView, Tab::EditHistory] {
            draw(
                &mut app,
                &ctx,
                800.0,
                vec![switch_key(egui::Key::Tab, false)],
            );
            assert_eq!(app.active_tab, expected);
            assert!(!app.workspace.switcher.active());
        }
        assert_eq!(
            app.dock_state
                .iter_all_tabs()
                .map(|(_, t)| *t)
                .collect::<Vec<_>>(),
            order
        );
        let closed = app.dock_state.find_tab(&Tab::HexView).unwrap();
        app.dock_state.remove_tab(closed);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![switch_key(egui::Key::Tab, false)],
        );
        assert_eq!(app.active_tab, Tab::Strings);
        assert!(app.dock_state.find_tab(&Tab::HexView).is_none());
        assert_eq!(app.cursor(), cursor);
        assert_eq!(app.project.as_ref().unwrap().nav_history, history);
    }

    #[test]
    fn view_switcher_ctrl_release_commits_once_and_escape_preserves_recency() {
        use egui::{Key, Modifiers};
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        let before = serde_json::to_value(&app.workspace.layouts).unwrap();
        let hold = |app: &mut SleuthreApp, key: Key, reverse| {
            draw(
                app,
                &ctx,
                800.0,
                vec![
                    egui::Event::ModifiersChanged(Modifiers::CTRL),
                    switch_key(key, reverse),
                ],
            )
        };
        hold(&mut app, Key::Tab, false);
        let overlay = hold(&mut app, Key::Tab, false);
        assert!(graph_text(&overlay, "Release Ctrl to switch").is_some());
        assert_eq!(app.active_tab, Tab::EditHistory);
        assert_eq!(
            serde_json::to_value(&app.workspace.layouts).unwrap(),
            before
        );
        hold(&mut app, Key::ArrowDown, false);
        hold(&mut app, Key::Escape, false);
        assert!(!app.workspace.switcher.active());
        assert_eq!(app.active_tab, Tab::EditHistory);
        hold(&mut app, Key::Tab, false);
        hold(&mut app, Key::Tab, false);
        hold(&mut app, Key::Tab, true);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::ModifiersChanged(Modifiers::NONE)],
        );
        assert_eq!(app.active_tab, Tab::HexView);
        hold(&mut app, Key::Tab, true);
        hold(&mut app, Key::Enter, false);
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert!(!app.workspace.switcher.active());
        assert_eq!(app.cursor(), 0x140001000);
    }

    #[test]
    fn view_switcher_menu_clicks_and_palette_reach_detached_tabs() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        app.dock_state.add_window(vec![Tab::Structures]);
        click(&mut app, &ctx, "Windows");
        click(&mut app, &ctx, "Switch View…");
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "Floating").is_some());
        click(&mut app, &ctx, "Floating");
        assert_eq!(app.active_tab, Tab::Structures);
        assert!(
            !app.dock_state
                .find_tab(&Tab::Structures)
                .unwrap()
                .surface
                .is_main()
        );
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        assert!(app.command_bar_active, "palette did not open");
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("switch view".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert!(app.workspace.switcher.active());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::HexView);
    }

    #[test]
    fn view_switcher_raises_the_selected_window_and_cancels_when_deactivated() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        for tab in [Tab::Strings, Tab::Structures] {
            let surface = app.dock_state.add_window(vec![tab]);
            app.dock_state
                .get_window_state_mut(surface)
                .unwrap()
                .set_position(egui::pos2(350.0, 100.0))
                .set_size(egui::vec2(375.0, 320.0));
            app.focus_or_open_tab(tab);
            draw(&mut app, &ctx, 1000.0, vec![]);
            draw(&mut app, &ctx, 1000.0, vec![]);
        }
        let front = ctx.top_layer_id().unwrap();
        let hold = vec![
            egui::Event::ModifiersChanged(egui::Modifiers::CTRL),
            switch_key(egui::Key::Tab, false),
        ];
        draw(&mut app, &ctx, 1000.0, hold);
        draw(
            &mut app,
            &ctx,
            1000.0,
            vec![egui::Event::WindowFocused(false)],
        );
        assert!(!app.workspace.switcher.active());
        assert_eq!(app.active_tab, Tab::Structures);
        assert_eq!(ctx.top_layer_id(), Some(front));
        draw(
            &mut app,
            &ctx,
            1000.0,
            vec![
                egui::Event::WindowFocused(true),
                switch_key(egui::Key::Tab, false),
            ],
        );
        assert_eq!(app.active_tab, Tab::Strings);
        assert_ne!(ctx.top_layer_id().unwrap(), front);
    }

    #[test]
    fn view_switcher_honors_text_fields_modals_focus_mode_and_project_replacement() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        let cycle = |app: &mut SleuthreApp| {
            draw(app, &ctx, 800.0, vec![switch_key(egui::Key::Tab, false)]);
        };
        cycle(&mut app);
        assert_eq!(app.active_tab, Tab::Disassembly);
        app.focus_or_open_tab(Tab::EditHistory);
        click(&mut app, &ctx, "Find edit, name, address or value…");
        cycle(&mut app);
        assert_eq!(app.active_tab, Tab::EditHistory);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        app.open_comment(app.cursor());
        cycle(&mut app);
        assert_eq!(app.active_tab, Tab::EditHistory);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        focus_key(&mut app, &ctx, 800.0);
        assert_eq!(app.workspace.focus_origin, Some(Tab::EditHistory));
        app.focus_or_open_tab(Tab::Strings);
        draw(&mut app, &ctx, 800.0, vec![]);
        cycle(&mut app);
        assert_eq!(app.active_tab, Tab::EditHistory);
        cycle(&mut app);
        assert_eq!(app.active_tab, Tab::Strings);
        focus_key(&mut app, &ctx, 800.0);
        cycle(&mut app);
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![
                egui::Event::ModifiersChanged(egui::Modifiers::CTRL),
                switch_key(egui::Key::Tab, false),
            ],
        );
        assert!(app.workspace.switcher.active());
        app.set_project(Project::new("other".into(), "other.bin".into()));
        assert!(!app.workspace.switcher.active());
    }

    fn focus_key(app: &mut SleuthreApp, ctx: &egui::Context, width: f32) -> egui::FullOutput {
        let mut release = press(egui::Key::F11);
        if let egui::Event::Key { pressed, .. } = &mut release {
            *pressed = false;
        }
        draw(app, ctx, width, vec![press(egui::Key::F11)]);
        draw(app, ctx, width, vec![release])
    }

    #[test]
    fn focus_mode_temporarily_maximizes_one_view_and_preserves_saved_dock() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = dir.path().join("workspace.json");
        let project_file = dir.path().join("focus.slre");
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.restore_workspace(file.clone());
        draw(&mut app, &ctx, 1440.0, vec![layout_key(egui::Key::Num1)]);
        app.workspace.inspector = true;
        app.output_panel_visible = true;
        app.focus_or_open_tab(Tab::Decompiler);
        app.dock_state.add_window(vec![Tab::EditHistory]);
        for _ in 0..3 {
            draw(&mut app, &ctx, 1440.0, vec![]);
        }
        let cursor = app.cursor();
        let arrangement = serde_json::to_value(&app.workspace.layouts).unwrap();
        let focused = focus_key(&mut app, &ctx, 1440.0);
        assert!(graph_text(&focused, "Restore layout").is_some());
        for hidden in [
            "Functions",
            "Inspector",
            "Output",
            "Edit History",
            "Layout  ·  Analysis",
        ] {
            assert!(graph_text(&focused, hidden).is_none(), "{hidden}");
        }
        assert_eq!(app.workspace.focus_origin, Some(Tab::Decompiler));
        assert_eq!(app.active_tab, Tab::Decompiler);
        assert_eq!(app.dock_state.surfaces_count(), 2);
        draw(
            &mut app,
            &ctx,
            1440.0,
            vec![location_shortcut(egui::Key::U)],
        );
        assert_eq!(app.active_tab, Tab::EditHistory);
        app.focus_or_open_tab(Tab::HexView);
        draw(&mut app, &ctx, 1440.0, vec![]);
        assert!(app.dock_state.find_tab(&Tab::HexView).is_none());
        assert_eq!(app.cursor(), cursor);
        assert!(app.save_to(&project_file));
        assert_eq!(
            serde_json::to_value(&app.workspace.layouts).unwrap(),
            arrangement
        );
        let mut restored = SleuthreApp::default();
        restored.restore_workspace(file);
        restored.load_project_from_path(&project_file);
        draw(&mut restored, &egui::Context::default(), 1440.0, vec![]);
        assert!(restored.workspace.focus_origin.is_none());
        assert_eq!(restored.active_tab, Tab::Decompiler);
        assert_eq!(restored.dock_state.surfaces_count(), 2);
        assert!(restored.workspace.inspector && restored.output_panel_visible);
        let full = focus_key(&mut app, &ctx, 1440.0);
        assert!(graph_text(&full, "Functions").is_some());
        assert!(graph_text(&full, "Restore layout").is_none());
        assert_eq!(app.active_tab, Tab::Decompiler);
        assert!(app.workspace.inspector && app.output_panel_visible);
        assert_eq!(app.cursor(), cursor);
        assert_eq!(app.dock_state.surfaces_count(), 2);
    }

    #[test]
    fn focus_mode_double_click_and_restore_button_keep_navigation_and_edits() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        click(&mut app, &ctx, "Disassembly");
        click(&mut app, &ctx, "Disassembly");
        assert_eq!(app.workspace.focus_origin, Some(Tab::Disassembly));
        click(&mut app, &ctx, "Hex");
        assert_eq!(app.active_tab, Tab::HexView);
        app.jump_to(0x140002000);
        app.project
            .as_mut()
            .unwrap()
            .execute(re_core::project::UndoCommand::Comment {
                address: 0x140002000,
                old_comment: None,
                new_comment: Some("keep".into()),
            });
        click(&mut app, &ctx, "Restore layout");
        draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.workspace.focus_origin.is_none());
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert_eq!(app.dock_state.iter_all_tabs().count(), 1);
        assert_eq!(app.cursor(), 0x140002000);
        let p = app.project.as_mut().unwrap();
        assert_eq!(p.comments[&0x140002000], "keep");
        assert_eq!(p.navigate_back(), Some(origin));
        assert!(p.can_undo());
    }

    #[test]
    fn focus_mode_respects_editors_popups_and_layout_actions() {
        let ctx = egui::Context::default();
        let mut app = SleuthreApp::default();
        focus_key(&mut app, &ctx, 800.0);
        assert!(app.workspace.focus_origin.is_none());
        app = fixture();
        click(&mut app, &ctx, "View");
        focus_key(&mut app, &ctx, 800.0);
        assert!(app.workspace.focus_origin.is_none());
        click(&mut app, &ctx, "Focus Mode");
        assert!(app.workspace.focus_origin.is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::G)]);
        focus_key(&mut app, &ctx, 800.0);
        assert!(app.workspace.focus_origin.is_some() && app.command_bar_active);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(app.workspace.focus_origin.is_some());
        app.open_comment(app.cursor());
        focus_key(&mut app, &ctx, 800.0);
        assert!(app.workspace.focus_origin.is_some() && app.comment_address.is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num3)]);
        assert!(app.workspace.focus_origin.is_none());
        assert_eq!(app.workspace.layouts.active, "Data inspection");
        assert_eq!(app.active_tab, Tab::HexView);
        focus_key(&mut app, &ctx, 800.0);
        draw(&mut app, &ctx, 800.0, vec![compare_key()]);
        assert!(app.workspace.focus_origin.is_none());
        assert!(app.dock_state.find_tab(&Tab::Decompiler).is_some());
    }

    #[test]
    fn focus_mode_picker_and_palette_visit_temporary_views_without_adding_tabs() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::EditHistory);
        focus_key(&mut app, &ctx, 800.0);
        click(&mut app, &ctx, "Edit History");
        click(&mut app, &ctx, "Disassembly");
        assert_eq!(app.active_tab, Tab::Disassembly);
        click(&mut app, &ctx, "Disassembly");
        click(&mut app, &ctx, "More views…");
        draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.command_bar_active);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("strings".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::Strings);
        assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("focus mode".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert!(app.workspace.focus_origin.is_none());
        assert_eq!(app.active_tab, Tab::EditHistory);
        assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
    }

    fn history_command(app: &mut SleuthreApp, ctx: &egui::Context, query: &str) {
        draw(app, ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(app, ctx, 800.0, vec![egui::Event::Text(query.into())]);
        assert!(
            matches!(
                app.command_bar_results.first().map(|r| &r.kind),
                Some(CommandBarResultKind::Action(CommandAction::LayoutStep(_)))
            ),
            "{query}"
        );
        draw(app, ctx, 800.0, vec![press(egui::Key::Enter)]);
    }

    #[test]
    fn layout_history_menu_and_palette_keep_edits_and_navigation_intact() {
        use crate::workspace::layouts::LayoutStep::*;
        let ctx = egui::Context::default();
        let mut app = structures_fixture();
        app.focus_or_open_tab(Tab::Strings);
        draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.layout_step_description(Undo).is_none());
        pane_command(&mut app, &ctx, "split right");
        assert_eq!(app.dock_state.iter_leaves().count(), 2);
        app.jump_to(0x14000100B);
        let cursor = app.cursor();
        let project = app.project.as_ref().unwrap();
        let generation = project.edit_generation();
        let history = project.nav_history.clone();
        let edits = project.undo_stack.len();
        click(&mut app, &ctx, "Layout  ·  Default  ▾");
        click(&mut app, &ctx, "Undo Layout Change");
        assert_eq!(app.dock_state.iter_leaves().count(), 1);
        assert!(app.layout_step_description(Undo).is_none());
        assert!(app.layout_step_description(Redo).is_some());
        app.focus_or_open_tab(Tab::Disassembly);
        draw(&mut app, &ctx, 800.0, vec![]);
        history_command(&mut app, &ctx, "redo layout");
        assert_eq!(app.dock_state.iter_leaves().count(), 2);
        assert!(app.layout_step_description(Redo).is_none());
        history_command(&mut app, &ctx, "undo layout");
        assert_eq!(app.active_tab, Tab::Disassembly);
        assert_eq!(app.cursor(), cursor);
        let project = app.project.as_ref().unwrap();
        assert_eq!(project.nav_history, history);
        assert_eq!(project.edit_generation(), generation);
        assert_eq!(project.undo_stack.len(), edits);
        app.workspace.layouts.toggle_pin(Tab::Strings);
        draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.layout_step_description(Redo).is_none());
        history_command(&mut app, &ctx, "undo layout");
        assert!(!app.workspace.layouts.is_pinned(Tab::Strings));
    }

    #[test]
    fn layout_history_divider_drag_is_one_step() {
        use crate::workspace::layouts::LayoutStep::*;
        let ctx = egui::Context::default();
        let mut app = fixture();
        let root = egui_dock::NodeIndex::root();
        app.dock_state
            .main_surface_mut()
            .split_right(root, 0.5, vec![Tab::Strings]);
        let width = |app: &SleuthreApp| {
            app.dock_state.main_surface()[root.left()]
                .rect()
                .unwrap()
                .width()
        };
        draw(&mut app, &ctx, 1280.0, vec![]);
        draw(&mut app, &ctx, 1280.0, vec![]);
        let initial = width(&app);
        let start = app.dock_state.main_surface()[root].rect().unwrap().center();
        drag_pointer(&mut app, &ctx, start, start + egui::vec2(80.0, 0.0));
        draw(&mut app, &ctx, 1280.0, vec![]);
        let resized = width(&app);
        assert!(resized > initial + 50.0);
        app.step_layout(&ctx, Undo);
        draw(&mut app, &ctx, 1280.0, vec![]);
        assert_eq!(width(&app), initial);
        assert!(app.layout_step_description(Undo).is_none());
        app.step_layout(&ctx, Redo);
        draw(&mut app, &ctx, 1280.0, vec![]);
        assert_eq!(width(&app), resized);
    }

    #[test]
    fn layout_history_batch_close_restores_selection_pins_and_reopen_order() {
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        app.workspace.layouts.toggle_pin(Tab::HexView);
        tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
        click(&mut app, &ctx, "Close Other Tabs");
        let closed = |app: &SleuthreApp| {
            app.workspace
                .closed_views
                .iter()
                .map(|view| view.tab)
                .collect::<Vec<_>>()
        };
        let original = closed(&app);
        assert_eq!(original.len(), 2);
        history_command(&mut app, &ctx, "undo layout");
        assert_eq!(app.dock_state.iter_all_tabs().count(), 4);
        assert_eq!(app.active_tab, Tab::EditHistory);
        assert!(app.workspace.layouts.is_pinned(Tab::HexView));
        assert!(closed(&app).is_empty());
        history_command(&mut app, &ctx, "redo layout");
        assert_eq!(closed(&app), original);
        assert_eq!(app.active_tab, Tab::Strings);
        assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
    }

    #[test]
    fn layout_history_last_tab_and_recently_closed_round_trip() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        close_view(&mut app, &ctx, Tab::Disassembly);
        assert_eq!(app.workspace.closed_views.len(), 1);
        history_command(&mut app, &ctx, "undo layout");
        assert!(app.dock_state.find_tab(&Tab::Disassembly).is_some());
        assert!(app.workspace.closed_views.is_empty());
        history_command(&mut app, &ctx, "redo layout");
        assert_eq!(app.dock_state.iter_all_tabs().count(), 0);
        assert_eq!(app.workspace.closed_views.len(), 1);
        assert_eq!(app.workspace.closed_views[0].tab, Tab::Disassembly);
    }

    #[test]
    fn layout_history_swap_restores_the_floating_group() {
        use crate::workspace::layouts::LayoutStep::*;
        let ctx = egui::Context::default();
        let mut app = fixture();
        let window = app.dock_state.add_window(vec![Tab::Imports, Tab::HexView]);
        app.dock_state
            .get_window_state_mut(window)
            .unwrap()
            .set_position(egui::pos2(230.0, 170.0))
            .set_size(egui::vec2(440.0, 300.0));
        app.focus_or_open_tab(Tab::Disassembly);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![]);
        pane_command(&mut app, &ctx, "swap imports");
        history_command(&mut app, &ctx, "undo layout");
        for _ in 0..3 {
            draw(&mut app, &ctx, 800.0, vec![]);
        }
        assert!(
            app.dock_state
                .find_tab(&Tab::Disassembly)
                .unwrap()
                .surface
                .is_main()
        );
        assert_eq!(
            app.dock_state.find_tab(&Tab::Imports).unwrap().surface,
            window
        );
        assert!(app.layout_step_description(Redo).is_some());
        history_command(&mut app, &ctx, "redo layout");
        assert_eq!(
            app.dock_state.find_tab(&Tab::Disassembly).unwrap().surface,
            window
        );
        assert!(app.layout_step_description(Redo).is_none());
    }

    #[test]
    fn layout_history_excludes_focus_and_screen_resize_and_resets_at_boundaries() {
        use crate::workspace::layouts::LayoutStep::*;
        let ctx = egui::Context::default();
        let mut app = fixture();
        let root = egui_dock::NodeIndex::root();
        app.dock_state
            .main_surface_mut()
            .split_right(root, 0.7, vec![Tab::Strings]);
        draw(&mut app, &ctx, 1320.0, vec![]);
        app.focus_or_open_tab(Tab::Strings);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.layout_step_description(Undo).is_none());
        pane_command(&mut app, &ctx, "equalize");
        assert!(app.layout_step_description(Undo).is_some());
        focus_key(&mut app, &ctx, 800.0);
        assert!(app.layout_step_description(Undo).is_none());
        focus_key(&mut app, &ctx, 800.0);
        history_command(&mut app, &ctx, "undo layout");
        assert!(matches!(&app.dock_state.main_surface()[root],
            egui_dock::Node::Horizontal(split) if split.fraction > 0.55));
        assert!(app.layout_step_description(Redo).is_some());
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num1)]);
        assert!(app.layout_step_description(Redo).is_none());
        assert!(app.layout_step_description(Undo).is_none());
        app.workspace.inspector = true;
        draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.layout_step_description(Undo).is_some());
        app.set_project(fixture().project.take().unwrap());
        draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.layout_step_description(Undo).is_none());
        assert!(
            serde_json::to_value(&app.workspace.layouts)
                .unwrap()
                .get("history")
                .is_none()
        );
    }

    #[test]
    fn layout_preview_menu_matches_preset_orientation_without_installing_it() {
        for width in [800.0, 1320.0] {
            let ctx = egui::Context::default();
            let mut app = fixture();
            click_at_width(&mut app, &ctx, width, "Layout  ·  Default  ▾");
            let menu = draw(&mut app, &ctx, width, vec![]);
            let pos = graph_text(&menu, "Data inspection").unwrap() + egui::vec2(10.0, 6.0);
            let before = serde_json::to_value(&app.workspace.layouts).unwrap();
            draw(&mut app, &ctx, width, vec![egui::Event::PointerMoved(pos)]);
            let frame = draw(&mut app, &ctx, width, vec![]);
            let header =
                graph_text(&frame, "Preview · Data inspection").expect("visible menu preview");
            let strings = graph_text(&frame, "Strings").unwrap();
            let structures = graph_text(&frame, "Structures").unwrap();
            if width == 800.0 {
                assert!(structures.y > strings.y + 40.0);
                assert!(header.x < pos.x);
            } else {
                assert!(structures.x > strings.x + 80.0);
                assert!(header.x > pos.x);
            }
            assert!(graph_text(&frame, "2 panes  ·  4 tabs").is_some());
            assert_eq!(
                serde_json::to_value(&app.workspace.layouts).unwrap(),
                before
            );
            assert_eq!(app.dock_state.iter_leaves().count(), 1);
            click_at(&mut app, &ctx, width, pos);
            assert_eq!(app.workspace.layouts.active, "Data inspection");
            assert_eq!(app.dock_state.iter_leaves().count(), 2);
            let frame = draw(&mut app, &ctx, width, vec![]);
            assert!(graph_text(&frame, "Preview ·").is_none());
        }
    }

    #[test]
    fn layout_preview_palette_arrows_and_escape_preserve_history_and_focus() {
        use crate::workspace::layouts::LayoutStep::*;
        let ctx = egui::Context::default();
        let mut app = switcher_fixture(&ctx);
        close_view(&mut app, &ctx, Tab::Strings);
        app.step_layout(&ctx, Undo);
        draw(&mut app, &ctx, 800.0, vec![]);
        let before = serde_json::to_value(&app.workspace.layouts).unwrap();
        let selected = app.active_tab;
        let cursor = app.cursor();
        assert!(app.layout_step_description(Redo).is_some());
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("layout".into())],
        );
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "Preview · Analysis").is_some());
        let next = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
        assert!(graph_text(&next, "Preview · Debugging").is_some());
        assert!(graph_text(&next, "2 panes  ·  3 tabs").is_some());
        let frame = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(graph_text(&frame, "Preview ·").is_none());
        assert_eq!(
            serde_json::to_value(&app.workspace.layouts).unwrap(),
            before
        );
        assert!(app.layout_step_description(Redo).is_some());
        assert_eq!(app.cursor(), cursor);
        assert_eq!(app.active_tab, selected);
        assert!(app.debugger_remote.is_none());
    }

    #[test]
    fn layout_preview_empty_dock_does_not_show_the_saved_startup_tab() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        close_view(&mut app, &ctx, Tab::Disassembly);
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("layout default".into())],
        );
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "Preview · Default").is_some());
        assert!(graph_text(&frame, "1 pane").is_none());
        assert!(graph_text(&frame, "Disassembly").is_none());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        assert!(app.dock_state.iter_all_tabs().next().is_none());
        assert_eq!(app.workspace.closed_views[0].tab, Tab::Disassembly);
    }

    #[test]
    fn layout_preview_named_copy_shows_pins_panels_and_floating_tabs_before_enter() {
        let ctx = egui::Context::default();
        let mut app = fixture();
        app.workspace.layouts.dialog =
            Some(crate::workspace::layouts::Dialog::Save("Review".into()));
        click(&mut app, &ctx, "Save layout");
        assert_eq!(app.workspace.layouts.active, "Review");
        let root = egui_dock::NodeIndex::root();
        app.dock_state
            .main_surface_mut()
            .split_right(root, 0.6, vec![Tab::Strings, Tab::Imports]);
        app.workspace.layouts.toggle_pin(Tab::Strings);
        app.workspace.inspector = true;
        app.output_panel_visible = true;
        let window = app.dock_state.add_window(vec![Tab::HexView]);
        app.dock_state
            .get_window_state_mut(window)
            .unwrap()
            .set_position(egui::pos2(140.0, 100.0))
            .set_size(egui::vec2(350.0, 260.0));
        app.focus_or_open_tab(Tab::Strings);
        draw(&mut app, &ctx, 1320.0, vec![]);
        draw(&mut app, &ctx, 1320.0, vec![]);
        app.switch_layout("Default", &ctx);
        draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::P)]);
        draw(
            &mut app,
            &ctx,
            1320.0,
            vec![egui::Event::Text("layout review".into())],
        );
        let frame = draw(&mut app, &ctx, 1320.0, vec![]);
        for text in [
            "Preview · Review",
            "📌 Strings",
            "Hex View",
            "Imports",
            "3 panes  ·  4 tabs  ·  1 floating  ·  1 pinned  ·  Inspector  ·  Output",
        ] {
            assert!(graph_text(&frame, text).is_some(), "missing {text}");
        }
        assert_eq!(app.dock_state.iter_leaves().count(), 1);
        assert!(!app.workspace.inspector);
        assert!(!app.output_panel_visible);
        draw(&mut app, &ctx, 1320.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.workspace.layouts.active, "Review");
        assert_eq!(app.dock_state.iter_leaves().count(), 3);
        assert!(app.workspace.inspector && app.output_panel_visible);
        assert!(app.workspace.layouts.is_pinned(Tab::Strings));
        assert_eq!(app.active_tab, Tab::Strings);
    }

    #[test]
    fn workspace_layout_shortcuts_preserve_project_and_restore_independent_panes() {
        let mut app = structures_fixture();
        let ctx = egui::Context::default();
        let origin = app.cursor();
        let generation = app.project.as_ref().unwrap().edit_generation();
        draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::Num1)]);
        assert!(matches!(
            app.dock_state.main_surface().root_node(),
            Some(egui_dock::Node::Horizontal(_))
        ));
        app.focus_or_open_tab(Tab::Xrefs);
        app.workspace.inspector = true;
        draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::Num2)]);
        assert!(app.dock_state.find_tab(&Tab::Debugger).is_some());
        assert!(!app.workspace.inspector);
        assert!(app.debugger_remote.is_none());
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num3)]);
        assert!(matches!(
            app.dock_state.main_surface().root_node(),
            Some(egui_dock::Node::Vertical(_))
        ));
        assert_eq!(app.active_tab, Tab::HexView);
        assert!(app.dock_state.find_tab(&Tab::DataInspector).is_some());
        draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::Num1)]);
        assert_eq!(app.active_tab, Tab::Xrefs);
        assert!(app.workspace.inspector);
        assert_eq!(app.cursor(), origin);
        let p = app.project.as_ref().unwrap();
        assert_eq!(p.edit_generation(), generation);
        assert_eq!(p.undo_stack.len(), 1);
    }

    #[test]
    fn workspace_layout_save_switch_and_delete_from_menu_and_palette() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Layout  ·  Default  ▾");
        click(&mut app, &ctx, "Save layout as…");
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("Notes".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num2)]);
        assert_eq!(app.workspace.layouts.active, "Default");
        click(&mut app, &ctx, "Save layout");
        assert_eq!(app.workspace.layouts.active, "Notes");
        app.focus_or_open_tab(Tab::EditHistory);
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num3)]);
        assert_eq!(app.workspace.layouts.active, "Data inspection");
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::G)]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text(">layout notes".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num1)]);
        assert_eq!(app.workspace.layouts.active, "Data inspection");
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert_eq!(app.active_tab, Tab::EditHistory);
        click(&mut app, &ctx, "Layout  ·  Notes  ▾");
        click(&mut app, &ctx, "Delete layout…");
        click(&mut app, &ctx, "Cancel");
        assert_eq!(app.workspace.layouts.active, "Notes");
        click(&mut app, &ctx, "Layout  ·  Notes  ▾");
        click(&mut app, &ctx, "Delete layout…");
        click(&mut app, &ctx, "Delete layout");
        assert_eq!(app.workspace.layouts.active, "Default");
        assert!(!app.workspace.layouts.names().any(|name| name == "Notes"));
        assert_eq!(app.active_tab, Tab::Disassembly);
    }

    #[test]
    fn workspace_layout_reset_preserves_renamed_copy_and_rejects_reserved_names() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = dir.path().join("workspace.json");
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.restore_workspace(file.clone());
        app.focus_or_open_tab(Tab::EditHistory);
        click(&mut app, &ctx, "Layout  ·  Default  ▾");
        click(&mut app, &ctx, "Save layout as…");
        draw(&mut app, &ctx, 800.0, vec![]);
        let frame = draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("analysis".into())],
        );
        assert!(graph_text(&frame, "That layout name is already in use.").is_some());
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        assert!(app.any_modal_active());
        click(&mut app, &ctx, "Cancel");
        click(&mut app, &ctx, "Layout  ·  Default  ▾");
        click(&mut app, &ctx, "Save layout as…");
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text("Review".into())],
        );
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        click(&mut app, &ctx, "Layout  ·  Review  ▾");
        click(&mut app, &ctx, "Rename layout…");
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::Text(" log".into())],
        );
        click(&mut app, &ctx, "Rename");
        assert_eq!(app.workspace.layouts.active, "Review log");
        click(&mut app, &ctx, "Layout  ·  Review log  ▾");
        click(&mut app, &ctx, "Default");
        click(&mut app, &ctx, "Layout  ·  Default  ▾");
        click(&mut app, &ctx, "Reset layout…");
        click(&mut app, &ctx, "Reset layout");
        assert!(app.dock_state.find_tab(&Tab::EditHistory).is_none());
        let mut reopened = fixture();
        reopened.restore_workspace(file);
        draw(&mut reopened, &ctx, 800.0, vec![]);
        assert!(!reopened.workspace.layouts.names().any(|n| n == "Review"));
        reopened.switch_layout("Review log", &ctx);
        assert_eq!(reopened.active_tab, Tab::EditHistory);
    }

    #[test]
    fn workspace_layout_reopens_with_split_ratios_focused_tab_and_floating_window() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = dir.path().join("workspace.json");
        let project_file = dir.path().join("layout.slre");
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.restore_workspace(file.clone());
        draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::Num1)]);
        let tree = app.dock_state.main_surface_mut();
        tree.split_below(
            egui_dock::NodeIndex::root().left(),
            0.62,
            vec![Tab::HexView, Tab::Strings],
        );
        app.dock_state.add_window(vec![Tab::EditHistory]);
        app.focus_or_open_tab(Tab::Strings);
        for _ in 0..3 {
            draw(&mut app, &ctx, 1320.0, vec![]);
        }
        let bounds = |app: &SleuthreApp| {
            app.dock_state[egui_dock::SurfaceIndex(1)]
                .root_node()
                .unwrap()
                .rect()
                .unwrap()
        };
        let original = bounds(&app);
        let egui_dock::Node::Vertical(before) =
            &app.dock_state.main_surface()[egui_dock::NodeIndex::root().left()]
        else {
            panic!()
        };
        let fraction = before.fraction;
        // The dock constrains the requested ratio to the available height.
        assert!(fraction > 0.55);
        assert!(app.save_to(&project_file));
        let mut restored = SleuthreApp::default();
        restored.restore_workspace(file);
        let ctx = egui::Context::default();
        draw(&mut restored, &ctx, 1320.0, vec![]);
        assert!(restored.project.is_none());
        assert_eq!(restored.dock_state.iter_all_tabs().count(), 1);
        restored.load_project_from_path(&project_file);
        draw(&mut restored, &ctx, 1320.0, vec![]);
        assert_eq!(restored.workspace.layouts.active, "Analysis");
        draw(&mut restored, &ctx, 1320.0, vec![]);
        let reopened = bounds(&restored);
        assert!(
            original.min.distance(reopened.min) < 2.0 && original.max.distance(reopened.max) < 2.0,
            "{original:?} vs {reopened:?}"
        );
        assert_eq!(restored.active_tab, Tab::Strings);
        let tree = restored.dock_state.main_surface();
        let egui_dock::Node::Vertical(split) = &tree[egui_dock::NodeIndex::root().left()] else {
            panic!()
        };
        assert!(
            (split.fraction - fraction).abs() < 0.01,
            "expected {fraction}, got {}",
            split.fraction
        );
        let path = restored.dock_state.find_tab(&Tab::Strings).unwrap();
        assert_eq!(
            restored.dock_state.leaf(path.node_path()).unwrap().tabs,
            [Tab::HexView, Tab::Strings]
        );
        assert_ne!(
            restored
                .dock_state
                .find_tab(&Tab::EditHistory)
                .unwrap()
                .surface
                .0,
            0
        );
    }

    fn compare_key() -> egui::Event {
        egui::Event::Key {
            key: egui::Key::F5,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::SHIFT,
        }
    }

    #[test]
    fn compare_reuses_tabs_and_keeps_both_visible_at_different_widths() {
        for width in [800.0, 1280.0] {
            let mut app = fixture();
            let ctx = egui::Context::default();
            app.focus_or_open_tab(Tab::Decompiler);
            app.focus_or_open_tab(Tab::Strings);
            draw(&mut app, &ctx, width, vec![]);
            draw(&mut app, &ctx, width, vec![compare_key()]);
            draw(&mut app, &ctx, width, vec![]);
            let rect = |app: &SleuthreApp, tab| {
                let path = app.dock_state.find_tab(&tab).unwrap();
                let leaf = app.dock_state.leaf(path.node_path()).unwrap();
                assert_eq!(leaf.active, path.tab);
                leaf.viewport
            };
            let listing = rect(&app, Tab::Disassembly);
            let pseudo = rect(&app, Tab::Decompiler);
            if width == 800.0 {
                assert!(listing.bottom() < pseudo.top());
            } else {
                assert!(listing.right() < pseudo.left());
            }
            app.compare_requested = Some(CodeComparison::Pair);
            draw(&mut app, &ctx, width, vec![]);
            assert_eq!(rect(&app, Tab::Disassembly), listing);
            assert_eq!(rect(&app, Tab::Decompiler), pseudo);
            assert_eq!(app.dock_state.iter_all_tabs().count(), 3);
            assert!(app.dock_state.find_tab(&Tab::Strings).is_some());
        }
    }

    #[test]
    fn graph_comparison_reuses_existing_panes_and_other_tabs() {
        for width in [800.0, 1280.0] {
            let mut app = fixture();
            let ctx = egui::Context::default();
            app.focus_or_open_tab(Tab::Graph);
            app.focus_or_open_tab(Tab::Strings);
            app.compare_requested = Some(CodeComparison::Pair);
            draw(&mut app, &ctx, width, vec![]);
            let mut previous = None;
            for _ in 0..2 {
                app.compare_requested = Some(CodeComparison::WithGraph);
                draw(&mut app, &ctx, width, vec![]);
                draw(&mut app, &ctx, width, vec![]);
                let panes = [Tab::Disassembly, Tab::Graph, Tab::Decompiler].map(|tab| {
                    let path = app.dock_state.find_tab(&tab).unwrap();
                    let leaf = app.dock_state.leaf(path.node_path()).unwrap();
                    assert_eq!(leaf.active, path.tab);
                    assert!(leaf.viewport.height() > 45.0);
                    leaf.viewport
                });
                assert!(panes[0].bottom() < panes[1].top());
                assert!(!panes[2].intersects(panes[0]) && !panes[2].intersects(panes[1]));
                if let Some(old) = previous {
                    assert_eq!(panes, old);
                }
                previous = Some(panes);
                assert_eq!(app.dock_state.iter_all_tabs().count(), 4);
                assert!(app.dock_state.find_tab(&Tab::Strings).is_some());
            }
        }
    }

    fn graph_text(frame: &egui::FullOutput, prefix: &str) -> Option<egui::Pos2> {
        frame.shapes.iter().find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().starts_with(prefix) => Some(t.pos),
            _ => None,
        })
    }

    fn drag_pointer(
        app: &mut SleuthreApp,
        ctx: &egui::Context,
        start: egui::Pos2,
        end: egui::Pos2,
    ) {
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            pressed,
            button: egui::PointerButton::Primary,
            modifiers: egui::Modifiers::NONE,
        };
        draw(
            app,
            ctx,
            1280.0,
            vec![egui::Event::PointerMoved(start), button(start, true)],
        );
        draw(app, ctx, 1280.0, vec![egui::Event::PointerMoved(end)]);
        draw(app, ctx, 1280.0, vec![button(end, false)]);
    }

    #[test]
    fn graph_fit_overview_opens_a_distant_block_without_selecting_it() {
        use re_core::analysis::cfg::{BasicBlock, EdgeKind};
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::Graph);
        app.ensure_cfg();
        let origin = app.cursor();
        let mut graph = ControlFlowGraph::new();
        let mut previous = None;
        for address in origin..origin + 22 {
            let node = graph.add_block(BasicBlock {
                start_address: address,
                end_address: address + 1,
                instructions: vec![address],
            });
            if let Some(parent) = previous {
                graph.graph.add_edge(parent, node, EdgeKind::Unconditional);
            }
            previous = Some(node);
        }
        app.current_cfg = Some(graph);
        click(&mut app, &ctx, "Fit");
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(app.graph_view.zoom < 0.3);
        assert!(graph_text(&frame, "Block 0x").is_none());
        let blocks: Vec<_> = frame
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(r)
                    if r.fill == app.syntax.block_bg
                        && r.rect.height() < 12.0
                        && s.clip_rect.contains_rect(r.rect) =>
                {
                    Some(r.rect)
                }
                _ => None,
            })
            .collect();
        assert_eq!(blocks.len(), 21); // The entry has the selection color.
        click_at(&mut app, &ctx, 800.0, blocks[20].center());
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert_eq!(app.graph_view.zoom, 1.0);
        assert_eq!(app.cursor(), origin);
        assert!(graph_text(&frame, "Block 0x140001015").is_some());
        click(&mut app, &ctx, "Locate");
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(graph_text(&frame, "Block 0x140001000").is_some());
    }

    #[test]
    fn graph_branch_labels_select_the_taken_and_fallthrough_blocks() {
        use re_core::analysis::cfg::EdgeKind;
        let mut app = fixture();
        let ctx = egui::Context::default();
        let entry = 0x140001000;
        // A short conditional with a return on each arm.
        app.project
            .as_mut()
            .unwrap()
            .memory_map
            .write_data(entry, &[0x85, 0xc0, 0x74, 0x01, 0xc3, 0xc3])
            .unwrap();
        app.cfg_target = None;
        app.focus_or_open_tab(Tab::Graph);
        app.ensure_cfg();
        let cfg = app.current_cfg.as_ref().unwrap();
        assert!(
            cfg.graph
                .edge_weights()
                .any(|kind| *kind == EdgeKind::ConditionalTrue)
        );
        click(&mut app, &ctx, "T");
        assert_eq!(app.cursor(), entry + 5);
        click(&mut app, &ctx, "F");
        assert_eq!(app.cursor(), entry + 4);
        app.graph_options.show_edge_labels = false;
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        assert!(
            !frame
                .shapes
                .iter()
                .any(|shape| matches!(&shape.shape, egui::Shape::Text(t)
            if matches!(t.galley.text(), "T" | "F")))
        );
    }

    #[test]
    fn graph_drag_and_zoom_preserve_pointer_anchor_and_selection() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::Graph);
        draw(&mut app, &ctx, 1280.0, vec![]);
        let frame = draw(&mut app, &ctx, 1280.0, vec![]);
        let row = |frame: &egui::FullOutput| graph_text(frame, "14000100B  call").unwrap();
        let start = row(&frame);
        let delta = egui::vec2(65.0, 43.0);
        let blank = start - egui::vec2(60.0, 0.0);
        drag_pointer(&mut app, &ctx, blank, blank + delta);
        let moved = row(&draw(&mut app, &ctx, 1280.0, vec![]));
        assert!(
            moved.distance(start + delta) < 1.0,
            "{start:?} -> {moved:?}"
        );
        let pointer = moved + egui::vec2(26.0, 6.0);
        let zoomed = draw(
            &mut app,
            &ctx,
            1280.0,
            vec![egui::Event::PointerMoved(pointer), egui::Event::Zoom(1.5)],
        );
        assert!((app.graph_view.zoom - 1.5).abs() < 0.001);
        assert!(row(&zoomed).distance(pointer + (moved - pointer) * 1.5) < 1.5);
        assert_eq!(app.cursor(), 0x140001000);
        assert_eq!(app.call_graph_view.zoom, 1.0);
    }

    #[test]
    fn graph_minimap_click_and_drag_move_the_canvas_only() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::Graph);
        draw(&mut app, &ctx, 1280.0, vec![]);
        let frame = draw(&mut app, &ctx, 1280.0, vec![]);
        let map = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.rect.size() == egui::vec2(136.0, 92.0) => Some(r.rect),
                _ => None,
            })
            .expect("overview in free corner");
        let row = |frame: &egui::FullOutput| graph_text(frame, "Block 0x140001000").unwrap();
        click_at(&mut app, &ctx, 1280.0, map.center() - egui::vec2(0.0, 22.0));
        let centered = row(&draw(&mut app, &ctx, 1280.0, vec![]));
        assert!(centered.y > row(&frame).y + 60.0);
        drag_pointer(
            &mut app,
            &ctx,
            map.center(),
            map.center() + egui::vec2(0.0, 23.0),
        );
        let after = row(&draw(&mut app, &ctx, 1280.0, vec![]));
        assert!(after.y < centered.y - 100.0);
        assert_eq!(app.cursor(), 0x140001000);
    }

    #[test]
    fn graph_fold_keeps_selection_and_reopens_on_external_selection() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::Graph);
        app.select_instruction(0x14000100b);
        draw(&mut app, &ctx, 1280.0, vec![]);
        let frame = draw(&mut app, &ctx, 1280.0, vec![]);
        let title = graph_text(&frame, "Block 0x140001000").unwrap();
        let handle = title + egui::vec2(-12.0, 6.0);
        click_at(&mut app, &ctx, 1280.0, handle);
        let folded = draw(&mut app, &ctx, 1280.0, vec![]);
        assert!(graph_text(&folded, "14000100B  call").is_none());
        assert!(graph_text(&folded, "Expand all").is_some());
        assert_eq!(app.cursor(), 0x14000100b);
        let next = |frame: &egui::FullOutput| graph_text(frame, "Block 0x140001011").unwrap().y;
        assert!(next(&folded) < next(&frame) - 40.0);
        app.select_instruction(0x140001004);
        let reopened = draw(&mut app, &ctx, 1280.0, vec![]);
        assert!(graph_text(&reopened, "140001004  lea").is_some());
        assert_eq!(next(&reopened), next(&frame));
    }

    #[test]
    fn graph_row_selects_exact_instruction_then_follows_reference() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        crate::setup_fonts(&ctx);
        let width = 1280.0;
        app.graph_view.zoom = 0.9;
        app.compare_requested = Some(CodeComparison::WithGraph);
        draw(&mut app, &ctx, width, vec![]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        let path = app.dock_state.find_tab(&Tab::Graph).unwrap();
        let graph = app.dock_state.leaf(path.node_path()).unwrap().viewport;
        let call = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t)
                    if t.galley.text().starts_with("14000100B  call")
                        && graph.contains(t.visual_bounding_rect().center()) =>
                {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .expect("call inside first block");
        let history = app.project.as_ref().unwrap().nav_history.clone();
        click_at(&mut app, &ctx, width, call);
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert_eq!(app.cursor(), 0x14000100b);
        assert_eq!(app.current_address, 0x140001000);
        assert_eq!(app.cfg_target, Some(0x140001000));
        assert_eq!(app.project.as_ref().unwrap().nav_history, history);
        assert!(
            frame
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "Line 7"))
        );
        assert!(
            frame
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Rect(r)
            if r.rect.contains(call) && r.fill == app.syntax.selection_bg))
        );
        click_at(&mut app, &ctx, width, call);
        assert_eq!(app.cursor(), 0x140003038);
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(0x14000100b)
        );
    }

    #[test]
    fn pseudocode_selection_reveals_instruction_in_offscreen_graph_block() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let width = 1280.0;
        app.compare_requested = Some(CodeComparison::WithGraph);
        draw(&mut app, &ctx, width, vec![]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        let path = app.dock_state.find_tab(&Tab::Graph).unwrap();
        let graph = app.dock_state.leaf(path.node_path()).unwrap().viewport;
        let selection_bg = app.syntax.selection_bg;
        let visible_return = |frame: &egui::FullOutput| {
            frame.shapes.iter().find_map(|s| {
                let egui::Shape::Text(t) = &s.shape else {
                    return None;
                };
                let rect = t.visual_bounding_rect();
                (t.galley.text().starts_with("140001015  ret")
                    && graph.intersect(s.clip_rect).contains_rect(rect))
                .then_some(rect.center())
            })
        };
        assert!(visible_return(&frame).is_none());
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().starts_with("// Decompiled") => {
                    Some(t.pos + t.galley.rows[7].rect().center().to_vec2())
                }
                _ => None,
            })
            .unwrap();
        click_at(&mut app, &ctx, width, pos);
        assert_eq!(app.cursor(), 0x140001015);
        for _ in 0..35 {
            let frame = draw(&mut app, &ctx, width, vec![]);
            if let Some(center) = visible_return(&frame) {
                assert!(frame.shapes.iter().any(|band| matches!(&band.shape,
                    egui::Shape::Rect(r) if r.rect.contains(center) && r.fill == selection_bg)));
                return;
            }
        }
        panic!("Return instruction did not come into view");
    }

    #[test]
    fn compare_reveals_offscreen_selection_in_both_panes() {
        let mut app = fixture();
        // Keep a genuinely long reachable function. The PE fixture ends at
        // its first return, so padding following it cannot supply extra rows.
        let mut bytes = [0x89, 0x07].repeat(80); // mov [rdi], eax
        bytes.push(0xc3);
        app.project
            .as_mut()
            .unwrap()
            .memory_map
            .write_data(0x140001000, &bytes)
            .unwrap();
        let ctx = egui::Context::default();
        app.decompile_current_function();
        let code = &app.decompiled_code;
        let (address, line) = code
            .annotations
            .iter()
            .rev()
            .find_map(|ann| match ann.kind {
                re_core::il::hlil::AnnotationKind::Instruction(a) => {
                    Some((a, code.text[..ann.start].lines().count()))
                }
                _ => None,
            })
            .unwrap();
        assert!(line > 30);
        let prefix = format!("{address:08X} ");
        app.select_instruction(address);
        app.compare_requested = Some(CodeComparison::Pair);
        for _ in 0..35 {
            let frame = draw(&mut app, &ctx, 1280.0, vec![]);
            let mut listing_visible = false;
            let mut source_visible = false;
            for shape in &frame.shapes {
                if let egui::Shape::Text(t) = &shape.shape {
                    if t.galley.text().starts_with(&prefix) {
                        listing_visible |=
                            shape.clip_rect.contains(t.visual_bounding_rect().center());
                    } else if t.galley.text().starts_with("// Decompiled") {
                        let pos = t.pos + t.galley.rows[line].rect().center().to_vec2();
                        source_visible = shape.clip_rect.y_range().contains(pos.y);
                    }
                }
            }
            if listing_visible && source_visible {
                return;
            }
        }
        panic!(
            "Selection at {address:08X}, line {} stayed offscreen",
            line + 1
        );
    }

    #[test]
    fn compare_links_instructions_and_source_lines_in_both_directions() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        crate::setup_fonts(&ctx);
        let width = 1280.0;
        app.compare_requested = Some(CodeComparison::Pair);
        draw(&mut app, &ctx, width, vec![]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        let has_label = |frame: &egui::FullOutput, label: &str| {
            frame
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == label))
        };
        assert!(has_label(&frame, "No matching statement"));
        let row = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().starts_with("140001015 ") => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        click_at(&mut app, &ctx, width, row);
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert_eq!(app.cursor(), 0x140001015);
        assert!(has_label(&frame, "Line 8"));
        let call = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().starts_with("// Decompiled") => {
                    let row = &t.galley.rows[6];
                    Some(t.pos + row.rect().center().to_vec2())
                }
                _ => None,
            })
            .unwrap();
        // Separate the listing click from the double-click on the symbol.
        let _ = ctx.run_ui(
            egui::RawInput {
                predicted_dt: 1.0,
                ..Default::default()
            },
            |_| {},
        );
        draw(&mut app, &ctx, width, vec![]);
        click_at(&mut app, &ctx, width, call);
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert_eq!(app.cursor(), 0x14000100b);
        assert_eq!(app.current_address, 0x140001000);
        assert!(has_label(&frame, "Line 7"));
        click_at(&mut app, &ctx, width, call);
        assert_eq!(app.cursor(), 0x140003038);
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(0x14000100b)
        );
    }

    #[test]
    fn pseudocode_context_edits_apply_to_the_selected_operand_and_lifetime() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let entry = 0x140001000;
        let width = 1280.;
        let p = app.project.as_mut().unwrap();
        let bytes = [
            0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc, 0x89, 0x75, 0xfc, 0x03, 0x45, 0xfc, 0xc3,
        ];
        p.memory_map.write_data(entry, &bytes).unwrap();
        p.edit_function(
            entry,
            re_core::project::FunctionChange::Resize(entry + bytes.len() as u64),
        )
        .unwrap();
        app.compare_requested = Some(CodeComparison::Pair);
        let menu = |app: &mut SleuthreApp, token: &str| {
            draw(app, &ctx, width, vec![]);
            let frame = draw(app, &ctx, width, vec![]);
            let pos = frame
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text().starts_with("// Decompiled") => {
                        let (i, line) = t
                            .galley
                            .text()
                            .lines()
                            .enumerate()
                            .filter(|(_, l)| l.contains(token))
                            .last()?;
                        let row = &t.galley.rows[i];
                        let glyph = &row.glyphs[line.rfind(token)?];
                        Some(
                            t.pos
                                + egui::vec2(
                                    row.pos.x + glyph.pos.x + glyph.advance_width * 0.5,
                                    row.rect().center().y,
                                ),
                        )
                    }
                    _ => None,
                })
                .expect("visible stack operand");
            for pressed in [true, false] {
                draw(
                    app,
                    &ctx,
                    width,
                    vec![
                        egui::Event::PointerMoved(pos),
                        egui::Event::PointerButton {
                            pos,
                            pressed,
                            button: egui::PointerButton::Secondary,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                );
            }
        };
        menu(&mut app, "var_4");
        click_at_width(&mut app, &ctx, width, "Split stack variable…");
        assert!(app.any_modal_active());
        click_at_width(&mut app, &ctx, width, "Apply");
        menu(&mut app, "var_4_140001006");
        click_at_width(&mut app, &ctx, width, "Edit expression…");
        click_at_width(&mut app, &ctx, width, "Negate");
        click_at_width(&mut app, &ctx, width, "Apply");
        draw(&mut app, &ctx, width, vec![]);
        assert!(
            app.decompiled_code.text.contains("-(var_4_140001006)"),
            "{}",
            app.decompiled_code.text
        );
        app.project.as_mut().unwrap().undo().unwrap();
        draw(&mut app, &ctx, width, vec![]);
        assert!(!app.decompiled_code.text.contains("-(var_4_140001006)"));
        menu(&mut app, "+");
        click_at_width(&mut app, &ctx, width, "Edit expression…");
        click_at_width(&mut app, &ctx, width, "^");
        click_at_width(&mut app, &ctx, width, "Apply");
        draw(&mut app, &ctx, width, vec![]);
        assert!(
            app.decompiled_code.text.contains(") ^ (var_4_140001006)"),
            "{}",
            app.decompiled_code.text
        );
    }

    #[test]
    fn listing_modal_updates_linked_views_and_undo_restores_the_call() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let address = 0x14000100b;
        app.listing_dialog = Some(crate::dialogs::listing::ListingDialog::new(
            app.project.as_ref().unwrap(),
            address,
            6,
        ));
        assert!(app.any_modal_active());
        click(&mut app, &ctx, "Apply");
        assert!(app.listing_dialog.is_none());
        draw(&mut app, &ctx, 800., vec![]);
        assert!(
            app.disasm_cache
                .iter()
                .any(|i| i.address == address && i.mnemonic == ".byte")
        );
        app.decompile_current_function();
        assert!(!app.decompiled_code.text.contains("OutputDebugStringA"));
        app.ensure_cfg();
        assert!(
            !app.current_cfg
                .as_ref()
                .unwrap()
                .graph
                .node_weights()
                .any(|b| b.instructions.contains(&address))
        );
        app.project.as_mut().unwrap().undo().unwrap();
        draw(&mut app, &ctx, 800., vec![]);
        app.decompile_current_function();
        assert!(app.decompiled_code.text.contains("OutputDebugStringA"));
        app.listing_dialog = Some(crate::dialogs::listing::ListingDialog::new(
            app.project.as_ref().unwrap(),
            address,
            6,
        ));
        click(&mut app, &ctx, "Call prototype");
        click(&mut app, &ctx, "Apply");
        draw(&mut app, &ctx, 800., vec![]);
        app.decompile_current_function();
        assert!(
            app.decompiled_code.text.contains("OutputDebugStringA()"),
            "{}",
            app.decompiled_code.text
        );
    }

    #[test]
    fn clicking_a_folded_argument_selects_the_defining_instruction() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let width = 1280.0;
        app.compare_requested = Some(CodeComparison::Pair);
        draw(&mut app, &ctx, width, vec![]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().starts_with("// Decompiled") => {
                    let row = &t.galley.rows[6];
                    Some(t.pos + egui::vec2(row.rect().right() - 42.0, row.rect().center().y))
                }
                _ => None,
            })
            .unwrap();
        click_at(&mut app, &ctx, width, pos);
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert_eq!(app.cursor(), 0x140001004);
        for label in ["Line 7", "Arguments"] {
            assert!(
                frame.shapes.iter().any(|s| matches!(&s.shape,
                egui::Shape::Text(t) if t.galley.text().contains(label))),
                "{label}"
            );
        }
        click_at_width(&mut app, &ctx, width, "Arguments");
        let args = draw(&mut app, &ctx, width, vec![]);
        assert!(
            args.shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t)
            if t.galley.text().contains("lpOutputString")))
        );
        click_at_width(&mut app, &ctx, width, "Call 14000100B");
        assert_eq!(app.cursor(), 0x14000100b);
    }

    #[test]
    fn value_preview_displays_hypothetical_call_use_and_clears() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        let width = 1280.0;
        app.select_instruction(0x140001004);
        app.compare_requested = Some(CodeComparison::Pair);
        draw(&mut app, &ctx, width, vec![]);
        click_at_width(&mut app, &ctx, width, "Value preview");
        draw(&mut app, &ctx, width, vec![]);
        app.value_probe.input = "1234".into();
        click_at_width(&mut app, &ctx, width, "Preview");
        let preview = draw(&mut app, &ctx, width, vec![]);
        assert!(
            preview
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t)
            if t.galley.text().contains("14000100B") && t.galley.text().contains("0x1234")))
        );
        assert!(
            app.decompiled_code
                .text
                .contains("OutputDebugStringA(0x140002000LL)")
        );
        click_at_width(&mut app, &ctx, width, "Clear");
        assert!(app.value_probe.input.is_empty());
    }

    #[test]
    fn short_code_segment_displays_the_entry_instructions() {
        let mut app = fixture();
        let ctx = egui::Context::default();
        ctx.run_ui(Default::default(), |ui| app.show_disassembly(ui, false))
            .textures_delta
            .clear();
        assert_eq!(
            app.disasm_cache.first().map(|insn| insn.address),
            Some(0x140001000)
        );
        assert_eq!(app.disasm_cache[4].mnemonic, "ret");
    }

    #[test]
    fn data_selection_does_not_display_previous_pseudocode() {
        let mut app = fixture();
        app.decompile_current_function();
        assert!(app.decompiled_code.text.contains("entry_point"));
        app.follow_reference(app.current_address, 0x140002000);
        let ctx = egui::Context::default();
        ctx.run_ui(Default::default(), |ui| {
            app.show_decompiler(ui, false, false)
        })
        .textures_delta
        .clear();
        assert!(!app.decompiled_code.text.contains("entry_point"));
        assert!(app.decompiled_code.annotations.is_empty());
    }

    #[test]
    fn cursor_tracks_instruction_across_code_views_and_save() {
        let mut app = fixture();
        let entry = app.current_address;
        let instruction = entry + 4;
        app.focused_address = Some(instruction);
        app.ensure_cfg();
        app.decompile_current_function();
        assert_eq!(app.cfg_target, Some(entry));
        assert_eq!(app.decompiled_target, Some(entry));
        app.open_rename(instruction);
        assert_eq!(app.rename_address, Some(entry));
        assert_eq!(app.rename_input, "entry_point");
        app.rename_address = None;
        app.open_comment(instruction);
        assert_eq!(app.comment_address, Some(instruction));
        app.remember_view_address();
        assert_eq!(
            app.project.as_ref().unwrap().view_address,
            Some(instruction)
        );
        app.jump_to(0x140002000);
        app.ensure_cfg();
        assert!(app.current_cfg.is_none());
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(instruction)
        );
    }

    #[test]
    fn switching_project_discards_old_plugin_results_and_closes_collaboration() {
        let mut app = SleuthreApp::default();
        app.set_project(Project::new("a".into(), "a".into()));
        app.collab_broadcaster =
            Some(re_core::collab::CollabBroadcaster::bind("127.0.0.1:0").unwrap());
        app.submit_plugin_script("first", r#"set_comment(1, "old");"#);
        app.set_project(Project::new("b".into(), "b".into()));
        assert!(app.collab_broadcaster.is_none());
        app.submit_plugin_script("second", r#"set_comment(2, "current");"#);
        // The worker is FIFO. Receiving the second result proves the first was drained.
        for _ in 0..200 {
            app.poll_plugin_results();
            if app.plugin_jobs.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let project = app.project.as_ref().unwrap();
        assert_eq!(project.comments[&2], "current");
        assert!(!project.comments.contains_key(&1));
    }

    #[test]
    fn reference_history_returns_to_the_selected_instruction() {
        let mut project = Project::new("sample".into(), "sample.exe".into());
        project.navigate_to(0x1000);
        let mut app = SleuthreApp::default();
        app.set_project(project);
        app.follow_reference(0x1004, 0x2000);
        app.follow_reference(0x2000, 0x3000);
        let project = app.project.as_mut().unwrap();
        assert_eq!(project.navigate_back(), Some(0x2000));
        assert_eq!(project.navigate_back(), Some(0x1004));
        assert_eq!(project.navigate_forward(), Some(0x2000));
    }
}
