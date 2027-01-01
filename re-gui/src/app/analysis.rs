//! Background analysis, progress and installation on the UI thread.
use super::{
    AnalysisCancellation, LoadProgress, ReanalysisProgress, SleuthreApp, ToastKind, TriageReport,
    egui, project_start_address,
};

use crate::views::entropy::EntropyPlot;
use re_core::analysis::pipeline::AnalysisResult;
use re_core::debuginfo::unwind::StackUnwinder;

pub(crate) struct LoadedAnalysis {
    analysis: AnalysisResult,
    report: TriageReport,
    entropy: EntropyPlot,
    unwinder: Option<StackUnwinder>,
}

impl LoadedAnalysis {
    pub(crate) fn new(
        (analysis, report): (AnalysisResult, TriageReport),
        unwinder: Option<StackUnwinder>,
        cancellation: &AnalysisCancellation,
    ) -> re_core::Result<Self> {
        let entropy = EntropyPlot::build(&analysis.project.memory_map, cancellation)?;
        Ok(Self {
            analysis,
            report,
            entropy,
            unwinder,
        })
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
                let mut unwinder = None;
                let result = re_core::analysis::pipeline::analyze_file_with_triage(
                    &path,
                    mode,
                    Some(&worker_cancellation),
                    |stage| {
                        let _ = tx.send(LoadProgress::Stage(stage.to_string()));
                        ctx_clone.request_repaint();
                    },
                    |bytes| {
                        let loaded = load(bytes)?;
                        // Keep debugger data tied to the same snapshot as the report.
                        if loaded.format != re_core::loader::BinaryFormat::Raw {
                            unwinder = StackUnwinder::from_bytes(bytes);
                        }
                        Ok(loaded)
                    },
                )?;
                let loaded = LoadedAnalysis::new(result, unwinder, &worker_cancellation)?;
                if worker_cancellation.is_cancelled() {
                    return Err(re_core::Error::Analysis("Analysis cancelled".into()));
                }
                Ok(loaded)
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

        let source = if self.reanalyze_config.extract_debug_info
            && self
                .project
                .as_ref()
                .is_some_and(|p| p.analysis_source().is_none())
        {
            let Some(path) = rfd::FileDialog::new()
                .set_title("Select original binary for debug information")
                .pick_file()
            else {
                return;
            };
            Some(path)
        } else {
            None
        };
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
                re_core::analysis::pipeline::reanalyze_with_source(
                    &mut project,
                    &config,
                    source.as_deref(),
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
                    let project = *project;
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
        self.load_receiver.is_some() || self.reanalysis_receiver.is_some() || self.is_saving()
    }

    pub(crate) fn install_analysis(&mut self, loaded: LoadedAnalysis) {
        let LoadedAnalysis {
            analysis: mut result,
            report,
            entropy,
            unwinder,
        } = loaded;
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
        self.entropy_map = Some(entropy);
        self.debugger_unwinder = unwinder;
    }
}
