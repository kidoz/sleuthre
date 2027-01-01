use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, mpsc};

use eframe::egui;
use re_core::analysis::pipeline::AnalysisCancellation;
use re_core::analysis::strings::StringEncoding;
use re_core::analysis::triage::{Evidence, ReportFormat, TriageReport};

use crate::app::{SleuthreApp, Tab, ToastKind};

/// Replace the destination only after the complete export has been flushed.
pub(crate) fn save_report(
    report: &TriageReport,
    format: ReportFormat,
    path: &Path,
) -> io::Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    {
        let mut writer = io::BufWriter::new(temp.as_file_mut());
        report.write(format, &mut writer)?;
        writer.flush()?;
    }
    temp.persist(path)?;
    Ok(())
}

#[derive(Default)]
pub(crate) struct ReplayState {
    pending: Option<mpsc::Receiver<re_core::Result<re_core::project::ReplayOutcome>>>,
    status: Option<String>,
    cancel: AnalysisCancellation,
}

impl Drop for ReplayState {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl ReplayState {
    fn start(
        &mut self,
        project: &re_core::project::Project,
        path: std::path::PathBuf,
        ctx: egui::Context,
    ) {
        let replay = match project.prepare_replay() {
            Ok(replay) => replay,
            Err(error) => {
                self.status = Some(error.to_string());
                return;
            }
        };
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        self.status = None;
        self.cancel = AnalysisCancellation::new();
        let cancel = self.cancel.clone();
        std::thread::spawn(move || {
            let _ = tx.send(replay.run_with_cancellation(&path, Some(&cancel)));
            ctx.request_repaint();
        });
    }

    fn show(&mut self, ui: &mut egui::Ui, project: &re_core::project::Project) {
        use re_core::project::ReplayOutcome;
        let Some(recipe) = &project.analysis_recipe else {
            ui.weak("Unverified · No analysis recipe was recorded for this report.");
            return;
        };
        if let Some(rx) = &self.pending {
            let message = match rx.try_recv() {
                Ok(Ok(ReplayOutcome::Matched)) => {
                    "Verified · Replay matched the saved triage report.".to_string()
                }
                Ok(Ok(ReplayOutcome::Changed(fields))) => {
                    format!("Replay differs in {}.", fields.join(", "))
                }
                Ok(Err(error)) => format!("Unverified · {error}"),
                Err(mpsc::TryRecvError::Disconnected) => "Replay worker stopped.".into(),
                Err(mpsc::TryRecvError::Empty) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Checking input and replaying analysis…");
                        if ui.button("Cancel").clicked() {
                            self.cancel.cancel();
                        }
                    });
                    return;
                }
            };
            self.pending = None;
            self.status = Some(message);
        }
        ui.horizontal_wrapped(|ui| {
            let version: String = recipe.version.chars().take(40).collect();
            ui.label(format!("{} · v{version}", recipe.mode))
                .on_hover_text(format!("{:#?}", recipe.settings));
            if !recipe.is_current() {
                ui.label("Stale analysis version or preset settings. Open the original file to refresh.");
                return;
            }
            let replay = ui.button("Replay snapshot…").on_hover_text(
                "Select the original file to verify its hash and repeat analysis without changing this project.",
            );
            if replay.clicked() && let Some(path) = rfd::FileDialog::new().pick_file() {
                self.start(project, path, ui.ctx().clone());
            }
        });
        if let Some(status) = &self.status {
            ui.label(status);
        }
    }
}

impl SleuthreApp {
    pub(crate) fn show_triage(&mut self, ui: &mut egui::Ui) {
        let Some(report) = &self.triage else {
            ui.label("Open the original file to view its triage report.");
            if ui
                .add_enabled(!self.is_loading(), egui::Button::new("Open Binary…"))
                .clicked()
            {
                self.open_binary(ui.ctx());
            }
            self.raw_image_button(ui);
            return;
        };

        ui.horizontal_wrapped(|ui| {
            ui.heading("Triage");
            ui.label(format!(
                "{:?} · {} · entry {:#x}",
                report.format, report.architecture, report.entry_point.0
            ));
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("SHA-256");
            ui.monospace(&report.sha256);
        });
        ui.label(format!(
            "{} segments · {} imports · entropy {:.6} bits/byte",
            report.segments.len(),
            report.imports.len(),
            report.entropy
        ));
        if let Some(project) = &self.project {
            self.replay.show(ui, project);
        }
        let mut export = None;
        ui.horizontal(|ui| {
            for (label, format) in [
                ("Export JSON…", ReportFormat::Json),
                ("Export Markdown…", ReportFormat::Markdown),
            ] {
                if ui
                    .add_enabled(self.triage_export.is_none(), egui::Button::new(label))
                    .clicked()
                {
                    export = Some(format);
                }
            }
            if self.triage_export.is_some() {
                ui.spinner();
            }
        });
        ui.separator();
        ui.strong(format!("Findings ({})", report.findings.len()));
        if report.findings.is_empty() {
            ui.label("No strings or constants found.");
        }
        egui::ScrollArea::vertical().show_rows(
            ui,
            ui.spacing().interact_size.y,
            report.findings.len(),
            |ui, visible| {
                for index in visible {
                    let finding = &report.findings[index];
                    let (kind, value) = match &finding.evidence {
                        Evidence::String { encoding, value } => {
                            (format!("{encoding:?} string"), value)
                        }
                        Evidence::Constant { description, value } => (description.clone(), value),
                    };
                    // Avoid laying out a multi-megabyte extracted string in a single row.
                    let mut chars = value.chars();
                    let mut preview: String = chars
                        .by_ref()
                        .take(120)
                        .flat_map(char::escape_debug)
                        .collect();
                    if chars.next().is_some() {
                        preview.push('…');
                    }
                    let label = format!("{:#x}   {kind}   {preview}", finding.address.0);
                    if ui
                        .add(egui::Button::selectable(false, label).truncate())
                        .clicked()
                    {
                        self.pending_triage_finding = Some(index);
                    }
                }
            },
        );
        if let Some(format) = export {
            let ext = match format {
                ReportFormat::Json => "json",
                ReportFormat::Markdown => "md",
            };
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Report", &[ext])
                .set_file_name(format!("triage.{ext}"))
                .save_file()
            {
                let report = Arc::clone(report);
                let ctx = ui.ctx().clone();
                let (tx, rx) = mpsc::channel();
                self.triage_export = Some(rx);
                std::thread::spawn(move || {
                    let _ = tx.send(save_report(&report, format, &path));
                    ctx.request_repaint();
                });
            }
        }
    }

    pub(crate) fn poll_triage_export(&mut self) {
        let Some(rx) = &self.triage_export else {
            return;
        };
        let (kind, message) = match rx.try_recv() {
            Ok(Ok(())) => (ToastKind::Success, "Triage report exported.".into()),
            Ok(Err(e)) => (ToastKind::Error, format!("Triage export failed: {e}")),
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => {
                (ToastKind::Error, "Triage export worker stopped.".into())
            }
        };
        self.triage_export = None;
        self.add_toast(kind, message);
    }

    pub(crate) fn open_triage_finding(&mut self, index: usize) {
        let Some(f) = self.triage.as_ref().and_then(|r| r.findings.get(index)) else {
            return;
        };
        let start = f.address.0;
        let Some(segment) = self
            .project
            .as_ref()
            .and_then(|p| p.memory_map.segment_at(start))
        else {
            return;
        };
        let len = match &f.evidence {
            Evidence::String {
                encoding: StringEncoding::Ascii,
                value,
            } => value.len(),
            Evidence::String { value, .. } => value.encode_utf16().count().saturating_mul(2),
            Evidence::Constant { .. } => 1,
        };
        let end = start
            .saturating_add(len as u64)
            .min(segment.start.saturating_add(segment.size));
        self.focus_or_open_tab(Tab::HexView);
        self.jump_to(start);
        self.hex_selected_addr = None;
        self.hex_evidence = Some(start..end);
        self.scroll_to_evidence = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::LoadProgress;
    use eframe::App;
    use re_core::analysis::pipeline::{AnalysisMode, analyze_binary_with_triage};

    #[test]
    fn finding_click_opens_highlighted_bytes_and_gui_exports_match_fixture() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../re-core/tests/fixtures/triage.pe");
        let result =
            analyze_binary_with_triage(&fixture, AnalysisMode::QuickTriage, None, |_| {}).unwrap();
        let (tx, rx) = mpsc::channel();
        tx.send(LoadProgress::Done(Ok(Box::new(
            crate::app::LoadedAnalysis::new(result, None, &AnalysisCancellation::new()).unwrap(),
        ))))
        .unwrap();
        let mut app = SleuthreApp::default();
        app.load_receiver = Some(rx);
        app.poll_load();

        let dir = tempfile::tempdir().unwrap();
        let saved = dir.path().join("fixture.slre");
        app.project.as_mut().unwrap().save_new(&saved).unwrap();
        drop(app);
        let mut app = SleuthreApp::default();
        app.load_project_from_path(&saved);
        app.focus_or_open_tab(Tab::Triage);
        let output = dir.path().join("report");
        for (format, expected) in [
            (ReportFormat::Json, fixture.with_extension("json")),
            (ReportFormat::Markdown, fixture.with_extension("md")),
        ] {
            save_report(app.triage.as_ref().unwrap(), format, &output).unwrap();
            assert_eq!(
                std::fs::read(&output).unwrap(),
                std::fs::read(expected).unwrap()
            );
        }

        let ctx = egui::Context::default();
        app.replay
            .start(app.project.as_ref().unwrap(), fixture, ctx.clone());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.replay.pending.is_some() {
            ctx.run_ui(Default::default(), |ui| app.show_triage(ui))
                .textures_delta
                .clear();
            assert!(std::time::Instant::now() < deadline, "replay timed out");
            std::thread::yield_now();
        }
        let mut frame = eframe::Frame::_new_kittest();
        let mut draw = |events| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 800.0),
                )),
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| app.ui(ui, &mut frame));
            output.textures_delta.clear();
            output
        };
        let output = draw(vec![]);
        assert!(output.shapes.iter().any(|s| matches!(&s.shape,
            egui::Shape::Text(t) if t.galley.text().contains("Replay matched"))));
        let pos = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().contains("sleuthre triage fixture") => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .expect("the fixture string is a visible finding");
        for pressed in [true, false] {
            draw(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
        }
        let hex = draw(vec![]);
        // A selected byte now paints a full cell behind each of the hex and ASCII glyphs.
        let fill = crate::views::hex::selection_fill(&app.syntax);
        let cells: Vec<_> = hex
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.fill == fill => Some(r.rect),
                _ => None,
            })
            .collect();
        let highlighted: Vec<_> = hex
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t)
                    if t.galley.text().len() == 2
                        && cells
                            .iter()
                            .any(|cell| cell.contains(t.visual_bounding_rect().center())) =>
                {
                    Some(t.galley.text())
                }
                _ => None,
            })
            .collect();
        let expected: Vec<_> = b"sleuthre triage fixture"
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        assert_eq!(highlighted, expected);
        assert_eq!(cells.len(), expected.len() * 2);
        assert_eq!(app.active_tab, Tab::HexView);
        assert_eq!(app.current_address, 0x140002000);
        assert!(app.hex_selected_addr.is_none());
    }
}
