use std::io::{self, Write};
use std::path::{Path, PathBuf};

use eframe::egui;
use re_core::analysis::{pipeline::AnalysisResult, triage::TriageReport};

use crate::app::{SleuthreApp, ToastKind};
use crate::theme::ThemeMode;

pub(crate) enum Transition {
    Quit,
    Load(PathBuf),
    Replace(Box<(AnalysisResult, TriageReport)>),
}

#[derive(Default)]
pub(crate) struct Workspace {
    pub pending: Option<Transition>,
    pub saved_generation: u64,
    pub named: bool,
    pub closing: bool,
    pub inspector: bool,
    pub inspector_fits: bool,
    pub compact: bool,
    pub recent: Vec<PathBuf>,
    pub recovery: Vec<PathBuf>,
    pub title: String,
    pub settings: Option<PathBuf>,
    pub show_shortcuts: bool,
}

impl Workspace {
    fn remember(&mut self, path: &Path, recovery: bool) {
        let list = if recovery {
            &mut self.recovery
        } else {
            &mut self.recent
        };
        list.retain(|p| p != path);
        list.insert(0, path.to_owned());
        list.truncate(8);
    }

    fn write(&self, theme: ThemeMode) -> io::Result<()> {
        let Some(path) = &self.settings else {
            return Ok(());
        };
        let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        std::fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        let value = serde_json::json!({
            "theme": format!("{theme:?}"),
            "inspector": self.inspector,
            "compact": self.compact,
            "recent": self.recent.iter().filter_map(|p| p.to_str()).collect::<Vec<_>>(),
            "recovery": self.recovery.iter().filter_map(|p| p.to_str()).collect::<Vec<_>>(),
        });
        serde_json::to_writer(&mut file, &value)?;
        file.flush()?;
        file.persist(path)?;
        Ok(())
    }
}

impl SleuthreApp {
    pub(crate) fn restore_workspace(&mut self, path: PathBuf) {
        self.workspace.settings = Some(path.clone());
        let Ok(file) = std::fs::File::open(path) else {
            return;
        };
        let Ok(value) =
            serde_json::from_reader::<_, serde_json::Value>(std::io::Read::take(file, 128 * 1024))
        else {
            return;
        };
        let paths = |key: &str| {
            value[key]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .take(8)
                .collect()
        };
        self.workspace.recent = paths("recent");
        self.workspace.recovery = paths("recovery");
        self.workspace.inspector = value["inspector"].as_bool().unwrap_or_default();
        self.workspace.compact = value["compact"].as_bool().unwrap_or_default();
        self.theme_mode = match value["theme"].as_str() {
            Some("Light") => ThemeMode::Light,
            Some("Solarized") => ThemeMode::Solarized,
            _ => ThemeMode::Dark,
        };
        self.theme_changed = true;
    }

    pub(crate) fn store_workspace(&mut self) {
        if let Err(e) = self.workspace.write(self.theme_mode) {
            self.add_toast(
                ToastKind::Warning,
                format!("Cannot save workspace settings: {e}"),
            );
        }
    }

    pub(crate) fn has_edits(&self) -> bool {
        self.project
            .as_ref()
            .is_some_and(|p| p.edit_generation() != self.workspace.saved_generation)
    }

    pub(crate) fn save_project(&mut self, save_as: bool) -> bool {
        let Some(project) = &self.project else {
            return false;
        };
        let existing = project
            .database_path()
            .filter(|_| self.workspace.named && !save_as);
        let path = existing.map(Path::to_owned).or_else(|| {
            rfd::FileDialog::new()
                .set_title("Save Project As")
                .set_file_name(format!("{}.slre", project.name))
                .add_filter("Sleuthre Project", &["slre"])
                .save_file()
        });
        path.is_some_and(|path| self.save_to(&path))
    }

    pub(crate) fn save_to(&mut self, path: &Path) -> bool {
        self.remember_view_address();
        let Some(project) = &mut self.project else {
            return false;
        };
        let recovery = project
            .database_path()
            .filter(|_| !self.workspace.named)
            .map(Path::to_owned);
        match project.save(path) {
            Ok(()) => {
                self.workspace.saved_generation = project.edit_generation();
                self.workspace.named = true;
                self.workspace
                    .recovery
                    .retain(|p| Some(p) != recovery.as_ref());
                self.workspace.remember(path, false);
                self.store_workspace();
                self.output.push_str(&format!("Saved {}\n", path.display()));
                self.add_toast(ToastKind::Success, "Project saved".into());
                true
            }
            Err(error) => {
                let message = format!(
                    "Could not save {}: {error}. Try Save Project As with a new filename.",
                    path.display()
                );
                self.output.push_str(&format!("{message}\n"));
                self.add_toast(ToastKind::Error, message);
                false
            }
        }
    }

    pub(crate) fn autosave_project(&mut self) {
        self.remember_view_address();
        let Some(project) = &mut self.project else {
            return;
        };
        match project.autosave() {
            Ok(path) => {
                if self.workspace.named {
                    self.workspace.saved_generation = project.edit_generation();
                } else {
                    self.workspace.remember(&path, true);
                    self.store_workspace();
                }
                self.add_toast(ToastKind::Info, format!("Auto-saved to {}", path.display()));
            }
            Err(e) => self.add_toast(ToastKind::Error, format!("Auto-save failed: {e}")),
        }
    }

    pub(crate) fn request_transition(&mut self, action: Transition) {
        if self.workspace.pending.is_none() {
            self.workspace.pending = Some(action);
        }
    }

    pub(crate) fn handle_transition(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.workspace.closing {
            if !self.has_edits() && self.reanalysis_receiver.is_none() {
                self.workspace.closing = true;
                return;
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.request_transition(Transition::Quit);
        }
        let Some(action) = &self.workspace.pending else {
            return;
        };
        // Re-analysis owns the project until it returns, including on cancellation.
        if self.reanalysis_receiver.is_some() {
            if let Some(cancel) = &self.load_cancel {
                cancel.cancel();
            }
            return;
        }
        if self.has_edits() {
            let quit = matches!(action, Transition::Quit);
            let result =
                egui::Modal::new(egui::Id::unique("save_before_leaving")).show(ctx, |ui| {
                    ui.set_max_width(400.0);
                    ui.heading(if quit {
                        "Save changes before quitting?"
                    } else {
                        "Save changes before switching projects?"
                    });
                    if let Some(p) = &self.project {
                        ui.label(format!("Unsaved changes to {} will be lost.", p.name));
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        let save = ui.button("Save").clicked();
                        let discard = ui.button("Discard").clicked();
                        if ui.button("Cancel").clicked() {
                            ui.close();
                        }
                        (save, discard)
                    })
                    .inner
                });
            if result.should_close() {
                self.workspace.pending = None;
                return;
            }
            let (save, discard) = result.inner;
            if !(discard || save && self.save_project(false)) {
                return;
            }
        }
        match self.workspace.pending.take() {
            Some(Transition::Quit) => {
                self.workspace.closing = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Some(Transition::Load(path)) => self.load_project_from_path(&path),
            Some(Transition::Replace(result)) => self.install_analysis(*result),
            None => {}
        }
    }

    pub(crate) fn remember_loaded_project(&mut self, path: &Path) {
        self.workspace.named = !self.workspace.recovery.iter().any(|p| p == path);
        self.workspace.remember(path, !self.workspace.named);
        self.store_workspace();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::App;
    use re_core::project::{Project, UndoCommand};

    fn edited(dir: &Path) -> SleuthreApp {
        let mut app = SleuthreApp::default();
        app.restore_workspace(dir.join("workspace.json"));
        let mut project = Project::new("sample".into(), dir.join("sample.pe"));
        project.execute(UndoCommand::AddBookmark {
            address: 16,
            note: "start".into(),
        });
        app.project = Some(project);
        app
    }

    fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    fn draw(
        app: &mut SleuthreApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 800.0),
            )),
            events,
            ..Default::default()
        };
        let mut frame = eframe::Frame::_new_kittest();
        let mut output = ctx.run_ui(input, |ui| app.ui(ui, &mut frame));
        output.textures_delta.clear();
        output
    }

    #[test]
    fn recovery_and_preferences_survive_restart_and_save_as() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = edited(dir.path());
        app.theme_mode = ThemeMode::Solarized;
        app.workspace.compact = true;
        app.workspace.inspector = true;
        app.autosave_project();
        assert!(app.has_edits());
        let recovery = app.workspace.recovery[0].clone();
        drop(app);
        let mut app = SleuthreApp::default();
        app.restore_workspace(dir.path().join("workspace.json"));
        assert_eq!(app.theme_mode, ThemeMode::Solarized);
        assert!(app.workspace.compact && app.workspace.inspector);
        assert_eq!(app.workspace.recovery, [recovery.clone()]);
        app.load_project_from_path(&recovery);
        assert!(!app.workspace.named);
        assert_eq!(app.project.as_ref().unwrap().bookmarks[&16], "start");
        let target = dir.path().join("saved.slre");
        assert!(app.save_to(&target));
        assert!(app.workspace.recovery.is_empty());
        assert_eq!(app.workspace.recent, [target]);
        assert!(!app.has_edits());
    }

    #[test]
    fn cancel_switch_and_failed_save_preserve_edits_then_shortcut_saves() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = edited(dir.path());
        let target = dir.path().join("saved.slre");
        assert!(app.save_to(&target));
        let p = app.project.as_mut().unwrap();
        p.execute(UndoCommand::AddBookmark {
            address: 20,
            note: "new".into(),
        });
        assert!(!app.save_to(&dir.path().join("missing/failed.slre")));
        assert!(app.has_edits());
        let ctx = egui::Context::default();
        app.request_transition(Transition::Load(target.clone()));
        draw(&mut app, &ctx, vec![]);
        draw(
            &mut app,
            &ctx,
            vec![key(egui::Key::Escape, egui::Modifiers::NONE)],
        );
        assert!(app.workspace.pending.is_none());
        assert_eq!(app.project.as_ref().unwrap().bookmarks[&20], "new");
        draw(
            &mut app,
            &ctx,
            vec![key(egui::Key::S, egui::Modifiers::COMMAND)],
        );
        assert!(!app.has_edits());
        assert_eq!(Project::load(&target).unwrap().bookmarks[&20], "new");
        app.project.as_mut().unwrap().undo();
        assert!(app.has_edits());
        app.request_transition(Transition::Quit);
        draw(&mut app, &ctx, vec![]);
        assert!(!app.workspace.closing);
        assert!(app.workspace.pending.is_some());
        let frame = draw(&mut app, &ctx, vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "Discard" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .expect("visible Discard action");
        for pressed in [true, false] {
            draw(
                &mut app,
                &ctx,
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
        assert!(app.workspace.closing);
        assert!(app.workspace.pending.is_none());
        assert_eq!(Project::load(&target).unwrap().bookmarks[&20], "new");
    }
}
