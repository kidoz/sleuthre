pub(crate) mod layouts;
mod save;

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::app::LoadedAnalysis;
use eframe::egui;

use crate::app::{SleuthreApp, Tab, ToastKind};
use crate::theme::ThemeMode;
use crate::views::functions::FunctionOptions;
use re_core::project::Project;

pub(crate) enum Transition {
    Quit,
    Load(PathBuf),
    Replace(Box<LoadedAnalysis>),
}

#[derive(Default)]
pub(crate) struct Workspace {
    pub layouts: layouts::Layouts,
    pub closed_views: Vec<crate::layout::reopen::ClosedView>,
    pub switcher: crate::layout::switcher::ViewSwitcher,
    /// Original active tab while temporarily displaying one view. Never persisted.
    pub focus_origin: Option<Tab>,
    pub pending: Option<Transition>,
    save: save::SaveState,
    pub(crate) autosave_due: Option<f64>,
    idle_after: f64,
    pub saved_generation: u64,
    pub recovery_generation: Option<u64>,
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
    function_views: Vec<(PathBuf, FunctionOptions)>,
    preferences_due: Option<f64>,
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

    fn write(&self, theme: ThemeMode, widths: [f32; 3]) -> io::Result<()> {
        let Some(path) = &self.settings else {
            return Ok(());
        };
        let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        std::fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        let value = serde_json::json!({
            "layouts": self.layouts,
            "theme": format!("{theme:?}"),
            "inspector": self.inspector,
            "compact": self.compact,
            "function_views": self.function_views,
            "function_widths": widths,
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
        let Ok(mut value) =
            serde_json::from_reader::<_, serde_json::Value>(std::io::Read::take(file, 256 * 1024))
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
        if let Some(data) = value.get_mut("layouts") {
            self.workspace.layouts = layouts::Layouts::load(data);
        }
        self.workspace.inspector = value["inspector"].as_bool().unwrap_or_default();
        self.workspace.compact = value["compact"].as_bool().unwrap_or_default();
        if let Ok(widths) = serde_json::from_value::<[f32; 3]>(value["function_widths"].take())
            && widths.iter().all(|w| w.is_finite())
        {
            self.function_widths = [
                widths[0].clamp(68.0, 170.0),
                widths[1].clamp(38.0, 170.0),
                widths[2].clamp(38.0, 170.0),
            ];
        }
        self.workspace.function_views = value["function_views"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| serde_json::from_value(v.clone()).ok())
            .take(16)
            .collect();
        self.theme_mode = match value["theme"].as_str() {
            Some("Light") => ThemeMode::Light,
            Some("Solarized") => ThemeMode::Solarized,
            _ => ThemeMode::Dark,
        };
        self.theme_changed = true;
    }

    pub(crate) fn restore_function_options(&mut self, project: &Project) {
        if self.workspace.preferences_due.is_some() {
            self.store_workspace();
        }
        let key = project.database_path().unwrap_or(&project.path);
        self.function_options = self
            .workspace
            .function_views
            .iter()
            .find(|(path, _)| path == key)
            .map(|(_, options)| options.clone())
            .unwrap_or_default();
        self.cached_function_options
            .clone_from(&self.function_options);
    }

    pub(crate) fn update_workspace_preferences(&mut self, ctx: &egui::Context, changed: bool) {
        let now = ctx.input(|i| i.time);
        if changed {
            self.workspace.preferences_due = Some(now + 0.4);
        }
        if let Some(due) = self.workspace.preferences_due {
            if now >= due {
                self.store_workspace();
            } else {
                ctx.request_repaint_after(std::time::Duration::from_secs_f64(due - now));
            }
        }
    }

    pub(crate) fn store_workspace(&mut self) {
        self.workspace.preferences_due = None;
        if let Some(project) = &self.project {
            let key = project.database_path().unwrap_or(&project.path);
            let views = &mut self.workspace.function_views;
            views.retain(|(path, _)| path != key);
            // Bound the local history and keep oversized or non-UTF-8 values
            // from preventing the rest of the workspace settings from loading.
            if self.function_options != FunctionOptions::default()
                && key
                    .to_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 2048)
                && self.function_options.query.len() <= 1024
                && self
                    .function_options
                    .tag
                    .as_ref()
                    .is_none_or(|t| t.len() <= 1024)
            {
                views.insert(0, (key.to_owned(), self.function_options.clone()));
                views.truncate(16);
            }
        }
        if let Err(e) = self.workspace.write(self.theme_mode, self.function_widths) {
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

    pub(crate) fn save_project(&mut self, save_as: bool) {
        if self.is_loading() {
            return;
        }
        let Some(project) = &self.project else {
            return;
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
        if let Some(path) = path {
            self.queue_save(save::Destination::Named(path));
        }
    }

    pub(crate) fn autosave_project(&mut self) {
        // A recovery copy still needs Save As, but an unchanged copy does
        // not need another write or a new revision.
        if !self.has_edits()
            || self
                .project
                .as_ref()
                .is_some_and(|p| self.workspace.recovery_generation == Some(p.edit_generation()))
        {
            return;
        }
        self.queue_save(save::Destination::Auto);
    }

    pub(crate) fn request_transition(&mut self, action: Transition) {
        if self.workspace.pending.is_none() {
            self.workspace.pending = Some(action);
        }
    }

    pub(crate) fn handle_transition(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.workspace.closing {
            if !self.has_edits() && self.reanalysis_receiver.is_none() && !self.is_saving() {
                if self.workspace.preferences_due.is_some() {
                    self.store_workspace();
                }
                self.workspace.closing = true;
                return;
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.request_transition(Transition::Quit);
        }
        if self.is_saving() {
            return;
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
            if save {
                self.save_project(false);
                // Only a successful completion clears the dirty generation.
                return;
            }
            if !discard {
                return;
            }
        }
        match self.workspace.pending.take() {
            Some(Transition::Quit) => {
                if self.workspace.preferences_due.is_some() {
                    self.store_workspace();
                }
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

    #[test]
    fn function_filters_follow_each_saved_project_and_widths_follow_the_workspace() {
        use crate::views::functions::{Category, Sort};
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.slre");
        let second = dir.path().join("second.slre");
        let mut app = edited(dir.path());
        assert!(app.save_to(&second));
        app.function_options.query = "worker".to_owned();
        app.function_options.category = Category::Exports;
        app.function_options.bookmarked = true;
        app.function_options.select_column(Sort::Size);
        app.function_widths = [103.0, 53.0, 46.0];
        assert!(app.save_to(&first));
        let mut restored = SleuthreApp::default();
        restored.restore_workspace(dir.path().join("workspace.json"));
        restored.load_project_from_path(&first);
        assert!(restored.function_options == app.function_options);
        assert_eq!(restored.function_widths, app.function_widths);
        restored.function_options.query = "new search".into();
        restored.update_workspace_preferences(&egui::Context::default(), true);
        restored.load_project_from_path(&second);
        assert!(restored.function_options == FunctionOptions::default());
        assert_eq!(restored.function_widths, app.function_widths);
        restored.load_project_from_path(&first);
        assert_eq!(restored.function_options.query, "new search");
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
    fn autosave_waits_for_quiet_input_but_keeps_a_recovery_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        let mut app = edited(dir.path());
        app.schedule_autosave(&ctx, 0., false);
        app.schedule_autosave(&ctx, 299., true);
        app.schedule_autosave(&ctx, 300., false);
        assert!(!app.is_saving());
        app.schedule_autosave(&ctx, 301., false);
        assert!(app.is_saving());
        assert!(app.finish_test_save());
        assert!(app.has_edits());
        let recovery = app.workspace.recovery[0].clone();
        app.project
            .as_mut()
            .unwrap()
            .set_comment(16, Some("edited"));
        app.schedule_autosave(&ctx, 302., false);
        for time in 602..632 {
            app.schedule_autosave(&ctx, time as f64, true);
            assert!(!app.is_saving());
        }
        app.schedule_autosave(&ctx, 632., true);
        assert!(app.finish_test_save());
        assert_eq!(
            Project::read_snapshot(&recovery).unwrap().comments()[&16],
            "edited"
        );
    }

    #[test]
    fn autosave_defers_for_an_open_editor_without_losing_its_draft() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        let mut app = edited(dir.path());
        app.schedule_autosave(&ctx, 0., false);
        app.comment_address = Some(16);
        app.comment_input = "draft".into();
        for time in [300., 310., 329.] {
            app.schedule_autosave(&ctx, time, false);
            assert!(!app.is_saving());
        }
        app.schedule_autosave(&ctx, 330., false);
        assert!(app.finish_test_save());
        assert_eq!(app.comment_address, Some(16));
        assert_eq!(app.comment_input, "draft");
        assert_ne!(
            app.project.as_ref().unwrap().comments().get(&16),
            Some(&app.comment_input)
        );
    }

    #[test]
    fn locked_save_keeps_painting_and_defers_quit_until_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("named.slre");
        let ctx = egui::Context::default();
        let mut app = edited(dir.path());
        assert!(app.save_to(&path));
        app.project
            .as_mut()
            .unwrap()
            .set_comment(1, Some("waiting"));
        let lock = re_core::db::Database::open(&path).unwrap();
        lock.begin_transaction().unwrap();
        app.autosave_project();
        app.start_queued_save(&ctx);
        app.request_transition(Transition::Quit);
        for _ in 0..3 {
            let frame = draw(&mut app, &ctx, vec![]);
            assert!(frame.shapes.iter().any(|s| matches!(&s.shape,
                egui::Shape::Text(t) if t.galley.text() == "Saving project…"
            )));
            assert!(app.is_saving());
            assert!(!app.workspace.closing);
            assert!(app.workspace.pending.is_some());
        }
        lock.rollback_transaction().unwrap();
        assert!(app.finish_test_save());
        draw(&mut app, &ctx, vec![]);
        assert!(app.workspace.closing);
        assert_eq!(
            Project::read_snapshot(&path).unwrap().comments()[&1],
            "waiting"
        );
    }

    #[test]
    fn failed_background_save_keeps_dirty_project_and_switch_guard() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("named.slre");
        let mut app = edited(dir.path());
        assert!(app.save_to(&path));
        let mut other = Project::load(&path).unwrap();
        other.set_comment(1, Some("external"));
        other.save(&path).unwrap();
        app.project.as_mut().unwrap().set_comment(1, Some("local"));
        app.request_transition(Transition::Load(path.clone()));
        app.save_project(false);
        assert!(app.is_saving());
        assert!(!app.finish_test_save());
        draw(&mut app, &egui::Context::default(), vec![]);
        assert!(app.workspace.pending.is_some());
        assert!(app.has_edits());
        assert_eq!(app.project.as_ref().unwrap().comments()[&1], "local");
        assert_eq!(
            Project::read_snapshot(&path).unwrap().comments()[&1],
            "external"
        );
        let new_path = dir.path().join("copy.slre");
        assert!(app.save_to(&new_path));
        assert_eq!(
            Project::read_snapshot(&new_path).unwrap().comments()[&1],
            "local"
        );
        draw(&mut app, &egui::Context::default(), vec![]);
        assert!(app.workspace.pending.is_none());
        assert_eq!(app.project.as_ref().unwrap().comments()[&1], "external");
    }

    #[test]
    fn idle_autosave_does_not_invalidate_another_session() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("named.slre");
        let mut app = edited(dir.path());
        assert!(app.save_to(&path));
        let mut other = Project::load(&path).unwrap();
        app.workspace.autosave_due = Some(0.);
        app.schedule_autosave(&egui::Context::default(), 300., false);
        assert!(!app.is_saving());
        assert_eq!(app.workspace.autosave_due, Some(600.));
        other.execute(UndoCommand::AddBookmark {
            address: 32,
            note: "other".into(),
        });
        other.save(&path).unwrap();
        app.project
            .as_mut()
            .unwrap()
            .execute(UndoCommand::AddBookmark {
                address: 48,
                note: "mine".into(),
            });
        app.autosave_project();
        assert!(!app.finish_test_save());
        assert!(app.has_edits());
        assert_eq!(Project::load(&path).unwrap().bookmarks()[&32], "other");
    }

    #[test]
    fn recovery_and_preferences_survive_restart_and_save_as() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = edited(dir.path());
        app.theme_mode = ThemeMode::Solarized;
        app.workspace.compact = true;
        app.workspace.inspector = true;
        app.autosave_project();
        assert!(app.finish_test_save());
        assert!(app.has_edits());
        let recovery = app.workspace.recovery[0].clone();
        drop(app);
        let mut app = SleuthreApp::default();
        app.restore_workspace(dir.path().join("workspace.json"));
        assert_eq!(app.theme_mode, ThemeMode::Solarized);
        assert!(app.workspace.compact && app.workspace.inspector);
        assert_eq!(app.workspace.recovery, std::slice::from_ref(&recovery));
        app.load_project_from_path(&recovery);
        assert!(!app.workspace.named);
        assert_eq!(app.project.as_ref().unwrap().bookmarks()[&16], "start");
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
        assert_eq!(app.project.as_ref().unwrap().bookmarks()[&20], "new");
        draw(
            &mut app,
            &ctx,
            vec![key(egui::Key::S, egui::Modifiers::COMMAND)],
        );
        assert!(app.finish_test_save());
        assert!(!app.has_edits());
        assert_eq!(Project::load(&target).unwrap().bookmarks()[&20], "new");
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
        assert_eq!(Project::load(&target).unwrap().bookmarks()[&20], "new");
    }
}
