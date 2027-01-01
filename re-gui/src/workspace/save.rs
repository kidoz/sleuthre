//! Hand the project to one worker between frames. The database, undo history
//! and mapped bytes travel together, without cloning the image for each save.
use super::{SleuthreApp, ToastKind, Transition, egui};
use re_core::project::Project;
use std::path::PathBuf;
use std::sync::mpsc;

pub(super) enum Destination {
    Named(PathBuf),
    Auto,
}

impl Destination {
    fn write(self, project: &mut Project) -> Result<PathBuf, String> {
        match self {
            Self::Named(path) => {
                project.save(&path).map_err(|e| {
                    format!(
                        "Could not save {}: {e}. Try Save Project As with a new filename.",
                        path.display()
                    )
                })?;
                Ok(path)
            }
            Self::Auto => project
                .autosave()
                .map_err(|e| format!("Auto-save failed: {e}")),
        }
    }
}

pub(super) struct Completion {
    project: Box<Project>,
    result: Result<PathBuf, String>,
}

#[derive(Default)]
pub(super) enum SaveState {
    #[default]
    Idle,
    Queued(Destination),
    Writing {
        receiver: mpsc::Receiver<Completion>,
        recovery: Option<PathBuf>,
        automatic: bool,
    },
}

impl SleuthreApp {
    /// Prefer a quiet moment without letting continuous input postpone recovery
    /// indefinitely. egui provides a monotonic clock shared by the whole frame.
    pub(crate) fn schedule_autosave(&mut self, ctx: &egui::Context, now: f64, active: bool) {
        const INTERVAL: f64 = 300.;
        const QUIET: f64 = 2.;
        const MAX_DELAY: f64 = 30.;
        if self.project.is_none() || self.workspace.closing {
            return;
        }
        // A pause while composing a comment or filling out a dialog need not
        // interrupt the editor. The same recovery deadline still applies.
        if active || self.any_modal_active() || ctx.egui_wants_keyboard_input() {
            self.workspace.idle_after = now + QUIET;
        }
        let due = *self.workspace.autosave_due.get_or_insert(now + INTERVAL);
        let next = due.max(self.workspace.idle_after.min(due + MAX_DELAY));
        if now < next {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(next - now));
        } else if !self.is_loading() && self.workspace.pending.is_none() {
            self.workspace.autosave_due = Some(now + INTERVAL);
            self.autosave_project();
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(INTERVAL));
        }
    }

    pub(crate) fn is_saving(&self) -> bool {
        !matches!(self.workspace.save, SaveState::Idle)
    }

    pub(super) fn queue_save(&mut self, destination: Destination) {
        if self.project.is_none() || self.is_loading() {
            return;
        }
        self.remember_view_address();
        self.workspace.save = SaveState::Queued(destination);
    }

    /// Wait until the frame is complete so later controls in this frame
    /// cannot observe an absent project or drop pending worker messages.
    pub(crate) fn start_queued_save(&mut self, ctx: &egui::Context) {
        if !matches!(self.workspace.save, SaveState::Queued(_)) {
            return;
        }
        let SaveState::Queued(destination) = std::mem::take(&mut self.workspace.save) else {
            return;
        };
        let Some(project) = self.project.as_ref() else {
            return;
        };
        let recovery = project
            .database_path()
            .filter(|_| !self.workspace.named)
            .map(|p| p.to_owned());
        let automatic = matches!(destination, Destination::Auto);
        let repaint = ctx.clone();
        let (handoff, input) = mpsc::sync_channel::<Box<Project>>(1);
        let (output, receiver) = mpsc::sync_channel(1);
        // Spawn before transferring ownership. Even an OS thread creation
        // failure must leave the unsaved project available for another try.
        let worker = std::thread::Builder::new()
            .name("project-save".into())
            .spawn(move || {
                let Ok(mut project) = input.recv() else {
                    return;
                };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    destination.write(&mut project)
                }))
                .unwrap_or_else(|_| Err("Save interrupted. Your project is still open.".into()));
                let _ = output.send(Completion { project, result });
                repaint.request_repaint();
            });
        if let Err(e) = worker {
            self.save_error(format!("Could not start save: {e}"));
            return;
        }
        let Some(project) = self.project.take() else {
            return;
        };
        if let Err(e) = handoff.send(Box::new(project)) {
            self.project = Some(*e.0);
            self.save_error("Save worker stopped before starting".into());
            return;
        }
        self.workspace.save = SaveState::Writing {
            receiver,
            recovery,
            automatic,
        };
        ctx.request_repaint();
    }

    fn save_error(&mut self, message: String) {
        self.output.push_str(&format!("{message}\n"));
        self.add_toast(ToastKind::Error, message);
    }

    /// Called before processing input, project transitions or any other jobs.
    fn poll_save(&mut self) -> Option<bool> {
        let SaveState::Writing { receiver, .. } = &self.workspace.save else {
            return None;
        };
        let completion = match receiver.try_recv() {
            Ok(done) => done,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.workspace.save = SaveState::Idle;
                self.workspace.pending = None;
                self.save_error("Save worker disconnected unexpectedly".into());
                return Some(false);
            }
        };
        let SaveState::Writing {
            recovery,
            automatic,
            ..
        } = std::mem::take(&mut self.workspace.save)
        else {
            return None;
        };
        let generation = completion.project.edit_generation();
        self.project = Some(*completion.project);
        let path = match completion.result {
            Ok(path) => path,
            Err(error) => {
                self.save_error(error);
                return Some(false);
            }
        };
        self.workspace.autosave_due = None;
        if automatic {
            if self.workspace.named {
                self.workspace.saved_generation = generation;
            } else {
                self.workspace.recovery_generation = Some(generation);
                self.workspace.remember(&path, true);
                self.store_workspace();
            }
            self.add_toast(ToastKind::Info, format!("Auto-saved to {}", path.display()));
        } else {
            self.workspace.saved_generation = generation;
            self.workspace.named = true;
            self.workspace.recovery_generation = None;
            self.workspace
                .recovery
                .retain(|p| Some(p) != recovery.as_ref());
            self.workspace.remember(&path, false);
            self.store_workspace();
            self.output.push_str(&format!("Saved {}\n", path.display()));
            self.add_toast(ToastKind::Success, "Project saved".into());
        }
        Some(true)
    }

    pub(crate) fn saving_frame(&mut self, ui: &mut egui::Ui) -> bool {
        self.start_queued_save(ui.ctx());
        self.poll_save();
        if !self.is_saving() {
            return false;
        }
        let ctx = ui.ctx();
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.request_transition(Transition::Quit);
        }
        egui::CentralPanel::default().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.5 - 24.).max(0.));
                ui.spinner();
                ui.label("Saving project…");
            });
        });
        true
    }

    #[cfg(test)]
    pub(crate) fn finish_test_save(&mut self) -> bool {
        self.start_queued_save(&egui::Context::default());
        let start = std::time::Instant::now();
        // The optional executable smoke test uses a full release build as
        // input. Give it the same worker deadline as the initial analysis.
        let timeout = if std::env::var_os("SLEUTHRE_TEST_BINARY").is_some() {
            120
        } else {
            10
        };
        loop {
            if let Some(ok) = self.poll_save() {
                eprintln!("Save completed in {:?}", start.elapsed());
                return ok;
            }
            assert!(self.is_saving(), "no save queued");
            assert!(
                start.elapsed() < std::time::Duration::from_secs(timeout),
                "save timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[cfg(test)]
    pub(crate) fn save_to(&mut self, path: &std::path::Path) -> bool {
        self.queue_save(Destination::Named(path.to_owned()));
        self.finish_test_save()
    }
}
