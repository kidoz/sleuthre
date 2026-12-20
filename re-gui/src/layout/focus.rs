//! Focus is temporary. Keep the original dock, including detached windows,
//! alive while the active view uses all the space below the focus bar.
use eframe::egui;

use super::truncate_str;
use crate::app::{SleuthreApp, Tab};

pub(super) const SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::NONE, egui::Key::F11);

impl SleuthreApp {
    pub(super) fn can_focus_view(&self) -> bool {
        self.project.is_some()
            && !self.any_modal_active()
            && (self.workspace.focus_origin.is_some()
                || self.dock_state.find_tab(&self.active_tab).is_some())
    }

    pub(super) fn enter_focus(&mut self, tab: Tab, ctx: &egui::Context) {
        if self.project.is_none()
            || self.any_modal_active()
            || self.dock_state.find_tab(&tab).is_none()
        {
            return;
        }
        // A tab click may have changed the active leaf on this very frame.
        self.track_layout(ctx);
        self.workspace.switcher.retain_open(&self.dock_state);
        self.workspace.focus_origin = Some(self.active_tab);
        self.active_tab = tab;
        ctx.request_repaint();
    }

    pub(crate) fn leave_focus(&mut self) {
        if let Some(origin) = self.workspace.focus_origin.take() {
            self.active_tab = origin;
            self.workspace.switcher.retain_open(&self.dock_state);
        }
    }

    pub(super) fn toggle_focus(&mut self, ctx: &egui::Context) {
        if !self.can_focus_view() {
            return;
        }
        if self.workspace.focus_origin.is_some() {
            self.leave_focus();
            ctx.request_repaint();
        } else {
            self.enter_focus(self.active_tab, ctx);
        }
    }

    pub(super) fn show_focus_bar(&mut self, ui: &mut egui::Ui) {
        let mut more_views = false;
        egui::Panel::top("focus_bar")
            .exact_size(36.0)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    let width = ui.available_width();
                    let enabled = !self.any_modal_active();
                    if width >= 480.0 {
                        ui.label(
                            egui::RichText::new("Focus")
                                .strong()
                                .color(self.syntax.link),
                        );
                    }
                    ui.add_enabled_ui(enabled, |ui| {
                        egui::ComboBox::from_id_salt("focus_view")
                            .width(if width < 480.0 { 110.0 } else { 154.0 })
                            .selected_text(self.workspace.layouts.tab_title(self.active_tab))
                            .show_ui(ui, |ui| {
                                for (_, &tab) in self.dock_state.iter_all_tabs() {
                                    ui.selectable_value(
                                        &mut self.active_tab,
                                        tab,
                                        self.workspace.layouts.tab_title(tab),
                                    );
                                }
                                ui.separator();
                                if ui.button("More views…").clicked() {
                                    more_views = true;
                                    ui.close();
                                }
                            });
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let shortcut = ui.ctx().format_shortcut(&SHORTCUT);
                        let label = if width >= 480.0 {
                            "Restore layout"
                        } else {
                            "Restore"
                        };
                        if ui
                            .add_enabled(enabled, egui::Button::new(label).shortcut_text(shortcut))
                            .on_hover_text(format!(
                                "Return to the {} layout",
                                self.workspace.layouts.active
                            ))
                            .clicked()
                        {
                            self.toggle_focus(ui.ctx());
                        }
                        if width >= 780.0
                            && let Some(project) = &self.project
                        {
                            ui.separator();
                            let name = truncate_str(&project.name, 24);
                            ui.weak(if self.has_edits() {
                                format!("{name} •")
                            } else {
                                name
                            })
                            .on_hover_text(project.name.as_str());
                        }
                        if width >= 960.0 {
                            ui.monospace(format!("{:08X}", self.cursor()));
                        }
                        if self.command_bar_active || width >= 480.0 {
                            ui.with_layout(
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    self.show_command_bar(ui);
                                },
                            );
                        }
                    });
                });
            });
        // Transfer focus after the picker closes so its click cannot dismiss
        // the command bar as an outside click.
        if more_views {
            self.open_command_bar(ui.ctx(), "@");
            ui.ctx().request_repaint();
        }
    }
}
