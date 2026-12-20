//! Tab cleanup is local to one pane. Tab identities survive changes to dock
//! indices, so a context menu can safely defer its action until after rendering.
use eframe::egui;

use super::reopen;
use crate::app::{CloseTabs, SleuthreApp, Tab};
use crate::workspace::layouts::Layouts;

impl CloseTabs {
    pub(super) const OPTIONS: [(Self, &'static str); 3] = [
        (Self::Others, "Close Other Tabs"),
        (Self::Right, "Close Tabs to the Right"),
        (Self::Unpinned, "Close Unpinned Tabs"),
    ];

    pub(super) fn targets(self, tabs: &[Tab], anchor: Tab, layouts: &Layouts) -> Vec<Tab> {
        let Some(index) = tabs.iter().position(|&tab| tab == anchor) else {
            return Vec::new();
        };
        tabs.iter()
            .copied()
            .enumerate()
            .filter_map(|(i, tab)| {
                let include = match self {
                    Self::Others => i != index,
                    Self::Right => i > index,
                    Self::Unpinned => true,
                };
                (include && !layouts.is_pinned(tab)).then_some(tab)
            })
            .collect()
    }
}

impl SleuthreApp {
    pub(super) fn pane_tabs(&self, anchor: Tab) -> &[Tab] {
        let Some(path) = self.dock_state.find_tab(&anchor) else {
            return &[];
        };
        self.dock_state
            .leaf(path.node_path())
            .map_or(&[], |leaf| &leaf.tabs)
    }

    pub(super) fn close_tab_menu(
        &self,
        ui: &mut egui::Ui,
        anchor: Tab,
        tabs: &[Tab],
    ) -> Option<CloseTabs> {
        for (action, label) in CloseTabs::OPTIONS {
            let targets = action.targets(tabs, anchor, &self.workspace.layouts);
            let reason = match action {
                CloseTabs::Others => "There are no other unpinned tabs in this pane.",
                CloseTabs::Right => "There are no unpinned tabs to the right.",
                CloseTabs::Unpinned => "There are no unpinned tabs in this pane.",
            };
            let count = match targets.len() {
                1 => "1 tab".to_owned(),
                n => format!("{n} tabs"),
            };
            let button = egui::Button::new((
                label,
                egui::Atom::grow(),
                egui::RichText::new(count)
                    .size(12.0)
                    .color(self.syntax.text_dim),
            ));
            let response = ui.add_enabled(!targets.is_empty(), button);
            let mut preview = if targets.is_empty() {
                egui::Tooltip::for_disabled(&response)
            } else {
                egui::Tooltip::for_enabled(&response)
            };
            preview.popup = preview.popup.align(egui::RectAlign::RIGHT_START);
            preview.show(|ui| {
                if targets.is_empty() {
                    ui.label(reason);
                } else {
                    ui.strong("Tabs to close in this pane");
                    for tab in targets {
                        ui.label(tab.to_string());
                    }
                }
            });
            if response.clicked() {
                ui.close();
                return Some(action);
            }
        }
        None
    }

    pub(super) fn close_tabs(&mut self, ctx: &egui::Context, anchor: Tab, action: CloseTabs) {
        if self.project.is_none()
            || self.any_modal_active()
            || self.workspace.focus_origin.is_some()
        {
            return;
        }
        let targets = action.targets(self.pane_tabs(anchor), anchor, &self.workspace.layouts);
        if targets.is_empty() {
            return;
        }
        // Close from the right so successive Reopen commands restore the tabs
        // from left to right. Keep the same pre-close placement for each one.
        for tab in targets.into_iter().rev() {
            if let Some(path) = self.dock_state.find_tab(&tab)
                && self.dock_state.remove_tab(path).is_some()
            {
                self.remember_closed_view(tab);
            }
        }

        // Preserve focus on a surviving view. If it closed, prefer the tab
        // that opened the menu, then the dock's remaining selection.
        let focus = [self.active_tab, anchor]
            .into_iter()
            .find(|tab| self.dock_state.find_tab(tab).is_some())
            .or_else(|| self.dock_state.find_active_focused().map(|(_, tab)| *tab))
            .or_else(|| {
                self.dock_state
                    .iter_leaves()
                    .find_map(|(_, leaf)| leaf.tabs.get(leaf.active.0).copied())
            });
        if let Some(tab) = focus {
            self.focus_or_open_tab(tab);
        }
        self.workspace.switcher.retain_open(&self.dock_state);
        ctx.request_repaint();
    }

    pub(super) fn show_empty_dock(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(((ui.available_height() - 112.0) * 0.5).max(0.0));
            ui.vertical_centered(|ui| {
                ui.heading("No open views");
                ui.add_space(8.0);
                if self.can_reopen_view()
                    && let Some(view) = self.workspace.closed_views.last()
                    && ui
                        .add(
                            egui::Button::new(format!("Reopen {}", view.tab))
                                .shortcut_text(ui.ctx().format_shortcut(&reopen::SHORTCUT)),
                        )
                        .clicked()
                {
                    self.reopen_last_view(ui.ctx());
                }
                if ui
                    .add_enabled(!self.any_modal_active(), egui::Button::new("Browse Views…"))
                    .clicked()
                {
                    self.open_command_bar(ui.ctx(), "@");
                }
            });
        });
    }
}
