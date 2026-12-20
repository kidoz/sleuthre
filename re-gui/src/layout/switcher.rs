//! The switcher previews a choice without visiting intermediate tabs.
//! Recency belongs to the live workspace, never to the saved dock layout.
use eframe::egui::{self, Key};

use crate::app::{SleuthreApp, Tab};

pub(super) const SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::CTRL, Key::Tab);
pub(super) const REVERSE: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::CTRL.plus(egui::Modifiers::SHIFT), Key::Tab);

#[derive(Default)]
pub(crate) struct ViewSwitcher {
    recent: Vec<Tab>,
    picker: Option<Picker>,
    /// Bring the selected floating window forward when its UI supplies the layer.
    pub(super) raise: Option<Tab>,
}

struct Picker {
    tabs: Vec<Tab>,
    selected: usize,
    held: bool,
    reveal: bool,
}

impl Picker {
    fn step(&mut self, reverse: bool) {
        let count = self.tabs.len();
        self.selected = (self.selected + if reverse { count - 1 } else { 1 }) % count;
        self.reveal = true;
    }
}

impl ViewSwitcher {
    pub(crate) fn active(&self) -> bool {
        self.picker.is_some()
    }

    pub(crate) fn visit(&mut self, tab: Tab) {
        if self.active() || self.recent.first() == Some(&tab) {
            return;
        }
        self.recent.retain(|&t| t != tab);
        self.recent.insert(0, tab);
    }

    pub(crate) fn retain_open(&mut self, dock: &egui_dock::DockState<Tab>) {
        self.recent.retain(|tab| dock.find_tab(tab).is_some());
    }
}

impl SleuthreApp {
    pub(super) fn can_switch_views(&self) -> bool {
        self.project.is_some()
            && !self.any_modal_active()
            && (self.dock_state.iter_all_tabs().nth(1).is_some()
                || (self.workspace.focus_origin.is_some()
                    && (self.workspace.switcher.recent.len() > 1
                        || self.dock_state.find_tab(&self.active_tab).is_none())))
    }

    pub(super) fn open_view_switcher(&mut self, held: bool) {
        if !self.can_switch_views() {
            return;
        }
        let switcher = &mut self.workspace.switcher;
        switcher.visit(self.active_tab);
        // A temporary view is eligible only during this Focus Mode session.
        if self.workspace.focus_origin.is_none() {
            switcher.retain_open(&self.dock_state);
        }
        let mut tabs = switcher.recent.clone();
        for (_, &tab) in self.dock_state.iter_all_tabs() {
            if !tabs.contains(&tab) {
                tabs.push(tab);
            }
        }
        switcher.picker = Some(Picker {
            tabs,
            selected: if held { 0 } else { 1 },
            held,
            reveal: true,
        });
    }

    fn finish_view_switch(&mut self, ctx: &egui::Context, accept: bool) {
        if let Some(picker) = self.workspace.switcher.picker.take()
            && accept
        {
            let tab = picker.tabs[picker.selected];
            if self.workspace.focus_origin.is_some() {
                self.focus_or_open_tab(tab);
            } else if let Some(path) = self.dock_state.find_tab(&tab) {
                if !path.surface.is_main() {
                    self.workspace.switcher.raise = Some(tab);
                }
                self.focus_or_open_tab(tab);
            }
        }
        ctx.request_repaint();
    }

    /// Handle keys before the active view can interpret Enter, arrows or Escape.
    pub(super) fn view_switcher_input(&mut self, ctx: &egui::Context) -> bool {
        let open = self.workspace.switcher.active();
        if !open
            && (!ctx.input(|i| i.key_pressed(Key::Tab))
                || self.project.is_none()
                || self.any_modal_active()
                || self.command_bar_active
                || ctx.text_edit_focused()
                || egui::Popup::is_any_open(ctx))
        {
            return false;
        }
        let lost_focus =
            ctx.input(|i| !i.focused || i.events.contains(&egui::Event::WindowFocused(false)));
        if lost_focus || self.workspace.pending.is_some() || self.is_loading() {
            if open {
                self.finish_view_switch(ctx, false);
            }
            return open;
        }
        let mut accept = false;
        let mut cancel = false;
        // Read per-event modifiers: a quick tap can include the Ctrl release
        // in this same frame. Physical Control also works on macOS.
        let ctrl_down = ctx.input_mut(|input| {
            input.events.retain(|event| {
                let egui::Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } = event
                else {
                    return true;
                };
                if *key == SHORTCUT.logical_key
                    && modifiers.ctrl
                    && !modifiers.alt
                    && !modifiers.mac_cmd
                    && !self.workspace.switcher.active()
                {
                    self.open_view_switcher(true);
                }
                let Some(picker) = &mut self.workspace.switcher.picker else {
                    return true;
                };
                match key {
                    Key::Tab => picker.step(modifiers.shift),
                    Key::ArrowUp => picker.step(true),
                    Key::ArrowDown => picker.step(false),
                    Key::Escape => cancel = true,
                    Key::Enter => accept = true,
                    _ => return true,
                }
                false
            });
            input.modifiers.ctrl
        });
        let Some(picker) = &self.workspace.switcher.picker else {
            return false;
        };
        ctx.memory_mut(|m| m.move_focus(egui::FocusDirection::None));
        if cancel || accept || (picker.held && !ctrl_down) {
            self.finish_view_switch(ctx, !cancel);
        }
        true
    }

    pub(super) fn show_view_switcher(&mut self, ctx: &egui::Context) {
        let Some(picker) = &mut self.workspace.switcher.picker else {
            return;
        };
        let mut clicked = false;
        let result = egui::Modal::new(egui::Id::unique("view_switcher"))
            .backdrop_color(egui::Color32::from_black_alpha(85))
            .show(ctx, |ui| {
                let screen = ctx.content_rect().size();
                ui.set_width((screen.x - 56.0).clamp(180.0, 400.0));
                ui.horizontal(|ui| {
                    ui.heading("Switch view");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.weak(format!("{} / {}", picker.selected + 1, picker.tabs.len()));
                    });
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .max_height((screen.y - 150.0).clamp(56.0, 322.0))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (index, &tab) in picker.tabs.iter().enumerate() {
                            let path = self.dock_state.find_tab(&tab);
                            let location = if tab == self.active_tab {
                                "Current"
                            } else if let Some(path) = path {
                                if !path.surface.is_main() {
                                    "Floating"
                                } else if self.workspace.focus_origin.is_none()
                                    && self.dock_state.leaf(path.node_path()).is_ok_and(|leaf| {
                                        !leaf.collapsed && leaf.active == path.tab
                                    })
                                {
                                    "Visible"
                                } else {
                                    "Docked"
                                }
                            } else {
                                "Temporary"
                            };
                            let selected = picker.selected == index;
                            let hint =
                                egui::RichText::new(location).size(12.0).color(if selected {
                                    self.syntax.text
                                } else {
                                    self.syntax.text_dim
                                });
                            let row = ui.add_sized(
                                [ui.available_width(), 29.0],
                                egui::Button::selectable(
                                    selected,
                                    (
                                        self.workspace.layouts.tab_title(tab),
                                        egui::Atom::grow(),
                                        hint,
                                    ),
                                )
                                .truncate(),
                            );
                            if selected && picker.reveal {
                                row.scroll_to_me(None);
                            }
                            if row.clicked() {
                                picker.selected = index;
                                clicked = true;
                            }
                        }
                    });
                picker.reveal = false;
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(if picker.held {
                            "Release Ctrl to switch"
                        } else {
                            "Enter to switch"
                        })
                        .color(self.syntax.link),
                    );
                    ui.separator();
                    ui.weak("↑ ↓  Select");
                    ui.separator();
                    ui.weak("Esc  Cancel");
                });
            });
        if clicked || result.should_close() {
            self.finish_view_switch(ctx, clicked);
            // Redraw the destination now so the dismissed modal cannot
            // intercept focus on the next keyboard shortcut.
            ctx.request_discard("View switcher dismissed");
        }
    }
}
