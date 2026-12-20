//! Closed views are unique within the current project and layout. Never
//! restore a whole layout over changes made since the user closed a tab.
use eframe::egui::{self, Key, Modifiers};

use crate::app::{SleuthreApp, Tab};

pub(super) const LABEL: &str = "Reopen Closed View";
pub(super) const SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::T);

pub(super) fn shortcut_pressed(ctx: &egui::Context) -> bool {
    ctx.input_mut(|input| {
        let mut pressed = false;
        input.events.retain(|event| {
            if let egui::Event::Key {
                key: Key::T,
                pressed: true,
                repeat,
                modifiers,
                ..
            } = event
                && (modifiers.matches_exact(SHORTCUT.modifiers)
                    || modifiers.matches_exact(Modifiers::CTRL | Modifiers::SHIFT))
            {
                pressed |= !repeat;
                return false;
            }
            true
        });
        pressed
    })
}

#[derive(Clone)]
pub(crate) struct ClosedView {
    pub(crate) tab: Tab,
    placement: crate::workspace::layouts::ViewPlacement,
    address: Option<u64>,
    listing_base: u64,
    hex_anchor: Option<u64>,
    evidence: Option<std::ops::Range<u64>>,
}

impl ClosedView {
    fn label(&self) -> String {
        match self.address {
            Some(address) => format!("{} · {address:X}", self.tab),
            None => self.tab.to_string(),
        }
    }
}

impl SleuthreApp {
    pub(super) fn remember_closed_view(&mut self, tab: Tab) {
        if self.project.is_none() || self.workspace.focus_origin.is_some() {
            return;
        }
        let address = match tab {
            Tab::Disassembly
            | Tab::Decompiler
            | Tab::Graph
            | Tab::CallGraph
            | Tab::Xrefs
            | Tab::HexView
            | Tab::DataInspector => self.selected_address(),
            _ => None,
        };
        let view = ClosedView {
            tab,
            placement: self.workspace.layouts.placement(tab).unwrap_or_default(),
            address,
            listing_base: self.current_address,
            hex_anchor: self.hex_view.anchor,
            evidence: self.hex_evidence.clone(),
        };
        // The dock can call on_close twice for a context-menu close.
        self.workspace.closed_views.retain(|v| v.tab != tab);
        self.workspace.closed_views.push(view);
    }

    pub(super) fn can_reopen_view(&self) -> bool {
        self.project.is_some()
            && !self.workspace.closed_views.is_empty()
            && !self.any_modal_active()
    }

    pub(super) fn reopen_last_view(&mut self, ctx: &egui::Context) {
        if let Some(index) = self.workspace.closed_views.len().checked_sub(1) {
            self.reopen_view(ctx, index);
        }
    }

    fn reopen_view(&mut self, ctx: &egui::Context, index: usize) {
        if !self.can_reopen_view() {
            return;
        }
        self.leave_focus();
        let view = self.workspace.closed_views.remove(index);
        if self.dock_state.find_tab(&view.tab).is_none() {
            view.placement
                .insert(view.tab, &mut self.dock_state, ctx.content_rect());
        }
        if let Some(address) = view.address {
            if self.cursor() != address {
                self.jump_to(address);
            }
            if view.tab == Tab::Disassembly {
                self.current_address = view.listing_base;
                self.focused_address = (address != view.listing_base).then_some(address);
                self.reveal_disassembly = true;
            } else if view.tab == Tab::HexView {
                self.hex_view.anchor = view.hex_anchor;
                self.hex_evidence = view.evidence;
                self.scroll_to_evidence = true;
            }
        }
        self.focus_or_open_tab(view.tab);
        if self
            .dock_state
            .find_tab(&view.tab)
            .is_some_and(|p| !p.surface.is_main())
        {
            self.workspace.switcher.raise = Some(view.tab);
        }
        ctx.request_repaint();
    }

    pub(super) fn reopen_menu(&mut self, ui: &mut egui::Ui) {
        let enabled = self.can_reopen_view();
        let button = ui
            .add_enabled(
                enabled,
                egui::Button::new(LABEL).shortcut_text(ui.ctx().format_shortcut(&SHORTCUT)),
            )
            .on_disabled_hover_text("Close a view in this layout to reopen it here.");
        let Some(view) = self.workspace.closed_views.last() else {
            return;
        };
        if button.on_hover_text(view.label()).clicked() {
            self.reopen_last_view(ui.ctx());
            ui.close();
            return;
        }
        let mut selected = None;
        if enabled && self.workspace.closed_views.len() > 1 {
            ui.menu_button("Recently Closed", |ui| {
                for (index, view) in self.workspace.closed_views.iter().enumerate().rev() {
                    if ui.button(view.label()).clicked() {
                        selected = Some(index);
                        ui.close();
                    }
                }
            });
        }
        if let Some(index) = selected {
            self.reopen_view(ui.ctx(), index);
            ui.close();
        }
    }
}
