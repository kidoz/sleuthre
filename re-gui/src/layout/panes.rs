//! Pane commands identify destinations by a visible tab. Dock node indices
//! can change when a move removes the last tab from the source pane.
use eframe::egui;
use egui_dock::{DockState, NodePath, Split, SurfaceIndex, TabDestination, TabInsert};

use super::fuzzy_match;
use crate::app::{
    CommandAction, CommandBarResult, CommandBarResultKind, PaneAction, SleuthreApp, Tab,
};
use crate::theme::SyntaxColors;
use crate::workspace::layouts::MAX_DEPTH;

const SPLITS: [(Split, &str); 2] = [(Split::Right, "Split Right"), (Split::Below, "Split Below")];
const MOVE: &str = "Move to Another Pane";
const MAIN: &str = "Main workspace";

struct Pane {
    path: NodePath,
    active: Tab,
    tabs: Vec<Tab>,
    rect: egui::Rect,
    collapsed: bool,
}

impl Pane {
    fn split_blocker(&self) -> Option<&'static str> {
        if self.collapsed {
            Some("Expand this pane before splitting it.")
        } else if self.tabs.len() < 2 {
            Some("Open a second tab in this pane first.")
        } else if self.path.node.level() > MAX_DEPTH {
            Some("This pane has reached the layout depth limit.")
        } else {
            None
        }
    }

    fn location(&self) -> &'static str {
        if self.path.surface.is_main() {
            "Docked"
        } else {
            "Floating"
        }
    }
}

#[derive(Default)]
pub(super) struct Panes(Vec<Pane>);

impl Panes {
    pub(super) fn capture(dock: &DockState<Tab>) -> Self {
        Self(
            dock.iter_leaves()
                .filter_map(|(path, leaf)| {
                    Some(Pane {
                        path,
                        active: *leaf.tabs.get(leaf.active.0)?,
                        tabs: leaf.tabs.clone(),
                        rect: leaf.rect(),
                        collapsed: leaf.collapsed,
                    })
                })
                .collect(),
        )
    }

    fn containing(&self, tab: Tab) -> Option<&Pane> {
        self.0.iter().find(|pane| pane.tabs.contains(&tab))
    }

    pub(super) fn tabs(&self, tab: Tab) -> &[Tab] {
        self.containing(tab).map_or(&[], |pane| &pane.tabs)
    }

    fn main_empty(&self) -> bool {
        !self.0.iter().any(|pane| pane.path.surface.is_main())
    }

    pub(super) fn menu(
        &self,
        ui: &mut egui::Ui,
        tab: Tab,
        syntax: &SyntaxColors,
    ) -> Option<PaneAction> {
        let source = self.containing(tab)?;
        let blocker = source.split_blocker();
        for (split, label) in SPLITS {
            let response = ui.add_enabled(blocker.is_none(), egui::Button::new(label));
            if let Some(reason) = blocker {
                response.on_disabled_hover_text(reason);
            } else if response.clicked() {
                ui.close();
                return Some(PaneAction::Split(split));
            } else if response.hovered() {
                preview(ui, source.rect, Some(split), syntax.link);
            }
        }
        let mut selected = None;
        if self.0.len() == 1 && !self.main_empty() {
            ui.add_enabled(false, egui::Button::new(MOVE))
                .on_disabled_hover_text(
                    "Split a pane or detach a tab to create another destination.",
                );
        } else {
            ui.menu_button(MOVE, |ui| {
                ui.strong(format!("Move {tab} to"));
                ui.separator();
                if self.main_empty() && ui.button(MAIN).clicked() {
                    selected = Some(PaneAction::DockInMain);
                    ui.close();
                }
                for pane in self.0.iter().filter(|p| p.path != source.path) {
                    let button = egui::Button::new((
                        pane.active.to_string(),
                        egui::Atom::grow(),
                        egui::RichText::new(pane.location())
                            .size(12.0)
                            .color(syntax.text_dim),
                    ));
                    let response = ui
                        .add_enabled(!pane.collapsed, button)
                        .on_disabled_hover_text("Expand this pane before moving a tab into it.");
                    if response.hovered() {
                        preview(ui, pane.rect, None, syntax.link);
                    }
                    if response.clicked() {
                        selected = Some(PaneAction::MoveTo(pane.active));
                        ui.close();
                    }
                }
            });
        }
        if selected.is_some() {
            ui.close();
        }
        selected
    }
}

fn preview(ui: &egui::Ui, mut rect: egui::Rect, split: Option<Split>, color: egui::Color32) {
    match split {
        Some(Split::Right) => rect.min.x = rect.center().x,
        Some(Split::Below) => rect.min.y = rect.center().y,
        _ => {}
    }
    if rect.is_positive() && rect.is_finite() {
        let layer = egui::LayerId::new(egui::Order::Middle, egui::Id::unique("pane_destination"));
        let painter = ui.ctx().layer_painter(layer);
        painter.rect(
            rect.shrink(2.0),
            4.0,
            color.gamma_multiply(0.12),
            (2.0, color),
            egui::StrokeKind::Inside,
        );
    }
}

impl SleuthreApp {
    pub(super) fn preview_pane_action(&self, ui: &egui::Ui, action: PaneAction) {
        let (tab, split) = match action {
            PaneAction::Split(direction) => (self.active_tab, Some(direction)),
            PaneAction::MoveTo(target) => (target, None),
            PaneAction::DockInMain => return,
        };
        if let Some(path) = self.dock_state.find_tab(&tab)
            && let Ok(leaf) = self.dock_state.leaf(path.node_path())
        {
            preview(ui, leaf.rect(), split, self.syntax.link);
        }
    }

    pub(super) fn push_pane_commands(&mut self, query: &str) {
        let panes = Panes::capture(&self.dock_state);
        let Some(source) = panes.containing(self.active_tab) else {
            return;
        };
        let mut push = |label: String, action| {
            if fuzzy_match(&label, query) {
                self.command_bar_results.push(CommandBarResult {
                    label,
                    address: 0,
                    kind: CommandBarResultKind::Action(CommandAction::ArrangeTab(action)),
                });
            }
        };
        if source.split_blocker().is_none() {
            for (direction, label) in SPLITS {
                push(label.into(), PaneAction::Split(direction));
            }
        }
        if panes.main_empty() {
            push(format!("{MOVE} · {MAIN}"), PaneAction::DockInMain);
        }
        for pane in panes
            .0
            .iter()
            .filter(|p| p.path != source.path && !p.collapsed)
        {
            push(
                format!("{MOVE} · {} ({})", pane.active, pane.location()),
                PaneAction::MoveTo(pane.active),
            );
        }
    }

    pub(super) fn arrange_tab(&mut self, ctx: &egui::Context, tab: Tab, action: PaneAction) {
        if self.project.is_none()
            || self.any_modal_active()
            || self.workspace.focus_origin.is_some()
        {
            return;
        }
        let Some(src) = self.dock_state.find_tab(&tab) else {
            return;
        };
        let destination = match action {
            PaneAction::Split(direction) => {
                let panes = Panes::capture(&self.dock_state);
                if panes
                    .containing(tab)
                    .is_none_or(|pane| pane.split_blocker().is_some())
                {
                    return;
                }
                TabDestination::Node(src.node_path(), TabInsert::Split(direction))
            }
            PaneAction::MoveTo(target) => {
                let Some(dst) = self.dock_state.find_tab(&target) else {
                    return;
                };
                if dst.node_path() == src.node_path()
                    || !self
                        .dock_state
                        .leaf(dst.node_path())
                        .is_ok_and(|leaf| !leaf.collapsed)
                {
                    return;
                }
                TabDestination::Node(dst.node_path(), TabInsert::Append)
            }
            PaneAction::DockInMain if self.dock_state.main_surface().is_empty() => {
                TabDestination::EmptySurface(SurfaceIndex::main())
            }
            PaneAction::DockInMain => return,
        };
        self.dock_state.move_tab(src, destination);
        self.focus_or_open_tab(tab);
        if self
            .dock_state
            .find_tab(&tab)
            .is_some_and(|p| !p.surface.is_main())
        {
            self.workspace.switcher.raise = Some(tab);
        }
        ctx.request_repaint();
    }
}
