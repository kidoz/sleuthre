//! Pane commands identify destinations by a visible tab. Dock node indices
//! can change when a move removes the last tab from the source pane.
use eframe::egui;
use egui_dock::{
    DockState, Node, NodeIndex, NodePath, Split, SurfaceIndex, TabDestination, TabInsert,
};

use super::fuzzy_match;
use crate::app::{
    CommandAction, CommandBarResult, CommandBarResultKind, PaneAction, SleuthreApp, Tab,
};
use crate::theme::SyntaxColors;
use crate::workspace::layouts::MAX_DEPTH;

const SPLITS: [(Split, &str); 2] = [(Split::Right, "Split Right"), (Split::Below, "Split Below")];
const MOVE: &str = "Move to Another Pane";
const SWAP: &str = "Swap Panes";
const EQUALIZE: &str = "Equalize Pane Sizes";
const MAIN: &str = "Main workspace";

struct Pane {
    path: NodePath,
    active: Tab,
    tabs: Vec<Tab>,
    rect: egui::Rect,
    balanced: egui::Rect,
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
pub(super) struct Panes {
    leaves: Vec<Pane>,
    fractions: Vec<(NodePath, f32)>,
}

// Count panes, not tabs. A branch with two panes needs twice the space
// of a sibling containing one, regardless of split direction.
fn weight(dock: &DockState<Tab>, path: NodePath) -> usize {
    match dock.node(path) {
        Ok(Node::Horizontal(_) | Node::Vertical(_)) => {
            weight(dock, path.left_node()) + weight(dock, path.right_node())
        }
        Ok(Node::Leaf(_)) => 1,
        _ => 0,
    }
}

impl Panes {
    pub(super) fn capture(dock: &DockState<Tab>) -> Self {
        let mut panes = Self::default();
        for (surface, tree) in dock.iter_surfaces_indexed() {
            if let Some(root) = tree.node_tree().and_then(|tree| tree.root_node()) {
                let rect = root
                    .rect()
                    .filter(|r| r.is_finite())
                    .unwrap_or(egui::Rect::ZERO);
                panes.collect(dock, NodePath::new(surface, NodeIndex::root()), rect);
            }
        }
        panes
    }

    fn collect(&mut self, dock: &DockState<Tab>, path: NodePath, balanced: egui::Rect) {
        let Ok(node) = dock.node(path) else { return };
        match node {
            Node::Leaf(leaf) => {
                if let Some(&active) = leaf.tabs.get(leaf.active.0) {
                    self.leaves.push(Pane {
                        path,
                        active,
                        tabs: leaf.tabs.clone(),
                        rect: leaf.rect(),
                        balanced,
                        collapsed: leaf.collapsed,
                    });
                }
            }
            Node::Horizontal(_) | Node::Vertical(_) => {
                let left = weight(dock, path.left_node());
                let right = weight(dock, path.right_node());
                if left == 0 || right == 0 {
                    return;
                }
                let mut fraction = left as f32 / (left + right) as f32;
                // Match egui_dock's separator limits so a compact window
                // previews the same divider positions the dock will allow.
                let span = if node.is_horizontal() {
                    balanced.width()
                } else {
                    balanced.height()
                };
                if span > 0.0 {
                    let limit = (egui_dock::SeparatorStyle::default().extra / span).min(1.0);
                    let other = 1.0 - limit;
                    fraction = fraction.clamp(limit.min(other), limit.max(other));
                }
                self.fractions.push((path, fraction));
                let (a, b) = if node.is_horizontal() {
                    balanced.split_left_right_at_fraction(fraction)
                } else {
                    balanced.split_top_bottom_at_fraction(fraction)
                };
                self.collect(dock, path.left_node(), a);
                self.collect(dock, path.right_node(), b);
            }
            Node::Empty => {}
        }
    }

    fn in_window(&self, surface: SurfaceIndex) -> impl Iterator<Item = &Pane> {
        self.leaves
            .iter()
            .filter(move |pane| pane.path.surface == surface)
    }

    fn equalize_blocker(&self, surface: SurfaceIndex) -> Option<&'static str> {
        if self.in_window(surface).count() < 2 {
            Some("Split a pane in this window first.")
        } else if self.in_window(surface).any(|pane| pane.collapsed) {
            Some("Expand the collapsed panes in this window first.")
        } else {
            None
        }
    }

    fn preview_sizes(&self, ui: &egui::Ui, surface: SurfaceIndex, color: egui::Color32) {
        for pane in self.in_window(surface) {
            preview(ui, pane.balanced, None, color);
        }
    }

    fn containing(&self, tab: Tab) -> Option<&Pane> {
        self.leaves.iter().find(|pane| pane.tabs.contains(&tab))
    }

    pub(super) fn tabs(&self, tab: Tab) -> &[Tab] {
        self.containing(tab).map_or(&[], |pane| &pane.tabs)
    }

    fn main_empty(&self) -> bool {
        !self.leaves.iter().any(|pane| pane.path.surface.is_main())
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
        for (label, swap) in [(MOVE, false), (SWAP, true)] {
            if self.leaves.len() < 2 && (swap || !self.main_empty()) {
                ui.add_enabled(false, egui::Button::new(label))
                    .on_disabled_hover_text(
                        "Split a pane or detach a tab to create another destination.",
                    );
                continue;
            }
            if swap && source.collapsed {
                ui.add_enabled(false, egui::Button::new(label))
                    .on_disabled_hover_text("Expand this pane before swapping it.");
                continue;
            }
            ui.menu_button(label, |ui| {
                ui.strong(if swap {
                    format!("Swap {} pane with", source.active)
                } else {
                    format!("Move {tab} to")
                });
                ui.separator();
                if !swap && self.main_empty() && ui.button(MAIN).clicked() {
                    selected = Some(PaneAction::DockInMain);
                    ui.close();
                }
                for pane in self.leaves.iter().filter(|p| p.path != source.path) {
                    let button = egui::Button::new((
                        pane.active.to_string(),
                        egui::Atom::grow(),
                        egui::RichText::new(pane.location())
                            .size(12.0)
                            .color(syntax.text_dim),
                    ));
                    let response = ui
                        .add_enabled(!pane.collapsed, button)
                        .on_disabled_hover_text("Expand this pane first.");
                    if response.hovered() {
                        if swap {
                            preview(ui, source.rect, None, syntax.link);
                        }
                        preview(ui, pane.rect, None, syntax.link);
                    }
                    if response.clicked() {
                        selected = Some(if swap {
                            PaneAction::SwapWith(pane.active)
                        } else {
                            PaneAction::MoveTo(pane.active)
                        });
                        ui.close();
                    }
                }
            });
        }
        let surface = source.path.surface;
        let blocker = self.equalize_blocker(surface);
        let response = ui.add_enabled(blocker.is_none(), egui::Button::new(EQUALIZE));
        if let Some(reason) = blocker {
            response.on_disabled_hover_text(reason);
        } else if response.clicked() {
            selected = Some(PaneAction::Equalize);
        } else if response.hovered() {
            self.preview_sizes(ui, surface, syntax.link);
        }
        if selected.is_some() {
            ui.close();
        }
        selected
    }
}

// Keep geometry and divider sizes in place while exchanging the contents.
// Both paths must still identify distinct, expanded panes.
fn swap_groups(dock: &mut DockState<Tab>, first: NodePath, second: NodePath) -> bool {
    let mut pair = dock
        .iter_leaves_mut()
        .filter(|(path, leaf)| !leaf.collapsed && (*path == first || *path == second));
    let (Some((_, a)), Some((_, b))) = (pair.next(), pair.next()) else {
        return false;
    };
    std::mem::swap(&mut a.tabs, &mut b.tabs);
    std::mem::swap(&mut a.active, &mut b.active);
    std::mem::swap(&mut a.scroll, &mut b.scroll);
    true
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
            PaneAction::SwapWith(target) => {
                if let Some(src) = self.dock_state.find_tab(&self.active_tab)
                    && let Ok(leaf) = self.dock_state.leaf(src.node_path())
                {
                    preview(ui, leaf.rect(), None, self.syntax.link);
                }
                (target, None)
            }
            PaneAction::Equalize => {
                if let Some(src) = self.dock_state.find_tab(&self.active_tab) {
                    Panes::capture(&self.dock_state).preview_sizes(
                        ui,
                        src.surface,
                        self.syntax.link,
                    );
                }
                return;
            }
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
        if panes.equalize_blocker(source.path.surface).is_none() {
            push(EQUALIZE.into(), PaneAction::Equalize);
        }
        for pane in panes
            .leaves
            .iter()
            .filter(|p| p.path != source.path && !p.collapsed)
        {
            let target = format!("{} ({})", pane.active, pane.location());
            push(
                format!("{MOVE} · {target}"),
                PaneAction::MoveTo(pane.active),
            );
            if !source.collapsed {
                push(
                    format!("{SWAP} · {target}"),
                    PaneAction::SwapWith(pane.active),
                );
            }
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
            PaneAction::Equalize => {
                let panes = Panes::capture(&self.dock_state);
                if panes.equalize_blocker(src.surface).is_some() {
                    return;
                }
                for (path, fraction) in panes.fractions {
                    if path.surface == src.surface
                        && let Ok(Node::Horizontal(split) | Node::Vertical(split)) =
                            self.dock_state.node_mut(path)
                    {
                        split.fraction = fraction;
                    }
                }
                ctx.request_repaint();
                return;
            }
            PaneAction::SwapWith(target) => {
                let Some(dst) = self.dock_state.find_tab(&target) else {
                    return;
                };
                if !swap_groups(&mut self.dock_state, src.node_path(), dst.node_path()) {
                    return;
                }
                // Follow the focused view, even when the menu came from a background tab.
                if let Some(path) = self.dock_state.find_tab(&self.active_tab)
                    && (path.node_path() == src.node_path() || path.node_path() == dst.node_path())
                {
                    self.dock_state
                        .set_focused_node_and_surface(path.node_path());
                    if !path.surface.is_main() {
                        self.workspace.switcher.raise = Some(self.active_tab);
                    }
                }
                ctx.request_repaint();
                return;
            }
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
