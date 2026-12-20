//! Persist pane arrangements and rebuild egui_dock's internal
//! indices and rectangles after validating the workspace file.
mod history;
mod preview;
pub(crate) use history::LayoutStep;

use std::collections::{BTreeMap, HashSet};

use eframe::egui;
use egui_dock::{DockState, Node, NodeIndex, Split, Surface, TabIndex, Tree};
use serde::{Deserialize, Serialize};

use crate::app::{SleuthreApp, Tab};

pub(crate) const PRESETS: [&str; 4] = ["Analysis", "Debugging", "Data inspection", "Default"];
const DEFAULT: &str = PRESETS[3];
const MAX_CUSTOM: usize = 8;
const MAX_NAME: usize = 32;
// The dock's binary tree uses heap indices, so storage doubles with depth.
pub(crate) const MAX_DEPTH: usize = 10;

pub(crate) const SHORTCUTS: [egui::KeyboardShortcut; 3] = [
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::Num1),
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::Num2),
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::Num3),
];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
enum Pane {
    Tabs {
        tabs: Vec<Tab>,
        active: usize,
    },
    Split {
        horizontal: bool,
        fraction: f32,
        children: Box<[Pane; 2]>,
    },
}

impl Pane {
    fn tabs(tabs: Vec<Tab>) -> Self {
        Self::Tabs { tabs, active: 0 }
    }

    fn capture(tree: &Tree<Tab>, node: NodeIndex, depth: usize) -> Option<Self> {
        if depth > MAX_DEPTH || node.0 >= tree.len() {
            return None;
        }
        match &tree[node] {
            Node::Leaf(leaf) if !leaf.tabs.is_empty() => Some(Self::Tabs {
                tabs: leaf.tabs.clone(),
                active: leaf.active.0.min(leaf.tabs.len() - 1),
            }),
            Node::Horizontal(split) | Node::Vertical(split) => Some(Self::Split {
                horizontal: tree[node].is_horizontal(),
                fraction: split.fraction.clamp(0.01, 0.99),
                children: Box::new([
                    Self::capture(tree, node.left(), depth + 1)?,
                    Self::capture(tree, node.right(), depth + 1)?,
                ]),
            }),
            _ => None,
        }
    }

    fn valid(&self, seen: &mut HashSet<Tab>, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        match self {
            Self::Tabs { tabs, active } => {
                *active < tabs.len() && tabs.iter().all(|t| seen.insert(*t))
            }
            Self::Split {
                fraction, children, ..
            } => {
                (0.01..=0.99).contains(fraction)
                    && children.iter().all(|child| child.valid(seen, depth + 1))
            }
        }
    }

    fn placement(&self, tab: Tab) -> Option<ViewPlacement> {
        match self {
            Self::Tabs { tabs, .. } => tabs.contains(&tab).then(|| ViewPlacement {
                group: tabs.clone(),
                ..Default::default()
            }),
            Self::Split {
                horizontal,
                fraction,
                children,
            } => {
                for (i, child) in children.iter().enumerate() {
                    if let Some(mut place) = child.placement(tab) {
                        if matches!(child, Self::Tabs { .. })
                            && let Self::Tabs { tabs, .. } = &children[1 - i]
                        {
                            let side = match (*horizontal, i == 0) {
                                (true, true) => Split::Left,
                                (true, false) => Split::Right,
                                (false, true) => Split::Above,
                                (false, false) => Split::Below,
                            };
                            place.split = Some((tabs.clone(), side, *fraction));
                        }
                        return Some(place);
                    }
                }
                None
            }
        }
    }

    fn first(&self) -> Tab {
        match self {
            Self::Tabs { tabs, active } => tabs[*active],
            Self::Split { children, .. } => children[0].first(),
        }
    }

    fn install(&self, tree: &mut Tree<Tab>, node: NodeIndex) {
        match self {
            Self::Tabs { tabs, active } => {
                tree[node] = Node::leaf_with(tabs.clone());
                if let Node::Leaf(leaf) = &mut tree[node] {
                    leaf.active = TabIndex(*active);
                }
            }
            Self::Split {
                horizontal,
                fraction,
                children,
            } => {
                let split = if *horizontal {
                    Split::Right
                } else {
                    Split::Below
                };
                let [a, b] = tree.split(node, split, *fraction, Node::leaf(children[1].first()));
                children[0].install(tree, a);
                children[1].install(tree, b);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Window {
    pane: Pane,
    bounds: [f32; 4],
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Arrangement {
    main: Option<Pane>,
    windows: Vec<Window>,
    focused: Tab,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pinned: Vec<Tab>,
    inspector: bool,
    output: bool,
    sizes: [f32; 3],
}

impl Arrangement {
    fn for_screen(name: &str, screen: egui::Rect) -> Self {
        Self::preset(name, screen.width() >= 1110.0)
    }

    fn preset(name: &str, wide: bool) -> Self {
        use Tab::*;
        let split = |horizontal, fraction, first, second| Pane::Split {
            horizontal,
            fraction,
            children: Box::new([Pane::tabs(first), Pane::tabs(second)]),
        };
        let pane = match name {
            "Analysis" => split(wide, 0.5, vec![Disassembly, Graph], vec![Decompiler, Xrefs]),
            "Debugging" => split(false, 0.54, vec![Disassembly, HexView], vec![Debugger]),
            "Data inspection" => split(
                wide,
                0.48,
                vec![HexView, Strings],
                vec![DataInspector, Structures],
            ),
            _ => Pane::tabs(vec![Disassembly]),
        };
        Self {
            focused: pane.first(),
            pinned: Vec::new(),
            main: Some(pane),
            windows: Vec::new(),
            inspector: false,
            output: false,
            sizes: [350.0, 245.0, 150.0],
        }
    }

    fn valid(&self) -> bool {
        let mut seen = HashSet::new();
        self.sizes.iter().all(|n| (32.0..=16384.0).contains(n))
            && self
                .main
                .as_ref()
                .is_none_or(|pane| pane.valid(&mut seen, 0))
            && self.windows.iter().all(|window| {
                let [x, y, w, h] = window.bounds;
                x.is_finite()
                    && y.is_finite()
                    && (1.0..=16384.0).contains(&w)
                    && (1.0..=16384.0).contains(&h)
                    && window.pane.valid(&mut seen, 0)
            })
            && seen.contains(&self.focused)
            && self.pinned.iter().all(|tab| seen.remove(tab))
    }

    fn rebuild(&self, screen: egui::Rect) -> DockState<Tab> {
        let mut dock = new_dock(self.focused);
        if let Some(main) = &self.main {
            main.install(dock.main_surface_mut(), NodeIndex::root());
        } else {
            *dock.main_surface_mut() = Tree::default();
        }
        for window in &self.windows {
            let surface = dock.add_window(vec![window.pane.first()]);
            window.pane.install(&mut dock[surface], NodeIndex::root());
            if let Some(state) = dock.get_window_state_mut(surface) {
                position_window(state, window.bounds, screen);
            }
        }
        if let Some(path) = dock.find_tab(&self.focused) {
            dock.set_focused_node_and_surface(path.node_path());
            let _ = dock.set_active_tab(path);
        }
        dock
    }
}

pub(crate) fn new_dock(tab: Tab) -> DockState<Tab> {
    let mut dock = DockState::new(vec![tab]);
    let leaf = &mut dock.translations.leaf;
    leaf.close_button_disabled_tooltip =
        "This pane has pinned tabs. Right-click each pinned tab to unpin it.".into();
    leaf.close_all_button_disabled_tooltip =
        "This window has pinned tabs. Right-click each pinned tab to unpin it.".into();
    dock
}

fn window_rect([x, y, w, h]: [f32; 4], screen: egui::Rect) -> egui::Rect {
    let size = egui::vec2(w, h).min(screen.size());
    let pos = egui::pos2(x, y).max(screen.min).min(screen.max - size);
    egui::Rect::from_min_size(pos, size)
}

fn position_window(state: &mut egui_dock::WindowState, bounds: [f32; 4], screen: egui::Rect) {
    let rect = window_rect(bounds, screen);
    state.set_position(rect.min).set_size(rect.size());
}

#[derive(Clone, Default)]
pub(crate) struct ViewPlacement {
    group: Vec<Tab>,
    split: Option<(Vec<Tab>, Split, f32)>,
    window: Option<[f32; 4]>,
}

impl ViewPlacement {
    pub(crate) fn insert(self, tab: Tab, dock: &mut DockState<Tab>, screen: egui::Rect) {
        // Node indices change after splits and merges. Anchor to a surviving
        // neighbor instead, including when restoring a group one tab at a time.
        if let Some(index) = self.group.iter().position(|&t| t == tab) {
            let (left, right) = self.group.split_at(index);
            for &neighbor in right[1..].iter().chain(left.iter().rev()) {
                if let Some(path) = dock.find_tab(&neighbor)
                    && let Ok(leaf) = dock.leaf_mut(path.node_path())
                {
                    leaf.tabs
                        .insert(path.tab.0 + usize::from(left.contains(&neighbor)), tab);
                    return;
                }
            }
        }
        // Only recreate a removed split if the sibling pane is still intact.
        if let Some((siblings, side, fraction)) = self.split
            && let Some(path) = siblings.first().and_then(|t| dock.find_tab(t))
            && path.surface.is_main() == self.window.is_none()
            && path.node.level() <= MAX_DEPTH
            && dock
                .leaf(path.node_path())
                .is_ok_and(|leaf| leaf.tabs == siblings)
        {
            dock.split(path.node_path(), side, fraction, Node::leaf(tab));
        } else if let Some(bounds) = self.window {
            let surface = dock.add_window(vec![tab]);
            if let Some(state) = dock.get_window_state_mut(surface) {
                position_window(state, bounds, screen);
            }
        } else {
            dock.push_to_focused_leaf(tab);
        }
    }
}

pub(crate) enum Dialog {
    Save(String),
    Rename(String),
    Reset,
    Delete,
}

#[derive(Serialize)]
pub(crate) struct Layouts {
    pub active: String,
    saved: BTreeMap<String, Arrangement>,
    #[serde(skip)]
    pinned: Vec<Tab>,
    #[serde(skip)]
    pub dialog: Option<Dialog>,
    #[serde(skip)]
    pub sizes: [f32; 3],
    #[serde(skip)]
    pub revision: u64,
    #[serde(skip)]
    pub pending_restore: bool,
    #[serde(skip)]
    history: history::History,
}

impl Default for Layouts {
    fn default() -> Self {
        Self {
            active: DEFAULT.into(),
            saved: BTreeMap::new(),
            pinned: Vec::new(),
            dialog: None,
            sizes: [350.0, 245.0, 150.0],
            revision: 0,
            pending_restore: false,
            history: Default::default(),
        }
    }
}

impl Layouts {
    pub(crate) fn clear_history(&mut self) {
        self.history = Default::default();
    }

    pub fn load(value: &mut serde_json::Value) -> Self {
        let mut layouts = Self::default();
        if let Some(entries) = value
            .get_mut("saved")
            .and_then(serde_json::Value::as_object_mut)
        {
            for (name, data) in entries {
                if !PRESETS.contains(&name.as_str())
                    && (!layouts.can_add()
                        || layouts.name_error(name).is_some()
                        || name.trim() != name)
                {
                    continue;
                }
                if let Ok(layout) = serde_json::from_value::<Arrangement>(data.take())
                    && layout.valid()
                {
                    layouts.saved.insert(name.clone(), layout);
                }
            }
        }
        if let Some(name) = value["active"].as_str()
            && layouts.saved.contains_key(name)
        {
            layouts.active = name.to_owned();
            layouts.pending_restore = true;
        }
        layouts
    }

    pub(crate) fn is_pinned(&self, tab: Tab) -> bool {
        self.pinned.contains(&tab)
    }

    pub(crate) fn toggle_pin(&mut self, tab: Tab) {
        if let Some(index) = self.pinned.iter().position(|&t| t == tab) {
            self.pinned.remove(index);
        } else {
            self.pinned.push(tab);
        }
    }

    pub(crate) fn tab_title(&self, tab: Tab) -> String {
        if self.is_pinned(tab) {
            format!("📌 {tab}")
        } else {
            tab.to_string()
        }
    }

    fn can_add(&self) -> bool {
        self.saved
            .keys()
            .filter(|n| !PRESETS.contains(&n.as_str()))
            .count()
            < MAX_CUSTOM
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        PRESETS.into_iter().chain(
            self.saved
                .keys()
                .map(String::as_str)
                .filter(|n| !PRESETS.contains(n)),
        )
    }

    // During DockArea::show the live tree is borrowed by egui_dock. The
    // last tracked layout still has the tab's neighbors and window bounds.
    pub(crate) fn placement(&self, tab: Tab) -> Option<ViewPlacement> {
        let layout = self.saved.get(&self.active)?;
        if let Some(place) = layout.main.as_ref().and_then(|pane| pane.placement(tab)) {
            return Some(place);
        }
        layout.windows.iter().find_map(|window| {
            let mut place = window.pane.placement(tab)?;
            place.window = Some(window.bounds);
            Some(place)
        })
    }

    fn name_error(&self, name: &str) -> Option<&'static str> {
        if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control)
        {
            Some("Choose a name of 1–32 characters.")
        } else if self
            .names()
            .any(|n| n.to_lowercase() == name.to_lowercase())
        {
            Some("That layout name is already in use.")
        } else {
            None
        }
    }
}

impl SleuthreApp {
    fn capture_layout(&self, ctx: &egui::Context) -> Option<Arrangement> {
        self.capture_dock(ctx)
            .filter(|layout| layout.main.is_some() || !layout.windows.is_empty())
    }

    fn capture_dock(&self, ctx: &egui::Context) -> Option<Arrangement> {
        let tree = self.dock_state.main_surface();
        let main = if tree.is_empty() {
            None
        } else {
            Some(Pane::capture(tree, NodeIndex::root(), 0)?)
        };
        let mut windows = Vec::new();
        for surface in self.dock_state.iter_surfaces() {
            if let Surface::Window(tree, _) = surface {
                // egui_dock 0.23 leaves WindowState::rect empty. The rendered
                // root is the content area, while restoration uses the frame.
                let margin = egui::Frame::window(&ctx.global_style()).total_margin();
                let r = tree.root_node()?.rect()? + margin;
                if !r.is_positive() {
                    return None;
                }
                windows.push(Window {
                    pane: Pane::capture(tree, NodeIndex::root(), 0)?,
                    bounds: [r.left(), r.top(), r.width(), r.height()],
                });
            }
        }
        let focused = self
            .dock_state
            .find_tab(&self.active_tab)
            .filter(|p| {
                self.dock_state
                    .leaf(p.node_path())
                    .is_ok_and(|leaf| leaf.active == p.tab)
            })
            .map(|_| self.active_tab)
            .or_else(|| main.as_ref().map(Pane::first))
            .or_else(|| windows.first().map(|w| w.pane.first()))
            .unwrap_or(self.active_tab);
        Some(Arrangement {
            main,
            windows,
            focused,
            pinned: self.workspace.layouts.pinned.clone(),
            inspector: self.workspace.inspector,
            output: self.output_panel_visible,
            sizes: self.workspace.layouts.sizes,
        })
    }

    pub(crate) fn track_layout(&mut self, ctx: &egui::Context) {
        if self.project.is_none()
            || self.workspace.focus_origin.is_some()
            || self.workspace.layouts.pending_restore
            || ctx.input(|i| i.pointer.any_down())
        {
            return;
        }
        if let Some(layout) = self.capture_dock(ctx) {
            let layouts = &mut self.workspace.layouts;
            layouts
                .history
                .observe(&layout, &self.dock_state, &self.workspace.closed_views, ctx);
            // An empty dock can be undone, but is never a startup layout.
            if layout.main.is_none() && layout.windows.is_empty() {
                return;
            }
            if layouts.saved.get(&layouts.active) != Some(&layout) {
                layouts.saved.insert(layouts.active.clone(), layout);
                self.update_workspace_preferences(ctx, true);
            }
        }
    }

    fn apply_layout(&mut self, name: &str, screen: egui::Rect) {
        let layouts = &mut self.workspace.layouts;
        let layout = layouts
            .saved
            .entry(name.into())
            .or_insert_with(|| Arrangement::for_screen(name, screen))
            .clone();
        layouts.active = name.into();
        layouts.pending_restore = false;
        self.workspace.switcher = Default::default();
        self.workspace.closed_views.clear();
        self.install_arrangement(&layout, screen);
    }

    fn install_arrangement(&mut self, layout: &Arrangement, screen: egui::Rect) {
        let layouts = &mut self.workspace.layouts;
        self.dock_state = layout.rebuild(screen);
        self.active_tab = layout.focused;
        layouts.pinned.clone_from(&layout.pinned);
        self.workspace.inspector = layout.inspector;
        self.output_panel_visible = layout.output;
        layouts.sizes = layout.sizes;
        layouts.revision += 1;
        self.reveal_disassembly = true;
        self.revealed_graph = None;
        self.revealed_pseudocode = None;
    }

    pub(crate) fn restore_layout(&mut self, ctx: &egui::Context) {
        if self.project.is_some() && self.workspace.layouts.pending_restore {
            let name = self.workspace.layouts.active.clone();
            self.apply_layout(&name, ctx.content_rect());
        }
    }

    pub(crate) fn switch_layout(&mut self, name: &str, ctx: &egui::Context) {
        if self.project.is_none()
            || self.any_modal_active()
            || !self.workspace.layouts.names().any(|n| n == name)
        {
            return;
        }
        self.leave_focus();
        ctx.request_repaint();
        if self.workspace.layouts.active == name {
            return;
        }
        if let Some(current) = self.capture_layout(ctx) {
            let layouts = &mut self.workspace.layouts;
            layouts.saved.insert(layouts.active.clone(), current);
        }
        self.workspace.layouts.clear_history();
        self.apply_layout(name, ctx.content_rect());
        self.store_workspace();
    }
}

impl SleuthreApp {
    pub(crate) fn layout_menu(&mut self, ui: &mut egui::Ui) {
        let enabled = !self.any_modal_active();
        let layouts = &self.workspace.layouts;
        let active = layouts.active.clone();
        let custom = !PRESETS.contains(&active.as_str());
        let title = if ui.available_width() > 200.0 {
            format!("Layout  ·  {}  ▾", crate::layout::truncate_str(&active, 18))
        } else {
            "Layout".to_owned()
        };
        let mut step = None;
        let mut switch = None;
        let mut action = None;
        ui.separator();
        ui.add_enabled_ui(enabled, |ui| {
            ui.menu_button(egui::RichText::new(title).color(self.syntax.link), |ui| {
                ui.set_min_width(235.0);
                ui.set_max_width(320.0);
                for direction in LayoutStep::ALL {
                    let description = self.layout_step_description(direction);
                    let button = egui::Button::new(direction.label())
                        .shortcut_text(description.unwrap_or_default());
                    if ui
                        .add_enabled(description.is_some(), button)
                        .on_disabled_hover_text(match direction {
                            LayoutStep::Undo => "Change this layout to undo a step.",
                            LayoutStep::Redo => "Undo a layout change to redo it.",
                        })
                        .clicked()
                    {
                        step = Some(direction);
                        ui.close();
                    }
                }
                ui.separator();
                ui.weak("Workspace layouts");
                let mut preview = None;
                for (i, name) in layouts.names().enumerate() {
                    if i == PRESETS.len() {
                        ui.separator();
                        ui.weak("Saved layouts");
                    }
                    let mut button = egui::Button::selectable(active == name, name);
                    if let Some(shortcut) = SHORTCUTS.get(i) {
                        button = button.shortcut_text(ui.ctx().format_shortcut(shortcut));
                    }
                    let row = ui.add(button);
                    if row.clicked() {
                        switch = Some(name.to_string());
                        ui.close();
                    } else if row.hovered() || row.has_focus() {
                        preview = Some((name, row.rect));
                    }
                }
                ui.separator();
                if ui
                    .add_enabled(layouts.can_add(), egui::Button::new("Save layout as…"))
                    .on_disabled_hover_text("Delete a saved layout to make room for another.")
                    .clicked()
                {
                    action = Some(Dialog::Save(String::new()));
                }
                if custom {
                    if ui.button("Rename layout…").clicked() {
                        action = Some(Dialog::Rename(active.clone()));
                    }
                    if ui.button("Delete layout…").clicked() {
                        action = Some(Dialog::Delete);
                    }
                } else if ui.button("Reset layout…").clicked() {
                    action = Some(Dialog::Reset);
                }
                ui.separator();
                ui.weak("Each layout remembers its changes.");
                if action.is_some() {
                    ui.close();
                } else if let Some((name, row)) = preview {
                    self.layout_preview_beside_menu(ui, name, row);
                }
            });
        });
        if let Some(step) = step {
            self.step_layout(ui.ctx(), step);
        }
        if let Some(name) = switch {
            self.switch_layout(&name, ui.ctx());
        }
        if action.is_some() {
            self.workspace.layouts.dialog = action;
        }
    }

    pub(crate) fn show_layout_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut action) = self.workspace.layouts.dialog.take() else {
            return;
        };
        let layouts = &self.workspace.layouts;
        let active = layouts.active.clone();
        let modal = egui::Modal::new(egui::Id::unique("layout_dialog")).show(ctx, |ui| {
            ui.set_width(332.0);
            let (title, button) = match action {
                Dialog::Save(_) => ("Save layout as", "Save layout"),
                Dialog::Rename(_) => ("Rename layout", "Rename"),
                Dialog::Delete => ("Delete saved layout?", "Delete layout"),
                Dialog::Reset => ("Reset layout?", "Reset layout"),
            };
            ui.heading(title);
            ui.add_space(5.0);
            let mut accept = false;
            let mut valid = true;
            match &mut action {
                Dialog::Save(name) | Dialog::Rename(name) => {
                    let field = ui.add(
                        egui::TextEdit::singleline(name)
                            .hint_text("Layout name")
                            .char_limit(MAX_NAME)
                            .desired_width(f32::INFINITY),
                    );
                    if !field.lost_focus() && ui.memory(|m| m.focused().is_none()) {
                        field.request_focus();
                    }
                    accept = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if let Some(error) = layouts.name_error(name.trim()) {
                        valid = false;
                        if name.is_empty() || name == &active {
                            ui.weak("Choose a unique name for this arrangement.");
                        } else {
                            ui.colored_label(ui.visuals().error_fg_color, error);
                        }
                    } else {
                        ui.weak("Available across projects on this computer.");
                    }
                }
                Dialog::Delete => {
                    ui.label(format!("Remove “{active}” and switch to Default?"));
                    ui.weak("Project edits will be kept.");
                }
                Dialog::Reset => {
                    ui.label(format!(
                        "Restore the original pane arrangement for “{active}”?"
                    ));
                    ui.weak("Project edits will be kept.");
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                accept |= ui.add_enabled(valid, egui::Button::new(button)).clicked();
            });
            accept && valid
        });
        if modal.should_close() {
            return;
        }
        if !modal.inner {
            self.workspace.layouts.dialog = Some(action);
            return;
        }
        let rename = matches!(action, Dialog::Rename(_));
        match action {
            Dialog::Save(name) | Dialog::Rename(name) => {
                let Some(current) = self.capture_layout(ctx) else {
                    self.add_toast(
                        crate::app::ToastKind::Warning,
                        "Open a docked view before saving a layout.".into(),
                    );
                    return;
                };
                let layouts = &mut self.workspace.layouts;
                if rename {
                    layouts.saved.remove(&active);
                } else {
                    layouts.clear_history();
                }
                layouts.active = name.trim().into();
                layouts.saved.insert(layouts.active.clone(), current);
            }
            Dialog::Reset | Dialog::Delete => {
                if matches!(action, Dialog::Delete) {
                    self.workspace.layouts.clear_history();
                }
                self.workspace.layouts.saved.remove(&active);
                self.apply_layout(
                    if matches!(action, Dialog::Reset) {
                        &active
                    } else {
                        DEFAULT
                    },
                    ctx.content_rect(),
                );
            }
        }
        self.store_workspace();
        ctx.request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_tabs_require_unique_open_views_and_support_older_layouts() {
        let layout = Arrangement::preset("Analysis", true);
        let old = serde_json::to_value(&layout).unwrap();
        assert!(old.get("pinned").is_none());
        let mut loaded: Arrangement = serde_json::from_value(old).unwrap();
        assert_eq!(loaded, layout);
        loaded.pinned.push(Tab::Graph);
        assert!(loaded.valid());
        loaded.pinned.push(Tab::Graph);
        assert!(!loaded.valid());
        loaded.pinned = vec![Tab::HexView];
        assert!(!loaded.valid());
    }

    #[test]
    fn workspace_layout_rejects_bad_entries_independently() {
        let valid = Arrangement::preset("Analysis", true);
        let mut bad = valid.clone();
        bad.main = Some(Pane::tabs(vec![Tab::Disassembly, Tab::Disassembly]));
        let mut data = serde_json::json!({
            "active":"Repeated", "saved": {
                "Working": valid, "Repeated":bad,
                "Empty": {"main":null}, "default": valid, "  ":valid,
            }
        });
        let layouts = Layouts::load(&mut data);
        assert_eq!(layouts.active, DEFAULT);
        assert_eq!(layouts.saved.len(), 1);
        assert_eq!(layouts.saved["Working"], valid);
        assert!(!layouts.pending_restore);
        assert!(Layouts::load(&mut serde_json::json!(42)).saved.is_empty());
        bad.main = Some(Pane::Tabs {
            tabs: vec![Tab::Disassembly],
            active: 1,
        });
        assert!(!bad.valid());
        let mut bad = valid;
        if let Some(Pane::Split { fraction, .. }) = &mut bad.main {
            *fraction = f32::NAN;
        }
        assert!(!bad.valid());
    }
}
