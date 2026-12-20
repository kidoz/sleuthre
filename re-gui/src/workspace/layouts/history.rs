//! Session-only history for the current project and layout. Selection changes
//! update the next restore point without consuming an undo step.
use std::collections::VecDeque;

use super::{Arrangement, Pane, position_window};
use crate::app::{SleuthreApp, Tab};
use crate::layout::reopen::ClosedView;
use eframe::egui;
use egui_dock::{DockState, Surface};

const LIMIT: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LayoutStep {
    Undo,
    Redo,
}

impl LayoutStep {
    pub(crate) const ALL: [Self; 2] = [Self::Undo, Self::Redo];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Undo => "Undo Layout Change",
            Self::Redo => "Redo Layout Change",
        }
    }
}

struct Snapshot {
    layout: Arrangement,
    closed: Vec<ClosedView>,
    // The persistent format omits egui_dock's internal collapse counters.
    // Preserve the live tree only when those counters are needed.
    collapsed: Option<DockState<Tab>>,
}

struct Entry {
    snapshot: Snapshot,
    description: &'static str,
}

#[derive(Default)]
pub(super) struct History {
    current: Option<Snapshot>,
    undo: VecDeque<Entry>,
    redo: Vec<Entry>,
    screen: egui::Vec2,
}

impl Pane {
    fn same_groups(&self, other: &Self, sizes: bool) -> bool {
        match (self, other) {
            (Self::Tabs { tabs: a, .. }, Self::Tabs { tabs: b, .. }) => a == b,
            (
                Self::Split {
                    horizontal: a,
                    fraction: x,
                    children: first,
                },
                Self::Split {
                    horizontal: b,
                    fraction: y,
                    children: second,
                },
            ) => {
                a == b
                    && (!sizes || (x - y).abs() < 0.0001)
                    && first
                        .iter()
                        .zip(second.iter())
                        .all(|(a, b)| a.same_groups(b, sizes))
            }
            _ => false,
        }
    }
}

impl Arrangement {
    fn change(&self, next: &Self, sizes: bool) -> Option<&'static str> {
        if self.windows.len() != next.windows.len() {
            return Some("Floating windows");
        }
        let groups_match = |sizes| {
            self.main
                .iter()
                .chain(self.windows.iter().map(|w| &w.pane))
                .zip(next.main.iter().chain(next.windows.iter().map(|w| &w.pane)))
                .all(|(a, b)| a.same_groups(b, sizes))
        };
        if self.main.is_some() != next.main.is_some() || !groups_match(false) {
            return Some("Tabs and panes");
        }
        if self.pinned != next.pinned {
            return Some("Tab pins");
        }
        if self.inspector != next.inspector {
            return Some("Inspector");
        }
        if self.output != next.output {
            return Some("Output");
        }
        if sizes {
            if self.sizes != next.sizes || !groups_match(true) {
                return Some("Panel or pane size");
            }
            if self
                .windows
                .iter()
                .zip(&next.windows)
                .any(|(a, b)| a.bounds != b.bounds)
            {
                return Some("Floating window");
            }
        }
        None
    }
}

impl History {
    pub(super) fn observe(
        &mut self,
        layout: &Arrangement,
        dock: &DockState<Tab>,
        closed: &[ClosedView],
        ctx: &egui::Context,
    ) {
        let screen = ctx.content_rect().size();
        let same_screen = self.screen == screen;
        self.screen = screen;
        fn collapsed(dock: &DockState<Tab>) -> impl Iterator<Item = egui_dock::NodePath> + '_ {
            dock.iter_leaves()
                .filter(|(_, l)| l.collapsed)
                .map(|(p, _)| p)
        }
        let collapse_changed = self
            .current
            .as_ref()
            .is_some_and(|s| !s.collapsed.iter().flat_map(collapsed).eq(collapsed(dock)));
        if !collapse_changed && self.current.as_ref().is_some_and(|s| s.layout == *layout) {
            return;
        }
        if let Some(previous) = self.current.take() {
            let change = previous
                .layout
                .change(layout, same_screen)
                .or(collapse_changed.then_some("Collapsed pane"));
            if let Some(description) = change {
                if self.undo.len() == LIMIT {
                    self.undo.pop_front();
                }
                self.undo.push_back(Entry {
                    snapshot: previous,
                    description,
                });
                self.redo.clear();
            }
        }
        self.current = Some(Snapshot {
            layout: layout.clone(),
            closed: closed.to_vec(),
            collapsed: collapsed(dock).next().map(|_| dock.clone()),
        });
    }

    pub(super) fn description(&self, step: LayoutStep) -> Option<&'static str> {
        self.current.as_ref()?;
        match step {
            LayoutStep::Undo => self.undo.back(),
            LayoutStep::Redo => self.redo.last(),
        }
        .map(|entry| entry.description)
    }

    fn step(&mut self, step: LayoutStep) -> Option<Snapshot> {
        let description = self.description(step)?;
        // The next rendered frame establishes the baseline after the dock
        // clamps restored dividers and windows to the available space.
        let current = Entry {
            snapshot: self.current.take()?,
            description,
        };
        let entry = match step {
            LayoutStep::Undo => {
                self.redo.push(current);
                self.undo.pop_back()?
            }
            LayoutStep::Redo => {
                self.undo.push_back(current);
                self.redo.pop()?
            }
        };
        Some(entry.snapshot)
    }
}

impl SleuthreApp {
    pub(crate) fn layout_step_description(&self, step: LayoutStep) -> Option<&'static str> {
        if self.project.is_none()
            || self.any_modal_active()
            || self.workspace.focus_origin.is_some()
        {
            return None;
        }
        self.workspace.layouts.history.description(step)
    }

    pub(crate) fn step_layout(&mut self, ctx: &egui::Context, step: LayoutStep) {
        if self.layout_step_description(step).is_none() {
            return;
        }
        let Some(snapshot) = self.workspace.layouts.history.step(step) else {
            return;
        };
        let screen = ctx.content_rect();
        self.install_arrangement(&snapshot.layout, screen);
        if let Some(mut dock) = snapshot.collapsed {
            let mut windows = snapshot.layout.windows.iter();
            for surface in dock.iter_surfaces_mut() {
                if let Surface::Window(_, state) = surface
                    && let Some(window) = windows.next()
                {
                    position_window(state, window.bounds, screen);
                }
            }
            self.dock_state = dock;
        }
        self.workspace.closed_views = snapshot.closed;
        self.workspace.switcher.retain_open(&self.dock_state);
        ctx.request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_history_evicts_oldest_changes_and_bounds_redo() {
        let ctx = egui::Context::default();
        let mut history = History::default();
        let mut layout = Arrangement::preset("Default", true);
        let dock = DockState::new(vec![Tab::Disassembly]);
        history.observe(&layout, &dock, &[], &ctx);
        for i in 1..=LIMIT + 3 {
            layout.sizes[0] = 350.0 + i as f32;
            history.observe(&layout, &dock, &[], &ctx);
        }
        for i in (3..LIMIT + 3).rev() {
            let previous = history.step(LayoutStep::Undo).unwrap();
            assert_eq!(previous.layout.sizes[0], 350.0 + i as f32);
            history.observe(&previous.layout, &dock, &[], &ctx);
        }
        assert!(history.step(LayoutStep::Undo).is_none());
        for _ in 0..LIMIT {
            let next = history.step(LayoutStep::Redo).unwrap();
            history.observe(&next.layout, &dock, &[], &ctx);
        }
        assert!(history.step(LayoutStep::Redo).is_none());
        assert_eq!(history.current.unwrap().layout, layout);
    }
}
