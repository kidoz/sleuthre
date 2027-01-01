//! Bookmarks and the session's navigation stack, with a local preview cursor.
use eframe::egui;
use re_core::project::Project;

use super::browser::{Browser, Location, LocationRows, destination, query_field};
use crate::app::{SleuthreApp, Tab};
use crate::layout::truncate_str;
use crate::theme::SyntaxColors;
use crate::views::preview::AddressIndex;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum List {
    #[default]
    Bookmarks,
    History,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Entry {
    address: u64,
    // Preserve the occurrence, even if the address appears several times.
    visit: Option<usize>,
}

impl Entry {
    fn location(self, project: &Project) -> Location<'_> {
        Location {
            address: self.address,
            text: project
                .bookmarks()
                .get(&self.address)
                .map(String::as_str)
                .unwrap_or_default(),
        }
    }
}

#[derive(Default)]
pub(crate) struct Locations {
    pub(crate) active: bool,
    list: List,
    opening: bool,
    resume: bool,
    query: String,
    rows: Vec<Entry>,
    selected: usize,
    generation: u64,
}

impl Locations {
    pub(crate) fn open(&mut self, list: List) {
        *self = Self {
            active: true,
            opening: true,
            list,
            ..Default::default()
        };
    }

    fn refresh(&mut self, project: &Project, index: &AddressIndex, cursor: u64, preserve: bool) {
        let previous = self.rows.get(self.selected).copied();
        let query = self.query.trim().to_lowercase();
        self.rows.clear();
        let mut add = |entry: Entry| {
            if entry.location(project).matches(project, index, &query) {
                self.rows.push(entry);
            }
        };
        match self.list {
            List::Bookmarks => {
                for &address in project.bookmarks().keys() {
                    add(Entry {
                        address,
                        visit: None,
                    });
                }
            }
            List::History => {
                for (i, &address) in project.nav_history().iter().enumerate().rev() {
                    add(Entry {
                        address,
                        visit: Some(i),
                    });
                }
            }
        }
        self.selected = if preserve {
            self.rows
                .iter()
                .position(|row| Some(*row) == previous)
                .unwrap_or_else(|| self.selected.min(self.rows.len().saturating_sub(1)))
        } else if query.is_empty() {
            self.rows
                .iter()
                .position(|row| match row.visit {
                    Some(i) => i + 1 == project.nav_position(),
                    None => row.address == cursor,
                })
                .unwrap_or(0)
        } else {
            0
        };
        self.generation = project.edit_generation();
    }

    fn controls(
        &mut self,
        ui: &mut egui::Ui,
        project: &Project,
        index: &AddressIndex,
        cursor: u64,
    ) -> bool {
        ui.horizontal(|ui| {
            ui.heading("Bookmarks and history");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").on_hover_text("Escape").clicked() {
                    ui.close();
                }
            });
        });
        let previous = self.list;
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.list, List::Bookmarks, "Bookmarks");
            ui.selectable_value(&mut self.list, List::History, "History");
        });
        let focus = self.opening || self.resume || previous != self.list;
        let changed = query_field(
            ui,
            &mut self.query,
            "Filter by address, name, section or note…",
            focus,
        );
        let reset = focus || changed || self.generation != project.edit_generation();
        if reset {
            self.refresh(
                project,
                index,
                cursor,
                !changed && !self.opening && previous == self.list,
            );
        }
        self.opening = false;
        self.resume = false;
        let total = match self.list {
            List::Bookmarks => project.bookmarks().len(),
            List::History => project.nav_history().len(),
        };
        let noun = if self.list == List::Bookmarks {
            "bookmark"
        } else {
            "visit"
        };
        let suffix = if total == 1 { "" } else { "s" };
        if self.query.trim().is_empty() {
            ui.weak(format!("{total} {noun}{suffix}"));
        } else {
            ui.weak(format!("{} of {total} {noun}{suffix}", self.rows.len()));
        }
        reset
    }

    fn rows(
        &mut self,
        ui: &mut egui::Ui,
        project: &Project,
        index: &AddressIndex,
        syntax: &SyntaxColors,
        reveal: bool,
    ) -> bool {
        if self.rows.is_empty() {
            ui.weak(if !self.query.trim().is_empty() {
                "No matches. Clear the filter to see all locations."
            } else if self.list == List::History {
                "Jump to an address to start a navigation history."
            } else {
                "Bookmark the current address to save it here."
            });
            return false;
        }
        LocationRows {
            project,
            index,
            syntax,
            query: &self.query,
        }
        .show(ui, self.rows.len(), &mut self.selected, reveal, |i| {
            let entry = self.rows[i];
            let prefix = entry.visit.map(|visit| {
                let position = visit + 1;
                let (status, color) = match position.cmp(&project.nav_position()) {
                    std::cmp::Ordering::Equal => ("Current".into(), syntax.label),
                    std::cmp::Ordering::Greater => (
                        format!("Forward {}", position - project.nav_position()),
                        syntax.text_dim,
                    ),
                    std::cmp::Ordering::Less => (
                        format!("Back {}", project.nav_position() - position),
                        syntax.text_dim,
                    ),
                };
                egui::RichText::new(format!("{status:<10}"))
                    .monospace()
                    .size(12.0)
                    .color(color)
            });
            (entry.location(project), prefix)
        })
    }
}

impl SleuthreApp {
    pub(super) fn show_locations(&mut self, ctx: &egui::Context) {
        if !self.locations.active {
            return;
        }
        let Some(project) = &self.project else {
            self.locations = Default::default();
            return;
        };
        let cursor = self.cursor();
        let current = self.selected_address();
        let state = &mut self.locations;
        let mut edit = None;
        let mut jump = None;
        let modal = egui::Modal::new(egui::Id::unique("locations")).show(ctx, |ui| {
            let browser = Browser::new(ui, state.opening || state.resume);
            let reset = state.controls(ui, project, &self.address_index, cursor);
            let previous = state.selected;
            browser.move_selection(&mut state.selected, state.rows.len());
            let mut accept = browser.enter;
            browser.panes(
                ui,
                state,
                |ui, state| {
                    accept |= state.rows(
                        ui,
                        project,
                        &self.address_index,
                        &self.syntax,
                        reset || previous != state.selected,
                    );
                    reset || previous != state.selected
                },
                |ui, state| {
                    ui.strong("Preview");
                    let Some(entry) = state.rows.get(state.selected) else {
                        ui.weak("Select a location to see its note and nearby code or data.");
                        return;
                    };
                    if let Some(note) = project.bookmarks().get(&entry.address) {
                        let note = if note.is_empty() {
                            "Bookmarked".into()
                        } else {
                            truncate_str(note, 256)
                        };
                        ui.add(
                            egui::Label::new(egui::RichText::new(note).color(self.syntax.label))
                                .wrap(),
                        );
                    }
                    self.address_index.show(
                        ui,
                        project,
                        self.disasm.as_ref(),
                        &self.syntax,
                        entry.address,
                    );
                },
            );
            let entry = state.rows.get(state.selected).copied();
            let target = entry.and_then(|e| destination(project, e.address).map(|tab| (e, tab)));
            ui.horizontal_wrapped(|ui| {
                let title = match target {
                    Some((_, Tab::HexView)) => "Open in Hex View",
                    Some(_) => "Open in Disassembly",
                    None => "Open",
                };
                if ui
                    .add_enabled(target.is_some(), egui::Button::new(title))
                    .clicked()
                    || accept
                {
                    jump = target;
                }
                if let Some(entry) = entry {
                    let saved = project.bookmarks().contains_key(&entry.address);
                    let label = if saved { "Edit note" } else { "Bookmark…" };
                    if ui
                        .add_enabled(saved || target.is_some(), egui::Button::new(label))
                        .clicked()
                    {
                        edit = Some(entry.address);
                    }
                }
                if let Some(addr) = current
                    && !project.bookmarks().contains_key(&addr)
                    && entry.is_none_or(|e| e.address != addr)
                    && ui
                        .button("Bookmark current")
                        .on_hover_text(format!("Bookmark {addr:08X}"))
                        .clicked()
                {
                    edit = Some(addr);
                }
                if ui.available_size_before_wrap().x > 278.0 {
                    ui.weak("↑ ↓  Preview    Enter  Open    Esc  Close");
                }
            });
        });
        if let Some(addr) = edit {
            state.resume = true;
            self.open_bookmark_at(addr);
        } else if let Some((entry, tab)) = jump {
            state.active = false;
            if let Some(visit) = entry.visit {
                if let Some(project) = &mut self.project
                    && let Some(address) = project.navigate_to_visit(visit)
                {
                    self.current_address = address;
                    self.reset_navigation_views();
                }
            } else {
                self.jump_to(entry.address);
            }
            self.focus_or_open_tab(tab);
        } else if modal.should_close() {
            state.active = false;
        }
    }
}
