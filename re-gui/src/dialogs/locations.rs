//! Bookmarks and the session's navigation stack, with a local preview cursor.
use eframe::egui;
use re_core::project::Project;

use super::browser::{Browser, query_field};
use crate::app::{SleuthreApp, Tab};
use crate::layout::truncate_str;
use crate::theme::SyntaxColors;
use crate::views::preview::AddressIndex;
use crate::views::strings::{excerpt, find_text, highlighted_text};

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
    fn destination(self, project: &Project) -> Option<Tab> {
        let segment = project.memory_map.segment_at(self.address)?;
        if self.address - segment.start >= segment.data.len() as u64 {
            return None;
        }
        Some(if project.memory_map.is_executable(self.address) {
            Tab::Disassembly
        } else {
            Tab::HexView
        })
    }

    fn matches(self, project: &Project, index: &AddressIndex, query: &str) -> bool {
        let address = self.address;
        let hex = query.strip_prefix("0x").unwrap_or(query);
        query.is_empty()
            || (!hex.is_empty()
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && (format!("{address:08x}").contains(hex)
                    || u64::from_str_radix(hex, 16) == Ok(address)))
            || project
                .bookmarks
                .get(&address)
                .is_some_and(|s| s.to_lowercase().contains(query))
            || index
                .location(project, address)
                .is_some_and(|s| s.to_lowercase().contains(query))
            || project
                .memory_map
                .segment_at(address)
                .is_some_and(|s| s.name.to_lowercase().contains(query))
    }

    fn label(
        self,
        ui: &egui::Ui,
        project: &Project,
        index: &AddressIndex,
        syntax: &SyntaxColors,
        query: &str,
    ) -> egui::text::LayoutJob {
        let address = self.address;
        let note = project
            .bookmarks
            .get(&address)
            .map(String::as_str)
            .unwrap_or_default();
        let name = index.location(project, address).unwrap_or_default();
        let section = project
            .memory_map
            .segment_at(address)
            .map_or("Unmapped", |s| s.name.as_str());
        let fields = [note, &name, section];
        let primary = fields
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("Unnamed");
        let (text, matched) = fields
            .into_iter()
            .find_map(|value| {
                if query.is_empty() || value.is_empty() {
                    return None;
                }
                let range = find_text(value, query)?;
                let (mut text, matched) = excerpt(value, range, 22, 120);
                if value != primary {
                    text.push_str("  ·  ");
                    text.push_str(&truncate_str(primary, 80).replace(['\n', '\r'], " "));
                }
                Some((text, matched))
            })
            .unwrap_or_else(|| (truncate_str(primary, 120).replace(['\n', '\r'], " "), 0..0));
        highlighted_text(
            text,
            matched,
            egui::TextStyle::Body.resolve(ui.style()),
            syntax.text,
            syntax,
        )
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
            if entry.matches(project, index, &query) {
                self.rows.push(entry);
            }
        };
        match self.list {
            List::Bookmarks => {
                for &address in project.bookmarks.keys() {
                    add(Entry {
                        address,
                        visit: None,
                    });
                }
            }
            List::History => {
                for (i, &address) in project.nav_history.iter().enumerate().rev() {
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
                    Some(i) => i + 1 == project.nav_position,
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
            List::Bookmarks => project.bookmarks.len(),
            List::History => project.nav_history.len(),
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
        let query = self.query.trim().to_lowercase();
        let height = ui.spacing().interact_size.y.max(24.0);
        let step = height + ui.spacing().item_spacing.y;
        let mut open = false;
        egui::ScrollArea::vertical()
            .id_salt(self.list == List::History)
            .auto_shrink([false, false])
            .show_rows(ui, height, self.rows.len(), |ui, range| {
                if reveal {
                    let top =
                        ui.max_rect().top() + (self.selected as f32 - range.start as f32) * step;
                    ui.scroll_to_rect(
                        egui::Rect::from_min_size(
                            egui::pos2(ui.max_rect().left(), top),
                            egui::vec2(1.0, height),
                        ),
                        None,
                    );
                }
                for i in range {
                    let entry = self.rows[i];
                    let text = entry.label(ui, project, index, syntax, &query);
                    let color = if entry.destination(project).is_some() {
                        syntax.link
                    } else {
                        syntax.text_dim
                    };
                    let address = format!("{:08X}", entry.address);
                    let hex = query.strip_prefix("0x").unwrap_or(&query);
                    let matched = if hex.is_empty() {
                        0..0
                    } else {
                        find_text(&address, hex).unwrap_or_default()
                    };
                    let address = highlighted_text(
                        address,
                        matched,
                        egui::TextStyle::Monospace.resolve(ui.style()),
                        color,
                        syntax,
                    );
                    let selected = i == self.selected;
                    let row = if let Some(visit) = entry.visit {
                        let position = visit + 1;
                        let (status, color) = match position.cmp(&project.nav_position) {
                            std::cmp::Ordering::Equal => ("Current".into(), syntax.label),
                            std::cmp::Ordering::Greater => (
                                format!("Forward {}", position - project.nav_position),
                                syntax.text_dim,
                            ),
                            std::cmp::Ordering::Less => (
                                format!("Back {}", project.nav_position - position),
                                syntax.text_dim,
                            ),
                        };
                        let status = egui::RichText::new(format!("{status:<10}"))
                            .monospace()
                            .size(12.0)
                            .color(color);
                        egui::Button::selectable(
                            selected,
                            (status, address, text, egui::Atom::grow()),
                        )
                    } else {
                        egui::Button::selectable(selected, (address, text, egui::Atom::grow()))
                    };
                    let response = ui
                        .add_sized([ui.available_width() - 8.0, height], row.truncate())
                        .on_hover_text("Click to preview, double-click to open");
                    if response.clicked() {
                        self.selected = i;
                        open = response.double_clicked();
                    }
                }
            });
        open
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
                    if let Some(note) = project.bookmarks.get(&entry.address) {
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
            let target = entry.and_then(|e| e.destination(project).map(|tab| (e, tab)));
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
                    let saved = project.bookmarks.contains_key(&entry.address);
                    let label = if saved { "Edit note" } else { "Bookmark…" };
                    if ui
                        .add_enabled(saved || target.is_some(), egui::Button::new(label))
                        .clicked()
                    {
                        edit = Some(entry.address);
                    }
                }
                if let Some(addr) = current
                    && !project.bookmarks.contains_key(&addr)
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
