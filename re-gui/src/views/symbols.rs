//! Shared browser for loader-provided imports and exports.
use std::collections::HashSet;

use eframe::egui;
use re_core::{disasm::Disassembler, project::Project};

use super::preview::AddressIndex;
use crate::app::{SleuthreApp, Tab};
use crate::layout::truncate_str;
use crate::theme::SyntaxColors;

pub(super) trait Symbol {
    const CATEGORY: &'static str;
    const IMPORT: bool;
    fn name(&self) -> &str;
    fn address(&self) -> Option<u64>;
    fn category<'a>(&'a self, project: &'a Project) -> &'a str;

    fn references(&self, project: &Project) -> usize {
        self.address()
            .and_then(|addr| project.xrefs.to_address_xrefs.get(&addr))
            .map_or(0, Vec::len)
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Column {
    #[default]
    Address,
    Name,
    Category,
    Xrefs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    Group { first: usize, count: usize },
    Symbol(usize),
}

#[derive(Default)]
pub(crate) struct Browser {
    query: String,
    referenced: bool,
    flat: bool,
    can_group: bool,
    collapsed: HashSet<String>,
    sort: Column,
    descending: bool,
    // Loader symbols and references are immutable until the next analysis.
    order: Vec<usize>,
    rows: Vec<Row>,
    matches: usize,
    selected: Option<usize>,
}

impl Browser {
    fn grouped(&self) -> bool {
        self.can_group && !self.flat
    }

    fn sort_by(&mut self, column: Column) {
        self.descending = if self.sort == column {
            !self.descending
        } else {
            column == Column::Xrefs
        };
        self.sort = column;
    }

    fn reorder(&mut self, project: &Project, symbols: &[impl Symbol]) {
        let grouped = self.grouped();
        self.order = (0..symbols.len()).collect();
        self.order.sort_by(|&a, &b| {
            let (a, b) = (&symbols[a], &symbols[b]);
            if grouped {
                let library = a.category(project).cmp(b.category(project));
                if !library.is_eq() {
                    return library;
                }
            }
            let order = match self.sort {
                Column::Address => a.address().cmp(&b.address()),
                Column::Name => a.name().cmp(b.name()),
                Column::Category => a.category(project).cmp(b.category(project)),
                Column::Xrefs => a.references(project).cmp(&b.references(project)),
            };
            if self.descending {
                order.reverse()
            } else {
                order
            }
        });
    }

    fn selected_symbol(&self) -> Option<usize> {
        match self.rows.get(self.selected?)? {
            Row::Symbol(i) => Some(*i),
            Row::Group { .. } => None,
        }
    }

    fn refresh(&mut self, project: &Project, symbols: &[impl Symbol], keep_selection: bool) {
        let previous = keep_selection.then(|| self.selected_symbol()).flatten();
        self.rows.clear();
        self.matches = 0;
        let query = self.query.trim().to_lowercase();
        let grouped = self.grouped();
        let hex = query.strip_prefix("0x").unwrap_or(&query);
        let exact = u64::from_str_radix(hex, 16).ok();
        let mut group = None;
        for &i in &self.order {
            let symbol = &symbols[i];
            if self.referenced && symbol.references(project) == 0 {
                continue;
            }
            let category = symbol.category(project);
            if !query.is_empty()
                && !symbol.name().to_lowercase().contains(&query)
                && !category.to_lowercase().contains(&query)
                && !symbol.address().is_some_and(|a| {
                    exact.is_some() && (exact == Some(a) || format!("{a:08x}").contains(hex))
                })
            {
                continue;
            }
            self.matches += 1;
            if grouped {
                let (header, collapsed) = match group {
                    Some((name, header, collapsed)) if name == category => (header, collapsed),
                    _ => {
                        let header = self.rows.len();
                        let collapsed = self.collapsed.contains(category);
                        group = Some((category, header, collapsed));
                        self.rows.push(Row::Group { first: i, count: 0 });
                        (header, collapsed)
                    }
                };
                if let Row::Group { count, .. } = &mut self.rows[header] {
                    *count += 1;
                }
                if collapsed {
                    continue;
                }
            }
            self.rows.push(Row::Symbol(i));
        }
        self.selected = previous
            .and_then(|i| self.rows.iter().position(|row| *row == Row::Symbol(i)))
            .or_else(|| {
                self.rows
                    .iter()
                    .position(|row| matches!(row, Row::Symbol(_)))
            });
    }

    fn move_selection(&mut self, down: bool) {
        if let Some(pos) = self.selected {
            let item = |row: &Row| matches!(row, Row::Symbol(_));
            let next = if down {
                self.rows[pos + 1..]
                    .iter()
                    .position(item)
                    .map(|i| pos + 1 + i)
            } else {
                self.rows[..pos].iter().rposition(item)
            };
            self.selected = next.or(Some(pos));
        }
    }
}

fn display(value: &str) -> String {
    truncate_str(value, 256).replace(['\n', '\r'], " ")
}

#[derive(Clone, Copy)]
enum Action {
    Open(u64),
    References(u64),
    Source(u64, u64),
}

struct Panel<'a> {
    project: &'a Project,
    syntax: &'a SyntaxColors,
    index: &'a AddressIndex,
    disasm: Option<&'a Disassembler>,
}

const GUTTER: f32 = 24.0;

impl Panel<'_> {
    fn mapped(&self, symbol: &impl Symbol) -> Option<u64> {
        symbol
            .address()
            .filter(|&a| self.project.memory_map.contains_address(a))
    }

    fn row(
        &self,
        ui: &mut egui::Ui,
        symbol: &impl Symbol,
        columns: &[(Column, &str, f32)],
        selected: &mut bool,
    ) -> Option<Action> {
        let address = self.mapped(symbol);
        let count = symbol.references(self.project);
        let mut action = None;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            if *selected {
                let size = egui::vec2(ui.available_width(), super::code_row_height(ui));
                ui.painter().rect_filled(
                    egui::Rect::from_min_size(ui.cursor().min, size),
                    3.0,
                    self.syntax.selection_bg,
                );
            }
            if ui
                .add_sized(
                    [GUTTER, super::code_row_height(ui)],
                    egui::RadioButton::new(*selected, ""),
                )
                .on_hover_text("Preview this symbol")
                .clicked()
            {
                *selected = true;
            }
            for &(col, _, width) in columns {
                let (value, color) = match col {
                    Column::Address => (
                        symbol
                            .address()
                            .map_or_else(|| "—".into(), |a| format!("{a:08X}")),
                        self.syntax.link,
                    ),
                    Column::Name => (display(symbol.name()), self.syntax.text),
                    Column::Category => {
                        (display(symbol.category(self.project)), self.syntax.text_dim)
                    }
                    Column::Xrefs => (
                        count.to_string(),
                        if count > 0 {
                            self.syntax.link
                        } else {
                            self.syntax.text_dim
                        },
                    ),
                };
                let color = if address.is_some() {
                    color
                } else {
                    self.syntax.text_dim
                };
                let label = egui::RichText::new(value).monospace().color(color);
                let response = ui
                    .add_sized(
                        [width, super::code_row_height(ui)],
                        egui::Button::new((label, egui::Atom::grow()))
                            .frame(false)
                            .truncate(),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if response.clicked() {
                    *selected = true;
                    if let Some(addr) = address {
                        action = match col {
                            Column::Name | Column::Address => Some(Action::Open(addr)),
                            Column::Xrefs => Some(Action::References(addr)),
                            Column::Category => None,
                        };
                    }
                }
                if let Some(addr) = address {
                    match col {
                        Column::Address | Column::Name => {
                            response.on_hover_ui(|ui| {
                                self.index
                                    .show(ui, self.project, self.disasm, self.syntax, addr)
                            });
                        }
                        Column::Xrefs => {
                            response.on_hover_text("Show incoming references");
                        }
                        Column::Category => {
                            response.on_hover_text("Preview this symbol");
                        }
                    }
                } else {
                    response.on_hover_text("No mapped address available");
                }
            }
        });
        action
    }

    fn preview(&self, ui: &mut egui::Ui, symbol: &impl Symbol) -> Option<Action> {
        ui.separator();
        let mut action = None;
        let address = self.mapped(symbol);
        let count = symbol.references(self.project);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(address.is_some(), egui::Button::new("Open"))
                .clicked()
            {
                action = address.map(Action::Open);
            }
            if ui
                .add_enabled(
                    address.is_some(),
                    egui::Button::new(format!("Xrefs ({count})")),
                )
                .clicked()
            {
                action = address.map(Action::References);
            }
            ui.add(
                egui::Label::new(
                    egui::RichText::new(display(symbol.name()))
                        .monospace()
                        .strong(),
                )
                .truncate(),
            );
        });
        let addr = symbol
            .address()
            .map_or_else(|| "Unresolved".into(), |a| format!("{a:08X}"));
        ui.add(
            egui::Label::new(format!(
                "{addr}   ·   {}",
                display(symbol.category(self.project))
            ))
            .truncate(),
        );
        let Some(addr) = address else {
            ui.weak("No mapped address available.");
            return None;
        };
        if let Some(site) =
            super::preview::first_reference(ui, self.project, self.disasm, self.syntax, addr)
        {
            action = Some(Action::Source(addr, site));
        }
        action
    }
}

impl Browser {
    fn controls<S: Symbol>(
        &mut self,
        ui: &mut egui::Ui,
        project: &Project,
        symbols: &[S],
        search: egui::Id,
        escape: bool,
        noun: &str,
    ) -> bool {
        let mut reorder = self.order.len() != symbols.len();
        if reorder {
            self.can_group = S::IMPORT && project.imports.iter().any(|i| !i.library.is_empty());
        }
        let mut filter = false;
        ui.horizontal_wrapped(|ui| {
            let hint = if S::IMPORT {
                "Name, library or address"
            } else {
                "Name, section or address"
            };
            filter |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.query)
                        .id(search)
                        .char_limit(256)
                        .hint_text(hint)
                        .desired_width(
                            (ui.available_width() - if self.can_group { 254.0 } else { 124.0 })
                                .clamp(170.0, 390.0),
                        ),
                )
                .changed();
            filter |= ui
                .checkbox(&mut self.referenced, "Referenced")
                .on_hover_text("Only symbols with incoming references")
                .changed();
            if self.can_group {
                let mut grouped = self.grouped();
                if ui.checkbox(&mut grouped, "Group by library").changed() {
                    self.flat = !grouped;
                    if grouped && self.sort == Column::Category {
                        self.sort_by(Column::Address);
                    }
                    reorder = true;
                }
            }
        });
        if filter || reorder {
            self.collapsed.clear();
        }
        if reorder {
            self.reorder(project, symbols);
        }
        let mut reset = filter || reorder;
        if reset {
            self.refresh(project, symbols, false);
        }
        ui.horizontal_wrapped(|ui| {
            let label = if symbols.len() == 1 {
                noun.trim_end_matches('s')
            } else {
                noun
            };
            ui.weak(format!("{} of {} {label}", self.matches, symbols.len()));
            if S::IMPORT && !project.libraries.is_empty() {
                let count = project.libraries.len();
                let label = if count == 1 {
                    "dependency"
                } else {
                    "dependencies"
                };
                ui.weak(format!("·  {count} {label}"));
            }
            if self.referenced || !self.query.is_empty() {
                if ui.button("Clear filters").clicked() || escape {
                    if escape && !self.query.is_empty() {
                        ui.memory_mut(|m| m.request_focus(search));
                    }
                    self.query.clear();
                    self.referenced = false;
                    self.collapsed.clear();
                    self.refresh(project, symbols, false);
                    reset = true;
                }
            } else if escape {
                ui.memory_mut(|m| m.surrender_focus(search));
            }
            if !self.collapsed.is_empty() && ui.button("Expand all").clicked() {
                self.collapsed.clear();
                self.refresh(project, symbols, true);
            }
            super::browser_hint(ui, "Open");
        });
        reset
    }

    fn columns(&self, available: f32, title: &'static str) -> Vec<(Column, &'static str, f32)> {
        let width = available - GUTTER - 10.0;
        let address = if width >= 600.0 { 144.0 } else { 96.0 };
        let category = if !self.grouped() && width >= 415.0 {
            width * 0.30
        } else {
            0.0
        };
        let mut columns = vec![
            (Column::Address, "Address", address),
            (
                Column::Name,
                "Name",
                (width - address - category - 66.0).max(38.0),
            ),
        ];
        if category > 0.0 {
            columns.push((Column::Category, title, category));
        }
        columns.push((Column::Xrefs, "Xrefs", 66.0));
        columns
    }

    fn header(&mut self, ui: &mut egui::Ui, columns: &[(Column, &str, f32)]) -> bool {
        ui.separator();
        let mut changed = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.add_space(GUTTER);
            for &(col, title, size) in columns {
                let arrow = if self.sort != col {
                    ""
                } else if self.descending {
                    " ↓"
                } else {
                    " ↑"
                };
                let label = egui::RichText::new(format!("{title}{arrow}"))
                    .strong()
                    .size(12.0);
                if ui
                    .add_sized(
                        [size, 22.0],
                        egui::Button::new((label, egui::Atom::grow()))
                            .frame(false)
                            .truncate(),
                    )
                    .clicked()
                {
                    self.sort_by(col);
                    changed = true;
                }
            }
        });
        ui.separator();
        changed
    }

    fn show<S: Symbol>(
        &mut self,
        ui: &mut egui::Ui,
        panel: &Panel<'_>,
        symbols: &[S],
        active: bool,
    ) -> Option<Action> {
        let project = panel.project;
        let noun = if S::IMPORT { "imports" } else { "exports" };
        if symbols.is_empty() {
            ui.weak(format!("No {noun} found."));
            return None;
        }
        let search = ui.scope_id().with(("search", noun));
        let focused = ui.memory(|m| m.has_focus(search));
        let active = active
            && !egui::Popup::is_any_open(ui.ctx())
            && (focused || ui.memory(|m| m.focused().is_none()));
        let key = |k| {
            active
                && ui
                    .input_mut(|i| i.modifiers.is_none() && i.consume_key(egui::Modifiers::NONE, k))
        };
        let up = key(egui::Key::ArrowUp);
        let down = key(egui::Key::ArrowDown);
        let open = key(egui::Key::Enter);
        let xrefs = !focused && key(egui::Key::X);
        let escape = key(egui::Key::Escape);
        let mut reset = self.controls(ui, project, symbols, search, escape, noun);
        let columns = self.columns(ui.available_width(), S::CATEGORY);
        if self.header(ui, &columns) {
            self.reorder(project, symbols);
            self.refresh(project, symbols, false);
            reset = true;
        }
        if self.rows.is_empty() {
            ui.weak(format!("No matching {noun}. Clear the filters to see all."));
            return None;
        }
        if up || down {
            self.move_selection(down);
        }
        let height = super::code_row_height(ui);
        let available = ui.available_height();
        let preview = available > 170.0;
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt(noun)
            .auto_shrink([false, false])
            .max_height(if preview { available - 95.0 } else { available });
        if reset {
            scroll = scroll.vertical_scroll_offset(0.0);
        }
        let mut action = None;
        let mut toggle = None;
        scroll.show_rows(ui, height, self.rows.len(), |ui, range| {
            if (up || down)
                && let Some(selected) = self.selected
            {
                let top = ui.max_rect().top()
                    + (selected as f32 - range.start as f32)
                        * (height + ui.spacing().item_spacing.y);
                ui.scroll_to_rect(
                    egui::Rect::from_min_size(
                        egui::pos2(ui.max_rect().left(), top),
                        egui::vec2(1.0, height),
                    ),
                    None,
                );
            }
            for pos in range {
                match self.rows[pos] {
                    Row::Group { first, count } => {
                        let library = symbols[first].category(project);
                        let arrow = if self.collapsed.contains(library) {
                            "▶"
                        } else {
                            "▼"
                        };
                        let name =
                            egui::RichText::new(format!("{arrow}   {}", display(library))).strong();
                        if ui
                            .add_sized(
                                [ui.available_width() - 10.0, height],
                                egui::Button::new((name, egui::Atom::grow(), count.to_string()))
                                    .truncate(),
                            )
                            .clicked()
                        {
                            toggle = Some(library);
                        }
                    }
                    Row::Symbol(i) => {
                        let mut selected = self.selected == Some(pos);
                        action = panel
                            .row(ui, &symbols[i], &columns, &mut selected)
                            .or(action);
                        if selected {
                            self.selected = Some(pos);
                        }
                    }
                }
            }
        });
        if let Some(library) = toggle {
            if !self.collapsed.remove(library) {
                self.collapsed.insert(library.to_owned());
            }
            self.refresh(project, symbols, true);
        }
        let symbol = &symbols[self.selected_symbol()?];
        if preview {
            action = panel.preview(ui, symbol).or(action);
        }
        if let Some(addr) = panel.mapped(symbol) {
            if open {
                action = Some(Action::Open(addr));
            } else if xrefs {
                action = Some(Action::References(addr));
            }
        }
        if action.is_some() {
            ui.memory_mut(|m| m.surrender_focus(search));
        }
        action
    }
}

impl SleuthreApp {
    pub(crate) fn show_symbols(&mut self, ui: &mut egui::Ui, tab: Tab) {
        let Some(project) = &self.project else {
            ui.weak("Open a binary to browse symbols.");
            return;
        };
        let panel = Panel {
            project,
            syntax: &self.syntax,
            index: &self.address_index,
            disasm: self.disasm.as_ref(),
        };
        let active = self.active_tab == tab && !self.any_modal_active();
        let action = if tab == Tab::Imports {
            self.import_browser
                .show(ui, &panel, &project.imports, active)
        } else {
            self.export_browser
                .show(ui, &panel, &project.exports, active)
        };
        match action {
            Some(Action::Open(addr)) => {
                self.jump_to(addr);
                self.deferred_tab = Some(Tab::Disassembly);
            }
            Some(Action::References(addr)) => self.xref_address = Some(addr),
            Some(Action::Source(addr, site)) => {
                self.deferred_tab = Some(
                    if self.disasm.is_some() && project.memory_map.is_executable(site) {
                        Tab::Disassembly
                    } else {
                        Tab::HexView
                    },
                );
                self.follow_reference(addr, site);
            }
            None => {}
        }
    }
}
