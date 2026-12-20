//! Virtualized string results and a preview independent of the code cursor.
use std::ops::Range;

use eframe::egui;
use re_core::analysis::strings::{DiscoveredString, StringEncoding};
use re_core::project::Project;

use crate::app::{SleuthreApp, Tab};
use crate::layout::truncate_str;
use crate::theme::SyntaxColors;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Column {
    #[default]
    Address,
    Length,
    Encoding,
    Section,
    Xrefs,
    Value,
}

struct Hit {
    index: usize,
    matched: Range<usize>,
}

#[derive(Default)]
pub(crate) struct Browser {
    query: String,
    encoding: Option<StringEncoding>,
    referenced: bool,
    sort: Column,
    descending: bool,
    rows: Vec<Hit>,
    selected: usize,
    // Reuse the order across keystrokes, including expensive reference counts.
    order: Vec<usize>,
}

fn encoding_name(encoding: StringEncoding) -> &'static str {
    match encoding {
        StringEncoding::Ascii => "ASCII",
        StringEncoding::Utf16Le => "UTF-16 LE",
        StringEncoding::Utf16Be => "UTF-16 BE",
    }
}

fn references(project: &Project, address: u64) -> usize {
    project
        .xrefs
        .to_address_xrefs
        .get(&address)
        .map_or(0, Vec::len)
}

fn sort_indices<'a, K: Ord>(
    indices: &mut [usize],
    strings: &'a [DiscoveredString],
    descending: bool,
    key: impl Fn(&'a DiscoveredString) -> K,
) {
    if descending {
        indices.sort_by_cached_key(|&i| (std::cmp::Reverse(key(&strings[i])), strings[i].address));
    } else {
        indices.sort_by_cached_key(|&i| (key(&strings[i]), strings[i].address));
    }
}

impl Browser {
    fn filtered(&self) -> bool {
        !self.query.is_empty() || self.encoding.is_some() || self.referenced
    }

    fn clear(&mut self) {
        self.query.clear();
        self.encoding = None;
        self.referenced = false;
    }

    fn select_column(&mut self, column: Column) {
        self.descending = if self.sort == column {
            !self.descending
        } else {
            matches!(column, Column::Length | Column::Xrefs)
        };
        self.sort = column;
        self.order.clear();
    }

    fn refresh(&mut self, project: &Project) {
        let strings = &project.strings.strings;
        if self.order.len() != strings.len() {
            self.order.clear();
            self.order.extend(0..strings.len());
            let descending = self.descending;
            let order = &mut self.order;
            match self.sort {
                Column::Address => sort_indices(order, strings, descending, |s| s.address),
                Column::Length => sort_indices(order, strings, descending, |s| s.length),
                Column::Encoding => {
                    sort_indices(order, strings, descending, |s| encoding_name(s.encoding))
                }
                Column::Section => sort_indices(order, strings, descending, |s| &s.section_name),
                Column::Xrefs => sort_indices(order, strings, descending, |s| {
                    references(project, s.address)
                }),
                Column::Value => sort_indices(order, strings, descending, |s| &s.value),
            }
        }
        let query = self.query.to_lowercase();
        let hex = query.strip_prefix("0x").unwrap_or(&query);
        let address = !hex.is_empty() && hex.bytes().all(|c| c.is_ascii_hexdigit());
        let exact = u64::from_str_radix(hex, 16).ok();
        self.rows.clear();
        for &i in &self.order {
            let s = &strings[i];
            if self.encoding.is_some_and(|e| s.encoding != e)
                || (self.referenced && references(project, s.address) == 0)
            {
                continue;
            }
            let matched = if query.is_empty() {
                Some(0..0)
            } else {
                find_text(&s.value, &query)
            };
            if matched.is_some()
                || s.section_name.to_lowercase().contains(&query)
                || (address
                    && (format!("{:08x}", s.address).contains(hex) || exact == Some(s.address)))
            {
                self.rows.push(Hit {
                    index: i,
                    matched: matched.unwrap_or_default(),
                });
            }
        }
        self.selected = 0;
    }

    fn filters(&mut self, ui: &mut egui::Ui, search_id: egui::Id, escape: bool) -> bool {
        let mut changed = false;
        let previous = self.encoding;
        ui.horizontal_wrapped(|ui| {
            let width = (ui.available_width() - 244.0).clamp(150.0, 430.0);
            changed = ui
                .add(
                    egui::TextEdit::singleline(&mut self.query)
                        .id(search_id)
                        .desired_width(width)
                        .char_limit(256)
                        .hint_text("Search strings, sections or hex addresses…"),
                )
                .on_hover_text("Search by value, section name or hexadecimal address.")
                .changed();
            egui::ComboBox::from_id_salt("encoding")
                .selected_text(self.encoding.map_or("All encodings", encoding_name))
                .width(112.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.encoding, None, "All encodings");
                    for e in [
                        StringEncoding::Ascii,
                        StringEncoding::Utf16Le,
                        StringEncoding::Utf16Be,
                    ] {
                        ui.selectable_value(&mut self.encoding, Some(e), encoding_name(e));
                    }
                });
            changed |= ui
                .toggle_value(&mut self.referenced, "Referenced")
                .on_hover_text("Only strings with incoming references")
                .changed();
        });
        if escape && self.filtered() {
            if !self.query.is_empty() {
                ui.memory_mut(|m| m.request_focus(search_id));
            }
            self.clear();
            changed = true;
        }
        changed || previous != self.encoding
    }
}

// Use the same cell rectangles for header hit testing and the virtualized rows.
fn columns(width: f32) -> Vec<(Column, &'static str, f32)> {
    use Column::*;
    let mut columns = vec![(
        Address,
        "Address",
        if width >= 620.0 { 132.0 } else { 98.0 },
    )];
    if width >= 356.0 {
        columns.push((Length, "Len", 50.0));
    }
    if width >= 420.0 {
        columns.push((Encoding, "Encoding", 94.0));
    }
    if width >= 680.0 {
        columns.push((Section, "Section", 108.0));
    }
    columns.push((Xrefs, "Xrefs", 61.0));
    let remaining = width - columns.iter().map(|c| c.2).sum::<f32>();
    columns.push((Value, "Value", remaining.max(42.0)));
    columns
}

fn header(ui: &mut egui::Ui, browser: &mut Browser, columns: &[(Column, &str, f32)]) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.add_space(GUTTER);
        for &(col, title, width) in columns {
            let arrow = if browser.sort != col {
                ""
            } else if browser.descending {
                " ↓"
            } else {
                " ↑"
            };
            let label = egui::RichText::new(format!("{title}{arrow}"))
                .strong()
                .size(12.0);
            let button = if matches!(col, Column::Length | Column::Xrefs) {
                egui::Button::new(label)
            } else {
                egui::Button::new((label, egui::Atom::grow()))
            }
            .frame(false)
            .truncate();
            let response = ui.add_sized([width, 22.0], button);
            if response.clicked() {
                browser.select_column(col);
                clicked = true;
            }
            if col != Column::Value {
                ui.painter().vline(
                    response.rect.right(),
                    response.rect.y_range(),
                    ui.visuals().widgets.noninteractive.bg_stroke,
                );
            }
            response.on_hover_text(match col {
                Column::Length => "Sort by length in code units",
                Column::Xrefs => "Sort by incoming reference count",
                _ => title,
            });
        }
    });
    clicked
}

// A lowercase mapping may expand one character. Keep offsets in the original UTF-8.
pub(crate) fn find_text(value: &str, query: &str) -> Option<Range<usize>> {
    let lower = value.to_lowercase();
    let offset = lower.find(query)?;
    let end = offset + query.len();
    if value.is_ascii() {
        return Some(offset..end);
    }
    let mut bytes = 0;
    let mut start = None;
    for (i, c) in value.char_indices() {
        bytes += c.to_lowercase().map(char::len_utf8).sum::<usize>();
        if bytes > offset {
            start.get_or_insert(i);
        }
        if bytes >= end {
            return Some(start?..i + c.len_utf8());
        }
    }
    None
}

/// Keep a late match near the left edge, even in a narrow split pane.
pub(crate) fn excerpt(
    value: &str,
    matched_range: Range<usize>,
    columns: usize,
    limit: usize,
) -> (String, Range<usize>) {
    let Some(matched) = value.get(matched_range.clone()) else {
        return (truncate_str(value, limit).escape_debug().to_string(), 0..0);
    };
    let start = matched_range.start;
    let end = matched_range.end;
    let before = if end > columns.saturating_sub(2) {
        let context = columns.saturating_sub(end - start + 2).min(8);
        let cut = start.saturating_sub(context);
        if cut <= 1 {
            0
        } else {
            value.ceil_char_boundary(cut)
        }
    } else {
        0
    };
    let mut text = if before == 0 {
        String::new()
    } else {
        "…".into()
    };
    text.extend(value[before..start].escape_debug());
    let mark = text.len();
    text.extend(matched.escape_debug());
    let highlighted = mark..text.len();
    text.extend(truncate_str(&value[end..], limit).escape_debug());
    (text, highlighted)
}

impl Hit {
    fn excerpt(&self, value: &str, columns: usize, limit: usize) -> (String, Range<usize>) {
        excerpt(value, self.matched.clone(), columns, limit)
    }

    fn value_job(
        &self,
        value: &str,
        font: egui::FontId,
        width: f32,
        color: egui::Color32,
        syntax: &SyntaxColors,
    ) -> egui::text::LayoutJob {
        let columns = (width / (font.size * 0.65)) as usize;
        let (text, range) = self.excerpt(value, columns, 512);
        highlighted_text(text, range, font, color, syntax)
    }
}

pub(crate) fn highlighted_text(
    text: String,
    range: Range<usize>,
    font: egui::FontId,
    color: egui::Color32,
    syntax: &SyntaxColors,
) -> egui::text::LayoutJob {
    if range.is_empty() {
        return egui::text::LayoutJob::simple_singleline(text, font, color);
    }
    let mut job = egui::text::LayoutJob::default();
    append_highlighted(&mut job, &text, range, font, color, syntax);
    job
}

pub(crate) fn append_highlighted(
    job: &mut egui::text::LayoutJob,
    text: &str,
    range: Range<usize>,
    font: egui::FontId,
    color: egui::Color32,
    syntax: &SyntaxColors,
) {
    let plain = egui::TextFormat::simple(font.clone(), color);
    if range.is_empty() {
        job.append(text, 0.0, plain);
        return;
    }
    let mut emphasis = egui::TextFormat::simple(font, syntax.text);
    emphasis.background = syntax.label.gamma_multiply(0.30);
    job.append(&text[..range.start], 0.0, plain.clone());
    job.append(&text[range.clone()], 0.0, emphasis);
    job.append(&text[range.end..], 0.0, plain);
}

const GUTTER: f32 = 23.0;

#[derive(Clone, Copy)]
enum Action {
    Preview,
    Hex,
    References,
    Source(u64),
}

struct Table<'a> {
    columns: Vec<(Column, &'static str, f32)>,
    project: &'a Project,
    syntax: &'a SyntaxColors,
    height: f32,
}

impl Table<'_> {
    fn row(&self, ui: &mut egui::Ui, hit: &Hit, selected: bool) -> Option<Action> {
        let s = &self.project.strings.strings[hit.index];
        let count = references(self.project, s.address);
        let width = self.columns.iter().map(|c| c.2).sum::<f32>() + GUTTER;
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(width, self.height), egui::Sense::click());
        let hover = response.hover_pos();
        if selected || response.hovered() {
            ui.painter().rect_filled(
                rect,
                3.0,
                if selected {
                    self.syntax.selection_bg
                } else {
                    ui.visuals().widgets.hovered.weak_bg_fill
                },
            );
        }
        let center = rect.left_center() + egui::vec2(GUTTER * 0.5, 0.0);
        ui.painter().circle_stroke(
            center,
            5.0,
            egui::Stroke::new(
                1.0,
                if selected {
                    self.syntax.link
                } else {
                    self.syntax.text_dim
                },
            ),
        );
        if selected {
            ui.painter().circle_filled(center, 2.7, self.syntax.link);
        }
        let mut left = rect.left() + GUTTER;
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let mut action = Action::Preview;
        let mut hint = "Preview this string";
        for &(col, _, width) in &self.columns {
            let cell = egui::Rect::from_min_size(
                egui::pos2(left, rect.top()),
                egui::vec2(width, rect.height()),
            );
            let (text, color) = match col {
                Column::Address => (format!("{:08X}", s.address), self.syntax.link),
                Column::Length => (s.length.to_string(), self.syntax.text_dim),
                Column::Encoding => (encoding_name(s.encoding).into(), self.syntax.label),
                Column::Section => (
                    truncate_str(&s.section_name, 48).replace(['\n', '\r'], " "),
                    self.syntax.text_dim,
                ),
                Column::Xrefs => (
                    count.to_string(),
                    if count > 0 {
                        self.syntax.link
                    } else {
                        self.syntax.text_dim
                    },
                ),
                Column::Value => (String::new(), self.syntax.text),
            };
            let mut job = if col == Column::Value {
                hit.value_job(&s.value, font.clone(), width - 8.0, color, self.syntax)
            } else {
                egui::text::LayoutJob::simple_singleline(text, font.clone(), color)
            };
            job.wrap.max_width = (width - 8.0).max(1.0);
            job.wrap.max_rows = 1;
            job.wrap.break_anywhere = true;
            let galley = ui.painter().layout_job(job);
            let x = if matches!(col, Column::Length | Column::Xrefs) {
                cell.center().x - galley.size().x * 0.5
            } else {
                left + 4.0
            };
            ui.painter().galley(
                egui::pos2(x, cell.center().y - galley.size().y * 0.5),
                galley,
                color,
            );
            if hover.is_some_and(|p| cell.contains(p)) {
                match col {
                    Column::Address | Column::Value => {
                        action = Action::Hex;
                        hint = "Open in Hex View";
                    }
                    Column::Xrefs => {
                        action = Action::References;
                        hint = "Show cross-references";
                    }
                    _ => {}
                }
            }
            left += width;
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::Role::Button,
                true,
                selected,
                format!("{:08X}  {}", s.address, hit.excerpt(&s.value, 100, 100).0),
            )
        });
        let mut clicked = response.clicked().then_some(action);
        response.context_menu(|ui| {
            if ui.button("Preview").clicked() {
                clicked = Some(Action::Preview);
                ui.close();
            }
            if ui.button("Open in Hex View").clicked() {
                clicked = Some(Action::Hex);
                ui.close();
            }
            if ui.button(format!("References ({count})")).clicked() {
                clicked = Some(Action::References);
                ui.close();
            }
            if ui.button("Copy value").clicked() {
                ui.ctx().copy_text(s.value.clone());
                ui.close();
            }
            if ui.button("Copy address").clicked() {
                ui.ctx().copy_text(format!("0x{:X}", s.address));
                ui.close();
            }
        });
        response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_ui(|ui| {
                ui.set_max_width(440.0);
                ui.monospace(hit.excerpt(&s.value, 60, 1024).0);
                ui.weak(hint);
            });
        clicked
    }

    fn preview(
        &self,
        ui: &mut egui::Ui,
        hit: &Hit,
        disasm: Option<&re_core::disasm::Disassembler>,
    ) -> Option<Action> {
        let s = &self.project.strings.strings[hit.index];
        let refs = self
            .project
            .xrefs
            .to_address_xrefs
            .get(&s.address)
            .map_or(&[][..], Vec::as_slice);
        let mut action = None;
        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Preview");
            ui.monospace(egui::RichText::new(format!("{:08X}", s.address)).color(self.syntax.link));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button("Hex")
                    .on_hover_text("Open in Hex View (Enter)")
                    .clicked()
                {
                    action = Some(Action::Hex);
                }
                if ui
                    .button(format!("Xrefs ({})", refs.len()))
                    .on_hover_text("Show cross-references (X)")
                    .clicked()
                {
                    action = Some(Action::References);
                }
                if ui.available_width() > 56.0
                    && ui
                        .button("Copy")
                        .on_hover_text("Copy the full value")
                        .clicked()
                {
                    ui.ctx().copy_text(s.value.clone());
                }
            });
        });
        ui.add(
            egui::Label::new(
                egui::RichText::new(format!(
                    "{}   ·   Length {}   ·   {}",
                    encoding_name(s.encoding),
                    s.length,
                    truncate_str(&s.section_name, 80)
                ))
                .color(self.syntax.text_dim),
            )
            .truncate(),
        );
        let mut text = hit.value_job(
            &s.value,
            egui::TextStyle::Monospace.resolve(ui.style()),
            ui.available_width(),
            self.syntax.string,
            self.syntax,
        );
        text.wrap.max_rows = 2;
        text.wrap.break_anywhere = true;
        text.wrap.max_width = ui.available_width();
        ui.add(egui::Label::new(text).selectable(true));
        if let Some(site) =
            super::preview::first_reference(ui, self.project, disasm, self.syntax, s.address)
        {
            action = Some(Action::Source(site));
        }
        action
    }
}

impl SleuthreApp {
    pub(crate) fn show_strings(&mut self, ui: &mut egui::Ui) {
        let Some(project) = &self.project else {
            ui.label("Open a binary to browse its strings.");
            return;
        };
        let strings = &project.strings.strings;
        if strings.is_empty() {
            ui.weak("No strings found. Re-analyze with string scanning enabled.");
            return;
        }
        let search = ui.scope_id().with("string_search");
        let focused = ui.memory(|m| m.has_focus(search));
        let active = self.active_tab == Tab::Strings
            && !self.any_modal_active()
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
        let browser = &mut self.string_browser;
        if escape && !browser.filtered() {
            ui.memory_mut(|m| m.surrender_focus(search));
        }
        let initial = browser.order.len() != strings.len();
        let mut reset = browser.filters(ui, search, escape) || initial;
        if reset {
            browser.refresh(project);
        }
        ui.horizontal_wrapped(|ui| {
            ui.weak(format!(
                "{} of {} strings",
                browser.rows.len(),
                strings.len()
            ));
            if browser.filtered() && ui.link("Clear filters").clicked() {
                browser.clear();
                browser.refresh(project);
                reset = true;
            }
            super::browser_hint(ui, "Hex");
        });
        ui.separator();
        let table = Table {
            project,
            syntax: &self.syntax,
            height: super::code_row_height(ui),
            columns: columns(ui.available_width() - GUTTER - 10.0),
        };
        if header(ui, browser, &table.columns) {
            browser.refresh(project);
            reset = true;
        }
        ui.separator();
        let total = browser.rows.len();
        if total == 0 {
            ui.weak("No matching strings. Clear the filters to see all.");
            return;
        }
        if up {
            browser.selected = browser.selected.saturating_sub(1);
        }
        if down {
            browser.selected = (browser.selected + 1).min(total - 1);
        }
        let mut action = if open {
            Some(Action::Hex)
        } else if xrefs {
            Some(Action::References)
        } else {
            None
        };
        let available = ui.available_height();
        let preview = available > 185.0;
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt("strings")
            .auto_shrink([false, false])
            .max_height(if preview {
                available - 130.0
            } else {
                available
            });
        if reset {
            scroll = scroll.vertical_scroll_offset(0.0);
        }
        scroll.show_rows(ui, table.height, total, |ui, range| {
            if up || down {
                let step = table.height + ui.spacing().item_spacing.y;
                let top =
                    ui.max_rect().top() + (browser.selected as f32 - range.start as f32) * step;
                ui.scroll_to_rect(
                    egui::Rect::from_min_size(
                        egui::pos2(ui.max_rect().left(), top),
                        egui::vec2(1.0, table.height),
                    ),
                    None,
                );
            }
            for pos in range {
                if let Some(clicked) = table.row(ui, &browser.rows[pos], pos == browser.selected) {
                    browser.selected = pos;
                    action = Some(clicked);
                }
            }
        });
        let hit = &browser.rows[browser.selected];
        if preview {
            action = table.preview(ui, hit, self.disasm.as_ref()).or(action);
        }
        let addr = strings[hit.index].address;
        if action.is_some() {
            ui.memory_mut(|m| m.surrender_focus(search));
        }
        match action {
            Some(Action::Hex) => {
                self.jump_to(addr);
                self.deferred_tab = Some(Tab::HexView);
            }
            Some(Action::References) => self.xref_address = Some(addr),
            Some(Action::Source(site)) => {
                self.deferred_tab = Some(
                    if self.disasm.is_some() && project.memory_map.is_executable(site) {
                        Tab::Disassembly
                    } else {
                        Tab::HexView
                    },
                );
                self.follow_reference(addr, site);
            }
            Some(Action::Preview) | None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use re_core::analysis::xrefs::{Xref, XrefType};

    fn sample() -> Project {
        let mut project = Project::new("strings".into(), "strings.bin".into());
        for (address, value, encoding, section) in [
            (0x30, "ready", StringEncoding::Utf16Le, ".data"),
            (0x10, "start", StringEncoding::Ascii, ".text"),
            (0x20, "Report", StringEncoding::Utf16Be, ".data"),
        ] {
            project.strings.strings.push(DiscoveredString {
                address,
                value: value.into(),
                length: value.len(),
                encoding,
                section_name: section.into(),
            });
        }
        for (from_address, to_address) in [(1, 0x20), (2, 0x20), (3, 0x30)] {
            project.xrefs.add_xref(Xref {
                from_address,
                to_address,
                xref_type: XrefType::DataRead,
            });
        }
        project
    }

    #[test]
    fn sorting_is_numeric_with_address_ties_and_reverses_on_repeat() {
        let project = sample();
        let mut browser = Browser::default();
        for (column, expected) in [
            (Column::Length, [0x20, 0x10, 0x30]),
            (Column::Length, [0x10, 0x30, 0x20]),
            (Column::Xrefs, [0x20, 0x30, 0x10]),
            (Column::Xrefs, [0x10, 0x30, 0x20]),
            (Column::Section, [0x20, 0x30, 0x10]),
            (Column::Encoding, [0x10, 0x20, 0x30]),
            (Column::Value, [0x20, 0x30, 0x10]),
            (Column::Address, [0x10, 0x20, 0x30]),
        ] {
            browser.select_column(column);
            browser.refresh(&project);
            let order = browser
                .rows
                .iter()
                .map(|hit| project.strings.strings[hit.index].address)
                .collect::<Vec<_>>();
            assert_eq!(order, expected);
        }
    }

    #[test]
    fn string_filters_combine_text_section_address_encoding_and_references() {
        let project = sample();
        let mut browser = Browser {
            query: "RE".into(),
            referenced: true,
            encoding: Some(StringEncoding::Utf16Le),
            ..Default::default()
        };
        browser.refresh(&project);
        assert_eq!(browser.rows.len(), 1);
        assert_eq!(browser.rows[0].index, 0);
        browser.encoding = None;
        browser.query = ".DATA".into();
        browser.refresh(&project);
        assert_eq!(browser.rows.len(), 2);
        browser.query = "0X0000000000000010".into();
        browser.refresh(&project);
        assert!(browser.rows.is_empty());
        browser.referenced = false;
        browser.refresh(&project);
        assert_eq!(browser.rows[0].index, 1);
        browser.clear();
        browser.refresh(&project);
        assert_eq!(browser.rows.len(), 3);
    }

    #[test]
    fn late_matches_keep_unicode_boundaries_and_escape_control_characters() {
        let value = format!("{}İ.\nTeST界", "界".repeat(300));
        let hit = Hit {
            index: 0,
            matched: find_text(&value, "test").unwrap(),
        };
        let (text, mark) = hit.excerpt(&value, 20, 40);
        assert!(text.starts_with('…') && text.contains("\\n") && text.ends_with('界'));
        assert_eq!(&text[mark], "TeST");
        assert_eq!(&value[find_text(&value, "i").unwrap()], "İ");
        assert!(text.len() < 50);
    }
}
