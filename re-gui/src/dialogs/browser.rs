//! Shared keyboard handling and responsive layout for a list with a location preview.
use crate::app::Tab;
use crate::layout::truncate_str;
use crate::theme::SyntaxColors;
use crate::views::preview::AddressIndex;
use crate::views::strings::{excerpt, find_text, highlighted_text};
use eframe::egui;
use re_core::project::Project;

pub(super) struct Browser {
    width: f32,
    height: f32,
    list_height: f32,
    movement: isize,
    pub enter: bool,
}

impl Browser {
    pub fn new(ui: &mut egui::Ui, opening: bool) -> Self {
        let screen = ui.ctx().content_rect();
        let width = (screen.width() - 52.0).clamp(260.0, 880.0);
        let height = (screen.height() - 216.0).clamp(96.0, 368.0);
        ui.set_width(width);
        let list_height = if width >= 660.0 || height < 215.0 {
            height
        } else {
            height * 0.55
        };
        let page = (list_height / (24.0 + ui.spacing().item_spacing.y)).floor() as isize;
        // A command-palette Enter may have opened this very dialog.
        let key = |k| !opening && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, k));
        let movement = if key(egui::Key::ArrowUp) {
            -1
        } else if key(egui::Key::ArrowDown) {
            1
        } else if key(egui::Key::PageUp) {
            -page
        } else if key(egui::Key::PageDown) {
            page
        } else {
            0
        };
        // Consuming an arrow does not clear egui's pending directional focus move.
        if movement != 0 {
            ui.memory_mut(|m| m.move_focus(egui::FocusDirection::None));
        }
        Self {
            width,
            height,
            list_height,
            movement,
            enter: key(egui::Key::Enter),
        }
    }

    pub fn move_selection(&self, selected: &mut usize, count: usize) {
        *selected = selected
            .saturating_add_signed(self.movement)
            .min(count.saturating_sub(1));
    }

    /// The list runs first so a click updates the adjoining preview in the same frame.
    pub fn panes<T>(
        &self,
        ui: &mut egui::Ui,
        state: &mut T,
        list: impl FnOnce(&mut egui::Ui, &mut T) -> bool,
        preview: impl Fn(&mut egui::Ui, &T),
    ) {
        let split = self.width >= 660.0;
        let width = if split { self.width * 0.56 } else { self.width };
        let mut reset = false;
        let show_preview = |ui: &mut egui::Ui, state: &T, height, reset| {
            let mut scroll = egui::ScrollArea::vertical()
                .id_salt("location")
                .max_height(height)
                .auto_shrink([false, false]);
            if reset {
                scroll = scroll.vertical_scroll_offset(0.0);
            }
            scroll.show(ui, |ui| ui.vertical(|ui| preview(ui, state)));
        };
        ui.separator();
        ui.allocate_ui_with_layout(
            egui::vec2(self.width, self.list_height),
            egui::Layout::left_to_right(egui::Align::Min),
            |ui| {
                ui.set_height(self.list_height);
                ui.allocate_ui_with_layout(
                    egui::vec2(width, self.list_height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(width);
                        ui.set_height(self.list_height);
                        reset = list(ui, state);
                    },
                );
                if split {
                    ui.separator();
                    show_preview(ui, state, self.height, reset);
                }
            },
        );
        if !split && self.height > self.list_height {
            ui.separator();
            show_preview(ui, state, self.height - self.list_height, reset);
        }
        ui.separator();
    }
}

pub(super) fn query_field(ui: &mut egui::Ui, query: &mut String, hint: &str, focus: bool) -> bool {
    ui.horizontal(|ui| {
        let mut field = egui::TextEdit::singleline(query)
            .id(ui.scope_id().with("query"))
            .hint_text(hint)
            .char_limit(256)
            .desired_width((ui.available_width() - 68.0).max(64.0))
            .show(ui);
        let clear = ui
            .add_enabled(!query.is_empty(), egui::Button::new("Clear"))
            .clicked();
        if focus || clear {
            field.response.request_focus();
            field
                .state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::select_all(&field.galley)));
            field.state.store(ui.ctx(), field.response.id);
        }
        if clear {
            query.clear();
        }
        clear || field.response.changed()
    })
    .inner
}

pub(super) fn destination(project: &Project, address: u64) -> Option<Tab> {
    let segment = project.memory_map.segment_at(address)?;
    if address - segment.start >= segment.data.len() as u64 {
        return None;
    }
    Some(if project.memory_map.is_executable(address) {
        Tab::Disassembly
    } else {
        Tab::HexView
    })
}

pub(super) struct Location<'a> {
    pub address: u64,
    pub text: &'a str,
}

impl Location<'_> {
    pub fn matches(self, project: &Project, index: &AddressIndex, query: &str) -> bool {
        let address = self.address;
        let hex = query.strip_prefix("0x").unwrap_or(query);
        query.is_empty()
            || (!hex.is_empty()
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && (format!("{address:08x}").contains(hex)
                    || u64::from_str_radix(hex, 16) == Ok(address)))
            || self.text.to_lowercase().contains(query)
            || index
                .location(project, address)
                .is_some_and(|s| s.to_lowercase().contains(query))
            || project
                .memory_map
                .segment_at(address)
                .is_some_and(|s| s.name.to_lowercase().contains(query))
    }

    fn label(
        &self,
        ui: &egui::Ui,
        project: &Project,
        index: &AddressIndex,
        syntax: &SyntaxColors,
        query: &str,
    ) -> egui::text::LayoutJob {
        let address = self.address;
        let note = self.text;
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

pub(super) struct LocationRows<'a> {
    pub project: &'a Project,
    pub index: &'a AddressIndex,
    pub syntax: &'a SyntaxColors,
    pub query: &'a str,
}

impl LocationRows<'_> {
    /// Virtualize the result list and scroll only when the keyboard or filter moves the cursor.
    pub fn show<'a>(
        &self,
        ui: &mut egui::Ui,
        count: usize,
        selected: &mut usize,
        reveal: bool,
        row_at: impl Fn(usize) -> (Location<'a>, Option<egui::RichText>),
    ) -> bool {
        let Self {
            project,
            index,
            syntax,
            query,
        } = *self;
        let query = query.trim().to_lowercase();
        let height = ui.spacing().interact_size.y.max(24.0);
        let step = height + ui.spacing().item_spacing.y;
        let mut open = false;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show_rows(ui, height, count, |ui, range| {
                if reveal {
                    let top = ui.max_rect().top() + (*selected as f32 - range.start as f32) * step;
                    ui.scroll_to_rect(
                        egui::Rect::from_min_size(
                            egui::pos2(ui.max_rect().left(), top),
                            egui::vec2(1.0, height),
                        ),
                        None,
                    );
                }
                for i in range {
                    let (entry, prefix) = row_at(i);
                    let text = entry.label(ui, project, index, syntax, &query);
                    let color = if destination(project, entry.address).is_some() {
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
                    let row = if let Some(status) = prefix {
                        egui::Button::selectable(
                            i == *selected,
                            (status, address, text, egui::Atom::grow()),
                        )
                    } else {
                        egui::Button::selectable(
                            i == *selected,
                            (address, text, egui::Atom::grow()),
                        )
                    };
                    let response = ui
                        .add_sized([ui.available_width() - 8.0, height], row.truncate())
                        .on_hover_text("Click to preview, double-click to open");
                    if response.clicked() {
                        *selected = i;
                        open = response.double_clicked();
                    }
                }
            });
        open
    }
}
