mod grid;
mod search;

use std::ops::RangeInclusive;

use eframe::egui;
use grid::{Grid, Interaction, Row};
use re_core::arch::Endianness;
use re_core::types::CompoundType;

use crate::app::{SleuthreApp, Tab};

/// A resolved overlay field range in absolute address space.
struct OverlayFieldRange {
    start: u64,
    end: u64,
    label: String,
    field_name: String,
    tint: egui::Color32,
}

fn overlay_field_ranges(
    project: &re_core::project::Project,
    visible: std::ops::Range<u64>,
) -> Vec<OverlayFieldRange> {
    let palette = [
        egui::Color32::from_rgba_unmultiplied(255, 180, 100, 40),
        egui::Color32::from_rgba_unmultiplied(100, 200, 255, 40),
        egui::Color32::from_rgba_unmultiplied(180, 255, 120, 40),
        egui::Color32::from_rgba_unmultiplied(255, 140, 200, 40),
        egui::Color32::from_rgba_unmultiplied(200, 160, 255, 40),
    ];
    let mut ranges = Vec::new();
    for (ov_idx, overlay) in project.struct_overlays.iter().enumerate() {
        let tint = palette[ov_idx % palette.len()];
        let Some(compound) = project.types.types.get(&overlay.type_name) else {
            continue;
        };
        let (CompoundType::Struct { fields, .. } | CompoundType::Union { fields, .. }) = compound
        else {
            continue;
        };
        let size = compound.size(project.arch) as u64;
        if size == 0 || overlay.address >= visible.end {
            continue;
        }
        // Only expand array elements touching the visible rows.
        let first = visible.start.saturating_sub(overlay.address) / size;
        let end = (visible.end - overlay.address)
            .div_ceil(size)
            .min(overlay.count as u64);
        for i in first..end {
            let base = overlay.address + i * size;
            for field in fields {
                let Some(start) = base.checked_add(field.offset as u64) else {
                    continue;
                };
                let Some(width) = super::structures::width(project, &field.type_ref, 0) else {
                    continue;
                };
                let end = start
                    .saturating_add(width as u64)
                    .min(base.saturating_add(size));
                if start >= visible.end || end <= visible.start || start >= end {
                    continue;
                }
                ranges.push(OverlayFieldRange {
                    start,
                    end,
                    label: crate::layout::truncate_str(&overlay.label, 80),
                    field_name: crate::layout::truncate_str(&field.name, 80),
                    tint,
                });
            }
        }
    }
    ranges
}

#[derive(Default)]
pub(crate) struct State {
    search: search::Search,
    pub(crate) anchor: Option<u64>,
    drag: Option<(u64, u64)>,
    pub(super) order: Option<Endianness>,
}

impl State {
    pub(super) fn select_field(&mut self, last: u64) {
        self.anchor = Some(last);
    }

    pub(crate) fn clear_selection(&mut self) {
        self.anchor = None;
        self.drag = None;
        self.search.reset();
    }
}

pub(super) fn selection_fill(syntax: &crate::theme::SyntaxColors) -> egui::Color32 {
    syntax.link.gamma_multiply(0.23)
}

fn selected(a: u64, b: u64) -> RangeInclusive<u64> {
    a.min(b)..=a.max(b)
}

impl SleuthreApp {
    pub(crate) fn show_hex_view(&mut self, ui: &mut egui::Ui) {
        if self.project.is_none() {
            ui.label("Open a binary to browse bytes.");
            return;
        }
        if let Some(addr) = self.draw_global_variables_panel(ui) {
            self.jump_to(addr);
        }
        let active = self.active_tab == Tab::HexView
            && !self.any_modal_active()
            && !egui::Popup::is_any_open(ui.ctx());
        let cursor = self.cursor();
        let project = self.project.as_ref().unwrap();
        let Some(segment) = project.memory_map.segment_at(cursor) else {
            ui.weak(format!("Address {cursor:#x} is unmapped."));
            return;
        };
        let start = segment.start;
        let len = segment.size.min(segment.data.len() as u64) as usize;
        let offset = (cursor - start) as usize;
        if offset >= len {
            ui.weak("No bytes available at this address.");
            return;
        }
        let grid = Grid::new(ui, start + (len - 1) as u64);
        let hit = self
            .hex_view
            .search
            .show(ui, &segment.data[..len], offset, active);
        let mut reveal = false;
        if let Some((range, wrapped)) = hit {
            self.jump_to(start + range.start as u64);
            self.hex_view.anchor = Some(start + (range.end - 1) as u64);
            self.hex_view.search.matched(wrapped);
        } else if active && self.hex_selected_addr.is_none() && ui.memory(|m| m.focused().is_none())
        {
            let arrows = [
                (egui::Key::ArrowLeft, -1),
                (egui::Key::ArrowRight, 1),
                (egui::Key::ArrowUp, -(grid.stride as isize)),
                (egui::Key::ArrowDown, grid.stride as isize),
            ];
            let step = ui.input_mut(|input| {
                // egui also accepts Shift as an extra modifier on a plain shortcut.
                for (key, delta) in arrows {
                    if input.consume_key(egui::Modifiers::SHIFT, key) {
                        return Some((delta, true));
                    }
                    if input.consume_key(egui::Modifiers::NONE, key) {
                        return Some((delta, false));
                    }
                }
                None
            });
            if let Some((delta, extend)) = step {
                let anchor = self.hex_view.anchor.unwrap_or(cursor);
                let next = offset.saturating_add_signed(delta).min(len - 1);
                self.select_and_reveal_instruction(start + next as u64);
                self.hex_view.anchor = extend.then_some(anchor);
                self.scroll_to_evidence = false;
                reveal = true;
            } else if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
                self.hex_view.clear_selection();
                self.hex_evidence = None;
            }
        }
        let cursor = self.cursor();
        let project = self.project.as_ref().unwrap();
        let segment = project.memory_map.segment_at(cursor).unwrap();
        let data = &segment.data[..len];
        let offset = (cursor - start) as usize;
        let selection = if let Some((a, b)) = self.hex_view.drag {
            selected(a, b)
        } else if let Some(range) = &self.hex_evidence
            && range.start == cursor
            && !range.is_empty()
        {
            cursor..=(range.end - 1).min(start + len as u64 - 1)
        } else {
            selected(self.hex_view.anchor.unwrap_or(cursor), cursor)
        };
        let first = selection.start().saturating_sub(start).min(len as u64 - 1) as usize;
        let last = selection.end().saturating_sub(start).min(len as u64 - 1) as usize;
        if selection_bar(
            ui,
            &segment.name,
            &selection,
            &data[first..=last],
            !project.types.types.is_empty(),
        ) {
            self.data_inspector
                .add(project, Some(*selection.start()), None);
        }
        ui.separator();
        let id = ui.make_persistent_id("hex_stride");
        let resized = ui.data_mut(|d| {
            let previous = d.get_temp::<usize>(id);
            d.insert_temp(id, grid.stride);
            previous.is_some_and(|n| n != grid.stride)
        });

        let mut interaction = Interaction {
            drag: self.hex_view.drag,
            ..Default::default()
        };
        let mut patch_request = None;
        let mut invalid = false;
        let mut close_editor = false;
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt("hex_rows")
            .auto_shrink([false, false]);
        let step = grid.height + ui.spacing().item_spacing.y;
        let row = offset / grid.stride;
        if std::mem::take(&mut self.scroll_to_evidence) || resized {
            scroll = scroll.vertical_scroll_offset(row as f32 * step);
        }
        let inspector = ui.available_height() > 175.0;
        let lines = if ui.available_width() < 350.0 {
            4
        } else if ui.available_width() < 650.0 {
            2
        } else {
            1
        };
        let footer = if inspector {
            42.0 + lines as f32 * step
        } else {
            0.0
        };
        let height = (ui.available_height() - footer).max(grid.height);
        egui::ScrollArea::horizontal()
            .id_salt("hex_columns")
            .auto_shrink([false, true])
            .max_height(height)
            .show(ui, |ui| {
                ui.set_height(height);
                grid.header(ui, offset, &self.syntax);
                scroll.show_rows(ui, grid.height, len.div_ceil(grid.stride), |ui, range| {
                    if reveal {
                        let top = ui.max_rect().top() + (row as f32 - range.start as f32) * step;
                        ui.scroll_to_rect(
                            egui::Rect::from_min_size(
                                egui::pos2(ui.max_rect().left(), top),
                                egui::vec2(1.0, grid.height),
                            ),
                            None,
                        );
                    }
                    let first = start + (range.start * grid.stride) as u64;
                    let end = start + (range.end * grid.stride).min(len) as u64;
                    let overlays = overlay_field_ranges(project, first..end);
                    for n in range {
                        let at = n * grid.stride;
                        grid.row(
                            ui,
                            Row {
                                address: start + at as u64,
                                data: &data[at..(at + grid.stride).min(len)],
                                cursor,
                                selection: &selection,
                                editing: self.hex_selected_addr,
                                overlays: &overlays,
                                syntax: &self.syntax,
                            },
                            &mut interaction,
                        );
                    }
                    if let Some(rect) = interaction.editor
                        && let Some(addr) = self.hex_selected_addr
                    {
                        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect));
                        let buf = &mut self.hex_edit_buffer;
                        let mut field = egui::TextEdit::singleline(buf)
                            .id(ui.make_persistent_id(("byte", addr)))
                            .desired_width(rect.width() - 4.0)
                            .margin(egui::Margin::symmetric(2, 1))
                            .font(grid.font.clone())
                            .show(&mut child);
                        if std::mem::take(&mut self.hex_edit_focus) {
                            field.response.request_focus();
                            field.state.cursor.set_char_range(Some(
                                egui::text::CCursorRange::select_all(&field.galley),
                            ));
                            field.state.store(ui.ctx(), field.response.id);
                        } else if field.response.lost_focus() {
                            if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                if buf.len() <= 2
                                    && buf.bytes().all(|b| b.is_ascii_hexdigit())
                                    && let Ok(val) = u8::from_str_radix(buf, 16)
                                {
                                    if val != data[(addr - start) as usize] {
                                        patch_request = Some((addr, val));
                                    }
                                } else {
                                    invalid = true;
                                }
                            }
                            close_editor = true;
                        }
                    }
                });
            });
        if inspector {
            let order = self.hex_view.order.get_or_insert(project.endianness);
            inspector_bar(ui, &data[first..], order, &self.syntax, lines);
        }
        if close_editor || interaction.editor.is_none() {
            self.hex_selected_addr = None;
        }
        if let Some((addr, hex)) = interaction.click {
            let extend = ui.input(|i| i.modifiers.shift);
            let anchor = self.hex_view.anchor.unwrap_or(cursor);
            let byte = data[(addr - start) as usize];
            self.jump_to(addr);
            self.scroll_to_evidence = false;
            if extend {
                self.hex_view.anchor = Some(anchor);
            } else if hex {
                self.hex_selected_addr = Some(addr);
                self.hex_edit_buffer = format!("{byte:02X}");
                self.hex_edit_focus = true;
            }
        } else if let Some((origin, end)) = interaction.drag {
            if ui.input(|i| i.pointer.primary_down()) {
                self.hex_view.drag = interaction.drag;
                ui.ctx().request_repaint();
            } else {
                self.jump_to(end);
                self.scroll_to_evidence = false;
                self.hex_view.anchor = Some(origin);
            }
        }

        if invalid {
            self.add_toast(
                crate::app::ToastKind::Warning,
                "Enter a hexadecimal byte from 00 to FF.".into(),
            );
        }

        if let Some((addr, val)) = patch_request
            && let Some(ref mut project) = self.project
        {
            let Some(&[old_byte]) = project.memory_map.get_data(addr, 1) else {
                return;
            };
            project.execute(re_core::project::UndoCommand::PatchMemory {
                address: addr,
                old_bytes: vec![old_byte],
                new_bytes: vec![val],
            });
            self.add_toast(
                crate::app::ToastKind::Success,
                format!("Patched 0x{:X}", addr),
            );
        }
    }

    /// Render a compact "Global Variables" chip-bar of struct overlays.
    /// Returns `Some(address)` if the user clicked a chip to jump.
    fn draw_global_variables_panel(&mut self, ui: &mut egui::Ui) -> Option<u64> {
        let project = self.project.as_ref()?;
        if project.struct_overlays.is_empty() {
            return None;
        }
        let mut jump = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Inspect fields")
                .on_hover_text("Open Data Inspector at the selected byte")
                .clicked()
            {
                self.data_inspector.follow_cursor();
                self.deferred_tab = Some(Tab::DataInspector);
            }
            for overlay in project.struct_overlays.iter().take(4) {
                let chip = format!(
                    "{} @ 0x{:X}",
                    crate::layout::truncate_str(&overlay.label, 24),
                    overlay.address
                );
                if ui.small_button(chip).clicked() {
                    jump = Some(overlay.address);
                }
            }
            if project.struct_overlays.len() > 4 {
                ui.menu_button(
                    format!("+{} more", project.struct_overlays.len() - 4),
                    |ui| {
                        egui::ScrollArea::vertical().max_height(240.0).show_rows(
                            ui,
                            22.0,
                            project.struct_overlays.len() - 4,
                            |ui, range| {
                                for i in range {
                                    let overlay = &project.struct_overlays[i + 4];
                                    let label = format!(
                                        "{:08X}   {}",
                                        overlay.address,
                                        crate::layout::truncate_str(&overlay.label, 32)
                                    );
                                    if ui
                                        .add_sized(
                                            [ui.available_width().max(180.0), 22.0],
                                            egui::Button::new(label).truncate(),
                                        )
                                        .clicked()
                                    {
                                        jump = Some(overlay.address);
                                        ui.close();
                                    }
                                }
                            },
                        );
                    },
                );
            }
        });
        ui.separator();
        jump
    }
}

fn selection_bar(
    ui: &mut egui::Ui,
    name: &str,
    range: &RangeInclusive<u64>,
    bytes: &[u8],
    has_types: bool,
) -> bool {
    ui.horizontal_wrapped(|ui| {
        ui.strong(crate::layout::truncate_str(name, 28).replace(['\n', '\r'], " "));
        let start = range.start();
        if bytes.len() == 1 {
            ui.monospace(format!("{start:08X}"));
            ui.weak("1 byte");
        } else {
            ui.monospace(format!("{start:08X} – {:08X}", range.end()));
            ui.weak(format!("{} bytes", bytes.len()));
        }
        ui.add_enabled_ui(bytes.len() <= 1024 * 1024, |ui| {
            if ui
                .button("Copy hex")
                .on_hover_text("Copy selected bytes as hex pairs")
                .clicked()
            {
                use std::fmt::Write;
                let mut out = String::new();
                for b in bytes {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    write!(out, "{b:02X}").unwrap();
                }
                ui.ctx().copy_text(out);
            }
            if ui
                .button("Copy text")
                .on_hover_text("Copy as UTF-8, replacing invalid sequences")
                .clicked()
            {
                ui.ctx()
                    .copy_text(String::from_utf8_lossy(bytes).into_owned());
            }
        })
        .response
        .on_disabled_hover_text("Select up to 1 MiB to copy.");
        let apply = has_types
            && ui
                .button("Apply overlay…")
                .on_hover_text("Apply a struct or union at the first selected byte")
                .clicked();
        if ui.available_size_before_wrap().x > 212.0 {
            ui.weak("Drag or Shift+click to select");
        }
        apply
    })
    .inner
}

fn inspector_bar(
    ui: &mut egui::Ui,
    bytes: &[u8],
    order: &mut Endianness,
    syntax: &crate::theme::SyntaxColors,
    lines: usize,
) {
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        ui.strong("Interpret as").on_hover_text(
            "Values start at the lowest selected address and stop at the segment boundary.",
        );
        ui.selectable_value(order, Endianness::Little, "Little endian");
        ui.selectable_value(order, Endianness::Big, "Big endian");
    });
    let fields = [
        ("u8", bytes.first().map(u8::to_string)),
        ("i8", bytes.first().map(|&b| (b as i8).to_string())),
        ("u16", bytes.get(..2).map(|v| order.read_u16(v).to_string())),
        ("u32", bytes.get(..4).map(|v| order.read_u32(v).to_string())),
        ("u64", bytes.get(..8).map(|v| order.read_u64(v).to_string())),
        (
            "f32",
            bytes
                .get(..4)
                .map(|v| format!("{:.5e}", f32::from_bits(order.read_u32(v)))),
        ),
    ];
    let breaks: &[usize] = match lines {
        4 => &[0, 3, 4, 5, 6],
        2 => &[0, 4, 6],
        _ => &[0, 6],
    };
    for row in breaks.windows(2) {
        ui.horizontal(|ui| {
            for (name, value) in &fields[row[0]..row[1]] {
                ui.weak(*name);
                ui.monospace(
                    egui::RichText::new(value.as_deref().unwrap_or("—")).color(syntax.number),
                );
            }
        });
    }
}
