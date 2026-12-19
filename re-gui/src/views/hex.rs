use eframe::egui;
use re_core::types::CompoundType;

use crate::app::SleuthreApp;

/// A resolved overlay field range in absolute address space.
struct OverlayFieldRange {
    start: u64,
    end: u64,
    label: String,
    field_name: String,
    tint: egui::Color32,
}

fn overlay_field_ranges(project: &re_core::project::Project) -> Vec<OverlayFieldRange> {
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
        let compound = project.types.types.get(&overlay.type_name);
        let (fields, struct_size) = match compound {
            Some(CompoundType::Struct { fields, .. })
            | Some(CompoundType::Union { fields, .. }) => {
                (fields.clone(), compound.unwrap().size(project.arch))
            }
            _ => continue,
        };
        for elem_idx in 0..overlay.count {
            let elem_base = overlay.address + (elem_idx * struct_size) as u64;
            for field in &fields {
                let start = elem_base + field.offset as u64;
                let end = start + field.type_ref.size(project.arch) as u64;
                ranges.push(OverlayFieldRange {
                    start,
                    end,
                    label: overlay.label.clone(),
                    field_name: field.name.clone(),
                    tint,
                });
            }
        }
    }
    ranges
}

impl SleuthreApp {
    pub(crate) fn show_hex_view(&mut self, ui: &mut egui::Ui) {
        if self.project.is_none() {
            ui.label("No binary loaded");
            return;
        }

        // Global Variables panel (overlays quick-jump).
        let jump_target = self.draw_global_variables_panel(ui);
        if let Some(addr) = jump_target {
            self.jump_to(addr);
        }

        let cursor = self.cursor();
        let overlay_ranges = self
            .project
            .as_ref()
            .map(overlay_field_ranges)
            .unwrap_or_default();

        let segment = match self
            .project
            .as_ref()
            .and_then(|p| p.memory_map.segment_at(cursor))
        {
            Some(segment) => segment,
            None => {
                ui.label(format!("Address {cursor:#x} is unmapped."));
                return;
            }
        };
        let start_addr = segment.start;
        let end = start_addr.saturating_add(segment.data.len().saturating_sub(1) as u64);
        let digits = format!("{end:08X}").len();
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let glyph = ui
            .painter()
            .layout_no_wrap("0".into(), font.clone(), self.syntax.text)
            .size()
            .x
            .ceil();
        let cell = 2.0 * glyph + 8.0;
        // Reserve the address, group break, ASCII gutter and scrollbar before choosing a stride.
        let fixed = digits as f32 * glyph + 42.0;
        let bytes_per_row = [16usize, 8, 4]
            .into_iter()
            .find(|&n| fixed + n as f32 * (cell + 2.0 + glyph) <= ui.available_width())
            .unwrap_or(4);
        let total_rows = segment.data.len().div_ceil(bytes_per_row);
        let row_height = super::code_row_height(ui);
        let stride_id = ui.make_persistent_id("hex_stride");
        let resized = ui.data_mut(|d| {
            let previous = d.get_temp::<usize>(stride_id);
            d.insert_temp(stride_id, bytes_per_row);
            previous.is_some_and(|n| n != bytes_per_row)
        });
        let mut patch_request = None;
        let mut invalid = false;
        let mut select_request = None;

        let mut scroll = egui::ScrollArea::both().auto_shrink([false, false]);
        if std::mem::take(&mut self.scroll_to_evidence) || resized {
            let row = cursor.saturating_sub(start_addr) / bytes_per_row as u64;
            scroll = scroll
                .vertical_scroll_offset(row as f32 * (row_height + ui.spacing().item_spacing.y));
        }
        let evidence = self.hex_evidence.as_ref().filter(|r| r.start == cursor);
        scroll.show_rows(ui, row_height, total_rows, |ui, range| {
            for row in range {
                let offset = row * bytes_per_row;
                let addr = start_addr + offset as u64;
                let row_data =
                    &segment.data[offset..(offset + bytes_per_row).min(segment.data.len())];

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    ui.spacing_mut().button_padding.x = 2.0;
                    ui.set_height(row_height);
                    ui.monospace(
                        egui::RichText::new(format!("{addr:0digits$X}  "))
                            .color(self.syntax.address),
                    );

                    for (i, &byte) in row_data.iter().enumerate() {
                        let byte_addr = addr + i as u64;
                        let is_selected = self.hex_selected_addr == Some(byte_addr);
                        let overlay = overlay_ranges
                            .iter()
                            .find(|r| byte_addr >= r.start && byte_addr < r.end);

                        if is_selected {
                            let buf = &mut self.hex_edit_buffer;
                            let mut field = egui::TextEdit::singleline(buf)
                                .id_salt(byte_addr)
                                .desired_width(cell - 4.0)
                                .margin(egui::Margin::symmetric(2, 1))
                                .font(font.clone())
                                .show(ui);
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
                                        if val != byte {
                                            patch_request = Some((byte_addr, val));
                                        }
                                    } else {
                                        invalid = true;
                                    }
                                }
                                select_request = Some(None);
                            }
                        } else {
                            let text = format!("{:02X}", byte);
                            let color = if byte == 0 {
                                self.syntax.bytes
                            } else {
                                self.syntax.text
                            };
                            let mut rich = egui::RichText::new(&text).monospace().color(color);
                            if evidence.is_some_and(|r| r.contains(&byte_addr))
                                || byte_addr == cursor
                            {
                                rich = rich.background_color(ui.visuals().selection.bg_fill);
                            }
                            let mut button = egui::Button::selectable(false, rich)
                                .min_size(egui::vec2(cell, row_height));
                            if let Some(ov) = overlay {
                                button = button.fill(ov.tint).frame_when_inactive(true);
                            }
                            let response = ui.add(button);
                            if response.clicked() {
                                select_request = Some(Some((byte_addr, text)));
                            }
                            if let Some(ov) = overlay {
                                response.on_hover_text(format!(
                                    "{}::{}  (0x{:X}..0x{:X})",
                                    ov.label, ov.field_name, ov.start, ov.end
                                ));
                            }
                        }

                        if i == 7 && bytes_per_row > 8 {
                            ui.add_space(6.0);
                        }
                    }

                    if row_data.len() < bytes_per_row {
                        let missing = (bytes_per_row - row_data.len()) as f32;
                        ui.add_space(missing * (cell + 2.0));
                        if bytes_per_row > 8 && row_data.len() < 8 {
                            ui.add_space(6.0);
                        }
                    }

                    ui.add_space(8.0);

                    let ascii: String = row_data
                        .iter()
                        .map(|&b| {
                            if (0x20..=0x7E).contains(&b) {
                                b as char
                            } else {
                                '.'
                            }
                        })
                        .collect();
                    ui.monospace(egui::RichText::new(ascii).color(self.syntax.ascii_text));
                });
            }
        });

        if let Some(req) = select_request {
            if let Some((addr, buf)) = req {
                self.jump_to(addr);
                self.scroll_to_evidence = false;
                self.hex_selected_addr = Some(addr);
                self.hex_edit_buffer = buf;
                self.hex_edit_focus = true;
            } else {
                self.hex_selected_addr = None;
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
    fn draw_global_variables_panel(&self, ui: &mut egui::Ui) -> Option<u64> {
        let project = self.project.as_ref()?;
        if project.struct_overlays.is_empty() {
            return None;
        }
        let mut jump = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("Globals:")
                    .size(10.0)
                    .color(egui::Color32::GRAY),
            );
            for overlay in &project.struct_overlays {
                let chip = format!("{} @ 0x{:X}", overlay.label, overlay.address);
                if ui.small_button(chip).clicked() {
                    jump = Some(overlay.address);
                }
            }
        });
        ui.separator();
        jump
    }
}
