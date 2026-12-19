use eframe::egui;
use std::ops::RangeInclusive;

use super::OverlayFieldRange;
use crate::theme::SyntaxColors;

pub(super) struct Grid {
    pub stride: usize,
    pub height: f32,
    pub font: egui::FontId,
    digits: usize,
    cell: f32,
    left: f32,
    ascii: f32,
    width: f32,
}

pub(super) struct Row<'a> {
    pub address: u64,
    pub data: &'a [u8],
    pub cursor: u64,
    pub selection: &'a RangeInclusive<u64>,
    pub editing: Option<u64>,
    pub overlays: &'a [OverlayFieldRange],
    pub syntax: &'a SyntaxColors,
}

#[derive(Default)]
pub(super) struct Interaction {
    pub editor: Option<egui::Rect>,
    pub click: Option<(u64, bool)>,
    pub drag: Option<(u64, u64)>,
}

impl Grid {
    pub fn new(ui: &egui::Ui, last: u64) -> Self {
        let digits = format!("{last:08X}").len();
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let glyph = ui
            .painter()
            .layout_no_wrap("0".into(), font.clone(), ui.visuals().text_color())
            .size()
            .x
            .ceil();
        let cell = 2.0 * glyph + 10.0;
        let left = digits as f32 * glyph + 18.0;
        let stride = [16, 8, 4]
            .into_iter()
            .find(|&n| left + 36.0 + n as f32 * (cell + glyph) <= ui.available_width())
            .unwrap_or(4);
        let ascii = left + stride as f32 * cell + if stride == 16 { 20.0 } else { 12.0 };
        Self {
            stride,
            height: super::super::code_row_height(ui),
            font,
            digits,
            cell,
            left,
            ascii,
            width: ascii + glyph * stride as f32 + 4.0,
        }
    }

    fn hex_rect(&self, row: egui::Rect, i: usize) -> egui::Rect {
        let x = self.left + i as f32 * self.cell + if i >= 8 { 8.0 } else { 0.0 };
        egui::Rect::from_min_size(
            row.min + egui::vec2(x, 0.0),
            egui::vec2(self.cell, self.height),
        )
    }

    pub fn header(&self, ui: &mut egui::Ui, cursor: usize, syntax: &SyntaxColors) {
        let (row, _) =
            ui.allocate_exact_size(egui::vec2(self.width, self.height), egui::Sense::hover());
        let text = |x, label| {
            ui.painter().text(
                row.left_center() + egui::vec2(x, 0.0),
                egui::Align2::LEFT_CENTER,
                label,
                self.font.clone(),
                syntax.text_dim,
            );
        };
        text(4.0, "Address");
        text(self.ascii, "ASCII");
        for i in 0..self.stride {
            let color = if cursor % self.stride == i {
                syntax.link
            } else {
                syntax.text_dim
            };
            ui.painter().text(
                self.hex_rect(row, i).center(),
                egui::Align2::CENTER_CENTER,
                format!("{i:02X}"),
                self.font.clone(),
                color,
            );
        }
    }

    pub fn row(&self, ui: &mut egui::Ui, row: Row<'_>, interaction: &mut Interaction) {
        let (rect, response) = ui.allocate_exact_size(
            egui::vec2(self.width, self.height),
            egui::Sense::click_and_drag(),
        );
        let syntax = row.syntax;
        let painter = ui.painter();
        if (row.address..row.address + row.data.len() as u64).contains(&row.cursor) {
            painter.rect_filled(rect, 2.0, syntax.selection_bg.gamma_multiply(0.35));
        }
        let address = format!("{:0width$X}", row.address, width = self.digits);
        painter.text(
            rect.left_center() + egui::vec2(4.0, 0.0),
            egui::Align2::LEFT_CENTER,
            address,
            self.font.clone(),
            syntax.address,
        );
        let ascii: String = row
            .data
            .iter()
            .map(|&b| {
                if (32..=126).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let galley = painter.layout_no_wrap(ascii, self.font.clone(), syntax.ascii_text);
        let ascii_origin = rect.left_center() + egui::vec2(self.ascii, -galley.size().y / 2.0);
        let ascii_x =
            |i| ascii_origin.x + galley.pos_from_cursor(egui::text::CCursor::new(i)).left();
        let ascii_rect =
            |i| egui::Rect::from_x_y_ranges(ascii_x(i)..=ascii_x(i + 1), rect.y_range());
        let hit = |pos: egui::Pos2| {
            if !rect.contains(pos) {
                return None;
            }
            (0..row.data.len()).find_map(|i| {
                let hex = self.hex_rect(rect, i).contains(pos);
                (hex || ascii_rect(i).contains(pos)).then_some((row.address + i as u64, hex))
            })
        };
        let hover = ui
            .input(|i| i.pointer.hover_pos())
            .filter(|&p| ui.clip_rect().contains(p))
            .and_then(hit);
        if response.clicked() {
            interaction.click = hover;
        }
        if response.drag_started()
            && let Some((origin, _)) = ui.input(|i| i.pointer.press_origin()).and_then(hit)
        {
            interaction.drag = Some((origin, origin));
        }
        if let Some((addr, _)) = hover {
            if let Some((_, end)) = &mut interaction.drag {
                *end = addr;
            }
            response
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_ui(|ui| {
                    ui.monospace(format!(
                        "{addr:08X}    0x{:02X}",
                        row.data[(addr - row.address) as usize]
                    ));
                    if let Some(ov) = row
                        .overlays
                        .iter()
                        .find(|r| (r.start..r.end).contains(&addr))
                    {
                        ui.label(format!(
                            "{}::{}  (0x{:X}..0x{:X})",
                            ov.label, ov.field_name, ov.start, ov.end
                        ));
                    }
                });
        }
        for (i, &byte) in row.data.iter().enumerate() {
            let addr = row.address + i as u64;
            let hex = self.hex_rect(rect, i);
            let ascii = ascii_rect(i);
            let selected = row.selection.contains(&addr);
            let hovered = hover.is_some_and(|(a, _)| a == addr);
            let fill = if selected {
                Some(super::selection_fill(syntax))
            } else if hovered {
                Some(ui.visuals().widgets.hovered.weak_bg_fill)
            } else {
                row.overlays
                    .iter()
                    .find(|r| (r.start..r.end).contains(&addr))
                    .map(|r| r.tint)
            };
            for cell in [hex, ascii] {
                if let Some(fill) = fill {
                    painter.rect_filled(cell, 0.0, fill);
                }
                if addr == row.cursor || hovered {
                    painter.rect_stroke(
                        cell,
                        2.0,
                        egui::Stroke::new(1.0, syntax.link),
                        egui::StrokeKind::Inside,
                    );
                }
            }
            if row.editing == Some(addr) {
                interaction.editor = Some(hex);
            } else {
                let color = if byte == 0 && !selected {
                    syntax.bytes
                } else {
                    syntax.text
                };
                painter.text(
                    hex.center(),
                    egui::Align2::CENTER_CENTER,
                    format!("{byte:02X}"),
                    self.font.clone(),
                    color,
                );
            }
        }
        painter.galley(ascii_origin, galley, syntax.ascii_text);
    }
}
