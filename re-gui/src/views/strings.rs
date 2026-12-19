use eframe::egui;
use re_core::analysis::strings::StringEncoding;

use crate::app::{SleuthreApp, Tab};

impl SleuthreApp {
    pub(crate) fn show_strings(&mut self, ui: &mut egui::Ui) {
        let project = match &self.project {
            Some(p) => p,
            None => {
                ui.label("No binary loaded");
                return;
            }
        };

        ui.horizontal_wrapped(|ui| {
            ui.label("Filter:");
            ui.add(egui::TextEdit::singleline(&mut self.string_filter).desired_width(165.0));
            ui.label(format!("{} strings", project.strings.strings.len()));
        });
        ui.separator();

        let address_width = 92.0;
        let value_width = (ui.available_width() - 295.0).max(0.0);
        super::column_header(
            ui,
            &[
                ("Address", address_width),
                ("Len", 43.0),
                ("Encoding", 68.0),
                ("Xrefs", 45.0),
                ("Value", value_width),
            ],
        );

        let mut jump_to = None;

        // Pre-filter into index list (cheap — only indices, not clones)
        let filter_lower = self.string_filter.to_lowercase();
        let filtered_indices: Vec<usize> = project
            .strings
            .strings
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                filter_lower.is_empty() || s.value.to_lowercase().contains(&filter_lower)
            })
            .map(|(i, _)| i)
            .collect();

        let row_height = super::code_row_height(ui);
        let total = filtered_indices.len();
        if total == 0 {
            ui.label(if filter_lower.is_empty() {
                "No strings found."
            } else {
                "No matching strings."
            });
            return;
        }
        egui::ScrollArea::vertical().show_rows(ui, row_height, total, |ui, range| {
            for &idx in &filtered_indices[range] {
                let s = &project.strings.strings[idx];

                let enc = match s.encoding {
                    StringEncoding::Ascii => "ASCII",
                    StringEncoding::Utf16Le => "UTF16LE",
                    StringEncoding::Utf16Be => "UTF16BE",
                };

                let xref_count = project
                    .xrefs
                    .to_address_xrefs
                    .get(&s.address)
                    .map(|v| v.len())
                    .unwrap_or(0);

                let display_val = crate::layout::truncate_str(&s.value, 80)
                    .escape_debug()
                    .to_string();
                ui.horizontal(|ui| {
                    let address = super::column(
                        ui,
                        address_width,
                        egui::RichText::new(format!("{:08X}", s.address)).color(self.syntax.link),
                        true,
                    )
                    .on_hover_text(format!("Open {:#X} in Hex View", s.address));
                    super::column(ui, 43.0, egui::RichText::new(s.length.to_string()), false);
                    super::column(ui, 68.0, egui::RichText::new(enc), false);
                    if super::column(
                        ui,
                        45.0,
                        egui::RichText::new(xref_count.to_string()).color(self.syntax.link),
                        true,
                    )
                    .on_hover_text("Show cross-references")
                    .clicked()
                    {
                        self.xref_address = Some(s.address);
                    }
                    let value = super::column(
                        ui,
                        value_width,
                        egui::RichText::new(display_val).color(self.syntax.text),
                        true,
                    )
                    .on_hover_ui(|ui| {
                        ui.monospace(crate::layout::truncate_str(&s.value, 1024));
                    });
                    if address.clicked() || value.clicked() {
                        jump_to = Some(s.address);
                    }
                });
            }
        });

        if let Some(addr) = jump_to {
            self.jump_to(addr);
            self.deferred_tab = Some(Tab::HexView);
        }
    }
}
