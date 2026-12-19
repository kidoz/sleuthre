use eframe::egui;

use crate::app::{SleuthreApp, Tab};

impl SleuthreApp {
    pub(crate) fn show_exports(&mut self, ui: &mut egui::Ui) {
        let project = match &self.project {
            Some(p) => p,
            None => {
                ui.label("No binary loaded");
                return;
            }
        };

        ui.horizontal_wrapped(|ui| {
            ui.label("Filter:");
            ui.add(egui::TextEdit::singleline(&mut self.export_filter).desired_width(165.0));
            ui.label(format!("{} exports", project.exports.len()));
        });
        ui.separator();

        let address_width = 92.0;
        let name_width = (ui.available_width() - 108.0).max(0.0);
        super::column_header(ui, &[("Address", address_width), ("Name", name_width)]);

        let mut jump_to = None;

        let filter_lower = self.export_filter.to_lowercase();
        let filtered: Vec<usize> = project
            .exports
            .iter()
            .enumerate()
            .filter(|(_, exp)| {
                filter_lower.is_empty() || exp.name.to_lowercase().contains(&filter_lower)
            })
            .map(|(i, _)| i)
            .collect();

        let row_height = super::code_row_height(ui);
        let total = filtered.len();
        if total == 0 {
            ui.label(if filter_lower.is_empty() {
                "No exports found."
            } else {
                "No matching exports."
            });
            return;
        }
        egui::ScrollArea::vertical().show_rows(ui, row_height, total, |ui, range| {
            for &idx in &filtered[range] {
                let exp = &project.exports[idx];
                ui.horizontal(|ui| {
                    let address = super::column(
                        ui,
                        address_width,
                        egui::RichText::new(format!("{:08X}", exp.address)).color(self.syntax.link),
                        true,
                    )
                    .on_hover_text(format!("Open {:#X} in Disassembly", exp.address));
                    let name = super::column(
                        ui,
                        name_width,
                        egui::RichText::new(&exp.name).color(self.syntax.text),
                        true,
                    );
                    if address.clicked() || name.clicked() {
                        jump_to = Some(exp.address);
                    }
                });
            }
        });

        if let Some(addr) = jump_to {
            self.jump_to(addr);
            self.deferred_tab = Some(Tab::Disassembly);
        }
    }
}
