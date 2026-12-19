use eframe::egui;

use crate::app::{SleuthreApp, Tab};

impl SleuthreApp {
    pub(crate) fn show_imports(&mut self, ui: &mut egui::Ui) {
        let project = match &self.project {
            Some(p) => p,
            None => {
                ui.label("No binary loaded");
                return;
            }
        };

        ui.horizontal_wrapped(|ui| {
            ui.label("Filter:");
            ui.add(egui::TextEdit::singleline(&mut self.import_filter).desired_width(165.0));
            let imports = project.imports.len();
            let libraries = project.libraries.len();
            ui.label(format!(
                "{imports} {}",
                if imports == 1 { "import" } else { "imports" }
            ));
            if libraries > 0 {
                ui.label(format!(
                    "from {libraries} {}",
                    if libraries == 1 {
                        "library"
                    } else {
                        "libraries"
                    }
                ));
            }
        });
        ui.separator();

        let address_width = 92.0;
        let remaining = (ui.available_width() - 115.0).max(0.0);
        let name_width = remaining * 0.58;
        let library_width = remaining - name_width;
        super::column_header(
            ui,
            &[
                ("Address", address_width),
                ("Name", name_width),
                ("Library", library_width),
            ],
        );

        let mut jump_to = None;

        let filter_lower = self.import_filter.to_lowercase();
        let filtered: Vec<usize> = project
            .imports
            .iter()
            .enumerate()
            .filter(|(_, imp)| {
                filter_lower.is_empty()
                    || imp.name.to_lowercase().contains(&filter_lower)
                    || imp.library.to_lowercase().contains(&filter_lower)
            })
            .map(|(i, _)| i)
            .collect();

        let row_height = super::code_row_height(ui);
        let total = filtered.len();
        if total == 0 {
            ui.label(if filter_lower.is_empty() {
                "No imports found."
            } else {
                "No matching imports."
            });
            return;
        }
        egui::ScrollArea::vertical().show_rows(ui, row_height, total, |ui, range| {
            for &idx in &filtered[range] {
                let imp = &project.imports[idx];
                ui.horizontal(|ui| {
                    let address = super::column(
                        ui,
                        address_width,
                        egui::RichText::new(format!("{:08X}", imp.address)).color(self.syntax.link),
                        true,
                    )
                    .on_hover_text(format!("Open {:#X} in Disassembly", imp.address));
                    let name = super::column(
                        ui,
                        name_width,
                        egui::RichText::new(&imp.name).color(self.syntax.text),
                        true,
                    );
                    super::column(
                        ui,
                        library_width,
                        egui::RichText::new(&imp.library).color(self.syntax.text_dim),
                        false,
                    );
                    if address.clicked() || name.clicked() {
                        jump_to = Some(imp.address);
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
