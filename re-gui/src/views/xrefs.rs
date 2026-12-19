use eframe::egui;
use re_core::analysis::xrefs::XrefType;

use crate::app::SleuthreApp;

impl SleuthreApp {
    /// Address-level references, including data targets and instructions within a function.
    pub(crate) fn show_xref_dialog(&mut self, ctx: &egui::Context) {
        let (Some(addr), Some(project)) = (self.xref_address, &self.project) else {
            return;
        };
        let mut destination = None;
        let mut open = true;
        let incoming = project
            .xrefs
            .to_address_xrefs
            .get(&addr)
            .map_or(&[][..], Vec::as_slice);
        let outgoing = project
            .xrefs
            .from_address_xrefs
            .get(&addr)
            .map_or(&[][..], Vec::as_slice);
        egui::Window::new(format!("References · {addr:08X}"))
            .id(egui::Id::unique("instruction_xrefs"))
            .default_width(430.0)
            .default_pos(ctx.content_rect().center() - egui::vec2(215.0, 60.0))
            .open(&mut open)
            .show(ctx, |ui| {
                if let Some(label) = self.address_index.location(project, addr) {
                    ui.label(egui::RichText::new(label).color(self.syntax.label));
                }
                if incoming.is_empty() && outgoing.is_empty() {
                    ui.weak("No references at this address.");
                }
                for (title, refs, inward) in
                    [("Incoming", incoming, true), ("Outgoing", outgoing, false)]
                {
                    if refs.is_empty() {
                        continue;
                    }
                    ui.strong(format!("{title} ({})", refs.len()));
                    let height = super::code_row_height(ui);
                    egui::ScrollArea::vertical()
                        .id_salt((addr, inward))
                        .max_height(180.0)
                        .show_rows(ui, height, refs.len(), |ui, range| {
                            for xref in &refs[range] {
                                let other = if inward {
                                    xref.from_address
                                } else {
                                    xref.to_address
                                };
                                let kind = xref.xref_type;
                                let mapped = project.memory_map.contains_address(other);
                                let label = if mapped {
                                    self.address_index
                                        .location(project, other)
                                        .unwrap_or_default()
                                } else {
                                    "Unmapped".into()
                                };
                                let mut row = egui::text::LayoutJob::default();
                                let font = egui::TextStyle::Monospace.resolve(ui.style());
                                row.append(
                                    &format!("{other:08X}  "),
                                    0.0,
                                    egui::TextFormat::simple(font.clone(), self.syntax.link),
                                );
                                row.append(
                                    &format!("{:<7} ", xref_type_label(kind)),
                                    0.0,
                                    egui::TextFormat::simple(
                                        font.clone(),
                                        xref_type_color(kind, &self.syntax),
                                    ),
                                );
                                row.append(
                                    &label,
                                    0.0,
                                    egui::TextFormat::simple(font, self.syntax.text),
                                );
                                let button = egui::Button::new((row, egui::Atom::grow()))
                                    .min_size(egui::vec2(ui.available_width(), height))
                                    .truncate();
                                if ui
                                    .add_enabled(mapped, button)
                                    .on_hover_ui(|ui| {
                                        self.address_index.show(
                                            ui,
                                            project,
                                            self.disasm.as_ref(),
                                            &self.syntax,
                                            other,
                                        );
                                    })
                                    .clicked()
                                {
                                    destination = Some(other);
                                }
                            }
                        });
                }
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    self.xref_address = None;
                }
            });
        if let Some(other) = destination {
            self.focus_or_open_tab(crate::app::Tab::Disassembly);
            self.follow_reference(addr, other);
            self.xref_address = None;
        } else if !open {
            self.xref_address = None;
        }
    }

    pub(crate) fn show_xrefs(&mut self, ui: &mut egui::Ui) {
        let (project, current_addr) = match &self.project {
            Some(p) => (p, self.cursor()),
            None => {
                ui.label("No binary loaded.");
                return;
            }
        };

        let func_info = self
            .function_at_cursor()
            .and_then(|entry| project.functions.functions.get(&entry))
            .map(|f| (f.start_address, f.name.clone()));

        let (func_addr, func_name) =
            func_info.unwrap_or((current_addr, format!("0x{:X}", current_addr)));

        ui.horizontal(|ui| {
            ui.heading(format!("Cross References: {}", func_name));
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(format!("0x{:X}", func_addr))
                    .monospace()
                    .color(self.syntax.address),
            );
        });
        ui.separator();

        // Filter
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.add(
                egui::TextEdit::singleline(&mut self.xref_filter)
                    .desired_width(200.0)
                    .hint_text("Filter by address, name, or type..."),
            );
        });
        ui.separator();

        let filter_lower = self.xref_filter.to_lowercase();
        let mut jump_to = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            // === Xrefs TO this function (callers / incoming) ===
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("Incoming (xrefs to this address)")
                    .strong()
                    .color(self.syntax.label),
            );
            ui.separator();

            let xrefs_to = project.xrefs.to_address_xrefs.get(&func_addr);
            let to_count = xrefs_to.map(|v| v.len()).unwrap_or(0);

            if to_count == 0 {
                ui.label(
                    egui::RichText::new("  No incoming references").color(self.syntax.text_dim),
                );
            } else {
                egui::Grid::new("xrefs_to_grid")
                    .striped(true)
                    .min_col_width(60.0)
                    .show(ui, |ui| {
                        // Header
                        ui.label(egui::RichText::new("From").strong().size(11.0));
                        ui.label(egui::RichText::new("Type").strong().size(11.0));
                        ui.label(egui::RichText::new("Function").strong().size(11.0));
                        ui.end_row();

                        for xref in xrefs_to.unwrap() {
                            let type_str = xref_type_label(xref.xref_type);
                            let caller_name = project
                                .functions
                                .functions
                                .range(..=xref.from_address)
                                .next_back()
                                .map(|(_, f)| f.name.as_str())
                                .unwrap_or("unknown");

                            // Apply filter
                            if !filter_lower.is_empty() {
                                let addr_str = format!("{:08X}", xref.from_address).to_lowercase();
                                let matches = addr_str.contains(&filter_lower)
                                    || type_str.to_lowercase().contains(&filter_lower)
                                    || caller_name.to_lowercase().contains(&filter_lower);
                                if !matches {
                                    continue;
                                }
                            }

                            let type_color = xref_type_color(xref.xref_type, &self.syntax);

                            if ui
                                .add(
                                    egui::Label::new(
                                        egui::RichText::new(format!("{:08X}", xref.from_address))
                                            .monospace()
                                            .color(self.syntax.link),
                                    )
                                    .sense(egui::Sense::click()),
                                )
                                .clicked()
                            {
                                jump_to = Some(xref.from_address);
                            }
                            ui.label(egui::RichText::new(type_str).color(type_color).size(11.0));
                            ui.label(egui::RichText::new(caller_name).size(11.0));
                            ui.end_row();
                        }
                    });
            }

            ui.add_space(12.0);

            // === Xrefs FROM this function (callees / outgoing) ===
            ui.label(
                egui::RichText::new("Outgoing (xrefs from this address)")
                    .strong()
                    .color(self.syntax.label),
            );
            ui.separator();

            let xrefs_from = project.xrefs.from_address_xrefs.get(&func_addr);
            let from_count = xrefs_from.map(|v| v.len()).unwrap_or(0);

            if from_count == 0 {
                // Also check all instructions within the function range
                let mut all_outgoing: Vec<&re_core::analysis::xrefs::Xref> = Vec::new();
                if let Some(func) = project.functions.functions.get(&func_addr) {
                    let end = func.end_address.unwrap_or(func.start_address + 0x100);
                    for (&from_addr, xrefs) in &project.xrefs.from_address_xrefs {
                        if from_addr >= func_addr && from_addr < end {
                            all_outgoing.extend(xrefs.iter());
                        }
                    }
                }

                if all_outgoing.is_empty() {
                    ui.label(
                        egui::RichText::new("  No outgoing references").color(self.syntax.text_dim),
                    );
                } else {
                    egui::Grid::new("xrefs_from_func_grid")
                        .striped(true)
                        .min_col_width(60.0)
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new("From").strong().size(11.0));
                            ui.label(egui::RichText::new("To").strong().size(11.0));
                            ui.label(egui::RichText::new("Type").strong().size(11.0));
                            ui.label(egui::RichText::new("Target").strong().size(11.0));
                            ui.end_row();

                            for xref in &all_outgoing {
                                let type_str = xref_type_label(xref.xref_type);
                                let target_name = resolve_name(project, xref.to_address);

                                if !filter_lower.is_empty() {
                                    let matches = format!("{:08X}", xref.to_address)
                                        .to_lowercase()
                                        .contains(&filter_lower)
                                        || type_str.to_lowercase().contains(&filter_lower)
                                        || target_name.to_lowercase().contains(&filter_lower);
                                    if !matches {
                                        continue;
                                    }
                                }

                                let type_color = xref_type_color(xref.xref_type, &self.syntax);

                                ui.monospace(
                                    egui::RichText::new(format!("{:08X}", xref.from_address))
                                        .size(11.0)
                                        .color(self.syntax.address),
                                );
                                if ui
                                    .add(
                                        egui::Label::new(
                                            egui::RichText::new(format!("{:08X}", xref.to_address))
                                                .monospace()
                                                .color(self.syntax.link),
                                        )
                                        .sense(egui::Sense::click()),
                                    )
                                    .clicked()
                                {
                                    jump_to = Some(xref.to_address);
                                }
                                ui.label(
                                    egui::RichText::new(type_str).color(type_color).size(11.0),
                                );
                                ui.label(egui::RichText::new(&target_name).size(11.0));
                                ui.end_row();
                            }
                        });
                }
            } else {
                egui::Grid::new("xrefs_from_grid")
                    .striped(true)
                    .min_col_width(60.0)
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new("To").strong().size(11.0));
                        ui.label(egui::RichText::new("Type").strong().size(11.0));
                        ui.label(egui::RichText::new("Target").strong().size(11.0));
                        ui.end_row();

                        for xref in xrefs_from.unwrap() {
                            let type_str = xref_type_label(xref.xref_type);
                            let target_name = resolve_name(project, xref.to_address);

                            if !filter_lower.is_empty() {
                                let matches = format!("{:08X}", xref.to_address)
                                    .to_lowercase()
                                    .contains(&filter_lower)
                                    || type_str.to_lowercase().contains(&filter_lower)
                                    || target_name.to_lowercase().contains(&filter_lower);
                                if !matches {
                                    continue;
                                }
                            }

                            let type_color = xref_type_color(xref.xref_type, &self.syntax);

                            if ui
                                .add(
                                    egui::Label::new(
                                        egui::RichText::new(format!("{:08X}", xref.to_address))
                                            .monospace()
                                            .color(self.syntax.link),
                                    )
                                    .sense(egui::Sense::click()),
                                )
                                .clicked()
                            {
                                jump_to = Some(xref.to_address);
                            }
                            ui.label(egui::RichText::new(type_str).color(type_color).size(11.0));
                            ui.label(egui::RichText::new(&target_name).size(11.0));
                            ui.end_row();
                        }
                    });
            }

            ui.add_space(12.0);

            // Summary
            ui.separator();
            let total_to = xrefs_to.map(|v| v.len()).unwrap_or(0);
            let total_from = xrefs_from.map(|v| v.len()).unwrap_or(0);
            ui.label(
                egui::RichText::new(format!(
                    "{} incoming, {} outgoing references",
                    total_to, total_from,
                ))
                .size(11.0)
                .color(self.syntax.text_dim),
            );
        });

        if let Some(addr) = jump_to {
            self.follow_reference(current_addr, addr);
        }
    }
}

fn xref_type_label(t: XrefType) -> &'static str {
    match t {
        XrefType::Call => "Call",
        XrefType::Jump => "Jump",
        XrefType::DataRead => "Read",
        XrefType::DataWrite => "Write",
        XrefType::StringRef => "String",
    }
}

fn xref_type_color(t: XrefType, syntax: &crate::theme::SyntaxColors) -> egui::Color32 {
    match t {
        XrefType::Call => syntax.keyword,
        XrefType::Jump => syntax.mnemonic,
        XrefType::DataRead => syntax.number,
        XrefType::DataWrite => syntax.string,
        XrefType::StringRef => syntax.comment,
    }
}

fn resolve_name(project: &re_core::project::Project, addr: u64) -> String {
    // Check functions
    if let Some(func) = project.functions.functions.get(&addr) {
        return func.name.clone();
    }
    // Check imports
    for imp in &project.imports {
        if imp.address == addr {
            return format!("{} [import]", imp.name);
        }
    }
    // Check exports
    for exp in &project.exports {
        if exp.address == addr {
            return format!("{} [export]", exp.name);
        }
    }
    // Check strings
    for s in &project.strings.strings {
        if s.address == addr {
            let truncated: String = s.value.chars().take(40).collect();
            return format!("\"{}\"", truncated);
        }
    }
    format!("0x{:X}", addr)
}
