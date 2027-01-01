use eframe::egui;

use crate::app::{CodeComparison, SleuthreApp, Tab};

const DISASM_CACHE_SIZE: usize = 2000;

impl SleuthreApp {
    /// Ensure the disasm cache contains instructions starting from current_address.
    /// Only re-disassembles when the base address changes.
    fn ensure_disasm_cache(&mut self) {
        if self.disasm_cache_base == self.current_address && !self.disasm_cache.is_empty() {
            return;
        }
        self.disasm_cache.clear();
        let (project, disasm) = match (&self.project, &self.disasm) {
            (Some(p), Some(d)) => (p, d),
            _ => return,
        };
        self.disasm_error = None;
        let address = self.current_address;
        let size = project.memory_map.segment_at(address).and_then(|segment| {
            let offset = usize::try_from(address.checked_sub(segment.start)?).ok()?;
            segment.data.len().checked_sub(offset)
        });
        match size {
            None => self.disasm_error = Some(format!("Address {address:#x} is unmapped.")),
            Some(size) => {
                match project.listing_instructions(disasm, address, size.min(DISASM_CACHE_SIZE)) {
                    Ok(insns) => self.disasm_cache = insns,
                    Err(e) => self.disasm_error = Some(format!("Cannot decode {address:#x}: {e}")),
                }
            }
        }
        self.disasm_cache_base = self.current_address;
    }

    pub(crate) fn show_disassembly(&mut self, ui: &mut egui::Ui, linked: bool) {
        if self.project.is_none() {
            self.show_welcome(ui);
            return;
        }
        if self.disasm.is_none() {
            ui.label("Disassembly is unavailable for this architecture.");
            return;
        }

        let cursor = self.cursor();
        let entry = self.function_at_cursor();
        if let Some(addr) = self.comment_address
            && self.active_tab == Tab::Disassembly
        {
            self.comment_editor(ui, addr);
            ui.separator();
        } else if let Some(project) = &self.project {
            let executable = project.memory_map.is_executable(cursor);
            let segment = project.memory_map.segment_at(cursor);
            ui.horizontal(|ui| {
                let width = ui.available_width();
                if ui
                    .button(
                        egui::RichText::new(format!("{cursor:08X}"))
                            .monospace()
                            .color(self.syntax.link),
                    )
                    .on_hover_text("Copy address")
                    .clicked()
                {
                    ui.ctx().copy_text(format!("{cursor:#X}"));
                }
                let location = if let Some(start) = entry
                    && let Some(f) = project.functions.functions.get(&start)
                {
                    if cursor == start {
                        f.name.clone()
                    } else {
                        format!("{} + {:#x}", f.name, cursor - start)
                    }
                } else {
                    segment.map_or_else(|| "Unmapped".into(), |s| s.name.clone())
                };
                let show_actions = width >= 480.0 && executable;
                let show_compare = !linked && width >= 590.0 && executable;
                let reserved = if show_compare {
                    300.0
                } else if show_actions {
                    212.0
                } else {
                    58.0
                };
                ui.allocate_ui_with_layout(
                    egui::vec2((ui.available_width() - reserved).max(24.0), 22.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&location).color(self.syntax.label),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&location);
                    },
                );
                if segment.is_some() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button("Hex")
                            .on_hover_text("Show bytes at the selection")
                            .clicked()
                        {
                            self.deferred_tab = Some(Tab::HexView);
                        }
                        if show_compare
                            && ui
                                .button("Compare")
                                .on_hover_text("Compare with pseudocode · Shift+F5")
                                .clicked()
                        {
                            self.compare_requested = Some(CodeComparison::Pair);
                        }
                        if show_actions {
                            if ui
                                .button("Pseudocode")
                                .on_hover_text("Decompile function · F5")
                                .clicked()
                            {
                                self.trigger_decompile = true;
                            }
                            if ui
                                .button("Graph")
                                .on_hover_text("Switch to graph · Space")
                                .clicked()
                            {
                                self.deferred_tab = Some(Tab::Graph);
                            }
                        }
                    });
                }
            });
            ui.separator();
            if segment.is_some() && !executable {
                ui.strong("Data segment");
                self.address_index
                    .show(ui, project, None, &self.syntax, cursor);
                ui.separator();
            }
        }
        let moved = self.disasm_cache_base != self.current_address;
        self.ensure_disasm_cache();

        let total_rows = self.disasm_cache.len();
        if total_rows == 0 {
            ui.label(
                self.disasm_error
                    .as_deref()
                    .unwrap_or("No instructions decoded at this address."),
            );
            if let Some(p) = &self.project
                && p.memory_map.contains_address(cursor)
                && ui.button("Edit listing…").clicked()
            {
                self.listing_dialog =
                    Some(crate::dialogs::listing::ListingDialog::new(p, cursor, 1));
            }
            if ui.button("Inspect bytes in Hex View").clicked() {
                self.deferred_tab = Some(crate::app::Tab::HexView);
            }
            return;
        }

        let mut selection = None;
        let mut follow = None;
        let mut rename = None;
        let mut comment = None;
        let project = self
            .project
            .as_ref()
            .expect("project presence checked at the top of show_disassembly");

        let row_height = super::code_row_height(ui);
        let mut scroll = egui::ScrollArea::vertical();
        let reveal = std::mem::take(&mut self.reveal_disassembly);
        if moved {
            scroll = scroll.vertical_scroll_offset(0.0);
        }
        scroll.show_rows(ui, row_height, total_rows, |ui, range| {
            if reveal
                && let Ok(index) = self
                    .disasm_cache
                    .binary_search_by_key(&cursor, |i| i.address)
            {
                let step = row_height + ui.spacing().item_spacing.y;
                let y = ui.max_rect().top() + (index as f32 - range.start as f32) * step;
                let rect = egui::Rect::from_min_size(
                    egui::pos2(ui.max_rect().left(), y),
                    egui::vec2(1.0, row_height),
                );
                if rect.top() < ui.clip_rect().top() + 2.0
                    || rect.bottom() > ui.clip_rect().bottom() - 2.0
                {
                    ui.scroll_to_rect(rect, Some(egui::Align::Center));
                }
            }
            for i in range {
                let insn = &self.disasm_cache[i];
                let addr = insn.address;
                let selected = self.focused_address.unwrap_or(self.current_address) == addr;
                let full_bytes = insn
                    .bytes
                    .iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let mut row = egui::text::LayoutJob::default();
                let font = egui::TextStyle::Monospace.resolve(ui.style());
                let mut append = |text: &str, color| {
                    row.append(text, 0.0, egui::TextFormat::simple(font.clone(), color));
                };
                let target = super::preview::target(project, addr);
                let mnemonic_color = self.syntax.mnemonic_color(insn);
                let name = target.and_then(|to| self.address_index.label(project, to));
                append(
                    &format!("{addr:08X}  "),
                    if selected {
                        self.syntax.link
                    } else {
                        self.syntax.address
                    },
                );
                if ui.available_width() >= 680.0 {
                    // On medium panels leave room for the resolved name beside the operand.
                    let width = if ui.available_width() < 840.0 { 12 } else { 18 };
                    if full_bytes.len() > width {
                        append(
                            &format!("{}… ", &full_bytes[..width - 1]),
                            self.syntax.bytes,
                        );
                    } else {
                        append(&format!("{full_bytes:<width$} "), self.syntax.bytes);
                    }
                }
                append(&format!("{:<7} ", insn.mnemonic), mnemonic_color);
                super::operands::append(
                    &insn.op_str,
                    project.arch,
                    &self.syntax,
                    target.is_some(),
                    &mut append,
                );
                if let Some(to) = target {
                    if let Some(name) = &name {
                        append(
                            &format!("  → {}", crate::layout::truncate_str(name, 60)),
                            self.syntax.label,
                        );
                    } else if !insn.op_str.starts_with("0x") {
                        append(&format!("  → {to:08X}"), self.syntax.link);
                    }
                }
                let width = ui.available_width();
                let (mut slot, row_area) =
                    ui.allocate_exact_size(egui::vec2(width, row_height), egui::Sense::hover());
                if reference_button(ui, &mut slot, project, addr, self.syntax.link) {
                    selection = Some(addr);
                    self.xref_address = Some(addr);
                }
                if comment_button(
                    ui,
                    &mut slot,
                    width,
                    project.comments().get(&addr).map(String::as_str),
                    selected || row_area.contains_pointer(),
                    &self.syntax,
                ) && self.comment_address.is_none()
                {
                    selection = Some(addr);
                    comment = Some(addr);
                }
                let mut button = egui::Button::selectable(selected, (row, egui::Atom::grow()))
                    .min_size(slot.size())
                    .truncate();
                if selected {
                    button = button
                        .fill(self.syntax.selection_bg)
                        .stroke(egui::Stroke::NONE);
                }
                let response = ui.place(slot, button);
                if selected {
                    ui.painter().vline(
                        response.rect.left() + 1.0,
                        response.rect.y_range(),
                        egui::Stroke::new(3.0, self.syntax.link),
                    );
                }
                if response.double_clicked()
                    && let Some(to) = target
                {
                    follow = Some((addr, to));
                }
                if response.clicked() || response.secondary_clicked() {
                    selection = Some(addr);
                }
                let response = response.on_hover_ui(|ui| {
                    ui.monospace(format!("{addr:08X}  {full_bytes}"));
                    ui.monospace(format!("{} {}", insn.mnemonic, insn.op_str));
                    if let Some(comment) = project.comments().get(&addr) {
                        ui.label(comment);
                    }
                    if let Some(to) = target {
                        ui.separator();
                        self.address_index.show(
                            ui,
                            project,
                            self.disasm.as_ref(),
                            &self.syntax,
                            to,
                        );
                        ui.weak("Double-click or press Enter to follow");
                    }
                });

                response.context_menu(|ui| {
                    if let Some(to) = target
                        && ui.button(format!("Follow {to:08X}  (Enter)")).clicked()
                    {
                        follow = Some((addr, to));
                        ui.close();
                    }
                    if ui.button("Edit listing…").clicked() {
                        self.listing_dialog = Some(crate::dialogs::listing::ListingDialog::new(
                            project,
                            addr,
                            insn.bytes.len(),
                        ));
                        ui.close();
                    }
                    if ui.button("Copy instruction bytes").clicked() {
                        ui.ctx().copy_text(full_bytes.clone());
                        ui.close();
                    }
                    if ui.button("Rename (N)").clicked() {
                        rename = Some(addr);
                        ui.close();
                    }
                    if ui.button("Comment (;)").clicked() {
                        comment = Some(addr);
                        ui.close();
                    }
                    if ui.button("Xrefs (X)").clicked() {
                        self.xref_address = Some(addr);
                        ui.close();
                    }
                    if ui.button("Decompile (F5)").clicked() {
                        self.focused_address = Some(addr);
                        self.trigger_decompile = true;
                        ui.close();
                    }
                    if ui.button("Show Inference Evidence").clicked() {
                        // Pre-filter the panel to the function containing this
                        // instruction (fall back to the raw address).
                        self.inference_filter = project
                            .functions
                            .find_function_containing(addr)
                            .map(|start| format!("{:x}", start))
                            .unwrap_or_else(|| format!("{:x}", addr));
                        self.trigger_inference_view = true;
                        ui.close();
                    }
                    // Debugger integrations only appear when a remote is
                    // connected — keeps the menu uncluttered for static-only
                    // sessions. We can't borrow `self` mutably here (the
                    // outer scroll closure already holds it), so we defer the
                    // intent into a flag the post-closure handler reads.
                    if self.debugger_remote.is_some() {
                        ui.separator();
                        if ui.button("Set Breakpoint Here").clicked() {
                            self.pending_bp_set = Some((addr, false));
                            ui.close();
                        }
                        if ui.button("Set Hardware BP Here").clicked() {
                            self.pending_bp_set = Some((addr, true));
                            ui.close();
                        }
                    }
                });
            }
        });

        if let Some(address) = selection {
            self.select_instruction(address);
            ui.ctx().request_repaint();
        }
        if let Some((origin, to)) = follow {
            self.follow_reference(origin, to);
        }
        if let Some(addr) = rename {
            self.open_rename(addr);
        }
        if let Some(addr) = comment {
            self.open_comment(addr);
        }
        if let Some((addr, hardware)) = self.pending_bp_set.take() {
            self.debugger_bp_input = format!("0x{:x}", addr);
            self.debugger_set_breakpoint(hardware);
        }
    }
}

fn trailing(slot: &mut egui::Rect, width: f32) -> egui::Rect {
    let mut right = *slot;
    right.min.x = slot.right() - width;
    slot.max.x = right.left() - 4.0;
    right
}

fn reference_button(
    ui: &mut egui::Ui,
    slot: &mut egui::Rect,
    project: &re_core::project::Project,
    addr: u64,
    color: egui::Color32,
) -> bool {
    let incoming = project
        .xrefs
        .to_address_xrefs
        .get(&addr)
        .map_or(0, Vec::len);
    let outgoing = project
        .xrefs
        .from_address_xrefs
        .get(&addr)
        .map_or(0, Vec::len);
    if incoming + outgoing == 0 || slot.width() <= 220.0 {
        return false;
    }
    let label = match (incoming, outgoing) {
        _ if slot.width() < 470.0 => format!("X {}", incoming + outgoing),
        (0, n) => format!("{n} out"),
        (n, 0) => format!("{n} in"),
        (a, b) => format!("{a} in · {b} out"),
    };
    let size = (label.chars().count() as f32 * 7.0 + 14.0).min(slot.width() * 0.24);
    let button = egui::Button::new(egui::RichText::new(label).size(12.0).color(color)).truncate();
    ui.place(trailing(slot, size), button)
        .on_hover_text(format!(
            "{incoming} incoming · {outgoing} outgoing\nShow references for {addr:08X} (X)"
        ))
        .clicked()
}

fn comment_button(
    ui: &mut egui::Ui,
    slot: &mut egui::Rect,
    width: f32,
    note: Option<&str>,
    active: bool,
    syntax: &crate::theme::SyntaxColors,
) -> bool {
    if width <= 275.0 {
        return false;
    }
    // Reserve the same space before and after selection so a double-click
    // stays on the same instruction even when the comment action appears.
    let compact = width < 650.0;
    let size = if compact {
        25.0
    } else if note.is_some() {
        (width * 0.25).min(300.0)
    } else {
        82.0
    };
    let rect = trailing(slot, size);
    if !active && note.is_none() {
        ui.place(rect, egui::Label::new(""));
        return false;
    }
    let text = if compact {
        ";".to_owned()
    } else if let Some(note) = note {
        format!(
            "; {}",
            crate::layout::truncate_str(note, 64).replace(['\n', '\r'], " ")
        )
    } else {
        "; Comment".to_owned()
    };
    let color = if note.is_some() {
        syntax.comment
    } else {
        syntax.text_dim
    };
    let button = egui::Button::new(egui::RichText::new(text).monospace().color(color))
        .frame(false)
        .truncate();
    ui.place(rect, button)
        .on_hover_ui(|ui| {
            if let Some(note) = note {
                ui.label(crate::layout::truncate_str(note, 200));
                ui.weak("Edit comment (;)");
            } else {
                ui.label("Add comment (;)");
            }
        })
        .clicked()
}
