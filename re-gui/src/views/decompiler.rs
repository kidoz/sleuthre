use crate::dialogs::pseudocode::PseudocodeDialog;
use eframe::egui;
use re_core::project::ExpressionTarget;

use re_core::il::hlil::{AnnotationKind, DecompiledCode, SourceAnnotation};

use crate::app::{CodeComparison, SleuthreApp, Tab};
use crate::theme::SyntaxColors;

#[derive(Default)]
pub(crate) struct ValueProbe {
    target: Option<(u64, u64, u64)>,
    pub(crate) input: String,
    result: Option<re_core::Result<re_core::il::mlil::ValuePreview>>,
}

impl ValueProbe {
    fn show(
        &mut self,
        ui: &mut egui::Ui,
        project: &re_core::project::Project,
        disasm: &re_core::disasm::Disassembler,
        entry: u64,
        cursor: u64,
    ) -> Option<u64> {
        let target = (entry, cursor, project.edit_generation());
        if self.target != Some(target) {
            *self = Self {
                target: Some(target),
                ..Default::default()
            };
        }
        let mut selected = None;
        let button = ui.button("Value preview");
        egui::Popup::from_toggle_button_response(&button)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .width(360.0)
            .show(|ui| {
                ui.set_max_width(360.0);
                ui.label(format!("Assume a register value after {cursor:08X}"));
                ui.weak("Local estimate · stops at control flow · no project edits");
                ui.horizontal(|ui| {
                    ui.label("0x");
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.input)
                                .char_limit(16)
                                .desired_width(145.0),
                        )
                        .changed()
                    {
                        self.result = None;
                    }
                    let value = u64::from_str_radix(self.input.trim(), 16).ok();
                    if ui
                        .add_enabled(value.is_some(), egui::Button::new("Preview"))
                        .clicked()
                        && let Some(value) = value
                    {
                        self.result =
                            Some(project.preview_register_value(disasm, entry, cursor, value));
                    }
                    if ui.button("Clear").clicked() {
                        self.input.clear();
                        self.result = None;
                    }
                });
                match &self.result {
                    Some(Ok(preview)) => {
                        ui.monospace(format!("{} = 0x{}", preview.register, self.input.trim()));
                        if preview.uses.is_empty() {
                            ui.label("No local uses found.");
                        }
                        for (addr, text) in &preview.uses {
                            if ui.link(format!("{addr:08X}  {text}")).clicked() {
                                selected = Some(*addr);
                                ui.close();
                            }
                        }
                        ui.weak(preview.stop);
                    }
                    Some(Err(e)) => {
                        ui.label(e.to_string());
                    }
                    None => {}
                }
            });
        selected
    }
}

impl SleuthreApp {
    pub(crate) fn show_decompiler(
        &mut self,
        ui: &mut egui::Ui,
        listing_visible: bool,
        graph_visible: bool,
    ) {
        let linked = listing_visible || graph_visible;
        self.decompile_current_function();
        let Some(entry) = self.decompiled_target.filter(|_| self.disasm.is_some()) else {
            ui.label("Pseudocode requires a mapped code address and a supported architecture.");
            if self.selected_address().is_some() && ui.button("Show bytes in Hex View").clicked() {
                self.deferred_tab = Some(crate::app::Tab::HexView);
            }
            return;
        };
        // Whether the displayed function's signature was inferred heuristically
        // (vs. recovered from debug info / set by the user). Computed before the
        // header closure to avoid borrowing `self` while it is mutated there.
        let signature_badge = self.project.as_ref().and_then(|p| {
            let start = p.functions.find_function_containing(entry)?;
            let report = p.signature_evidence.get(&start);
            let conflict = report.is_some_and(|rows| rows.iter().any(|e| e.conflict.is_some()));
            let inferred = p
                .types
                .function_signatures
                .get(&start)
                .is_some_and(|s| s.source.is_inferred());
            (conflict || inferred || report.is_some()).then_some((start, conflict, inferred))
        });

        ui.horizontal_wrapped(|ui| {
            if ui
                .button("🔄 Refresh")
                .on_hover_text("Clear cache and re-decompile")
                .clicked()
                && let Some(ref mut project) = self.project
            {
                project.decompilation_cache.remove(&entry);
                self.decompiled_target = None;
                self.trigger_decompile = true;
            }
            if !listing_visible
                && ui
                    .button("Compare")
                    .on_hover_text("Show with disassembly · Shift+F5")
                    .clicked()
            {
                self.compare_requested = Some(CodeComparison::Pair);
            }
            if listing_visible
                && !graph_visible
                && ui
                    .button("Add graph")
                    .on_hover_text("Compare all three code views")
                    .clicked()
            {
                self.compare_requested = Some(CodeComparison::WithGraph);
            }
            ui.add_space(8.0);
            if let Some(function) = self
                .project
                .as_ref()
                .and_then(|p| p.functions.functions.get(&entry))
            {
                ui.add(
                    egui::Label::new(egui::RichText::new(&function.name).color(self.syntax.label))
                        .truncate(),
                )
                .on_hover_text(format!("{} · {entry:08X}", function.name));
            } else {
                ui.label(format!("Address: 0x{:X}", entry));
            }
            if let Some((start, conflict, inferred)) = signature_badge {
                let label = if conflict {
                    "⚠ signature conflict"
                } else if inferred {
                    "⚠ inferred signature"
                } else {
                    "Signature evidence"
                };
                ui.add_space(8.0);
                let badge = ui
                    .add(
                        egui::Label::new(
                            egui::RichText::new(label)
                                .color(crate::views::inference_evidence::INFERRED_AMBER)
                                .small(),
                        )
                        .sense(egui::Sense::click()),
                    )
                    .on_hover_text("Review the sources, confidence and conflicts for this function’s arguments and return value.");
                if badge.clicked() {
                    self.inference_filter = format!("0x{start:x}");
                    self.inference_signatures = true;
                    self.signature_conflicts_only = false;
                    self.trigger_inference_view = true;
                }
            }
        });
        ui.separator();

        // Debugger affordance: when the inferior is stopped inside the function
        // currently displayed, mark it (function-level) and surface the source
        // location at PC if DWARF line info exists. The selection can differ from the PC.
        if self.debugger_pending.is_none()
            && self.debugger_remote.is_some()
            && let Some(pc) = self.debugger_pc()
        {
            let shown_fn = self
                .project
                .as_ref()
                .and_then(|p| p.functions.find_function_containing(entry));
            let pc_fn = self
                .project
                .as_ref()
                .and_then(|p| p.functions.find_function_containing(pc));
            if shown_fn.is_some() && shown_fn == pc_fn {
                let mut msg = format!("▶ stopped at 0x{:x} (in this function)", pc);
                if let Some((file, line)) = self.debugger_source_at(pc) {
                    let short = file.rsplit(['/', '\\']).next().unwrap_or(&file);
                    msg.push_str(&format!("  —  {}:{}", short, line));
                }
                ui.label(
                    egui::RichText::new(msg)
                        .color(egui::Color32::from_rgb(255, 200, 80))
                        .strong()
                        .size(12.0),
                );
                ui.separator();
            }
        }

        let cursor = self.cursor();
        let code = &self.decompiled_code;
        let starts: Vec<_> = std::iter::once(0)
            .chain(code.text.match_indices('\n').map(|(i, _)| i + 1))
            .collect();
        let mut selected: Vec<_> = code
            .annotations
            .iter()
            .filter_map(|ann| {
                if !valid_span(code, ann) {
                    return None;
                }
                match ann.kind {
                    AnnotationKind::Instruction(a) if a == cursor => {
                        starts.binary_search(&ann.start).ok()
                    }
                    AnnotationKind::Expression {
                        instruction,
                        ref producers,
                        ..
                    } if instruction == cursor || producers.contains(&cursor) => starts
                        .partition_point(|&start| start <= ann.start)
                        .checked_sub(1),
                    AnnotationKind::Argument { definition, .. } if definition == cursor => starts
                        .partition_point(|&start| start <= ann.start)
                        .checked_sub(1),
                    _ => None,
                }
            })
            .collect();
        selected.sort_unstable();
        selected.dedup();
        let reveal = self.revealed_pseudocode != Some(cursor);
        self.revealed_pseudocode = Some(cursor);
        let mut argument_jump = None;
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(format!("{cursor:08X}"))
                    .monospace()
                    .color(self.syntax.link),
            );
            if selected.is_empty() {
                ui.label("No matching statement").on_hover_text(
                    "The instruction was removed during decompilation or has no source mapping.",
                );
            } else {
                ui.label(format!("Line {}", selected[0] + 1));
            }
            if let (Some(project), Some(disasm)) = (&self.project, &self.disasm) {
                argument_jump = self.value_probe.show(ui, project, disasm, entry, cursor);
            }
            if let Some(p)=&self.project && !p.expression_edits(entry).is_empty(){
                ui.menu_button(format!("{} edits",p.expression_edits(entry).len()),|ui|{
                    for edit in p.expression_edits(entry){
                        let t=&edit.target;
                        let active=code.annotations.iter().any(|a|matches!(a.kind,AnnotationKind::Expression{instruction,path,edited:true,..} if instruction==t.instruction && path==t.path));
                        let status=if active{"Edited"}else{"Inactive"};
                        if ui.button(format!("{status} · {:#x} · {}",t.instruction,t.original.chars().take(36).collect::<String>())).clicked(){
                            self.pseudocode_dialog=Some(PseudocodeDialog::expression(p,entry,t.clone()));
                            ui.close();
                        }
                    }
                });
            }
            let mut args = code
                .annotations
                .iter()
                .filter(|ann| {
                    (matches!(ann.kind, AnnotationKind::Argument { call, definition, .. }
                    if call == cursor || definition == cursor) || matches!(ann.kind,AnnotationKind::UnresolvedArgument{call,..} if call==cursor))
                        && valid_span(code, ann)
                })
                .peekable();
            if args.peek().is_some() {
                ui.menu_button("Arguments", |ui| {
                    for ann in args {
                        if let AnnotationKind::UnresolvedArgument{call,index,register}=&ann.kind{
                            ui.label(format!("Argument {} · {register} · unresolved",index.saturating_add(1)));
                            if let Some(proto)=self.project.as_ref().and_then(|p|p.call_prototype(*call)) && let Some(ty)=proto.parameters.get(*index){
                                ui.monospace(format!("Override · {} · {ty}",proto.convention));
                            }
                        }
                        if let AnnotationKind::Argument {
                            call,
                            definition,
                            target,
                            register,
                            index,
                        } = &ann.kind
                        {
                            ui.label(format!(
                                "Argument {} · {}",
                                index.saturating_add(1),
                                register
                            ));
                            if let Some(proto)=self.project.as_ref().and_then(|p|p.call_prototype(*call)) && let Some(ty)=proto.parameters.get(*index){
                                ui.monospace(format!("Override · {} · {ty}",proto.convention));
                            }else if let Some(project) = &self.project
                                && let Some(target) = target
                            {
                                let sig =
                                    project.types.function_signatures.get(target).or_else(|| {
                                        let import = project
                                            .imports
                                            .iter()
                                            .find(|imp| imp.address == *target)?;
                                        project.type_libs.resolve_symbol(&import.name)
                                    });
                                if let Some(sig) = sig
                                    && let Some(param) = sig.parameters.get(*index)
                                {
                                    ui.monospace(format!(
                                        "{} · {} {}",
                                        sig.name,
                                        param.type_ref.display_name(),
                                        param.name
                                    ));
                                }
                            }
                            for (label, addr) in [("Defined at", *definition), ("Call", *call)] {
                                if ui.link(format!("{label} {addr:08X}")).clicked() {
                                    argument_jump = Some(addr);
                                    ui.close();
                                }
                            }
                        }
                    }
                });
            }
        });

        let mut pending_run_to = None;
        let mut selection = argument_jump;
        let mut jump = None;
        egui::ScrollArea::both()
            .id_salt(("pseudocode", entry))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Keep a single selectable label so users can still copy multiple lines.
                let galley = ui
                    .painter()
                    .layout_job(highlight_pseudocode(&code.text, &self.syntax));
                let background = ui.painter().add(egui::Shape::Noop);
                let response =
                    ui.add(egui::Label::new(galley.clone()).sense(egui::Sense::click_and_drag()));
                let clip = ui.clip_rect();
                let mut bands = Vec::new();
                for &index in &selected {
                    let Some(row) = galley.rows.get(index) else {
                        continue;
                    };
                    let rect = row.rect().translate(response.rect.min.to_vec2());
                    if reveal
                        && index == selected[0]
                        && (rect.top() < clip.top() + 3.0 || rect.bottom() > clip.bottom() - 3.0)
                    {
                        ui.scroll_to_rect(
                            egui::Rect::from_center_size(
                                egui::pos2(clip.center().x, rect.center().y),
                                egui::vec2(1.0, rect.height()),
                            ),
                            Some(egui::Align::Center),
                        );
                    }
                    let band = egui::Rect::from_x_y_ranges(clip.x_range(), rect.y_range());
                    bands.push(egui::Shape::rect_filled(
                        band,
                        2.0,
                        self.syntax.selection_bg,
                    ));
                    bands.push(egui::Shape::vline(
                        band.left() + 2.0,
                        band.y_range(),
                        egui::Stroke::new(3.0, self.syntax.link),
                    ));
                }
                ui.painter().set(background, egui::Shape::Vec(bands));

                let (origin, destination, mut contributors) = response
                    .hover_pos()
                    .and_then(|pos| {
                        source_hit(code, &starts, &galley, pos - response.rect.min, cursor)
                    })
                    .unwrap_or_default();
                let valid = |&a: &u64| {
                    self.project.as_ref().is_some_and(|p| {
                        a >= entry
                            && p.memory_map.is_executable(a)
                            && p.memory_map.segment_at(a).map(|s| s.start)
                                == p.memory_map.segment_at(entry).map(|s| s.start)
                    })
                };
                contributors.retain(valid);
                let origin = origin.filter(valid);
                if response.clicked() {
                    if let Some(to) = destination
                        && (!linked || origin.is_none() || response.double_clicked())
                    {
                        jump = Some((origin.unwrap_or(cursor), to));
                    } else {
                        selection = origin;
                    }
                }
                if let Some(to) = destination {
                    response
                        .clone()
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(if linked && let Some(from) = origin {
                            format!("Select {from:08X} · Double-click to follow {to:08X}")
                        } else {
                            format!("Follow reference to {to:08X}")
                        });
                } else if let Some(from) = origin {
                    response
                        .clone()
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(format!("Select instruction {from:08X}"));
                }

                // The context menu outlives the original hover.
                let menu_id = response.id.with(("source_target", entry));
                let edit_id = menu_id.with("operand");
                if response.secondary_clicked() {
                    let operand = response
                        .interact_pointer_pos()
                        .and_then(|pos| {
                            source_position(code, &starts, &galley, pos - response.rect.min)
                        })
                        .and_then(|(_, byte)| ExpressionTarget::at(code, byte?));
                    ui.data_mut(|d| {
                        d.insert_temp(edit_id, operand);
                        d.insert_temp(menu_id, (origin, destination, contributors));
                    });
                }
                response.context_menu(|ui| {
                    let (target, link, contributors) = ui
                        .data(|d| d.get_temp::<(Option<u64>, Option<u64>, Vec<u64>)>(menu_id))
                        .unwrap_or_default();
                    if let Some(p) = &self.project {
                        if let Some(operand) = ui
                            .data(|d| d.get_temp::<Option<ExpressionTarget>>(edit_id))
                            .flatten()
                            && ui.button("Edit expression…").clicked()
                        {
                            self.pseudocode_dialog =
                                Some(PseudocodeDialog::expression(p, entry, operand));
                            ui.close();
                        }
                        if ui.button("Split stack variable…").clicked() {
                            self.pseudocode_dialog =
                                Some(PseudocodeDialog::stack(p, entry, target));
                            ui.close();
                        }
                        ui.separator();
                    }
                    if let Some(address) = target
                        && ui
                            .button(format!("Show {address:08X} in Disassembly"))
                            .clicked()
                    {
                        selection = Some(address);
                        self.deferred_tab = Some(Tab::Disassembly);
                        ui.close();
                    }
                    for address in contributors.into_iter().filter(|a| Some(*a) != target) {
                        if ui
                            .button(format!("Contributing instruction {address:08X}"))
                            .clicked()
                        {
                            selection = Some(address);
                            ui.close();
                        }
                    }
                    if ui.button("Show Inference Evidence").clicked() {
                        self.trigger_inference_view = true;
                        ui.close();
                    }
                    if self.debugger_remote.is_some() {
                        ui.separator();
                        if ui
                            .add_enabled(link.is_some(), egui::Button::new("Run to Cursor"))
                            .clicked()
                        {
                            pending_run_to = link;
                            ui.close();
                        }
                    }
                });
            });

        if let Some((from, to)) = jump {
            self.follow_reference(from, to);
            ui.ctx().request_repaint();
        } else if let Some(address) = selection {
            self.select_and_reveal_instruction(address);
            ui.ctx().request_repaint();
        }
        if let Some(addr) = pending_run_to {
            self.debugger_run_to_cursor(addr);
        }
    }

    fn debugger_run_to_cursor(&mut self, addr: u64) {
        match self.debugger_plant_temp_breakpoint(addr) {
            Ok(()) => self.debugger_continue(),
            Err(e) => self.add_toast(
                crate::app::ToastKind::Error,
                format!("Run-to-cursor BP failed: {}", e),
            ),
        }
    }
}

fn valid_span(code: &DecompiledCode, ann: &SourceAnnotation) -> bool {
    ann.start < ann.end && code.text.get(ann.start..ann.end).is_some()
}

/// A statement's source is independent of the function or global under the pointer.
/// The renderer records UTF-8 bytes, while egui lays out one glyph per character.
type SourceHit = (Option<u64>, Option<u64>, Vec<u64>);
fn source_position(
    code: &DecompiledCode,
    starts: &[usize],
    galley: &egui::Galley,
    pos: egui::Vec2,
) -> Option<(usize, Option<usize>)> {
    let line = galley.rows.partition_point(|row| row.max_y() <= pos.y);
    let row = galley.rows.get(line)?;
    let start = *starts.get(line)?;
    let column = row
        .glyphs
        .partition_point(|g| g.pos.x + g.advance_width <= pos.x - row.pos.x);
    let byte = code
        .text
        .get(start..)?
        .char_indices()
        .take(row.glyphs.len())
        .nth(column)
        .map(|(i, _)| start + i);
    Some((start, byte))
}

fn source_hit(
    code: &DecompiledCode,
    starts: &[usize],
    galley: &egui::Galley,
    pos: egui::Vec2,
    cursor: u64,
) -> Option<SourceHit> {
    let (start, byte) = source_position(code, starts, galley, pos)?;
    let mut expression = None;
    let mut length = usize::MAX;
    let mut contributors = Vec::new();
    let mut argument = None;
    let mut origin = None;
    let mut destination = None;
    for ann in &code.annotations {
        if !valid_span(code, ann) {
            continue;
        }
        match ann.kind {
            AnnotationKind::Expression {
                instruction,
                ref producers,
                ..
            } if byte.is_some_and(|i| (ann.start..ann.end).contains(&i))
                && ann.end - ann.start < length =>
            {
                length = ann.end - ann.start;
                contributors = producers.clone();
                if !contributors.contains(&instruction) {
                    contributors.push(instruction);
                }
                expression = if producers.len() == 1 {
                    Some(producers[0])
                } else {
                    Some(instruction)
                };
            }
            AnnotationKind::Instruction(a) if ann.start == start => {
                // A folded statement may represent several instructions. Keep
                // the current one if it already belongs to this line.
                if origin.is_none() || cursor == a {
                    origin = Some(a);
                }
            }
            AnnotationKind::Argument { definition, .. }
                if byte.is_some_and(|i| (ann.start..ann.end).contains(&i)) =>
            {
                argument = Some(definition);
            }
            AnnotationKind::Function(a) | AnnotationKind::Global(a)
                if byte.is_some_and(|i| (ann.start..ann.end).contains(&i)) =>
            {
                destination = Some(a);
            }
            _ => {}
        }
    }
    Some((
        argument.or(expression).or(origin),
        destination,
        contributors,
    ))
}

fn highlight_pseudocode(code: &str, syntax: &SyntaxColors) -> egui::text::LayoutJob {
    use egui::text::LayoutJob;
    use egui::{FontId, TextFormat};

    let mut job = LayoutJob::default();
    let font = FontId::monospace(13.0);

    let keyword_color = syntax.keyword;
    let string_color = syntax.string;
    let number_color = syntax.number;
    let comment_color = syntax.comment;
    let type_color = syntax.register;
    let default_color = syntax.text;
    let fn_color = syntax.address;

    let keywords: &[&str] = &[
        "if", "else", "while", "do", "for", "return", "void", "int", "char", "switch", "case",
        "break", "continue", "goto",
    ];
    let types: &[&str] = &[
        "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
        "void", "char", "float", "double", "bool",
    ];

    for line in code.split_terminator('\n') {
        let trimmed = line.trim_start();

        if trimmed.starts_with("//") {
            // Comment line
            let indent = &line[..line.len() - trimmed.len()];
            job.append(indent, 0.0, TextFormat::simple(font.clone(), default_color));
            job.append(
                trimmed,
                0.0,
                TextFormat::simple(font.clone(), comment_color),
            );
            job.append("\n", 0.0, TextFormat::simple(font.clone(), default_color));
            continue;
        }

        // Process token by token using char indices for UTF-8 safety
        let line_bytes = line.as_bytes();
        let mut pos = 0;

        while pos < line.len() {
            // SAFETY: we only advance `pos` by ASCII byte counts or full
            // char widths, so it always sits on a char boundary.
            let ch = line_bytes[pos];

            // Skip whitespace
            if ch == b' ' || ch == b'\t' {
                let start = pos;
                while pos < line.len() && (line_bytes[pos] == b' ' || line_bytes[pos] == b'\t') {
                    pos += 1;
                }
                job.append(
                    &line[start..pos],
                    0.0,
                    TextFormat::simple(font.clone(), default_color),
                );
                continue;
            }

            // Numbers: 0x... or digits
            if ch == b'0' && pos + 1 < line.len() && line_bytes[pos + 1] == b'x' {
                let start = pos;
                pos += 2;
                while pos < line.len() && line_bytes[pos].is_ascii_hexdigit() {
                    pos += 1;
                }
                job.append(
                    &line[start..pos],
                    0.0,
                    TextFormat::simple(font.clone(), number_color),
                );
                continue;
            }
            if ch.is_ascii_digit() {
                let start = pos;
                while pos < line.len() && line_bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                job.append(
                    &line[start..pos],
                    0.0,
                    TextFormat::simple(font.clone(), number_color),
                );
                continue;
            }

            // String literals
            if ch == b'"' {
                let start = pos;
                pos += 1;
                while pos < line.len() && line_bytes[pos] != b'"' {
                    if line_bytes[pos] == b'\\' && pos + 1 < line.len() {
                        pos += 1;
                    }
                    pos += 1;
                }
                if pos < line.len() {
                    pos += 1;
                }
                job.append(
                    &line[start..pos],
                    0.0,
                    TextFormat::simple(font.clone(), string_color),
                );
                continue;
            }

            // Identifiers / keywords
            if ch.is_ascii_alphabetic() || ch == b'_' {
                let start = pos;
                while pos < line.len()
                    && (line_bytes[pos].is_ascii_alphanumeric() || line_bytes[pos] == b'_')
                {
                    pos += 1;
                }
                let word = &line[start..pos];

                // Check if followed by '(' -> function call
                let is_call = pos < line.len() && line_bytes[pos] == b'(';

                let color = if keywords.contains(&word) {
                    keyword_color
                } else if types.contains(&word) {
                    type_color
                } else if is_call {
                    fn_color
                } else {
                    default_color
                };

                job.append(word, 0.0, TextFormat::simple(font.clone(), color));
                continue;
            }

            // Inline comment: // within a line
            if ch == b'/' && pos + 1 < line.len() && line_bytes[pos + 1] == b'/' {
                job.append(
                    &line[pos..],
                    0.0,
                    TextFormat::simple(font.clone(), comment_color),
                );
                pos = line.len();
                continue;
            }

            // Non-ASCII or single-byte operators/punctuation: advance by
            // full char width to stay on a UTF-8 boundary.
            let c = line[pos..].chars().next().unwrap();
            let mut buf = [0u8; 4];
            let s = c.encode_utf8(&mut buf);
            job.append(s, 0.0, TextFormat::simple(font.clone(), default_color));
            pos += c.len_utf8();
        }

        job.append("\n", 0.0, TextFormat::simple(font.clone(), default_color));
    }

    job
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expression_hit_prefers_inner_utf8_span_and_lists_other_inputs() {
        let text = "é + 7";
        let code = DecompiledCode {
            text: text.into(),
            annotations: vec![
                SourceAnnotation {
                    start: 0,
                    end: text.len(),
                    kind: AnnotationKind::Instruction(16),
                },
                SourceAnnotation {
                    start: 0,
                    end: text.len(),
                    kind: AnnotationKind::Expression {
                        instruction: 16,
                        producers: vec![8, 12],
                        path: 1,
                        literal: false,
                        edited: false,
                        calculation: None,
                    },
                },
                SourceAnnotation {
                    start: 5,
                    end: 6,
                    kind: AnnotationKind::Expression {
                        instruction: 16,
                        producers: vec![12],
                        path: 3,
                        literal: true,
                        edited: false,
                        calculation: None,
                    },
                },
            ],
        };
        let ctx = egui::Context::default();
        let mut output = ctx.run_ui(Default::default(), |ui| {
            let galley = ui.painter().layout_no_wrap(
                text.into(),
                egui::FontId::monospace(14.),
                egui::Color32::WHITE,
            );
            let row = &galley.rows[0];
            let hit = |idx: usize| {
                let g = &row.glyphs[idx];
                source_hit(
                    &code,
                    &[0],
                    &galley,
                    egui::vec2(
                        row.pos.x + g.pos.x + g.advance_width * 0.5,
                        row.rect().center().y,
                    ),
                    16,
                )
                .unwrap()
            };
            assert_eq!(hit(4), (Some(12), None, vec![12, 16]));
            assert_eq!(hit(2), (Some(16), None, vec![8, 12, 16]));
        });
        output.textures_delta.clear();
    }
}
