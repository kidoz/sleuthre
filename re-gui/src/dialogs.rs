pub(crate) mod merge;
pub(crate) mod raw_image;

use eframe::egui;
use re_core::analysis::xrefs::XrefType;
use re_core::import::symbols::ImportedSymbol;
use re_core::project::{
    ActionKind, PendingAction, Project, ProposalOrigin, ReviewDecision, UndoCommand,
};

use crate::app::{SearchMode, SleuthreApp};

fn show_proposal(
    ui: &mut egui::Ui,
    action: &PendingAction,
    before: Option<&str>,
    accepted: Option<&re_core::project::ReviewedAction>,
) {
    let (target, proposed) = match &action.kind {
        ActionKind::Bookmark { address, note } => {
            (format!("Bookmark at {address:#x}"), note.as_deref())
        }
        ActionKind::Tag {
            address,
            tag,
            present,
        } => (
            format!("Tag {tag} at {address:#x}"),
            present.then_some(tag.as_str()),
        ),
        ActionKind::AcceptCandidate {
            function,
            base,
            type_name,
        } => (
            format!("Accept struct {base} at {function:#x}"),
            Some(type_name.as_str()),
        ),
        ActionKind::CandidateStatus {
            function,
            base,
            status,
        } => (
            format!("Struct {base} at {function:#x}"),
            Some(crate::layout::evidence_status_str(*status)),
        ),
        ActionKind::Rename {
            address, new_name, ..
        } => (
            format!("Function name at {address:#x}"),
            Some(new_name.as_str()),
        ),
        ActionKind::Comment {
            address,
            new_comment,
        } => (
            format!("Comment at {address:#x}"),
            (!new_comment.is_empty()).then_some(new_comment.as_str()),
        ),
        ActionKind::SetLocalType {
            function,
            variable,
            type_name,
        } => (
            format!("Type of {variable} in {function:#x}"),
            Some(type_name.as_str()),
        ),
    };
    ui.strong(target);
    let origin = match &action.origin {
        ProposalOrigin::Unknown => "Unknown origin".into(),
        ProposalOrigin::Analysis => "Local analysis".into(),
        ProposalOrigin::Mcp => "MCP".into(),
        ProposalOrigin::Peer(name) => format!("Peer · {name}"),
    };
    ui.label(origin);
    ui.label(format!("Before   {}", before.unwrap_or("—")));
    if let Some(record) = accepted {
        ui.label(format!(
            "Applied   {}",
            record.applied_value.as_deref().unwrap_or("—")
        ));
    } else {
        ui.label(format!("Proposed   {}", proposed.unwrap_or("—")));
    }
    if !action.rationale.is_empty() {
        ui.label(&action.rationale);
    }
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(rest, 16).ok()
    } else {
        t.parse().ok()
    }
}

fn parse_hex_pattern(input: &str) -> Result<Vec<Option<u8>>, String> {
    if input.trim().is_empty() {
        return Err("Enter a hex byte or ?? to search.".into());
    }
    input
        .split_whitespace()
        .map(|token| {
            if token == "??" {
                return Ok(None);
            }
            if token.len() == 2
                && token.bytes().all(|byte| byte.is_ascii_hexdigit())
                && let Ok(byte) = u8::from_str_radix(token, 16)
            {
                return Ok(Some(byte));
            }
            Err(format!(
                "Invalid token ‘{token}’. Use two hex digits per byte or ?? for a wildcard."
            ))
        })
        .collect()
}

fn apply_symbol_renames(project: &mut Project, symbols: &[ImportedSymbol]) -> usize {
    let mut applied = 0usize;
    for sym in symbols {
        let old_name = project
            .functions
            .functions
            .get(&sym.address)
            .map(|f| f.name.clone());
        match old_name {
            Some(old) if old != sym.name => {
                project.execute(UndoCommand::Rename {
                    address: sym.address,
                    old_name: old,
                    new_name: sym.name.clone(),
                });
                applied += 1;
            }
            None => {
                project.mark_edited();
                project.symbols.push(re_core::loader::Symbol {
                    name: sym.name.clone(),
                    address: sym.address,
                    size: 0,
                    kind: re_core::loader::SymbolKind::Function,
                });
                applied += 1;
            }
            _ => {}
        }
        if let Some(ref c) = sym.comment {
            let old_comment = project.comments.get(&sym.address).cloned();
            project.execute(UndoCommand::Comment {
                address: sym.address,
                old_comment,
                new_comment: Some(c.clone()),
            });
        }
    }
    applied
}

fn edit_text(ui: &mut egui::Ui, value: &mut String, focus: &mut bool) -> bool {
    let mut field = egui::TextEdit::singleline(value)
        .desired_width(340.0)
        .show(ui);
    if std::mem::take(focus) {
        field.response.request_focus();
        field
            .state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::select_all(&field.galley)));
        field.state.store(ui.ctx(), field.response.id);
    }
    field.response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

impl SleuthreApp {
    pub(crate) fn show_modals(&mut self, ctx: &egui::Context) {
        self.show_merge_dialog(ctx);
        self.show_raw_image_dialog(ctx);
        self.show_rename_dialog(ctx);
        self.show_comment_dialog(ctx);
        self.show_xref_dialog(ctx);
        self.show_approval_queue(ctx);
        self.show_goto_dialog(ctx);
        self.show_bookmark_dialog(ctx);
        self.show_tag_dialog(ctx);
        self.handle_tag_removal();
        self.show_search_dialog(ctx);
        self.show_findings_window(ctx);
        self.show_create_struct_dialog(ctx);
        self.show_add_field_dialog(ctx);
        self.show_reanalyze_dialog(ctx);
        self.show_import_symbols_dialog(ctx);
        self.show_class_edit_dialog(ctx);
        self.show_collab_dialog(ctx);
    }

    fn show_collab_dialog(&mut self, ctx: &egui::Context) {
        if !self.collab_dialog_active {
            return;
        }
        egui::Window::new("Start Collab Server")
            .collapsible(false)
            .default_width(360.0)
            .show(ctx, |ui| {
                ui.label("Bind address: 127.0.0.1");
                ui.horizontal(|ui| {
                    ui.label("Port:");
                    ui.text_edit_singleline(&mut self.collab_port_input);
                    ui.label(
                        egui::RichText::new("(0 = auto-assign)")
                            .size(10.0)
                            .color(egui::Color32::GRAY),
                    );
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Start").clicked() {
                        let port: u16 = self.collab_port_input.trim().parse().unwrap_or(0);
                        match re_core::collab::CollabBroadcaster::bind(("127.0.0.1", port)) {
                            Ok(b) => {
                                self.collab_status =
                                    Some(format!("listening on {}", b.local_addr()));
                                self.add_toast(
                                    crate::app::ToastKind::Success,
                                    format!("Collab server listening on {}", b.local_addr()),
                                );
                                self.last_published_undo_idx =
                                    self.project.as_ref().map_or(0, |p| p.undo_stack.len());
                                self.collab_broadcaster = Some(b);
                            }
                            Err(e) => self.add_toast(
                                crate::app::ToastKind::Error,
                                format!("Bind failed: {}", e),
                            ),
                        }
                        self.collab_dialog_active = false;
                    }
                    if ui.button("Cancel").clicked() {
                        self.collab_dialog_active = false;
                    }
                });
                if let Some(ref status) = self.collab_status {
                    ui.separator();
                    ui.label(
                        egui::RichText::new(status)
                            .size(10.0)
                            .color(egui::Color32::GRAY),
                    );
                }
            });
    }

    fn show_class_edit_dialog(&mut self, ctx: &egui::Context) {
        if !self.class_edit_active {
            return;
        }
        let type_name = self.class_edit_target.clone();
        let candidate_types: Vec<String> = self
            .project
            .as_ref()
            .map(|p| {
                p.types
                    .types
                    .iter()
                    .filter(|(n, t)| {
                        matches!(t, re_core::types::CompoundType::Struct { .. })
                            && n.as_str() != type_name
                    })
                    .map(|(n, _)| n.clone())
                    .collect()
            })
            .unwrap_or_default();
        egui::Window::new(format!("Class: {}", type_name))
            .collapsible(false)
            .default_width(420.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Base class:");
                    ui.text_edit_singleline(&mut self.class_edit_base);
                });
                ui.horizontal_wrapped(|ui| {
                    for name in &candidate_types {
                        if ui.small_button(name).clicked() {
                            self.class_edit_base = name.clone();
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("VTable label:");
                    ui.text_edit_singleline(&mut self.class_edit_vtable_label);
                });
                ui.horizontal(|ui| {
                    ui.label("VTable address:");
                    ui.text_edit_singleline(&mut self.class_edit_vtable_addr);
                    ui.label(
                        egui::RichText::new("(hex, e.g. 0x405000)")
                            .size(10.0)
                            .color(egui::Color32::GRAY),
                    );
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        let addr = parse_hex_u64(&self.class_edit_vtable_addr);
                        if let Some(ref mut project) = self.project {
                            let info = re_core::types::ClassInfo {
                                base: if self.class_edit_base.is_empty() {
                                    None
                                } else {
                                    Some(self.class_edit_base.clone())
                                },
                                vtable_label: if self.class_edit_vtable_label.is_empty() {
                                    None
                                } else {
                                    Some(self.class_edit_vtable_label.clone())
                                },
                                vtable_address: addr,
                            };
                            project.mark_edited();
                            project.types.classes.insert(type_name.clone(), info);
                            project.decompilation_cache.clear();
                        }
                        self.class_edit_active = false;
                    }
                    if ui.button("Remove Class Metadata").clicked() {
                        if let Some(ref mut project) = self.project {
                            project.mark_edited();
                            project.types.classes.remove(&type_name);
                        }
                        self.class_edit_active = false;
                    }
                    if ui.button("Cancel").clicked() {
                        self.class_edit_active = false;
                    }
                });
            });
    }

    fn show_import_symbols_dialog(&mut self, ctx: &egui::Context) {
        if !self.import_symbols_active {
            return;
        }
        egui::Window::new("Import Symbols")
            .collapsible(false)
            .default_width(480.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("File:");
                    ui.text_edit_singleline(&mut self.import_symbols_path);
                    if ui.button("Browse...").clicked()
                        && let Some(p) = rfd::FileDialog::new()
                            .add_filter("Symbol files", &["map", "idc", "csv", "txt"])
                            .pick_file()
                    {
                        self.import_symbols_path = p.to_string_lossy().to_string();
                        self.import_symbols_preview = None;
                    }
                });
                ui.separator();

                if ui.button("Preview").clicked() {
                    match std::fs::read_to_string(&self.import_symbols_path) {
                        Ok(content) => {
                            let fmt = re_core::import::symbols::detect_format(&content);
                            match re_core::import::symbols::parse_symbols(&content, fmt) {
                                Ok(symbols) => {
                                    self.import_symbols_preview = Some((fmt, symbols));
                                }
                                Err(e) => {
                                    self.add_toast(
                                        crate::app::ToastKind::Error,
                                        format!("Parse error: {}", e),
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            self.add_toast(
                                crate::app::ToastKind::Error,
                                format!("Read error: {}", e),
                            );
                        }
                    }
                }

                if let Some((fmt, syms)) = &self.import_symbols_preview {
                    ui.label(format!("Detected format: {:?}", fmt));
                    ui.label(format!("{} symbols parsed", syms.len()));
                    egui::ScrollArea::vertical()
                        .max_height(220.0)
                        .id_salt("import_symbols_preview")
                        .show(ui, |ui| {
                            for sym in syms.iter().take(200) {
                                ui.monospace(format!("0x{:08X}  {}", sym.address, sym.name));
                            }
                            if syms.len() > 200 {
                                ui.label(format!("... {} more", syms.len() - 200));
                            }
                        });
                }

                ui.separator();
                ui.horizontal(|ui| {
                    let can_apply = self.import_symbols_preview.is_some() && self.project.is_some();
                    if ui
                        .add_enabled(can_apply, egui::Button::new("Apply"))
                        .clicked()
                    {
                        let symbols = self
                            .import_symbols_preview
                            .as_ref()
                            .map(|(_, s)| s.clone())
                            .unwrap_or_default();
                        if let Some(ref mut project) = self.project {
                            let applied = apply_symbol_renames(project, &symbols);
                            self.add_toast(
                                crate::app::ToastKind::Success,
                                format!("Applied {} symbols", applied),
                            );
                        }
                        self.import_symbols_active = false;
                        self.import_symbols_preview = None;
                    }
                    if ui.button("Cancel").clicked() {
                        self.import_symbols_active = false;
                        self.import_symbols_preview = None;
                    }
                });
            });
    }

    fn show_add_field_dialog(&mut self, ctx: &egui::Context) {
        let Some(struct_name) = self.editing_struct.clone() else {
            return;
        };

        egui::Window::new(format!("Add Field to {}", struct_name)).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Name:");
                ui.text_edit_singleline(&mut self.new_field_name);
            });
            ui.horizontal(|ui| {
                ui.label("Offset:");
                ui.text_edit_singleline(&mut self.new_field_offset);
            });
            ui.horizontal(|ui| {
                ui.label("Type:");
                ui.text_edit_singleline(&mut self.new_field_type);
            });

            ui.horizontal(|ui| {
                if ui.button("Add").clicked() {
                    let offset = self
                        .new_field_offset
                        .trim_start_matches("0x")
                        .trim_start_matches("0X");
                    let mut toast = None;

                    if let Ok(off) = usize::from_str_radix(offset, 16)
                        && let Some(ref mut project) = self.project
                    {
                        let tref = match self.new_field_type.as_str() {
                            "int8_t" => re_core::types::TypeRef::Primitive(
                                re_core::types::PrimitiveType::I8,
                            ),
                            "int16_t" => re_core::types::TypeRef::Primitive(
                                re_core::types::PrimitiveType::I16,
                            ),
                            "int32_t" => re_core::types::TypeRef::Primitive(
                                re_core::types::PrimitiveType::I32,
                            ),
                            "int64_t" => re_core::types::TypeRef::Primitive(
                                re_core::types::PrimitiveType::I64,
                            ),
                            "uint8_t" => re_core::types::TypeRef::Primitive(
                                re_core::types::PrimitiveType::U8,
                            ),
                            "uint16_t" => re_core::types::TypeRef::Primitive(
                                re_core::types::PrimitiveType::U16,
                            ),
                            "uint32_t" => re_core::types::TypeRef::Primitive(
                                re_core::types::PrimitiveType::U32,
                            ),
                            "uint64_t" => re_core::types::TypeRef::Primitive(
                                re_core::types::PrimitiveType::U64,
                            ),
                            _ if self.new_field_type.ends_with('*') => {
                                re_core::types::TypeRef::Pointer(Box::new(
                                    re_core::types::TypeRef::Primitive(
                                        re_core::types::PrimitiveType::Void,
                                    ),
                                ))
                            }
                            _ => re_core::types::TypeRef::Primitive(
                                re_core::types::PrimitiveType::I32,
                            ),
                        };

                        project.mark_edited();
                        project.types.add_struct_field(
                            &struct_name,
                            re_core::types::StructField {
                                name: self.new_field_name.clone(),
                                type_ref: tref,
                                offset: off,
                                bit_offset: None,
                                bit_size: None,
                            },
                        );
                        toast = Some(format!("Added field '{}'", self.new_field_name));
                        // Invalidate cache since field names might change decompilation
                        project.decompilation_cache.clear();
                    }

                    if let Some(msg) = toast {
                        self.add_toast(crate::app::ToastKind::Success, msg);
                    }
                    self.editing_struct = None;
                }
                if ui.button("Cancel").clicked() {
                    self.editing_struct = None;
                }
            });
        });
    }

    fn show_create_struct_dialog(&mut self, ctx: &egui::Context) {
        if !self.create_struct_active {
            return;
        }
        egui::Window::new("Create New Struct").show(ctx, |ui| {
            ui.label("Struct Name:");
            ui.text_edit_singleline(&mut self.new_struct_name);
            ui.horizontal(|ui| {
                if ui.button("Create").clicked() {
                    if let Some(ref mut project) = self.project {
                        project.mark_edited();
                        let name = self.new_struct_name.clone();
                        project
                            .types
                            .add_type(re_core::types::CompoundType::Struct {
                                name: name.clone(),
                                fields: vec![],
                                size: 0,
                            });
                        self.add_toast(
                            crate::app::ToastKind::Success,
                            format!("Created struct '{}'", name),
                        );
                    }
                    self.create_struct_active = false;
                }
                if ui.button("Cancel").clicked() {
                    self.create_struct_active = false;
                }
            });
        });
    }

    fn show_rename_dialog(&mut self, ctx: &egui::Context) {
        let Some(addr) = self.rename_address else {
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("rename_function")).show(ctx, |ui| {
            ui.heading("Rename function");
            ui.monospace(format!("Address {addr:08X}"));
            let enter = edit_text(ui, &mut self.rename_input, &mut self.edit_focus);
            let name = self.rename_input.trim();
            ui.horizontal(|ui| {
                if (ui
                    .add_enabled(!name.is_empty(), egui::Button::new("Rename"))
                    .clicked()
                    || enter)
                    && !name.is_empty()
                {
                    if let Some(p) = &mut self.project
                        && let Some(f) = p.functions.functions.get(&addr)
                        && f.name != name
                    {
                        p.execute(UndoCommand::Rename {
                            address: addr,
                            old_name: f.name.clone(),
                            new_name: name.to_owned(),
                        });
                    }
                    ui.close();
                }
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
            });
        });
        if modal.should_close() {
            self.rename_address = None;
        }
    }

    fn show_comment_dialog(&mut self, ctx: &egui::Context) {
        let Some(addr) = self.comment_address else {
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("comment_address")).show(ctx, |ui| {
            ui.heading("Comment");
            ui.monospace(format!("Address {addr:08X}"));
            let enter = edit_text(ui, &mut self.comment_input, &mut self.edit_focus);
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() || enter {
                    if let Some(p) = &mut self.project {
                        let old_comment = p.comments.get(&addr).cloned();
                        let new_comment =
                            (!self.comment_input.is_empty()).then(|| self.comment_input.clone());
                        if old_comment != new_comment {
                            p.execute(UndoCommand::Comment {
                                address: addr,
                                old_comment,
                                new_comment,
                            });
                        }
                    }
                    ui.close();
                }
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
            });
        });
        if modal.should_close() {
            self.comment_address = None;
        }
    }

    fn show_xref_dialog(&mut self, ctx: &egui::Context) {
        let Some(addr) = self.xref_address else {
            return;
        };
        egui::Window::new(format!("Xrefs to {:08X}", addr)).show(ctx, |ui| {
            let mut destination = None;
            egui::ScrollArea::vertical()
                .max_height(320.0)
                .show(ui, |ui| {
                    if let Some(project) = &self.project {
                        if let Some(xrefs) = project.xrefs.to_address_xrefs.get(&addr) {
                            for xref in xrefs {
                                let type_str = match xref.xref_type {
                                    XrefType::Call => "Call",
                                    XrefType::Jump => "Jump",
                                    XrefType::DataRead => "DataRead",
                                    XrefType::DataWrite => "DataWrite",
                                    XrefType::StringRef => "StringRef",
                                };
                                if ui
                                    .link(
                                        egui::RichText::new(format!(
                                            "{:08X}  {type_str}",
                                            xref.from_address
                                        ))
                                        .monospace(),
                                    )
                                    .clicked()
                                {
                                    destination = Some(xref.from_address);
                                }
                            }
                            if xrefs.is_empty() {
                                ui.label("No xrefs found.");
                            }
                        } else {
                            ui.label("No xrefs found.");
                        }
                    }
                });
            if let Some(destination) = destination {
                self.focus_or_open_tab(crate::app::Tab::Disassembly);
                self.follow_reference(addr, destination);
                self.xref_address = None;
            }
            if ui.button("Close").clicked() {
                self.xref_address = None;
            }
        });
    }

    pub(crate) fn show_approval_queue(&mut self, ctx: &egui::Context) {
        if !self.approval_queue_open {
            return;
        }
        egui::Window::new("Review changes")
            .vscroll(true)
            .show(ctx, |ui| {
                let mut choice = None;
                if let Some(project) = &self.project {
                    ui.heading("Pending changes");
                    if project.pending_actions().is_empty() {
                        ui.label("No pending changes.");
                    }
                    for action in project.pending_actions() {
                        ui.push_id(action.id, |ui| {
                            ui.group(|ui| {
                                show_proposal(
                                    ui,
                                    action,
                                    project.proposal_current_value(&action.kind).as_deref(),
                                    None,
                                );
                                ui.horizontal(|ui| {
                                    if ui.button("Approve").clicked() {
                                        choice = Some((action.id, ReviewDecision::Accepted));
                                    }
                                    if ui.button("Reject").clicked() {
                                        choice = Some((action.id, ReviewDecision::Rejected));
                                    }
                                });
                            })
                        });
                    }
                    if !project.review_history.is_empty() {
                        ui.heading("Review history");
                        for record in project.review_history.iter().rev() {
                            ui.group(|ui| {
                                ui.strong(match record.decision {
                                    ReviewDecision::Accepted => "Accepted",
                                    ReviewDecision::Rejected => "Rejected",
                                });
                                show_proposal(
                                    ui,
                                    &record.proposal,
                                    record.before.as_deref(),
                                    (record.decision == ReviewDecision::Accepted).then_some(record),
                                );
                            });
                        }
                    }
                }
                if let Some((id, decision)) = choice {
                    self.review_proposal(id, decision);
                }
                if ui.button("Close").clicked() {
                    self.approval_queue_open = false;
                }
            });
    }

    fn review_proposal(&mut self, id: uuid::Uuid, decision: ReviewDecision) {
        // Publish earlier local edits before excluding an approved inbound edit from rebroadcast.
        self.broadcast_pending_undo_events();
        let Some(project) = &mut self.project else {
            return;
        };
        match project.review_action(id, decision) {
            Ok(change) => {
                self.output.push_str(&format!("{change}\n"));
                if decision == ReviewDecision::Accepted {
                    if project.review_history.last().is_some_and(|record| {
                        matches!(record.proposal.origin, ProposalOrigin::Peer(_))
                    }) {
                        self.last_published_undo_idx = project.undo_stack.len();
                    }
                    self.cached_func_list_dirty = true;
                    self.decompile_current_function();
                }
            }
            Err(e) => self.add_toast(crate::app::ToastKind::Error, e.to_string()),
        }
    }

    fn show_goto_dialog(&mut self, ctx: &egui::Context) {
        if !self.goto_active {
            return;
        }
        egui::Window::new("Go to Address")
            .collapsible(false)
            .show(ctx, |ui| {
                ui.label("Enter address (hex):");
                let response = ui.text_edit_singleline(&mut self.goto_input);
                if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    || ui.button("Go").clicked()
                {
                    let cleaned = self
                        .goto_input
                        .trim()
                        .trim_start_matches("0x")
                        .trim_start_matches("0X");
                    if let Ok(addr) = u64::from_str_radix(cleaned, 16) {
                        self.jump_to(addr);
                        self.goto_active = false;
                    } else {
                        self.add_toast(
                            crate::app::ToastKind::Error,
                            format!("Invalid hex address: {}", cleaned),
                        );
                    }
                }
                if ui.button("Cancel").clicked() {
                    self.goto_active = false;
                }
            });
    }

    fn show_bookmark_dialog(&mut self, ctx: &egui::Context) {
        let Some(address) = self.bookmark_address else {
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("bookmark_address")).show(ctx, |ui| {
            ui.heading("Bookmark");
            ui.monospace(format!("Address {address:08X}"));
            ui.label("Note");
            let enter = edit_text(ui, &mut self.bookmark_input, &mut self.edit_focus);
            ui.horizontal(|ui| {
                if let Some(p) = &mut self.project {
                    if ui.button("Save").clicked() || enter {
                        if p.bookmarks.get(&address) != Some(&self.bookmark_input) {
                            p.execute(UndoCommand::AddBookmark {
                                address,
                                note: self.bookmark_input.clone(),
                            });
                        }
                        ui.close();
                    }
                    if let Some(note) = p.bookmarks.get(&address)
                        && ui.button("Remove").clicked()
                    {
                        p.execute(UndoCommand::RemoveBookmark {
                            address,
                            note: note.clone(),
                        });
                        ui.close();
                    }
                }
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
            });
        });
        if modal.should_close() {
            self.bookmark_address = None;
        }
    }

    fn show_tag_dialog(&mut self, ctx: &egui::Context) {
        if !self.tag_active {
            return;
        }
        let addr = self.focused_address.unwrap_or(self.current_address);
        egui::Window::new("Add Tag")
            .collapsible(false)
            .show(ctx, |ui| {
                ui.label(format!("Address: {:08X}", addr));
                // Show existing tags
                if let Some(project) = &self.project
                    && let Some(tags) = project.tags.get(&addr)
                    && !tags.is_empty()
                {
                    ui.label(format!("Current: {}", tags.join(", ")));
                }
                // Suggest common tags
                ui.horizontal(|ui| {
                    for tag in &[
                        "crypto",
                        "network",
                        "init",
                        "suspicious",
                        "interesting",
                        "vuln",
                    ] {
                        if ui.small_button(*tag).clicked() {
                            self.tag_input = tag.to_string();
                        }
                    }
                });
                ui.label("Tag:");
                ui.text_edit_singleline(&mut self.tag_input);
                ui.horizontal(|ui| {
                    if ui.button("Add").clicked() || ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        let tag = self.tag_input.trim().to_string();
                        if !tag.is_empty() {
                            if let Some(ref mut project) = self.project {
                                project.execute(UndoCommand::AddTag { address: addr, tag });
                            }
                            self.cached_func_list_dirty = true;
                        }
                        self.tag_active = false;
                    }
                    if ui.button("Cancel").clicked() {
                        self.tag_active = false;
                    }
                });
            });
    }

    fn handle_tag_removal(&mut self) {
        if !self.tag_input.starts_with("__remove__") {
            return;
        }
        let tag = self
            .tag_input
            .strip_prefix("__remove__")
            .unwrap()
            .to_string();
        let addr = self.focused_address.unwrap_or(self.current_address);
        if let Some(ref mut project) = self.project {
            project.execute(UndoCommand::RemoveTag { address: addr, tag });
        }
        self.tag_input.clear();
        self.cached_func_list_dirty = true;
    }

    fn show_search_dialog(&mut self, ctx: &egui::Context) {
        if !self.search_active {
            return;
        }
        egui::Window::new("Search")
            .collapsible(false)
            .default_width(400.0)
            .show(ctx, |ui| {
                let previous_mode = self.search_mode;
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.search_mode, SearchMode::String, "String");
                    ui.selectable_value(
                        &mut self.search_mode,
                        SearchMode::HexPattern,
                        "Hex Pattern",
                    );
                    ui.selectable_value(&mut self.search_mode, SearchMode::Address, "Address");
                });
                ui.separator();
                let hint = match self.search_mode {
                    SearchMode::String => "Search string...",
                    SearchMode::HexPattern => "e.g. 48 89 e5 ?? ??",
                    SearchMode::Address => "e.g. 0x401000",
                };
                let query = ui
                    .horizontal(|ui| {
                        ui.label("Query:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.search_input)
                                .hint_text(hint)
                                .desired_width(280.0),
                        )
                    })
                    .inner;
                if query.changed() || previous_mode != self.search_mode {
                    self.search_performed = false;
                    self.search_results.clear();
                }
                let pattern = (self.search_mode == SearchMode::HexPattern)
                    .then(|| parse_hex_pattern(&self.search_input));
                let valid = !matches!(pattern, Some(Err(_)));
                if (ui.add_enabled(valid, egui::Button::new("Search")).clicked()
                    || ui.input(|i| i.key_pressed(egui::Key::Enter)))
                    && valid
                {
                    self.search_performed = true;
                    self.search_results.clear();
                    if let Some(ref project) = self.project {
                        match self.search_mode {
                            SearchMode::String => {
                                let query = self.search_input.to_lowercase();
                                for s in &project.strings.strings {
                                    if s.value.to_lowercase().contains(&query) {
                                        self.search_results.push((
                                            s.address,
                                            format!(
                                                "[{}] {}",
                                                s.section_name,
                                                if s.value.chars().count() > 60 {
                                                    let truncated: String =
                                                        s.value.chars().take(60).collect();
                                                    format!("{}...", truncated)
                                                } else {
                                                    s.value.clone()
                                                }
                                            ),
                                        ));
                                    }
                                }
                            }
                            SearchMode::HexPattern => {
                                if let Some(Ok(bytes)) = &pattern {
                                    for addr in project.memory_map.search_bytes(bytes) {
                                        self.search_results
                                            .push((addr, format!("Match at {:08X}", addr)));
                                    }
                                }
                            }
                            SearchMode::Address => {
                                let cleaned = self
                                    .search_input
                                    .trim()
                                    .trim_start_matches("0x")
                                    .trim_start_matches("0X");
                                if let Ok(addr) = u64::from_str_radix(cleaned, 16) {
                                    self.search_results
                                        .push((addr, format!("Address {:08X}", addr)));
                                }
                            }
                        }
                    }
                }
                if let Some(Err(message)) = pattern {
                    ui.colored_label(ui.visuals().error_fg_color, message);
                } else if self.search_performed && self.search_results.is_empty() {
                    ui.label(if self.project.is_some() {
                        "No matches found."
                    } else {
                        "Open a binary or load a project to search."
                    });
                } else if !self.search_results.is_empty() {
                    ui.separator();
                    ui.label(format!("{} results:", self.search_results.len()));
                    let mut jump_to = None;
                    egui::ScrollArea::vertical()
                        .max_height(200.0)
                        .show(ui, |ui| {
                            for (addr, desc) in &self.search_results {
                                if ui
                                    .horizontal(|ui| {
                                        ui.monospace(
                                            egui::RichText::new(format!("{:08X}", addr))
                                                .color(self.syntax.link),
                                        );
                                        ui.label(desc);
                                    })
                                    .response
                                    .interact(egui::Sense::click())
                                    .clicked()
                                {
                                    jump_to = Some(*addr);
                                }
                            }
                        });
                    if let Some(addr) = jump_to {
                        self.jump_to(addr);
                    }
                }
                if ui.button("Close").clicked() {
                    self.search_active = false;
                }
            });
    }

    fn show_reanalyze_dialog(&mut self, ctx: &egui::Context) {
        if !self.reanalyze_active {
            return;
        }
        egui::Window::new("Re-Analyze")
            .collapsible(false)
            .show(ctx, |ui| {
                ui.label("Select analysis stages to re-run:");
                ui.separator();
                ui.checkbox(
                    &mut self.reanalyze_config.discover_functions,
                    "Discover Functions",
                );
                ui.checkbox(
                    &mut self.reanalyze_config.recursive_descent,
                    "Recursive Descent",
                );
                ui.checkbox(&mut self.reanalyze_config.scan_strings, "Scan Strings");
                ui.checkbox(
                    &mut self.reanalyze_config.scan_xrefs,
                    "Scan Cross-References",
                );
                ui.checkbox(&mut self.reanalyze_config.scan_constants, "Scan Constants");
                ui.checkbox(&mut self.reanalyze_config.scan_vtables, "Scan VTables");
                ui.checkbox(
                    &mut self.reanalyze_config.extract_debug_info,
                    "Extract Debug Info",
                );
                ui.checkbox(
                    &mut self.reanalyze_config.type_propagation,
                    "Type Propagation",
                );
                ui.checkbox(
                    &mut self.reanalyze_config.run_analysis_passes,
                    "Run Analysis Passes",
                );
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Select All").clicked() {
                        self.reanalyze_config =
                            re_core::analysis::pipeline::AnalysisConfig::default();
                    }
                    if ui.button("Select None").clicked() {
                        self.reanalyze_config = re_core::analysis::pipeline::AnalysisConfig {
                            discover_functions: false,
                            recursive_descent: false,
                            scan_strings: false,
                            scan_xrefs: false,
                            scan_constants: false,
                            scan_vtables: false,
                            extract_debug_info: false,
                            type_propagation: false,
                            run_analysis_passes: false,
                        };
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Run").clicked() && !self.is_loading() {
                        self.start_reanalysis(ctx);
                        self.reanalyze_active = false;
                    }
                    if ui.button("Cancel").clicked() {
                        self.reanalyze_active = false;
                    }
                });
            });
    }

    fn show_findings_window(&mut self, ctx: &egui::Context) {
        if !self.show_findings_window {
            return;
        }
        egui::Window::new("Analysis Findings")
            .collapsible(false)
            .default_width(600.0)
            .default_height(400.0)
            .show(ctx, |ui| {
                if self.plugin_findings.is_empty() {
                    ui.label("No findings to display.");
                } else {
                    ui.label("Results from the last completed analysis run");
                    let mut jump_to = None;
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for finding in &self.plugin_findings {
                            ui.group(|ui| {
                                ui.horizontal(|ui| {
                                    let color = match finding.category {
                                        re_core::plugin::FindingCategory::Vulnerability => {
                                            egui::Color32::RED
                                        }
                                        re_core::plugin::FindingCategory::Pattern => {
                                            egui::Color32::GREEN
                                        }
                                        re_core::plugin::FindingCategory::Anomaly => {
                                            egui::Color32::YELLOW
                                        }
                                        re_core::plugin::FindingCategory::Info => {
                                            egui::Color32::LIGHT_BLUE
                                        }
                                    };
                                    ui.colored_label(color, format!("{:?}", finding.category));
                                    ui.label(format!("Severity: {:.2}", finding.severity));
                                });
                                ui.horizontal(|ui| {
                                    if ui
                                        .button(format!("Jump to 0x{:X}", finding.address))
                                        .clicked()
                                    {
                                        jump_to = Some(finding.address);
                                    }
                                    ui.label(&finding.message);
                                });
                            });
                        }
                    });
                    if let Some(addr) = jump_to {
                        self.jump_to(addr);
                    }
                }
                if ui.button("Close").clicked() {
                    self.show_findings_window = false;
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::parse_hex_pattern;

    #[test]
    fn hex_search_rejects_the_entire_malformed_pattern() {
        for bad in ["GG", "0", "100", "+A", "?0", "é"] {
            assert!(
                parse_hex_pattern(&format!("48 {bad} 89"))
                    .unwrap_err()
                    .contains(bad)
            );
        }
        assert!(parse_hex_pattern("   ").is_err());
        assert_eq!(
            parse_hex_pattern(" 48  ??  fe ").unwrap(),
            [Some(0x48), None, Some(0xfe)]
        );
    }
}
