//! Inference Evidence panel: shows signature sources and struct-pointer candidates recorded by
//! the analysis pipeline. Each candidate lists the concrete access sites
//! (address, read/write, width) behind every inferred field plus a heuristic
//! confidence, and can be accepted (materializing a struct type), rejected,
//! or reset — all undoable through the project command stack.

use eframe::egui;
use re_core::analysis::struct_inference::{AccessKind, EvidenceStatus, StructCandidate};

use crate::app::SleuthreApp;

/// Amber shared with the decompiler's "⚠ inferred signature" badge so both
/// inference surfaces read as one system.
pub(crate) const INFERRED_AMBER: egui::Color32 = egui::Color32::from_rgb(200, 170, 90);

/// Deferred accept/reject/reset intent from the evidence panel's scroll-area
/// closure — it cannot call `&mut self` project methods while the candidate
/// list is borrowed, so clicks stash intent here for the post-closure handler.
pub(crate) enum InferenceAction {
    Accept {
        function: u64,
        base: String,
        type_name: String,
        grouped: bool,
    },
    SetStatus {
        function: u64,
        base: String,
        status: EvidenceStatus,
    },
}

impl SleuthreApp {
    pub(crate) fn show_inference_evidence(&mut self, ui: &mut egui::Ui) {
        let Some(project) = &self.project else {
            ui.label("No binary loaded.");
            return;
        };
        let candidates = &project.struct_candidates;
        let mut edit_field = None;

        ui.horizontal(|ui| {
            ui.heading("Inference Evidence");
            ui.add_space(8.0);
            if !self.inference_signatures {
                ui.label(
                    egui::RichText::new(summary_line(candidates))
                        .size(11.0)
                        .color(self.syntax.text_dim),
                );
            }
        });
        ui.separator();
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.inference_signatures, false, "Structures");
            ui.selectable_value(
                &mut self.inference_signatures,
                true,
                format!("Signatures ({})", project.signature_evidence.len()),
            );
        });
        if self.inference_signatures {
            if let Some(addr) = signature_rows(
                ui,
                project,
                &mut self.inference_filter,
                &mut self.signature_conflicts_only,
            ) {
                self.follow_reference(self.current_address, addr);
                self.deferred_tab = Some(crate::app::Tab::Decompiler);
            }
            return;
        }

        if candidates.is_empty() {
            ui.label(
                egui::RichText::new(
                    "No struct candidates recorded. Evidence appears after running \
                     analysis with struct inference enabled — re-analyze the binary \
                     if this project predates inference.",
                )
                .color(self.syntax.text_dim),
            );
            return;
        }

        // Filter row
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.add(
                egui::TextEdit::singleline(&mut self.inference_filter)
                    .desired_width(180.0)
                    .hint_text("function, address, or register..."),
            );
            ui.checkbox(&mut self.inference_show_rejected, "Show rejected");
            ui.add_space(8.0);
            ui.label("Min confidence:");
            ui.add(
                egui::Slider::new(&mut self.inference_min_confidence, 0.0..=1.0).fixed_decimals(2),
            );
        });
        ui.separator();

        let mut jump_to: Option<u64> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            let mut shown = 0usize;
            for cand in candidates {
                if !candidate_visible(
                    cand,
                    &self.inference_filter,
                    self.inference_show_rejected,
                    self.inference_min_confidence,
                ) {
                    continue;
                }
                shown += 1;
                let key = (cand.function, cand.base.clone());
                let expanded = self.inference_expanded.contains(&key);

                ui.horizontal(|ui| {
                    if ui.small_button(if expanded { "▼" } else { "▶" }).clicked() {
                        if expanded {
                            self.inference_expanded.remove(&key);
                        } else {
                            self.inference_expanded.insert(key.clone());
                        }
                    }
                    ui.label(egui::RichText::new(&cand.function_name).strong());
                    ui.label(
                        egui::RichText::new(format!("{:08X}", cand.function))
                            .monospace()
                            .color(self.syntax.address),
                    );
                    ui.label(
                        egui::RichText::new(&cand.base)
                            .monospace()
                            .color(self.syntax.register),
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "{} field{}",
                            cand.fields.len(),
                            if cand.fields.len() == 1 { "" } else { "s" }
                        ))
                        .size(11.0)
                        .color(self.syntax.text_dim),
                    );
                    ui.label(
                        egui::RichText::new(format!("{:.0}%", cand.confidence * 100.0))
                            .size(11.0)
                            .color(self.syntax.number),
                    )
                    .on_hover_text("Heuristic confidence — never claims certainty.");
                    ui.label(status_chip(cand));

                    match cand.status {
                        EvidenceStatus::Proposed => {
                            if ui.add_enabled(cand.layout_size().is_some(),egui::Button::new("Accept").small())
                                .on_disabled_hover_text("Expand this candidate to check for a grouped layout. Separate fields require disjoint, consistent widths.")
                                .clicked() {
                                let type_name = self
                                    .inference_type_names
                                    .get(&key)
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| cand.suggested_type_name());
                                self.pending_inference_action = Some(InferenceAction::Accept {
                                    function: cand.function,
                                    base: cand.base.clone(),
                                    type_name,
                                    grouped:false,
                                });
                            }
                            if ui.small_button("Reject").clicked() {
                                self.pending_inference_action = Some(InferenceAction::SetStatus {
                                    function: cand.function,
                                    base: cand.base.clone(),
                                    status: EvidenceStatus::Rejected,
                                });
                            }
                        }
                        EvidenceStatus::Accepted | EvidenceStatus::Rejected => {
                            if ui.small_button("Reset").clicked() {
                                self.pending_inference_action = Some(InferenceAction::SetStatus {
                                    function: cand.function,
                                    base: cand.base.clone(),
                                    status: EvidenceStatus::Proposed,
                                });
                            }
                        }
                    }
                });

                if expanded {
                    ui.indent(("inference_cand", cand.function, &cand.base), |ui| {
                        if cand.status == EvidenceStatus::Proposed {
                            if let Some(previous) = &cand.prior_review {
                                ui.colored_label(INFERRED_AMBER, format!("Previous decision · {:?} · {} fields", previous.status, previous.fields.len()));
                                if let Some(name) = &previous.type_name {
                                    ui.label(format!("Existing type {name} is preserved. Choose a new name to create another layout."));
                                }
                                ui.collapsing("Previously reviewed accesses", |ui| {
                                    for field in &previous.fields {
                                        for site in &field.accesses {
                                            ui.monospace(format!("+{:#x}  {:08X}  {:?}  {} B", field.offset, site.address, site.kind, site.size));
                                        }
                                    }
                                });
                            }
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("Type name:").size(11.0));
                                let name = self
                                    .inference_type_names
                                    .entry(key.clone())
                                    .or_insert_with(|| cand.suggested_type_name());
                                ui.add(egui::TextEdit::singleline(name).desired_width(220.0));
                            });
                            let typed = self.inference_type_names[&key].trim();
                            let fallback;
                            let name = if typed.is_empty() {
                                fallback = cand.suggested_type_name();
                                &fallback
                            } else {
                                typed
                            };
                            if grouped_preview(ui, cand, name, &project.types) {
                                self.pending_inference_action = Some(InferenceAction::Accept {
                                    function: cand.function,
                                    base: cand.base.clone(),
                                    type_name: name.into(),
                                    grouped: true,
                                });
                            }
                        }
                        if let Some(size)=cand.layout_size(){
                            let used:usize=cand.fields.iter().map(|f|usize::from(f.size)).sum();
                            ui.weak(format!("{size} bytes observed · {} bytes without accesses",size-used));
                        }else if cand.status==EvidenceStatus::Proposed{
                            ui.colored_label(INFERRED_AMBER,"These accesses cannot be represented by separate scalar fields.");
                        }
                        if cand.status==EvidenceStatus::Accepted{
                            ui.weak("Re-analyze with type propagation to update related functions.");
                        }
                        egui::Grid::new(("inference_fields", cand.function, &cand.base))
                            .striped(true)
                            .min_col_width(60.0)
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new("Field").strong().size(11.0));
                                ui.label(egui::RichText::new("Access").strong().size(11.0));
                                ui.label(egui::RichText::new("Kind").strong().size(11.0));
                                ui.label(egui::RichText::new("Size").strong().size(11.0));
                                ui.end_row();

                                let mut previous_end = 0;
                                for field in &cand.fields {
                                    let overlap = field.offset < previous_end;
                                    previous_end = previous_end.max(field.offset.saturating_add(u64::from(field.size)));
                                    let mixed = field.accesses.iter().any(|a| a.size != field.size);
                                    if overlap || mixed {
                                        ui.colored_label(INFERRED_AMBER, if overlap { "Overlapping field" } else { "Mixed widths" });
                                        ui.end_row();
                                    }
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "+0x{:x} ({}B, {} access{})",
                                            field.offset,
                                            field.size,
                                            field.accesses.len(),
                                            if field.accesses.len() == 1 { "" } else { "es" },
                                        ))
                                        .monospace()
                                        .size(11.0),
                                    );
                                    if cand.status==EvidenceStatus::Accepted && let Some(owner)=&cand.accepted_type {
                                        let widths:std::collections::BTreeSet<_>=field.accesses.iter().map(|a|a.size).collect();
                                        for (i,width) in widths.into_iter().enumerate(){
                                            if i!=0{ui.label("");}
                                            if let Some(path)=project.types.member_path(owner,field.offset,width)
                                                && let Some((label,ty,member,index))=member_label(&path){
                                                ui.monospace(label);
                                                ui.monospace(ty);
                                                if ui.small_button("Edit field").clicked(){
                                                    edit_field=Some((member,index));
                                                }
                                            }else{
                                                ui.weak(format!("No matching {width} B member"));
                                                ui.label("");
                                                ui.label("");
                                            }
                                            ui.end_row();
                                        }
                                    }else{
                                        ui.monospace(format!("field_{:x}",field.offset));
                                        ui.label("");
                                        ui.label("");
                                        ui.end_row();
                                    }

                                    for access in &field.accesses {
                                        ui.label("");
                                        if ui
                                            .add(
                                                egui::Label::new(
                                                    egui::RichText::new(format!(
                                                        "{:08X}",
                                                        access.address
                                                    ))
                                                    .monospace()
                                                    .color(self.syntax.link),
                                                )
                                                .sense(egui::Sense::click()),
                                            )
                                            .clicked()
                                        {
                                            jump_to = Some(access.address);
                                        }
                                        let (kind_str, kind_color) = match access.kind {
                                            AccessKind::Read => ("Read", self.syntax.number),
                                            AccessKind::Write => ("Write", self.syntax.string),
                                        };
                                        ui.label(
                                            egui::RichText::new(kind_str)
                                                .color(kind_color)
                                                .size(11.0),
                                        );
                                        ui.label(
                                            egui::RichText::new(format!("{}B", access.size))
                                                .size(11.0),
                                        );
                                        ui.end_row();
                                    }
                                }
                            });
                    });
                }
                ui.separator();
            }

            if shown == 0 {
                ui.label(
                    egui::RichText::new("No candidates match the current filter.")
                        .color(self.syntax.text_dim),
                );
            }
        });

        if let Some((owner, index)) = edit_field {
            if self.structures.edit_recovered_field(project, &owner, index) {
                self.deferred_tab = Some(crate::app::Tab::Structures);
            } else {
                self.add_toast(
                    crate::app::ToastKind::Warning,
                    "Finish the current structure edit first.".into(),
                );
            }
        }

        // Apply deferred accept/reject/reset now that the candidate borrow
        // has ended; both wrappers are undoable and return a log description.
        if let Some(action) = self.pending_inference_action.take() {
            let desc = match (&mut self.project, action) {
                (
                    Some(project),
                    InferenceAction::Accept {
                        function,
                        base,
                        type_name,
                        grouped,
                    },
                ) => {
                    if grouped {
                        project.accept_grouped_layout(function, &base, &type_name)
                    } else {
                        project.accept_struct_candidate(function, &base, &type_name)
                    }
                }
                (
                    Some(project),
                    InferenceAction::SetStatus {
                        function,
                        base,
                        status,
                    },
                ) => project.set_struct_candidate_status(function, &base, status),
                (None, _) => None,
            };
            if let Some(desc) = desc {
                self.output.push_str(&desc);
                self.output.push('\n');
                self.add_toast(crate::app::ToastKind::Success, desc);
            } else {
                self.add_toast(
                    crate::app::ToastKind::Warning,
                    "Check the layout and choose a valid structure name.".into(),
                );
            }
        }

        if let Some(addr) = jump_to {
            self.jump_to(addr);
        }
    }
}

fn slot_name(parameter: Option<usize>) -> String {
    parameter.map_or_else(|| "return".into(), |i| format!("arg{i}"))
}

fn signature_source(anchor: &re_core::analysis::type_propagation::SignatureAnchor) -> String {
    use re_core::types::SignatureSource;
    let source = match anchor.source {
        Some(SignatureSource::Manual) => "manual",
        Some(SignatureSource::DebugInfo) => "debug info",
        Some(SignatureSource::TypeLibrary) => "type library",
        Some(SignatureSource::Inferred) => "scalar instruction",
        None => "reviewed layout",
    };
    let promotion = anchor
        .promoted_to
        .as_ref()
        .map(|ty| format!(" → {ty}"))
        .unwrap_or_default();
    format!(
        "{}{promotion} · {source} {:#x} {}",
        anchor.type_name,
        anchor.function,
        slot_name(anchor.parameter)
    )
}

fn signature_rows(
    ui: &mut egui::Ui,
    project: &re_core::project::Project,
    filter: &mut String,
    conflicts: &mut bool,
) -> Option<u64> {
    if project.signature_evidence.is_empty() {
        ui.label("Run Re-Analyze with type propagation enabled to collect signature evidence.");
        return None;
    }
    ui.horizontal_wrapped(|ui| {
        ui.label("Filter");
        ui.add(
            egui::TextEdit::singleline(filter)
                .desired_width(180.)
                .hint_text("function or address"),
        );
        ui.checkbox(conflicts, "Conflicts only");
    });
    ui.weak("Last type propagation run · Scores rank evidence out of 100. Re-analyze after edits.");
    let query = filter.trim().to_ascii_lowercase();
    let mut rows = vec![];
    for (&addr, report) in &project.signature_evidence {
        let name = project
            .functions
            .get_function(addr)
            .map_or("unknown", |f| f.name.as_str());
        if !query.is_empty()
            && !name.to_ascii_lowercase().contains(&query)
            && !format!("{addr:08x}").contains(query.trim_start_matches("0x"))
        {
            continue;
        }
        for item in report {
            if !*conflicts || item.conflict.is_some() {
                rows.push((addr, name, item));
            }
        }
    }
    if rows.is_empty() {
        ui.label("No signature evidence matches these filters.");
        return None;
    }
    let mut jump = None;
    let height = ui
        .spacing()
        .interact_size
        .y
        .max(ui.text_style_height(&egui::TextStyle::Body));
    egui::ScrollArea::vertical()
        .id_salt("signature_evidence")
        .show_rows(ui, height, rows.len(), |ui, range| {
            for &(addr, name, item) in &rows[range] {
                ui.horizontal(|ui| {
                    ui.set_height(height);
                    if ui
                        .link(format!("Open {addr:#x}"))
                        .on_hover_text(name)
                        .clicked()
                    {
                        jump = Some(addr);
                    }
                    ui.monospace(slot_name(item.parameter));
                    let source = signature_source(&item.anchor);
                    let detail = if let Some(other) = &item.conflict {
                        ui.colored_label(INFERRED_AMBER, "Conflict");
                        format!("{source} vs {}", signature_source(other))
                    } else {
                        ui.strong(format!("{}/100", item.confidence));
                        let state = if item.applied {
                            ""
                        } else {
                            " · held until earlier arguments are known"
                        };
                        format!(
                            "{source} · {} transfer{} · {} source{}{state}",
                            item.transfers,
                            if item.transfers == 1 { "" } else { "s" },
                            item.sources,
                            if item.sources == 1 { "" } else { "s" }
                        )
                    };
                    ui.add(egui::Label::new(&detail).truncate())
                        .on_hover_text(detail);
                });
            }
        });
    jump
}

fn grouped_preview(
    ui: &mut egui::Ui,
    candidate: &StructCandidate,
    name: &str,
    types: &re_core::types::TypeManager,
) -> bool {
    use re_core::types::CompoundType;
    let Some(plan) = candidate.grouped_layout(name) else {
        return false;
    };
    ui.strong("Suggested layout");
    egui::ScrollArea::vertical()
        .id_salt("grouped_preview")
        .max_height(136.)
        .show(ui, |ui| {
            for ty in &plan {
                if let CompoundType::Struct { fields, size, name }
                | CompoundType::Union { fields, size, name } = ty
                {
                    ui.weak(format!("{} {name} · {size} bytes", ty.kind_name()));
                    for f in fields {
                        ui.monospace(format!(
                            "  +{:#x}  {}  {}",
                            f.offset,
                            f.type_ref.display_name(),
                            f.name
                        ));
                    }
                }
            }
        });
    if let Some(ty) = plan.iter().find(|ty| types.get_type(ty.name()).is_some()) {
        ui.colored_label(
            INFERRED_AMBER,
            format!("{} already exists. Choose another name.", ty.name()),
        );
        return false;
    }
    if plan.iter().any(|ty| ty.name().len() > 64) {
        ui.colored_label(
            INFERRED_AMBER,
            "Choose a shorter name so generated type names fit in 64 characters.",
        );
        return false;
    }
    ui.button("Accept grouped layout").clicked()
}

// A scalar array is edited at its declaration. For an array of records
// the last field belongs to the embedded type shared by all elements.
fn member_label(
    path: &[re_core::types::MemberStep<'_>],
) -> Option<(String, String, String, usize)> {
    use re_core::types::MemberStep;
    let mut label = String::new();
    let mut member = None;
    for step in path {
        match step {
            MemberStep::Field {
                field,
                index,
                owner,
            } => {
                if !label.is_empty() {
                    label.push('.');
                }
                label.push_str(&field.name);
                member = Some((field.type_ref.display_name(), owner.to_string(), *index));
            }
            MemberStep::Index { index: i, .. } => label.push_str(&format!("[{i}]")),
        }
    }
    member.map(|(ty, owner, index)| (label, ty, owner, index))
}

/// Status chip text: amber Proposed (matching the decompiler badge), green
/// Accepted (with the materialized type name), gray struck-through Rejected.
fn status_chip(cand: &StructCandidate) -> egui::RichText {
    match cand.status {
        EvidenceStatus::Proposed if cand.prior_review.is_some() => {
            egui::RichText::new("Evidence changed").color(INFERRED_AMBER)
        }
        EvidenceStatus::Proposed => egui::RichText::new("Proposed").color(INFERRED_AMBER),
        EvidenceStatus::Accepted => {
            let label = match &cand.accepted_type {
                Some(t) => format!("Accepted as {}", t),
                None => "Accepted".to_string(),
            };
            egui::RichText::new(label).color(egui::Color32::from_rgb(120, 190, 120))
        }
        EvidenceStatus::Rejected => egui::RichText::new("Rejected")
            .color(egui::Color32::GRAY)
            .strikethrough(),
    }
    .size(11.0)
}

/// Pure visibility predicate for one candidate under the panel's filter
/// controls. The text filter matches the function name, the function address
/// (hex, with or without `0x` / zero-padding), or the base register.
fn candidate_visible(
    cand: &StructCandidate,
    filter: &str,
    show_rejected: bool,
    min_confidence: f32,
) -> bool {
    if cand.status == EvidenceStatus::Rejected && !show_rejected {
        return false;
    }
    if cand.confidence < min_confidence {
        return false;
    }
    let filter = filter.trim().to_lowercase();
    if filter.is_empty() {
        return true;
    }
    let addr_query = filter.strip_prefix("0x").unwrap_or(&filter);
    cand.function_name.to_lowercase().contains(&filter)
        || cand.base.to_lowercase().contains(&filter)
        || (!addr_query.is_empty()
            && (format!("{:x}", cand.function).contains(addr_query)
                || format!("{:08x}", cand.function).contains(addr_query)))
}

/// Header summary, e.g. `12 candidates — 3 accepted, 2 rejected`.
fn summary_line(candidates: &[StructCandidate]) -> String {
    let total = candidates.len();
    if total == 0 {
        return "no candidates".to_string();
    }
    let accepted = candidates
        .iter()
        .filter(|c| c.status == EvidenceStatus::Accepted)
        .count();
    let rejected = candidates
        .iter()
        .filter(|c| c.status == EvidenceStatus::Rejected)
        .count();
    format!(
        "{} candidate{} — {} accepted, {} rejected",
        total,
        if total == 1 { "" } else { "s" },
        accepted,
        rejected
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use re_core::analysis::struct_inference::{AccessSite, FieldEvidence};

    fn candidate(
        name: &str,
        function: u64,
        base: &str,
        confidence: f32,
        status: EvidenceStatus,
    ) -> StructCandidate {
        StructCandidate {
            function,
            function_name: name.to_string(),
            base: base.to_string(),
            fields: vec![FieldEvidence {
                offset: 8,
                size: 4,
                accesses: vec![AccessSite {
                    address: function + 0x10,
                    kind: AccessKind::Read,
                    size: 4,
                }],
            }],
            confidence,
            status,
            prior_review: None,
            accepted_type: None,
        }
    }

    #[test]
    fn filter_matches_name_address_and_base() {
        let c = candidate(
            "ProcessPacket",
            0x401200,
            "rdi",
            0.7,
            EvidenceStatus::Proposed,
        );
        assert!(candidate_visible(&c, "", false, 0.0));
        assert!(candidate_visible(&c, "processpa", false, 0.0));
        assert!(candidate_visible(&c, "401200", false, 0.0));
        assert!(candidate_visible(&c, "0x401200", false, 0.0));
        assert!(candidate_visible(&c, "00401200", false, 0.0));
        assert!(candidate_visible(&c, "RDI", false, 0.0));
        assert!(!candidate_visible(&c, "unrelated", false, 0.0));
        // A bare "0x" must not match everything.
        assert!(!candidate_visible(&c, "0x", false, 0.0));
    }

    #[test]
    fn rejected_hidden_unless_opted_in() {
        let c = candidate("f", 0x1000, "rsi", 0.9, EvidenceStatus::Rejected);
        assert!(!candidate_visible(&c, "", false, 0.0));
        assert!(candidate_visible(&c, "", true, 0.0));
    }

    #[test]
    fn min_confidence_threshold() {
        let c = candidate("f", 0x1000, "rdi", 0.5, EvidenceStatus::Proposed);
        assert!(candidate_visible(&c, "", false, 0.5));
        assert!(!candidate_visible(&c, "", false, 0.51));
    }

    #[test]
    fn summary_counts() {
        let cands = vec![
            candidate("a", 0x1, "rdi", 0.5, EvidenceStatus::Proposed),
            candidate("b", 0x2, "rsi", 0.5, EvidenceStatus::Accepted),
            candidate("c", 0x3, "rdx", 0.5, EvidenceStatus::Accepted),
            candidate("d", 0x4, "rcx", 0.5, EvidenceStatus::Rejected),
        ];
        assert_eq!(
            summary_line(&cands),
            "4 candidates — 2 accepted, 1 rejected"
        );
    }

    #[test]
    fn summary_singular_and_empty() {
        assert_eq!(summary_line(&[]), "no candidates");
        let one = vec![candidate("a", 0x1, "rdi", 0.5, EvidenceStatus::Proposed)];
        assert_eq!(summary_line(&one), "1 candidate — 0 accepted, 0 rejected");
    }
}
