//! Exchange analyst edits through the review queue.
use crate::app::SleuthreApp;
#[cfg(test)]
use eframe::egui;

impl SleuthreApp {
    /// Stage peer edits for explicit review.
    pub(crate) fn apply_inbound_collab_events(&mut self) {
        // Reanalysis temporarily owns the current project. Leave its events in the channel.
        if self.reanalysis_receiver.is_some() {
            return;
        }
        let Some(ref broadcaster) = self.collab_broadcaster else {
            return;
        };
        for event in broadcaster.drain_inbound() {
            self.receive_collab_event(&event);
        }
    }

    fn receive_collab_event(&mut self, event: &re_core::collab::CollabEvent) {
        use re_core::project::{PendingAction, ProposalOrigin};
        let Some(project) = &mut self.project else {
            return;
        };
        let Some(kind) = incoming_edit(event, project) else {
            return;
        };
        match project.enqueue_proposal(PendingAction {
            id: uuid::Uuid::new_v4(),
            kind,
            origin: ProposalOrigin::Peer(event.author.clone()),
            rationale: String::new(),
            confidence: None,
        }) {
            Ok(()) => self.approval_queue_open = true,
            Err(e) => self.add_toast(crate::app::ToastKind::Warning, e.to_string()),
        }
    }

    /// Drain any newly-executed `UndoCommand`s from the project's undo stack
    /// and publish them as `CollabEvent`s on the broadcaster, if one is
    /// running. This intercept point captures every mutation regardless of
    /// which dialog or shortcut produced it — wiring publish at each
    /// `execute()` call site would have been a 15-place patch.
    pub(crate) fn broadcast_pending_undo_events(&mut self) {
        let Some(ref bcast) = self.collab_broadcaster else {
            return;
        };
        let Some(ref project) = self.project else {
            return;
        };
        let stack_len = project.applied_edits().len();
        if stack_len <= self.last_published_undo_idx {
            self.last_published_undo_idx = stack_len;
            return;
        }
        let pending = &project.applied_edits()[self.last_published_undo_idx..stack_len];
        for event in pending.iter().flat_map(undo_command_to_events) {
            if let Err(e) = bcast.publish(event) {
                self.output
                    .push_str(&format!("{e}. Some edits were not published.\n"));
                break;
            }
        }
        self.last_published_undo_idx = stack_len;
    }
}

fn incoming_edit(
    event: &re_core::collab::CollabEvent,
    project: &re_core::project::Project,
) -> Option<re_core::project::ActionKind> {
    use re_core::project::ActionKind;
    let payload = &event.payload;
    let parse_addr = |key: &str| -> Option<u64> {
        let value = payload.get(key)?;
        if let Some(address) = value.as_u64() {
            return Some(address);
        }
        let s = value.as_str()?;
        if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(rest, 16).ok()
        } else {
            s.parse().ok()
        }
    };
    Some(match event.kind.as_str() {
        "rename" => {
            let address = parse_addr("address")?;
            let new_name = payload.get("new_name")?.as_str()?.to_owned();
            let old_name = project.functions.get_function(address)?.name.clone();
            ActionKind::Rename {
                address,
                old_name,
                new_name,
            }
        }
        "comment" => {
            let address = parse_addr("address")?;
            let new_comment = match payload.get("text")? {
                serde_json::Value::Null => String::new(),
                text => text.as_str()?.to_owned(),
            };
            ActionKind::Comment {
                address,
                new_comment,
            }
        }
        "set_local_type" => {
            let function = parse_addr("function")?;
            let variable = payload.get("variable")?.as_str()?.to_owned();
            let type_name = payload.get("type")?.as_str()?.to_owned();
            ActionKind::SetLocalType {
                function,
                variable,
                type_name,
            }
        }
        "add_bookmark" | "remove_bookmark" => ActionKind::Bookmark {
            address: parse_addr("address")?,
            note: if event.kind == "add_bookmark" {
                Some(payload["note"].as_str()?.into())
            } else {
                None
            },
        },
        "add_tag" | "remove_tag" => ActionKind::Tag {
            address: parse_addr("address")?,
            tag: payload["tag"].as_str()?.into(),
            present: event.kind == "add_tag",
        },
        "accept_struct_candidate" | "accept_grouped_layout" => ActionKind::AcceptCandidate {
            grouped: event.kind == "accept_grouped_layout",
            function: parse_addr("function")?,
            base: payload["base"].as_str()?.into(),
            type_name: payload["type_name"].as_str()?.into(),
        },
        "set_candidate_status" => ActionKind::CandidateStatus {
            function: parse_addr("function")?,
            base: payload["base"].as_str()?.into(),
            status: evidence_status_from_str(payload["status"].as_str()?)?,
        },
        _ => return None,
    })
}

pub(crate) fn evidence_status_str(
    status: re_core::analysis::struct_inference::EvidenceStatus,
) -> &'static str {
    use re_core::analysis::struct_inference::EvidenceStatus;
    match status {
        EvidenceStatus::Proposed => "proposed",
        EvidenceStatus::Accepted => "accepted",
        EvidenceStatus::Rejected => "rejected",
    }
}

fn evidence_status_from_str(
    s: &str,
) -> Option<re_core::analysis::struct_inference::EvidenceStatus> {
    use re_core::analysis::struct_inference::EvidenceStatus;
    match s {
        "proposed" => Some(EvidenceStatus::Proposed),
        "accepted" => Some(EvidenceStatus::Accepted),
        "rejected" => Some(EvidenceStatus::Rejected),
        _ => None,
    }
}

fn undo_command_to_events(
    cmd: &re_core::project::UndoCommand,
) -> impl Iterator<Item = re_core::collab::CollabEvent> {
    use re_core::project::UndoCommand;
    let mut first = None;
    let (kind, payload) = match cmd {
        // Type-library commands are local. Peers have no review protocol for them.
        UndoCommand::Pseudocode(_) | UndoCommand::Listing(_) | UndoCommand::TypeEdit(_) => {
            return None.into_iter().chain(None);
        }
        UndoCommand::Rename {
            address,
            old_name,
            new_name,
        } => (
            "rename",
            serde_json::json!({
                "address": format!("0x{:x}", address),
                "old_name": old_name,
                "new_name": new_name,
            }),
        ),
        UndoCommand::Comment {
            address,
            new_comment,
            ..
        } => (
            "comment",
            serde_json::json!({
                "address": format!("0x{:x}", address),
                "text": new_comment,
            }),
        ),
        UndoCommand::SetLocalType {
            function,
            variable,
            new,
            ..
        } => (
            "set_local_type",
            serde_json::json!({"function": function, "variable": variable, "type": new.type_ref.display_name()}),
        ),
        UndoCommand::SetBookmark {
            address,
            before,
            after,
        } => (
            if after.is_some() {
                "add_bookmark"
            } else {
                "remove_bookmark"
            },
            serde_json::json!({"address": format!("0x{address:x}"), "note": after.as_ref().or(before.as_ref())}),
        ),
        UndoCommand::AddBookmark { address, note } => (
            "add_bookmark",
            serde_json::json!({"address": format!("0x{:x}", address), "note": note}),
        ),
        UndoCommand::RemoveBookmark { address, note } => (
            "remove_bookmark",
            serde_json::json!({"address": format!("0x{:x}", address), "note": note}),
        ),
        UndoCommand::PatchMemory {
            address, new_bytes, ..
        } => (
            "patch",
            serde_json::json!({
                "address": format!("0x{:x}", address),
                "len": new_bytes.len(),
            }),
        ),
        UndoCommand::RenameTag {
            address,
            before,
            after,
        } => {
            // Peers review tag membership changes individually. Publish the new tag first.
            first = Some(re_core::collab::CollabEvent {
                kind: "add_tag".into(),
                author: "local".into(),
                seq: 0,
                payload: serde_json::json!({"address": format!("0x{address:x}"), "tag": after}),
            });
            (
                "remove_tag",
                serde_json::json!({"address": format!("0x{address:x}"), "tag": before}),
            )
        }
        UndoCommand::AddTag { address, tag } => (
            "add_tag",
            serde_json::json!({"address": format!("0x{:x}", address), "tag": tag}),
        ),
        UndoCommand::RemoveTag { address, tag } => (
            "remove_tag",
            serde_json::json!({"address": format!("0x{:x}", address), "tag": tag}),
        ),
        UndoCommand::AcceptStructCandidate {
            function,
            base,
            type_name,
            grouped,
            ..
        } => (
            if *grouped {
                "accept_grouped_layout"
            } else {
                "accept_struct_candidate"
            },
            serde_json::json!({
                "function": format!("0x{:x}", function),
                "base": base,
                "type_name": type_name,
            }),
        ),
        UndoCommand::SetCandidateStatus {
            function,
            base,
            new_status,
            ..
        } => (
            "set_candidate_status",
            serde_json::json!({
                "function": format!("0x{:x}", function),
                "base": base,
                "status": evidence_status_str(*new_status),
            }),
        ),
    };
    first.into_iter().chain(Some(re_core::collab::CollabEvent {
        kind: kind.into(),
        author: "local".into(),
        seq: 0,
        payload,
    }))
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use re_core::analysis::functions::{CallingConvention, Function};
    use re_core::collab::CollabEvent;
    use re_core::project::{Project, ProposalOrigin, ReviewDecision};

    fn draw_review(
        app: &mut SleuthreApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000.0, 800.0),
            )),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |_| app.show_approval_queue(ctx));
        output.textures_delta.clear();
        output
    }

    fn click_review_button(app: &mut SleuthreApp, ctx: &egui::Context, button: &str) {
        draw_review(app, ctx, vec![]);
        let frame = draw_review(app, ctx, vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == button => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .expect("review button is visible");
        for pressed in [true, false] {
            draw_review(
                app,
                ctx,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        pressed,
                        button: egui::PointerButton::Primary,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
    }

    #[test]
    fn grouped_peer_layout_is_reviewed_and_rebuilt_from_local_evidence() {
        use re_core::analysis::struct_inference::{
            AccessKind, AccessSite, FieldEvidence, StructCandidate,
        };
        let mut project = Project::new("layout".into(), "fixture".into());
        project.struct_candidates.push(StructCandidate {
            function: 0x1000,
            function_name: "copy".into(),
            base: "rdi".into(),
            confidence: 0.7,
            status: Default::default(),
            accepted_type: None,
            prior_review: None,
            fields: vec![FieldEvidence {
                offset: 0,
                size: 4,
                accesses: [2, 4]
                    .into_iter()
                    .map(|size| AccessSite {
                        address: 0x1000 + u64::from(size),
                        kind: AccessKind::Write,
                        size,
                    })
                    .collect(),
            }],
        });
        project
            .accept_grouped_layout(0x1000, "rdi", "Word")
            .unwrap();
        let event = undo_command_to_events(project.applied_edits().last().unwrap())
            .next()
            .unwrap();
        assert_eq!(event.kind, "accept_grouped_layout");
        project.undo().unwrap();
        let mut app = SleuthreApp::default();
        app.project = Some(project);
        app.receive_collab_event(&event);
        let p = app.project.as_mut().unwrap();
        assert!(p.types.get_type("Word").is_none());
        p.approve_action(p.pending_actions()[0].id).unwrap();
        assert!(p.types.get_type("Word_view_0").is_some());
        p.undo().unwrap();
        assert!(p.types.get_type("Word_view_0").is_none());
    }

    #[test]
    fn tag_rename_produces_two_reviewable_peer_changes() {
        let mut app = SleuthreApp::default();
        let mut p = Project::new("sample".into(), "sample.bin".into());
        p.tags.insert(16, vec!["todo".into()]);
        app.project = Some(p);
        let rename = re_core::project::UndoCommand::RenameTag {
            address: 16,
            before: "todo".into(),
            after: "done".into(),
        };
        for event in undo_command_to_events(&rename) {
            app.receive_collab_event(&event);
        }
        let p = app.project.as_mut().unwrap();
        assert_eq!(p.tags[&16], ["todo"]);
        assert_eq!(p.pending_actions().len(), 2);
        p.approve_action(p.pending_actions()[0].id).unwrap();
        assert_eq!(p.tags[&16], ["todo", "done"]);
        p.approve_action(p.pending_actions()[0].id).unwrap();
        assert_eq!(p.tags[&16], ["done"]);
    }

    #[test]
    fn peer_bookmarks_and_tags_are_reviewed_and_undo_uses_local_state() {
        let mut app = SleuthreApp::default();
        let mut p = Project::new("sample".into(), "sample.bin".into());
        p.bookmarks.insert(16, "original".into());
        app.project = Some(p);
        for kind in ["add_bookmark", "add_tag"] {
            app.receive_collab_event(&CollabEvent {
                kind: kind.into(),
                author: "peer".into(),
                seq: 0,
                payload: serde_json::json!({"address":16,"note":"new","tag":"suspect"}),
            });
        }
        let p = app.project.as_mut().unwrap();
        assert_eq!(p.bookmarks[&16], "original");
        assert!(p.tags.is_empty());
        assert_eq!(p.pending_actions().len(), 2);
        p.approve_action(p.pending_actions()[0].id).unwrap();
        assert_eq!(p.bookmarks[&16], "new");
        p.undo().unwrap();
        assert_eq!(p.bookmarks[&16], "original");
    }

    #[test]
    fn peer_renames_are_reviewed_and_both_decisions_reopen_in_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("review.slre");
        let mut app = SleuthreApp::default();
        let mut project = Project::new("sample".into(), dir.path().join("sample.bin"));
        for (addr, name) in [(16, "first"), (32, "second")] {
            project.functions.add_function(Function {
                start_address: addr,
                end_address: None,
                name: name.into(),
                calling_convention: CallingConvention::default(),
                stack_frame_size: 0,
            });
        }
        app.project = Some(project);
        for (author, address, new_name) in [("Jo", "0x10", "parse"), ("Lee", "0x20", "decode")] {
            app.receive_collab_event(&CollabEvent {
                kind: "rename".into(),
                author: author.into(),
                seq: 0,
                payload: serde_json::json!({"address":address, "new_name":new_name}),
            });
        }
        let project = app.project.as_ref().unwrap();
        assert_eq!(project.pending_actions().len(), 2);
        assert!(project.review_history().is_empty());
        assert_eq!(project.functions.functions[&16].name, "first");
        let ctx = egui::Context::default();
        click_review_button(&mut app, &ctx, "Approve");
        click_review_button(&mut app, &ctx, "Reject");
        let project = app.project.as_mut().unwrap();
        assert_eq!(project.applied_edits().len(), 1);
        assert!(project.pending_actions().is_empty());
        project.save_new(&path).unwrap();
        drop(app);

        let mut app = SleuthreApp::default();
        app.load_project_from_path(&path);
        let project = app.project.as_ref().unwrap();
        assert!(project.pending_actions().is_empty());
        assert_eq!(project.functions.functions[&16].name, "parse");
        assert_eq!(project.functions.functions[&32].name, "second");
        let history = project.review_history();
        assert_eq!(history.len(), 2);
        for (record, (outcome, author, before)) in history.iter().zip([
            (ReviewDecision::Accepted, "Jo", "first"),
            (ReviewDecision::Rejected, "Lee", "second"),
        ]) {
            assert_eq!(record.decision, outcome);
            assert_eq!(record.proposal.origin, ProposalOrigin::Peer(author.into()));
            assert_eq!(record.before.as_deref(), Some(before));
        }
        app.approval_queue_open = true;
        let ctx = egui::Context::default();
        draw_review(&mut app, &ctx, vec![]);
        let frame = draw_review(&mut app, &ctx, vec![]);
        let labels: Vec<_> = frame
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect();
        for text in [
            "Accepted",
            "Rejected",
            "Peer · Jo",
            "Peer · Lee",
            "Function name at 0x10",
            "Function name at 0x20",
            "Before   first",
            "Before   second",
            "Applied   parse",
            "Proposed   decode",
        ] {
            assert!(labels.contains(&text), "missing {text} in {labels:?}");
        }
    }
}
