//! One approval boundary for analyst, peer and agent proposals.
use super::{ActionKind, PendingAction, Project, ReviewDecision, ReviewedAction, UndoCommand};
use crate::{Error, Result};
use serde::de::{Deserializer, SeqAccess, Visitor};

impl Project {
    pub const MAX_PENDING_ACTIONS: usize = 1024;

    /// Enforce the live queue limit while decoding saved proposals. A load error
    /// discards the entire in-progress project, including any restored entries.
    pub(super) fn restore_proposals(&mut self, input: &str) -> Result<()> {
        struct Queue<'a>(&'a mut Project);

        impl<'de> Visitor<'de> for Queue<'_> {
            type Value = ();

            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("a list of pending proposals")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
                while let Some(action) = seq.next_element()? {
                    self.0
                        .enqueue_proposal(action)
                        .map_err(serde::de::Error::custom)?;
                }
                Ok(())
            }
        }

        let mut decoder = serde_json::Deserializer::from_str(input);
        decoder
            .deserialize_seq(Queue(self))
            .and_then(|_| decoder.end())
            .map_err(|e| Error::Database(format!("Invalid pending actions: {e}")))
    }

    pub fn pending_actions(&self) -> &[PendingAction] {
        &self.pending_actions
    }

    pub fn enqueue_proposal(&mut self, proposal: PendingAction) -> Result<()> {
        if self.pending_actions.len() >= Self::MAX_PENDING_ACTIONS {
            return Err(Error::Analysis("Proposal queue is full".into()));
        }
        if self.pending_actions.iter().any(|a| a.id == proposal.id)
            || self
                .review_history
                .iter()
                .any(|r| r.proposal.id == proposal.id)
        {
            return Err(Error::Analysis("Duplicate proposal identifier".into()));
        }
        self.pending_actions.push(proposal);
        self.mark_edited();
        Ok(())
    }

    /// Read the current local value targeted by a proposal.
    pub fn proposal_current_value(&self, kind: &ActionKind) -> Option<String> {
        match kind {
            ActionKind::Bookmark { address, .. } => self.bookmarks.get(address).cloned(),
            ActionKind::Tag { address, tag, .. } => self
                .tags
                .get(address)
                .filter(|tags| tags.contains(tag))
                .map(|_| tag.clone()),
            ActionKind::AcceptCandidate { function, base, .. }
            | ActionKind::CandidateStatus { function, base, .. } => self
                .struct_candidates
                .iter()
                .find(|c| c.function == *function && c.base == *base)
                .map(|c| format!("{:?}", c.status)),
            ActionKind::Rename { address, .. } => self
                .functions
                .get_function(*address)
                .map(|f| f.name.clone()),
            ActionKind::Comment { address, .. } => self.comments.get(address).cloned(),
            ActionKind::SetLocalType {
                function, variable, ..
            } => self
                .types
                .local_variables
                .get(function)?
                .iter()
                .find(|v| v.name == *variable)
                .map(|v| v.type_ref.display_name()),
        }
    }

    pub fn approve_action(&mut self, id: uuid::Uuid) -> Result<String> {
        self.review_action(id, ReviewDecision::Accepted)
    }

    /// Resolve a pending proposal exactly once. A failed approval leaves it pending.
    pub fn review_action(&mut self, id: uuid::Uuid, decision: ReviewDecision) -> Result<String> {
        let index = self
            .pending_actions
            .iter()
            .position(|action| action.id == id)
            .ok_or_else(|| Error::Analysis("Unknown proposal".into()))?;
        let kind = &self.pending_actions[index].kind;
        let before = self.proposal_current_value(kind);
        let (message, applied_value) = match decision {
            ReviewDecision::Accepted => {
                let command = self.proposal_command(kind)?;
                let message = self.execute(command);
                (
                    message,
                    self.proposal_current_value(&self.pending_actions[index].kind),
                )
            }
            ReviewDecision::Rejected => ("Proposal rejected".into(), None),
        };
        let proposal = self.pending_actions.remove(index);
        self.mark_edited();
        self.review_history.push(ReviewedAction {
            proposal,
            decision,
            before,
            applied_value,
        });
        Ok(message)
    }

    fn proposal_command(&self, kind: &ActionKind) -> Result<UndoCommand> {
        Ok(match kind {
            ActionKind::Bookmark { address, note } => UndoCommand::SetBookmark {
                address: *address,
                before: self.bookmarks.get(address).cloned(),
                after: note.clone(),
            },
            ActionKind::Tag {
                address,
                tag,
                present,
            } => {
                if self
                    .tags
                    .get(address)
                    .is_some_and(|tags| tags.contains(tag))
                    == *present
                {
                    return Err(Error::Analysis("Tag already in requested state".into()));
                }
                if *present {
                    UndoCommand::AddTag {
                        address: *address,
                        tag: tag.clone(),
                    }
                } else {
                    UndoCommand::RemoveTag {
                        address: *address,
                        tag: tag.clone(),
                    }
                }
            }
            ActionKind::AcceptCandidate {
                function,
                base,
                type_name,
                grouped,
            } => self
                .build_layout_acceptance(*function, base, type_name, *grouped)
                .ok_or_else(|| {
                    Error::Analysis("Candidate unavailable or already accepted".into())
                })?,
            ActionKind::CandidateStatus {
                function,
                base,
                status,
            } => self
                .build_set_candidate_status(*function, base, *status)
                .ok_or_else(|| Error::Analysis("Candidate unavailable or unchanged".into()))?,
            ActionKind::Rename {
                address, new_name, ..
            } => {
                let func = self
                    .functions
                    .get_function(*address)
                    .ok_or_else(|| Error::Analysis("Unknown function".into()))?;
                UndoCommand::Rename {
                    address: *address,
                    old_name: func.name.clone(),
                    new_name: new_name.clone(),
                }
            }
            ActionKind::Comment {
                address,
                new_comment,
            } => UndoCommand::Comment {
                address: *address,
                old_comment: self.comments.get(address).cloned(),
                new_comment: (!new_comment.is_empty()).then(|| new_comment.clone()),
            },
            ActionKind::SetLocalType {
                function,
                variable,
                type_name,
            } => {
                if self.functions.get_function(*function).is_none()
                    || type_name.len() > 256
                    || variable.is_empty()
                    || type_name.trim().is_empty()
                {
                    return Err(Error::Analysis("Invalid local type proposal".into()));
                }
                let old = self
                    .types
                    .local_variables
                    .get(function)
                    .and_then(|locals| locals.iter().find(|v| v.name == *variable))
                    .cloned();
                let location = old
                    .as_ref()
                    .map(|v| v.location.clone())
                    .unwrap_or_else(|| crate::types::VariableLocation::Register(variable.clone()));
                let new = crate::types::VariableInfo {
                    name: variable.clone(),
                    type_ref: crate::types::parse_type_str(type_name),
                    location,
                };
                UndoCommand::SetLocalType {
                    function: *function,
                    variable: variable.clone(),
                    old,
                    new,
                }
            }
        })
    }
}
