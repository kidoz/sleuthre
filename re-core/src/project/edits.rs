//! Reversible project mutations and their undo history.
use super::{EvidenceStatus, ListingEdit, Project, PseudocodeEdit, TypeEdit};
use crate::{Error, Result};

/// A reversible command for the undo/redo system.
#[derive(Debug, Clone)]
pub enum UndoCommand {
    Pseudocode(Box<PseudocodeEdit>),
    Listing(Box<ListingEdit>),
    TypeEdit(Box<TypeEdit>),
    SetBookmark {
        address: u64,
        before: Option<String>,
        after: Option<String>,
    },
    Rename {
        address: u64,
        old_name: String,
        new_name: String,
    },
    Comment {
        address: u64,
        old_comment: Option<String>,
        new_comment: Option<String>,
    },
    SetLocalType {
        function: u64,
        variable: String,
        old: Option<crate::types::VariableInfo>,
        new: crate::types::VariableInfo,
    },
    AddBookmark {
        address: u64,
        note: String,
    },
    RemoveBookmark {
        address: u64,
        note: String,
    },
    PatchMemory {
        address: u64,
        old_bytes: Vec<u8>,
        new_bytes: Vec<u8>,
    },
    RenameTag {
        address: u64,
        before: String,
        after: String,
    },
    AddTag {
        address: u64,
        tag: String,
    },
    RemoveTag {
        address: u64,
        tag: String,
    },
    /// Accept a struct-inference candidate: mark it accepted and materialize
    /// the struct type built from its evidence (unless a type with that name
    /// already existed — then `materialized` is empty and undo keeps it).
    /// When the candidate's base register is an ABI argument register with a
    /// known signature parameter, that parameter is retyped to point at the
    /// struct; `param_retype` holds the parameter index and its old type.
    AcceptStructCandidate {
        function: u64,
        base: String,
        type_name: String,
        old_status: EvidenceStatus,
        previous_type: Option<String>,
        grouped: bool,
        materialized: Vec<crate::types::CompoundType>,
        param_retype: Option<(usize, crate::types::TypeRef)>,
    },
    /// Change a struct-inference candidate's review status (reject / reset).
    SetCandidateStatus {
        function: u64,
        base: String,
        old_status: EvidenceStatus,
        new_status: EvidenceStatus,
    },
}

impl Project {
    pub(super) fn rename_command(&self, address: u64, new_name: &str) -> Result<UndoCommand> {
        let function = self
            .functions
            .get_function(address)
            .ok_or_else(|| Error::Analysis(format!("Unknown function at {address:#x}")))?;
        if new_name.trim().is_empty() {
            return Err(Error::Analysis("Function name cannot be empty".into()));
        }
        Ok(UndoCommand::Rename {
            address,
            old_name: function.name.clone(),
            new_name: new_name.to_owned(),
        })
    }

    /// Rename an existing function, preserving redo when the name is unchanged.
    pub fn rename_function(&mut self, address: u64, new_name: &str) -> Result<bool> {
        let command = self.rename_command(address, new_name)?;
        if matches!(&command, UndoCommand::Rename { old_name, .. } if old_name == new_name) {
            return Ok(false);
        }
        self.try_execute(command)?;
        Ok(true)
    }

    pub(super) fn comment_command(&self, address: u64, text: Option<&str>) -> UndoCommand {
        UndoCommand::Comment {
            address,
            old_comment: self.comments.get(&address).cloned(),
            new_comment: text.map(str::to_owned),
        }
    }

    /// Set or remove a comment. Unchanged text leaves the undo history intact.
    pub fn set_comment(&mut self, address: u64, text: Option<&str>) -> bool {
        if self.comments.get(&address).map(String::as_str) == text {
            return false;
        }
        self.execute(self.comment_command(address, text));
        true
    }

    /// Execute a command and push it onto the undo stack, clearing redo.
    /// Returns a description for the output log.
    pub fn execute(&mut self, cmd: UndoCommand) -> String {
        self.try_execute(cmd)
            .unwrap_or_else(|error| format!("Edit failed: {error}"))
    }

    pub(super) fn try_execute(&mut self, cmd: UndoCommand) -> Result<String> {
        let desc = self.apply_command(&cmd, false)?;
        self.undo_stack.push(cmd);
        self.redo_stack.clear();
        Ok(desc)
    }

    /// Undo the most recent command. Returns a description for the output log.
    pub fn undo(&mut self) -> Option<String> {
        let cmd = self.undo_stack.pop()?;
        let Ok(desc) = self.apply_command(&cmd, true) else {
            self.undo_stack.push(cmd);
            return None;
        };
        self.redo_stack.push(cmd);
        Some(desc)
    }

    /// Redo the most recently undone command.
    pub fn redo(&mut self) -> Option<String> {
        let cmd = self.redo_stack.pop()?;
        let Ok(desc) = self.apply_command(&cmd, false) else {
            self.redo_stack.push(cmd);
            return None;
        };
        self.undo_stack.push(cmd);
        Some(desc)
    }

    /// Applied commands in chronological order, also used to publish new edits.
    pub fn applied_edits(&self) -> &[UndoCommand] {
        &self.undo_stack
    }

    /// Undone commands in stack order. The next redo is last.
    pub fn undone_edits(&self) -> &[UndoCommand] {
        &self.redo_stack
    }

    /// Look up an edit in chronological order, including the redo branch.
    pub fn history_entry(&self, index: usize) -> Option<&UndoCommand> {
        self.undo_stack.get(index).or_else(|| {
            let offset = index.checked_sub(self.undo_stack.len())?;
            self.redo_stack.iter().rev().nth(offset)
        })
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// Apply a command forward (undo=false) or in reverse (undo=true).
    fn apply_command(&mut self, cmd: &UndoCommand, undo: bool) -> Result<String> {
        let description = match cmd {
            UndoCommand::Pseudocode(edit) => self.apply_decision(edit, undo),
            UndoCommand::Listing(edit) => self.apply_listing(edit, undo),
            UndoCommand::TypeEdit(edit) => self.apply_type_edit(edit, undo),
            UndoCommand::Rename {
                address,
                old_name,
                new_name,
            } => {
                let (expected, replacement) = if undo {
                    (new_name, old_name)
                } else {
                    (old_name, new_name)
                };
                let function =
                    self.functions.functions.get_mut(address).ok_or_else(|| {
                        Error::Analysis(format!("Unknown function at {address:#x}"))
                    })?;
                if function.name != *expected {
                    return Err(Error::Analysis(format!(
                        "Function name changed at {address:#x}"
                    )));
                }
                function.name.clone_from(replacement);
                self.invalidate_function_and_callers(*address);
                if undo {
                    format!("Undo rename at {:08X}", address)
                } else {
                    format!("Renamed {:08X} → {}", address, new_name)
                }
            }
            UndoCommand::Comment {
                address,
                old_comment,
                new_comment,
            } => {
                let comment = if undo { old_comment } else { new_comment };
                match comment {
                    Some(c) => {
                        self.comments.insert(*address, c.clone());
                    }
                    None => {
                        self.comments.remove(address);
                    }
                }
                self.invalidate_decompilation(*address);
                if undo {
                    format!("Undo comment at {:08X}", address)
                } else {
                    format!("Comment at {:08X}", address)
                }
            }
            UndoCommand::SetLocalType {
                function,
                variable,
                old,
                new,
            } => {
                let locals = self.types.local_variables.entry(*function).or_default();
                let replacement = if undo { old.as_ref() } else { Some(new) };
                let index = locals.iter().position(|v| v.name == *variable);
                match (index, replacement) {
                    (Some(i), Some(v)) => locals[i] = v.clone(),
                    (None, Some(v)) => locals.push(v.clone()),
                    (Some(i), None) => {
                        locals.remove(i);
                    }
                    (None, None) => {}
                }
                self.invalidate_decompilation(*function);
                format!("Updated type of {variable} at {function:#x}")
            }
            UndoCommand::SetBookmark {
                address,
                before,
                after,
            } => {
                if let Some(value) = if undo { before } else { after } {
                    self.bookmarks.insert(*address, value.clone());
                } else {
                    self.bookmarks.remove(address);
                }
                format!("Updated bookmark at {address:#x}")
            }
            UndoCommand::AddBookmark { address, note } => {
                if undo {
                    self.bookmarks.remove(address);
                    format!("Undo bookmark at {:08X}", address)
                } else {
                    self.bookmarks.insert(*address, note.clone());
                    format!("Bookmarked {:08X}", address)
                }
            }
            UndoCommand::RemoveBookmark { address, note } => {
                if undo {
                    self.bookmarks.insert(*address, note.clone());
                    format!("Undo remove bookmark at {:08X}", address)
                } else {
                    self.bookmarks.remove(address);
                    format!("Removed bookmark at {:08X}", address)
                }
            }
            UndoCommand::PatchMemory {
                address,
                old_bytes,
                new_bytes,
            } => {
                let bytes = if undo { old_bytes } else { new_bytes };
                let expected = if undo { new_bytes } else { old_bytes };
                if bytes.is_empty()
                    || bytes.len() != expected.len()
                    || self.memory_map.get_data(*address, bytes.len()) != Some(expected.as_slice())
                {
                    return Err(Error::Analysis(
                        "Patch does not match the current bytes".into(),
                    ));
                }
                self.apply_patch(*address, bytes)?;
                if undo {
                    format!("Undo patch at {:08X} ({} bytes)", address, old_bytes.len())
                } else {
                    format!("Patched {:08X} ({} bytes)", address, new_bytes.len())
                }
            }
            UndoCommand::RenameTag {
                address,
                before,
                after,
            } => {
                let (from, to) = if undo {
                    (after, before)
                } else {
                    (before, after)
                };
                if let Some(tags) = self.tags.get_mut(address)
                    && !tags.contains(to)
                    && let Some(tag) = tags.iter_mut().find(|t| *t == from)
                {
                    tag.clone_from(to);
                    format!("Renamed tag '{from}' to '{to}' at {address:08X}")
                } else {
                    format!("Tag '{from}' unchanged at {address:08X}")
                }
            }
            UndoCommand::AddTag { address, tag } => {
                if undo {
                    if let Some(tags) = self.tags.get_mut(address) {
                        tags.retain(|t| t != tag);
                        if tags.is_empty() {
                            self.tags.remove(address);
                        }
                    }
                    format!("Undo tag '{}' at {:08X}", tag, address)
                } else {
                    self.tags.entry(*address).or_default().push(tag.clone());
                    format!("Tagged {:08X} '{}'", address, tag)
                }
            }
            UndoCommand::RemoveTag { address, tag } => {
                if undo {
                    self.tags.entry(*address).or_default().push(tag.clone());
                    format!("Undo remove tag '{}' at {:08X}", tag, address)
                } else {
                    if let Some(tags) = self.tags.get_mut(address) {
                        tags.retain(|t| t != tag);
                        if tags.is_empty() {
                            self.tags.remove(address);
                        }
                    }
                    format!("Removed tag '{}' at {:08X}", tag, address)
                }
            }
            UndoCommand::AcceptStructCandidate {
                function,
                base,
                type_name,
                old_status,
                previous_type,
                grouped: _,
                materialized,
                param_retype,
            } => {
                if let Some(c) = self
                    .struct_candidates
                    .iter_mut()
                    .find(|c| c.function == *function && c.base == *base)
                {
                    if undo {
                        c.status = *old_status;
                        c.accepted_type.clone_from(previous_type);
                    } else {
                        c.status = EvidenceStatus::Accepted;
                        c.accepted_type = Some(type_name.clone());
                    }
                }
                let mut to_invalidate = self.cache_deps.dependents_of_type(type_name);
                for ty in materialized {
                    to_invalidate.extend(self.cache_deps.dependents_of_type(ty.name()));
                    if undo {
                        self.types.types.remove(ty.name());
                    } else {
                        self.types.add_type(ty.clone());
                    }
                }
                if let Some((idx, old_type)) = param_retype
                    && let Some(sig) = self.types.function_signatures.get_mut(function)
                    && let Some(param) = sig.parameters.get_mut(*idx)
                {
                    param.type_ref = if undo {
                        old_type.clone()
                    } else {
                        crate::types::TypeRef::Pointer(Box::new(crate::types::TypeRef::Named(
                            type_name.clone(),
                        )))
                    };
                }
                to_invalidate.insert(*function);
                for addr in to_invalidate {
                    self.invalidate_decompilation(addr);
                }
                if undo {
                    format!(
                        "Undo accept struct candidate '{}' at {:08X}",
                        base, function
                    )
                } else {
                    format!(
                        "Accepted struct candidate '{}' at {:08X} as {}",
                        base, function, type_name
                    )
                }
            }
            UndoCommand::SetCandidateStatus {
                function,
                base,
                old_status,
                new_status,
            } => {
                let status = if undo { old_status } else { new_status };
                if let Some(c) = self
                    .struct_candidates
                    .iter_mut()
                    .find(|c| c.function == *function && c.base == *base)
                {
                    c.status = *status;
                }
                self.invalidate_decompilation(*function);
                let verb = match status {
                    EvidenceStatus::Proposed => "Reset",
                    EvidenceStatus::Accepted => "Accepted",
                    EvidenceStatus::Rejected => "Rejected",
                };
                format!("{} struct candidate '{}' at {:08X}", verb, base, function)
            }
        };
        self.mark_edited();
        Ok(description)
    }
}
