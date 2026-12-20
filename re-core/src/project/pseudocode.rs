use super::{Project, UndoCommand};
use crate::{
    Error, Result,
    il::lifetimes::{StackLifetime, StackSplit},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Decisions {
    pub splits: Vec<StackSplit>,
    pub expressions: Vec<super::ExpressionEdit>,
}

#[derive(Debug, Clone)]
pub struct PseudocodeEdit {
    pub description: String,
    entry: u64,
    before: Decisions,
    after: Decisions,
}

fn invalid(s: &str) -> Error {
    Error::Analysis(s.to_string())
}

pub(super) fn validate_name(s: &str) -> Result<()> {
    const RESERVED: &str = concat!(
        "auto break case char const continue default do double else enum extern float for ",
        "goto if inline int long register restrict return short signed sizeof static struct ",
        "switch typedef union unsigned void volatile while bool true false NULL ",
        "int8_t int16_t int32_t int64_t uint8_t uint16_t uint32_t uint64_t uintptr_t intptr_t"
    );
    if s.len() > 64
        || !s.starts_with(|c: char| c.is_ascii_alphabetic())
        || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        || RESERVED.split_whitespace().any(|k| k == s)
    {
        return Err(invalid(
            "Enter a unique C identifier starting with a letter, up to 64 characters",
        ));
    }
    Ok(())
}

impl Project {
    pub(super) fn validate_decisions(&self) -> Result<()> {
        for (&entry, d) in &self.decisions {
            if !self.memory_map.is_executable(entry) || d.splits.len() > 256 {
                return Err(invalid("Invalid saved pseudocode edits"));
            }
            if d.expressions.len() > 128 {
                return Err(invalid("Too many expression edits"));
            }
            let mut keys = std::collections::HashSet::new();
            for edit in &d.expressions {
                edit.validate(entry, self)?;
                if !keys.insert((edit.target.instruction, edit.target.path)) {
                    return Err(invalid("Duplicate expression edit"));
                }
            }
            let mut ids = std::collections::HashSet::new();
            for s in &d.splits {
                let l = &s.lifetime;
                validate_name(&s.name)?;
                if !ids.insert((l.base, l.offset, l.definition))
                    || !matches!(l.width, 1 | 2 | 4 | 8)
                    || l.reads.is_empty()
                    || l.reads.len() > 65536
                    || l.definition < entry
                    || !self.memory_map.is_executable(l.definition)
                    || l.reads.iter().any(|&a| {
                        a < entry || a == l.definition || !self.memory_map.is_executable(a)
                    })
                    || !l.reads.windows(2).all(|p| p[0] < p[1])
                {
                    return Err(invalid("Invalid stack lifetime"));
                }
            }
        }
        Ok(())
    }

    pub fn stack_lifetimes(&self, entry: u64) -> Result<Vec<StackLifetime>> {
        let ins = self.function_instructions(&self.disassembler()?, entry)?;
        let mut candidates = vec![];
        self.render_function(entry, &ins, Some(&mut candidates));
        Ok(candidates)
    }

    pub fn stack_splits(&self, entry: u64) -> &[StackSplit] {
        self.decisions.get(&entry).map_or(&[], |d| &d.splits)
    }

    pub fn set_stack_split(
        &mut self,
        entry: u64,
        lifetime: &StackLifetime,
        rename: Option<(&str, bool)>,
    ) -> Result<String> {
        let mut after = self.decisions.get(&entry).cloned().unwrap_or_default();
        let existing = after.splits.iter().find(|s| &s.lifetime == lifetime);
        if let Some((name, signed)) = rename {
            validate_name(name)?;
            let ins = self.function_instructions(&self.disassembler()?, entry)?;
            let mut candidates = vec![];
            let code = self.render_function(entry, &ins, Some(&mut candidates));
            if !candidates.contains(lifetime) {
                return Err(invalid(
                    "Stack lifetime changed or control flow is ambiguous",
                ));
            }
            if existing.is_none_or(|s| s.name != name)
                && (code
                    .text
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|w| w == name)
                    || after.splits.iter().any(|s| s.name == name))
            {
                return Err(invalid("Name is already in use"));
            }
            after.splits.retain(|s| &s.lifetime != lifetime);
            if after.splits.len() >= 256 {
                return Err(invalid("Too many stack splits"));
            }
            after.splits.push(StackSplit {
                lifetime: lifetime.clone(),
                name: name.into(),
                signed,
            });
        } else {
            after.splits.retain(|s| &s.lifetime != lifetime);
        }
        self.commit_decision(
            entry,
            after,
            format!(
                "Stack lifetime {} at {:#x}",
                lifetime.original, lifetime.definition
            ),
        )
    }

    pub(super) fn commit_decision(
        &mut self,
        entry: u64,
        after: Decisions,
        description: String,
    ) -> Result<String> {
        let before = self.decisions.get(&entry).cloned().unwrap_or_default();
        if before == after {
            return Err(invalid("No change"));
        }
        Ok(
            self.execute(UndoCommand::Pseudocode(Box::new(PseudocodeEdit {
                description,
                entry,
                before,
                after,
            }))),
        )
    }

    pub(super) fn apply_decision(&mut self, edit: &PseudocodeEdit, undo: bool) -> String {
        let d = if undo { &edit.before } else { &edit.after };
        if d == &Decisions::default() {
            self.decisions.remove(&edit.entry);
        } else {
            self.decisions.insert(edit.entry, d.clone());
        }
        self.decompilation_cache.remove(&edit.entry);
        edit.description.clone()
    }
}
