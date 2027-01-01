//! Read-only annotation views and edits shared by direct and reviewed changes.
use super::{Project, UndoCommand};
use std::collections::{BTreeMap, HashMap};

impl Project {
    pub fn comments(&self) -> &HashMap<u64, String> {
        &self.comments
    }

    pub fn bookmarks(&self) -> &BTreeMap<u64, String> {
        &self.bookmarks
    }

    pub fn tags(&self) -> &BTreeMap<u64, Vec<String>> {
        &self.tags
    }

    /// Get all unique tags used across the project.
    pub fn all_tags(&self) -> Vec<String> {
        let mut set = std::collections::BTreeSet::new();
        for tags in self.tags.values() {
            for t in tags {
                set.insert(t.clone());
            }
        }
        set.into_iter().collect()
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

    pub(super) fn bookmark_command(&self, address: u64, note: Option<&str>) -> UndoCommand {
        UndoCommand::SetBookmark {
            address,
            before: self.bookmarks.get(&address).cloned(),
            after: note.map(str::to_owned),
        }
    }

    /// An empty note keeps the bookmark. Only None removes it.
    pub fn set_bookmark(&mut self, address: u64, note: Option<&str>) -> bool {
        if self.bookmarks.get(&address).map(String::as_str) == note {
            return false;
        }
        self.execute(self.bookmark_command(address, note));
        true
    }

    pub fn has_tag(&self, address: u64, tag: &str) -> bool {
        self.tags
            .get(&address)
            .is_some_and(|tags| tags.iter().any(|t| t == tag))
    }

    pub(super) fn tag_command(
        &self,
        address: u64,
        tag: &str,
        present: bool,
    ) -> Option<UndoCommand> {
        if self.has_tag(address, tag) == present {
            return None;
        }
        let tag = tag.to_owned();
        Some(if present {
            UndoCommand::AddTag { address, tag }
        } else {
            UndoCommand::RemoveTag { address, tag }
        })
    }

    /// Return true only when the desired tag membership changes.
    pub fn set_tag(&mut self, address: u64, tag: &str, present: bool) -> bool {
        let Some(command) = self.tag_command(address, tag, present) else {
            return false;
        };
        self.execute(command);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_annotations_preserve_redo_and_empty_bookmarks() {
        let mut project = Project::new("annotations".into(), "fixture".into());
        assert!(project.set_bookmark(0, Some("")));
        assert!(project.set_tag(0, "review", true));
        assert!(project.set_bookmark(0, None));
        project.undo().unwrap();
        let generation = project.edit_generation();
        assert!(!project.set_bookmark(0, Some("")));
        assert!(!project.set_tag(0, "review", true));
        assert!(!project.set_tag(0, "missing", false));
        assert_eq!(project.edit_generation(), generation);
        assert_eq!(project.tags()[&0], ["review"]);
        assert_eq!(project.bookmarks()[&0], "");
        project.redo().unwrap();
        assert!(project.bookmarks().is_empty());
        assert!(project.set_tag(0, "review", false));
        assert!(project.tags().is_empty());
        project.undo().unwrap();
        assert!(project.has_tag(0, "review"));
    }
}
