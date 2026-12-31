//! Reversible type-library edits. Member edits retain the changed member and
//! its position, so editing one field does not copy an entire imported type.
use super::{Project, StructOverlay, UndoCommand};
use crate::types::{ClassInfo, CompoundType, StructField};

#[derive(Debug, Clone)]
pub enum TypeEdit {
    Definition {
        ty: CompoundType,
        class: Option<ClassInfo>,
        created: bool,
    },
    Rename {
        before: String,
        after: String,
        references: Vec<bool>,
    },
    Class {
        owner: String,
        before: Option<ClassInfo>,
        after: Option<ClassInfo>,
    },
    Field {
        owner: String,
        before: Option<(usize, StructField)>,
        after: Option<(usize, StructField)>,
        old_size: usize,
        new_size: usize,
    },
    Variant {
        owner: String,
        index: usize,
        before: Option<(String, i64)>,
        after: Option<(String, i64)>,
    },
    Overlay {
        index: usize,
        before: Option<StructOverlay>,
        after: Option<StructOverlay>,
    },
}

fn replace<T: Clone>(items: &mut Vec<T>, from: Option<usize>, to: Option<(usize, &T)>) {
    if from.is_some_and(|i| i >= items.len())
        || to.is_some_and(|(i, _)| i > items.len() - usize::from(from.is_some()))
    {
        return;
    }
    if let Some(i) = from {
        items.remove(i);
    }
    if let Some((i, value)) = to {
        items.insert(i, value.clone());
    }
}

impl Project {
    fn record_type_edit(&mut self, edit: TypeEdit) {
        self.execute(UndoCommand::TypeEdit(Box::new(edit)));
    }

    pub fn create_type(&mut self, ty: CompoundType) {
        if !ty.name().trim().is_empty() && !self.types.types.contains_key(ty.name()) {
            self.record_type_edit(TypeEdit::Definition {
                ty,
                class: None,
                created: true,
            });
        }
    }

    pub fn delete_type(&mut self, name: &str) {
        if let Some(ty) = self.types.get_type(name) {
            self.record_type_edit(TypeEdit::Definition {
                ty: ty.clone(),
                class: self.types.classes.get(name).cloned(),
                created: false,
            });
        }
    }

    pub fn set_class_info(&mut self, owner: &str, after: Option<ClassInfo>) {
        let before = self.types.classes.get(owner).cloned();
        if before != after
            && matches!(
                self.types.get_type(owner),
                Some(CompoundType::Struct { .. })
            )
        {
            self.record_type_edit(TypeEdit::Class {
                owner: owner.into(),
                before,
                after,
            });
        }
    }

    fn visit_type_uses(&mut self, owner: &str, mut visit: impl FnMut(&mut String)) {
        self.types.visit_references(owner, &mut visit);
        for overlay in &mut self.struct_overlays {
            visit(&mut overlay.type_name);
        }
        for candidate in &mut self.struct_candidates {
            if let Some(name) = &mut candidate.accepted_type {
                visit(name);
            }
            if let Some(name) = candidate
                .prior_review
                .as_mut()
                .and_then(|r| r.type_name.as_mut())
            {
                visit(name);
            }
        }
    }

    pub fn rename_type(&mut self, before: &str, after: &str) {
        if after.trim().is_empty()
            || self.types.get_type(before).is_none()
            || self.types.get_type(after).is_some()
            || self.types.classes.contains_key(after)
        {
            return;
        }
        // Forward references to the destination may already exist. An inverse
        // text replacement would incorrectly rename those when undoing.
        let mut references = Vec::new();
        self.visit_type_uses(before, |name| {
            if name == before || name == after {
                references.push(name == before);
            }
        });
        self.record_type_edit(TypeEdit::Rename {
            before: before.into(),
            after: after.into(),
            references,
        });
    }

    /// Insert, replace or remove a field. The supplied end includes the resolved
    /// type width. Retain the old declared size, including any tail padding.
    pub fn edit_field(
        &mut self,
        owner: &str,
        index: Option<usize>,
        value: Option<(StructField, usize)>,
    ) -> Option<usize> {
        let (fields, old_size) = match self.types.get_type(owner)? {
            CompoundType::Struct { fields, size, .. }
            | CompoundType::Union { fields, size, .. } => (fields, *size),
            _ => return None,
        };
        let before = match index {
            Some(i) => Some((i, fields.get(i)?.clone())),
            None => None,
        };
        let mut new_size = old_size;
        let after = if let Some((field, end)) = value {
            if end <= field.offset {
                return None;
            }
            if before.as_ref().is_some_and(|(_, old)| old == &field) {
                return index;
            }
            new_size = new_size.max(end);
            // Equal offsets (unions and bitfields) retain declaration order.
            let i = fields
                .iter()
                .enumerate()
                .filter(|(i, _)| Some(*i) != index)
                .take_while(|(i, f)| {
                    f.offset < field.offset
                        || (f.offset == field.offset && *i < index.unwrap_or(fields.len()))
                })
                .count();
            Some((i, field))
        } else {
            None
        };
        let selected = after.as_ref().map(|(i, _)| *i);
        if before.is_some() || after.is_some() {
            self.record_type_edit(TypeEdit::Field {
                owner: owner.into(),
                before,
                after,
                old_size,
                new_size,
            });
        }
        selected
    }

    pub fn edit_variant(
        &mut self,
        owner: &str,
        index: Option<usize>,
        after: Option<(String, i64)>,
    ) -> Option<usize> {
        let CompoundType::Enum { variants, .. } = self.types.get_type(owner)? else {
            return None;
        };
        let before = match index {
            Some(i) => Some(variants.get(i)?.clone()),
            None => None,
        };
        let index = index.unwrap_or(variants.len());
        let selected = after.as_ref().map(|_| index);
        if before != after {
            self.record_type_edit(TypeEdit::Variant {
                owner: owner.into(),
                index,
                before,
                after,
            });
        }
        selected
    }

    pub fn add_struct_overlay(&mut self, overlay: StructOverlay) {
        self.record_type_edit(TypeEdit::Overlay {
            index: self.struct_overlays.len(),
            before: None,
            after: Some(overlay),
        });
    }

    pub fn update_struct_overlay(&mut self, index: usize, overlay: StructOverlay) {
        if let Some(before) = self.struct_overlays.get(index)
            && before != &overlay
        {
            self.record_type_edit(TypeEdit::Overlay {
                index,
                before: Some(before.clone()),
                after: Some(overlay),
            });
        }
    }

    pub fn remove_struct_overlay(&mut self, index: usize) {
        if let Some(before) = self.struct_overlays.get(index) {
            self.record_type_edit(TypeEdit::Overlay {
                index,
                before: Some(before.clone()),
                after: None,
            });
        }
    }

    pub(super) fn apply_type_edit(&mut self, edit: &TypeEdit, undo: bool) -> String {
        let prefix = if undo { "Undo " } else { "" };
        let (name, kind) = match edit {
            TypeEdit::Definition { ty, class, created } => {
                let name = ty.name();
                if *created != undo {
                    self.types.add_type(ty.clone());
                    if let Some(info) = class {
                        self.types.classes.insert(name.into(), info.clone());
                    }
                } else {
                    self.types.remove_type(name);
                    self.types.classes.remove(name);
                }
                (
                    name,
                    if *created {
                        "create type"
                    } else {
                        "delete type"
                    },
                )
            }
            TypeEdit::Rename {
                before,
                after,
                references,
            } => {
                let (from, to) = if undo {
                    (after, before)
                } else {
                    (before, after)
                };
                if self.types.rename_definition(from, to) {
                    let mut refs = references.iter();
                    self.visit_type_uses(to, |name| {
                        if (name == from || name == to) && refs.next() == Some(&true) {
                            name.clone_from(to);
                        }
                    });
                    self.sync_overlay_globals();
                }
                return format!("{prefix}rename type {before} → {after}");
            }
            TypeEdit::Class {
                owner,
                before,
                after,
            } => {
                if let Some(info) = if undo { before } else { after } {
                    self.types.classes.insert(owner.clone(), info.clone());
                } else {
                    self.types.classes.remove(owner);
                }
                (owner.as_str(), "edit class")
            }
            TypeEdit::Field {
                owner,
                before,
                after,
                old_size,
                new_size,
            } => {
                if let Some(
                    CompoundType::Struct { fields, size, .. }
                    | CompoundType::Union { fields, size, .. },
                ) = self.types.types.get_mut(owner)
                {
                    let (from, to) = if undo {
                        (after, before)
                    } else {
                        (before, after)
                    };
                    replace(
                        fields,
                        from.as_ref().map(|(i, _)| *i),
                        to.as_ref().map(|(i, f)| (*i, f)),
                    );
                    *size = if undo { *old_size } else { *new_size };
                }
                (owner.as_str(), "edit fields of")
            }
            TypeEdit::Variant {
                owner,
                index,
                before,
                after,
            } => {
                if let Some(CompoundType::Enum { variants, .. }) = self.types.types.get_mut(owner) {
                    let (from, to) = if undo {
                        (after, before)
                    } else {
                        (before, after)
                    };
                    replace(
                        variants,
                        from.as_ref().map(|_| *index),
                        to.as_ref().map(|v| (*index, v)),
                    );
                }
                (owner.as_str(), "edit variants of")
            }
            TypeEdit::Overlay {
                index,
                before,
                after,
            } => {
                let (from, to) = if undo {
                    (after, before)
                } else {
                    (before, after)
                };
                replace(
                    &mut self.struct_overlays,
                    from.as_ref().map(|_| *index),
                    to.as_ref().map(|o| (*index, o)),
                );
                self.sync_overlay_globals();
                let label = after
                    .as_ref()
                    .or(before.as_ref())
                    .map_or("", |o| o.label.as_str());
                return format!("{prefix}edit overlay {label}");
            }
        };
        let dependents = self.cache_deps.dependents_of_type(name);
        if dependents.is_empty() {
            self.clear_decompilations();
        }
        for address in dependents {
            self.invalidate_decompilation(address);
        }
        format!("{prefix}{kind} {name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{TypeAnnotation, parse_type_str};

    fn sample() -> Project {
        Project::new("types".into(), "data.bin".into())
    }

    fn field(name: &str, offset: usize) -> StructField {
        StructField {
            name: name.into(),
            type_ref: parse_type_str("uint32_t"),
            offset,
            bit_size: Some(3),
            bit_offset: Some(1),
        }
    }

    fn overlay(address: u64, label: &str) -> StructOverlay {
        StructOverlay {
            type_name: "Record".into(),
            label: label.into(),
            address,
            count: 2,
        }
    }

    #[test]
    fn type_history_restores_member_order_bitfields_declared_size_and_class() {
        let mut p = sample();
        let original = vec![field("first", 0), field("second", 0), field("tail", 4)];
        p.create_type(CompoundType::Struct {
            name: "Record".into(),
            size: 16,
            fields: original.clone(),
        });
        let info = ClassInfo {
            base: Some("Base".into()),
            vtable_address: Some(0x1100),
            ..Default::default()
        };
        p.set_class_info("Record", Some(info.clone()));
        let moved = field("moved", 20);
        assert_eq!(
            p.edit_field("Record", Some(0), Some((moved.clone(), 24))),
            Some(2)
        );
        p.edit_field("Record", Some(1), None);
        p.delete_type("Record");
        assert!(!p.types.classes.contains_key("Record"));
        assert_eq!(p.undo_stack.len(), 5);
        p.undo().unwrap();
        assert_eq!(p.types.classes["Record"], info);
        let CompoundType::Struct { size, fields, .. } = &p.types.types["Record"] else {
            panic!()
        };
        assert_eq!(
            (*size, fields.as_slice()),
            (24, [field("second", 0), moved].as_slice())
        );
        p.undo().unwrap();
        p.undo().unwrap();
        let CompoundType::Struct { size, fields, .. } = &p.types.types["Record"] else {
            panic!()
        };
        assert_eq!(*size, 16);
        assert_eq!(fields, &original);
        p.undo().unwrap();
        assert!(p.types.classes.is_empty());
        p.undo().unwrap();
        assert!(p.types.types.is_empty());
        for _ in 0..5 {
            p.redo().unwrap();
        }
        assert!(p.types.types.is_empty());
        assert_eq!(p.edit_generation(), 15);
    }

    #[test]
    fn type_history_enum_interleaves_with_comments_and_noop_keeps_redo() {
        let mut p = sample();
        p.create_type(CompoundType::Enum {
            name: "Mode".into(),
            size: 4,
            variants: vec![("A".into(), 0)],
        });
        p.edit_variant("Mode", None, Some(("B".into(), 1)));
        p.execute(UndoCommand::Comment {
            address: 16,
            old_comment: None,
            new_comment: Some("ready".into()),
        });
        p.edit_variant("Mode", Some(0), Some(("C".into(), -2)));
        p.edit_variant("Mode", Some(1), None);
        p.undo().unwrap();
        p.undo().unwrap();
        assert_eq!(p.comments[&16], "ready");
        let CompoundType::Enum { variants, .. } = &p.types.types["Mode"] else {
            panic!()
        };
        assert_eq!(variants, &[("A".into(), 0), ("B".into(), 1)]);
        p.edit_variant("Mode", Some(0), Some(("A".into(), 0)));
        assert_eq!(p.redo_stack.len(), 2);
        p.undo().unwrap();
        assert!(p.comments.is_empty());
        p.edit_variant("Mode", Some(1), Some(("Visible".into(), 2)));
        assert!(!p.can_redo());
    }

    #[test]
    fn type_history_rename_restores_nested_uses_and_leaves_prior_forward_references() {
        let mut p = sample();
        let mut next = field("next", 0);
        next.type_ref = parse_type_str("Record*");
        p.types.add_type(CompoundType::Struct {
            name: "Record".into(),
            size: 8,
            fields: vec![next],
        });
        for (name, target) in [("Pointer", "Record*"), ("Later", "Banner*")] {
            p.types.add_type(CompoundType::Typedef {
                name: name.into(),
                target: parse_type_str(target),
            });
        }
        p.add_struct_overlay(overlay(0x2000, "records"));
        p.rename_type("Record", "Banner");
        assert_eq!(p.struct_overlays[0].type_name, "Banner");
        assert_eq!(
            p.types.global_variables[&0x2000].type_ref.display_name(),
            "Banner[2]"
        );
        p.undo().unwrap();
        let CompoundType::Struct { fields, .. } = &p.types.types["Record"] else {
            panic!()
        };
        assert_eq!(fields[0].type_ref.display_name(), "Record*");
        for (name, expected) in [("Pointer", "Record*"), ("Later", "Banner*")] {
            let CompoundType::Typedef { target, .. } = &p.types.types[name] else {
                panic!()
            };
            assert_eq!(target.display_name(), expected);
        }
        assert_eq!(
            p.types.annotations[&0x2000].type_ref.display_name(),
            "Record[2]"
        );
        p.redo().unwrap();
        assert_eq!(
            p.types.annotations[&0x2000].type_ref.display_name(),
            "Banner[2]"
        );
    }

    #[test]
    fn overlay_ownership_survives_reopen_even_if_user_annotation_matches() {
        let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
        let mut p = sample();
        p.types.annotate(TypeAnnotation {
            address: 16,
            name: "items".into(),
            type_ref: parse_type_str("Record[2]"),
        });
        p.add_struct_overlay(overlay(16, "items"));
        p.add_struct_overlay(overlay(64, "derived"));
        p.save_new(&path).unwrap();
        drop(p);
        let mut p = Project::load(&path).unwrap();
        assert_eq!(p.types.annotations[&64].name, "derived");
        p.remove_struct_overlay(1);
        p.remove_struct_overlay(0);
        assert_eq!(p.types.annotations[&16].name, "items");
        assert!(!p.types.annotations.contains_key(&64));
        assert!(p.types.global_variables.is_empty());
        drop(p);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn type_history_overlay_restores_indices_globals_and_prior_annotations() {
        let mut p = sample();
        p.types.annotate(TypeAnnotation {
            address: 16,
            type_ref: parse_type_str("int"),
            name: "original".into(),
        });
        p.types.annotate(TypeAnnotation {
            address: 64,
            type_ref: parse_type_str("Record[2]"),
            name: "second".into(),
        });
        p.add_struct_overlay(overlay(16, "first"));
        p.add_struct_overlay(overlay(64, "second"));
        p.update_struct_overlay(0, overlay(32, "moved"));
        p.remove_struct_overlay(0);
        assert!(!p.types.global_variables.contains_key(&32));
        p.undo().unwrap();
        assert_eq!(
            p.struct_overlays,
            [overlay(32, "moved"), overlay(64, "second")]
        );
        assert_eq!(p.types.global_variables[&32].name, "moved");
        p.undo().unwrap();
        assert!(!p.types.annotations.contains_key(&32));
        assert_eq!(p.types.global_variables[&16].name, "first");
        p.undo().unwrap();
        p.undo().unwrap();
        assert_eq!(p.types.annotations[&16].name, "original");
        assert_eq!(p.types.annotations[&64].name, "second");
        assert!(p.types.global_variables.is_empty());
        for _ in 0..4 {
            p.redo().unwrap();
        }
        assert_eq!(p.struct_overlays, [overlay(64, "second")]);
        assert_eq!(p.types.annotations[&16].name, "original");
    }
}
