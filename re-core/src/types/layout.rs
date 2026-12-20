//! Byte-accurate member lookup shared by pseudocode and the evidence editor.
use super::{CompoundType, StructField, TypeManager, TypeRef};

#[derive(Debug, Clone)]
pub enum MemberStep<'a> {
    Field {
        owner: &'a str,
        index: usize,
        field: &'a StructField,
    },
    Index {
        index: usize,
        stride: usize,
    },
}

const MAX_DEPTH: usize = 32;

impl TypeManager {
    pub(super) fn checked_size(&self, ty: &TypeRef, depth: usize) -> Option<usize> {
        if depth >= MAX_DEPTH {
            return None;
        }
        match ty {
            TypeRef::Named(name) => match self.get_type(name)? {
                CompoundType::Typedef { target, .. } => self.checked_size(target, depth + 1),
                t => Some(t.size(self.arch)),
            },
            TypeRef::Array { element, count } => {
                self.checked_size(element, depth + 1)?.checked_mul(*count)
            }
            TypeRef::Const(t) | TypeRef::Volatile(t) => self.checked_size(t, depth + 1),
            _ => Some(ty.size(self.arch)),
        }
    }

    /// The complete path to one exact-width scalar, including index zero.
    /// No match is preferable to picking an arbitrary interpretation of a union.
    pub fn member_path(&self, owner: &str, offset: u64, width: u8) -> Option<Vec<MemberStep<'_>>> {
        if width == 0 {
            return None;
        }
        let mut lookup = Lookup {
            types: self,
            width: width.into(),
            budget: 4096,
            path: vec![],
            found: None,
        };
        lookup.visit(
            &TypeRef::Named(owner.into()),
            usize::try_from(offset).ok()?,
            0,
        )?;
        lookup.found.filter(|v| !v.is_empty())
    }
}

struct Lookup<'a> {
    types: &'a TypeManager,
    width: usize,
    budget: usize,
    path: Vec<MemberStep<'a>>,
    found: Option<Vec<MemberStep<'a>>>,
}

impl<'a> Lookup<'a> {
    // None aborts the whole lookup on ambiguity or an exhausted budget.
    // Branches without a leaf simply leave the match unchanged.
    fn visit(&mut self, ty: &TypeRef, offset: usize, depth: usize) -> Option<()> {
        if depth >= MAX_DEPTH {
            return None;
        }
        self.budget = self.budget.checked_sub(1)?;
        let size = self.types.checked_size(ty, depth)?;
        if offset.checked_add(self.width)? > size {
            return Some(());
        }
        match ty {
            TypeRef::Array { element, count } => {
                let stride = self.types.checked_size(element, depth + 1)?;
                let i = offset.checked_div(stride)?;
                if i < *count {
                    self.path.push(MemberStep::Index { index: i, stride });
                    self.visit(element, offset % stride, depth + 1)?;
                    self.path.pop();
                }
            }
            TypeRef::Const(t) | TypeRef::Volatile(t) => self.visit(t, offset, depth + 1)?,
            TypeRef::Named(name) => match self.types.get_type(name)? {
                CompoundType::Typedef { target, .. } => self.visit(target, offset, depth + 1)?,
                CompoundType::Struct { name, fields, .. }
                | CompoundType::Union { name, fields, .. } => {
                    self.budget = self.budget.checked_sub(fields.len())?;
                    for (index, field) in fields.iter().enumerate() {
                        if field.offset > offset || field.bit_size.is_some() {
                            continue;
                        }
                        self.path.push(MemberStep::Field {
                            owner: name,
                            index,
                            field,
                        });
                        self.visit(&field.type_ref, offset - field.offset, depth + 1)?;
                        self.path.pop();
                    }
                }
                CompoundType::Enum { .. } => self.leaf(offset, size)?,
            },
            _ => self.leaf(offset, size)?,
        }
        Some(())
    }

    fn leaf(&mut self, offset: usize, size: usize) -> Option<()> {
        if offset == 0 && size == self.width {
            if self.found.is_some() {
                return None;
            }
            self.found = Some(self.path.clone());
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PrimitiveType;

    #[test]
    fn ambiguous_members_cycles_and_overflow_have_no_path() {
        let mut types = TypeManager::default();
        let byte = TypeRef::Primitive(PrimitiveType::U8);
        let view = |name: &str| StructField {
            name: name.into(),
            type_ref: byte.clone(),
            offset: 0,
            bit_size: None,
            bit_offset: None,
        };
        types.add_type(CompoundType::Union {
            name: "Alias".into(),
            size: 1,
            fields: vec![view("left"), view("right")],
        });
        assert!(types.member_path("Alias", 0, 1).is_none());
        assert!(types.member_path("Alias", u64::MAX, 1).is_none());
        types.add_type(CompoundType::Typedef {
            name: "Cycle".into(),
            target: TypeRef::Named("Cycle".into()),
        });
        assert!(types.member_path("Cycle", 0, 1).is_none());
        let oversized = TypeRef::Array {
            element: Box::new(TypeRef::Primitive(PrimitiveType::U64)),
            count: usize::MAX,
        };
        assert_eq!(types.size_of(&oversized), 0);
    }
}
