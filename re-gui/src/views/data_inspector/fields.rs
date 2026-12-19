//! Borrow definitions from the project. Array length never determines allocation size.
use std::collections::BTreeMap;
use std::ops::Range;

use re_core::arch::Endianness;
use re_core::project::Project;
use re_core::types::{CompoundType, PrimitiveType, StructField, TypeRef};

use super::super::structures::width;
use crate::layout::truncate_str;

const MAX_DEPTH: usize = 16;

pub(super) fn data(project: &Project, address: u64, size: usize) -> Option<&[u8]> {
    let seg = project.memory_map.segment_at(address)?;
    let offset = address.checked_sub(seg.start)?;
    if size == 0
        || offset.checked_add(size as u64)? > seg.size
        || address.checked_add(size as u64).is_none()
    {
        return None;
    }
    let start = usize::try_from(offset).ok()?;
    seg.data.get(start..start.checked_add(size)?)
}

fn resolve<'a>(project: &'a Project, mut ty: &'a TypeRef) -> Option<&'a TypeRef> {
    for _ in 0..32 {
        match ty {
            TypeRef::Const(t) | TypeRef::Volatile(t) => ty = t,
            TypeRef::Named(name)
                if let Some(CompoundType::Typedef { target, .. }) =
                    project.types.get_type(name) =>
            {
                ty = target
            }
            _ => return Some(ty),
        }
    }
    None
}

#[derive(Clone, Copy)]
pub(super) enum Group<'a> {
    Fields(&'a [StructField], usize),
    Array(&'a TypeRef, usize, usize),
}

impl<'a> Group<'a> {
    pub fn from_type(ty: &'a CompoundType) -> Option<Self> {
        match ty {
            CompoundType::Struct { fields, size, .. }
            | CompoundType::Union { fields, size, .. }
                if *size > 0 =>
            {
                Some(Self::Fields(fields, *size))
            }
            _ => None,
        }
    }

    fn len(self) -> usize {
        match self {
            Self::Fields(f, _) => f.len(),
            Self::Array(_, n, _) => n,
        }
    }

    fn field(self, project: &'a Project, base: u64, i: usize) -> Option<Field<'a>> {
        let (offset, ty, member, limit) = match self {
            Self::Fields(fields, size) => {
                let f = fields.get(i)?;
                (f.offset, &f.type_ref, Some(f), size)
            }
            Self::Array(t, n, stride) if i < n => {
                (i.checked_mul(stride)?, t, None, n.checked_mul(stride)?)
            }
            _ => return None,
        };
        let size = width(project, ty, 0)
            .filter(|&n| n > 0 && offset.checked_add(n).is_some_and(|end| end <= limit));
        Some(Field {
            address: base.checked_add(offset as u64)?,
            size,
            ty,
            member,
            index: i,
        })
    }

    /// Follow a byte into its containing field. Unions prefer the first matching member.
    pub fn locate(self, project: &'a Project, base: u64, address: u64, path: &mut Vec<usize>) {
        if path.len() >= MAX_DEPTH {
            return;
        }
        let Some(delta) = address.checked_sub(base) else {
            return;
        };
        let index = match self {
            Self::Array(_, _, stride) => usize::try_from(delta / stride as u64).ok(),
            Self::Fields(fields, _) => fields.iter().position(|f| {
                delta
                    .checked_sub(f.offset as u64)
                    .zip(width(project, &f.type_ref, 0))
                    .is_some_and(|(offset, n)| offset < n as u64)
            }),
        };
        if let Some(i) = index
            && let Some(field) = self.field(project, base, i)
            && field.size.is_some()
        {
            path.push(i);
            if let Some(group) = field.children(project) {
                group.locate(project, field.address, address, path);
            }
        }
    }
}

pub(super) struct Field<'a> {
    pub address: u64,
    pub size: Option<usize>,
    pub ty: &'a TypeRef,
    member: Option<&'a StructField>,
    index: usize,
}

impl<'a> Field<'a> {
    pub fn name(&self) -> String {
        self.member.map_or_else(
            || format!("[{}]", self.index),
            |f| truncate_str(&f.name, 96).replace(['\n', '\r', '\t'], " "),
        )
    }

    fn children(&self, project: &'a Project) -> Option<Group<'a>> {
        self.size?;
        match resolve(project, self.ty)? {
            TypeRef::Named(name) => Group::from_type(project.types.get_type(name)?),
            TypeRef::Array { element, count } => Some(Group::Array(
                element,
                *count,
                width(project, element, 0)?.max(1),
            )),
            _ => None,
        }
    }

    pub fn expandable(&self, project: &'a Project, depth: usize) -> bool {
        depth < MAX_DEPTH && self.children(project).is_some_and(|group| group.len() > 0)
    }

    pub fn bytes(&self, project: &'a Project) -> Option<&'a [u8]> {
        data(project, self.address, self.size?)
    }

    pub fn value(&self, project: &'a Project, order: Endianness) -> (String, Option<u64>) {
        let Some(bytes) = self.bytes(project) else {
            return ("Unavailable".into(), None);
        };
        if let Some(group) = self.children(project) {
            let label = match group {
                Group::Fields(..) => "fields",
                Group::Array(..) => "elements",
            };
            return (format!("{} {label}", group.len()), None);
        }
        let raw = match bytes.len() {
            1 => bytes[0] as u64,
            2 => order.read_u16(bytes) as u64,
            4 => order.read_u32(bytes) as u64,
            8 => order.read_u64(bytes),
            _ => return (hex(bytes), None),
        };
        let (number, bits) = if let Some(f) = self.member
            && let Some(n) = f.bit_size
        {
            let shift = f.bit_offset.unwrap_or_default();
            if n == 0 || n as usize + shift as usize > bytes.len() * 8 {
                return ("Invalid bit range".into(), None);
            }
            ((raw >> shift) & (u64::MAX >> (64 - n)), n as usize)
        } else {
            (raw, bytes.len() * 8)
        };
        let signed = ((number << (64 - bits)) as i64) >> (64 - bits);
        let digits = bits.div_ceil(4);
        let hex = format!("0x{number:0digits$X}");
        use PrimitiveType as P;
        let label = match resolve(project, self.ty) {
            Some(
                TypeRef::Pointer(_)
                | TypeRef::FunctionPointer { .. }
                | TypeRef::Primitive(P::Pointer),
            ) => return (hex, Some(number)),
            Some(TypeRef::Primitive(P::Bool)) => (number != 0).to_string(),
            Some(TypeRef::Primitive(P::F32)) => f32::from_bits(number as u32).to_string(),
            Some(TypeRef::Primitive(P::F64)) => f64::from_bits(number).to_string(),
            Some(TypeRef::Primitive(P::Char | P::WChar)) => char::from_u32(number as u32)
                .map_or_else(|| hex.clone(), |ch| format!("{ch:?}  {hex}")),
            Some(TypeRef::Primitive(P::I8 | P::I16 | P::I32 | P::I64 | P::ISize)) => {
                format!("{signed}  {hex}")
            }
            Some(TypeRef::Named(name))
                if let Some(CompoundType::Enum { variants, .. }) = project.types.get_type(name)
                    && let Some((key, value)) = variants
                        .iter()
                        .find(|(_, v)| *v == signed || *v as u64 == number) =>
            {
                format!("{} ({value})", truncate_str(key, 64))
            }
            _ => format!("{number}  {hex}"),
        };
        (label, None)
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(16)
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Default)]
pub(super) struct Tree(BTreeMap<usize, Tree>);

impl Tree {
    pub fn expand(&mut self, path: &[usize]) {
        let mut branch = self;
        for &i in path {
            branch = branch.0.entry(i).or_default();
        }
    }

    pub fn collapse(&mut self, path: &[usize]) {
        if let Some((&first, rest)) = path.split_first() {
            if rest.is_empty() {
                self.0.remove(&first);
            } else if let Some(child) = self.0.get_mut(&first) {
                child.collapse(rest);
            }
        }
    }

    pub fn open(&self, path: &[usize]) -> bool {
        path.iter()
            .try_fold(self, |branch, i| branch.0.get(i))
            .is_some()
    }
}

// One run per uninterrupted sequence of siblings, split only at expanded nodes.
struct Run<'a> {
    start: usize,
    indices: Range<usize>,
    group: Group<'a>,
    base: u64,
    parent: Vec<usize>,
}

#[derive(Default)]
pub(super) struct Rows<'a> {
    runs: Vec<Run<'a>>,
    pub len: usize,
}

impl<'a> Rows<'a> {
    pub fn build(project: &'a Project, tree: &Tree, group: Group<'a>, base: u64) -> Self {
        let mut rows = Self::default();
        rows.append(project, tree, group, base, &mut vec![]);
        rows
    }

    fn append(
        &mut self,
        project: &'a Project,
        tree: &Tree,
        group: Group<'a>,
        base: u64,
        path: &mut Vec<usize>,
    ) {
        let mut first = 0;
        for (&i, child) in tree.0.range(..group.len()) {
            let Some(field) = group.field(project, base, i) else {
                continue;
            };
            let Some(nested) = field.children(project) else {
                continue;
            };
            self.push(first..i + 1, group, base, path);
            path.push(i);
            if path.len() < MAX_DEPTH {
                self.append(project, child, nested, field.address, path);
            }
            path.pop();
            first = i + 1;
        }
        self.push(first..group.len(), group, base, path);
    }

    fn push(&mut self, indices: Range<usize>, group: Group<'a>, base: u64, path: &[usize]) {
        if !indices.is_empty() {
            let start = self.len;
            self.len = self.len.saturating_add(indices.len());
            self.runs.push(Run {
                start,
                indices,
                group,
                base,
                parent: path.to_vec(),
            });
        }
    }

    pub fn position(&self, path: &[usize]) -> Option<usize> {
        let (&i, parent) = path.split_last()?;
        let run = self
            .runs
            .iter()
            .find(|r| r.parent == parent && r.indices.contains(&i))?;
        run.start.checked_add(i - run.indices.start)
    }

    pub fn get(&self, project: &'a Project, row: usize) -> Option<(Field<'a>, Vec<usize>)> {
        if row >= self.len {
            return None;
        }
        let run = self.runs.get(
            self.runs
                .partition_point(|r| r.start <= row)
                .checked_sub(1)?,
        )?;
        let i = run.indices.start.checked_add(row - run.start)?;
        let mut path = run.parent.clone();
        path.push(i);
        Some((run.group.field(project, run.base, i)?, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use re_core::memory::{MemorySegment, Permissions};
    use re_core::types::parse_type_str;

    fn sample() -> Project {
        let mut p = Project::new("types".into(), "types.bin".into());
        p.memory_map
            .add_segment(MemorySegment {
                start: 0x1000,
                name: ".data".into(),
                size: 8,
                data: vec![0xFF, 0xFE, 0, 1, 0, 0, 0, 0],
                permissions: Permissions::READ,
            })
            .unwrap();
        p
    }

    fn member(ty: TypeRef) -> StructField {
        StructField {
            name: "item".into(),
            type_ref: ty,
            offset: 0,
            bit_size: None,
            bit_offset: None,
        }
    }

    #[test]
    fn data_inspector_decodes_qualified_aliases_bitfields_and_enum_names() {
        let mut p = sample();
        p.types.add_type(CompoundType::Typedef {
            name: "Level".into(),
            target: TypeRef::Const(Box::new(parse_type_str("int16_t"))),
        });
        p.types.add_type(CompoundType::Enum {
            name: "State".into(),
            variants: vec![("Busy".into(), -2)],
            size: 2,
        });
        let mut bits = member(parse_type_str("uint16_t"));
        bits.bit_size = Some(3);
        bits.bit_offset = Some(0);
        let mut invalid = bits.clone();
        invalid.bit_offset = Some(15);
        let fields = [
            member(parse_type_str("Level")),
            member(parse_type_str("State")),
            bits,
            invalid,
        ];
        let group = Group::Fields(&fields, 2);
        let value = |i, order| group.field(&p, 0x1000, i).unwrap().value(&p, order).0;
        assert_eq!(value(0, Endianness::Big), "-2  0xFFFE");
        assert_eq!(value(0, Endianness::Little), "-257  0xFEFF");
        assert_eq!(value(1, Endianness::Big), "Busy (-2)");
        assert_eq!(value(2, Endianness::Big), "6  0x6");
        assert_eq!(value(3, Endianness::Big), "Invalid bit range");
    }

    #[test]
    fn data_inspector_expansion_cost_does_not_scale_with_array_length() {
        let p = sample();
        let count = 1_000_000;
        let fields = [
            member(TypeRef::Array {
                element: Box::new(parse_type_str("uint8_t")),
                count,
            }),
            member(parse_type_str("int32_t")),
        ];
        let mut tree = Tree::default();
        tree.expand(&[0]);
        let rows = Rows::build(&p, &tree, Group::Fields(&fields, count), 0x1000);
        assert_eq!(rows.len, count + 2);
        assert_eq!(rows.runs.len(), 3);
        assert_eq!(rows.position(&[0, count - 1]), Some(count));
        assert_eq!(
            rows.get(&p, count).unwrap().0.address,
            0x1000 + count as u64 - 1
        );
        assert_eq!(rows.position(&[1]), Some(count + 1));
    }

    #[test]
    fn data_inspector_bounds_recursive_types_and_invalid_ranges() {
        let mut p = sample();
        p.types.add_type(CompoundType::Struct {
            name: "Recursive".into(),
            size: 8,
            fields: vec![member(parse_type_str("Recursive"))],
        });
        let group = Group::from_type(&p.types.types["Recursive"]).unwrap();
        let mut path = vec![];
        group.locate(&p, 0x1000, 0x1000, &mut path);
        assert_eq!(path.len(), MAX_DEPTH);
        assert!(data(&p, 0x1007, 2).is_none());
        assert!(data(&p, 0x1001, usize::MAX).is_none());
        let fields = [member(TypeRef::Array {
            element: Box::new(parse_type_str("uint64_t")),
            count: usize::MAX,
        })];
        let field = Group::Fields(&fields, 8).field(&p, 0x1000, 0).unwrap();
        assert!(!field.expandable(&p, 0));
        assert_eq!(field.value(&p, p.endianness).0, "Unavailable");
    }
}
