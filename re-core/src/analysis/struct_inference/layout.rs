//! Optional groupings of observed accesses. No bytes beyond the last
//! observation are inferred, and the original evidence stays intact.
use super::{FieldEvidence, MAX_FIELD_OFFSET, StructCandidate, type_for_access_size};
use crate::types::{CompoundType, StructField, TypeRef};
use std::collections::BTreeSet;

fn field(name: String, offset: usize, type_ref: TypeRef) -> StructField {
    StructField {
        name,
        offset,
        type_ref,
        bit_offset: None,
        bit_size: None,
    }
}

fn scalar(f: &FieldEvidence, origin: u64) -> StructField {
    let offset = (f.offset - origin) as usize;
    field(
        format!("field_{offset:x}"),
        offset,
        type_for_access_size(f.size),
    )
}

fn uniform(f: &FieldEvidence) -> bool {
    f.accesses.iter().all(|a| a.size == f.size)
}

// Require two complete copies of a heterogeneous record. Use the shortest
// repeating pattern, with a bounded search even on large untrusted inputs.
fn repeated(run: &[FieldEvidence]) -> Option<(usize, usize)> {
    for period in 2..=8.min(run.len() / 2) {
        if run[..period].iter().all(|f| f.size == run[0].size) {
            continue;
        }
        let mut count = 1;
        while let Some(group) = run.get(count * period..(count + 1) * period)
            && group.iter().zip(run).all(|(a, b)| a.size == b.size)
        {
            count += 1;
        }
        if count >= 2 {
            return Some((period, count));
        }
    }
    None
}

fn array(offset: usize, element: TypeRef, count: usize) -> StructField {
    field(
        format!("items_{offset:x}"),
        offset,
        TypeRef::Array {
            element: Box::new(element),
            count,
        },
    )
}

fn contiguous(fields: &[FieldEvidence]) -> usize {
    let mut n = 0;
    while n < fields.len()
        && uniform(&fields[n])
        && (n == 0 || fields[n].offset == fields[n - 1].offset + u64::from(fields[n - 1].size))
        && fields
            .get(n + 1)
            .is_none_or(|next| next.offset >= fields[n].offset + u64::from(fields[n].size))
    {
        n += 1;
    }
    n
}

fn record(owner: &str, run: &[FieldEvidence], definitions: &mut Vec<CompoundType>) -> TypeRef {
    let base = run[0].offset;
    let name = format!("{owner}_item_{base:x}");
    let size = run.iter().map(|f| usize::from(f.size)).sum();
    definitions.push(CompoundType::Struct {
        name: name.clone(),
        size,
        fields: run.iter().map(|f| scalar(f, base)).collect(),
    });
    TypeRef::Named(name)
}

// Matching groups separated by unobserved bytes can share a definition,
// but their spacing is insufficient evidence for the record's tail padding.
fn separated(first: &[FieldEvidence], rest: &[FieldEvidence]) -> bool {
    let Some(next) = rest.first() else {
        return false;
    };
    (2..=8).contains(&first.len())
        && first.len() == contiguous(rest)
        && first.iter().zip(rest).all(|(a, b)| a.size == b.size)
        && first
            .last()
            .is_some_and(|f| f.offset + u64::from(f.size) < next.offset)
}

fn group_run(
    owner: &str,
    mut run: &[FieldEvidence],
    definitions: &mut Vec<CompoundType>,
    members: &mut Vec<StructField>,
) {
    while let Some(first) = run.first() {
        let offset = first.offset as usize;
        if let Some((period, count)) = repeated(run) {
            let element = record(owner, &run[..period], definitions);
            members.push(array(offset, element, count));
            run = &run[period * count..];
        } else {
            let count = run.iter().take_while(|f| f.size == first.size).count();
            if count >= 3 {
                members.push(array(offset, type_for_access_size(first.size), count));
                run = &run[count..];
            } else {
                members.push(scalar(first, 0));
                run = &run[1..];
            }
        }
    }
}

impl StructCandidate {
    /// Definitions in dependency order, ending in the owner. None means
    /// either a flat layout suffices or some overlap cannot be explained.
    pub fn grouped_layout(&self, owner: &str) -> Option<Vec<CompoundType>> {
        let fields = &self.fields;
        if fields.is_empty()
            || fields.len() > 1024
            || owner.len() > 64
            || fields.windows(2).any(|p| p[0].offset >= p[1].offset)
            || fields.iter().any(|f| {
                f.offset >= MAX_FIELD_OFFSET
                    || f.accesses.is_empty()
                    || f.accesses.iter().any(|a| !matches!(a.size, 1 | 2 | 4 | 8))
                    || f.accesses.iter().map(|a| a.size).max() != Some(f.size)
            })
        {
            return None;
        }
        let mut definitions = vec![];
        let mut members = vec![];
        let mut i = 0;
        while i < fields.len() {
            let first = &fields[i];
            let base = first.offset;
            let end = base + u64::from(first.size);
            let stop = i + fields[i..].partition_point(|f| f.offset < end);
            if stop > i + 1 || !uniform(first) {
                let mut views: Vec<_> = first
                    .accesses
                    .iter()
                    .map(|a| a.size)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .map(|n| field(format!("u{}", n * 8), 0, type_for_access_size(n)))
                    .collect();
                // Interior views need a packed record to retain their offsets.
                // Reject crossing ranges and ambiguous overlaps inside it.
                if stop > i + 1 {
                    let mut parts = vec![];
                    let mut last = base;
                    for f in &fields[i + 1..stop] {
                        if !uniform(f) || f.offset < last {
                            return None;
                        }
                        last = f.offset + u64::from(f.size);
                        if last > end {
                            return None;
                        }
                        parts.push(scalar(f, base));
                    }
                    let name = format!("{owner}_parts_{base:x}");
                    definitions.push(CompoundType::Struct {
                        name: name.clone(),
                        size: first.size.into(),
                        fields: parts,
                    });
                    views.push(field("parts".into(), 0, TypeRef::Named(name)));
                }
                let name = format!("{owner}_view_{base:x}");
                definitions.push(CompoundType::Union {
                    name: name.clone(),
                    fields: views,
                    size: first.size.into(),
                });
                members.push(field(
                    format!("view_{base:x}"),
                    base as usize,
                    TypeRef::Named(name),
                ));
                i = stop;
            } else {
                let n = contiguous(&fields[i..]);
                if n == 0 {
                    return None;
                }
                let run = &fields[i..i + n];
                i += n;
                if separated(run, &fields[i..]) {
                    let ty = record(owner, run, &mut definitions);
                    for offset in [base, fields[i].offset] {
                        members.push(field(
                            format!("part_{offset:x}"),
                            offset as usize,
                            ty.clone(),
                        ));
                    }
                    i += n;
                } else {
                    group_run(owner, run, &mut definitions, &mut members);
                }
            }
            if definitions.len() > 64 {
                return None;
            }
        }
        if definitions.is_empty() && members.len() == fields.len() {
            return None;
        }
        let size = fields
            .iter()
            .map(|f| f.offset as usize + usize::from(f.size))
            .max()?;
        definitions.push(CompoundType::Struct {
            name: owner.into(),
            fields: members,
            size,
        });
        Some(definitions)
    }
}
