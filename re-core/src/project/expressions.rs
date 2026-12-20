//! Typed presentation edits, anchored to a specific expression in an instruction.
//! No free-form C is stored or evaluated. Changed analysis leaves stale edits dormant.
use super::Project;
use crate::{
    Error, Result,
    il::hlil::{
        AnnotationKind, Calculation, DecompiledCode, SourceAnnotation, format_c_integer_literal,
    },
    il::llil::BinOp,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpressionTarget {
    pub instruction: u64,
    pub path: u64,
    pub original: String,
    pub producers: Vec<u64>,
    pub literal: bool,
    #[serde(default)]
    pub calculation: Option<Calculation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpressionChange {
    Cast { bits: u8, signed: bool },
    Negate,
    LogicalNot,
    Complement,
    Integer(u64),
    Operator(BinOp),
    Simplify,
    Expand,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpressionEdit {
    pub target: ExpressionTarget,
    pub change: ExpressionChange,
}

fn invalid() -> Error {
    Error::Analysis("Invalid expression edit or stale selection".into())
}

// Map unchanged operand spans into the replacement, preserving links even
// when the replacement adds parentheses or removes an entire operand.
#[derive(Default)]
struct Replacement {
    text: String,
    kept: Vec<(std::ops::Range<usize>, usize)>,
}

impl Replacement {
    fn keep(&mut self, original: &str, range: std::ops::Range<usize>) -> Result<()> {
        self.kept.push((range.clone(), self.text.len()));
        self.text.push_str(original.get(range).ok_or_else(invalid)?);
        Ok(())
    }
}

impl ExpressionChange {
    pub const OPERATORS: &'static [BinOp] = &[
        BinOp::Add,
        BinOp::Sub,
        BinOp::Mul,
        BinOp::And,
        BinOp::Or,
        BinOp::Xor,
        BinOp::CmpEq,
        BinOp::CmpNe,
        BinOp::CmpLt,
        BinOp::CmpLe,
        BinOp::CmpGt,
        BinOp::CmpGe,
    ];

    pub fn preview(self, target: &ExpressionTarget) -> Result<String> {
        Ok(self.replacement(target)?.text)
    }

    fn replacement(self, target: &ExpressionTarget) -> Result<Replacement> {
        let text = &target.original;
        let mut out = Replacement::default();
        match self {
            Self::Operator(_) | Self::Simplify => {
                let Some(Calculation::Binary {
                    op,
                    left_end,
                    wrapped,
                    same_local,
                }) = target.calculation
                else {
                    return Err(invalid());
                };
                let pad = usize::from(wrapped);
                let left = pad..usize::from(left_end);
                let right = left.end + op.to_string().len() + 2
                    ..text.len().checked_sub(pad).ok_or_else(invalid)?;
                let lhs = text.get(left.clone()).ok_or_else(invalid)?;
                let rhs = text.get(right.clone()).ok_or_else(invalid)?;
                if lhs.is_empty() || rhs.is_empty() {
                    return Err(invalid());
                }
                match self {
                    Self::Operator(new)
                        if Self::OPERATORS.contains(&new) && new.to_string() != op.to_string() =>
                    {
                        out.text.push_str("((");
                        out.keep(text, left)?;
                        out.text.push_str(&format!(") {new} ("));
                        out.keep(text, right)?;
                        out.text.push_str("))");
                    }
                    Self::Simplify
                        if same_local && lhs == rhs && matches!(op, BinOp::And | BinOp::Or) =>
                    {
                        out.keep(text, left)?
                    }
                    Self::Simplify
                        if same_local
                            && lhs == rhs
                            && matches!(op, BinOp::Xor | BinOp::Sub | BinOp::CmpNe) =>
                    {
                        out.text.push('0')
                    }
                    Self::Simplify
                        if matches!(op, BinOp::CmpEq | BinOp::CmpNe)
                            && (lhs == "0" || rhs == "0") =>
                    {
                        out.text
                            .push_str(if op == BinOp::CmpEq { "!(" } else { "!!(" });
                        out.keep(text, if rhs == "0" { left } else { right })?;
                        out.text.push(')');
                    }
                    _ => return Err(invalid()),
                }
            }
            Self::Expand if target.literal => {
                let Some(Calculation::Folded { op, left, right }) = target.calculation else {
                    return Err(invalid());
                };
                let right = if matches!(op, BinOp::Shl | BinOp::Shr) {
                    right % 64
                } else {
                    right
                };
                // MLIL folds modulo 2^64, including subtraction and shifts.
                out.text = format!(
                    "((uint64_t){} {op} {})",
                    format_c_integer_literal(left),
                    format_c_integer_literal(right)
                );
            }
            Self::Integer(value) if target.literal => out.text = format_c_integer_literal(value),
            _ => {
                out.text = match self {
                    Self::Cast { bits, signed } if matches!(bits, 8 | 16 | 32 | 64) => {
                        format!("({}int{bits}_t)(", if signed { "" } else { "u" })
                    }
                    Self::Negate => "-(".into(),
                    Self::LogicalNot => "!(".into(),
                    Self::Complement => "~(".into(),
                    _ => return Err(invalid()),
                };
                out.keep(text, 0..text.len())?;
                out.text.push(')');
            }
        }
        Ok(out)
    }
}

impl ExpressionTarget {
    fn matches(&self, code: &DecompiledCode, ann: &SourceAnnotation) -> bool {
        matches!(&ann.kind,AnnotationKind::Expression{instruction,path,producers,literal,calculation,..}
            if (*instruction,*path,*literal)==(self.instruction,self.path,self.literal) && *producers==self.producers && (self.calculation.is_none() || self.calculation.as_ref()==calculation.as_deref()))
            && code.text.get(ann.start..ann.end) == Some(self.original.as_str())
    }

    fn overlaps(&self, other: &Self) -> bool {
        if self.instruction != other.instruction {
            return false;
        }
        let (mut a, mut b) = (self.path, other.path);
        // Each child appends one bit. Compare only at the shallower depth,
        // so sibling edits are allowed even when the right operand is first.
        while a.leading_zeros() < b.leading_zeros() {
            a >>= 1;
        }
        while b.leading_zeros() < a.leading_zeros() {
            b >>= 1;
        }
        a == b
    }

    pub fn at(code: &DecompiledCode, byte: usize) -> Option<Self> {
        let a = code
            .annotations
            .iter()
            .filter(|a| {
                matches!(a.kind, AnnotationKind::Expression { .. })
                    && (a.start..a.end).contains(&byte)
            })
            .min_by_key(|a| {
                (
                    !matches!(a.kind, AnnotationKind::Expression { edited: true, .. }),
                    a.end - a.start,
                )
            })?;
        let AnnotationKind::Expression {
            instruction,
            path,
            producers,
            literal,
            calculation,
            ..
        } = &a.kind
        else {
            return None;
        };
        if a.end - a.start > 1024 {
            return None;
        }
        Some(Self {
            instruction: *instruction,
            path: *path,
            original: code.text.get(a.start..a.end)?.to_owned(),
            producers: producers.clone(),
            literal: *literal,
            calculation: calculation.as_deref().copied(),
        })
    }
}

impl ExpressionEdit {
    pub(super) fn validate(&self, entry: u64, project: &Project) -> Result<()> {
        let t = &self.target;
        if t.instruction < entry
            || !project.memory_map.is_executable(t.instruction)
            || t.path == 0
            || t.producers.len() > 32
            || t.original.is_empty()
            || t.original.len() > 1024
            || t.original.contains(['\n', '\r'])
        {
            return Err(invalid());
        }
        self.change.preview(t)?;
        Ok(())
    }
}

impl Project {
    pub fn expression_edits(&self, entry: u64) -> &[ExpressionEdit] {
        self.decisions.get(&entry).map_or(&[], |d| &d.expressions)
    }

    pub fn set_expression(
        &mut self,
        entry: u64,
        target: &ExpressionTarget,
        change: Option<ExpressionChange>,
    ) -> Result<String> {
        let mut after = self.decisions.get(&entry).cloned().unwrap_or_default();
        after.expressions.retain(|e| &e.target != target);
        if let Some(change) = change {
            let edit = ExpressionEdit {
                target: target.clone(),
                change,
            };
            edit.validate(entry, self)?;
            if after.expressions.len() >= 128
                || after.expressions.iter().any(|e| target.overlaps(&e.target))
            {
                return Err(Error::Analysis(
                    "Clear overlapping edits first or reduce the number of edits".into(),
                ));
            }
            let ins = self.function_instructions(&self.disassembler()?, entry)?;
            let raw = self.render_function(entry, &ins, None);
            if raw
                .annotations
                .iter()
                .filter(|a| target.matches(&raw, a))
                .count()
                != 1
            {
                return Err(invalid());
            }
            after.expressions.push(edit);
        }
        self.commit_decision(
            entry,
            after,
            format!("Expression at {:#x}", target.instruction),
        )
    }

    pub(super) fn apply_expressions(&self, entry: u64, code: &mut DecompiledCode) {
        let edits = self.expression_edits(entry);
        if edits.is_empty() {
            return;
        }
        let mut replacements = Vec::new();
        for edit in edits {
            let mut candidates = code
                .annotations
                .iter()
                .enumerate()
                .filter(|(_, a)| edit.target.matches(code, a));
            let Some((index, a)) = candidates.next() else {
                continue;
            };
            if candidates.next().is_none() {
                replacements.push((a.start, a.end, index, edit));
            }
        }
        // Work right to left so original offsets to the left remain valid.
        replacements.sort_by_key(|r| std::cmp::Reverse(r.0));
        let mut right = code.text.len();
        for (start, end, index, edit) in replacements {
            if end > right {
                continue;
            }
            let Ok(Replacement { text: value, kept }) = edit.change.replacement(&edit.target)
            else {
                continue;
            };
            right = start;
            let shift = |offset: usize| offset - (end - start) + value.len();
            for (i, a) in code.annotations.iter_mut().enumerate() {
                if i == index {
                    a.end = start + value.len();
                    if let AnnotationKind::Expression { edited, .. } = &mut a.kind {
                        *edited = true;
                    }
                } else if a.start >= end {
                    a.start = shift(a.start);
                    a.end = shift(a.end);
                } else if a.start >= start
                    && a.end <= end
                    && !matches!(
                        a.kind,
                        AnnotationKind::Instruction(_) | AnnotationKind::Argument { .. }
                    )
                {
                    if let Some((r, offset)) = kept
                        .iter()
                        .find(|(r, _)| r.start <= a.start - start && a.end - start <= r.end)
                    {
                        a.start = a.start - r.start + offset;
                        a.end = a.end - r.start + offset;
                    } else {
                        a.end = a.start;
                    }
                } else if a.start <= start && a.end >= end {
                    a.end = shift(a.end);
                }
            }
            code.text.replace_range(start..end, &value);
        }
        code.annotations.retain(|a| a.start < a.end);
    }
}
