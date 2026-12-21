//! Resolve consumers of scalar floating-point NZCV within a basic block.
use super::{parse_arm64_immediate, parse_condition, scalar_bits, split_arm64_operands};
use crate::il::llil::*;
use std::collections::HashSet;

pub(super) fn compare(func: &mut LlilFunction, ops: &[&str]) -> Option<LlilStmt> {
    let [a, b] = ops else { return None };
    let bits = scalar_bits(a)?;
    let right = if scalar_bits(b) == Some(bits) {
        func.reg(b)
    } else if b.strip_prefix('#').is_some_and(|s| {
        s == "0"
            || s.strip_prefix("0.")
                .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|c| c == b'0'))
    }) {
        func.const_val(0)
    } else {
        return None;
    };
    let left = func.reg(a);
    let src = func.binop(BinOp::FloatFlags(bits), left, right);
    Some(LlilStmt::SetReg {
        dest: "__flags".into(),
        src,
    })
}

#[derive(Clone, Copy)]
struct Comparison {
    bits: u8,
    left: ExprId,
    right: ExprId,
}

impl Comparison {
    fn predicate(self, func: &mut LlilFunction, cc: FlagCondition) -> ExprId {
        use FlagCondition::*;
        use FloatRelation::*;
        // NZCV is 1000 for less, 0110 for equal, 0010 for greater,
        // and 0011 for unordered. For example LT also accepts unordered.
        let (relation, negated) = match cc {
            E => (Eq, false),
            Ne => (Eq, true),
            Neg | Ult => (Lt, false),
            NonNegative | Uge => (Lt, true),
            Ule => (Le, false),
            Ugt => (Le, true),
            Sgt => (Gt, false),
            Sle => (Gt, true),
            Sge => (Ge, false),
            Slt => (Ge, true),
            Overflow => (Unordered, false),
            NoOverflow => (Unordered, true),
        };
        func.binop(
            BinOp::FloatCmp {
                bits: self.bits,
                relation,
                negated,
            },
            self.left,
            self.right,
        )
    }

    fn consumer(self, func: &mut LlilFunction, stmt: &LlilStmt) -> Option<LlilStmt> {
        match stmt {
            LlilStmt::BranchIf { cond, target } => {
                let LlilExpr::Flag(cc) = func.exprs[*cond] else {
                    return None;
                };
                Some(LlilStmt::BranchIf {
                    cond: self.predicate(func, cc),
                    target: *target,
                })
            }
            LlilStmt::Unimplemented { mnemonic, op_str } => {
                let ops = split_arm64_operands(op_str);
                let src = match ops.as_slice() {
                    [dest, a, b, cc] if mnemonic.eq_ignore_ascii_case("fcsel") => {
                        let bits = scalar_bits(dest)?;
                        if scalar_bits(a) != Some(bits) || scalar_bits(b) != Some(bits) {
                            return None;
                        }
                        let cond = self.predicate(func, parse_condition(cc)?);
                        let yes = func.reg(a);
                        let no = func.reg(b);
                        let operand = func.add_expr(LlilExpr::Select([cond, yes, no]));
                        func.add_expr(LlilExpr::Float { bits, operand })
                    }
                    [dest, cc] if mnemonic.eq_ignore_ascii_case("cset") => {
                        let reg = dest.strip_prefix(['w', 'x'])?.parse::<u8>().ok()?;
                        if reg > 30 {
                            return None;
                        }
                        self.predicate(func, parse_condition(cc)?)
                    }
                    _ => return None,
                };
                Some(LlilStmt::SetReg {
                    dest: ops[0].into(),
                    src,
                })
            }
            _ => None,
        }
    }

    fn reads_alias(self, func: &LlilFunction, dest: &str) -> bool {
        let Some(n) = dest.strip_prefix(['b', 'h', 's', 'd', 'q', 'v']) else {
            return false;
        };
        let n = n.split('.').next().unwrap_or(n);
        [self.left, self.right]
            .iter()
            .any(|id| matches!(&func.exprs[*id], LlilExpr::Reg(r) if r.get(1..) == Some(n)))
    }
}

/// Keep the original flags definition for LLIL. Substitute a comparison
/// only while both inputs still denote their values at FCMP.
pub(super) fn resolve(func: &mut LlilFunction) {
    use LlilStmt::*;
    let mut instructions = std::mem::take(&mut func.instructions);
    let targets: HashSet<_> = instructions
        .iter()
        .flat_map(|i| &i.stmts)
        .filter_map(|s| match s {
            Jump { target } | BranchIf { target, .. } => match func.exprs[*target] {
                LlilExpr::Const(addr) => Some(addr),
                _ => None,
            },
            // Test-bit branches still have a direct incoming edge even
            // when the instruction itself could not be lifted.
            Unimplemented { mnemonic, op_str }
                if mnemonic.eq_ignore_ascii_case("tbz")
                    || mnemonic.eq_ignore_ascii_case("tbnz")
                    || mnemonic.starts_with("b.")
                    || mnemonic.starts_with("bc.") =>
            {
                let target = op_str.rsplit(',').next()?.trim();
                parse_arm64_immediate(target)
                    .or_else(|| u64::from_str_radix(target.strip_prefix("0x")?, 16).ok())
                    .or_else(|| target.parse().ok())
            }
            _ => None,
        })
        .collect();
    let mut pending: Option<Comparison> = None;
    let mut next = None;
    for inst in &mut instructions {
        if next != Some(inst.address) || targets.contains(&inst.address) {
            pending = None;
        }
        next = inst.address.checked_add(4);
        for stmt in &mut inst.stmts {
            if let Some(cmp) = pending
                && let Some(replacement) = cmp.consumer(func, stmt)
            {
                *stmt = replacement;
            }
            match stmt {
                SetReg { dest, src } if dest == "__flags" => {
                    pending = match func.exprs[*src] {
                        LlilExpr::BinOp {
                            op: BinOp::FloatFlags(bits),
                            left,
                            right,
                        } => Some(Comparison { bits, left, right }),
                        _ => None,
                    };
                }
                SetReg { dest, .. } => {
                    if pending.is_some_and(|cmp| cmp.reads_alias(func, dest)) {
                        pending = None;
                    }
                }
                Nop | Store { .. } => {}
                _ => pending = None,
            }
        }
    }
    func.instructions = instructions;
}
