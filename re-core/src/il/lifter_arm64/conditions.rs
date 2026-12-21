//! Resolve consumers of scalar floating-point NZCV within a basic block.
use super::{parse_arm64_immediate, parse_condition, scalar_bits, split_arm64_operands};
use crate::il::llil::*;
use std::collections::HashSet;

pub(super) fn compare(func: &mut LlilFunction, ops: &[&str]) -> Option<LlilStmt> {
    let [a, b] = ops else { return None };
    let src = float_flags(func, a, b, true)?;
    Some(LlilStmt::SetReg {
        dest: "__flags".into(),
        src,
    })
}

fn float_flags(func: &mut LlilFunction, a: &str, b: &str, allow_zero: bool) -> Option<ExprId> {
    let bits = scalar_bits(a)?;
    let right = if scalar_bits(b) == Some(bits) {
        func.reg(b)
    } else if allow_zero
        && b.strip_prefix('#').is_some_and(|s| {
            s == "0"
                || s.strip_prefix("0.")
                    .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|c| c == b'0'))
        })
    {
        func.const_val(0)
    } else {
        return None;
    };
    let left = func.reg(a);
    Some(func.binop(BinOp::FloatFlags(bits), left, right))
}

// Leave room for the consumer and operands in the expression path.
// Bound recursive lowering and the cost of expanding untrusted chains.
const MAX_COMPARISONS: u8 = 32;

/// Unlike FCMP, the skipped path can supply any combination of NZCV.
fn test_flags(cc: FlagCondition, nzcv: u8) -> bool {
    use FlagCondition::*;
    let n = nzcv & 8 != 0;
    let z = nzcv & 4 != 0;
    let c = nzcv & 2 != 0;
    let v = nzcv & 1 != 0;
    match cc {
        E => z,
        Ne => !z,
        Ult => !c,
        Uge => c,
        Ule => !c || z,
        Ugt => c && !z,
        Slt => n != v,
        Sge => n == v,
        Sle => z || n != v,
        Sgt => !z && n == v,
        Neg => n,
        NonNegative => !n,
        Overflow => v,
        NoOverflow => !v,
    }
}

#[derive(Clone, Copy)]
struct Guard {
    taken: ExprId,
    skipped: ExprId,
    fallback: u8,
}

#[derive(Clone, Copy)]
struct Comparison {
    bits: u8,
    left: ExprId,
    right: ExprId,
    guard: Option<Guard>,
    inputs: u32,
    depth: u8,
}

fn register_mask(name: &str) -> u32 {
    name.strip_prefix(['b', 'h', 's', 'd', 'q', 'v'])
        .and_then(|n| n.split('.').next()?.parse().ok())
        .and_then(|n| 1u32.checked_shl(n))
        .unwrap_or(0)
}

impl Comparison {
    fn new(func: &LlilFunction, src: ExprId) -> Option<Self> {
        let LlilExpr::BinOp {
            op: BinOp::FloatFlags(bits),
            left,
            right,
        } = func.exprs[src]
        else {
            return None;
        };
        let mut inputs = 0;
        for id in [left, right] {
            if let LlilExpr::Reg(r) = &func.exprs[id] {
                inputs |= register_mask(r);
            }
        }
        Some(Self {
            bits,
            left,
            right,
            guard: None,
            inputs,
            depth: 1,
        })
    }

    fn predicate(self, func: &mut LlilFunction, cc: FlagCondition, invert: bool) -> ExprId {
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
        let test = func.binop(
            BinOp::FloatCmp {
                bits: self.bits,
                relation,
                negated: negated ^ invert,
            },
            self.left,
            self.right,
        );
        let Some(guard) = self.guard else { return test };
        // If skipping would satisfy the consumer, short-circuit on
        // !guard. Otherwise the comparison must execute and succeed.
        if test_flags(cc, guard.fallback) ^ invert {
            func.binop(BinOp::LogicalOr, guard.skipped, test)
        } else {
            func.binop(BinOp::LogicalAnd, guard.taken, test)
        }
    }

    fn consumer(self, func: &mut LlilFunction, stmt: &LlilStmt) -> Option<LlilStmt> {
        match stmt {
            LlilStmt::BranchIf { cond, target } => {
                let LlilExpr::Flag(cc) = func.exprs[*cond] else {
                    return None;
                };
                Some(LlilStmt::BranchIf {
                    cond: self.predicate(func, cc, false),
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
                        let cond = self.predicate(func, parse_condition(cc)?, false);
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
                        self.predicate(func, parse_condition(cc)?, false)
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
}

/// When the guard is known, retain the conditional flags write in LLIL
/// and share its predicate with subsequent consumers.
fn conditional(
    func: &mut LlilFunction,
    previous: Option<Comparison>,
    op_str: &str,
) -> Option<(LlilStmt, Comparison)> {
    let mut ops = op_str.split(',').map(str::trim);
    let (a, b, flags, cc) = (ops.next()?, ops.next()?, ops.next()?, ops.next()?);
    if ops.next().is_some()
        || !flags
            .strip_prefix('#')?
            .starts_with(|c: char| c.is_ascii_digit())
    {
        return None;
    }
    let fallback = u8::try_from(parse_arm64_immediate(flags)?)
        .ok()
        .filter(|n| *n < 16)?;
    // Both encodings are unconditional in AArch64.
    let prior = if matches!(cc, "al" | "nv") {
        None
    } else {
        let prev = previous.filter(|p| p.depth < MAX_COMPARISONS)?;
        Some((prev, parse_condition(cc)?))
    };
    let mut src = float_flags(func, a, b, false)?;
    let mut next = Comparison::new(func, src)?;
    if let Some((prev, cc)) = prior {
        let taken = prev.predicate(func, cc, false);
        let skipped = prev.predicate(func, cc, true);
        let literal = func.const_val(u64::from(fallback));
        src = func.add_expr(LlilExpr::Select([taken, src, literal]));
        next.guard = Some(Guard {
            taken,
            skipped,
            fallback,
        });
        next.inputs |= prev.inputs;
        next.depth += prev.depth;
    }
    Some((
        LlilStmt::SetReg {
            dest: "__flags".into(),
            src,
        },
        next,
    ))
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
            if let Unimplemented { mnemonic, op_str } = stmt
                && (mnemonic.eq_ignore_ascii_case("fccmp")
                    || mnemonic.eq_ignore_ascii_case("fccmpe"))
                && let Some((write, cmp)) = conditional(func, pending, op_str)
            {
                *stmt = write;
                pending = Some(cmp);
                continue;
            }
            if let Some(cmp) = pending
                && let Some(replacement) = cmp.consumer(func, stmt)
            {
                *stmt = replacement;
            }
            match stmt {
                SetReg { dest, src } if dest == "__flags" => {
                    pending = Comparison::new(func, *src);
                }
                SetReg { dest, .. } => {
                    if pending.is_some_and(|cmp| cmp.inputs & register_mask(dest) != 0) {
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
