//! Resolve consumers of integer and floating-point NZCV within a basic block.
use super::{
    parse_arm64_immediate, parse_condition, parse_operand, scalar_bits, split_arm64_operands,
};
use crate::disasm::Instruction;
use crate::disasm::arm64::{bit_target, gp_bits};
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

pub(super) fn unsigned_immediate(s: &str, max: u64) -> Option<u64> {
    s.strip_prefix('#')?
        .as_bytes()
        .first()?
        .is_ascii_digit()
        .then_some(())?;
    parse_arm64_immediate(s).filter(|n| *n <= max)
}

fn integer_width(a: &str, b: &str, max: u64) -> Option<u8> {
    let bits = gp_bits(a)?;
    (gp_bits(b) == Some(bits) || unsigned_immediate(b, max).is_some()).then_some(bits)
}

fn integer_flags(func: &mut LlilFunction, a: &str, b: &str, add: bool, max: u64) -> Option<ExprId> {
    let bits = integer_width(a, b, max)?;
    let left = parse_operand(func, a);
    let right = parse_operand(func, b);
    Some(func.binop(BinOp::IntFlags { bits, add }, left, right))
}

/// Lift the second source of an A64 shifted or extended comparison.
/// Shift amounts are bounded by the encoding, never masked into range.
pub(super) fn modified_rhs(
    func: &mut LlilFunction,
    bits: u8,
    zero_left: bool,
    b: &str,
    modifier: &str,
) -> Option<ExprId> {
    let mut fields = modifier.split_ascii_whitespace();
    let kind = fields.next()?;
    let amount = fields.next();
    if fields.next().is_some() {
        return None;
    }
    if let Some(imm) = unsigned_immediate(b, 4095) {
        let shift = unsigned_immediate(amount?, 12)?;
        if zero_left || kind != "lsl" || !matches!(shift, 0 | 12) {
            return None;
        }
        return Some(func.const_val(imm << shift));
    }

    let source_bits = gp_bits(b)?;
    let (op, shift, width, signed) = match kind {
        "lsl" | "lsr" | "asr" => {
            if source_bits != bits {
                return None;
            }
            let shift = unsigned_immediate(amount?, u64::from(bits - 1))?;
            let op = match kind {
                "lsl" => BinOp::Shl,
                "lsr" => BinOp::Shr,
                _ => BinOp::Sar,
            };
            (op, shift, bits, kind == "asr")
        }
        _ => {
            let width = match kind {
                "uxtb" | "sxtb" => 8,
                "uxth" | "sxth" => 16,
                "uxtw" | "sxtw" => 32,
                "uxtx" | "sxtx" => bits,
                _ => return None,
            };
            // Extended forms encode SP instead of ZR in the first field.
            // Even UXTX/SXTX use Wm in the 32-bit encoding.
            if zero_left || source_bits != width.max(32) {
                return None;
            }
            let shift = unsigned_immediate(amount.unwrap_or("#0"), 4)?;
            (BinOp::Shl, shift, width, kind.starts_with('s'))
        }
    };
    let operand = parse_operand(func, b);
    if b.ends_with("zr") {
        return Some(operand);
    }
    let mut value = func.add_expr(if signed {
        LlilExpr::Sx {
            bits: width,
            operand,
        }
    } else {
        LlilExpr::Zx {
            bits: width,
            operand,
        }
    });
    if shift == 0 {
        return Some(value);
    }
    // Sign-extend first, then shift as an unsigned word. This also
    // prevents C integer promotion of a narrow source to signed int.
    if op == BinOp::Shl && (signed || width < bits) {
        value = func.add_expr(LlilExpr::Zx {
            bits,
            operand: value,
        });
    }
    let count = func.const_val(shift);
    Some(func.binop(op, value, count))
}

/// Comparison sources are either bare registers or a constant shift
/// over at most two casts. Track the physical input through both casts.
pub(crate) fn comparison_register(func: &LlilFunction, id: ExprId) -> Option<&str> {
    // ROR is a pair of complementary shifts of the same word.
    let id = if let LlilExpr::BinOp {
        op: BinOp::Or,
        left,
        right,
    } = *func.exprs.get(id)?
    {
        let LlilExpr::BinOp {
            op: BinOp::Shr,
            left: a,
            ..
        } = *func.exprs.get(left)?
        else {
            return None;
        };
        let LlilExpr::BinOp {
            op: BinOp::Shl,
            left: b,
            ..
        } = *func.exprs.get(right)?
        else {
            return None;
        };
        if a != b {
            return None;
        }
        left
    } else {
        id
    };
    let mut id = match *func.exprs.get(id)? {
        LlilExpr::BinOp {
            op: BinOp::Shl | BinOp::Shr | BinOp::Sar,
            left,
            right,
        } if matches!(func.exprs.get(right)?, LlilExpr::Const(_)) => left,
        _ => id,
    };
    for _ in 0..2 {
        match *func.exprs.get(id)? {
            LlilExpr::Zx { operand, .. } | LlilExpr::Sx { operand, .. } => id = operand,
            _ => break,
        }
    }
    match func.exprs.get(id)? {
        LlilExpr::Reg(name) => Some(name),
        _ => None,
    }
}

pub(super) fn integer_compare(
    func: &mut LlilFunction,
    op_str: &str,
    add: bool,
) -> Option<LlilStmt> {
    let mut fields = op_str.split(',').map(str::trim);
    let (a, b) = (fields.next()?, fields.next()?);
    if a.is_empty() || b.is_empty() {
        return None;
    }
    let src = if let Some(modifier) = fields.next() {
        if fields.next().is_some() {
            return None;
        }
        let bits = gp_bits(a)?;
        let right = modified_rhs(func, bits, a.ends_with("zr"), b, modifier)?;
        let left = parse_operand(func, a);
        func.binop(BinOp::IntFlags { bits, add }, left, right)
    } else if add {
        integer_flags(func, a, b, true, 4095)?
    } else {
        // Preserve the existing lowering of plain CMP branches.
        let left = parse_operand(func, a);
        let right = parse_operand(func, b);
        func.binop(BinOp::Sub, left, right)
    };
    Some(LlilStmt::SetReg {
        dest: "__flags".into(),
        src,
    })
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
enum Operation {
    Float,
    // Plain CMP branches are handled by the existing integer lowering.
    CompareSeed,
    Test,
    Integer { add: bool },
}

#[derive(Clone, Copy)]
struct Comparison {
    op: Operation,
    bits: u8,
    left: ExprId,
    right: ExprId,
    guard: Option<Guard>,
    inputs: u64,
    depth: u8,
}

// One bit per physical register. W/X overlap one another but never S/D.
pub(super) fn register_mask(name: &str) -> u64 {
    let (offset, number) = if let Some(n) = name.strip_prefix(['w', 'x']) {
        (32, n)
    } else if let Some(n) = name.strip_prefix(['b', 'h', 's', 'd', 'q', 'v']) {
        (0, n)
    } else {
        return 0;
    };
    let Some(n) = number
        .split('.')
        .next()
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| *n < 32)
    else {
        return 0;
    };
    1u64 << (offset + n)
}

impl Comparison {
    fn new(func: &LlilFunction, src: ExprId, insn: Option<&Instruction>) -> Option<Self> {
        let LlilExpr::BinOp { op, left, right } = func.exprs[src] else {
            return None;
        };
        let (op, bits) = match op {
            BinOp::FloatFlags(bits) => (Operation::Float, bits),
            BinOp::TestFlags(bits) => (Operation::Test, bits),
            BinOp::IntFlags { bits, add } => (Operation::Integer { add }, bits),
            BinOp::Sub => {
                // CBZ also lowers to Sub. Only an unmodified CMP
                // supplies both operands in the form needed here.
                let insn = insn.filter(|i| i.mnemonic.eq_ignore_ascii_case("cmp"))?;
                let ops = split_arm64_operands(&insn.op_str);
                let [a, b] = ops.as_slice() else { return None };
                (Operation::CompareSeed, integer_width(a, b, 4095)?)
            }
            _ => return None,
        };
        let mut inputs = 0;
        for id in [left, right] {
            if let Some(r) = comparison_register(func, id) {
                inputs |= register_mask(r);
            }
        }
        Some(Self {
            op,
            bits,
            left,
            right,
            guard: None,
            inputs,
            depth: 1,
        })
    }

    fn test(self, cc: FlagCondition) -> BinOp {
        if matches!(self.op, Operation::Test) {
            return BinOp::TestCmp {
                bits: self.bits,
                condition: cc,
            };
        }
        if !matches!(self.op, Operation::Float) {
            return BinOp::IntCmp {
                bits: self.bits,
                add: matches!(self.op, Operation::Integer { add: true }),
                condition: cc,
            };
        }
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
        BinOp::FloatCmp {
            bits: self.bits,
            relation,
            negated,
        }
    }

    fn predicate(self, func: &mut LlilFunction, cc: FlagCondition, invert: bool) -> ExprId {
        let cc = if invert { cc.inverse() } else { cc };
        let test = func.binop(self.test(cc), self.left, self.right);
        let Some(guard) = self.guard else { return test };
        // If skipping would satisfy the consumer, short-circuit on
        // !guard. Otherwise the comparison must execute and succeed.
        if test_flags(cc, guard.fallback) {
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
            LlilStmt::Unimplemented { mnemonic, op_str }
                if mnemonic.eq_ignore_ascii_case("fcsel") =>
            {
                let ops = split_arm64_operands(op_str);
                let [dest, a, b, cc] = ops.as_slice() else {
                    return None;
                };
                let bits = scalar_bits(dest)?;
                if scalar_bits(a) != Some(bits) || scalar_bits(b) != Some(bits) {
                    return None;
                }
                let cond = self.predicate(func, parse_condition(cc)?, false);
                let yes = func.reg(a);
                let no = func.reg(b);
                let operand = func.add_expr(LlilExpr::Select([cond, yes, no]));
                let src = func.add_expr(LlilExpr::Float { bits, operand });
                Some(LlilStmt::SetReg {
                    dest: (*dest).into(),
                    src,
                })
            }
            _ => None,
        }
    }
}

fn select_rhs(func: &mut LlilFunction, mn: &str, reg: &str, bits: u8) -> Option<ExprId> {
    if reg.ends_with("zr") {
        return Some(func.const_val(match mn {
            "csinc" | "cinc" => 1,
            "csinv" | "cinv" | "csetm" => u64::MAX >> (64 - bits),
            _ => 0,
        }));
    }
    let raw = func.reg(reg);
    if mn == "csel" {
        return Some(raw);
    }
    // Cast before arithmetic so signed parameters cannot cause C overflow,
    // including negation of the signed minimum.
    let operand = func.add_expr(LlilExpr::Zx { bits, operand: raw });
    let op = match mn {
        "csinc" | "cinc" => {
            let one = func.const_val(1);
            return Some(func.binop(BinOp::Add, operand, one));
        }
        "csinv" | "cinv" => UnaryOp::Not,
        "csneg" | "cneg" => UnaryOp::Neg,
        _ => return None,
    };
    Some(func.add_expr(LlilExpr::UnaryOp { op, operand }))
}

/// The base instructions transform the false arm. Aliases spell the
/// inverse condition, so their transformed value belongs on the true arm.
fn integer_select(
    func: &mut LlilFunction,
    previous: Option<Comparison>,
    mnemonic: &str,
    op_str: &str,
) -> Option<LlilStmt> {
    let mut ops = op_str.split(',').map(str::trim);
    let dest = ops.next()?;
    let bits = gp_bits(dest)?;
    if dest.ends_with("zr") {
        return None;
    }
    let mn = mnemonic.to_ascii_lowercase();
    let (a, b, alias) = match mn.as_str() {
        "csel" | "csinc" | "csinv" | "csneg" => (ops.next()?, ops.next()?, false),
        "cinc" | "cinv" | "cneg" => {
            let a = ops.next()?;
            (a, a, true)
        }
        "cset" | "csetm" => {
            let zero = if bits == 32 { "wzr" } else { "xzr" };
            (zero, zero, true)
        }
        _ => return None,
    };
    let cc = ops.next()?;
    if ops.next().is_some() || gp_bits(a) != Some(bits) || gp_bits(b) != Some(bits) {
        return None;
    }
    let operand = if !alias && matches!(cc, "al" | "nv") {
        // Both encodings select Rn, even without a known flag producer.
        parse_operand(func, a)
    } else {
        let cond = previous?.predicate(func, parse_condition(cc)?, false);
        if mn == "cset" {
            return Some(LlilStmt::SetReg {
                dest: dest.into(),
                src: cond,
            });
        }
        let first = parse_operand(func, a);
        let second = select_rhs(func, &mn, b, bits)?;
        let (yes, no) = if alias {
            (second, first)
        } else {
            (first, second)
        };
        func.add_expr(LlilExpr::Select([cond, yes, no]))
    };
    let src = func.add_expr(LlilExpr::Zx { bits, operand });
    Some(LlilStmt::SetReg {
        dest: dest.into(),
        src,
    })
}

/// When the guard is known, retain the conditional flags write in LLIL
/// and share its predicate with subsequent consumers.
fn conditional(
    func: &mut LlilFunction,
    previous: Option<Comparison>,
    mnemonic: &str,
    op_str: &str,
) -> Option<(LlilStmt, Comparison)> {
    let mut ops = op_str.split(',').map(str::trim);
    let (a, b, flags, cc) = (ops.next()?, ops.next()?, ops.next()?, ops.next()?);
    if ops.next().is_some() {
        return None;
    }
    let fallback = unsigned_immediate(flags, 15)? as u8;
    // Both encodings are unconditional in AArch64.
    let prior = if matches!(cc, "al" | "nv") {
        None
    } else {
        let prev = previous.filter(|p| p.depth < MAX_COMPARISONS)?;
        Some((prev, parse_condition(cc)?))
    };
    let mut src = if mnemonic.eq_ignore_ascii_case("ccmp") || mnemonic.eq_ignore_ascii_case("ccmn")
    {
        integer_flags(func, a, b, mnemonic.eq_ignore_ascii_case("ccmn"), 31)?
    } else if mnemonic.eq_ignore_ascii_case("fccmp") || mnemonic.eq_ignore_ascii_case("fccmpe") {
        float_flags(func, a, b, false)?
    } else {
        return None;
    };
    let mut next = Comparison::new(func, src, None)?;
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
/// only while all inputs still denote their original values.
pub(super) fn resolve(func: &mut LlilFunction, native: &[Instruction]) {
    use LlilStmt::*;
    let mut instructions = std::mem::take(&mut func.instructions);
    let targets: HashSet<_> = instructions
        .iter()
        .flat_map(|i| i.stmts.iter().map(move |s| (i.address, s)))
        .filter_map(|(address, s)| match s {
            Jump { target } | BranchIf { target, .. } => match func.exprs[*target] {
                LlilExpr::Const(addr) => Some(addr),
                _ => None,
            },
            // Test-bit branches still have a direct incoming edge even
            // when the instruction itself could not be lifted.
            Unimplemented { mnemonic, op_str }
                if mnemonic.eq_ignore_ascii_case("tbz")
                    || mnemonic.eq_ignore_ascii_case("tbnz") =>
            {
                bit_target(address, op_str.rsplit_once(',')?.1.trim())
            }
            Unimplemented { mnemonic, op_str }
                if mnemonic.starts_with("b.") || mnemonic.starts_with("bc.") =>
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
    for (inst, insn) in instructions.iter_mut().zip(native) {
        if next != Some(inst.address) || targets.contains(&inst.address) {
            pending = None;
        }
        next = inst.address.checked_add(4);
        for stmt in &mut inst.stmts {
            if let Unimplemented { mnemonic, op_str } = stmt
                && let Some((write, cmp)) = conditional(func, pending, mnemonic, op_str)
            {
                *stmt = write;
                pending = Some(cmp);
                continue;
            }
            if let Unimplemented { mnemonic, op_str } = stmt
                && let Some(replacement) = integer_select(func, pending, mnemonic, op_str)
            {
                *stmt = replacement;
            } else if let Some(cmp) = pending
                && !matches!(cmp.op, Operation::CompareSeed)
                && let Some(replacement) = cmp.consumer(func, stmt)
            {
                *stmt = replacement;
            }
            match stmt {
                SetReg { dest, src } if dest == "__flags" => {
                    pending = Comparison::new(func, *src, Some(insn));
                }
                SetReg { dest, .. } => {
                    if pending.is_some_and(|cmp| cmp.inputs & register_mask(dest) != 0) {
                        pending = None;
                    }
                }
                // TBZ/TBNZ read the bit directly and leave NZCV intact.
                // A separate incoming edge still clears pending at the next PC.
                BranchIf { .. }
                    if insn.mnemonic.eq_ignore_ascii_case("tbz")
                        || insn.mnemonic.eq_ignore_ascii_case("tbnz") => {}
                Nop | Store { .. } => {}
                _ => pending = None,
            }
        }
    }
    func.instructions = instructions;
}
