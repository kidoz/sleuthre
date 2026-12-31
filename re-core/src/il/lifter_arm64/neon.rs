//! AArch64 vector operands and NEON operations.
use super::{parse_arm64_immediate, parse_operand, parse_shift_amount};
use crate::il::llil::*;

/// NEON arrangement specifier patterns. Presence of any of these in an operand
/// indicates a NEON vector instruction rather than a scalar one.
const NEON_ARRANGEMENTS: &[&str] = &[".16b", ".8b", ".8h", ".4h", ".4s", ".2s", ".2d", ".1d"];

/// Check whether any of the operands contain a NEON arrangement specifier.
pub(super) fn has_neon_arrangement(ops: &[&str]) -> bool {
    ops.iter()
        .any(|op| NEON_ARRANGEMENTS.iter().any(|arr| op.contains(arr)))
}

fn has_neon_byte_arrangement(ops: &[&str]) -> bool {
    ops.iter()
        .any(|op| op.contains(".8b") || op.contains(".16b"))
}

/// Parse NEON arrangement specifier from an operand like `"v0.4s"` or `"v1.16b"`.
/// Returns `(element_type, width_bits)`.
fn parse_neon_arrangement(op: &str) -> (VectorElementType, u16) {
    if op.contains(".16b") {
        (VectorElementType::Int8, 128)
    } else if op.contains(".8b") {
        (VectorElementType::Int8, 64)
    } else if op.contains(".8h") {
        (VectorElementType::Int16, 128)
    } else if op.contains(".4h") {
        (VectorElementType::Int16, 64)
    } else if op.contains(".4s") {
        (VectorElementType::Int32, 128)
    } else if op.contains(".2s") {
        (VectorElementType::Int32, 64)
    } else if op.contains(".2d") {
        (VectorElementType::Int64, 128)
    } else if op.contains(".1d") {
        (VectorElementType::Int64, 64)
    } else {
        // Default fallback
        (VectorElementType::Int32, 128)
    }
}

/// Extract the register name from a NEON operand like `"v0.4s"` -> `"v0"`.
fn extract_neon_reg(op: &str) -> &str {
    op.split('.').next().unwrap_or(op).trim()
}

/// Parse a NEON element-index operand like `"v0.s[2]"`.
/// Returns `(register_name, index)` or `None` if not an indexed operand.
fn parse_neon_index(op: &str) -> Option<(&str, u8)> {
    let op = op.trim();
    // Look for pattern like "v0.s[2]"
    let bracket_start = op.find('[')?;
    let bracket_end = op.find(']')?;
    if bracket_end <= bracket_start + 1 {
        return None;
    }
    let index_str = &op[bracket_start + 1..bracket_end];
    let index: u8 = index_str.parse().ok()?;
    // Register name is everything before the dot
    let reg = op.split('.').next().unwrap_or(op).trim();
    Some((reg, index))
}

/// Try to extract element type and width from operands with element-index
/// notation like `"v0.s[2]"` or `"v0.b[3]"`. Returns `Some((elem_ty, 128))`
/// if found.
fn parse_element_index_type(ops: &[&str]) -> Option<(VectorElementType, u16)> {
    for op in ops {
        let op = op.trim();
        // Look for pattern: vN.X[N] where X is b/h/s/d
        if let Some(dot_pos) = op.find('.') {
            let after_dot = &op[dot_pos + 1..];
            let elem_ty = match after_dot.chars().next()? {
                'b' => VectorElementType::Int8,
                'h' => VectorElementType::Int16,
                's' => VectorElementType::Int32,
                'd' => VectorElementType::Int64,
                _ => continue,
            };
            if after_dot.contains('[') {
                return Some((elem_ty, 128));
            }
        }
    }
    None
}

/// Parse a NEON operand: if it contains an arrangement specifier, extract
/// the register name; otherwise fall back to the general `parse_operand`
/// (handles immediates, scalar registers, etc.).
fn parse_neon_operand(func: &mut LlilFunction, op: &str) -> ExprId {
    let op = op.trim();
    if NEON_ARRANGEMENTS.iter().any(|arr| op.contains(arr)) {
        func.reg(extract_neon_reg(op))
    } else {
        parse_operand(func, op)
    }
}

/// Attempt to lift a NEON SIMD instruction. Returns `Some(stmts)` if the
/// instruction was recognized as NEON, or `None` to fall through to scalar
/// handling.
pub(super) fn lift_neon_instruction(
    func: &mut LlilFunction,
    mnemonic: &str,
    ops: &[&str],
    _addr: u64,
) -> Option<Vec<LlilStmt>> {
    // Instructions that are always NEON regardless of arrangement specifiers
    let always_neon = matches!(
        mnemonic,
        "fadd"
            | "fsub"
            | "fmul"
            | "fdiv"
            | "fsqrt"
            | "fabs"
            | "fneg"
            | "fmin"
            | "fmax"
            | "fmla"
            | "fmls"
            | "mla"
            | "mls"
            | "sqadd"
            | "uqadd"
            | "sqsub"
            | "uqsub"
            | "abs"
            | "shl"
            | "ushr"
            | "sshr"
            | "cmeq"
            | "cmgt"
            | "cmge"
            | "cmhi"
            | "cmhs"
            | "cmlt"
            | "cmle"
            | "smin"
            | "umin"
            | "smax"
            | "umax"
            | "dup"
            | "movi"
            | "ins"
            | "umov"
            | "sxtl"
            | "uxtl"
            | "xtn"
            | "addp"
            | "tbl"
            | "bic"
            | "bsl"
            | "bit"
            | "bif"
            | "not"
            | "scvtf"
            | "ucvtf"
            | "fcvtzs"
            | "fcvtzu"
    );

    // For shared mnemonics (add, sub, mul, mov, and, orr, eor, neg, mvn),
    // only treat as NEON if operands have arrangement specifiers.
    let shared_with_scalar = matches!(
        mnemonic,
        "add"
            | "adds"
            | "sub"
            | "subs"
            | "mul"
            | "and"
            | "ands"
            | "orr"
            | "orn"
            | "eor"
            | "mov"
            | "neg"
            | "negs"
            | "mvn"
    );

    if !always_neon {
        if shared_with_scalar {
            if !has_neon_arrangement(ops) {
                return None; // fall through to scalar
            }
        } else {
            return None; // not a recognized NEON mnemonic
        }
    }

    // For instructions that are always-NEON but may not have arrangement
    // specifiers in the operands (e.g. scalar float), check if we have
    // enough operands.
    if ops.is_empty() {
        return None;
    }

    // Determine element type and width from the first operand that has an
    // arrangement specifier, from element-index notation (ins/umov), or
    // from float mnemonic prefix.
    let (elem_ty, width) = if has_neon_arrangement(ops) {
        // Use the first operand with an arrangement specifier
        ops.iter()
            .find(|op| NEON_ARRANGEMENTS.iter().any(|arr| op.contains(arr)))
            .map(|op| parse_neon_arrangement(op))
            .unwrap_or((VectorElementType::Int32, 128))
    } else {
        // Element-index notation (e.g. v0.s[2]); always-NEON instructions with
        // neither an arrangement nor an index fall through to Unimplemented.
        parse_element_index_type(ops)?
    };

    match mnemonic {
        // --- Integer arithmetic (element-wise) ---
        "add" => lift_neon_byte_binop(func, VectorOpKind::Add, elem_ty, width, ops),
        "sub" => lift_neon_byte_binop(func, VectorOpKind::Sub, elem_ty, width, ops),
        "adds" => lift_neon_binop(func, VectorOpKind::Add, elem_ty, width, ops),
        "subs" => lift_neon_binop(func, VectorOpKind::Sub, elem_ty, width, ops),
        "mul" => lift_neon_byte_binop(func, VectorOpKind::Mul, elem_ty, width, ops),
        "mla" => lift_neon_byte_accumulate(func, VectorOpKind::MulAccumulate, width, ops),
        "mls" => lift_neon_byte_accumulate(func, VectorOpKind::MulSubtract, width, ops),
        "neg" if has_neon_byte_arrangement(ops) => {
            lift_neon_byte_unaryop(func, VectorOpKind::Neg, width, ops)
        }
        "neg" | "negs" => lift_neon_unaryop(
            func,
            VectorOpKind::Intrinsic("vneg".into()),
            elem_ty,
            width,
            ops,
        ),
        "abs" => lift_neon_unaryop(func, VectorOpKind::Abs, elem_ty, width, ops),

        // --- Saturating arithmetic ---
        "sqadd" | "uqadd" => lift_neon_binop(func, VectorOpKind::AddSaturate, elem_ty, width, ops),
        "sqsub" | "uqsub" => lift_neon_binop(func, VectorOpKind::SubSaturate, elem_ty, width, ops),

        // --- Bitwise ---
        "bsl" | "bit" | "bif" => lift_neon_bit_select(func, mnemonic, width, ops),
        "and" => lift_neon_byte_binop(func, VectorOpKind::And, elem_ty, width, ops),
        "orr" => lift_neon_byte_binop(func, VectorOpKind::Or, elem_ty, width, ops),
        "orn" => lift_neon_byte_binop(func, VectorOpKind::OrNot, elem_ty, width, ops),
        "eor" => lift_neon_byte_binop(func, VectorOpKind::Xor, elem_ty, width, ops),
        "bic" => lift_neon_byte_binop(func, VectorOpKind::AndNot, elem_ty, width, ops),
        "ands" => lift_neon_binop(func, VectorOpKind::And, elem_ty, width, ops),
        "not" | "mvn" => lift_neon_byte_unaryop(func, VectorOpKind::Not, width, ops),

        // --- Shifts ---
        "shl" => lift_neon_binop(func, VectorOpKind::ShiftLeft, elem_ty, width, ops),
        "ushr" => lift_neon_binop(func, VectorOpKind::ShiftRight, elem_ty, width, ops),
        "sshr" => lift_neon_binop(func, VectorOpKind::ShiftRightArith, elem_ty, width, ops),

        // --- Compare ---
        "cmeq" | "cmgt" | "cmge" | "cmlt" | "cmle" | "cmhi" | "cmhs"
            if has_neon_byte_arrangement(ops) =>
        {
            lift_neon_byte_compare(func, mnemonic, width, ops)
        }
        "cmeq" => lift_neon_binop(func, VectorOpKind::CompareEq, elem_ty, width, ops),
        "cmgt" | "cmge" => lift_neon_binop(func, VectorOpKind::CompareGt, elem_ty, width, ops),
        "cmlt" | "cmle" => lift_neon_binop(func, VectorOpKind::CompareLt, elem_ty, width, ops),

        // --- Float arithmetic ---
        "fadd" => lift_neon_float_binop(func, VectorOpKind::Add, elem_ty, width, ops),
        "fsub" => lift_neon_float_binop(func, VectorOpKind::Sub, elem_ty, width, ops),
        "fmul" => lift_neon_float_binop(func, VectorOpKind::Mul, elem_ty, width, ops),
        "fdiv" => lift_neon_float_binop(func, VectorOpKind::Div, elem_ty, width, ops),
        "fsqrt" => lift_neon_float_unaryop(func, VectorOpKind::Sqrt, elem_ty, width, ops),
        "fabs" => lift_neon_float_unaryop(func, VectorOpKind::Abs, elem_ty, width, ops),
        "fneg" => lift_neon_float_unaryop(
            func,
            VectorOpKind::Intrinsic("fneg".into()),
            elem_ty,
            width,
            ops,
        ),
        "fmin" => lift_neon_float_binop(func, VectorOpKind::Min, elem_ty, width, ops),
        "fmax" => lift_neon_float_binop(func, VectorOpKind::Max, elem_ty, width, ops),

        // --- FMA ---
        "fmla" => lift_neon_ternaryop(func, VectorOpKind::FusedMulAdd, elem_ty, width, ops),
        "fmls" => lift_neon_ternaryop(func, VectorOpKind::FusedMulSub, elem_ty, width, ops),

        // --- Min / Max ---
        "smin" | "umin" if !has_neon_byte_arrangement(ops) => {
            lift_neon_binop(func, VectorOpKind::Min, elem_ty, width, ops)
        }
        "smax" | "umax" if !has_neon_byte_arrangement(ops) => {
            lift_neon_binop(func, VectorOpKind::Max, elem_ty, width, ops)
        }
        "smin" => lift_neon_byte_binop(func, VectorOpKind::SignedMin, elem_ty, width, ops),
        "umin" => lift_neon_byte_binop(func, VectorOpKind::UnsignedMin, elem_ty, width, ops),
        "smax" => lift_neon_byte_binop(func, VectorOpKind::SignedMax, elem_ty, width, ops),
        "umax" => lift_neon_byte_binop(func, VectorOpKind::UnsignedMax, elem_ty, width, ops),

        // --- Move / Load / Store ---
        "mov" => lift_neon_move(func, elem_ty, width, ops),
        "dup" => lift_neon_broadcast(func, elem_ty, width, ops),
        "movi" => lift_neon_movi(func, elem_ty, width, ops),

        // --- Insert / Extract ---
        "ins" => lift_neon_insert(func, elem_ty, width, ops),
        "umov" => lift_neon_extract(func, elem_ty, width, ops),

        // --- Widen / Narrow ---
        "sxtl" | "uxtl" => lift_neon_unaryop(func, VectorOpKind::ConvertWiden, elem_ty, width, ops),
        "xtn" => lift_neon_unaryop(func, VectorOpKind::ConvertNarrow, elem_ty, width, ops),

        // --- Horizontal ---
        "addp" => lift_neon_binop(func, VectorOpKind::HorizontalAdd, elem_ty, width, ops),

        // --- Table lookup ---
        "tbl" => lift_neon_binop(func, VectorOpKind::ShuffleBytes, elem_ty, width, ops),

        // --- Convert ---
        "scvtf" | "ucvtf" => {
            lift_neon_unaryop(func, VectorOpKind::ConvertIntToFloat, elem_ty, width, ops)
        }
        "fcvtzs" | "fcvtzu" => {
            lift_neon_unaryop(func, VectorOpKind::ConvertFloatToInt, elem_ty, width, ops)
        }

        _ => None,
    }
}

/// Lift a NEON binary (two-source) instruction: `dest = op(src1, src2)`.
fn lift_neon_binop(
    func: &mut LlilFunction,
    kind: VectorOpKind,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if ops.len() < 3 {
        return None;
    }
    let dest = extract_neon_reg(ops[0]);
    let src1 = func.reg(extract_neon_reg(ops[1]));
    let src2 = parse_neon_operand(func, ops[2]);
    let expr = func.vector_op(kind, elem_ty, width, vec![src1, src2]);
    Some(vec![LlilStmt::SetReg {
        dest: dest.to_string(),
        src: expr,
    }])
}

/// Lift a NEON unary (one-source) instruction: `dest = op(src)`.
fn lift_neon_unaryop(
    func: &mut LlilFunction,
    kind: VectorOpKind,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if ops.len() < 2 {
        return None;
    }
    let dest = extract_neon_reg(ops[0]);
    let src = func.reg(extract_neon_reg(ops[1]));
    let expr = func.vector_op(kind, elem_ty, width, vec![src]);
    Some(vec![LlilStmt::SetReg {
        dest: dest.to_string(),
        src: expr,
    }])
}

/// Lift a NEON float binary instruction, converting integer element types
/// to their float equivalents based on element bit width.
fn lift_neon_float_binop(
    func: &mut LlilFunction,
    kind: VectorOpKind,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    let float_ty = int_to_float_element(elem_ty);
    lift_neon_binop(func, kind, float_ty, width, ops)
}

/// Lift a NEON float unary instruction.
fn lift_neon_float_unaryop(
    func: &mut LlilFunction,
    kind: VectorOpKind,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    let float_ty = int_to_float_element(elem_ty);
    lift_neon_unaryop(func, kind, float_ty, width, ops)
}

/// Lift a NEON ternary (accumulating) instruction: `dest = op(dest, src1, src2)`.
/// Used for fmla/fmls where the destination is also an input.
fn lift_neon_ternaryop(
    func: &mut LlilFunction,
    kind: VectorOpKind,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if ops.len() < 3 {
        return None;
    }
    let float_ty = int_to_float_element(elem_ty);
    let dest = extract_neon_reg(ops[0]);
    let acc = func.reg(dest);
    let src1 = func.reg(extract_neon_reg(ops[1]));
    let src2 = func.reg(extract_neon_reg(ops[2]));
    let expr = func.vector_op(kind, float_ty, width, vec![acc, src1, src2]);
    Some(vec![LlilStmt::SetReg {
        dest: dest.to_string(),
        src: expr,
    }])
}

/// Register shared by NEON byte operations and LDR/STR Q.
fn neon_byte_register(reg: &str, width: u16) -> Option<u8> {
    let arrangement = match width {
        64 => ".8b",
        128 => ".16b",
        _ => return None,
    };
    let number = reg
        .strip_prefix('v')?
        .strip_suffix(arrangement)?
        .parse::<u8>()
        .ok()?;
    (number < 32).then_some(number)
}

fn neon_byte_fill(func: &mut LlilFunction, number: u8, width: u16, value: u8) -> Vec<LlilStmt> {
    let src = func.vector_op(
        VectorOpKind::SplatByte { value },
        VectorElementType::Int8,
        width,
        vec![],
    );
    vec![LlilStmt::SetReg {
        dest: format!("q{number}"),
        src,
    }]
}

/// The first operand is both the incoming accumulator and the destination.
/// Keep all three reads even if the accumulator is also a multiplier.
fn lift_neon_byte_accumulate(
    func: &mut LlilFunction,
    kind: VectorOpKind,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    let [dest, left, right] = ops else {
        return None;
    };
    let dest = format!("q{}", neon_byte_register(dest, width)?);
    let left = neon_byte_register(left, width)?;
    let right = neon_byte_register(right, width)?;
    let operands = vec![
        func.reg(&dest),
        func.reg(&format!("q{left}")),
        func.reg(&format!("q{right}")),
    ];
    let src = func.vector_op(kind, VectorElementType::Int8, width, operands);
    Some(vec![LlilStmt::SetReg { dest, src }])
}

/// Normalize the three read-modify-write forms to (mask, if set, if clear).
fn lift_neon_bit_select(
    func: &mut LlilFunction,
    mnemonic: &str,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    let [dest, left, right] = ops else {
        return None;
    };
    let d = neon_byte_register(dest, width)?;
    let n = neon_byte_register(left, width)?;
    let m = neon_byte_register(right, width)?;
    let (mask, set, clear) = match mnemonic {
        "bsl" => (d, n, m),
        "bit" => (m, n, d),
        "bif" => (m, d, n),
        _ => return None,
    };

    // Fold aliases before tracking inputs. In particular, identical choices
    // eliminate the mask even when it is the old destination.
    let mut reg = |number| func.reg(&format!("q{number}"));
    let (kind, operands) = if set == clear {
        (VectorOpKind::Move, vec![reg(set)])
    } else if mask == set {
        (VectorOpKind::Or, vec![reg(mask), reg(clear)])
    } else if mask == clear {
        (VectorOpKind::And, vec![reg(mask), reg(set)])
    } else {
        (
            VectorOpKind::BitSelect,
            vec![reg(mask), reg(set), reg(clear)],
        )
    };
    let src = func.vector_op(kind, VectorElementType::Int8, width, operands);
    Some(vec![LlilStmt::SetReg {
        dest: format!("q{d}"),
        src,
    }])
}

fn lift_neon_byte_unaryop(
    func: &mut LlilFunction,
    kind: VectorOpKind,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    let [dest, source] = ops else { return None };
    let dest = neon_byte_register(dest, width)?;
    let source = neon_byte_register(source, width)?;
    let input = func.reg(&format!("q{source}"));
    let src = func.vector_op(kind, VectorElementType::Int8, width, vec![input]);
    Some(vec![LlilStmt::SetReg {
        dest: format!("q{dest}"),
        src,
    }])
}

/// Only equality and signed comparisons have an immediate-zero encoding.
fn lift_neon_byte_compare(
    func: &mut LlilFunction,
    mnemonic: &str,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if let [dest, source, "#0" | "#0x0"] = ops {
        let kind = match mnemonic {
            "cmeq" => VectorOpKind::CompareEqZero,
            "cmgt" => VectorOpKind::CompareGtZero,
            "cmge" => VectorOpKind::CompareGeZero,
            "cmlt" => VectorOpKind::CompareLtZero,
            "cmle" => VectorOpKind::CompareLeZero,
            _ => return None,
        };
        return lift_neon_byte_unaryop(func, kind, width, &[*dest, *source]);
    }
    let kind = match mnemonic {
        "cmeq" => VectorOpKind::CompareEq,
        "cmgt" => VectorOpKind::CompareGt,
        "cmge" => VectorOpKind::CompareGe,
        "cmhi" => VectorOpKind::CompareUnsignedGt,
        "cmhs" => VectorOpKind::CompareUnsignedGe,
        _ => return None,
    };
    lift_neon_byte_binop(func, kind, VectorElementType::Int8, width, ops)
}

/// Byte-register operations read both inputs before writing Qd. Either input
/// may alias the destination. Other forms keep their existing lowering.
fn lift_neon_byte_binop(
    func: &mut LlilFunction,
    kind: VectorOpKind,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if let [dest, left, right] = ops
        && let Some(number) = neon_byte_register(dest, width)
        && let Some(lhs) = neon_byte_register(left, width)
        && let Some(rhs) = neon_byte_register(right, width)
    {
        if lhs == rhs {
            // Equal sources cancel in SUB. ADD doubles and MUL squares each lane.
            // Every 8B form still clears the upper half.
            match kind {
                VectorOpKind::And
                | VectorOpKind::Or
                | VectorOpKind::SignedMin
                | VectorOpKind::UnsignedMin
                | VectorOpKind::SignedMax
                | VectorOpKind::UnsignedMax => {
                    return lift_neon_move(func, elem_ty, width, &ops[..2]);
                }
                VectorOpKind::Sub
                | VectorOpKind::Xor
                | VectorOpKind::AndNot
                | VectorOpKind::CompareGt
                | VectorOpKind::CompareUnsignedGt => {
                    return Some(neon_byte_fill(func, number, width, 0));
                }
                VectorOpKind::OrNot
                | VectorOpKind::CompareEq
                | VectorOpKind::CompareGe
                | VectorOpKind::CompareUnsignedGe => {
                    return Some(neon_byte_fill(func, number, width, u8::MAX));
                }
                _ => {}
            }
        }
        let left = func.reg(&format!("q{lhs}"));
        let right = func.reg(&format!("q{rhs}"));
        let src = func.vector_op(kind, elem_ty, width, vec![left, right]);
        return Some(vec![LlilStmt::SetReg {
            dest: format!("q{number}"),
            src,
        }]);
    }
    // Only the existing logical and wider arithmetic forms can fall back
    // to the generic lifter. Reject malformed byte comparisons.
    match kind {
        VectorOpKind::And | VectorOpKind::Or | VectorOpKind::Xor | VectorOpKind::AndNot => {
            lift_neon_binop(func, kind, elem_ty, width, ops)
        }
        VectorOpKind::Add | VectorOpKind::Sub | VectorOpKind::Mul
            if !has_neon_byte_arrangement(ops) =>
        {
            lift_neon_binop(func, kind, elem_ty, width, ops)
        }
        _ => None,
    }
}

/// Lift a NEON register move, retaining the width read from the source.
fn lift_neon_move(
    func: &mut LlilFunction,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if ops.len() < 2 {
        return None;
    }
    // Both forms define all of Qd. The 8B form clears bits 127:64.
    // Individual lane writes do not have this property.
    let arrangement = if width == 64 { ".8b" } else { ".16b" };
    let (dest, source) = if let [dest, source] = ops
        && dest.ends_with(arrangement)
        && source.ends_with(arrangement)
    {
        (
            format!("q{}", neon_byte_register(dest, width)?),
            format!("q{}", neon_byte_register(source, width)?),
        )
    } else {
        (
            extract_neon_reg(ops[0]).to_owned(),
            extract_neon_reg(ops[1]).to_owned(),
        )
    };
    let src = func.reg(&source);
    let expr = func.vector_op(VectorOpKind::Move, elem_ty, width, vec![src]);
    Some(vec![LlilStmt::SetReg { dest, src: expr }])
}

/// Lift NEON `dup v0.4s, w1` (broadcast scalar to all lanes).
fn lift_neon_broadcast(
    func: &mut LlilFunction,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if ops.len() < 2 {
        return None;
    }
    let dest = extract_neon_reg(ops[0]);
    let src = parse_operand(func, ops[1].trim());
    let expr = func.vector_op(VectorOpKind::Broadcast, elem_ty, width, vec![src]);
    Some(vec![LlilStmt::SetReg {
        dest: dest.to_string(),
        src: expr,
    }])
}

/// Both byte arrangements define all of Qd. The 8B form fills the low
/// half and clears the high half. Other arrangements can use shifted immediates.
fn lift_neon_movi(
    func: &mut LlilFunction,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if ops.len() < 2 {
        return None;
    }
    let imm_val = parse_arm64_immediate(ops[1]);
    if elem_ty == VectorElementType::Int8 {
        if ops.len() != 2 && !matches!(ops, [_, _, shift] if parse_shift_amount(shift) == Some(0)) {
            return None;
        }
        let number = neon_byte_register(ops[0], width)?;
        let value = u8::try_from(imm_val?).ok()?;
        return Some(neon_byte_fill(func, number, width, value));
    }
    let dest = extract_neon_reg(ops[0]);
    let kind = if imm_val == Some(0) {
        VectorOpKind::Zero
    } else {
        VectorOpKind::Broadcast
    };
    if kind == VectorOpKind::Zero {
        let expr = func.vector_op(kind, elem_ty, width, vec![]);
        Some(vec![LlilStmt::SetReg {
            dest: dest.to_string(),
            src: expr,
        }])
    } else {
        let src = parse_operand(func, ops[1].trim());
        let expr = func.vector_op(kind, elem_ty, width, vec![src]);
        Some(vec![LlilStmt::SetReg {
            dest: dest.to_string(),
            src: expr,
        }])
    }
}

/// Lift NEON `ins v0.s[2], w1` (insert scalar into lane).
fn lift_neon_insert(
    func: &mut LlilFunction,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if ops.len() < 2 {
        return None;
    }
    let (dest_reg, index) = parse_neon_index(ops[0])?;
    let src = parse_operand(func, ops[1].trim());
    let dest_expr = func.reg(dest_reg);
    let expr = func.vector_op(
        VectorOpKind::Insert { index },
        elem_ty,
        width,
        vec![dest_expr, src],
    );
    Some(vec![LlilStmt::SetReg {
        dest: dest_reg.to_string(),
        src: expr,
    }])
}

/// Lift NEON `umov w1, v0.s[2]` (extract lane to scalar).
fn lift_neon_extract(
    func: &mut LlilFunction,
    elem_ty: VectorElementType,
    width: u16,
    ops: &[&str],
) -> Option<Vec<LlilStmt>> {
    if ops.len() < 2 {
        return None;
    }
    let dest = ops[0].trim();
    let (src_reg, index) = parse_neon_index(ops[1])?;
    let src_expr = func.reg(src_reg);
    let expr = func.vector_op(
        VectorOpKind::Extract { index },
        elem_ty,
        width,
        vec![src_expr],
    );
    Some(vec![LlilStmt::SetReg {
        dest: dest.to_string(),
        src: expr,
    }])
}

/// Convert an integer element type to its float equivalent of the same width.
/// `Int32` -> `Float32`, `Int64` -> `Float64`. Other types map to `Float32`
/// as a reasonable default.
fn int_to_float_element(ty: VectorElementType) -> VectorElementType {
    match ty {
        VectorElementType::Int64 => VectorElementType::Float64,
        VectorElementType::Float32 | VectorElementType::Float64 => ty,
        _ => VectorElementType::Float32,
    }
}
