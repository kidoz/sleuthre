//! ARM64 (AArch64) lifter: converts native instructions to LLIL.

mod conditions;
mod flag_alu;
pub(crate) use conditions::comparison_register;

use crate::disasm::Instruction;
use crate::il::llil::*;

/// Lift a sequence of native ARM64 instructions into an `LlilFunction`.
pub fn lift_function(name: &str, entry: u64, instructions: &[Instruction]) -> LlilFunction {
    let mut func = LlilFunction::new(name.to_string(), entry);

    for insn in instructions {
        let mut stmts = lift_instruction(&mut func, insn);
        if stmts.is_empty() {
            // A helper bailed on malformed/unexpected operands: record the
            // original text as an explicit barrier instead of silently
            // dropping the instruction (a zero-statement lift corrupts the
            // dataflow passes downstream exactly like a Nop would).
            stmts.push(LlilStmt::Unimplemented {
                mnemonic: insn.mnemonic.clone(),
                op_str: insn.op_str.clone(),
            });
        }
        func.add_inst(LlilInst {
            address: insn.address,
            stmts,
        });
    }

    if instructions.iter().any(|i| {
        [
            "fcmp", "fcmpe", "fccmp", "fccmpe", "ccmp", "ccmn", "cmn", "csel", "csinc", "csinv",
            "csneg", "cinc", "cinv", "cneg", "cset", "csetm", "adds", "subs", "negs", "ands",
            "tst", "cmp",
        ]
        .iter()
        .any(|name| i.mnemonic.eq_ignore_ascii_case(name))
    }) {
        conditions::resolve(&mut func, instructions);
    }
    func
}

fn lift_fixed_point(func: &mut LlilFunction, mn: &str, ops: &[&str]) -> Option<LlilStmt> {
    let [dest, source, scale] = ops else {
        return None;
    };
    let from_fixed = matches!(mn, "scvtf" | "ucvtf");
    let (gp, fp) = if from_fixed {
        (source, dest)
    } else {
        (dest, source)
    };
    let bits = scalar_bits(fp)?;
    let number = gp.strip_prefix(['w', 'x'])?;
    if !(number.parse::<u8>().is_ok_and(|n| n <= 30) || (from_fixed && number == "zr")) {
        return None;
    }
    let integer = ConversionInt::new(gp.starts_with('x'), matches!(mn, "ucvtf" | "fcvtzu"));
    let fractional_bits = u8::try_from(parse_arm64_immediate(scale)?).ok()?;
    if !(1..=integer.bits()).contains(&fractional_bits) {
        return None;
    }
    let op = if from_fixed {
        UnaryOp::FromFixed {
            integer,
            bits,
            fractional_bits,
        }
    } else {
        UnaryOp::ToFixed {
            integer,
            bits,
            fractional_bits,
        }
    };
    let operand = parse_operand(func, source);
    Some(func.conversion(dest, operand, op))
}

/// Lift a single native ARM64 instruction into one or more LLIL statements.
fn lift_instruction(func: &mut LlilFunction, insn: &Instruction) -> Vec<LlilStmt> {
    let mn = insn.mnemonic.to_lowercase();
    let ops_raw: Vec<&str> = if insn.op_str.is_empty() {
        vec![]
    } else {
        split_arm64_operands(&insn.op_str)
    };

    if let [dest, source] = ops_raw.as_slice()
        && let Some(bits) = scalar_bits(source)
        && scalar_bits(dest) == Some(bits)
        && let Some(mode) = match mn.as_str() {
            "frintn" => Some(RoundingMode::NearestEven),
            "frinta" => Some(RoundingMode::NearestAway),
            "frintm" => Some(RoundingMode::Floor),
            "frintp" => Some(RoundingMode::Ceiling),
            "frintz" => Some(RoundingMode::TowardZero),
            "frinti" | "frintx" => Some(RoundingMode::Current),
            _ => None,
        }
    {
        let operand = func.reg(source);
        return vec![func.conversion(dest, operand, UnaryOp::Round { mode, bits })];
    }

    // Unsupported scaled forms must not fall through to unscaled NEON operations.
    if ops_raw.len() > 2 && matches!(mn.as_str(), "scvtf" | "ucvtf" | "fcvtzs" | "fcvtzu") {
        return lift_fixed_point(func, &mn, &ops_raw).into_iter().collect();
    }

    if let [dest, source] = ops_raw.as_slice()
        && let Some(bits) = scalar_bits(source)
        && let Some(number) = dest.strip_prefix(['w', 'x'])
        && number.parse::<u8>().is_ok_and(|n| n <= 30)
        && let Some(mode) = match mn.as_str() {
            "fcvtns" | "fcvtnu" => Some(RoundingMode::NearestEven),
            "fcvtas" | "fcvtau" => Some(RoundingMode::NearestAway),
            "fcvtms" | "fcvtmu" => Some(RoundingMode::Floor),
            "fcvtps" | "fcvtpu" => Some(RoundingMode::Ceiling),
            "fcvtzs" | "fcvtzu" => Some(RoundingMode::TowardZero),
            _ => None,
        }
    {
        let integer = ConversionInt::new(dest.starts_with('x'), mn.ends_with('u'));
        let operand = func.reg(source);
        return vec![func.convert_to_integer(dest, operand, integer, bits, mode, true)];
    }

    if matches!(mn.as_str(), "scvtf" | "ucvtf")
        && let [dest, source] = ops_raw.as_slice()
        && let Some(bits) = scalar_bits(dest)
        && let Some(number) = source.strip_prefix(['w', 'x'])
        && (number == "zr" || number.parse::<u8>().is_ok_and(|n| n <= 30))
    {
        let integer = ConversionInt::new(source.starts_with('x'), mn.starts_with('u'));
        let operand = parse_operand(func, source);
        return vec![func.conversion(dest, operand, UnaryOp::FromInt { integer, bits })];
    }

    if mn == "fcvt"
        && let [dest, source] = ops_raw.as_slice()
        && let (Some(bits), Some(input)) = (scalar_bits(dest), scalar_bits(source))
        && bits != input
    {
        let op = if bits == 32 {
            UnaryOp::ToFloat
        } else {
            UnaryOp::ToDouble
        };
        let operand = func.reg(source);
        let operand = func.add_expr(LlilExpr::UnaryOp { op, operand });
        let src = func.add_expr(LlilExpr::Float { bits, operand });
        return vec![LlilStmt::SetReg {
            dest: dest.to_string(),
            src,
        }];
    }

    // Scalar S/D registers alias the low part of V registers. Exclude
    // vector arrangements and bitwise transfers to integer registers.
    if matches!(mn.as_str(), "fmov" | "fadd" | "fsub" | "fmul" | "fdiv")
        && ops_raw.len() == if mn == "fmov" { 2 } else { 3 }
        && let Some(prefix @ (b's' | b'd')) = ops_raw[0].bytes().next()
        && ops_raw.iter().all(|r| {
            r.starts_with(char::from(prefix)) && r[1..].parse::<u8>().is_ok_and(|n| n < 32)
        })
    {
        let bits = if prefix == b's' { 32 } else { 64 };
        let left = func.reg(ops_raw[1]);
        let operand = if mn == "fmov" {
            left
        } else {
            let op = match mn.as_str() {
                "fadd" => BinOp::FAdd,
                "fsub" => BinOp::FSub,
                "fmul" => BinOp::FMul,
                _ => BinOp::FDiv,
            };
            let right = func.reg(ops_raw[2]);
            func.binop(op, left, right)
        };
        let src = func.add_expr(LlilExpr::Float { bits, operand });
        return vec![LlilStmt::SetReg {
            dest: ops_raw[0].into(),
            src,
        }];
    }

    // Try NEON SIMD instructions first. For mnemonics shared with scalar
    // ARM64 (add, sub, mul, etc.), check if the operands contain NEON
    // arrangement specifiers (e.g. ".4s", ".16b").
    if let Some(stmts) = lift_neon_instruction(func, &mn, &ops_raw, insn.address) {
        return stmts;
    }

    match crate::disasm::arm64::transfer_mnemonic(&mn) {
        "nop" => vec![LlilStmt::Nop],

        // --- Data movement ---
        "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" | "uxtw" if ops_raw.len() == 2 => {
            let bits = match mn.as_ref() {
                "sxtb" | "uxtb" => 8,
                "sxth" | "uxth" => 16,
                _ => 32,
            };
            let operand = parse_operand(func, ops_raw[1]);
            let src = func.add_expr(if mn.starts_with('s') {
                LlilExpr::Sx { bits, operand }
            } else {
                LlilExpr::Zx { bits, operand }
            });
            vec![LlilStmt::SetReg {
                dest: ops_raw[0].into(),
                src,
            }]
        }
        "mov" | "movz" => lift_mov(func, &ops_raw),
        "movk" => lift_movk(func, &ops_raw),
        "movn" => lift_movn(func, &ops_raw),

        // --- Arithmetic ---
        "adds" | "subs" | "negs" | "ands" | "tst" => {
            flag_alu::lift(func, insn, &mn).unwrap_or_default()
        }
        "add" if !has_neon_arrangement(&ops_raw) => lift_alu3(func, BinOp::Add, &ops_raw),
        "sub" if !has_neon_arrangement(&ops_raw) => lift_alu3(func, BinOp::Sub, &ops_raw),
        "mul" if !has_neon_arrangement(&ops_raw) => lift_alu3(func, BinOp::Mul, &ops_raw),

        // --- Bitwise ---
        "and" => lift_alu3(func, BinOp::And, &ops_raw),
        "orr" => lift_alu3(func, BinOp::Or, &ops_raw),
        "eor" => lift_alu3(func, BinOp::Xor, &ops_raw),
        "lsl" => lift_alu3(func, BinOp::Shl, &ops_raw),
        "lsr" => lift_alu3(func, BinOp::Shr, &ops_raw),
        "asr" => lift_alu3(func, BinOp::Sar, &ops_raw),

        // --- Unary ---
        "neg" if !has_neon_arrangement(&ops_raw) => lift_unary(func, UnaryOp::Neg, &ops_raw),
        "mvn" if !has_neon_arrangement(&ops_raw) => lift_unary(func, UnaryOp::Not, &ops_raw),

        // --- Comparison / test ---
        "fcmp" | "fcmpe" => conditions::compare(func, &ops_raw).into_iter().collect(),
        "cmp" | "cmn" => conditions::integer_compare(func, &insn.op_str, mn == "cmn")
            .into_iter()
            .collect(),

        // --- Loads / stores ---
        load @ ("ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "ldrsw") => {
            lift_ldr(func, load, &ops_raw)
        }
        store @ ("str" | "strb" | "strh") => lift_str(func, store, &ops_raw),
        "ldp" => lift_ldp(func, &ops_raw),
        "stp" => lift_stp(func, &ops_raw),

        // --- Branches ---
        _ if matches!(mn.as_str(), "b" | "bl") || mn.starts_with("b.") => {
            lift_direct_branch(func, insn, &mn)
        }
        "blr" => lift_call(func, &ops_raw),
        "br" => lift_branch(func, &ops_raw),
        "ret" => vec![LlilStmt::Return],

        // --- Compare-and-branch ---
        "cbz" | "cbnz" | "tbz" | "tbnz" => {
            let Some(branch) = crate::disasm::arm64::test_branch(insn.address, &mn, &insn.op_str)
            else {
                return Vec::new();
            };
            let condition = if matches!(mn.as_str(), "cbz" | "tbz") {
                FlagCondition::E
            } else {
                FlagCondition::Ne
            };
            let left = parse_operand(func, branch.reg);
            let bits = branch.bits;
            let (op, right) = match branch.bit {
                Some(bit) => (
                    BinOp::TestCmp { bits, condition },
                    func.const_val(1u64 << bit),
                ),
                None => (
                    BinOp::IntCmp {
                        bits,
                        add: false,
                        condition,
                    },
                    func.const_val(0),
                ),
            };
            let cond = func.binop(op, left, right);
            let target = func.const_val(branch.target);
            vec![LlilStmt::BranchIf { cond, target }]
        }

        // --- Address computation ---
        "adr" | "adrp" => lift_adr(func, &ops_raw),

        // --- System ---
        "svc" => vec![LlilStmt::Unimplemented {
            mnemonic: insn.mnemonic.clone(),
            op_str: insn.op_str.clone(),
        }],

        // --- Everything else ---
        _ => vec![LlilStmt::Unimplemented {
            mnemonic: insn.mnemonic.clone(),
            op_str: insn.op_str.clone(),
        }],
    }
}

/// Split ARM64 operands, respecting brackets.
/// E.g. "x0, [x1, #16]" => ["x0", "[x1, #16]"]
fn split_arm64_operands(op_str: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    let bytes = op_str.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'[' => depth += 1,
            b']' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            b',' if depth == 0 => {
                let token = op_str[start..i].trim();
                if !token.is_empty() {
                    result.push(token);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = op_str[start..].trim();
    if !tail.is_empty() {
        result.push(tail);
    }
    result
}

/// Parse an ARM64 operand into an LLIL expression.
fn parse_operand(func: &mut LlilFunction, op: &str) -> ExprId {
    let op = op.trim();

    // Memory operand: [x1], [x1, #16], [x1, #16]!, etc.
    if op.starts_with('[') {
        let (addr, size) = parse_mem_operand(func, op);
        return func.load(addr, size);
    }

    // Immediate: #0x42 or #42 or #-5
    if let Some(val) = parse_arm64_immediate(op) {
        return func.const_val(val);
    }

    // Bare hex constant (used for branch targets): 0x1234
    if let Some(hex) = op.strip_prefix("0x").or_else(|| op.strip_prefix("0X"))
        && let Ok(v) = u64::from_str_radix(hex, 16)
    {
        return func.const_val(v);
    }

    // Bare decimal
    if let Ok(v) = op.parse::<u64>() {
        return func.const_val(v);
    }

    // Zero registers
    if op == "xzr" || op == "wzr" {
        return func.const_val(0);
    }

    // Register
    func.reg(op)
}

/// Parse an ARM64 immediate value. Strips the leading '#'.
fn parse_arm64_immediate(s: &str) -> Option<u64> {
    let s = s.trim();
    let s = s.strip_prefix('#')?;
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(neg_hex) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        let val = i64::from_str_radix(neg_hex, 16).ok()?;
        Some((-val) as u64)
    } else if s.starts_with('-') {
        s.parse::<i64>().ok().map(|v| v as u64)
    } else {
        s.parse::<u64>().ok()
    }
}

/// A parsed memory operand: the access address plus the base-register
/// writeback mandated by pre-index (`[base, #imm]!`) and post-index
/// (`[base], #imm`) forms. Callers append the writeback as a `SetReg` after
/// the access — without it, every ARM64 prologue/epilogue leaves `sp`
/// untouched and stack tracking is wrong for the whole function.
struct MemAccess<'a> {
    base: &'a str,
    addr: ExprId,
    /// `(base register, new base value)` to assign after the access.
    writeback: Option<(String, ExprId)>,
}

/// Parse a memory operand like `[x1]`, `[x1, #16]`, `[x1, x2]`, `[x1, #16]!`,
/// `[x1], #16`. Slicing is checked: the operand text derives from untrusted
/// bytes, and a `[`-led operand with no `]` must not panic.
fn parse_mem_access<'a>(func: &mut LlilFunction, op: &'a str) -> MemAccess<'a> {
    let op = op.trim();
    let bracket_end = op.find(']').unwrap_or(op.len());
    let inner = op.get(1..bracket_end).unwrap_or("");
    let base_str = inner.split(',').next().unwrap_or("").trim();
    let addr = parse_mem_inner(func, inner);
    let after = op.get(bracket_end + 1..).unwrap_or("").trim();

    // Pre-index `[base, #imm]!`: the access address (base + imm) is also the
    // new base value.
    if after.starts_with('!') && !base_str.is_empty() {
        return MemAccess {
            base: base_str,
            addr,
            writeback: Some((base_str.to_string(), addr)),
        };
    }
    // Post-index `[base], #imm`: access at base, then base += imm.
    if let Some(rest) = after.strip_prefix(',')
        && let Some(imm) = parse_arm64_immediate(rest.trim())
        && !base_str.is_empty()
    {
        let base = func.reg(base_str);
        let off = func.const_val(imm);
        let updated = func.binop(BinOp::Add, base, off);
        return MemAccess {
            base: base_str,
            addr,
            writeback: Some((base_str.to_string(), updated)),
        };
    }
    MemAccess {
        base: base_str,
        addr,
        writeback: None,
    }
}

/// Address-only view of [`parse_mem_access`] for generic operand positions
/// (no writeback can apply there). Returns (address, default size 8).
fn parse_mem_operand(func: &mut LlilFunction, op: &str) -> (ExprId, u8) {
    (parse_mem_access(func, op).addr, 8)
}

/// The `SetReg` statement realizing a writeback, if the access has one.
fn writeback_stmt(wb: Option<(String, ExprId)>) -> Option<LlilStmt> {
    wb.map(|(base, value)| LlilStmt::SetReg {
        dest: base,
        src: value,
    })
}

/// Parse the inner content of a memory bracket: "x1", "x1, #16", "x1, x2", "sp, #-16"
fn parse_mem_inner(func: &mut LlilFunction, inner: &str) -> ExprId {
    let parts: Vec<&str> = inner.splitn(2, ',').collect();
    let base_str = parts[0].trim();

    // Handle zero register as base
    let base = if base_str == "xzr" || base_str == "wzr" {
        func.const_val(0)
    } else {
        func.reg(base_str)
    };

    if parts.len() == 1 {
        return base;
    }

    let offset_str = parts[1].trim();

    // Immediate offset: #16 or #-8
    if let Some(imm) = parse_arm64_immediate(offset_str) {
        let offset = func.const_val(imm);
        return func.binop(BinOp::Add, base, offset);
    }

    // Register offset: x2
    let offset_reg = if offset_str == "xzr" || offset_str == "wzr" {
        func.const_val(0)
    } else {
        func.reg(offset_str)
    };
    func.binop(BinOp::Add, base, offset_reg)
}

/// Determine the memory access size from the load/store mnemonic.
fn mem_size_from_mnemonic(mn: &str) -> u8 {
    match mn {
        "ldrb" | "ldrsb" | "strb" => 1,
        "ldrh" | "ldrsh" | "strh" => 2,
        "ldrsw" => 4,
        "ldr" | "str" => 8, // default; caller may override based on register width
        _ => 8,
    }
}

pub(super) fn scalar_bits(reg: &str) -> Option<u8> {
    let bits = match reg.as_bytes().first()? {
        b's' => 32,
        b'd' => 64,
        _ => return None,
    };
    (reg.get(1..)?.parse::<u8>().ok()? < 32).then_some(bits)
}

/// Keep the same scalar precision for individual and paired transfers.
fn transfer_value(func: &mut LlilFunction, reg: &str, operand: ExprId) -> ExprId {
    match scalar_bits(reg) {
        Some(bits) => func.add_expr(LlilExpr::Float { bits, operand }),
        None => operand,
    }
}

/// Non-scalar stores must also invalidate the full overlapping range.
fn reg_size(name: &str) -> u8 {
    match name.trim().as_bytes().first() {
        Some(b'b') => 1,
        Some(b'h') => 2,
        Some(b'w' | b's') => 4,
        Some(b'q') => 16,
        _ => 8,
    }
}

/// Parse an ARM64 condition code string into a FlagCondition.
fn parse_condition(cond: &str) -> Option<FlagCondition> {
    match cond {
        "eq" => Some(FlagCondition::E),
        "ne" => Some(FlagCondition::Ne),
        "lt" => Some(FlagCondition::Slt),
        "le" => Some(FlagCondition::Sle),
        "gt" => Some(FlagCondition::Sgt),
        "ge" => Some(FlagCondition::Sge),
        "hi" => Some(FlagCondition::Ugt),
        "hs" | "cs" => Some(FlagCondition::Uge),
        "lo" | "cc" => Some(FlagCondition::Ult),
        "ls" => Some(FlagCondition::Ule),
        "mi" => Some(FlagCondition::Neg),
        "pl" => Some(FlagCondition::NonNegative),
        "vs" => Some(FlagCondition::Overflow),
        "vc" => Some(FlagCondition::NoOverflow),
        _ => None,
    }
}

// --- NEON SIMD helpers ---

/// NEON arrangement specifier patterns. Presence of any of these in an operand
/// indicates a NEON vector instruction rather than a scalar one.
const NEON_ARRANGEMENTS: &[&str] = &[".16b", ".8b", ".8h", ".4h", ".4s", ".2s", ".2d", ".1d"];

/// Check whether any of the operands contain a NEON arrangement specifier.
fn has_neon_arrangement(ops: &[&str]) -> bool {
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
fn lift_neon_instruction(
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
        "cmeq" | "cmgt" | "cmge" | "cmhi" | "cmhs" if has_neon_byte_arrangement(ops) => {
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

// --- Lifting helpers ---

fn lift_mov(func: &mut LlilFunction, ops: &[&str]) -> Vec<LlilStmt> {
    if ops.len() < 2 {
        return vec![LlilStmt::Nop];
    }
    // `movz x0, #5, lsl #16` — fold the shifted immediate (0x50000); the
    // unshifted value would be wrong by up to 2^48.
    if ops.len() == 3 {
        if let (Some(imm), Some(shift)) =
            (parse_arm64_immediate(ops[1]), parse_shift_amount(ops[2]))
        {
            let src = func.const_val(imm.wrapping_shl(shift));
            return vec![LlilStmt::SetReg {
                dest: ops[0].trim().to_string(),
                src,
            }];
        }
        return vec![LlilStmt::Unimplemented {
            mnemonic: "mov".to_string(),
            op_str: ops.join(", "),
        }];
    }
    let mut src = parse_operand(func, ops[1]);
    // MOV Wn,Wn explicitly clears the upper half of Xn. Keep the
    // narrowing when SSA propagation would erase a self-copy.
    if ops[0] == ops[1]
        && ops[0]
            .strip_prefix('w')
            .is_some_and(|n| n.parse::<u8>().is_ok_and(|n| n <= 30))
    {
        src = func.add_expr(LlilExpr::Zx {
            bits: 32,
            operand: src,
        });
    }
    vec![LlilStmt::SetReg {
        dest: ops[0].trim().to_string(),
        src,
    }]
}

/// Parse an `lsl #n` modifier into the shift amount.
fn parse_shift_amount(modifier: &str) -> Option<u32> {
    let rest = modifier.trim().strip_prefix("lsl")?.trim();
    let amount = parse_arm64_immediate(rest)?;
    u32::try_from(amount).ok().filter(|a| *a < 64)
}

fn lift_movk(_func: &mut LlilFunction, ops: &[&str]) -> Vec<LlilStmt> {
    // MOVK inserts a 16-bit value at a shifted position.
    // For simplicity, we model it as an Unimplemented that preserves context,
    // since proper lifting needs shift info from Capstone detail.
    if ops.len() < 2 {
        return vec![LlilStmt::Nop];
    }
    vec![LlilStmt::Unimplemented {
        mnemonic: "movk".to_string(),
        op_str: ops.join(", "),
    }]
}

fn lift_movn(func: &mut LlilFunction, ops: &[&str]) -> Vec<LlilStmt> {
    if ops.len() < 2 {
        return vec![LlilStmt::Nop];
    }
    let src = parse_operand(func, ops[1]);
    let result = func.add_expr(LlilExpr::UnaryOp {
        op: UnaryOp::Not,
        operand: src,
    });
    vec![LlilStmt::SetReg {
        dest: ops[0].trim().to_string(),
        src: result,
    }]
}

fn lift_alu3(func: &mut LlilFunction, op: BinOp, ops: &[&str]) -> Vec<LlilStmt> {
    // Wd and Xd share an SSA name. Use unsigned 32-bit arithmetic for
    // immediate ADD and SUB so later Xd uses see a zero-extended result.
    let binary = |func: &mut LlilFunction, left, right| {
        if matches!(op, BinOp::Add | BinOp::Sub)
            && let [dest, _, imm, ..] = ops
            && imm.starts_with('#')
            && crate::disasm::arm64::gp_bits(dest) == Some(32)
        {
            let left = func.add_expr(LlilExpr::Zx {
                bits: 32,
                operand: left,
            });
            let operand = func.binop(op, left, right);
            func.add_expr(LlilExpr::Zx { bits: 32, operand })
        } else {
            func.binop(op, left, right)
        }
    };
    // ARM64 3-operand: dest, src1, src2
    // Also handles 2-operand form (e.g. add x0, x0, #1 sometimes printed as add x0, #1 in aliases)
    if ops.len() == 3 {
        let left = parse_operand(func, ops[1]);
        let right = parse_operand(func, ops[2]);
        let result = binary(func, left, right);
        vec![LlilStmt::SetReg {
            dest: ops[0].into(),
            src: result,
        }]
    } else if ops.len() == 2 {
        // 2-operand alias: dest = dest OP src
        let left = parse_operand(func, ops[0]);
        let right = parse_operand(func, ops[1]);
        let result = binary(func, left, right);
        vec![LlilStmt::SetReg {
            dest: ops[0].into(),
            src: result,
        }]
    } else if ops.len() == 4 {
        // Shifted-register form: `add x0, x1, x2, lsl #2` — the canonical
        // array-indexing idiom. Extend modifiers (uxtw/sxtw/…) need width
        // semantics MLIL doesn't model, so they stay Unimplemented.
        let left = parse_operand(func, ops[1]);
        let inner = parse_operand(func, ops[2]);
        if let Some(shifted) = apply_shift_modifier(func, inner, ops[3]) {
            let result = binary(func, left, shifted);
            vec![LlilStmt::SetReg {
                dest: ops[0].into(),
                src: result,
            }]
        } else {
            vec![LlilStmt::Unimplemented {
                mnemonic: format!("alu-{:?}", op).to_lowercase(),
                op_str: ops.join(", "),
            }]
        }
    } else {
        // Never a silent Nop: unknown arity means unknown effects.
        vec![LlilStmt::Unimplemented {
            mnemonic: format!("alu-{:?}", op).to_lowercase(),
            op_str: ops.join(", "),
        }]
    }
}

/// Apply an ARM64 shift modifier (`lsl #2`, `lsr #1`, `asr #3`) to `value`.
/// Returns `None` for extend modifiers and anything else unrecognized.
fn apply_shift_modifier(func: &mut LlilFunction, value: ExprId, modifier: &str) -> Option<ExprId> {
    let mut parts = modifier.split_whitespace();
    let op = match parts.next()? {
        "lsl" => BinOp::Shl,
        "lsr" => BinOp::Shr,
        "asr" => BinOp::Sar,
        _ => return None,
    };
    let amount = parts.next()?;
    if !amount.starts_with('#') {
        return None;
    }
    let amt = parse_operand(func, amount);
    Some(func.binop(op, value, amt))
}

fn lift_unary(func: &mut LlilFunction, op: UnaryOp, ops: &[&str]) -> Vec<LlilStmt> {
    if ops.len() < 2 {
        return vec![LlilStmt::Nop];
    }
    let src = parse_operand(func, ops[1]);
    let result = func.add_expr(LlilExpr::UnaryOp { op, operand: src });
    vec![LlilStmt::SetReg {
        dest: ops[0].trim().to_string(),
        src: result,
    }]
}

fn lift_ldr(func: &mut LlilFunction, mn: &str, ops: &[&str]) -> Vec<LlilStmt> {
    if ops.len() < 2 {
        return vec![LlilStmt::Nop];
    }
    let dest = ops[0].trim();
    let mem_str = ops[1].trim();

    // Determine size from mnemonic, or from register width
    let mut size = mem_size_from_mnemonic(mn);
    if mn == "ldr" {
        size = reg_size(dest);
    }

    let literal = !mem_str.starts_with('[');
    let (addr, writeback) = if literal {
        // Capstone prints the resolved address for a PC-relative literal.
        (parse_operand(func, mem_str), None)
    } else {
        // Reconstruct the full memory string including possible post-index parts
        let full_mem = if ops.len() > 2 {
            // Post-index: e.g. [x1], #16 was split as "[x1]", "#16"
            format!("{}, {}", mem_str, ops[2])
        } else {
            mem_str.to_string()
        };
        let access = parse_mem_access(func, &full_mem);
        (access.addr, access.writeback)
    };
    let mut loaded = func.load(addr, size);
    if literal && let Some(bits) = scalar_bits(dest) {
        // Keep the pool entry's bit pattern when MLIL drops the register type.
        loaded = func.add_expr(LlilExpr::UnaryOp {
            op: UnaryOp::FloatFromBits { bits },
            operand: loaded,
        });
    }
    loaded = transfer_value(func, dest, loaded);
    if matches!(mn, "ldrsb" | "ldrsh" | "ldrsw") {
        loaded = func.add_expr(LlilExpr::Sx {
            bits: size * 8,
            operand: loaded,
        });
        // A W destination sign-extends to 32 bits and clears the high
        // half of X. A direct signed cast alone would fill it with ones.
        if dest.starts_with('w') {
            loaded = func.add_expr(LlilExpr::Zx {
                bits: 32,
                operand: loaded,
            });
        }
    }
    let mut stmts = vec![LlilStmt::SetReg {
        dest: dest.to_string(),
        src: loaded,
    }];
    stmts.extend(writeback_stmt(writeback));
    stmts
}

fn lift_str(func: &mut LlilFunction, mn: &str, ops: &[&str]) -> Vec<LlilStmt> {
    if ops.len() < 2 {
        return vec![LlilStmt::Nop];
    }
    let src_reg = ops[0].trim();
    let mem_str = ops[1].trim();

    let mut size = mem_size_from_mnemonic(mn);
    if mn == "str" {
        size = reg_size(src_reg);
    }

    if mem_str.starts_with('[') {
        let full_mem = if ops.len() > 2 {
            format!("{}, {}", mem_str, ops[2])
        } else {
            mem_str.to_string()
        };
        let access = parse_mem_access(func, &full_mem);
        let operand = parse_operand(func, src_reg);
        let value = transfer_value(func, src_reg, operand);
        let mut stmts = vec![LlilStmt::Store {
            addr: access.addr,
            value,
            size,
        }];
        stmts.extend(writeback_stmt(access.writeback));
        stmts
    } else {
        vec![LlilStmt::Nop]
    }
}

fn lift_ldp(func: &mut LlilFunction, ops: &[&str]) -> Vec<LlilStmt> {
    // ldp x29, x30, [sp], #16  or  ldp x29, x30, [sp, #offset]
    if ops.len() < 3 {
        return vec![LlilStmt::Nop];
    }
    let dest1 = ops[0].trim();
    let dest2 = ops[1].trim();
    // LDP with coincident targets has no reliable result.
    if dest1 == dest2 {
        return Vec::new();
    }
    let mem_str = ops[2].trim();
    let size = reg_size(dest1);

    if mem_str.starts_with('[') {
        let full_mem = if ops.len() > 3 {
            format!("{}, {}", mem_str, ops[3])
        } else {
            mem_str.to_string()
        };
        let access = parse_mem_access(func, &full_mem);
        let addr = access.addr;

        // First load at addr
        let load1 = func.load(addr, size);

        // Second load at addr + size
        let offset = func.const_val(size as u64);
        let addr2 = func.binop(BinOp::Add, addr, offset);
        let load2 = func.load(addr2, size);

        let mut stmts = vec![
            LlilStmt::SetReg {
                dest: dest1.to_string(),
                src: transfer_value(func, dest1, load1),
            },
            LlilStmt::SetReg {
                dest: dest2.to_string(),
                src: transfer_value(func, dest2, load2),
            },
        ];
        // Both loads address memory through the old base. When the first
        // destination aliases it, emit that assignment last so sequential
        // register versioning cannot use its result for the second load.
        let base = access.base;
        if access.writeback.is_none()
            && (dest1 == base
                || conditions::register_mask(dest1) & conditions::register_mask(base) != 0)
        {
            stmts.swap(0, 1);
        }
        stmts.extend(writeback_stmt(access.writeback));
        stmts
    } else {
        vec![LlilStmt::Nop]
    }
}

fn lift_stp(func: &mut LlilFunction, ops: &[&str]) -> Vec<LlilStmt> {
    // stp x29, x30, [sp, #-16]!  or  stp x29, x30, [sp, #offset]
    if ops.len() < 3 {
        return vec![LlilStmt::Nop];
    }
    let src1 = ops[0].trim();
    let src2 = ops[1].trim();
    let mem_str = ops[2].trim();
    let size = reg_size(src1);

    if mem_str.starts_with('[') {
        let full_mem = if ops.len() > 3 {
            format!("{}, {}", mem_str, ops[3])
        } else {
            mem_str.to_string()
        };
        let access = parse_mem_access(func, &full_mem);
        let addr = access.addr;

        let val1 = parse_operand(func, src1);
        let val2 = parse_operand(func, src2);

        // Second store at addr + size
        let offset = func.const_val(size as u64);
        let addr2 = func.binop(BinOp::Add, addr, offset);

        let mut stmts = vec![
            LlilStmt::Store {
                addr,
                value: transfer_value(func, src1, val1),
                size,
            },
            LlilStmt::Store {
                addr: addr2,
                value: transfer_value(func, src2, val2),
                size,
            },
        ];
        stmts.extend(writeback_stmt(access.writeback));
        stmts
    } else {
        vec![LlilStmt::Nop]
    }
}

fn lift_branch(func: &mut LlilFunction, ops: &[&str]) -> Vec<LlilStmt> {
    if ops.is_empty() {
        return vec![LlilStmt::Nop];
    }
    let target = parse_operand(func, ops[0]);
    vec![LlilStmt::Jump { target }]
}

fn lift_direct_branch(func: &mut LlilFunction, insn: &Instruction, mn: &str) -> Vec<LlilStmt> {
    use crate::arch::Architecture;
    use crate::disasm::arm64::{BranchKind, direct_branch};
    let Some(branch) = direct_branch(Architecture::Arm64, insn.address, mn, &insn.op_str) else {
        return Vec::new();
    };
    let Some(address) = branch.target else {
        return Vec::new();
    };
    let target = func.const_val(address);
    vec![match branch.kind {
        BranchKind::Call => LlilStmt::Call { target },
        BranchKind::Jump => LlilStmt::Jump { target },
        BranchKind::Conditional => {
            let Some(cc) = mn.strip_prefix("b.").and_then(parse_condition) else {
                return Vec::new();
            };
            let cond = func.add_expr(LlilExpr::Flag(cc));
            LlilStmt::BranchIf { cond, target }
        }
    }]
}

fn lift_call(func: &mut LlilFunction, ops: &[&str]) -> Vec<LlilStmt> {
    if ops.is_empty() {
        return vec![LlilStmt::Nop];
    }
    let target = parse_operand(func, ops[0]);
    vec![LlilStmt::Call { target }]
}

fn lift_adr(func: &mut LlilFunction, ops: &[&str]) -> Vec<LlilStmt> {
    if ops.len() < 2 {
        return vec![LlilStmt::Nop];
    }
    let dest = ops[0].trim();
    let addr = parse_operand(func, ops[1]);
    vec![LlilStmt::SetReg {
        dest: dest.to_string(),
        src: addr,
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stp_pre_index_writes_back_the_base() {
        // `stp x29, x30, [sp, #-16]!` must move sp, or stack tracking is
        // wrong for the entire function.
        let insns = [make_insn(0x1000, "stp", "x29, x30, [sp, #-16]!")];
        let func = lift_function("t", 0x1000, &insns);
        let stmts = &func.instructions[0].stmts;
        assert_eq!(stmts.len(), 3, "two stores + writeback, got {:?}", stmts);
        match &stmts[2] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "sp");
                // New base is the computed access address sp + (-16).
                assert!(
                    matches!(func.exprs[*src], LlilExpr::BinOp { op: BinOp::Add, .. }),
                    "writeback must be sp plus the offset"
                );
            }
            other => panic!("expected sp writeback, got {:?}", other),
        }
    }

    #[test]
    fn ldp_post_index_writes_back_the_base() {
        // `ldp x29, x30, [sp], #16` — loads at sp, then sp += 16.
        let insns = [make_insn(0x1000, "ldp", "x29, x30, [sp], #16")];
        let func = lift_function("t", 0x1000, &insns);
        let stmts = &func.instructions[0].stmts;
        assert_eq!(stmts.len(), 3, "two loads + writeback, got {:?}", stmts);
        assert!(matches!(&stmts[2], LlilStmt::SetReg { dest, .. } if dest == "sp"));
    }

    #[test]
    fn scalar_pair_with_duplicate_load_targets_is_a_barrier() {
        let insns = [make_insn(0x1000, "ldp", "d0, d0, [sp], #16")];
        let func = lift_function("t", 0x1000, &insns);
        assert!(matches!(
            func.instructions[0].stmts.as_slice(),
            [LlilStmt::Unimplemented { .. }]
        ));
    }

    #[test]
    fn movz_applies_the_shift() {
        let insns = [make_insn(0x1000, "movz", "x0, #5, lsl #16")];
        let func = lift_function("t", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { src, .. } => {
                assert_eq!(func.exprs[*src], LlilExpr::Const(0x50000));
            }
            other => panic!("expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn literal_ldr_loads_from_the_address() {
        // `ldr x0, #0x4008` receives the value *at* 0x4008, not 0x4008.
        let insns = [make_insn(0x1000, "ldr", "x0, #0x4008")];
        let func = lift_function("t", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { src, .. } => {
                assert!(
                    matches!(func.exprs[*src], LlilExpr::Load { size: 8, .. }),
                    "literal ldr must be a load"
                );
            }
            other => panic!("expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn ldrsw_sign_extends_the_loaded_word() {
        let insns = [make_insn(0x1000, "ldrsw", "x0, [x1]")];
        let func = lift_function("t", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { src, .. } => match &func.exprs[*src] {
                LlilExpr::Sx { bits: 32, operand } => {
                    assert!(matches!(
                        func.exprs[*operand],
                        LlilExpr::Load { size: 4, .. }
                    ));
                }
                other => panic!("expected Sx(load), got {:?}", other),
            },
            other => panic!("expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn subs_defines_flags_before_the_destination() {
        let insns = [make_insn(0x1000, "subs", "x0, x0, #1")];
        let func = lift_function("t", 0x1000, &insns);
        let stmts = &func.instructions[0].stmts;
        assert_eq!(stmts.len(), 3);
        assert!(
            matches!(&stmts[0], LlilStmt::SetReg { dest, src } if dest == "x0_before_1000"
            && matches!(&func.exprs[*src], LlilExpr::Reg(r) if r == "x0"))
        );
        assert!(matches!(&stmts[1], LlilStmt::SetReg { dest, .. } if dest == "__flags"));
        assert!(matches!(&stmts[2], LlilStmt::SetReg { dest, .. } if dest == "x0"));
    }

    #[test]
    fn shifted_register_alu_lifts_as_shift_expression() {
        // `add x0, x1, x2, lsl #2` — the canonical array-indexing idiom —
        // must lift as x0 = x1 + (x2 << 2), not vanish as a Nop.
        let mut func = LlilFunction::new("t".into(), 0);
        let insn = Instruction {
            address: 0,
            mnemonic: "add".into(),
            op_str: "x0, x1, x2, lsl #2".into(),
            bytes: vec![],
            groups: vec![],
        };
        let stmts = lift_instruction(&mut func, &insn);
        match &stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                match &func.exprs[*src] {
                    LlilExpr::BinOp {
                        op: BinOp::Add,
                        right,
                        ..
                    } => {
                        assert!(
                            matches!(&func.exprs[*right], LlilExpr::BinOp { op: BinOp::Shl, .. }),
                            "rhs must be the shifted register"
                        );
                    }
                    other => panic!("expected Add, got {:?}", other),
                }
            }
            other => panic!("expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn extend_modifier_alu_stays_unimplemented() {
        // `add x0, x1, w2, sxtw` needs width semantics — must be an explicit
        // barrier, not a silent Nop.
        let mut func = LlilFunction::new("t".into(), 0);
        let insn = Instruction {
            address: 0,
            mnemonic: "add".into(),
            op_str: "x0, x1, w2, sxtw".into(),
            bytes: vec![],
            groups: vec![],
        };
        let stmts = lift_instruction(&mut func, &insn);
        assert!(
            matches!(&stmts[0], LlilStmt::Unimplemented { .. }),
            "got {:?}",
            stmts
        );
    }

    #[test]
    fn invalid_or_unsupported_fixed_point_operands_are_barriers() {
        for (mn, args) in [
            ("scvtf", "s0, w0, #0"),
            ("ucvtf", "d0, w0, #33"),
            ("scvtf", "s0, x0, #65"),
            ("fcvtzs", "w0, d0, #-1"),
            ("fcvtzu", "x0, s0, #0x101"),
            ("fcvtzs", "w0, s0, 8"),
            ("scvtf", "s0, w0, #8, #4"),
            ("fcvtzs", "x0, h0, #2"),
            ("fcvtzs", "d0, d0, #2"),
            ("ucvtf", "v0.2d, v0.2d, #8"),
        ] {
            let il = lift_function("t", 0, &[make_insn(0, mn, args)]);
            assert!(
                matches!(
                    il.instructions[0].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{mn} {args}"
            );
        }
    }

    #[test]
    fn float_comparison_cannot_cross_clobbers_or_an_incoming_branch() {
        for (mn, args) in [
            ("cmp", "x0, x1"),
            ("adds", "x2, x0, w1"),
            ("bl", "#0x2000"),
            ("unknown", ""),
            ("fmov", "s0, s2"),
            ("fmov", "d1, d2"),
            ("fadd", "v0.2d, v1.2d, v2.2d"),
            ("b", "#0x1008"),
            ("b.eq", "#0x1008"),
        ] {
            let ins = [
                make_insn(0x1000, "fcmp", "d0, d1"),
                make_insn(0x1004, mn, args),
                make_insn(0x1008, "fcsel", "d0, d0, d1, lt"),
            ];
            let il = lift_function("t", 0x1000, &ins);
            assert!(
                matches!(
                    il.instructions[2].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{mn} {args}"
            );
        }
        for (mn, args) in [
            ("cbz", "x0, #0x1008"),
            ("tbz", "x0, #1, #0x1008"),
            ("tbnz", "w1, #3, 0x1008"),
        ] {
            let ins = [
                make_insn(0x1000, mn, args),
                make_insn(0x1004, "fcmp", "d0, d1"),
                make_insn(0x1008, "cset", "w0, eq"),
            ];
            let il = lift_function("t", 0x1000, &ins);
            assert!(
                matches!(
                    il.instructions[2].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{mn}"
            );
        }
        let gap = [
            make_insn(0, "fcmp", "d0, d1"),
            make_insn(8, "cset", "x0, ne"),
        ];
        let il = lift_function("t", 0, &gap);
        assert!(matches!(
            il.instructions[1].stmts.as_slice(),
            [LlilStmt::Unimplemented { .. }]
        ));
    }

    #[test]
    fn float_comparison_accepts_multiple_consumers_and_rejects_invalid_forms() {
        let ins = [
            make_insn(0, "fcmp", "s0, #0.00000000"),
            make_insn(4, "mov", "x8, x9"),
            make_insn(8, "cset", "w2, cc"),
            make_insn(12, "fcsel", "d4, d2, d3, cs"),
            make_insn(16, "b.vc", "#24"),
        ];
        let il = lift_function("t", 0, &ins);
        assert!(
            !il.instructions
                .iter()
                .flat_map(|i| &i.stmts)
                .any(|s| matches!(s, LlilStmt::Unimplemented { .. }))
        );
        assert_eq!(
            il.exprs
                .iter()
                .filter(|e| matches!(
                    e,
                    LlilExpr::BinOp {
                        op: BinOp::FloatCmp { bits: 32, .. },
                        ..
                    }
                ))
                .count(),
            3
        );
        for (cmp, select) in [
            ("s0, d1", "s0, s0, s1, eq"),
            ("h0, h1", "s0, s0, s1, ne"),
            ("d0, #1.0", "d0, d0, d1, lo"),
            ("d0, d1", "d0, s0, d1, eq"),
            ("d0, d1", "d0, d0, d1, bogus"),
        ] {
            let ins = [make_insn(0, "fcmp", cmp), make_insn(4, "fcsel", select)];
            let il = lift_function("t", 0, &ins);
            assert!(
                matches!(
                    il.instructions[1].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{cmp} {select}"
            );
        }
    }

    #[test]
    fn conditional_arithmetic_rejects_malformed_operands_and_missing_flags() {
        for (mn, args) in [
            ("csinc", "w0, w1, x2, gt"),
            ("csinv", "x0, x1, sp, eq"),
            ("csneg", "w0, w1, w31, hs"),
            ("cinc", "xzr, x1, eq"),
            ("cinv", "w0, w1, al"),
            ("cneg", "w0,, w1, ne"),
            ("csetm", "x0, bad"),
            ("csetm", "w0, eq, gt"),
            ("csneg", "x0, x1, x2, nv,"),
        ] {
            let ins = [make_insn(0, "cmp", "x0, x1"), make_insn(4, mn, args)];
            let il = lift_function("t", 0, &ins);
            assert!(
                matches!(
                    il.instructions[1].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{mn} {args}"
            );
        }
        let il = lift_function("t", 0, &[make_insn(0, "csetm", "x0, eq")]);
        assert!(matches!(
            il.instructions[0].stmts.as_slice(),
            [LlilStmt::Unimplemented { .. }]
        ));
    }

    #[test]
    fn conditional_arithmetic_reuses_flags_until_a_comparison_input_changes() {
        let ins = [
            make_insn(0, "cmp", "x0, x1"),
            make_insn(4, "csinc", "w2, w2, w3, eq"),
            make_insn(8, "csinv", "x3, x2, x3, cc"),
            make_insn(12, "csneg", "w1, w2, w3, cs"),
            make_insn(16, "cneg", "x0, x0, lt"),
        ];
        let il = lift_function("t", 0, &ins);
        for inst in &il.instructions[1..4] {
            assert!(matches!(inst.stmts.as_slice(), [LlilStmt::SetReg { .. }]));
        }
        assert!(matches!(
            il.instructions[4].stmts.as_slice(),
            [LlilStmt::Unimplemented { .. }]
        ));
    }

    #[test]
    fn conditional_integer_comparison_rejects_bad_operands_and_stale_sources() {
        for args in [
            "w2, x3, #4, gt",
            "x2, sp, #4, eq",
            "x2, x31, #0, ne",
            "x2, #32, #0, eq",
            "x2, #-1, #0, eq",
            "x2, 1, #0, eq",
            "x2, x3, #16, eq",
            "x2, x3, #4, bad",
            "x2,,x3,#0,eq",
        ] {
            let ins = [
                make_insn(0, "cmp", "w0, w1"),
                make_insn(4, "ccmn", args),
                make_insn(8, "cset", "w0, eq"),
            ];
            let il = lift_function("t", 0, &ins);
            assert!(
                il.instructions[1..]
                    .iter()
                    .all(|i| matches!(i.stmts.as_slice(), [LlilStmt::Unimplemented { .. }])),
                "{args}"
            );
        }

        for (mn, args) in [
            ("mov", "w0, w5"),
            ("mov", "x1, x6"),
            ("mov", "x2, x5"),
            ("mov", "w3, w7"),
            ("bl", "#0x100"),
            ("tst", "x0, w1"),
        ] {
            let ins = [
                make_insn(0, "cmp", "x0, x1"),
                make_insn(4, "ccmp", "w2, w3, #0, gt"),
                make_insn(8, mn, args),
                make_insn(12, "cset", "w0, eq"),
            ];
            let il = lift_function("t", 0, &ins);
            assert!(
                matches!(
                    il.instructions[3].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{args}"
            );
        }
    }

    #[test]
    fn conditional_integer_comparison_distinguishes_register_banks() {
        for (mn, args) in [("ccmn", "w2, #31, #0xf, lo"), ("ccmp", "wzr, w2, #4, eq")] {
            let ins = [
                make_insn(0, "cmn", "x0, #1"),
                make_insn(4, mn, args),
                make_insn(8, "fmov", "d0, d1"),
                make_insn(12, "cset", "x0, gt"),
            ];
            let il = lift_function("t", 0, &ins);
            assert!(matches!(il.instructions[3].stmts.as_slice(),
                [LlilStmt::SetReg { src, .. }] if matches!(il.exprs[*src], LlilExpr::BinOp { op: BinOp::LogicalAnd | BinOp::LogicalOr, .. })));
        }
    }

    #[test]
    fn modified_comparison_validates_widths_counts_and_operands() {
        for mn in ["cmp", "cmn"] {
            for args in [
                "w0, w1, lsl #32",
                "x0, x1, asr #64",
                "x0, w1, lsr #3",
                "x0, x1, ror #1",
                "w0, w1, asr",
                "x0, x1, lsl #-1",
                "w0, w1, lsl #0x10000000000000000",
                "x0, x1, sxtw #1",
                "x0, w1, uxtx",
                "w0, x1, sxtx #2",
                "x0, w1, sxth #5",
                "x0, w1, uxtb 2",
                "x0, w1, sxtb #1 extra",
                "x0, w1, sxtb,",
                "x0,, w1, uxtw",
                "x0, w31, uxth",
                "xzr, w1, sxtw",
                "x0, #4096, lsl #12",
                "w0, #1, lsl #11",
                "w0, #1, lsr #12",
                "x0, x1, lsl #-0x-8000000000000000",
            ] {
                let ins = [
                    make_insn(0, "cmp", "w0, w1"),
                    make_insn(4, mn, args),
                    make_insn(8, "cset", "w0, eq"),
                ];
                let il = lift_function("t", 0, &ins);
                assert!(
                    il.instructions[1..]
                        .iter()
                        .all(|i| matches!(i.stmts.as_slice(), [LlilStmt::Unimplemented { .. }])),
                    "{mn} {args}"
                );
            }
        }
    }

    #[test]
    fn modified_comparison_tracks_the_original_register_through_a_chain() {
        for (mn, args, clobber) in [
            ("cmp", "w0, w1, lsl #1", "x1, x6"),
            ("cmn", "x0, x1, asr #63", "w1, w6"),
            ("cmp", "x0, w1, sxtb #4", "x1, x6"),
            ("cmn", "x0, w1, uxth", "w1, w6"),
        ] {
            let ins = [
                make_insn(0, mn, args),
                make_insn(4, "ccmp", "x2, x3, #0, ne"),
                make_insn(8, "fmov", "d1, d0"),
                make_insn(12, "cset", "w4, ge"),
                make_insn(16, "mov", clobber),
                make_insn(20, "cset", "w5, eq"),
            ];
            let il = lift_function("t", 0, &ins);
            assert!(
                matches!(il.instructions[3].stmts.as_slice(),
                [LlilStmt::SetReg { src, .. }] if matches!(il.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::LogicalAnd | BinOp::LogicalOr, .. })),
                "{mn} {args}"
            );
            assert!(
                matches!(
                    il.instructions[5].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{mn} {args}"
            );
        }
    }

    #[test]
    fn conditional_float_comparison_validates_operands_and_flag_source() {
        for args in [
            "d2, d3, #16, eq",
            "d2, d3, #-0x-8000000000000000, eq",
            "d2,, d3, #0, eq",
            "d2, d3, #-1, eq",
            "d2, d3, #0x101, eq",
            "d2, d3, 0, eq",
            "d2, #0.0, #4, gt",
            "d2, s3, #0, le",
            "h2, h3, #1, vs",
            "d2, d3, #1, invalid",
            "d2, d3, #4",
        ] {
            let ins = [
                make_insn(0, "fcmp", "d0, d1"),
                make_insn(4, "fccmp", args),
                make_insn(8, "cset", "w0, eq"),
            ];
            let il = lift_function("t", 0, &ins);
            assert!(
                il.instructions[1..]
                    .iter()
                    .all(|i| matches!(i.stmts.as_slice(), [LlilStmt::Unimplemented { .. }])),
                "{args}"
            );
        }
        let ins = [
            make_insn(0, "fccmpe", "s0, s1, #0, ne"),
            make_insn(4, "cset", "w0, vs"),
        ];
        let il = lift_function("t", 0, &ins);
        assert!(
            il.instructions
                .iter()
                .all(|i| matches!(i.stmts.as_slice(), [LlilStmt::Unimplemented { .. }]))
        );
        for cc in ["al", "nv"] {
            let ins = [
                make_insn(0, "fccmp", &format!("d0, d1, #15, {cc}")),
                make_insn(4, "cset", "w0, eq"),
            ];
            let il = lift_function("t", 0, &ins);
            assert!(
                matches!(il.instructions[1].stmts.as_slice(), [LlilStmt::SetReg { src, .. }]
                if matches!(il.exprs[*src], LlilExpr::BinOp { op: BinOp::FloatCmp { .. }, .. }))
            );
        }
    }

    #[test]
    fn unresolved_conditional_float_comparison_clears_earlier_integer_flags() {
        use crate::il::mlil::{MlilExpr, MlilStmt, lower_to_mlil};
        let ins = [
            make_insn(0, "cmp", "x0, x1"),
            make_insn(4, "fccmp", "s0, d1, #4, gt"),
            make_insn(8, "b.eq", "#16"),
        ];
        let il = lower_to_mlil(&lift_function("t", 0, &ins));
        assert!(matches!(
            il.instructions[1].stmts.as_slice(),
            [MlilStmt::Unimplemented { .. }]
        ));
        assert!(matches!(il.instructions[2].stmts.as_slice(),
            [MlilStmt::BranchIf { cond: MlilExpr::Var(flag), .. }] if flag.name.starts_with("flag_")));
    }

    #[test]
    fn conditional_float_comparison_invalidates_every_input_and_bounds_depth() {
        for (mn, args) in [
            ("fmov", "s0, s5"),
            ("fmov", "d1, d5"),
            ("fmov", "d2, d5"),
            ("fadd", "v3.2d, v1.2d, v2.2d"),
            ("bl", "#0x100"),
            ("cmp", "x0, x1"),
        ] {
            let ins = [
                make_insn(0, "fcmp", "d0, d1"),
                make_insn(4, "fccmpe", "d2, d3, #0xf, gt"),
                make_insn(8, mn, args),
                make_insn(12, "fcsel", "d0, d1, d2, ne"),
            ];
            let il = lift_function("t", 0, &ins);
            assert!(
                matches!(il.instructions[1].stmts.as_slice(), [LlilStmt::SetReg { src, .. }]
                if matches!(il.exprs[*src], LlilExpr::Select(_)))
            );
            assert!(
                matches!(
                    il.instructions[3].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{mn} {args}"
            );
        }
        let mut ins = vec![make_insn(0, "fcmp", "s0, s1")];
        ins.extend((1..=32).map(|i| make_insn(i * 4, "fccmp", "s2, s3, #1, eq")));
        let il = lift_function("t", 0, &ins);
        assert!(matches!(
            il.instructions[31].stmts.as_slice(),
            [LlilStmt::SetReg { .. }]
        ));
        assert!(matches!(
            il.instructions[32].stmts.as_slice(),
            [LlilStmt::Unimplemented { .. }]
        ));
    }

    fn make_insn(addr: u64, mn: &str, op: &str) -> Instruction {
        Instruction {
            address: addr,
            bytes: vec![],
            mnemonic: mn.to_string(),
            op_str: op.to_string(),
            groups: vec![],
        }
    }

    #[test]
    fn lift_mov_reg_reg() {
        let insns = [make_insn(0x1000, "mov", "x0, x1")];
        let func = lift_function("test", 0x1000, &insns);
        assert_eq!(func.instructions.len(), 1);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert_eq!(func.exprs[*src], LlilExpr::Reg("x1".into()));
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn lift_mov_reg_imm() {
        let insns = [make_insn(0x1000, "mov", "x0, #0x42")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert_eq!(func.exprs[*src], LlilExpr::Const(0x42));
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn lift_add_three_reg() {
        let insns = [make_insn(0x1000, "add", "x0, x1, x2")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                match &func.exprs[*src] {
                    LlilExpr::BinOp { op, left, right } => {
                        assert_eq!(*op, BinOp::Add);
                        assert_eq!(func.exprs[*left], LlilExpr::Reg("x1".into()));
                        assert_eq!(func.exprs[*right], LlilExpr::Reg("x2".into()));
                    }
                    other => panic!("Expected BinOp, got {:?}", other),
                }
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn lift_add_reg_imm() {
        let insns = [make_insn(0x1000, "add", "x0, x1, #0x10")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                match &func.exprs[*src] {
                    LlilExpr::BinOp { op, left, right } => {
                        assert_eq!(*op, BinOp::Add);
                        assert_eq!(func.exprs[*left], LlilExpr::Reg("x1".into()));
                        assert_eq!(func.exprs[*right], LlilExpr::Const(0x10));
                    }
                    other => panic!("Expected BinOp, got {:?}", other),
                }
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn lift_sub() {
        let insns = [make_insn(0x1000, "sub", "x0, x1, x2")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Sub, .. }
                ));
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn lift_ldr_simple() {
        let insns = [make_insn(0x1000, "ldr", "x0, [x1]")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert!(matches!(func.exprs[*src], LlilExpr::Load { size: 8, .. }));
            }
            other => panic!("Expected SetReg with Load, got {:?}", other),
        }
    }

    #[test]
    fn lift_ldr_w_register() {
        let insns = [make_insn(0x1000, "ldr", "w0, [x1]")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "w0");
                assert!(matches!(func.exprs[*src], LlilExpr::Load { size: 4, .. }));
            }
            other => panic!("Expected SetReg with Load(4), got {:?}", other),
        }
    }

    #[test]
    fn lift_str_simple() {
        let insns = [make_insn(0x1000, "str", "x0, [x1]")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::Store { size, .. } => {
                assert_eq!(*size, 8);
            }
            other => panic!("Expected Store, got {:?}", other),
        }
    }

    #[test]
    fn lift_stp_pair() {
        let insns = [make_insn(0x1000, "stp", "x29, x30, [sp, #-16]")];
        let func = lift_function("test", 0x1000, &insns);
        assert_eq!(func.instructions[0].stmts.len(), 2);
        assert!(matches!(
            func.instructions[0].stmts[0],
            LlilStmt::Store { size: 8, .. }
        ));
        assert!(matches!(
            func.instructions[0].stmts[1],
            LlilStmt::Store { size: 8, .. }
        ));
    }

    #[test]
    fn lift_ldp_pair() {
        let insns = [make_insn(0x1000, "ldp", "x29, x30, [sp, #16]")];
        let func = lift_function("test", 0x1000, &insns);
        assert_eq!(func.instructions[0].stmts.len(), 2);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x29");
                assert!(matches!(func.exprs[*src], LlilExpr::Load { size: 8, .. }));
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
        match &func.instructions[0].stmts[1] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x30");
                assert!(matches!(func.exprs[*src], LlilExpr::Load { size: 8, .. }));
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn lift_bl() {
        let insns = [make_insn(0x1000, "bl", "#0x1234")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::Call { target } => {
                assert_eq!(func.exprs[*target], LlilExpr::Const(0x1234));
            }
            other => panic!("Expected Call, got {:?}", other),
        }
    }

    #[test]
    fn lift_b_unconditional() {
        let insns = [make_insn(0x1000, "b", "#0x1234")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::Jump { target } => {
                assert_eq!(func.exprs[*target], LlilExpr::Const(0x1234));
            }
            other => panic!("Expected Jump, got {:?}", other),
        }
    }

    #[test]
    fn lift_b_eq() {
        let insns = [make_insn(0x1000, "b.eq", "#0x1234")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::BranchIf { cond, target } => {
                assert_eq!(func.exprs[*cond], LlilExpr::Flag(FlagCondition::E));
                assert_eq!(func.exprs[*target], LlilExpr::Const(0x1234));
            }
            other => panic!("Expected BranchIf, got {:?}", other),
        }
    }

    #[test]
    fn lift_b_ne() {
        let insns = [make_insn(0x1000, "b.ne", "#0x1234")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::BranchIf { cond, target } => {
                assert_eq!(func.exprs[*cond], LlilExpr::Flag(FlagCondition::Ne));
                assert_eq!(func.exprs[*target], LlilExpr::Const(0x1234));
            }
            other => panic!("Expected BranchIf, got {:?}", other),
        }
    }

    #[test]
    fn lift_b_lt() {
        let insns = [make_insn(0x1000, "b.lt", "#0x2000")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::BranchIf { cond, .. } => {
                assert_eq!(func.exprs[*cond], LlilExpr::Flag(FlagCondition::Slt));
            }
            other => panic!("Expected BranchIf, got {:?}", other),
        }
    }

    #[test]
    fn lift_ret() {
        let insns = [make_insn(0x1000, "ret", "")];
        let func = lift_function("test", 0x1000, &insns);
        assert!(matches!(func.instructions[0].stmts[0], LlilStmt::Return));
    }

    #[test]
    fn lift_cmp_regs() {
        let insns = [make_insn(0x1000, "cmp", "x0, x1")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "__flags");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Sub, .. }
                ));
            }
            other => panic!("Expected SetReg __flags, got {:?}", other),
        }
    }

    #[test]
    fn bit_branch_lifts_every_position_without_setting_flags() {
        for (mn, cc) in [("tbz", FlagCondition::E), ("tbnz", FlagCondition::Ne)] {
            for bit in 0..64 {
                let (reg, bits) = if bit < 32 { ("w1", 32) } else { ("x1", 64) };
                let ins = make_insn(0x1000, mn, &format!("{reg}, #{bit}, #0xffc"));
                let il = lift_function("t", 0x1000, &[ins]);
                let [LlilStmt::BranchIf { cond, target }] = il.instructions[0].stmts.as_slice()
                else {
                    panic!("{mn} {bit}")
                };
                assert_eq!(il.exprs[*target], LlilExpr::Const(0xffc));
                let LlilExpr::BinOp { op, left, right } = il.exprs[*cond] else {
                    panic!("missing test")
                };
                assert_eq!(
                    op,
                    BinOp::TestCmp {
                        bits,
                        condition: cc
                    }
                );
                assert_eq!(il.exprs[left], LlilExpr::Reg(reg.into()));
                assert_eq!(il.exprs[right], LlilExpr::Const(1u64 << bit));
            }
        }
    }

    #[test]
    fn bit_branch_reads_zero_registers_and_frame_aliases() {
        for (reg, bit, expected) in [
            ("wzr", 31, LlilExpr::Const(0)),
            ("xzr", 63, LlilExpr::Const(0)),
            ("fp", 32, LlilExpr::Reg("x29".into())),
            ("lr", 63, LlilExpr::Reg("x30".into())),
        ] {
            let ins = make_insn(0x1000, "tbz", &format!("{reg}, #{bit}, #0x1008"));
            let il = lift_function("t", 0x1000, &[ins]);
            let [LlilStmt::BranchIf { cond, .. }] = il.instructions[0].stmts.as_slice() else {
                panic!("missing branch for {reg}");
            };
            let LlilExpr::BinOp { left, .. } = il.exprs[*cond] else {
                panic!("missing bit test for {reg}");
            };
            assert_eq!(il.exprs[left], expected);
        }
    }

    #[test]
    fn bit_branch_rejects_invalid_operands_and_targets() {
        for operands in [
            "w0, #32, #0x1008",
            "x0, #64, #0x1008",
            "x0, #-1, #0x1008",
            "x0, #0x+1, #0x1008",
            "x0, #1, #0x+1008",
            "x0, #256, #0x1008",
            "x31, #1, #0x1008",
            "sp, #1, #0x1008",
            "d0, #1, #0x1008",
            "x0, 1, #0x1008",
            "x0,, #1, #0x1008",
            "x0, #1, #0x1008,",
            "x0, #1",
            "x0, #1, x2",
            "x0, #1, #0x1002",
            "x0, #1, #0x9000",
            "x0, #1, #-0x-8000000000000000",
        ] {
            let ins = make_insn(0x1000, "tbz", operands);
            let il = lift_function("t", 0x1000, &[ins]);
            assert!(
                matches!(
                    il.instructions[0].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{operands}"
            );
        }
    }

    #[test]
    fn zero_branch_compares_the_selected_width_without_writing_flags() {
        for (mn, condition) in [("cbz", FlagCondition::E), ("cbnz", FlagCondition::Ne)] {
            for (reg, bits, operand) in [
                ("w1", 32, LlilExpr::Reg("w1".into())),
                ("x1", 64, LlilExpr::Reg("x1".into())),
                ("wzr", 32, LlilExpr::Const(0)),
                ("xzr", 64, LlilExpr::Const(0)),
                ("fp", 64, LlilExpr::Reg("x29".into())),
                ("lr", 64, LlilExpr::Reg("x30".into())),
            ] {
                let ins = make_insn(0x1000, mn, &format!("{reg}, #0x91000"));
                let il = lift_function("t", 0x1000, &[ins]);
                let [LlilStmt::BranchIf { cond, target }] = il.instructions[0].stmts.as_slice()
                else {
                    panic!("expected a single {mn} branch on {reg}");
                };
                assert_eq!(il.exprs[*target], LlilExpr::Const(0x91000));
                let LlilExpr::BinOp { op, left, right } = il.exprs[*cond] else {
                    panic!("expected a direct comparison");
                };
                assert_eq!(
                    op,
                    BinOp::IntCmp {
                        bits,
                        add: false,
                        condition
                    }
                );
                assert_eq!(il.exprs[left], operand);
                assert_eq!(il.exprs[right], LlilExpr::Const(0));
            }
        }
    }

    #[test]
    fn zero_branch_rejects_malformed_operands_and_targets() {
        for args in [
            "",
            "x0",
            "w0,",
            "x0, x1",
            "x0, #1, #0x1008",
            "x0, #0x1008,",
            "x31, #0x1008",
            "sp, #0x1008",
            "wsp, #0x1008",
            "s0, #0x1008",
            "r1, #0x1008",
            "x0, #0x1002",
            "x0, #0x101000",
            "x0, #-0x-8000000000000000",
            "x0, #0x10000000000000000",
        ] {
            let ins = make_insn(0x1000, "cbnz", args);
            let il = lift_function("t", 0x1000, &[ins]);
            assert!(
                matches!(
                    il.instructions[0].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{args}"
            );
        }
    }

    #[test]
    fn test_branch_keeps_flags_only_on_the_fallthrough_path() {
        for (mn, args) in [
            ("cbz", "w2, #0xc"),
            ("cbnz", "x2, 12"),
            ("tbz", "x2, #32, #0xc"),
            ("tbnz", "w2, #0xc, 0xC"),
        ] {
            let ins = [
                make_insn(0, "cmp", "x0, x1"),
                make_insn(4, mn, args),
                make_insn(8, "cset", "w3, eq"),
                make_insn(12, "cset", "w4, ne"),
            ];
            let il = lift_function("t", 0, &ins);
            let LlilStmt::SetReg { src, .. } = il.instructions[2].stmts[0] else {
                panic!("lost CMP across {mn}");
            };
            let LlilExpr::BinOp { op, left, right } = il.exprs[src] else {
                panic!("expected a comparison");
            };
            assert_eq!(
                op,
                BinOp::IntCmp {
                    bits: 64,
                    add: false,
                    condition: FlagCondition::E
                }
            );
            assert_eq!(il.exprs[left], LlilExpr::Reg("x0".into()));
            assert_eq!(il.exprs[right], LlilExpr::Reg("x1".into()));
            assert!(matches!(
                il.instructions[3].stmts[0],
                LlilStmt::Unimplemented { .. }
            ));
        }
    }

    #[test]
    fn lift_and_orr_eor() {
        let insns = [
            make_insn(0x1000, "and", "x0, x1, x2"),
            make_insn(0x1004, "orr", "x0, x1, x2"),
            make_insn(0x1008, "eor", "x0, x1, x2"),
        ];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { src, .. } => {
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::And, .. }
                ));
            }
            other => panic!("Expected SetReg with And, got {:?}", other),
        }
        match &func.instructions[1].stmts[0] {
            LlilStmt::SetReg { src, .. } => {
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Or, .. }
                ));
            }
            other => panic!("Expected SetReg with Or, got {:?}", other),
        }
        match &func.instructions[2].stmts[0] {
            LlilStmt::SetReg { src, .. } => {
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Xor, .. }
                ));
            }
            other => panic!("Expected SetReg with Xor, got {:?}", other),
        }
    }

    #[test]
    fn lift_shifts() {
        let insns = [
            make_insn(0x1000, "lsl", "x0, x1, #3"),
            make_insn(0x1004, "lsr", "x0, x1, #3"),
            make_insn(0x1008, "asr", "x0, x1, #3"),
        ];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { src, .. } => {
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Shl, .. }
                ));
            }
            _ => panic!("Expected Shl"),
        }
        match &func.instructions[1].stmts[0] {
            LlilStmt::SetReg { src, .. } => {
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Shr, .. }
                ));
            }
            _ => panic!("Expected Shr"),
        }
        match &func.instructions[2].stmts[0] {
            LlilStmt::SetReg { src, .. } => {
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Sar, .. }
                ));
            }
            _ => panic!("Expected Sar"),
        }
    }

    #[test]
    fn lift_mul() {
        let insns = [make_insn(0x1000, "mul", "x0, x1, x2")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { src, .. } => {
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Mul, .. }
                ));
            }
            other => panic!("Expected SetReg with Mul, got {:?}", other),
        }
    }

    #[test]
    fn lift_neg_mvn() {
        let insns = [
            make_insn(0x1000, "neg", "x0, x1"),
            make_insn(0x1004, "mvn", "x0, x1"),
        ];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::UnaryOp {
                        op: UnaryOp::Neg,
                        ..
                    }
                ));
            }
            other => panic!("Expected SetReg with Neg, got {:?}", other),
        }
        match &func.instructions[1].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::UnaryOp {
                        op: UnaryOp::Not,
                        ..
                    }
                ));
            }
            other => panic!("Expected SetReg with Not, got {:?}", other),
        }
    }

    #[test]
    fn lift_nop() {
        let insns = [make_insn(0x1000, "nop", "")];
        let func = lift_function("test", 0x1000, &insns);
        assert!(matches!(func.instructions[0].stmts[0], LlilStmt::Nop));
    }

    #[test]
    fn lift_adr() {
        let insns = [make_insn(0x1000, "adr", "x0, #0x1234")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert_eq!(func.exprs[*src], LlilExpr::Const(0x1234));
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn lift_adrp() {
        let insns = [make_insn(0x1000, "adrp", "x0, #0x1000")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert_eq!(func.exprs[*src], LlilExpr::Const(0x1000));
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn lift_zero_register() {
        let insns = [make_insn(0x1000, "mov", "x0, xzr")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert_eq!(func.exprs[*src], LlilExpr::Const(0));
            }
            other => panic!("Expected SetReg with Const(0), got {:?}", other),
        }
    }

    #[test]
    fn lift_tst() {
        let insns = [make_insn(0x1000, "tst", "x0, x1")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "__flags");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp {
                        op: BinOp::TestFlags(64),
                        ..
                    }
                ));
            }
            other => panic!("Expected SetReg __flags, got {:?}", other),
        }
    }

    #[test]
    fn flag_alu_replaces_pending_flags_and_stops_at_clobbers() {
        let ins = [
            make_insn(0, "fcmp", "d0, d1"),
            make_insn(4, "adds", "x2, x0, x1"),
            make_insn(8, "fcsel", "d0, d0, d1, lt"),
            make_insn(12, "ccmp", "x2, x3, #0, eq"),
            make_insn(16, "tst", "x0, x1, ror #7"),
            make_insn(20, "cset", "w4, ne"),
            make_insn(24, "mov", "w1, w5"),
            make_insn(28, "cset", "w4, mi"),
        ];
        let f = lift_function("t", 0, &ins);
        let LlilStmt::SetReg { src, .. } = f.instructions[2].stmts[0] else {
            panic!("missing FCSEL")
        };
        let LlilExpr::Float { operand, .. } = f.exprs[src] else {
            panic!("missing FP result")
        };
        let LlilExpr::Select([cond, ..]) = f.exprs[operand] else {
            panic!("missing predicate")
        };
        assert!(matches!(
            f.exprs[cond],
            LlilExpr::BinOp {
                op: BinOp::IntCmp {
                    add: true,
                    condition: FlagCondition::Slt,
                    ..
                },
                ..
            }
        ));
        assert!(
            matches!(f.instructions[5].stmts[0], LlilStmt::SetReg {src,..} if matches!(f.exprs[src], LlilExpr::BinOp {op: BinOp::TestCmp {bits:64,condition:FlagCondition::Ne}, ..}))
        );
        assert!(matches!(
            f.instructions[7].stmts[0],
            LlilStmt::Unimplemented { .. }
        ));
    }

    #[test]
    fn flag_alu_rejects_malformed_operands_and_invalid_masks() {
        for (mn, args) in [
            ("adds", "x0, w0, w1"),
            ("adds", "x0, x1, #4096"),
            ("adds", "x0, x1, x2, ror #1"),
            ("subs", "x0, x1, w2, sxtw #5"),
            ("subs", "x0, x1, x2, asr #64"),
            ("negs", "x0, #1"),
            ("ands", "w0, w1, w2, uxtw"),
            ("tst", "w0, #0"),
            ("tst", "x0, #-1"),
            ("tst", "w0, #0xffffffff"),
            ("tst", "w0, #0x100000001"),
            ("tst", "x0, #-0x-8000000000000000"),
            ("tst", "x0, #5"),
            ("tst", "w0, w1, ror #32"),
            ("tst", "x0, #1, lsl #2"),
            ("tst", "x0,, x1"),
            ("tst", "x0, x1, lsl #1,"),
        ] {
            let ins = [make_insn(0, mn, args), make_insn(4, "cset", "w0,eq")];
            let f = lift_function("t", 0, &ins);
            assert!(
                f.instructions
                    .iter()
                    .all(|i| matches!(i.stmts.as_slice(), [LlilStmt::Unimplemented { .. }])),
                "{mn} {args}"
            );
        }
    }

    #[test]
    fn lift_unimplemented_passes_through() {
        let insns = [make_insn(0x1000, "mrs", "x0, sctlr_el1")];
        let func = lift_function("test", 0x1000, &insns);
        assert!(matches!(
            &func.instructions[0].stmts[0],
            LlilStmt::Unimplemented { mnemonic, .. } if mnemonic == "mrs"
        ));
    }

    #[test]
    fn lift_ldr_with_offset() {
        let insns = [make_insn(0x1000, "ldr", "x0, [x1, #16]")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                // Should be Load { addr: BinOp(Add, Reg("x1"), Const(16)), size: 8 }
                match &func.exprs[*src] {
                    LlilExpr::Load { addr, size } => {
                        assert_eq!(*size, 8);
                        assert!(matches!(func.exprs[*addr], LlilExpr::BinOp { .. }));
                    }
                    other => panic!("Expected Load, got {:?}", other),
                }
            }
            other => panic!("Expected SetReg, got {:?}", other),
        }
    }

    #[test]
    fn lift_full_function() {
        // A typical ARM64 function prologue/epilogue
        let insns = [
            make_insn(0x1000, "stp", "x29, x30, [sp, #-16]"),
            make_insn(0x1004, "mov", "x29, sp"),
            make_insn(0x1008, "mov", "x0, #0"),
            make_insn(0x100c, "ldp", "x29, x30, [sp, #16]"),
            make_insn(0x1010, "ret", ""),
        ];
        let func = lift_function("test_func", 0x1000, &insns);
        assert_eq!(func.instructions.len(), 5);
        assert_eq!(func.entry, 0x1000);
        assert_eq!(func.name, "test_func");
        // Last instruction should be Return
        assert!(matches!(func.instructions[4].stmts[0], LlilStmt::Return));
    }

    #[test]
    fn lift_movn() {
        let insns = [make_insn(0x1000, "movn", "x0, #0")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::UnaryOp {
                        op: UnaryOp::Not,
                        ..
                    }
                ));
            }
            other => panic!("Expected SetReg with Not, got {:?}", other),
        }
    }

    #[test]
    fn lift_blr() {
        let insns = [make_insn(0x1000, "blr", "x8")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::Call { target } => {
                assert_eq!(func.exprs[*target], LlilExpr::Reg("x8".into()));
            }
            other => panic!("Expected Call, got {:?}", other),
        }
    }

    #[test]
    fn lift_ldrb() {
        let insns = [make_insn(0x1000, "ldrb", "w0, [x1]")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "w0");
                assert!(matches!(func.exprs[*src], LlilExpr::Load { size: 1, .. }));
            }
            other => panic!("Expected SetReg with Load(1), got {:?}", other),
        }
    }

    #[test]
    fn lift_strb() {
        let insns = [make_insn(0x1000, "strb", "w0, [x1]")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::Store { size, .. } => {
                assert_eq!(*size, 1);
            }
            other => panic!("Expected Store(1), got {:?}", other),
        }
    }

    // ========================= NEON SIMD tests =========================

    #[test]
    fn lift_neon_add_4s() {
        let insns = [make_insn(0x1000, "add", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp {
                kind,
                element_type,
                width,
                ..
            } = &llil.exprs[*src]
            {
                assert_eq!(*kind, VectorOpKind::Add);
                assert_eq!(*element_type, VectorElementType::Int32);
                assert_eq!(*width, 128);
            } else {
                panic!("expected VectorOp");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_fadd() {
        let insns = [make_insn(0x1000, "fadd", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp {
                kind, element_type, ..
            } = &llil.exprs[*src]
            {
                assert_eq!(*kind, VectorOpKind::Add);
                assert_eq!(*element_type, VectorElementType::Float32);
            } else {
                panic!("expected VectorOp");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn neon_eor_only_folds_matching_byte_registers() {
        for (operands, bits, dest_reg, sources) in [
            ("v0.16b, v31.16b, v31.16b", 128, "q0", None),
            ("v0.8b, v0.8b, v0.8b", 64, "q0", None),
            ("v0.16b, v1.16b, v2.16b", 128, "q0", Some(["q1", "q2"])),
            ("v0.8b, v0.8b, v1.8b", 64, "q0", Some(["q0", "q1"])),
            ("v0.16b, v1.8b, v1.8b", 128, "v0", Some(["v1", "v1"])),
            ("v0.8b, v32.8b, v32.8b", 64, "v0", Some(["v32", "v32"])),
        ] {
            let f = lift_function("test", 0x1000, &[make_insn(0x1000, "eor", operands)]);
            let [LlilStmt::SetReg { dest, src }] = f.instructions[0].stmts.as_slice() else {
                panic!("expected register write for {operands}");
            };
            let LlilExpr::VectorOp {
                kind,
                width,
                operands: inputs,
                ..
            } = &f.exprs[*src]
            else {
                panic!("expected vector operation for {operands}");
            };
            assert_eq!(*width, bits);
            assert_eq!(dest, dest_reg);
            if let Some(sources) = sources {
                assert_eq!(*kind, VectorOpKind::Xor);
                assert_eq!(inputs.len(), 2);
                for (&id, name) in inputs.iter().zip(sources) {
                    assert_eq!(f.exprs[id], LlilExpr::Reg(name.into()));
                }
            } else {
                assert_eq!(*kind, VectorOpKind::SplatByte { value: 0 });
                assert!(inputs.is_empty());
            }
        }
    }

    #[test]
    fn lift_neon_fmla() {
        let insns = [make_insn(0x1000, "fmla", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::FusedMulAdd);
            } else {
                panic!("expected VectorOp::FusedMulAdd");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_cmeq() {
        let insns = [make_insn(0x1000, "cmeq", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::CompareEq);
            } else {
                panic!("expected VectorOp::CompareEq");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_sub_8h() {
        let insns = [make_insn(0x1000, "sub", "v3.8h, v4.8h, v5.8h")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v3");
            if let LlilExpr::VectorOp {
                kind,
                element_type,
                width,
                ..
            } = &llil.exprs[*src]
            {
                assert_eq!(*kind, VectorOpKind::Sub);
                assert_eq!(*element_type, VectorElementType::Int16);
                assert_eq!(*width, 128);
            } else {
                panic!("expected VectorOp::Sub");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_mul_4s() {
        let insns = [make_insn(0x1000, "mul", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Mul);
            } else {
                panic!("expected VectorOp::Mul");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn byte_operations_preserve_register_order_and_width() {
        for (mnemonic, expected) in [
            ("add", VectorOpKind::Add),
            ("sub", VectorOpKind::Sub),
            ("mul", VectorOpKind::Mul),
            ("smin", VectorOpKind::SignedMin),
            ("umin", VectorOpKind::UnsignedMin),
            ("smax", VectorOpKind::SignedMax),
            ("umax", VectorOpKind::UnsignedMax),
            ("cmeq", VectorOpKind::CompareEq),
            ("cmgt", VectorOpKind::CompareGt),
            ("cmge", VectorOpKind::CompareGe),
            ("cmhi", VectorOpKind::CompareUnsignedGt),
            ("cmhs", VectorOpKind::CompareUnsignedGe),
            ("and", VectorOpKind::And),
            ("orr", VectorOpKind::Or),
            ("orn", VectorOpKind::OrNot),
            ("bic", VectorOpKind::AndNot),
        ] {
            for (arrangement, bits) in [("8b", 64), ("16b", 128)] {
                let operands = format!("v0.{arrangement}, v31.{arrangement}, v0.{arrangement}");
                let f = lift_function("test", 0x1000, &[make_insn(0x1000, mnemonic, &operands)]);
                let [LlilStmt::SetReg { dest, src }] = f.instructions[0].stmts.as_slice() else {
                    panic!("expected register write for {mnemonic} {operands}");
                };
                assert_eq!(dest, "q0");
                let LlilExpr::VectorOp {
                    kind,
                    element_type,
                    width,
                    operands,
                } = &f.exprs[*src]
                else {
                    panic!("expected vector operation");
                };
                assert_eq!(*kind, expected);
                assert_eq!(*element_type, VectorElementType::Int8);
                assert_eq!(*width, bits);
                assert_eq!(operands.len(), 2);
                assert_eq!(f.exprs[operands[0]], LlilExpr::Reg("q31".into()));
                assert_eq!(f.exprs[operands[1]], LlilExpr::Reg("q0".into()));
            }
        }
    }

    #[test]
    fn byte_multiply_accumulation_reads_the_destination_before_both_sources() {
        for (mnemonic, expected) in [
            ("mla", VectorOpKind::MulAccumulate),
            ("mls", VectorOpKind::MulSubtract),
        ] {
            for (arrangement, bits) in [("8b", 64), ("16b", 128)] {
                let ops = format!("v31.{arrangement}, v0.{arrangement}, v31.{arrangement}");
                let f = lift_function("test", 0x1000, &[make_insn(0x1000, mnemonic, &ops)]);
                let [LlilStmt::SetReg { dest, src }] = f.instructions[0].stmts.as_slice() else {
                    panic!("expected register write for {mnemonic} {ops}");
                };
                assert_eq!(dest, "q31");
                let LlilExpr::VectorOp {
                    kind,
                    element_type,
                    width,
                    operands,
                } = &f.exprs[*src]
                else {
                    panic!("expected vector operation");
                };
                assert_eq!(*kind, expected);
                assert_eq!(*element_type, VectorElementType::Int8);
                assert_eq!(*width, bits);
                assert_eq!(operands.len(), 3);
                for (&id, name) in operands.iter().zip(["q31", "q0", "q31"]) {
                    assert_eq!(f.exprs[id], LlilExpr::Reg(name.into()));
                }
            }
        }
    }

    #[test]
    fn ternary_byte_operations_require_three_matching_byte_registers() {
        for mnemonic in ["bsl", "bit", "bif", "mla", "mls"] {
            for operands in [
                "v0.8b, v1.8b",
                "v0.8b, v1.8b, v2.16b",
                "v0.4s, v1.4s, v2.4s",
                "v32.16b, v1.16b, v2.16b",
                "v0.16b, v1.16b, #1",
                "v0.16b, v1.16b, v2.16b, v3.16b",
            ] {
                let f = lift_function("test", 0x1000, &[make_insn(0x1000, mnemonic, operands)]);
                assert!(
                    matches!(
                        f.instructions[0].stmts.as_slice(),
                        [LlilStmt::Unimplemented { .. }]
                    ),
                    "{mnemonic} {operands}"
                );
            }
        }
    }

    #[test]
    fn byte_logic_requires_three_matching_register_arrangements() {
        for (mnemonic, operands) in [
            ("and", "v0.16b, v1.8b, v1.8b"),
            ("orr", "v0.4s, #0x12, lsl #8"),
            ("bic", "v0.8h, #0xab, lsl #8"),
            ("bic", "v0.8b, v32.8b, v32.8b"),
        ] {
            let f = lift_function("test", 0x1000, &[make_insn(0x1000, mnemonic, operands)]);
            assert!(
                !f.instructions[0].stmts.iter().any(
                    |stmt| matches!(stmt, LlilStmt::SetReg {dest, ..} if dest.starts_with('q'))
                ),
                "{mnemonic} {operands}"
            );
        }
    }

    #[test]
    fn lift_neon_shl() {
        let insns = [make_insn(0x1000, "shl", "v0.4s, v1.4s, #3")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::ShiftLeft);
            } else {
                panic!("expected VectorOp::ShiftLeft");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_ushr() {
        let insns = [make_insn(0x1000, "ushr", "v0.4s, v1.4s, #3")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::ShiftRight);
            } else {
                panic!("expected VectorOp::ShiftRight");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_sshr() {
        let insns = [make_insn(0x1000, "sshr", "v0.4s, v1.4s, #3")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::ShiftRightArith);
            } else {
                panic!("expected VectorOp::ShiftRightArith");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_cmgt() {
        let insns = [make_insn(0x1000, "cmgt", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::CompareGt);
            } else {
                panic!("expected VectorOp::CompareGt");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_cmlt() {
        let insns = [make_insn(0x1000, "cmlt", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::CompareLt);
            } else {
                panic!("expected VectorOp::CompareLt");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_fsub() {
        let insns = [make_insn(0x1000, "fsub", "v0.2d, v1.2d, v2.2d")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp {
                kind,
                element_type,
                width,
                ..
            } = &llil.exprs[*src]
            {
                assert_eq!(*kind, VectorOpKind::Sub);
                assert_eq!(*element_type, VectorElementType::Float64);
                assert_eq!(*width, 128);
            } else {
                panic!("expected VectorOp::Sub with Float64");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_fmul() {
        let insns = [make_insn(0x1000, "fmul", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp {
                kind, element_type, ..
            } = &llil.exprs[*src]
            {
                assert_eq!(*kind, VectorOpKind::Mul);
                assert_eq!(*element_type, VectorElementType::Float32);
            } else {
                panic!("expected VectorOp::Mul");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_fdiv() {
        let insns = [make_insn(0x1000, "fdiv", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Div);
            } else {
                panic!("expected VectorOp::Div");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_fsqrt() {
        let insns = [make_insn(0x1000, "fsqrt", "v0.4s, v1.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Sqrt);
            } else {
                panic!("expected VectorOp::Sqrt");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_fabs() {
        let insns = [make_insn(0x1000, "fabs", "v0.4s, v1.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Abs);
            } else {
                panic!("expected VectorOp::Abs");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_fmin_fmax() {
        let insns = [
            make_insn(0x1000, "fmin", "v0.4s, v1.4s, v2.4s"),
            make_insn(0x1004, "fmax", "v3.4s, v4.4s, v5.4s"),
        ];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[match &llil.instructions[0].stmts[0] {
            LlilStmt::SetReg { src, .. } => *src,
            _ => panic!("expected SetReg"),
        }] {
            assert_eq!(*kind, VectorOpKind::Min);
        } else {
            panic!("expected VectorOp::Min");
        }
        if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[match &llil.instructions[1].stmts[0] {
            LlilStmt::SetReg { src, .. } => *src,
            _ => panic!("expected SetReg"),
        }] {
            assert_eq!(*kind, VectorOpKind::Max);
        } else {
            panic!("expected VectorOp::Max");
        }
    }

    #[test]
    fn lift_neon_fmls() {
        let insns = [make_insn(0x1000, "fmls", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::FusedMulSub);
            } else {
                panic!("expected VectorOp::FusedMulSub");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_sqadd() {
        let insns = [make_insn(0x1000, "sqadd", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::AddSaturate);
            } else {
                panic!("expected VectorOp::AddSaturate");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_sqsub() {
        let insns = [make_insn(0x1000, "sqsub", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::SubSaturate);
            } else {
                panic!("expected VectorOp::SubSaturate");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_smin_smax() {
        let insns = [
            make_insn(0x1000, "smin", "v0.4s, v1.4s, v2.4s"),
            make_insn(0x1004, "smax", "v3.4s, v4.4s, v5.4s"),
        ];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[match &llil.instructions[0].stmts[0] {
            LlilStmt::SetReg { src, .. } => *src,
            _ => panic!("expected SetReg"),
        }] {
            assert_eq!(*kind, VectorOpKind::Min);
        } else {
            panic!("expected VectorOp::Min");
        }
        if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[match &llil.instructions[1].stmts[0] {
            LlilStmt::SetReg { src, .. } => *src,
            _ => panic!("expected SetReg"),
        }] {
            assert_eq!(*kind, VectorOpKind::Max);
        } else {
            panic!("expected VectorOp::Max");
        }
    }

    #[test]
    fn lift_neon_mov_16b() {
        let insns = [make_insn(0x1000, "mov", "v0.16b, v1.16b")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "q0");
            if let LlilExpr::VectorOp { kind, operands, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Move);
                assert!(
                    matches!(operands.as_slice(), [id] if llil.exprs[*id] == LlilExpr::Reg("q1".into()))
                );
            } else {
                panic!("expected VectorOp::Move");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn byte_vector_moves_and_equal_source_logic_define_q_registers() {
        for (mnemonic, operands, dest, kind) in [
            ("orr", "v31.16b, v0.16b, v0.16b", "q31", VectorOpKind::Move),
            ("and", "v31.16b, v0.16b, v0.16b", "q31", VectorOpKind::Move),
            (
                "bic",
                "v31.16b, v0.16b, v0.16b",
                "q31",
                VectorOpKind::SplatByte { value: 0 },
            ),
            ("mov", "v31.8b, v0.8b", "q31", VectorOpKind::Move),
            ("orr", "v31.8b, v0.8b, v0.8b", "q31", VectorOpKind::Move),
            ("and", "v31.8b, v0.8b, v0.8b", "q31", VectorOpKind::Move),
            (
                "bic",
                "v31.8b, v0.8b, v0.8b",
                "q31",
                VectorOpKind::SplatByte { value: 0 },
            ),
        ] {
            let insns = [make_insn(0x1000, mnemonic, operands)];
            let f = lift_function("test", 0x1000, &insns);
            let LlilStmt::SetReg { dest: reg, src } = &f.instructions[0].stmts[0] else {
                panic!("expected register write")
            };
            assert_eq!(reg, dest);
            let bits = if operands.contains(".8b") { 64 } else { 128 };
            assert!(
                matches!(&f.exprs[*src], LlilExpr::VectorOp { kind: op, width, .. } if op == &kind && *width == bits)
            );
        }
    }

    #[test]
    fn lift_neon_dup() {
        let insns = [make_insn(0x1000, "dup", "v0.4s, w1")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp {
                kind,
                element_type,
                width,
                ..
            } = &llil.exprs[*src]
            {
                assert_eq!(*kind, VectorOpKind::Broadcast);
                assert_eq!(*element_type, VectorElementType::Int32);
                assert_eq!(*width, 128);
            } else {
                panic!("expected VectorOp::Broadcast");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn movi_byte_fills_validate_width_register_immediate_and_optional_shift() {
        for (operands, value, bits) in [
            ("v31.16b, #0", 0, 128),
            ("v31.16b, #255", 255, 128),
            ("v31.16b, #0x80, lsl #0", 128, 128),
            ("v31.8b, #0", 0, 64),
            ("v31.8b, #255", 255, 64),
            ("v31.8b, #0x80, lsl #0", 128, 64),
        ] {
            let f = lift_function("test", 0x1000, &[make_insn(0x1000, "movi", operands)]);
            let [LlilStmt::SetReg { dest, src }] = f.instructions[0].stmts.as_slice() else {
                panic!("expected Q write for {operands}");
            };
            assert_eq!(dest, "q31");
            assert!(matches!(&f.exprs[*src], LlilExpr::VectorOp {
                kind: VectorOpKind::SplatByte { value: byte },
                element_type: VectorElementType::Int8, width, operands
            } if *width == bits && *byte == value && operands.is_empty()));
        }
        for operands in [
            "v32.16b, #1",
            "v0.16b, #256",
            "v0.16b, #-1",
            "v0.16b, w1",
            "v0.16b, #1, lsl #8",
            "v32.8b, #1",
            "v0.8b, #256",
            "v0.8b, #-1",
            "v0.8b, #1, lsl #8",
        ] {
            let f = lift_function("test", 0x1000, &[make_insn(0x1000, "movi", operands)]);
            assert!(
                matches!(
                    f.instructions[0].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{operands}"
            );
        }
    }

    #[test]
    fn lift_neon_movi_zero() {
        let insns = [make_insn(0x1000, "movi", "v0.4s, #0")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Zero);
            } else {
                panic!("expected VectorOp::Zero");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_movi_nonzero() {
        let insns = [make_insn(0x1000, "movi", "v0.4s, #1")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Broadcast);
            } else {
                panic!("expected VectorOp::Broadcast");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_ins() {
        let insns = [make_insn(0x1000, "ins", "v0.s[2], w1")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Insert { index: 2 });
            } else {
                panic!("expected VectorOp::Insert");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_umov() {
        let insns = [make_insn(0x1000, "umov", "w1, v0.s[2]")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "w1");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Extract { index: 2 });
            } else {
                panic!("expected VectorOp::Extract");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_sxtl() {
        let insns = [make_insn(0x1000, "sxtl", "v0.4s, v1.4h")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::ConvertWiden);
            } else {
                panic!("expected VectorOp::ConvertWiden");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_xtn() {
        let insns = [make_insn(0x1000, "xtn", "v0.4h, v1.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::ConvertNarrow);
            } else {
                panic!("expected VectorOp::ConvertNarrow");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_addp() {
        let insns = [make_insn(0x1000, "addp", "v0.4s, v1.4s, v2.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::HorizontalAdd);
            } else {
                panic!("expected VectorOp::HorizontalAdd");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_tbl() {
        let insns = [make_insn(0x1000, "tbl", "v0.16b, v1.16b, v2.16b")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::ShuffleBytes);
            } else {
                panic!("expected VectorOp::ShuffleBytes");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_scvtf() {
        let insns = [make_insn(0x1000, "scvtf", "v0.4s, v1.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::ConvertIntToFloat);
            } else {
                panic!("expected VectorOp::ConvertIntToFloat");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_fcvtzs() {
        let insns = [make_insn(0x1000, "fcvtzs", "v0.4s, v1.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::ConvertFloatToInt);
            } else {
                panic!("expected VectorOp::ConvertFloatToInt");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_neg_4s() {
        let insns = [make_insn(0x1000, "neg", "v0.4s, v1.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Intrinsic("vneg".into()));
            } else {
                panic!("expected VectorOp::Intrinsic(vneg)");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn unary_byte_operations_read_one_q_register_in_both_widths() {
        for (mnemonic, expected) in [
            ("not", VectorOpKind::Not),
            ("mvn", VectorOpKind::Not),
            ("neg", VectorOpKind::Neg),
        ] {
            for (arrangement, bits) in [("8b", 64), ("16b", 128)] {
                let operands = format!("v0.{arrangement}, v31.{arrangement}");
                let f = lift_function("test", 0x1000, &[make_insn(0x1000, mnemonic, &operands)]);
                let [LlilStmt::SetReg { dest, src }] = f.instructions[0].stmts.as_slice() else {
                    panic!("expected register write for {mnemonic} {operands}");
                };
                assert_eq!(dest, "q0");
                let LlilExpr::VectorOp {
                    kind,
                    element_type,
                    width,
                    operands,
                } = &f.exprs[*src]
                else {
                    panic!("expected vector operation");
                };
                assert_eq!(*kind, expected);
                assert_eq!(*element_type, VectorElementType::Int8);
                assert_eq!(*width, bits);
                assert_eq!(operands.len(), 1);
                assert_eq!(f.exprs[operands[0]], LlilExpr::Reg("q31".into()));
            }
        }
    }

    #[test]
    fn malformed_byte_operations_do_not_become_scalar_operations() {
        for (mnemonic, operands) in [
            ("neg", "v0.8b, v1.16b"),
            ("neg", "v0.4s, v1.16b"),
            ("neg", "v0.16b, v32.16b"),
            ("neg", "v0.8b, v1.8b, v2.8b"),
            ("mvn", "v0.8b, v1.16b"),
            ("not", "v0.16b, v32.16b"),
            ("not", "v0.8b, v1.8b, v2.8b"),
            ("orn", "v0.8b, v1.8b, v1.16b"),
            ("orn", "v0.16b, v1.16b, #1"),
        ] {
            let f = lift_function("test", 0x1000, &[make_insn(0x1000, mnemonic, operands)]);
            assert!(
                matches!(
                    f.instructions[0].stmts.as_slice(),
                    [LlilStmt::Unimplemented { .. }]
                ),
                "{mnemonic} {operands}"
            );
        }
    }

    #[test]
    fn lift_neon_fneg() {
        let insns = [make_insn(0x1000, "fneg", "v0.4s, v1.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Intrinsic("fneg".into()));
            } else {
                panic!("expected VectorOp::Intrinsic(fneg)");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn lift_neon_abs_4s() {
        let insns = [make_insn(0x1000, "abs", "v0.4s, v1.4s")];
        let llil = lift_function("test", 0x1000, &insns);
        if let LlilStmt::SetReg { dest, src } = &llil.instructions[0].stmts[0] {
            assert_eq!(dest, "v0");
            if let LlilExpr::VectorOp { kind, .. } = &llil.exprs[*src] {
                assert_eq!(*kind, VectorOpKind::Abs);
            } else {
                panic!("expected VectorOp::Abs");
            }
        } else {
            panic!("expected SetReg");
        }
    }

    #[test]
    fn byte_arithmetic_and_comparisons_reject_malformed_operands() {
        for mnemonic in ["cmhi", "cmhs"] {
            let insn = make_insn(0x1000, mnemonic, "v0.16b, v1.16b, #0");
            let f = lift_function("test", 0x1000, &[insn]);
            assert!(matches!(
                f.instructions[0].stmts.as_slice(),
                [LlilStmt::Unimplemented { .. }]
            ));
        }
        for mnemonic in [
            "add", "sub", "mul", "smin", "umin", "smax", "umax", "cmeq", "cmgt", "cmge", "cmhi",
            "cmhs",
        ] {
            for operands in [
                "v0.8b, v1.8b",
                "v0.8b, v1.8b, v2.16b",
                "v0.4s, v1.16b, v2.4s",
                "v0.16b, v32.16b, v1.16b",
                "v0.16b, v1.16b, #1",
                "v0.8b, v1.8b, v2.8b, v3.8b",
            ] {
                let f = lift_function("test", 0x1000, &[make_insn(0x1000, mnemonic, operands)]);
                assert!(
                    matches!(
                        f.instructions[0].stmts.as_slice(),
                        [LlilStmt::Unimplemented { .. }]
                    ),
                    "{mnemonic} {operands}"
                );
            }
        }
    }

    #[test]
    fn scalar_add_still_works() {
        // Ensure scalar add is not broken by NEON detection
        let insns = [make_insn(0x1000, "add", "x0, x1, x2")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Add, .. }
                ));
            }
            other => panic!("Expected scalar BinOp::Add, got {:?}", other),
        }
    }

    #[test]
    fn scalar_sub_still_works() {
        let insns = [make_insn(0x1000, "sub", "x0, x1, x2")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::BinOp { op: BinOp::Sub, .. }
                ));
            }
            other => panic!("Expected scalar BinOp::Sub, got {:?}", other),
        }
    }

    #[test]
    fn scalar_neg_still_works() {
        let insns = [make_insn(0x1000, "neg", "x0, x1")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::UnaryOp {
                        op: UnaryOp::Neg,
                        ..
                    }
                ));
            }
            other => panic!("Expected scalar UnaryOp::Neg, got {:?}", other),
        }
    }

    #[test]
    fn scalar_mvn_still_works() {
        let insns = [make_insn(0x1000, "mvn", "x0, x1")];
        let func = lift_function("test", 0x1000, &insns);
        match &func.instructions[0].stmts[0] {
            LlilStmt::SetReg { dest, src } => {
                assert_eq!(dest, "x0");
                assert!(matches!(
                    func.exprs[*src],
                    LlilExpr::UnaryOp {
                        op: UnaryOp::Not,
                        ..
                    }
                ));
            }
            other => panic!("Expected scalar UnaryOp::Not, got {:?}", other),
        }
    }
}
