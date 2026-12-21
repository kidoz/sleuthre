//! AArch64 flag-setting arithmetic and logical instructions.
use super::conditions::{modified_rhs, register_mask, unsigned_immediate};
use super::parse_operand;
use crate::disasm::Instruction;
use crate::disasm::arm64::gp_bits;
use crate::il::llil::*;

// A logical immediate repeats a rotated run of ones in power-of-two
// elements. The smallest repeating element has exactly two transitions.
fn logical_immediate(value: u64, bits: u8) -> bool {
    let mut width = bits;
    while width > 2 {
        let half = width / 2;
        let mask = (1u64 << half) - 1;
        if value & mask != (value >> half) & mask {
            break;
        }
        width = half;
    }
    let mask = u64::MAX >> (64 - width);
    let element = value & mask;
    let rotated = (element >> 1) | ((element & 1) << (width - 1));
    (element ^ rotated).count_ones() == 2
}

fn logical_rhs(
    func: &mut LlilFunction,
    b: &str,
    bits: u8,
    modifier: Option<&str>,
) -> Option<ExprId> {
    if b.starts_with('#') {
        // Capstone prints high-bit X masks as signed literals, including
        // the magnitude of INT64_MIN which cannot be parsed as an i64.
        let mask = u64::MAX >> (64 - bits);
        let value = if let Some(magnitude) = b.strip_prefix("#-") {
            unsigned_immediate(&format!("#{magnitude}"), 1u64 << (bits - 1))?.wrapping_neg() & mask
        } else {
            unsigned_immediate(b, mask)?
        };
        return (modifier.is_none() && logical_immediate(value, bits))
            .then(|| func.const_val(value));
    }
    if gp_bits(b)? != bits {
        return None;
    }
    let Some(modifier) = modifier else {
        return Some(parse_operand(func, b));
    };
    match modifier.split_ascii_whitespace().next()? {
        "lsl" | "lsr" | "asr" => modified_rhs(func, bits, false, b, modifier),
        "ror" => {
            let count =
                unsigned_immediate(modifier.strip_prefix("ror")?.trim(), u64::from(bits - 1))?;
            let operand = parse_operand(func, b);
            if count == 0 || b.ends_with("zr") {
                return Some(operand);
            }
            let value = func.add_expr(LlilExpr::Zx { bits, operand });
            let n = func.const_val(count);
            let complement = func.const_val(u64::from(bits) - count);
            let low = func.binop(BinOp::Shr, value, n);
            let high = func.binop(BinOp::Shl, value, complement);
            Some(func.binop(BinOp::Or, low, high))
        }
        _ => None,
    }
}

pub(super) fn lift(func: &mut LlilFunction, insn: &Instruction, mn: &str) -> Option<Vec<LlilStmt>> {
    let mut fields = insn.op_str.split(',').map(str::trim);
    let dest = if mn == "tst" {
        None
    } else {
        Some(fields.next()?)
    };
    let a = if mn == "negs" {
        if gp_bits(dest?)? == 32 { "wzr" } else { "xzr" }
    } else {
        fields.next()?
    };
    let bits = gp_bits(a)?;
    let b = fields.next()?;
    let modifier = fields.next();
    if fields.next().is_some() || dest.is_some_and(|d| gp_bits(d) != Some(bits)) {
        return None;
    }
    let logical = matches!(mn, "ands" | "tst");
    let start = func.exprs.len();
    let left = parse_operand(func, a);
    let right = if logical {
        logical_rhs(func, b, bits, modifier)?
    } else if let Some(modifier) = modifier {
        modified_rhs(func, bits, a.ends_with("zr"), b, modifier)?
    } else if gp_bits(b) == Some(bits)
        || (!a.ends_with("zr") && unsigned_immediate(b, 4095).is_some())
    {
        parse_operand(func, b)
    } else {
        return None;
    };
    let dest = dest.filter(|d| !d.ends_with("zr"));
    let mut stmts = Vec::new();
    if let Some(dest) = dest {
        // The flag consumer may run after the destination has changed.
        // Snapshot the incoming physical register once, including W/X
        // overlap inside a shift or extension.
        let mask = register_mask(dest);
        if let Some(source) = [a, b].into_iter().find(|r| register_mask(r) == mask) {
            let saved = format!("{}_before_{:x}", source, insn.address);
            for expr in &mut func.exprs[start..] {
                if let LlilExpr::Reg(reg) = expr
                    && register_mask(reg) == mask
                {
                    reg.clone_from(&saved);
                }
            }
            let src = func.reg(&format!("x{}", &dest[1..]));
            stmts.push(LlilStmt::SetReg { dest: saved, src });
        }
    }
    let flags = if logical {
        BinOp::TestFlags(bits)
    } else {
        BinOp::IntFlags {
            bits,
            add: mn == "adds",
        }
    };
    let src = func.binop(flags, left, right);
    stmts.push(LlilStmt::SetReg {
        dest: "__flags".into(),
        src,
    });
    if let Some(dest) = dest {
        let op = match mn {
            "adds" => BinOp::Add,
            "subs" | "negs" => BinOp::Sub,
            _ => BinOp::And,
        };
        // Unsigned operands and result preserve modulo arithmetic and
        // clear the upper half on every W-register write.
        let left = func.add_expr(LlilExpr::Zx {
            bits,
            operand: left,
        });
        let right = if matches!(func.exprs[right], LlilExpr::Reg(_)) {
            func.add_expr(LlilExpr::Zx {
                bits,
                operand: right,
            })
        } else {
            right
        };
        let operand = func.binop(op, left, right);
        let src = func.add_expr(LlilExpr::Zx { bits, operand });
        stmts.push(LlilStmt::SetReg {
            dest: dest.into(),
            src,
        });
    }
    Some(stmts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_alu_accepts_every_replicated_logical_mask() {
        for bits in [32u8, 64] {
            for size in [2, 4, 8, 16, 32, 64].into_iter().filter(|&n| n <= bits) {
                for ones in 1..size {
                    let mut pattern = 0u64;
                    for start in (0..64).step_by(size.into()) {
                        pattern |= ((1u64 << ones) - 1) << start;
                    }
                    for rotation in 0..size {
                        let value =
                            pattern.rotate_right(rotation.into()) & (u64::MAX >> (64 - bits));
                        assert!(logical_immediate(value, bits), "{bits} {value:#x}");
                    }
                }
            }
        }
    }
}
