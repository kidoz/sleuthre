//! AArch64 operands shared by control-flow analysis and the lifter.

use crate::arch::Architecture;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BranchKind {
    Call,
    Jump,
    Conditional,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DirectBranch {
    pub kind: BranchKind,
    // Preserve the control-flow kind even when the address would wrap.
    // Generic operand parsing must not reinterpret a rejected target.
    pub target: Option<u64>,
}

/// Capstone uses absolute addresses and prints small immediates in decimal.
/// Restrict this decoder to A64 because other architectures share mnemonics.
pub(crate) fn direct_branch(
    arch: Architecture,
    pc: u64,
    mnemonic: &str,
    operands: &str,
) -> Option<DirectBranch> {
    use BranchKind::*;
    if arch != Architecture::Arm64 {
        return None;
    }
    let (kind, target) = match mnemonic {
        "b" => (Jump, relative_target(pc, operands, 1 << 27)),
        "bl" => (Call, relative_target(pc, operands, 1 << 27)),
        // Both A64 always conditions have a 19-bit displacement.
        "b.al" | "b.nv" => (Jump, conditional_target(pc, operands)),
        "b.eq" | "b.ne" | "b.cs" | "b.hs" | "b.cc" | "b.lo" | "b.mi" | "b.pl" | "b.vs" | "b.vc"
        | "b.hi" | "b.ls" | "b.ge" | "b.lt" | "b.gt" | "b.le" => {
            (Conditional, conditional_target(pc, operands))
        }
        _ if is_test_branch(mnemonic) => (
            Conditional,
            test_branch(pc, mnemonic, operands).map(|branch| branch.target),
        ),
        _ => return None,
    };
    Some(DirectBranch { kind, target })
}

/// Unscaled transfers have the same data width and extension semantics
/// as their scaled counterparts. Only the addressing mode differs.
pub(crate) fn transfer_mnemonic(mnemonic: &str) -> &str {
    match mnemonic {
        "ldur" => "ldr",
        "ldurb" => "ldrb",
        "ldurh" => "ldrh",
        "ldursb" => "ldrsb",
        "ldursh" => "ldrsh",
        "ldursw" => "ldrsw",
        "stur" => "str",
        "sturb" => "strb",
        "sturh" => "strh",
        _ => mnemonic,
    }
}

pub(crate) fn gp_bits(reg: &str) -> Option<u8> {
    let n = reg.strip_prefix(['w', 'x'])?;
    if n != "zr"
        && (n.len() > 2
            || (n.len() == 2 && n.starts_with('0'))
            || !n.bytes().all(|c| c.is_ascii_digit())
            || n.parse::<u8>().ok()? > 30)
    {
        return None;
    }
    Some(if reg.starts_with('w') { 32 } else { 64 })
}

pub(crate) struct TestBranch<'a> {
    pub reg: &'a str,
    pub bits: u8,
    /// None compares the entire register against zero.
    pub bit: Option<u8>,
    pub target: u64,
}

fn number(text: &str) -> Option<u64> {
    let (digits, radix) = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None => (text, 10),
    };
    // from_str_radix accepts a leading plus even after the hex prefix.
    if digits.starts_with('+') {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

pub(crate) fn is_test_branch(mnemonic: &str) -> bool {
    matches!(mnemonic, "cbz" | "cbnz" | "tbz" | "tbnz")
}

/// Capstone prints an absolute destination, sometimes signed at high VAs.
/// CBZ/CBNZ encode a signed 19-bit instruction offset, TBZ/TBNZ 14 bits.
pub(crate) fn test_target(pc: u64, mnemonic: &str, text: &str) -> Option<u64> {
    let limit = match mnemonic {
        "cbz" | "cbnz" => 1 << 20,
        "tbz" | "tbnz" => 1 << 15,
        _ => return None,
    };
    relative_target(pc, text, limit)
}

pub(crate) fn conditional_target(pc: u64, text: &str) -> Option<u64> {
    relative_target(pc, text, 1 << 20)
}

fn relative_target(pc: u64, text: &str, limit: i128) -> Option<u64> {
    let text = text.trim();
    let text = text.strip_prefix('#').unwrap_or(text);
    let target = if let Some(s) = text.strip_prefix('-') {
        let magnitude = number(s)?;
        if magnitude > 1 << 63 {
            return None;
        }
        magnitude.wrapping_neg()
    } else {
        number(text)?
    };
    let delta = i128::from(target) - i128::from(pc);
    (delta % 4 == 0 && (-limit..limit).contains(&delta)).then_some(target)
}

pub(crate) fn test_branch<'a>(
    pc: u64,
    mnemonic: &str,
    operands: &'a str,
) -> Option<TestBranch<'a>> {
    if !is_test_branch(mnemonic) {
        return None;
    }
    let mut fields = operands.split(',').map(str::trim);
    let reg = match fields.next()? {
        "fp" => "x29",
        "lr" => "x30",
        r => r,
    };
    let bits = gp_bits(reg)?;
    let bit = if matches!(mnemonic, "tbz" | "tbnz") {
        let index = number(fields.next()?.strip_prefix('#')?)?;
        if index >= u64::from(bits) {
            return None;
        }
        Some(index as u8)
    } else {
        None
    };
    let target = test_target(pc, mnemonic, fields.next()?)?;
    if fields.next().is_some() {
        return None;
    }
    Some(TestBranch {
        reg,
        bits,
        bit,
        target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_branch_validates_displacements_and_architecture() {
        let pc = 0x1000_0000;
        for (mn, limit) in [
            ("bl", 1 << 27),
            ("b", 1 << 27),
            ("b.eq", 1 << 20),
            ("b.al", 1 << 20),
        ] {
            let target = |addr| {
                direct_branch(Architecture::Arm64, pc, mn, &format!("#0x{addr:x}"))
                    .unwrap()
                    .target
            };
            assert_eq!(target(pc - limit), Some(pc - limit));
            assert_eq!(target(pc - limit - 4), None);
            assert_eq!(target(pc + limit - 4), Some(pc + limit - 4));
            assert_eq!(target(pc + limit), None);
            assert_eq!(target(pc + 2), None);
            assert!(direct_branch(Architecture::Arm, pc, mn, "#0x10000004").is_none());
        }
        let branch = |addr, text| {
            direct_branch(Architecture::Arm64, addr, "bl", text)
                .unwrap()
                .target
        };
        assert_eq!(branch(0, "#12"), Some(12));
        assert_eq!(branch(u64::MAX - 7, "#-0x4"), Some(u64::MAX - 3));
        assert_eq!(branch(u64::MAX - 3, "#0"), None);
        for bad in [
            "",
            "x0",
            "#-4",
            "#1, #4",
            "#0x10000000000000000",
            "#-0x-8000000000000000",
        ] {
            assert_eq!(branch(0, bad), None, "{bad}");
        }
        for mn in ["br", "blr", "blraa", "brk", "bic", "b.bad", "b.eq.extra"] {
            assert!(direct_branch(Architecture::Arm64, pc, mn, "#0x10000004").is_none());
        }
    }

    #[test]
    fn zero_branch_checks_signed_displacement_limits_and_high_addresses() {
        for mn in ["cbz", "cbnz"] {
            let target = |s| test_target(0x20_0000, mn, s);
            assert_eq!(target("#0x100000"), Some(0x10_0000));
            assert_eq!(target("#0xffffc"), None);
            assert_eq!(target("0x2ffffc"), Some(0x2f_fffc));
            assert_eq!(target("0x300000"), None);
            assert_eq!(target("#2097156"), Some(0x20_0004));
            assert_eq!(test_target(u64::MAX - 7, mn, "#-4"), Some(u64::MAX - 3));
            assert_eq!(test_target(0, mn, "#-4"), None);
        }
    }

    #[test]
    fn bit_branch_checks_signed_displacement_limits_and_high_addresses() {
        let bit_target = |pc, s| test_target(pc, "tbz", s);
        assert_eq!(bit_target(0x10000, "#0x8000"), Some(0x8000));
        assert_eq!(bit_target(0x10000, "#0x7ffc"), None);
        assert_eq!(bit_target(0x10000, "0x17ffc"), Some(0x17ffc));
        assert_eq!(bit_target(0x10000, "0x18000"), None);
        assert_eq!(bit_target(0x1000, "#4092"), Some(0xffc));
        assert_eq!(
            bit_target(0xffff_ffff_ffff_0000, "#-0xfffc"),
            Some(0xffff_ffff_ffff_0004)
        );
        assert_eq!(bit_target(0, "#-4"), None);
        assert_eq!(bit_target(u64::MAX - 3, "#0"), None);
    }
}
