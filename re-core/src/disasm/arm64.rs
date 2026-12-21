//! AArch64 operands shared by control-flow analysis and the lifter.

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
