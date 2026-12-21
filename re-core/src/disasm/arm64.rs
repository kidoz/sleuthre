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

pub(crate) struct BitBranch<'a> {
    pub reg: &'a str,
    pub bits: u8,
    pub bit: u8,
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

/// Capstone prints an absolute destination, sometimes signed at high VAs.
/// The encoded offset is a signed 14-bit count of instructions from the PC.
pub(crate) fn bit_target(pc: u64, text: &str) -> Option<u64> {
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
    (delta % 4 == 0 && (-32768..=32764).contains(&delta)).then_some(target)
}

pub(crate) fn bit_branch<'a>(pc: u64, mnemonic: &str, operands: &'a str) -> Option<BitBranch<'a>> {
    if !matches!(mnemonic, "tbz" | "tbnz") {
        return None;
    }
    let mut fields = operands.split(',').map(str::trim);
    let reg = match fields.next()? {
        "fp" => "x29",
        "lr" => "x30",
        r => r,
    };
    let bits = gp_bits(reg)?;
    let bit = u8::try_from(number(fields.next()?.strip_prefix('#')?)?).ok()?;
    let target = bit_target(pc, fields.next()?)?;
    if fields.next().is_some() || bit >= bits {
        return None;
    }
    Some(BitBranch {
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
    fn bit_branch_checks_signed_displacement_limits_and_high_addresses() {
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
