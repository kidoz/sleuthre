//! Color decoded operands without changing their text or inferring new references.
use eframe::egui::Color32;
use re_core::arch::Architecture;

use crate::theme::SyntaxColors;

fn register(arch: Architecture, word: &str) -> bool {
    use Architecture::*;
    if arch.gpr_names().contains(&word)
        || arch.special_register_names().contains(&word)
        || arch.fp_register_names().contains(&word)
    {
        return true;
    }
    let numbered = |prefix: &str, max: u8| {
        word.strip_prefix(prefix)
            .and_then(|n| n.parse::<u8>().ok())
            .is_some_and(|n| n <= max)
    };
    match arch {
        X86 | X86_64 => {
            X86.gpr_names().contains(&word)
                || matches!(
                    word,
                    "al" | "ah"
                        | "ax"
                        | "bl"
                        | "bh"
                        | "bx"
                        | "cl"
                        | "ch"
                        | "cx"
                        | "dl"
                        | "dh"
                        | "dx"
                        | "di"
                        | "si"
                        | "sp"
                        | "bp"
                        | "sil"
                        | "dil"
                        | "bpl"
                        | "spl"
                        | "cs"
                        | "ds"
                        | "es"
                        | "ss"
                        | "fs"
                        | "gs"
                        | "eip"
                        | "st"
                )
                || ["xmm", "ymm", "zmm"]
                    .iter()
                    .any(|prefix| numbered(prefix, 31))
                || numbered("mm", 7)
                || numbered("k", 7)
                || word
                    .strip_prefix('r')
                    .and_then(|w| w.strip_suffix(['b', 'w', 'd']))
                    .and_then(|n| n.parse::<u8>().ok())
                    .is_some_and(|n| (8..=15).contains(&n))
        }
        Arm | Arm64 => {
            matches!(word, "fp" | "lr" | "ip" | "xzr" | "wzr" | "wsp")
                || numbered("w", 30)
                || ["b", "h", "s", "d", "q"]
                    .iter()
                    .any(|prefix| numbered(prefix, 31))
        }
        Mips | Mips64 => numbered("$", 31) || word == "$s8",
        RiscV32 | RiscV64 => numbered("x", 31) || numbered("f", 31) || word == "fp",
    }
}

pub(super) fn append(
    text: &str,
    arch: Architecture,
    syntax: &SyntaxColors,
    linked: bool,
    mut emit: impl FnMut(&str, Color32),
) {
    // Split only at UTF-8 boundaries. Keep punctuation and whitespace verbatim.
    let mut rest = text;
    let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$');
    while !rest.is_empty() {
        let word = rest.starts_with(is_word);
        let end = rest.find(|c| is_word(c) != word).unwrap_or(rest.len());
        let token = &rest[..end];
        let color = if !word {
            syntax.text
        } else if token.starts_with(|c: char| c.is_ascii_digit()) {
            if linked { syntax.link } else { syntax.number }
        } else if register(arch, token) {
            syntax.register
        } else if matches!(
            token,
            "byte" | "word" | "dword" | "qword" | "ptr" | "xmmword" | "ymmword" | "zmmword"
        ) {
            syntax.text_dim
        } else {
            syntax.text
        };
        emit(token, color);
        rest = &rest[end..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ThemeMode;

    #[test]
    fn operand_colors_preserve_text_and_distinguish_registers_and_values() {
        let colors = SyntaxColors::for_theme(ThemeMode::Dark);
        for (arch, input, reg, number) in [
            (
                Architecture::X86_64,
                "eax, qword ptr [rip + 0x20]",
                "rip",
                "0x20",
            ),
            (Architecture::Arm64, "w10, [x2, #-16]", "w10", "16"),
            (Architecture::Mips, "$t1, 4($sp)", "$sp", "4"),
            (Architecture::RiscV64, "a0, 0x4(sp) · λ", "a0", "0x4"),
        ] {
            let mut output = String::new();
            let mut tokens = Vec::new();
            append(input, arch, &colors, false, |text, color| {
                output.push_str(text);
                tokens.push((text.to_string(), color));
            });
            assert_eq!(output, input);
            assert!(tokens.contains(&(reg.to_owned(), colors.register)));
            assert!(tokens.contains(&(number.to_owned(), colors.number)));
        }
        assert!(!register(Architecture::X86_64, "xmm32"));
        assert!(!register(Architecture::Arm64, "rax"));
    }
}
