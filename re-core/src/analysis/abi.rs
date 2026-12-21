//! ABI register model.
//!
//! Maps a calling convention to the machine registers that hold integer/pointer
//! arguments and the return value. This is the substrate for register-based
//! interprocedural type inference: knowing that, e.g., SysV-x64 passes the
//! first argument in `rdi` and returns in `rax` lets the type propagator follow
//! values across call boundaries.
//!
//! Stack-only conventions have an empty register prefix. Signature recovery
//! models their stack slots separately from the register list.

use crate::analysis::functions::CallingConvention;
use crate::arch::Architecture;
use crate::loader::BinaryFormat;
use crate::types::{FunctionSignature, PrimitiveType, TypeRef};

/// The registers an ABI uses for the first integer/pointer arguments (in order)
/// and for the integer/pointer return value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbiRegisters {
    /// Argument registers, in argument order. Empty for stack-only conventions.
    pub arg_regs: &'static [&'static str],
    /// Register holding the integer/pointer return value.
    pub ret_reg: &'static str,
}

/// Resolve the ABI register layout for `(arch, calling convention, format)`.
///
/// `format` only disambiguates x86-64 (SysV vs. Microsoft x64) when the
/// calling convention itself is unknown. Returns `None` for architectures whose
/// ABI is not modelled yet (currently MIPS).
pub fn abi_registers(
    arch: Architecture,
    cc: CallingConvention,
    format: BinaryFormat,
) -> Option<AbiRegisters> {
    const SYSV64: &[&str] = &["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
    const WIN64: &[&str] = &["rcx", "rdx", "r8", "r9"];
    const AAPCS64: &[&str] = &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
    const AAPCS32: &[&str] = &["r0", "r1", "r2", "r3"];
    const RISCV: &[&str] = &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"];

    Some(match arch {
        Architecture::X86_64 => {
            // Microsoft x64 when the convention says so, or when it is unknown
            // on a PE image; SysV otherwise.
            let win64 = cc == CallingConvention::Win64
                || (cc == CallingConvention::Unknown && format == BinaryFormat::Pe);
            AbiRegisters {
                arg_regs: if win64 { WIN64 } else { SYSV64 },
                ret_reg: "rax",
            }
        }
        Architecture::Arm64 => AbiRegisters {
            arg_regs: AAPCS64,
            ret_reg: "x0",
        },
        Architecture::Arm => AbiRegisters {
            arg_regs: AAPCS32,
            ret_reg: "r0",
        },
        Architecture::RiscV32 | Architecture::RiscV64 => AbiRegisters {
            arg_regs: RISCV,
            ret_reg: "a0",
        },
        Architecture::X86 => match cc {
            // Register-passing x86 conventions; cdecl/stdcall pass on the stack.
            CallingConvention::Fastcall => AbiRegisters {
                arg_regs: &["ecx", "edx"],
                ret_reg: "eax",
            },
            CallingConvention::Thiscall => AbiRegisters {
                arg_regs: &["ecx"],
                ret_reg: "eax",
            },
            _ => AbiRegisters {
                arg_regs: &[],
                ret_reg: "eax",
            },
        },
        // MIPS register naming needs verifying against the MIPS lifter first.
        Architecture::Mips | Architecture::Mips64 => return None,
    })
}

pub(crate) fn float_bits(mut ty: &TypeRef) -> Option<u8> {
    while let TypeRef::Const(t) | TypeRef::Volatile(t) = ty {
        ty = t;
    }
    match ty {
        TypeRef::Primitive(PrimitiveType::F32) => Some(32),
        TypeRef::Primitive(PrimitiveType::F64) => Some(64),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum ScalarLocation {
    Register(&'static str),
    /// Eight-byte slot after the return address and any home space.
    Stack(usize),
}

impl AbiRegisters {
    pub(crate) fn float_register(self, index: usize, bits: u8) -> Option<&'static str> {
        const XMM: [&str; 8] = [
            "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
        ];
        const S: [&str; 8] = ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"];
        const D: [&str; 8] = ["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7"];
        match (self.ret_reg, bits) {
            ("rax", 32 | 64) if !self.windows_slots() || index < 4 => XMM.get(index),
            ("x0", 32) => S.get(index),
            ("x0", 64) => D.get(index),
            _ => None,
        }
        .copied()
    }

    fn windows_slots(self) -> bool {
        self.ret_reg == "rax" && self.arg_regs.first() == Some(&"rcx")
    }

    /// Microsoft x64 assigns an ordinal to each argument. System V and
    /// AAPCS64 advance their integer and floating-point banks separately.
    /// Both banks overflow into the same ordered set of stack slots.
    pub(crate) fn scalar_locations(self, sig: &FunctionSignature) -> Option<Vec<ScalarLocation>> {
        if sig.is_variadic || sig.parameters.len() > 16 || !matches!(self.ret_reg, "rax" | "x0") {
            return None;
        }
        let (mut integer, mut float, mut stack) = (0, 0, 0);
        sig.parameters
            .iter()
            .enumerate()
            .map(|(slot, p)| {
                let reg = if let Some(bits) = float_bits(&p.type_ref) {
                    let reg =
                        self.float_register(if self.windows_slots() { slot } else { float }, bits);
                    float += 1;
                    reg
                } else {
                    let mut ty = &p.type_ref;
                    while let TypeRef::Const(inner) | TypeRef::Volatile(inner) = ty {
                        ty = inner;
                    }
                    if matches!(
                        ty,
                        TypeRef::Named(_)
                            | TypeRef::Array { .. }
                            | TypeRef::Primitive(PrimitiveType::Void)
                    ) {
                        return None;
                    }
                    let reg = self
                        .arg_regs
                        .get(if self.windows_slots() { slot } else { integer })
                        .copied();
                    integer += 1;
                    reg
                };
                Some(match reg {
                    Some(r) => ScalarLocation::Register(r),
                    None => {
                        let offset = stack;
                        stack += 1;
                        ScalarLocation::Stack(offset)
                    }
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_64_sysv_on_elf() {
        let abi = abi_registers(
            Architecture::X86_64,
            CallingConvention::SysVAmd64,
            BinaryFormat::Elf,
        )
        .unwrap();
        assert_eq!(abi.arg_regs.first(), Some(&"rdi"));
        assert_eq!(abi.ret_reg, "rax");
    }

    #[test]
    fn x86_64_unknown_on_pe_is_win64() {
        let abi = abi_registers(
            Architecture::X86_64,
            CallingConvention::Unknown,
            BinaryFormat::Pe,
        )
        .unwrap();
        assert_eq!(abi.arg_regs, &["rcx", "rdx", "r8", "r9"]);
        assert_eq!(abi.ret_reg, "rax");
    }

    #[test]
    fn explicit_convention_overrides_format() {
        // SysV convention on a PE image stays SysV (convention wins over format).
        let abi = abi_registers(
            Architecture::X86_64,
            CallingConvention::SysVAmd64,
            BinaryFormat::Pe,
        )
        .unwrap();
        assert_eq!(abi.arg_regs.first(), Some(&"rdi"));
    }

    #[test]
    fn arm64_aapcs() {
        let abi = abi_registers(
            Architecture::Arm64,
            CallingConvention::ArmAapcs,
            BinaryFormat::Elf,
        )
        .unwrap();
        assert_eq!(abi.arg_regs.first(), Some(&"x0"));
        assert_eq!(abi.ret_reg, "x0");
    }

    #[test]
    fn x86_stack_conventions_have_no_arg_regs() {
        let abi = abi_registers(
            Architecture::X86,
            CallingConvention::Cdecl,
            BinaryFormat::Pe,
        )
        .unwrap();
        assert!(abi.arg_regs.is_empty());
        assert_eq!(abi.ret_reg, "eax");
    }

    #[test]
    fn mips_abi_not_modelled_yet() {
        assert!(
            abi_registers(
                Architecture::Mips,
                CallingConvention::Unknown,
                BinaryFormat::Elf
            )
            .is_none()
        );
    }
}
