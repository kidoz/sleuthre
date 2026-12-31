//! PC-relative address formation inside a straight-line AArch64 code range.
use super::{Xref, XrefType};
use crate::arch::Endianness;
use crate::disasm::Instruction;
use crate::memory::MemoryMap;
use std::collections::{BTreeSet, HashSet};

#[derive(Clone, Copy)]
struct TrackedAddress {
    // Keep the ADR or ADRP site through ADD, SUB and MOV so a branch into
    // any part of the address calculation invalidates the final use.
    site: u64,
    address: u64,
}

enum Transfer {
    Single(u64),
    Pair(u64),
}

struct Reference {
    producer: u64,
    xref: Xref,
    transfer: Transfer,
}

#[derive(Default)]
pub(super) struct PcRelativeAddresses {
    // Slot 31 stays empty. Writes to XZR are discarded and an SP base
    // never refers to the address held in another register.
    registers: [Option<TrackedAddress>; 32],
    references: Vec<Reference>,
}

impl PcRelativeAddresses {
    pub(super) fn observe(&mut self, insn: &Instruction, mnemonic: &str, order: Endianness) {
        if insn.bytes.len() != 4 || !insn.address.is_multiple_of(4) {
            self.registers.fill(None);
            return;
        }
        let word = order.read_u32(&insn.bytes);
        let rd = (word & 31) as usize;
        let rn = ((word >> 5) & 31) as usize;
        let imm = i64::from((word >> 10) & 0xfff);
        // Read Rn before updating an aliasing destination. A computed base
        // can be outside mapped memory even when the final access is valid.
        let base = self.registers[rn];
        let resolve = |offset| {
            let base = base?;
            Some(TrackedAddress {
                site: base.site,
                address: base.address.checked_add_signed(offset)?,
            })
        };

        let operation = crate::disasm::arm64::transfer_mnemonic(mnemonic);
        match operation {
            "adr" | "adrp" => {
                if rd == 31 {
                    return;
                }
                // Both encode a signed 21-bit immhi:immlo. ADR counts bytes
                // from the instruction, ADRP counts pages from its page.
                let raw = (((word >> 5) & 0x7ffff) << 2) | ((word >> 29) & 3);
                let offset = i64::from(((raw << 11) as i32) >> 11);
                let address = if operation == "adr" {
                    insn.address.checked_add_signed(offset)
                } else {
                    (insn.address & !0xfff).checked_add_signed(offset << 12)
                };
                let target = address.map(|address| TrackedAddress {
                    site: insn.address,
                    address,
                });
                self.registers[rd] = target;
                // ADR names the exact address even if there is no later use.
                if operation == "adr" {
                    self.record(
                        target,
                        insn.address,
                        Transfer::Single(1),
                        XrefType::DataRead,
                    );
                }
            }
            // MOV Xd, Xm is ORR Xd, XZR, Xm with no shift. Only Rd and
            // Rm vary. Copy the original definition without a memory access.
            "mov" | "orr" if word & 0xffe0_ffe0 == 0xaa00_03e0 => {
                let rm = ((word >> 16) & 31) as usize;
                if rd != 31 {
                    self.registers[rd] = self.registers[rm];
                }
            }
            // A SIMD destination is independent of the same-numbered X register.
            // Q selects 8B/16B. U and size select the logical operation.
            "mov" | "and" | "bic" | "orr" | "orn" | "eor" | "bsl" | "bit" | "bif"
                if word & 0x9f20_fc00 == 0x0e20_1c00 => {}
            "not" | "mvn" if word & 0xbfff_fc00 == 0x2e20_5800 => {}
            // Byte arithmetic in .8B and .16B writes Vd, leaving Xd untouched.
            "add" | "sub" if word & 0x9fe0_fc00 == 0x0e20_8400 => {}
            "mul" if word & 0xbfe0_fc00 == 0x0e20_9c00 => {}
            "mla" | "mls" if word & 0x9fe0_fc00 == 0x0e20_9400 => {}
            "neg" if word & 0xbfff_fc00 == 0x2e20_b800 => {}
            "smin" | "umin" if word & 0x9fe0_fc00 == 0x0e20_6c00 => {}
            "smax" | "umax" if word & 0x9fe0_fc00 == 0x0e20_6400 => {}
            // Byte comparisons write a vector mask. The zero forms have no Rm.
            "cmeq" if word & 0xbfe0_fc00 == 0x2e20_8c00 => {}
            "cmgt" | "cmhi" if word & 0x9fe0_fc00 == 0x0e20_3400 => {}
            "cmge" | "cmhs" if word & 0x9fe0_fc00 == 0x0e20_3c00 => {}
            "cmlt" if word & 0xbfff_fc00 == 0x0e20_a800 => {}
            "cmle" if word & 0xbfff_fc00 == 0x2e20_9800 => {}
            "cmeq" if word & 0xbfff_fc00 == 0x0e20_9800 => {}
            "cmgt" | "cmge" if word & 0x9fff_fc00 == 0x0e20_8800 => {}
            // 64-bit ADD/SUB immediate without flags. Bit 30 selects
            // subtraction and bit 22 scales the unsigned imm12 by 4096.
            "add" | "sub" if word & 0xbf80_0000 == 0x9100_0000 => {
                let offset = if word & (1 << 22) == 0 {
                    imm
                } else {
                    imm << 12
                };
                let target = resolve(if operation == "sub" { -offset } else { offset });
                self.record(
                    target,
                    insn.address,
                    Transfer::Single(1),
                    XrefType::DataRead,
                );
                // Rd == 31 names SP, which is not a tracked general register.
                if rd != 31 {
                    self.registers[rd] = target;
                }
            }
            "ldr" | "ldrsw" if word & 0x3b00_0000 == 0x1800_0000 => {
                // Literal loads use a signed imm19 in words, even for Q registers.
                let offset = i64::from(((word << 8) as i32) >> 13) * 4;
                let vector = word & (1 << 26) != 0;
                let size = match (vector, word >> 30) {
                    (_, 0) | (false, 2) => 4, // W, S or sign-extending LDRSW
                    (_, 1) => 8,              // X or D
                    (true, 2) => 16,          // Q
                    _ => return,              // PRFM or reserved
                };
                if !vector {
                    // The value in the pool is unknown, even when its address is mapped.
                    self.registers[rd] = None;
                }
                let target =
                    insn.address
                        .checked_add_signed(offset)
                        .map(|address| TrackedAddress {
                            site: insn.address,
                            address,
                        });
                self.record(
                    target,
                    insn.address,
                    Transfer::Single(size),
                    XrefType::DataRead,
                );
            }
            "ldr" | "ldrb" | "ldrh" | "ldrsw" | "ldrsb" | "ldrsh" | "str" | "strb" | "strh" => {
                let vector = word & (1 << 26) != 0;
                let size = if vector && word & (1 << 23) != 0 {
                    16
                } else {
                    1 << (word >> 30)
                };
                let offset = if operation != mnemonic && word & 0x3b20_0c00 == 0x3800_0000 {
                    // LDUR/STUR use a signed byte displacement (imm9, bits 20:12).
                    i64::from(((word << 11) as i32) >> 23)
                } else if operation == mnemonic && word & 0x3b00_0000 == 0x3900_0000 {
                    imm * size
                } else {
                    // Indexed and writeback forms are barriers.
                    self.registers.fill(None);
                    return;
                };
                let kind = if matches!(operation, "str" | "strb" | "strh") {
                    // Rt is a source. Even STR X9, [X9] preserves the base.
                    XrefType::DataWrite
                } else {
                    if !vector {
                        self.registers[rd] = None;
                    }
                    XrefType::DataRead
                };
                self.record(
                    resolve(offset),
                    insn.address,
                    Transfer::Single(size as u64),
                    kind,
                );
            }
            // Signed-offset pairs only. Both elements use the original base.
            "ldp" | "stp" if word & 0x3b80_0000 == 0x2900_0000 => {
                let vector = word & (1 << 26) != 0;
                let size = match (vector, word >> 30) {
                    (_, 0) => 4,
                    (false, 2) | (true, 1) => 8,
                    (true, 2) => 16,
                    _ => {
                        self.registers.fill(None);
                        return;
                    }
                };
                let rt2 = ((word >> 10) & 31) as usize;
                let kind = if mnemonic == "ldp" {
                    // Coincident load destinations are constrained unpredictable.
                    if rd == rt2 {
                        self.registers.fill(None);
                        return;
                    }
                    if !vector {
                        self.registers[rd] = None;
                        self.registers[rt2] = None;
                    }
                    XrefType::DataRead
                } else {
                    XrefType::DataWrite
                };
                // Sign-extend imm7 (bits 21:15) before scaling.
                let displacement = i64::from(((word << 10) as i32) >> 25) * size;
                self.record(
                    resolve(displacement),
                    insn.address,
                    Transfer::Pair(size as u64),
                    kind,
                );
            }
            "nop" | "cmp" | "cmn" | "tst" => {}
            // Single GPR destinations, including writes through a W alias.
            "add" | "adds" | "sub" | "subs" | "and" | "ands" | "orr" | "eor" | "mov" | "movz"
            | "movk" | "movn" => self.registers[rd] = None,
            // Calls, branches, writeback and unknown side effects are barriers.
            _ => self.registers.fill(None),
        }
    }

    fn record(
        &mut self,
        target: Option<TrackedAddress>,
        consumer: u64,
        transfer: Transfer,
        xref_type: XrefType,
    ) {
        if let Some(TrackedAddress { site, address }) = target {
            self.references.push(Reference {
                producer: site,
                xref: Xref {
                    from_address: consumer,
                    to_address: address,
                    xref_type,
                },
                transfer,
            });
        }
    }

    pub(super) fn finish(
        self,
        memory: &MemoryMap,
        strings: &HashSet<u64>,
        out: &mut Vec<Xref>,
        start: usize,
    ) {
        if self.references.is_empty() {
            return;
        }
        // A backward edge may bypass the producer. Wait until all branch
        // destinations in the range are known before publishing references.
        let targets: BTreeSet<_> = out[start..]
            .iter()
            .filter(|x| matches!(x.xref_type, XrefType::Jump | XrefType::Call))
            .map(|x| x.to_address)
            .collect();
        for Reference {
            producer,
            xref,
            transfer,
        } in self.references
        {
            // ADR and literal loads have no intervening instructions.
            if producer < xref.from_address
                && targets
                    .range(producer + 1..=xref.from_address)
                    .next()
                    .is_some()
            {
                continue;
            }
            let size = match transfer {
                Transfer::Single(size) | Transfer::Pair(size) => size,
            };
            if !mapped(memory, xref.to_address, size) {
                continue;
            }
            // Publish both references together. Adjacent elements can live
            // in different segments, but neither may be partially mapped.
            let second = if let Transfer::Pair(_) = transfer {
                let Some(next) = xref.to_address.checked_add(size) else {
                    continue;
                };
                if !mapped(memory, next, size) {
                    continue;
                }
                Some(next)
            } else {
                None
            };
            for address in std::iter::once(xref.to_address).chain(second) {
                let element = Xref {
                    to_address: address,
                    ..xref
                };
                out.push(element);
                // Overwriting a string does not use its previous contents.
                if element.xref_type == XrefType::DataRead && strings.contains(&address) {
                    out.push(Xref {
                        xref_type: XrefType::StringRef,
                        ..element
                    });
                }
            }
        }
        out[start..].sort_by_key(|x| x.from_address);
    }
}

fn mapped(memory: &MemoryMap, address: u64, size: u64) -> bool {
    let Some(segment) = memory.segment_at(address) else {
        return false;
    };
    (address - segment.start)
        .checked_add(size)
        .is_some_and(|end| end <= segment.size && end <= segment.data.len() as u64)
}
