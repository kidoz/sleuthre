//! Scalar register provenance. Packed writes, other widths and unknown
//! calls kill the lane, including writes through a wider vector alias.
use super::{AbiRegisters, E, LlilFunction, Value, Values};
use crate::analysis::abi::float_bits;
use crate::types::FunctionSignature;
use std::collections::{BTreeMap, BTreeSet, HashMap};

fn index(name: &str) -> Option<usize> {
    let n = name
        .strip_prefix("xmm")
        .or_else(|| name.strip_prefix("ymm"))
        .or_else(|| name.strip_prefix("zmm"))
        .or_else(|| name.strip_prefix(['d', 's', 'q', 'v', 'h', 'b']))?
        .parse::<usize>()
        .ok()?;
    (n < 32).then_some(n)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lane {
    pub bits: u8,
    /// None denotes an expression computed in this function.
    pub source: Option<Value>,
}

#[derive(Clone, Default)]
pub(super) struct Registers {
    defined: u32,
    lanes: BTreeMap<usize, Lane>,
}

#[derive(Default)]
pub(crate) struct Evidence {
    pub operands: BTreeMap<u64, BTreeMap<String, Value>>,
    pub reads: BTreeSet<(usize, u8)>,
    pub calls: BTreeMap<u64, (u64, Vec<Option<Value>>)>,
    pub exits: BTreeMap<u64, Lane>,
    pub bad_exit: bool,
    pub layout: Option<Vec<&'static str>>,
    pub ambiguous: bool,
}

impl Evidence {
    pub fn result_bits(&self) -> Option<u8> {
        let bits = self.exits.values().next()?.bits;
        (!self.bad_exit && self.exits.values().all(|l| l.bits == bits)).then_some(bits)
    }

    pub fn slot(&self, declared: Option<&[&str]>, lane: usize) -> Option<usize> {
        // S and D names describe different views of the same AArch64 lane.
        // Match the index so a precision mismatch is visible as a conflict.
        match declared.or(self.layout.as_deref()) {
            Some(layout) => layout.iter().position(|reg| index(reg) == Some(lane)),
            None => Some(lane),
        }
    }
}

impl Registers {
    pub fn merge(&mut self, other: &Self) -> bool {
        let before = (self.defined, self.lanes.len());
        self.defined |= other.defined;
        self.lanes
            .retain(|i, lane| other.lanes.get(i) == Some(lane));
        before != (self.defined, self.lanes.len())
    }

    pub fn clear(&mut self) {
        self.defined = u32::MAX;
        self.lanes.clear();
    }

    fn read(&self, abi: AbiRegisters, i: usize, bits: u8) -> Option<Lane> {
        if self.defined & (1 << i) == 0 {
            abi.float_register(i, bits)?;
            return Some(Lane {
                bits,
                source: Some(Value::Input(i)),
            });
        }
        self.lanes.get(&i).copied().filter(|l| l.bits == bits)
    }

    pub fn assign(
        &mut self,
        abi: AbiRegisters,
        il: &LlilFunction,
        site: u64,
        dest: &str,
        src: usize,
        mut report: Option<&mut Evidence>,
    ) {
        let Some(i) = index(dest) else { return };
        let next = (|| {
            let E::Float { bits, operand } = *il.exprs.get(src)? else {
                return None;
            };
            let mut read = |id| {
                let E::Reg(name) = il.exprs.get(id)? else {
                    return None;
                };
                let lane = self.read(abi, index(name)?, bits)?;
                if let Some(r) = report.as_deref_mut() {
                    match lane.source {
                        Some(Value::Input(slot)) => {
                            r.reads.insert((slot, bits));
                        }
                        Some(v @ Value::Call { .. }) => {
                            r.operands.entry(site).or_default().insert(name.clone(), v);
                        }
                        _ => {}
                    }
                }
                Some(lane)
            };
            match il.exprs.get(operand)? {
                E::Reg(_) => read(operand),
                E::BinOp { left, right, .. } => {
                    read(*left)?;
                    read(*right)?;
                    Some(Lane { bits, source: None })
                }
                _ => None,
            }
        })();
        self.defined |= 1 << i;
        self.lanes.remove(&i);
        if let Some(lane) = next {
            self.lanes.insert(i, lane);
        }
    }

    pub fn result(&self) -> Option<Lane> {
        self.lanes.get(&0).copied()
    }

    pub fn returned(&mut self, bits: u8, site: u64, callee: u64) {
        self.lanes.insert(
            0,
            Lane {
                bits,
                source: Some(Value::Call { site, callee }),
            },
        );
    }

    /// Keep a typed call only when every position has a known source.
    /// The caller's known layout wins. An untyped mixed wrapper uses the
    /// target's order when the same physical arguments pass through.
    pub fn arguments(
        &self,
        abi: AbiRegisters,
        caller: Option<&FunctionSignature>,
        target: (u64, u64, AbiRegisters, &FunctionSignature),
        regs: &HashMap<String, Values>,
        report: &mut Evidence,
    ) -> Option<()> {
        let (site, callee, out, sig) = target;
        let locations = out.scalar_registers(sig)?;
        let incoming = match caller {
            Some(known) => abi.scalar_registers(known)?,
            None if abi.arg_regs == out.arg_regs => locations.clone(),
            None => return None,
        };
        let mut args = Vec::new();
        for (reg, p) in locations.iter().zip(&sig.parameters) {
            let bits = float_bits(&p.type_ref);
            let source = if let Some(bits) = bits {
                self.read(abi, index(reg)?, bits)?.source
            } else {
                let values = regs.get(*reg)?;
                if values.len() != 1 {
                    return None;
                }
                Some(*values.first()?)
            };
            let mapped = match source {
                Some(Value::Input(i)) => {
                    let from = if let Some(bits) = bits {
                        abi.float_register(i, bits)?
                    } else {
                        *abi.arg_regs.get(i)?
                    };
                    let slot = incoming.iter().position(|&r| r == from)?;
                    Some(Value::Input(slot))
                }
                Some(Value::Integer { .. }) => return None,
                other => other,
            };
            args.push(mapped);
        }
        if report.layout.as_ref().is_some_and(|old| old != &incoming) {
            report.ambiguous = true;
        }
        report.layout = Some(incoming);
        report.calls.insert(site, (callee, args));
        Some(())
    }
}
