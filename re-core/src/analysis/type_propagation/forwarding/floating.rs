//! Scalar register provenance. Packed writes, other widths and unknown
//! calls kill the lane, including writes through a wider vector alias.
use super::stack::{Layout, Stack, Stored};
use super::{AbiRegisters, E, LlilFunction, Transfer, Value, Values};
use crate::analysis::abi::{ScalarLocation as Location, float_bits};
use crate::il::llil::UnaryOp;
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
enum Origin {
    Input(Location),
    Call { site: u64, callee: u64 },
    Computed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lane {
    pub bits: u8,
    origin: Origin,
}

impl Lane {
    pub(super) fn stack(offset: usize, bits: u8) -> Self {
        Self {
            bits,
            origin: Origin::Input(Location::Stack(offset)),
        }
    }

    pub fn call(self) -> Option<Value> {
        match self.origin {
            Origin::Call { site, callee } => Some(Value::Call { site, callee }),
            _ => None,
        }
    }

    pub fn input(self) -> Option<Location> {
        match self.origin {
            Origin::Input(location) => Some(location),
            _ => None,
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Registers {
    defined: u32,
    lanes: BTreeMap<usize, Lane>,
}

#[derive(Default)]
pub(crate) struct Evidence {
    pub operands: BTreeMap<Transfer, BTreeMap<String, Value>>,
    pub reads: BTreeSet<(Location, u8)>,
    pub loads: BTreeMap<Transfer, (Lane, Option<Transfer>)>,
    pub stores: BTreeMap<Transfer, Lane>,
    pub outgoing: BTreeMap<(u64, usize), Transfer>,
    pub calls: BTreeMap<u64, (u64, Vec<Option<Value>>)>,
    pub exits: BTreeMap<u64, Lane>,
    pub bad_exit: bool,
    pub layout: Option<Vec<Location>>,
    pub ambiguous: bool,
}

impl Evidence {
    pub fn result_bits(&self) -> Option<u8> {
        let bits = self.exits.values().next()?.bits;
        (!self.bad_exit && self.exits.values().all(|l| l.bits == bits)).then_some(bits)
    }

    pub fn slot(
        &self,
        abi: AbiRegisters,
        declared: Option<&[Location]>,
        location: Location,
    ) -> Option<usize> {
        // Match S and D aliases by register number. A stack ordinal alone
        // does not establish how many register parameters precede it.
        match declared.or(self.layout.as_deref()) {
            Some(layout) => layout.iter().position(|&loc| match (loc, location) {
                (Location::Register(a), Location::Register(b)) => {
                    a == b || (index(a).is_some() && index(a) == index(b))
                }
                _ => loc == location,
            }),
            None => match location {
                Location::Register(name) => index(name),
                Location::Stack(n) => {
                    // Without a prototype, require an explicit read from
                    // each preceding floating-point argument register.
                    let count = (0..8)
                        .take_while(|&j| abi.float_register(j, 32).is_some())
                        .count();
                    let complete = (0..count).all(|j| {
                        [32, 64].into_iter().any(|bits| {
                            abi.float_register(j, bits).is_some_and(|r| {
                                self.reads.contains(&(Location::Register(r), bits))
                            })
                        })
                    });
                    (count > 0 && complete && count + n < super::MAX_ARGUMENTS).then_some(count + n)
                }
            },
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
            let reg = abi.float_register(i, bits)?;
            return Some(Lane {
                bits,
                origin: Origin::Input(Location::Register(reg)),
            });
        }
        self.lanes.get(&i).copied().filter(|l| l.bits == bits)
    }

    fn operand(
        &self,
        abi: AbiRegisters,
        name: &str,
        bits: u8,
        site: Transfer,
        report: Option<&mut Evidence>,
    ) -> Option<Lane> {
        let lane = self.read(abi, index(name)?, bits)?;
        if let Some(r) = report {
            if let Some(input) = lane.input() {
                r.reads.insert((input, bits));
            }
            if let Some(value) = lane.call() {
                r.operands
                    .entry(site)
                    .or_default()
                    .insert(name.to_string(), value);
            }
        }
        Some(lane)
    }

    pub fn store(
        &self,
        abi: AbiRegisters,
        il: &LlilFunction,
        id: usize,
        bits: u8,
        site: Transfer,
        mut report: Option<&mut Evidence>,
    ) -> Option<Lane> {
        let E::Reg(name) = il.exprs.get(id)? else {
            return None;
        };
        let lane = self.operand(abi, name, bits, site, report.as_deref_mut())?;
        if let Some(r) = report {
            r.stores.insert(site, lane);
        }
        Some(lane)
    }

    pub fn assign(
        &mut self,
        abi: AbiRegisters,
        il: &LlilFunction,
        instruction: (Transfer, &Stack<'_>),
        dest: &str,
        src: usize,
        mut report: Option<&mut Evidence>,
    ) {
        let Some(i) = index(dest) else { return };
        let (site, stack) = instruction;
        let next = (|| {
            let E::Float { bits, operand } = *il.exprs.get(src)? else {
                return None;
            };
            let mut read = |id, width| match il.exprs.get(id)? {
                E::Reg(name) => self.operand(abi, name, width, site, report.as_deref_mut()),
                E::Load { addr, size } if *size == width / 8 => {
                    let (lane, store) = stack.float_load(Layout::new(abi), il, *addr, width)?;
                    if let Some(r) = report.as_deref_mut() {
                        r.loads.insert(site, (lane, store));
                        if let Some(loc) = lane.input() {
                            r.reads.insert((loc, width));
                        }
                    }
                    Some(lane)
                }
                _ => None,
            };
            match il.exprs.get(operand)? {
                E::Reg(_) | E::Load { .. } => return read(operand, bits),
                E::BinOp { left, right, .. } => {
                    read(*left, bits)?;
                    read(*right, bits)?;
                }
                E::UnaryOp {
                    op: UnaryOp::ToDouble,
                    operand,
                } if bits == 64 => {
                    read(*operand, 32)?;
                }
                E::UnaryOp {
                    op: UnaryOp::ToFloat,
                    operand,
                } if bits == 32 => {
                    read(*operand, 64)?;
                }
                _ => return None,
            }
            Some(Lane {
                bits,
                origin: Origin::Computed,
            })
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
                origin: Origin::Call { site, callee },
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
        state: (&HashMap<String, Values>, &Stack<'_>),
        report: &mut Evidence,
    ) -> Option<()> {
        let (regs, stack) = state;
        let (site, callee, out, sig) = target;
        let locations = out.scalar_locations(sig)?;
        let incoming = match caller {
            Some(known) => abi.scalar_locations(known)?,
            None if abi.arg_regs == out.arg_regs => locations.clone(),
            None => return None,
        };
        let mut args = Vec::new();
        let mut stores = Vec::new();
        for (slot, (&loc, p)) in locations.iter().zip(&sig.parameters).enumerate() {
            let bits = float_bits(&p.type_ref);
            let layout = Layout::new(out);
            let stored = if let Location::Stack(n) = loc {
                let (data, store, _) = stack.outgoing(layout, layout.first + n)?;
                stores.push(((site, slot), (*store)?));
                Some(data)
            } else {
                None
            };
            let mapped = if let Some(bits) = bits {
                let lane = match (loc, stored) {
                    (Location::Register(reg), _) => self.read(abi, index(reg)?, bits)?,
                    (Location::Stack(_), Some(Stored::Float(lane))) if lane.bits == bits => *lane,
                    _ => return None,
                };
                if let Some(from) = lane.input() {
                    Some(Value::Input(incoming.iter().position(|&loc| loc == from)?))
                } else {
                    lane.call()
                }
            } else {
                let values = match (loc, stored) {
                    (Location::Register(reg), _) => regs.get(reg)?,
                    (Location::Stack(_), Some(Stored::Integer(v))) => v,
                    _ => return None,
                };
                if values.len() != 1 {
                    return None;
                }
                Some(match *values.first()? {
                    Value::Input(i) => {
                        let from = if let Some(&reg) = abi.arg_regs.get(i) {
                            Location::Register(reg)
                        } else {
                            Location::Stack(i - abi.arg_regs.len())
                        };
                        Value::Input(incoming.iter().position(|&loc| loc == from)?)
                    }
                    Value::Integer { .. } => return None,
                    call => call,
                })
            };
            args.push(mapped);
        }
        report.outgoing.extend(stores);
        if report.layout.as_ref().is_some_and(|old| old != &incoming) {
            report.ambiguous = true;
        }
        report.layout = Some(incoming);
        report.calls.insert(site, (callee, args));
        Some(())
    }
}
