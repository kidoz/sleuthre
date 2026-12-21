//! Scalar register provenance. Packed writes, other widths and unknown
//! calls kill the lane, including writes through a wider vector alias.
use super::stack::{Layout, Stack, Stored};
use super::{AbiRegisters, E, LlilFunction, Transfer, Value, Values};
use crate::analysis::abi::{ScalarLocation as Location, float_bits};
use crate::il::llil::{BinOp, ConversionInt, UnaryOp};
use crate::types::{FunctionSignature, PrimitiveType};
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
    // A compared input may still be the return value on one branch.
    Retained,
    Conditional,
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

    pub fn retained(self) -> bool {
        matches!(self.origin, Origin::Retained | Origin::Conditional)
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

#[derive(Default)]
struct PredicateInputs {
    // Width of an incoming S0/D0 used anywhere in the comparison chain.
    first_lane: Option<u8>,
}

#[derive(Clone, Default)]
pub(super) struct Registers {
    defined: u32,
    lanes: BTreeMap<usize, Lane>,
}

#[derive(Clone, Copy)]
pub(crate) enum ScalarLoad {
    Input(Lane),
    Spill(Transfer),
}

impl ScalarLoad {
    pub fn store(&self) -> Option<Transfer> {
        match self {
            Self::Spill(store) => Some(*store),
            Self::Input(_) => None,
        }
    }
}

#[derive(Default)]
pub(crate) struct Evidence {
    pub operands: BTreeMap<Transfer, BTreeMap<String, Value>>,
    pub reads: BTreeSet<(Location, u8)>,
    pub integer_reads: BTreeSet<(usize, ConversionInt)>,
    predicate_widths: BTreeMap<usize, u8>,
    pub zero_extended: BTreeSet<Transfer>,
    pub integer_exits: BTreeSet<ConversionInt>,
    pub missing_integer_exit: bool,
    pub loads: BTreeMap<Transfer, ScalarLoad>,
    pub stores: BTreeMap<Transfer, PrimitiveType>,
    pub outgoing: BTreeMap<(u64, usize), Transfer>,
    pub calls: BTreeMap<u64, (u64, Vec<Option<Value>>)>,
    pub exits: BTreeMap<u64, Lane>,
    pub bad_exit: bool,
    pub layout: Option<Vec<Location>>,
    pub ambiguous: bool,
}

impl Evidence {
    // Wn and Xn can both read the same input. Keep the widest observed
    // register and let each comparison narrow its own operands.
    pub(super) fn finish_predicates(&mut self) {
        for (&slot, &bits) in &self.predicate_widths {
            if !self
                .integer_reads
                .iter()
                .any(|&(i, ty)| i == slot && ty.bits() >= bits)
            {
                let kind = if bits == 32 {
                    ConversionInt::U32
                } else {
                    ConversionInt::U64
                };
                self.integer_reads.insert((slot, kind));
            }
        }
    }

    pub fn result_bits(&self) -> Option<u8> {
        let bits = self.exits.values().next()?.bits;
        (self.exits.values().any(|l| l.origin != Origin::Retained)
            && !self.bad_exit
            && self.exits.values().all(|l| l.bits == bits))
        .then_some(bits)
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
            // AAPCS uses independent register banks. With no prototype,
            // order contiguous GP inputs before FP inputs for mixed tests.
            None if !self.predicate_widths.is_empty() && abi.ret_reg == "x0" => {
                let Location::Register(name) = location else {
                    return None;
                };
                let count = self.integer_reads.last()?.0 + 1;
                if count > abi.arg_regs.len()
                    || !(0..count).all(|i| self.integer_reads.iter().any(|&(s, _)| s == i))
                {
                    return None;
                }
                abi.arg_regs
                    .iter()
                    .position(|&reg| reg == name)
                    .or_else(|| index(name).map(|i| count + i))
            }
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
        let before = (self.defined, self.lanes.len(), self.result());
        self.defined |= other.defined;
        self.lanes.retain(|i, lane| {
            let Some(rhs) = other.lanes.get(i) else {
                return false;
            };
            if lane == rhs {
                return true;
            }
            // A branch can retain the compared input on one path and
            // replace it on another. The width survives, the origin does not.
            if *i == 0
                && lane.bits == rhs.bits
                && (lane.retained() || rhs.retained())
                && lane.call().is_none()
                && rhs.call().is_none()
            {
                lane.origin = Origin::Conditional;
                return true;
            }
            false
        });
        before != (self.defined, self.lanes.len(), self.result())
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
            r.stores.insert(
                site,
                if bits == 32 {
                    PrimitiveType::F32
                } else {
                    PrimitiveType::F64
                },
            );
        }
        Some(lane)
    }

    pub fn wrote_result(&self) -> bool {
        self.defined & 1 != 0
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

impl super::State<'_> {
    /// Record the type required at the input, without equating it to
    /// the floating-point type produced by the instruction.
    fn integer_source(
        &mut self,
        abi: AbiRegisters,
        il: &LlilFunction,
        id: usize,
        integer: ConversionInt,
        site: Transfer,
        report: Option<&mut Evidence>,
    ) -> Option<()> {
        let reg = match il.exprs.get(id)? {
            E::Const(_) => return Some(()),
            E::Load { addr, size } if *size == integer.bits() / 8 => {
                let (value, store) = self.stack.integer_spill(il, *addr, *size)?;
                let slot = value.input()?;
                if let Some(r) = report {
                    r.integer_reads.insert((slot, integer));
                    r.stores.insert(store, integer.primitive());
                    r.loads.insert(site, ScalarLoad::Spill(store));
                }
                return Some(());
            }
            E::Reg(name) => Layout::new(abi).canonical(name),
            _ => return None,
        };
        if let Some(previous) = self.converted.get(&reg) {
            if previous != &integer {
                return None;
            }
        } else {
            let values = self.regs.get(&reg)?;
            if values.len() != 1 {
                return None;
            }
            let source = *values.first()?;
            match source {
                Value::Input(slot) | Value::Integer { slot, .. } => {
                    // A 32-bit register write clears the upper half on
                    // both ABIs. A signed 64-bit conversion then sees the
                    // unsigned word. MOVSXD explicitly preserves its sign.
                    let input = match source {
                        Value::Integer {
                            bits: 32,
                            width: 32,
                            ..
                        } if integer.bits() == 64 => ConversionInt::U32,
                        Value::Integer {
                            bits: 32,
                            width: 64,
                            signed: Some(true),
                            ..
                        } if integer == ConversionInt::I64 => ConversionInt::I32,
                        Value::Integer { bits, width, .. }
                            if bits != integer.bits() || width < bits =>
                        {
                            return None;
                        }
                        _ => integer,
                    };
                    if let Some(r) = report {
                        if input == ConversionInt::U32 && integer.bits() == 64 {
                            r.zero_extended.insert(site);
                        }
                        r.integer_reads.insert((slot, input));
                    }
                }
                Value::Call { .. } => {
                    if let Some(r) = report {
                        r.operands
                            .entry(site)
                            .or_default()
                            .insert(reg.clone(), source);
                    }
                }
            }
        }
        // A converted call result is consumed here. Its old integer
        // register is no longer evidence for a second return type.
        if reg == abi.ret_reg && self.wrote_result {
            self.wrote_result = false;
        }
        Some(())
    }

    fn read_scalar(
        &self,
        abi: AbiRegisters,
        il: &LlilFunction,
        site: Transfer,
        id: usize,
        width: u8,
        report: Option<&mut Evidence>,
    ) -> Option<Lane> {
        match il.exprs.get(id)? {
            E::Reg(name) => self.floats.operand(abi, name, width, site, report),
            E::Load { addr, size } if *size == width / 8 => {
                let (lane, store) = self.stack.float_load(Layout::new(abi), il, *addr, width)?;
                if let Some(r) = report {
                    r.loads.insert(
                        site,
                        store.map_or(ScalarLoad::Input(lane), ScalarLoad::Spill),
                    );
                    if let Some(loc) = lane.input() {
                        r.reads.insert((loc, width));
                    }
                }
                Some(lane)
            }
            _ => None,
        }
    }

    pub(super) fn branch_predicate(
        &mut self,
        abi: AbiRegisters,
        il: &LlilFunction,
        site: Transfer,
        id: usize,
        report: Option<&mut Evidence>,
    ) {
        if let Some(PredicateInputs {
            first_lane: Some(bits),
        }) = self.read_predicate(abi, il, site, id, report)
            && !self.floats.wrote_result()
        {
            self.floats.lanes.insert(
                0,
                Lane {
                    bits,
                    origin: Origin::Retained,
                },
            );
        }
    }

    // Integer predicates use raw register bits. Signed comparisons cast
    // locally, so the same input can also be used in a carry test.
    fn predicate_integer(
        &self,
        abi: AbiRegisters,
        il: &LlilFunction,
        site: Transfer,
        id: usize,
        bits: u8,
        report: &mut Evidence,
    ) {
        let Some(E::Reg(reg)) = il.exprs.get(id) else {
            return;
        };
        let name = Layout::new(abi).canonical(reg);
        let Some(values) = self.regs.get(&name) else {
            return;
        };
        let Some(&v) = values.first().filter(|_| values.len() == 1) else {
            return;
        };
        if let Some(slot) = v.input() {
            let width = match v {
                Value::Integer { bits, .. } => bits,
                _ => bits,
            };
            report
                .predicate_widths
                .entry(slot)
                .and_modify(|previous| *previous = (*previous).max(width))
                .or_insert(width);
        }
        // Keep the zero extension of a W-register copy when a later
        // comparison or selection reads its full X-register alias.
        if matches!(v, Value::Call { .. })
            || (bits == 64 && matches!(v, Value::Integer { width: 32, .. }))
        {
            report.operands.entry(site).or_default().insert(name, v);
        }
    }

    fn read_predicate(
        &self,
        abi: AbiRegisters,
        il: &LlilFunction,
        site: Transfer,
        id: usize,
        mut report: Option<&mut Evidence>,
    ) -> Option<PredicateInputs> {
        let E::BinOp { op, left, right } = *il.exprs.get(id)? else {
            return None;
        };
        if matches!(op, BinOp::LogicalAnd | BinOp::LogicalOr) {
            let a = self.read_predicate(abi, il, site, left, report.as_deref_mut())?;
            let b = self.read_predicate(abi, il, site, right, report)?;
            if a.first_lane.is_some() && b.first_lane.is_some() && a.first_lane != b.first_lane {
                return None;
            }
            return Some(PredicateInputs {
                first_lane: a.first_lane.or(b.first_lane),
            });
        }
        if let BinOp::IntCmp { bits, .. } = op {
            if let Some(r) = report {
                self.predicate_integer(abi, il, site, left, bits, r);
                self.predicate_integer(abi, il, site, right, bits, r);
            }
            return Some(PredicateInputs::default());
        }
        let BinOp::FloatCmp { bits, .. } = op else {
            return None;
        };
        let mut inputs = PredicateInputs::default();
        for operand in [left, right] {
            if matches!(il.exprs.get(operand), Some(E::Const(0))) {
                continue;
            }
            self.read_scalar(abi, il, site, operand, bits, report.as_deref_mut())?;
            if matches!(il.exprs.get(operand), Some(E::Reg(r)) if index(r) == Some(0)) {
                inputs.first_lane = Some(bits);
            }
        }
        Some(inputs)
    }

    pub(super) fn assign_scalar(
        &mut self,
        abi: AbiRegisters,
        il: &LlilFunction,
        site: Transfer,
        dest: &str,
        src: usize,
        mut report: Option<&mut Evidence>,
    ) -> Option<ConversionInt> {
        if let E::Zx { bits, operand } = *il.exprs.get(src)?
            && let E::Select([predicate, yes, no]) = *il.exprs.get(operand)?
        {
            self.read_predicate(abi, il, site, predicate, report.as_deref_mut())?;
            if let Some(r) = report {
                self.predicate_integer(abi, il, site, yes, bits, r);
                self.predicate_integer(abi, il, site, no, bits, r);
            }
            return Some(if bits == 32 {
                ConversionInt::U32
            } else {
                ConversionInt::U64
            });
        }
        if matches!(
            il.exprs.get(src),
            Some(E::BinOp {
                op: BinOp::IntCmp { .. }
                    | BinOp::FloatCmp { .. }
                    | BinOp::LogicalAnd
                    | BinOp::LogicalOr,
                ..
            })
        ) {
            self.read_predicate(abi, il, site, src, report)?;
            return Some(if dest.starts_with('w') {
                ConversionInt::U32
            } else {
                ConversionInt::U64
            });
        }
        if let E::UnaryOp {
            op: UnaryOp::Truncate { integer, bits, .. } | UnaryOp::ToFixed { integer, bits, .. },
            operand,
        } = *il.exprs.get(src)?
        {
            let operand = match *il.exprs.get(operand)? {
                E::UnaryOp {
                    op: UnaryOp::Round { bits: width, .. },
                    operand,
                } if width == bits => operand,
                _ => operand,
            };
            self.read_scalar(abi, il, site, operand, bits, report)?;
            return Some(integer);
        }
        if !self.converted.is_empty()
            && let E::Reg(from) = il.exprs.get(src)?
        {
            let layout = Layout::new(abi);
            if let Some(&kind) = self.converted.get(&layout.canonical(from)) {
                let width = |name: &str| {
                    if layout.full(name, &layout.canonical(name)) {
                        64
                    } else if name.starts_with('w')
                        || crate::il::lifter_x86::x86_operand_width_bits(name) == Some(32)
                    {
                        32
                    } else {
                        0
                    }
                };
                if width(dest) == kind.bits() && width(from) == kind.bits() {
                    return Some(kind);
                }
            }
        }
        let i = index(dest)?;
        let next = (|| {
            let E::Float { bits, operand } = *il.exprs.get(src)? else {
                return None;
            };
            let mut read =
                |id, width| self.read_scalar(abi, il, site, id, width, report.as_deref_mut());
            match il.exprs.get(operand)? {
                E::Reg(_) | E::Load { .. } => return read(operand, bits),
                E::Select([predicate, yes, no]) => {
                    read(*yes, bits)?;
                    read(*no, bits)?;
                    self.read_predicate(abi, il, site, *predicate, report)?;
                }
                E::BinOp { left, right, .. } => {
                    read(*left, bits)?;
                    read(*right, bits)?;
                }
                E::UnaryOp {
                    op: UnaryOp::Round { bits: width, .. },
                    operand,
                } if *width == bits => {
                    read(*operand, bits)?;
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
                E::UnaryOp {
                    op: UnaryOp::FromInt { integer, .. } | UnaryOp::FromFixed { integer, .. },
                    operand,
                } => {
                    self.integer_source(abi, il, *operand, *integer, site, report)?;
                }
                _ => return None,
            }
            Some(Lane {
                bits,
                origin: Origin::Computed,
            })
        })();
        self.floats.defined |= 1 << i;
        self.floats.lanes.remove(&i);
        if let Some(lane) = next {
            self.floats.lanes.insert(i, lane);
        }
        None
    }
}
