//! Track integer widths and their sources before MLIL canonicalizes subregisters.
//! Keep a register only when every reachable predecessor supplies a value.
use super::AbiRegisters;
use crate::il::llil::{LlilExpr as E, LlilFunction, LlilStmt as S};
use stack::{Layout, Stack, Stored};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

pub(crate) use floating::ScalarLoad;
mod floating;
mod integer;
mod stack;

pub(crate) const MAX_ARGUMENTS: usize = 16;

/// Instruction address and statement index. AArch64 pair instructions
/// transfer two independent values at a single instruction address.
pub(crate) type Transfer = (u64, usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Value {
    Input(usize),
    Integer {
        slot: usize,
        bits: u8,
        signed: Option<bool>,
        width: u8,
    },
    Call {
        site: u64,
        callee: u64,
    },
}

type Values = BTreeSet<Value>;
const MAX_VALUES: usize = 16;

#[derive(Default)]
pub(crate) struct Forwarding {
    pub floats: floating::Evidence,
    pub reads: BTreeSet<usize>,
    /// (call instruction, argument position) -> (callee, alternatives).
    pub arguments: BTreeMap<(u64, usize), (u64, Values)>,
    /// Complete 32-bit x86 stack forwarding, indexed by logical parameter.
    pub paired_call: Option<u64>,
    pub halves: BTreeMap<u64, bool>,
    pub stack_address_taken: bool,
    pub private_stores: BTreeSet<Transfer>,
    pub restores: BTreeMap<Transfer, Transfer>,
    pub stack_loads: BTreeMap<u64, Values>,
    /// The originating store, if unique and separate from a push.
    pub stack_arguments: BTreeMap<(u64, usize), Option<Transfer>>,
    pub stack_stores: BTreeMap<u64, Values>,
    pub results: Values,
    pub call_exits: BTreeSet<u64>,
    pub mixed_exits: BTreeMap<u64, usize>,
    pub copies: BTreeMap<u64, Values>,
    incomplete: bool,
}

impl Forwarding {
    fn note_stack_inputs(&mut self, values: &Values, layout: Layout) {
        for v in values {
            if let Value::Input(i) | Value::Integer { slot: i, .. } = v
                && *i >= layout.first
            {
                self.reads.insert(*i);
            }
        }
    }
}

#[derive(Clone, Default)]
struct State<'a> {
    floats: floating::Registers,
    converted: HashMap<String, crate::il::llil::ConversionInt>,
    stack: Stack<'a>,
    regs: HashMap<String, Values>,
    // x0 is also the first incoming argument. A bare ret is insufficient.
    wrote_result: bool,
}

impl State<'_> {
    fn merge(&mut self, other: &Self) -> bool {
        let mut changed = self.wrote_result && !other.wrote_result;
        let n = self.converted.len();
        self.converted
            .retain(|name, kind| other.converted.get(name) == Some(kind));
        changed |= n != self.converted.len();
        changed |= self.floats.merge(&other.floats);
        changed |= self.stack.merge(&other.stack);
        self.wrote_result &= other.wrote_result;
        self.regs.retain(|name, values| {
            let Some(more) = other.regs.get(name) else {
                changed = true;
                return false;
            };
            let old = values.len();
            values.extend(more);
            changed |= old != values.len();
            values.len() <= MAX_VALUES
        });
        changed
    }
}

struct Blocks<'a, F> {
    il: &'a LlilFunction,
    abi: AbiRegisters,
    callee_abi: F,
    leaders: BTreeSet<usize>,
}

impl<'a, F: Fn(u64, u64) -> Option<AbiRegisters>> Blocks<'a, F> {
    fn target(&self, id: usize) -> Option<usize> {
        let E::Const(addr) = self.il.exprs.get(id)? else {
            return None;
        };
        self.il
            .instructions
            .binary_search_by_key(addr, |i| i.address)
            .ok()
    }

    fn run<'s>(
        &self,
        start: usize,
        state: &mut State<'a>,
        mut record: Option<&mut Forwarding>,
        budget: &mut usize,
        signature: &impl Fn(u64) -> Option<&'s crate::types::FunctionSignature>,
    ) -> Option<[Option<usize>; 2]> {
        let layout = Layout::new(self.abi);
        let mut flag_result = false;
        for (i, inst) in self.il.instructions.iter().enumerate().skip(start) {
            if i != start && self.leaders.contains(&i) {
                return Some([Some(i), None]);
            }
            *budget = budget.checked_sub(1)?;
            // PUSH evaluates its source before changing SP, including push [esp+N].
            let pushed = match inst.stmts.as_slice() {
                [S::SetReg { dest, src }, S::Store { addr, value, .. }]
                    if dest == layout.sp && src == addr =>
                {
                    match self.il.exprs.get(*value)? {
                        E::Load { addr, size } if *size == layout.word => {
                            state.stack.load(layout, self.il, *addr, *size)
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            if let (Some(report), Some(values)) = (record.as_deref_mut(), &pushed) {
                report.note_stack_inputs(values, layout);
            }
            for (index, stmt) in inst.stmts.iter().enumerate() {
                let transfer = (inst.address, index);
                if let Some(report) = record.as_deref_mut() {
                    let load = match stmt {
                        S::SetReg { src, .. } => match self.il.exprs.get(*src)? {
                            E::Load { addr, .. } => Some(*addr),
                            _ => None,
                        },
                        S::Store { addr, .. } => Some(*addr),
                        _ => None,
                    };
                    if let Some(addr) = load
                        && let Some((base, _)) =
                            super::super::struct_inference::base_plus_offset(self.il, addr)
                        && let Some(values) = state.regs.get(base)
                    {
                        for value in values {
                            if let Value::Input(slot) = value {
                                report.reads.insert(*slot);
                            }
                        }
                    }
                }
                match stmt {
                    S::SetReg { dest, src } => {
                        let reg = layout.canonical(dest);
                        if matches!(self.abi.ret_reg, "rax" | "x0") {
                            let converted = state.assign_scalar(
                                self.abi,
                                self.il,
                                transfer,
                                dest,
                                *src,
                                record.as_deref_mut().map(|r| &mut r.floats),
                            );
                            state.converted.remove(&reg);
                            if let Some(kind) = converted {
                                state.converted.insert(reg.clone(), kind);
                            }
                        }
                        if self.abi.ret_reg == "x0"
                            && let Some(report) = record.as_deref_mut()
                            && let Some(saved) = state.stack.saved(self.il, *src)
                        {
                            report.restores.insert(transfer, saved);
                        }
                        let copy = state.assignment(layout, self.il, dest, &reg, *src);
                        if let Some(report) = record.as_deref_mut()
                            && let Some((values, true)) = &copy
                        {
                            report.note_stack_inputs(values, layout);
                            if inst.stmts.len() == 1 {
                                report.stack_loads.insert(inst.address, values.clone());
                            }
                        }
                        if let Some(report) = record.as_deref_mut()
                            && reg != layout.sp
                            && !matches!(reg.as_str(), "rbp" | "ebp" | "fp" | "x29")
                            && state.stack.is_stack_address(self.il, *src)
                        {
                            report.stack_address_taken = true;
                        }
                        state.stack.assign(layout, self.il, dest, &reg, *src);
                        if dest == "__flags" {
                            flag_result = false;
                        } else if reg == self.abi.ret_reg {
                            state.wrote_result = true;
                            flag_result = self.abi.ret_reg == "x0"
                                && matches!(inst.stmts.as_slice(), [.., S::SetReg {dest, ..}, S::SetReg {..}] if dest == "__flags");
                        } else if flag_result
                            && matches!(dest.as_str(), "d0" | "s0")
                            && let E::Float { operand, .. } = self.il.exprs.get(*src)?
                            && matches!(self.il.exprs.get(*operand)?, E::Select(_))
                            && state.floats.result().is_some()
                        {
                            // A later FCSEL into the floating return lane
                            // consumes the flags from the integer scratch result.
                            state.wrote_result = false;
                            flag_result = false;
                        }
                        state.regs.remove(reg.as_str());
                        if let Some((values, _)) = copy {
                            if let Some(report) = record.as_deref_mut()
                                && inst.stmts.len() == 1
                                && values.iter().all(|v| matches!(v, Value::Call { .. }))
                            {
                                report.copies.insert(inst.address, values.clone());
                            }
                            state.regs.insert(reg, values);
                        }
                    }
                    S::Call { target } => {
                        flag_result = false;
                        let site = inst.address;
                        let old = std::mem::take(&mut state.regs);
                        let old_fp = std::mem::take(&mut state.floats);
                        state.floats.clear();
                        state.converted.clear();
                        state.wrote_result = false;
                        if let E::Const(callee) = *self.il.exprs.get(*target)?
                            && let Some(out) = (self.callee_abi)(site, callee)
                        {
                            let known =
                                signature(callee).filter(|_| matches!(out.ret_reg, "rax" | "x0"));
                            if let Some(report) = record.as_deref_mut() {
                                if let Some(sig) = known
                                    && sig.parameters.iter().any(|p| {
                                        crate::analysis::abi::float_bits(&p.type_ref).is_some()
                                    })
                                {
                                    old_fp.arguments(
                                        self.abi,
                                        signature(self.il.entry),
                                        (site, callee, out, sig),
                                        (&old, &state.stack),
                                        &mut report.floats,
                                    );
                                } else {
                                    for (slot, &reg) in out.arg_regs.iter().enumerate() {
                                        if let Some(values) = old.get(reg) {
                                            report
                                                .arguments
                                                .insert((site, slot), (callee, values.clone()));
                                        }
                                    }
                                    let outgoing = Layout::new(out);
                                    for slot in out.arg_regs.len()..MAX_ARGUMENTS {
                                        if let Some((Stored::Integer(values), store, _)) =
                                            state.stack.outgoing(outgoing, slot)
                                        {
                                            report
                                                .arguments
                                                .insert((site, slot), (callee, values.clone()));
                                            report.stack_arguments.insert((site, slot), *store);
                                        }
                                    }
                                }
                            }
                            if let Some(bits) = known
                                .and_then(|sig| crate::analysis::abi::float_bits(&sig.return_type))
                            {
                                state.floats.returned(bits, site, callee);
                            } else {
                                state.regs.insert(
                                    out.ret_reg.into(),
                                    Values::from([Value::Call { site, callee }]),
                                );
                                state.wrote_result = true;
                            }
                        }
                        state.stack.after_call(layout);
                    }
                    S::Return => {
                        if let Some(report) = record {
                            if state.wrote_result
                                && let Some(&kind) = state.converted.get(self.abi.ret_reg)
                            {
                                report.floats.integer_exits.insert(kind);
                            } else {
                                report.floats.missing_integer_exit = true;
                            }
                            if let Some(lane) = state.floats.result()
                                && !state.wrote_result
                            {
                                report.floats.exits.insert(inst.address, lane);
                            } else {
                                report.floats.bad_exit = true;
                            }
                            if state.wrote_result
                                && let Some(values) = state.regs.get(self.abi.ret_reg)
                                && !values.iter().any(|v| matches!(v, Value::Integer { .. }))
                            {
                                if values.iter().all(|v| matches!(v, Value::Call { .. })) {
                                    report.call_exits.insert(inst.address);
                                } else if values.len() > 1
                                    && let Some(Value::Input(slot)) = values.first()
                                    && values
                                        .iter()
                                        .skip(1)
                                        .all(|v| matches!(v, Value::Call { .. }))
                                {
                                    report.mixed_exits.insert(inst.address, *slot);
                                }
                                report.results.extend(values);
                                report.incomplete |= report.results.len() > MAX_VALUES;
                            } else {
                                report.incomplete = true;
                            }
                        }
                        return Some([None, None]);
                    }
                    S::Jump { target } => return Some([Some(self.target(*target)?), None]),
                    S::BranchIf { cond, target } => {
                        state.branch_predicate(
                            self.abi,
                            self.il,
                            transfer,
                            *cond,
                            record.as_deref_mut().map(|r| &mut r.floats),
                        );
                        if i + 1 == self.il.instructions.len() {
                            return None;
                        }
                        return Some([Some(self.target(*target)?), Some(i + 1)]);
                    }
                    S::Unimplemented { .. } => {
                        *state = State::default();
                        state.floats.clear();
                        if let Some(report) = record.as_deref_mut() {
                            report.incomplete = true;
                        }
                    }
                    S::Store { addr, value, size } => {
                        let push = matches!(inst.stmts.first(), Some(S::SetReg{dest,src}) if dest==layout.sp && src==addr);
                        let values = match self.il.exprs.get(*value)? {
                            E::Reg(name) => state.register(layout, name, *size * 8),
                            E::Load { .. } if push => pushed.clone(),
                            _ => None,
                        };
                        if let Some(report) = record.as_deref_mut()
                            && let Some(v) = &values
                            && *size == layout.word
                            && inst.stmts.len() == 1
                            && state.stack.is_stack_address(self.il, *addr)
                        {
                            report.stack_stores.insert(inst.address, v.clone());
                        }
                        let stored = match self.il.exprs.get(*value)? {
                            E::Float { bits, operand } if *bits == size.saturating_mul(8) => state
                                .floats
                                .store(
                                    self.abi,
                                    self.il,
                                    *operand,
                                    *bits,
                                    transfer,
                                    record.as_deref_mut().map(|r| &mut r.floats),
                                )
                                .map(Stored::Float),
                            _ => values.map(Stored::Integer),
                        };
                        let paired = self.abi.ret_reg == "x0"
                            && matches!(
                                inst.stmts.as_slice(),
                                [S::Store { .. }, S::Store { .. }, ..]
                            )
                            && state.stack.private(self.il, *addr, *size);
                        if paired && let Some(report) = record.as_deref_mut() {
                            report.private_stores.insert(transfer);
                        }
                        let stored =
                            stored.or_else(|| (paired && *size == 8).then_some(Stored::Saved));
                        state.stack.store(
                            layout,
                            self.il,
                            *addr,
                            *size,
                            stored,
                            (!push).then_some(transfer),
                        );
                    }
                    S::Nop => {}
                }
            }
        }
        // A truncated function has a path with no observed return.
        if let Some(report) = record {
            report.floats.bad_exit = true;
            report.floats.missing_integer_exit = true;
            report.incomplete = true;
        }
        Some([None, None])
    }
}

/// Solve only reachable blocks. Do not retain provisional evidence from
/// the first trip around a loop if a backedge later kills its source.
pub(crate) fn forwarding<'s>(
    il: &LlilFunction,
    abi: AbiRegisters,
    callee_abi: impl Fn(u64, u64) -> Option<AbiRegisters>,
    signature: impl Fn(u64) -> Option<&'s crate::types::FunctionSignature>,
) -> Option<Forwarding> {
    let ins = &il.instructions;
    if ins.first()?.address != il.entry || ins.windows(2).any(|p| p[0].address >= p[1].address) {
        return None;
    }
    let mut blocks = Blocks {
        il,
        abi,
        callee_abi,
        leaders: BTreeSet::from([0]),
    };
    for (i, inst) in ins.iter().enumerate() {
        for stmt in &inst.stmts {
            if let S::BranchIf { target, .. } | S::Jump { target } = stmt {
                if let Some(to) = blocks.target(*target) {
                    blocks.leaders.insert(to);
                }
                blocks.leaders.insert(i + 1);
            }
        }
    }
    if blocks.leaders.len() > 1024 {
        return None;
    }
    let mut budget = 65536;
    let mut report = Forwarding::default();
    let mut initial = State {
        stack: Stack::entry(Layout::new(abi)),
        ..Default::default()
    };
    for (slot, &reg) in abi.arg_regs.iter().enumerate() {
        initial
            .regs
            .insert(reg.into(), Values::from([Value::Input(slot)]));
    }
    if blocks.leaders.len() == 1 {
        blocks.run(0, &mut initial, Some(&mut report), &mut budget, &signature)?;
    } else {
        let mut states = BTreeMap::from([(0, initial)]);
        let mut pending = VecDeque::from([0]);
        let mut queued = BTreeSet::from([0]);
        while let Some(i) = pending.pop_front() {
            queued.remove(&i);
            let mut state = states.get(&i)?.clone();
            for next in blocks
                .run(i, &mut state, None, &mut budget, &signature)?
                .into_iter()
                .flatten()
            {
                let changed = if let Some(existing) = states.get_mut(&next) {
                    existing.merge(&state)
                } else {
                    states.insert(next, state.clone());
                    true
                };
                if changed && queued.insert(next) {
                    pending.push_back(next);
                }
            }
        }
        for (i, mut state) in states {
            blocks.run(i, &mut state, Some(&mut report), &mut budget, &signature)?;
        }
    }
    if abi.ret_reg == "x0" {
        report.floats.guarded_result(il, abi);
    }
    report.floats.finish_predicates(|slot| {
        abi.ret_reg == "x0"
            && report
                .arguments
                .iter()
                .any(|(&(_, index), (callee, values))| {
                    values.len() == 1
                        && values.contains(&Value::Input(slot))
                        && signature(*callee)
                            .and_then(|sig| sig.parameters.get(index))
                            .is_some_and(|p| super::signatures::register_type(&p.type_ref))
                })
    });
    if report.incomplete {
        report.results.clear();
        report.call_exits.clear();
        report.mixed_exits.clear();
    }
    Some(report)
}
