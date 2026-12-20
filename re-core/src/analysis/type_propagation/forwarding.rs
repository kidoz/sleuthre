//! Full-width register provenance before MLIL canonicalizes subregisters.
//! Keep a register only when every reachable predecessor supplies a value.
use super::AbiRegisters;
use crate::il::llil::{LlilExpr as E, LlilFunction, LlilStmt as S};
use crate::il::mlil::canonical_register;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Value {
    Input(usize),
    Call { site: u64, callee: u64 },
}

type Values = BTreeSet<Value>;
const MAX_VALUES: usize = 16;

#[derive(Default)]
pub(crate) struct Forwarding {
    pub reads: BTreeSet<usize>,
    /// (call instruction, argument position) -> (callee, alternatives).
    pub arguments: BTreeMap<(u64, usize), (u64, Values)>,
    pub results: Values,
    pub call_exits: BTreeSet<u64>,
    pub mixed_exits: BTreeMap<u64, usize>,
    pub copies: BTreeMap<u64, Values>,
    incomplete: bool,
}

#[derive(Clone, Default)]
struct State<'a> {
    regs: HashMap<&'a str, Values>,
    // x0 is also the first incoming argument. A bare ret is insufficient.
    wrote_result: bool,
}

impl State<'_> {
    fn merge(&mut self, other: &Self) -> bool {
        let mut changed = self.wrote_result && !other.wrote_result;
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

    fn run(
        &self,
        start: usize,
        state: &mut State<'a>,
        mut record: Option<&mut Forwarding>,
        budget: &mut usize,
    ) -> Option<[Option<usize>; 2]> {
        for (i, inst) in self.il.instructions.iter().enumerate().skip(start) {
            if i != start && self.leaders.contains(&i) {
                return Some([Some(i), None]);
            }
            *budget = budget.checked_sub(1)?;
            for stmt in &inst.stmts {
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
                        let reg = canonical_register(dest);
                        let copy = match self.il.exprs.get(*src)? {
                            E::Reg(from) if reg == *dest => state.regs.get(from.as_str()).cloned(),
                            _ => None,
                        };
                        state.regs.remove(reg.as_str());
                        if let Some(values) = copy {
                            if let Some(report) = record.as_deref_mut()
                                && inst.stmts.len() == 1
                                && values.iter().all(|v| matches!(v, Value::Call { .. }))
                            {
                                report.copies.insert(inst.address, values.clone());
                            }
                            state.regs.insert(dest, values);
                        }
                        state.wrote_result |= reg == self.abi.ret_reg;
                    }
                    S::Call { target } => {
                        let site = inst.address;
                        let old = std::mem::take(state);
                        if let E::Const(callee) = *self.il.exprs.get(*target)?
                            && let Some(out) = (self.callee_abi)(site, callee)
                        {
                            if let Some(report) = record.as_deref_mut() {
                                for (slot, &reg) in out.arg_regs.iter().enumerate() {
                                    if let Some(values) = old.regs.get(reg) {
                                        report
                                            .arguments
                                            .insert((site, slot), (callee, values.clone()));
                                    }
                                }
                            }
                            state
                                .regs
                                .insert(out.ret_reg, Values::from([Value::Call { site, callee }]));
                            state.wrote_result = true;
                        }
                    }
                    S::Return => {
                        if let Some(report) = record {
                            if state.wrote_result
                                && let Some(values) = state.regs.get(self.abi.ret_reg)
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
                    S::BranchIf { target, .. } => {
                        if i + 1 == self.il.instructions.len() {
                            return None;
                        }
                        return Some([Some(self.target(*target)?), Some(i + 1)]);
                    }
                    S::Unimplemented { .. } => {
                        *state = State::default();
                        if let Some(report) = record.as_deref_mut() {
                            report.incomplete = true;
                        }
                    }
                    S::Store { .. } | S::Nop => {}
                }
            }
        }
        // A truncated function has a path with no observed return.
        if let Some(report) = record {
            report.incomplete = true;
        }
        Some([None, None])
    }
}

/// Solve only reachable blocks. Do not retain provisional evidence from
/// the first trip around a loop if a backedge later kills its source.
pub(crate) fn forwarding(
    il: &LlilFunction,
    abi: AbiRegisters,
    callee_abi: impl Fn(u64, u64) -> Option<AbiRegisters>,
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
    let mut initial = State::default();
    for (slot, &reg) in abi.arg_regs.iter().enumerate() {
        initial.regs.insert(reg, Values::from([Value::Input(slot)]));
    }
    if blocks.leaders.len() == 1 {
        blocks.run(0, &mut initial, Some(&mut report), &mut budget)?;
    } else {
        let mut states = BTreeMap::from([(0, initial)]);
        let mut pending = VecDeque::from([0]);
        let mut queued = BTreeSet::from([0]);
        while let Some(i) = pending.pop_front() {
            queued.remove(&i);
            let mut state = states.get(&i)?.clone();
            for next in blocks
                .run(i, &mut state, None, &mut budget)?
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
            blocks.run(i, &mut state, Some(&mut report), &mut budget)?;
        }
    }
    if report.incomplete {
        report.results.clear();
        report.call_exits.clear();
        report.mixed_exits.clear();
    }
    Some(report)
}
