//! Conservative stack-slot reuse. Only offer a split at an independent
//! overwrite with a known set of reads before the next overwrite.
use super::{
    hlil::{HlilExpr as E, HlilStmt as S},
    mlil::{MlilExpr, MlilFunction, MlilStmt},
    structuring::DecompileInfo,
};
use crate::{
    analysis::stack::{StackBase, StackVariable, recover_stack_variables},
    arch::Architecture,
    disasm::Instruction,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackLifetime {
    pub base: StackBase,
    pub offset: i64,
    pub width: u64,
    pub original: String,
    pub definition: u64,
    pub reads: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackSplit {
    pub lifetime: StackLifetime,
    pub name: String,
    pub signed: bool,
}

impl StackSplit {
    pub fn type_name(&self) -> String {
        format!(
            "{}int{}_t",
            if self.signed { "" } else { "u" },
            self.lifetime.width.saturating_mul(8)
        )
    }
}

#[derive(Default)]
pub(crate) struct Review<'a> {
    pub splits: &'a [StackSplit],
    pub candidates: Option<&'a mut Vec<StackLifetime>>,
}

// Return false for address-taking and expressions we cannot prove safe.
fn visit(e: &mut E, f: &mut impl FnMut(&mut String)) -> bool {
    match e {
        E::Var(name) => {
            f(name);
            true
        }
        E::Global(..) | E::Const(_) => true,
        E::Cast { operand, .. } | E::UnaryOp { operand, .. } => visit(operand, f),
        E::Select(args) => args.iter_mut().all(|arg| visit(arg, f)),
        E::BinOp { left, right, .. } => visit(left, f) && visit(right, f),
        E::Call { target, args } => visit(target, f) && args.iter_mut().all(|arg| visit(arg, f)),
        E::Deref { .. }
        | E::AddrOf(_)
        | E::FieldAccess { .. }
        | E::ArrayAccess { .. }
        | E::VectorOp { .. } => false,
    }
}

fn walk(
    stmts: &mut [S],
    f: &mut impl FnMut(Option<u64>, Option<&mut String>, &mut E) -> bool,
) -> bool {
    stmts.iter_mut().all(|s| {
        let site = s.origins().first().copied();
        match s.statement_mut() {
            S::Assign {
                dest: E::Var(name),
                src,
            } => f(site, Some(name), src),
            S::Expr(e) | S::Return(Some(e)) => f(site, None, e),
            S::If {
                cond,
                then_body,
                else_body,
            } => f(site, None, cond) && walk(then_body, f) && walk(else_body, f),
            S::While { cond, body } | S::DoWhile { cond, body } => {
                f(site, None, cond) && walk(body, f)
            }
            S::For {
                init,
                cond,
                update,
                body,
            } => {
                walk(std::slice::from_mut(init.as_mut()), f)
                    && f(site, None, cond)
                    && walk(std::slice::from_mut(update.as_mut()), f)
                    && walk(body, f)
            }
            S::Block(body) => walk(body, f),
            S::Break | S::Continue | S::Label(_) | S::Goto(_) | S::Comment(_) | S::Return(None) => {
                true
            }
            _ => false,
        }
    })
}

type Edges = [Option<usize>; 2];

fn successors(il: &MlilFunction) -> Option<Vec<Edges>> {
    let ins = &il.instructions;
    let mut edges = Vec::with_capacity(ins.len());
    for (i, inst) in ins.iter().enumerate() {
        let mut next = [(i + 1 < ins.len()).then_some(i + 1), None];
        for s in &inst.stmts {
            match s {
                MlilStmt::BranchIf { target, .. } | MlilStmt::Jump { target } => {
                    let MlilExpr::Const(a) = target else {
                        return None;
                    };
                    if next[1].is_some() {
                        return None;
                    }
                    next[1] = Some(ins.binary_search_by_key(a, |j| j.address).ok()?);
                    if matches!(s, MlilStmt::Jump { .. }) {
                        next[0] = None;
                    }
                }
                MlilStmt::Return => next[0] = None,
                MlilStmt::Unimplemented { .. } => return None,
                _ => {}
            }
        }
        edges.push(next);
    }
    Some(edges)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Incoming {
    // None includes a join of different definitions or the virtual entry edge.
    definition: Option<usize>,
    prior_read: bool,
}

fn lifetimes(
    slot: &StackVariable,
    accesses: &BTreeMap<usize, Access>,
    edges: &[Edges],
    il: &MlilFunction,
) -> Option<Vec<StackLifetime>> {
    let mut incoming = vec![None; edges.len()];
    *incoming.first_mut()? = Some(Incoming::default());
    let mut queue = std::collections::VecDeque::from([0]);
    while let Some(i) = queue.pop_front() {
        let mut state = incoming[i]?;
        match accesses.get(&i) {
            Some(Access::Write) => state.definition = Some(i),
            Some(Access::Read) => state.prior_read = true,
            None => {}
        }
        for &j in edges[i].iter().flatten() {
            let merged = match incoming[j] {
                None => state,
                Some(prev) => Incoming {
                    definition: prev.definition.filter(|&d| Some(d) == state.definition),
                    prior_read: prev.prior_read && state.prior_read,
                },
            };
            if incoming[j] != Some(merged) {
                incoming[j] = Some(merged);
                queue.push_back(j);
            }
        }
    }
    // Only inspect reads after the loop backedges have reached a fixed point.
    let mut uses = BTreeMap::<usize, Vec<u64>>::new();
    for (&i, &access) in accesses {
        if access == Access::Read {
            let def = incoming[i]?.definition?;
            uses.entry(def)
                .or_default()
                .push(il.instructions[i].address);
        }
    }
    Some(
        uses.into_iter()
            .filter(|(i, _)| incoming[*i].is_some_and(|s| s.prior_read))
            .map(|(i, reads)| StackLifetime {
                base: slot.base,
                offset: slot.offset,
                width: slot.size,
                original: slot.name.clone(),
                definition: il.instructions[i].address,
                reads,
            })
            .collect(),
    )
}

impl Review<'_> {
    pub fn apply(
        self,
        stmts: &mut [S],
        info: &mut DecompileInfo,
        slots: &HashMap<(StackBase, i64), StackVariable>,
        mlil: &MlilFunction,
        insns: &[Instruction],
        arch: Architecture,
    ) {
        if (self.splits.is_empty() && self.candidates.is_none()) || slots.is_empty() {
            return;
        }
        let Some(edges) = successors(mlil) else {
            return;
        };
        let mut eligible = HashMap::new();
        for v in slots.values() {
            if v.debug_type.is_none()
                && v.name.starts_with("var_")
                && matches!(v.size, 1 | 2 | 4 | 8)
            {
                eligible.insert(v.name.clone(), v);
            }
        }
        // Reject mixed-width or overlapping locations, including reads removed
        // by optimization. Do not equate an SP slot with an FP slot.
        let mut ordered: Vec<_> = slots.values().collect();
        ordered.sort_by_key(|v| (v.base, v.offset));
        let mut widest = None::<&StackVariable>;
        for b in ordered {
            if let Some(a) = widest
                && a.base == b.base
                && a.offset.abs_diff(b.offset) < a.size
            {
                eligible.remove(&a.name);
                eligible.remove(&b.name);
                if a.size - a.offset.abs_diff(b.offset) >= b.size {
                    continue;
                }
            }
            widest = Some(b);
        }
        let mut locations = HashSet::new();
        for ins in insns {
            if matches!(ins.mnemonic.as_str(), "lea" | "adr") && ins.op_str.contains('[') {
                return;
            }
            for access in recover_stack_variables(std::slice::from_ref(ins), arch) {
                locations.insert((ins.address, access.base, access.offset));
                if let Some(slot) = slots.get(&(access.base, access.offset))
                    && slot.size != access.size
                {
                    eligible.remove(&slot.name);
                }
            }
        }
        let mut names: HashSet<_> = info
            .locals
            .iter()
            .chain(&info.params)
            .map(|p| p.1.clone())
            .collect();
        let mut by_slot = BTreeMap::<String, BTreeMap<usize, Access>>::new();
        if !walk(stmts, &mut |site, dest, src| {
            let index = site.and_then(|a| {
                mlil.instructions
                    .binary_search_by_key(&a, |i| i.address)
                    .ok()
            });
            let mut record = |n: &mut String, access| {
                names.insert(n.clone());
                let Some(slot) = eligible.get(n) else { return };
                // Structuring can move an operand into a synthetic condition.
                // Only trust the site when the machine instruction agrees.
                let Some(i) = index.filter(|&i| {
                    locations.contains(&(mlil.instructions[i].address, slot.base, slot.offset))
                }) else {
                    eligible.remove(n);
                    return;
                };
                let old = by_slot.entry(n.clone()).or_default().insert(i, access);
                if old.is_some() && (old != Some(access) || access == Access::Write) {
                    eligible.remove(n);
                }
            };
            if !visit(src, &mut |n| record(n, Access::Read)) {
                return false;
            }
            if let Some(n) = dest {
                record(n, Access::Write)
            }
            true
        }) || edges.len().saturating_mul(by_slot.len()) > 1_000_000
        {
            return;
        }
        let mut available = vec![];
        for (name, accesses) in by_slot {
            if let Some(slot) = eligible.get(&name)
                && let Some(lives) = lifetimes(slot, &accesses, &edges, mlil)
            {
                available.extend(lives);
            }
        }
        let mut replacements = HashMap::new();
        for split in self.splits {
            let l = &split.lifetime;
            if !available.contains(l) || !names.insert(split.name.clone()) {
                continue;
            }
            info.locals.push((split.type_name(), split.name.clone()));
            for site in std::iter::once(&l.definition).chain(&l.reads) {
                replacements.insert((*site, l.original.as_str()), &split.name);
            }
        }
        if let Some(out) = self.candidates {
            *out = available;
        }
        if replacements.is_empty() {
            return;
        }
        walk(stmts, &mut |site, dest, src| {
            let Some(site) = site else { return true };
            let mut rename = |name: &mut String| {
                if let Some(new) = replacements.get(&(site, name.as_str())) {
                    name.clone_from(new);
                }
            };
            if let Some(n) = dest {
                rename(n);
            }
            visit(src, &mut rename)
        });
    }
}
