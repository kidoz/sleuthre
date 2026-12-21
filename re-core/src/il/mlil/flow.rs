//! Register SSA over direct control flow. Phi inputs retain their predecessor
//! block addresses. None denotes the virtual edge into the function.
use super::*;
use std::collections::{BTreeSet, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhiNode {
    pub address: u64,
    pub result: SsaVar,
    pub incoming: Vec<(Option<u64>, SsaVar)>,
}

#[derive(Default, Debug)]
pub struct FlowSsa {
    pub phis: Vec<PhiNode>,
    pub conservative: bool,
    returns: Vec<HashMap<String, u32>>,
}

type State = HashMap<String, u32>;
fn transfer(stmt: &MlilStmt, state: &mut State) {
    match stmt {
        MlilStmt::Assign { dest, .. } => {
            state.insert(dest.name.clone(), dest.version);
        }
        MlilStmt::Call { .. } | MlilStmt::Unimplemented { .. } => state.clear(),
        _ => {}
    }
}

/// Number the real definitions first. A synthetic version per (block, register)
/// stays stable while loop backedges converge. Fall back to block-local facts
/// on unresolved jumps or excessive state rather than guessing predecessors.
pub fn build_flow_ssa(func: &mut MlilFunction) -> FlowSsa {
    version_defs_and_uses(func);
    let fallback = || FlowSsa {
        conservative: true,
        ..Default::default()
    };
    let ins = &func.instructions;
    if ins.is_empty() {
        return FlowSsa::default();
    }
    let mut starts = BTreeSet::from([0]);
    let mut names = BTreeSet::new();
    let mut max_version = 0;
    for (i, inst) in ins.iter().enumerate() {
        for stmt in &inst.stmts {
            match stmt {
                MlilStmt::Assign { dest, .. } => {
                    names.insert(dest.name.clone());
                    max_version = max_version.max(dest.version);
                }
                MlilStmt::Jump { target } | MlilStmt::BranchIf { target, .. } => {
                    let MlilExpr::Const(a) = target else {
                        return fallback();
                    };
                    if let Ok(index) = ins.binary_search_by_key(a, |i| i.address) {
                        starts.insert(index);
                    }
                    starts.insert(i + 1);
                }
                MlilStmt::Return => {
                    starts.insert(i + 1);
                }
                _ => {}
            }
        }
    }
    starts.insert(ins.len());
    let starts: Vec<_> = starts.into_iter().collect();
    let count = starts.len() - 1;
    if count == 1
        && !ins.last().is_some_and(|i| {
            i.stmts
                .iter()
                .any(|s| matches!(s, MlilStmt::BranchIf { .. } | MlilStmt::Jump { .. }))
        })
    {
        return FlowSsa::default();
    }
    if count.saturating_mul(names.len().max(1)) > 131072 {
        return fallback();
    }
    let mut preds = vec![Vec::new(); count];
    for b in 0..count {
        let last = &ins[starts[b + 1] - 1];
        let mut falls = true;
        for stmt in &last.stmts {
            match stmt {
                MlilStmt::Jump {
                    target: MlilExpr::Const(a),
                }
                | MlilStmt::BranchIf {
                    target: MlilExpr::Const(a),
                    ..
                } => {
                    if let Ok(to) = starts[..count].binary_search_by_key(a, |&i| ins[i].address) {
                        preds[to].push(b);
                    }
                    falls = matches!(stmt, MlilStmt::BranchIf { .. });
                }
                MlilStmt::Return => falls = false,
                _ => {}
            }
        }
        if falls && b + 1 < count && preds[b + 1].last() != Some(&b) {
            preds[b + 1].push(b);
        }
    }
    let mut entry = vec![State::new(); count];
    let mut exit = vec![None::<State>; count];
    let phi = |b: usize| max_version + 1 + b as u32;
    let mut converged = false;
    for _ in 0..32 {
        let mut changed = false;
        for b in 0..count {
            let mut sources = preds[b].iter().filter_map(|&p| exit[p].as_ref());
            let mut state = if b == 0 {
                State::new()
            } else if let Some(first) = sources.next() {
                first.clone()
            } else {
                continue;
            };
            for source in sources {
                for name in &names {
                    if source.get(name) != state.get(name) {
                        state.insert(name.clone(), phi(b));
                    }
                }
            }
            entry[b].clone_from(&state);
            for i in &ins[starts[b]..starts[b + 1]] {
                for stmt in &i.stmts {
                    transfer(stmt, &mut state);
                }
            }
            if exit[b].as_ref() != Some(&state) {
                exit[b] = Some(state);
                changed = true;
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    if !converged {
        return fallback();
    }
    let mut result = FlowSsa::default();
    for b in 0..count {
        let mut state = std::mem::take(&mut entry[b]);
        for name in &names {
            if state.get(name) != Some(&phi(b)) {
                continue;
            }
            let var = |version| SsaVar {
                name: name.clone(),
                version,
            };
            let mut incoming = vec![];
            if b == 0 {
                incoming.push((None, var(VER_UNKNOWN)));
            }
            for &p in &preds[b] {
                if let Some(out) = &exit[p] {
                    incoming.push((
                        Some(func.instructions[starts[p]].address),
                        var(out.get(name).copied().unwrap_or(VER_UNKNOWN)),
                    ));
                }
            }
            result.phis.push(PhiNode {
                address: func.instructions[starts[b]].address,
                result: var(phi(b)),
                incoming,
            });
        }
        for inst in &mut func.instructions[starts[b]..starts[b + 1]] {
            for stmt in &mut inst.stmts {
                for_each_use_expr_mut(stmt, |e| rename_uses(e, &state));
                if matches!(stmt, MlilStmt::Return) {
                    result.returns.push(state.clone());
                }
                transfer(stmt, &mut state);
            }
        }
    }
    result
}

impl FlowSsa {
    /// Lower register phis to a shared mutable C variable *after* propagation.
    /// The incoming assignments already occur on their respective paths.
    pub(crate) fn lower(&self, func: &mut MlilFunction) {
        if self.phis.is_empty() {
            return;
        }
        let names: HashSet<_> = self.phis.iter().map(|p| &p.result.name).collect();
        let mut aliases = HashMap::new();
        let mut alias = |v: &SsaVar| {
            if v.version != 0 && names.contains(&v.name) {
                aliases.insert(
                    v.clone(),
                    MlilExpr::Var(SsaVar {
                        name: v.name.clone(),
                        version: 0,
                    }),
                );
            }
        };
        for p in &self.phis {
            alias(&p.result);
        }
        for i in &mut func.instructions {
            for stmt in &mut i.stmts {
                if let MlilStmt::Assign { dest, .. } = stmt
                    && names.contains(&dest.name)
                {
                    alias(dest);
                    dest.version = 0;
                }
            }
        }
        for i in &mut func.instructions {
            for stmt in &mut i.stmts {
                for_each_use_expr_mut(stmt, |e| substitute_values(e, &aliases, &mut false));
            }
        }
    }

    /// Keep a real snapshot when phi lowering will coalesce the old
    /// register and the arithmetic result into one mutable variable.
    pub(crate) fn protect_flag_inputs(&self, func: &mut MlilFunction) {
        if self.phis.is_empty() {
            return;
        }
        let joined: HashSet<_> = self.phis.iter().map(|p| &p.result.name).collect();
        for inst in &mut func.instructions {
            if let Some((dest, bits)) = inst.flag_result()
                && joined.contains(&dest.name)
                && inst.stmts.len() == 3
                && let MlilStmt::Assign { src, .. } = &mut inst.stmts[0]
            {
                *src = MlilExpr::Cast {
                    bits,
                    signed: false,
                    operand: Box::new(src.clone()),
                };
            }
        }
    }

    /// An ALU instruction may define a dead word even when NZCV is live.
    /// Use the reaching X0 definition at each RET in fully resolved leaves.
    pub(crate) fn recover_flag_results(&self, func: &mut MlilFunction, integer_return: bool) {
        if self.conservative
            || !self.phis.is_empty()
            || !func.instructions.iter().any(|i| i.flag_result().is_some())
        {
            return;
        }
        let mut last = VER_UNKNOWN;
        let mut returns = self.returns.iter();
        let mut exits = HashMap::new();
        let mut results = HashSet::new();
        for inst in &func.instructions {
            if let Some((dest, _)) = inst.flag_result()
                && dest.name == "x0"
            {
                results.insert(dest.version);
            }
            for stmt in &inst.stmts {
                match stmt {
                    MlilStmt::Assign { dest, .. } if dest.name == "x0" => last = dest.version,
                    MlilStmt::Call { .. } | MlilStmt::Unimplemented { .. } => return,
                    MlilStmt::Jump { target } | MlilStmt::BranchIf { target, .. } => {
                        let MlilExpr::Const(target) = target else {
                            return;
                        };
                        if func
                            .instructions
                            .binary_search_by_key(target, |i| i.address)
                            .is_err()
                        {
                            return;
                        }
                    }
                    MlilStmt::Return => {
                        // Straight-line leaves skip flow analysis.
                        let version = returns
                            .next()
                            .map_or(last, |s| s.get("x0").copied().unwrap_or(VER_UNKNOWN));
                        exits.insert(inst.address, version);
                    }
                    _ => {}
                }
            }
        }
        if exits.is_empty() {
            return;
        }
        let mut live = HashSet::new();
        for inst in &mut func.instructions {
            for stmt in &mut inst.stmts {
                for_each_use_expr_mut(stmt, |e| collect_ssavars_in_expr(e, &mut live));
            }
            if integer_return
                && let Some(&version) = exits.get(&inst.address)
                && results.contains(&version)
            {
                let dest = SsaVar {
                    name: "x0".into(),
                    version,
                };
                live.insert(dest.clone());
                // Bind a non-adjacent result at its own exit. The ordinary
                // return folding pass consumes this copy.
                if !self.returns.is_empty() && matches!(inst.stmts.as_slice(), [MlilStmt::Return]) {
                    inst.stmts.insert(
                        0,
                        MlilStmt::Assign {
                            src: MlilExpr::Var(dest.clone()),
                            dest,
                        },
                    );
                }
            }
        }
        for inst in &mut func.instructions {
            if let Some((dest, _)) = inst.flag_result()
                && !live.contains(dest)
            {
                inst.stmts.pop();
            }
        }
    }

    pub(crate) fn joined_return(&self, reg: &str) -> bool {
        let [ret] = self.returns.as_slice() else {
            return false;
        };
        let Some(&v) = ret.get(reg) else { return false };
        self.phis
            .iter()
            .any(|p| p.result.name == reg && p.result.version == v)
            && self
                .phis
                .iter()
                .filter(|p| p.result.name == reg)
                .all(|p| p.incoming.iter().all(|(_, v)| v.version != VER_UNKNOWN))
    }
}
