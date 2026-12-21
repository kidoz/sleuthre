//! Operand positions follow the expression tree, never a search for a rendered
//! literal. Two identical constants can therefore point to different instructions.
use super::mlil::{FlowSsa, MlilExpr, MlilFunction, MlilStmt, SsaVar};
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct Expressions {
    pub parameter_names: HashMap<String, String>,
    pub sites: HashMap<(u64, u64), Vec<u64>>,
    pub folds: HashMap<u64, (u64, super::hlil::Calculation)>,
}

impl Expressions {
    pub fn collect(func: &MlilFunction, flow: &FlowSsa) -> Self {
        let mut defs = HashMap::<SsaVar, Vec<u64>>::new();
        for inst in &func.instructions {
            for stmt in &inst.stmts {
                if let MlilStmt::Assign { dest, .. } = stmt
                    && !matches!(dest.name.as_str(), "rsp" | "sp" | "rbp" | "bp")
                {
                    defs.insert(dest.clone(), vec![inst.address]);
                }
            }
        }
        for phi in &flow.phis {
            let mut addrs: Vec<_> = phi
                .incoming
                .iter()
                .filter_map(|(_, v)| defs.get(v))
                .flatten()
                .copied()
                .take(32)
                .collect();
            addrs.sort_unstable();
            addrs.dedup();
            if !addrs.is_empty() {
                defs.insert(phi.result.clone(), addrs);
            }
        }
        let mut out = Self::default();
        let mut flags = None;
        for inst in &func.instructions {
            let site = inst.address;
            for stmt in &inst.stmts {
                match stmt {
                    MlilStmt::Assign { dest, .. } if dest.name == "__flags" => flags = Some(site),
                    MlilStmt::Assign { dest, src }
                        if !dest.name.starts_with("__") && !dest.name.starts_with("flag_") =>
                    {
                        out.track(site, 1, src, &defs)
                    }
                    MlilStmt::Store { value, .. } => out.track(site, 1, value, &defs),
                    MlilStmt::BranchIf { cond, .. } => {
                        if matches!(cond, MlilExpr::BinOp { .. })
                            && let Some(a) = flags.take()
                        {
                            out.sites.insert((site, 1), vec![a]);
                        }
                        out.track(site, 1, cond, &defs);
                    }
                    MlilStmt::Jump { .. }
                    | MlilStmt::Call { .. }
                    | MlilStmt::Return
                    | MlilStmt::Unimplemented { .. } => flags = None,
                    _ => {}
                }
            }
        }
        out
    }

    fn track(&mut self, site: u64, path: u64, e: &MlilExpr, defs: &HashMap<SsaVar, Vec<u64>>) {
        if path >= 1 << 62 {
            return;
        }
        match e {
            MlilExpr::Var(v) => {
                if let Some(addrs) = defs.get(v) {
                    self.sites.insert((site, path), addrs.clone());
                }
            }
            MlilExpr::Select(args) => {
                self.track(site, path * 2, &args[0], defs);
                self.track(site, path * 4 + 2, &args[1], defs);
                self.track(site, path * 4 + 3, &args[2], defs);
                self.merge_children(site, path * 2 + 1);
            }
            MlilExpr::BinOp { left, right, .. } => {
                self.track(site, path * 2, left, defs);
                self.track(site, path * 2 + 1, right, defs);
            }
            MlilExpr::Load { addr, .. }
            | MlilExpr::Cast { operand: addr, .. }
            | MlilExpr::UnaryOp { operand: addr, .. } => self.track(site, path * 2, addr, defs),
            _ => {}
        }
        self.merge_children(site, path);
    }

    fn merge_children(&mut self, site: u64, path: u64) {
        // Folding can replace this entire subtree with a literal. Retain the
        // contributing definitions on the parent even if its children vanish.
        for child in [path * 2, path * 2 + 1] {
            if let Some(inputs) = self.sites.get(&(site, child)).cloned() {
                let parents = self.sites.entry((site, path)).or_default();
                parents.extend(inputs);
                parents.sort_unstable();
                parents.dedup();
                parents.truncate(32);
            }
        }
    }
}

/// Flags and memory addresses can share the instruction with a folded
/// result. Only the displayed assignment's own operands can explain it.
pub(super) fn calculation(stmt: &MlilStmt) -> Option<super::hlil::Calculation> {
    let source = match stmt {
        MlilStmt::Assign { dest, src }
            if !dest.name.starts_with("__") && !dest.name.starts_with("flag_") =>
        {
            src
        }
        MlilStmt::Store { value, .. } => value,
        _ => return None,
    };
    let MlilExpr::BinOp { op, left, right } = source else {
        return None;
    };
    let (MlilExpr::Const(left), MlilExpr::Const(right)) = (left.as_ref(), right.as_ref()) else {
        return None;
    };
    Some(super::hlil::Calculation::Folded {
        op: *op,
        left: *left,
        right: *right,
    })
}
