//! Straight-line register forwarding and per-slot signature evidence.
use super::{AbiRegisters, Endpoint, FunctionSignature, FunctionTypeInfo, TypePropagator};
use crate::il::llil::{LlilExpr as E, LlilFunction, LlilStmt as S};
use crate::il::mlil::canonical_register;
use crate::types::{FunctionParameter, PrimitiveType, SignatureSource, TypeRef};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use Endpoint::{Parameter, Return};

/// A concrete source for a type at the time of analysis. None denotes a
/// reviewed layout for source and a return value for parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureAnchor {
    pub function: u64,
    pub parameter: Option<usize>,
    pub source: Option<SignatureSource>,
    pub type_name: String,
}

/// One inferred or disputed slot. Scores rank evidence, not probabilities.
/// Only two witnesses are needed to explain a conflict of any size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEvidence {
    pub parameter: Option<usize>,
    pub confidence: u8,
    pub transfers: usize,
    pub sources: usize,
    pub anchor: SignatureAnchor,
    pub conflict: Option<SignatureAnchor>,
    pub applied: bool,
}

impl Endpoint {
    fn slot(self) -> (u64, Option<usize>) {
        match self {
            Return(addr) => (addr, None),
            Parameter(addr, i) => (addr, Some(i)),
        }
    }

    fn known<'a>(self, seeds: &BTreeMap<u64, &'a FunctionSignature>) -> Option<&'a TypeRef> {
        match self {
            Return(addr) => Some(&seeds.get(&addr)?.return_type),
            Parameter(addr, i) => Some(&seeds.get(&addr)?.parameters.get(i)?.type_ref),
        }
    }

    fn usable(self, seeds: &BTreeMap<u64, &FunctionSignature>) -> bool {
        let (addr, slot) = self.slot();
        if slot.is_some_and(|i| i >= 8) {
            return false;
        }
        let Some(sig) = seeds.get(&addr) else {
            return true;
        };
        // Floating-point arguments can shift the integer register sequence.
        // Do not assume a register for variadic extras or missing slots.
        match slot {
            Some(i) => sig
                .parameters
                .get(..=i)
                .is_some_and(|params| params.iter().all(|p| register_type(&p.type_ref))),
            None => register_type(&sig.return_type),
        }
    }
}

pub(crate) fn register_type(mut ty: &TypeRef) -> bool {
    while let TypeRef::Const(t) | TypeRef::Volatile(t) = ty {
        ty = t;
    }
    !matches!(
        ty,
        TypeRef::Primitive(PrimitiveType::Void | PrimitiveType::F32 | PrimitiveType::F64)
            | TypeRef::Array { .. }
    )
}

/// Capture full-width copies before MLIL canonicalizes subregisters.
#[derive(Default)]
pub(in crate::analysis) struct SignatureFlow {
    pub(super) reads: BTreeSet<Endpoint>,
    pub(super) forwards: Vec<(Endpoint, Endpoint)>,
    pub(super) returns: Vec<(Endpoint, Endpoint)>,
}

impl SignatureFlow {
    pub(in crate::analysis) fn inspect(
        &mut self,
        il: &LlilFunction,
        entry: u64,
        abi: AbiRegisters,
        callee_abi: impl Fn(u64, u64) -> Option<AbiRegisters>,
    ) {
        let mut origins: HashMap<&str, Endpoint> = abi
            .arg_regs
            .iter()
            .enumerate()
            .map(|(i, &r)| (r, Parameter(entry, i)))
            .collect();
        // On AArch64 x0 is also the first argument. A bare ret is not
        // evidence that the function intentionally returned that argument.
        let mut wrote_result = false;
        for inst in &il.instructions {
            for stmt in &inst.stmts {
                let mut read = |addr| {
                    if let Some((base, _)) =
                        crate::analysis::struct_inference::base_plus_offset(il, addr)
                        && let Some(&node @ Parameter(..)) = origins.get(base)
                    {
                        self.reads.insert(node);
                    }
                };
                match stmt {
                    S::SetReg { dest, src } => {
                        if let E::Load { addr, .. } = il.exprs[*src] {
                            read(addr);
                        }
                        let reg = canonical_register(dest);
                        let copy = match &il.exprs[*src] {
                            E::Reg(from) if reg == *dest => origins.get(from.as_str()).copied(),
                            _ => None,
                        };
                        origins.remove(reg.as_str());
                        if let Some(origin) = copy {
                            origins.insert(dest, origin);
                        }
                        if reg == abi.ret_reg {
                            wrote_result = true;
                        }
                    }
                    S::Store { addr, .. } => read(*addr),
                    S::Call { target } => {
                        let E::Const(callee) = il.exprs[*target] else {
                            return;
                        };
                        let Some(out) = callee_abi(inst.address, callee) else {
                            return;
                        };
                        for (i, &reg) in out.arg_regs.iter().enumerate() {
                            if let Some(&from @ Parameter(..)) = origins.get(reg) {
                                self.forwards.push((from, Parameter(callee, i)));
                            }
                        }
                        origins.clear();
                        origins.insert(out.ret_reg, Return(callee));
                        wrote_result = true;
                    }
                    S::Return => {
                        if wrote_result && let Some(&from) = origins.get(abi.ret_reg) {
                            self.returns.push((from, Return(entry)));
                        }
                        return;
                    }
                    S::Nop => {}
                    _ => return,
                }
            }
        }
    }
}

type Graph = BTreeMap<Endpoint, BTreeSet<Endpoint>>;

impl TypePropagator<'_> {
    fn links(&self, seeds: &BTreeMap<u64, &FunctionSignature>) -> Graph {
        let mut links = Graph::new();
        for &node in self.layouts.keys() {
            links.entry(node).or_default();
        }
        let mut link = |a: Endpoint, b: Endpoint| {
            if a != b && a.usable(seeds) && b.usable(seeds) {
                links.entry(a).or_default().insert(b);
                links.entry(b).or_default().insert(a);
            }
        };
        for fact in &self.facts {
            link(Return(fact.producer), Parameter(fact.callee, fact.slot));
        }
        let mut demand = self.flow.reads.clone();
        for &(from, to) in &self.flow.returns {
            link(from, to);
            if matches!(from, Parameter(..)) {
                demand.insert(from);
            }
        }
        // A live register alone cannot prove arity. Walk back from a known
        // parameter or an observed use, including through chains of wrappers.
        let mut incoming = Graph::new();
        for &(from, to) in &self.flow.forwards {
            if from.usable(seeds) && to.usable(seeds) {
                incoming.entry(to).or_default().insert(from);
                if to.known(seeds).is_some() {
                    demand.insert(to);
                }
            }
        }
        let mut pending: Vec<_> = demand.iter().copied().collect();
        while let Some(to) = pending.pop() {
            if let Some(inputs) = incoming.remove(&to) {
                for from in inputs {
                    link(from, to);
                    if demand.insert(from) {
                        pending.push(from);
                    }
                }
            }
        }
        links
    }
}

#[derive(Clone, Copy)]
struct Witness<'a> {
    node: Endpoint,
    source: Option<SignatureSource>,
    ty: &'a TypeRef,
}

impl Witness<'_> {
    fn anchor(self) -> SignatureAnchor {
        let (function, parameter) = self.node.slot();
        SignatureAnchor {
            function,
            parameter,
            source: self.source,
            type_name: self.ty.display_name(),
        }
    }
}

impl TypePropagator<'_> {
    pub(super) fn infer_signatures(
        &self,
        seeds: &BTreeMap<u64, &FunctionSignature>,
    ) -> BTreeMap<u64, FunctionTypeInfo> {
        let links = self.links(seeds);
        let mut visited = BTreeSet::new();
        let mut resolved = BTreeMap::new();
        let mut result = BTreeMap::<u64, FunctionTypeInfo>::new();
        for &root in links.keys() {
            if !visited.insert(root) {
                continue;
            }
            let mut pending = vec![root];
            let mut witnesses = vec![];
            while let Some(node) = pending.pop() {
                let (addr, _) = node.slot();
                if let Some(ty) = node.known(seeds) {
                    witnesses.push(Witness {
                        node,
                        source: Some(seeds[&addr].source),
                        ty,
                    });
                }
                if let Some(ty) = self.layouts.get(&node) {
                    witnesses.push(Witness {
                        node,
                        source: None,
                        ty,
                    });
                }
                for &next in &links[&node] {
                    if visited.insert(next) {
                        pending.push(next);
                    }
                }
            }
            let Some(first) = witnesses.first().copied() else {
                continue;
            };
            let conflict = witnesses.iter().find(|w| w.ty != first.ty).copied();
            // Count distinct typed slots. Duplicate call edges, cycles and a
            // reviewed parameter also present in a signature add no support.
            let mut queue = VecDeque::new();
            let mut reached = BTreeSet::new();
            for w in witnesses {
                if reached.insert(w.node) {
                    queue.push_back((w, w.node, 0usize));
                }
            }
            let sources = reached.len();
            // Multi-source BFS gives shortest distances without a traversal
            // per witness. Ordered edges make ties reproducible.
            while let Some((nearest, node, transfers)) = queue.pop_front() {
                for &next in &links[&node] {
                    if reached.insert(next) {
                        queue.push_back((nearest, next, transfers + 1));
                    }
                }
                let (addr, parameter) = node.slot();
                if !self.functions.functions.contains_key(&addr)
                    || (conflict.is_none() && seeds.contains_key(&addr))
                {
                    continue;
                }
                let (opposing, confidence) = if let Some(other) = conflict {
                    let opposing = if nearest.ty == first.ty { other } else { first };
                    (Some(opposing.anchor()), 0)
                } else {
                    resolved.insert(node, nearest.ty);
                    let score = match transfers {
                        0 => 95,
                        n => 90 - 10 * n.saturating_sub(1).min(5) as u8,
                    };
                    (None, score + if sources > 1 { 5 } else { 0 })
                };
                result
                    .entry(addr)
                    .or_default()
                    .signature_evidence
                    .push(SignatureEvidence {
                        parameter,
                        confidence,
                        transfers,
                        sources,
                        anchor: nearest.anchor(),
                        conflict: opposing,
                        applied: false,
                    });
            }
        }

        for (&addr, info) in &mut result {
            info.signature_evidence.sort_by_key(|e| e.parameter);
            if seeds.contains_key(&addr) {
                continue;
            }
            let ret = resolved.get(&Return(addr));
            let mut parameters = vec![];
            while let Some(ty) = resolved.get(&Parameter(addr, parameters.len())) {
                parameters.push(FunctionParameter {
                    name: format!("arg{}", parameters.len()),
                    type_ref: (**ty).clone(),
                });
            }
            if ret.is_none() && parameters.is_empty() {
                continue;
            }
            for e in &mut info.signature_evidence {
                e.applied =
                    e.conflict.is_none() && e.parameter.is_none_or(|i| i < parameters.len());
            }
            info.signature = Some(FunctionSignature {
                name: self.functions.functions[&addr].name.clone(),
                return_type: ret
                    .map_or(TypeRef::Primitive(PrimitiveType::Void), |ty| (**ty).clone()),
                parameters,
                calling_convention: String::new(),
                is_variadic: false,
                source: SignatureSource::Inferred,
            });
        }
        result
    }
}
