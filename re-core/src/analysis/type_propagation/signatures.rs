//! Control-flow-aware register forwarding and per-slot signature evidence.
use super::forwarding::{Value, forwarding};
use super::{AbiRegisters, Endpoint, FunctionSignature, FunctionTypeInfo, TypePropagator};
use crate::il::llil::LlilFunction;
use crate::types::{FunctionParameter, PrimitiveType, SignatureSource, TypeRef};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use Endpoint::{Parameter, Return};

/// A concrete source for a type at the time of analysis. None denotes a
/// reviewed layout for source and a return value for parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureAnchor {
    pub function: u64,
    pub parameter: Option<usize>,
    pub source: Option<SignatureSource>,
    pub type_name: String,
    /// Integer type at the receiving parameter when a cast changed width.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_to: Option<String>,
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

    fn usable(self, seeds: &BTreeMap<u64, &FunctionSignature>, x86_32: bool) -> bool {
        let (addr, slot) = self.slot();
        if slot.is_some_and(|i| i >= super::forwarding::MAX_ARGUMENTS) {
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
                .is_some_and(|params| params.iter().all(|p| single_slot(&p.type_ref, x86_32))),
            None => single_slot(&sig.return_type, x86_32),
        }
    }
}

pub(crate) fn register_type(ty: &TypeRef) -> bool {
    single_slot(ty, false)
}

/// A 64-bit scalar occupies two stack words in the 32-bit x86 ABI.
/// Opaque by-value types may also consume multiple words.
pub(crate) fn single_slot(mut ty: &TypeRef, x86_32: bool) -> bool {
    while let TypeRef::Const(t) | TypeRef::Volatile(t) = ty {
        ty = t;
    }
    if x86_32
        && matches!(
            ty,
            TypeRef::Primitive(PrimitiveType::I64 | PrimitiveType::U64) | TypeRef::Named(_)
        )
    {
        return false;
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
    pub(super) x86_32: bool,
    pub(super) scalar_types: BTreeMap<Endpoint, Vec<TypeRef>>,
    pub(super) scalar_entries: BTreeSet<u64>,
    pub(super) paired_entries: BTreeSet<u64>,
    pub(super) projections: BTreeMap<Endpoint, Vec<(Endpoint, TypeRef)>>,
    pub(super) reads: BTreeSet<Endpoint>,
    pub(super) forwards: Vec<(Vec<Endpoint>, Endpoint, bool)>,
    pub(super) returns: Vec<(Vec<Endpoint>, Endpoint)>,
}

impl SignatureFlow {
    pub(in crate::analysis) fn inspect(
        &mut self,
        il: &LlilFunction,
        entry: u64,
        abi: AbiRegisters,
        callee_abi: impl Fn(u64, u64) -> Option<AbiRegisters>,
        seeds: &BTreeMap<u64, &FunctionSignature>,
    ) {
        self.x86_32 = abi.ret_reg == "eax";
        let Some(mut report) = forwarding(il, abi, callee_abi, |addr| seeds.get(&addr).copied())
        else {
            return;
        };
        if self.x86_32 && abi.arg_regs.is_empty() {
            report.combine_words(entry, |addr| seeds.get(&addr).copied());
            if report.paired_call.is_some() {
                self.paired_entries.insert(entry);
            }
        }
        let fp = &report.floats;
        let scalar = |bits| {
            TypeRef::Primitive(if bits == 32 {
                PrimitiveType::F32
            } else {
                PrimitiveType::F64
            })
        };
        if !fp.missing_integer_exit
            && fp.integer_exits.len() == 1
            && let Some(kind) = fp.integer_exits.first()
        {
            self.scalar_types
                .entry(Return(entry))
                .or_default()
                .push(TypeRef::Primitive(kind.primitive()));
        }
        if !fp.ambiguous
            && (!fp.reads.is_empty() || !fp.calls.is_empty() || !fp.integer_reads.is_empty())
        {
            self.scalar_entries.insert(entry);
            // Instruction evidence identifies a hardware lane. Prefer a
            // declared layout, then the order of a forwarded prototype.
            let declared = seeds.get(&entry).and_then(|sig| abi.scalar_locations(sig));
            for &(index, kind) in &fp.integer_reads {
                let Some(&name) = abi.arg_regs.get(index) else {
                    continue;
                };
                let location = crate::analysis::abi::ScalarLocation::Register(name);
                // A conversion changes register banks. The target's
                // floating-point position does not name the GP input.
                let slot = fp
                    .slot(abi, declared.as_deref(), location)
                    .or_else(|| (declared.is_none() && fp.reads.is_empty()).then_some(index));
                if let Some(slot) = slot {
                    self.scalar_types
                        .entry(Parameter(entry, slot))
                        .or_default()
                        .push(TypeRef::Primitive(kind.primitive()));
                }
            }
            for &(location, bits) in &fp.reads {
                if let Some(slot) = fp.slot(abi, declared.as_deref(), location) {
                    self.scalar_types
                        .entry(Parameter(entry, slot))
                        .or_default()
                        .push(scalar(bits));
                }
            }
            for (callee, args) in fp.calls.values() {
                for (i, arg) in args.iter().enumerate() {
                    let to = Parameter(*callee, i);
                    if let Some(Value::Input(slot)) = arg
                        && let Some(ty) = to.known(seeds)
                    {
                        self.projections
                            .entry(Parameter(entry, *slot))
                            .or_default()
                            .push((to, ty.clone()));
                    }
                }
            }
        }
        if let Some(bits) = fp.result_bits() {
            for lane in fp.exits.values() {
                let node = Return(entry);
                if let Some(Value::Call { callee, .. }) = lane.call() {
                    let to = Return(callee);
                    if let Some(ty) = to.known(seeds) {
                        self.projections
                            .entry(node)
                            .or_default()
                            .push((to, ty.clone()));
                    }
                } else {
                    self.scalar_types
                        .entry(node)
                        .or_default()
                        .push(scalar(bits));
                }
            }
        }
        let endpoint = |value| match value {
            Value::Input(i) | Value::Integer { slot: i, .. } => Parameter(entry, i),
            Value::Call { callee, .. } => Return(callee),
        };
        self.reads
            .extend(report.reads.into_iter().map(|i| Parameter(entry, i)));
        for ((site, i), (callee, values)) in report.arguments {
            if report.paired_call == Some(site) {
                if let Some(&Value::Input(slot)) = values.first()
                    && let Some(ty) = Parameter(callee, i).known(seeds)
                {
                    self.projections
                        .entry(Parameter(entry, slot))
                        .or_default()
                        .push((Parameter(callee, i), ty.clone()));
                }
                continue;
            }
            if values.iter().any(|v| matches!(v, Value::Integer { .. })) {
                // A cast is directional. Equating the two endpoints would
                // import the promoted type back into the narrow source.
                let to = Parameter(callee, i);
                if let Some(target) = to.known(seeds)
                    && to.usable(seeds, self.x86_32)
                    && values.len() == 1
                    && let Some(&v) = values.first()
                    && let Some(ty) = v.integer_type(target)
                    && endpoint(v).usable(seeds, self.x86_32)
                {
                    self.projections
                        .entry(endpoint(v))
                        .or_default()
                        .push((to, ty));
                }
                continue;
            }
            self.forwards.push((
                values.into_iter().map(endpoint).collect(),
                Parameter(callee, i),
                report.stack_arguments.contains_key(&(site, i)),
            ));
        }
        if !report.results.is_empty() {
            self.returns.push((
                report.results.into_iter().map(endpoint).collect(),
                Return(entry),
            ));
        }
    }
}

type Graph = BTreeMap<Endpoint, BTreeSet<Endpoint>>;

impl TypePropagator<'_> {
    fn links(&self, seeds: &BTreeMap<u64, &FunctionSignature>) -> Graph {
        let mut links = Graph::new();
        for &node in self
            .layouts
            .keys()
            .chain(self.flow.projections.keys())
            .chain(self.flow.scalar_types.keys())
        {
            links.entry(node).or_default();
        }
        // Physical integer slots cannot stand for a mixed register list,
        // either half of a pair, or a separately recovered scalar return.
        let compatible = |node: Endpoint| {
            let separate = match node {
                Parameter(addr, _) => {
                    self.flow.paired_entries.contains(&addr)
                        || self.flow.scalar_entries.contains(&addr)
                }
                Return(_) => {
                    self.flow.scalar_types.contains_key(&node)
                        || self.flow.projections.contains_key(&node)
                }
            };
            !separate && node.usable(seeds, self.flow.x86_32)
        };
        let mut link = |a: Endpoint, b: Endpoint| {
            if a != b && compatible(a) && compatible(b) {
                links.entry(a).or_default().insert(b);
                links.entry(b).or_default().insert(a);
            }
        };
        for fact in &self.facts {
            link(Return(fact.producer), Parameter(fact.callee, fact.slot));
        }
        let mut demand = self.flow.reads.clone();
        // A join is one constraint. Discarding just the void or unsupported
        // alternative would make the remaining path look unconditional.
        let usable = |sources: &[Endpoint], to: Endpoint| {
            compatible(to) && sources.iter().copied().all(compatible)
        };
        for (sources, to) in &self.flow.returns {
            if usable(sources, *to) {
                for &from in sources {
                    link(from, *to);
                    if matches!(from, Parameter(..)) {
                        demand.insert(from);
                    }
                }
            }
        }
        // A live entry register alone cannot prove arity. Walk back from a
        // known slot, an observed use, or a call result passed to this slot.
        let mut incoming = Graph::new();
        for (sources, to, stack) in &self.flow.forwards {
            if usable(sources, *to) {
                incoming.entry(*to).or_default().extend(sources);
                if to.known(seeds).is_some()
                    || (!*stack && sources.iter().any(|s| matches!(s, Return(_))))
                {
                    demand.insert(*to);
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
    via: Option<Endpoint>,
    source: Option<SignatureSource>,
    ty: &'a TypeRef,
}

impl Witness<'_> {
    fn anchor(self, seeds: &BTreeMap<u64, &FunctionSignature>) -> SignatureAnchor {
        let (function, parameter) = self.via.unwrap_or(self.node).slot();
        SignatureAnchor {
            function,
            parameter,
            source: self.source,
            type_name: self.ty.display_name(),
            promoted_to: self
                .via
                .and_then(|to| to.known(seeds))
                .filter(|&target| target != self.ty)
                .map(TypeRef::display_name),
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
                        via: None,
                        source: Some(seeds[&addr].source),
                        ty,
                    });
                }
                if let Some(ty) = self.layouts.get(&node) {
                    witnesses.push(Witness {
                        node,
                        via: None,
                        source: None,
                        ty,
                    });
                }
                if let Some(scalars) = self.flow.scalar_types.get(&node) {
                    for ty in scalars {
                        witnesses.push(Witness {
                            node,
                            via: None,
                            source: Some(SignatureSource::Inferred),
                            ty,
                        });
                    }
                }
                if let Some(casts) = self.flow.projections.get(&node) {
                    for (to, ty) in casts {
                        witnesses.push(Witness {
                            node,
                            via: Some(*to),
                            source: Some(seeds[&to.slot().0].source),
                            ty,
                        });
                    }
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
            let sources = witnesses
                .iter()
                .map(|w| w.via.unwrap_or(w.node))
                .collect::<BTreeSet<_>>()
                .len();
            witnesses.sort_by_key(|w| w.via.is_some());
            for w in witnesses {
                if reached.insert(w.node) {
                    queue.push_back((w, w.node, usize::from(w.via.is_some())));
                }
            }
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
                    (Some(opposing.anchor(seeds)), 0)
                } else {
                    resolved.insert(node, nearest.ty);
                    let score = match transfers {
                        0 if nearest.source == Some(SignatureSource::Inferred) => 80,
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
                        anchor: nearest.anchor(seeds),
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
