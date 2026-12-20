use crate::analysis::abi::{AbiRegisters, abi_registers};
use crate::analysis::functions::{Function, FunctionManager};
use crate::analysis::xrefs::{XrefManager, XrefType};
use crate::arch::Architecture;
use crate::debuginfo::DebugInfo;
use crate::disasm::Disassembler;
use crate::il::mlil::{MlilExpr, MlilFunction, MlilStmt, apply_ssa, lower_to_mlil};
use crate::il::ssa::{DefUse, model_call_effects};
use crate::loader::{BinaryFormat, Import};
use crate::memory::MemoryMap;
use crate::typelib::TypeLibraryManager;
use crate::types::{
    FunctionParameter, FunctionSignature, PrimitiveType, SignatureSource, TypeManager, TypeRef,
};
use std::collections::BTreeMap;

/// Type information inferred for a single function.
#[derive(Debug, Clone, Default)]
pub struct FunctionTypeInfo {
    pub signature: Option<FunctionSignature>,
    pub var_types: BTreeMap<String, TypeRef>,
}

/// Per-function IL prepared for interprocedural inference: MLIL with call ABI
/// effects modelled, its def-use index, and the ABI register layout used.
///
/// This bundles the Phase-1 building blocks — the arch lifter, MLIL lowering,
/// call-effect modelling, SSA, and the def-use index — into the single artifact
/// the type propagator consumes to follow values across calls.
pub struct FunctionIl {
    pub mlil: MlilFunction,
    pub defuse: DefUse,
    pub abi: AbiRegisters,
    pub arch: Architecture,
}

impl FunctionIl {
    /// Lift `func` and build its IL + def-use index. Returns `None` when the
    /// architecture's ABI is not modelled, the function can't be read, or it
    /// disassembles to nothing.
    pub fn build(
        memory: &MemoryMap,
        disasm: &Disassembler,
        arch: Architecture,
        format: BinaryFormat,
        func: &Function,
    ) -> Option<FunctionIl> {
        let (mut mlil, abi) = Self::lift(
            memory,
            disasm,
            arch,
            format,
            func,
            func.end_address,
            |_, _| {},
        )?;
        apply_ssa(&mut mlil);
        let defuse = DefUse::build(&mlil);
        Some(Self {
            mlil,
            defuse,
            abi,
            arch,
        })
    }

    /// The batch pass consumes copies and calls directly. No per-function
    /// def-use index is needed when retaining only the call-flow facts.
    pub(super) fn lift(
        memory: &MemoryMap,
        disasm: &Disassembler,
        arch: Architecture,
        format: BinaryFormat,
        func: &Function,
        stop: Option<u64>,
        inspect: impl FnOnce(&crate::il::llil::LlilFunction, AbiRegisters),
    ) -> Option<(MlilFunction, AbiRegisters)> {
        let abi = abi_registers(arch, func.calling_convention, format)?;
        let segment = memory.segment_at(func.start_address)?;
        let offset = usize::try_from(func.start_address.checked_sub(segment.start)?).ok()?;
        let remaining = segment.data.len().checked_sub(offset)?;
        let end = stop.unwrap_or_else(|| func.start_address.saturating_add(0x400));
        let size = usize::try_from(end.checked_sub(func.start_address)?.min(0x4000))
            .ok()?
            .min(remaining);
        let insns = disasm
            .disassemble_range_fast(memory, func.start_address, size)
            .ok()?;
        if insns.is_empty() {
            return None;
        }
        let llil = crate::il::lift_function(arch, &func.name, func.start_address, &insns);
        inspect(&llil, abi);
        let mut mlil = lower_to_mlil(&llil);
        if matches!(
            arch,
            Architecture::X86 | Architecture::X86_64 | Architecture::Arm64
        ) {
            crate::il::structuring::retain_reachable(&mut mlil);
        }
        model_call_effects(&mut mlil, abi.arg_regs, abi.ret_reg);
        Some((mlil, abi))
    }
}

/// One argument-passing link recovered from a function's IL: at a call to
/// `callee`, argument slot `slot` held the return value of a call to
/// `producer`.
///
/// This is the whole of what backward inference reads from the IL, and it does
/// not depend on which signatures are known yet. Extract once, then release the IL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallFlowFact {
    pub callee: u64,
    pub slot: usize,
    pub producer: u64,
}

/// Recover every [`CallFlowFact`] in one function's IL, appending to `out`.
pub fn extract_call_flow_facts(il: &FunctionIl, out: &mut Vec<CallFlowFact>) {
    extract_with_abi(
        &il.mlil,
        out,
        il.arch.pointer_size(),
        |_, _| Some(il.abi),
        |_| None,
    );
}

/// A table entry may only be read from its mapped, immutable extent.
/// Both the declared extent and the backing bytes must cover the whole word.
pub(super) fn read_pointer(
    memory: &MemoryMap,
    slot: u64,
    width: usize,
    order: crate::arch::Endianness,
) -> Option<u64> {
    use crate::memory::Permissions;
    let seg = memory.segment_at(slot)?;
    let offset = slot.checked_sub(seg.start)?;
    if !seg.permissions.contains(Permissions::READ)
        || seg.permissions.contains(Permissions::WRITE)
        || offset.checked_add(width as u64)? > seg.size
    {
        return None;
    }
    let data = seg
        .data
        .get(usize::try_from(offset).ok()?..)?
        .get(..width)?;
    match width {
        4 => Some(u64::from(order.read_u32(data))),
        8 => Some(order.read_u64(data)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Origin {
    Return(u64),
    Address(u64),
}

fn frame(name: &str) -> bool {
    matches!(name, "rbp" | "rsp" | "ebp" | "esp" | "sp" | "x29" | "fp")
}

// Keep only exact, full-width spills. Changing bases may introduce an alias.
fn location(addr: &MlilExpr) -> Option<(&str, i64)> {
    use crate::il::llil::BinOp;
    match addr {
        MlilExpr::Var(v) if frame(&v.name) => Some((&v.name, 0)),
        MlilExpr::Const(a) => Some(("", i64::try_from(*a).ok()?)),
        MlilExpr::BinOp { op, left, right } => {
            let (MlilExpr::Var(v), MlilExpr::Const(k)) = (left.as_ref(), right.as_ref()) else {
                return None;
            };
            if !frame(&v.name) {
                return None;
            }
            let offset = match op {
                BinOp::Add => *k as i64,
                BinOp::Sub => (*k as i64).checked_neg()?,
                _ => return None,
            };
            Some((&v.name, offset))
        }
        _ => None,
    }
}

#[derive(Default)]
struct Transfers<'a> {
    registers: std::collections::HashMap<&'a str, Origin>,
    base: &'a str,
    slots: BTreeMap<i64, (u8, Origin)>,
}

impl<'a> Transfers<'a> {
    fn value(
        &self,
        expr: &MlilExpr,
        word: usize,
        resolve: &impl Fn(u64) -> Option<u64>,
    ) -> Option<Origin> {
        match expr {
            MlilExpr::Const(a) => Some(Origin::Address(*a)),
            MlilExpr::Var(v) => self.registers.get(v.name.as_str()).copied(),
            MlilExpr::Load { addr, size } if usize::from(*size) == word => {
                if let Some((base, offset)) = location(addr)
                    && self.base == base
                    && let Some(&(width, origin)) = self.slots.get(&offset)
                {
                    return (*size == width).then_some(origin);
                }
                let MlilExpr::Const(a) = addr.as_ref() else {
                    return None;
                };
                resolve(*a).map(Origin::Address)
            }
            _ => None,
        }
    }

    fn store(&mut self, addr: &'a MlilExpr, size: u8, origin: Option<Origin>) {
        let Some((base, start)) = location(addr) else {
            self.slots.clear();
            return;
        };
        if self.base != base || size == 0 {
            self.slots.clear();
            self.base = base;
        }
        // Stored entries are at most eight bytes. Invalidate partial writes too.
        let range = start.saturating_sub(7)..=start.saturating_add(i64::from(size) - 1);
        let kill: Vec<_> = self
            .slots
            .range(range)
            .filter_map(|(&k, &(width, _))| (k.saturating_add(width.into()) > start).then_some(k))
            .collect();
        for k in kill {
            self.slots.remove(&k);
        }
        if matches!(size, 4 | 8)
            && let Some(value) = origin
        {
            self.slots.insert(start, (size, value));
        }
    }
}

/// Track copies within a basic block. The incoming ABI belongs to the called
/// function. A local call override is intentionally isolated from global guesses.
pub(super) fn extract_with_abi(
    il: &MlilFunction,
    out: &mut Vec<CallFlowFact>,
    word: usize,
    abi: impl Fn(u64, u64) -> Option<AbiRegisters>,
    resolve: impl Fn(u64) -> Option<u64>,
) {
    let mut targets = std::collections::HashSet::new();
    for stmt in il.instructions.iter().flat_map(|i| &i.stmts) {
        if let MlilStmt::BranchIf { target, .. } | MlilStmt::Jump { target } = stmt {
            let MlilExpr::Const(a) = target else { return };
            targets.insert(*a);
        }
    }
    let mut state = Transfers::default();
    for inst in &il.instructions {
        if targets.contains(&inst.address) {
            state = Transfers::default();
        }
        for stmt in &inst.stmts {
            match stmt {
                MlilStmt::Assign {
                    dest,
                    src: MlilExpr::Call { target, .. },
                } => {
                    let old = std::mem::take(&mut state);
                    if let Some(Origin::Address(callee)) = old.value(target, word, &resolve)
                        && let Some(regs) = abi(inst.address, callee)
                    {
                        for (slot, &reg) in regs.arg_regs.iter().enumerate() {
                            if let Some(&Origin::Return(producer)) = old.registers.get(reg) {
                                out.push(CallFlowFact {
                                    producer,
                                    callee,
                                    slot,
                                });
                            }
                        }
                        state.registers.insert(&dest.name, Origin::Return(callee));
                    }
                }
                MlilStmt::Assign { dest, src } => {
                    let origin = state.value(src, word, &resolve);
                    if frame(&dest.name) {
                        state.slots.clear();
                    }
                    state.registers.remove(dest.name.as_str());
                    if let Some(origin) = origin {
                        state.registers.insert(&dest.name, origin);
                    }
                }
                MlilStmt::Store { addr, value, size } => {
                    state.store(addr, *size, state.value(value, word, &resolve))
                }
                MlilStmt::Nop => {}
                _ => state = Transfers::default(),
            }
        }
    }
}

/// Infer only when the entire connected group of return values and argument
/// positions agrees. A conflict discovered several calls away is still a veto.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Endpoint {
    Return(u64),
    Parameter(u64, usize),
}

/// Record full-width entry-register copies before MLIL widens subregisters.
/// A register merely holding a value at a call is not proof of an argument.
/// Link it only if the callee actually dereferences that incoming register.
#[derive(Default)]
pub(super) struct LayoutFlow {
    reads: std::collections::BTreeSet<Endpoint>,
    forwards: Vec<(Endpoint, Endpoint)>,
}

impl LayoutFlow {
    pub fn inspect(
        &mut self,
        il: &crate::il::llil::LlilFunction,
        entry: u64,
        abi: AbiRegisters,
        callee_abi: impl Fn(u64, u64) -> Option<AbiRegisters>,
    ) {
        use crate::il::llil::{LlilExpr as E, LlilStmt as S};
        use crate::il::mlil::canonical_register;
        let mut origins: std::collections::HashMap<String, usize> = abi
            .arg_regs
            .iter()
            .enumerate()
            .map(|(i, r)| (r.to_string(), i))
            .collect();
        for inst in &il.instructions {
            for stmt in &inst.stmts {
                let mut read = |addr| {
                    if let Some((base, _)) = super::struct_inference::base_plus_offset(il, addr)
                        && let Some(&slot) = origins.get(base)
                    {
                        self.reads.insert(Endpoint::Parameter(entry, slot));
                    }
                };
                match stmt {
                    S::SetReg { dest, src } => {
                        if let E::Load { addr, .. } = il.exprs[*src] {
                            read(addr);
                        }
                        let copy = match &il.exprs[*src] {
                            E::Reg(reg) if canonical_register(dest) == *dest => {
                                origins.get(reg).copied()
                            }
                            _ => None,
                        };
                        origins.remove(&canonical_register(dest));
                        if let Some(slot) = copy {
                            origins.insert(dest.clone(), slot);
                        }
                    }
                    S::Store { addr, .. } => read(*addr),
                    S::Call { target } => {
                        if let E::Const(callee) = il.exprs[*target]
                            && let Some(out) = callee_abi(inst.address, callee)
                        {
                            for (i, &reg) in out.arg_regs.iter().enumerate() {
                                if let Some(&slot) = origins.get(reg) {
                                    self.forwards.push((
                                        Endpoint::Parameter(entry, slot),
                                        Endpoint::Parameter(callee, i),
                                    ));
                                }
                            }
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

pub struct TypePropagator<'a> {
    functions: &'a FunctionManager,
    xrefs: &'a XrefManager,
    type_libs: &'a TypeLibraryManager,
    imports: &'a [Import],
    /// Per-function IL keyed by start address, when available. Only retained so
    /// [`Self::function_il`] can hand it back; inference reads `facts`.
    il: Option<&'a BTreeMap<u64, FunctionIl>>,
    /// Argument-passing links driving backward inference. Empty means the
    /// seed/forward passes run alone.
    facts: Vec<CallFlowFact>,
    layouts: BTreeMap<Endpoint, TypeRef>,
    forwards: Vec<(Endpoint, Endpoint)>,
}

impl<'a> TypePropagator<'a> {
    pub fn new(
        functions: &'a FunctionManager,
        xrefs: &'a XrefManager,
        type_libs: &'a TypeLibraryManager,
        imports: &'a [Import],
    ) -> Self {
        Self {
            functions,
            xrefs,
            type_libs,
            imports,
            il: None,
            facts: Vec::new(),
            layouts: Default::default(),
            forwards: Vec::new(),
        }
    }

    /// Attach per-function IL (built via [`FunctionIl::build`]) so the
    /// propagator can follow values across calls during backward inference.
    ///
    /// Callers analysing a whole binary should prefer [`Self::with_call_flow_facts`],
    /// which lets each function's IL be dropped as soon as it is summarized.
    pub fn with_il(mut self, il: &'a BTreeMap<u64, FunctionIl>) -> Self {
        let mut facts = Vec::new();
        let imports: std::collections::HashSet<_> =
            self.imports.iter().map(|imp| imp.address).collect();
        for f in il.values() {
            extract_with_abi(
                &f.mlil,
                &mut facts,
                f.arch.pointer_size(),
                |_, _| Some(f.abi),
                |slot| imports.contains(&slot).then_some(slot),
            );
        }
        self.il = Some(il);
        self.facts = facts;
        self
    }

    /// Attach pre-extracted [`CallFlowFact`]s, so backward inference runs
    /// without the IL they came from being kept alive.
    pub fn with_call_flow_facts(mut self, facts: Vec<CallFlowFact>) -> Self {
        self.facts = facts;
        self
    }

    pub(super) fn with_layouts(
        mut self,
        project: &crate::project::Project,
        flows: Vec<LayoutFlow>,
    ) -> Self {
        use super::struct_inference::EvidenceStatus;
        let mut reads = std::collections::BTreeSet::new();
        for flow in flows {
            reads.extend(flow.reads);
            self.forwards.extend(flow.forwards);
        }
        self.forwards.retain(|(_, b)| reads.contains(b));
        for candidate in &project.struct_candidates {
            if candidate.status == EvidenceStatus::Accepted
                && let Some(owner) = &candidate.accepted_type
                && (candidate.layout_size().is_some() || candidate.grouped_layout(owner).is_some())
                && matches!(
                    project.types.get_type(owner),
                    Some(crate::types::CompoundType::Struct { .. })
                )
                && let Some(i) = project.candidate_param_index(candidate.function, &candidate.base)
            {
                let endpoint = Endpoint::Parameter(candidate.function, i);
                if reads.contains(&endpoint) {
                    self.layouts.insert(
                        endpoint,
                        TypeRef::Pointer(Box::new(TypeRef::Named(owner.clone()))),
                    );
                }
            }
        }
        self
    }

    /// The prepared IL for the function at `addr`, if attached.
    pub fn function_il(&self, addr: u64) -> Option<&FunctionIl> {
        self.il.and_then(|m| m.get(&addr))
    }

    /// Run type propagation and return inferred type info per function address.
    ///
    /// Algorithm:
    /// 1. **Seed** — use debug info signatures, then fall back to type library
    ///    lookup for imports.
    /// 2. **Unify** return and parameter slots connected by register transfers.
    /// 3. **Forward** agreed signatures into per-caller hints.
    pub fn propagate(
        &self,
        debug_info: &DebugInfo,
        types: &TypeManager,
    ) -> BTreeMap<u64, FunctionTypeInfo> {
        let mut result: BTreeMap<u64, FunctionTypeInfo> = BTreeMap::new();

        // === Pass 1: Seed ===
        for &addr in self.functions.functions.keys() {
            let mut info = FunctionTypeInfo::default();

            // Priority 1: debug info
            if let Some(sig) = debug_info.function_signatures.get(&addr) {
                info.signature = Some(sig.clone());
            }
            // Priority 2: existing type manager signatures
            else if let Some(sig) = types
                .function_signatures
                .get(&addr)
                .filter(|s| !s.source.is_inferred())
            {
                info.signature = Some(sig.clone());
            }
            // Priority 3: import name → type library lookup. Import names
            // carry linker decoration (`_GetVersion@0`, `__imp_CreateFileW`),
            // so match through the undecorated spellings too.
            else if let Some(import_name) = self.find_import_name(addr)
                && let Some(lib_sig) = self.type_libs.resolve_symbol(&import_name)
            {
                info.signature = Some(lib_sig.clone());
            }
            // Priority 4: function name → type library lookup
            else if let Some(func) = self.functions.functions.get(&addr)
                && !func.name.starts_with("sub_")
                && let Some(lib_sig) = self.type_libs.resolve_symbol(&func.name)
            {
                info.signature = Some(lib_sig.clone());
            }

            if info.signature.is_some() {
                result.insert(addr, info);
            }
        }

        // Import slots need not have their own function record. Resolve them
        // for inference only, without turning data addresses into functions.
        let mut seeds = BTreeMap::new();
        for imp in self.imports {
            if let Some(sig) = self.type_libs.resolve_symbol(&imp.name) {
                seeds.insert(imp.address, sig);
            }
        }
        for (&addr, info) in &result {
            if let Some(sig) = &info.signature {
                seeds.insert(addr, sig);
            }
        }
        let inferred = self.infer_signatures(&seeds);
        for (addr, sig) in inferred {
            result.entry(addr).or_default().signature = Some(sig);
        }
        // Forward resolved types to call sites.
        // For each call xref where the target has a known signature,
        // record the signature for the call site's caller function.
        for (&to_addr, xrefs) in &self.xrefs.to_address_xrefs {
            let target_sig = result.get(&to_addr).and_then(|i| i.signature.clone());
            if let Some(sig) = target_sig {
                for xref in xrefs {
                    if xref.xref_type != XrefType::Call {
                        continue;
                    }
                    let caller_addr = self.find_containing_function(xref.from_address);
                    if let Some(caller) = caller_addr {
                        let caller_info = result.entry(caller).or_default();
                        // Store the called function's parameter types as variable hints
                        // at the call site
                        for (i, param) in sig.parameters.iter().enumerate() {
                            let var_name = format!("call_{:x}_arg{}", xref.from_address, i);
                            caller_info
                                .var_types
                                .insert(var_name, param.type_ref.clone());
                        }
                        // Store the return type
                        let ret_var = format!("call_{:x}_ret", xref.from_address);
                        caller_info
                            .var_types
                            .insert(ret_var, sig.return_type.clone());
                    }
                }
            }
        }

        result
    }

    fn infer_signatures(
        &self,
        seeds: &BTreeMap<u64, &FunctionSignature>,
    ) -> BTreeMap<u64, FunctionSignature> {
        use Endpoint::*;
        let mut links = BTreeMap::<Endpoint, Vec<Endpoint>>::new();
        for fact in &self.facts {
            if fact.slot >= 8
                || seeds
                    .get(&fact.callee)
                    .is_some_and(|s| fact.slot >= s.parameters.len())
                || seeds.get(&fact.producer).is_some_and(|s| {
                    matches!(s.return_type, TypeRef::Primitive(PrimitiveType::Void))
                })
            {
                continue;
            }
            let a = Return(fact.producer);
            let b = Parameter(fact.callee, fact.slot);
            links.entry(a).or_default().push(b);
            links.entry(b).or_default().push(a);
        }
        // Include only forwarding components connected to reviewed layouts.
        let mut adjacency = BTreeMap::<Endpoint, Vec<Endpoint>>::new();
        for &(a, b) in &self.forwards {
            if [a,b].iter().any(|ep|matches!(ep,Parameter(f,i) if seeds.get(f).is_some_and(|s| *i>=s.parameters.len()))){
                continue;
            }
            adjacency.entry(a).or_default().push(b);
            adjacency.entry(b).or_default().push(a);
        }
        let mut pending: Vec<_> = self.layouts.keys().copied().collect();
        let mut expanded = std::collections::BTreeSet::new();
        while let Some(node) = pending.pop() {
            if expanded.insert(node) {
                let neighbors = adjacency.remove(&node).unwrap_or_default();
                pending.extend(&neighbors);
                links.entry(node).or_default().extend(neighbors);
            }
        }
        let mut resolved = BTreeMap::new();
        let mut visited = std::collections::BTreeSet::new();
        for &root in links.keys() {
            if !visited.insert(root) {
                continue;
            }
            let mut pending = vec![root];
            let mut group = vec![];
            let mut agreed = None;
            let mut conflict = false;
            while let Some(node) = pending.pop() {
                group.push(node);
                let known = match node {
                    Return(a) => seeds.get(&a).map(|s| &s.return_type),
                    Parameter(a, i) => seeds
                        .get(&a)
                        .and_then(|s| s.parameters.get(i))
                        .map(|p| &p.type_ref),
                };
                for ty in known.into_iter().chain(self.layouts.get(&node)) {
                    if agreed.is_some_and(|prev| prev != ty) {
                        conflict = true;
                    }
                    agreed = Some(ty);
                }
                for &next in &links[&node] {
                    if visited.insert(next) {
                        pending.push(next);
                    }
                }
            }
            if !conflict
                && let Some(ty) = agreed
                && !matches!(ty, TypeRef::Primitive(PrimitiveType::Void))
            {
                for node in group {
                    resolved.insert(node, ty);
                }
            }
        }
        let mut inferred = BTreeMap::new();
        for (&addr, f) in &self.functions.functions {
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
            inferred.insert(
                addr,
                FunctionSignature {
                    name: f.name.clone(),
                    return_type: ret
                        .map_or(TypeRef::Primitive(PrimitiveType::Void), |ty| (**ty).clone()),
                    parameters,
                    calling_convention: String::new(),
                    is_variadic: false,
                    source: SignatureSource::Inferred,
                },
            );
        }
        inferred
    }

    /// Find the import name for a given address, if any.
    fn find_import_name(&self, addr: u64) -> Option<String> {
        self.imports
            .iter()
            .find(|imp| imp.address == addr)
            .map(|imp| imp.name.clone())
    }

    /// Find the function that contains a given address.
    fn find_containing_function(&self, addr: u64) -> Option<u64> {
        // Walk candidates from the greatest start address downwards. Seeking
        // with `range(..=addr)` skips the functions that start after `addr`
        // outright — the same candidates in the same order, without the full
        // reverse scan this performs once per call xref.
        for (&start, func) in self.functions.functions.range(..=addr).rev() {
            match func.end_address {
                Some(end) if addr < end => return Some(start),
                // A function that ends before `addr` does not rule out an
                // enclosing one that starts earlier, so keep walking back.
                Some(_) => {}
                None => return Some(start),
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::functions::Function;
    use crate::analysis::xrefs::Xref;
    use crate::types::{FunctionParameter, PrimitiveType};

    #[test]
    fn seed_from_debug_info() {
        let mut functions = FunctionManager::default();
        functions.add_function(Function {
            name: "main".to_string(),
            start_address: 0x1000,
            end_address: Some(0x1100),
            calling_convention: Default::default(),
            stack_frame_size: 0,
        });

        let xrefs = XrefManager::new();
        let type_libs = TypeLibraryManager::default();
        let imports = vec![];

        let mut debug_info = DebugInfo::default();
        debug_info.function_signatures.insert(
            0x1000,
            FunctionSignature {
                name: "main".to_string(),
                return_type: TypeRef::Primitive(PrimitiveType::I32),
                parameters: vec![FunctionParameter {
                    name: "argc".to_string(),
                    type_ref: TypeRef::Primitive(PrimitiveType::I32),
                }],
                calling_convention: String::new(),
                is_variadic: false,
                source: SignatureSource::DebugInfo,
            },
        );

        let types = TypeManager::default();
        let propagator = TypePropagator::new(&functions, &xrefs, &type_libs, &imports);
        let result = propagator.propagate(&debug_info, &types);

        assert!(result.contains_key(&0x1000));
        let info = &result[&0x1000];
        assert_eq!(info.signature.as_ref().unwrap().name, "main");
    }

    #[test]
    fn seed_from_import_type_lib() {
        let mut functions = FunctionManager::default();
        functions.add_function(Function {
            name: "printf".to_string(),
            start_address: 0x2000,
            end_address: Some(0x2010),
            calling_convention: Default::default(),
            stack_frame_size: 0,
        });

        let xrefs = XrefManager::new();
        let mut type_libs = TypeLibraryManager::default();
        type_libs.load_for_platform("linux_x86_64");

        let imports = vec![Import {
            name: "printf".to_string(),
            library: "libc.so.6".to_string(),
            address: 0x2000,
        }];

        let debug_info = DebugInfo::default();
        let types = TypeManager::default();
        let propagator = TypePropagator::new(&functions, &xrefs, &type_libs, &imports);
        let result = propagator.propagate(&debug_info, &types);

        assert!(result.contains_key(&0x2000));
        let sig = result[&0x2000].signature.as_ref().unwrap();
        assert_eq!(sig.name, "printf");
        assert!(sig.is_variadic);
    }

    #[test]
    fn seeds_decorated_import_names_from_the_type_library() {
        // A PE-style stdcall-decorated import must still find its signature.
        let mut functions = FunctionManager::default();
        functions.add_function(Function {
            name: "sub_2000".to_string(),
            start_address: 0x2000,
            end_address: Some(0x2010),
            calling_convention: Default::default(),
            stack_frame_size: 0,
        });

        let xrefs = XrefManager::new();
        let mut type_libs = TypeLibraryManager::default();
        type_libs.load_for_platform("windows_x86");

        let imports = vec![Import {
            name: "_VirtualAlloc@16".to_string(),
            library: "KERNEL32.dll".to_string(),
            address: 0x2000,
        }];

        let debug_info = DebugInfo::default();
        let types = TypeManager::default();
        let propagator = TypePropagator::new(&functions, &xrefs, &type_libs, &imports);
        let result = propagator.propagate(&debug_info, &types);

        let sig = result[&0x2000].signature.as_ref().unwrap();
        assert_eq!(sig.name, "VirtualAlloc");
    }

    #[test]
    fn forward_propagation_at_call_site() {
        let mut functions = FunctionManager::default();
        functions.add_function(Function {
            name: "main".to_string(),
            start_address: 0x1000,
            end_address: Some(0x1100),
            calling_convention: Default::default(),
            stack_frame_size: 0,
        });
        functions.add_function(Function {
            name: "printf".to_string(),
            start_address: 0x2000,
            end_address: Some(0x2010),
            calling_convention: Default::default(),
            stack_frame_size: 0,
        });

        let mut xrefs = XrefManager::new();
        xrefs.add_xref(Xref {
            from_address: 0x1050,
            to_address: 0x2000,
            xref_type: XrefType::Call,
        });

        let mut type_libs = TypeLibraryManager::default();
        type_libs.load_for_platform("linux_x86_64");

        let imports = vec![Import {
            name: "printf".to_string(),
            library: "libc.so.6".to_string(),
            address: 0x2000,
        }];

        let debug_info = DebugInfo::default();
        let types = TypeManager::default();
        let propagator = TypePropagator::new(&functions, &xrefs, &type_libs, &imports);
        let result = propagator.propagate(&debug_info, &types);

        // main should have var_types populated from the printf call
        assert!(result.contains_key(&0x1000));
        let main_info = &result[&0x1000];
        assert!(main_info.var_types.contains_key("call_1050_arg0"));
    }

    #[test]
    fn function_il_build_models_calls() {
        use crate::analysis::functions::CallingConvention;
        use crate::arch::Architecture;
        use crate::memory::{MemorySegment, Permissions};

        // call 0x1005; mov rbx, rax; ret  (x86-64)
        let mut code = vec![
            0xE8, 0x00, 0x00, 0x00, 0x00, // call (rel32=0 -> 0x1005)
            0x48, 0x89, 0xC3, // mov rbx, rax
            0xC3, // ret
        ];
        code.resize(0x40, 0x00);
        let mut memory = MemoryMap::default();
        memory
            .add_segment(MemorySegment {
                name: "code".to_string(),
                start: 0x1000,
                size: code.len() as u64,
                data: code,
                permissions: Permissions::READ | Permissions::EXECUTE,
            })
            .unwrap();

        let func = Function {
            name: "f".to_string(),
            start_address: 0x1000,
            end_address: Some(0x1009),
            calling_convention: CallingConvention::SysVAmd64,
            stack_frame_size: 0,
        };
        let disasm = Disassembler::new(Architecture::X86_64).unwrap();
        let il = FunctionIl::build(
            &memory,
            &disasm,
            Architecture::X86_64,
            BinaryFormat::Elf,
            &func,
        )
        .expect("IL should build for x86-64");

        // The call defines the return register (rax) at the call site...
        assert_eq!(il.defuse.defs_of("rax")[0].address, 0x1000);
        // ...uses the first SysV argument register there...
        assert_eq!(il.defuse.uses_of("rdi")[0].address, 0x1000);
        // ...and the post-call `mov rbx, rax` use is reached by that definition.
        let rax_use = il.defuse.uses_of("rax")[0];
        assert_eq!(
            il.defuse.reaching_def("rax", rax_use).unwrap().address,
            0x1000
        );
    }

    #[test]
    fn with_il_exposes_function_il() {
        use crate::analysis::functions::CallingConvention;
        use crate::arch::Architecture;
        use crate::memory::{MemorySegment, Permissions};

        let mut functions = FunctionManager::default();
        functions.add_function(Function {
            name: "f".to_string(),
            start_address: 0x1000,
            end_address: Some(0x1009),
            calling_convention: CallingConvention::SysVAmd64,
            stack_frame_size: 0,
        });
        let xrefs = XrefManager::new();
        let type_libs = TypeLibraryManager::default();
        let imports: Vec<Import> = vec![];

        let mut code = vec![0xC3u8]; // ret
        code.resize(0x40, 0x00);
        let mut memory = MemoryMap::default();
        memory
            .add_segment(MemorySegment {
                name: "code".to_string(),
                start: 0x1000,
                size: code.len() as u64,
                data: code,
                permissions: Permissions::READ | Permissions::EXECUTE,
            })
            .unwrap();
        let disasm = Disassembler::new(Architecture::X86_64).unwrap();

        let mut il_map = BTreeMap::new();
        let func = functions.get_function(0x1000).unwrap();
        il_map.insert(
            0x1000,
            FunctionIl::build(
                &memory,
                &disasm,
                Architecture::X86_64,
                BinaryFormat::Elf,
                func,
            )
            .unwrap(),
        );

        let propagator =
            TypePropagator::new(&functions, &xrefs, &type_libs, &imports).with_il(&il_map);
        assert!(propagator.function_il(0x1000).is_some());
        assert!(propagator.function_il(0x9999).is_none());
    }

    #[test]
    fn backward_infers_return_type_from_typed_arg() {
        use crate::analysis::abi::abi_registers;
        use crate::analysis::functions::CallingConvention;
        use crate::arch::Architecture;
        use crate::il::mlil::{MlilExpr, MlilInst, MlilStmt, SsaVar};
        use crate::il::ssa::DefUse;

        let var = |n: &str| SsaVar {
            name: n.to_string(),
            version: 0,
        };
        let call = |addr: u64, args: Vec<MlilExpr>| MlilExpr::Call {
            target: Box::new(MlilExpr::Const(addr)),
            args,
        };

        // Caller C @0x1000:
        //   rax = G()        ; G @0x4000 (untyped)
        //   rdi = rax        ; move return value into the first arg register
        //   rax = H(rdi)     ; H @0x5000 (typed: param0 = char*)
        let mlil = MlilFunction {
            name: "C".to_string(),
            entry: 0x1000,
            instructions: vec![
                MlilInst {
                    address: 0x1000,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rax"),
                        src: call(0x4000, vec![]),
                    }],
                },
                MlilInst {
                    address: 0x1004,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rdi"),
                        src: MlilExpr::Var(var("rax")),
                    }],
                },
                MlilInst {
                    address: 0x1008,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rax"),
                        src: call(0x5000, vec![MlilExpr::Var(var("rdi"))]),
                    }],
                },
            ],
        };
        let abi = abi_registers(
            Architecture::X86_64,
            CallingConvention::SysVAmd64,
            BinaryFormat::Elf,
        )
        .unwrap();
        let defuse = DefUse::build(&mlil);
        let mut il_map = BTreeMap::new();
        il_map.insert(
            0x1000,
            FunctionIl {
                mlil,
                defuse,
                abi,
                arch: Architecture::X86_64,
            },
        );

        let mut functions = FunctionManager::default();
        for (a, name) in [(0x1000u64, "C"), (0x4000, "sub_4000"), (0x5000, "use_str")] {
            functions.add_function(Function {
                name: name.to_string(),
                start_address: a,
                end_address: None,
                calling_convention: CallingConvention::SysVAmd64,
                stack_frame_size: 0,
            });
        }
        let xrefs = XrefManager::new();
        let type_libs = TypeLibraryManager::default();
        let imports: Vec<Import> = vec![];

        let char_ptr = TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::Char)));
        let mut debug_info = DebugInfo::default();
        debug_info.function_signatures.insert(
            0x5000,
            FunctionSignature {
                name: "use_str".to_string(),
                return_type: TypeRef::Primitive(PrimitiveType::I32),
                parameters: vec![FunctionParameter {
                    name: "s".to_string(),
                    type_ref: char_ptr.clone(),
                }],
                calling_convention: String::new(),
                is_variadic: false,
                source: SignatureSource::DebugInfo,
            },
        );
        let types = TypeManager::default();

        let propagator =
            TypePropagator::new(&functions, &xrefs, &type_libs, &imports).with_il(&il_map);
        let result = propagator.propagate(&debug_info, &types);

        let g = result
            .get(&0x4000)
            .and_then(|i| i.signature.as_ref())
            .expect("G's return type should be inferred from the typed argument");
        assert_eq!(g.return_type, char_ptr);
        assert_eq!(g.name, "sub_4000");
    }

    #[test]
    fn inference_skips_across_control_flow() {
        use crate::analysis::abi::abi_registers;
        use crate::analysis::functions::CallingConvention;
        use crate::arch::Architecture;
        use crate::il::mlil::{MlilExpr, MlilInst, MlilStmt, SsaVar};
        use crate::il::ssa::DefUse;

        let var = |n: &str| SsaVar {
            name: n.to_string(),
            version: 0,
        };
        let call = |addr: u64, args: Vec<MlilExpr>| MlilExpr::Call {
            target: Box::new(MlilExpr::Const(addr)),
            args,
        };

        // Same shape as the return-inference test, but a conditional branch sits
        // between G's call and the arg-register copy — so the single-path link
        // is unsound and inference must NOT fire.
        //   rax = G(); if (...) goto; rdi = rax; rax = H(rdi)
        let mlil = MlilFunction {
            name: "C".to_string(),
            entry: 0x1000,
            instructions: vec![
                MlilInst {
                    address: 0x1000,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rax"),
                        src: call(0x4000, vec![]),
                    }],
                },
                MlilInst {
                    address: 0x1004,
                    stmts: vec![MlilStmt::BranchIf {
                        cond: MlilExpr::Const(0),
                        target: MlilExpr::Const(0x9999),
                    }],
                },
                MlilInst {
                    address: 0x1008,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rdi"),
                        src: MlilExpr::Var(var("rax")),
                    }],
                },
                MlilInst {
                    address: 0x100c,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rax"),
                        src: call(0x5000, vec![MlilExpr::Var(var("rdi"))]),
                    }],
                },
            ],
        };
        let abi = abi_registers(
            Architecture::X86_64,
            CallingConvention::SysVAmd64,
            BinaryFormat::Elf,
        )
        .unwrap();
        let defuse = DefUse::build(&mlil);
        let mut il_map = BTreeMap::new();
        il_map.insert(
            0x1000,
            FunctionIl {
                mlil,
                defuse,
                abi,
                arch: Architecture::X86_64,
            },
        );

        let mut functions = FunctionManager::default();
        for (a, name) in [(0x1000u64, "C"), (0x4000, "sub_4000"), (0x5000, "use_str")] {
            functions.add_function(Function {
                name: name.to_string(),
                start_address: a,
                end_address: None,
                calling_convention: CallingConvention::SysVAmd64,
                stack_frame_size: 0,
            });
        }
        let xrefs = XrefManager::new();
        let type_libs = TypeLibraryManager::default();
        let imports: Vec<Import> = vec![];

        let char_ptr = TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::Char)));
        let mut debug_info = DebugInfo::default();
        debug_info.function_signatures.insert(
            0x5000,
            FunctionSignature {
                name: "use_str".to_string(),
                return_type: TypeRef::Primitive(PrimitiveType::I32),
                parameters: vec![FunctionParameter {
                    name: "s".to_string(),
                    type_ref: char_ptr,
                }],
                calling_convention: String::new(),
                is_variadic: false,
                source: SignatureSource::DebugInfo,
            },
        );
        let types = TypeManager::default();

        let propagator =
            TypePropagator::new(&functions, &xrefs, &type_libs, &imports).with_il(&il_map);
        let result = propagator.propagate(&debug_info, &types);

        // The intervening branch makes the link unsound → no inference for G.
        assert!(
            result
                .get(&0x4000)
                .and_then(|i| i.signature.as_ref())
                .is_none(),
            "inference should not cross a control-flow transfer"
        );
    }

    #[test]
    fn backward_infers_param_type_from_typed_producer() {
        use crate::analysis::abi::abi_registers;
        use crate::analysis::functions::CallingConvention;
        use crate::arch::Architecture;
        use crate::il::mlil::{MlilExpr, MlilInst, MlilStmt, SsaVar};
        use crate::il::ssa::DefUse;

        let var = |n: &str| SsaVar {
            name: n.to_string(),
            version: 0,
        };
        let call = |addr: u64, args: Vec<MlilExpr>| MlilExpr::Call {
            target: Box::new(MlilExpr::Const(addr)),
            args,
        };

        // Caller C @0x1000:
        //   rax = H()        ; H @0x5000 (typed: returns char*)
        //   rdi = rax        ; move the typed value into the first arg register
        //   rax = G(rdi)     ; G @0x4000 (untyped) — its param0 is char*
        let mlil = MlilFunction {
            name: "C".to_string(),
            entry: 0x1000,
            instructions: vec![
                MlilInst {
                    address: 0x1000,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rax"),
                        src: call(0x5000, vec![]),
                    }],
                },
                MlilInst {
                    address: 0x1004,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rdi"),
                        src: MlilExpr::Var(var("rax")),
                    }],
                },
                MlilInst {
                    address: 0x1008,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rax"),
                        src: call(0x4000, vec![MlilExpr::Var(var("rdi"))]),
                    }],
                },
            ],
        };
        let abi = abi_registers(
            Architecture::X86_64,
            CallingConvention::SysVAmd64,
            BinaryFormat::Elf,
        )
        .unwrap();
        let defuse = DefUse::build(&mlil);
        let mut il_map = BTreeMap::new();
        il_map.insert(
            0x1000,
            FunctionIl {
                mlil,
                defuse,
                abi,
                arch: Architecture::X86_64,
            },
        );

        let mut functions = FunctionManager::default();
        for (a, name) in [(0x1000u64, "C"), (0x4000, "sub_4000"), (0x5000, "make_str")] {
            functions.add_function(Function {
                name: name.to_string(),
                start_address: a,
                end_address: None,
                calling_convention: CallingConvention::SysVAmd64,
                stack_frame_size: 0,
            });
        }
        let xrefs = XrefManager::new();
        let type_libs = TypeLibraryManager::default();
        let imports: Vec<Import> = vec![];

        let char_ptr = TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::Char)));
        let mut debug_info = DebugInfo::default();
        debug_info.function_signatures.insert(
            0x5000,
            FunctionSignature {
                name: "make_str".to_string(),
                return_type: char_ptr.clone(),
                parameters: vec![],
                calling_convention: String::new(),
                is_variadic: false,
                source: SignatureSource::DebugInfo,
            },
        );
        let types = TypeManager::default();

        let propagator =
            TypePropagator::new(&functions, &xrefs, &type_libs, &imports).with_il(&il_map);
        let result = propagator.propagate(&debug_info, &types);

        let g = result
            .get(&0x4000)
            .and_then(|i| i.signature.as_ref())
            .expect("G's parameter type should be inferred from the typed producer");
        assert_eq!(g.parameters.len(), 1);
        assert_eq!(g.parameters[0].type_ref, char_ptr);
    }

    #[test]
    fn fixpoint_resolves_a_two_hop_chain() {
        use crate::analysis::abi::abi_registers;
        use crate::analysis::functions::CallingConvention;
        use crate::arch::Architecture;
        use crate::il::mlil::{MlilExpr, MlilInst, MlilStmt, SsaVar};
        use crate::il::ssa::DefUse;

        let var = |n: &str| SsaVar {
            name: n.to_string(),
            version: 0,
        };
        let call = |addr: u64, args: Vec<MlilExpr>| MlilExpr::Call {
            target: Box::new(MlilExpr::Const(addr)),
            args,
        };
        // `rax = call(callee); rdi = rax; rax = call(sink)(rdi)` at `base`.
        let route = |base: u64, callee: u64, sink: u64| {
            vec![
                MlilInst {
                    address: base,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rax"),
                        src: call(callee, vec![]),
                    }],
                },
                MlilInst {
                    address: base + 4,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rdi"),
                        src: MlilExpr::Var(var("rax")),
                    }],
                },
                MlilInst {
                    address: base + 8,
                    stmts: vec![MlilStmt::Assign {
                        dest: var("rax"),
                        src: call(sink, vec![MlilExpr::Var(var("rdi"))]),
                    }],
                },
            ]
        };
        let abi = abi_registers(
            Architecture::X86_64,
            CallingConvention::SysVAmd64,
            BinaryFormat::Elf,
        )
        .unwrap();

        // F1: rax = C(); rdi = rax; B(rdi)   — round 1 types B.param0 from C.
        // F2: rax = A(); rdi = rax; B(rdi)   — round 2 types A.return from B.
        let mut il_map = BTreeMap::new();
        for (entry, callee, sink) in [(0x1000u64, 0x6000u64, 0x5000u64), (0x2000, 0x4000, 0x5000)] {
            let mlil = MlilFunction {
                name: format!("f_{entry:x}"),
                entry,
                instructions: route(entry, callee, sink),
            };
            let defuse = DefUse::build(&mlil);
            il_map.insert(
                entry,
                FunctionIl {
                    mlil,
                    defuse,
                    abi,
                    arch: Architecture::X86_64,
                },
            );
        }

        let mut functions = FunctionManager::default();
        for a in [0x1000u64, 0x2000, 0x4000, 0x5000, 0x6000] {
            functions.add_function(Function {
                name: format!("sub_{a:x}"),
                start_address: a,
                end_address: None,
                calling_convention: CallingConvention::SysVAmd64,
                stack_frame_size: 0,
            });
        }
        let xrefs = XrefManager::new();
        let type_libs = TypeLibraryManager::default();
        let imports: Vec<Import> = vec![];

        // Only C @0x6000 is seeded; everything else must be derived.
        let char_ptr = TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::Char)));
        let mut debug_info = DebugInfo::default();
        debug_info.function_signatures.insert(
            0x6000,
            FunctionSignature {
                name: "make_str".to_string(),
                return_type: char_ptr.clone(),
                parameters: vec![],
                calling_convention: String::new(),
                is_variadic: false,
                source: SignatureSource::DebugInfo,
            },
        );
        let types = TypeManager::default();

        let propagator =
            TypePropagator::new(&functions, &xrefs, &type_libs, &imports).with_il(&il_map);
        let result = propagator.propagate(&debug_info, &types);

        // Round 1: B's first parameter inferred from the typed producer C.
        let b = result
            .get(&0x5000)
            .and_then(|i| i.signature.as_ref())
            .expect("B should be typed in round 1");
        assert_eq!(b.parameters.first().map(|p| &p.type_ref), Some(&char_ptr));
        // Round 2: A's return inferred only after B became typed — requires the
        // fixpoint loop; a single pass would leave A untyped.
        let a = result
            .get(&0x4000)
            .and_then(|i| i.signature.as_ref())
            .expect("A should be typed in round 2 via the fixpoint");
        assert_eq!(a.return_type, char_ptr);
    }
}
