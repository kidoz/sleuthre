//! Control flow structuring: converts flat MLIL sequences into structured HLIL.
//!
//! This module recognizes patterns like:
//! - cmp/test + branch → if/else
//! - back edges → while/do-while loops
//! - Linear sequences → blocks

mod branch_calls;

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::analysis::abi::{abi_registers, float_bits};
use crate::analysis::functions::CallingConvention;
use crate::analysis::stack::{StackBase, StackVariable};
use crate::analysis::type_propagation::{FunctionTypeInfo, register_type};
use crate::il::hlil::{self, HlilExpr, HlilStmt};
use crate::il::mlil::{MlilExpr, MlilFunction, MlilStmt, SsaVar};
use crate::loader::BinaryFormat;
use crate::types::{PrimitiveType, TypeManager, TypeRef};

/// Information recovered about a function's signature: return type, parameters,
/// and local (stack) variables.
#[derive(Debug, Clone)]
pub struct DecompileInfo {
    /// C-style return type (e.g. "void", "int64_t").
    pub return_type: String,
    /// Parameter list as (type, name) pairs.
    pub params: Vec<(String, String)>,
    /// Local variable declarations as (type, name) pairs.
    pub locals: Vec<(String, String)>,
    /// Types that need to be defined before this function. Ordered so the
    /// emitted declarations are byte-identical across runs — golden output
    /// must not depend on hash iteration order, which varies per process.
    pub required_types: BTreeSet<String>,
    /// Header files that need to be included, ordered for the same reason as
    /// `required_types`.
    pub includes: BTreeSet<String>,
}

/// MLIL canonicalizes sub-registers to their widest architectural alias, so
/// ABI tables written with 32-bit x86 names must be widened before matching
/// MLIL variable names (`ecx` → `rcx`).
fn widen_to_mlil_name(reg: &str) -> String {
    match reg {
        "eax" => "rax",
        "ecx" => "rcx",
        "edx" => "rdx",
        _ => reg,
    }
    .to_string()
}

/// Resolve the ABI register model for `(arch, cc)`, deferring to
/// [`crate::analysis::abi::abi_registers`] as the single source of ABI truth.
///
/// A known calling convention is looked up directly; `Unknown` falls back to
/// the historical per-arch guesses (SysV on x86-64, AAPCS64 on ARM64, the
/// fastcall-shaped `ecx`/`edx` candidates on x86) so undetected functions
/// keep their current shape. The `format` argument of `abi_registers` only
/// disambiguates x86-64 with an *unknown* convention, which never reaches it
/// here, so a neutral `Raw` is passed.
fn resolve_abi(
    arch: crate::arch::Architecture,
    cc: CallingConvention,
) -> Option<crate::analysis::abi::AbiRegisters> {
    let known = match cc {
        CallingConvention::Unknown => None,
        _ => abi_registers(arch, cc, BinaryFormat::Raw),
    };
    known.or_else(|| {
        let fallback_cc = match arch {
            crate::arch::Architecture::X86_64 => CallingConvention::SysVAmd64,
            crate::arch::Architecture::Arm64 => CallingConvention::ArmAapcs,
            crate::arch::Architecture::X86 => CallingConvention::Fastcall,
            _ => return None,
        };
        abi_registers(arch, fallback_cc, BinaryFormat::Raw)
    })
}

/// Argument registers used to order detected parameters, in MLIL-canonical
/// naming and ABI position order. Empty when nothing is known (stack-only
/// conventions, unmodelled arches).
fn abi_arg_regs(arch: crate::arch::Architecture, cc: CallingConvention) -> Vec<String> {
    resolve_abi(arch, cc)
        .map(|abi| abi.arg_regs.iter().map(|r| widen_to_mlil_name(r)).collect())
        .unwrap_or_default()
}

// Keep unknown 32-bit x86 signatures consistent with analysis. The
// register heuristic for an untyped function is intentionally separate.
fn signature_regs(
    arch: crate::arch::Architecture,
    cc: CallingConvention,
    sig: &crate::types::FunctionSignature,
) -> Vec<Option<String>> {
    if sig
        .parameters
        .iter()
        .any(|p| float_bits(&p.type_ref).is_some())
        && let Some(regs) = resolve_abi(arch, cc).and_then(|abi| abi.scalar_locations(sig))
    {
        return regs
            .into_iter()
            .map(|loc| match loc {
                crate::analysis::abi::ScalarLocation::Register(name) => Some(name.to_string()),
                crate::analysis::abi::ScalarLocation::Stack(_) => None,
            })
            .collect();
    }
    if arch == crate::arch::Architecture::X86 && cc == CallingConvention::Unknown {
        Vec::new()
    } else {
        abi_arg_regs(arch, cc).into_iter().map(Some).collect()
    }
}

/// Registers that carry the integer return value, in MLIL-canonical naming.
/// The 32-bit `eax` alias is accepted alongside `rax` because MLIL built
/// outside the canonicalizing lowering path may still use it. Empty means
/// "treat as void".
fn abi_return_regs(arch: crate::arch::Architecture, cc: CallingConvention) -> Vec<String> {
    let Some(abi) = resolve_abi(arch, cc) else {
        return Vec::new();
    };
    let mut regs = vec![widen_to_mlil_name(abi.ret_reg)];
    if regs[0] == "rax" {
        regs.push("eax".to_string());
    }
    regs
}

/// The default integer C type for a target's natural word size: `int32_t` on
/// 32-bit targets (x86, ARM, MIPS32, RISC-V32), `int64_t` on 64-bit ones. Used
/// for register-derived locals, parameters, and return values when no more
/// specific type is known, so 32-bit binaries don't render everything as
/// `int64_t`.
fn default_word_type(arch: crate::arch::Architecture) -> &'static str {
    if arch.pointer_size() == 8 {
        "int64_t"
    } else {
        "int32_t"
    }
}

/// Q register operations render without Intel intrinsics.
fn mlil_uses_vector_ops(mlil: &MlilFunction) -> bool {
    fn expr_has_vector(expr: &crate::il::mlil::MlilExpr) -> bool {
        use crate::il::mlil::MlilExpr;
        match expr {
            MlilExpr::Select(args) => args.iter().any(expr_has_vector),
            MlilExpr::VectorOp { .. } => expr.q_operands().is_none(),
            MlilExpr::BinOp { left, right, .. } => expr_has_vector(left) || expr_has_vector(right),
            MlilExpr::UnaryOp { operand, .. } => expr_has_vector(operand),
            MlilExpr::Load { addr, .. } => expr_has_vector(addr),
            MlilExpr::Call { target, args } => {
                expr_has_vector(target) || args.iter().any(expr_has_vector)
            }
            _ => false,
        }
    }
    for inst in &mlil.instructions {
        for stmt in &inst.stmts {
            use crate::il::mlil::MlilStmt;
            let hit = match stmt {
                MlilStmt::Assign { src, .. } => expr_has_vector(src),
                MlilStmt::Store { addr, value, .. } => {
                    expr_has_vector(addr) || expr_has_vector(value)
                }
                MlilStmt::Jump { target } => expr_has_vector(target),
                MlilStmt::BranchIf { cond, target } => {
                    expr_has_vector(cond) || expr_has_vector(target)
                }
                MlilStmt::Call { target, args } => {
                    expr_has_vector(target) || args.iter().any(expr_has_vector)
                }
                _ => false,
            };
            if hit {
                return true;
            }
        }
    }
    false
}

/// Analyze the MLIL to recover function signature information:
/// which ABI registers are used as parameters, whether the function returns a
/// value, and what stack locals exist.
fn analyze_function_signature(
    mlil: &MlilFunction,
    instructions: &[crate::disasm::Instruction],
    arch: crate::arch::Architecture,
    _symbols: &HashMap<u64, String>,
    type_info: Option<&FunctionTypeInfo>,
    types: &TypeManager,
    cc: CallingConvention,
) -> (DecompileInfo, HashMap<(StackBase, i64), StackVariable>) {
    let mut params = detect_parameters(mlil, arch, cc);
    let mut return_type = detect_return_type(mlil, arch, cc);
    let mut required_types = BTreeSet::new();
    let mut includes = BTreeSet::new();

    // Default includes
    includes.insert("stdint.h".to_string());
    includes.insert("stdbool.h".to_string());

    // If the function uses SIMD ops, include Intel intrinsics so the emitted
    // `_mm_*` calls resolve. We wrap the include in a preprocessor guard so
    // non-x86 targets (ARM, MIPS, RISC-V) don't error on the missing header.
    if mlil_uses_vector_ops(mlil) {
        includes.insert("<GUARDED>immintrin.h".to_string());
    }

    // Override with propagated type info if available
    if let Some(sig) = type_info.and_then(|ti| ti.signature.as_ref()) {
        if sig.source.is_inferred() {
            // Partial signatures constrain only known slots. Keep register
            // display names bound to the reads already present in the body.
            if !matches!(
                sig.return_type,
                TypeRef::Primitive(crate::types::PrimitiveType::Void)
            ) {
                return_type = sig.return_type.display_name();
            }
            let regs = signature_regs(arch, cc, sig);
            for (slot, p) in sig.parameters.iter().enumerate() {
                let name = regs.get(slot).and_then(Option::as_ref).map_or_else(
                    || format!("arg{slot}"),
                    |reg| hlil::register_display_name(reg),
                );
                params.retain(|(_, n)| n != &name);
                params.insert(slot, (p.type_ref.display_name(), name));
            }
        } else {
            return_type = sig.return_type.display_name();
            params = sig
                .parameters
                .iter()
                .map(|p| (p.type_ref.display_name(), p.name.clone()))
                .collect();
        }

        // Track required types from signature
        collect_required_types(&sig.return_type, &mut required_types);
        for p in &sig.parameters {
            collect_required_types(&p.type_ref, &mut required_types);
        }
    }

    if let Some(info) = type_info {
        for (ty, name) in &mut params {
            if let Some(t) = info.var_types.get(name) {
                *ty = t.display_name();
                collect_required_types(t, &mut required_types);
            }
        }
    }

    let mut stack_vars = recover_locals(instructions, arch);

    // Debug info, when present, is authoritative over the heuristic scan: an
    // imported local replaces the synthetic `var_<offset>` name and type at
    // the same stack slot, so pseudocode reads with the original source names.
    let func_addr = instructions.first().map(|i| i.address).unwrap_or(0);
    let debug_locals = types.local_variables.get(&func_addr);
    let mut local_types: Vec<(String, String)> = Vec::new();
    if let Some(vars) = debug_locals {
        apply_debug_locals(&mut stack_vars, vars, &mut required_types);
        // Register- and address-located debug locals have no stack slot to
        // attach to, but still belong in the declaration list.
        for v in vars {
            if !matches!(v.location, crate::types::VariableLocation::Stack(_)) {
                collect_required_types(&v.type_ref, &mut required_types);
                local_types.push((v.type_ref.display_name(), v.name.clone()));
            }
        }
    }

    let mut locals: Vec<(String, String)> = stack_vars
        .iter()
        .map(|v| match &v.debug_type {
            Some(ty) => (ty.clone(), v.name.clone()),
            None if arch == crate::arch::Architecture::Arm64 && v.size == 16 => {
                (hlil::VEC128.into(), v.name.clone())
            }
            None => (format!("{}", v.type_hint), v.name.clone()),
        })
        .collect();
    locals.extend(local_types);

    let mut stack_map = HashMap::new();
    for var in &stack_vars {
        stack_map.insert((var.base, var.offset), var.clone());
    }

    (
        DecompileInfo {
            return_type,
            params,
            locals,
            required_types,
            includes,
        },
        stack_map,
    )
}

/// Overlay debug-info locals onto heuristically recovered stack slots.
///
/// Matching is by stack offset. DWARF `DW_OP_fbreg` offsets and PDB
/// `S_REGREL32` offsets are frame-base relative, which may or may not be the
/// same base register the disassembly scan saw, so an exact `(base, offset)`
/// hit wins and an unambiguous offset (recorded under exactly one base) is
/// accepted as a fallback — the same rule [`lookup_stack_slot`] uses when
/// lifting. Ambiguous offsets are left to the heuristic name.
fn apply_debug_locals(
    stack_vars: &mut [StackVariable],
    debug_locals: &[crate::types::VariableInfo],
    required_types: &mut BTreeSet<String>,
) {
    for var in debug_locals {
        let crate::types::VariableLocation::Stack(offset) = var.location else {
            continue;
        };
        let matches: Vec<usize> = stack_vars
            .iter()
            .enumerate()
            .filter(|(_, sv)| sv.offset == offset)
            .map(|(i, _)| i)
            .collect();
        let [idx] = matches[..] else {
            continue; // no slot, or an ambiguous one — keep the recovered name
        };
        stack_vars[idx].name = var.name.clone();
        stack_vars[idx].debug_type = Some(var.type_ref.display_name());
        collect_required_types(&var.type_ref, required_types);
    }
}

fn collect_required_types(ty: &TypeRef, required: &mut BTreeSet<String>) {
    match ty {
        TypeRef::Primitive(p) => {
            if matches!(
                p,
                PrimitiveType::U8
                    | PrimitiveType::U16
                    | PrimitiveType::U32
                    | PrimitiveType::U64
                    | PrimitiveType::I8
                    | PrimitiveType::I16
                    | PrimitiveType::I32
                    | PrimitiveType::I64
            ) {
                // stdint.h handles these
            }
        }
        TypeRef::Named(name) => {
            required.insert(name.clone());
        }
        TypeRef::Pointer(inner)
        | TypeRef::Array { element: inner, .. }
        | TypeRef::Const(inner)
        | TypeRef::Volatile(inner) => {
            collect_required_types(inner, required);
        }
        TypeRef::FunctionPointer {
            return_type,
            params,
            ..
        } => {
            collect_required_types(return_type, required);
            for p in params {
                collect_required_types(p, required);
            }
        }
    }
}

/// Whether a (canonical) register can be a function parameter — a
/// general-purpose register, excluding stack/frame/PC pointers, flags, and
/// synthetic registers.
fn is_param_candidate_register(name: &str) -> bool {
    if name.starts_with("__") || name.starts_with("flag_") {
        return false;
    }
    !matches!(
        name,
        // stack / frame / program-counter / link registers across arches,
        // plus the segment bases, which are always read before written but
        // are never arguments.
        "rsp"
            | "esp"
            | "sp"
            | "spl"
            | "rbp"
            | "ebp"
            | "bp"
            | "rip"
            | "eip"
            | "ip"
            | "pc"
            | "lr"
            | "fp"
            | "gs_base"
            | "fs_base"
    )
}

/// Detect function parameters: any general-purpose register read before it is
/// written is an incoming value, i.e. a parameter (the calling convention may
/// pass it in a register, or it is a register-args `__usercall`-style
/// function). Each parameter is named with the same display name the body
/// uses for that register, so the reads bind to the declaration instead of
/// appearing as phantom uninitialized locals. ABI argument registers of the
/// function's detected calling convention are ordered first (in ABI order,
/// so Win64 functions get `rcx, rdx, r8, r9` rather than SysV); other
/// incoming registers follow in first-seen order.
fn detect_parameters(
    mlil: &MlilFunction,
    arch: crate::arch::Architecture,
    cc: CallingConvention,
) -> Vec<(String, String)> {
    let mut abi_regs = abi_arg_regs(arch, cc);

    let mut written: HashSet<String> = HashSet::new();
    // (register, first-seen index), preserving discovery order.
    let mut incoming: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for inst in &mlil.instructions {
        for stmt in &inst.stmts {
            // Collect reads first, then mark writes (a read in the same
            // statement still precedes the write of the destination).
            for reg_name in collect_reads_from_stmt(stmt) {
                if is_param_candidate_register(&reg_name)
                    && !written.contains(&reg_name)
                    && !seen.contains(&reg_name)
                {
                    seen.insert(reg_name.clone());
                    incoming.push(reg_name);
                }
            }
            if let MlilStmt::Assign { dest, .. } = stmt {
                written.insert(dest.name.clone());
            }
        }
    }

    // AAPCS64 passes short vectors in a separate V0-V7 bank. Source
    // order in an EOR need not match argument order.
    if arch == crate::arch::Architecture::Arm64 && incoming.iter().any(|r| r.starts_with('q')) {
        abi_regs.extend((0..8).map(|i| format!("q{i}")));
    }
    // Order: ABI argument registers first (in ABI order), then the rest in
    // first-seen order.
    incoming.sort_by_key(|r| abi_regs.iter().position(|ar| ar == r).unwrap_or(usize::MAX));

    incoming
        .iter()
        .map(|reg| {
            (
                default_word_type(arch).to_string(),
                crate::il::hlil::register_display_name(reg),
            )
        })
        .collect()
}

/// Recursively collect all register names that are read in an MLIL statement.
fn collect_reads_from_stmt(stmt: &MlilStmt) -> Vec<String> {
    match stmt {
        MlilStmt::Assign { src, .. } => collect_reads_from_expr(src),
        MlilStmt::Store { addr, value, .. } => {
            let mut reads = collect_reads_from_expr(addr);
            reads.extend(collect_reads_from_expr(value));
            reads
        }
        MlilStmt::BranchIf { cond, target } => {
            let mut reads = collect_reads_from_expr(cond);
            reads.extend(collect_reads_from_expr(target));
            reads
        }
        MlilStmt::Jump { target } => collect_reads_from_expr(target),
        MlilStmt::Call { target, args } => {
            let mut reads = collect_reads_from_expr(target);
            for a in args {
                reads.extend(collect_reads_from_expr(a));
            }
            reads
        }
        MlilStmt::Return | MlilStmt::Nop | MlilStmt::Unimplemented { .. } => vec![],
    }
}

/// Recursively collect all register names referenced in an MLIL expression.
fn collect_reads_from_expr(expr: &MlilExpr) -> Vec<String> {
    match expr {
        MlilExpr::Var(ssa) => vec![ssa.name.clone()],
        MlilExpr::Cast { operand, .. } => collect_reads_from_expr(operand),
        MlilExpr::Const(_) => vec![],
        MlilExpr::Load { addr, .. } => collect_reads_from_expr(addr),
        MlilExpr::BinOp { left, right, .. } => {
            let mut reads = collect_reads_from_expr(left);
            reads.extend(collect_reads_from_expr(right));
            reads
        }
        MlilExpr::UnaryOp { operand, .. } => collect_reads_from_expr(operand),
        MlilExpr::Phi(vars) => vars.iter().map(|v| v.name.clone()).collect(),
        MlilExpr::Call { target, args } => {
            let mut reads = collect_reads_from_expr(target);
            for arg in args {
                reads.extend(collect_reads_from_expr(arg));
            }
            reads
        }
        MlilExpr::Select(operands) => {
            let mut reads = Vec::new();
            for op in operands.as_ref() {
                reads.extend(collect_reads_from_expr(op));
            }
            reads
        }
        MlilExpr::VectorOp { operands, .. } => {
            let mut reads = Vec::new();
            for op in operands {
                reads.extend(collect_reads_from_expr(op));
            }
            reads
        }
    }
}

// A leaf ending with a write to the short-vector return register can
// supply a 128-bit result. Do not guess across a call or control-flow join.
fn returns_q0(mlil: &MlilFunction) -> bool {
    let mut stmts = mlil.instructions.iter().flat_map(|i| &i.stmts).rev();
    if !matches!(stmts.next(), Some(MlilStmt::Return)) {
        return false;
    }
    // Stack cleanup and NOPs disappear before return folding.
    let last = stmts.find(|s| {
        !matches!(s, MlilStmt::Nop)
            && !matches!(s, MlilStmt::Assign { dest, .. } if dest.name == "sp")
    });
    matches!(last, Some(MlilStmt::Assign { dest, src }) if dest.name == "q0"
        && (matches!(src, MlilExpr::Load { size: 16, .. }) || src.q_operands().is_some()))
        && stmts.all(|s| {
            matches!(
                s,
                MlilStmt::Assign { .. } | MlilStmt::Store { .. } | MlilStmt::Nop
            )
        })
}

// Use transfers and Q operations to identify vector inputs and SSA temporaries.
// The scalar type inference pass has no 128-bit integer type.
fn type_vector_transfers(mlil: &MlilFunction, info: &mut DecompileInfo) {
    let mut vectors = HashSet::new();
    for stmt in mlil.instructions.iter().flat_map(|i| &i.stmts) {
        let reg = match stmt {
            MlilStmt::Assign {
                dest,
                src: MlilExpr::Load { size: 16, .. },
            } => dest,
            MlilStmt::Assign { dest, src } => {
                let Some(operands) = src.q_operands() else {
                    continue;
                };
                for operand in operands {
                    if let MlilExpr::Var(source) = operand {
                        vectors.insert(hlil::pretty_var_name(source));
                    }
                }
                dest
            }
            MlilStmt::Store {
                value: MlilExpr::Var(src),
                size: 16,
                ..
            } => src,
            _ => continue,
        };
        vectors.insert(hlil::pretty_var_name(reg));
    }
    for (ty, name) in info.params.iter_mut().chain(&mut info.locals) {
        if vectors.contains(name) {
            *ty = hlil::VEC128.into();
        }
    }
}

/// Detect whether the function returns a value by looking for assignments to
/// the calling convention's return register (rax/eax on x86_64, x0 on ARM64,
/// r0 on ARM32, a0 on RISC-V) just before a Return statement. A special
/// case: `xor eax, eax` (which folds to `eax = 0`) is a common "return 0"
/// idiom, but in many cases it is simply clearing the register before `ret`
/// -- we treat it as void unless there is a non-zero assignment.
fn detect_return_type(
    mlil: &MlilFunction,
    arch: crate::arch::Architecture,
    cc: CallingConvention,
) -> String {
    let return_regs = abi_return_regs(arch, cc);
    if return_regs.is_empty() {
        return "void".to_string();
    }

    // Walk instructions backwards looking for Return preceded by an assignment
    // to a return register.
    let insts = &mlil.instructions;
    for (idx, inst) in insts.iter().enumerate() {
        for stmt in &inst.stmts {
            if matches!(stmt, MlilStmt::Return) {
                // Look backwards from this Return for an assignment to a return reg.
                if let Some(assign_value) = find_return_assign(insts, idx, &return_regs) {
                    // xor eax, eax folds to const 0 — treat as void.
                    if is_zero_const(&assign_value) {
                        continue;
                    }
                    return default_word_type(arch).to_string();
                }
            }
        }
    }

    "void".to_string()
}

/// Search backwards from `ret_idx` for an assignment to one of `return_regs`.
/// Returns the source expression if found.
fn find_return_assign(
    insts: &[crate::il::mlil::MlilInst],
    ret_idx: usize,
    return_regs: &[String],
) -> Option<MlilExpr> {
    // Check the same instruction first, then walk backwards up to 3 instructions.
    let start = ret_idx.saturating_sub(3);
    for i in (start..=ret_idx).rev() {
        // The extra GPR assignment of a vector transfer is base writeback.
        if matches!(
            insts[i].stmts.first(),
            Some(
                MlilStmt::Store { size: 16, .. }
                    | MlilStmt::Assign {
                        src: MlilExpr::Load { size: 16, .. },
                        ..
                    }
            )
        ) {
            continue;
        }
        for stmt in insts[i].stmts.iter().rev() {
            if matches!(stmt, MlilStmt::Call { .. } | MlilStmt::Unimplemented { .. }) {
                return None;
            }
            if let MlilStmt::Assign { dest, src } = stmt
                && return_regs.contains(&dest.name)
            {
                return Some(src.clone());
            }
        }
    }
    None
}

/// Check whether an MLIL expression is a zero constant (from xor reg, reg).
fn is_zero_const(expr: &MlilExpr) -> bool {
    matches!(expr, MlilExpr::Const(0))
}

/// Follow direct edges before lifting dead bytes into parameters or jump tables.
/// A reachable computed transfer may enter any later block. Keep the entire
/// range in that case so the switch recovery pass sees all possible cases.
pub(crate) fn retain_reachable(func: &mut MlilFunction) {
    let instructions = &func.instructions;
    let mut seen = vec![false; instructions.len()];
    let mut pending = vec![0];
    while let Some(i) = pending.pop() {
        let Some(inst) = instructions.get(i) else {
            continue;
        };
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        let mut falls_through = true;
        for stmt in &inst.stmts {
            match stmt {
                MlilStmt::BranchIf { target, .. } | MlilStmt::Jump { target } => {
                    let MlilExpr::Const(addr) = target else {
                        return;
                    };
                    if let Ok(index) = instructions.binary_search_by_key(addr, |ins| ins.address) {
                        pending.push(index);
                    }
                    if matches!(stmt, MlilStmt::Jump { .. }) {
                        falls_through = false;
                    }
                }
                MlilStmt::Return => falls_through = false,
                _ => {}
            }
        }
        if falls_through {
            pending.push(i + 1);
        }
    }
    let mut live = seen.into_iter();
    func.instructions.retain(|_| live.next().unwrap_or(false));
}

/// Check the actual call/return sequence before dead-store elimination can
/// hide a result clobber. A local prototype takes precedence over inference.
fn forwarded_result(
    mlil: &MlilFunction,
    arch: crate::arch::Architecture,
    instructions: &[crate::disasm::Instruction],
    types: &TypeManager,
    calls: &std::collections::BTreeMap<u64, crate::project::CallPrototype>,
) -> Option<(u64, bool)> {
    use crate::arch::Architecture;
    if !matches!(arch, Architecture::X86_64 | Architecture::Arm64) {
        return None;
    }
    let ret = &types.function_signatures.get(&mlil.entry)?.return_type;
    if !register_type(ret) {
        return None;
    }
    let (last, body) = mlil.instructions.split_last()?;
    if !matches!(last.stmts.as_slice(), [MlilStmt::Return]) {
        return None;
    }
    // AArch64: stp x29,x30,[sp,#-16]! / optional mov x29,sp /
    // bl target / ldp x29,x30,[sp],#16 / ret. Match the exact frame pair.
    let frame = arch == Architecture::Arm64
        && matches!(body.len(), 3 | 4)
        && instructions.get(..body.len()).is_some_and(|ins| {
            ins[0].bytes == 0xa9bf7bfdu32.to_le_bytes()
                && (ins.len() == 3 || ins[1].bytes == 0x910003fdu32.to_le_bytes())
                && ins[ins.len() - 1].bytes == 0xa8c17bfdu32.to_le_bytes()
                && ins.iter().zip(body).all(|(i, b)| i.address == b.address)
        });
    let call = body.iter().rev().nth(usize::from(frame))?;
    let [
        MlilStmt::Call {
            target: MlilExpr::Const(target),
            ..
        },
    ] = call.stmts.as_slice()
    else {
        return None;
    };
    if calls.contains_key(&call.address)
        || body.iter().flat_map(|i| &i.stmts).any(|s| {
            matches!(
                s,
                MlilStmt::Jump { .. }
                    | MlilStmt::BranchIf { .. }
                    | MlilStmt::Return
                    | MlilStmt::Unimplemented { .. }
            )
        })
        || &types.function_signatures.get(target)?.return_type != ret
    {
        return None;
    }
    Some((call.address, frame))
}

/// Recover the register prefix defined in this block and retain each argument's
/// instruction even when propagation replaces the register with a literal.
pub(crate) fn recover_register_call_args(
    func: &mut MlilFunction,
    arch: crate::arch::Architecture,
    caller: CallingConvention,
    convention: impl Fn(u64) -> Option<CallingConvention>,
    types: &TypeManager,
    calls: &std::collections::BTreeMap<u64, crate::project::CallPrototype>,
) -> hlil::CallOrigins {
    use crate::arch::Architecture;
    let mut origins = HashMap::new();
    if !matches!(arch, Architecture::X86_64 | Architecture::Arm64) {
        return origins;
    }
    let mut targets: HashSet<u64> = HashSet::new();
    for inst in &func.instructions {
        for stmt in &inst.stmts {
            match stmt {
                MlilStmt::Jump { target } | MlilStmt::BranchIf { target, .. } => {
                    if let MlilExpr::Const(a) = target {
                        targets.insert(*a);
                    }
                }
                _ => {}
            }
        }
    }

    // Latest version of each argument register defined in the current block.
    let mut defined = HashMap::new();
    // Entry arguments have no defining instruction in this function.
    // Forward a live-in only when both signatures agree on its register type.
    let mut incoming = types
        .function_signatures
        .get(&func.entry)
        .zip(resolve_abi(arch, caller));
    for inst in &mut func.instructions {
        if targets.contains(&inst.address) {
            incoming = None;
            defined.clear();
        }
        for stmt in &mut inst.stmts {
            match stmt {
                MlilStmt::Call { target, args } => {
                    let address = match target {
                        MlilExpr::Const(addr) => Some(*addr),
                        MlilExpr::Load { addr, .. } => match addr.as_ref() {
                            MlilExpr::Const(addr) => Some(*addr),
                            _ => None,
                        },
                        _ => None,
                    };
                    let proto = calls.get(&inst.address);
                    let cc = proto
                        .map(|p| p.convention)
                        .or_else(|| address.and_then(&convention))
                        .filter(|cc| *cc != CallingConvention::Unknown)
                        .unwrap_or(caller);
                    let count = address
                        .and_then(|a| types.function_signatures.get(&a))
                        .filter(|sig| !sig.is_variadic && !sig.source.is_inferred())
                        .map_or(usize::MAX, |sig| sig.parameters.len());
                    let count = proto.map_or(count, |p| p.parameters.len());
                    if proto.is_some() {
                        args.clear();
                    }
                    if args.is_empty()
                        && let Some(abi) = resolve_abi(arch, cc)
                    {
                        for &reg in abi.arg_regs.iter().take(count) {
                            let Some(&(version, site)) = defined.get(reg) else {
                                if proto.is_none()
                                    && let Some(sig) =
                                        address.and_then(|a| types.function_signatures.get(&a))
                                    && let Some(expected) = sig.parameters.get(args.len())
                                    && let Some((caller_sig, input)) = incoming
                                    && let Some(i) = input.arg_regs.iter().position(|&r| r == reg)
                                    && caller_sig
                                        .parameters
                                        .get(i)
                                        .is_some_and(|p| p.type_ref == expected.type_ref)
                                    && sig.parameters[..=args.len()]
                                        .iter()
                                        .all(|p| register_type(&p.type_ref))
                                    && caller_sig.parameters[..=i]
                                        .iter()
                                        .all(|p| register_type(&p.type_ref))
                                {
                                    args.push(MlilExpr::Var(SsaVar {
                                        name: reg.into(),
                                        version: crate::il::mlil::VER_UNKNOWN,
                                    }));
                                    // A forwarded entry value fills the gap only for known
                                    // slots. Do not expose unrelated trailing temporaries.
                                    if args.len() == sig.parameters.len() {
                                        break;
                                    }
                                    continue;
                                }
                                if proto.is_some() {
                                    origins.insert(
                                        (inst.address, args.len()),
                                        hlil::AnnotationKind::UnresolvedArgument {
                                            call: inst.address,
                                            register: reg.into(),
                                            index: args.len(),
                                        },
                                    );
                                    args.push(MlilExpr::Var(SsaVar {
                                        name: reg.into(),
                                        version: crate::il::mlil::VER_UNKNOWN,
                                    }));
                                    continue;
                                }
                                break;
                            };
                            origins.insert(
                                (inst.address, args.len()),
                                hlil::AnnotationKind::Argument {
                                    call: inst.address,
                                    definition: site,
                                    target: address,
                                    register: reg.into(),
                                    index: args.len(),
                                },
                            );
                            args.push(MlilExpr::Var(SsaVar {
                                name: reg.into(),
                                version,
                            }));
                        }
                    }
                    incoming = None;
                    defined.clear();
                }
                MlilStmt::Assign { dest, .. } => {
                    defined.insert(dest.name.clone(), (dest.version, inst.address));
                }
                MlilStmt::Jump { .. }
                | MlilStmt::BranchIf { .. }
                | MlilStmt::Return
                | MlilStmt::Unimplemented { .. } => {
                    incoming = None;
                    defined.clear();
                }
                _ => {}
            }
        }
    }
    origins
}

/// Recover the implicit register arguments of x86 `thiscall`/`fastcall` calls.
///
/// `thiscall` (C++ member functions) passes the object pointer in `ecx`;
/// `fastcall` passes the first two integer arguments in `ecx`, `edx`. These are
/// *prepended* to any stack arguments already recovered, so a member call reads
/// `Method(this, a, b)`. The callee's convention comes from `conventions` (keyed
/// by call-target address); indirect calls and other conventions are untouched.
/// Must run after [`version_defs_and_uses`] so the register names its reaching
/// definition.
fn recover_x86_this_arguments(
    func: &mut MlilFunction,
    arch: crate::arch::Architecture,
    conventions: &HashMap<u64, CallingConvention>,
) {
    if arch != crate::arch::Architecture::X86 {
        return;
    }

    let mut targets: HashSet<u64> = HashSet::new();
    for inst in &func.instructions {
        for stmt in &inst.stmts {
            match stmt {
                MlilStmt::Jump { target } | MlilStmt::BranchIf { target, .. } => {
                    if let MlilExpr::Const(a) = target {
                        targets.insert(*a);
                    }
                }
                _ => {}
            }
        }
    }

    // Latest in-block version of each register, for naming the reaching def.
    let mut defined: HashMap<String, u32> = HashMap::new();
    for inst in &mut func.instructions {
        if targets.contains(&inst.address) {
            defined.clear();
        }
        for stmt in &mut inst.stmts {
            match stmt {
                MlilStmt::Call { target, args } => {
                    let regs: &[&str] = match target {
                        MlilExpr::Const(addr) => match conventions.get(addr) {
                            Some(CallingConvention::Thiscall) => &["rcx"],
                            Some(CallingConvention::Fastcall) => &["rcx", "rdx"],
                            _ => &[],
                        },
                        _ => &[],
                    };
                    if !regs.is_empty() {
                        let mut prepended: Vec<MlilExpr> = regs
                            .iter()
                            .map(|r| {
                                MlilExpr::Var(SsaVar {
                                    name: (*r).to_string(),
                                    version: defined.get(*r).copied().unwrap_or(0),
                                })
                            })
                            .collect();
                        prepended.append(args);
                        *args = prepended;
                    }
                }
                MlilStmt::Assign { dest, .. } => {
                    defined.insert(dest.name.clone(), dest.version);
                }
                _ => {}
            }
        }
    }
}

/// Recover stack-local variable declarations from raw instructions.
fn recover_locals(
    instructions: &[crate::disasm::Instruction],
    arch: crate::arch::Architecture,
) -> Vec<StackVariable> {
    crate::analysis::stack::recover_stack_variables(instructions, arch)
}

/// Remove statements that are unreachable because they follow an unconditional
/// control transfer (`return`/`goto`/`break`/`continue`) with no intervening
/// label. In structured HLIL the only way back into such code is a label (a goto
/// target), so everything up to the next label is dead.
fn prune_unreachable_statements(stmts: &mut Vec<HlilStmt>) {
    let mut result = Vec::with_capacity(stmts.len());
    let mut dead = false;
    for mut stmt in std::mem::take(stmts) {
        if matches!(stmt.statement(), HlilStmt::Label(_)) {
            dead = false;
        } else if dead {
            continue;
        }

        // Recurse into nested bodies of kept statements.
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                prune_unreachable_statements(then_body);
                prune_unreachable_statements(else_body);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => prune_unreachable_statements(body),
            HlilStmt::Block(inner) => prune_unreachable_statements(inner),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    prune_unreachable_statements(body);
                }
                prune_unreachable_statements(default);
            }
            _ => {}
        }

        let terminates = matches!(
            stmt.statement(),
            HlilStmt::Return(_)
                | HlilStmt::Goto(_)
                | HlilStmt::IndirectGoto(_)
                | HlilStmt::Break
                | HlilStmt::Continue
        );
        result.push(stmt);
        if terminates {
            dead = true;
        }
    }
    *stmts = result;
}

/// Remove control-flow noise where a `goto` targets the statement that
/// immediately follows it — the most common artifact of branch-based
/// structuring. Two shapes are collapsed, recursively and at every nesting
/// level:
///
/// - a bare `goto L;` directly before `L:` (the jump is a fall-through);
/// - an `if (c) { ... } else { goto L }` directly before `L:` — the else
///   branch is equivalent to no else, since control reaches `L` regardless.
///
/// A trailing `goto L` as the last statement of a `then`/`else` body is also
/// dropped when `L` is the statement right after the enclosing `if`. This is
/// purely cosmetic and order-preserving; `remove_unused_labels` then deletes
/// any label left with no referent.
fn eliminate_redundant_gotos(stmts: &mut Vec<HlilStmt>) {
    // First recurse so inner bodies are simplified before we look across the
    // boundary between a body's tail and the following label.
    for stmt in stmts.iter_mut() {
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                eliminate_redundant_gotos(then_body);
                eliminate_redundant_gotos(else_body);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => eliminate_redundant_gotos(body),
            HlilStmt::Block(inner) => eliminate_redundant_gotos(inner),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases.iter_mut() {
                    eliminate_redundant_gotos(body);
                }
                eliminate_redundant_gotos(default);
            }
            _ => {}
        }
    }

    // The label following statement `i` (skipping the goto we may drop) is the
    // first `Label` reachable as the next statement.
    let mut i = 0;
    while i < stmts.len() {
        let next_label = match stmts.get(i + 1).map(HlilStmt::statement) {
            Some(HlilStmt::Label(addr)) => Some(*addr),
            _ => None,
        };

        // Shape 1: bare `goto L;` right before `L:`.
        if let HlilStmt::Goto(addr) = stmts[i].statement()
            && next_label == Some(*addr)
        {
            stmts.remove(i);
            continue;
        }

        // Shape 2: `if (...) {..} else { goto L }` right before `L:` — drop
        // the else; and a trailing `goto L` at the end of either branch.
        if let HlilStmt::If {
            then_body,
            else_body,
            ..
        } = stmts[i].statement_mut()
            && let Some(label) = next_label
        {
            drop_trailing_goto_to(then_body, label);
            drop_trailing_goto_to(else_body, label);
        }

        i += 1;
    }
}

/// Drop a `goto label` that is the last statement of `body`.
fn drop_trailing_goto_to(body: &mut Vec<HlilStmt>, label: u64) {
    if let Some(HlilStmt::Goto(addr)) = body.last().map(HlilStmt::statement)
        && *addr == label
    {
        body.pop();
    }
}

fn remove_unused_labels(stmts: &mut Vec<HlilStmt>) {
    // 1. Collect used labels
    let mut used = HashSet::new();
    collect_used_labels(stmts, &mut used);

    // 2. Remove unused labels
    stmts.retain(|stmt| {
        if let HlilStmt::Label(addr) = stmt {
            used.contains(addr)
        } else {
            true
        }
    });

    // Recurse
    for stmt in stmts {
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                remove_unused_labels(then_body);
                remove_unused_labels(else_body);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => {
                remove_unused_labels(body);
            }
            HlilStmt::Block(inner) => remove_unused_labels(inner),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    remove_unused_labels(body);
                }
                remove_unused_labels(default);
            }
            _ => {}
        }
    }
}

fn collect_used_labels(stmts: &[HlilStmt], used: &mut HashSet<u64>) {
    for stmt in stmts {
        match stmt.statement() {
            HlilStmt::Goto(addr) => {
                used.insert(*addr);
            }
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_used_labels(then_body, used);
                collect_used_labels(else_body, used);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => {
                collect_used_labels(body, used);
            }
            HlilStmt::Block(inner) => collect_used_labels(inner, used),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    collect_used_labels(body, used);
                }
                collect_used_labels(default, used);
            }
            _ => {}
        }
    }
}

/// Post-pass: fold `result = expr; return;` into `return expr;`.
#[cfg(test)]
fn fold_return_values(stmts: &mut Vec<HlilStmt>) {
    fold_register_returns(stmts, "result")
}

fn fold_register_returns(stmts: &mut Vec<HlilStmt>, register: &str) {
    let mut i = 0;
    while i + 1 < stmts.len() {
        let should_fold = {
            if let HlilStmt::Assign {
                dest: HlilExpr::Var(name),
                ..
            } = stmts[i].statement()
            {
                (name == register
                    || name
                        .strip_prefix(register)
                        .is_some_and(|suffix| suffix.starts_with('_')))
                    && matches!(stmts[i + 1].statement(), HlilStmt::Return(None))
            } else {
                false
            }
        };
        if should_fold {
            let src = if let HlilStmt::Assign { src, .. } = stmts[i].statement() {
                src.clone()
            } else {
                unreachable!()
            };
            let ret = stmts.remove(i + 1);
            *stmts[i].statement_mut() = HlilStmt::Return(Some(src));
            stmts[i].merge_origins(&ret);
        }
        i += 1;
    }
    // Recurse into nested bodies.
    for stmt in stmts.iter_mut() {
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                fold_register_returns(then_body, register);
                fold_register_returns(else_body, register);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => {
                fold_register_returns(body, register);
            }
            HlilStmt::Block(inner) => fold_register_returns(inner, register),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    fold_register_returns(body, register);
                }
                fold_register_returns(default, register);
            }
            _ => {}
        }
    }
}

/// Post-pass: detect `init; while(cond) { body; update; }` and convert to
/// `for(init; cond; update) { body; }`.
///
/// Pattern matched:
///   Assign { ... }          <- init
///   While { cond, body }    <- body must end with an Assign (the update)
fn detect_for_loops(stmts: &mut Vec<HlilStmt>) {
    let mut i = 0;
    while i + 1 < stmts.len() {
        // Pattern: Assign followed by While whose body ends with an Assign
        let should_convert = matches!(stmts[i].statement(), HlilStmt::Assign { .. })
            && matches!(stmts[i + 1].statement(), HlilStmt::While { body, .. } if body.len() >= 2 && matches!(body.last().map(HlilStmt::statement), Some(HlilStmt::Assign { .. })));

        if should_convert {
            let init = Box::new(stmts[i].statement().clone());
            if let HlilStmt::While { cond, body } = stmts[i + 1].statement() {
                let update = body.last().expect("loop body length checked above");
                let update = Box::new(update.clone());
                let loop_body = body[..body.len() - 1].to_vec();
                let cond = cond.clone();

                let loop_stmt = stmts.remove(i + 1);
                stmts[i].merge_origins(&loop_stmt);
                stmts[i].merge_origins(&update);
                *stmts[i].statement_mut() = HlilStmt::For {
                    init,
                    cond,
                    update,
                    body: loop_body,
                };
                continue;
            }
        }
        i += 1;
    }

    // Recurse into nested structures
    for stmt in stmts.iter_mut() {
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                detect_for_loops(then_body);
                detect_for_loops(else_body);
            }
            HlilStmt::While { body, .. } | HlilStmt::DoWhile { body, .. } => {
                detect_for_loops(body);
            }
            HlilStmt::For { body, .. } => detect_for_loops(body),
            HlilStmt::Block(inner) => detect_for_loops(inner),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    detect_for_loops(body);
                }
                detect_for_loops(default);
            }
            _ => {}
        }
    }
}

/// Replace stack pointer dereferences with named local variables.
fn lift_stack_refs(stmts: &mut [HlilStmt], stack_map: &HashMap<(StackBase, i64), StackVariable>) {
    for stmt in stmts {
        lift_stack_refs_in_stmt(stmt, stack_map);
    }
}

/// Look up the variable for a `(base, offset)` slot referenced by the HLIL.
///
/// Recovery classifies slots from the disassembly text (`[ebp-0xc]` is
/// frame-pointer-relative), but MLIL's stack simulation can rewrite the same
/// access to be stack-pointer-relative, so the base kinds disagree even though
/// the offset matches. When the offset is unambiguous — recorded under exactly
/// one base — fall back to that variable rather than leaving the access as raw
/// pointer arithmetic. A genuine collision (both bases carrying the same
/// offset) keeps the slots distinct.
fn lookup_stack_slot(
    stack_map: &HashMap<(StackBase, i64), StackVariable>,
    slot: (StackBase, i64),
) -> Option<&StackVariable> {
    if let Some(var) = stack_map.get(&slot) {
        return Some(var);
    }
    let (_, offset) = slot;
    let mut matches = stack_map
        .iter()
        .filter(|((_, off), _)| *off == offset)
        .map(|(_, var)| var);
    let only = matches.next()?;
    matches.next().is_none().then_some(only)
}

fn lift_stack_refs_in_stmt(
    stmt: &mut HlilStmt,
    stack_map: &HashMap<(StackBase, i64), StackVariable>,
) {
    let stmt = stmt.statement_mut();
    match stmt {
        HlilStmt::Assign { dest, src } => {
            lift_stack_refs_in_expr(dest, stack_map);
            lift_stack_refs_in_expr(src, stack_map);
        }
        HlilStmt::Store { addr, value, .. } => {
            // First, process sub-expressions normally
            lift_stack_refs_in_expr(addr, stack_map);
            lift_stack_refs_in_expr(value, stack_map);

            // Check if addr became &var (from sp+offset replacement)
            if let HlilExpr::AddrOf(inner) = addr
                && let HlilExpr::Var(name) = &**inner
            {
                *stmt = HlilStmt::Assign {
                    dest: HlilExpr::Var(name.clone()),
                    src: value.clone(),
                };
                return;
            }

            // Fallback: check raw offset (unlikely if expr lifting worked, but for completeness)
            if let Some(slot) = extract_stack_offset(addr)
                && let Some(var) = lookup_stack_slot(stack_map, slot)
            {
                *stmt = HlilStmt::Assign {
                    dest: HlilExpr::Var(var.name.clone()),
                    src: value.clone(),
                };
            }
        }
        HlilStmt::Expr(e) => lift_stack_refs_in_expr(e, stack_map),
        HlilStmt::IndirectGoto(target) => lift_stack_refs_in_expr(target, stack_map),
        HlilStmt::Return(opt) => {
            if let Some(e) = opt {
                lift_stack_refs_in_expr(e, stack_map);
            }
        }
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            lift_stack_refs_in_expr(cond, stack_map);
            lift_stack_refs(then_body, stack_map);
            lift_stack_refs(else_body, stack_map);
        }
        HlilStmt::While { cond, body } => {
            lift_stack_refs_in_expr(cond, stack_map);
            lift_stack_refs(body, stack_map);
        }
        HlilStmt::DoWhile { body, cond } => {
            lift_stack_refs(body, stack_map);
            lift_stack_refs_in_expr(cond, stack_map);
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            lift_stack_refs_in_stmt(init, stack_map);
            lift_stack_refs_in_expr(cond, stack_map);
            lift_stack_refs_in_stmt(update, stack_map);
            lift_stack_refs(body, stack_map);
        }
        HlilStmt::Block(stmts) => lift_stack_refs(stmts, stack_map),
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            lift_stack_refs_in_expr(cond, stack_map);
            for (_, body) in cases {
                lift_stack_refs(body, stack_map);
            }
            lift_stack_refs(default, stack_map);
        }
        HlilStmt::Located { .. }
        | HlilStmt::Break
        | HlilStmt::Continue
        | HlilStmt::Label(_)
        | HlilStmt::Goto(_)
        | HlilStmt::Comment(_) => {}
    }
}

fn lift_stack_refs_in_expr(
    expr: &mut HlilExpr,
    stack_map: &HashMap<(StackBase, i64), StackVariable>,
) {
    // Top-down or bottom-up?
    // If we have `*(sp + 8)`, that is a Deref.
    // If we have `sp + 8`, that is a pointer calculation.

    // If matches `Deref(addr, size)`:
    if let HlilExpr::Deref { addr, .. } = expr
        && let Some(slot) = extract_stack_offset(addr)
        && let Some(var) = lookup_stack_slot(stack_map, slot)
    {
        // Replace `*(sp + off)` with `var`
        *expr = HlilExpr::Var(var.name.clone());
        return;
    }

    // If matches `sp + offset` (without deref), it might be `&var`.
    // We can replace it with `AddrOf(Var)`?
    // HlilExpr has AddrOf.
    if let Some(slot) = extract_stack_offset(expr)
        && let Some(var) = lookup_stack_slot(stack_map, slot)
    {
        *expr = HlilExpr::AddrOf(Box::new(HlilExpr::Var(var.name.clone())));
        return;
    }

    // Recurse
    match expr {
        HlilExpr::Cast { operand, .. } => lift_stack_refs_in_expr(operand, stack_map),
        HlilExpr::Deref { addr, .. } => lift_stack_refs_in_expr(addr, stack_map),
        HlilExpr::BinOp { left, right, .. } => {
            lift_stack_refs_in_expr(left, stack_map);
            lift_stack_refs_in_expr(right, stack_map);
        }
        HlilExpr::UnaryOp { operand, .. } => lift_stack_refs_in_expr(operand, stack_map),
        HlilExpr::Call { target, args } => {
            lift_stack_refs_in_expr(target, stack_map);
            for arg in args {
                lift_stack_refs_in_expr(arg, stack_map);
            }
        }
        HlilExpr::AddrOf(inner) => lift_stack_refs_in_expr(inner, stack_map),
        HlilExpr::Select(operands) => {
            for op in operands.as_mut() {
                lift_stack_refs_in_expr(op, stack_map);
            }
        }
        HlilExpr::VectorOp { operands, .. } => {
            for op in operands {
                lift_stack_refs_in_expr(op, stack_map);
            }
        }
        HlilExpr::FieldAccess { base, .. } => {
            lift_stack_refs_in_expr(base, stack_map);
        }
        HlilExpr::ArrayAccess { base, index } => {
            lift_stack_refs_in_expr(base, stack_map);
            lift_stack_refs_in_expr(index, stack_map);
        }
        HlilExpr::Var(_) | HlilExpr::Global(..) | HlilExpr::Const(_) => {}
    }
}

fn resolve_symbols(stmts: &mut [HlilStmt], symbols: &HashMap<u64, String>) {
    for stmt in stmts {
        resolve_symbols_in_stmt(stmt, symbols);
    }
}

fn resolve_symbols_in_stmt(stmt: &mut HlilStmt, symbols: &HashMap<u64, String>) {
    match stmt.statement_mut() {
        HlilStmt::Assign { dest, src } => {
            resolve_symbols_in_expr(dest, symbols);
            resolve_symbols_in_expr(src, symbols);
        }
        HlilStmt::Store { addr, value, .. } => {
            resolve_symbols_in_expr(addr, symbols);
            resolve_symbols_in_expr(value, symbols);
        }
        HlilStmt::Expr(e) => resolve_symbols_in_expr(e, symbols),
        HlilStmt::IndirectGoto(target) => resolve_symbols_in_expr(target, symbols),
        HlilStmt::Return(opt) => {
            if let Some(e) = opt {
                resolve_symbols_in_expr(e, symbols);
            }
        }
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            resolve_symbols_in_expr(cond, symbols);
            resolve_symbols(then_body, symbols);
            resolve_symbols(else_body, symbols);
        }
        HlilStmt::While { cond, body } => {
            resolve_symbols_in_expr(cond, symbols);
            resolve_symbols(body, symbols);
        }
        HlilStmt::DoWhile { body, cond } => {
            resolve_symbols(body, symbols);
            resolve_symbols_in_expr(cond, symbols);
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            resolve_symbols_in_stmt(init, symbols);
            resolve_symbols_in_expr(cond, symbols);
            resolve_symbols_in_stmt(update, symbols);
            resolve_symbols(body, symbols);
        }
        HlilStmt::Block(stmts) => resolve_symbols(stmts, symbols),
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            resolve_symbols_in_expr(cond, symbols);
            for (_, body) in cases {
                resolve_symbols(body, symbols);
            }
            resolve_symbols(default, symbols);
        }
        HlilStmt::Located { .. }
        | HlilStmt::Break
        | HlilStmt::Continue
        | HlilStmt::Label(_)
        | HlilStmt::Goto(_)
        | HlilStmt::Comment(_) => {}
    }
}

// An integer flag test can contain an immediate equal to a symbol
// address (e.g. CMP X0, #1, LSL #12 in a function at 0x1000).
// Keep numeric operands and shift counts literal in both resolution passes.
fn resolve_binary_operands(
    op: &crate::il::llil::BinOp,
    left: &mut HlilExpr,
    right: &mut HlilExpr,
    mut resolve: impl FnMut(&mut HlilExpr),
) {
    use crate::il::llil::BinOp;
    let flags = matches!(op, BinOp::IntCmp { .. } | BinOp::TestCmp { .. });
    let shift = matches!(op, BinOp::Shl | BinOp::Shr | BinOp::Sar);
    if !flags || !matches!(left, HlilExpr::Const(_)) {
        resolve(left);
    }
    let word_arithmetic = matches!(op, BinOp::Add | BinOp::Sub | BinOp::And)
        && matches!(
            left,
            HlilExpr::Cast {
                signed: false,
                bits: 32 | 64,
                ..
            }
        );
    if !(flags || shift || word_arithmetic) || !matches!(right, HlilExpr::Const(_)) {
        resolve(right);
    }
}

fn resolve_symbols_in_expr(expr: &mut HlilExpr, symbols: &HashMap<u64, String>) {
    match expr {
        HlilExpr::Cast { operand, .. } => resolve_symbols_in_expr(operand, symbols),
        HlilExpr::Const(val) => {
            if let Some(name) = symbols.get(val) {
                *expr = HlilExpr::Global(*val, name.clone());
            }
        }
        HlilExpr::Deref { addr, .. } => resolve_symbols_in_expr(addr, symbols),
        HlilExpr::BinOp { op, left, right } => {
            resolve_binary_operands(op, left, right, |child| {
                resolve_symbols_in_expr(child, symbols)
            });
        }
        HlilExpr::UnaryOp { operand, .. } => resolve_symbols_in_expr(operand, symbols),
        HlilExpr::Call { target, args } => {
            resolve_symbols_in_expr(target, symbols);
            for arg in args {
                resolve_symbols_in_expr(arg, symbols);
            }
        }
        HlilExpr::AddrOf(inner) => resolve_symbols_in_expr(inner, symbols),
        HlilExpr::Select(operands) => {
            for op in operands.as_mut() {
                resolve_symbols_in_expr(op, symbols);
            }
        }
        HlilExpr::VectorOp { operands, .. } => {
            for op in operands {
                resolve_symbols_in_expr(op, symbols);
            }
        }
        HlilExpr::FieldAccess { base, .. } => {
            resolve_symbols_in_expr(base, symbols);
        }
        HlilExpr::ArrayAccess { base, index } => {
            resolve_symbols_in_expr(base, symbols);
            resolve_symbols_in_expr(index, symbols);
        }
        HlilExpr::Var(_) | HlilExpr::Global(..) => {}
    }
}

// ---- Global Variable Resolution ----

fn resolve_globals(stmts: &mut [HlilStmt], types: &TypeManager, integer_stores: &HashSet<u64>) {
    for stmt in stmts {
        resolve_globals_in_stmt(stmt, types, integer_stores);
    }
}

fn resolve_globals_in_stmt(
    stmt: &mut HlilStmt,
    types: &TypeManager,
    integer_stores: &HashSet<u64>,
) {
    let integer_store = matches!(stmt.statement(), HlilStmt::Store { .. })
        && stmt
            .origins()
            .iter()
            .any(|site| integer_stores.contains(site));
    let stmt = stmt.statement_mut();
    match stmt {
        HlilStmt::Store { addr, value, size } => {
            resolve_globals_in_expr(addr, types);
            resolve_globals_in_expr(value, types);
            let variable = match addr {
                HlilExpr::Global(address, _) => types.global_variables.get(address),
                HlilExpr::Const(_) => None,
                _ => return,
            };
            // Only a whole-object store may become a plain assignment.
            // A symbol denotes an address, a declared variable denotes its value.
            let dest = if *size == 16
                || integer_store
                    && matches!(*size, 1 | 2 | 4 | 8)
                    && variable.is_none_or(|v| types.size_of(&v.type_ref) != usize::from(*size))
            {
                let pointer = if variable.is_some() {
                    HlilExpr::AddrOf(Box::new(addr.clone()))
                } else {
                    addr.clone()
                };
                HlilExpr::Deref {
                    addr: Box::new(pointer),
                    size: *size,
                }
            } else if variable.is_some() {
                addr.clone()
            } else {
                return;
            };
            *stmt = HlilStmt::Assign {
                dest,
                src: value.clone(),
            };
        }
        HlilStmt::Assign { dest, src } => {
            resolve_globals_in_expr(dest, types);
            resolve_globals_in_expr(src, types);
        }
        HlilStmt::Expr(e) => resolve_globals_in_expr(e, types),
        HlilStmt::IndirectGoto(target) => resolve_globals_in_expr(target, types),
        HlilStmt::Return(opt) => {
            if let Some(e) = opt {
                resolve_globals_in_expr(e, types);
            }
        }
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            resolve_globals_in_expr(cond, types);
            resolve_globals(then_body, types, integer_stores);
            resolve_globals(else_body, types, integer_stores);
        }
        HlilStmt::While { cond, body } => {
            resolve_globals_in_expr(cond, types);
            resolve_globals(body, types, integer_stores);
        }
        HlilStmt::DoWhile { body, cond } => {
            resolve_globals(body, types, integer_stores);
            resolve_globals_in_expr(cond, types);
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            resolve_globals_in_stmt(init, types, integer_stores);
            resolve_globals_in_expr(cond, types);
            resolve_globals_in_stmt(update, types, integer_stores);
            resolve_globals(body, types, integer_stores);
        }
        HlilStmt::Block(inner) => resolve_globals(inner, types, integer_stores),
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            resolve_globals_in_expr(cond, types);
            for (_, body) in cases {
                resolve_globals(body, types, integer_stores);
            }
            resolve_globals(default, types, integer_stores);
        }
        HlilStmt::Located { .. }
        | HlilStmt::Break
        | HlilStmt::Continue
        | HlilStmt::Label(_)
        | HlilStmt::Goto(_)
        | HlilStmt::Comment(_) => {}
    }
}

fn resolve_globals_in_expr(expr: &mut HlilExpr, types: &TypeManager) {
    match expr {
        HlilExpr::Cast { operand, .. } => resolve_globals_in_expr(operand, types),
        HlilExpr::Const(val) => {
            if let Some(var) = types.global_variables.get(val) {
                *expr = HlilExpr::Global(*val, var.name.clone());
            }
        }
        HlilExpr::Global(addr, name) => {
            // Prefer global variable name over symbol name
            if let Some(var) = types.global_variables.get(addr) {
                *name = var.name.clone();
            }
        }
        HlilExpr::Deref { addr, size } => {
            resolve_globals_in_expr(addr, types);
            if let HlilExpr::Global(address, _) = addr.as_ref()
                && let Some(variable) = types.global_variables.get(address)
            {
                if *size != 16 && types.size_of(&variable.type_ref) == usize::from(*size) {
                    *expr = *addr.clone();
                } else {
                    // A partial load reads bytes at the object's address.
                    **addr = HlilExpr::AddrOf(addr.clone());
                }
            }
        }
        HlilExpr::BinOp { op, left, right } => {
            resolve_binary_operands(op, left, right, |child| {
                resolve_globals_in_expr(child, types)
            });
        }
        HlilExpr::UnaryOp { op, operand } => {
            resolve_globals_in_expr(operand, types);
            // A typed pool entry already supplies the floating value. Passing it
            // to a bit conversion helper would first convert it to an integer.
            if let crate::il::llil::UnaryOp::FloatFromBits { bits } = op
                && let HlilExpr::Global(address, _) = operand.as_ref()
                && let Some(variable) = types.global_variables.get(address)
                && float_bits(&variable.type_ref) == Some(*bits)
            {
                *expr = *operand.clone();
            }
        }
        HlilExpr::Call { target, args } => {
            resolve_globals_in_expr(target, types);
            for arg in args {
                resolve_globals_in_expr(arg, types);
            }
        }
        HlilExpr::AddrOf(inner) => resolve_globals_in_expr(inner, types),
        HlilExpr::FieldAccess { base, .. } => resolve_globals_in_expr(base, types),
        HlilExpr::ArrayAccess { base, index } => {
            resolve_globals_in_expr(base, types);
            resolve_globals_in_expr(index, types);
        }
        HlilExpr::Select(operands) => {
            for op in operands.as_mut() {
                resolve_globals_in_expr(op, types);
            }
        }
        HlilExpr::VectorOp { operands, .. } => {
            for op in operands {
                resolve_globals_in_expr(op, types);
            }
        }
        HlilExpr::Var(_) => {}
    }
}

/// Try to extract a stack slot (base kind + offset) from an expression.
/// Matches: `sp`, `sp + C`, `sp - C` (and the frame-pointer equivalents).
/// Keeping the base distinguishes `fp+0x10` (a stack argument) from
/// `sp+0x10` (a local) even though the numeric offsets collide.
fn extract_stack_offset(expr: &HlilExpr) -> Option<(StackBase, i64)> {
    match expr {
        HlilExpr::Var(name) => stack_base_of(name).map(|base| (base, 0)),
        HlilExpr::BinOp {
            op: crate::il::llil::BinOp::Add,
            left,
            right,
        } => {
            if let HlilExpr::Var(name) = &**left
                && let Some(base) = stack_base_of(name)
                && let HlilExpr::Const(c) = &**right
            {
                Some((base, *c as i64))
            } else if let HlilExpr::Var(name) = &**right
                && let Some(base) = stack_base_of(name)
                && let HlilExpr::Const(c) = &**left
            {
                Some((base, *c as i64))
            } else {
                None
            }
        }
        HlilExpr::BinOp {
            op: crate::il::llil::BinOp::Sub,
            left,
            right,
        } => {
            if let HlilExpr::Var(name) = &**left
                && let Some(base) = stack_base_of(name)
                && let HlilExpr::Const(c) = &**right
            {
                Some((base, -(*c as i64)))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The stack base a register (raw or display) name refers to, if any.
/// `frame`/`sp` are the pseudocode display names for the frame and stack
/// pointers across architectures.
fn stack_base_of(name: &str) -> Option<StackBase> {
    match name {
        "sp" | "rsp" | "esp" => Some(StackBase::StackPointer),
        "rbp" | "ebp" | "x29" | "fp" | "frame" => Some(StackBase::FramePointer),
        _ => None,
    }
}

fn is_stack_pointer(name: &str) -> bool {
    stack_base_of(name).is_some()
}

/// Collect all SSA variables used in the HLIL that are not already declared
/// as parameters or locals.
fn collect_ssa_vars_in_hlil(
    stmts: &[HlilStmt],
    known_vars: &HashSet<&str>,
    type_info: Option<&FunctionTypeInfo>,
    inferred_types: &HashMap<String, TypeRef>,
    arch: crate::arch::Architecture,
) -> Vec<(String, String)> {
    let mut found = HashSet::new();
    collect_ssa_vars_stmts(stmts, &mut found);

    let mut result = Vec::new();
    for name in found {
        if !known_vars.contains(name.as_str()) && !is_stack_pointer(&name) {
            let ty = inferred_types
                .get(&name)
                .map(|t| t.display_name())
                .or_else(|| {
                    type_info
                        .and_then(|ti| ti.var_types.get(&name))
                        .map(|t| t.display_name())
                })
                .unwrap_or_else(|| default_word_type(arch).to_string());
            result.push((ty, name));
        }
    }
    // Sort for stability
    result.sort();
    result
}

fn infer_local_types(
    stmts: &[HlilStmt],
    inferred_types: &mut HashMap<String, TypeRef>,
    types: &TypeManager,
) {
    for stmt in stmts {
        infer_types_in_stmt(stmt, inferred_types, types);
    }
}

fn infer_types_in_stmt(
    stmt: &HlilStmt,
    inferred_types: &mut HashMap<String, TypeRef>,
    types: &TypeManager,
) {
    match stmt.statement() {
        HlilStmt::Assign { dest, src } => {
            // Propagate type from src to dest
            if let HlilExpr::Var(name) = dest
                && let Some(ty) = get_expr_type(src, inferred_types, types)
            {
                inferred_types.insert(name.clone(), ty);
            }
            infer_types_in_expr(dest, inferred_types, types);
            infer_types_in_expr(src, inferred_types, types);
        }
        HlilStmt::Store { addr, value, .. } => {
            if let HlilExpr::Var(name) = addr {
                inferred_types.entry(name.clone()).or_insert_with(|| {
                    TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::Void)))
                });
            }
            infer_types_in_expr(addr, inferred_types, types);
            infer_types_in_expr(value, inferred_types, types);
        }
        HlilStmt::Expr(e) => infer_types_in_expr(e, inferred_types, types),
        HlilStmt::IndirectGoto(target) => infer_types_in_expr(target, inferred_types, types),
        HlilStmt::Return(opt) => {
            if let Some(e) = opt {
                infer_types_in_expr(e, inferred_types, types);
            }
        }
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            infer_types_in_expr(cond, inferred_types, types);
            infer_local_types(then_body, inferred_types, types);
            infer_local_types(else_body, inferred_types, types);
        }
        HlilStmt::While { cond, body } => {
            infer_types_in_expr(cond, inferred_types, types);
            infer_local_types(body, inferred_types, types);
        }
        HlilStmt::DoWhile { body, cond } => {
            infer_local_types(body, inferred_types, types);
            infer_types_in_expr(cond, inferred_types, types);
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            infer_types_in_stmt(init, inferred_types, types);
            infer_types_in_expr(cond, inferred_types, types);
            infer_types_in_stmt(update, inferred_types, types);
            infer_local_types(body, inferred_types, types);
        }
        HlilStmt::Block(inner) => infer_local_types(inner, inferred_types, types),
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            infer_types_in_expr(cond, inferred_types, types);
            for (_, body) in cases {
                infer_local_types(body, inferred_types, types);
            }
            infer_local_types(default, inferred_types, types);
        }
        HlilStmt::Located { .. }
        | HlilStmt::Break
        | HlilStmt::Continue
        | HlilStmt::Label(_)
        | HlilStmt::Goto(_)
        | HlilStmt::Comment(_) => {}
    }
}

fn infer_types_in_expr(
    expr: &HlilExpr,
    inferred_types: &mut HashMap<String, TypeRef>,
    types: &TypeManager,
) {
    match expr {
        HlilExpr::Cast { operand, .. } => {
            infer_types_in_expr(operand, inferred_types, types);
        }
        HlilExpr::Deref { addr, size } => {
            if let HlilExpr::Var(name) = &**addr {
                let inner = match *size {
                    1 => PrimitiveType::U8,
                    2 => PrimitiveType::U16,
                    4 => PrimitiveType::U32,
                    8 => PrimitiveType::U64,
                    _ => PrimitiveType::Void,
                };
                inferred_types
                    .entry(name.clone())
                    .or_insert_with(|| TypeRef::Pointer(Box::new(TypeRef::Primitive(inner))));
            }
            infer_types_in_expr(addr, inferred_types, types);
        }
        HlilExpr::Call { target, args } => {
            // Try to resolve target signature from TypeManager
            let sig = if let HlilExpr::Global(addr, _) = &**target {
                types.function_signatures.get(addr)
            } else {
                None
            };

            if let Some(sig) = sig {
                // Propagate parameter types to argument variables
                for (i, arg) in args.iter().enumerate() {
                    if i < sig.parameters.len() {
                        let param_type = &sig.parameters[i].type_ref;
                        if let HlilExpr::Var(arg_name) = arg {
                            inferred_types.insert(arg_name.clone(), param_type.clone());
                        }
                    }
                }
            } else {
                // Fallback: infer target is a function pointer if it's a variable
                if let HlilExpr::Var(name) = &**target {
                    inferred_types.entry(name.clone()).or_insert_with(|| {
                        TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::Void)))
                    });
                }
            }

            infer_types_in_expr(target, inferred_types, types);
            for arg in args {
                infer_types_in_expr(arg, inferred_types, types);
            }
        }
        HlilExpr::BinOp { left, right, .. } => {
            infer_types_in_expr(left, inferred_types, types);
            infer_types_in_expr(right, inferred_types, types);
        }
        HlilExpr::UnaryOp { operand, .. } => infer_types_in_expr(operand, inferred_types, types),
        HlilExpr::AddrOf(inner) => infer_types_in_expr(inner, inferred_types, types),
        HlilExpr::Select(operands) => {
            for op in operands.as_ref() {
                infer_types_in_expr(op, inferred_types, types);
            }
        }
        HlilExpr::VectorOp { operands, .. } => {
            for op in operands {
                infer_types_in_expr(op, inferred_types, types);
            }
        }
        HlilExpr::FieldAccess { base, .. } => {
            infer_types_in_expr(base, inferred_types, types);
        }
        HlilExpr::ArrayAccess { base, index } => {
            infer_types_in_expr(base, inferred_types, types);
            infer_types_in_expr(index, inferred_types, types);
        }
        HlilExpr::Var(_) | HlilExpr::Global(..) | HlilExpr::Const(_) => {}
    }
}

fn collect_ssa_vars_stmts(stmts: &[HlilStmt], found: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt.statement() {
            HlilStmt::Assign { dest, src } => {
                collect_ssa_vars_expr(dest, found);
                collect_ssa_vars_expr(src, found);
            }
            HlilStmt::Store { addr, value, .. } => {
                collect_ssa_vars_expr(addr, found);
                collect_ssa_vars_expr(value, found);
            }
            HlilStmt::Expr(e) => collect_ssa_vars_expr(e, found),
            HlilStmt::IndirectGoto(target) => collect_ssa_vars_expr(target, found),
            HlilStmt::Return(opt) => {
                if let Some(e) = opt {
                    collect_ssa_vars_expr(e, found);
                }
            }
            HlilStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                collect_ssa_vars_expr(cond, found);
                collect_ssa_vars_stmts(then_body, found);
                collect_ssa_vars_stmts(else_body, found);
            }
            HlilStmt::While { cond, body } => {
                collect_ssa_vars_expr(cond, found);
                collect_ssa_vars_stmts(body, found);
            }
            HlilStmt::DoWhile { body, cond } => {
                collect_ssa_vars_stmts(body, found);
                collect_ssa_vars_expr(cond, found);
            }
            HlilStmt::For {
                init,
                cond,
                update,
                body,
            } => {
                collect_ssa_vars_stmts(&[*init.clone()], found); // Box deref clone
                collect_ssa_vars_expr(cond, found);
                collect_ssa_vars_stmts(&[*update.clone()], found);
                collect_ssa_vars_stmts(body, found);
            }
            HlilStmt::Block(inner) => collect_ssa_vars_stmts(inner, found),
            HlilStmt::Switch {
                cond,
                cases,
                default,
            } => {
                collect_ssa_vars_expr(cond, found);
                for (_, body) in cases {
                    collect_ssa_vars_stmts(body, found);
                }
                collect_ssa_vars_stmts(default, found);
            }
            HlilStmt::Located { .. }
            | HlilStmt::Break
            | HlilStmt::Continue
            | HlilStmt::Label(_)
            | HlilStmt::Goto(_)
            | HlilStmt::Comment(_) => {}
        }
    }
}

fn collect_ssa_vars_expr(expr: &HlilExpr, found: &mut HashSet<String>) {
    match expr {
        HlilExpr::Var(name) => {
            found.insert(name.clone());
        }
        HlilExpr::Cast { operand, .. } => collect_ssa_vars_expr(operand, found),
        HlilExpr::Deref { addr, .. } => collect_ssa_vars_expr(addr, found),
        HlilExpr::BinOp { left, right, .. } => {
            collect_ssa_vars_expr(left, found);
            collect_ssa_vars_expr(right, found);
        }
        HlilExpr::UnaryOp { operand, .. } => collect_ssa_vars_expr(operand, found),
        HlilExpr::Call { target, args } => {
            collect_ssa_vars_expr(target, found);
            for arg in args {
                collect_ssa_vars_expr(arg, found);
            }
        }
        HlilExpr::AddrOf(inner) => collect_ssa_vars_expr(inner, found),
        HlilExpr::Select(operands) => {
            for op in operands.as_ref() {
                collect_ssa_vars_expr(op, found);
            }
        }
        HlilExpr::VectorOp { operands, .. } => {
            for op in operands {
                collect_ssa_vars_expr(op, found);
            }
        }
        HlilExpr::FieldAccess { base, .. } => {
            collect_ssa_vars_expr(base, found);
        }
        HlilExpr::ArrayAccess { base, index } => {
            collect_ssa_vars_expr(base, found);
            collect_ssa_vars_expr(index, found);
        }
        HlilExpr::Const(_) | HlilExpr::Global(..) => {}
    }
}

/// Convert an MLIL function into structured HLIL statements.
pub fn structure_function(
    func: &MlilFunction,
    memory: &crate::memory::MemoryMap,
    arch: crate::arch::Architecture,
) -> Vec<HlilStmt> {
    structure_function_ex(func, memory, arch).stmts
}

/// Result of structuring one function.
pub struct StructuredFunction {
    pub stmts: Vec<HlilStmt>,
    /// The function contains a computed jump whose targets could not be
    /// recovered. Its following blocks may be entered only through that
    /// transfer, so passes that delete "unreachable" statements must not run.
    pub has_unresolved_indirect_jump: bool,
}

/// Structure a function, recovering jump-table dispatches first.
pub fn structure_function_ex(
    func: &MlilFunction,
    memory: &crate::memory::MemoryMap,
    arch: crate::arch::Architecture,
) -> StructuredFunction {
    structure_with_origins(func, memory, arch, false)
}

fn structure_with_origins(
    func: &MlilFunction,
    memory: &crate::memory::MemoryMap,
    arch: crate::arch::Architecture,
    track_origins: bool,
) -> StructuredFunction {
    let mut jump_targets = HashSet::new();
    for inst in &func.instructions {
        for stmt in &inst.stmts {
            if let MlilStmt::Jump {
                target: MlilExpr::Const(addr),
            } = stmt
            {
                jump_targets.insert(*addr);
            }
            if let MlilStmt::BranchIf {
                target: MlilExpr::Const(addr),
                ..
            } = stmt
            {
                jump_targets.insert(*addr);
            }
        }
    }

    // Recover jump tables before walking: the case blocks are entered only
    // through the dispatch, so their addresses must join `jump_targets` or the
    // walk emits no label for them and they read as unreachable.
    let mut dispatches: HashMap<u64, RecoveredDispatch> = HashMap::new();
    let mut has_unresolved_indirect_jump = false;
    for (idx, inst) in func.instructions.iter().enumerate() {
        let [MlilStmt::Jump { target }] = inst.stmts.as_slice() else {
            continue;
        };
        if matches!(target, MlilExpr::Const(_)) {
            continue;
        }
        let resolved = resolve_expr_backwards(&func.instructions[..idx], target, 8);
        let recovered = match_dispatch(&resolved).and_then(|table| {
            let targets = read_table_targets(&table, memory, arch);
            (!targets.is_empty()).then_some(RecoveredDispatch {
                index: table.index,
                targets,
            })
        });
        match recovered {
            Some(dispatch) => {
                jump_targets.extend(dispatch.targets.iter().copied());
                dispatches.insert(inst.address, dispatch);
            }
            None => has_unresolved_indirect_jump = true,
        }
    }

    let mut stmts = structure_range(
        &func.instructions,
        &ControlFlowContext {
            track_origins,
            ..Default::default()
        },
        &jump_targets,
        &dispatches,
    );
    remove_unused_labels(&mut stmts);
    StructuredFunction {
        stmts,
        has_unresolved_indirect_jump,
    }
}

fn structure_range(
    insts: &[crate::il::mlil::MlilInst],
    ctx: &ControlFlowContext,
    jump_targets: &HashSet<u64>,
    dispatches: &HashMap<u64, RecoveredDispatch>,
) -> Vec<HlilStmt> {
    let mut stmts = Vec::new();
    let mut i = 0;

    while i < insts.len() {
        let inst = &insts[i];
        let located = |stmt| ctx.locate(inst.address, stmt);

        // Emit label if this address is a jump target
        if jump_targets.contains(&inst.address) {
            stmts.push(HlilStmt::Label(inst.address));
        }

        // A recovered jump table becomes a switch whose arms jump to the case
        // blocks; the blocks themselves are emitted where the walk reaches
        // them, labeled because their addresses are jump targets.
        if let Some(dispatch) = dispatches.get(&inst.address) {
            stmts.push(located(HlilStmt::Switch {
                cond: hlil::mlil_to_hlil_expr(&dispatch.index),
                cases: dispatch
                    .targets
                    .iter()
                    .enumerate()
                    .map(|(n, &target)| (n as u64, vec![HlilStmt::Goto(target)]))
                    .collect(),
                default: vec![],
            }));
            i += 1;
            continue;
        }

        // Check for do-while loop: look ahead for a BranchIf that targets the current
        // instruction's address (back edge), indicating this is the loop head.
        if let Some(back_branch) = find_do_while_back_edge(insts, i) {
            // Loop head is current instruction.
            // Loop exit is the instruction following the back branch.
            let head_addr = insts[i].address;
            let exit_addr = if back_branch.branch_idx + 1 < insts.len() {
                Some(insts[back_branch.branch_idx + 1].address)
            } else {
                None
            };

            let loop_ctx = ControlFlowContext {
                track_origins: ctx.track_origins,
                loop_head: Some(head_addr),
                loop_exit: exit_addr,
            };

            let body = structure_range(
                &insts[i..back_branch.branch_idx],
                &loop_ctx,
                jump_targets,
                dispatches,
            );
            let cond = hlil::mlil_to_hlil_expr(&back_branch.cond);
            stmts.push(ctx.locate(
                insts[back_branch.branch_idx].address,
                HlilStmt::DoWhile { body, cond },
            ));
            i = back_branch.branch_idx + 1;
            continue;
        }

        // Check for while loop: BranchIf jumps forward (exit), followed by body, ending with Jump back
        if let Some(branch_stmt) = find_branch_if(&inst.stmts)
            && let MlilExpr::Const(exit_addr) = &branch_stmt.1
            && let Some(eidx) = insts.iter().position(|inst| inst.address == *exit_addr)
            && eidx > i + 1
            && let Some(back_addr) = find_jump_target(&insts[eidx - 1].stmts)
            && back_addr == insts[i].address
        {
            // While loop: condition at top, body in middle, jump back at end
            let cond = negate_branch_condition(hlil::mlil_to_hlil_expr(&branch_stmt.0));

            let loop_ctx = ControlFlowContext {
                track_origins: ctx.track_origins,
                loop_head: Some(insts[i].address),
                loop_exit: Some(*exit_addr),
            };

            let body =
                structure_range(&insts[i + 1..eidx - 1], &loop_ctx, jump_targets, dispatches);
            stmts.push(located(HlilStmt::While { cond, body }));
            i = eidx;
            continue;
        }

        // Check for if-pattern: BranchIf followed by linear blocks
        if let Some(branch_stmt) = find_branch_if(&inst.stmts)
            && let MlilExpr::Const(target) = branch_stmt.1
            && let Some(taken_idx) = insts.iter().position(|inst| inst.address == target)
            && taken_idx > i + 1
        {
            let cond = hlil::mlil_to_hlil_expr(&branch_stmt.0);
            let fallthrough_last = &insts[taken_idx - 1];
            if let [
                MlilStmt::Jump {
                    target: MlilExpr::Const(join),
                },
            ] = fallthrough_last.stmts.as_slice()
                && !jump_targets.contains(&fallthrough_last.address)
                && let Some(join_idx) = insts.iter().position(|inst| inst.address == *join)
                && join_idx > taken_idx
            {
                let then_body =
                    structure_range(&insts[taken_idx..join_idx], ctx, jump_targets, dispatches);
                let else_body =
                    structure_range(&insts[i + 1..taken_idx - 1], ctx, jump_targets, dispatches);
                stmts.push(located(HlilStmt::If {
                    cond,
                    then_body,
                    else_body,
                }));
                i = join_idx;
            } else {
                let then_body =
                    structure_range(&insts[i + 1..taken_idx], ctx, jump_targets, dispatches);
                stmts.push(located(HlilStmt::If {
                    cond: negate_branch_condition(cond),
                    then_body,
                    else_body: vec![],
                }));
                i = taken_idx;
            }
            continue;
        }

        // Default: lower each statement individually
        stmts.extend(lower_mlil_stmts(&inst.stmts, ctx).into_iter().map(located));
        i += 1;
    }

    stmts
}

struct BranchInfo(MlilExpr, MlilExpr);

fn find_branch_if(stmts: &[MlilStmt]) -> Option<BranchInfo> {
    for stmt in stmts {
        if let MlilStmt::BranchIf { cond, target } = stmt {
            return Some(BranchInfo(cond.clone(), target.clone()));
        }
    }
    None
}

/// Information about a do-while back edge found by lookahead.
struct DoWhileBackEdge {
    /// Index of the instruction containing the BranchIf with the back edge.
    branch_idx: usize,
    /// The branch condition expression.
    cond: MlilExpr,
}

/// Look ahead from `head_idx` for a BranchIf that targets the current instruction's
/// address (back edge), indicating a do-while loop with head at `head_idx`.
fn find_do_while_back_edge(
    insts: &[crate::il::mlil::MlilInst],
    head_idx: usize,
) -> Option<DoWhileBackEdge> {
    let head_addr = insts[head_idx].address;
    for (j, inst) in insts.iter().enumerate().skip(head_idx + 1) {
        if let Some(branch) = find_branch_if(&inst.stmts)
            && let MlilExpr::Const(target_addr) = &branch.1
            && *target_addr == head_addr
        {
            return Some(DoWhileBackEdge {
                branch_idx: j,
                cond: branch.0,
            });
        }
    }
    None
}

fn negate_branch_condition(mut cond: HlilExpr) -> HlilExpr {
    use crate::il::llil::BinOp;

    // De Morgan's laws preserve both evaluation order and the skipped
    // comparison. Negate each FP relation logically to include NaNs.
    if let HlilExpr::BinOp {
        op: op @ (BinOp::LogicalAnd | BinOp::LogicalOr),
        left,
        right,
    } = cond
    {
        return HlilExpr::BinOp {
            op: if op == BinOp::LogicalAnd {
                BinOp::LogicalOr
            } else {
                BinOp::LogicalAnd
            },
            left: Box::new(negate_branch_condition(*left)),
            right: Box::new(negate_branch_condition(*right)),
        };
    }

    if let HlilExpr::BinOp { op, .. } = &mut cond
        && let Some(inverse) = match op {
            BinOp::FloatCmp {
                bits,
                relation,
                negated,
            } => Some(BinOp::FloatCmp {
                bits: *bits,
                relation: *relation,
                negated: !*negated,
            }),
            BinOp::TestCmp { bits, condition } => Some(BinOp::TestCmp {
                bits: *bits,
                condition: condition.inverse(),
            }),
            BinOp::IntCmp {
                bits,
                add,
                condition,
            } => Some(BinOp::IntCmp {
                bits: *bits,
                add: *add,
                condition: condition.inverse(),
            }),
            BinOp::CmpEq => Some(BinOp::CmpNe),
            BinOp::CmpNe => Some(BinOp::CmpEq),
            BinOp::CmpLt => Some(BinOp::CmpGe),
            BinOp::CmpLe => Some(BinOp::CmpGt),
            BinOp::CmpGt => Some(BinOp::CmpLe),
            BinOp::CmpGe => Some(BinOp::CmpLt),
            BinOp::CmpUlt => Some(BinOp::CmpUge),
            BinOp::CmpUle => Some(BinOp::CmpUgt),
            BinOp::CmpUgt => Some(BinOp::CmpUle),
            BinOp::CmpUge => Some(BinOp::CmpUlt),
            _ => None,
        }
    {
        *op = inverse;
        return cond;
    }

    HlilExpr::BinOp {
        op: BinOp::CmpEq,
        left: Box::new(cond),
        right: Box::new(HlilExpr::Const(0)),
    }
}

fn find_jump_target(stmts: &[MlilStmt]) -> Option<u64> {
    for stmt in stmts {
        if let MlilStmt::Jump {
            target: MlilExpr::Const(addr),
        } = stmt
        {
            return Some(*addr);
        }
    }
    None
}

/// A jump-table dispatch recovered from a computed jump.
#[derive(Debug, Clone)]
struct RecoveredDispatch {
    /// The switch selector expression.
    index: MlilExpr,
    /// One target address per table entry, in table order.
    targets: Vec<u64>,
}

/// A recognized table reference: `[base + index * scale]`, optionally with
/// entries that are offsets relative to `addend` rather than absolute
/// addresses.
#[derive(Debug)]
struct DispatchTable {
    index: MlilExpr,
    base: u64,
    entry_size: u8,
    /// Entries are sign-extended offsets added to this base (`target =
    /// base + entry`). `None` means entries are absolute addresses.
    addend: Option<u64>,
}

/// Peel a `Cast { signed, bits, Load { .. } }` chain down to the load,
/// reporting the cast width. The cast signals a *relative* table: a 4-byte
/// entry sign-extended to the pointer width is an offset, not a pointer.
fn peel_load_cast(expr: &MlilExpr) -> Option<(&MlilExpr, u8, Option<u8>)> {
    match expr {
        MlilExpr::Load { addr, size } => Some((addr, *size, None)),
        MlilExpr::Cast {
            signed: true,
            bits,
            operand,
        } => match &**operand {
            MlilExpr::Load { addr, size } => Some((addr, *size, Some(*bits))),
            _ => None,
        },
        _ => None,
    }
}

/// Match a computed jump target against the jump-table shapes compilers emit.
///
/// Absolute tables: `jmp [base + index*scale]` — the entries are pointers.
/// Relative tables (MSVC `/Gy`, PIC-style): the entry is loaded and added to
/// the table base (`movsxd rax, [base + index*4]; add rax, base; jmp rax`),
/// which after value propagation is `Add(Cast(Load(..)), base)`.
fn match_dispatch(expr: &MlilExpr) -> Option<DispatchTable> {
    // A constant added to the loaded entry marks the relative form.
    let (inner, addend) = match expr {
        MlilExpr::BinOp {
            op: crate::il::llil::BinOp::Add,
            left,
            right,
        } => {
            if let MlilExpr::Const(c) = &**right {
                (&**left, Some(*c))
            } else if let MlilExpr::Const(c) = &**left {
                (&**right, Some(*c))
            } else {
                (expr, None)
            }
        }
        other => (other, None),
    };

    let (addr, entry_size, sign_bits) = peel_load_cast(inner)?;

    let MlilExpr::BinOp {
        op: crate::il::llil::BinOp::Add,
        left,
        right,
    } = addr
    else {
        return None;
    };
    let (base, offset) = match (&**left, &**right) {
        (MlilExpr::Const(b), off) => (*b, off),
        (off, MlilExpr::Const(b)) => (*b, off),
        _ => return None,
    };

    let (index, scale) = match offset {
        MlilExpr::BinOp {
            op: crate::il::llil::BinOp::Mul,
            left,
            right,
        } => match (&**left, &**right) {
            (MlilExpr::Const(s), i) => (i.clone(), *s),
            (i, MlilExpr::Const(s)) => (i.clone(), *s),
            _ => (offset.clone(), 1),
        },
        other => (other.clone(), 1),
    };

    if scale != entry_size as u64 {
        return None;
    }

    // Offsets must be sign-extended to reach a base below them; without the
    // signed cast an added constant is just ordinary pointer arithmetic.
    let addend = match (addend, sign_bits) {
        (Some(a), Some(_)) => Some(a),
        (None, None) => None,
        _ => return None,
    };

    Some(DispatchTable {
        index,
        base,
        entry_size,
        addend,
    })
}

/// Read a table's case targets until an entry is absent, zero, or does not
/// lead to executable memory.
fn read_table_targets(
    table: &DispatchTable,
    memory: &crate::memory::MemoryMap,
    arch: crate::arch::Architecture,
) -> Vec<u64> {
    let endian = arch.default_endianness();
    let mut targets = Vec::new();
    let mut cursor = table.base;
    while targets.len() < 256 {
        let entry = match table.entry_size {
            8 => memory.read_u64(cursor, endian),
            4 => memory.read_u32(cursor, endian).map(u64::from),
            _ => None,
        };
        let Some(entry) = entry else { break };
        if entry == 0 {
            break;
        }
        let target = match table.addend {
            Some(base) => base.wrapping_add(sign_extend(entry, table.entry_size)),
            None => entry,
        };
        if !memory.is_executable(target) {
            break;
        }
        targets.push(target);
        cursor += table.entry_size as u64;
    }
    targets
}

/// Sign-extend the low `size` bytes of `value`.
fn sign_extend(value: u64, size: u8) -> u64 {
    match size {
        1 => value as u8 as i8 as i64 as u64,
        2 => value as u16 as i16 as i64 as u64,
        4 => value as u32 as i32 as i64 as u64,
        _ => value,
    }
}

/// Resolve `expr` through the nearest preceding assignment of each variable
/// so a dispatch target built up over several instructions can be matched
/// (and its index expression printed instead of a throwaway temporary).
///
/// Bounded in depth and cycle-safe; anything unresolved stays a `Var`.
fn resolve_expr_backwards(
    preceding: &[crate::il::mlil::MlilInst],
    expr: &MlilExpr,
    depth: u32,
) -> MlilExpr {
    if depth == 0 {
        return expr.clone();
    }
    match expr {
        MlilExpr::Var(v) => {
            for (idx, inst) in preceding.iter().enumerate().rev() {
                for stmt in inst.stmts.iter().rev() {
                    if let MlilStmt::Assign { dest, src } = stmt
                        && dest.name == v.name
                    {
                        // Resolve against the instructions *before* this
                        // definition: the slice strictly shrinks, so a
                        // self-referential assignment (`rax = rax + rdx`)
                        // cannot resolve to itself and cannot loop.
                        return resolve_expr_backwards(&preceding[..idx], src, depth - 1);
                    }
                }
            }
            expr.clone()
        }
        MlilExpr::Cast {
            signed,
            bits,
            operand,
        } => MlilExpr::Cast {
            signed: *signed,
            bits: *bits,
            operand: Box::new(resolve_expr_backwards(preceding, operand, depth - 1)),
        },
        MlilExpr::Load { addr, size } => MlilExpr::Load {
            addr: Box::new(resolve_expr_backwards(preceding, addr, depth - 1)),
            size: *size,
        },
        MlilExpr::BinOp { op, left, right } => MlilExpr::BinOp {
            op: *op,
            left: Box::new(resolve_expr_backwards(preceding, left, depth - 1)),
            right: Box::new(resolve_expr_backwards(preceding, right, depth - 1)),
        },
        MlilExpr::UnaryOp { op, operand } => MlilExpr::UnaryOp {
            op: *op,
            operand: Box::new(resolve_expr_backwards(preceding, operand, depth - 1)),
        },
        _ => expr.clone(),
    }
}

fn get_expr_type(
    expr: &HlilExpr,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
) -> Option<TypeRef> {
    match expr {
        // A bare integer literal doesn't pin a variable's width — inferring
        // `uint64_t` here made every constant-initialized local 64-bit even on
        // 32-bit targets. Let such variables fall through to the word-size
        // default instead.
        HlilExpr::Const(_) => None,
        HlilExpr::Var(name) => inferred_types.get(name).cloned(),
        HlilExpr::Global(addr, _) => types
            .global_variables
            .get(addr)
            .map(|var| var.type_ref.clone()),
        HlilExpr::Call { target, .. } => {
            if let HlilExpr::Global(addr, _) = &**target {
                types
                    .function_signatures
                    .get(addr)
                    .map(|s| s.return_type.clone())
            } else if let HlilExpr::Var(name) = &**target {
                if let Some(TypeRef::FunctionPointer { return_type, .. }) = inferred_types.get(name)
                {
                    Some(*return_type.clone())
                } else {
                    None
                }
            } else {
                None
            }
        }
        HlilExpr::Deref { size, .. } => Some(TypeRef::Primitive(match size {
            1 => PrimitiveType::U8,
            2 => PrimitiveType::U16,
            4 => PrimitiveType::U32,
            8 => PrimitiveType::U64,
            _ => PrimitiveType::Void,
        })),
        HlilExpr::FieldAccess {
            base,
            field_name,
            is_ptr,
        } => {
            let base_type = get_expr_type(base, inferred_types, types)?;
            let struct_type = if *is_ptr {
                if let TypeRef::Pointer(inner) = base_type {
                    *inner
                } else {
                    return None;
                }
            } else {
                base_type
            };

            if let TypeRef::Named(name) = struct_type
                && let Some(
                    crate::types::CompoundType::Struct { fields, .. }
                    | crate::types::CompoundType::Union { fields, .. },
                ) = types.get_type(&name)
            {
                return fields
                    .iter()
                    .find(|f| f.name == *field_name)
                    .map(|f| f.type_ref.clone());
            }
            None
        }
        HlilExpr::ArrayAccess { base, .. } => {
            let base_type = get_expr_type(base, inferred_types, types)?;
            if let TypeRef::Array { element, .. } = base_type {
                Some(*element)
            } else if let TypeRef::Pointer(inner) = base_type {
                Some(*inner)
            } else {
                None
            }
        }
        _ => None,
    }
}

// ---- Struct/Array Access Helpers ----

/// Get the type of an expression, combining inferred types and external type info.
fn expr_type(
    expr: &HlilExpr,
    type_info: Option<&FunctionTypeInfo>,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
) -> Option<TypeRef> {
    get_expr_type(expr, inferred_types, types).or_else(|| {
        if let HlilExpr::Var(name) = expr {
            type_info.and_then(|ti| ti.var_types.get(name)).cloned()
        } else {
            None
        }
    })
}

/// Try to resolve `*(base + offset)` as a struct field access.
fn try_struct_field_access(
    base: &HlilExpr,
    offset: u64,
    width: u8,
    mut scaled: Option<(&HlilExpr, u64)>,
    type_info: Option<&FunctionTypeInfo>,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
) -> Option<HlilExpr> {
    use crate::types::MemberStep;
    let base_type = expr_type(base, type_info, inferred_types, types)?;
    let (inner, mut ptr) = match &base_type {
        TypeRef::Pointer(inner) => (inner.as_ref(), true),
        other => (other, false),
    };
    let TypeRef::Named(owner) = inner else {
        return None;
    };
    let mut expr = base.clone();
    for step in types.member_path(owner, offset, width)? {
        expr = match step {
            MemberStep::Field { field, .. } => HlilExpr::FieldAccess {
                base: Box::new(expr),
                field_name: field.name.clone(),
                is_ptr: ptr,
            },
            MemberStep::Index { index, stride } => {
                let subscript =
                    if index == 0 && scaled.is_some_and(|(_, scale)| scale == stride as u64) {
                        scaled.take()?.0.clone()
                    } else {
                        HlilExpr::Const(index as u64)
                    };
                HlilExpr::ArrayAccess {
                    base: Box::new(expr),
                    index: Box::new(subscript),
                }
            }
        };
        ptr = false;
    }
    scaled.is_none().then_some(expr)
}

/// Try to match an array access pattern: `*(base + index * elem_size)`.
fn try_array_access(
    base: &HlilExpr,
    index_expr: &HlilExpr,
    type_info: Option<&FunctionTypeInfo>,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
) -> Option<HlilExpr> {
    let base_type = expr_type(base, type_info, inferred_types, types)?;
    let expected_elem_size = match &base_type {
        TypeRef::Pointer(inner) | TypeRef::Array { element: inner, .. } => types.size_of(inner),
        _ => return None,
    };
    if expected_elem_size == 0 {
        return None;
    }

    match index_expr {
        // base + index * elem_size
        HlilExpr::BinOp {
            op,
            left: mul_left,
            right: mul_right,
        } if *op == crate::il::llil::BinOp::Mul => {
            if let HlilExpr::Const(size) = &**mul_right
                && *size == expected_elem_size as u64
            {
                return Some(HlilExpr::ArrayAccess {
                    base: Box::new(base.clone()),
                    index: mul_left.clone(),
                });
            }
            // elem_size * index (commutative)
            if let HlilExpr::Const(size) = &**mul_left
                && *size == expected_elem_size as u64
            {
                return Some(HlilExpr::ArrayAccess {
                    base: Box::new(base.clone()),
                    index: mul_right.clone(),
                });
            }
            None
        }
        // base + index << log2(elem_size)
        HlilExpr::BinOp {
            op,
            left: shl_left,
            right: shl_right,
        } if *op == crate::il::llil::BinOp::Shl => {
            if let HlilExpr::Const(shift) = &**shl_right
                && expected_elem_size.is_power_of_two()
                && *shift == u64::from(expected_elem_size.trailing_zeros())
            {
                return Some(HlilExpr::ArrayAccess {
                    base: Box::new(base.clone()),
                    index: shl_left.clone(),
                });
            }
            None
        }
        // base + index (element size 1, e.g. byte array / char*)
        _ => {
            if expected_elem_size == 1 {
                Some(HlilExpr::ArrayAccess {
                    base: Box::new(base.clone()),
                    index: Box::new(index_expr.clone()),
                })
            } else {
                None
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ControlFlowContext {
    track_origins: bool,
    loop_head: Option<u64>,
    loop_exit: Option<u64>,
}

impl ControlFlowContext {
    fn locate(&self, address: u64, statement: HlilStmt) -> HlilStmt {
        if self.track_origins {
            HlilStmt::Located {
                addresses: vec![address],
                statement: Box::new(statement),
            }
        } else {
            statement
        }
    }
}

/// Lower MLIL statements into HLIL statements.
fn lower_mlil_stmts(stmts: &[MlilStmt], ctx: &ControlFlowContext) -> Vec<HlilStmt> {
    let mut result = Vec::new();
    for stmt in stmts {
        match stmt {
            MlilStmt::Assign { dest, src } => {
                // Skip internal flag/temp assignments
                if dest.name.starts_with("__") || dest.name.starts_with("flag_") {
                    continue;
                }
                // Skip stack/frame pointer manipulations
                if matches!(
                    dest.name.as_str(),
                    "rsp" | "esp" | "sp" | "rbp" | "ebp" | "bp"
                ) {
                    continue;
                }
                result.push(HlilStmt::Assign {
                    dest: HlilExpr::Var(
                        hlil::mlil_to_hlil_expr(&MlilExpr::Var(dest.clone())).to_string(),
                    ),
                    src: hlil::mlil_to_hlil_expr(src),
                });
            }
            MlilStmt::Store { addr, value, size } => {
                result.push(HlilStmt::Store {
                    size: *size,
                    addr: hlil::mlil_to_hlil_expr(addr),
                    value: hlil::mlil_to_hlil_expr(value),
                });
            }
            MlilStmt::Call { target, args } => {
                result.push(HlilStmt::Expr(HlilExpr::Call {
                    target: Box::new(hlil::mlil_to_hlil_expr(target)),
                    args: args.iter().map(hlil::mlil_to_hlil_expr).collect(),
                }));
            }
            MlilStmt::Return => {
                result.push(HlilStmt::Return(None));
            }
            MlilStmt::Jump { target } => {
                if let MlilExpr::Const(addr) = target {
                    if Some(*addr) == ctx.loop_head {
                        result.push(HlilStmt::Continue);
                    } else if Some(*addr) == ctx.loop_exit {
                        result.push(HlilStmt::Break);
                    } else {
                        result.push(HlilStmt::Goto(*addr));
                    }
                } else {
                    // Computed jump whose table could not be recovered. It
                    // must still be rendered as a transfer: dropping it makes
                    // every following block look unreachable.
                    result.push(HlilStmt::IndirectGoto(Box::new(hlil::mlil_to_hlil_expr(
                        target,
                    ))));
                }
            }
            MlilStmt::BranchIf { cond, target } => {
                if let MlilExpr::Const(addr) = target {
                    // If we are here, it means this branch wasn't structured into an If/Loop.
                    // We emit: if (cond) goto target;
                    result.push(HlilStmt::If {
                        cond: hlil::mlil_to_hlil_expr(cond),
                        then_body: vec![HlilStmt::Goto(*addr)],
                        else_body: vec![],
                    });
                }
            }
            MlilStmt::Nop => {}
            MlilStmt::Unimplemented { text } => {
                result.push(HlilStmt::Comment(format!("unimplemented: {}", text)));
            }
        }
    }
    result
}

/// Full decompilation pipeline: LLIL → MLIL → SSA → fold → structure → pseudocode.
#[allow(clippy::too_many_arguments)]
pub fn decompile(
    name: &str,
    instructions: &[crate::disasm::Instruction],
    arch: crate::arch::Architecture,
    symbols: &HashMap<u64, String>,
    type_info: Option<&FunctionTypeInfo>,
    types: &TypeManager,
    memory: &crate::memory::MemoryMap,
    conventions: &HashMap<u64, CallingConvention>,
) -> hlil::DecompiledCode {
    decompile_with_calls(
        name,
        instructions,
        arch,
        arch.default_endianness(),
        symbols,
        type_info,
        types,
        memory,
        conventions,
        &Default::default(),
        Default::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decompile_with_calls(
    name: &str,
    instructions: &[crate::disasm::Instruction],
    arch: crate::arch::Architecture,
    endianness: crate::arch::Endianness,
    symbols: &HashMap<u64, String>,
    type_info: Option<&FunctionTypeInfo>,
    types: &TypeManager,
    memory: &crate::memory::MemoryMap,
    conventions: &HashMap<u64, CallingConvention>,
    calls: &std::collections::BTreeMap<u64, crate::project::CallPrototype>,
    review: super::lifetimes::Review<'_>,
) -> hlil::DecompiledCode {
    if instructions.is_empty() {
        return hlil::DecompiledCode {
            text: format!("// {}: empty function\n", name),
            annotations: Vec::new(),
        };
    }
    let llil = crate::il::lift_function(arch, name, instructions[0].address, instructions);
    let mut mlil = crate::il::mlil::lower_to_mlil(&llil);
    // The function's own convention drives parameter/return detection; its
    // entry is the first instruction's address.
    let cc = conventions
        .get(&instructions[0].address)
        .copied()
        .unwrap_or_default();
    if matches!(
        arch,
        crate::arch::Architecture::X86
            | crate::arch::Architecture::X86_64
            | crate::arch::Architecture::Arm64
    ) {
        retain_reachable(&mut mlil);
    }
    let forwarded = forwarded_result(&mlil, arch, instructions, types, calls);
    // A matched FP/LR save and restore surround just the call. They introduce
    // neither source-level arguments nor stack locals in a forwarding wrapper.
    let local_instructions = if let Some((site, true)) = forwarded {
        mlil.instructions.retain(|i| {
            i.address >= site
                && (i.address == site || matches!(i.stmts.as_slice(), [MlilStmt::Return]))
        });
        &[][..]
    } else {
        instructions
    };
    // Structural cleanup first (operates on names, before versioning), then
    // version defs and uses together so each use names its reaching definition.
    crate::il::mlil::reconstruct_stack_operations(&mut mlil);
    let flow = crate::il::mlil::build_flow_ssa(&mut mlil);
    let origins = recover_register_call_args(
        &mut mlil,
        arch,
        cc,
        |a| conventions.get(&a).copied(),
        types,
        calls,
    );
    let branch_calls =
        branch_calls::BranchCalls::recover(&llil, &mut mlil, arch, conventions, types, calls);
    recover_x86_this_arguments(&mut mlil, arch, conventions);
    let mut expressions = super::origins::Expressions::collect(&mlil, &flow);
    flow.protect_flag_inputs(&mut mlil);
    // MLIL unifies W and X aliases. Keep the original register widths for
    // folded copies and distinguish integer stores from SIMD/FP stores.
    let mut word_copies = HashSet::new();
    let mut integer_stores = HashSet::new();
    if arch == crate::arch::Architecture::Arm64 {
        use crate::disasm::arm64::{gp_bits, transfer_mnemonic};
        for ins in instructions {
            let Some((reg, rest)) = ins.op_str.split_once(',') else {
                continue;
            };
            match transfer_mnemonic(&ins.mnemonic) {
                "mov" if gp_bits(reg.trim()) == Some(32) && gp_bits(rest.trim()) == Some(32) => {
                    word_copies.insert(ins.address);
                }
                "str" | "strb" | "strh" | "stp"
                    if matches!(reg, "fp" | "lr") || gp_bits(reg).is_some() =>
                {
                    integer_stores.insert(ins.address);
                }
                _ => {}
            }
        }
    }
    crate::il::mlil::propagate_recording(&mut mlil, Some(&mut expressions), &word_copies);
    flow.lower(&mut mlil);
    let explicit_returns = branch_calls
        .as_ref()
        .is_some_and(|plan| plan.covers_returns(&mlil));
    let signature = type_info.and_then(|ti| ti.signature.as_ref());
    let vector_return = arch == crate::arch::Architecture::Arm64
        && signature.is_none()
        && !explicit_returns
        && returns_q0(&mlil);
    let fp_return = signature
        .and_then(|sig| float_bits(&sig.return_type))
        .and_then(|bits| resolve_abi(arch, cc)?.float_register(0, bits))
        .or(vector_return.then_some("q0"));
    let return_regs = fp_return.map_or_else(|| abi_return_regs(arch, cc), |r| vec![r.to_owned()]);
    flow.recover_flag_results(&mut mlil, fp_return.is_none());
    crate::il::mlil::eliminate_unused_definitions(&mut mlil, !explicit_returns, fp_return);

    let bound_stack = branch_calls.as_ref().is_some_and(|p| p.bound_stack);
    let (mut info, stack_map) = analyze_function_signature(
        &mlil,
        local_instructions,
        arch,
        symbols,
        type_info,
        types,
        cc,
    );
    if vector_return {
        info.return_type = hlil::VEC128.into();
    }
    let accumulator = return_regs.first().and_then(|reg| {
        if flow.joined_return(reg) {
            return Some((hlil::register_display_name(reg), false));
        }
        let address = crate::il::mlil::merge_return_accumulator(&mut mlil, reg)?;
        let narrow = instructions.iter().any(|ins| {
            ins.address == address && matches!(ins.op_str.split(',').next(), Some("eax" | "w0"))
        });
        Some((hlil::register_display_name(reg), narrow))
    });
    if let Some(plan) = branch_calls {
        plan.materialize(&mut mlil, &mut info);
    }
    let structured = structure_with_origins(&mlil, memory, arch, true);
    let has_unresolved_indirect_jump = structured.has_unresolved_indirect_jump;
    let mut hlil_stmts = structured.stmts;
    if let Some((site, _)) = forwarded
        && let [.., call, ret] = hlil_stmts.as_mut_slice()
        && call.origins().contains(&site)
        && matches!(ret.statement(), HlilStmt::Return(None))
        && let HlilStmt::Expr(expr @ HlilExpr::Call { .. }) = call.statement()
    {
        *call.statement_mut() = HlilStmt::Return(Some(expr.clone()));
        call.merge_origins(ret);
        hlil_stmts.pop();
    }
    if let Some((name, narrow)) = &accumulator
        && let Some(last) = hlil_stmts.last_mut()
        && matches!(last.statement(), HlilStmt::Return(None))
    {
        if type_info.and_then(|ti| ti.signature.as_ref()).is_none() {
            info.return_type = if *narrow {
                "uint32_t"
            } else {
                default_word_type(arch)
            }
            .into();
        }
        if info.return_type != "void" {
            *last.statement_mut() = HlilStmt::Return(Some(HlilExpr::Var(name.clone())));
        }
    }
    detect_for_loops(&mut hlil_stmts);
    if let Some(reg) = return_regs.first() {
        let register = hlil::register_display_name(reg);
        fold_register_returns(&mut hlil_stmts, &register);
        // A trailing store leaves the return register intact. Keep the
        // assignment in place so a load is never repeated after the store.
        if info.return_type != "void"
            && let Some((ret, body)) = hlil_stmts.split_last_mut()
            && matches!(ret.statement(), HlilStmt::Return(None))
            && let Some(def) = body
                .iter()
                .rev()
                .find(|s| !matches!(s.statement(), HlilStmt::Store { .. }))
            && let HlilStmt::Assign {
                dest: HlilExpr::Var(name),
                ..
            } = def.statement()
            && (name == &register
                || name
                    .strip_prefix(&register)
                    .is_some_and(|s| s.starts_with('_')))
        {
            *ret.statement_mut() = HlilStmt::Return(Some(HlilExpr::Var(name.clone())));
        }
    }

    // Phase 1 Improvements:
    // 1. Lift stack references to named variables
    lift_stack_refs(&mut hlil_stmts, &stack_map);
    review.apply(
        &mut hlil_stmts,
        &mut info,
        &stack_map,
        &mlil,
        instructions,
        arch,
    );

    // 2. Resolve symbols (Phase 2)
    resolve_symbols(&mut hlil_stmts, symbols);

    // 2b. Resolve global variables from TypeManager
    resolve_globals(&mut hlil_stmts, types, &integer_stores);

    // 3. Infer local types (Phase 3)
    let mut inferred_types = HashMap::new();
    infer_local_types(&hlil_stmts, &mut inferred_types, types);
    // Keep the precision of each SSA definition, even when the same
    // hardware register is reused for different precisions.
    for ins in &mlil.instructions {
        if let Some((dest, bits)) = ins.flag_result() {
            let ty = if bits == 32 {
                PrimitiveType::U32
            } else {
                PrimitiveType::U64
            };
            inferred_types.insert(hlil::pretty_var_name(dest), TypeRef::Primitive(ty.clone()));
            if let [MlilStmt::Assign { dest: saved, .. }, _, _] = ins.stmts.as_slice() {
                inferred_types.insert(hlil::pretty_var_name(saved), TypeRef::Primitive(ty));
            }
        }
    }
    for ins in &llil.instructions {
        if let [crate::il::llil::LlilStmt::SetReg { src, .. }] = ins.stmts.as_slice()
            && let Ok(i) = mlil
                .instructions
                .binary_search_by_key(&ins.address, |m| m.address)
            && let [MlilStmt::Assign { dest, .. }] = mlil.instructions[i].stmts.as_slice()
        {
            use crate::il::llil::{LlilExpr, UnaryOp};
            let ty = match llil.exprs.get(*src) {
                Some(LlilExpr::Zx { bits, operand })
                    if matches!(llil.exprs.get(*operand), Some(LlilExpr::Select(_))) =>
                {
                    if *bits == 32 {
                        PrimitiveType::U32
                    } else {
                        PrimitiveType::U64
                    }
                }
                Some(LlilExpr::Float { bits: 32, .. }) => PrimitiveType::F32,
                Some(LlilExpr::Float { bits: 64, .. }) => PrimitiveType::F64,
                Some(LlilExpr::UnaryOp {
                    op: UnaryOp::Truncate { integer, .. } | UnaryOp::ToFixed { integer, .. },
                    ..
                }) => integer.primitive(),
                _ => continue,
            };
            inferred_types.insert(hlil::pretty_var_name(dest), TypeRef::Primitive(ty));
        }
    }
    if let Some((name, true)) = accumulator {
        inferred_types.insert(name, TypeRef::Primitive(PrimitiveType::U32));
    }

    if let Some(info) = type_info {
        inferred_types.extend(info.var_types.clone());
    }

    // Phase 4: Resolve indirect calls through known C++ vtables. After this
    // pass, `(*(void(**)())(obj+0x10))()` becomes `Widget_OnPaint(obj)` when
    // the type/vtable metadata is sufficient.
    //
    // This must run *before* field folding: the resolver matches on the raw
    // `Deref { BinOp(Add, base, Const) }` shape, which folding would rewrite
    // into a synthetic `base->field_<offset>` and thereby hide.
    resolve_vtable_calls(
        &mut hlil_stmts,
        &inferred_types,
        types,
        memory,
        symbols,
        arch,
    );

    // Phase 4b: Field Access Recovery
    fold_field_accesses(&mut hlil_stmts, type_info, &inferred_types, types);

    // Phase 2 (Roadmap): Combine nested if statements
    combine_nested_if_statements(&mut hlil_stmts);

    // Collapse gotos that jump to the immediately-following label (the
    // dominant goto-soup source: `if (c) {..} else { goto L } L: ..`), then
    // drop unreachable statements and unused labels.
    //
    // The unreachable-prune assumes every entry into a post-terminator run has
    // a label. That holds for the structuring's own gotos, but not when a
    // computed jump could not be recovered: its targets are unknown, so runs
    // that look dead may be live case blocks. Skipping the prune keeps such
    // functions whole (goto-soup, but complete) instead of erasing them.
    eliminate_redundant_gotos(&mut hlil_stmts);
    if !has_unresolved_indirect_jump {
        prune_unreachable_statements(&mut hlil_stmts);
    }
    remove_unused_labels(&mut hlil_stmts);

    if bound_stack {
        // The raw stack scan also sees incoming arguments and outgoing
        // stores. Omit only unused synthetic locals after binding those.
        let mut used = HashSet::new();
        collect_ssa_vars_stmts(&hlil_stmts, &mut used);
        let synthetic: HashSet<_> = stack_map
            .values()
            .filter(|v| v.debug_type.is_none())
            .map(|v| &v.name)
            .collect();
        info.locals
            .retain(|(_, name)| !synthetic.contains(name) || used.contains(name));
    }

    // 4. Collect remaining SSA variables and declare them
    let mut known_vars: HashSet<&str> = HashSet::new();
    // Respect analyst/debug parameter names in both the declaration and
    // body without changing the register identities used for data flow.
    if let Some(sig) = type_info.and_then(|ti| ti.signature.as_ref()) {
        let regs = signature_regs(arch, cc, sig);
        for (i, p) in sig.parameters.iter().enumerate() {
            if !register_type(&p.type_ref) && float_bits(&p.type_ref).is_none() {
                break;
            }
            if let Some(Some(reg)) = regs.get(i) {
                if !sig.source.is_inferred() && !p.name.is_empty() {
                    expressions
                        .parameter_names
                        .insert(hlil::register_display_name(reg), p.name.clone());
                }
            } else {
                let label = if sig.source.is_inferred() || p.name.is_empty() {
                    format!("arg{i}")
                } else {
                    p.name.clone()
                };
                expressions
                    .parameter_names
                    .insert(branch_calls::stack_input(i), label);
            }
        }
        known_vars.extend(expressions.parameter_names.keys().map(String::as_str));
    }
    for (_, name) in &info.params {
        known_vars.insert(name);
    }
    for (_, name) in &info.locals {
        known_vars.insert(name);
    }

    let ssa_locals =
        collect_ssa_vars_in_hlil(&hlil_stmts, &known_vars, type_info, &inferred_types, arch);
    for (_ty, name) in &ssa_locals {
        // Also track types from SSA locals
        if let Some(tref) = type_info.and_then(|ti| ti.var_types.get(name)) {
            collect_required_types(tref, &mut info.required_types);
        }
    }
    info.locals.extend(ssa_locals);
    if arch == crate::arch::Architecture::Arm64 {
        type_vector_transfers(&mlil, &mut info);
    }

    hlil::render_with_origins(
        name,
        &hlil_stmts,
        &info,
        types,
        origins,
        calls,
        expressions,
        endianness,
    )
}

/// Walk HLIL statements looking for indirect calls through a vtable pointer.
///
/// The shape we recognize is `Call { target: Deref { addr: BinOp(Add, base, Const(off)) } }`
/// where `base` either has an inferred type that resolves to a class with a
/// known `vtable_address`, or — for the common case `*(this->vtbl + N)` — has
/// already been folded into a `FieldAccess` whose name is `vtbl`/`vftable`.
///
/// On a successful resolution we replace the target with `Global(addr, name)`,
/// matching how a directly-called function renders.
fn resolve_vtable_calls(
    stmts: &mut [HlilStmt],
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
    memory: &crate::memory::MemoryMap,
    symbols: &HashMap<u64, String>,
    arch: crate::arch::Architecture,
) {
    for stmt in stmts {
        resolve_vtable_calls_in_stmt(stmt, inferred_types, types, memory, symbols, arch);
    }
}

fn resolve_vtable_calls_in_stmt(
    stmt: &mut HlilStmt,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
    memory: &crate::memory::MemoryMap,
    symbols: &HashMap<u64, String>,
    arch: crate::arch::Architecture,
) {
    match stmt.statement_mut() {
        HlilStmt::Assign { src, .. } => {
            resolve_vtable_calls_in_expr(src, inferred_types, types, memory, symbols, arch);
        }
        HlilStmt::Store { value, .. } => {
            resolve_vtable_calls_in_expr(value, inferred_types, types, memory, symbols, arch);
        }
        HlilStmt::Expr(e) => {
            resolve_vtable_calls_in_expr(e, inferred_types, types, memory, symbols, arch);
        }
        HlilStmt::Return(Some(e)) => {
            resolve_vtable_calls_in_expr(e, inferred_types, types, memory, symbols, arch);
        }
        HlilStmt::Return(None) => {}
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            resolve_vtable_calls_in_expr(cond, inferred_types, types, memory, symbols, arch);
            resolve_vtable_calls(then_body, inferred_types, types, memory, symbols, arch);
            resolve_vtable_calls(else_body, inferred_types, types, memory, symbols, arch);
        }
        HlilStmt::While { cond, body } => {
            resolve_vtable_calls_in_expr(cond, inferred_types, types, memory, symbols, arch);
            resolve_vtable_calls(body, inferred_types, types, memory, symbols, arch);
        }
        HlilStmt::DoWhile { body, cond } => {
            resolve_vtable_calls(body, inferred_types, types, memory, symbols, arch);
            resolve_vtable_calls_in_expr(cond, inferred_types, types, memory, symbols, arch);
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            resolve_vtable_calls_in_stmt(init, inferred_types, types, memory, symbols, arch);
            resolve_vtable_calls_in_expr(cond, inferred_types, types, memory, symbols, arch);
            resolve_vtable_calls_in_stmt(update, inferred_types, types, memory, symbols, arch);
            resolve_vtable_calls(body, inferred_types, types, memory, symbols, arch);
        }
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            resolve_vtable_calls_in_expr(cond, inferred_types, types, memory, symbols, arch);
            for (_, body) in cases {
                resolve_vtable_calls(body, inferred_types, types, memory, symbols, arch);
            }
            resolve_vtable_calls(default, inferred_types, types, memory, symbols, arch);
        }
        HlilStmt::Block(b) => {
            resolve_vtable_calls(b, inferred_types, types, memory, symbols, arch);
        }
        _ => {}
    }
}

fn resolve_vtable_calls_in_expr(
    expr: &mut HlilExpr,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
    memory: &crate::memory::MemoryMap,
    symbols: &HashMap<u64, String>,
    arch: crate::arch::Architecture,
) {
    match expr {
        HlilExpr::Call { target, args } => {
            // Recurse into the args first.
            for a in args.iter_mut() {
                resolve_vtable_calls_in_expr(a, inferred_types, types, memory, symbols, arch);
            }
            // Look for `Deref { addr: BinOp(Add, base, Const(offset)) }` and try
            // to match the `base` to a known class.
            if let HlilExpr::Deref { addr, .. } = target.as_ref()
                && let HlilExpr::BinOp { op, left, right } = addr.as_ref()
                && *op == crate::il::llil::BinOp::Add
                && let HlilExpr::Const(method_offset) = right.as_ref()
                && let Some(class_name) = base_class_name(left, inferred_types)
                && let Some(info) = types.classes.get(&class_name)
                && let Some(vtable_addr) = info.vtable_address
            {
                let entry_addr = vtable_addr + *method_offset;
                if let Some(method_addr) = read_pointer(memory, entry_addr, arch) {
                    let name = symbols
                        .get(&method_addr)
                        .cloned()
                        .unwrap_or_else(|| format!("{}::method_{:x}", class_name, method_offset));
                    **target = HlilExpr::Global(method_addr, name);
                }
            }
        }
        HlilExpr::BinOp { left, right, .. } => {
            resolve_vtable_calls_in_expr(left, inferred_types, types, memory, symbols, arch);
            resolve_vtable_calls_in_expr(right, inferred_types, types, memory, symbols, arch);
        }
        HlilExpr::UnaryOp { operand, .. } => {
            resolve_vtable_calls_in_expr(operand, inferred_types, types, memory, symbols, arch);
        }
        HlilExpr::Deref { addr, .. } => {
            resolve_vtable_calls_in_expr(addr, inferred_types, types, memory, symbols, arch);
        }
        HlilExpr::AddrOf(inner) => {
            resolve_vtable_calls_in_expr(inner, inferred_types, types, memory, symbols, arch);
        }
        HlilExpr::FieldAccess { base, .. } => {
            resolve_vtable_calls_in_expr(base, inferred_types, types, memory, symbols, arch);
        }
        HlilExpr::ArrayAccess { base, index } => {
            resolve_vtable_calls_in_expr(base, inferred_types, types, memory, symbols, arch);
            resolve_vtable_calls_in_expr(index, inferred_types, types, memory, symbols, arch);
        }
        _ => {}
    }
}

/// Resolve `expr` to the name of the class (in `types.classes`) that it points to.
/// Handles two common shapes: a typed local variable or a `FieldAccess` chain
/// rooted in one.
fn base_class_name(expr: &HlilExpr, inferred_types: &HashMap<String, TypeRef>) -> Option<String> {
    let var_name = match expr {
        HlilExpr::Var(n) => n.clone(),
        HlilExpr::Deref { addr, .. } => match addr.as_ref() {
            HlilExpr::Var(n) => n.clone(),
            // `*this->vtbl` — a field access already folded to a named field.
            HlilExpr::FieldAccess { base, .. } => match base.as_ref() {
                HlilExpr::Var(n) => n.clone(),
                _ => return None,
            },
            _ => return None,
        },
        // `this->vtbl[i]` / `this->vtbl` reached without an explicit deref.
        HlilExpr::FieldAccess { base, .. } => match base.as_ref() {
            HlilExpr::Var(n) => n.clone(),
            _ => return None,
        },
        _ => return None,
    };
    let ty = inferred_types.get(&var_name)?;
    match ty {
        TypeRef::Pointer(inner) => match inner.as_ref() {
            TypeRef::Named(n) => Some(n.clone()),
            _ => None,
        },
        TypeRef::Named(n) => Some(n.clone()),
        _ => None,
    }
}

fn read_pointer(
    memory: &crate::memory::MemoryMap,
    address: u64,
    arch: crate::arch::Architecture,
) -> Option<u64> {
    let size = arch.pointer_size();
    let bytes = memory.get_data(address, size)?;
    match size {
        4 => Some(u32::from_le_bytes(bytes.try_into().ok()?) as u64),
        8 => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
        _ => None,
    }
}

fn fold_field_accesses(
    stmts: &mut [HlilStmt],
    type_info: Option<&FunctionTypeInfo>,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
) {
    // Variables dereferenced at multiple distinct offsets are struct pointers
    // even when no concrete type is known; their accesses fold to synthetic
    // `base->field_<offset>` so the pseudocode reads as field access rather
    // than raw pointer arithmetic (the lightweight form of struct recovery).
    let struct_ptrs = collect_struct_pointer_bases(stmts);
    fold_field_accesses_inner(stmts, type_info, inferred_types, types, &struct_ptrs);
}

fn fold_field_accesses_inner(
    stmts: &mut [HlilStmt],
    type_info: Option<&FunctionTypeInfo>,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
    struct_ptrs: &HashSet<String>,
) {
    for stmt in stmts {
        fold_field_accesses_stmt(stmt, type_info, inferred_types, types, struct_ptrs);
    }
}

/// Collect names of variables that look like struct pointers: dereferenced as
/// `*(var + const)` at two or more distinct offsets, or at a single offset
/// large enough (>= 0x10) to be a struct field rather than a plain
/// pointer-to-scalar deref.
///
/// Segment bases are excluded: `gs_base + 0x30` is a fixed TEB/PEB field
/// address, and rendering it `gs_base->field_30` hides the segment access
/// behind a struct that does not exist.
fn collect_struct_pointer_bases(stmts: &[HlilStmt]) -> HashSet<String> {
    let mut offsets: HashMap<String, HashSet<u64>> = HashMap::new();
    for stmt in stmts {
        collect_offset_accesses_stmt(stmt, &mut offsets);
    }
    offsets
        .into_iter()
        .filter(|(name, offs)| {
            !matches!(name.as_str(), "gs_base" | "fs_base")
                && (offs.len() >= 2 || offs.iter().any(|&o| o >= 0x10))
        })
        .map(|(name, _)| name)
        .collect()
}

fn collect_offset_accesses_stmt(stmt: &HlilStmt, out: &mut HashMap<String, HashSet<u64>>) {
    match stmt.statement() {
        HlilStmt::Assign { dest, src } => {
            collect_offset_accesses_expr(dest, out);
            collect_offset_accesses_expr(src, out);
        }
        HlilStmt::Store { addr, value, .. } => {
            collect_offset_accesses_expr(addr, out);
            collect_offset_accesses_expr(value, out);
        }
        HlilStmt::Expr(e) => collect_offset_accesses_expr(e, out),
        HlilStmt::Return(Some(e)) => collect_offset_accesses_expr(e, out),
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            collect_offset_accesses_expr(cond, out);
            for s in then_body.iter().chain(else_body) {
                collect_offset_accesses_stmt(s, out);
            }
        }
        HlilStmt::While { cond, body } | HlilStmt::DoWhile { body, cond } => {
            collect_offset_accesses_expr(cond, out);
            for s in body {
                collect_offset_accesses_stmt(s, out);
            }
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            collect_offset_accesses_stmt(init, out);
            collect_offset_accesses_expr(cond, out);
            collect_offset_accesses_stmt(update, out);
            for s in body {
                collect_offset_accesses_stmt(s, out);
            }
        }
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            collect_offset_accesses_expr(cond, out);
            for (_, body) in cases {
                for s in body {
                    collect_offset_accesses_stmt(s, out);
                }
            }
            for s in default {
                collect_offset_accesses_stmt(s, out);
            }
        }
        HlilStmt::Block(inner) => {
            for s in inner {
                collect_offset_accesses_stmt(s, out);
            }
        }
        _ => {}
    }
}

fn collect_offset_accesses_expr(expr: &HlilExpr, out: &mut HashMap<String, HashSet<u64>>) {
    if let HlilExpr::Deref { addr, .. } = expr
        && let HlilExpr::BinOp { op, left, right } = &**addr
        && *op == crate::il::llil::BinOp::Add
    {
        if let (HlilExpr::Var(name), HlilExpr::Const(off)) = (&**left, &**right) {
            out.entry(name.clone()).or_default().insert(*off);
        } else if let (HlilExpr::Const(off), HlilExpr::Var(name)) = (&**left, &**right) {
            out.entry(name.clone()).or_default().insert(*off);
        }
    }
    // Recurse into children.
    match expr {
        HlilExpr::Deref { addr, .. } | HlilExpr::AddrOf(addr) => {
            collect_offset_accesses_expr(addr, out)
        }
        HlilExpr::BinOp { left, right, .. } => {
            collect_offset_accesses_expr(left, out);
            collect_offset_accesses_expr(right, out);
        }
        HlilExpr::UnaryOp { operand, .. } | HlilExpr::Cast { operand, .. } => {
            collect_offset_accesses_expr(operand, out)
        }
        HlilExpr::Call { target, args } => {
            collect_offset_accesses_expr(target, out);
            for a in args {
                collect_offset_accesses_expr(a, out);
            }
        }
        HlilExpr::FieldAccess { base, .. } => collect_offset_accesses_expr(base, out),
        HlilExpr::ArrayAccess { base, index } => {
            collect_offset_accesses_expr(base, out);
            collect_offset_accesses_expr(index, out);
        }
        HlilExpr::Select(operands) => {
            for o in operands.as_ref() {
                collect_offset_accesses_expr(o, out);
            }
        }
        HlilExpr::VectorOp { operands, .. } => {
            for o in operands {
                collect_offset_accesses_expr(o, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn struct_pointer<'a>(
    ty: &TypeRef,
    types: &'a TypeManager,
) -> Option<&'a [crate::types::StructField]> {
    let TypeRef::Pointer(inner) = ty else {
        return None;
    };
    let TypeRef::Named(name) = inner.as_ref() else {
        return None;
    };
    let crate::types::CompoundType::Struct { fields, .. } = types.get_type(name)? else {
        return None;
    };
    Some(fields)
}

// Distinguish an unknown base from a known layout with a missing or
// differently-sized field. Never invent member names for the latter.
fn typed_access(
    addr: &HlilExpr,
    size: u8,
    inferred: &HashMap<String, TypeRef>,
    types: &TypeManager,
) -> Option<HlilExpr> {
    use crate::il::llil::BinOp;
    // A scaled access can confirm an index in a previously recovered array.
    // The scale alone does not establish a bound or create a new array.
    let (sum, offset) = match addr {
        HlilExpr::BinOp {
            op: BinOp::Add,
            left,
            right,
        } => match (left.as_ref(), right.as_ref()) {
            (b, HlilExpr::Const(k)) | (HlilExpr::Const(k), b) => (b, *k),
            _ => (addr, 0),
        },
        _ => (addr, 0),
    };
    let (base, scaled, term) = if let HlilExpr::BinOp {
        op: BinOp::Add,
        left,
        right,
    } = sum
    {
        let (index, scale) = match right.as_ref() {
            HlilExpr::BinOp {
                op: BinOp::Mul,
                left,
                right,
            } => match (left.as_ref(), right.as_ref()) {
                (idx, HlilExpr::Const(k)) | (HlilExpr::Const(k), idx) => (idx, *k),
                _ => return None,
            },
            HlilExpr::BinOp {
                op: BinOp::Shl,
                left,
                right,
            } => {
                let HlilExpr::Const(k) = right.as_ref() else {
                    return None;
                };
                (left.as_ref(), 1u64.checked_shl(u32::try_from(*k).ok()?)?)
            }
            HlilExpr::Var(_) => (right.as_ref(), 1),
            _ => return None,
        };
        (left.as_ref(), Some((index, scale)), Some(right.as_ref()))
    } else {
        (sum, None, None)
    };
    let HlilExpr::Var(reg) = base else {
        return None;
    };
    let ty = inferred.get(reg)?;
    struct_pointer(ty, types)?;
    if let Some(access) = try_struct_field_access(base, offset, size, scaled, None, inferred, types)
    {
        return Some(access);
    }
    // Preserve the byte offset and original width after a field moves or
    // changes size. Adding an offset to a struct pointer would scale it.
    let bytes = HlilExpr::Cast {
        signed: false,
        bits: 64,
        operand: Box::new(base.clone()),
    };
    let bytes = if let Some(term) = term {
        HlilExpr::BinOp {
            op: BinOp::Add,
            left: Box::new(bytes),
            right: Box::new(term.clone()),
        }
    } else {
        bytes
    };
    let address = HlilExpr::BinOp {
        op: crate::il::llil::BinOp::Add,
        left: Box::new(bytes),
        right: Box::new(HlilExpr::Const(offset)),
    };
    Some(HlilExpr::Deref {
        addr: Box::new(address),
        size,
    })
}

fn fold_field_accesses_stmt(
    stmt: &mut HlilStmt,
    type_info: Option<&FunctionTypeInfo>,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
    struct_ptrs: &HashSet<String>,
) {
    let stmt = stmt.statement_mut();
    match stmt {
        HlilStmt::Assign { dest, src } => {
            fold_field_accesses_expr(dest, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_expr(src, type_info, inferred_types, types, struct_ptrs);
        }
        HlilStmt::Store { addr, value, size } => {
            fold_field_accesses_expr(addr, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_expr(value, type_info, inferred_types, types, struct_ptrs);
            if *size != 16
                && let Some(dest) = typed_access(addr, *size, inferred_types, types)
            {
                *stmt = HlilStmt::Assign {
                    dest,
                    src: value.clone(),
                };
            }
        }
        HlilStmt::Expr(e) => {
            fold_field_accesses_expr(e, type_info, inferred_types, types, struct_ptrs)
        }
        HlilStmt::IndirectGoto(target) => {
            fold_field_accesses_expr(target, type_info, inferred_types, types, struct_ptrs)
        }
        HlilStmt::Return(opt) => {
            if let Some(e) = opt {
                fold_field_accesses_expr(e, type_info, inferred_types, types, struct_ptrs);
            }
        }
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            fold_field_accesses_expr(cond, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_inner(then_body, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_inner(else_body, type_info, inferred_types, types, struct_ptrs);
        }
        HlilStmt::While { cond, body } => {
            fold_field_accesses_expr(cond, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_inner(body, type_info, inferred_types, types, struct_ptrs);
        }
        HlilStmt::DoWhile { body, cond } => {
            fold_field_accesses_inner(body, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_expr(cond, type_info, inferred_types, types, struct_ptrs);
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            fold_field_accesses_stmt(init, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_expr(cond, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_stmt(update, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_inner(body, type_info, inferred_types, types, struct_ptrs);
        }
        HlilStmt::Block(inner) => {
            fold_field_accesses_inner(inner, type_info, inferred_types, types, struct_ptrs)
        }
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            fold_field_accesses_expr(cond, type_info, inferred_types, types, struct_ptrs);
            for (_, body) in cases {
                fold_field_accesses_inner(body, type_info, inferred_types, types, struct_ptrs);
            }
            fold_field_accesses_inner(default, type_info, inferred_types, types, struct_ptrs);
        }
        HlilStmt::Located { .. }
        | HlilStmt::Break
        | HlilStmt::Continue
        | HlilStmt::Label(_)
        | HlilStmt::Goto(_)
        | HlilStmt::Comment(_) => {}
    }
}

fn fold_field_accesses_expr(
    expr: &mut HlilExpr,
    type_info: Option<&FunctionTypeInfo>,
    inferred_types: &HashMap<String, TypeRef>,
    types: &TypeManager,
    struct_ptrs: &HashSet<String>,
) {
    // Post-order traversal
    match expr {
        HlilExpr::Deref { addr, size } => {
            fold_field_accesses_expr(addr, type_info, inferred_types, types, struct_ptrs);
            // A 16-byte copy may span multiple fields. Keep its byte address.
            if *size == 16 {
                return;
            }
            if let Some(access) = typed_access(addr, *size, inferred_types, types) {
                *expr = access;
                return;
            }

            if let HlilExpr::BinOp { op, left, right } = &**addr
                && *op == crate::il::llil::BinOp::Add
            {
                // Pattern 1: *(base + const_offset) → struct field access
                if let HlilExpr::Const(offset) = &**right
                    && let Some(result) = try_struct_field_access(
                        left,
                        *offset,
                        *size,
                        None,
                        type_info,
                        inferred_types,
                        types,
                    )
                {
                    *expr = result;
                    return;
                }
                // Reversed operands: *(const_offset + base)
                if let HlilExpr::Const(offset) = &**left
                    && let Some(result) = try_struct_field_access(
                        right,
                        *offset,
                        *size,
                        None,
                        type_info,
                        inferred_types,
                        types,
                    )
                {
                    *expr = result;
                    return;
                }

                // Pattern 1b: synthetic field access on an inferred struct
                // pointer with no concrete type — `base->field_<offset>`.
                if let (HlilExpr::Var(name), HlilExpr::Const(offset)) = (&**left, &**right)
                    && struct_ptrs.contains(name)
                {
                    *expr = synthetic_field_access(name, *offset);
                    return;
                }
                if let (HlilExpr::Const(offset), HlilExpr::Var(name)) = (&**left, &**right)
                    && struct_ptrs.contains(name)
                {
                    *expr = synthetic_field_access(name, *offset);
                    return;
                }

                // Pattern 2: *(base + index * elem_size) → array access
                if let Some(result) =
                    try_array_access(left, right, type_info, inferred_types, types)
                {
                    *expr = result;
                }
            }
        }
        HlilExpr::BinOp { left, right, .. } => {
            fold_field_accesses_expr(left, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_expr(right, type_info, inferred_types, types, struct_ptrs);
        }
        HlilExpr::UnaryOp { operand, .. } => {
            fold_field_accesses_expr(operand, type_info, inferred_types, types, struct_ptrs);
        }
        HlilExpr::Cast { operand, .. } => {
            fold_field_accesses_expr(operand, type_info, inferred_types, types, struct_ptrs);
        }
        HlilExpr::Call { target, args } => {
            fold_field_accesses_expr(target, type_info, inferred_types, types, struct_ptrs);
            for arg in args {
                fold_field_accesses_expr(arg, type_info, inferred_types, types, struct_ptrs);
            }
        }
        HlilExpr::AddrOf(inner) => {
            fold_field_accesses_expr(inner, type_info, inferred_types, types, struct_ptrs);
        }
        HlilExpr::FieldAccess { base, .. } => {
            fold_field_accesses_expr(base, type_info, inferred_types, types, struct_ptrs);
        }
        HlilExpr::ArrayAccess { base, index } => {
            fold_field_accesses_expr(base, type_info, inferred_types, types, struct_ptrs);
            fold_field_accesses_expr(index, type_info, inferred_types, types, struct_ptrs);
        }
        HlilExpr::Select(operands) => {
            for op in operands.as_mut() {
                fold_field_accesses_expr(op, type_info, inferred_types, types, struct_ptrs);
            }
        }
        HlilExpr::VectorOp { operands, .. } => {
            for op in operands {
                fold_field_accesses_expr(op, type_info, inferred_types, types, struct_ptrs);
            }
        }
        _ => {}
    }
}

/// Build `base->field_<offset>` for an inferred (typeless) struct pointer.
fn synthetic_field_access(base: &str, offset: u64) -> HlilExpr {
    HlilExpr::FieldAccess {
        base: Box::new(HlilExpr::Var(base.to_string())),
        field_name: format!("field_{:x}", offset),
        is_ptr: true,
    }
}

fn combine_nested_if_statements(stmts: &mut [HlilStmt]) {
    let mut i = 0;
    while i < stmts.len() {
        if let HlilStmt::If {
            cond,
            then_body,
            else_body,
        } = stmts[i].statement_mut()
        {
            combine_nested_if_statements(then_body);
            combine_nested_if_statements(else_body);

            // Pattern: if (a) { if (b) { body } } -> if (a && b) { body }
            if then_body.len() == 1
                && else_body.is_empty()
                && let HlilStmt::If {
                    cond: inner_cond,
                    then_body: inner_then,
                    else_body: inner_else,
                } = then_body[0].statement()
                && inner_else.is_empty()
            {
                let combined_cond = HlilExpr::BinOp {
                    op: crate::il::llil::BinOp::LogicalAnd,
                    left: Box::new(cond.clone()),
                    right: Box::new(inner_cond.clone()),
                };
                let new_then = inner_then.clone();
                *cond = combined_cond;
                let inner = std::mem::replace(then_body, new_then);
                stmts[i].merge_origins(&inner[0]);
                // Don't increment i, try to combine again if there's another level
                continue;
            }
        }
        i += 1;
    }
}

impl HlilStmt {
    fn merge_origins(&mut self, other: &Self) {
        if let Self::Located { addresses, .. } = self {
            addresses.extend_from_slice(other.origins());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory holding a 2-entry vtable at `vtable_addr` whose slots point at
    /// `methods`, on x86-64 (8-byte pointers).
    fn vtable_memory(vtable_addr: u64, methods: &[u64]) -> crate::memory::MemoryMap {
        let mut data = Vec::new();
        for m in methods {
            data.extend_from_slice(&m.to_le_bytes());
        }
        let mut memory = crate::memory::MemoryMap::default();
        memory
            .add_segment(crate::memory::MemorySegment {
                name: ".rdata".into(),
                start: vtable_addr,
                size: data.len() as u64,
                data,
                permissions: crate::memory::Permissions::READ,
            })
            .unwrap();
        memory
    }

    /// `(*(obj + offset))()` — the raw indirect-call-through-vtable shape.
    fn vtable_call(base: HlilExpr, offset: u64) -> HlilStmt {
        use crate::il::llil::BinOp;
        HlilStmt::Expr(HlilExpr::Call {
            target: Box::new(HlilExpr::Deref {
                addr: Box::new(HlilExpr::BinOp {
                    op: BinOp::Add,
                    left: Box::new(base),
                    right: Box::new(HlilExpr::Const(offset)),
                }),
                size: 8,
            }),
            args: vec![],
        })
    }

    fn widget_types(vtable_addr: u64) -> TypeManager {
        let mut types = TypeManager {
            arch: crate::arch::Architecture::X86_64,
            ..Default::default()
        };
        types.classes.insert(
            "Widget".to_string(),
            crate::types::ClassInfo {
                base: None,
                vtable_label: Some("vtable_Widget".into()),
                vtable_address: Some(vtable_addr),
            },
        );
        types
    }

    #[test]
    fn vtable_call_resolves_through_typed_this_pointer() {
        let vtable_addr = 0x40_0000;
        let types = widget_types(vtable_addr);
        let memory = vtable_memory(vtable_addr, &[0x1000, 0x2000]);
        let mut inferred = HashMap::new();
        inferred.insert(
            "obj".to_string(),
            TypeRef::Pointer(Box::new(TypeRef::Named("Widget".into()))),
        );
        let mut symbols = HashMap::new();
        symbols.insert(0x2000u64, "Widget_OnPaint".to_string());

        // Slot 1 (offset 8) → 0x2000 → named symbol.
        let mut stmts = vec![vtable_call(HlilExpr::Var("obj".into()), 8)];
        resolve_vtable_calls(
            &mut stmts,
            &inferred,
            &types,
            &memory,
            &symbols,
            crate::arch::Architecture::X86_64,
        );
        let HlilStmt::Expr(HlilExpr::Call { target, .. }) = &stmts[0] else {
            panic!("expected call");
        };
        assert!(
            matches!(target.as_ref(), HlilExpr::Global(0x2000, name) if name == "Widget_OnPaint"),
            "unresolved vtable call: {:?}",
            target
        );
    }

    #[test]
    fn vtable_resolution_survives_field_folding_order() {
        // Regression: field folding used to run first and rewrite the
        // `*(obj + off)` call target into `obj->field_<off>`, after which the
        // vtable resolver could never match. Decompiling the same shape
        // end-to-end must still yield the resolved method name.
        let vtable_addr = 0x40_0000;
        let types = widget_types(vtable_addr);
        let memory = vtable_memory(vtable_addr, &[0x1000, 0x2000]);
        let mut inferred = HashMap::new();
        inferred.insert(
            "obj".to_string(),
            TypeRef::Pointer(Box::new(TypeRef::Named("Widget".into()))),
        );
        let mut symbols = HashMap::new();
        symbols.insert(0x2000u64, "Widget_OnPaint".to_string());

        // Two distinct offsets make `obj` a struct-pointer candidate, so
        // folding would otherwise claim the call target.
        let mut stmts = vec![
            vtable_call(HlilExpr::Var("obj".into()), 8),
            HlilStmt::Assign {
                dest: HlilExpr::Var("a".into()),
                src: HlilExpr::Deref {
                    addr: Box::new(HlilExpr::BinOp {
                        op: crate::il::llil::BinOp::Add,
                        left: Box::new(HlilExpr::Var("obj".into())),
                        right: Box::new(HlilExpr::Const(0x20)),
                    }),
                    size: 4,
                },
            },
        ];
        resolve_vtable_calls(
            &mut stmts,
            &inferred,
            &types,
            &memory,
            &symbols,
            crate::arch::Architecture::X86_64,
        );
        fold_field_accesses(&mut stmts, None, &inferred, &types);

        let HlilStmt::Expr(HlilExpr::Call { target, .. }) = &stmts[0] else {
            panic!("expected call");
        };
        assert!(
            matches!(target.as_ref(), HlilExpr::Global(0x2000, name) if name == "Widget_OnPaint"),
            "field folding masked the vtable call: {:?}",
            target
        );
        // The unrelated access still folds.
        assert!(matches!(
            &stmts[1],
            HlilStmt::Assign {
                src: HlilExpr::FieldAccess { .. },
                ..
            }
        ));
    }

    #[test]
    fn vtable_base_resolves_through_a_folded_field_access() {
        // `(*(this->vtbl + off))()` — the shape the resolver's own docs
        // promised but did not handle.
        let vtable_addr = 0x40_0000;
        let types = widget_types(vtable_addr);
        let memory = vtable_memory(vtable_addr, &[0x1000, 0x2000]);
        let mut inferred = HashMap::new();
        inferred.insert(
            "this".to_string(),
            TypeRef::Pointer(Box::new(TypeRef::Named("Widget".into()))),
        );
        let symbols = HashMap::new();

        let base = HlilExpr::FieldAccess {
            base: Box::new(HlilExpr::Var("this".into())),
            field_name: "vtbl".into(),
            is_ptr: true,
        };
        let mut stmts = vec![vtable_call(base, 8)];
        resolve_vtable_calls(
            &mut stmts,
            &inferred,
            &types,
            &memory,
            &symbols,
            crate::arch::Architecture::X86_64,
        );
        let HlilStmt::Expr(HlilExpr::Call { target, .. }) = &stmts[0] else {
            panic!("expected call");
        };
        assert!(
            matches!(target.as_ref(), HlilExpr::Global(0x2000, name) if name == "Widget::method_8"),
            "vtbl field base unresolved: {:?}",
            target
        );
    }

    #[test]
    fn typeless_struct_pointer_folds_to_field_access() {
        use crate::il::llil::BinOp;
        // `var` dereferenced at two distinct offsets -> a struct pointer; both
        // accesses fold to `var->field_<offset>` without a concrete type.
        let deref = |off: u64| HlilExpr::Deref {
            addr: Box::new(HlilExpr::BinOp {
                op: BinOp::Add,
                left: Box::new(HlilExpr::Var("obj".into())),
                right: Box::new(HlilExpr::Const(off)),
            }),
            size: 4,
        };
        let mut stmts = vec![
            HlilStmt::Assign {
                dest: HlilExpr::Var("a".into()),
                src: deref(0x10),
            },
            HlilStmt::Assign {
                dest: HlilExpr::Var("b".into()),
                src: deref(0x20),
            },
        ];
        let types = TypeManager::default();
        fold_field_accesses(&mut stmts, None, &HashMap::new(), &types);
        match &stmts[0] {
            HlilStmt::Assign {
                src:
                    HlilExpr::FieldAccess {
                        field_name, is_ptr, ..
                    },
                ..
            } => {
                assert_eq!(field_name, "field_10");
                assert!(*is_ptr);
            }
            other => panic!("expected field access, got {:?}", other),
        }
    }

    #[test]
    fn single_small_offset_deref_is_not_a_struct_pointer() {
        use crate::il::llil::BinOp;
        // A lone `*(p + 4)` is an ordinary pointer deref, not a struct access.
        let mut stmts = vec![HlilStmt::Assign {
            dest: HlilExpr::Var("a".into()),
            src: HlilExpr::Deref {
                addr: Box::new(HlilExpr::BinOp {
                    op: BinOp::Add,
                    left: Box::new(HlilExpr::Var("p".into())),
                    right: Box::new(HlilExpr::Const(4)),
                }),
                size: 4,
            },
        }];
        let types = TypeManager::default();
        fold_field_accesses(&mut stmts, None, &HashMap::new(), &types);
        assert!(
            matches!(
                &stmts[0],
                HlilStmt::Assign {
                    src: HlilExpr::Deref { .. },
                    ..
                }
            ),
            "single small-offset deref must stay a deref"
        );
    }

    #[test]
    fn redundant_goto_to_next_label_is_removed() {
        // `goto 0x10; label 0x10;` -> the goto is a fall-through, drop it.
        let mut stmts = vec![
            HlilStmt::Goto(0x10),
            HlilStmt::Label(0x10),
            HlilStmt::Return(None),
        ];
        eliminate_redundant_gotos(&mut stmts);
        assert!(
            !stmts.iter().any(|s| matches!(s, HlilStmt::Goto(_))),
            "fall-through goto must be removed: {:?}",
            stmts
        );
    }

    #[test]
    fn else_goto_to_next_label_is_dropped() {
        // if (c) {..} else { goto L }  L:  ->  the else is redundant.
        let mut stmts = vec![
            HlilStmt::If {
                cond: HlilExpr::Const(1),
                then_body: vec![HlilStmt::Return(None)],
                else_body: vec![HlilStmt::Goto(0x20)],
            },
            HlilStmt::Label(0x20),
            HlilStmt::Return(None),
        ];
        eliminate_redundant_gotos(&mut stmts);
        match &stmts[0] {
            HlilStmt::If { else_body, .. } => {
                assert!(else_body.is_empty(), "else-goto-to-next must be dropped");
            }
            other => panic!("expected If, got {:?}", other),
        }
    }

    #[test]
    fn goto_to_distant_label_is_preserved() {
        // A goto that does NOT target the next statement is real control flow.
        let mut stmts = vec![
            HlilStmt::Goto(0x99),
            HlilStmt::Label(0x10),
            HlilStmt::Label(0x99),
        ];
        eliminate_redundant_gotos(&mut stmts);
        assert!(
            stmts.iter().any(|s| matches!(s, HlilStmt::Goto(0x99))),
            "distant goto must be preserved"
        );
    }

    use crate::disasm::Instruction;

    #[test]
    fn argument_origins_are_utf8_spans_and_do_not_leak_across_calls() {
        use crate::arch::Architecture;
        use hlil::AnnotationKind;
        for (arch, register, operand, call) in [
            (Architecture::X86_64, "rdi", "edi, 5", "call"),
            (Architecture::Arm64, "x0", "w0, #5", "bl"),
        ] {
            let insns = [
                make_insn(0x1000, "mov", operand),
                make_insn(0x1004, call, "0x2000"),
                make_insn(0x1008, call, "0x2000"),
                make_insn(0x100c, "ret", ""),
            ];
            let code = decompile(
                "entry",
                &insns,
                arch,
                &HashMap::from([(0x2000, "écrire".to_string())]),
                None,
                &TypeManager::default(),
                &crate::memory::MemoryMap::default(),
                &HashMap::new(),
            );
            let args: Vec<_> = code
                .annotations
                .iter()
                .filter_map(|ann| {
                    if let AnnotationKind::Argument {
                        definition,
                        call,
                        register,
                        index,
                        ..
                    } = &ann.kind
                    {
                        Some((
                            *definition,
                            *call,
                            register.as_str(),
                            *index,
                            &code.text[ann.start..ann.end],
                        ))
                    } else {
                        None
                    }
                })
                .collect();
            assert_eq!(args, [(0x1000, 0x1004, register, 0, "5")], "{}", code.text);
            assert!(code.text.contains("écrire();"));
        }
    }

    #[test]
    fn recovers_args_staged_in_32bit_registers() {
        // `mov edi, 5; call f` is the dominant codegen for small int args on
        // x86-64 — canonicalization maps edi→rdi so the SysV table matches.
        let insns = [
            make_insn(0x1000, "mov", "edi, 5"),
            make_insn(0x1003, "call", "0x2000"),
        ];
        let llil = crate::il::lift_function(crate::arch::Architecture::X86_64, "t", 0x1000, &insns);
        let mut m = crate::il::mlil::lower_to_mlil(&llil);
        crate::il::mlil::version_defs_and_uses(&mut m);
        recover_register_call_args(
            &mut m,
            crate::arch::Architecture::X86_64,
            CallingConvention::Unknown,
            |_| None,
            &TypeManager::default(),
            &Default::default(),
        );
        let args = m
            .instructions
            .iter()
            .flat_map(|i| &i.stmts)
            .find_map(|s| match s {
                MlilStmt::Call { args, .. } => Some(args.clone()),
                _ => None,
            })
            .expect("a call statement");
        assert!(
            matches!(args.first(), Some(MlilExpr::Var(v)) if v.name == "rdi"),
            "32-bit edi staging must be recovered as the rdi argument, got {args:?}"
        );
    }

    #[test]
    fn recovers_x86_64_register_call_args() {
        // mov rdi, 5 ; mov rsi, rax ; call 0x2000  →  f(rdi, rsi)
        let insns = [
            make_insn(0x1000, "mov", "rdi, 5"),
            make_insn(0x1005, "mov", "rsi, rax"),
            make_insn(0x1008, "call", "0x2000"),
        ];
        let llil = crate::il::lift_function(crate::arch::Architecture::X86_64, "t", 0x1000, &insns);
        let mut m = crate::il::mlil::lower_to_mlil(&llil);
        crate::il::mlil::version_defs_and_uses(&mut m);
        recover_register_call_args(
            &mut m,
            crate::arch::Architecture::X86_64,
            CallingConvention::Unknown,
            |_| None,
            &TypeManager::default(),
            &Default::default(),
        );

        let args = m
            .instructions
            .iter()
            .flat_map(|i| &i.stmts)
            .find_map(|s| match s {
                MlilStmt::Call { args, .. } => Some(args.clone()),
                _ => None,
            })
            .expect("a call statement");
        let names: Vec<&str> = args
            .iter()
            .filter_map(|a| match a {
                MlilExpr::Var(v) => Some(v.name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            names,
            vec!["rdi", "rsi"],
            "two leading arg registers recovered"
        );
    }

    #[test]
    fn recovers_thiscall_this_pointer() {
        use crate::analysis::functions::CallingConvention;
        // mov ecx, esi ; call 0x2000  (0x2000 is thiscall)  →  f(this=ecx)
        let insns = [
            make_insn(0x1000, "mov", "ecx, esi"),
            make_insn(0x1005, "call", "0x2000"),
        ];
        let llil = crate::il::lift_function(crate::arch::Architecture::X86, "t", 0x1000, &insns);
        let mut m = crate::il::mlil::lower_to_mlil(&llil);
        crate::il::mlil::version_defs_and_uses(&mut m);
        let mut conv = HashMap::new();
        conv.insert(0x2000u64, CallingConvention::Thiscall);
        recover_x86_this_arguments(&mut m, crate::arch::Architecture::X86, &conv);

        let args = m
            .instructions
            .iter()
            .flat_map(|i| &i.stmts)
            .find_map(|s| match s {
                MlilStmt::Call { args, .. } => Some(args.clone()),
                _ => None,
            })
            .expect("a call statement");
        assert!(
            matches!(args.first(), Some(MlilExpr::Var(v)) if v.name == "rcx"),
            "thiscall `this` (ecx) should be the first argument, got {args:?}"
        );
    }

    #[test]
    fn cdecl_callee_gets_no_this_pointer() {
        use crate::analysis::functions::CallingConvention;
        let insns = [
            make_insn(0x1000, "mov", "ecx, esi"),
            make_insn(0x1005, "call", "0x2000"),
        ];
        let llil = crate::il::lift_function(crate::arch::Architecture::X86, "t", 0x1000, &insns);
        let mut m = crate::il::mlil::lower_to_mlil(&llil);
        crate::il::mlil::version_defs_and_uses(&mut m);
        let mut conv = HashMap::new();
        conv.insert(0x2000u64, CallingConvention::Cdecl);
        recover_x86_this_arguments(&mut m, crate::arch::Architecture::X86, &conv);
        let args = m
            .instructions
            .iter()
            .flat_map(|i| &i.stmts)
            .find_map(|s| match s {
                MlilStmt::Call { args, .. } => Some(args.clone()),
                _ => None,
            })
            .expect("a call statement");
        assert!(args.is_empty(), "cdecl call must not gain a this pointer");
    }

    #[test]
    fn register_args_not_recovered_for_x86() {
        // 32-bit cdecl passes on the stack; this pass must leave x86 calls alone.
        let insns = [
            make_insn(0x1000, "mov", "ecx, 5"),
            make_insn(0x1005, "call", "0x2000"),
        ];
        let llil = crate::il::lift_function(crate::arch::Architecture::X86, "t", 0x1000, &insns);
        let mut m = crate::il::mlil::lower_to_mlil(&llil);
        crate::il::mlil::version_defs_and_uses(&mut m);
        recover_register_call_args(
            &mut m,
            crate::arch::Architecture::X86,
            CallingConvention::Unknown,
            |_| None,
            &TypeManager::default(),
            &Default::default(),
        );
        let args = m
            .instructions
            .iter()
            .flat_map(|i| &i.stmts)
            .find_map(|s| match s {
                MlilStmt::Call { args, .. } => Some(args.clone()),
                _ => None,
            })
            .expect("a call statement");
        assert!(args.is_empty(), "x86 register-arg recovery is a no-op");
    }

    #[test]
    fn prune_drops_dead_code_after_return_but_keeps_labeled() {
        let mut stmts = vec![
            HlilStmt::Return(Some(HlilExpr::Const(1))),
            // Unreachable: follows a return with no intervening label.
            HlilStmt::Assign {
                dest: HlilExpr::Var("dead".into()),
                src: HlilExpr::Const(2),
            },
            // Reachable: a label (goto target) resets reachability.
            HlilStmt::Label(0x100),
            HlilStmt::Assign {
                dest: HlilExpr::Var("live".into()),
                src: HlilExpr::Const(3),
            },
        ];
        prune_unreachable_statements(&mut stmts);
        assert_eq!(stmts.len(), 3, "the dead assignment should be removed");
        assert!(matches!(stmts[0], HlilStmt::Return(_)));
        assert!(matches!(stmts[1], HlilStmt::Label(0x100)));
        assert!(
            matches!(&stmts[2], HlilStmt::Assign { dest: HlilExpr::Var(n), .. } if n == "live"),
            "labeled (reachable) code must survive"
        );
    }

    fn make_insn(addr: u64, mn: &str, op: &str) -> Instruction {
        Instruction {
            address: addr,
            bytes: vec![],
            mnemonic: mn.to_string(),
            op_str: op.to_string(),
            groups: vec![],
        }
    }

    #[test]
    fn imported_debug_locals_rename_and_retype_stack_slots() {
        use crate::types::{PrimitiveType, VariableInfo, VariableLocation};
        // `mov dword ptr [rbp - 8], eax` recovers a slot the heuristic names
        // `var_8` and types `int32_t`. A DWARF/PDB local at the same offset
        // must replace both.
        let insns = vec![
            make_insn(0x1000, "push", "rbp"),
            make_insn(0x1001, "mov", "rbp, rsp"),
            make_insn(0x1004, "mov", "dword ptr [rbp - 8], eax"),
            make_insn(0x1007, "pop", "rbp"),
            make_insn(0x1008, "ret", ""),
        ];

        let mut types = TypeManager::default();
        types.local_variables.insert(
            0x1000,
            vec![VariableInfo {
                name: "retry_count".to_string(),
                type_ref: TypeRef::Primitive(PrimitiveType::U16),
                location: VariableLocation::Stack(-8),
            }],
        );

        let code = decompile(
            "f",
            &insns,
            crate::arch::Architecture::X86_64,
            &HashMap::new(),
            None,
            &types,
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );
        assert!(
            code.text.contains("uint16_t retry_count"),
            "debug-info local name/type missing: {}",
            code.text
        );
        assert!(
            !code.text.contains("var_8"),
            "heuristic name survived the debug-info local: {}",
            code.text
        );
    }

    #[test]
    fn debug_locals_without_a_matching_slot_are_still_declared() {
        use crate::types::{PrimitiveType, VariableInfo, VariableLocation};
        // A register-located debug local has no stack slot to overlay, but it
        // is still part of the function's recovered locals.
        let insns = vec![
            make_insn(0x1000, "xor", "eax, eax"),
            make_insn(0x1002, "ret", ""),
        ];
        let mut types = TypeManager::default();
        types.local_variables.insert(
            0x1000,
            vec![VariableInfo {
                name: "cursor".to_string(),
                type_ref: TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::Char))),
                location: VariableLocation::Register("rbx".to_string()),
            }],
        );

        let code = decompile(
            "f",
            &insns,
            crate::arch::Architecture::X86_64,
            &HashMap::new(),
            None,
            &types,
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );
        assert!(
            code.text.contains("char* cursor"),
            "register-located debug local not declared: {}",
            code.text
        );
    }

    #[test]
    fn debug_locals_do_not_apply_to_other_functions() {
        use crate::types::{PrimitiveType, VariableInfo, VariableLocation};
        // Locals are keyed by function entry; a different function's entry
        // must not pick them up.
        let insns = vec![
            make_insn(0x2000, "push", "rbp"),
            make_insn(0x2001, "mov", "rbp, rsp"),
            make_insn(0x2004, "mov", "dword ptr [rbp - 8], eax"),
            make_insn(0x2007, "pop", "rbp"),
            make_insn(0x2008, "ret", ""),
        ];
        let mut types = TypeManager::default();
        types.local_variables.insert(
            0x1000,
            vec![VariableInfo {
                name: "retry_count".to_string(),
                type_ref: TypeRef::Primitive(PrimitiveType::U16),
                location: VariableLocation::Stack(-8),
            }],
        );

        let code = decompile(
            "f",
            &insns,
            crate::arch::Architecture::X86_64,
            &HashMap::new(),
            None,
            &types,
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );
        assert!(!code.text.contains("retry_count"), "leaked: {}", code.text);
        assert!(code.text.contains("var_8"), "expected heuristic name");
    }

    #[test]
    fn statement_origins_survive_folding_without_turning_into_links() {
        let code = decompile(
            "résultat",
            &[
                make_insn(0x1000, "mov", "eax, 42"),
                make_insn(0x1005, "ret", ""),
            ],
            crate::arch::Architecture::X86_64,
            &HashMap::new(),
            None,
            &TypeManager::default(),
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );
        let origins: Vec<_> = code
            .annotations
            .iter()
            .filter_map(|ann| {
                if let hlil::AnnotationKind::Instruction(address) = ann.kind {
                    Some((address, code.text[ann.start..ann.end].trim()))
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(origins.len(), 2, "{code:?}");
        assert_eq!(origins[0].0, 0x1000);
        assert_eq!(origins[1].0, 0x1005);
        assert!(origins[0].1.starts_with("return "));
        assert_eq!(origins[0].1, origins[1].1);
        assert!(code.dependencies().0.is_empty());
    }

    #[test]
    fn nested_statements_map_to_their_own_lines() {
        let ctx = ControlFlowContext {
            track_origins: true,
            ..Default::default()
        };
        let mut stmts = vec![ctx.locate(
            0x10,
            HlilStmt::If {
                cond: HlilExpr::Const(1),
                then_body: vec![ctx.locate(
                    0x20,
                    HlilStmt::If {
                        cond: HlilExpr::Const(2),
                        then_body: vec![ctx.locate(
                            0x30,
                            HlilStmt::DoWhile {
                                cond: HlilExpr::Const(3),
                                body: vec![ctx.locate(0x24, HlilStmt::Break)],
                            },
                        )],
                        else_body: vec![],
                    },
                )],
                else_body: vec![],
            },
        )];
        combine_nested_if_statements(&mut stmts);
        let code = hlil::render_pseudocode("nested", &stmts);
        let lines: HashMap<_, _> = code
            .annotations
            .iter()
            .filter_map(|ann| {
                if let hlil::AnnotationKind::Instruction(address) = ann.kind {
                    Some((address, code.text[ann.start..ann.end].trim()))
                } else {
                    None
                }
            })
            .collect();
        assert!(lines[&0x10].starts_with("if ("));
        assert_eq!(lines[&0x10], lines[&0x20]);
        assert_eq!(lines[&0x24], "break;");
        assert!(lines[&0x30].starts_with("} while ("));
    }

    #[test]
    fn decompile_simple_function() {
        let insns = vec![
            make_insn(0x1000, "push", "rbp"),
            make_insn(0x1001, "mov", "rbp, rsp"),
            make_insn(0x1004, "xor", "eax, eax"),
            make_insn(0x1006, "pop", "rbp"),
            make_insn(0x1007, "ret", ""),
        ];
        let symbols = HashMap::new();
        let code = decompile(
            "simple_func",
            &insns,
            crate::arch::Architecture::X86_64,
            &symbols,
            None,
            &TypeManager::default(),
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );
        // xor eax,eax is the "return 0" idiom — detected as void.
        assert!(
            code.text.contains("void simple_func(void)"),
            "expected void signature, got: {}",
            code
        );
        // xor eax,eax folded: result = 0 + return → return 0
        assert!(
            code.text.contains("return"),
            "expected return, got: {}",
            code
        );
    }

    #[test]
    fn decompile_with_call() {
        let insns = vec![
            make_insn(0x1000, "push", "rbp"),
            make_insn(0x1001, "call", "0x2000"),
            make_insn(0x1006, "pop", "rbp"),
            make_insn(0x1007, "ret", ""),
        ];
        let symbols = HashMap::new();
        let code = decompile(
            "caller",
            &insns,
            crate::arch::Architecture::X86_64,
            &symbols,
            None,
            &TypeManager::default(),
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );
        // Raw-address calls emit through a function-pointer cast to parse as C.
        assert!(code.text.contains("((void (*)(void))0x2000)()"));
    }

    fn stack_var(offset: i64, name: &str, base: StackBase) -> StackVariable {
        StackVariable {
            offset,
            size: 4,
            name: name.to_string(),
            type_hint: crate::analysis::stack::StackVarType::Int32,
            base,
            debug_type: None,
        }
    }

    /// `*(sp + offset)` as the decompiler renders a stack access.
    fn sp_deref(offset: i64) -> HlilExpr {
        use crate::il::llil::BinOp;
        HlilExpr::Deref {
            addr: Box::new(HlilExpr::BinOp {
                op: if offset < 0 { BinOp::Sub } else { BinOp::Add },
                left: Box::new(HlilExpr::Var("sp".into())),
                right: Box::new(HlilExpr::Const(offset.unsigned_abs())),
            }),
            size: 4,
        }
    }

    #[test]
    fn stack_slot_lifts_when_only_the_base_kind_disagrees() {
        // Recovery sees `[ebp-0xc]` (frame-pointer relative) but MLIL's stack
        // simulation renders the same access as `sp - 0xc`. The offset is
        // unambiguous, so it must still lift to the named local rather than
        // leaking raw pointer arithmetic into the output.
        let mut stack_map = HashMap::new();
        stack_map.insert(
            (StackBase::FramePointer, -0xc),
            stack_var(-0xc, "var_c", StackBase::FramePointer),
        );

        let mut stmts = vec![HlilStmt::Assign {
            dest: HlilExpr::Var("a".into()),
            src: sp_deref(-0xc),
        }];
        lift_stack_refs(&mut stmts, &stack_map);
        assert!(
            matches!(&stmts[0], HlilStmt::Assign { src: HlilExpr::Var(n), .. } if n == "var_c"),
            "unlifted stack access: {:?}",
            stmts[0]
        );
    }

    #[test]
    fn colliding_offsets_under_two_bases_stay_distinct() {
        // When both bases record the same offset the fallback must not guess:
        // an exact base match still wins, and no cross-base substitution
        // happens.
        let mut stack_map = HashMap::new();
        stack_map.insert(
            (StackBase::FramePointer, -0x10),
            stack_var(-0x10, "var_10", StackBase::FramePointer),
        );
        stack_map.insert(
            (StackBase::StackPointer, -0x10),
            stack_var(-0x10, "var_s10", StackBase::StackPointer),
        );

        let mut stmts = vec![HlilStmt::Assign {
            dest: HlilExpr::Var("a".into()),
            src: sp_deref(-0x10),
        }];
        lift_stack_refs(&mut stmts, &stack_map);
        // `sp` maps to StackPointer, so the exact match must be chosen.
        assert!(
            matches!(&stmts[0], HlilStmt::Assign { src: HlilExpr::Var(n), .. } if n == "var_s10"),
            "wrong slot chosen: {:?}",
            stmts[0]
        );
    }

    #[test]
    fn structure_filters_stack_ops() {
        let insns = vec![
            make_insn(0x1000, "push", "rbp"),
            make_insn(0x1001, "mov", "rbp, rsp"),
            make_insn(0x1004, "sub", "rsp, 0x20"),
            make_insn(0x1008, "mov", "eax, 42"),
            make_insn(0x100d, "nop", ""),
            make_insn(0x100e, "ret", ""),
        ];
        let symbols = HashMap::new();
        let code = decompile(
            "test_func",
            &insns,
            crate::arch::Architecture::X86_64,
            &symbols,
            None,
            &TypeManager::default(),
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );
        // Stack/frame operations should be filtered out; meaningful value is
        // folded into the return statement (result_1 = 42 + return → return 42).
        assert!(
            code.text.contains("return")
                && !code.text.contains("rsp")
                && !code.text.contains("rbp"),
            "stack ops should be filtered; got: {}",
            code
        );
    }

    use crate::il::llil::BinOp;
    use crate::il::mlil::{MlilInst, SsaVar};

    fn make_mlil_func(instructions: Vec<MlilInst>) -> MlilFunction {
        MlilFunction {
            name: "test".to_string(),
            entry: instructions.first().map(|i| i.address).unwrap_or(0),
            instructions,
        }
    }

    #[test]
    fn test_do_while_loop() {
        // Pattern:
        //   0x1000: body (assign counter = counter - 1)
        //   0x1004: BranchIf(counter != 0, 0x1000)  <-- back edge
        //   0x1008: return
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::Assign {
                    dest: SsaVar {
                        name: "rcx".into(),
                        version: 1,
                    },
                    src: MlilExpr::BinOp {
                        op: BinOp::Sub,
                        left: Box::new(MlilExpr::Var(SsaVar {
                            name: "rcx".into(),
                            version: 0,
                        })),
                        right: Box::new(MlilExpr::Const(1)),
                    },
                }],
            },
            MlilInst {
                address: 0x1004,
                stmts: vec![MlilStmt::BranchIf {
                    cond: MlilExpr::Var(SsaVar {
                        name: "rcx".into(),
                        version: 1,
                    }),
                    target: MlilExpr::Const(0x1000), // back edge
                }],
            },
            MlilInst {
                address: 0x1008,
                stmts: vec![MlilStmt::Return],
            },
        ]);

        let stmts = structure_function(
            &func,
            &crate::memory::MemoryMap::default(),
            crate::arch::Architecture::X86_64,
        );
        // Should produce DoWhile followed by Return
        assert!(
            stmts.len() >= 2,
            "expected at least 2 statements, got {}",
            stmts.len()
        );
        assert!(
            matches!(&stmts[0], HlilStmt::DoWhile { .. }),
            "expected DoWhile, got {:?}",
            stmts[0]
        );
        if let HlilStmt::DoWhile { body, .. } = &stmts[0] {
            assert!(!body.is_empty(), "do-while body should not be empty");
        }
    }

    #[test]
    fn test_while_loop() {
        // Pattern:
        //   0x1000: BranchIf(counter == 0, 0x100C)  <-- forward exit branch
        //   0x1004: body (assign counter = counter - 1)
        //   0x1008: Jump(0x1000)                     <-- back jump
        //   0x100C: return
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::BranchIf {
                    cond: MlilExpr::Var(SsaVar {
                        name: "flag_e".into(),
                        version: 0,
                    }),
                    target: MlilExpr::Const(0x100C), // forward exit
                }],
            },
            MlilInst {
                address: 0x1004,
                stmts: vec![MlilStmt::Assign {
                    dest: SsaVar {
                        name: "rcx".into(),
                        version: 1,
                    },
                    src: MlilExpr::BinOp {
                        op: BinOp::Sub,
                        left: Box::new(MlilExpr::Var(SsaVar {
                            name: "rcx".into(),
                            version: 0,
                        })),
                        right: Box::new(MlilExpr::Const(1)),
                    },
                }],
            },
            MlilInst {
                address: 0x1008,
                stmts: vec![MlilStmt::Jump {
                    target: MlilExpr::Const(0x1000), // back jump
                }],
            },
            MlilInst {
                address: 0x100C,
                stmts: vec![MlilStmt::Return],
            },
        ]);

        let stmts = structure_function(
            &func,
            &crate::memory::MemoryMap::default(),
            crate::arch::Architecture::X86_64,
        );
        // Should produce While followed by Return
        assert!(
            stmts.len() >= 2,
            "expected at least 2 statements, got {}",
            stmts.len()
        );
        assert!(
            matches!(&stmts[0], HlilStmt::While { .. }),
            "expected While, got {:?}",
            stmts[0]
        );
        if let HlilStmt::While { body, .. } = &stmts[0] {
            assert!(!body.is_empty(), "while body should not be empty");
        }
    }

    #[test]
    fn test_for_loop_detection() {
        // Pattern:
        //   0x1000: Assign rcx = 0                    <- init
        //   0x1004: BranchIf(flag_e, 0x1010)          <- while condition (exit)
        //   0x1008: body (call 0x2000) + update (rcx = rcx + 1)
        //   0x100C: Jump(0x1004)                       <- back jump
        //   0x1010: return
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::Assign {
                    dest: SsaVar {
                        name: "rcx".into(),
                        version: 1,
                    },
                    src: MlilExpr::Const(0),
                }],
            },
            MlilInst {
                address: 0x1004,
                stmts: vec![MlilStmt::BranchIf {
                    cond: MlilExpr::Var(SsaVar {
                        name: "flag_e".into(),
                        version: 0,
                    }),
                    target: MlilExpr::Const(0x1010), // forward exit
                }],
            },
            MlilInst {
                address: 0x1008,
                stmts: vec![
                    MlilStmt::Call {
                        target: MlilExpr::Const(0x2000),
                        args: vec![],
                    },
                    MlilStmt::Assign {
                        dest: SsaVar {
                            name: "rcx".into(),
                            version: 2,
                        },
                        src: MlilExpr::BinOp {
                            op: BinOp::Add,
                            left: Box::new(MlilExpr::Var(SsaVar {
                                name: "rcx".into(),
                                version: 1,
                            })),
                            right: Box::new(MlilExpr::Const(1)),
                        },
                    },
                ],
            },
            MlilInst {
                address: 0x100C,
                stmts: vec![MlilStmt::Jump {
                    target: MlilExpr::Const(0x1004), // back jump
                }],
            },
            MlilInst {
                address: 0x1010,
                stmts: vec![MlilStmt::Return],
            },
        ]);

        let mut stmts = structure_function(
            &func,
            &crate::memory::MemoryMap::default(),
            crate::arch::Architecture::X86_64,
        );
        detect_for_loops(&mut stmts);

        // The init assign + while should be collapsed into a For
        assert!(
            matches!(&stmts[0], HlilStmt::For { .. }),
            "expected For, got {:?}",
            stmts[0]
        );
        if let HlilStmt::For { body, .. } = &stmts[0] {
            // Body should have the call but not the update (update moved to for header)
            assert!(
                !body.is_empty(),
                "for body should contain at least the call"
            );
        }
    }

    // ---- New tests for decompiler improvements (P0) ----

    #[test]
    fn detect_params_x86_64_rdi_rsi() {
        // Function reads rdi and rsi before writing them -> 2 parameters.
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::Assign {
                    dest: SsaVar {
                        name: "rax".into(),
                        version: 1,
                    },
                    src: MlilExpr::BinOp {
                        op: BinOp::Add,
                        left: Box::new(MlilExpr::Var(SsaVar {
                            name: "rdi".into(),
                            version: 0,
                        })),
                        right: Box::new(MlilExpr::Var(SsaVar {
                            name: "rsi".into(),
                            version: 0,
                        })),
                    },
                }],
            },
            MlilInst {
                address: 0x1004,
                stmts: vec![MlilStmt::Return],
            },
        ]);
        let params = detect_parameters(
            &func,
            crate::arch::Architecture::X86_64,
            CallingConvention::Unknown,
        );
        assert_eq!(params.len(), 2, "expected 2 params, got {:?}", params);
        // Parameters are named by the register's display name so the body's
        // reads bind to them (rdi -> dst, rsi -> src).
        assert_eq!(params[0], ("int64_t".to_string(), "dst".to_string()));
        assert_eq!(params[1], ("int64_t".to_string(), "src".to_string()));
    }

    #[test]
    fn detect_params_written_before_read() {
        // rdi is written before being read -> not a parameter.
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::Assign {
                    dest: SsaVar {
                        name: "rdi".into(),
                        version: 1,
                    },
                    src: MlilExpr::Const(42),
                }],
            },
            MlilInst {
                address: 0x1004,
                stmts: vec![MlilStmt::Assign {
                    dest: SsaVar {
                        name: "rax".into(),
                        version: 1,
                    },
                    src: MlilExpr::Var(SsaVar {
                        name: "rdi".into(),
                        version: 1,
                    }),
                }],
            },
            MlilInst {
                address: 0x1008,
                stmts: vec![MlilStmt::Return],
            },
        ]);
        let params = detect_parameters(
            &func,
            crate::arch::Architecture::X86_64,
            CallingConvention::Unknown,
        );
        assert!(
            params.is_empty(),
            "rdi written before read should not be a param, got {:?}",
            params
        );
    }

    #[test]
    fn detect_return_type_nonzero() {
        // mov eax, 42 + ret -> int64_t
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::Assign {
                    dest: SsaVar {
                        name: "eax".into(),
                        version: 1,
                    },
                    src: MlilExpr::Const(42),
                }],
            },
            MlilInst {
                address: 0x1004,
                stmts: vec![MlilStmt::Return],
            },
        ]);
        let ret = detect_return_type(
            &func,
            crate::arch::Architecture::X86_64,
            CallingConvention::Unknown,
        );
        assert_eq!(ret, "int64_t");
    }

    #[test]
    fn widths_follow_target_word_size() {
        // The same function decodes its register-derived return value as 32-bit
        // on x86 and 64-bit on x86-64 — registers are the target word width.
        let make = || {
            make_mlil_func(vec![
                MlilInst {
                    address: 0x1000,
                    stmts: vec![MlilStmt::Assign {
                        dest: SsaVar {
                            name: "eax".into(),
                            version: 1,
                        },
                        src: MlilExpr::Const(42),
                    }],
                },
                MlilInst {
                    address: 0x1004,
                    stmts: vec![MlilStmt::Return],
                },
            ])
        };
        assert_eq!(
            detect_return_type(
                &make(),
                crate::arch::Architecture::X86,
                CallingConvention::Unknown
            ),
            "int32_t"
        );
        assert_eq!(
            detect_return_type(
                &make(),
                crate::arch::Architecture::X86_64,
                CallingConvention::Unknown
            ),
            "int64_t"
        );
    }

    #[test]
    fn detect_params_default_to_word_type() {
        // ecx is read before being written -> a parameter, sized by the word.
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::Assign {
                    dest: SsaVar {
                        name: "rax".into(),
                        version: 1,
                    },
                    src: MlilExpr::Var(SsaVar {
                        name: "rcx".into(),
                        version: 0,
                    }),
                }],
            },
            MlilInst {
                address: 0x1004,
                stmts: vec![MlilStmt::Return],
            },
        ]);
        let params = detect_parameters(
            &func,
            crate::arch::Architecture::X86,
            CallingConvention::Unknown,
        );
        assert_eq!(params.len(), 1, "expected 1 param, got {:?}", params);
        assert_eq!(params[0], ("int32_t".to_string(), "counter".to_string()));
    }

    /// An MLIL function whose statements read `regs` (in order) before any
    /// of them is written — every one is an incoming value.
    fn func_reading_regs(regs: &[&str]) -> MlilFunction {
        let mut stmts: Vec<MlilStmt> = regs
            .iter()
            .enumerate()
            .map(|(i, reg)| MlilStmt::Assign {
                dest: SsaVar {
                    name: format!("tmp{}", i),
                    version: 1,
                },
                src: MlilExpr::Var(SsaVar {
                    name: (*reg).to_string(),
                    version: 0,
                }),
            })
            .collect();
        stmts.push(MlilStmt::Return);
        make_mlil_func(vec![MlilInst {
            address: 0x1000,
            stmts,
        }])
    }

    fn param_names(params: &[(String, String)]) -> Vec<&str> {
        params.iter().map(|(_, n)| n.as_str()).collect()
    }

    #[test]
    fn win64_convention_orders_params_differently_from_sysv() {
        // The same body reads rcx first, then rdi. Under Win64 rcx is the
        // first argument register; under SysV it is rdi.
        let arch = crate::arch::Architecture::X86_64;
        let win = detect_parameters(
            &func_reading_regs(&["rcx", "rdi"]),
            arch,
            CallingConvention::Win64,
        );
        assert_eq!(
            param_names(&win),
            vec!["counter", "dst"],
            "Win64: rcx first"
        );

        let sysv = detect_parameters(
            &func_reading_regs(&["rcx", "rdi"]),
            arch,
            CallingConvention::SysVAmd64,
        );
        assert_eq!(
            param_names(&sysv),
            vec!["dst", "counter"],
            "SysV: rdi first"
        );
    }

    #[test]
    fn unknown_convention_keeps_sysv_fallback_ordering() {
        // No detected convention -> the historical SysV guess on x86-64.
        let params = detect_parameters(
            &func_reading_regs(&["rcx", "rdi"]),
            crate::arch::Architecture::X86_64,
            CallingConvention::Unknown,
        );
        assert_eq!(param_names(&params), vec!["dst", "counter"]);
    }

    #[test]
    fn non_abi_register_stays_trailing_parameter() {
        // rbx is not an argument register in any x86-64 convention; it must
        // still be bound as a parameter, after the ABI-ordered ones.
        let params = detect_parameters(
            &func_reading_regs(&["rbx", "rsi"]),
            crate::arch::Architecture::X86_64,
            CallingConvention::SysVAmd64,
        );
        assert_eq!(param_names(&params), vec!["src", "base"]);
    }

    #[test]
    fn arm32_params_ordered_by_aapcs() {
        // ARM32 previously had no ABI ordering at all; with a detected
        // AAPCS convention r0..r3 order comes from the shared abi model.
        let params = detect_parameters(
            &func_reading_regs(&["r1", "r0"]),
            crate::arch::Architecture::Arm,
            CallingConvention::ArmAapcs,
        );
        assert_eq!(
            params,
            vec![
                ("int32_t".to_string(), "arg0".to_string()),
                ("int32_t".to_string(), "arg1".to_string()),
            ]
        );
    }

    #[test]
    fn arm32_return_value_needs_known_convention() {
        let make = || {
            make_mlil_func(vec![
                MlilInst {
                    address: 0x1000,
                    stmts: vec![MlilStmt::Assign {
                        dest: SsaVar {
                            name: "r0".into(),
                            version: 1,
                        },
                        src: MlilExpr::Const(42),
                    }],
                },
                MlilInst {
                    address: 0x1004,
                    stmts: vec![MlilStmt::Return],
                },
            ])
        };
        let arch = crate::arch::Architecture::Arm;
        // With a detected AAPCS convention the r0 assignment is a return
        // value; without one the historical behavior (void) is kept.
        assert_eq!(
            detect_return_type(&make(), arch, CallingConvention::ArmAapcs),
            "int32_t"
        );
        assert_eq!(
            detect_return_type(&make(), arch, CallingConvention::Unknown),
            "void"
        );
    }

    #[test]
    fn detect_return_type_xor_zero() {
        // xor eax, eax -> eax = 0, treated as void
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::Assign {
                    dest: SsaVar {
                        name: "eax".into(),
                        version: 1,
                    },
                    src: MlilExpr::Const(0),
                }],
            },
            MlilInst {
                address: 0x1004,
                stmts: vec![MlilStmt::Return],
            },
        ]);
        let ret = detect_return_type(
            &func,
            crate::arch::Architecture::X86_64,
            CallingConvention::Unknown,
        );
        assert_eq!(ret, "void");
    }

    #[test]
    fn detect_return_type_no_assign() {
        // Just a return with no register assignment -> void
        let func = make_mlil_func(vec![MlilInst {
            address: 0x1000,
            stmts: vec![MlilStmt::Return],
        }]);
        let ret = detect_return_type(
            &func,
            crate::arch::Architecture::X86_64,
            CallingConvention::Unknown,
        );
        assert_eq!(ret, "void");
    }

    #[test]
    fn fold_return_values_simple() {
        // result_1 = 42; return; -> return 42;
        let mut stmts = vec![
            HlilStmt::Assign {
                dest: HlilExpr::Var("result_1".into()),
                src: HlilExpr::Const(42),
            },
            HlilStmt::Return(None),
        ];
        fold_return_values(&mut stmts);
        assert_eq!(stmts.len(), 1);
        assert!(
            matches!(&stmts[0], HlilStmt::Return(Some(HlilExpr::Const(42)))),
            "expected Return(Some(42)), got {:?}",
            stmts[0]
        );
    }

    #[test]
    fn fold_return_values_nested_if() {
        // Inside an if body: result = expr; return; -> return expr;
        let mut stmts = vec![HlilStmt::If {
            cond: HlilExpr::Var("flag".into()),
            then_body: vec![
                HlilStmt::Assign {
                    dest: HlilExpr::Var("result_1".into()),
                    src: HlilExpr::Const(1),
                },
                HlilStmt::Return(None),
            ],
            else_body: vec![],
        }];
        fold_return_values(&mut stmts);
        if let HlilStmt::If { then_body, .. } = &stmts[0] {
            assert_eq!(then_body.len(), 1);
            assert!(matches!(
                &then_body[0],
                HlilStmt::Return(Some(HlilExpr::Const(1)))
            ));
        } else {
            panic!("expected If statement");
        }
    }

    #[test]
    fn fold_does_not_fold_non_result_vars() {
        // counter = 42; return; -> NOT folded (variable isn't "result*")
        let mut stmts = vec![
            HlilStmt::Assign {
                dest: HlilExpr::Var("counter".into()),
                src: HlilExpr::Const(42),
            },
            HlilStmt::Return(None),
        ];
        fold_return_values(&mut stmts);
        assert_eq!(stmts.len(), 2, "non-result variable should not be folded");
    }

    #[test]
    fn decompile_function_with_params() {
        // Function that reads rdi (first param) and assigns to eax, then returns.
        let insns = vec![
            make_insn(0x1000, "push", "rbp"),
            make_insn(0x1001, "mov", "rbp, rsp"),
            make_insn(0x1004, "mov", "eax, edi"),
            make_insn(0x1006, "pop", "rbp"),
            make_insn(0x1007, "ret", ""),
        ];
        let symbols = HashMap::new();
        let code = decompile(
            "get_arg",
            &insns,
            crate::arch::Architecture::X86_64,
            &symbols,
            None,
            &TypeManager::default(),
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );
        // Should detect edi (mapped from rdi) as param and eax assignment as return.
        assert!(
            code.text.contains("get_arg("),
            "expected function with params, got: {}",
            code
        );
    }

    #[test]
    fn decompile_function_with_stack_locals() {
        // Function with local variables on the stack.
        let insns = vec![
            make_insn(0x1000, "push", "rbp"),
            make_insn(0x1001, "mov", "rbp, rsp"),
            make_insn(0x1004, "sub", "rsp, 0x20"),
            make_insn(0x1008, "mov", "qword ptr [rbp - 0x8], rdi"),
            make_insn(0x100c, "mov", "dword ptr [rbp - 0x10], esi"),
            make_insn(0x1010, "xor", "eax, eax"),
            make_insn(0x1012, "ret", ""),
        ];
        let symbols = HashMap::new();
        let code = decompile(
            "with_locals",
            &insns,
            crate::arch::Architecture::X86_64,
            &symbols,
            None,
            &TypeManager::default(),
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );
        // Should have local variable declarations.
        assert!(
            code.text.contains("var_"),
            "expected local variable declarations, got: {}",
            code
        );
    }

    #[test]
    fn render_pseudocode_with_info_basic() {
        let info = DecompileInfo {
            return_type: "int64_t".to_string(),
            params: vec![
                ("int64_t".to_string(), "arg1".to_string()),
                ("int64_t".to_string(), "arg2".to_string()),
            ],
            locals: vec![("int32_t".to_string(), "var_1".to_string())],
            required_types: BTreeSet::new(),
            includes: BTreeSet::new(),
        };
        let stmts = vec![HlilStmt::Return(Some(HlilExpr::Const(0)))];
        let code =
            hlil::render_pseudocode_with_info("add_func", &stmts, &info, &TypeManager::default());
        assert!(
            code.text
                .contains("int64_t add_func(int64_t arg1, int64_t arg2)"),
            "wrong signature: {}",
            code
        );
        assert!(
            code.text.contains("int32_t var_1;"),
            "missing local decl: {}",
            code
        );
        assert!(code.text.contains("return 0;"), "missing return: {}", code);
    }

    #[test]
    fn render_pseudocode_with_info_void_no_params() {
        let info = DecompileInfo {
            return_type: "void".to_string(),
            params: vec![],
            locals: vec![],
            required_types: BTreeSet::new(),
            includes: BTreeSet::new(),
        };
        let stmts = vec![HlilStmt::Return(None)];
        let code =
            hlil::render_pseudocode_with_info("noop", &stmts, &info, &TypeManager::default());
        assert!(
            code.text.contains("void noop(void)"),
            "wrong void signature: {}",
            code
        );
    }

    // ---- Tests for Global Variable Resolution ----

    #[test]
    fn modified_comparison_literals_survive_symbol_and_global_resolution() {
        use crate::il::llil::{BinOp, FlagCondition};
        let mut types = TypeManager::default();
        for address in [12, 0x1000] {
            types.global_variables.insert(
                address,
                crate::types::VariableInfo {
                    name: "data".into(),
                    type_ref: TypeRef::Primitive(PrimitiveType::I32),
                    location: crate::types::VariableLocation::Address(address),
                },
            );
        }
        let symbols = HashMap::from([(12, "count".into()), (0x1000, "entry".into())]);
        let mut expr = HlilExpr::BinOp {
            op: BinOp::IntCmp {
                bits: 64,
                add: false,
                condition: FlagCondition::E,
            },
            left: Box::new(HlilExpr::BinOp {
                op: BinOp::Shl,
                left: Box::new(HlilExpr::Var("arg0".into())),
                right: Box::new(HlilExpr::Const(12)),
            }),
            right: Box::new(HlilExpr::Const(0x1000)),
        };
        resolve_symbols_in_expr(&mut expr, &symbols);
        resolve_globals_in_expr(&mut expr, &types);
        let HlilExpr::BinOp { left, right, .. } = expr else {
            panic!("expected comparison")
        };
        assert!(matches!(*right, HlilExpr::Const(0x1000)));
        assert!(
            matches!(*left, HlilExpr::BinOp { right, .. } if matches!(*right, HlilExpr::Const(12)))
        );
    }

    #[test]
    fn resolve_globals_deref_const() {
        // *(0x404000) where 0x404000 is a known global → g_counter
        let mut types = TypeManager::default();
        types.global_variables.insert(
            0x404000,
            crate::types::VariableInfo {
                name: "g_counter".to_string(),
                type_ref: TypeRef::Primitive(PrimitiveType::I32),
                location: crate::types::VariableLocation::Address(0x404000),
            },
        );

        let mut stmts = vec![HlilStmt::Assign {
            dest: HlilExpr::Var("result_1".into()),
            src: HlilExpr::Deref {
                addr: Box::new(HlilExpr::Const(0x404000)),
                size: 4,
            },
        }];

        resolve_globals(&mut stmts, &types, &HashSet::new());

        if let HlilStmt::Assign { src, .. } = &stmts[0] {
            assert!(
                matches!(src, HlilExpr::Global(0x404000, name) if name == "g_counter"),
                "expected Global(0x404000, g_counter), got {:?}",
                src
            );
        } else {
            panic!("expected Assign, got {:?}", stmts[0]);
        }
    }

    #[test]
    fn resolve_globals_store_to_assign() {
        // Store { addr: Const(0x404000), value: 42 } → Assign { dest: Global, src: 42 }
        let mut types = TypeManager::default();
        types.global_variables.insert(
            0x404000,
            crate::types::VariableInfo {
                name: "g_counter".to_string(),
                type_ref: TypeRef::Primitive(PrimitiveType::I32),
                location: crate::types::VariableLocation::Address(0x404000),
            },
        );

        let mut stmts = vec![HlilStmt::Store {
            size: 4,
            addr: HlilExpr::Const(0x404000),
            value: HlilExpr::Const(42),
        }];

        resolve_globals(&mut stmts, &types, &HashSet::new());

        assert!(
            matches!(
                &stmts[0],
                HlilStmt::Assign {
                    dest: HlilExpr::Global(0x404000, _),
                    src: HlilExpr::Const(42),
                }
            ),
            "expected Assign to global, got {:?}",
            stmts[0]
        );
    }

    #[test]
    fn resolve_globals_prefers_variable_name_over_symbol() {
        // If symbol was already resolved as Global("sym_name"), but global_variables
        // has a user-defined name, the user name wins.
        let mut types = TypeManager::default();
        types.global_variables.insert(
            0x404000,
            crate::types::VariableInfo {
                name: "g_my_var".to_string(),
                type_ref: TypeRef::Primitive(PrimitiveType::I32),
                location: crate::types::VariableLocation::Address(0x404000),
            },
        );

        let mut stmts = vec![HlilStmt::Expr(HlilExpr::Global(
            0x404000,
            "data_404000".to_string(),
        ))];

        resolve_globals(&mut stmts, &types, &HashSet::new());

        if let HlilStmt::Expr(HlilExpr::Global(_, name)) = &stmts[0] {
            assert_eq!(name, "g_my_var", "expected user-defined name");
        } else {
            panic!("expected Global expr");
        }
    }

    // ---- Tests for Struct/Array Propagation ----

    fn make_test_types_with_structs() -> TypeManager {
        let mut types = TypeManager {
            arch: crate::arch::Architecture::X86_64,
            ..Default::default()
        };

        // struct Point { int32_t x; int32_t y; } — size 8
        types.add_type(crate::types::CompoundType::Struct {
            name: "Point".to_string(),
            fields: vec![
                crate::types::StructField {
                    name: "x".to_string(),
                    type_ref: TypeRef::Primitive(PrimitiveType::I32),
                    offset: 0,
                    bit_offset: None,
                    bit_size: None,
                },
                crate::types::StructField {
                    name: "y".to_string(),
                    type_ref: TypeRef::Primitive(PrimitiveType::I32),
                    offset: 4,
                    bit_offset: None,
                    bit_size: None,
                },
            ],
            size: 8,
        });

        // struct Rect { Point origin; Point size; } — size 16
        types.add_type(crate::types::CompoundType::Struct {
            name: "Rect".to_string(),
            fields: vec![
                crate::types::StructField {
                    name: "origin".to_string(),
                    type_ref: TypeRef::Named("Point".to_string()),
                    offset: 0,
                    bit_offset: None,
                    bit_size: None,
                },
                crate::types::StructField {
                    name: "size".to_string(),
                    type_ref: TypeRef::Named("Point".to_string()),
                    offset: 8,
                    bit_offset: None,
                    bit_size: None,
                },
            ],
            size: 16,
        });

        types
    }

    #[test]
    fn fold_field_access_any_base() {
        // *(Global(0x404000, "g_point") + 4) where g_point is Point* → g_point->y
        let mut types = make_test_types_with_structs();
        types.global_variables.insert(
            0x404000,
            crate::types::VariableInfo {
                name: "g_point".to_string(),
                type_ref: TypeRef::Pointer(Box::new(TypeRef::Named("Point".to_string()))),
                location: crate::types::VariableLocation::Address(0x404000),
            },
        );
        let inferred = HashMap::new();

        let mut expr = HlilExpr::Deref {
            addr: Box::new(HlilExpr::BinOp {
                op: BinOp::Add,
                left: Box::new(HlilExpr::Global(0x404000, "g_point".to_string())),
                right: Box::new(HlilExpr::Const(4)),
            }),
            size: 4,
        };

        fold_field_accesses_expr(&mut expr, None, &inferred, &types, &HashSet::new());

        assert!(
            matches!(&expr, HlilExpr::FieldAccess { field_name, is_ptr: true, .. } if field_name == "y"),
            "expected ->y field access, got {:?}",
            expr
        );
    }

    #[test]
    fn fold_nested_struct_access() {
        // *(rect_ptr + 12) where rect_ptr: Rect* → rect_ptr->size.y
        // Rect.size is at offset 8, Point.y is at offset 4 → total offset 12
        let types = make_test_types_with_structs();
        let mut inferred = HashMap::new();
        inferred.insert(
            "rect_ptr".to_string(),
            TypeRef::Pointer(Box::new(TypeRef::Named("Rect".to_string()))),
        );

        let mut expr = HlilExpr::Deref {
            addr: Box::new(HlilExpr::BinOp {
                op: BinOp::Add,
                left: Box::new(HlilExpr::Var("rect_ptr".to_string())),
                right: Box::new(HlilExpr::Const(12)),
            }),
            size: 4,
        };

        fold_field_accesses_expr(&mut expr, None, &inferred, &types, &HashSet::new());

        // Should be rect_ptr->size.y
        if let HlilExpr::FieldAccess {
            base,
            field_name,
            is_ptr: false,
        } = &expr
        {
            assert_eq!(field_name, "y", "inner field should be y");
            if let HlilExpr::FieldAccess {
                field_name: outer_name,
                is_ptr: true,
                ..
            } = &**base
            {
                assert_eq!(outer_name, "size", "outer field should be size");
            } else {
                panic!("expected outer FieldAccess, got {:?}", base);
            }
        } else {
            panic!("expected nested FieldAccess, got {:?}", expr);
        }
    }

    #[test]
    fn fold_array_access_mul_pattern() {
        // *(arr_ptr + index * 4) where arr_ptr: int32_t* → arr_ptr[index]
        let types = TypeManager {
            arch: crate::arch::Architecture::X86_64,
            ..TypeManager::default()
        };
        let mut inferred = HashMap::new();
        inferred.insert(
            "arr_ptr".to_string(),
            TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::I32))),
        );

        let mut expr = HlilExpr::Deref {
            addr: Box::new(HlilExpr::BinOp {
                op: BinOp::Add,
                left: Box::new(HlilExpr::Var("arr_ptr".to_string())),
                right: Box::new(HlilExpr::BinOp {
                    op: BinOp::Mul,
                    left: Box::new(HlilExpr::Var("index".to_string())),
                    right: Box::new(HlilExpr::Const(4)),
                }),
            }),
            size: 4,
        };

        fold_field_accesses_expr(&mut expr, None, &inferred, &types, &HashSet::new());

        assert!(
            matches!(&expr, HlilExpr::ArrayAccess { .. }),
            "expected ArrayAccess, got {:?}",
            expr
        );
    }

    #[test]
    fn fold_array_access_shl_pattern() {
        // *(arr_ptr + index << 3) where arr_ptr: int64_t* → arr_ptr[index]
        let types = TypeManager {
            arch: crate::arch::Architecture::X86_64,
            ..TypeManager::default()
        };
        let mut inferred = HashMap::new();
        inferred.insert(
            "arr_ptr".to_string(),
            TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::I64))),
        );

        let mut expr = HlilExpr::Deref {
            addr: Box::new(HlilExpr::BinOp {
                op: BinOp::Add,
                left: Box::new(HlilExpr::Var("arr_ptr".to_string())),
                right: Box::new(HlilExpr::BinOp {
                    op: BinOp::Shl,
                    left: Box::new(HlilExpr::Var("index".to_string())),
                    right: Box::new(HlilExpr::Const(3)),
                }),
            }),
            size: 8,
        };

        fold_field_accesses_expr(&mut expr, None, &inferred, &types, &HashSet::new());

        assert!(
            matches!(&expr, HlilExpr::ArrayAccess { .. }),
            "expected ArrayAccess, got {:?}",
            expr
        );
    }

    #[test]
    fn fold_byte_array_access() {
        // *(buf + index) where buf: uint8_t* → buf[index]
        let types = TypeManager {
            arch: crate::arch::Architecture::X86_64,
            ..TypeManager::default()
        };
        let mut inferred = HashMap::new();
        inferred.insert(
            "buf".to_string(),
            TypeRef::Pointer(Box::new(TypeRef::Primitive(PrimitiveType::U8))),
        );

        let mut expr = HlilExpr::Deref {
            addr: Box::new(HlilExpr::BinOp {
                op: BinOp::Add,
                left: Box::new(HlilExpr::Var("buf".to_string())),
                right: Box::new(HlilExpr::Var("index".to_string())),
            }),
            size: 1,
        };

        fold_field_accesses_expr(&mut expr, None, &inferred, &types, &HashSet::new());

        assert!(
            matches!(&expr, HlilExpr::ArrayAccess { .. }),
            "expected ArrayAccess, got {:?}",
            expr
        );
    }

    #[test]
    fn fold_direct_struct_access() {
        // *(stack_var + 4) where stack_var has type Named("Point") → stack_var.y
        let types = make_test_types_with_structs();
        let mut inferred = HashMap::new();
        inferred.insert(
            "local_point".to_string(),
            TypeRef::Named("Point".to_string()),
        );

        let mut expr = HlilExpr::Deref {
            addr: Box::new(HlilExpr::BinOp {
                op: BinOp::Add,
                left: Box::new(HlilExpr::Var("local_point".to_string())),
                right: Box::new(HlilExpr::Const(4)),
            }),
            size: 4,
        };

        fold_field_accesses_expr(&mut expr, None, &inferred, &types, &HashSet::new());

        assert!(
            matches!(&expr, HlilExpr::FieldAccess { field_name, is_ptr: false, .. } if field_name == "y"),
            "expected .y field access, got {:?}",
            expr
        );
    }

    fn svar(name: &str) -> SsaVar {
        SsaVar {
            name: name.to_string(),
            version: 1,
        }
    }

    /// Executable text plus a read-only table at 0x2000 holding the signed
    /// 32-bit offsets of three case bodies relative to the table base.
    fn dispatch_memory() -> crate::memory::MemoryMap {
        use crate::memory::{MemorySegment, Permissions};
        let mut map = crate::memory::MemoryMap::default();
        map.add_segment(MemorySegment {
            name: ".text".to_string(),
            start: 0x1000,
            size: 0x1000,
            data: vec![0x90; 0x1000],
            permissions: Permissions::READ | Permissions::EXECUTE,
        })
        .unwrap();
        let mut table = Vec::new();
        for target in [0x1020u64, 0x1030, 0x1040] {
            table.extend_from_slice(&((target as i64 - 0x2000) as i32).to_le_bytes());
        }
        table.extend_from_slice(&0i32.to_le_bytes());
        map.add_segment(MemorySegment {
            name: ".rdata".to_string(),
            start: 0x2000,
            size: table.len() as u64,
            data: table,
            permissions: Permissions::READ,
        })
        .unwrap();
        map
    }

    /// MSVC-style relative dispatch: `movsxd rax, [rdx + rax*4]; add rax, rdx;
    /// jmp rax`. The case bodies must become labeled blocks (so nothing prunes
    /// them) and the dispatch must become a switch.
    #[test]
    fn structures_relative_jump_table_as_switch() {
        let load = MlilExpr::Cast {
            signed: true,
            bits: 32,
            operand: Box::new(MlilExpr::Load {
                addr: Box::new(MlilExpr::BinOp {
                    op: BinOp::Add,
                    left: Box::new(MlilExpr::Var(svar("rdx"))),
                    right: Box::new(MlilExpr::BinOp {
                        op: BinOp::Mul,
                        left: Box::new(MlilExpr::Var(svar("rax"))),
                        right: Box::new(MlilExpr::Const(4)),
                    }),
                }),
                size: 4,
            }),
        };
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::Assign {
                    dest: svar("rdx"),
                    src: MlilExpr::Const(0x2000),
                }],
            },
            MlilInst {
                address: 0x1007,
                stmts: vec![MlilStmt::Assign {
                    dest: svar("rax"),
                    src: load,
                }],
            },
            MlilInst {
                address: 0x100b,
                stmts: vec![MlilStmt::Assign {
                    dest: svar("rax"),
                    src: MlilExpr::BinOp {
                        op: BinOp::Add,
                        left: Box::new(MlilExpr::Var(svar("rax"))),
                        right: Box::new(MlilExpr::Var(svar("rdx"))),
                    },
                }],
            },
            MlilInst {
                address: 0x100e,
                stmts: vec![MlilStmt::Jump {
                    target: MlilExpr::Var(svar("rax")),
                }],
            },
            MlilInst {
                address: 0x1020,
                stmts: vec![MlilStmt::Return],
            },
            MlilInst {
                address: 0x1030,
                stmts: vec![MlilStmt::Return],
            },
            MlilInst {
                address: 0x1040,
                stmts: vec![MlilStmt::Return],
            },
        ]);

        let out =
            structure_function_ex(&func, &dispatch_memory(), crate::arch::Architecture::X86_64);

        assert!(
            !out.has_unresolved_indirect_jump,
            "relative table must be recovered"
        );
        let targets: Vec<u64> = out
            .stmts
            .iter()
            .find_map(|s| match s {
                HlilStmt::Switch { cases, .. } => Some(
                    cases
                        .iter()
                        .map(|(_, body)| match &body[0] {
                            HlilStmt::Goto(t) => *t,
                            other => panic!("expected goto arm, got {other:?}"),
                        })
                        .collect(),
                ),
                _ => None,
            })
            .expect("dispatch must structure as a switch");
        assert_eq!(targets, vec![0x1020, 0x1030, 0x1040]);
        for target in [0x1020u64, 0x1030, 0x1040] {
            assert!(
                out.stmts
                    .iter()
                    .any(|s| matches!(s, HlilStmt::Label(a) if *a == target)),
                "case block at {target:x} must keep its label"
            );
        }
    }

    /// A computed jump that cannot be resolved must still render as a
    /// transfer, and the function must be marked so the unreachable-prune is
    /// skipped for it.
    #[test]
    fn unresolved_indirect_jump_is_rendered_and_flagged() {
        let func = make_mlil_func(vec![
            MlilInst {
                address: 0x1000,
                stmts: vec![MlilStmt::Jump {
                    target: MlilExpr::Var(svar("rax")),
                }],
            },
            MlilInst {
                address: 0x1010,
                stmts: vec![MlilStmt::Return],
            },
        ]);

        let out = structure_function_ex(
            &func,
            &crate::memory::MemoryMap::default(),
            crate::arch::Architecture::X86_64,
        );

        assert!(out.has_unresolved_indirect_jump);
        assert!(
            out.stmts
                .iter()
                .any(|s| matches!(s, HlilStmt::IndirectGoto(_))),
            "the transfer must not be dropped: {:?}",
            out.stmts
        );
    }

    /// Regression: an unresolved computed jump used to make everything after
    /// the next `return` look unreachable, and the prune deleted it.
    #[test]
    fn decompile_keeps_code_after_unresolved_indirect_jump() {
        let insns = vec![
            make_insn(0x1000, "jmp", "rax"),
            make_insn(0x1002, "ret", ""),
            // Dead-looking tail that must survive: `mov eax, 0x2a; ret`.
            make_insn(0x1003, "mov", "eax, 0x2a"),
            make_insn(0x1008, "ret", ""),
        ];
        let code = decompile(
            "computed",
            &insns,
            crate::arch::Architecture::X86_64,
            &HashMap::new(),
            None,
            &TypeManager::default(),
            &crate::memory::MemoryMap::default(),
            &HashMap::new(),
        );

        assert!(
            code.text.contains("0x2a"),
            "code after the computed jump was pruned away: {}",
            code.text
        );
    }
}
