//! Bind typed call inputs and preserve the value of each producing call
//! at its original location, even when several paths share a return.
use super::{
    CallingConvention, DecompileInfo, MlilExpr, MlilFunction, MlilStmt, SsaVar, TypeManager,
    TypeRef, register_type, resolve_abi,
};
use crate::analysis::abi::{ScalarLocation, float_bits};
use crate::analysis::type_propagation::forwarding::{ScalarLoad, Transfer, Value, forwarding};
use crate::arch::Architecture;
use crate::il::llil::{LlilFunction, LlilStmt};
use crate::il::mlil::VER_UNKNOWN;
use std::collections::{BTreeMap, BTreeSet, HashMap};

// A rounded integer conversion wraps the source in both a rounding
// operation and a guarded cast. Bind the input inside both operations.
fn scalar_operand(mut expr: &mut MlilExpr) -> &mut MlilExpr {
    while let MlilExpr::UnaryOp { operand, .. } = expr {
        expr = operand;
    }
    expr
}

fn bind_scalar_inputs(expr: &mut MlilExpr, bind: &mut impl FnMut(&mut MlilExpr)) {
    match expr {
        MlilExpr::BinOp { left, right, .. } => {
            bind_scalar_inputs(left, bind);
            bind_scalar_inputs(right, bind);
        }
        MlilExpr::Cast { operand, .. } | MlilExpr::UnaryOp { operand, .. } => {
            bind_scalar_inputs(operand, bind)
        }
        MlilExpr::Select(args) => {
            for arg in args.as_mut() {
                bind_scalar_inputs(arg, bind);
            }
        }
        _ => bind(expr),
    }
}

pub(super) fn stack_input(slot: usize) -> String {
    format!("__stack_input_{slot}")
}

/// Match only final restores of the same saved registers, in order, from
/// the exact private cells that survived the intervening instructions.
fn frame_pairs(mlil: &MlilFunction, restores: &BTreeMap<Transfer, Transfer>) -> BTreeSet<Transfer> {
    let mut matched = BTreeSet::new();
    if restores.is_empty() {
        return matched;
    }
    let [body @ .., ret] = mlil.instructions.as_slice() else {
        return matched;
    };
    if !matches!(ret.stmts.as_slice(), [MlilStmt::Return]) {
        return matched;
    }
    for inst in body.iter().rev() {
        let load = inst.address;
        let Some(&(store, 0)) = restores.get(&(load, 0)) else {
            break;
        };
        if restores.get(&(load, 1)) != Some(&(store, 1)) {
            break;
        }
        let Ok(i) = body.binary_search_by_key(&store, |i| i.address) else {
            break;
        };
        let saved = &body[i];
        let same = (0..2).all(|j| {
            let Some(MlilStmt::Store {
                value: MlilExpr::Var(reg),
                ..
            }) = saved.stmts.get(j) else {
                return false;
            };
            let preserved = matches!(
                reg.name.as_str(),
                "x29" | "x30" | "fp" | "lr" | "d8" | "d9" | "d10" | "d11" | "d12" | "d13" | "d14" | "d15"
            );
            preserved && reg.version == VER_UNKNOWN
                && matches!(inst.stmts.get(j), Some(MlilStmt::Assign { dest, src: MlilExpr::Load { .. } }) if reg.name == dest.name)
        });
        if !same {
            break;
        }
        matched.extend([(store, 0), (store, 1), (load, 0), (load, 1)]);
    }
    matched
}

#[derive(Default)]
pub(super) struct BranchCalls {
    pub(super) bound_stack: bool,
    captures: BTreeMap<u64, String>,
    locals: BTreeMap<String, TypeRef>,
    spills: BTreeMap<String, TypeRef>,
    result: Option<(&'static str, String)>,
    call_exits: BTreeSet<u64>,
    retained: BTreeMap<u64, &'static str>,
    initial: Option<&'static str>,
}

impl BranchCalls {
    pub(super) fn covers_returns(&self, mlil: &MlilFunction) -> bool {
        self.result.is_some()
            && mlil.instructions.iter().all(|i| {
                !i.stmts.iter().any(|s| matches!(s, MlilStmt::Return))
                    || (self.call_exits.contains(&i.address)
                        && matches!(i.stmts.as_slice(), [MlilStmt::Return]))
            })
    }

    fn capture(
        &mut self,
        sources: &BTreeSet<Value>,
        ty: &TypeRef,
        types: &TypeManager,
        entry: u64,
    ) -> Option<String> {
        if sources.is_empty() || (!register_type(ty) && float_bits(ty).is_none()) {
            return None;
        }
        let mut sites = vec![];
        for &value in sources {
            let Value::Call { site, callee } = value else {
                return None;
            };
            if &types.function_signatures.get(&callee)?.return_type != ty {
                return None;
            }
            sites.push(site);
        }
        let name = format!("call_value_{:x}", sites.first()?);
        if sites
            .iter()
            .any(|a| self.captures.get(a).is_some_and(|s| s != &name))
            || types
                .function_signatures
                .get(&entry)
                .is_some_and(|sig| sig.parameters.iter().any(|p| p.name == name))
        {
            return None;
        }
        for site in sites {
            self.captures.insert(site, name.clone());
        }
        self.locals.insert(name.clone(), ty.clone());
        Some(name)
    }

    pub(super) fn recover(
        llil: &LlilFunction,
        mlil: &mut MlilFunction,
        arch: Architecture,
        conventions: &HashMap<u64, CallingConvention>,
        types: &TypeManager,
        overrides: &BTreeMap<u64, crate::project::CallPrototype>,
    ) -> Option<Self> {
        if types.function_signatures.is_empty()
            || !matches!(
                arch,
                Architecture::X86 | Architecture::X86_64 | Architecture::Arm64
            )
        {
            return None;
        }
        let branches = llil
            .instructions
            .iter()
            .flat_map(|i| &i.stmts)
            .any(|s| matches!(s, LlilStmt::BranchIf { .. } | LlilStmt::Jump { .. }));
        let valid_type = |ty: &TypeRef| {
            crate::analysis::type_propagation::single_slot(ty, arch == Architecture::X86)
        };
        let entry = mlil.entry;
        let registers = |addr| {
            let cc = *conventions.get(&addr)?;
            if arch == Architecture::X86 {
                crate::analysis::abi::abi_registers(arch, cc, crate::loader::BinaryFormat::Raw)
            } else {
                resolve_abi(arch, cc)
            }
        };
        let abi = registers(entry)?;
        let callee_abi = |site, callee| {
            if overrides.contains_key(&site) {
                return None;
            }
            registers(callee)
        };
        let mut report = forwarding(llil, abi, callee_abi, |addr| {
            types.function_signatures.get(&addr)
        })?;
        if arch == Architecture::X86 && abi.arg_regs.is_empty() {
            report.combine_words(entry, |addr| types.function_signatures.get(&addr));
        }
        let fp_result = report.floats.result_bits();
        if !branches
            && report.floats.loads.is_empty()
            && report.floats.calls.is_empty()
            && report.floats.operands.is_empty()
            && report.floats.zero_extended.is_empty()
            && fp_result.is_none()
            && report.stack_loads.is_empty()
            && report.stack_arguments.is_empty()
            && !report
                .arguments
                .values()
                .any(|(_, v)| v.iter().any(|s| matches!(s, Value::Integer { .. })))
        {
            return None;
        }
        let mut outgoing = BTreeMap::new();
        let mut promotions = BTreeSet::new();
        let mut plan = Self::default();
        let caller = types.function_signatures.get(&entry);
        let incoming = caller.and_then(|s| abi.scalar_locations(s));
        let input_name = |slot: usize| match *incoming.as_ref()?.get(slot)? {
            ScalarLocation::Register(name) => Some(name.to_owned()),
            ScalarLocation::Stack(_) => Some(stack_input(slot)),
        };
        let mut spills = BTreeMap::new();
        // Rewrite private spills only if every memory read is accounted
        // for. A non-scalar read could still consume the stored bytes.
        let mut frame = frame_pairs(mlil, &report.restores);

        let safe_spills = !report.stack_address_taken
            && (frame.is_empty() || !branches)
            && llil
                .exprs
                .iter()
                .filter(|e| matches!(e, crate::il::llil::LlilExpr::Load { .. }))
                .count()
                == report.floats.loads.len() + frame.len() / 2
            && mlil.instructions.iter().all(|inst| {
                inst.stmts.iter().enumerate().all(|(index, stmt)| {
                    let key = (inst.address, index);
                    if report.floats.stores.contains_key(&key) {
                        matches!(stmt, MlilStmt::Store { .. })
                    } else if report.floats.loads.contains_key(&key) {
                        matches!(stmt, MlilStmt::Assign { .. })
                    } else {
                        !matches!(stmt, MlilStmt::Unimplemented { .. })
                    }
                })
            });
        if !safe_spills {
            frame.clear();
        } else {
            // A pair may have just one live lane. In a leaf the other
            // private store can be eliminated together with the live one.
            let leaf = !branches
                && !mlil
                    .instructions
                    .iter()
                    .flat_map(|i| &i.stmts)
                    .any(|s| matches!(s, MlilStmt::Call { .. }));
            let siblings = report.floats.loads.values().filter_map(|load| {
                let (addr, index) = load.store()?;
                let sibling = (addr, index ^ 1);
                (leaf && report.private_stores.contains(&sibling)).then_some(sibling)
            });
            for store in report
                .floats
                .loads
                .values()
                .filter_map(ScalarLoad::store)
                .chain(siblings)
                .chain(
                    report
                        .floats
                        .outgoing
                        .iter()
                        .filter_map(|(&(site, slot), &store)| {
                            report
                                .floats
                                .calls
                                .get(&site)?
                                .1
                                .get(slot)?
                                .is_none()
                                .then_some(store)
                        }),
                )
            {
                if let Some(ty) = report.floats.stores.get(&store) {
                    let name = match store {
                        (addr, 0) => format!("fp_spill_{addr:x}"),
                        (addr, index) => format!("fp_spill_{addr:x}_{index}"),
                    };
                    if !caller.is_some_and(|sig| sig.parameters.iter().any(|p| p.name == name)) {
                        spills.insert(store, (name, TypeRef::Primitive(ty.clone())));
                    }
                }
            }
        }
        let mut result_reg = abi.ret_reg;
        if let Some(exit) = report.floats.retained_integer
            && caller.is_some_and(|sig| register_type(&sig.return_type))
        {
            plan.retained.insert(exit, abi.ret_reg);
        }
        if let Some(bits) = fp_result
            && caller.and_then(|sig| float_bits(&sig.return_type)) == Some(bits)
            && let Some(reg) = abi.float_register(0, bits)
        {
            result_reg = reg;
            for (&exit, lane) in &report.floats.exits {
                if lane.retained() {
                    plan.retained.insert(exit, reg);
                }
                if let Some(value @ Value::Call { .. }) = lane.call() {
                    report.results.insert(value);
                    report.call_exits.insert(exit);
                }
            }
        }
        // Some exits may explicitly return an incoming parameter. Preserve
        // their ordinary register assignments instead of reading a call
        // temporary that was initialized only on the other arm.
        let results = report
            .results
            .into_iter()
            .filter(|v| matches!(v, Value::Call { .. }))
            .collect();
        // A call clears incoming register provenance. A shared exit that
        // still admits a single input can therefore use that input as the
        // initial value, overwritten only on paths executing a producer.
        let initial = report.mixed_exits.values().next().and_then(|&slot| {
            let sig = caller?;
            (report.mixed_exits.values().all(|i| *i == slot)
                && sig.parameters.get(slot)?.type_ref == sig.return_type)
                .then(|| abi.arg_regs.get(slot).copied())
                .flatten()
        });
        if let Some(sig) = caller
            && (!report.call_exits.is_empty() || initial.is_some())
            && let Some(name) = plan.capture(&results, &sig.return_type, types, entry)
        {
            plan.result = Some((result_reg, name));
            plan.call_exits = report.call_exits;
            if initial.is_some() {
                plan.call_exits.extend(report.mixed_exits.into_keys());
                plan.initial = initial;
            }
        }

        for inst in &mut mlil.instructions {
            let site = inst.address;
            if let Some((address, bits)) = report.floats.guarded_update
                && address == site
                && let [MlilStmt::Assign { src, .. }] = inst.stmts.as_mut_slice()
            {
                // Use unsigned arithmetic even for signed prototypes. A W
                // write also clears the upper half of a wider return value.
                let narrow = |expr: &mut MlilExpr| {
                    *expr = MlilExpr::Cast {
                        signed: false,
                        bits,
                        operand: Box::new(std::mem::replace(expr, MlilExpr::Const(0))),
                    };
                };
                if let MlilExpr::BinOp { left, .. } = src {
                    narrow(left);
                }
                narrow(src);
            }
            // Only rewrite the transfer that supplied the evidence. Keep
            // the other lane and any base writeback in instruction order.
            for (index, stmt) in inst.stmts.iter_mut().enumerate() {
                let transfer = (site, index);
                if frame.contains(&transfer) {
                    *stmt = MlilStmt::Nop;
                    plan.bound_stack = true;
                    continue;
                }
                // Copy propagation can erase the 32-bit move. Keep its
                // zero extension even for a manually signed parameter.
                if report.floats.zero_extended.contains(&transfer)
                    && let MlilStmt::Assign {
                        src:
                            MlilExpr::UnaryOp {
                                op:
                                    crate::il::llil::UnaryOp::FromInt { integer, .. }
                                    | crate::il::llil::UnaryOp::FromFixed { integer, .. },
                                ..
                            },
                        ..
                    } = stmt
                {
                    *integer = crate::il::llil::ConversionInt::U32;
                }
                // Scalar arithmetic may consume the result more than once.
                // Refer to one captured producer at its original call site.
                if let Some(reads) = report.floats.operands.get(&transfer)
                    && let MlilStmt::Assign { src, .. }
                    | MlilStmt::BranchIf { cond: src, .. }
                    | MlilStmt::Store { value: src, .. } = &mut *stmt
                {
                    let mut bind = |expr: &mut MlilExpr| {
                        let MlilExpr::Var(reg) = expr else { return };
                        let Some(&v) = reads.get(&reg.name) else {
                            return;
                        };
                        if let Value::Integer { width: 32, .. } = v {
                            *expr = MlilExpr::Cast {
                                signed: false,
                                bits: 32,
                                operand: Box::new(MlilExpr::Var(reg.clone())),
                            };
                        } else if let Value::Call { callee, .. } = v
                            && let Some(sig) = types.function_signatures.get(&callee)
                            && let Some(name) =
                                plan.capture(&BTreeSet::from([v]), &sig.return_type, types, entry)
                        {
                            *reg = SsaVar {
                                name,
                                version: VER_UNKNOWN,
                            };
                        }
                    };
                    bind_scalar_inputs(src, &mut bind);
                }
                if let Some((name, ty)) = spills.get(&transfer)
                    && matches!(stmt, MlilStmt::Store { .. })
                    && let MlilStmt::Store { value, .. } = std::mem::replace(stmt, MlilStmt::Nop)
                {
                    *stmt = MlilStmt::Assign {
                        dest: SsaVar {
                            name: name.clone(),
                            version: VER_UNKNOWN,
                        },
                        src: value,
                    };
                    plan.spills.insert(name.clone(), ty.clone());
                    plan.bound_stack = true;
                }
                if let Some(&source) = report.floats.loads.get(&transfer)
                    && let MlilStmt::Assign { src, .. } = stmt
                {
                    let name = match source {
                        ScalarLoad::Spill(store) => {
                            spills.get(&store).map(|(name, _)| name.clone())
                        }
                        ScalarLoad::Input(lane) => lane
                            .input()
                            .and_then(|location| {
                                report.floats.slot(abi, incoming.as_deref(), location)
                            })
                            .filter(|&i| {
                                caller
                                    .and_then(|s| s.parameters.get(i))
                                    .and_then(|p| float_bits(&p.type_ref))
                                    == Some(lane.bits)
                            })
                            .and_then(input_name),
                    };
                    let load = match src {
                        MlilExpr::BinOp { right, .. } => right.as_mut(),
                        _ => scalar_operand(src),
                    };
                    if let Some(name) = name
                        && matches!(load, MlilExpr::Load { .. })
                    {
                        *load = MlilExpr::Var(SsaVar {
                            name,
                            version: VER_UNKNOWN,
                        });
                        plan.bound_stack = true;
                    }
                }
            }
            if let Some(values) = report.stack_loads.get(&site)
                && values.len() == 1
                && let Some(slot) = values.first().and_then(|v| v.input())
                && slot >= abi.arg_regs.len()
                && let Some(sig) = caller
                && sig.parameters.get(..=slot).is_some_and(|p| {
                    report.paired_call.is_some() || p.iter().all(|v| valid_type(&v.type_ref))
                })
                && let [MlilStmt::Assign { src, .. }] = inst.stmts.as_mut_slice()
            {
                // Keep both casts of a signed load into an AArch64 W register.
                let mut load = src;
                while let MlilExpr::Cast { operand, .. } = load {
                    load = operand.as_mut();
                }
                if matches!(load, MlilExpr::Load { .. }) {
                    let mut expr = MlilExpr::Var(SsaVar {
                        name: stack_input(slot),
                        version: VER_UNKNOWN,
                    });
                    if let Some(&high) = report.halves.get(&site) {
                        if high {
                            expr = MlilExpr::BinOp {
                                op: crate::il::llil::BinOp::Shr,
                                left: Box::new(expr),
                                right: Box::new(MlilExpr::Const(32)),
                            };
                        }
                        expr = MlilExpr::Cast {
                            signed: false,
                            bits: 32,
                            operand: Box::new(expr),
                        };
                    }
                    *load = expr;
                    plan.bound_stack = true;
                }
            }
            let [
                MlilStmt::Call {
                    target: MlilExpr::Const(target),
                    args,
                },
            ] = inst.stmts.as_mut_slice()
            else {
                continue;
            };
            let Some(sig) = types.function_signatures.get(target) else {
                continue;
            };
            let Some(out) = callee_abi(site, *target) else {
                continue;
            };
            if sig
                .parameters
                .iter()
                .any(|p| float_bits(&p.type_ref).is_some())
                && arch != Architecture::X86
            {
                // Integer-only recovery cannot fill a mixed register list.
                args.clear();
                let Some((_, sources)) = report.floats.calls.get(&site) else {
                    continue;
                };
                let Some(locations) = out.scalar_locations(sig) else {
                    continue;
                };

                let bound: Option<Vec<_>> = sources
                    .iter()
                    .enumerate()
                    .map(|(slot, source)| {
                        let ty = &sig.parameters.get(slot)?.type_ref;
                        let name = match *source {
                            Some(Value::Input(i)) if &caller?.parameters.get(i)?.type_ref == ty => {
                                input_name(i)?
                            }
                            Some(v @ Value::Call { .. }) => {
                                plan.capture(&BTreeSet::from([v]), ty, types, entry)?
                            }
                            None => match locations.get(slot)? {
                                ScalarLocation::Register(reg) => reg.to_string(),
                                ScalarLocation::Stack(_) => spills
                                    .get(report.floats.outgoing.get(&(site, slot))?)?
                                    .0
                                    .clone(),
                            },
                            _ => return None,
                        };
                        Some(MlilExpr::Var(SsaVar {
                            name,
                            version: VER_UNKNOWN,
                        }))
                    })
                    .collect();
                if let Some(bound) = bound {
                    for slot in 0..bound.len() {
                        if let Some(&store) = report.floats.outgoing.get(&(site, slot)) {
                            outgoing.insert(store, site);
                            plan.bound_stack = true;
                        }
                    }
                    *args = bound;
                }
                continue;
            }
            if report.paired_call == Some(site) && caller.is_some() {
                // Both words and the caller's full parameter list were
                // checked before replacing physical pushes with C arguments.
                let bound: Option<Vec<_>> = (0..sig.parameters.len())
                    .map(|slot| {
                        let input = report.arguments.get(&(site, slot))?.1.first()?.input()?;
                        Some(MlilExpr::Var(SsaVar {
                            name: stack_input(input),
                            version: VER_UNKNOWN,
                        }))
                    })
                    .collect();
                if let Some(bound) = bound {
                    for &store in report.stack_arguments.values().flatten() {
                        outgoing.insert(store, site);
                    }
                    *args = bound;
                    plan.bound_stack = true;
                }
                continue;
            }
            // The generic push simulation treats pushes as a cdecl prefix.
            // A proven x64 push follows the register arguments instead.
            if arch == Architecture::X86_64
                && sig.parameters.len() > out.arg_regs.len()
                && matches!(
                    report.stack_arguments.get(&(site, out.arg_regs.len())),
                    Some(None)
                )
                && (0..out.arg_regs.len()).all(|slot| report.arguments.contains_key(&(site, slot)))
            {
                args.clear();
            }
            for (slot, param) in sig.parameters.iter().enumerate() {
                let reg = out.arg_regs.get(slot);
                if !valid_type(&param.type_ref) {
                    break;
                }
                let Some((_, values)) = report.arguments.get(&(site, slot)) else {
                    if slot < args.len() && reg.is_some() {
                        continue;
                    }
                    break;
                };
                let name = if let Some(&v @ Value::Integer { slot: i, .. }) = values.first() {
                    let Some(caller) = caller else { break };
                    let Some(source) = caller.parameters.get(i) else {
                        break;
                    };
                    if values.len() != 1
                        || v.integer_type(&param.type_ref).as_ref() != Some(&source.type_ref)
                        || !caller.parameters[..=i]
                            .iter()
                            .all(|p| valid_type(&p.type_ref))
                    {
                        break;
                    }
                    if slot < args.len()
                        && reg.is_some()
                        && (branches || abi.arg_regs.get(i) != reg)
                    {
                        continue;
                    }
                    promotions.insert((site, slot));
                    abi.arg_regs.get(i).map_or_else(
                        || stack_input(i),
                        |r| crate::il::mlil::canonical_register(r),
                    )
                } else if values.iter().all(|v| matches!(v, Value::Call { .. })) {
                    let Some(name) = plan.capture(values, &param.type_ref, types, entry) else {
                        break;
                    };
                    name
                } else {
                    if slot < args.len() && reg.is_some() {
                        continue;
                    }
                    let Some(caller) = caller else { break };
                    if !values.iter().all(|v| {
                        matches!(v, Value::Input(i)
                        if caller.parameters.get(*i).is_some_and(|p|p.type_ref == param.type_ref)
                        && caller.parameters[..=*i].iter().all(|p|valid_type(&p.type_ref)))
                    }) {
                        break;
                    }
                    // Use the physical register at a join. SSA lowering keeps
                    // the assignments on each predecessor when it has a phi.
                    if values.len() == 1
                        && let Some(Value::Input(i)) = values.first()
                    {
                        abi.arg_regs
                            .get(*i)
                            .map_or_else(|| stack_input(*i), |r| r.to_string())
                    } else if let Some(reg) = reg {
                        reg.to_string()
                    } else {
                        break;
                    }
                };
                if let Some(store) = report.stack_arguments.get(&(site, slot)) {
                    plan.bound_stack = true;
                    if let Some(addr) = store {
                        outgoing.insert(*addr, site);
                    }
                }
                let value = MlilExpr::Var(SsaVar {
                    name,
                    version: VER_UNKNOWN,
                });
                if let Some(arg) = args.get_mut(slot) {
                    *arg = value;
                } else {
                    args.push(value);
                }
            }
        }
        // A typed C argument already performs the promotion. Drop a final
        // redundant copy or cast only if all call inputs are bound directly
        // and there is no other consumer of that assignment.
        if !branches
            && plan.result.is_some()
            && let [.., prep, call, ret] = mlil.instructions.as_mut_slice()
            && matches!(ret.stmts.as_slice(), [MlilStmt::Return])
            && let [MlilStmt::Call { args, .. }] = call.stmts.as_slice()
            && let [MlilStmt::Assign { dest, src }] = prep.stmts.as_slice()
            && let MlilExpr::Var(input) = match src {
                MlilExpr::Cast { operand, .. } => operand.as_ref(),
                other => other,
            }
            && args.iter().enumerate().any(|(i, arg)| {
                promotions.contains(&(call.address, i))
                    && matches!(arg, MlilExpr::Var(v) if v.name==input.name)
            })
            && args.iter().enumerate().all(|(i, arg)| {
                matches!(arg, MlilExpr::Var(v)
                if v.name != dest.name || promotions.contains(&(call.address,i)))
            })
        {
            prep.stmts.clear();
        }
        // A private outgoing store directly before its call is represented
        // by the argument. Retain stores with intervening uses or control flow.
        if !outgoing.is_empty() && !branches && !report.stack_address_taken {
            let mut next_call = None;
            let mut tail = true;
            for inst in mlil.instructions.iter_mut().rev() {
                match inst.stmts.as_slice() {
                    [MlilStmt::Return | MlilStmt::Nop] if next_call.is_none() => {}
                    [
                        MlilStmt::Assign {
                            dest,
                            src:
                                MlilExpr::BinOp {
                                    op: crate::il::llil::BinOp::Add,
                                    right,
                                    ..
                                },
                        },
                    ] if next_call.is_none()
                        && matches!(dest.name.as_str(), "rsp" | "sp")
                        && matches!(right.as_ref(), MlilExpr::Const(_)) => {}
                    [MlilStmt::Call { .. }] if tail => {
                        next_call = Some(inst.address);
                        tail = false;
                    }
                    [MlilStmt::Store { .. }, ..] if next_call.is_some() => {
                        // Only remove stores consumed by this call. In particular
                        // an indexed STP still has a stack-pointer update.
                        let mut index = 0;
                        inst.stmts.retain(|stmt| {
                            let key = (inst.address, index);
                            index += 1;
                            !matches!(stmt, MlilStmt::Store { .. })
                                || outgoing.get(&key).copied() != next_call
                        });
                        if !inst.stmts.is_empty() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
        // A copy or spill can survive dead-store elimination. Bind its
        // source only when all predecessors used the same captured result,
        // avoiding a phantom return-register parameter.
        for inst in &mut mlil.instructions {
            let (src, values) = match inst.stmts.as_mut_slice() {
                [MlilStmt::Store { value, .. }] => (value, report.stack_stores.get(&inst.address)),
                [
                    MlilStmt::Assign {
                        src: src @ MlilExpr::Var(_),
                        ..
                    },
                ] => (src, report.copies.get(&inst.address)),
                _ => continue,
            };
            if let Some(values) = values
                && let Some(Value::Call { site, .. }) = values.first()
                && let Some(name) = plan.captures.get(site)
                && values.iter().all(|v| {
                    matches!(v, Value::Call { site, .. } if plan.captures.get(site) == Some(name))
                })
            {
                *src = MlilExpr::Var(SsaVar {
                    name: name.clone(),
                    version: VER_UNKNOWN,
                });
            }
        }
        Some(plan)
    }

    /// Materialize only after SSA propagation, so a call cannot be duplicated,
    /// moved out of a conditional arm, or dropped as a dead register write.
    pub(super) fn materialize(self, mlil: &mut MlilFunction, info: &mut DecompileInfo) {
        // The temporary is used before calls are converted to assignments.
        // Parameter detection may therefore have seen it as an incoming value.
        info.params
            .retain(|(_, name)| !self.locals.contains_key(name) && !self.spills.contains_key(name));
        // Copy propagation may have eliminated a complete store/reload
        // pair. Only surviving definitions need a declaration.
        if !self.spills.is_empty() {
            for stmt in mlil.instructions.iter().flat_map(|i| &i.stmts) {
                if let MlilStmt::Assign { dest, .. } = stmt
                    && let Some(ty) = self.spills.get(&dest.name)
                {
                    info.locals.push((ty.display_name(), dest.name.clone()));
                }
            }
        }
        info.locals.extend(
            self.locals
                .into_iter()
                .map(|(name, ty)| (ty.display_name(), name)),
        );
        let var = |name: &str| SsaVar {
            name: name.into(),
            version: 0,
        };
        if let Some(input) = self.initial
            && let Some((_, name)) = &self.result
            && let Some(first) = mlil.instructions.first_mut()
        {
            first.stmts.insert(
                0,
                MlilStmt::Assign {
                    dest: var(name),
                    src: MlilExpr::Var(var(input)),
                },
            );
        }
        for inst in &mut mlil.instructions {
            if let Some(name) = self.captures.get(&inst.address)
                && let [call @ MlilStmt::Call { .. }] = inst.stmts.as_mut_slice()
                && let MlilStmt::Call { target, args } = std::mem::replace(call, MlilStmt::Nop)
            {
                *call = MlilStmt::Assign {
                    dest: var(name),
                    src: MlilExpr::Call {
                        target: Box::new(target),
                        args,
                    },
                };
            }
            // Supply the implicit input at an exit where a conditional
            // write may have left the original argument in place.
            if let Some(reg) = self.retained.get(&inst.address)
                && matches!(inst.stmts.as_slice(), [MlilStmt::Return])
            {
                inst.stmts.insert(
                    0,
                    MlilStmt::Assign {
                        dest: var(reg),
                        src: MlilExpr::Var(var(reg)),
                    },
                );
            }
            if let Some((reg, name)) = &self.result
                && self.call_exits.contains(&inst.address)
                && matches!(inst.stmts.as_slice(), [MlilStmt::Return])
            {
                inst.stmts.insert(
                    0,
                    MlilStmt::Assign {
                        dest: var(reg),
                        src: MlilExpr::Var(var(name)),
                    },
                );
            }
        }
    }
}
