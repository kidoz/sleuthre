//! Bind typed call inputs and preserve the value of each producing call
//! at its original location, even when several paths share a return.
use super::{
    CallingConvention, DecompileInfo, MlilExpr, MlilFunction, MlilStmt, SsaVar, TypeManager,
    TypeRef, register_type, resolve_abi,
};
use crate::analysis::type_propagation::forwarding::{Value, forwarding};
use crate::arch::Architecture;
use crate::il::llil::{LlilFunction, LlilStmt};
use crate::il::mlil::VER_UNKNOWN;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Default)]
pub(super) struct BranchCalls {
    captures: BTreeMap<u64, String>,
    locals: BTreeMap<String, TypeRef>,
    result: Option<(&'static str, String)>,
    call_exits: BTreeSet<u64>,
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
        if sources.is_empty() || !register_type(ty) {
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
            || !matches!(arch, Architecture::X86_64 | Architecture::Arm64)
            || !llil
                .instructions
                .iter()
                .flat_map(|i| &i.stmts)
                .any(|s| matches!(s, LlilStmt::BranchIf { .. } | LlilStmt::Jump { .. }))
        {
            return None;
        }
        let entry = mlil.entry;
        let cc = conventions.get(&entry).copied().unwrap_or_default();
        let abi = resolve_abi(arch, cc)?;
        let callee_abi = |site, callee| {
            if overrides.contains_key(&site) {
                return None;
            }
            resolve_abi(arch, *conventions.get(&callee)?)
        };
        let report = forwarding(llil, abi, callee_abi)?;
        let mut plan = Self::default();
        let caller = types.function_signatures.get(&entry);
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
            plan.result = Some((abi.ret_reg, name));
            plan.call_exits = report.call_exits;
            if initial.is_some() {
                plan.call_exits.extend(report.mixed_exits.into_keys());
                plan.initial = initial;
            }
        }

        for inst in &mut mlil.instructions {
            let site = inst.address;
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
            for (slot, (param, &reg)) in sig.parameters.iter().zip(out.arg_regs).enumerate() {
                if !register_type(&param.type_ref) {
                    break;
                }
                let Some((_, values)) = report.arguments.get(&(site, slot)) else {
                    break;
                };
                let name = if values.iter().all(|v| matches!(v, Value::Call { .. })) {
                    let Some(name) = plan.capture(values, &param.type_ref, types, entry) else {
                        break;
                    };
                    name
                } else {
                    if slot < args.len() {
                        continue;
                    }
                    let Some(caller) = caller else { break };
                    if !values.iter().all(|v| {
                        matches!(v, Value::Input(i)
                        if caller.parameters.get(*i).is_some_and(|p|p.type_ref == param.type_ref)
                        && caller.parameters[..=*i].iter().all(|p|register_type(&p.type_ref)))
                    }) {
                        break;
                    }
                    // Use the physical register at a join. SSA lowering keeps
                    // the assignments on each predecessor when it has a phi.
                    if values.len() == 1
                        && let Some(Value::Input(i)) = values.first()
                    {
                        abi.arg_regs.get(*i)?.to_string()
                    } else {
                        reg.to_string()
                    }
                };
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
        // A register copy can survive dead-store elimination when the same
        // register also has live-in uses. Bind its source to the value saved
        // on every predecessor, avoiding a phantom return-register parameter.
        for inst in &mut mlil.instructions {
            if let Some(values) = report.copies.get(&inst.address)
                && let Some(Value::Call { site, .. }) = values.first()
                && let Some(name) = plan.captures.get(site)
                && values.iter().all(
                    |v| matches!(v,Value::Call {site,..} if plan.captures.get(site)==Some(name)),
                )
                && let [
                    MlilStmt::Assign {
                        src: MlilExpr::Var(src),
                        ..
                    },
                ] = inst.stmts.as_mut_slice()
            {
                *src = SsaVar {
                    name: name.clone(),
                    version: VER_UNKNOWN,
                };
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
            .retain(|(_, name)| !self.locals.contains_key(name));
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
