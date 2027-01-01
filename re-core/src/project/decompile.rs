use super::Project;
use crate::analysis::type_propagation::FunctionTypeInfo;
use crate::disasm::{Disassembler, Instruction};
use crate::il::hlil::DecompiledCode;
use crate::{Error, Result};
use std::collections::HashMap;
use std::ops::Bound::{Excluded, Unbounded};

impl Project {
    pub fn clear_decompilations(&mut self) {
        self.decompilation_cache.clear();
        self.cache_deps = Default::default();
    }

    pub fn cached_decompilation(&self, address: u64) -> Option<&DecompiledCode> {
        self.decompilation_cache.get(&address)
    }

    /// Evict the rendered result and its recorded dependencies together.
    pub fn invalidate_decompilation(&mut self, address: u64) {
        self.decompilation_cache.remove(&address);
        self.cache_deps.forget(address);
    }

    /// Recorded dependencies include inlined names. Call xrefs also cover
    /// cached callers whose rendered text has no named dependency.
    pub(super) fn invalidate_function_and_callers(&mut self, address: u64) {
        let mut to_invalidate = self.cache_deps.dependents_of_function(address);
        if let Some(xrefs) = self.xrefs.to_address_xrefs.get(&address) {
            for xref in xrefs {
                if xref.xref_type == crate::analysis::xrefs::XrefType::Call
                    && let Some((&caller_addr, _)) = self
                        .functions
                        .functions
                        .range(..=xref.from_address)
                        .next_back()
                {
                    to_invalidate.insert(caller_addr);
                }
            }
        }
        for addr in to_invalidate {
            self.invalidate_decompilation(addr);
        }
    }

    /// Use the recorded function extent when available. For an unknown extent,
    /// stop at the next known start, the segment end, or the preview budget.
    pub fn function_instructions(
        &self,
        disasm: &Disassembler,
        address: u64,
    ) -> Result<Vec<Instruction>> {
        let segment = self
            .memory_map
            .segment_at(address)
            .ok_or_else(|| Error::Analysis(format!("Unmapped address {address:#x}")))?;
        let available = segment.size - (address - segment.start);
        let function = self.functions.get_function(address);
        let size = match function.and_then(|f| f.end_address) {
            Some(end) => end
                .checked_sub(address)
                .filter(|size| *size > 0)
                .ok_or_else(|| {
                    Error::Analysis(format!("Invalid function extent at {address:#x}"))
                })?,
            None => self
                .functions
                .functions
                .range((Excluded(address), Unbounded))
                .next()
                .map_or(256, |(&next, _)| (next - address).min(256)),
        }
        .min(available);
        if size > 0x10000 {
            return Err(Error::Analysis(format!(
                "Function at {address:#x} exceeds the 64 KiB decompilation limit"
            )));
        }
        let end = self.code_limit(address, address.saturating_add(size));
        if end == address {
            return Err(Error::Analysis(format!("Non-code address {address:#x}")));
        }
        self.listing_instructions(disasm, address, (end - address) as usize)
    }

    /// Propagate a hypothetical value locally without modifying the project or its caches.
    pub fn preview_register_value(
        &self,
        disasm: &Disassembler,
        entry: u64,
        address: u64,
        value: u64,
    ) -> Result<crate::il::mlil::ValuePreview> {
        use crate::il::{lift_function, mlil, structuring};
        let instructions = self.function_instructions(disasm, entry)?;
        let llil = lift_function(self.arch, "preview", entry, &instructions);
        let mut func = mlil::lower_to_mlil(&llil);
        mlil::reconstruct_stack_operations(&mut func);
        mlil::version_defs_and_uses(&mut func);
        let convention = |a| self.functions.get_function(a).map(|f| f.calling_convention);
        let caller = convention(entry).unwrap_or_default();
        structuring::recover_register_call_args(
            &mut func,
            self.arch,
            caller,
            convention,
            &self.types,
            &self.listing.calls,
        );
        mlil::preview_value(func, address, value)
    }

    /// Explicit phi statements for IL consumers. The pseudocode path lowers
    /// the same phis to mutable register assignments before rendering.
    pub fn ssa_listing(
        &self,
        llil: &crate::il::llil::LlilFunction,
    ) -> crate::il::mlil::MlilFunction {
        use crate::il::{mlil, structuring};
        let mut func = mlil::lower_to_mlil(llil);
        mlil::reconstruct_stack_operations(&mut func);
        let flow = mlil::build_flow_ssa(&mut func);
        let convention = |a| self.functions.get_function(a).map(|f| f.calling_convention);
        let caller = convention(func.entry).unwrap_or_default();
        structuring::recover_register_call_args(
            &mut func,
            self.arch,
            caller,
            convention,
            &self.types,
            &self.listing.calls,
        );
        for phi in flow.phis.into_iter().rev() {
            if let Ok(index) = func
                .instructions
                .binary_search_by_key(&phi.address, |i| i.address)
            {
                func.instructions[index].stmts.insert(
                    0,
                    mlil::MlilStmt::Assign {
                        dest: phi.result,
                        src: mlil::MlilExpr::Phi(
                            phi.incoming.into_iter().map(|(_, v)| v).collect(),
                        ),
                    },
                );
            }
        }
        func
    }

    pub fn decompile_instructions(
        &self,
        address: u64,
        instructions: &[Instruction],
    ) -> DecompiledCode {
        let mut code = self.render_function(address, instructions, None);
        self.apply_expressions(address, &mut code);
        code
    }

    pub(super) fn render_function(
        &self,
        address: u64,
        instructions: &[Instruction],
        candidates: Option<&mut Vec<crate::il::lifetimes::StackLifetime>>,
    ) -> DecompiledCode {
        let mut symbols = HashMap::new();
        for sym in &self.symbols {
            symbols.insert(sym.address, sym.name.clone());
        }
        for imp in &self.imports {
            symbols.insert(imp.address, imp.name.clone());
        }
        let mut conventions = HashMap::new();
        for func in self.functions.functions.values() {
            symbols.insert(func.start_address, func.name.clone());
            let mut cc = func.calling_convention;
            if cc == crate::analysis::functions::CallingConvention::Unknown
                && self.arch == crate::arch::Architecture::X86_64
                && self.binary_format == crate::loader::BinaryFormat::Pe
            {
                cc = crate::analysis::functions::CallingConvention::Win64;
            }
            conventions.insert(func.start_address, cc);
        }
        let name = self
            .functions
            .get_function(address)
            .map_or("sub_unknown", |f| f.name.as_str());
        let mut info = FunctionTypeInfo {
            signature: self.types.function_signatures.get(&address).cloned(),
            ..Default::default()
        };
        // A reviewed layout is useful before any signature exists. Bind it
        // to the same register spelling that the lifted body actually uses.
        let display = |reg: &str| {
            crate::il::hlil::register_display_name(&crate::il::mlil::canonical_register(reg))
        };
        use crate::types::{CompoundType, TypeRef};
        for c in &self.struct_candidates {
            if c.function == address
                && c.status == super::EvidenceStatus::Accepted
                && let Some(name) = &c.accepted_type
                && matches!(self.types.get_type(name), Some(CompoundType::Struct { .. }))
            {
                info.var_types.insert(
                    display(&c.base),
                    TypeRef::Pointer(Box::new(TypeRef::Named(name.clone()))),
                );
            }
        }
        let cc = conventions.get(&address).copied().unwrap_or_default();
        if let Some(sig) = &info.signature
            && let Some(abi) =
                crate::analysis::abi::abi_registers(self.arch, cc, self.binary_format)
        {
            for (p, reg) in sig.parameters.iter().zip(abi.arg_regs) {
                if crate::il::structuring::struct_pointer(&p.type_ref, &self.types).is_some() {
                    info.var_types.insert(display(reg), p.type_ref.clone());
                }
            }
        }
        crate::il::structuring::decompile_with_calls(
            name,
            instructions,
            self.arch,
            self.endianness,
            &symbols,
            Some(&info),
            &self.types,
            &self.memory_map,
            &conventions,
            &self.listing.calls,
            crate::il::lifetimes::Review {
                splits: self.stack_splits(address),
                candidates,
            },
        )
    }

    /// Headless requests require a known function entry. Keep missing entries
    /// distinct from decoder errors so each frontend can report them.
    pub fn decompile_function(
        &mut self,
        disasm: &Disassembler,
        address: u64,
    ) -> Result<Option<DecompiledCode>> {
        if self.functions.get_function(address).is_none() {
            return Ok(None);
        }
        self.decompile_at(disasm, address).map(Some)
    }

    /// The interactive editor also previews mapped code without a function record.
    pub fn decompile_at(&mut self, disasm: &Disassembler, address: u64) -> Result<DecompiledCode> {
        let instructions = self.function_instructions(disasm, address)?;
        let code = self.decompile_instructions(address, &instructions);
        self.cache_decompilation(address, code.clone());
        Ok(code)
    }

    pub(crate) fn cache_decompilation(&mut self, address: u64, code: DecompiledCode) {
        let (callees, types) = code.dependencies();
        self.cache_deps.set_dependencies(address, callees, types);
        self.decompilation_cache.insert(address, code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::functions::{CallingConvention, Function};
    use crate::memory::{MemorySegment, Permissions};
    use crate::types::{VariableInfo, VariableLocation, parse_type_str};

    #[test]
    fn assumed_register_value_stops_at_joins_and_does_not_change_the_cache() {
        let mut p = Project::new("preview".into(), "fixture".into());
        // je join / mov eax, 1 / add eax, 2 / join: add eax, 4 / ret
        let data = vec![
            0x74, 8, 0xb8, 1, 0, 0, 0, 0x83, 0xc0, 2, 0x83, 0xc0, 4, 0xc3,
        ];
        p.memory_map
            .add_segment(MemorySegment {
                name: "text".into(),
                start: 0x1000,
                size: data.len() as u64,
                data,
                permissions: Permissions::EXECUTE,
            })
            .unwrap();
        let ds = p.disassembler().unwrap();
        assert!(p.decompile_function(&ds, 0x1000).unwrap().is_none());
        assert!(p.cached_decompilation(0x1000).is_none());
        let original = p.decompile_at(&ds, 0x1000).unwrap();
        let preview = p.preview_register_value(&ds, 0x1000, 0x1002, 5).unwrap();
        assert_eq!(preview.register, "rax");
        assert_eq!(preview.uses, [(0x1007, "rax = 7".to_string())]);
        assert!(preview.stop.contains("uncertain"));
        assert!(p.preview_register_value(&ds, 0x1000, 0x1000, 1).is_err());
        assert_eq!(original.text, p.decompilation_cache[&0x1000].text);
        assert!(p.undo_stack.is_empty());
    }

    #[test]
    fn function_extent_and_project_types_reach_the_decompiler() {
        let mut p = Project::new("sample".into(), "sample.exe".into());
        let mut bytes = vec![0x90; 510];
        bytes.extend_from_slice(&[0x31, 0xc0, 0xc3]);
        p.memory_map
            .add_segment(MemorySegment {
                name: "text".into(),
                start: 0x1000,
                size: bytes.len() as u64,
                data: bytes,
                permissions: Permissions::EXECUTE,
            })
            .unwrap();
        let disasm = Disassembler::new(p.arch).unwrap();
        for (address, end) in [(0x1000, Some(0x11fe)), (0x11fe, None)] {
            p.functions.add_function(Function {
                name: format!("sub_{address:x}"),
                start_address: address,
                end_address: end,
                calling_convention: CallingConvention::default(),
                stack_frame_size: 0,
            });
        }
        assert_eq!(p.function_instructions(&disasm, 0x1000).unwrap().len(), 510);
        assert_eq!(p.function_instructions(&disasm, 0x11fe).unwrap().len(), 2);
        p.types.local_variables.insert(
            0x11fe,
            vec![VariableInfo {
                name: "reviewed_local".into(),
                type_ref: parse_type_str("ReviewedType *"),
                location: VariableLocation::Register("eax".into()),
            }],
        );
        let code = p.decompile_at(&disasm, 0x11fe).unwrap();
        assert!(code.text.contains("ReviewedType"));
        assert!(code.text.contains("reviewed_local"));
    }
}
