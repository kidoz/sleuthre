//! Analyst decisions live alongside discovery results. Addresses are half-open.
use super::{Project, UndoCommand};
use crate::analysis::xrefs::{Xref, collect_range_xrefs, function_ranges};
use crate::{
    Error, Result,
    analysis::functions::{CallingConvention, Function},
    disasm::{Disassembler, Instruction},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListingKind {
    Auto,
    Code,
    Data,
    Undefined,
}

#[derive(Debug, Clone, Copy)]
pub enum FunctionChange {
    Create(u64),
    Resize(u64),
    Split(u64),
    MergeNext,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallPrototype {
    pub convention: CallingConvention,
    pub parameters: Vec<String>,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub(super) struct Listing {
    ranges: BTreeMap<u64, (u64, ListingKind)>,
    hidden: BTreeMap<u64, Function>,
    bounds: BTreeMap<u64, u64>,
    merged: BTreeSet<u64>,
    pub(super) calls: BTreeMap<u64, CallPrototype>,
}

#[derive(Debug, Clone)]
pub struct ListingEdit {
    pub description: String,
    before: Listing,
    after: Listing,
    functions: Vec<(u64, Option<Function>, Option<Function>)>,
    refresh: Refresh,
}

#[derive(Debug, Clone)]
enum Refresh {
    None,
    Functions,
    Sources {
        range: std::ops::Range<u64>,
        before: Vec<Xref>,
        after: Vec<Xref>,
    },
}

fn invalid(reason: &str) -> Error {
    Error::Analysis(reason.into())
}

impl Listing {
    // Store just the changed entries in undo history. Hidden functions can only
    // be inserted or removed, never modified while their entry is hidden.
    fn difference(&self, other: &Self) -> Self {
        let mut delta = self.clone();
        delta.ranges.retain(|a, v| other.ranges.get(a) != Some(v));
        delta.hidden.retain(|a, _| !other.hidden.contains_key(a));
        delta.bounds.retain(|a, v| other.bounds.get(a) != Some(v));
        delta.merged.retain(|a| !other.merged.contains(a));
        delta.calls.retain(|a, v| other.calls.get(a) != Some(v));
        delta
    }

    fn replace(&mut self, remove: &Self, insert: &Self) {
        for a in remove.ranges.keys() {
            self.ranges.remove(a);
        }
        for a in remove.hidden.keys() {
            self.hidden.remove(a);
        }
        for a in remove.bounds.keys() {
            self.bounds.remove(a);
        }
        for a in &remove.merged {
            self.merged.remove(a);
        }
        for a in remove.calls.keys() {
            self.calls.remove(a);
        }
        self.ranges.extend(&insert.ranges);
        self.hidden.extend(insert.hidden.clone());
        self.bounds.extend(&insert.bounds);
        self.merged.extend(&insert.merged);
        self.calls.extend(insert.calls.clone());
    }

    fn span(&self, addr: u64, end: u64) -> (u64, ListingKind) {
        if let Some((_, &(stop, kind))) = self.ranges.range(..=addr).next_back()
            && stop > addr
        {
            return (end.min(stop), kind);
        }
        (
            self.ranges
                .range(addr..)
                .next()
                .map_or(end, |(&next, _)| end.min(next)),
            ListingKind::Auto,
        )
    }
    fn blocked(&self, addr: u64) -> bool {
        matches!(
            self.span(addr, u64::MAX).1,
            ListingKind::Data | ListingKind::Undefined
        )
    }
}

impl Project {
    pub fn is_code_address(&self, address: u64) -> bool {
        self.memory_map.is_executable(address) && !self.listing.blocked(address)
    }

    pub fn listing_kind(&self, address: u64) -> ListingKind {
        self.listing.span(address, u64::MAX).1
    }
    pub(crate) fn code_limit(&self, addr: u64, end: u64) -> u64 {
        if self.listing.blocked(addr) {
            return addr;
        }
        self.listing
            .ranges
            .range(addr..end)
            .find_map(|(&a, (_, k))| (*k != ListingKind::Code).then_some(a))
            .unwrap_or(end)
    }
    pub fn accepts_instruction(&self, entry: u64, addr: u64, end: u64) -> bool {
        addr < end
            && self
                .functions
                .get_function(entry)
                .and_then(|f| f.end_address)
                .is_none_or(|stop| addr >= entry && end <= stop)
            && self.code_limit(addr, end) == end
            && self.listing.span(addr, end).0 == end
    }
    pub fn listing_instructions(
        &self,
        ds: &Disassembler,
        start: u64,
        size: usize,
    ) -> Result<Vec<Instruction>> {
        let end = start
            .checked_add(size as u64)
            .ok_or_else(|| invalid("Invalid listing extent"))?;
        let mut rows = Vec::new();
        let mut addr = start;
        while addr < end {
            let (stop, kind) = self.listing.span(addr, end);
            if matches!(kind, ListingKind::Auto | ListingKind::Code) {
                rows.extend(ds.disassemble_range(
                    &self.memory_map,
                    addr,
                    (stop - addr) as usize,
                )?);
            } else {
                let bytes = self
                    .memory_map
                    .get_data(addr, (stop - addr) as usize)
                    .ok_or_else(|| invalid("Unmapped listing"))?;
                for (i, &byte) in bytes.iter().enumerate() {
                    rows.push(Instruction {
                        address: addr + i as u64,
                        bytes: vec![byte],
                        mnemonic: if kind == ListingKind::Data {
                            ".byte"
                        } else {
                            "??"
                        }
                        .into(),
                        op_str: format!("0x{byte:02x}"),
                        groups: vec![],
                    });
                }
            }
            addr = stop;
        }
        Ok(rows)
    }

    fn check_extent(&self, start: u64, end: u64, code: bool) -> Result<()> {
        let n = end
            .checked_sub(start)
            .filter(|n| (1..=65536).contains(n))
            .ok_or_else(|| invalid("Select 1 to 65536 bytes"))? as usize;
        if self.memory_map.get_data(start, n).is_none() {
            return Err(invalid("Range must fit a mapped segment"));
        }
        if code {
            if !self.memory_map.is_executable(start)
                || (self.arch == crate::arch::Architecture::Arm64 && !start.is_multiple_of(4))
            {
                return Err(invalid("Expected an aligned executable address"));
            }
            let rows = self
                .disassembler()?
                .disassemble_range(&self.memory_map, start, n)?;
            if rows.iter().map(|r| r.bytes.len()).sum::<usize>() != n {
                return Err(invalid("Range must decode to whole instructions"));
            }
        }
        Ok(())
    }

    pub(super) fn validate_listing(&self) -> Result<()> {
        let mut prev = 0;
        for (&addr, &(end, k)) in &self.listing.ranges {
            if addr < prev || k == ListingKind::Auto {
                return Err(invalid("Invalid saved listing range"));
            }
            // Byte patches can invalidate a previously decoded instruction.
            // Persist its classification, but never trust saved ranges or types.
            self.check_extent(addr, end, false)?;
            if k == ListingKind::Code && !self.memory_map.is_executable(addr) {
                return Err(invalid("Invalid saved code address"));
            }
            prev = end;
        }
        for (&addr, f) in &self.listing.hidden {
            if addr != f.start_address
                || !self.listing.blocked(addr)
                || self.functions.get_function(addr).is_some()
            {
                return Err(invalid("Invalid hidden function"));
            }
        }
        prev = 0;
        for (&addr, &end) in &self.listing.bounds {
            self.check_extent(addr, end, false)?;
            if !self.memory_map.is_executable(addr)
                || addr < prev
                || self
                    .functions
                    .get_function(addr)
                    .or_else(|| self.listing.hidden.get(&addr))
                    .and_then(|f| f.end_address)
                    != Some(end)
            {
                return Err(invalid("Invalid saved function boundary"));
            }
            prev = end;
        }
        for (&addr, proto) in &self.listing.calls {
            self.check_prototype(proto)?;
            if !self.memory_map.is_executable(addr) {
                return Err(invalid("Unmapped call override"));
            }
        }
        Ok(())
    }

    pub fn set_listing_kind(&mut self, start: u64, end: u64, kind: ListingKind) -> Result<String> {
        self.check_extent(start, end, kind == ListingKind::Code)?;
        let mut next = self.listing.clone();
        for (&a, &(b, k)) in self
            .listing
            .ranges
            .range(..end)
            .filter(|(_, r)| r.0 > start)
        {
            next.ranges.remove(&a);
            if a < start {
                if k == ListingKind::Code {
                    self.check_extent(a, start, true)?;
                }
                next.ranges.insert(a, (start, k));
            }
            if b > end {
                if k == ListingKind::Code {
                    self.check_extent(end, b, true)?;
                }
                next.ranges.insert(end, (b, k));
            }
        }
        if kind != ListingKind::Auto {
            next.ranges.insert(start, (end, kind));
        }
        if next.ranges == self.listing.ranges {
            return Err(invalid("Classification is unchanged"));
        }
        let mut changes = vec![];
        for (&addr, f) in self.functions.functions.range(start..end) {
            if next.blocked(addr) {
                next.hidden.insert(addr, f.clone());
                changes.push((addr, None));
            }
        }
        for (&addr, f) in self.listing.hidden.range(start..end) {
            if !next.blocked(addr) {
                next.hidden.remove(&addr);
                changes.push((addr, Some(f.clone())));
            }
        }
        // An A64 page definition or an incoming edge can affect references
        // outside the edited bytes. Recompute them on edit, undo and redo.
        if self.arch == crate::arch::Architecture::Arm64 {
            return self.commit_listing(
                format!("{kind:?} {start:#x}..{end:#x}"),
                next,
                changes,
                Refresh::Functions,
            );
        }
        let ds = self.disassembler()?;
        // A byte selection can start inside a variable-length instruction.
        // Include any earlier reference source whose decode overlaps it.
        let first = (start.saturating_sub(14)..start)
            .find(|a| {
                self.xrefs.from_address_xrefs.contains_key(a)
                    && ds
                        .disassemble_one(&self.memory_map, *a)
                        .is_ok_and(|i| i.bytes.len() as u64 > start - *a)
            })
            .unwrap_or(start);
        let range = first..end;
        let before = range
            .clone()
            .filter_map(|a| self.xrefs.from_address_xrefs.get(&a))
            .flatten()
            .copied()
            .collect();
        let mut after = vec![];
        if matches!(kind, ListingKind::Code | ListingKind::Auto) {
            let strings = self.strings.strings.iter().map(|s| s.address).collect();
            collect_range_xrefs(&self.memory_map, &ds, start, end, &strings, &mut after);
        }
        self.commit_listing(
            format!("{kind:?} {start:#x}..{end:#x}"),
            next,
            changes,
            Refresh::Sources {
                range,
                before,
                after,
            },
        )
    }

    fn commit_listing(
        &mut self,
        description: String,
        after: Listing,
        changes: Vec<(u64, Option<Function>)>,
        refresh: Refresh,
    ) -> Result<String> {
        if matches!(refresh, Refresh::Functions) {
            self.disassembler()?;
        }
        let functions = changes
            .into_iter()
            .map(|(a, f)| (a, self.functions.get_function(a).cloned(), f))
            .collect();
        Ok(self.execute(UndoCommand::Listing(Box::new(ListingEdit {
            description,
            before: self.listing.difference(&after),
            after: after.difference(&self.listing),
            functions,
            refresh,
        }))))
    }

    pub(super) fn apply_listing(&mut self, edit: &ListingEdit, undo: bool) -> String {
        if undo {
            self.listing.replace(&edit.after, &edit.before);
        } else {
            self.listing.replace(&edit.before, &edit.after);
        }
        for (addr, old, new) in &edit.functions {
            if let Some(f) = if undo { old } else { new } {
                self.functions.add_function(f.clone());
            } else {
                self.functions.functions.remove(addr);
            }
        }
        self.enforce_listing();
        match &edit.refresh {
            Refresh::None => {}
            Refresh::Functions => {
                if let Ok(ds) = self.disassembler() {
                    let _ = self.scan_listing_xrefs(&ds);
                }
            }
            Refresh::Sources {
                range,
                before,
                after,
            } => self
                .xrefs
                .replace_sources(range.clone(), if undo { before } else { after }),
        }
        self.clear_decompilations();
        edit.description.clone()
    }

    pub(crate) fn pinned_functions(&self) -> Vec<Function> {
        self.listing
            .bounds
            .keys()
            .filter_map(|&a| self.functions.get_function(a).cloned())
            .collect()
    }

    pub(crate) fn enforce_listing(&mut self) {
        let l = &self.listing;
        if l.bounds.is_empty() && l.ranges.is_empty() && l.merged.is_empty() {
            return;
        }
        self.functions.functions.retain(|&addr, f| {
            if l.blocked(addr) || l.merged.contains(&addr) {
                return false;
            }
            if let Some(&end) = l.bounds.get(&addr) {
                f.end_address = Some(end);
            } else if l
                .bounds
                .range(..addr)
                .next_back()
                .is_some_and(|(_, end)| addr < *end)
            {
                return false;
            }
            true
        });
    }

    pub(crate) fn scan_listing_xrefs(&mut self, ds: &Disassembler) -> Result<()> {
        let ranges = self.listing_ranges();
        self.xrefs
            .scan_ranges(&self.memory_map, ds, &ranges, &self.strings.strings)
    }

    fn listing_ranges(&self) -> Vec<(u64, u64)> {
        if self.listing.ranges.is_empty() {
            return function_ranges(&self.functions).collect();
        }
        let mut ranges = vec![];
        for (start, end) in function_ranges(&self.functions) {
            let mut addr = start;
            while addr < end {
                let (stop, kind) = self.listing.span(addr, end);
                if kind == ListingKind::Auto {
                    ranges.push((addr, stop));
                }
                addr = stop;
            }
        }
        for (&addr, &(end, kind)) in &self.listing.ranges {
            if kind == ListingKind::Code {
                ranges.push((addr, end));
            }
        }
        ranges.sort_unstable();
        if self.arch == crate::arch::Architecture::Arm64 {
            // Code and Auto can be parts of the same straight-line sequence.
            // Never carry a page across a function boundary or a classified gap.
            let boundaries: BTreeSet<_> = self
                .functions
                .functions
                .values()
                .flat_map(|f| std::iter::once(f.start_address).chain(f.end_address))
                .collect();
            let mut contiguous: Vec<(u64, u64)> = Vec::new();
            for (start, end) in ranges {
                if start >= end {
                    continue;
                }
                let mut from = start;
                for stop in boundaries
                    .range((Excluded(start), Excluded(end)))
                    .copied()
                    .chain(std::iter::once(end))
                {
                    if let Some((_, prev_end)) = contiguous.last_mut()
                        && *prev_end == from
                        && !boundaries.contains(&from)
                    {
                        *prev_end = stop;
                    } else {
                        contiguous.push((from, stop));
                    }
                    from = stop;
                }
            }
            ranges = contiguous;
        }
        ranges
    }

    /// Capture the original bytes at the same time as the edit.
    pub fn patch_memory(&mut self, address: u64, bytes: &[u8]) -> Result<String> {
        let old = self
            .memory_map
            .get_data(address, bytes.len())
            .ok_or_else(|| Error::Analysis("Patch is outside mapped memory".into()))?;
        if bytes.is_empty() || old == bytes {
            return Err(Error::Analysis("Patch would not change memory".into()));
        }
        let command = UndoCommand::PatchMemory {
            address,
            old_bytes: old.to_vec(),
            new_bytes: bytes.to_vec(),
        };
        self.try_execute(command)
    }

    pub(super) fn apply_patch(&mut self, address: u64, bytes: &[u8]) -> Result<()> {
        let end = address
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| Error::Analysis("Patch address overflow".into()))?;
        let ds = self.disassembler()?;
        self.memory_map.write_data(address, bytes)?;
        // Variable-length instructions can shift subsequent boundaries, and a
        // change to an ADRP can affect later loads. Rescan whole affected spans.
        let mut strings = None;
        let ranges = if self.listing.ranges.is_empty() {
            crate::analysis::xrefs::function_ranges_from(&self.functions, address)
                .take_while(|&(start, _)| start < end)
                .collect()
        } else {
            // Explicit Code ranges can extend across function boundaries.
            self.listing_ranges()
        };
        for (start, stop) in ranges {
            if start >= end || stop <= address || start >= stop {
                continue;
            }
            let strings = strings
                .get_or_insert_with(|| self.strings.strings.iter().map(|s| s.address).collect());
            let mut refs = vec![];
            collect_range_xrefs(&self.memory_map, &ds, start, stop, strings, &mut refs);
            self.xrefs.replace_sources(start..stop, &refs);
        }
        // Data patches can also change the targets of jump tables.
        self.clear_decompilations();
        Ok(())
    }
}

impl Project {
    pub fn edit_function(&mut self, start: u64, change: FunctionChange) -> Result<String> {
        use FunctionChange::*;
        let funcs = &self.functions.functions;
        let mut next = self.listing.clone();
        let make = |a| Function {
            name: format!("sub_{a:x}"),
            start_address: a,
            end_address: None,
            calling_convention: Default::default(),
            stack_frame_size: 0,
        };
        let mut first = match (funcs.get(&start), change) {
            (None, Create(_)) => make(start),
            (Some(_), Create(_)) => return Err(invalid("Function already exists")),
            (Some(f), _) => f.clone(),
            _ => return Err(invalid("Select the first instruction of a function")),
        };
        let mut changes = vec![];
        let (end, label) = match change {
            Create(end) => (end, "Create"),
            Resize(end) => (end, "Resize"),
            Split(at) => {
                let end = first
                    .end_address
                    .ok_or_else(|| invalid("Set the function end before splitting"))?;
                if at <= start || at >= end || funcs.contains_key(&at) {
                    return Err(invalid("Split inside the function at a new instruction"));
                }
                self.check_extent(at, end, true)?;
                self.check_extent(start, at, true)?;
                let mut second = make(at);
                second.end_address = Some(end);
                next.bounds.insert(at, end);
                changes.push((at, Some(second)));
                (end, "Split")
            }
            MergeNext => {
                let (&addr, f) = funcs
                    .range((Excluded(start), Unbounded))
                    .next()
                    .ok_or_else(|| invalid("No following function"))?;
                if first.end_address != Some(addr) {
                    return Err(invalid("Only adjacent functions can be merged"));
                }
                let end = f
                    .end_address
                    .ok_or_else(|| invalid("Set the second function end before merging"))?;
                next.bounds.remove(&addr);
                next.merged.insert(addr);
                changes.push((addr, None));
                (end, "Merge")
            }
        };
        self.check_extent(start, end, true)?;
        if self.code_limit(start, end) != end {
            return Err(invalid("Range contains data or undefined bytes"));
        }
        if funcs
            .range(..start)
            .next_back()
            .is_some_and(|(_, f)| f.end_address.is_some_and(|e| e > start))
            || funcs
                .range((Excluded(start), Excluded(end)))
                .any(|(&a, _)| !next.merged.contains(&a))
            || next
                .hidden
                .values()
                .any(|f| f.start_address < end && f.end_address.unwrap_or(f.start_address) > start)
        {
            return Err(invalid("Function overlaps an existing function"));
        }
        let stop = if let Split(at) = change { at } else { end };
        if matches!(change, Resize(_)) && next.bounds.get(&start) == Some(&stop) {
            return Err(invalid("Function end is unchanged"));
        }
        next.bounds.insert(start, stop);
        next.merged.remove(&start);
        first.end_address = Some(stop);
        changes.push((start, Some(first)));
        self.commit_listing(
            format!("{label} function {start:#x}..{end:#x}"),
            next,
            changes,
            Refresh::Functions,
        )
    }

    pub(crate) fn call_overrides(&self) -> &BTreeMap<u64, CallPrototype> {
        &self.listing.calls
    }

    pub fn call_prototype(&self, address: u64) -> Option<&CallPrototype> {
        self.listing.calls.get(&address)
    }

    fn check_prototype(&self, proto: &CallPrototype) -> Result<()> {
        use crate::arch::Architecture::*;
        use CallingConvention::*;
        if !matches!(
            (self.arch, proto.convention),
            (X86_64, Win64 | SysVAmd64) | (Arm64, ArmAapcs)
        ) {
            return Err(invalid(
                "Unsupported calling convention for this architecture",
            ));
        }
        let regs =
            crate::analysis::abi::abi_registers(self.arch, proto.convention, self.binary_format)
                .ok_or_else(|| invalid("Unsupported ABI"))?;
        if proto.parameters.len() > regs.arg_regs.len() {
            return Err(invalid("Too many register parameters for this convention"));
        }
        for ty in &proto.parameters {
            if !matches!(
                ty.as_str(),
                "int8_t"
                    | "uint8_t"
                    | "int16_t"
                    | "uint16_t"
                    | "int32_t"
                    | "uint32_t"
                    | "int64_t"
                    | "uint64_t"
                    | "void *"
                    | "char *"
                    | "const char *"
                    | "uintptr_t"
                    | "intptr_t"
            ) {
                return Err(invalid(
                    "Use fixed-width integer types, uintptr_t, intptr_t, void *, char * or const char *",
                ));
            }
        }
        Ok(())
    }

    fn check_call(&self, address: u64, proto: &CallPrototype) -> Result<()> {
        use crate::arch::Architecture::Arm64;
        self.check_prototype(proto)?;
        let ins = self
            .disassembler()?
            .disassemble_one(&self.memory_map, address)?;
        let end = address
            .checked_add(ins.bytes.len() as u64)
            .ok_or_else(|| invalid("Invalid call extent"))?;
        if !self.memory_map.is_executable(address)
            || self.code_limit(address, end) < end
            || !matches!(ins.mnemonic.as_str(), "call" | "bl" | "blr")
            || self.arch == Arm64 && !address.is_multiple_of(4)
        {
            return Err(invalid("Select a call instruction"));
        }
        Ok(())
    }

    pub fn set_call_prototype(
        &mut self,
        address: u64,
        prototype: Option<CallPrototype>,
    ) -> Result<String> {
        if self.call_prototype(address) == prototype.as_ref() {
            return Err(invalid("Call prototype is unchanged"));
        }
        let mut next = self.listing.clone();
        if let Some(proto) = prototype {
            if next.blocked(address) {
                return Err(invalid("Select a code address"));
            }
            self.check_call(address, &proto)?;
            next.calls.insert(address, proto);
        } else {
            next.calls.remove(&address);
        }
        self.commit_listing(
            format!("Call prototype at {address:#x}"),
            next,
            vec![],
            Refresh::None,
        )
    }
}
