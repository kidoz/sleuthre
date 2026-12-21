use crate::Result;
use crate::analysis::exception_tables::{ExceptionTableStats, RuntimeFunction};
use crate::arch::{Architecture, Endianness};
use crate::disasm::Disassembler;
use crate::disasm::arm64::{BranchKind, direct_branch};
use crate::loader::{BinaryFormat, Symbol, SymbolKind};
use crate::memory::{MemoryMap, Permissions};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};

/// Calling convention.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallingConvention {
    #[default]
    Unknown,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
    SysVAmd64,
    Win64,
    ArmAapcs,
}

impl std::fmt::Display for CallingConvention {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            CallingConvention::Unknown => "unknown",
            CallingConvention::Cdecl => "cdecl",
            CallingConvention::Stdcall => "stdcall",
            CallingConvention::Fastcall => "fastcall",
            CallingConvention::Thiscall => "thiscall",
            CallingConvention::SysVAmd64 => "sysv_amd64",
            CallingConvention::Win64 => "win64",
            CallingConvention::ArmAapcs => "arm_aapcs",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Function {
    pub name: String,
    pub start_address: u64,
    pub end_address: Option<u64>,
    #[serde(default)]
    pub calling_convention: CallingConvention,
    #[serde(default)]
    pub stack_frame_size: u64,
}

#[derive(Default)]
pub struct FunctionManager {
    pub functions: BTreeMap<u64, Function>,
}

impl FunctionManager {
    pub fn add_function(&mut self, func: Function) {
        self.functions.insert(func.start_address, func);
    }

    pub fn get_function(&self, address: u64) -> Option<&Function> {
        self.functions.get(&address)
    }

    /// Find the start address of the function that contains `addr`.
    pub fn find_function_containing(&self, addr: u64) -> Option<u64> {
        let (&start, func) = self.functions.range(..=addr).next_back()?;
        if func.end_address.is_some_and(|end| addr < end) || func.end_address.is_none() {
            Some(start)
        } else {
            None
        }
    }

    /// Apply symbol names to discovered functions, or create new functions from symbols
    pub fn apply_symbols(&mut self, symbols: &[Symbol]) {
        for sym in symbols {
            if sym.kind != SymbolKind::Function || sym.address == 0 {
                continue;
            }
            let end_addr = if sym.size > 0 {
                Some(sym.address + sym.size)
            } else {
                None
            };
            if let Some(func) = self.functions.get_mut(&sym.address) {
                // Only rename auto-generated names
                if func.name.starts_with("sub_") || func.name == "entry_point" {
                    func.name = sym.name.clone();
                }
                if func.end_address.is_none() {
                    func.end_address = end_addr;
                }
            } else {
                self.add_function(Function {
                    name: sym.name.clone(),
                    start_address: sym.address,
                    end_address: end_addr,
                    calling_convention: CallingConvention::default(),
                    stack_frame_size: 0,
                });
            }
        }
    }

    /// Apply authoritative function ranges from a PE exception table.
    ///
    /// Every entry contributes a known `[start, end)` range: existing records
    /// at `start` gain an `end_address` (unless a symbol already supplied
    /// one), missing records are created, and heuristic functions that start
    /// strictly inside a real function are removed — those can only come from
    /// byte-pattern scans matching mid-instruction.
    pub fn apply_runtime_functions(&mut self, entries: &[RuntimeFunction]) -> ExceptionTableStats {
        let mut stats = ExceptionTableStats {
            entries: entries.len(),
            ..Default::default()
        };

        for entry in entries {
            match self.functions.get_mut(&entry.start) {
                Some(func) => {
                    if func.end_address.is_none() {
                        func.end_address = Some(entry.end);
                        stats.sized += 1;
                    }
                }
                None => {
                    self.add_function(Function {
                        name: format!("sub_{:x}", entry.start),
                        start_address: entry.start,
                        end_address: Some(entry.end),
                        calling_convention: CallingConvention::default(),
                        stack_frame_size: 0,
                    });
                    stats.added += 1;
                }
            }
        }

        let mut ranges: Vec<(u64, u64)> = entries.iter().map(|e| (e.start, e.end)).collect();
        ranges.sort_unstable();
        let starts: Vec<u64> = ranges.iter().map(|r| r.0).collect();

        let mut to_remove = Vec::new();
        for &addr in self.functions.keys() {
            let idx = starts.partition_point(|&s| s <= addr);
            if idx == 0 {
                continue;
            }
            let (start, end) = ranges[idx - 1];
            if addr > start && addr < end {
                to_remove.push(addr);
            }
        }
        for addr in &to_remove {
            self.functions.remove(addr);
        }
        stats.removed = to_remove.len();

        stats
    }

    /// Prologue-based function discovery with multi-architecture support.
    ///
    /// Executable segments are swept with a linear disassembly pass and
    /// prologues are only tested at decoded instruction starts. Matching raw
    /// bytes at every offset invents functions inside real ones — a three-byte
    /// `48 83 EC` occurs constantly mid-instruction — so the walk must stay on
    /// instruction boundaries.
    pub fn discover_functions(
        &mut self,
        memory: &MemoryMap,
        disasm: &Disassembler,
        entry_point: u64,
        arch: Architecture,
    ) -> Result<()> {
        // Ensure the entry point is a function, but never overwrite an
        // existing record: on re-analysis this address is an already-known
        // function whose name/calling-convention/frame data (possibly
        // user-edited) must survive.
        if !self.functions.contains_key(&entry_point) {
            self.add_function(Function {
                name: "entry_point".to_string(),
                start_address: entry_point,
                end_address: None,
                calling_convention: CallingConvention::default(),
                stack_frame_size: 0,
            });
        }

        for segment in &memory.segments {
            if !segment.permissions.contains(Permissions::EXECUTE) {
                continue;
            }
            let data = &segment.data;
            let mut offset = 0;
            while offset < data.len() {
                let addr = segment.start + offset as u64;

                self.check_prologue(&data[offset..], addr, arch, disasm.endianness);

                // Advance one instruction so prologues are only matched at
                // instruction starts; fall back to one byte on undecodable
                // data (embedded tables) to try to resynchronize.
                let advance = disasm.decode_length(&data[offset..]).unwrap_or(1);
                offset += advance;
            }
        }
        Ok(())
    }

    /// Check for architecture-specific function prologues and add function if found.
    /// Returns true if a prologue was detected.
    fn check_prologue(
        &mut self,
        data: &[u8],
        addr: u64,
        arch: Architecture,
        order: Endianness,
    ) -> bool {
        match arch {
            Architecture::X86_64 => self.check_x86_64_prologue(data, addr),
            Architecture::X86 => self.check_x86_prologue(data, addr),
            Architecture::Arm => self.check_arm_prologue(data, addr, order),
            Architecture::Arm64 => self.check_arm64_prologue(data, addr, order),
            Architecture::Mips | Architecture::Mips64 => {
                self.check_mips_prologue(data, addr, order)
            }
            Architecture::RiscV32 | Architecture::RiscV64 => self.check_riscv_prologue(data, addr),
        }
    }

    fn check_x86_64_prologue(&mut self, data: &[u8], addr: u64) -> bool {
        // push rbp; mov rbp, rsp (55 48 89 e5)
        if data.len() >= 4
            && data[0] == 0x55
            && data[1] == 0x48
            && data[2] == 0x89
            && data[3] == 0xe5
        {
            self.add_discovered(addr);
            return true;
        }
        // push rbp; mov rbp, rsp with REX prefix variants (48 55 48 89 e5)
        if data.len() >= 5
            && data[0] == 0x48
            && data[1] == 0x55
            && data[2] == 0x48
            && data[3] == 0x89
            && data[4] == 0xe5
        {
            self.add_discovered(addr);
            return true;
        }
        // sub rsp, imm8 (48 83 ec XX) — leaf function prologue
        if data.len() >= 4 && data[0] == 0x48 && data[1] == 0x83 && data[2] == 0xec {
            self.add_discovered(addr);
            return true;
        }
        false
    }

    fn check_x86_prologue(&mut self, data: &[u8], addr: u64) -> bool {
        // push ebp; mov ebp, esp (55 89 e5)
        if data.len() >= 3 && data[0] == 0x55 && data[1] == 0x89 && data[2] == 0xe5 {
            self.add_discovered(addr);
            return true;
        }
        // push ebp; mov ebp, esp (alternate encoding 55 8b ec)
        if data.len() >= 3 && data[0] == 0x55 && data[1] == 0x8b && data[2] == 0xec {
            self.add_discovered(addr);
            return true;
        }
        false
    }

    fn check_arm_prologue(&mut self, data: &[u8], addr: u64, order: Endianness) -> bool {
        if data.len() < 4 {
            return false;
        }
        // ARM mode: push {r11, lr} or push {fp, lr} or STMDB SP!, {..., LR}
        // Encoding: e92d4800 = push {r11, lr}
        // More general: e92dXXXX where bit 14 (LR) is set
        let word = order.read_u32(data);
        // STMDB SP! (push) with LR: 0xe92d???? where register list includes LR (bit 14)
        if (word & 0xFFFF0000) == 0xe92d0000 && (word & (1 << 14)) != 0 {
            self.add_discovered(addr);
            return true;
        }
        // Thumb PUSH {... LR}: b5XX
        if data.len() >= 2 {
            let hw = order.read_u16(data);
            // PUSH with LR: 0xb5xx (bit 8 = LR)
            if (hw & 0xFF00) == 0xb500 {
                self.add_discovered(addr);
                return true;
            }
        }
        false
    }

    fn check_arm64_prologue(&mut self, data: &[u8], addr: u64, order: Endianness) -> bool {
        if data.len() < 4 {
            return false;
        }
        let word = order.read_u32(data);
        // STP X29, X30, [SP, #imm]! (pre-indexed, writeback)
        // Bits 31:22 = 1010100110, imm7 at 21:15, Rt2=x30(14:10), Rn=sp(9:5), Rt=x29(4:0)
        // Mask out imm7 (bits 21:15): mask = 0xFFC0_7FFF
        if (word & 0xFFC0_7FFF) == 0xA980_7BFD {
            self.add_discovered(addr);
            return true;
        }
        // STP X29, X30, [SP, #imm] (signed offset, no writeback)
        // Bits 25:23 = 010 instead of 011
        if (word & 0xFFC0_7FFF) == 0xA900_7BFD {
            self.add_discovered(addr);
            return true;
        }
        false
    }

    fn check_mips_prologue(&mut self, data: &[u8], addr: u64, order: Endianness) -> bool {
        if data.len() < 8 {
            return false;
        }
        // addiu sp, sp, -N followed by sw ra, N(sp).
        if order.read_u32(data) >> 16 == 0x27bd && order.read_u32(&data[4..]) >> 16 == 0xafbf {
            self.add_discovered(addr);
            return true;
        }
        false
    }

    fn check_riscv_prologue(&mut self, data: &[u8], addr: u64) -> bool {
        if data.len() < 4 {
            return false;
        }
        // RISC-V: addi sp, sp, -N (standard prologue)
        // RV32I encoding: imm[11:0] | rs1(sp=2) | funct3(000) | rd(sp=2) | opcode(0010011)
        // Lower 20 bits: rs1=2(5b) | f3=000(3b) | rd=2(5b) | op=0010011(7b)
        // = 00010 | 000 | 00010 | 0010011 = 0x00010113 mask on lower 20 bits
        // Full: negative imm in top 12 bits, so bit 31 should be 1 (negative offset)
        let word = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let mask = 0x000F_FFFF; // lower 20 bits
        let expected = 0x0001_0113; // addi sp, sp, ?
        if (word & mask) == expected && (word & 0x8000_0000) != 0 {
            self.add_discovered(addr);
            return true;
        }
        // Also check compressed: c.addi16sp (opcode 0x6101..0x7FFF range)
        if data.len() >= 2 {
            let hw = u16::from_le_bytes([data[0], data[1]]);
            // c.addi16sp: funct3=011, rd=2, op=01 — bits [15:13]=011, [11:7]=00010, [1:0]=01
            if (hw & 0xEF83) == 0x6101 {
                self.add_discovered(addr);
                return true;
            }
        }
        false
    }

    fn add_discovered(&mut self, addr: u64) {
        if !self.functions.contains_key(&addr) {
            self.add_function(Function {
                name: format!("sub_{:x}", addr),
                start_address: addr,
                end_address: None,
                calling_convention: CallingConvention::default(),
                stack_frame_size: 0,
            });
        }
    }

    /// Recursive descent: discover functions by following call targets from known functions
    /// Walk every known function's code paths, adding direct call targets as
    /// new functions.
    ///
    /// The walk follows both directions of conditional branches and forward
    /// unconditional jumps. Instruction addresses are tracked per function so
    /// a backward jump closes the loop instead of re-walking it — without that
    /// set, one jump loop consumes the whole per-function budget and hides the
    /// calls in every later block. When an exception-table end is known the
    /// walk stops there rather than running into the next function.
    pub fn discover_functions_recursive(
        &mut self,
        memory: &MemoryMap,
        disasm: &Disassembler,
    ) -> Result<()> {
        let mut queue: VecDeque<u64> = self.functions.keys().copied().collect();
        let mut visited: HashSet<u64> = HashSet::new();

        while let Some(func_addr) = queue.pop_front() {
            if !visited.insert(func_addr) {
                continue;
            }
            let func_end = self.functions.get(&func_addr).and_then(|f| f.end_address);

            // Safety bound for functions without a known extent; a walked-set
            // keeps real traversal proportional to the function's size.
            let max_instructions = 50_000;
            let mut instructions_seen = 0u32;
            let mut walked: HashSet<u64> = HashSet::new();
            let mut block_queue: Vec<u64> = vec![func_addr];

            // With a known end the range itself bounds the walk; a single
            // in-function `nop` (compilers emit them for alignment) must not
            // stop it. Without an end, a *run* of padding is the only signal
            // that the walk has left the function.
            let mut padding_run = 0u32;

            'blocks: while let Some(block) = block_queue.pop() {
                let mut addr = block;
                while instructions_seen < max_instructions {
                    if func_end.is_some_and(|end| addr >= end) || !walked.insert(addr) {
                        break;
                    }
                    let Ok(step) =
                        disasm.decode_one(memory, addr, |insn| classify(disasm.arch, insn))
                    else {
                        break;
                    };
                    instructions_seen += 1;

                    // Call targets are new functions.
                    if step.branch == Some(BranchKind::Call)
                        && let Some(target) = step.target
                        && memory.contains_address(target)
                        && !self.functions.contains_key(&target)
                    {
                        self.add_function(Function {
                            name: format!("sub_{:x}", target),
                            start_address: target,
                            end_address: None,
                            calling_convention: CallingConvention::default(),
                            stack_frame_size: 0,
                        });
                        queue.push_back(target);
                    }

                    if step.is_return {
                        break;
                    }
                    if step.is_padding {
                        padding_run += 1;
                        if func_end.is_none() && padding_run >= 2 {
                            break;
                        }
                    } else {
                        padding_run = 0;
                    }

                    if step.branch == Some(BranchKind::Jump) {
                        match step.target.filter(|t| memory.contains_address(*t)) {
                            Some(target) => {
                                addr = target;
                                continue;
                            }
                            None => break,
                        }
                    }

                    if step.branch == Some(BranchKind::Conditional) {
                        if let Some(target) = step.target.filter(|t| memory.contains_address(*t)) {
                            block_queue.push(target);
                        }
                        addr = step.next_address();
                        continue;
                    }

                    addr = step.next_address();
                }
                if instructions_seen >= max_instructions {
                    break 'blocks;
                }
            }
        }

        Ok(())
    }
}

impl FunctionManager {
    /// Detect calling conventions and stack frame sizes for all functions.
    pub fn analyze_calling_conventions(
        &mut self,
        memory: &MemoryMap,
        disasm: &Disassembler,
        arch: Architecture,
        format: BinaryFormat,
    ) {
        let addrs: Vec<u64> = self.functions.keys().copied().collect();
        for addr in addrs {
            let (cc, frame_size) = detect_calling_convention(memory, disasm, arch, format, addr);
            if let Some(func) = self.functions.get_mut(&addr) {
                func.calling_convention = cc;
                func.stack_frame_size = frame_size;
            }
        }
    }
}

/// Detect calling convention and stack frame size for a single function.
fn detect_calling_convention(
    memory: &MemoryMap,
    disasm: &Disassembler,
    arch: Architecture,
    format: BinaryFormat,
    addr: u64,
) -> (CallingConvention, u64) {
    let mut frame_size: u64 = 0;

    // Default convention based on architecture (and OS/ABI for x86-64, where
    // Windows uses the Microsoft x64 convention and everyone else SysV).
    let mut default_cc = match arch {
        Architecture::X86_64 if format == BinaryFormat::Pe => CallingConvention::Win64,
        Architecture::X86_64 => CallingConvention::SysVAmd64,
        Architecture::X86 => CallingConvention::Cdecl,
        Architecture::Arm | Architecture::Arm64 => CallingConvention::ArmAapcs,
        _ => CallingConvention::Unknown,
    };

    // Disassemble the first ~20 instructions of the function to analyze prologue
    let Ok(insns) = disasm.disassemble_range_fast(memory, addr, 100) else {
        return (default_cc, 0);
    };

    let mut ecx_written = false;
    let mut edx_written = false;

    for insn in insns.iter().take(20) {
        let mn = insn.mnemonic.to_lowercase();
        let ops = &insn.op_str;

        if arch == Architecture::X86 {
            // Heuristic for thiscall/fastcall on x86: an *uninitialized read*
            // of ecx (edx) suggests it carries an argument. Writes mark the
            // register as locally initialized, and `push ecx` is the common
            // one-slot stack-reservation idiom, not an argument read.
            if !ecx_written && ops.contains("ecx") && mn != "push" {
                if reg_is_written(&mn, ops, "ecx") {
                    ecx_written = true;
                } else if default_cc == CallingConvention::Cdecl {
                    default_cc = CallingConvention::Thiscall; // Likely thiscall
                }
            }
            if !edx_written && ops.contains("edx") && mn != "push" {
                if reg_is_written(&mn, ops, "edx") {
                    edx_written = true;
                } else if default_cc == CallingConvention::Thiscall {
                    default_cc = CallingConvention::Fastcall; // Both ecx and edx used
                }
            }
        }

        // Detect stack frame allocation: sub rsp/esp, N
        if mn == "sub" {
            let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
            if parts.len() == 2 {
                let reg = parts[0].to_lowercase();
                if reg == "rsp" || reg == "esp" || reg == "sp" {
                    let val_str = parts[1]
                        .trim()
                        .trim_start_matches("0x")
                        .trim_start_matches("0X");
                    if let Ok(val) = u64::from_str_radix(val_str, 16) {
                        frame_size = val;
                    } else if let Ok(val) = parts[1].trim().parse::<u64>() {
                        frame_size = val;
                    }
                }
            }
        }

        // ARM64: stp with sp decrement
        if mn == "stp"
            && ops.contains("sp")
            && let Some(start) = ops.find('#')
        {
            let num_str = &ops[start + 1..];
            let num_str = num_str
                .trim_start_matches('-')
                .split(']')
                .next()
                .unwrap_or("");
            if let Ok(val) = num_str.parse::<u64>() {
                frame_size = val;
            }
        }

        // Stop at first call or branch — we only care about the prologue
        if mn == "call" || mn == "bl" || mn == "ret" {
            break;
        }
    }

    // x86 stack-cleanup convention: a `ret <imm>` means the callee pops the
    // arguments (the stdcall family); a bare `ret` leaves cleanup to the caller
    // (cdecl). The register heuristic above already promotes ecx/edx-passing
    // functions to thiscall/fastcall, so only refine the plain cdecl default.
    if arch == Architecture::X86 && default_cc == CallingConvention::Cdecl {
        // Only the *first* return can belong to this function: the window is
        // a flat 100-byte decode that may run into the next function, whose
        // `ret imm` must not reclassify this one.
        let callee_cleanup = insns
            .iter()
            .find(|insn| {
                let mn = insn.mnemonic.to_lowercase();
                mn == "ret" || mn == "retn"
            })
            .is_some_and(|insn| !insn.op_str.trim().is_empty());
        if callee_cleanup {
            default_cc = CallingConvention::Stdcall;
        }
    }

    (default_cc, frame_size)
}

/// Whether this instruction writes `reg` without reading it: a plain move
/// into it, an address materialization, a pop, or the xor/sub zeroing idiom.
fn reg_is_written(mn: &str, ops: &str, reg: &str) -> bool {
    let dest_first = ops.trim_start().starts_with(&format!("{},", reg));
    match mn {
        "mov" | "lea" | "movzx" | "movsx" => dest_first,
        "pop" => ops.trim() == reg,
        // `xor ecx, ecx` / `sub ecx, ecx` zero the register.
        "xor" | "sub" => ops.split(',').map(str::trim).all(|o| o == reg),
        _ => false,
    }
}

/// The facts the descent walkers need about one instruction. Classification
/// happens while the borrowed decode is still in scope, so the walk never
/// allocates a per-instruction `Instruction`.
#[derive(Debug, Clone, Copy)]
struct Step {
    address: u64,
    length: u64,
    target: Option<u64>,
    branch: Option<BranchKind>,
    is_return: bool,
    is_padding: bool,
}

impl Step {
    fn next_address(&self) -> u64 {
        self.address + self.length
    }
}

fn classify(arch: Architecture, insn: crate::disasm::InstructionRef<'_>) -> Step {
    let mnemonic = crate::disasm::lower_text(insn.mnemonic);
    let (kind, target) =
        if let Some(branch) = direct_branch(arch, insn.address, &mnemonic, insn.op_str) {
            (Some(branch.kind), branch.target)
        } else {
            let kind = if is_call_mnemonic(&mnemonic) {
                Some(BranchKind::Call)
            } else if mnemonic == "jmp" || mnemonic == "b" {
                Some(BranchKind::Jump)
            } else if is_conditional_branch(&mnemonic) {
                Some(BranchKind::Conditional)
            } else {
                None
            };
            (kind, parse_target(insn.op_str))
        };
    Step {
        address: insn.address,
        length: insn.bytes.len() as u64,
        target,
        branch: kind,
        is_return: mnemonic == "ret" || mnemonic == "retn" || mnemonic == "bx",
        is_padding: is_padding(insn.mnemonic, insn.bytes),
    }
}

fn is_call_mnemonic(mnemonic: &str) -> bool {
    matches!(mnemonic, "call" | "bl" | "blr" | "jal")
}

fn parse_target(op_str: &str) -> Option<u64> {
    let cleaned = op_str
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches('#')
        .trim_start_matches("0x")
        .trim_start_matches("loc_");
    u64::from_str_radix(cleaned, 16).ok()
}

fn is_conditional_branch(mnemonic: &str) -> bool {
    // x86 conditional jumps
    if mnemonic.starts_with('j') && mnemonic != "jmp" {
        return true;
    }
    // ARM conditional branches
    if mnemonic.starts_with("b.")
        || (mnemonic.starts_with('b')
            && mnemonic.len() > 1
            && mnemonic != "bl"
            && mnemonic != "blr"
            && mnemonic != "bx")
    {
        return true;
    }
    // MIPS branches
    matches!(mnemonic, "beq" | "bne" | "bgtz" | "blez" | "bltz" | "bgez")
}

fn is_padding(mnemonic: &str, bytes: &[u8]) -> bool {
    let mn = crate::disasm::lower_text(mnemonic);
    // x86 NOP
    if mn == "nop" {
        return true;
    }
    // x86 INT3 (0xCC)
    if bytes == [0xCC] {
        return true;
    }
    // Multi-byte NOP (0x66 0x90)
    if bytes.len() >= 2 && bytes[0] == 0x66 && bytes[1] == 0x90 {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prologue_matching_respects_image_order() {
        let mut functions = FunctionManager::default();
        for (arch, bytes) in [
            (
                Architecture::Mips,
                [0x27, 0xbd, 0xff, 0xe0, 0xaf, 0xbf, 0x00, 0x1c],
            ),
            (Architecture::Arm, [0xe9, 0x2d, 0x48, 0, 0, 0, 0, 0]),
        ] {
            assert!(!functions.check_prologue(&bytes, 16, arch, Endianness::Little));
            assert!(functions.check_prologue(&bytes, 16, arch, Endianness::Big));
        }
    }

    #[test]
    fn test_calling_convention_display() {
        assert_eq!(CallingConvention::Unknown.to_string(), "unknown");
        assert_eq!(CallingConvention::Cdecl.to_string(), "cdecl");
        assert_eq!(CallingConvention::Stdcall.to_string(), "stdcall");
        assert_eq!(CallingConvention::Fastcall.to_string(), "fastcall");
        assert_eq!(CallingConvention::Thiscall.to_string(), "thiscall");
        assert_eq!(CallingConvention::SysVAmd64.to_string(), "sysv_amd64");
        assert_eq!(CallingConvention::Win64.to_string(), "win64");
        assert_eq!(CallingConvention::ArmAapcs.to_string(), "arm_aapcs");
    }

    fn detected_cc(code: &[u8], arch: Architecture) -> CallingConvention {
        use crate::memory::MemorySegment;
        // detect_calling_convention reads a fixed 100-byte window, so pad past it.
        let mut data = code.to_vec();
        data.resize(128, 0x00);
        let mut map = MemoryMap::default();
        map.add_segment(MemorySegment {
            name: "code".to_string(),
            start: 0x1000,
            size: data.len() as u64,
            data,
            permissions: Permissions::READ | Permissions::EXECUTE,
        })
        .unwrap();
        let disasm = Disassembler::new(arch).unwrap();
        // Format only affects the x86-64 default; irrelevant for these x86 tests.
        detect_calling_convention(&map, &disasm, arch, BinaryFormat::Elf, 0x1000).0
    }

    #[test]
    fn x86_64_default_is_win64_on_pe_and_sysv_elsewhere() {
        use crate::memory::MemorySegment;
        // A bare `ret` so the prologue scan finds no register hints.
        let make = |format: BinaryFormat| {
            let mut data = vec![0xC3u8];
            data.resize(128, 0x00);
            let mut map = MemoryMap::default();
            map.add_segment(MemorySegment {
                name: "code".to_string(),
                start: 0x1000,
                size: data.len() as u64,
                data,
                permissions: Permissions::READ | Permissions::EXECUTE,
            })
            .unwrap();
            let disasm = Disassembler::new(Architecture::X86_64).unwrap();
            detect_calling_convention(&map, &disasm, Architecture::X86_64, format, 0x1000).0
        };
        assert_eq!(make(BinaryFormat::Pe), CallingConvention::Win64);
        assert_eq!(make(BinaryFormat::Elf), CallingConvention::SysVAmd64);
    }

    #[test]
    fn x86_ret_imm_detected_as_stdcall() {
        // `ret 8` (C2 08 00): callee pops the arguments → stdcall.
        assert_eq!(
            detected_cc(&[0xC2, 0x08, 0x00], Architecture::X86),
            CallingConvention::Stdcall
        );
    }

    /// The 100-byte detection window can run past this function into the
    /// next one; a neighbor's `ret imm` must not reclassify this function.
    #[test]
    fn x86_neighbor_ret_imm_does_not_make_stdcall() {
        // This function: bare `ret` (C3). Next function: `ret 8` (C2 08 00).
        assert_eq!(
            detected_cc(&[0xC3, 0xC2, 0x08, 0x00], Architecture::X86),
            CallingConvention::Cdecl
        );
    }

    /// `push ecx` is the common one-slot stack-reservation idiom, not an
    /// argument read — it must not classify the function as thiscall.
    #[test]
    fn x86_push_ecx_is_not_thiscall() {
        // push ecx (51); ret (C3)
        assert_eq!(
            detected_cc(&[0x51, 0xC3], Architecture::X86),
            CallingConvention::Cdecl
        );
    }

    /// A genuine uninitialized read of ecx still classifies as thiscall.
    #[test]
    fn x86_reading_ecx_is_thiscall() {
        // mov eax, ecx (89 C8); ret (C3)
        assert_eq!(
            detected_cc(&[0x89, 0xC8, 0xC3], Architecture::X86),
            CallingConvention::Thiscall
        );
    }

    /// Re-running discovery must not overwrite an existing (possibly
    /// user-renamed) function at the entry point with a fresh stub.
    #[test]
    fn rediscovery_preserves_existing_entry_function() {
        let mut mgr = FunctionManager::default();
        let memory = MemoryMap::default();
        let disasm = Disassembler::new(Architecture::X86_64).unwrap();
        mgr.discover_functions(&memory, &disasm, 0x1000, Architecture::X86_64)
            .unwrap();
        mgr.functions.get_mut(&0x1000).unwrap().name = "main".to_string();
        mgr.functions.get_mut(&0x1000).unwrap().calling_convention = CallingConvention::SysVAmd64;
        mgr.discover_functions(&memory, &disasm, 0x1000, Architecture::X86_64)
            .unwrap();
        let f = mgr.functions.get(&0x1000).unwrap();
        assert_eq!(f.name, "main", "re-analysis must keep the user's rename");
        assert_eq!(f.calling_convention, CallingConvention::SysVAmd64);
    }

    #[test]
    fn x86_plain_ret_stays_cdecl() {
        // `ret` (C3): caller cleans the stack → cdecl.
        assert_eq!(
            detected_cc(&[0xC3], Architecture::X86),
            CallingConvention::Cdecl
        );
    }

    /// Prologue bytes embedded mid-instruction must not create a function.
    #[test]
    fn prologue_scan_only_matches_instruction_starts() {
        use crate::memory::MemorySegment;
        // 0x1000: mov eax, 0xEC8348 — contains `48 83 EC` starting at 0x1001,
        // mid-instruction. 0x1005 is the only real prologue.
        let code = [0xB8, 0x48, 0x83, 0xEC, 0x00, 0x55, 0x48, 0x89, 0xE5, 0xC3];
        let mut map = MemoryMap::default();
        map.add_segment(MemorySegment {
            name: ".text".to_string(),
            start: 0x1000,
            size: code.len() as u64,
            data: code.to_vec(),
            permissions: Permissions::READ | Permissions::EXECUTE,
        })
        .unwrap();

        let mut mgr = FunctionManager::default();
        let disasm = Disassembler::new(Architecture::X86_64).unwrap();
        mgr.discover_functions(&map, &disasm, 0x1005, Architecture::X86_64)
            .unwrap();

        assert!(mgr.functions.contains_key(&0x1005));
        assert!(
            !mgr.functions.contains_key(&0x1001),
            "mid-instruction prologue bytes must not start a function"
        );
        assert_eq!(mgr.functions.len(), 1);
    }

    fn runtime_function(start: u64, end: u64) -> RuntimeFunction {
        RuntimeFunction {
            start,
            end,
            unwind_info: 0,
        }
    }

    #[test]
    fn runtime_functions_add_missing_starts_and_size_existing() {
        let mut mgr = FunctionManager::default();
        mgr.add_function(Function {
            name: "sub_1000".to_string(),
            start_address: 0x1000,
            end_address: None,
            calling_convention: CallingConvention::default(),
            stack_frame_size: 0,
        });

        let stats = mgr.apply_runtime_functions(&[
            runtime_function(0x1000, 0x1040),
            runtime_function(0x1100, 0x1110),
        ]);

        assert_eq!(stats.entries, 2);
        assert_eq!(stats.added, 1);
        assert_eq!(stats.sized, 1);
        assert_eq!(stats.removed, 0);
        assert_eq!(mgr.functions[&0x1000].end_address, Some(0x1040));
        assert_eq!(mgr.functions[&0x1100].end_address, Some(0x1110));
        assert_eq!(mgr.functions[&0x1100].name, "sub_1100");
    }

    #[test]
    fn runtime_functions_keep_existing_end_from_symbols() {
        let mut mgr = FunctionManager::default();
        mgr.add_function(Function {
            name: "from_pdb".to_string(),
            start_address: 0x1000,
            end_address: Some(0x1030),
            calling_convention: CallingConvention::default(),
            stack_frame_size: 0,
        });
        mgr.apply_runtime_functions(&[runtime_function(0x1000, 0x1040)]);
        assert_eq!(mgr.functions[&0x1000].end_address, Some(0x1030));
        assert_eq!(mgr.functions[&0x1000].name, "from_pdb");
    }

    #[test]
    fn runtime_functions_drop_starts_inside_real_functions() {
        let mut mgr = FunctionManager::default();
        for (addr, name) in [
            (0x1000, "sub_1000"),
            (0x1001, "sub_1001"),
            (0x1020, "sub_1020"),
        ] {
            mgr.add_function(Function {
                name: name.to_string(),
                start_address: addr,
                end_address: None,
                calling_convention: CallingConvention::default(),
                stack_frame_size: 0,
            });
        }

        let stats = mgr.apply_runtime_functions(&[runtime_function(0x1000, 0x1040)]);

        assert_eq!(stats.removed, 2, "mid-instruction starts must be dropped");
        assert!(mgr.functions.contains_key(&0x1000));
        assert!(!mgr.functions.contains_key(&0x1001));
        assert!(!mgr.functions.contains_key(&0x1020));
    }

    /// A function starting exactly at an entry boundary is real, and one in a
    /// gap between entries is a leaf function the table does not describe —
    /// both must survive pruning.
    #[test]
    fn runtime_functions_keep_boundary_and_gap_starts() {
        let mut mgr = FunctionManager::default();
        for addr in [0x1040u64, 0x1200] {
            mgr.add_function(Function {
                name: format!("sub_{addr:x}"),
                start_address: addr,
                end_address: None,
                calling_convention: CallingConvention::default(),
                stack_frame_size: 0,
            });
        }

        let stats = mgr.apply_runtime_functions(&[runtime_function(0x1000, 0x1040)]);

        assert_eq!(stats.removed, 0);
        assert!(mgr.functions.contains_key(&0x1040));
        assert!(mgr.functions.contains_key(&0x1200));
    }

    /// Descent must reach calls in branch-target blocks even when the linear
    /// fallthrough hits a self-loop first, and even when the target block is
    /// longer than the old 1000-instruction path cap.
    #[test]
    fn descent_finds_calls_past_self_loop_and_long_block() {
        // Fill with `inc eax` (FF C0), not nops: nops would be padding.
        let mut code = vec![0u8; 0x2002];
        for chunk in code.as_chunks_mut::<2>().0 {
            chunk.copy_from_slice(&[0xFF, 0xC0]);
        }
        let mut put = |addr: u64, bytes: &[u8]| {
            let off = (addr - 0x1000) as usize;
            code[off..off + bytes.len()].copy_from_slice(bytes);
        };
        // 0x1000: test eax, eax; je 0x2000; 0x1008: jmp 0x1008 (self-loop).
        put(0x1000, &[0x85, 0xC0]);
        put(0x1002, &[0x0F, 0x84, 0xF8, 0x0F, 0x00, 0x00]);
        put(0x1008, &[0xEB, 0xFE]);
        // 0x2800 (after 0x1000 filler bytes = 2048 instructions): call 0x3000; ret.
        put(0x2800, &[0xE8, 0xFB, 0x07, 0x00, 0x00]);
        put(0x2805, &[0xC3]);
        put(0x3000, &[0xC3]);

        use crate::memory::MemorySegment;
        let mut map = MemoryMap::default();
        map.add_segment(MemorySegment {
            name: ".text".to_string(),
            start: 0x1000,
            size: code.len() as u64,
            data: code,
            permissions: Permissions::READ | Permissions::EXECUTE,
        })
        .unwrap();

        let mut mgr = FunctionManager::default();
        mgr.add_function(Function {
            name: "sub_1000".to_string(),
            start_address: 0x1000,
            end_address: None,
            calling_convention: CallingConvention::default(),
            stack_frame_size: 0,
        });

        let disasm = Disassembler::new(Architecture::X86_64).unwrap();
        mgr.discover_functions_recursive(&map, &disasm).unwrap();

        assert!(
            mgr.functions.contains_key(&0x3000),
            "call past the self-loop and long block must be discovered"
        );
    }

    /// A single in-function `nop` (compilers emit them for alignment) must not
    /// stop the walk; a run of padding still ends a function without known end.
    #[test]
    fn descent_walks_through_single_nop_but_stops_at_padding_run() {
        use crate::memory::MemorySegment;

        let mut code = vec![0u8; 0x1400];
        // 0x1000: call 0x2000; 0x1005: nop; 0x1006: call 0x2100;
        // 0x100B: nop; 0x100C: nop (a run); 0x100D: call 0x2200 (decoy); ret.
        code[0x00..0x05].copy_from_slice(&[0xE8, 0xFB, 0x0F, 0x00, 0x00]);
        code[0x05] = 0x90;
        code[0x06..0x0B].copy_from_slice(&[0xE8, 0xF5, 0x10, 0x00, 0x00]);
        code[0x0B] = 0x90;
        code[0x0C] = 0x90;
        code[0x0D..0x12].copy_from_slice(&[0xE8, 0xEE, 0x11, 0x00, 0x00]);
        code[0x12] = 0xC3;
        // Callee stubs.
        code[0x1000] = 0xC3; // 0x2000
        code[0x1100] = 0xC3; // 0x2100
        code[0x1200] = 0xC3; // 0x2200

        let mut map = MemoryMap::default();
        map.add_segment(MemorySegment {
            name: ".text".to_string(),
            start: 0x1000,
            size: code.len() as u64,
            data: code,
            permissions: Permissions::READ | Permissions::EXECUTE,
        })
        .unwrap();

        let mut mgr = FunctionManager::default();
        mgr.add_function(Function {
            name: "sub_1000".to_string(),
            start_address: 0x1000,
            end_address: None,
            calling_convention: CallingConvention::default(),
            stack_frame_size: 0,
        });

        let disasm = Disassembler::new(Architecture::X86_64).unwrap();
        mgr.discover_functions_recursive(&map, &disasm).unwrap();

        assert!(
            mgr.functions.contains_key(&0x2000),
            "call before the nop must be discovered"
        );
        assert!(
            mgr.functions.contains_key(&0x2100),
            "the walk must continue through a single nop"
        );
        assert!(
            !mgr.functions.contains_key(&0x2200),
            "a padding run must stop a function without a known end"
        );
    }

    /// A known function end bounds the walk: bytes past it are not code.
    #[test]
    fn descent_stops_at_known_function_end() {
        use crate::memory::MemorySegment;

        // 0x1000..0x1010: filler `inc eax` (the function). At 0x1010, just past
        // the end, a `call 0x1200` sits in what is really the next function.
        let mut code = vec![0u8; 0x300];
        for chunk in code.as_chunks_mut::<2>().0 {
            chunk.copy_from_slice(&[0xFF, 0xC0]);
        }
        code[0x10..0x15].copy_from_slice(&[0xE8, 0xEB, 0x01, 0x00, 0x00]);
        code[0x15] = 0xC3;
        code[0x200] = 0xC3;

        let mut map = MemoryMap::default();
        map.add_segment(MemorySegment {
            name: ".text".to_string(),
            start: 0x1000,
            size: code.len() as u64,
            data: code,
            permissions: Permissions::READ | Permissions::EXECUTE,
        })
        .unwrap();

        let make_mgr = |end: Option<u64>| {
            let mut mgr = FunctionManager::default();
            mgr.add_function(Function {
                name: "sub_1000".to_string(),
                start_address: 0x1000,
                end_address: end,
                calling_convention: CallingConvention::default(),
                stack_frame_size: 0,
            });
            mgr
        };

        let disasm = Disassembler::new(Architecture::X86_64).unwrap();

        let mut bounded = make_mgr(Some(0x1010));
        bounded.discover_functions_recursive(&map, &disasm).unwrap();
        assert!(
            !bounded.functions.contains_key(&0x1200),
            "walk must stop at the known function end"
        );

        let mut unbounded = make_mgr(None);
        unbounded
            .discover_functions_recursive(&map, &disasm)
            .unwrap();
        assert!(
            unbounded.functions.contains_key(&0x1200),
            "without an end the walk falls through, as before"
        );
    }
}
