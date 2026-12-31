# Analysis pipeline

Analysis turns a file on disk into a project: a memory map, a function set, cross-references,
strings, constants, and type information. The pipeline is the same in the GUI, CLI, and MCP
server; only the surrounding I/O differs.

## Stages

The pipeline runs these stages in order, skipping any disabled by the current configuration:

1. **Load the binary.** Detect the container, map segments, extract symbols, imports, exports,
   libraries, and any debug-directory path.
2. **Discover functions.** Seed from the entry point, symbols, and exported functions, then apply
   prologue heuristics. For x86-64 PE images, `.pdata` exception tables supply authoritative
   function starts and ends and remove prologue false positives.
3. **Recursive descent.** Follow direct call targets and known branches to discover reachable
   functions, including import thunks.
4. **Calling conventions and frame sizes.** Analyze each function to assign a convention and stack
   frame size. The ABI is format-aware: x86-64 PE uses the Microsoft x64 convention, other
   x86-64 targets use SysV.
5. **Strings.** Scan mapped memory for ASCII and UTF-16 strings, skipping executable segments by
   default. Mach-O `__cstring` sections inside `__TEXT` are still scanned, because that is where
   Mach-O keeps literal strings.
6. **Cross-references.** One pass over code and data records call, jump, data-read, data-write, and
   string references. Scanning strings first lets the same pass resolve string references.
7. **Constants.** Recognize known tables and constant patterns (for example CRC32 tables and AES
   S-boxes).
8. **VTables.** Find arrays of code pointers, link them to known class definitions, and record the
   virtual methods they contain.
9. **Debug information.** Extract DWARF from the binary. For PE, also look for a sibling PDB named
   by the debug directory or by a same-stem `.pdb`. Debug info adds names, types, locals, and
   source lines.
10. **Type propagation.** Use register copies, memory transfers, resolved calls, debug information and type libraries to
    [infer return and parameter types across calls](il-and-decompiler.md#types-across-calls).
    Reanalysis replaces previous inferences when the evidence changes.
11. **Analysis passes.** Run registered passes such as suspicious-name detection and struct
    inference. When reanalysis runs both passes, field evidence is refreshed before
    propagating [reviewed structure types](il-and-decompiler.md#recover-and-edit-a-structure).
12. **Done.** The GUI also stores a triage report captured from the original bytes.

Control-flow graphs are built on demand for the selected function rather than for every function
up front. The GUI builds or refreshes a CFG when navigation changes; the MCP `get_cfg` tool builds
one per request.

## Analysis modes

| Mode | Behavior |
|---|---|
| Quick triage | Discover functions and scan strings/constants; skip recursive descent, xrefs, vtables, debug info, and type propagation |
| Normal | All stages enabled |
| Deep | Currently the same configuration as Normal |
| Custom | Chosen per stage in **View → Re-Analyze…** |

**Re-Analyze** re-runs selected stages against an open project. Use it after opening with quick
triage, after loading a PDB, or when a code change means a stale analysis should be refreshed.

## What discovery can and cannot see

Function discovery is evidence-driven:

- Direct calls, entry points, exports, symbols, exception tables, and prologue shapes are strong
  evidence.
- Indirect calls and computed jumps are resolved only when a switch table or vtable pattern is
  recognized. An unresolved indirect target is not followed.
- Recursive descent only reaches code reachable from known roots. Code that is never called
  directly and never appears in a symbol table can remain undiscovered.

Those limits are intentional: guessing broadly produces false functions that pollute xrefs and
decompilation. When a function is missing, navigate to its address directly or add a symbol.

## AArch64 branch references

The reference scan records the instruction address and its direct destination in both
the incoming and outgoing indexes. The call graph uses only call references.

| Instruction | Reference | Control flow inside the caller |
| --- | --- | --- |
| [`BL`](https://www.scs.stanford.edu/~zyedidia/arm64/bl.html) | Call | Continue at the instruction after the call |
| [`B`](https://www.scs.stanford.edu/~zyedidia/arm64/b_uncond.html) | Jump | Follow the target |
| [`B.cond`](https://www.scs.stanford.edu/~zyedidia/arm64/b_cond.html) | Jump | Follow both paths, except for the always conditions `AL` and `NV` |
| `CBZ`, `CBNZ`, `TBZ`, `TBNZ` | Jump | Follow the target and the fallthrough path |

The scanner checks the signed displacement and instruction alignment. A direct reference
can point outside mapped memory. Navigation previews require a mapped destination.
Indirect `BR` and `BLR` operands alone give no fixed destination.

For a project saved before direct branch references were supported, rerun analysis with
cross-reference scanning enabled and save the project to refresh the stored indexes.

## AArch64 literal loads

A literal load reads a constant pool entry directly. It needs no preceding
`ADR` or `ADRP`. For example, an `LDR` at `0x1004` with a displacement of
`0x2124` bytes reads from `0x3128`. The scanner adds the signed 19-bit
offset, scaled by four, to the address of the load. It records a `DataRead`
only when the entire entry is mapped and backed by bytes.

| Instruction | Bytes read |
| --- | ---: |
| [`LDR Wt`](https://www.scs.stanford.edu/~zyedidia/arm64/ldr_lit_gen.html) or [`LDR St`](https://www.scs.stanford.edu/~zyedidia/arm64/ldr_lit_fpsimd.html) | 4 |
| [`LDRSW Xt`](https://www.scs.stanford.edu/~zyedidia/arm64/ldrsw_lit.html) | 4, sign-extended to 64 bits |
| `LDR Xt` or `LDR Dt` | 8 |
| `LDR Qt` | 16 |

The reference points to the entry itself. The scanner does not follow a
pointer stored there. A load into W9 or X9 invalidates a tracked address
in X9. Loading S9, D9 or Q9 leaves X9 intact. A prefetch hint creates no
read reference.

The decompiler preserves the bit pattern of single- and double-precision
literals. A declared global of the matching floating-point type can be
used directly.

## AArch64 128-bit transfers

The decompiler represents a Q register as a 16-byte `sleuthre_vec128` value.
For example, `ldr q1, [x0]` followed by `str q1, [x1]` produces a load
into a temporary followed by a store of that temporary. Each helper uses
`memcpy` to transfer exactly 16 bytes. This preserves the original bytes
even when the addresses are unaligned or the source and destination overlap.
A paired load or store transfers two separate 16-byte values.

[`MOV Vd.16B, Vn.16B`](https://www.scs.stanford.edu/~zyedidia/arm64/mov_orr_advsimd_reg.html)
copies all 16 bytes between Q registers. The equivalent `ORR` uses the
same register for both sources. For example, after `mov v2.16b, v1.16b`,
a new load into Q1 leaves Q2 unchanged. A subsequent `str q2, [x0]`
writes the original bytes. The copy itself creates no memory reference.

`MOV Vd.8B, Vn.8B` copies the low 64 bits and clears the high 64 bits,
even when the source and destination are the same register. For a later
`STR Qd`, the generated C keeps the first eight bytes on little-endian
targets and the last eight on big-endian targets. The other eight bytes
are zero. A move between individual lanes has different semantics.

[`MOVI Vd.16B, #imm`](https://www.scs.stanford.edu/~zyedidia/arm64/movi_advsimd.html)
fills all 16 bytes of Qd with the same unsigned byte. For example,
`movi v1.16b, #0xa5` becomes `q1 = sleuthre_splat_u8(0xa5);`. A subsequent
`str q1, [x0]` writes sixteen copies of `0xa5` in either byte order.

`MOVI Vd.8B, #imm` fills the low eight bytes and clears the high eight,
even when Qd previously held a nonzero value. After `movi v1.8b, #0xa5`,
`str q1, [x0]` writes eight copies of `0xa5` followed by eight zeros on
little-endian targets. The two halves appear in reverse order on big-endian
targets. Neither form of the fill reads memory or the previous value of Qd.

[`EOR` with identical vector sources](https://www.scs.stanford.edu/~zyedidia/arm64/eor_advsimd.html)
clears all 16 bytes of Qd in both byte arrangements. For example,
`eor v0.8b, v1.8b, v1.8b` sets Q0 to zero and leaves Q1 unchanged.
The decompiler emits `sleuthre_splat_u8(0x00)` without adding a parameter
for Q1.

With different sources, `eor v0.16b, v1.16b, v0.16b` becomes
`q0 = sleuthre_xor_v128(q1, q0);`. The helper takes both inputs by value,
so writing the result preserves the original operand values during the XOR.
The `.8B` form keeps the low eight result bytes and clears the high eight
using the project's byte order. Inferred Q0 through Q7 parameters follow
register order even when the instruction reads Q1 first.

The same rules apply to register forms of [`AND`](https://www.scs.stanford.edu/~zyedidia/arm64/and_advsimd.html),
[`ORR`](https://www.scs.stanford.edu/~zyedidia/arm64/orr_advsimd_reg.html)
and [`BIC`](https://www.scs.stanford.edu/~zyedidia/arm64/bic_advsimd_reg.html).
For each byte, `BIC` computes `left & ~right`. For example, clearing
the bits of `0xf0` selected by `0xaa` produces `0x50`. When the two
sources are identical, `AND` and `ORR` copy the selected bytes and
`BIC` clears the register. The `.8B` forms always clear the high half.

Vector [`NOT`](https://www.scs.stanford.edu/~zyedidia/arm64/not_advsimd.html)
and its [`MVN` alias](https://www.scs.stanford.edu/~zyedidia/arm64/mvn_not_advsimd.html)
invert each selected byte. [`ORN`](https://www.scs.stanford.edu/~zyedidia/arm64/orn_advsimd.html)
computes `left | ~right`. For example, `orn v0.8b, v1.8b, v1.8b`
sets the low eight bytes of Q0 to `0xff` and clears the high eight.
Since this result is independent of Q1, the instruction alone does
not add Q1 to the function's parameters.

Three bit-selection instructions read the old destination before writing it.
The generated C uses `sleuthre_bit_select_v128(mask, if_set, if_clear)`.
For each bit, a one in the mask selects the bit from `if_set` and a zero
selects the bit from `if_clear`.

| Instruction | Mask | If set | If clear |
| --- | --- | --- | --- |
| [`BSL Vd, Vn, Vm`](https://www.scs.stanford.edu/~zyedidia/arm64/bsl_advsimd.html) | Old Vd | Vn | Vm |
| [`BIT Vd, Vn, Vm`](https://www.scs.stanford.edu/~zyedidia/arm64/bit_advsimd.html) | Vm | Vn | Old Vd |
| [`BIF Vd, Vn, Vm`](https://www.scs.stanford.edu/~zyedidia/arm64/bif_advsimd.html) | Vm | Old Vd | Vn |

When both choices use the same register, the decompiler drops the mask
and emits a copy. If the mask is also one of two different choices, the
operation reduces to OR or AND. Even a self-copy in the `.8B` form clears
the high eight bytes.

Vector [`ADD`](https://www.scs.stanford.edu/~zyedidia/arm64/add_advsimd.html)
and [`SUB`](https://www.scs.stanford.edu/~zyedidia/arm64/sub_advsimd.html)
operate on each byte independently in the `.8B` and `.16B` arrangements.
The helpers `sleuthre_add_u8_v128` and `sleuthre_sub_u8_v128` wrap results
modulo 256. For example, `0xff + 1` yields zero and `0 - 1` yields `0xff`
without affecting the next byte. Adding a vector to itself doubles each
byte. Subtracting it from itself clears Qd and needs no input parameter.

Vector [`MUL`](https://www.scs.stanford.edu/~zyedidia/arm64/mul_advsimd_vec.html)
keeps the low eight bits of each byte product. Using the same source
twice squares each byte, so `0xff * 0xff` yields `0x01`.
[`NEG`](https://www.scs.stanford.edu/~zyedidia/arm64/neg_advsimd.html)
subtracts each byte from zero modulo 256. It maps `0x01` to `0xff`
and leaves `0x80` unchanged. The generated C helpers
`sleuthre_mul_u8_v128` and `sleuthre_neg_u8_v128` use unsigned arithmetic.

[`MLA`](https://www.scs.stanford.edu/~zyedidia/arm64/mla_advsimd_vec.html)
and [`MLS`](https://www.scs.stanford.edu/~zyedidia/arm64/mls_advsimd_vec.html)
use the old destination as the accumulator. The generated helpers
`sleuthre_mla_u8_v128` and `sleuthre_mls_u8_v128` take the accumulator
first, followed by the two factors. Each byte wraps modulo 256.
For example, `mls v0.8b, v1.8b, v0.8b` computes `old_q0 - q1 * old_q0`
in each low byte. If the incoming bytes are 3 in Q0 and 5 in Q1, the
result is 244.

These byte arithmetic instructions clear the high eight bytes in the
`.8B` form. A write to V9 leaves a page address in X9 available to later
loads and stores.

Byte-vector minimum and maximum select one original byte per lane.
[`SMIN`](https://www.scs.stanford.edu/~zyedidia/arm64/smin_advsimd.html)
and [`SMAX`](https://www.scs.stanford.edu/~zyedidia/arm64/smax_advsimd.html)
compare signed values. [`UMIN`](https://www.scs.stanford.edu/~zyedidia/arm64/umin_advsimd.html)
and [`UMAX`](https://www.scs.stanford.edu/~zyedidia/arm64/umax_advsimd.html)
compare unsigned values. For example, `0x80` represents −128 when signed
and 128 when unsigned. Given `0x80` and `0x7f`, the signed minimum is
`0x80` and the unsigned minimum is `0x7f`. The signed helpers flip bit 7
for the comparison only. Identical sources reduce to a copy, which still
clears the upper half in the `.8B` form.

Byte comparisons produce a mask. Each true lane contains `0xff` and each
false lane contains `0x00`. The `.8B` form clears the high eight bytes.
For example, comparing `0xff` with `0x01` yields `0x00` with `CMGT`
and `0xff` with `CMHI`. A subsequent `BSL` can use the mask to select
whole bytes.

| Instruction | Comparison | Second input |
| --- | --- | --- |
| [`CMEQ`](https://www.scs.stanford.edu/~zyedidia/arm64/cmeq_advsimd_reg.html) | Equal | Register or [zero](https://www.scs.stanford.edu/~zyedidia/arm64/cmeq_advsimd_zero.html) |
| [`CMGT`](https://www.scs.stanford.edu/~zyedidia/arm64/cmgt_advsimd_reg.html) | Signed greater than | Register or [zero](https://www.scs.stanford.edu/~zyedidia/arm64/cmgt_advsimd_zero.html) |
| [`CMGE`](https://www.scs.stanford.edu/~zyedidia/arm64/cmge_advsimd_reg.html) | Signed greater than or equal | Register or [zero](https://www.scs.stanford.edu/~zyedidia/arm64/cmge_advsimd_zero.html) |
| `CMLT` | Signed less than | Zero |
| `CMLE` | Signed less than or equal | Zero |
| [`CMHI`](https://www.scs.stanford.edu/~zyedidia/arm64/cmhi_advsimd.html) | Unsigned greater than | Register |
| [`CMHS`](https://www.scs.stanford.edu/~zyedidia/arm64/cmhs_advsimd.html) | Unsigned greater than or equal | Register |

When both inputs name the same register, the result is constant.
`CMGT` and `CMHI` clear all bytes. `CMEQ`, `CMGE`, and `CMHS` set every
active byte to `0xff`. The comparison alone adds no input parameter.

With GCC or Clang, the generated C uses a native byte vector for the
[AArch64 short-vector calling convention](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#short-vectors).
The fallback for other compilers is a 16-byte struct for copying data.
Its calling convention can differ from a native vector's.

For a leaf function without a known signature, the decompiler treats Q0
as a possible vector return when the final operation loads Q0 or writes
it with one of the byte-vector operations above. It also recognizes a
single forward conditional branch when both paths independently produce
Q0 and return. A shared return or a missing definition on either path
prevents this inference.
It shows the full register state, including the cleared upper half after
an `.8B` operation. A store from Q0 alone does not establish a return type.

## AArch64 page-relative data references

The scanner tracks two ways to form an address relative to the program
counter in straight-line code.

- [`ADR`](https://www.scs.stanford.edu/~zyedidia/arm64/adr.html) adds a signed
  byte offset to the address of the instruction. A mapped target gets a
  `DataRead` for navigation, even if no instruction later reads it.
- [`ADRP`](https://www.scs.stanford.edu/~zyedidia/arm64/adrp.html) adds a
  signed page offset to the start of the instruction's 4 KiB page. The
  scanner waits for a later use before recording a reference.

A 64-bit immediate `ADD` or `SUB` can adjust either address in place or put
the result in another X register. A register `MOV` can copy the original
or adjusted address. For example, with the first instruction at `0x1000`,
X9 holds `0x3000` and both X10 and X11 hold `0x3120`.

```asm
adrp x9, 0x3000
add  x10, x9, #0x120
mov  x11, x10
ldr  x0, [x11, #8]
str  x0, [x10, #16]
```

The `ADD` at `0x1004` has a navigation reference to `0x3120`. The `MOV` at
`0x1008` copies the address without creating another reference. The `LDR` at
`0x100c` reads `0x3128` and the `STR` at `0x1010` writes `0x3130`. Each
reference is checked separately. An unmapped intermediate address can still
lead to a fully mapped access. Overflow or underflow discards the derived address.

Replacing the first two instructions with `adr x10, 0x3120` at `0x1000`
uses a byte offset of `0x2120`. The navigation reference now comes from the
`ADR` itself. The load and store still access `0x3128` and `0x3130`.

- [`ADD` immediate](https://www.scs.stanford.edu/~zyedidia/arm64/add_addsub_imm.html)
  and [`SUB` immediate](https://www.scs.stanford.edu/~zyedidia/arm64/sub_addsub_imm.html)
  add or subtract a 12-bit value, optionally shifted left by 12. For example,
  starting with X9 at `0x4000`, `sub x10, x9, #0xee0` reaches the same
  `0x3120` as the example above. Both instructions produce a `DataRead`
  reference for navigation even though neither reads memory.
- [`MOV` register](https://www.scs.stanford.edu/~zyedidia/arm64/mov_orr_log_shift.html)
  copies an address between X registers. The scanner recognizes the unshifted
  `ORR Xd, XZR, Xm` encoding. Overwriting either register leaves the other
  intact. A W-register copy discards the upper 32 bits and stops address
  tracking for the destination.
- [`LDR` unsigned offset](https://www.scs.stanford.edu/~zyedidia/arm64/ldr_imm_gen.html)
  reads from the address. The encoded offset scales with the transfer size.
  A load from an import slot refers to the slot itself. It supplies no evidence
  of a call by itself.
- [`STR` unsigned offset](https://www.scs.stanford.edu/~zyedidia/arm64/str_imm_gen.html)
  produces a `DataWrite`. The scanner scales the offset by the transfer width,
  including byte, halfword and [SIMD/FP stores](https://www.scs.stanford.edu/~zyedidia/arm64/str_imm_fpsimd.html).
  Storing X9 or W9 leaves the address in X9 available to later instructions.
- [`LDUR`](https://www.scs.stanford.edu/~zyedidia/arm64/ldur_gen.html) and
  [`STUR`](https://www.scs.stanford.edu/~zyedidia/arm64/stur_gen.html) use a
  signed offset from −256 to +255 bytes, independent of the transfer width.
  With X9 at `0x3000`, `ldur w0, [x9, #-1]` reads four bytes starting at
  `0x2fff`. The scanner records one `DataRead` there. A store to the same
  address produces one `DataWrite`. This includes the byte, halfword,
  sign-extending and [SIMD/FP load](https://www.scs.stanford.edu/~zyedidia/arm64/ldur_fpsimd.html)
  and [store](https://www.scs.stanford.edu/~zyedidia/arm64/stur_fpsimd.html) forms.
- [`LDP`](https://www.scs.stanford.edu/~zyedidia/arm64/ldp_gen.html) and
  [`STP`](https://www.scs.stanford.edu/~zyedidia/arm64/stp_gen.html) with a
  signed offset produce two `DataRead` or two `DataWrite` references at the
  same instruction. The encoded offset counts elements of 4, 8 or 16 bytes,
  including [SIMD/FP loads](https://www.scs.stanford.edu/~zyedidia/arm64/ldp_fpsimd.html)
  and [stores](https://www.scs.stanford.edu/~zyedidia/arm64/stp_fpsimd.html).
  For example, `ldp x9, x0, [x9, #0x128]` reads `0x3128` and `0x3130` using
  the original X9. Tracking X9 ends after the load. The scanner skips loads
  with identical destinations.
- Only a `DataRead` that exactly matches a discovered string also produces a
  `StringRef`. Overwriting the string gives no evidence that the function used
  its text.

The decompiler can use known global and import names for resolved addresses.
It preserves the width of partial integer accesses to declared variables.
For known misaligned integer addresses, generated C copies the bytes with
`memcpy` to avoid dereferencing a misaligned typed pointer. A signed byte
or halfword load into a W register extends the value to 32 bits and clears
the upper half of the corresponding X register.

Each element must fit in a mapped segment. A pair can span two adjacent
segments if each holds a complete element. If either element is missing or
truncated, the scanner omits both references.

Tracking stops at function boundaries, gaps, control transfers and unknown
effects. Overwriting an X register or its W alias invalidates that register's
address. Copies already computed in other registers remain valid. The scanner
rejects a use if a direct branch in the scanned range could bypass the original
`ADR` or `ADRP` or a subsequent `ADD`, `SUB` or `MOV`. A branch to the address
calculation itself still executes that instruction. The scanner does not
propagate addresses through flag-setting arithmetic, W registers, SP,
register offsets or base writeback.

Initial analysis and listing edits honor the recorded function end and stop
at the next function entry if it comes first. The scanner uses a 64 KiB limit
only for the last function when its end is unknown.

Rerun analysis with string and cross-reference scanning enabled to refresh a
saved project's references.

## Naming

Discovered functions start as `sub_<hex-address>`. Names can be improved by:

- Symbols and exports in the container.
- Import-thunk naming: a body that is a single imported call takes the import's name.
- Debug information and imported symbol maps.
- Signature matching.
- Analyst renames and MCP proposals.

## Determinism

Given the same input bytes and configuration, the pipeline aims to produce the same functions,
xrefs, strings, and ordering. Per-thread work is merged in range order, exports are sorted, and
golden tests pin decompiler output. This matters for triage reports, JSONL diffs, and regression
testing.

## Related

- [Architecture](architecture.md)
- [IL and decompiler](il-and-decompiler.md)
- [Triage report](../reference/triage-report.md)
