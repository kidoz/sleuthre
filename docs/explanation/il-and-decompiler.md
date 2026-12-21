# IL and decompiler

The decompiler is a multi-stage pipeline that lifts machine instructions into progressively
higher-level representations. Each stage exists so the next one can reason about a smaller,
more regular language.

```text
machine code
   │  Capstone
   ▼
disassembly
   │  per-architecture lifter
   ▼
LLIL   low-level IL: registers, memory, flags, calls
   │  canonicalization and lowering
   ▼
MLIL   medium-level IL: sub-registers widened, flags folded into expressions
   │  use versioning and dataflow
   ▼
SSA    definition/use chains
   │  structuring, typing, folding
   ▼
HLIL / pseudocode
```

## LLIL

LLIL represents each instruction as explicit reads, writes, memory operations, arithmetic, and
control flow. Architecture-specific lifters (`lifter_x86`, `lifter_arm`, `lifter_arm64`,
`lifter_mips`, `lifter_riscv`) translate Capstone mnemonics and operands into this form.

## MLIL

MLIL normalizes the machine-specific noise:

- Sub-registers are canonicalized to their widest alias (`eax` → `rax`, `cl` → `rcx`) so a
  definition in one width is visible to a use in another.
- Condition flags are folded into relational expressions, so `cmp a, b; jl` becomes `a < b`
  rather than an opaque flag pseudo-variable.
- Zero- and sign-extension operations become explicit casts.
- Register-passed call arguments are recovered according to the ABI.

## SSA and dataflow

Uses are versioned to their reaching definitions. This enables:

- Constant and copy propagation with folding.
- Dead-store elimination that understands mixed-width def/use chains.
- Recovering parameters from registers that are read before being written.
- Pruning unreachable code after returns and unconditional jumps.

Stack simulation reconstructs pushes and pops, elides callee-saved save/restore boilerplate, and
turns stack-passed arguments into call arguments.

## Structuring and typing

The HLIL stage rebuilds structured control flow (if/else, loops, switch) and renders C-like
expressions. Type information comes from several places:

- Debug information: function signatures, locals, globals, and source types.
- Bundled type libraries for Win32, DirectX, and libc.
- Inferred signatures from call-flow analysis.
- Struct-pointer inference: repeated accesses at stable offsets produce `base->field_<offset>`
  candidates with recorded evidence.
- User-defined structs and overlays.

Virtual dispatch resolution runs before field folding. If field folding ran first, it would rewrite
the vtable load into a synthetic field access and the resolver would no longer recognize the
pattern.

### Recover and edit a structure

1. Open **Inference Evidence** and expand a register. Review each access, including its
   address, direction and width. A pair of distinct offsets can identify small records
   such as two adjacent 32-bit fields. A single access needs an offset of at least eight.
   Multiple widths at one offset also qualify for review. Full-width register copies can
   contribute evidence within one basic block.
2. Enter a type name. **Accept** creates separate scalar fields or uses an existing struct
   with that name. **Accept grouped layout** creates the suggested arrays, nested records
   and union views in one undoable edit. Review the offsets and widths first. Generated
   names must be available. The inferred size ends at the last observed byte, so the real
   object may be larger.
3. Choose **Edit field** beside an accepted member. In **Structures**, adjust its name,
   type or offset and choose **Save field**. Pseudocode uses the same member name for
   reads and writes. Moving a scalar field or changing its width can leave an access
   unmatched. That access retains its original width and byte offset.
4. Run **View → Re-Analyze…** with type propagation enabled. On x86, x86-64 and AArch64,
   Sleuthre follows full-width register copies across direct branches. Each path
   reaching a shared use must preserve a tracked value. The callee must use the
   incoming pointer before overwriting it. Conflicts and local overrides limit propagation.
   Rerun this step after resetting a review to refresh derived signatures.

Accepting a candidate can retype an existing parameter. Undo reverses the acceptance.
Reset changes the review status and keeps the materialized definition. Saving the project
retains the evidence, review decisions, field edits and signatures.

### Reading a grouped layout

- Three or more adjacent cells of one width suggest a scalar array. Two or more complete
  repetitions of a mixed-width pattern suggest an array of records. A scaled access can
  supply a variable index when its stride matches the reviewed array. An index alone
  cannot establish the array length.
- Matching groups separated by unobserved bytes can share a nested type. The parent
  keeps the gap. Renaming a member through **Edit field** updates every use of that type.
- Multiple widths starting at the same byte suggest union views. For example, a two-byte
  store and a four-byte load can render as `view_0.u16` and `view_0.u32`. Narrower accesses
  entirely inside a wider one may appear in a packed `parts` member. Crossing ranges
  and conflicting interior views stay unresolved.

These groupings are hypotheses. The evidence panel keeps the original access sites for
review. When an edit leaves multiple possible members for one offset and width, the
decompiler falls back to a byte address.

### Types across calls

When a function returns a value that another function receives through an argument register,
Sleuthre links the return type to that parameter. Within a basic block it follows register
copies and matching pointer-width stores and loads at fixed stack or absolute addresses. An overlapping
write, unknown store, frame change or intervening call can invalidate a saved value.
For example, if two callers pass the results of different functions to the same parameter, a
known return type can constrain both that parameter and the other return type. Conflicting
evidence leaves the disputed slots unknown. A void return supplies no type evidence.

On x86-64 and AArch64, the analysis follows incoming arguments and direct call
results across conditional branches and loops. For example, a wrapper might pass
its first argument to either of two functions. If both take a `uint32_t *` and return
a `uint32_t`, the wrapper can inherit both types. If the return types disagree,
the argument can still be recovered. The pseudocode keeps each call on its original
branch and can store the selected result in a temporary such as `call_value_1005`.

At a join, every reachable predecessor must supply a tracked value for the register or stack slot.
The analysis revisits loops until the incoming values stabilize and checks all
reachable returns together. A partial write on one path can invalidate a register
for the whole join. An intervening call clears incoming register values. A void
alternative cannot establish a shared result. The analysis skips unresolved jump
targets and limits the number of blocks, alternative sources and instruction visits.
Full-word loads and stores can carry a parameter or call result across branches.
The analysis follows constant offsets from the stack pointer (SP), including copies
through a frame pointer. A partial overwrite through an alias, an unknown write,
a popped slot or another call invalidates the affected evidence. If two paths
reuse a slot for different values, both sources must support the inferred type.

For integer and pointer arguments, these are the first stack positions in bytes.
The caller offset uses SP immediately before the call. The callee offset uses SP on entry.

| Calling convention | First stack argument (zero-based) | Caller offset | Callee offset |
| --- | ---: | ---: | ---: |
| x86 cdecl / stdcall | 0 | 0 | 4 |
| x86-64 System V | 6 | 0 | 8 |
| Windows x64 | 4 | 32 | 40 |
| AArch64 AAPCS64 | 8 | 0 | 0 |

An outgoing store alone cannot establish that the callee takes an argument.
The analysis also needs a known parameter or evidence that the callee uses it.
Tracking covers the first 16 physical argument positions and up to 64 live stack
stores.

Scalar floating-point recovery follows moves, arithmetic, typed direct calls
and conversions between `float` and `double`. For example, narrowing a
`double` to `float` and widening it again can change its value. The decompiler
keeps both casts so the intermediate rounding remains visible. All reachable
returns must agree on precision. A packed vector write invalidates the scalar.

For a fixed list of scalar floating-point arguments, the first stack argument
has the following byte offsets from SP. Each subsequent slot occupies eight
bytes, even when the value uses only four.

| Calling convention | Argument registers | Return | Caller offset | Callee offset |
| --- | --- | --- | ---: | ---: |
| x86-64 System V | XMM0–XMM7 | XMM0 | 0 | 8 |
| Windows x64 | XMM0–XMM3 by position | XMM0 | 32 | 40 |
| AArch64 AAPCS64 | S0–S7 or D0–D7 | S0 or D0 | 0 | 0 |

Windows x64 reserves 32 bytes of home space before the fifth argument.
System V and AAPCS64 count integer and floating-point registers separately.
Arguments that run out of registers share stack slots in declaration order.
For a wrapper without its own signature, Sleuthre uses the typed callee's
order when it can identify the forwarded arguments. Confirm that order
when reviewing mixed signatures. In a leaf without a known layout, a stack
read needs evidence for the entire preceding floating-point register bank.

A private scalar spill must reload exactly the bytes written on every path.
An overlapping write, an unknown alias or an intervening call can invalidate
that evidence. On AArch64, `STP` and `LDP` transfer two adjacent values.
The second value starts four bytes after the first for S registers and
eight bytes after it for D registers. Each value is tracked independently.
For example, after `stp d0, d1, [sp, #-16]!`, an eight-byte write at
`[sp]` leaves the saved `d1` intact at `[sp, #8]`. A post-indexed
`ldp d2, d3, [sp], #16` reads both values before releasing the space.

A pair of single-precision spills occupies eight bytes in total. Two
separate floating-point arguments on the AAPCS64 stack occupy two
eight-byte slots. The analysis skips variadic lists, packed vectors and
aggregate layouts.

Scalar integer conversions preserve the 32-bit or 64-bit integer type,
its signedness and the floating-point precision. For example, AArch64
`ucvtf s0, x0` produces `(float)(uint64_t)arg0`. The unscaled AArch64
forms and unmasked x86-64 forms below use the following rules.
On x86-64, `mov eax, edi` clears the upper 32 bits of RAX. A subsequent
`cvtsi2sd xmm0, rax` therefore converts a `uint32_t` value. Using
`movsxd rax, edi` instead preserves the sign of the original `int32_t`.

| Direction | AArch64 | x86-64 |
| --- | --- | --- |
| Integer to floating point | `SCVTF`, `UCVTF` | `CVTSI2SS`, `CVTSI2SD`, their VEX forms and `VCVTUSI2SS/SD` |
| Truncate toward zero | `FCVTZS`, `FCVTZU` | `CVTTSS2SI`, `CVTTSD2SI`, their VEX forms and `VCVTTSS/SD2USI` |

A generated helper evaluates the source once and checks the range before
casting. AArch64 returns zero for NaN and clamps overflow to the integer
limits. With masked exceptions, x86-64 returns the signed minimum or
unsigned maximum for an invalid conversion. For example, truncating
`-0.5` to an unsigned integer yields zero on both architectures.

#### AArch64 floating-point comparisons and selection

For scalar `FCMP` and `FCMPE`, the decompiler follows the condition flags
to `B.cond`, `CSET` and `FCSEL` in the same basic block. The comparison
accepts two single-precision or two double-precision registers, or a
register and zero. `FCSEL` preserves the precision of the selected
values. `CSET` produces 0 or 1 in a 32-bit or 64-bit unsigned register.

A comparison is unordered when either operand is NaN. The condition
determines whether that outcome counts as true.

| Condition | Generated C | True for unordered inputs |
| --- | --- | --- |
| `eq` / `ne` | `a == b` / `a != b` | No / Yes |
| `mi`, `lo`, `cc` | `a < b` | No |
| `pl`, `hs`, `cs` | `!(a < b)` | Yes |
| `ls` / `hi` | `a <= b` / `!(a <= b)` | No / Yes |
| `ge` / `lt` | `a >= b` / `!(a >= b)` | No / Yes |
| `gt` / `le` | `a > b` / `!(a > b)` | No / Yes |
| `vs` / `vc` | `isunordered(a, b)` / `!isunordered(a, b)` | Yes / No |

For example, `fcmp d0, d1` followed by `fcsel d0, d0, d1, lt` yields
`!(d0 >= d1) ? d0 : d1`. With a NaN in either input this selects
`d0`. Equal signed zeros select `d1`, preserving its sign. Reversing
a branch negates the entire predicate so unordered inputs still follow
the original path.

Recovery stops at calls, unknown instructions, control-flow boundaries,
flag updates and writes to either compared register or an alias.
The output models values with ordinary IEEE floating-point semantics.
It omits exception flags and traps, including the signaling difference
between `FCMP` and `FCMPE`. Half-precision comparisons remain unsupported.

#### Conditional floating-point comparisons

`FCCMP` and `FCCMPE` compare two scalar registers only when the previous
condition holds. Otherwise they set the negative, zero, carry and overflow
flags (NZCV) from a four-bit literal. The decompiler evaluates that literal
against the **next** condition to choose the short-circuit expression.
Each comparison can independently use single or double precision.

For example, consider this AArch64 sequence.

```asm
fcmp  d0, d1
fccmp d2, d3, #0, gt
cset  w0, eq
```

With `#0`, skipping the second comparison clears the zero flag, so
`eq` is false. The result is `d0 > d1 && d2 == d3`. Changing the
literal to `#4` sets the zero flag on the skipped path, producing
`!(d0 > d1) || d2 == d3`. If either of the first two arguments is NaN,
the first version returns 0 and the second returns 1. Both skip the
comparison of `d2` and `d3`.

As with `FCMP`, signaling exceptions are outside the generated C value model.

#### AArch64 integer and mixed comparison chains

`CCMP` sets NZCV from subtraction and `CCMN` sets it from addition.
Both accept two same-width registers or a register and an immediate
from 0 to 31. If the guard fails, the instruction loads the specified
four-bit NZCV value. The next condition tests those flags regardless
of which instruction produced them.

For example, the following sequence returns 1 when the signed integer
comparison fails or the two floating-point values compare equal.

```asm
cmp   x0, x1
fccmp d0, d1, #4, gt
cset  w0, eq
```

The generated expression is
`(int64_t)arg0 <= (int64_t)arg1 || d0 == d1`. Reversing the order of
the register banks also works. A floating-point comparison can guard
`CCMP` or `CCMN`, including when the guard tests for NaN.

The decompiler keeps raw integer inputs unsigned and applies signed
casts at each signed comparison. A helper uses wrapping unsigned
arithmetic for addition and for tests of the sign or overflow flag.
For example, adding 1 to `UINT32_MAX` sets carry and zero, while adding
1 to `INT32_MAX` sets signed overflow and the sign flag.

A declared or forwarded prototype determines argument order. Without
one, the original interleaving of general-purpose and floating-point
arguments cannot be recovered from AAPCS64 register use alone. The
decompiler lists contiguous integer inputs first, then floating-point
inputs. It keeps the widest observed input when a chain reads both
`Wn` and `Xn`, and preserves zero extension from a 32-bit copy.

Chains can start with `CMP`, `CMN`, `FCMP` or `FCMPE`
and feed another comparison, `B.cond`, `CSET`, `CSEL` or `FCSEL`.
The always-true `al` and `nv` encodings start a comparison independently.
Recovery stays within a basic block and stops at calls, unknown effects,
overwrites of earlier operands or their aliases, and unresolved guards.
The decompiler expands up to 32 comparisons per chain to bound expression
depth.

#### AArch64 shifted and extended comparisons

`CMP` and `CMN` can modify the second operand before producing NZCV.
The resulting flags feed branches, conditional comparisons and selects.
The decompiler follows the A64 encodings for
[shifted registers](https://www.scs.stanford.edu/~zyedidia/arm64/cmn_adds_addsub_shift.html),
[extended registers](https://www.scs.stanford.edu/~zyedidia/arm64/cmp_subs_addsub_ext.html)
and [immediates](https://www.scs.stanford.edu/~zyedidia/arm64/cmp_subs_addsub_imm.html)
when comparing general-purpose registers.

| Second operand | Operation | Shift range |
| --- | --- | --- |
| Same-width register | `LSL`, `LSR`, `ASR` | 0–31 for W, 0–63 for X |
| Register with zero extension | `UXTB`, `UXTH`, `UXTW`, `UXTX` | Optional left shift by 0–4 |
| Register with sign extension | `SXTB`, `SXTH`, `SXTW`, `SXTX` | Optional left shift by 0–4 |
| 12-bit immediate | `LSL` | 0 or 12 |

For example, `cmp x0, w1, sxtb #4` sign-extends the low byte of `w1`
and then shifts it left by four bits. The C expression
`(uint64_t)((int8_t)arg1) << 4` uses unsigned arithmetic for the shift
even when the byte is negative. The input remains a 32-bit argument
unless another use requires the full `x1` register. Arithmetic right
shifts use a signed operand and assume the C compiler propagates the
sign bit.

A write to either `w1` or `x1` invalidates that comparison. Shift counts
and comparison immediates stay numeric even if their values match known
addresses. Unsupported modifiers, out-of-range counts and modified
comparisons against the stack pointer remain unresolved.

#### AArch64 arithmetic and logical flags

[`ADDS`](https://www.scs.stanford.edu/~zyedidia/arm64/adds_addsub_shift.html)
and [`SUBS`](https://www.scs.stanford.edu/~zyedidia/arm64/subs_addsub_ext.html)
write a result and update the negative, zero, carry and overflow flags
(NZCV). The decompiler evaluates the condition using the original input
values. The arithmetic result wraps at the destination width. A write to
a W register also clears the upper half of the corresponding X register.

For example, the following function adds one and then increments the
result again if the first addition produced a carry.

```asm
adds w0, w0, #1
cinc w0, w0, hs
ret
```

With `UINT32_MAX` as input, the first addition produces zero and sets
carry. The function returns one. When the destination also supplies
an input, the lifter saves its old value for the flag test. At a control
flow join, that saved input can appear as a separate local in C.

[`TST` and `ANDS`](https://www.scs.stanford.edu/~zyedidia/arm64/ands_log_shift.html)
derive negative and zero from a bitwise AND and clear carry and overflow.
They accept [logical immediates](https://www.scs.stanford.edu/~zyedidia/arm64/ands_log_imm.html)
and same-width registers, including `LSL`, `LSR`, `ASR` and `ROR`.
A condition that tests only a cleared flag can reduce to a constant.
`NEGS` follows the subtraction rules with a zero first operand.

Recovery follows NZCV within a basic block. An unresolved instruction,
a call or a write to an unsaved comparison input ends that reuse.
Stack-pointer operands remain unsupported. When an integer flag producer
writes X0 and a subsequent `FCSEL` uses those flags to write S0 or D0,
inference favors the floating-point selection as the return value.
A declared signature takes precedence.

#### AArch64 zero-test branches

[`CBZ`](https://www.scs.stanford.edu/~zyedidia/arm64/cbz.html) takes
the branch when a register is zero.
[`CBNZ`](https://www.scs.stanford.edu/~zyedidia/arm64/cbnz.html) takes
it when the register is nonzero. The tested width matters. If X0 holds
`0x100000000`, then `CBZ W0` takes the branch and `CBZ X0` falls through.

The lifter compares the register directly with zero. Both instructions
preserve NZCV, so a later instruction on the fallthrough path can still
use an earlier comparison. A branch target ends that reuse. The decoder
validates the signed 19-bit instruction displacement and uses the second
operand for the control-flow graph, function discovery and jump references.

This countdown tests W0 after the subtraction.

```asm
again:
    sub w0, w0, #1
    cbnz w0, again
    ret
```

```c
uint32_t sub_1000(uint32_t arg0) {
    do {
        arg0 = (uint32_t)((uint32_t)arg0 - 1);
    } while ((uint32_t)arg0 != (uint32_t)0);
    return arg0;
}
```

For a simple guard or loop with one update, return inference can retain
the original argument or the updated counter. When a wrapper forwards
the tested argument unchanged to typed callees, their signatures can
identify a pointer and reveal conflicting argument types.

#### AArch64 bit-test branches

[`TBZ`](https://www.scs.stanford.edu/~zyedidia/arm64/tbz.html) takes
the branch when the selected bit is clear.
[`TBNZ`](https://www.scs.stanford.edu/~zyedidia/arm64/tbnz.html) takes
it when the bit is set. Both leave NZCV unchanged, so a later instruction
on the fallthrough path can still use an earlier comparison. Recovery
stops reusing that comparison at a branch target.

The lifter, control-flow graph, function discovery and jump references
use the same decoder. It checks the register width, bit index and
signed branch displacement before using the third operand as the target.
The decompiler renders a mask, including when its value matches a symbol
address. For example, this loop increments W0 until bit 3 is set.

```asm
again:
    add w0, w0, #1
    tbz w0, #3, again
    ret
```

```c
uint32_t sub_1000(uint32_t arg0) {
    do {
        arg0 = (uint32_t)((uint32_t)arg0 + 1);
    } while (((uint32_t)arg0 & (uint32_t)8) == 0);
    return arg0;
}
```

For simple leaf functions with one guarded update, inference can keep
the original argument on the skipped path or return the loop counter.
A W0 write clears the upper half of X0 even when the guard tests a high
bit of X0. More complex loop bodies use the usual data-flow analysis.

#### AArch64 conditional arithmetic

An integer select can consume a plain `CMP` or any of the comparison
chains above. The base instructions transform the second source when
the condition fails. The assembler inverts the condition when printing
an alias, so the decompiler applies the operation when the displayed
condition succeeds.

| Instruction | Condition true | Condition false |
| --- | --- | --- |
| `CSEL Rd, Rn, Rm, cc` | `Rn` | `Rm` |
| `CSINC Rd, Rn, Rm, cc` | `Rn` | `Rm + 1` |
| `CSINV Rd, Rn, Rm, cc` | `Rn` | `~Rm` |
| `CSNEG Rd, Rn, Rm, cc` | `Rn` | `-Rm` |
| `CINC Rd, Rn, cc` | `Rn + 1` | `Rn` |
| `CINV Rd, Rn, cc` | `~Rn` | `Rn` |
| `CNEG Rd, Rn, cc` | `-Rn` | `Rn` |
| `CSET Rd, cc` | `1` | `0` |
| `CSETM Rd, cc` | All bits set | `0` |

The generated C uses unsigned 32-bit or 64-bit arithmetic. Incrementing
the largest unsigned value wraps to zero. Negating the most negative
signed value preserves its bit pattern. A write to `Wd` clears the upper
half of `Xd`. The base forms with `al` or `nv` always select `Rn` and
need no preceding comparison.

Selects leave NZCV unchanged, so several can share a comparison.
The decompiler stops reusing the comparison if a select overwrites a
comparison operand or its register alias.

#### Scalar rounding

Rounding to an integral `float` or `double` preserves the input precision.
For an integer destination the decompiler rounds first, then checks the
range and applies the architecture's invalid-conversion rule.

| Direction | AArch64 floating result | AArch64 signed / unsigned integer | Examples for 2.5 and −2.5 |
| --- | --- | --- | --- |
| Nearest, ties to even | `FRINTN` | `FCVTNS` / `FCVTNU` | 2 and −2 |
| Nearest, ties away from zero | `FRINTA` | `FCVTAS` / `FCVTAU` | 3 and −3 |
| Floor | `FRINTM` | `FCVTMS` / `FCVTMU` | 2 and −3 |
| Ceiling | `FRINTP` | `FCVTPS` / `FCVTPU` | 3 and −2 |
| Toward zero | `FRINTZ` | `FCVTZS` / `FCVTZU` | 2 and −2 |
| Current direction | `FRINTI` / `FRINTX` | — | Depends on FPCR |

The examples show values before integer range checks. On x86-64, bits
0–1 of the `ROUNDSS` or `ROUNDSD` immediate select nearest-even, floor,
ceiling or truncation. Bit 2 selects MXCSR and overrides those two bits.
The same rules apply to `VROUNDSS`, `VROUNDSD` and unmasked
`VRNDSCALESS` or `VRNDSCALESD` with zero scale. `CVTSS2SI` and
`CVTSD2SI` use the current direction. The decompiler also recognizes
their vector-encoded scalar forms, unsigned variants and embedded
rounding controls.

Generated C uses `nearbyint` or `nearbyintf` for the current direction.
A nearest-even helper preserves signed zero independently of that
direction. When running generated C, match the target's rounding mode
in the C floating-point environment and enable compiler support for
dynamic rounding. Some systems require linking with `-lm`. The output
models values only. It does not reproduce exception flags, traps, changes
to control registers or packed rounding.

#### Scaled fixed-point conversions

AArch64 `SCVTF`, `UCVTF`, `FCVTZS` and `FCVTZU` accept a fractional-bit
count when converting between a general-purpose register and a scalar
`S` or `D` register. The valid range is 1–32 for a `W` register and 1–64
for an `X` register. Signatures use the underlying signed or unsigned
integer type. The scale remains visible in the expression.

For example, `scvtf s0, w0, #8` yields
`ldexpf((float)(int32_t)arg0, -8)`. An input of 384 produces 1.5.
Double precision uses `ldexp`. Both forms avoid integer shifts by the
width of the register.

In the other direction, `fcvtzs w0, d0, #2` multiplies by four and
truncates toward zero, so −1.99 produces −7. The helper checks NaN
and saturation bounds before scaling to prevent intermediate overflow.
With 64 fractional bits, signed 64-bit results clamp at −0.5 and 0.5,
and unsigned results clamp at 0 and 1. Half-precision and SIMD-register
integer operands remain unsupported for scaled conversions.

#### Integer promotions

When an integer argument reaches a typed call through a sign or zero extension,
Sleuthre can recover the narrower input type. For example, sign-extending a byte
for an `int32_t` parameter gives `int8_t → int32_t` in the evidence view.
Zero-extending the same byte gives `uint8_t → int32_t`. The callee keeps its
declared type. A narrow spill must reload the same bytes. Disagreement across
paths or an unsupported use such as a pointer prevents this inference.

For 32-bit x86 cdecl and stdcall wrappers, a known `int64_t` or `uint64_t`
parameter consumes two consecutive stack words. Sleuthre checks the low and
high halves and the full argument order before showing one C argument.
It can follow a reordered argument list when every input word is accounted
for. Missing, reversed or repeated halves, variadic calls and multiple
candidate calls prevent pairing.

Run **View → Re-Analyze…** with type propagation enabled to recompute inferred signatures.
Open **Inference Evidence → Signatures** or click a decompiler signature badge. Each
row identifies an argument or return value and the source of its type. **Conflicts only**
shows disputed slots and two incompatible sources. Click the function address to open
its pseudocode. Saved projects retain the last report. Re-analysis replaces it and
never treats previous guesses as independent evidence.

The score ranks evidence on a 100-point scale. A reviewed layout at the same slot
starts at 95. Scalar instruction evidence starts at 80. A direct transfer scores
90, with 10 points deducted for each additional
transfer down to 40. Agreement from multiple distinct typed slots adds 5. Duplicate
calls and cycles add no support. These are heuristic scores, not probabilities.

A conflict scores zero and blocks inference for the connected slots, even if a majority
of sources agree. Unrelated slots can still resolve. If an earlier argument is missing,
later positions remain visible in the report without shifting their positions in the
signature. Correct a source or set a call-site override and re-analyze to reassess it.

Manual signatures, debug information and library types remain authoritative. A call-site
override stays local to that instruction. An indirect call can contribute evidence when its target resolves
to a known function or import. This includes register-held addresses, spilled function
pointers and pointer-sized entries in read-only tables. Tracking indirect targets
and spills at absolute addresses remains local to a basic block.

## Editing pseudocode

- **Split a reused stack slot.** Right-click in pseudocode and choose **Split stack variable…**.
  Select a later write, inspect the addresses that read its value, then enter a new name and
  choose the signedness. The access width stays fixed. Earlier uses keep their original name.
  Across branches and loops, each read must have a unique reaching write. Every path to the
  selected write must have used a preceding value. Conflicting writes at a shared read,
  unknown jumps, address-taking, mixed widths and debug-defined locals can rule out a split.
- **Edit an operand.** Right-click a mapped expression and choose **Edit expression…**.
  Select a fixed-width integer cast, arithmetic negation, logical NOT or bitwise NOT. An integer
  literal can also be replaced with a decimal or hexadecimal value.
- **Rewrite a calculation.** Right-click the operator to select both operands. Choose a new
  arithmetic, bitwise or comparison operator. **Simplify** appears for supported identities
  such as `x | x` and comparisons with zero. On a folded literal, **Expand calculation**
  shows the final binary operation when both input constants were recorded. Check the
  preview and select **Apply**. Separate operands can have independent edits. Clear an
  enclosing edit before changing one of its children.
- **Review or remove edits.** Open the edit count in the pseudocode toolbar or reopen the
  stack variable dialog. Use **Clear edit** to restore automatic rendering. If the expression,
  its producers or the stack lifetime no longer match, the saved edit stays inactive.

These are analyst interpretations. They can change the meaning of displayed C without
modifying binary bytes or feeding the changes into type propagation. Undo and redo work in
the current session. Save the project as a `.slre` file to retain decisions for the desktop,
`re-cli decompile --project` and MCP `open_project`.

## Cache invalidation

Decompiled functions are cached in the project. The cache tracks dependencies between annotations
(renames, types, comments) and functions, so an edit invalidates only the functions that depend on
it. The cache version is stored in project metadata; changing the decompiler output format bumps
the version and discards incompatible entries on load.

## Recompile-diff

`diff_against_source` closes a different loop: it writes the decompiled C for a function to a
temporary `.c` file, compiles it with the system C compiler, disassembles the resulting object,
and compares instruction-category histograms with the original function.

The result includes:

- Original and recompiled histograms (call, branch, return, memory, arithmetic, move, compare,
  other).
- Per-category deltas and an L1 norm.
- A divergence ratio normalized by the original function size.
- The artifact path and compiler stderr.

This measures instruction mix, not semantic equivalence. A zero divergence is encouraging; a
nonzero value locates where the recompiled code differs in shape. It requires `cc` on `PATH`.

## Known limits

- Unsupported instructions may lower to opaque IL and render as placeholders.
- Unresolved indirect jumps can shorten a recovered function; unreachable code after them may be
  pruned.
- High-level structuring is heuristic; complex switch/loop shapes can produce gotos.
- Type inference is evidence-based and can leave variables at word-sized defaults.

## Related

- [Analysis pipeline](analysis-pipeline.md)
- [Use debug symbols](../how-to/use-debug-symbols.md)
- [MCP server](../reference/mcp-server.md)
