//! High-Level Intermediate Language (HLIL)
//!
//! Structured representation with if/else, while, for, switch constructs.
//! Generates C-like pseudocode.

use crate::arch::Endianness;
use crate::il::llil::{
    BinOp, ConversionInt, FlagCondition, RoundingMode, UnaryOp, VectorElementType, VectorOpKind,
};
use crate::il::mlil::{MlilExpr, SsaVar};
use std::fmt;

pub(super) const VEC128: &str = "sleuthre_vec128";
// Use a native short vector for the AArch64 argument and return convention.
// Other C compilers can still copy the opaque 16-byte object.
const VEC128_DECLARATION: &str = "#ifndef SLEUTHRE_VEC128_DEFINED
#define SLEUTHRE_VEC128_DEFINED
#if defined(__GNUC__) || defined(__clang__)
typedef uint8_t sleuthre_vec128 __attribute__((vector_size(16)));
#else
typedef struct { uint8_t bytes[16]; } sleuthre_vec128;
#endif
#endif

";

/// A high-level expression used in pseudocode.
#[derive(Debug, Clone)]
pub enum HlilExpr {
    /// C-style width cast: `(int8_t)x` / `(uint16_t)x`. `bits` is the source
    /// width being truncated to; assignment to a wider variable then zero- or
    /// sign-extends per the type's signedness.
    Cast {
        signed: bool,
        bits: u8,
        operand: Box<HlilExpr>,
    },
    Var(String),
    Global(u64, String),
    Const(u64),
    Deref {
        addr: Box<HlilExpr>,
        size: u8,
    },
    BinOp {
        op: BinOp,
        left: Box<HlilExpr>,
        right: Box<HlilExpr>,
    },
    /// Conditional value [predicate, true value, false value].
    Select(Box<[HlilExpr; 3]>),
    UnaryOp {
        op: crate::il::llil::UnaryOp,
        operand: Box<HlilExpr>,
    },
    Call {
        target: Box<HlilExpr>,
        args: Vec<HlilExpr>,
    },
    AddrOf(Box<HlilExpr>),
    FieldAccess {
        base: Box<HlilExpr>,
        field_name: String,
        is_ptr: bool,
    },
    ArrayAccess {
        base: Box<HlilExpr>,
        index: Box<HlilExpr>,
    },
    /// SIMD vector operation rendered as C code.
    VectorOp {
        kind: VectorOpKind,
        element_type: VectorElementType,
        width: u16,
        operands: Vec<HlilExpr>,
    },
}

/// A high-level statement.
#[derive(Debug, Clone)]
pub enum HlilStmt {
    /// Source instructions of a statement. Rewrites that merge statements keep
    /// all their origins, while synthetic statements have no location.
    Located {
        addresses: Vec<u64>,
        statement: Box<HlilStmt>,
    },
    Assign {
        dest: HlilExpr,
        src: HlilExpr,
    },
    Store {
        size: u8,
        addr: HlilExpr,
        value: HlilExpr,
    },
    Expr(HlilExpr),
    Return(Option<HlilExpr>),
    If {
        cond: HlilExpr,
        then_body: Vec<HlilStmt>,
        else_body: Vec<HlilStmt>,
    },
    While {
        cond: HlilExpr,
        body: Vec<HlilStmt>,
    },
    DoWhile {
        body: Vec<HlilStmt>,
        cond: HlilExpr,
    },
    For {
        init: Box<HlilStmt>,
        cond: HlilExpr,
        update: Box<HlilStmt>,
        body: Vec<HlilStmt>,
    },
    Switch {
        cond: HlilExpr,
        cases: Vec<(u64, Vec<HlilStmt>)>,
        default: Vec<HlilStmt>,
    },
    Break,
    Continue,
    Label(u64),
    Goto(u64),
    /// Jump through a computed address (`jmp rax`, `jmp [table + i*8]`). The
    /// target is not statically known, but the transfer must still be rendered:
    /// dropping it makes every following block look unreachable and they get
    /// pruned away.
    IndirectGoto(Box<HlilExpr>),
    Block(Vec<HlilStmt>),
    Comment(String),
}

impl HlilStmt {
    pub(crate) fn statement(&self) -> &Self {
        match self {
            Self::Located { statement, .. } => statement,
            stmt => stmt,
        }
    }

    pub(crate) fn statement_mut(&mut self) -> &mut Self {
        match self {
            Self::Located { statement, .. } => statement,
            stmt => stmt,
        }
    }

    pub(crate) fn origins(&self) -> &[u64] {
        match self {
            Self::Located { addresses, .. } => addresses,
            _ => &[],
        }
    }
}

/// A half-open range of UTF-8 byte offsets in the decompiled output.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SourceAnnotation {
    pub start: usize,
    pub end: usize,
    pub kind: AnnotationKind,
}

/// Only structural metadata is persisted. Operand text comes from the
/// original rendering and is checked again when replaying an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Calculation {
    Binary {
        op: BinOp,
        left_end: u16,
        wrapped: bool,
        same_local: bool,
    },
    Folded {
        op: BinOp,
        left: u64,
        right: u64,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum AnnotationKind {
    /// Instruction that produced this statement, distinct from a link destination.
    Instruction(u64),
    /// Exact rendered operand span and its producer(s), including phi inputs.
    Expression {
        instruction: u64,
        producers: Vec<u64>,
        #[serde(default)]
        path: u64,
        #[serde(default)]
        literal: bool,
        #[serde(default)]
        edited: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        calculation: Option<Box<Calculation>>,
    },
    /// The override requires a register with no known local definition.
    UnresolvedArgument {
        call: u64,
        register: String,
        index: usize,
    },
    /// A recovered register argument and the instruction that defined it.
    Argument {
        call: u64,
        definition: u64,
        target: Option<u64>,
        register: String,
        index: usize,
    },
    /// Jump to a function address.
    Function(u64),
    /// Jump to a global variable address.
    Global(u64),
    /// Reference to a local variable name.
    Local(String),
    /// Reference to a type name.
    Type(String),
}

/// The result of decompilation, including the text and navigation metadata.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct DecompiledCode {
    pub text: String,
    pub annotations: Vec<SourceAnnotation>,
}

impl DecompiledCode {
    /// Extract the cache-invalidation dependency set from the annotation list.
    /// Returns `(referenced_callees, referenced_type_names)` so the caller can
    /// populate `Project::cache_deps`.
    pub fn dependencies(
        &self,
    ) -> (
        std::collections::HashSet<u64>,
        std::collections::HashSet<String>,
    ) {
        let mut callees = std::collections::HashSet::new();
        let mut types = std::collections::HashSet::new();
        for ann in &self.annotations {
            match &ann.kind {
                AnnotationKind::Function(addr) => {
                    callees.insert(*addr);
                }
                // Skip plain stdint primitives — they never trigger
                // user-driven invalidation.
                AnnotationKind::Type(name) if !is_primitive_type_name(name) => {
                    types.insert(name.clone());
                }
                _ => {}
            }
        }
        (callees, types)
    }
}

fn is_primitive_type_name(name: &str) -> bool {
    matches!(
        name,
        "void"
            | "bool"
            | "char"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "size_t"
            | "ssize_t"
            | "float"
            | "double"
    )
}

pub(super) type CallOrigins = std::collections::HashMap<(u64, usize), AnnotationKind>;

/// Internal helper for building annotated source code.
struct SourceWriter {
    code: DecompiledCode,
    current_indent: usize,
    casts: std::collections::HashMap<(u64, usize), String>,
    call_origins: CallOrigins,
    call_site: Option<u64>,
    expressions: super::origins::Expressions,
    path: u64,
    helpers_at: usize,
    needs_math: bool,
    needs_vec128: bool,
    endianness: Endianness,
    helpers: std::collections::BTreeMap<String, String>,
}

impl SourceWriter {
    fn new() -> Self {
        Self {
            code: DecompiledCode::default(),
            current_indent: 0,
            casts: Default::default(),
            call_origins: Default::default(),
            call_site: None,
            expressions: Default::default(),
            path: 0,
            helpers_at: 0,
            needs_math: false,
            needs_vec128: false,
            endianness: Endianness::Little,
            helpers: Default::default(),
        }
    }

    fn write(&mut self, s: &str) {
        self.code.text.push_str(s);
    }

    fn write_indent(&mut self) {
        for _ in 0..self.current_indent {
            self.code.text.push_str("    ");
        }
    }

    fn write_annotated(&mut self, s: &str, kind: AnnotationKind) {
        let start = self.code.text.len();
        self.code.text.push_str(s);
        let end = self.code.text.len();
        self.code
            .annotations
            .push(SourceAnnotation { start, end, kind });
    }

    fn newline(&mut self) {
        self.code.text.push('\n');
    }

    fn indent(&mut self) {
        self.current_indent += 1;
    }

    fn unindent(&mut self) {
        self.current_indent = self.current_indent.saturating_sub(1);
    }

    fn finish(mut self) -> DecompiledCode {
        // Expression-only displays have no header or function body.
        if self.helpers_at != 0
            && (self.needs_math || self.needs_vec128 || !self.helpers.is_empty())
        {
            let mut helpers = String::new();
            if self.needs_vec128 {
                helpers.push_str(VEC128_DECLARATION);
            }
            if self.needs_math {
                helpers.push_str("#include <math.h>\n\n");
            }
            helpers.extend(self.helpers.into_values());
            self.code.text.insert_str(self.helpers_at, &helpers);
            for a in &mut self.code.annotations {
                if a.start >= self.helpers_at {
                    a.start += helpers.len();
                    a.end += helpers.len();
                }
            }
        }
        self.code
    }

    // A vector access may have any alignment. Copy the full object, as
    // for a statically known misaligned integer access.
    fn copy_access(&mut self, addr: &HlilExpr, size: u8, store: bool) {
        let bits = size * 8;
        let op = if store { "store" } else { "load" };
        let (name, ty) = if size == 16 {
            self.needs_vec128 = true;
            (format!("sleuthre_{op}_v128"), VEC128.to_owned())
        } else {
            (format!("sleuthre_{op}_u{bits}"), format!("uint{bits}_t"))
        };
        self.helpers.entry(name.clone()).or_insert_with(|| {
            let guard = format!("{}_DEFINED", name.to_ascii_uppercase());
            let function = if store {
                format!("void {name}(uintptr_t addr, {ty} value) {{\n    memcpy((void *)addr, &value, sizeof(value));\n}}")
            } else {
                format!("{ty} {name}(uintptr_t addr) {{\n    {ty} value;\n    memcpy(&value, (const void *)addr, sizeof(value));\n    return value;\n}}")
            };
            format!("#ifndef {guard}\n#define {guard}\n#include <string.h>\nstatic inline {function}\n#endif\n\n")
        });
        self.write(&format!("{name}((uintptr_t)("));
        write_child(self, addr, 0, false);
        self.write(")");
    }

    // Work on a private copy through unsigned char so the same C works
    // for native vectors and the struct fallback, even when Qd is a source.
    fn byte_op_v128(
        &mut self,
        op: &str,
        expression: &str,
        left: &HlilExpr,
        right: Option<&HlilExpr>,
    ) {
        self.needs_vec128 = true;
        let name = format!("sleuthre_{op}_v128");
        self.helpers.entry(name.clone()).or_insert_with(|| {
            let guard = format!("{}_DEFINED", name.to_ascii_uppercase());
            let (parameter, bytes) = if right.is_some() {
                (
                    format!(", {VEC128} right"),
                    "\n    const unsigned char *b = (const unsigned char *)&right;",
                )
            } else {
                (String::new(), "")
            };
            format!(
                "#ifndef {guard}
#define {guard}
static inline {VEC128} {name}({VEC128} left{parameter}) {{
    unsigned char *a = (unsigned char *)&left;{bytes}
    for (unsigned i = 0; i < sizeof(left); ++i) a[i] = (unsigned char)({expression});
    return left;
}}
#endif

"
            )
        });
        self.write(&name);
        self.write("(");
        write_child(self, left, 0, false);
        if let Some(right) = right {
            self.write(", ");
            write_child(self, right, 0, true);
        }
        self.write(")");
    }

    // All three operands are passed by value. Update the private copy of
    // the mask or accumulator so aliases always see the incoming bytes.
    fn ternary_byte_op_v128(
        &mut self,
        op: &str,
        expression: &str,
        value: &HlilExpr,
        left: &HlilExpr,
        right: &HlilExpr,
    ) {
        self.needs_vec128 = true;
        let name = format!("sleuthre_{op}_v128");
        self.helpers.entry(name.clone()).or_insert_with(|| {
            let guard = format!("{}_DEFINED", name.to_ascii_uppercase());
            format!(
                "#ifndef {guard}
#define {guard}
static inline {VEC128} {name}({VEC128} value, {VEC128} left, {VEC128} right) {{
    unsigned char *d = (unsigned char *)&value;
    const unsigned char *a = (const unsigned char *)&left;
    const unsigned char *b = (const unsigned char *)&right;
    for (unsigned i = 0; i < sizeof(value); ++i)
        d[i] = (unsigned char)({expression});
    return value;
}}
#endif

"
            )
        });
        self.write(&name);
        self.write("(");
        write_child(self, value, 0, false);
        self.write(", ");
        write_ternary_tail(self, left, right, ", ");
        self.write(")");
    }

    fn splat_byte(&mut self, value: u8) {
        self.needs_vec128 = true;
        self.helpers
            .entry("sleuthre_splat_u8".into())
            .or_insert_with(|| {
                format!(
                    "#ifndef SLEUTHRE_SPLAT_U8_DEFINED
#define SLEUTHRE_SPLAT_U8_DEFINED
#include <string.h>
static inline {VEC128} sleuthre_splat_u8(uint8_t byte) {{
    {VEC128} value;
    memset(&value, byte, sizeof(value));
    return value;
}}
#endif

"
                )
            });
        self.write(&format!("sleuthre_splat_u8(0x{value:02x})"));
    }

    // Q loads and stores preserve memory order. Clear the bytes for bits
    // 127:64 in a private copy, using the project's byte order.
    fn low64(&mut self, write_source: impl FnOnce(&mut Self)) {
        self.needs_vec128 = true;
        let (name, offset) = match self.endianness {
            Endianness::Little => ("sleuthre_low64_le", 8),
            Endianness::Big => ("sleuthre_low64_be", 0),
        };
        self.helpers.entry(name.into()).or_insert_with(|| {
            let guard = format!("{}_DEFINED", name.to_ascii_uppercase());
            format!("#ifndef {guard}\n#define {guard}\n#include <string.h>\nstatic inline {VEC128} {name}({VEC128} value) {{\n    memset((unsigned char *)&value + {offset}, 0, 8);\n    return value;\n}}\n#endif\n\n")
        });
        self.write(name);
        self.write("(");
        write_source(self);
        self.write(")");
    }

    /// Compute NZCV from a wrapping unsigned result. In particular CMN
    /// cannot be expressed as a signed comparison with -b at INT_MIN.
    fn integer_flags(&mut self, bits: u8, add: bool, condition: FlagCondition) {
        use FlagCondition::*;
        let mnemonic = if add { "cmn" } else { "cmp" };
        let (suffix, test) = match condition {
            E => ("eq", "r == 0"),
            Ne => ("ne", "r != 0"),
            Ult => ("lo", "r >= a"),
            Uge => ("hs", "r < a"),
            Ule => ("ls", "r >= a || r == 0"),
            Ugt => ("hi", "r < a && r != 0"),
            Slt => ("lt", "n != v"),
            Sge => ("ge", "n == v"),
            Sle => ("le", "r == 0 || n != v"),
            Sgt => ("gt", "r != 0 && n == v"),
            Neg => ("mi", "n"),
            NonNegative => ("pl", "!n"),
            Overflow => ("vs", "v"),
            NoOverflow => ("vc", "!v"),
        };
        let name = format!("sleuthre_{mnemonic}{bits}_{suffix}");
        self.write(&name);
        self.helpers.entry(name.clone()).or_insert_with(|| {
            let ty = format!("uint{bits}_t");
            let op = if add { "+" } else { "-" };
            let sign = bits - 1;
            // Several decompiled functions may use the same test when
            // combined in one C translation unit.
            let guard = format!("{}_DEFINED", name.to_ascii_uppercase());
            let mut s = format!(
                "#ifndef {guard}\n#define {guard}\nstatic inline bool {name}({ty} a, {ty} b) {{\n    {ty} r = a {op} b;\n"
            );
            if matches!(condition, Neg | NonNegative | Slt | Sle | Sge | Sgt) {
                s.push_str(&format!("    bool n = (r >> {sign}) != 0;\n"));
            }
            if matches!(condition, Overflow | NoOverflow | Slt | Sle | Sge | Sgt) {
                let signs = if add { "~(a ^ b)" } else { "(a ^ b)" };
                s.push_str(&format!(
                    "    bool v = (({signs} & (a ^ r)) >> {sign}) != 0;\n"
                ));
            }
            s.push_str(&format!("    return {test};\n}}\n#endif\n\n"));
            s
        });
    }

    fn rounding(&mut self, mode: RoundingMode, bits: u8) {
        self.needs_math = true;
        let suffix = if bits == 32 { "f" } else { "" };
        let function = match mode {
            RoundingMode::Floor => "floor",
            RoundingMode::Ceiling => "ceil",
            RoundingMode::TowardZero => "trunc",
            RoundingMode::NearestAway => "round",
            RoundingMode::Current => "nearbyint",
            RoundingMode::NearestEven => {
                // C11 remainder uses the nearest even quotient independent
                // of the current rounding mode. Preserve the sign of zero.
                let name = format!("sleuthre_roundeven_f{bits}");
                self.write(&name);
                self.helpers.entry(name.clone()).or_insert_with(|| {
                    let ty = if bits == 32 { "float" } else { "double" };
                    format!(
                        "static inline {ty} {name}({ty} x) {{
    if (!isfinite(x)) return x;
    return copysign{suffix}(x - remainder{suffix}(x, 1.0{suffix}), x);
}}

"
                    )
                });
                return;
            }
        };
        self.write(function);
        self.write(suffix);
    }

    /// The C cast is defined only for a representable truncated result.
    /// Guard it in a helper so the original expression is evaluated once.
    fn truncate(
        &mut self,
        integer: ConversionInt,
        bits: u8,
        saturate: bool,
        fractional_bits: u8,
        operand: &HlilExpr,
    ) {
        use ConversionInt::*;
        let ty = integer.primitive().display_name();
        let fp = if bits == 32 { "float" } else { "double" };
        let mode = if saturate { "fcvtz" } else { "cvtt" };
        let mut name = format!("sleuthre_{mode}_f{bits}_{ty}");
        if fractional_bits != 0 {
            self.needs_math = true;
            name.push_str(&format!("_frac{fractional_bits}"));
        }
        self.write(&name);
        self.helpers.entry(name.clone()).or_insert_with(|| {
            let (exp, min, max) = match integer {
                I32 => (31, "INT32_MIN", "INT32_MAX"),
                U32 => (32, "0", "UINT32_MAX"),
                I64 => (63, "INT64_MIN", "INT64_MAX"),
                U64 => (64, "0", "UINT64_MAX"),
            };
            // Test the unscaled input first. For a full-width signed
            // fraction the saturation bounds are -0.5 and +0.5.
            let exp = exp - i32::from(fractional_bits);
            let mut s = format!("static inline {ty} {name}({fp} x) {{\n");
            if saturate {
                s.push_str("    if (x != x) return 0;\n");
                let lower = if min == "0" {
                    "0".into()
                } else {
                    format!("-0x1p{exp}")
                };
                s.push_str(&format!(
                    "    if (x <= {lower}) return {min};\n    if (x >= 0x1p{exp}) return {max};\n"
                ));
            } else if min == "0" {
                s.push_str(&format!(
                    "    if (!(x > -1 && x < 0x1p{exp})) return {max};\n"
                ));
            } else {
                s.push_str(&format!(
                    "    if (!(x >= -0x1p{exp} && x < 0x1p{exp})) return {min};\n"
                ));
            }
            if fractional_bits == 0 {
                s.push_str(&format!("    return ({ty})x;\n}}\n\n"));
            } else {
                let scale = if bits == 32 { "ldexpf" } else { "ldexp" };
                s.push_str(&format!(
                    "    return ({ty}){scale}(x, {fractional_bits});\n}}\n\n"
                ));
            }
            s
        });
        self.write("(");
        write_child(self, operand, 0, false);
        self.write(")");
    }
}

/// Convert an MLIL expression to HLIL (strip SSA versions, simplify names).
pub fn mlil_to_hlil_expr(expr: &MlilExpr) -> HlilExpr {
    if let Some((source, 128)) = expr.vector_copy() {
        return HlilExpr::Var(pretty_var_name(source));
    }
    match expr {
        MlilExpr::Var(ssa) => HlilExpr::Var(pretty_var_name(ssa)),
        MlilExpr::Cast {
            signed,
            bits,
            operand,
        } => HlilExpr::Cast {
            signed: *signed,
            bits: *bits,
            operand: Box::new(mlil_to_hlil_expr(operand)),
        },
        MlilExpr::Const(v) => HlilExpr::Const(*v),
        MlilExpr::Load { addr, size } => HlilExpr::Deref {
            addr: Box::new(mlil_to_hlil_expr(addr)),
            size: *size,
        },
        MlilExpr::BinOp { op, left, right } => HlilExpr::BinOp {
            op: *op,
            left: Box::new(mlil_to_hlil_expr(left)),
            right: Box::new(mlil_to_hlil_expr(right)),
        },
        MlilExpr::UnaryOp { op, operand } => HlilExpr::UnaryOp {
            op: *op,
            operand: Box::new(mlil_to_hlil_expr(operand)),
        },
        MlilExpr::Phi(vars) => {
            // Raw SSA displays the merge explicitly. Selecting the first input
            // would silently discard every other predecessor.
            HlilExpr::Call {
                target: Box::new(HlilExpr::Var("phi".into())),
                args: vars
                    .iter()
                    .map(|v| HlilExpr::Var(pretty_var_name(v)))
                    .collect(),
            }
        }
        MlilExpr::Call { target, args } => HlilExpr::Call {
            target: Box::new(mlil_to_hlil_expr(target)),
            args: args.iter().map(mlil_to_hlil_expr).collect(),
        },
        MlilExpr::Select(args) => {
            HlilExpr::Select(Box::new(args.each_ref().map(mlil_to_hlil_expr)))
        }
        MlilExpr::VectorOp {
            kind,
            element_type,
            width,
            operands,
        } => HlilExpr::VectorOp {
            kind: kind.clone(),
            element_type: *element_type,
            width: *width,
            operands: operands.iter().map(mlil_to_hlil_expr).collect(),
        },
    }
}

/// Assign friendly names to registers for common architectures so the output
/// reads like C rather than disassembly. Unknown register names pass through
/// verbatim (they are already valid C identifiers).
/// The display name a register would render as in pseudocode (no version
/// suffix). Used so a recovered parameter is named identically to the body's
/// reads of that register, binding them instead of leaving a phantom
/// uninitialized local.
pub(crate) fn register_display_name(canonical_reg: &str) -> String {
    pretty_var_name(&SsaVar {
        name: canonical_reg.to_string(),
        version: 0,
    })
}

pub(super) fn pretty_var_name(ssa: &SsaVar) -> String {
    let base: &str = match ssa.name.as_str() {
        // x86 / x86-64 general-purpose: GAS-style low halves map to the same alias.
        "rax" | "eax" | "ax" | "al" | "ah" => "result",
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "counter",
        "rdx" | "edx" | "dx" | "dl" | "dh" => "data",
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "base",
        "rsi" | "esi" | "si" | "sil" => "src",
        "rdi" | "edi" | "di" | "dil" => "dst",
        "rbp" | "ebp" | "bp" | "bpl" => "frame",
        "rsp" | "esp" | "sp" | "spl" => "sp",
        "r8" | "r8d" | "r8w" | "r8b" => "r8",
        "r9" | "r9d" | "r9w" | "r9b" => "r9",
        "r10" | "r10d" | "r10w" | "r10b" => "r10",
        "r11" | "r11d" | "r11w" | "r11b" => "r11",
        "r12" | "r12d" | "r12w" | "r12b" => "r12",
        "r13" | "r13d" | "r13w" | "r13b" => "r13",
        "r14" | "r14d" | "r14w" | "r14b" => "r14",
        "r15" | "r15d" | "r15w" | "r15b" => "r15",
        "rip" | "eip" | "ip" => "pc",

        // ARM64 general-purpose: x0–x30 and w0–w30 share aliases.
        "x0" | "w0" => "arg0",
        "x1" | "w1" => "arg1",
        "x2" | "w2" => "arg2",
        "x3" | "w3" => "arg3",
        "x4" | "w4" => "arg4",
        "x5" | "w5" => "arg5",
        "x6" | "w6" => "arg6",
        "x7" | "w7" => "arg7",
        "x29" | "w29" | "fp" => "frame",
        "x30" | "w30" | "lr" => "return_address",

        // 32-bit ARM common aliases.
        "r0" => "arg0",
        "r1" => "arg1",
        "r2" => "arg2",
        "r3" => "arg3",
        "r4" => "r4",
        "r5" => "r5",
        "r6" => "r6",
        "r7" => "r7",

        // MIPS argument/temporary/saved registers.
        "a0" | "$a0" => "arg0",
        "a1" | "$a1" => "arg1",
        "a2" | "$a2" => "arg2",
        "a3" | "$a3" => "arg3",
        "v0" | "$v0" => "result",
        "v1" | "$v1" => "result_hi",
        "t0" | "$t0" => "tmp0",
        "t1" | "$t1" => "tmp1",
        "t2" | "$t2" => "tmp2",
        "t3" | "$t3" => "tmp3",

        // RISC-V ABI names — avoid the raw `x10..x13` form which collides
        // with ARM64's x-registers.
        "a4" | "$a4" => "arg4",
        "a5" | "$a5" => "arg5",
        "a6" | "$a6" => "arg6",
        "a7" | "$a7" => "arg7",

        // Synthetic / internal pseudo-registers pass through unchanged.
        name if name.starts_with("__") => return name.to_string(),
        name => name,
    };
    // The unknown-definition sentinel renders as the bare name, like
    // version 0: both stand for "the incoming/ambient value".
    if ssa.version > 0 && ssa.version != super::mlil::VER_UNKNOWN {
        format!("{}_{}", base, ssa.version)
    } else {
        base.to_string()
    }
}

/// Render HLIL as structured C-like pseudocode.
///
/// This fallback path emits a best-effort signature (`int name(void)`) plus the
/// minimum includes required for the typed dereferences and bool operators
/// produced by the formatter. It is intended to be syntactically valid C so
/// that the output can be piped into a compiler for sanity-checking.
pub fn render_pseudocode(name: &str, stmts: &[HlilStmt]) -> DecompiledCode {
    let mut w = SourceWriter::new();
    w.write("// Decompiled with Sleuthre\n");
    w.write("#include <stdint.h>\n");
    w.write("#include <stdbool.h>\n\n");
    w.helpers_at = w.code.text.len();
    w.write("int ");
    w.write(name);
    w.write("(void) {\n");
    w.indent();
    for stmt in stmts {
        write_stmt(&mut w, stmt);
    }
    // Emit a safe fall-through return so gcc -Wreturn-type stays quiet when
    // the recovered body has no explicit terminator.
    if !stmt_list_terminates(stmts) {
        w.write_indent();
        w.write("return 0;\n");
    }
    w.unindent();
    w.write("}\n");
    w.finish()
}

/// Render HLIL as structured C-like pseudocode with function signature information.
pub fn render_pseudocode_with_info(
    name: &str,
    stmts: &[HlilStmt],
    info: &crate::il::structuring::DecompileInfo,
    types: &crate::types::TypeManager,
) -> DecompiledCode {
    render_with_origins(
        name,
        stmts,
        info,
        types,
        Default::default(),
        &Default::default(),
        Default::default(),
        Endianness::Little,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_with_origins(
    name: &str,
    stmts: &[HlilStmt],
    info: &crate::il::structuring::DecompileInfo,
    types: &crate::types::TypeManager,
    origins: CallOrigins,
    calls: &std::collections::BTreeMap<u64, crate::project::CallPrototype>,
    expressions: super::origins::Expressions,
    endianness: Endianness,
) -> DecompiledCode {
    let mut w = SourceWriter::new();
    w.endianness = endianness;
    w.needs_vec128 = info.return_type == VEC128
        || info
            .params
            .iter()
            .chain(&info.locals)
            .any(|(ty, _)| ty == VEC128);
    w.call_origins = origins;
    w.expressions = expressions;
    for (&a, p) in calls {
        for (i, t) in p.parameters.iter().enumerate() {
            w.casts.insert((a, i), t.clone());
        }
    }
    w.write("// Decompiled with Sleuthre\n\n");

    // Includes. Entries prefixed with `<GUARDED>` are wrapped in a
    // preprocessor guard so that SIMD intrinsic headers do not break builds
    // on non-x86 targets. `info.includes` is an ordered set, so the emitted
    // sequence is stable across runs.
    for inc in &info.includes {
        if let Some(rest) = inc.strip_prefix("<GUARDED>") {
            w.write("#if defined(__x86_64__) || defined(__i386__)\n");
            w.write("#include <");
            w.write(rest);
            w.write(">\n");
            w.write("#endif\n");
        } else {
            w.write("#include <");
            w.write(inc);
            w.write(">\n");
        }
    }
    if !info.includes.is_empty() {
        w.newline();
    }

    // Type definitions, in the ordered set's order for the same reason.
    if !info.required_types.is_empty() {
        let mut written = std::collections::HashSet::new();
        for type_name in &info.required_types {
            write_dependencies(&mut w, type_name, types, &mut written, 0);
        }
        w.newline();
    }

    // Function signature
    w.helpers_at = w.code.text.len();
    w.write_annotated(
        &info.return_type,
        AnnotationKind::Type(info.return_type.clone()),
    );
    w.write(" ");
    w.write(name);
    w.write("(");
    if info.params.is_empty() {
        w.write("void");
    } else {
        for (i, (ty, pname)) in info.params.iter().enumerate() {
            if i > 0 {
                w.write(", ");
            }
            w.write_annotated(ty, AnnotationKind::Type(ty.clone()));
            w.write(" ");
            w.write_annotated(pname, AnnotationKind::Local(pname.clone()));
        }
    }
    w.write(") {\n");
    w.indent();

    // Local variable declarations
    for (ty, lname) in &info.locals {
        w.write_indent();
        w.write_annotated(ty, AnnotationKind::Type(ty.clone()));
        w.write(" ");
        w.write_annotated(lname, AnnotationKind::Local(lname.clone()));
        w.write(";\n");
    }
    if !info.locals.is_empty() {
        w.newline();
    }

    // Body
    for stmt in stmts {
        write_stmt(&mut w, stmt);
    }
    w.unindent();
    w.write("}\n");
    w.finish()
}

/// Embedded types must be complete before their enclosing declaration.
/// A broken project can contain cycles or very deep type chains.
fn write_dependencies<'a>(
    w: &mut SourceWriter,
    name: &str,
    types: &'a crate::types::TypeManager,
    written: &mut std::collections::HashSet<&'a str>,
    depth: usize,
) {
    use crate::types::{CompoundType, TypeRef};
    let Some(ty) = types.get_type(name) else {
        return;
    };
    if depth >= 32 || !written.insert(ty.name()) {
        return;
    }
    let mut visit = |mut t: &TypeRef| {
        while let TypeRef::Array { element, .. }
        | TypeRef::Const(element)
        | TypeRef::Volatile(element) = t
        {
            t = element;
        }
        if let TypeRef::Named(child) = t {
            write_dependencies(w, child, types, written, depth + 1);
        }
    };
    match ty {
        CompoundType::Struct { fields, .. } | CompoundType::Union { fields, .. } => {
            for field in fields {
                visit(&field.type_ref)
            }
        }
        CompoundType::Typedef { target, .. } => visit(target),
        CompoundType::Enum { .. } => {}
    }
    write_type_definition(w, ty, types);
    w.newline();
}

fn write_type_definition(
    w: &mut SourceWriter,
    cty: &crate::types::CompoundType,
    types: &crate::types::TypeManager,
) {
    use crate::types::CompoundType;
    match cty {
        CompoundType::Struct { name, fields, .. } | CompoundType::Union { name, fields, .. } => {
            let kind = if matches!(cty, CompoundType::Struct { .. }) {
                "struct"
            } else {
                "union"
            };
            // Explicit gaps preserve observed offsets and array strides even
            // when the host compiler would align a nested record differently.
            let packed = fields
                .iter()
                .all(|f| f.bit_size.is_none() && types.size_of(&f.type_ref) > 0);
            if packed {
                w.write("#pragma pack(push, 1)\n");
            }
            w.write("typedef ");
            w.write(kind);
            w.write(" ");
            w.write_annotated(name, AnnotationKind::Type(name.clone()));
            w.write(" {\n");
            w.indent();
            let mut end = 0;
            let gap = |w: &mut SourceWriter, at: usize, next: usize| {
                if packed && kind == "struct" && next > at {
                    w.write_indent();
                    w.write(&format!("uint8_t _gap_{at:x}[{}];\n", next - at));
                }
            };
            for field in fields {
                gap(w, end, field.offset);
                if packed {
                    end = field.offset.saturating_add(types.size_of(&field.type_ref));
                }
                w.write_indent();
                let mut ty = &field.type_ref;
                let mut dimensions = String::new();
                while let crate::types::TypeRef::Array { element, count } = ty {
                    dimensions.push_str(&format!("[{count}]"));
                    ty = element;
                }
                let display = ty.display_name();
                w.write_annotated(&display, AnnotationKind::Type(display.clone()));
                w.write(" ");
                w.write(&field.name);
                w.write(&dimensions);
                w.write(";\n");
            }
            gap(w, end, cty.size(types.arch));
            w.unindent();
            w.write("} ");
            w.write(name);
            w.write(";\n");
            if packed {
                w.write("#pragma pack(pop)\n");
            }
        }
        CompoundType::Enum { name, variants, .. } => {
            w.write("enum ");
            w.write(name);
            w.write(" {\n");
            w.indent();
            for (vname, val) in variants {
                w.write_indent();
                w.write(vname);
                w.write(" = ");
                w.write(&val.to_string());
                w.write(",\n");
            }
            w.unindent();
            w.write("};\n");
        }
        CompoundType::Typedef { name, target } => {
            w.write("typedef ");
            w.write_annotated(
                &target.display_name(),
                AnnotationKind::Type(target.display_name()),
            );
            w.write(" ");
            w.write(name);
            w.write(";\n");
        }
    }
}

/// Format an integer constant as an unambiguous C literal.
///
/// Small positive values are emitted in decimal so boolean-looking conditions
/// read naturally (`if (x == 0)`). Larger values are hex. A suffix is attached
/// whenever the magnitude forces the literal out of `int` range:
/// - fits in `int32_t` → no suffix
/// - fits in `uint32_t` → `u` (unsigned int)
/// - fits in `int64_t` → `LL` (long long)
/// - otherwise → `ULL` (unsigned long long)
pub(crate) fn format_c_integer_literal(v: u64) -> String {
    let suffix = if v <= i32::MAX as u64 {
        ""
    } else if v <= u32::MAX as u64 {
        "u"
    } else if v <= i64::MAX as u64 {
        "LL"
    } else {
        "ULL"
    };
    if v <= 9 {
        format!("{}{}", v, suffix)
    } else {
        format!("0x{:x}{}", v, suffix)
    }
}

fn stmt_list_terminates(stmts: &[HlilStmt]) -> bool {
    matches!(
        stmts.last().map(HlilStmt::statement),
        Some(HlilStmt::Return(_))
            | Some(HlilStmt::Break)
            | Some(HlilStmt::Continue)
            | Some(HlilStmt::Goto(_))
    )
}

fn write_stmt(w: &mut SourceWriter, stmt: &HlilStmt) {
    if !matches!(stmt, HlilStmt::Located { .. }) {
        w.write_indent();
    }
    match stmt {
        HlilStmt::Located {
            addresses,
            statement,
        } => {
            let start = w.code.text.len();
            let previous = w.call_site;
            w.call_site = addresses.first().copied();
            write_stmt(w, statement);
            w.call_site = previous;
            // Highlight just the condition line of a control structure, never its body.
            let rendered = w.code.text[start..].trim_end_matches('\n');
            let offset = if matches!(statement.as_ref(), HlilStmt::DoWhile { .. }) {
                rendered.rfind('\n').map_or(0, |i| i + 1)
            } else {
                0
            };
            let line = rendered[offset..].lines().next().unwrap_or_default();
            if !line.is_empty() {
                w.code
                    .annotations
                    .extend(addresses.iter().map(|&address| SourceAnnotation {
                        start: start + offset,
                        end: start + offset + line.len(),
                        kind: AnnotationKind::Instruction(address),
                    }));
            }
        }
        HlilStmt::Assign { dest, src } => {
            write_assignment(w, dest, src, write_mapped);
            w.write(";\n");
        }
        HlilStmt::Store {
            addr,
            value,
            size: 16,
        } => {
            w.copy_access(addr, 16, true);
            w.write(", ");
            write_mapped(w, value);
            w.write(");\n");
        }
        HlilStmt::Store { addr, value, .. } => {
            w.write("*");
            write_expr_prec(w, addr, 10);
            w.write(" = ");
            write_mapped(w, value);
            w.write(";\n");
        }
        HlilStmt::Expr(e) => {
            write_expr(w, e);
            w.write(";\n");
        }
        HlilStmt::Return(opt) => {
            w.write("return");
            if let Some(e) = opt {
                w.write(" ");
                write_mapped(w, e);
            }
            w.write(";\n");
        }
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            w.write("if (");
            write_mapped(w, cond);
            w.write(") {\n");
            w.indent();
            for s in then_body {
                write_stmt(w, s);
            }
            w.unindent();
            w.write_indent();
            w.write("}");
            if !else_body.is_empty() {
                w.write(" else {\n");
                w.indent();
                for s in else_body {
                    write_stmt(w, s);
                }
                w.unindent();
                w.write_indent();
                w.write("}");
            }
            w.newline();
        }
        HlilStmt::While { cond, body } => {
            w.write("while (");
            write_mapped(w, cond);
            w.write(") {\n");
            w.indent();
            for s in body {
                write_stmt(w, s);
            }
            w.unindent();
            w.write_indent();
            w.write("}\n");
        }
        HlilStmt::DoWhile { body, cond } => {
            w.write("do {\n");
            w.indent();
            for s in body {
                write_stmt(w, s);
            }
            w.unindent();
            w.write_indent();
            w.write("} while (");
            write_mapped(w, cond);
            w.write(");\n");
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            w.write("for (");
            write_stmt_inline(w, init);
            w.write("; ");
            write_mapped(w, cond);
            w.write("; ");
            write_stmt_inline(w, update);
            w.write(") {\n");
            w.indent();
            for s in body {
                write_stmt(w, s);
            }
            w.unindent();
            w.write_indent();
            w.write("}\n");
        }
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            w.write("switch (");
            write_mapped(w, cond);
            w.write(") {\n");
            w.indent();
            for (val, body) in cases {
                w.write_indent();
                w.write(&format!("case 0x{:x}:\n", val));
                w.indent();
                for s in body {
                    write_stmt(w, s);
                }
                w.write_indent();
                w.write("break;\n");
                w.unindent();
            }
            if !default.is_empty() {
                w.write_indent();
                w.write("default:\n");
                w.indent();
                for s in default {
                    write_stmt(w, s);
                }
                // Match every case arm: emit `break;` unless the body already ends
                // in a terminator. Keeping this symmetric prevents unintended
                // fall-through when the output is compiled.
                if !stmt_list_terminates(default) {
                    w.write_indent();
                    w.write("break;\n");
                }
                w.unindent();
            }
            w.unindent();
            w.write_indent();
            w.write("}\n");
        }
        HlilStmt::Break => {
            w.write("break;\n");
        }
        HlilStmt::Continue => {
            w.write("continue;\n");
        }
        HlilStmt::Label(addr) => {
            w.unindent();
            w.write_indent();
            w.write(&format!("label_{:x}:\n", addr));
            w.indent();
        }
        HlilStmt::Goto(addr) => {
            w.write(&format!("goto label_{:x};\n", addr));
        }
        HlilStmt::IndirectGoto(target) => {
            w.write("goto *(");
            write_expr(w, target);
            w.write(");\n");
        }
        HlilStmt::Block(stmts) => {
            for s in stmts {
                write_stmt(w, s);
            }
        }
        HlilStmt::Comment(text) => {
            w.write("// ");
            w.write(text);
            w.newline();
        }
    }
}

fn write_stmt_inline(w: &mut SourceWriter, stmt: &HlilStmt) {
    match stmt.statement() {
        HlilStmt::Assign { dest, src } => {
            write_assignment(w, dest, src, write_expr);
        }
        HlilStmt::Expr(e) => write_expr(w, e),
        _ => {}
    }
}

fn needs_copy(addr: &HlilExpr, size: u8) -> bool {
    if size == 16 {
        return true;
    }
    let address = match addr {
        HlilExpr::Const(a) | HlilExpr::Global(a, _) => *a,
        HlilExpr::AddrOf(inner) => return needs_copy(inner, size),
        _ => return false,
    };
    matches!(size, 2 | 4 | 8) && !address.is_multiple_of(u64::from(size))
}

fn write_assignment(
    w: &mut SourceWriter,
    dest: &HlilExpr,
    src: &HlilExpr,
    write_src: fn(&mut SourceWriter, &HlilExpr),
) {
    if let HlilExpr::Deref { addr, size } = dest
        && needs_copy(addr, *size)
    {
        w.copy_access(addr, *size, true);
        w.write(", ");
        write_src(w, src);
        w.write(")");
    } else {
        write_expr(w, dest);
        w.write(" = ");
        write_src(w, src);
    }
}

fn write_expr(w: &mut SourceWriter, expr: &HlilExpr) {
    write_expr_prec(w, expr, 0);
}

fn write_mapped(w: &mut SourceWriter, expr: &HlilExpr) {
    w.path = 1;
    write_expr(w, expr);
    w.path = 0;
}

fn write_child(w: &mut SourceWriter, expr: &HlilExpr, prec: u8, right: bool) {
    let prev = w.path;
    w.path = if prev == 0 || prev >= 1 << 62 {
        0
    } else {
        prev * 2 + u64::from(right)
    };
    write_expr_prec(w, expr, prec);
    w.path = prev;
}

// Reserve the right subtree for the last two operands of a ternary
// expression so that all three operands have distinct expression paths.
fn write_ternary_tail(w: &mut SourceWriter, second: &HlilExpr, third: &HlilExpr, separator: &str) {
    let prev = w.path;
    w.path = if prev == 0 || prev >= 1 << 62 {
        0
    } else {
        prev * 2 + 1
    };
    write_child(w, second, 0, false);
    w.write(separator);
    write_child(w, third, 0, true);
    w.path = prev;
}

fn write_expr_prec(w: &mut SourceWriter, expr: &HlilExpr, parent_prec: u8) {
    let start = w.code.text.len();
    let calculation = write_inner(w, expr, parent_prec);
    let end = w.code.text.len();
    if let Some(instruction) = w.call_site
        && w.path != 0
        && end > start
    {
        let producers = w
            .expressions
            .sites
            .get(&(instruction, w.path))
            .cloned()
            .unwrap_or_default();
        w.code.annotations.push(SourceAnnotation {
            start,
            end,
            kind: AnnotationKind::Expression {
                instruction,
                producers,
                path: w.path,
                literal: matches!(expr, HlilExpr::Const(_)),
                edited: false,
                calculation: calculation
                    .or_else(|| {
                        let HlilExpr::Const(v) = expr else {
                            return None;
                        };
                        let (result, recipe) = w.expressions.folds.get(&instruction)?;
                        (w.path == 1 && v == result).then_some(*recipe)
                    })
                    .map(Box::new),
            },
        });
    }
}

fn write_inner(w: &mut SourceWriter, expr: &HlilExpr, parent_prec: u8) -> Option<Calculation> {
    match expr {
        HlilExpr::Var(name) => {
            let shown = w
                .expressions
                .parameter_names
                .get(name)
                .unwrap_or(name)
                .clone();
            w.write_annotated(&shown, AnnotationKind::Local(shown.clone()));
        }
        HlilExpr::Global(addr, name) => {
            w.write_annotated(name, AnnotationKind::Global(*addr));
        }
        HlilExpr::Const(v) => {
            w.write(&format_c_integer_literal(*v));
        }
        HlilExpr::Deref { addr, size } if needs_copy(addr, *size) => {
            w.copy_access(addr, *size, false);
            w.write(")");
        }
        HlilExpr::Deref { addr, size } => {
            // Emit a typed C dereference: *((T*)(addr)). This compiles under
            // <stdint.h> because the size-to-type map uses standard exact-width types.
            let cast = match size {
                1 => "uint8_t",
                2 => "uint16_t",
                4 => "uint32_t",
                8 => "uint64_t",
                _ => "uint8_t",
            };
            w.write(&format!("*(({} *)(", cast));
            write_child(w, addr, 0, false);
            w.write("))");
        }
        HlilExpr::Select(args) => {
            if parent_prec > 0 {
                w.write("(");
            }
            write_child(w, &args[0], 1, false);
            w.write(" ? ");
            write_ternary_tail(w, &args[1], &args[2], " : ");
            if parent_prec > 0 {
                w.write(")");
            }
        }
        HlilExpr::BinOp {
            op: BinOp::TestCmp { bits, condition },
            left,
            right,
        } => {
            use FlagCondition::*;
            // Logical flag writes clear C and V. Signed comparisons then
            // reduce to a signed test of the masked result against zero.
            let relation = match condition {
                E => " == 0",
                Ne => " != 0",
                Neg | Slt => " < 0",
                NonNegative | Sge => " >= 0",
                Sle => " <= 0",
                Sgt => " > 0",
                Ult | Ule | NoOverflow => {
                    w.write("true");
                    return None;
                }
                Uge | Ugt | Overflow => {
                    w.write("false");
                    return None;
                }
            };
            let cast = format!("(uint{bits}_t)");
            if parent_prec >= 7 {
                w.write("(");
            }
            if !matches!(condition, E | Ne) {
                w.write(&format!("(int{bits}_t)"));
            }
            w.write("(");
            w.write(&cast);
            write_child(w, left, 11, false);
            w.write(" & ");
            w.write(&cast);
            write_child(w, right, 11, true);
            w.write(")");
            w.write(relation);
            if parent_prec >= 7 {
                w.write(")");
            }
        }
        HlilExpr::BinOp {
            op:
                BinOp::IntCmp {
                    bits,
                    add,
                    condition,
                },
            left,
            right,
        } => {
            use FlagCondition::*;
            if *add || matches!(condition, Neg | NonNegative | Overflow | NoOverflow) {
                w.integer_flags(*bits, *add, *condition);
                w.write("(");
                write_child(w, left, 0, false);
                w.write(", ");
                write_child(w, right, 0, true);
                w.write(")");
            } else {
                let signed = matches!(condition, Slt | Sle | Sgt | Sge);
                let cast = format!("({}int{bits}_t)", if signed { "" } else { "u" });
                if parent_prec >= 7 {
                    w.write("(");
                }
                w.write(&cast);
                write_child(w, left, 11, false);
                w.write(match condition {
                    E => " == ",
                    Ne => " != ",
                    Ult | Slt => " < ",
                    Ule | Sle => " <= ",
                    Uge | Sge => " >= ",
                    Ugt | Sgt => " > ",
                    _ => unreachable!(),
                });
                w.write(&cast);
                write_child(w, right, 11, true);
                if parent_prec >= 7 {
                    w.write(")");
                }
            }
        }
        HlilExpr::BinOp {
            op:
                BinOp::FloatCmp {
                    relation,
                    negated,
                    bits,
                },
            left,
            right,
        } => {
            use crate::il::llil::FloatRelation::*;
            let unordered = *relation == Unordered;
            let invert = *negated && *relation != Eq;
            let wrap = !unordered && (invert || parent_prec >= 7);
            if invert {
                w.write("!");
            }
            if unordered {
                w.needs_math = true;
                w.write("isunordered(");
            } else if wrap {
                w.write("(");
            }
            write_child(w, left, 8, false);
            w.write(match relation {
                Eq if *negated => " != ",
                Eq => " == ",
                Lt => " < ",
                Le => " <= ",
                Gt => " > ",
                Ge => " >= ",
                Unordered => ", ",
            });
            if matches!(right.as_ref(), HlilExpr::Const(0)) {
                w.write(if *bits == 32 { "0.0f" } else { "0.0" });
            } else {
                write_child(w, right, 8, true);
            }
            if unordered || wrap {
                w.write(")");
            }
        }
        HlilExpr::BinOp { op, left, right } => {
            let start = w.code.text.len();
            let prec = op_precedence(op);
            if prec < parent_prec {
                w.write("(");
            }
            // Make mixed short-circuit conditions explicit, including
            // the higher-precedence AND nested inside an OR.
            let child_prec = |expr: &HlilExpr, normal| {
                if *op == BinOp::LogicalOr
                    && matches!(
                        expr,
                        HlilExpr::BinOp {
                            op: BinOp::LogicalAnd,
                            ..
                        }
                    )
                {
                    op_precedence(&BinOp::LogicalAnd) + 1
                } else {
                    normal
                }
            };
            write_child(w, left, child_prec(left, prec), false);
            let left_end = u16::try_from(w.code.text.len() - start).ok();
            w.write(" ");
            w.write(&op.to_string());
            w.write(" ");
            write_child(w, right, child_prec(right, prec + 1), true);
            if prec < parent_prec {
                w.write(")");
            }
            return left_end.map(|left_end|Calculation::Binary{
                op:*op,left_end, wrapped:prec<parent_prec,
                same_local:matches!((left.as_ref(),right.as_ref()),(HlilExpr::Var(a),HlilExpr::Var(b)) if a==b)
            });
        }
        HlilExpr::UnaryOp { op, operand } => {
            let cast = |w: &mut SourceWriter, integer: ConversionInt, bits| {
                let fp = if bits == 32 { "float" } else { "double" };
                w.write(&format!("({fp})({})", integer.primitive().display_name()));
                write_child(w, operand, 11, false);
            };
            let prefix = |w: &mut SourceWriter, text: &str| {
                w.write(text);
                write_child(w, operand, 11, false);
            };
            match *op {
                UnaryOp::FloatFromBits { bits } => {
                    let ty = if bits == 32 { "float" } else { "double" };
                    let name = format!("sleuthre_f{bits}_from_bits");
                    w.helpers.entry(name.clone()).or_insert_with(|| {
                        let guard = format!("{}_DEFINED", name.to_ascii_uppercase());
                        format!("#ifndef {guard}\n#define {guard}\n#include <string.h>\nstatic inline {ty} {name}(uint{bits}_t bits) {{\n    {ty} value;\n    memcpy(&value, &bits, sizeof(value));\n    return value;\n}}\n#endif\n\n")
                    });
                    w.write(&format!("{name}("));
                    write_child(w, operand, 0, false);
                    w.write(")");
                }
                UnaryOp::FromInt { integer, bits } => cast(w, integer, bits),
                UnaryOp::FromFixed {
                    integer,
                    bits,
                    fractional_bits,
                } => {
                    w.needs_math = true;
                    w.write(if bits == 32 { "ldexpf(" } else { "ldexp(" });
                    cast(w, integer, bits);
                    w.write(&format!(", -{fractional_bits})"));
                }
                UnaryOp::Round { mode, bits } => {
                    w.rounding(mode, bits);
                    w.write("(");
                    write_child(w, operand, 0, false);
                    w.write(")");
                }
                UnaryOp::Truncate {
                    integer,
                    bits,
                    saturate,
                } => {
                    w.truncate(integer, bits, saturate, 0, operand);
                }
                UnaryOp::ToFixed {
                    integer,
                    bits,
                    fractional_bits,
                } => {
                    w.truncate(integer, bits, true, fractional_bits, operand);
                }
                UnaryOp::ToFloat => prefix(w, "(float)"),
                UnaryOp::ToDouble => prefix(w, "(double)"),
                UnaryOp::Not => prefix(w, "~"),
                UnaryOp::Neg => prefix(w, "-"),
            }
        }
        HlilExpr::Cast {
            signed,
            bits,
            operand,
        } => {
            let ty = match (signed, bits) {
                (true, 8) => "int8_t",
                (true, 16) => "int16_t",
                (true, 32) => "int32_t",
                (true, _) => "int64_t",
                (false, 8) => "uint8_t",
                (false, 16) => "uint16_t",
                (false, 32) => "uint32_t",
                (false, _) => "uint64_t",
            };
            // A cast binds like a unary prefix operator.
            let parens = parent_prec > 9;
            if parens {
                w.write("(");
            }
            w.write(&format!("({})", ty));
            write_child(w, operand, 10, false);
            if parens {
                w.write(")");
            }
        }
        HlilExpr::Call { target, args } => {
            match &**target {
                HlilExpr::Const(addr) => {
                    // Raw address call: cast through a function pointer so the expression
                    // parses as C — `((void (*)(void))0x401000)()`.
                    w.write("((void (*)(void))");
                    w.write_annotated(&format!("0x{:x}", addr), AnnotationKind::Function(*addr));
                    w.write(")");
                }
                HlilExpr::Global(addr, name) => {
                    w.write_annotated(name, AnnotationKind::Function(*addr));
                }
                // Virtual call: `obj->method()` where `method` is a field pointing
                // to a function. Render as-is (FieldAccess already prints member
                // syntax) so the result reads like a C++ method call.
                HlilExpr::FieldAccess { .. } => {
                    write_expr_prec(w, target, 11);
                }
                // Call through an import slot resolved to a name (`call [IAT]`
                // where the IAT entry is a known import): render as a direct
                // call to the import, `MessageBoxA(...)`, instead of the noisy
                // function-pointer-cast deref.
                HlilExpr::Deref { addr, .. } if matches!(&**addr, HlilExpr::Global(_, _)) => {
                    if let HlilExpr::Global(faddr, name) = &**addr {
                        w.write_annotated(name, AnnotationKind::Function(*faddr));
                    }
                }
                // Indirect call through a dereferenced pointer: wrap the target
                // in a function-pointer cast so the expression parses as C.
                HlilExpr::Deref { addr, .. } => {
                    w.write("(*(void (**)(void))(");
                    write_expr_prec(w, addr, 0);
                    w.write("))");
                }
                _ => write_expr_prec(w, target, 11),
            }
            w.write("(");
            for (i, arg) in args.iter().enumerate() {
                if i > 0 {
                    w.write(", ");
                }
                let start = w.code.text.len();
                if let Some(ty) = w.call_site.and_then(|a| w.casts.remove(&(a, i))) {
                    w.write("(");
                    w.write_annotated(&ty, AnnotationKind::Type(ty.clone()));
                    w.write(")");
                    write_expr_prec(w, arg, 10);
                } else {
                    write_expr(w, arg);
                }
                if let Some(call) = w.call_site
                    && let Some(kind) = w.call_origins.remove(&(call, i))
                {
                    w.code.annotations.push(SourceAnnotation {
                        start,
                        end: w.code.text.len(),
                        kind,
                    });
                }
            }
            w.write(")");
        }
        HlilExpr::AddrOf(inner) => {
            w.write("&");
            write_expr_prec(w, inner, 10);
        }
        HlilExpr::FieldAccess {
            base,
            field_name,
            is_ptr,
        } => {
            write_expr_prec(w, base, 11);
            w.write(if *is_ptr { "->" } else { "." });
            w.write(field_name);
        }
        HlilExpr::ArrayAccess { base, index } => {
            write_expr_prec(w, base, 11);
            w.write("[");
            write_expr(w, index);
            w.write("]");
        }
        HlilExpr::VectorOp {
            kind: VectorOpKind::SplatByte { value },
            element_type: VectorElementType::Int8,
            width: width @ (64 | 128),
            ..
        } => {
            // A zero fill already has a clear upper half in either byte order.
            if *width == 64 && *value != 0 {
                w.low64(|w| w.splat_byte(*value));
            } else {
                w.splat_byte(*value);
            }
        }
        HlilExpr::VectorOp {
            kind: VectorOpKind::Move,
            element_type: VectorElementType::Int8,
            width: 64,
            operands,
        } if matches!(operands.as_slice(), [HlilExpr::Var(name)] if name.starts_with('q')) => {
            w.low64(|w| write_child(w, &operands[0], 0, false));
        }
        HlilExpr::VectorOp {
            kind,
            element_type,
            width,
            operands,
        } => {
            if *element_type == VectorElementType::Int8
                && matches!(width, 64 | 128)
                && let Some((op, expression)) = q_byte_helper(kind, operands.len())
                && let Some((left, rest)) = operands.split_first()
                && operands
                    .iter()
                    .all(|arg| matches!(arg, HlilExpr::Var(name) if name.starts_with('q')))
            {
                let emit = |w: &mut SourceWriter| match rest {
                    [a, b] => w.ternary_byte_op_v128(op, expression, left, a, b),
                    _ => w.byte_op_v128(op, expression, left, rest.first()),
                };
                if *width == 64 {
                    w.low64(emit);
                } else {
                    emit(w);
                }
            } else {
                w.write(&fmt_vector_op(kind, *element_type, *width, operands));
            }
        }
    }
    None
}

fn q_byte_helper(kind: &VectorOpKind, arity: usize) -> Option<(&'static str, &'static str)> {
    match (kind, arity) {
        // Conversion back to unsigned char wraps each lane independently.
        (VectorOpKind::Add, 2) => Some(("add_u8", "a[i] + b[i]")),
        (VectorOpKind::Sub, 2) => Some(("sub_u8", "a[i] - b[i]")),
        // Use unsigned arithmetic even on targets with 16-bit int.
        (VectorOpKind::Mul, 2) => Some(("mul_u8", "(unsigned)a[i] * b[i]")),
        (VectorOpKind::MulAccumulate, 3) => Some(("mla_u8", "d[i] + (unsigned)a[i] * b[i]")),
        (VectorOpKind::MulSubtract, 3) => Some(("mls_u8", "d[i] - (unsigned)a[i] * b[i]")),
        (VectorOpKind::BitSelect, 3) => Some(("bit_select", "(d[i] & a[i]) | (~d[i] & b[i])")),
        (VectorOpKind::Neg, 1) => Some(("neg_u8", "0u - a[i]")),
        // Flipping bit 7 maps signed byte order to unsigned order. Select
        // the original byte so no out-of-range signed cast is needed.
        (VectorOpKind::SignedMin, 2) => {
            Some(("min_s8", "(a[i] ^ 0x80u) < (b[i] ^ 0x80u) ? a[i] : b[i]"))
        }
        (VectorOpKind::UnsignedMin, 2) => Some(("min_u8", "a[i] < b[i] ? a[i] : b[i]")),
        (VectorOpKind::SignedMax, 2) => {
            Some(("max_s8", "(a[i] ^ 0x80u) > (b[i] ^ 0x80u) ? a[i] : b[i]"))
        }
        (VectorOpKind::UnsignedMax, 2) => Some(("max_u8", "a[i] > b[i] ? a[i] : b[i]")),
        // Comparison results are full byte masks, including when used by BSL.
        (VectorOpKind::CompareEq, 2) => Some(("eq_u8", "a[i] == b[i] ? 0xff : 0")),
        (VectorOpKind::CompareGt, 2) => {
            Some(("gt_s8", "(a[i] ^ 0x80u) > (b[i] ^ 0x80u) ? 0xff : 0"))
        }
        (VectorOpKind::CompareGe, 2) => {
            Some(("ge_s8", "(a[i] ^ 0x80u) >= (b[i] ^ 0x80u) ? 0xff : 0"))
        }
        (VectorOpKind::CompareUnsignedGt, 2) => Some(("gt_u8", "a[i] > b[i] ? 0xff : 0")),
        (VectorOpKind::CompareUnsignedGe, 2) => Some(("ge_u8", "a[i] >= b[i] ? 0xff : 0")),
        (VectorOpKind::CompareEqZero, 1) => Some(("eq_zero_u8", "a[i] == 0 ? 0xff : 0")),
        (VectorOpKind::CompareGtZero, 1) => {
            Some(("gt_zero_s8", "a[i] != 0 && a[i] < 0x80u ? 0xff : 0"))
        }
        (VectorOpKind::CompareLtZero, 1) => Some(("lt_zero_s8", "a[i] >= 0x80u ? 0xff : 0")),
        (VectorOpKind::CompareLeZero, 1) => {
            Some(("le_zero_s8", "a[i] == 0 || a[i] >= 0x80u ? 0xff : 0"))
        }
        (VectorOpKind::CompareGeZero, 1) => Some(("ge_zero_s8", "a[i] < 0x80u ? 0xff : 0")),
        (VectorOpKind::Not, 1) => Some(("not", "~a[i]")),
        (VectorOpKind::And, 2) => Some(("and", "a[i] & b[i]")),
        (VectorOpKind::Or, 2) => Some(("or", "a[i] | b[i]")),
        (VectorOpKind::Xor, 2) => Some(("xor", "a[i] ^ b[i]")),
        // AArch64 BIC and ORN complement the second source.
        (VectorOpKind::AndNot, 2) => Some(("bic", "a[i] & ~b[i]")),
        (VectorOpKind::OrNot, 2) => Some(("orn", "a[i] | ~b[i]")),
        _ => None,
    }
}

/// Return the precedence level for a binary operator.
/// Higher values bind more tightly.
fn op_precedence(op: &BinOp) -> u8 {
    match op {
        BinOp::Mul
        | BinOp::UDiv
        | BinOp::SDiv
        | BinOp::UMod
        | BinOp::SMod
        | BinOp::FMul
        | BinOp::FDiv => 10,
        BinOp::Add | BinOp::Sub | BinOp::FAdd | BinOp::FSub => 9,
        BinOp::Shl | BinOp::Shr | BinOp::Sar => 8,
        BinOp::TestFlags(_)
        | BinOp::TestCmp { .. }
        | BinOp::IntFlags { .. }
        | BinOp::IntCmp { .. }
        | BinOp::FloatFlags(_)
        | BinOp::FloatCmp { .. }
        | BinOp::CmpEq
        | BinOp::CmpNe
        | BinOp::CmpLt
        | BinOp::CmpLe
        | BinOp::CmpGt
        | BinOp::CmpGe
        | BinOp::CmpUlt
        | BinOp::CmpUle
        | BinOp::CmpUgt
        | BinOp::CmpUge => 7,
        BinOp::And => 6,
        BinOp::Xor => 5,
        BinOp::Or => 4,
        BinOp::LogicalAnd => 2,
        BinOp::LogicalOr => 1,
    }
}

/// Format a SIMD vector operation as a compilable C expression.
///
/// Emits Intel-style intrinsics (`<immintrin.h>`) when the element type and
/// width map onto one; otherwise emits a best-effort placeholder call wrapped
/// in a C block comment so the containing line still parses. The destination
/// operand (operand 0 in MLIL) is NOT rendered here — the surrounding `Assign`
/// is responsible for the `dst = ...` binding.
fn fmt_vector_op(
    kind: &VectorOpKind,
    elem: VectorElementType,
    width: u16,
    operands: &[HlilExpr],
) -> String {
    let fmt_expr_local = |expr: &HlilExpr| match expr {
        HlilExpr::Var(n) => n.clone(),
        HlilExpr::Const(v) => format!("0x{:x}", v),
        _ => "0".into(),
    };
    let op = |i: usize| -> String {
        operands
            .get(i)
            .map(fmt_expr_local)
            .unwrap_or_else(|| "0".into())
    };
    // Operand 0 is the destination in MLIL; sources start at index 0 again in
    // most binary x86 SSE ops (dst == src1). We therefore use op(0) for the
    // first source and op(1) for the second source to match x86 semantics.
    let (s1, s2) = (op(0), op(1));
    let suf = simd_suffix(elem);

    let intrinsic =
        |name: &str, args: &[&str]| -> String { format!("{}({})", name, args.join(", ")) };

    match kind {
        VectorOpKind::Add => intrinsic(&format!("_mm_add_{}", suf), &[&s1, &s2]),
        VectorOpKind::Sub => intrinsic(&format!("_mm_sub_{}", suf), &[&s1, &s2]),
        VectorOpKind::Mul => intrinsic(&format!("_mm_mul_{}", suf), &[&s1, &s2]),
        VectorOpKind::Div => intrinsic(&format!("_mm_div_{}", suf), &[&s1, &s2]),
        VectorOpKind::AddSaturate => intrinsic(&format!("_mm_adds_{}", suf), &[&s1, &s2]),
        VectorOpKind::SubSaturate => intrinsic(&format!("_mm_subs_{}", suf), &[&s1, &s2]),
        VectorOpKind::And => intrinsic("_mm_and_si128", &[&s1, &s2]),
        VectorOpKind::Or => intrinsic("_mm_or_si128", &[&s1, &s2]),
        VectorOpKind::Xor => intrinsic("_mm_xor_si128", &[&s1, &s2]),
        VectorOpKind::Abs => intrinsic(&format!("_mm_abs_{}", suf), &[&s1]),
        VectorOpKind::Min => intrinsic(&format!("_mm_min_{}", suf), &[&s1, &s2]),
        VectorOpKind::Max => intrinsic(&format!("_mm_max_{}", suf), &[&s1, &s2]),
        VectorOpKind::Avg => intrinsic(&format!("_mm_avg_{}", suf), &[&s1, &s2]),
        VectorOpKind::CompareEq => intrinsic(&format!("_mm_cmpeq_{}", suf), &[&s1, &s2]),
        VectorOpKind::CompareGt => intrinsic(&format!("_mm_cmpgt_{}", suf), &[&s1, &s2]),
        VectorOpKind::CompareLt => intrinsic(&format!("_mm_cmplt_{}", suf), &[&s1, &s2]),
        VectorOpKind::ShiftLeft => intrinsic(&format!("_mm_slli_{}", suf), &[&s1, &s2]),
        VectorOpKind::ShiftRight => intrinsic(&format!("_mm_srli_{}", suf), &[&s1, &s2]),
        VectorOpKind::ShiftRightArith => intrinsic(&format!("_mm_srai_{}", suf), &[&s1, &s2]),
        VectorOpKind::Broadcast => intrinsic(&format!("_mm_set1_{}", suf), &[&op(1)]),
        VectorOpKind::Shuffle { mask } => intrinsic(
            &format!("_mm_shuffle_{}", suf),
            &[&op(1), &format!("0x{:x}", mask)],
        ),
        VectorOpKind::ShuffleBytes => intrinsic("_mm_shuffle_epi8", &[&op(1), &op(2)]),
        VectorOpKind::UnpackLow => intrinsic(&format!("_mm_unpacklo_{}", suf), &[&op(1), &op(2)]),
        VectorOpKind::UnpackHigh => intrinsic(&format!("_mm_unpackhi_{}", suf), &[&op(1), &op(2)]),
        VectorOpKind::PackSigned => intrinsic(&format!("_mm_packs_{}", suf), &[&op(1), &op(2)]),
        VectorOpKind::PackUnsigned => intrinsic(&format!("_mm_packus_{}", suf), &[&op(1), &op(2)]),
        VectorOpKind::Blend { mask } => intrinsic(
            &format!("_mm_blend_{}", suf),
            &[&op(1), &op(2), &format!("0x{:x}", mask)],
        ),
        VectorOpKind::BlendVar => {
            intrinsic(&format!("_mm_blendv_{}", suf), &[&op(1), &op(2), &op(3)])
        }
        VectorOpKind::HorizontalAdd => intrinsic(&format!("_mm_hadd_{}", suf), &[&op(1), &op(2)]),
        VectorOpKind::HorizontalSub => intrinsic(&format!("_mm_hsub_{}", suf), &[&op(1), &op(2)]),
        VectorOpKind::Insert { index } => intrinsic(
            &format!("_mm_insert_{}", suf),
            &[&s1, &op(1), &format!("{}", index)],
        ),
        VectorOpKind::Extract { index } => intrinsic(
            &format!("_mm_extract_{}", suf),
            &[&op(1), &format!("{}", index)],
        ),
        VectorOpKind::ConvertIntToFloat => intrinsic("_mm_cvtepi32_ps", &[&op(1)]),
        VectorOpKind::ConvertFloatToInt => intrinsic("_mm_cvtps_epi32", &[&op(1)]),
        VectorOpKind::ConvertWiden => intrinsic("_mm_cvtepi16_epi32", &[&op(1)]),
        VectorOpKind::ConvertNarrow => intrinsic("_mm_packs_epi32", &[&op(1), &op(1)]),
        VectorOpKind::FusedMulAdd => {
            intrinsic(&format!("_mm_fmadd_{}", suf), &[&op(1), &op(2), &op(3)])
        }
        VectorOpKind::FusedMulSub => {
            intrinsic(&format!("_mm_fmsub_{}", suf), &[&op(1), &op(2), &op(3)])
        }
        VectorOpKind::MoveMask => intrinsic(&format!("_mm_movemask_{}", suf), &[&op(1)]),
        VectorOpKind::Zero => intrinsic(&format!("_mm_setzero_{}", suf), &[]),
        _ => {
            let _ = width;
            format!("/* simd {:?} */ 0", kind)
        }
    }
}

/// Map a vector element type to the Intel intrinsic suffix (e.g. `ps`, `epi32`).
fn simd_suffix(elem: VectorElementType) -> &'static str {
    match elem {
        VectorElementType::Int8 => "epi8",
        VectorElementType::Int16 => "epi16",
        VectorElementType::Int32 => "epi32",
        VectorElementType::Int64 => "epi64",
        VectorElementType::Float32 => "ps",
        VectorElementType::Float64 => "pd",
    }
}

impl fmt::Display for DecompiledCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.text)
    }
}

impl fmt::Display for HlilExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut w = SourceWriter::new();
        write_expr(&mut w, self);
        write!(f, "{}", w.finish().text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_simple_function() {
        let stmts = vec![HlilStmt::Return(Some(HlilExpr::Const(42)))];
        let code = render_pseudocode("test", &stmts);
        assert!(code.text.contains("#include <stdint.h>"));
        assert!(code.text.contains("int test(void) {"));
        assert!(code.text.contains("return 0x2a;"));
    }

    #[test]
    fn render_if_else() {
        let stmts = vec![HlilStmt::If {
            cond: HlilExpr::Var("flag".into()),
            then_body: vec![HlilStmt::Return(Some(HlilExpr::Const(1)))],
            else_body: vec![HlilStmt::Return(Some(HlilExpr::Const(0)))],
        }];
        let code = render_pseudocode("test", &stmts);
        assert!(code.text.contains("if (flag)"));
        assert!(code.text.contains("else {"));
    }

    #[test]
    fn render_while_loop() {
        let stmts = vec![HlilStmt::While {
            cond: HlilExpr::Var("flag".into()),
            body: vec![HlilStmt::Expr(HlilExpr::Var("nop".into()))],
        }];
        let code = render_pseudocode("test", &stmts);
        assert!(code.text.contains("while (flag)"));
    }

    #[test]
    fn render_for_loop() {
        let stmts = vec![HlilStmt::For {
            init: Box::new(HlilStmt::Assign {
                dest: HlilExpr::Var("i".into()),
                src: HlilExpr::Const(0),
            }),
            cond: HlilExpr::Var("flag".into()),
            update: Box::new(HlilStmt::Assign {
                dest: HlilExpr::Var("i".into()),
                src: HlilExpr::Const(1),
            }),
            body: vec![],
        }];
        let code = render_pseudocode("test", &stmts);
        assert!(code.text.contains("for (i = 0; flag; i = 1)"));
    }

    #[test]
    fn precedence_add_mul_no_parens_needed() {
        // `a + b * c` -> no parens around mul
        let expr = HlilExpr::BinOp {
            op: BinOp::Add,
            left: Box::new(HlilExpr::Var("a".into())),
            right: Box::new(HlilExpr::BinOp {
                op: BinOp::Mul,
                left: Box::new(HlilExpr::Var("b".into())),
                right: Box::new(HlilExpr::Var("c".into())),
            }),
        };
        let mut w = SourceWriter::new();
        write_expr(&mut w, &expr);
        assert_eq!(w.finish().text, "a + b * c");
    }

    #[test]
    fn precedence_add_in_mul_needs_parens() {
        // `(a + b) * c` -> parens around add
        let expr = HlilExpr::BinOp {
            op: BinOp::Mul,
            left: Box::new(HlilExpr::BinOp {
                op: BinOp::Add,
                left: Box::new(HlilExpr::Var("a".into())),
                right: Box::new(HlilExpr::Var("b".into())),
            }),
            right: Box::new(HlilExpr::Var("c".into())),
        };
        let mut w = SourceWriter::new();
        write_expr(&mut w, &expr);
        assert_eq!(w.finish().text, "(a + b) * c");
    }

    #[test]
    fn precedence_left_associative_sub() {
        // `a - b - c` -> `(a - b) - c` -> no parens
        let expr = HlilExpr::BinOp {
            op: BinOp::Sub,
            left: Box::new(HlilExpr::BinOp {
                op: BinOp::Sub,
                left: Box::new(HlilExpr::Var("a".into())),
                right: Box::new(HlilExpr::Var("b".into())),
            }),
            right: Box::new(HlilExpr::Var("c".into())),
        };
        let mut w = SourceWriter::new();
        write_expr(&mut w, &expr);
        assert_eq!(w.finish().text, "a - b - c");
    }

    #[test]
    fn precedence_right_sub_needs_parens() {
        // `a - (b - c)` -> parens around right sub
        let expr = HlilExpr::BinOp {
            op: BinOp::Sub,
            left: Box::new(HlilExpr::Var("a".into())),
            right: Box::new(HlilExpr::BinOp {
                op: BinOp::Sub,
                left: Box::new(HlilExpr::Var("b".into())),
                right: Box::new(HlilExpr::Var("c".into())),
            }),
        };
        let mut w = SourceWriter::new();
        write_expr(&mut w, &expr);
        assert_eq!(w.finish().text, "a - (b - c)");
    }

    #[test]
    fn precedence_mul_add_no_extra_parens() {
        // `a * b + c` -> no parens
        let expr = HlilExpr::BinOp {
            op: BinOp::Add,
            left: Box::new(HlilExpr::BinOp {
                op: BinOp::Mul,
                left: Box::new(HlilExpr::Var("a".into())),
                right: Box::new(HlilExpr::Var("b".into())),
            }),
            right: Box::new(HlilExpr::Var("c".into())),
        };
        let mut w = SourceWriter::new();
        write_expr(&mut w, &expr);
        assert_eq!(w.finish().text, "a * b + c");
    }

    #[test]
    fn unary_neg_renders() {
        let expr = HlilExpr::UnaryOp {
            op: crate::il::llil::UnaryOp::Neg,
            operand: Box::new(HlilExpr::Var("x".into())),
        };
        let mut w = SourceWriter::new();
        write_expr(&mut w, &expr);
        assert_eq!(w.finish().text, "-x");
    }

    #[test]
    fn unary_not_renders() {
        let expr = HlilExpr::UnaryOp {
            op: crate::il::llil::UnaryOp::Not,
            operand: Box::new(HlilExpr::Var("x".into())),
        };
        let mut w = SourceWriter::new();
        write_expr(&mut w, &expr);
        assert_eq!(w.finish().text, "~x");
    }

    #[test]
    fn unary_of_complex_expr_wraps() {
        let expr = HlilExpr::UnaryOp {
            op: crate::il::llil::UnaryOp::Neg,
            operand: Box::new(HlilExpr::BinOp {
                op: BinOp::Add,
                left: Box::new(HlilExpr::Var("a".into())),
                right: Box::new(HlilExpr::Var("b".into())),
            }),
        };
        let mut w = SourceWriter::new();
        write_expr(&mut w, &expr);
        assert_eq!(w.finish().text, "-(a + b)");
    }

    #[test]
    fn dependencies_extracted_from_annotations() {
        let code = DecompiledCode {
            text: String::new(),
            annotations: vec![
                SourceAnnotation {
                    start: 0,
                    end: 1,
                    kind: AnnotationKind::Function(0x1000),
                },
                SourceAnnotation {
                    start: 2,
                    end: 3,
                    kind: AnnotationKind::Function(0x2000),
                },
                SourceAnnotation {
                    start: 4,
                    end: 5,
                    kind: AnnotationKind::Type("Player".into()),
                },
                SourceAnnotation {
                    start: 6,
                    end: 7,
                    // Primitive types are skipped — they can't be edited.
                    kind: AnnotationKind::Type("uint32_t".into()),
                },
                SourceAnnotation {
                    start: 8,
                    end: 9,
                    kind: AnnotationKind::Local("x".into()),
                },
            ],
        };
        let (callees, types) = code.dependencies();
        assert_eq!(callees.len(), 2);
        assert!(callees.contains(&0x1000));
        assert!(callees.contains(&0x2000));
        assert_eq!(types.len(), 1);
        assert!(types.contains("Player"));
    }

    #[test]
    fn literal_suffixes_by_magnitude() {
        // int32_t range — no suffix.
        assert_eq!(format_c_integer_literal(5), "5");
        assert_eq!(format_c_integer_literal(0x7fff_ffff), "0x7fffffff");
        // uint32_t range — u suffix.
        assert_eq!(format_c_integer_literal(0xffff_ffff), "0xffffffffu");
        // int64_t range — LL suffix.
        assert_eq!(format_c_integer_literal(0x1_0000_0000), "0x100000000LL");
        // uint64_t beyond i64 — ULL.
        assert_eq!(
            format_c_integer_literal(0xffff_ffff_ffff_ffff),
            "0xffffffffffffffffULL"
        );
    }

    #[test]
    fn generated_c_is_compilable() {
        // Build a non-trivial HLIL function and verify that the emitted text
        // compiles with a real C toolchain (syntax-only). Local runs without a
        // compiler skip; CI sets `SLEUTHRE_REQUIRE_CC` so the gate cannot
        // silently go dark there.
        let Some(cc) = find_c_compiler() else {
            assert!(
                std::env::var_os("SLEUTHRE_REQUIRE_CC").is_none(),
                "SLEUTHRE_REQUIRE_CC is set but no C compiler (cc/gcc/clang) is on PATH"
            );
            return;
        };

        let stmts = vec![
            HlilStmt::Assign {
                dest: HlilExpr::Var("i".into()),
                src: HlilExpr::Const(0),
            },
            HlilStmt::While {
                cond: HlilExpr::BinOp {
                    op: BinOp::CmpLt,
                    left: Box::new(HlilExpr::Var("i".into())),
                    right: Box::new(HlilExpr::Const(10)),
                },
                body: vec![
                    HlilStmt::If {
                        cond: HlilExpr::BinOp {
                            op: BinOp::CmpEq,
                            left: Box::new(HlilExpr::Var("i".into())),
                            right: Box::new(HlilExpr::Const(5)),
                        },
                        then_body: vec![HlilStmt::Break],
                        else_body: vec![],
                    },
                    HlilStmt::Assign {
                        dest: HlilExpr::Var("i".into()),
                        src: HlilExpr::BinOp {
                            op: BinOp::Add,
                            left: Box::new(HlilExpr::Var("i".into())),
                            right: Box::new(HlilExpr::Const(1)),
                        },
                    },
                ],
            },
            HlilStmt::Switch {
                cond: HlilExpr::Var("i".into()),
                cases: vec![
                    (0, vec![HlilStmt::Return(Some(HlilExpr::Const(1)))]),
                    (1, vec![]),
                ],
                default: vec![HlilStmt::Assign {
                    dest: HlilExpr::Var("i".into()),
                    src: HlilExpr::Const(0xdeadbeef),
                }],
            },
            HlilStmt::Return(Some(HlilExpr::Deref {
                addr: Box::new(HlilExpr::BinOp {
                    op: BinOp::Add,
                    left: Box::new(HlilExpr::Var("i".into())),
                    right: Box::new(HlilExpr::Const(0x10)),
                }),
                size: 4,
            })),
        ];

        // Manually declare `i` so the generated body has the expected local
        // (render_pseudocode itself doesn't infer locals).
        let mut source = String::new();
        source.push_str("#include <stdint.h>\n#include <stdbool.h>\n");
        source.push_str("int sample_fn(void) {\n");
        source.push_str("    int64_t i;\n");
        let body = render_pseudocode("sample_fn", &stmts).text;
        // Strip the auto-generated header/signature from render_pseudocode and
        // splice the body into our harness so the `i` declaration is in scope.
        if let Some(start) = body.find("int sample_fn(void) {\n") {
            let body_start = start + "int sample_fn(void) {\n".len();
            let body_end = body.rfind('}').unwrap_or(body.len());
            source.push_str(&body[body_start..body_end]);
        }
        source.push_str("}\n");

        let tmp =
            std::env::temp_dir().join(format!("sleuthre_decompile_{}.c", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, source.as_bytes()).unwrap();
        let output = std::process::Command::new(&cc)
            .args([
                "-std=c11",
                "-fsyntax-only",
                "-Werror=implicit-function-declaration",
            ])
            .arg(&tmp)
            .output()
            .expect("failed to spawn C compiler");
        let _ = std::fs::remove_file(&tmp);
        assert!(
            output.status.success(),
            "generated C failed to compile:\n--- stdout ---\n{}\n--- stderr ---\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    fn find_c_compiler() -> Option<std::path::PathBuf> {
        for candidate in ["cc", "gcc", "clang"] {
            if let Ok(output) = std::process::Command::new("which").arg(candidate).output()
                && output.status.success()
            {
                let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !path.is_empty() {
                    return Some(std::path::PathBuf::from(path));
                }
            }
        }
        None
    }
}
