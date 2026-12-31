//! Golden-file regression tests over real decompiler output.
//!
//! Each case hand-assembles a small x86-64 function into a `MemoryMap`
//! segment, disassembles it with the real capstone-backed `Disassembler`,
//! runs the full `decompile()` pipeline, and compares the pseudocode
//! byte-for-byte against a committed golden file in `tests/golden/`.
//!
//! To update goldens after an intentional decompiler change:
//!
//! ```text
//! UPDATE_GOLDEN=1 cargo test -p re-core --test golden_decompile
//! ```
//!
//! See `tests/golden/README.md` for the review policy on golden diffs.

use std::collections::HashMap;
use std::path::PathBuf;

use re_core::arch::Architecture;
use re_core::disasm::{Disassembler, Instruction};
use re_core::il::structuring::decompile;
use re_core::memory::{MemoryMap, MemorySegment, Permissions};
use re_core::types::TypeManager;

/// Load address for every case; matches a typical small-binary .text base.
const BASE: u64 = 0x40_1000;

/// Place `code` in a fresh `MemoryMap` at [`BASE`] and disassemble all of it.
///
/// Panics if capstone does not consume every byte — that means the
/// hand-written machine code drifted from the assembly documented next to it,
/// and the case must be fixed rather than silently truncated.
fn disassemble(code: &[u8]) -> (Vec<Instruction>, MemoryMap) {
    let mut mem = MemoryMap::default();
    mem.add_segment(MemorySegment {
        name: ".text".into(),
        start: BASE,
        size: code.len() as u64,
        data: code.to_vec(),
        permissions: Permissions::READ | Permissions::EXECUTE,
    })
    .expect("segment must be addable");
    let disasm = Disassembler::new(Architecture::X86_64).expect("x86-64 disassembler");
    let insns = disasm
        .disassemble_range(&mem, BASE, code.len())
        .expect("disassembly must succeed");
    let decoded: usize = insns.iter().map(|i| i.bytes.len()).sum();
    assert_eq!(
        decoded,
        code.len(),
        "capstone decoded {} of {} bytes; instruction stream: {}",
        decoded,
        code.len(),
        render_listing(&insns),
    );
    (insns, mem)
}

fn render_listing(insns: &[Instruction]) -> String {
    insns
        .iter()
        .map(|i| format!("{:#x}: {} {}", i.address, i.mnemonic, i.op_str))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Run the full decompilation pipeline over hand-assembled machine code.
fn decompile_case(name: &str, code: &[u8], symbols: &HashMap<u64, String>) -> String {
    let (insns, mem) = disassemble(code);
    decompile(
        name,
        &insns,
        Architecture::X86_64,
        symbols,
        None,
        &TypeManager::default(),
        &mem,
        &HashMap::new(),
    )
    .text
}

fn golden_path(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{case}.txt"))
}

/// Compare `actual` against the committed golden file, or rewrite the golden
/// when `UPDATE_GOLDEN` is set. Failure messages show the first differing
/// line with surrounding context so a regression is readable in CI logs.
fn check_golden(case: &str, actual: &str) {
    let path = golden_path(case);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, actual).unwrap_or_else(|e| {
            panic!("failed to write golden file {}: {e}", path.display());
        });
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "missing golden file {} ({e}); run `UPDATE_GOLDEN=1 cargo test -p re-core \
             --test golden_decompile` to create it",
            path.display()
        );
    });
    if expected != actual {
        panic!(
            "decompiled output for `{case}` diverged from {}\n{}\n\
             If this change is intentional, regenerate with `UPDATE_GOLDEN=1 cargo test \
             -p re-core --test golden_decompile` and review the diff as a behavior change.",
            path.display(),
            first_difference(&expected, actual),
        );
    }
}

/// Render the first differing line between two texts with up to two lines of
/// context on each side, plus full texts for copy-paste comparison.
fn first_difference(expected: &str, actual: &str) -> String {
    let exp: Vec<&str> = expected.lines().collect();
    let act: Vec<&str> = actual.lines().collect();
    let diff_line = exp
        .iter()
        .zip(act.iter())
        .position(|(e, a)| e != a)
        .unwrap_or_else(|| exp.len().min(act.len()));
    let mut out = String::new();
    out.push_str(&format!("first difference at line {}:\n", diff_line + 1));
    let start = diff_line.saturating_sub(2);
    let end = (diff_line + 3).min(exp.len().max(act.len()));
    for i in start..end {
        let e = exp.get(i).copied();
        let a = act.get(i).copied();
        match (e, a) {
            (Some(e), Some(a)) if e == a => out.push_str(&format!("   {i:>4} | {e}\n")),
            _ => {
                if let Some(e) = e {
                    out.push_str(&format!("  -{i:>4} | {e}\n"));
                }
                if let Some(a) = a {
                    out.push_str(&format!("  +{i:>4} | {a}\n"));
                }
            }
        }
    }
    out.push_str(&format!(
        "--- expected ---\n{expected}\n--- actual ---\n{actual}\n"
    ));
    out
}

/// Case a: straight-line arithmetic on two register parameters + return.
///
/// ```text
/// 401000: mov eax, edi
/// 401002: add eax, esi
/// 401004: ret
/// ```
fn arith_return_code() -> Vec<u8> {
    vec![
        0x89, 0xf8, // mov eax, edi
        0x01, 0xf0, // add eax, esi
        0xc3, // ret
    ]
}

/// Case b: if/else picking a constant, driven by a relational comparison.
///
/// ```text
/// 401000: cmp edi, 5
/// 401003: jle 0x40100b
/// 401005: mov eax, 1
/// 40100a: ret
/// 40100b: mov eax, 2
/// 401010: ret
/// ```
fn branch_select_code() -> Vec<u8> {
    vec![
        0x83, 0xff, 0x05, // cmp edi, 5
        0x7e, 0x06, // jle 0x40100b
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xc3, // ret
        0xb8, 0x02, 0x00, 0x00, 0x00, // mov eax, 2
        0xc3, // ret
    ]
}

#[test]
fn test_branch_with_shared_return_keeps_both_paths() {
    let code = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x89, 0x7d, 0xfc, // mov [rbp - 4], edi
        0x83, 0x7d, 0xfc, 0x05, // cmp dword ptr [rbp - 4], 5
        0x7e, 0x0b, // jle double_input
        0x8b, 0x45, 0xfc, // mov eax, [rbp - 4]
        0x83, 0xc0, 0x03, // add eax, 3
        0x89, 0x45, 0xf8, // mov [rbp - 8], eax
        0xeb, 0x08, // jmp shared_return
        0x8b, 0x45, 0xfc, // double_input: mov eax, [rbp - 4]
        0xd1, 0xe0, // shl eax, 1
        0x89, 0x45, 0xf8, // mov [rbp - 8], eax
        0x8b, 0x45, 0xf8, // shared_return: mov eax, [rbp - 8]
        0x5d, // pop rbp
        0xc3, // ret
    ];
    let text = decompile_case("score", &code, &HashMap::new());
    let (_, taken) = text.split_once("if (var_4 <= 5) {").expect(&text);
    let (taken, fallthrough) = taken.split_once("} else {").expect(&text);
    assert!(
        taken.contains(" << 1;") && taken.contains("var_8 = "),
        "{text}"
    );
    assert!(
        fallthrough.contains(" + 3;") && fallthrough.contains("var_8 = "),
        "{text}"
    );
    assert!(fallthrough.contains("return var_8;"), "{text}");
}

/// Case c: a counted accumulation loop (back edge → loop structuring).
///
/// ```text
/// 401000: xor eax, eax
/// 401002: add eax, edi
/// 401004: sub edi, 1
/// 401007: cmp edi, 0
/// 40100a: jne 0x401002
/// 40100c: ret
/// ```
fn loop_sum_code() -> Vec<u8> {
    vec![
        0x31, 0xc0, // xor eax, eax
        0x01, 0xf8, // add eax, edi
        0x83, 0xef, 0x01, // sub edi, 1
        0x83, 0xff, 0x00, // cmp edi, 0
        0x75, 0xf6, // jne 0x401002
        0xc3, // ret
    ]
}

/// Case d: a call with register arguments (SysV: rdi, rsi), so argument
/// recovery has to bind the two constants to the callee's parameter list.
///
/// ```text
/// 401000: mov edi, 1
/// 401005: mov esi, 2
/// 40100a: call 0x401100   ; resolves to symbol `helper`
/// 40100f: ret
/// ```
fn call_args_code() -> Vec<u8> {
    vec![
        0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
        0xbe, 0x02, 0x00, 0x00, 0x00, // mov esi, 2
        0xe8, 0xf1, 0x00, 0x00, 0x00, // call 0x401100
        0xc3, // ret
    ]
}

/// Case e: two loads at distinct offsets off a non-stack register, which the
/// typeless struct-recovery pass must fold to `base->field_<offset>`.
///
/// ```text
/// 401000: mov eax, dword ptr [rdi + 8]
/// 401003: add eax, dword ptr [rdi + 0x10]
/// 401006: ret
/// ```
fn field_access_code() -> Vec<u8> {
    vec![
        0x8b, 0x47, 0x08, // mov eax, dword ptr [rdi + 8]
        0x03, 0x47, 0x10, // add eax, dword ptr [rdi + 0x10]
        0xc3, // ret
    ]
}

/// Case f: frame-pointer stack locals, so location-based local naming and
/// stack-slot lifting are covered too.
///
/// ```text
/// 401000: push rbp
/// 401001: mov rbp, rsp
/// 401004: mov dword ptr [rbp - 4], edi
/// 401007: mov dword ptr [rbp - 8], esi
/// 40100a: mov eax, dword ptr [rbp - 4]
/// 40100d: add eax, dword ptr [rbp - 8]
/// 401010: pop rbp
/// 401011: ret
/// ```
fn stack_locals_code() -> Vec<u8> {
    vec![
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x89, 0x7d, 0xfc, // mov dword ptr [rbp - 4], edi
        0x89, 0x75, 0xf8, // mov dword ptr [rbp - 8], esi
        0x8b, 0x45, 0xfc, // mov eax, dword ptr [rbp - 4]
        0x03, 0x45, 0xf8, // add eax, dword ptr [rbp - 8]
        0x5d, // pop rbp
        0xc3, // ret
    ]
}

fn no_symbols() -> HashMap<u64, String> {
    HashMap::new()
}

fn helper_symbols() -> HashMap<u64, String> {
    let mut symbols = HashMap::new();
    symbols.insert(0x40_1100, "helper".to_string());
    symbols
}

#[test]
fn golden_arith_return() {
    let text = decompile_case("arith_return", &arith_return_code(), &no_symbols());
    check_golden("arith_return", &text);
}

#[test]
fn golden_branch_select() {
    let text = decompile_case("branch_select", &branch_select_code(), &no_symbols());
    check_golden("branch_select", &text);
}

#[test]
fn golden_loop_sum() {
    let text = decompile_case("loop_sum", &loop_sum_code(), &no_symbols());
    check_golden("loop_sum", &text);
}

#[test]
fn golden_call_args() {
    let text = decompile_case("call_args", &call_args_code(), &helper_symbols());
    check_golden("call_args", &text);
}

#[test]
fn golden_field_access() {
    let text = decompile_case("field_access", &field_access_code(), &no_symbols());
    check_golden("field_access", &text);
}

#[test]
fn golden_stack_locals() {
    let text = decompile_case("stack_locals", &stack_locals_code(), &no_symbols());
    check_golden("stack_locals", &text);
}

/// Every golden case, as `(name, machine code, symbol table)`.
fn all_cases() -> Vec<(&'static str, Vec<u8>, HashMap<u64, String>)> {
    vec![
        ("arith_return", arith_return_code(), no_symbols()),
        ("branch_select", branch_select_code(), no_symbols()),
        ("loop_sum", loop_sum_code(), no_symbols()),
        ("call_args", call_args_code(), helper_symbols()),
        ("field_access", field_access_code(), no_symbols()),
        ("stack_locals", stack_locals_code(), no_symbols()),
    ]
}

/// Decompiling the same input repeatedly in one process must produce identical
/// bytes. Each `HashMap`/`HashSet` built during a run gets a different hash
/// seed, so repeats here exercise iteration-order sensitivity; cross-process
/// stability is what the committed goldens themselves check.
#[test]
fn decompile_is_deterministic_in_process() {
    for (name, code, symbols) in all_cases() {
        let first = decompile_case(name, &code, &symbols);
        for _ in 0..16 {
            let again = decompile_case(name, &code, &symbols);
            assert_eq!(
                first, again,
                "decompiling `{name}` repeatedly produced different text"
            );
        }
    }
}

/// The generated-C gate the roadmap asks for: real decompiler output (not a
/// synthetic HLIL tree) must survive a C compiler's syntax check.
///
/// Skips when no compiler is on PATH, unless `SLEUTHRE_REQUIRE_CC` is set (as
/// it is in CI), where a missing compiler is a hard failure so the gate cannot
/// silently go dark.
#[test]
fn golden_output_is_compilable_c() {
    let Some(cc) = find_c_compiler() else {
        assert!(
            std::env::var_os("SLEUTHRE_REQUIRE_CC").is_none(),
            "SLEUTHRE_REQUIRE_CC is set but no C compiler (cc/gcc/clang) is on PATH"
        );
        return;
    };

    // Prologue: a stub for the only callee any case references. The decompiler
    // knows just its symbol name, so it is declared without a prototype and
    // every recovered argument list is accepted.
    let mut source = String::from("long long helper();\n\n");
    for (name, code, symbols) in all_cases() {
        // `field_access` is excluded on purpose: synthetic
        // `base->field_<offset>` members stand in for an unrecovered struct
        // type, so that output is pseudocode rather than compilable C.
        if name == "field_access" {
            continue;
        }
        source.push_str(&decompile_case(name, &code, &symbols));
        source.push('\n');
    }

    let tmp = std::env::temp_dir().join(format!("sleuthre_golden_c_{}.c", std::process::id()));
    std::fs::write(&tmp, source.as_bytes()).expect("write temp C source");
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
        "decompiled C failed to compile:\n--- source ---\n{source}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Locate a C compiler for the generated-C gate, mirroring the lookup used by
/// the in-crate compiler tests.
fn find_c_compiler() -> Option<PathBuf> {
    for candidate in ["cc", "gcc", "clang"] {
        if let Ok(output) = std::process::Command::new("which").arg(candidate).output()
            && output.status.success()
        {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(PathBuf::from(path));
            }
        }
    }
    None
}

/// Only reviewed, project-owned fixture code is compiled and executed. A regression
/// that loses the counter update must fail instead of hanging the test runner.
#[test]
fn generated_loop_returns_the_accumulated_value() {
    let source = decompile_case("loop_sum", &loop_sum_code(), &no_symbols())
        + decompile_case("pick", &diamond_code(), &no_symbols()).as_str()
        + arm_diamond().as_str();
    assert!(source.contains("return result;"), "{source}");
    run_generated_c(
        source
            + r#"
int main(void) {
    for (int i = -10; i <= 10; i++) {
        int expected = i == 0 ? 8 : 5;
        if (pick(i) != expected || pick_arm(i) != expected) return 1;
    }
    return loop_sum(1) != 1 || loop_sum(2) != 3 || loop_sum(5) != 15
        || loop_sum(100000) != 705082704u;
}
"#,
    );
}

fn run_generated_c(source: String) {
    let Some(cc) = find_c_compiler() else {
        assert!(std::env::var_os("SLEUTHRE_REQUIRE_CC").is_none());
        return;
    };
    let dir = std::env::temp_dir().join(format!("sleuthre_loop_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("loop.c");
    let exe = dir.join(format!("loop{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(&input, source).unwrap();
    let mut compiler = std::process::Command::new(cc);
    compiler
        .args(["-std=c11", "-Werror=uninitialized", "-Werror=return-type"])
        .arg(&input)
        .arg("-o")
        .arg(&exe);
    if cfg!(unix) {
        compiler.arg("-lm");
    }
    let output = compiler.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut child = std::process::Command::new(&exe).spawn().unwrap();
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed().as_secs() >= 5 {
            child.kill().unwrap();
            break child.wait().unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    std::fs::remove_file(exe).unwrap();
    std::fs::remove_file(input).unwrap();
    std::fs::remove_dir(dir).unwrap();
    assert!(
        status.success(),
        "wrong generated result or timeout: {status}"
    );
}

fn diamond_code() -> Vec<u8> {
    vec![
        0x83, 0xff, 0x00, // cmp edi,0
        0x74, 7, // je other
        0xb9, 5, 0, 0, 0, // mov ecx,5
        0xeb, 5, // jmp join
        0xb9, 8, 0, 0, 0, // other: mov ecx,8
        0x89, 0xc8, 0xc3,
    ] // join: mov eax,ecx; ret
}

#[test]
fn branch_register_reaches_both_paths() {
    let source = decompile_case("pick", &diamond_code(), &no_symbols());
    assert!(
        source.contains("counter = 5;")
            && source.contains("counter = 8;")
            && source.contains("return counter;"),
        "{source}"
    );
}

fn arm_diamond() -> String {
    let data: Vec<_> = [
        0x7100001fu32,
        0x54000060,
        0x528000a1,
        0x14000002,
        0x52800101,
        0x2a0103e0,
        0xd65f03c0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let ds = Disassembler::new(Architecture::Arm64).unwrap();
    let insns = ds.disassemble_bytes(&data, BASE).unwrap();
    let code = decompile(
        "pick_arm",
        &insns,
        Architecture::Arm64,
        &no_symbols(),
        None,
        &TypeManager::default(),
        &MemoryMap::default(),
        &HashMap::new(),
    );
    code.text
}

#[test]
fn aarch64_branch_register_reaches_both_paths() {
    let source = arm_diamond();
    assert!(
        source.contains(" = 5;") && source.contains(" = 8;") && source.contains("return arg1;"),
        "{source}"
    );
}

#[test]
fn phi_inputs_and_expression_spans_keep_both_predecessors() {
    use re_core::il::{
        hlil::AnnotationKind,
        mlil::{MlilExpr, MlilStmt, build_flow_ssa, lower_to_mlil},
    };
    let (insns, mem) = disassemble(&diamond_code());
    let llil = re_core::il::lift_function(Architecture::X86_64, "choose", BASE, &insns);
    let mut m = lower_to_mlil(&llil);
    let flow = build_flow_ssa(&mut m);
    assert!(!flow.conservative);
    let phi = flow.phis.iter().find(|p| p.result.name == "rcx").unwrap();
    assert_eq!(phi.address, BASE + 17);
    assert_eq!(
        phi.incoming
            .iter()
            .map(|(a, v)| (*a, v.version))
            .collect::<Vec<_>>(),
        [(Some(BASE + 5), 1), (Some(BASE + 12), 2)]
    );
    assert!(
        m.instructions
            .iter()
            .flat_map(|i| &i.stmts)
            .any(|s| matches!(s,MlilStmt::Assign{src:MlilExpr::Var(v),..} if v==&phi.result))
    );
    let code = decompile(
        "résultat",
        &insns,
        Architecture::X86_64,
        &no_symbols(),
        None,
        &TypeManager::default(),
        &mem,
        &HashMap::new(),
    );
    for a in &code.annotations {
        assert!(code.text.get(a.start..a.end).is_some());
    }
    assert!(code.annotations.iter().any(|a|matches!(&a.kind,AnnotationKind::Expression{instruction,producers,..} if *instruction==BASE+17 && producers==&[BASE+5,BASE+12]) && &code.text[a.start..a.end]=="counter"),"{code:?}");
}

#[test]
fn loop_phi_uses_initializer_and_back_edge() {
    use re_core::il::mlil::{build_flow_ssa, lower_to_mlil};
    let (insns, _) = disassemble(&loop_sum_code());
    let llil = re_core::il::lift_function(Architecture::X86_64, "sum", BASE, &insns);
    let mut m = lower_to_mlil(&llil);
    let flow = build_flow_ssa(&mut m);
    let phi = flow.phis.iter().find(|p| p.result.name == "rax").unwrap();
    assert_eq!(phi.address, BASE + 2);
    assert_eq!(
        phi.incoming
            .iter()
            .map(|(a, v)| (*a, v.version))
            .collect::<Vec<_>>(),
        [(Some(BASE), 1), (Some(BASE + 2), 2)]
    );
}

#[test]
fn nested_expression_links_propagated_constant_to_its_own_instruction() {
    use re_core::il::hlil::AnnotationKind;
    let (insns, mem) = disassemble(&[0xb9, 5, 0, 0, 0, 0x89, 0xf8, 0x01, 0xc8, 0xc3]);
    let code = decompile(
        "résultat",
        &insns,
        Architecture::X86_64,
        &no_symbols(),
        None,
        &TypeManager::default(),
        &mem,
        &HashMap::new(),
    );
    assert!(code.annotations.iter().any(|a|matches!(&a.kind,AnnotationKind::Expression{instruction,producers,..} if *instruction==BASE+7 && producers==&[BASE]) && &code.text[a.start..a.end]=="5"),"{code:?}");
}

#[test]
fn folded_literals_keep_their_producers_on_both_architectures() {
    use re_core::il::hlil::AnnotationKind;
    let x86 = vec![0xb8, 3, 0, 0, 0, 0xb9, 4, 0, 0, 0, 0x01, 0xc8, 0xc3];
    let arm = [0x52800060u32, 0x52800081, 0x0b010000, 0xd65f03c0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    for (arch, bytes, width) in [
        (Architecture::X86_64, x86, 5),
        (Architecture::Arm64, arm, 4),
    ] {
        let ds = Disassembler::new(arch).unwrap();
        let instructions = ds.disassemble_bytes(&bytes, BASE).unwrap();
        let code = decompile(
            "résultat",
            &instructions,
            arch,
            &no_symbols(),
            None,
            &TypeManager::default(),
            &MemoryMap::default(),
            &HashMap::new(),
        );
        assert!(
            code.annotations.iter().any(
                |a| matches!(&a.kind,AnnotationKind::Expression{instruction,producers,..}
            if *instruction==BASE+2*width && producers==&[BASE,BASE+width])
                    && code.text.get(a.start..a.end) == Some("7")
            ),
            "{code:?}"
        );
    }
}

#[test]
fn generated_edits_preserve_the_previewed_calculation() {
    use re_core::{
        il::llil::BinOp,
        project::{ExpressionChange::*, ExpressionTarget, FunctionChange, Project},
    };
    let mut source = String::new();
    let arm = [0xd28000e0u32, 0x91001400, 0xd65f03c0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    for (arch, name, data, token, change) in [
        (
            Architecture::X86_64,
            "multiply",
            vec![0x89, 0xf8, 0x83, 0xc0, 5, 0xc3],
            " + ",
            Operator(BinOp::Mul),
        ),
        (
            Architecture::X86_64,
            "identity",
            vec![0x89, 0xf8, 0x09, 0xf8, 0xc3],
            " | ",
            Simplify,
        ),
        (Architecture::Arm64, "expanded", arm, "0xc", Expand),
    ] {
        let mut p = Project::new(name.into(), "fixture".into());
        p.arch = arch;
        let size = data.len() as u64;
        p.memory_map
            .add_segment(MemorySegment {
                name: "text".into(),
                start: BASE,
                data,
                size,
                permissions: Permissions::READ | Permissions::EXECUTE,
            })
            .unwrap();
        p.edit_function(BASE, FunctionChange::Create(BASE + size))
            .unwrap();
        p.functions.functions.get_mut(&BASE).unwrap().name = name.into();
        let ds = p.disassembler().unwrap();
        let raw = p.decompile_at(&ds, BASE).unwrap();
        let target = ExpressionTarget::at(&raw, raw.text.rfind(token).expect(&raw.text)).unwrap();
        p.set_expression(BASE, &target, Some(change)).unwrap();
        source.push_str(&p.decompile_at(&ds, BASE).unwrap().text);
    }
    run_generated_c(
        source
            + r#"
int main(void) {
    for (unsigned i = 0; i < 100; ++i)
        if (multiply(i) != 5*i || identity(i) != i) return 1;
    return expanded() != 12;
}
"#,
    );
}

#[test]
fn recovered_structure_c_preserves_offsets_and_store_width() {
    use re_core::{
        analysis::struct_inference::infer_struct_candidates,
        project::{FunctionChange, Project},
        types::CompoundType,
    };
    let mut p = Project::new("copy".into(), "fixture".into());
    p.arch = Architecture::X86_64;
    let bytes = [0x8b, 7, 0x89, 0x47, 8, 0xc3];
    p.memory_map = disassemble(&bytes).1;
    p.edit_function(BASE, FunctionChange::Create(BASE + bytes.len() as u64))
        .unwrap();
    p.functions.functions.get_mut(&BASE).unwrap().name = "copy_field".into();
    p.struct_candidates = infer_struct_candidates(&p.memory_map, &p.functions, p.arch);
    p.accept_struct_candidate(BASE, "rdi", "Record").unwrap();
    let CompoundType::Struct { fields, .. } = p.types.get_type("Record").unwrap() else {
        panic!()
    };
    let mut field = fields[1].clone();
    field.name = "copy".into();
    p.edit_field("Record", Some(1), Some((field, 12))).unwrap();
    let text = p
        .decompile_at(&p.disassembler().unwrap(), BASE)
        .unwrap()
        .text;
    assert!(text.contains("dst->copy ="), "{text}");
    run_generated_c(
        text + r#"
#include <stddef.h>
_Static_assert(sizeof(Record) == 12, "wrong structure size");
_Static_assert(offsetof(Record, copy) == 8, "wrong member offset");
int main(void) {
    for (unsigned i = 0; i < 100; ++i) {
        Record r = { .field_0 = i * 0x1040302u, ._gap_4 = {1,2,3,4}, .copy = 0 };
        if (copy_field(&r) != r.field_0) return 3;
        if (r.copy != i * 0x1040302u || r.field_0 != r.copy) return 1;
        for (unsigned j = 0; j < 4; ++j) if (r._gap_4[j] != j + 1) return 2;
    }
    return 0;
}
"#,
    );
}

#[test]
fn grouped_layout_c_preserves_packed_stride_and_union_offsets() {
    use re_core::{
        analysis::struct_inference::infer_struct_candidates,
        project::{FunctionChange, Project},
    };
    // Two packed six-byte records, a three-element array, and overlapping
    // dword and word accesses. No compiler alignment assumptions.
    let bytes = [
        0x89, 0x37, 0x66, 0x89, 0x77, 4, 0x89, 0x77, 6, 0x66, 0x89, 0x77, 10, 0x89, 0x77, 12, 0x89,
        0x77, 16, 0x89, 0x77, 20, 0x89, 0x77, 24, 0x66, 0x89, 0x77, 24, 0x8b, 0x47, 24, 0xc3,
    ];
    let mut p = Project::new("fill".into(), "fixture".into());
    p.arch = Architecture::X86_64;
    p.memory_map = disassemble(&bytes).1;
    p.edit_function(BASE, FunctionChange::Create(BASE + bytes.len() as u64))
        .unwrap();
    p.functions.functions.get_mut(&BASE).unwrap().name = "fill".into();
    p.struct_candidates = infer_struct_candidates(&p.memory_map, &p.functions, p.arch);
    p.accept_grouped_layout(BASE, "rdi", "Batch").unwrap();
    let text = p
        .decompile_at(&p.disassembler().unwrap(), BASE)
        .unwrap()
        .text;
    assert!(
        text.contains("items_0[1].field_4") && text.contains("view_18.u16"),
        "{text}"
    );
    run_generated_c(
        text + r#"
#include <stddef.h>
_Static_assert(sizeof(Batch_item_0) == 6, "incorrect record stride");
_Static_assert(offsetof(Batch, items_c) == 12, "incorrect array offset");
_Static_assert(offsetof(Batch, view_18) == 24, "incorrect union offset");
_Static_assert(sizeof(Batch) == 28, "incorrect aggregate size");
int main(void) {
    for (unsigned i = 0; i < 100; ++i) {
        uint32_t value = i * 0x10f001bu;
        Batch b = {0};
        if (fill(&b,value) != value || b.view_18.u32 != value) return 1;
        for (int j = 0; j < 2; ++j)
            if (b.items_0[j].field_0 != value || b.items_0[j].field_4 != (uint16_t)value) return 2;
        for (int k = 0; k < 3; ++k)
            if (b.items_c[k] != value) return 3;
    }
    return 0;
}
"#,
    );
}

mod common;

#[test]
fn generated_conversions_guard_nan_and_out_of_range_casts() {
    use re_core::analysis::functions::CallingConvention as CC;
    let arm = |word: u32| {
        let bytes = [word, 0xd65f03c0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        common::fixture(Architecture::Arm64, CC::ArmAapcs, bytes, 0)
    };
    let mut signed = arm(0x1e780000); // fcvtzs w0,d0
    let mut unsigned = arm(0x9e790000); // fcvtzu x0,d0
    let mut x86 = common::fixture(
        Architecture::X86_64,
        CC::SysVAmd64,
        vec![0xf2, 0x0f, 0x2c, 0xc0, 0xc3],
        0,
    );
    let source = [
        common::code(&mut signed).replace("sub_1000", "arm_signed"),
        common::code(&mut unsigned).replace("sub_1000", "arm_unsigned"),
        common::code(&mut x86).replace("sub_1000", "x86_signed"),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
#include <math.h>
int main(void) {
    return arm_signed(-2.75) != -2 || arm_signed(NAN) != 0
        || arm_signed(0x1p31) != INT32_MAX || arm_signed(-INFINITY) != INT32_MIN
        || arm_unsigned(-1.5) != 0 || arm_unsigned(0x1p64) != UINT64_MAX
        || arm_unsigned(0x1.fffffffffffffp63) != UINT64_MAX - 2047
        || x86_signed(2.75) != 2 || x86_signed(NAN) != INT32_MIN
        || x86_signed(INFINITY) != INT32_MIN || x86_signed(0x1p31) != INT32_MIN;
}
"#,
    );
}

fn arm_scalar(name: &str, word: u32) -> String {
    use re_core::analysis::functions::CallingConvention as CC;
    let bytes = [word, 0xd65f03c0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let mut p = common::fixture(Architecture::Arm64, CC::ArmAapcs, bytes, 0);
    common::code(&mut p).replace("sub_1000", name)
}

#[test]
fn generated_fixed_point_scales_truncates_and_saturates() {
    let source = [
        arm_scalar("from_signed", 0x1e02fc00),   // scvtf s0,w0,#1
        arm_scalar("from_unsigned", 0x9e430000), // ucvtf d0,x0,#64
        arm_scalar("quarter", 0x1e58f800),       // fcvtzs w0,d0,#2
        arm_scalar("signed32", 0x1e188000),      // fcvtzs w0,s0,#32
        arm_scalar("signed64", 0x9e580000),      // fcvtzs x0,d0,#64
        arm_scalar("unsigned64", 0x9e590000),    // fcvtzu x0,d0,#64
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    if (from_signed(-3) != -1.5f || from_unsigned(UINT64_MAX) != 1.0) return 1;
    if (quarter(-1.99) != -7 || quarter(1.99) != 7 || quarter(NAN) != 0) return 2;
    if (signed32(-0.5f) != INT32_MIN || signed32(0.5f) != INT32_MAX) return 3;
    if (signed32(0x1.fffffep-2f) != INT32_MAX - 127 || signed32(-0.0f) != 0) return 4;
    if (signed64(-INFINITY) != INT64_MIN || signed64(0x1.fffffffffffffp1023) != INT64_MAX) return 5;
    if (signed64(-0x1.fffffffffffffp-2) != INT64_MIN + 1024 || signed64(0x1p-64) != 1) return 6;
    if (unsigned64(-1) || unsigned64(NAN) || unsigned64(INFINITY) != UINT64_MAX) return 7;
    if (unsigned64(1.0) != UINT64_MAX || unsigned64(0x1.fffffffffffffp-1) != UINT64_MAX - 2047) return 8;
    return 0;
}
"#,
    );
}

#[test]
fn generated_rounding_distinguishes_fixed_and_current_directions() {
    use re_core::analysis::functions::CallingConvention as CC;
    let x86 = |name: &str, bytes: Vec<u8>| {
        let mut p = common::fixture(Architecture::X86_64, CC::SysVAmd64, bytes, 0);
        common::code(&mut p).replace("sub_1000", name)
    };
    let source = [
        arm_scalar("even", 0x1e644000),
        arm_scalar("away", 0x1e664000),
        arm_scalar("ceil_unsigned", 0x1e690000),
        x86("down", vec![0x66, 0x0f, 0x3a, 0x0a, 0xc0, 1, 0xc3]),
        x86("up", vec![0x66, 0x0f, 0x3a, 0x0b, 0xc0, 2, 0xc3]),
        x86("current", vec![0x66, 0x0f, 0x3a, 0x0b, 0xc0, 7, 0xc3]),
        x86("as_int", vec![0xf2, 0x0f, 0x2d, 0xc0, 0xc3]),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
#include <fenv.h>
int main(void) {
    if (even(2.5) != 2 || even(-3.5) != -4 || away(2.5) != 3 || away(-2.5) != -3) return 1;
    if (even(-0.5) != 0 || !signbit(even(-0.5)) || signbit(even(0.5))) return 2;
    if (even(INFINITY) != INFINITY || !isnan(even(NAN))) return 3;
    if (down(-2.25f) != -3 || up(-2.25) != -2 || ceil_unsigned(-4.75) != 0) return 4;
    if (ceil_unsigned(0.25) != 1 || ceil_unsigned(0x1p32) != UINT32_MAX) return 5;
    if (as_int(2147483647.5) != INT32_MIN || as_int(NAN) != INT32_MIN) return 6;
#if defined(FE_DOWNWARD) && defined(FE_UPWARD)
    if (fesetround(FE_DOWNWARD) || current(-1.25) != -2 || as_int(2.75) != 2) return 7;
    if (fesetround(FE_UPWARD) || current(-1.25) != -1 || as_int(2.25) != 3) return 8;
    if (even(2.5) != 2 || even(-3.5) != -4 || away(-2.5) != -3) return 9;
#endif
    return 0;
}
"#,
    );
}

fn arm_comparisons(name: &str, words: &[u32]) -> String {
    use re_core::analysis::functions::CallingConvention as CC;
    let bytes = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut p = common::fixture(Architecture::Arm64, CC::ArmAapcs, bytes, 0);
    common::code(&mut p).replace("sub_1000", name)
}

#[test]
fn generated_float_comparison_preserves_nan_and_signed_zero() {
    let arm = arm_comparisons;
    let source = [
        arm("pick_lt", &[0x1e612000, 0x1e61bc00, 0xd65f03c0]),
        arm("pick_mi", &[0x1e212000, 0x1e214c00, 0xd65f03c0]),
        arm("pick_vs", &[0x1e612000, 0x1e636c40, 0xd65f03c0]),
        arm(
            "branch_lt",
            &[0x1e612000, 0x5400004b, 0x1e604020, 0xd65f03c0],
        ),
        arm("unordered_zero", &[0x1e602018, 0x1a9f77e0, 0xd65f03c0]),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    if (!isnan(pick_lt(NAN, 1)) || pick_mi(NAN, 1) != 1) return 1;
    if (pick_lt(2, NAN) != 2 || !isnan(pick_mi(2, NAN))) return 2;
    if (pick_vs(3, NAN, 5, 6) != 5 || pick_vs(-INFINITY, INFINITY, 5, 6) != 6) return 3;
    if (signbit(pick_lt(-0.0, 0.0)) || !signbit(pick_mi(0.0f, -0.0f))) return 4;
    if (!isnan(branch_lt(NAN, 1)) || branch_lt(3, 1) != 1 || branch_lt(-2, 1) != -2) return 5;
    if (!unordered_zero(NAN) || unordered_zero(-0.0) || unordered_zero(INFINITY)) return 6;
    return 0;
}
"#,
    );
}

#[test]
fn generated_conditional_float_comparison_uses_fallback_flags() {
    let arm = arm_comparisons;
    let source = [
        arm("both", &[0x1e612000, 0x1e63c440, 0x1a9f17e0, 0xd65f03c0]),
        arm("either", &[0x1e612000, 0x1e630444, 0x1a9f17e0, 0xd65f03c0]),
        arm("choose", &[0x1e612000, 0x1e634451, 0x1e616c00, 0xd65f03c0]),
        arm(
            "nested",
            &[0x1e612000, 0x1e63c440, 0x1e63c434, 0x1a9f17e0, 0xd65f03c0],
        ),
        arm(
            "branch",
            &[0x1e612000, 0x1e636448, 0x5400004c, 0x1e604020, 0xd65f03c0],
        ),
        arm(
            "single",
            &[0x1e202008, 0x1e22a430, 0x1e234441, 0x1a9f77e0, 0xd65f03c0],
        ),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    if (!both(2, 1, 4, 4) || both(2, 1, NAN, NAN) || both(NAN, 1, 4, 4)) return 1;
    if (!either(NAN, 3, 1, 2) || either(3, 3, 1, 2) || !either(3, 3, -0.0, 0.0)) return 2;
    if (!signbit(choose(-0.0, 0.0, 1, 2)) || choose(-1, 2, NAN, 0) != -1) return 3;
    if (!nested(3, 2, NAN, 1) || nested(3, 2, 4, 1) || !nested(1, 2, 4, 2)) return 4;
    if (!isnan(branch(NAN, 1, 3, 2)) || branch(NAN, 1, NAN, 2) != 1) return 5;
    if (!single(-1, 2, 1, 0) || single(1, 0, 1, 0) || !single(1, 0, 1, NAN)) return 6;
    return 0;
}
"#,
    );
}

#[test]
fn generated_conditional_integer_comparison_preserves_carry_overflow_and_nan() {
    let arm = arm_comparisons;
    let source = [
        arm(
            "add_carry",
            &[0x6b01001f, 0x3a430040, 0x1a9f37e0, 0xd65f03c0],
        ),
        arm(
            "add_overflow",
            &[0xeb01001f, 0xba430040, 0x1a9f77e0, 0xd65f03c0],
        ),
        arm(
            "add_signed",
            &[0xeb01001f, 0xba430040, 0x1a9fa7e0, 0xd65f03c0],
        ),
        arm(
            "sub_overflow",
            &[0xeb01001f, 0xfa430040, 0x1a9f77e0, 0xd65f03c0],
        ),
        arm("limit", &[0x7100001f, 0x7a5f1820, 0x1a9f17e0, 0xd65f03c0]),
        arm(
            "word_copy",
            &[0x2a0003e8, 0xeb01001f, 0xfa411100, 0x1a9f17e0, 0xd65f03c0],
        ),
        arm("mixed", &[0xeb01001f, 0x1e61c414, 0x9a816000, 0xd65f03c0]),
        arm(
            "choose_fp",
            &[0x1e612000, 0xba414000, 0x1e616c00, 0xd65f03c0],
        ),
        arm(
            "branch",
            &[
                0xeb01001f, 0xfa43c040, 0x54000060, 0xd2800000, 0xd65f03c0, 0xd2800020, 0xd65f03c0,
            ],
        ),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    if (!add_carry(1,1,UINT32_MAX,1) || add_carry(0,1,UINT32_MAX,1)) return 1;
    if (!add_overflow(1,1,INT64_MAX,1) || add_overflow(1,1,UINT64_MAX,1)) return 2;
    if (!add_signed(0,0,INT64_MIN,UINT64_MAX) || add_signed(0,0,INT64_MAX,1)) return 3;
    if (!sub_overflow(1,1,INT64_MIN,1) || sub_overflow(1,1,0,1)) return 4;
    if (!limit(1,31) || limit(0,31) || limit(1,30)) return 5;
    if (mixed(4,3,NAN,0) != 4 || mixed(1,3,NAN,0) != 3 || mixed(4,3,1,2) != 3) return 6;
    if (choose_fp(INT64_MAX,1,1,2) != 1 || choose_fp(INT64_MAX,1,NAN,2) != 2) return 7;
    if (!branch(2,1,3,3) || branch(UINT64_MAX,1,3,3) || branch(2,1,3,4)) return 8;
    if (!word_copy(UINT64_C(0x100000001),1) || word_copy(1,1) || word_copy(1,2)) return 9;
    return 0;
}
"#,
    );
}

#[test]
fn generated_conditional_arithmetic_wraps_at_register_width() {
    let arm = arm_comparisons;
    let source = [
        arm("inc_else", &[0x6b01001f, 0x1a830440, 0xd65f03c0]),
        arm("inv_else", &[0xeb01001f, 0xda831040, 0xd65f03c0]),
        arm("neg_else", &[0x6b01001f, 0x5a832440, 0xd65f03c0]),
        arm("inc_lo", &[0xeb01001f, 0x9a812420, 0xd65f03c0]),
        arm("inv_gt", &[0x6b01001f, 0x5a80d000, 0xd65f03c0]),
        arm("neg_lt", &[0xeb01001f, 0xda80a400, 0xd65f03c0]),
        arm("mask_eq", &[0x6b01001f, 0xfa43c044, 0x5a9f13e0, 0xd65f03c0]),
        arm("mask_nan", &[0x1e612000, 0xda9f73e0, 0xd65f03c0]),
        arm(
            "word_inv",
            &[0x2a0003e8, 0xeb01001f, 0xda88c020, 0xd65f03c0],
        ),
        arm("reuse", &[0x6b01001f, 0x1a801402, 0x5a813440, 0xd65f03c0]),
        arm("zero_inv", &[0x6b01001f, 0x5a9f0000, 0xd65f03c0]),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    if (inc_else(1,1,7,9) != 7 || inc_else(0,1,7,UINT32_MAX) != 0) return 1;
    if (inv_else(1,0,9,3) != 9 || inv_else(1,1,9,3) != UINT64_MAX-3) return 2;
    if (neg_else(1,0,3,7) != 3 || neg_else(0,1,3,7) != UINT32_MAX-6) return 3;
    if (inc_lo(1,UINT64_MAX) != 0 || inc_lo(3,2) != 2) return 4;
    if (inv_gt(1,0) != UINT32_MAX-1 || inv_gt(UINT32_MAX,0) != UINT32_MAX) return 5;
    if (neg_lt(INT64_MIN,0) != (UINT64_C(1)<<63) || neg_lt(2,1) != 2) return 6;
    if (mask_eq(0,1,1,2) != UINT32_MAX || mask_eq(1,0,1,2)) return 7;
    if (mask_nan(NAN,0) != UINT64_MAX || mask_nan(-0.,0.)) return 8;
    if (word_inv(UINT64_C(0x100000001), UINT64_C(0x200000000)) != UINT64_MAX-1) return 9;
    if (reuse(1,2) != 1 || reuse(2,2) != UINT32_MAX-1) return 10;
    if (zero_inv(2,2) != 2 || zero_inv(1,2) != UINT32_MAX) return 11;
    return 0;
}
"#,
    );
}

#[test]
fn generated_modified_comparison_extends_before_shifting_and_setting_flags() {
    let arm = arm_comparisons;
    let source = [
        arm("left32", &[0x6b017c1f, 0x1a9f17e0, 0xd65f03c0]),
        arm("logical64", &[0xeb41fc1f, 0x1a9f17e0, 0xd65f03c0]),
        arm("signed64", &[0xeb81fc1f, 0x1a9f17e0, 0xd65f03c0]),
        arm("carry32", &[0x2b41401f, 0x1a9f37e0, 0xd65f03c0]),
        arm("carry64", &[0xab01fc1f, 0x1a9f37e0, 0xd65f03c0]),
        arm("half_overflow", &[0xab21b01f, 0x1a9f77e0, 0xd65f03c0]),
        arm("half_unsigned", &[0xeb21301f, 0x1a9f17e0, 0xd65f03c0]),
        arm("word_signed", &[0xeb21c01f, 0x1a9f17e0, 0xd65f03c0]),
        arm("word_unsigned", &[0xeb21481f, 0x1a9f17e0, 0xd65f03c0]),
        arm("imm_cmp", &[0xf17ffc1f, 0x1a9f17e0, 0xd65f03c0]),
        arm("imm_cmn", &[0x3140041f, 0x1a9f17e0, 0xd65f03c0]),
        arm(
            "byte_chain",
            &[0xeb21901f, 0xfa43b040, 0x1a9f37e0, 0xd65f03c0],
        ),
        arm(
            "shift_branch",
            &[
                0xeb81101f, 0x5400006a, 0x52800000, 0xd65f03c0, 0x52800020, 0xd65f03c0,
            ],
        ),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    if (!left32(0x80000000u,3) || !left32(0,2)) return 1;
    if (!logical64(1,UINT64_MAX) || logical64(UINT64_MAX,UINT64_MAX)) return 2;
    if (!signed64(UINT64_MAX,INT64_MIN) || signed64(1,INT64_MIN)) return 3;
    if (!carry32(UINT32_MAX,65536) || carry32(UINT32_MAX,65535)) return 4;
    if (!carry64(INT64_MIN,1) || carry64(UINT64_MAX,2)) return 5;
    if (!half_overflow(INT64_MIN,0xffff) || half_overflow(1,0xffff)) return 6;
    if (!half_unsigned(0xffff0,UINT32_MAX) || half_unsigned(UINT64_MAX-15,0xffff)) return 7;
    if (!word_signed(UINT64_MAX,UINT32_MAX) || word_signed(UINT32_MAX,UINT32_MAX)) return 8;
    if (!word_unsigned(UINT64_C(0x3fffffffc),UINT32_MAX)) return 9;
    if (!imm_cmp(0xfff000) || imm_cmp(0xfff) || !imm_cmn(UINT32_MAX-4095)) return 10;
    if (!byte_chain(-17,255,1,1) || byte_chain(-16,255,1,1) || byte_chain(-17,255,0,1)) return 11;
    if (!shift_branch(-1,-16) || shift_branch(-2,-16)) return 12;
    return 0;
}
"#,
    );
}

#[test]
fn generated_flag_alu_keeps_pre_write_inputs_and_mask_flags() {
    let arm = arm_comparisons;
    let source = [
        arm("inc_carry", &[0x31000400, 0x1a803400, 0xd65f03c0]),
        arm("sum_overflow", &[0xab010001, 0x9a806020, 0xd65f03c0]),
        arm("borrow", &[0xf1000400, 0x1a9f27e0, 0xd65f03c0]),
        arm("distance", &[0x6b010000, 0x5a80a400, 0xd65f03c0]),
        arm("sign_bit", &[0xf241001f, 0x1a9f57e0, 0xd65f03c0]),
        arm("rotate_mask", &[0x6ac11c1f, 0x1a9f07e0, 0xd65f03c0]),
        arm("carry_clear", &[0x6a01001f, 0x1a9f37e0, 0xd65f03c0]),
        arm("overflow_clear", &[0x6a01001f, 0x1a9f67e0, 0xd65f03c0]),
        arm("masked", &[0xea010000, 0x9a801400, 0xd65f03c0]),
        arm("neg_overflow", &[0xeb0003e0, 0x1a9f77e0, 0xd65f03c0]),
        arm("add_page", &[0xb1400400, 0xda807400, 0xd65f03c0]),
        arm(
            "joined_sum",
            &[0x2b010000, 0x54000042, 0x52800020, 0xd65f03c0],
        ),
        arm(
            "split_sum",
            &[0x2b010000, 0x54000062, 0x52800020, 0xd65f03c0, 0xd65f03c0],
        ),
        arm(
            "split_other",
            &[0xab010000, 0x54000042, 0xd65f03c0, 0xd2800020, 0xd65f03c0],
        ),
        arm("float_result", &[0x2b010000, 0x1e61bc00, 0xd65f03c0]),
        arm("word_sum", &[0x31000400, 0x9a812000, 0xd65f03c0]),
        arm(
            "carry_branch",
            &[
                0x2b010000, 0x54000062, 0x52800000, 0xd65f03c0, 0x52800020, 0xd65f03c0,
            ],
        ),
        arm(
            "mask_chain",
            &[0xea81fc1f, 0xba431047, 0x1a9fb7e0, 0xd65f03c0],
        ),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    if (inc_carry(UINT32_MAX) != 1 || inc_carry(1) != 2) return 1;
    if (sum_overflow(INT64_MAX,1) != (UINT64_C(1)<<63) || sum_overflow(1,2) != 1) return 2;
    if (!borrow(0) || borrow(1)) return 3;
    if (distance(1,5) != 4 || distance(INT32_MIN,INT32_MAX) != UINT32_MAX) return 4;
    if (!sign_bit(INT64_MIN) || sign_bit(INT64_MAX)) return 5;
    if (!rotate_mask(1,128) || !rotate_mask(1u<<25,1) || rotate_mask(1,1)) return 6;
    if (carry_clear(1,1) || !overflow_clear(0,0)) return 7;
    if (masked(3,2) != 2 || masked(1,2) != 1) return 8;
    if (!neg_overflow(INT64_MIN) || neg_overflow(INT64_MAX)) return 9;
    if (add_page(0) != 4096 || add_page(INT64_MAX) != (UINT64_C(1)<<63)-4095) return 10;
    if (!carry_branch(UINT32_MAX,1) || carry_branch(0,1)) return 11;
    if (!mask_chain(1,INT64_MIN,1,1) || mask_chain(1,0,1,1)) return 12;
    if (joined_sum(UINT32_MAX,3) != 2 || joined_sum(1,1) != 1) return 13;
    if (split_sum(UINT32_MAX,3) != 2 || split_sum(1,1) != 1) return 14;
    if (split_other(2,3) != 5 || split_other(UINT64_MAX,2) != 1) return 15;
    if (float_result(INT32_MIN,1,1.5,2.5) != 1.5 || float_result(INT32_MAX,1,1.5,2.5) != 2.5) return 16;
    if (word_sum(UINT32_MAX,3) != 0 || word_sum(0,UINT64_MAX) != UINT64_MAX) return 17;
    return 0;
}
"#,
    );
}

#[test]
fn generated_bit_branch_guards_and_loops_preserve_register_widths() {
    let arm = arm_comparisons;
    const RET: u32 = 0xd65f03c0;
    let indicator = |name, branch| arm(name, &[branch, 0x52800000, RET, 0x52800020, RET]);
    let source = [
        indicator("clear31", 0x36f80060),
        indicator("set63", 0xb7f80060),
        // The bit mask coincides with the entry address (0x1000).
        indicator("set12", 0x37600060),
        // cmp x0,x1; tbz x0,#63,...; cset w0,eq
        arm(
            "keep_flags",
            &[0xeb01001f, 0xb6f80060, 0x1a9f17e0, RET, 0x52800020, RET],
        ),
        arm("pick_float", &[0xb7f80040, 0x1e604020, RET]),
        arm("pick_word", &[0xb6f80040, 0x2a0103e0, RET]),
        arm("narrow_add", &[0xb6000040, 0x11000400, RET]),
        arm("guarded_move", &[0x36080040, 0x52800020, RET]),
        // Backward TBZ/TBNZ and forward guards with a separate back edge.
        arm("increment_until_set", &[0x11000400, 0x361fffe0, RET]),
        arm("decrement_until_clear", &[0xf1000400, 0x371fffe0, RET]),
        arm("round_down", &[0x36000060, 0x51000400, 0x17fffffe, RET]),
        arm(
            "increment_if_clear",
            &[0x37180060, 0xb1000400, 0x17fffffe, RET],
        ),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    uint64_t high = UINT64_C(1) << 63;
    if (!clear31(0x7fffffff) || clear31(0x80000000u)) return 1;
    if (set63(high - 1) || !set63(high) || set12(4095) || !set12(4096)) return 2;
    if (!keep_flags(high, high) || keep_flags(high, 0) || !keep_flags(1, 0)) return 3;
    if (pick_float(high, 3, 5) != 3 || pick_float(0, 3, 5) != 5) return 4;
    if (pick_word(high, 7) != 7 || pick_word(high - 1, 7) != high - 1) return 5;
    if (narrow_add(UINT64_MAX) != 0 || narrow_add(high) != high) return 6;
    if (guarded_move(8) != 8 || guarded_move(10) != 1) return 7;
    if (increment_until_set(UINT32_MAX) != 8 || increment_until_set(8) != 9) return 8;
    if (decrement_until_clear(9) != 7 || decrement_until_clear(0) != UINT64_MAX - 8) return 9;
    if (round_down(5) != 4 || round_down(6) != 6) return 10;
    if (increment_if_clear(0) != 8 || increment_if_clear(UINT64_MAX) != UINT64_MAX) return 11;
    return 0;
}
"#,
    );
}

#[test]
fn generated_zero_branch_preserves_width_flags_and_loop_results() {
    let arm = arm_comparisons;
    const RET: u32 = 0xd65f03c0;
    let source = [
        // CBZ W0 falls through to return 0 for a nonzero low word. CBZ X0 separates
        // a full zero (2) from a nonzero upper word (1).
        arm(
            "which_zero",
            &[
                0x34000060, 0x52800000, RET, 0xb4000060, 0x52800020, RET, 0x52800040, RET,
            ],
        ),
        // The fallthrough CSET still reads the preceding CMP or FCMP.
        arm(
            "keep_eq",
            &[0xeb01001f, 0x34000060, 0x1a9f17e0, RET, 0x52800020, RET],
        ),
        arm(
            "keep_mi",
            &[0x1e612000, 0xb5000060, 0x1a9f57e0, RET, 0x52800020, RET],
        ),
        arm("skip_increment", &[0xb4000040, 0x11000400, RET]),
        arm("select_double", &[0x35000040, 0x1e604020, RET]),
        arm("count_down", &[0x51000400, 0x35ffffe0, RET]),
        arm("while_nonzero", &[0xb4000060, 0xd1000400, 0x17fffffe, RET]),
        arm("skip_zero", &[0x91000400, 0xb4ffffe0, RET]),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    uint64_t upper = UINT64_C(1) << 32;
    if (which_zero(0) != 2 || which_zero(upper) != 1 || which_zero(upper + 1) != 0) return 1;
    if (keep_eq(1, 2) || !keep_eq(1, 1) || !keep_eq(upper, 7)) return 2;
    if (keep_mi(0, 2, 1) || !keep_mi(0, 1, 2) || !keep_mi(upper, 2, 1)) return 3;
    if (skip_increment(0) || skip_increment(upper) != 1 || skip_increment(UINT64_MAX)) return 4;
    if (select_double(0, 3, 5) != 5 || select_double(1, 3, 5) != 3) return 5;
    if (count_down(7) || count_down(1) || while_nonzero(0) || while_nonzero(5)) return 6;
    if (skip_zero(UINT64_MAX) != 1 || skip_zero(8) != 9) return 7;
    return 0;
}
"#,
    );
}

#[test]
fn generated_direct_branches_preserve_cmp_width_and_flags() {
    // cmp w0,w1; b.lo yes; mov w0,#0; b end; yes: mov w0,#1; end: ret
    let arm = arm_comparisons;
    const RET: u32 = 0xd65f03c0;
    let source = [
        arm(
            "below32",
            &[
                0x6b01001f, 0x54000063, 0x52800000, 0x14000002, 0x52800020, RET,
            ],
        ),
        // B.MI tests the sign of the truncated difference, including on overflow.
        arm(
            "negative32",
            &[0x6b01001f, 0x54000064, 0x52800000, RET, 0x52800020, RET],
        ),
        arm(
            "overflow64",
            &[0xeb01001f, 0x54000066, 0x52800000, RET, 0x52800020, RET],
        ),
    ]
    .join("\n");
    run_generated_c(
        source
            + r#"
int main(void) {
    if (below32(UINT32_MAX, 1) || !below32(1, UINT32_MAX)) return 1;
    if (negative32(0x80000000u, 1) || !negative32(0, 1)) return 2;
    if (!overflow64(UINT64_C(1) << 63, 1) || overflow64(0, 1)) return 3;
    return 0;
}
"#,
    );
}

fn arm64_vector_pair(words: &[u32], names: [&str; 2]) -> String {
    use re_core::arch::Endianness;
    use re_core::project::{FunctionChange, Project};
    let mut source = String::new();
    for (order, name) in [(Endianness::Little, names[0]), (Endianness::Big, names[1])] {
        let bytes: Vec<_> = words
            .iter()
            .flat_map(|w| match order {
                Endianness::Little => w.to_le_bytes(),
                Endianness::Big => w.to_be_bytes(),
            })
            .collect();
        let mut p = Project::new(name.into(), "copy.bin".into());
        p.arch = Architecture::Arm64;
        p.types.arch = p.arch;
        p.endianness = order;
        let size = bytes.len() as u64;
        p.memory_map
            .add_segment(MemorySegment {
                name: "text".into(),
                start: common::ENTRY,
                size,
                data: bytes,
                permissions: Permissions::EXECUTE | Permissions::READ,
            })
            .unwrap();
        p.edit_function(common::ENTRY, FunctionChange::Create(common::ENTRY + size))
            .unwrap();
        source.push_str(&common::code(&mut p).replace("sub_1000", name));
        source.push('\n');
    }
    source
}

#[test]
fn generated_arm64_vector_leaf_returns_the_selected_value_from_both_arms() {
    let words = [
        0xb4000060, // cbz x0, second
        0x4f05e4a0, // movi v0.16b,#0xa5
        0xd65f03c0, // ret
        0x4f07e7e0, // second: movi v0.16b,#0xff
        0xd65f03c0, // ret
    ];
    let mut source = arm64_vector_pair(&words, ["choose_le", "choose_be"]);
    source.push_str(
        r#"
int main(void) {
    for (int selector = -1; selector <= 1; ++selector) {
        sleuthre_vec128 le = choose_le(selector), be = choose_be(selector);
        uint8_t expected[16];
        memset(expected, selector ? 0xa5 : 0xff, sizeof(expected));
        if (memcmp(&le, expected, 16) || memcmp(&be, expected, 16)) return 1;
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_narrow_moves_and_fills_clear_the_high_half_in_both_byte_orders() {
    let words = [
        0x3dc00000u32, // ldr q0,[x0]
        0x0ea01c01,    // mov v1.8b,v0.8b
        0x4ea11c22,    // mov v2.16b,v1.16b
        0x3d800022,    // str q2,[x1]
        0x3d800420,    // str q0,[x1,#16]
        0x0f05e4a0,    // movi v0.8b,#0xa5
        0x3d800820,    // str q0,[x1,#32]
        0xd65f03c0,    // ret
    ];
    let mut source = arm64_vector_pair(&words, ["copy_le", "copy_be"]);
    source.push_str(
        r#"
int main(void) {
    uint8_t input[16], le[48], be[48];
    for (int i = 0; i < 16; ++i) input[i] = i + 1;
    copy_le((intptr_t)input, (intptr_t)le);
    copy_be((intptr_t)input, (intptr_t)be);
    for (int i = 0; i < 16; ++i) {
        if (le[i] != (i < 8 ? input[i] : 0)) return 1;
        if (be[i] != (i < 8 ? 0 : input[i])) return 2;
        if (le[16+i] != input[i] || be[16+i] != input[i]) return 3;
        if (le[32+i] != (i < 8 ? 0xa5 : 0)) return 4;
        if (be[32+i] != (i < 8 ? 0 : 0xa5)) return 5;
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_movi_preserves_copies_across_overwrites_and_unaligned_stores() {
    let mut source = arm_comparisons(
        "fill_vectors",
        &[
            0x4f05e4a1, // movi v1.16b,#0xa5
            0x4ea11c22, // mov v2.16b,v1.16b
            0x4f07e7e1, // movi v1.16b,#0xff
            0x3d800002, // str q2,[x0]
            0x3d800401, // str q1,[x0,#16]
            0x0ea11c20, // mov v0.8b,v1.8b
            0x3d800800, // str q0,[x0,#32]
            0xd65f03c0,
        ],
    );
    assert_eq!(
        source
            .matches("static inline sleuthre_vec128 sleuthre_splat_u8(")
            .count(),
        1
    );
    source.push_str(
        r#"
int main(void) {
    uint8_t bytes[50];
    memset(bytes, 0x37, sizeof(bytes));
    fill_vectors((intptr_t)(bytes + 1));
    if (bytes[0] != 0x37 || bytes[49] != 0x37) return 1;
    for (int i = 0; i < 16; ++i) {
        if (bytes[1+i] != 0xa5 || bytes[17+i] != 0xff) return 2;
        if (bytes[33+i] != (i < 8 ? 0xff : 0)) return 3;
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_eor_zeroes_only_the_destination_and_returns_a_full_zero_vector() {
    let mut source = arm_comparisons(
        "zero_vectors",
        &[
            0x4f07e7e0, // movi v0.16b,#0xff
            0x4f05e4a1, // movi v1.16b,#0xa5
            0x2e201c01, // eor v1.8b,v0.8b,v0.8b
            0x3d800001, // str q1,[x0]
            0x3d800400, // str q0,[x0,#16]
            0x6e201c00, // eor v0.16b,v0.16b,v0.16b
            0xd65f03c0,
        ],
    );
    source.push_str(
        r#"
int main(void) {
    uint8_t bytes[34], result[16];
    memset(bytes, 0x37, sizeof(bytes));
    sleuthre_vec128 zero = zero_vectors((intptr_t)(bytes + 1));
    memcpy(result, &zero, sizeof(result));
    if (bytes[0] != 0x37 || bytes[33] != 0x37) return 1;
    for (int i = 0; i < 16; ++i) {
        if (bytes[i+1] != 0 || bytes[i+17] != 0xff || result[i] != 0) return 2;
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_eor_preserves_input_order_and_clears_the_correct_half() {
    let words = [
        0x6e201c22, // eor v2.16b,v1.16b,v0.16b
        0x3d800002, // str q2,[x0]
        0x2e201c20, // eor v0.8b,v1.8b,v0.8b
        0x3d800400, // str q0,[x0,#16]
        0x4ea11c20, // mov v0.16b,v1.16b
        0xd65f03c0,
    ];
    let mut source = arm64_vector_pair(&words, ["xor_le", "xor_be"]);
    assert!(
        !source.contains("immintrin") && !source.contains("_mm_"),
        "{source}"
    );
    source.push_str(
        r#"
int main(void) {
    uint8_t a[16], b[16], le[32], be[32];
    for (unsigned i = 0; i < 16; ++i) {
        a[i] = 3*i + 1;
        b[i] = 255 - 5*i;
    }
    sleuthre_vec128 left, right;
    memcpy(&left, a, 16);
    memcpy(&right, b, 16);
    sleuthre_vec128 x = xor_le((intptr_t)le, left, right);
    sleuthre_vec128 y = xor_be((intptr_t)be, left, right);
    if (memcmp(&x, b, 16) || memcmp(&y, b, 16)) return 1;
    for (unsigned i = 0; i < 16; ++i) {
        uint8_t expected = a[i] ^ b[i];
        if (le[i] != expected || be[i] != expected) return 2;
        if (le[16+i] != (i < 8 ? expected : 0)) return 3;
        if (be[16+i] != (i < 8 ? 0 : expected)) return 4;
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_byte_logic_handles_both_widths_and_bic_operand_order() {
    let words = [
        0xad400400, // ldp q0,q1,[x0]
        0x4e211c02, // and v2.16b,v0.16b,v1.16b
        0x4ea11c03, // orr v3.16b,v0.16b,v1.16b
        0x4e611c04, // bic v4.16b,v0.16b,v1.16b
        0x0e211c05, // and v5.8b,v0.8b,v1.8b
        0x0ea11c06, // orr v6.8b,v0.8b,v1.8b
        0x0e611c07, // bic v7.8b,v0.8b,v1.8b
        0x4e601c21, // bic v1.16b,v1.16b,v0.16b
        0xad000c22, // stp q2,q3,[x1]
        0xad011424, // stp q4,q5,[x1,#32]
        0xad021c26, // stp q6,q7,[x1,#64]
        0x3d801821, // str q1,[x1,#96]
        0xd65f03c0,
    ];
    let mut source = arm64_vector_pair(&words, ["logic_le", "logic_be"]);
    assert!(
        !source.contains("immintrin") && !source.contains("_mm_"),
        "{source}"
    );
    source.push_str(
        r#"
int main(void) {
    uint8_t input[32], le[112], be[112];
    for (unsigned i = 0; i < 32; ++i) input[i] = (uint8_t)(0xf0 - i * 7);
    logic_le((intptr_t)input, (intptr_t)le);
    logic_be((intptr_t)input, (intptr_t)be);
    for (unsigned i = 0; i < 16; ++i) {
        uint8_t a = input[i], b = input[16+i];
        uint8_t expected[] = { a & b, a | b, a & ~b };
        for (unsigned j = 0; j < 3; ++j) {
            unsigned k = j * 16 + i;
            if (le[k] != expected[j] || be[k] != expected[j]) return 1;
            if (le[48+k] != (i < 8 ? expected[j] : 0)) return 2;
            if (be[48+k] != (i < 8 ? 0 : expected[j])) return 3;
        }
        if (le[96+i] != (b & ~a) || be[96+i] != (b & ~a)) return 4;
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_complements_preserve_operand_order_and_in_place_results() {
    let words = [
        0xad400400, // ldp q0,q1,[x0]
        0x6e205802, // not v2.16b,v0.16b
        0x2e205823, // mvn v3.8b,v1.8b
        0x4ee11c04, // orn v4.16b,v0.16b,v1.16b
        0x0ee01c25, // orn v5.8b,v1.8b,v0.8b
        0x0ee11c00, // orn v0.8b,v0.8b,v1.8b
        0x6e205821, // not v1.16b,v1.16b
        0xad000c22, // stp q2,q3,[x1]
        0xad011424, // stp q4,q5,[x1,#32]
        0xad020420, // stp q0,q1,[x1,#64]
        0xd65f03c0,
    ];
    let mut source = arm64_vector_pair(&words, ["invert_le", "invert_be"]);
    assert!(
        !source.contains("immintrin") && !source.contains("/* simd"),
        "{source}"
    );
    source.push_str(
        r#"
int main(void) {
    uint8_t input[32], le[96], be[96];
    for (unsigned i = 0; i < 32; ++i) input[i] = (uint8_t)(17 * i + 3);
    invert_le((intptr_t)input, (intptr_t)le);
    invert_be((intptr_t)input, (intptr_t)be);
    for (unsigned i = 0; i < 16; ++i) {
        uint8_t a = input[i], b = input[16+i];
        uint8_t inv_a = 255 - a, inv_b = 255 - b;
        uint8_t expected[] = { inv_a, inv_b, a | inv_b, b | inv_a, a | inv_b, inv_b };
        for (unsigned j = 0; j < 6; ++j) {
            unsigned k = j * 16 + i;
            int narrow = j == 1 || j == 3 || j == 4;
            if (le[k] != (narrow && i >= 8 ? 0 : expected[j])) return 1;
            if (be[k] != (narrow && i < 8 ? 0 : expected[j])) return 2;
        }
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_bit_selection_reads_the_old_destination_in_both_widths() {
    let words = [
        0xad400400, // ldp q0,q1,[x0]
        0x3dc00802, // ldr q2,[x0,#32]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x6e621c23, // bsl v3.16b,v1.16b,v2.16b
        0x3d800023, // str q3,[x1]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x2e621c23, // bsl v3.8b,v1.8b,v2.8b
        0x3d800423, // str q3,[x1,#16]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x6ea21c23, // bit v3.16b,v1.16b,v2.16b
        0x3d800823, // str q3,[x1,#32]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x2ea21c23, // bit v3.8b,v1.8b,v2.8b
        0x3d800c23, // str q3,[x1,#48]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x6ee21c23, // bif v3.16b,v1.16b,v2.16b
        0x3d801023, // str q3,[x1,#64]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x2ee21c23, // bif v3.8b,v1.8b,v2.8b
        0x3d801423, // str q3,[x1,#80]
        0xd65f03c0,
    ];
    let mut source = arm64_vector_pair(&words, ["select_le", "select_be"]);
    source.push_str(
        r#"
int main(void) {
    // The eight bit positions cover every combination of D, N and M.
    uint8_t input[48], le[96], be[96];
    for (unsigned i = 0; i < 16; ++i) {
        input[i] = 0xaa;
        input[16+i] = 0xcc;
        input[32+i] = 0xf0;
    }
    select_le((intptr_t)input, (intptr_t)le);
    select_be((intptr_t)input, (intptr_t)be);
    const uint8_t expected[] = { 0xd8, 0xca, 0xac };
    for (unsigned op = 0; op < 3; ++op) {
        for (unsigned i = 0; i < 16; ++i) {
            unsigned k = op * 32 + i;
            if (le[k] != expected[op] || be[k] != expected[op]) return 1;
            if (le[k+16] != (i < 8 ? expected[op] : 0)) return 2;
            if (be[k+16] != (i >= 8 ? expected[op] : 0)) return 3;
        }
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_byte_arithmetic_wraps_each_lane_in_both_byte_orders() {
    let words = [
        0xad400400, // ldp q0,q1,[x0]
        0x4e218402, // add v2.16b,v0.16b,v1.16b
        0x6e218403, // sub v3.16b,v0.16b,v1.16b
        0x0e218404, // add v4.8b,v0.8b,v1.8b
        0x2e208425, // sub v5.8b,v1.8b,v0.8b
        0x4e218426, // add v6.16b,v1.16b,v1.16b
        0x2e208407, // sub v7.8b,v0.8b,v0.8b
        0xad000c22, // stp q2,q3,[x1]
        0xad011424, // stp q4,q5,[x1,#32]
        0xad021c26, // stp q6,q7,[x1,#64]
        0x4e219c02, // mul v2.16b,v0.16b,v1.16b
        0x6e20b803, // neg v3.16b,v0.16b
        0x0e219c04, // mul v4.8b,v0.8b,v1.8b
        0x2e20b825, // neg v5.8b,v1.8b
        0x4e219c21, // mul v1.16b,v1.16b,v1.16b
        0x2e20b800, // neg v0.8b,v0.8b
        0xad030c22, // stp q2,q3,[x1,#96]
        0xad041424, // stp q4,q5,[x1,#128]
        0xad050021, // stp q1,q0,[x1,#160]
        0xd65f03c0,
    ];
    let mut source = arm64_vector_pair(&words, ["arithmetic_le", "arithmetic_be"]);
    assert!(
        !source.contains("immintrin") && !source.contains("/* simd"),
        "{source}"
    );
    source.push_str(
        r#"
int main(void) {
    uint8_t input[32], le[192], be[192];
    // Each half sees every byte pair, with different values in adjacent lanes.
    for (unsigned base = 0; base < 65536; base += 8) {
        for (unsigned i = 0; i < 16; ++i) {
            input[i] = (uint8_t)(base + i);
            input[16+i] = (uint8_t)((base >> 8) + 37 * i);
        }
        arithmetic_le((intptr_t)input, (intptr_t)le);
        arithmetic_be((intptr_t)input, (intptr_t)be);
        for (unsigned i = 0; i < 16; ++i) {
            unsigned a = input[i], b = input[16+i];
            unsigned sum = (a + b) % 256;
            unsigned product = (a * b) % 256;
            unsigned expected[] = {
                sum, (256+a-b)%256, sum, (256+b-a)%256, (2*b)%256, 0,
                product, (256-a)%256, product, (256-b)%256, (b*b)%256, (256-a)%256
            };
            for (unsigned j = 0; j < 12; ++j) {
                unsigned k = 16*j + i;
                int narrow = j == 2 || j == 3 || j == 5 || j == 8 || j == 9 || j == 11;
                if (le[k] != (narrow && i >= 8 ? 0 : expected[j])) return 1;
                if (be[k] != (narrow && i < 8 ? 0 : expected[j])) return 2;
            }
        }
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_mla_and_mls_use_incoming_bytes_even_when_registers_alias() {
    let words = [
        0xad400400, // ldp q0,q1,[x0]
        0x3dc00802, // ldr q2,[x0,#32]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x4e229423, // mla v3.16b,v1.16b,v2.16b
        0x3d800023, // str q3,[x1]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x0e229423, // mla v3.8b,v1.8b,v2.8b
        0x3d800423, // str q3,[x1,#16]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x6e229423, // mls v3.16b,v1.16b,v2.16b
        0x3d800823, // str q3,[x1,#32]
        0x4ea01c03, // mov v3.16b,v0.16b
        0x2e229423, // mls v3.8b,v1.8b,v2.8b
        0x3d800c23, // str q3,[x1,#48]
        0x4e209400, // mla v0.16b,v0.16b,v0.16b
        0x2e219441, // mls v1.8b,v2.8b,v1.8b
        0xad020420, // stp q0,q1,[x1,#64]
        0xd65f03c0,
    ];
    let mut source = arm64_vector_pair(&words, ["accumulate_le", "accumulate_be"]);
    source.push_str(
        r#"
int main(void) {
    uint8_t input[48], le[96], be[96];
    for (unsigned base = 0; base < 65536; base += 8) {
        for (unsigned i = 0; i < 16; ++i) {
            input[i] = (uint8_t)(base + i);
            input[16+i] = (uint8_t)((base >> 8) + 37*i);
            input[32+i] = (uint8_t)(3 + 17*i + (base >> 4));
        }
        accumulate_le((intptr_t)input, (intptr_t)le);
        accumulate_be((intptr_t)input, (intptr_t)be);
        for (unsigned i = 0; i < 16; ++i) {
            unsigned d = input[i], a = input[16+i], b = input[32+i];
            unsigned product = (a*b) % 256;
            unsigned sum = (d + product) % 256, diff = (d + 256 - product) % 256;
            unsigned expected[] = { sum, sum, diff, diff, (d + d*d)%256, (a + 256 - product)%256 };
            for (unsigned j = 0; j < 6; ++j) {
                unsigned k = 16*j + i;
                int narrow = j % 2;
                if (le[k] != (narrow && i >= 8 ? 0 : expected[j])) return 1;
                if (be[k] != (narrow && i < 8 ? 0 : expected[j])) return 2;
            }
        }
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_byte_min_and_max_distinguish_signed_and_unsigned_order() {
    let words = [
        0xad400400, // ldp q0,q1,[x0]
        0x4e216c02, // smin v2.16b,v0.16b,v1.16b
        0x0e206c23, // smin v3.8b,v1.8b,v0.8b
        0xad000c22, // stp q2,q3,[x1]
        0x6e216c02, // umin v2.16b,v0.16b,v1.16b
        0x2e206c23, // umin v3.8b,v1.8b,v0.8b
        0xad010c22, // stp q2,q3,[x1,#32]
        0x4e216402, // smax v2.16b,v0.16b,v1.16b
        0x0e206423, // smax v3.8b,v1.8b,v0.8b
        0xad020c22, // stp q2,q3,[x1,#64]
        0x6e216402, // umax v2.16b,v0.16b,v1.16b
        0x2e206420, // umax v0.8b,v1.8b,v0.8b
        0xad030022, // stp q2,q0,[x1,#96]
        0xd65f03c0,
    ];
    let mut source = arm64_vector_pair(&words, ["extrema_le", "extrema_be"]);
    source.push_str(
        r#"
int main(void) {
    uint8_t input[32], le[128], be[128];
    // Exercise every pair in each half, with different values in adjacent lanes.
    for (unsigned base = 0; base < 65536; base += 8) {
        for (unsigned i = 0; i < 16; ++i) {
            input[i] = (uint8_t)(base + i);
            input[16+i] = (uint8_t)((base >> 8) + 37*i);
        }
        extrema_le((intptr_t)input, (intptr_t)le);
        extrema_be((intptr_t)input, (intptr_t)be);
        for (unsigned i = 0; i < 16; ++i) {
            int a = input[i], b = input[16+i];
            int sa = a < 128 ? a : a - 256;
            int sb = b < 128 ? b : b - 256;
            int expected[] = { sa < sb ? a : b, a < b ? a : b, sa > sb ? a : b, a > b ? a : b };
            for (unsigned op = 0; op < 4; ++op) {
                unsigned k = 32*op + i;
                if (le[k] != expected[op] || be[k] != expected[op]) return 1;
                if (le[k+16] != (i < 8 ? expected[op] : 0)) return 2;
                if (be[k+16] != (i >= 8 ? expected[op] : 0)) return 3;
            }
        }
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}

#[test]
fn generated_arm64_comparisons_produce_full_byte_masks_in_both_byte_orders() {
    let registers = [
        0xad400400, // ldp q0,q1,[x0]
        0x6e218c02, // cmeq v2.16b,v0.16b,v1.16b
        0x2e208c23, // cmeq v3.8b,v1.8b,v0.8b
        0xad000c22, // stp q2,q3,[x1,#0]
        0x4e213402, // cmgt v2.16b,v0.16b,v1.16b
        0x0e203423, // cmgt v3.8b,v1.8b,v0.8b
        0xad010c22, // stp q2,q3,[x1,#32]
        0x4e213c02, // cmge v2.16b,v0.16b,v1.16b
        0x0e203c23, // cmge v3.8b,v1.8b,v0.8b
        0xad020c22, // stp q2,q3,[x1,#64]
        0x6e213402, // cmhi v2.16b,v0.16b,v1.16b
        0x2e203423, // cmhi v3.8b,v1.8b,v0.8b
        0xad030c22, // stp q2,q3,[x1,#96]
        0x6e213c02, // cmhs v2.16b,v0.16b,v1.16b
        0x2e203c20, // cmhs v0.8b,v1.8b,v0.8b
        0xad040022, // stp q2,q0,[x1,#128]
        0xd65f03c0, // ret
    ];
    let zero = [
        0xad400400, // ldp q0,q1,[x0]
        0x4e209802, // cmeq v2.16b,v0.16b,#0
        0x0e209823, // cmeq v3.8b,v1.8b,#0
        0xad000c22, // stp q2,q3,[x1,#0]
        0x4e208802, // cmgt v2.16b,v0.16b,#0
        0x0e208823, // cmgt v3.8b,v1.8b,#0
        0xad010c22, // stp q2,q3,[x1,#32]
        0x6e208802, // cmge v2.16b,v0.16b,#0
        0x2e208823, // cmge v3.8b,v1.8b,#0
        0xad020c22, // stp q2,q3,[x1,#64]
        0x4e20a802, // cmlt v2.16b,v0.16b,#0
        0x0e20a823, // cmlt v3.8b,v1.8b,#0
        0xad030c22, // stp q2,q3,[x1,#96]
        0x6e209802, // cmle v2.16b,v0.16b,#0
        0x2e209820, // cmle v0.8b,v1.8b,#0
        0xad040022, // stp q2,q0,[x1,#128]
        0xd65f03c0, // ret
    ];
    let mut source = arm64_vector_pair(&registers, ["compare_le", "compare_be"]);
    source.push_str(&arm64_vector_pair(&zero, ["zero_le", "zero_be"]));
    source.push_str(
        r#"
int main(void) {
    uint8_t input[32], le[320], be[320];
    // Both halves see every pair. The narrow instructions reverse the input order.
    for (unsigned base = 0; base < 65536; base += 8) {
        for (unsigned i = 0; i < 16; ++i) {
            input[i] = (uint8_t)(base + i);
            input[16+i] = (uint8_t)((base >> 8) + 37*i);
        }
        compare_le((intptr_t)input, (intptr_t)le);
        compare_be((intptr_t)input, (intptr_t)be);
        zero_le((intptr_t)input, (intptr_t)(le+160));
        zero_be((intptr_t)input, (intptr_t)(be+160));
        for (unsigned i = 0; i < 16; ++i) {
            int a = input[i], b = input[16+i];
            int sa = a < 128 ? a : a - 256;
            int sb = b < 128 ? b : b - 256;
            int wide[] = { a == b, sa > sb, sa >= sb, a > b, a >= b, a == 0, sa > 0, sa >= 0, sa < 0, sa <= 0 };
            int narrow[] = { b == a, sb > sa, sb >= sa, b > a, b >= a, b == 0, sb > 0, sb >= 0, sb < 0, sb <= 0 };
            for (unsigned op = 0; op < 10; ++op) {
                unsigned k = 32*op + i;
                if (le[k] != 255*wide[op] || be[k] != 255*wide[op]) return 1;
                if (le[k+16] != (i < 8 ? 255*narrow[op] : 0)) return 2;
                if (be[k+16] != (i >= 8 ? 255*narrow[op] : 0)) return 3;
            }
        }
    }
    return 0;
}
"#,
    );
    run_generated_c(source);
}
