mod common;
use common::*;
use re_core::{
    analysis::functions::CallingConvention as CC,
    arch::Architecture::{self, Arm64, X86_64},
    project::Project,
    types::{SignatureSource, parse_type_str},
};

fn arm(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn leaf(arch: Architecture, body: Vec<u8>) -> Project {
    let cc = if arch == Arm64 {
        CC::ArmAapcs
    } else {
        CC::SysVAmd64
    };
    fixture(arch, cc, body, 0)
}

fn wrapper(arch: Architecture, cc: CC, params: &[&str], ret: &str) -> Project {
    let bytes = if arch == Arm64 {
        arm(&[0x94000010, 0xd65f03c0])
    } else {
        vec![0xe8, 59, 0, 0, 0, 0xc3]
    };
    let mut p = fixture(arch, cc, bytes, 0);
    let mut sig = signature(params.len(), ret);
    for (param, ty) in sig.parameters.iter_mut().zip(params) {
        param.type_ref = parse_type_str(ty);
    }
    p.types.function_signatures.insert(LEAF, sig);
    propagate(&mut p);
    p
}

fn assert_signature(p: &Project, params: &[&str], ret: &str) {
    let sig = &p.types.function_signatures[&ENTRY];
    assert_eq!(sig.source, SignatureSource::Inferred);
    assert_eq!(sig.return_type, parse_type_str(ret));
    assert_eq!(sig.parameters.len(), params.len(), "{sig:?}");
    for (arg, ty) in sig.parameters.iter().zip(params) {
        assert_eq!(arg.type_ref, parse_type_str(ty));
    }
}

#[test]
fn arithmetic_uses_scalar_parameters_and_return_registers() {
    for (arch, bytes, ty, op) in [
        (X86_64, vec![0xf3, 0x0f, 0x58, 0xc1, 0xc3], "float", "+"),
        (X86_64, vec![0xf2, 0x0f, 0x59, 0xc1, 0xc3], "double", "*"),
        (Arm64, arm(&[0x1e212800, 0xd65f03c0]), "float", "+"),
        (Arm64, arm(&[0x1e610800, 0xd65f03c0]), "double", "*"),
    ] {
        let mut p = leaf(arch, bytes);
        assert_signature(&p, &[ty, ty], ty);
        let text = code(&mut p);
        assert!(
            text.contains(&format!("{ty} sub_1000({ty} "))
                && text.contains("return ")
                && text.contains(&format!(" {op} "))
                && !text.contains("_mm_"),
            "{text}"
        );
    }
}

#[test]
fn mixed_prototypes_obey_the_platform_register_order() {
    let params = ["uint64_t", "float", "uint32_t", "double"];
    for (arch, cc, args) in [
        (X86_64, CC::SysVAmd64, "dst, xmm0, src, xmm1"),
        (X86_64, CC::Win64, "counter, xmm1, r8, xmm3"),
        (Arm64, CC::ArmAapcs, "arg0, s0, arg1, d1"),
    ] {
        let mut p = wrapper(arch, cc, &params, "double");
        assert_signature(&p, &params, "double");
        let text = code(&mut p);
        assert!(
            text.contains(&format!("sub_1040({args});"))
                && text.contains("return call_value_1000;"),
            "{text}"
        );
        let report = p.signature_evidence.clone();
        propagate(&mut p);
        assert_eq!(p.signature_evidence, report);
        assert_eq!(text, code(&mut p));
    }
}

#[test]
fn packed_operations_and_bare_returns_do_not_imply_scalar_signatures() {
    for (arch, bytes) in [
        (X86_64, vec![0x0f, 0x58, 0xc1, 0xc3]),
        (X86_64, vec![0xc3]),
        (Arm64, arm(&[0x4e21d400, 0xd65f03c0])),
        (Arm64, arm(&[0xd65f03c0])),
    ] {
        let p = leaf(arch, bytes);
        assert!(!p.types.function_signatures.contains_key(&ENTRY));
    }
}

#[test]
fn arithmetic_uses_the_producer_once_and_preserves_intermediate_precision() {
    for (arch, bytes) in [
        (
            X86_64,
            vec![0xe8, 59, 0, 0, 0, 0xf2, 0x0f, 0x58, 0xc0, 0xc3],
        ),
        (Arm64, arm(&[0x94000010, 0x1e602800, 0xd65f03c0])),
    ] {
        let mut p = leaf(arch, bytes);
        p.types
            .function_signatures
            .insert(LEAF, signature(0, "double"));
        propagate(&mut p);
        assert_signature(&p, &[], "double");
        let text = code(&mut p);
        assert!(
            text.contains("double sub_1000(void)")
                && text.matches("sub_1040(").count() == 1
                && text.contains("return call_value_1000 + call_value_1000;"),
            "{text}"
        );
    }
    let mut p = leaf(
        X86_64,
        vec![0xf3, 0x0f, 0x58, 0xc1, 0xf3, 0x0f, 0x59, 0xc1, 0xc3],
    );
    let text = code(&mut p);
    assert!(
        text.contains("float xmm0_1;") && text.contains("return xmm0_1 * xmm1;"),
        "{text}"
    );
}

#[test]
fn scalar_moves_follow_register_copies_and_respect_analyst_names() {
    for (arch, bytes) in [
        (
            X86_64,
            vec![0xf2, 0x0f, 0x10, 0xd0, 0xf2, 0x0f, 0x10, 0xc2, 0xc3],
        ),
        (Arm64, arm(&[0x1e604002, 0x1e604040, 0xd65f03c0])),
    ] {
        let mut p = leaf(arch, bytes);
        assert_signature(&p, &["double"], "double");
        let mut sig = signature(1, "double");
        sig.parameters[0].name = "amount".into();
        p.types.function_signatures.insert(ENTRY, sig);
        propagate(&mut p);
        let text = code(&mut p);
        assert!(
            text.contains("double sub_1000(double amount)") && text.contains("return amount;"),
            "{text}"
        );
    }
}

#[test]
fn conflicting_paths_and_register_clobbers_do_not_prove_a_float_return() {
    for (arch, body) in [
        // test edi,edi; je double_path; addss xmm0,xmm1; ret; addsd xmm0,xmm1; ret
        (
            X86_64,
            vec![
                0x85, 0xff, 0x74, 5, 0xf3, 0x0f, 0x58, 0xc1, 0xc3, 0xf2, 0x0f, 0x58, 0xc1, 0xc3,
            ],
        ),
        // A packed write overlaps the low scalar lane.
        (X86_64, vec![0xf3, 0x0f, 0x58, 0xc1, 0x0f, 0x58, 0xc1, 0xc3]),
        (Arm64, arm(&[0x1e212800, 0x4e21d400, 0xd65f03c0])),
        // Unknown indirect call.
        (X86_64, vec![0xf3, 0x0f, 0x58, 0xc1, 0xff, 0xd0, 0xc3]),
    ] {
        let p = leaf(arch, body);
        if let Some(sig) = p.types.function_signatures.get(&ENTRY) {
            assert_eq!(sig.return_type, parse_type_str("void"));
        }
    }
}

#[test]
fn variadic_and_excess_register_arguments_are_not_guessed() {
    for (arch, cc, n) in [
        (X86_64, CC::Win64, 5),
        (X86_64, CC::SysVAmd64, 9),
        (Arm64, CC::ArmAapcs, 9),
    ] {
        let mut p = wrapper(arch, cc, &vec!["float"; n], "double");
        assert_signature(&p, &[], "double");
        let mut sig = signature(1, "double");
        sig.is_variadic = true;
        p.types.function_signatures.insert(LEAF, sig);
        propagate(&mut p);
        assert_signature(&p, &[], "double");
    }
}

#[test]
fn scalar_result_flows_into_the_next_call_and_is_invalidated_on_reanalysis() {
    use re_core::project::FunctionChange;
    for (arch, cc, mut bytes) in [
        (
            X86_64,
            CC::SysVAmd64,
            vec![0xe8, 43, 0, 0, 0, 0xe8, 54, 0, 0, 0, 0xc3],
        ),
        (
            X86_64,
            CC::Win64,
            vec![0xe8, 43, 0, 0, 0, 0xe8, 54, 0, 0, 0, 0xc3],
        ),
        (
            Arm64,
            CC::ArmAapcs,
            arm(&[0x9400000c, 0x9400000f, 0xd65f03c0]),
        ),
    ] {
        bytes.resize(48, if arch == Arm64 { 0 } else { 0x90 });
        if arch == Arm64 {
            bytes.extend(arm(&[0xd65f03c0]));
        } else {
            bytes.push(0xc3);
        }
        let mut p = fixture(arch, cc, bytes, 1);
        let producer = ENTRY + 48;
        p.edit_function(ENTRY, FunctionChange::Split(producer))
            .unwrap();
        p.types
            .function_signatures
            .insert(producer, signature(0, "double"));
        let mut consumer = signature(1, "double");
        consumer.return_type = parse_type_str("float");
        p.types.function_signatures.insert(LEAF, consumer);
        propagate(&mut p);
        assert_signature(&p, &[], "float");
        let text = code(&mut p);
        assert!(
            text.contains("double call_value_1000;")
                && text.matches("sub_1030(").count() == 1
                && text.contains("sub_1040(call_value_1000);"),
            "{text}"
        );
        p.types.function_signatures.remove(&LEAF);
        p.types.function_signatures.remove(&producer);
        propagate(&mut p);
        assert!(!p.types.function_signatures.contains_key(&ENTRY));
        assert!(!p.signature_evidence.contains_key(&ENTRY));
    }
}

#[test]
fn disagreeing_precisions_expose_conflict_without_overwriting_a_manual_type() {
    for (arch, bytes) in [
        (X86_64, vec![0xf3, 0x0f, 0x58, 0xc1, 0xc3]),
        (Arm64, arm(&[0x1e212800, 0xd65f03c0])),
    ] {
        let mut p = leaf(arch, bytes);
        p.types
            .function_signatures
            .insert(ENTRY, signature(2, "double"));
        propagate(&mut p);
        let known = &p.types.function_signatures[&ENTRY];
        assert_eq!(known.source, SignatureSource::Manual);
        assert_eq!(known.return_type, parse_type_str("double"));
        let evidence = &p.signature_evidence[&ENTRY];
        assert_eq!(evidence.len(), 3);
        assert!(
            evidence
                .iter()
                .all(|row| row.confidence == 0 && !row.applied && row.conflict.is_some())
        );
    }
}

fn stack_wrapper(arch: Architecture, cc: CC, ty: &str) -> Project {
    let win = cc == CC::Win64;
    let n = if win { 5 } else { 9 };
    let bytes = if arch == Arm64 {
        // Allocate a slot, forward the ninth scalar via s16/d16, then restore SP.
        let (load, store) = if ty == "double" {
            (0xfd400bf0, 0xfd0003f0)
        } else {
            (0xbd4013f0, 0xbd0003f0)
        };
        arm(&[0xd10043ff, load, store, 0x9400000d, 0x910043ff, 0xd65f03c0])
    } else {
        let prefix = if ty == "double" { 0xf2 } else { 0xf3 };
        let frame = if win { 40 } else { 8 };
        let mut bytes = vec![
            0x48,
            0x83,
            0xec,
            frame,
            prefix,
            0x44,
            0x0f,
            0x10,
            0x44,
            0x24,
            if win { 80 } else { 16 },
        ];
        bytes.extend([prefix, 0x44, 0x0f, 0x11]);
        if win {
            bytes.extend([0x44, 0x24, 32]);
        } else {
            bytes.extend([4, 0x24]);
        }
        bytes.extend([
            0xe8,
            59 - bytes.len() as u8,
            0,
            0,
            0,
            0x48,
            0x83,
            0xc4,
            frame,
            0xc3,
        ]);
        bytes
    };
    let mut p = fixture(arch, cc, bytes, 0);
    p.types.function_signatures.insert(LEAF, signature(n, ty));
    propagate(&mut p);
    p
}

#[test]
fn stack_arguments_follow_the_platform_float_bank_and_home_space() {
    for (arch, cc, n) in [
        (X86_64, CC::SysVAmd64, 9),
        (X86_64, CC::Win64, 5),
        (Arm64, CC::ArmAapcs, 9),
    ] {
        for ty in ["double", "float"] {
            let mut p = stack_wrapper(arch, cc, ty);
            assert_signature(&p, &vec![ty; n], ty);
            let text = code(&mut p);
            assert!(
                text.contains(&format!(", {ty} arg{})", n - 1))
                    && text.contains(&format!(", arg{});", n - 1))
                    && !text.contains("__stack")
                    && !text.contains("var_s")
                    && !text.contains("*sp"),
                "{text}"
            );
            let report = p.signature_evidence.clone();
            propagate(&mut p);
            assert_eq!(report, p.signature_evidence);
            assert_eq!(text, code(&mut p));
        }
    }
}

#[test]
fn precision_conversions_keep_both_types_and_rounding() {
    for (arch, body, src, dst) in [
        (
            X86_64,
            vec![0xf3, 0x0f, 0x5a, 0xc0, 0xc3],
            "float",
            "double",
        ),
        (
            X86_64,
            vec![0xf2, 0x0f, 0x5a, 0xc0, 0xc3],
            "double",
            "float",
        ),
        (Arm64, arm(&[0x1e22c000, 0xd65f03c0]), "float", "double"),
        (Arm64, arm(&[0x1e624000, 0xd65f03c0]), "double", "float"),
    ] {
        let mut p = leaf(arch, body);
        assert_signature(&p, &[src], dst);
        let text = code(&mut p);
        assert!(text.contains(&format!("return ({dst})")), "{text}");
    }
}

#[test]
fn private_spills_recover_exact_width_and_reject_aliases() {
    for (arch, body, ty) in [
        (
            X86_64,
            vec![
                0xf2, 0x0f, 0x11, 0x44, 0x24, 0xf8, 0xf2, 0x0f, 0x10, 0x44, 0x24, 0xf8, 0xc3,
            ],
            "double",
        ),
        (
            X86_64,
            vec![
                0xf3, 0x0f, 0x11, 0x44, 0x24, 0xf8, 0xf3, 0x0f, 0x10, 0x44, 0x24, 0xf8, 0xc3,
            ],
            "float",
        ),
        (
            Arm64,
            arm(&[0xd10043ff, 0xfd0003e0, 0xfd4003e0, 0x910043ff, 0xd65f03c0]),
            "double",
        ),
        (
            Arm64,
            arm(&[0xd10043ff, 0xbd0003e0, 0xbd4003e0, 0x910043ff, 0xd65f03c0]),
            "float",
        ),
    ] {
        let mut p = leaf(arch, body);
        assert_signature(&p, &[ty], ty);
        let text = code(&mut p);
        assert!(
            text.contains("return ") && !text.contains("int64_t") && !text.contains("*sp"),
            "{text}"
        );
    }
    for change in [&[0x88, 0x44, 0x24, 0xfc][..], &[0x89, 0x02], &[0xff, 0xd0]] {
        let mut bytes = vec![0xf2, 0x0f, 0x11, 0x44, 0x24, 0xf8];
        bytes.extend(change);
        bytes.extend([0xf2, 0x0f, 0x10, 0x44, 0x24, 0xf8, 0xc3]);
        let p = leaf(X86_64, bytes);
        assert_eq!(
            p.types.function_signatures[&ENTRY].return_type,
            parse_type_str("void")
        );
    }
}

#[test]
fn arithmetic_leaves_need_a_full_bank_before_stack_inputs() {
    for (cc, n, offset) in [(CC::SysVAmd64, 8, 8), (CC::Win64, 4, 40)] {
        let mut bytes = Vec::new();
        for i in 1..n {
            bytes.extend([0xf2, 0x0f, 0x58, 0xc0 + i]);
        }
        let add_stack = |mut body: Vec<u8>, disp| {
            body.extend([0xf2, 0x0f, 0x58, 0x44, 0x24, disp, 0xc3]);
            fixture(X86_64, cc, body, 0)
        };
        let mut p = add_stack(bytes.clone(), offset);
        assert_signature(&p, &vec!["double"; n as usize + 1], "double");
        let text = code(&mut p);
        assert!(
            text.contains(&format!("double arg{n})")) && text.contains(&format!("+ arg{n}")),
            "{text}"
        );
        if cc == CC::Win64 {
            let home = add_stack(bytes.clone(), 32);
            assert_eq!(home.types.function_signatures[&ENTRY].parameters.len(), 4);
        }
        bytes.truncate(bytes.len() - 4);
        let incomplete = add_stack(bytes, offset);
        assert_eq!(
            incomplete.types.function_signatures[&ENTRY]
                .parameters
                .len(),
            n as usize - 1
        );
    }
    let mut words: Vec<u32> = (1..8).map(|i| 0x1e602800 | (i << 16)).collect();
    words.extend([0xfd4003f0, 0x1e702800, 0xd65f03c0]);
    let mut p = leaf(Arm64, arm(&words));
    assert_signature(&p, &["double"; 9], "double");
    let text = code(&mut p);
    assert!(
        text.contains("double arg8)") && text.contains("+ arg8"),
        "{text}"
    );
}

#[test]
fn widening_keeps_prior_rounding_and_converted_calls_execute_once() {
    for (arch, body) in [
        (
            X86_64,
            vec![0xf2, 0x0f, 0x5a, 0xc0, 0xf3, 0x0f, 0x5a, 0xc0, 0xc3],
        ),
        (Arm64, arm(&[0x1e624000, 0x1e22c000, 0xd65f03c0])),
    ] {
        let mut p = leaf(arch, body);
        assert_signature(&p, &["double"], "double");
        let text = code(&mut p);
        assert!(
            text.contains("(float)") && text.contains("return (double)"),
            "{text}"
        );
    }
    let mut p = leaf(
        X86_64,
        vec![0xe8, 59, 0, 0, 0, 0xf2, 0x0f, 0x5a, 0xc0, 0xc3],
    );
    p.types
        .function_signatures
        .insert(LEAF, signature(0, "double"));
    propagate(&mut p);
    assert_signature(&p, &[], "float");
    let text = code(&mut p);
    assert_eq!(text.matches("sub_1040(").count(), 1, "{text}");
    assert!(text.contains("return (float)call_value_1000;"), "{text}");
}

#[test]
fn float_spill_must_survive_every_branch() {
    for (change, ret) in [
        (&[0x90][..], Some("double")),
        (&[0x88, 0x44, 0x24, 0xf7], Some("double")),
        (&[0x88, 0x44, 0x24, 0xfc], Some("void")),
        (&[0x89, 0x02], Some("void")),
        // Conflicting input precisions also prevent a parameter signature.
        (&[0xf3, 0x0f, 0x11, 0x44, 0x24, 0xf8], None),
    ] {
        let mut bytes = vec![
            0xf2,
            0x0f,
            0x11,
            0x44,
            0x24,
            0xf8,
            0x85,
            0xff,
            0x74,
            change.len() as u8,
        ];
        bytes.extend(change);
        bytes.extend([0xf2, 0x0f, 0x10, 0x44, 0x24, 0xf8, 0xc3]);
        let p = leaf(X86_64, bytes);
        assert_eq!(
            p.types
                .function_signatures
                .get(&ENTRY)
                .map(|sig| &sig.return_type),
            ret.map(parse_type_str).as_ref(),
            "{change:x?}"
        );
    }
}

#[test]
fn mixed_arguments_keep_registers_after_a_stack_slot() {
    for (arch, cc) in [(X86_64, CC::SysVAmd64), (Arm64, CC::ArmAapcs)] {
        let mut p = stack_wrapper(arch, cc, "double");
        let mut sig = signature(10, "double");
        sig.parameters[9].type_ref = parse_type_str("uint64_t");
        p.types.function_signatures.insert(LEAF, sig);
        propagate(&mut p);
        let mut args = ["double"; 10];
        args[9] = "uint64_t";
        assert_signature(&p, &args, "double");
        let text = code(&mut p);
        assert!(
            text.contains("double arg8, uint64_t ") && text.contains(", arg8, "),
            "{text}"
        );
    }
    let mut p = stack_wrapper(X86_64, CC::Win64, "float");
    let args = ["uint64_t", "double", "uint64_t", "float", "float"];
    let mut sig = signature(5, "float");
    for (param, ty) in sig.parameters.iter_mut().zip(args) {
        param.type_ref = parse_type_str(ty);
    }
    p.types.function_signatures.insert(LEAF, sig);
    propagate(&mut p);
    assert_signature(&p, &args, "float");
    let text = code(&mut p);
    assert!(
        text.contains("float xmm3, float arg4)") && text.contains(", xmm3, arg4);"),
        "{text}"
    );
}

#[test]
fn arm64_pair_spills_preserve_precision_and_lane_order() {
    // Use subtraction so that swapping or duplicating the two inputs changes the result.
    for (words, ty, expr) in [
        // stp d0,d1,[sp,#-16]!; ldp d2,d3,[sp],#16; fsub d0,d2,d3
        (
            vec![0x6dbf07e0, 0x6cc10fe2, 0x1e633840],
            "double",
            "d0 - d1",
        ),
        (vec![0x2dbe07e0, 0x2cc20fe2, 0x1e233840], "float", "s0 - s1"),
        // Positive offsets, reversed destination order.
        (
            vec![0xd10083ff, 0x6d0107e0, 0x6d410be3, 0x910083ff, 0x1e633840],
            "double",
            "d1 - d0",
        ),
        (
            vec![0xd10083ff, 0x2d0107e0, 0x2d410be3, 0x910083ff, 0x1e233840],
            "float",
            "s1 - s0",
        ),
        // Post-index store and pre-index load within an allocated frame.
        (
            vec![0xd10083ff, 0x6cbf07e0, 0x6dc10fe2, 0x910083ff, 0x1e633840],
            "double",
            "d0 - d1",
        ),
        // Swapping the argument registers must preserve both original values.
        (
            vec![0x6dbf07e0, 0x6cc103e1, 0x1e613800],
            "double",
            "d1 - d0",
        ),
        (vec![0x2dbe07e0, 0x2cc203e1, 0x1e213800], "float", "s1 - s0"),
        // Nested frames with a callee-saved pair or a frame record.
        (
            vec![0x6dbf27e8, 0x6dbf07e0, 0x6cc10fe2, 0x1e633840, 0x6cc127e8],
            "double",
            "d0 - d1",
        ),
        (
            vec![
                0xa9bf7bfd, 0x910003fd, 0x6dbf07e0, 0x6cc10fe2, 0x1e633840, 0xa8c17bfd,
            ],
            "double",
            "d0 - d1",
        ),
        // Two independent pairs followed by two pops, then a single live lane.
        (
            vec![0x6dbf07e0, 0x6dbf03e1, 0x6cc10fe2, 0x6cc117e4, 0x1e643840],
            "double",
            "d1 - d0",
        ),
        (vec![0x6dbf07e0, 0xfd4007e0, 0x910043ff], "double", "d1"),
        // Two separate stores followed by a pair load.
        (
            vec![
                0xd10083ff, 0xfd0003e0, 0xfd0007e1, 0x6d400fe2, 0x910083ff, 0x1e633840,
            ],
            "double",
            "d0 - d1",
        ),
    ] {
        let mut bytes = arm(&words);
        bytes.extend(arm(&[0xd65f03c0]));
        let mut p = leaf(Arm64, bytes);
        assert_signature(&p, &[ty, ty], ty);
        let text = code(&mut p);
        assert!(
            text.contains(&format!("return {expr};"))
                && !text.contains("int64_t")
                && !text.contains("sp")
                && !text.contains("var_s")
                && !text.contains(" = "),
            "{words:x?} {text}"
        );
        let report = p.signature_evidence.clone();
        propagate(&mut p);
        assert_eq!(report, p.signature_evidence);
        assert_eq!(text, code(&mut p));
    }
}

#[test]
fn arm64_pair_writeback_tracks_two_stack_arguments() {
    // ldp d16,d17,[sp]; stp d16,d17,[sp,#-16]!; bl target; add sp,sp,#16
    for words in [
        vec![0x6d4047f0, 0x6dbf47f0, 0x9400000e, 0x910043ff, 0xd65f03c0],
        vec![
            0xd10043ff, 0x6d4147f0, 0x6d0047f0, 0x9400000d, 0x910043ff, 0xd65f03c0,
        ],
    ] {
        let mut p = leaf(Arm64, arm(&words));
        p.types
            .function_signatures
            .insert(LEAF, signature(10, "double"));
        propagate(&mut p);
        assert_signature(&p, &["double"; 10], "double");
        let text = code(&mut p);
        assert!(
            text.contains("sub_1040(d0, d1, d2, d3, d4, d5, d6, d7, arg8, arg9);")
                && !text.contains("sp")
                && !text.contains("var_s"),
            "{text}"
        );
    }
}

#[test]
fn arm64_pair_spill_invalidation_is_byte_accurate() {
    for (store, change, reload, ret) in [
        // Overwriting the last four bytes of d0 leaves d1 intact, and vice versa.
        (0x6dbf07e0, 0xb90007e8, 0xfd4007e0, "double"),
        (0x6dbf07e0, 0xb90007e8, 0xfd4003e0, "void"),
        (0x6dbf07e0, 0xb9000be8, 0xfd4007e0, "void"),
        (0x6dbf07e0, 0xb9000be8, 0xfd4003e0, "double"),
        // S registers occupy adjacent four-byte cells.
        (0x2dbe07e0, 0xb9000be8, 0xbd4007e0, "float"),
        (0x2dbe07e0, 0xb90007e8, 0xbd4007e0, "void"),
        (0x6dbf07e0, 0xb9000fe8, 0xbd4007e0, "void"),
        // A post-index pop invalidates the frame before the following LDUR.
        (0x6dbf07e0, 0x6cc10fe2, 0xfc5f03e0, "void"),
    ] {
        let p = leaf(Arm64, arm(&[store, change, reload, 0xd65f03c0]));
        assert_eq!(
            p.types.function_signatures[&ENTRY].return_type,
            parse_type_str(ret),
            "{store:x} {change:x} {reload:x}"
        );
    }
}

#[test]
fn arm64_pair_preserves_a_single_call_and_computed_operands() {
    // bl target; stp d0,d0,[sp,#-16]!; ldp d2,d3,[sp],#16; fadd d0,d2,d3
    let mut p = leaf(
        Arm64,
        arm(&[0x94000010, 0x6dbf03e0, 0x6cc10fe2, 0x1e632840, 0xd65f03c0]),
    );
    p.types
        .function_signatures
        .insert(LEAF, signature(0, "double"));
    propagate(&mut p);
    assert_signature(&p, &[], "double");
    let text = code(&mut p);
    assert_eq!(text.matches("sub_1040(").count(), 1, "{text}");
    assert!(
        text.contains("return call_value_1000 + call_value_1000;"),
        "{text}"
    );

    let mut p = leaf(
        Arm64,
        arm(&[
            0x1e612802, 0x1e613803, 0x6dbf0fe2, 0x6cc117e4, 0x1e653880, 0xd65f03c0,
        ]),
    );
    assert_signature(&p, &["double", "double"], "double");
    let text = code(&mut p);
    assert!(
        text.contains("d2 = d0 + d1;")
            && text.contains("d3 = d0 - d1;")
            && text.contains("return d2 - d3;")
            && !text.contains("int64_t"),
        "{text}"
    );
}

#[test]
fn arm64_pair_rejects_overlaps_and_unknown_writes() {
    for words in [
        // The second Q register overlaps a pair at sp+16.
        vec![0xd10083ff, 0x6d0107e0, 0xad000fe2, 0xfd400be0, 0x910083ff],
        // A store through an unknown pointer may alias both cells.
        vec![0x6dbf07e0, 0xf9000008, 0x6cc10fe2, 0x1e633840],
        // An intervening call invalidates both cells.
        vec![0x6dbf07e0, 0x9400000f, 0x6cc10fe2, 0x1e633840],
    ] {
        let mut bytes = arm(&words);
        bytes.extend(arm(&[0xd65f03c0]));
        let p = leaf(Arm64, bytes);
        if let Some(sig) = p.types.function_signatures.get(&ENTRY) {
            assert_ne!(sig.return_type, parse_type_str("double"), "{words:x?}");
        }
    }
}

#[test]
fn arm64_integer_conversions_keep_width_signedness_and_precision() {
    for (flags, int) in [
        (0, "int32_t"),
        (1 << 16, "uint32_t"),
        (1 << 31, "int64_t"),
        (1 << 31 | 1 << 16, "uint64_t"),
    ] {
        for (precision, fp) in [(0, "float"), (1 << 22, "double")] {
            // SCVTF/UCVTF and FCVTZS/FCVTZU with W0/X0 and S0/D0.
            let flags = flags | precision;
            let mut p = leaf(Arm64, arm(&[0x1e220000 | flags, 0xd65f03c0]));
            assert_signature(&p, &[int], fp);
            let text = code(&mut p);
            assert!(
                text.contains(&format!("return ({fp})({int})arg0;")),
                "{text}"
            );

            let mut p = leaf(Arm64, arm(&[0x1e380000 | flags, 0xd65f03c0]));
            assert_signature(&p, &[fp], int);
            let output = p.decompile_at(&p.disassembler().unwrap(), ENTRY).unwrap();
            let text = &output.text;
            assert!(
                text.contains("if (x != x) return 0;")
                    && text.contains("return sleuthre_fcvtz_")
                    && text.contains(&format!("return ({int})x;")),
                "{text}"
            );
            let start = text.find(" sub_1000(").unwrap() - int.len();
            assert!(
                output
                    .annotations
                    .iter()
                    .any(|a| a.start == start && text.get(a.start..a.end) == Some(int)),
                "{text}"
            );
            let report = p.signature_evidence.clone();
            propagate(&mut p);
            assert_eq!(report, p.signature_evidence);
            assert_eq!(text, &code(&mut p));
        }
    }
}

#[test]
fn x64_conversions_distinguish_truncation_from_rounding() {
    for (cc, bytes, src, dst) in [
        (
            CC::SysVAmd64,
            vec![0xf3, 0x0f, 0x2a, 0xc7],
            "int32_t",
            "float",
        ),
        (
            CC::Win64,
            vec![0xf2, 0x48, 0x0f, 0x2a, 0xc1],
            "int64_t",
            "double",
        ),
        (
            CC::SysVAmd64,
            vec![0xc5, 0xfb, 0x2a, 0xc7],
            "int32_t",
            "double",
        ),
        (
            CC::SysVAmd64,
            vec![0x62, 0xf1, 0xff, 0x08, 0x7b, 0xc7],
            "uint64_t",
            "double",
        ),
        (
            CC::SysVAmd64,
            vec![0xf2, 0x48, 0x0f, 0x2c, 0xc0],
            "double",
            "int64_t",
        ),
        (CC::Win64, vec![0xf3, 0x0f, 0x2c, 0xc0], "float", "int32_t"),
        (
            CC::SysVAmd64,
            vec![0xc5, 0xfb, 0x2c, 0xc0],
            "double",
            "int32_t",
        ),
        (
            CC::Win64,
            vec![0x62, 0xf1, 0x7e, 0x08, 0x78, 0xc0],
            "float",
            "uint32_t",
        ),
    ] {
        let mut bytes = bytes;
        bytes.push(0xc3);
        let mut p = fixture(X86_64, cc, bytes, 0);
        assert_signature(&p, &[src], dst);
        let text = code(&mut p);
        if dst.ends_with("_t") {
            assert!(
                text.contains("return sleuthre_cvtt_")
                    && text.contains(if dst.starts_with('u') {
                        "UINT32_MAX"
                    } else if dst == "int32_t" {
                        "INT32_MIN"
                    } else {
                        "INT64_MIN"
                    }),
                "{text}"
            );
        } else {
            assert!(text.contains(&format!("return ({dst})({src})")), "{text}");
        }
    }
    // Packed vectors and nonzero x86 rounding scales cannot use the scalar rules.
    for (arch, body) in [
        (X86_64, vec![0x66, 0x0f, 0x3a, 0x09, 0xc0, 3, 0xc3]),
        (X86_64, vec![0x62, 0xf3, 0xf5, 0x08, 0x0b, 0xc0, 0x12, 0xc3]),
        (Arm64, arm(&[0x4e618800, 0xd65f03c0])),
        (Arm64, arm(&[0x4f7efc00, 0xd65f03c0])),
    ] {
        let mut p = leaf(arch, body);
        assert!(!p.types.function_signatures.contains_key(&ENTRY));
        assert!(!code(&mut p).contains("sleuthre_"));
    }
}

#[test]
fn conversions_preserve_intermediates_and_consume_a_call_once() {
    for (arch, body, src, dst, temp) in [
        (
            Arm64,
            arm(&[0x1e380008, 0x1e620100, 0xd65f03c0]),
            "float",
            "double",
            "int32_t",
        ),
        (
            Arm64,
            arm(&[0x9e620000, 0x9e780000, 0xd65f03c0]),
            "int64_t",
            "int64_t",
            "double",
        ),
        (
            X86_64,
            vec![
                0xf2, 0x48, 0x0f, 0x2c, 0xc0, 0xf3, 0x48, 0x0f, 0x2a, 0xc0, 0xc3,
            ],
            "double",
            "float",
            "int64_t",
        ),
    ] {
        let mut p = leaf(arch, body);
        assert_signature(&p, &[src], dst);
        let text = code(&mut p);
        assert!(
            text.contains(&format!("    {temp} ")) && text.contains("sleuthre_"),
            "{text}"
        );
    }

    for (arch, body, src, dst) in [
        (
            Arm64,
            arm(&[0x94000010, 0x9e430000, 0xd65f03c0]),
            "uint64_t",
            "double",
        ),
        (
            Arm64,
            arm(&[0x94000010, 0x1e58f800, 0xd65f03c0]),
            "double",
            "int32_t",
        ),
        (
            Arm64,
            arm(&[0x94000010, 0x9e630000, 0xd65f03c0]),
            "uint64_t",
            "double",
        ),
        (
            Arm64,
            arm(&[0x94000010, 0x1e780000, 0xd65f03c0]),
            "double",
            "int32_t",
        ),
        (
            X86_64,
            vec![0xe8, 59, 0, 0, 0, 0xf3, 0x0f, 0x2a, 0xc0, 0xc3],
            "int32_t",
            "float",
        ),
        (
            X86_64,
            vec![0xe8, 59, 0, 0, 0, 0xf3, 0x48, 0x0f, 0x2c, 0xc0, 0xc3],
            "float",
            "int64_t",
        ),
    ] {
        let mut p = leaf(arch, body);
        p.types.function_signatures.insert(LEAF, signature(0, src));
        propagate(&mut p);
        assert_signature(&p, &[], dst);
        let text = code(&mut p);
        assert_eq!(text.matches("sub_1040(").count(), 1, "{text}");
        assert!(
            text.contains(&format!("{dst} sub_1000(void)"))
                && text.contains("call_value_1000")
                && text.contains("return "),
            "{text}"
        );
    }
}

#[test]
fn conversion_inputs_survive_copies_stack_slots_and_vector_zeroing() {
    for bytes in [
        // xorps xmm0,xmm0; cvtsi2sd xmm0,edi
        vec![0x0f, 0x57, 0xc0, 0xf2, 0x0f, 0x2a, 0xc7, 0xc3],
        // mov eax,edi; cvtsi2sd xmm0,eax
        vec![0x89, 0xf8, 0xf2, 0x0f, 0x2a, 0xc0, 0xc3],
        // mov [rsp-8],edi; cvtsi2sd xmm0,dword ptr [rsp-8]
        vec![
            0x89, 0x7c, 0x24, 0xf8, 0xf2, 0x0f, 0x2a, 0x44, 0x24, 0xf8, 0xc3,
        ],
    ] {
        let mut p = leaf(X86_64, bytes);
        assert_signature(&p, &["int32_t"], "double");
        let text = code(&mut p);
        assert!(
            text.contains("return (double)(int32_t)dst;") && !text.contains(" = "),
            "{text}"
        );
    }

    for (arch, bytes, ty) in [
        (Arm64, arm(&[0x1e780008, 0x2a0803e0, 0xd65f03c0]), "double"),
        (
            X86_64,
            vec![0xf3, 0x0f, 0x2c, 0xc8, 0x89, 0xc8, 0xc3],
            "float",
        ),
        (
            X86_64,
            vec![
                0xf2, 0x0f, 0x11, 0x44, 0x24, 0xf8, 0xf2, 0x0f, 0x2c, 0x44, 0x24, 0xf8, 0xc3,
            ],
            "double",
        ),
    ] {
        let mut p = leaf(arch, bytes);
        assert_signature(&p, &[ty], "int32_t");
        let text = code(&mut p);
        assert!(
            text.contains("return ") && !text.contains("int64_t") && !text.contains("var_s"),
            "{text}"
        );
    }
}

#[test]
fn conversion_into_a_call_keeps_the_integer_input() {
    let mut p = leaf(
        X86_64,
        vec![0xf2, 0x0f, 0x2a, 0xc7, 0xe8, 55, 0, 0, 0, 0xc3],
    );
    p.types
        .function_signatures
        .insert(LEAF, signature(1, "double"));
    propagate(&mut p);
    assert_signature(&p, &["int32_t"], "double");
    let text = code(&mut p);
    assert!(
        text.contains("(double)(int32_t)dst") && text.contains("sub_1040(xmm0);"),
        "{text}"
    );
}

#[test]
fn conflicting_integer_conversions_or_clobbers_do_not_prove_a_return() {
    for (arch, bytes) in [
        // test edi,edi; je unsigned; cvttsd2si eax,xmm0; ret; vcvttsd2usi eax,xmm0; ret
        (
            X86_64,
            vec![
                0x85, 0xff, 0x74, 5, 0xf2, 0x0f, 0x2c, 0xc0, 0xc3, 0x62, 0xf1, 0x7f, 0x08, 0x78,
                0xc0, 0xc3,
            ],
        ),
        // fcvtzu x0,d0; mov x0,x1; ret
        (Arm64, arm(&[0x9e790000, 0xaa0103e0, 0xd65f03c0])),
        // A 32-bit store does not prove a 64-bit conversion input.
        (
            X86_64,
            vec![
                0x89, 0x7c, 0x24, 0xf8, 0xf2, 0x48, 0x0f, 0x2a, 0x44, 0x24, 0xf8, 0xc3,
            ],
        ),
    ] {
        let p = leaf(arch, bytes);
        if let Some(sig) = p.types.function_signatures.get(&ENTRY) {
            assert_eq!(sig.return_type, parse_type_str("void"), "{sig:?}");
        }
    }
}

#[test]
fn conversion_after_a_word_write_distinguishes_zero_and_sign_extension() {
    for (prefix, ty) in [
        (vec![0x89, 0xf8], "uint32_t"),
        (vec![0x48, 0x63, 0xc7], "int32_t"),
    ] {
        // mov eax,edi or movsxd rax,edi; cvtsi2sd xmm0,rax
        let mut bytes = prefix;
        bytes.extend([0xf2, 0x48, 0x0f, 0x2a, 0xc0, 0xc3]);
        let mut p = leaf(X86_64, bytes);
        assert_signature(&p, &[ty], "double");
        let text = code(&mut p);
        assert!(
            text.contains(&format!("double sub_1000({ty} dst)"))
                && text.contains("return (double)"),
            "{text}"
        );
        if ty == "uint32_t" {
            let mut manual = signature(1, "double");
            manual.parameters[0].type_ref = parse_type_str("int32_t");
            p.types.function_signatures.insert(ENTRY, manual);
            propagate(&mut p);
            let text = code(&mut p);
            assert!(
                text.contains("int32_t p0") && text.contains("(double)(uint32_t)p0"),
                "{text}"
            );
        }
    }
}

#[test]
fn arm64_rounding_preserves_the_scalar_type_or_integer_destination() {
    // FRINTN, FRINTA, FRINTM, FRINTP, FRINTZ, FRINTI, FRINTX.
    for (word, function) in [
        (0x1e644000, "sleuthre_roundeven_f64"),
        (0x1e664000, "round"),
        (0x1e654000, "floor"),
        (0x1e64c000, "ceil"),
        (0x1e65c000, "trunc"),
        (0x1e67c000, "nearbyint"),
        (0x1e674000, "nearbyint"),
    ] {
        let mut p = leaf(Arm64, arm(&[word, 0xd65f03c0]));
        assert_signature(&p, &["double"], "double");
        let text = code(&mut p);
        assert!(
            text.contains(&format!("return {function}(d0);")) && text.contains("#include <math.h>"),
            "{text}"
        );
    }

    for (word, function) in [
        (0x1e200000, "sleuthre_roundeven_f32"),
        (0x1e240000, "roundf"),
        (0x1e300000, "floorf"),
        (0x1e280000, "ceilf"),
    ] {
        for (flags, ty) in [
            (0, "int32_t"),
            (1 << 16, "uint32_t"),
            (1 << 31, "int64_t"),
            ((1 << 31) | (1 << 16), "uint64_t"),
        ] {
            let mut p = leaf(Arm64, arm(&[word | flags, 0xd65f03c0]));
            assert_signature(&p, &["float"], ty);
            let text = code(&mut p);
            assert!(
                text.contains(&format!("return sleuthre_fcvtz_f32_{ty}({function}(s0));")),
                "{text}"
            );
        }
    }
}

#[test]
fn x64_rounding_immediates_override_or_follow_mxcsr() {
    for imm in 0..16u8 {
        let function = if imm & 4 != 0 {
            "nearbyint"
        } else {
            ["sleuthre_roundeven_f64", "floor", "ceil", "trunc"][usize::from(imm & 3)]
        };
        // The middle VEX source only supplies the upper lanes.
        for bytes in [
            vec![0x66, 0x0f, 0x3a, 0x0b, 0xc0, imm, 0xc3],
            vec![0xc4, 0xe3, 0x71, 0x0b, 0xc0, imm, 0xc3],
            vec![0x62, 0xf3, 0xf5, 0x08, 0x0b, 0xc0, imm, 0xc3],
        ] {
            let mut p = leaf(X86_64, bytes);
            assert_signature(&p, &["double"], "double");
            let text = code(&mut p);
            assert!(
                text.contains(&format!("return {function}(xmm0);")) && !text.contains("xmm1"),
                "{imm} {text}"
            );
        }
    }
    // EVEX embedded rounding takes priority over MXCSR.
    for (control, expr) in [
        (0x18, "sleuthre_roundeven_f64(xmm0)"),
        (0x38, "floor(xmm0)"),
        (0x58, "ceil(xmm0)"),
        (0x78, "xmm0"),
    ] {
        let mut p = leaf(X86_64, vec![0x62, 0xf1, 0xff, control, 0x79, 0xc0, 0xc3]);
        assert_signature(&p, &["double"], "uint64_t");
        let text = code(&mut p);
        assert!(
            text.contains(&format!("return sleuthre_cvtt_f64_uint64_t({expr});")),
            "{text}"
        );
    }
}

#[test]
fn rounding_binds_spilled_and_returned_values_once() {
    // movsd [rsp-8],xmm0; cvtsd2si eax,[rsp-8]
    let mut p = leaf(
        X86_64,
        vec![
            0xf2, 0x0f, 0x11, 0x44, 0x24, 0xf8, 0xf2, 0x0f, 0x2d, 0x44, 0x24, 0xf8, 0xc3,
        ],
    );
    assert_signature(&p, &["double"], "int32_t");
    let text = code(&mut p);
    assert!(
        text.contains("return sleuthre_cvtt_f64_int32_t(nearbyint(xmm0));")
            && !text.contains("var_s"),
        "{text}"
    );

    for (arch, bytes, expr) in [
        (
            Arm64,
            arm(&[0x94000010, 0x1e640000, 0xd65f03c0]),
            "round(call_value_1000)",
        ),
        (
            X86_64,
            vec![0xe8, 59, 0, 0, 0, 0xf2, 0x0f, 0x2d, 0xc0, 0xc3],
            "nearbyint(call_value_1000)",
        ),
    ] {
        let mut p = leaf(arch, bytes);
        p.types
            .function_signatures
            .insert(LEAF, signature(0, "double"));
        propagate(&mut p);
        assert_signature(&p, &[], "int32_t");
        let output = p.decompile_at(&p.disassembler().unwrap(), ENTRY).unwrap();
        assert_eq!(
            output.text.matches("sub_1040(").count(),
            1,
            "{}",
            output.text
        );
        assert!(output.text.contains(expr), "{}", output.text);
        assert!(
            output
                .annotations
                .iter()
                .any(|a| output.text.get(a.start..a.end) == Some("sub_1040"))
        );
        propagate(&mut p);
        assert_eq!(output.text, code(&mut p));
    }
}

#[test]
fn fixed_point_signatures_cover_every_legal_scale() {
    // AArch64 encodes 64 - fbits in bits 15:10. The GPR determines
    // the legal range independently of the floating-point precision.
    for (width, int, flags) in [
        (32, "int32_t", 0),
        (32, "uint32_t", 1 << 16),
        (64, "int64_t", 1 << 31),
        (64, "uint64_t", (1 << 31) | (1 << 16)),
    ] {
        for (fp, precision, scale) in [("float", 0, "ldexpf"), ("double", 1 << 22, "ldexp")] {
            for frac in 1..=width {
                let fields = flags | precision | ((64 - frac) << 10);
                let mut from = leaf(Arm64, arm(&[0x1e020000 | fields, 0xd65f03c0]));
                assert_signature(&from, &[int], fp);
                let text = code(&mut from);
                assert!(
                    text.contains(&format!("return {scale}(({fp})({int})arg0, -{frac});")),
                    "{text}"
                );

                let mut to = leaf(Arm64, arm(&[0x1e180000 | fields, 0xd65f03c0]));
                assert_signature(&to, &[fp], int);
                let text = code(&mut to);
                let exp = width as i32 - i32::from(int.starts_with('i')) - frac as i32;
                assert!(
                    text.contains(&format!("x >= 0x1p{exp})"))
                        && text.contains(&format!("return ({int}){scale}(x, {frac});")),
                    "{text}"
                );
            }
        }
    }
}

#[test]
fn fixed_point_preserves_spills_extension_and_intermediate_types() {
    for (words, src, dst, expression) in [
        (
            vec![0xfc1f0fe0, 0xfc4107e1, 0x1e58e020],
            "double",
            "int32_t",
            "sleuthre_fcvtz_f64_int32_t_frac8(d0)",
        ),
        (
            vec![0x2a0003e8, 0x9e420100],
            "uint32_t",
            "double",
            "ldexp((double)(uint32_t)arg0, -64)",
        ),
        (
            vec![0x1e18d008, 0x1e42e100],
            "float",
            "double",
            "ldexp((double)(int32_t)x8, -8)",
        ),
        (
            vec![0x9e42c000, 0x9e58c000],
            "int64_t",
            "int64_t",
            "sleuthre_fcvtz_f64_int64_t_frac16(d0)",
        ),
    ] {
        let mut words = words;
        words.push(0xd65f03c0);
        let mut p = leaf(Arm64, arm(&words));
        assert_signature(&p, &[src], dst);
        let text = code(&mut p);
        assert!(text.contains(expression), "{text}");
        propagate(&mut p);
        assert_signature(&p, &[src], dst);
        assert_eq!(code(&mut p), text);
    }
}

#[test]
fn float_comparison_conditions_preserve_unordered_outcomes() {
    // The condition field occupies bits 15:12 of FCSEL. The same
    // predicates must be inverted logically when structuring B.cond.
    let outcomes = [
        "d0 == d1",
        "d0 != d1",
        "!(d0 < d1)",
        "d0 < d1",
        "d0 < d1",
        "!(d0 < d1)",
        "isunordered(d0, d1)",
        "!isunordered(d0, d1)",
        "!(d0 <= d1)",
        "d0 <= d1",
        "d0 >= d1",
        "!(d0 >= d1)",
        "d0 > d1",
        "!(d0 > d1)",
    ];
    for (cc, predicate) in outcomes.iter().enumerate() {
        let mut select = leaf(
            Arm64,
            arm(&[0x1e612000, 0x1e610c00 | ((cc as u32) << 12), 0xd65f03c0]),
        );
        assert_signature(&select, &["double", "double"], "double");
        let text = code(&mut select);
        assert!(
            text.contains(&format!("return {predicate} ? d0 : d1;")),
            "{text}"
        );
        assert_eq!(text.contains("#include <math.h>"), matches!(cc, 6 | 7));

        let mut branch = leaf(
            Arm64,
            arm(&[0x1e612000, 0x54000040 | cc as u32, 0x1e604020, 0xd65f03c0]),
        );
        assert_signature(&branch, &["double", "double"], "double");
        let text = code(&mut branch);
        assert!(
            text.contains(&format!("if ({})", outcomes[cc ^ 1])) && text.contains("return d0;"),
            "{text}"
        );
    }
}

#[test]
fn float_comparison_tracks_zero_four_inputs_and_call_results() {
    for (words, params, result, expression) in [
        (
            vec![0x1e602018, 0x1a9f77e0],
            vec!["double"],
            "uint32_t",
            "isunordered(d0, 0.0)",
        ),
        (
            vec![0x1e212000, 0x9a9f57e0],
            vec!["float"; 2],
            "uint64_t",
            "s0 < s1",
        ),
        (
            vec![0x1e612000, 0x1e636c40],
            vec!["double"; 4],
            "double",
            "isunordered(d0, d1) ? d2 : d3",
        ),
        (
            vec![0x1e202018, 0x1e207c20],
            vec!["float"; 2],
            "float",
            "!isunordered(s0, 0.0f) ? s1 : s0",
        ),
    ] {
        let mut words = words;
        words.push(0xd65f03c0);
        let mut p = leaf(Arm64, arm(&words));
        assert_signature(&p, &params, result);
        let text = code(&mut p);
        assert!(text.contains(expression), "{text}");
        propagate(&mut p);
        assert_eq!(code(&mut p), text);
    }
    // A call supplies both the predicate and both arms of the selection.
    let mut p = leaf(
        Arm64,
        arm(&[0x94000010, 0x1e602008, 0x1e60dc00, 0xd65f03c0]),
    );
    p.types
        .function_signatures
        .insert(LEAF, signature(0, "double"));
    propagate(&mut p);
    assert_signature(&p, &[], "double");
    let text = code(&mut p);
    assert_eq!(text.matches("sub_1040(").count(), 1, "{text}");
    assert!(
        text.contains("!(call_value_1000 > 0.0) ? call_value_1000 : call_value_1000"),
        "{text}"
    );
}

#[test]
fn float_comparison_alone_or_conflicting_widths_do_not_prove_a_return() {
    for body in [
        vec![0x1e612000, 0x54000040, 0xd503201f, 0xd65f03c0],
        vec![0x1e612000, 0x54000040, 0x1e204020, 0xd65f03c0],
    ] {
        let p = leaf(Arm64, arm(&body));
        if let Some(sig) = p.types.function_signatures.get(&ENTRY) {
            assert_eq!(sig.return_type, parse_type_str("void"));
        }
    }
}

// Each bit answers a consumer for its corresponding NZCV literal,
// in AArch64 condition-code order.
const CONDITION_MASKS: [u16; 14] = [
    0xf0f0, 0x0f0f, 0xcccc, 0x3333, 0xff00, 0x00ff, 0xaaaa, 0x5555, 0x0c0c, 0xf3f3, 0xaa55, 0x55aa,
    0x0a05, 0xf5fa,
];

#[test]
fn conditional_float_comparison_checks_every_fallback_and_condition() {
    for (cc, mask) in CONDITION_MASKS.into_iter().enumerate() {
        // CSET encodes the opposite condition in bits 15:12.
        let cset = 0x1a9f07e0 | (((cc as u32) ^ 1) << 12);
        for nzcv in 0..16 {
            let mut p = leaf(
                Arm64,
                arm(&[
                    0x1e612000,        // fcmp d0,d1
                    0x1e634440 | nzcv, // fccmp d2,d3,#nzcv,mi
                    cset,
                    0xd65f03c0,
                ]),
            );
            assert_signature(&p, &["double"; 4], "uint32_t");
            let text = code(&mut p);
            let prefix = if mask & (1 << nzcv) == 0 {
                "return d0 < d1 && "
            } else {
                "return !(d0 < d1) || "
            };
            assert!(text.contains(prefix), "cc={cc} nzcv={nzcv} {text}");
        }
    }
}

#[test]
fn conditional_float_comparison_tracks_chains_and_typed_inputs() {
    let mut p = leaf(
        Arm64,
        arm(&[0x1e612000, 0x1e63c440, 0x1e63c434, 0x1a9f17e0, 0xd65f03c0]),
    );
    assert_signature(&p, &["double"; 4], "uint32_t");
    let text = code(&mut p);
    assert!(
        text.contains("return (d0 > d1 && !(d2 > d3)) || d1 == d3;"),
        "{text}"
    );
    propagate(&mut p);
    assert_eq!(code(&mut p), text);

    // Precision belongs to each comparison separately.
    let mut mixed = leaf(
        Arm64,
        arm(&[0x1e212000, 0x1e631450, 0x1a9f17e0, 0xd65f03c0]),
    );
    assert_signature(&mixed, &["float", "float", "double", "double"], "uint32_t");
    let text = code(&mut mixed);
    assert!(text.contains("return s0 != s1 && d2 == d3;"), "{text}");

    // The guard and the guarded relation both use the same call result.
    let mut call = leaf(
        Arm64,
        arm(&[0x94000010, 0x1e602008, 0x1e601404, 0x1a9f17e0, 0xd65f03c0]),
    );
    call.types
        .function_signatures
        .insert(LEAF, signature(0, "double"));
    propagate(&mut call);
    assert_signature(&call, &[], "uint32_t");
    let text = code(&mut call);
    assert_eq!(text.matches("sub_1040(").count(), 1, "{text}");
    assert!(
        text.contains("return call_value_1000 == 0.0 || call_value_1000 == call_value_1000;"),
        "{text}"
    );
}

#[test]
fn conditional_float_comparison_negates_branch_and_retains_first_input() {
    // fcmp d0,d1 / fccmp d2,d3,#8,vs / b.gt ret / fmov d0,d1 / ret
    let mut p = leaf(
        Arm64,
        arm(&[0x1e612000, 0x1e636448, 0x5400004c, 0x1e604020, 0xd65f03c0]),
    );
    assert_signature(&p, &["double"; 4], "double");
    let text = code(&mut p);
    assert!(
        text.contains("if (!isunordered(d0, d1) || !(d2 > d3))") && text.contains("return d0;"),
        "{text}"
    );
}

#[test]
fn conditional_integer_comparison_checks_every_fallback_and_condition() {
    // CMP W0,W1 / CCMP or CCMN W2,W3,#nzcv,EQ / CSET W0,cc.
    for (cc, mask) in CONDITION_MASKS.into_iter().enumerate() {
        let cset = 0x1a9f07e0 | (((cc as u32) ^ 1) << 12);
        for nzcv in 0..16 {
            for op in [0x7a430040, 0x3a430040] {
                let mut p = leaf(Arm64, arm(&[0x6b01001f, op | nzcv, cset, 0xd65f03c0]));
                assert_signature(&p, &["uint32_t"; 4], "uint32_t");
                let text = code(&mut p);
                let prefix = if mask & (1 << nzcv) == 0 {
                    "return (uint32_t)arg0 == (uint32_t)arg1 && "
                } else {
                    "return (uint32_t)arg0 != (uint32_t)arg1 || "
                };
                assert!(text.contains(prefix), "cc={cc} nzcv={nzcv} {text}");
            }
        }
    }
}

#[test]
fn conditional_integer_comparison_keeps_register_width_and_parameter_order() {
    let mut p = leaf(
        Arm64,
        arm(&[0x7100001f, 0xfa411000, 0x1a9f17e0, 0xd65f03c0]),
    );
    assert_signature(&p, &["uint64_t"; 2], "uint32_t");
    let text = code(&mut p);
    assert!(
        text.contains("(uint32_t)arg0 != (uint32_t)0 && (uint64_t)arg0 == (uint64_t)arg1"),
        "{text}"
    );

    // FCMP D0,D1 / CCMN X0,X1,#0,MI / FCSEL D0,D0,D1,VS
    let mut mixed = leaf(
        Arm64,
        arm(&[0x1e612000, 0xba414000, 0x1e616c00, 0xd65f03c0]),
    );
    assert_signature(
        &mixed,
        &["uint64_t", "uint64_t", "double", "double"],
        "double",
    );
    let text = code(&mut mixed);
    assert!(
        text.contains("d0 < d1 && sleuthre_cmn64_vs(arg0, arg1) ? d0 : d1"),
        "{text}"
    );
    propagate(&mut mixed);
    assert_eq!(text, code(&mut mixed));

    let mut manual = signature(4, "double");
    for i in [1, 3] {
        manual.parameters[i].type_ref = parse_type_str("uint64_t");
    }
    mixed
        .types
        .function_signatures
        .insert(ENTRY, manual.clone());
    propagate(&mut mixed);
    let saved = &mixed.types.function_signatures[&ENTRY];
    assert_eq!(saved.source, SignatureSource::Manual);
    assert_eq!(saved.parameters.len(), manual.parameters.len());
    for (a, b) in saved.parameters.iter().zip(&manual.parameters) {
        assert_eq!(a.type_ref, b.type_ref);
    }
    let text = code(&mut mixed);
    assert!(
        text.contains("p0 < p2 && sleuthre_cmn64_vs(p1, p3) ? p0 : p2"),
        "{text}"
    );
}

#[test]
fn conditional_integer_comparison_consumes_a_call_once() {
    // BL / CMP W0,#0 / CCMN W0,#1,#0,NE / CSET W0,HS
    let mut p = leaf(
        Arm64,
        arm(&[0x94000010, 0x7100001f, 0x3a411800, 0x1a9f37e0, 0xd65f03c0]),
    );
    p.types
        .function_signatures
        .insert(LEAF, signature(0, "uint32_t"));
    propagate(&mut p);
    assert_signature(&p, &[], "uint32_t");
    let text = code(&mut p);
    assert_eq!(text.matches("sub_1040(").count(), 1, "{text}");
    assert!(
        text.contains("sleuthre_cmn32_hs(call_value_1000, 1)"),
        "{text}"
    );
}

#[test]
fn conditional_arithmetic_recovers_both_arms_and_their_widths() {
    // CMP W0,W1 / CSINC W0,W2,W3,EQ
    let mut p = leaf(Arm64, arm(&[0x6b01001f, 0x1a830440, 0xd65f03c0]));
    assert_signature(&p, &["uint32_t"; 4], "uint32_t");
    let text = code(&mut p);
    assert!(text.contains("? arg2 : (uint32_t)arg3 + 1"), "{text}");
    propagate(&mut p);
    assert_eq!(text, code(&mut p));

    // FCMP D0,D1 / CSNEG X0,X0,X1,VS
    let mut mixed = leaf(Arm64, arm(&[0x1e612000, 0xda816400, 0xd65f03c0]));
    assert_signature(
        &mixed,
        &["uint64_t", "uint64_t", "double", "double"],
        "uint64_t",
    );
    let text = code(&mut mixed);
    assert!(text.contains("? arg0 : -((uint64_t)arg1)"), "{text}");

    // An always-true condition reads only the first source.
    for (word, ty) in [(0x1a81e400, "uint32_t"), (0xda81f400, "uint64_t")] {
        let mut p = leaf(Arm64, arm(&[word, 0xd65f03c0]));
        assert_signature(&p, &[ty], ty);
        let text = code(&mut p);
        assert!(text.contains(&format!("return ({ty})arg0;")), "{text}");
    }
}

#[test]
fn conditional_arithmetic_captures_call_results_once() {
    // BL / CMP W0,#0 / CNEG W0,W0,MI
    let mut p = leaf(
        Arm64,
        arm(&[0x94000010, 0x7100001f, 0x5a805400, 0xd65f03c0]),
    );
    p.types
        .function_signatures
        .insert(LEAF, signature(0, "uint32_t"));
    propagate(&mut p);
    assert_signature(&p, &[], "uint32_t");
    let text = code(&mut p);
    assert_eq!(text.matches("sub_1040(").count(), 1, "{text}");
    assert!(
        text.contains("? -((uint32_t)call_value_1000) : call_value_1000"),
        "{text}"
    );
}

#[test]
fn modified_comparison_preserves_input_widths_and_mixed_guards() {
    // CMP X0,W1,SXTW #2 / CCMN X2,X3,#15,LT / CNEG X0,X0,VS
    let mut p = leaf(
        Arm64,
        arm(&[0xeb21c81f, 0xba43b04f, 0xda807400, 0xd65f03c0]),
    );
    assert_signature(
        &p,
        &["uint64_t", "uint32_t", "uint64_t", "uint64_t"],
        "uint64_t",
    );
    let text = code(&mut p);
    assert!(text.contains("(uint64_t)((int32_t)arg1) << 2"), "{text}");
    propagate(&mut p);
    assert_eq!(text, code(&mut p));

    // CMN X0,W1,SXTW #4 / FCSEL D0,D0,D1,GT
    let mut mixed = leaf(Arm64, arm(&[0xab21d01f, 0x1e61cc00, 0xd65f03c0]));
    assert_signature(
        &mixed,
        &["uint64_t", "uint32_t", "double", "double"],
        "double",
    );
    let text = code(&mut mixed);
    assert!(
        text.contains("sleuthre_cmn64_gt(arg0, (uint64_t)((int32_t)arg1) << 4) ? d0 : d1"),
        "{text}"
    );

    // MOV W8,W0 / CMP X1,X8,LSR #31 / CSET W0,LO
    let mut copy = leaf(
        Arm64,
        arm(&[0x2a0003e8, 0xeb487c3f, 0x1a9f27e0, 0xd65f03c0]),
    );
    assert_signature(&copy, &["uint32_t", "uint64_t"], "uint32_t");
    let text = code(&mut copy);
    assert!(text.contains("(uint64_t)((uint32_t)arg0) >>"), "{text}");
}

#[test]
fn modified_comparison_uses_one_call_result_across_casts_and_shifts() {
    // BL / CMP W0,W0,SXTB #3 / CSET W0,LT
    let mut p = leaf(
        Arm64,
        arm(&[0x94000010, 0x6b208c1f, 0x1a9fa7e0, 0xd65f03c0]),
    );
    p.types
        .function_signatures
        .insert(LEAF, signature(0, "uint32_t"));
    propagate(&mut p);
    assert_signature(&p, &[], "uint32_t");
    let text = code(&mut p);
    assert_eq!(text.matches("sub_1040(").count(), 1, "{text}");
    assert!(
        text.contains("(uint32_t)((int8_t)call_value_1000) << 3"),
        "{text}"
    );
}

#[test]
fn flag_alu_recovers_input_and_result_widths() {
    // SUBS X1,X0,W1,SXTW #2 / CSET W0,LT
    let mut p = leaf(Arm64, arm(&[0xeb21c801, 0x1a9fa7e0, 0xd65f03c0]));
    assert_signature(&p, &["uint64_t", "uint32_t"], "uint32_t");
    let text = code(&mut p);
    assert!(text.contains("(uint64_t)((int32_t)arg1) << 2"), "{text}");
    assert!(!text.contains("arg1_1"), "{text}");
    propagate(&mut p);
    assert_eq!(text, code(&mut p));

    // ADDS W2,W0,W1,LSR #1 / FCSEL D0,D0,D1,LT
    let mut mixed = leaf(Arm64, arm(&[0x2b410402, 0x1e61bc00, 0xd65f03c0]));
    assert_signature(
        &mixed,
        &["uint32_t", "uint32_t", "double", "double"],
        "double",
    );
    let text = code(&mut mixed);
    assert!(
        text.contains("sleuthre_cmn32_lt(arg0, (uint32_t)arg1 >> 1) ? d0 : d1"),
        "{text}"
    );

    // SUBS X0,X0,X1 with a live result and no flag consumer.
    let mut result = leaf(Arm64, arm(&[0xeb010000, 0xd65f03c0]));
    assert_signature(&result, &["uint64_t"; 2], "uint64_t");
    let text = code(&mut result);
    assert!(
        text.contains("return (uint64_t)") && text.contains(" - "),
        "{text}"
    );
}

#[test]
fn flag_alu_uses_the_pre_write_call_result_once() {
    // BL / ADDS W0,W0,#1 / CINC W0,W0,HS
    let mut p = leaf(
        Arm64,
        arm(&[0x94000010, 0x31000400, 0x1a803400, 0xd65f03c0]),
    );
    p.types
        .function_signatures
        .insert(LEAF, signature(0, "uint32_t"));
    propagate(&mut p);
    assert_signature(&p, &[], "uint32_t");
    let text = code(&mut p);
    assert_eq!(text.matches("sub_1040(").count(), 1, "{text}");
    assert!(
        text.contains("sleuthre_cmn32_hs(call_value_1000, 1)"),
        "{text}"
    );
    assert!(text.contains("(uint32_t)call_value_1000 + 1"), "{text}");
}
