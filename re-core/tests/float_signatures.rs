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
