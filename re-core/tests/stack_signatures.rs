mod common;
use common::*;
use re_core::{
    analysis::functions::CallingConvention as CC,
    arch::Architecture::{self, Arm64, X86, X86_64},
    project::{FunctionChange, Project},
    types::{SignatureSource, parse_type_str},
};

fn wrapper(arch: Architecture, cc: CC) -> (Project, usize) {
    let (bytes, n) = match (arch, cc) {
        (Arm64, _) => (
            [
                0xd10043ffu32,
                0xf9400be9,
                0xf90003e9,
                0x9400000d,
                0x910043ff,
                0xd65f03c0,
            ]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect(),
            9,
        ),
        (X86, _) => (
            vec![
                0x8b, 0x44, 0x24, 4, 0x50, 0xe8, 54, 0, 0, 0, 0x83, 0xc4, 4, 0xc3,
            ],
            1,
        ),
        (X86_64, CC::Win64) => (
            vec![
                0x48, 0x83, 0xec, 40, 0x48, 0x8b, 0x44, 0x24, 80, 0x48, 0x89, 0x44, 0x24, 32, 0xe8,
                45, 0, 0, 0, 0x48, 0x83, 0xc4, 40, 0xc3,
            ],
            5,
        ),
        _ => (
            vec![
                0x48, 0x83, 0xec, 8, 0x48, 0x8b, 0x44, 0x24, 16, 0x48, 0x89, 4, 0x24, 0xe8, 46, 0,
                0, 0, 0x48, 0x83, 0xc4, 8, 0xc3,
            ],
            7,
        ),
    };
    (fixture(arch, cc, bytes, n), n)
}

#[test]
fn stack_argument_positions_follow_the_calling_convention() {
    for (arch, cc) in [
        (X86_64, CC::SysVAmd64),
        (X86_64, CC::Win64),
        (Arm64, CC::ArmAapcs),
        (X86, CC::Cdecl),
    ] {
        let (p, n) = wrapper(arch, cc);
        let sig = &p.types.function_signatures[&ENTRY];
        assert_eq!(
            sig.parameters.len(),
            n,
            "{arch:?} {cc:?} {:?}",
            p.signature_evidence
        );
        assert!(
            sig.parameters
                .iter()
                .all(|arg| arg.type_ref == sig.return_type)
        );
        let row = p.signature_evidence[&ENTRY].last().unwrap();
        assert_eq!(
            (
                row.parameter,
                row.anchor.parameter,
                row.anchor.function,
                row.applied
            ),
            (Some(n - 1), Some(n - 1), LEAF, true)
        );
    }
}

fn spill(change: &[u8]) -> Project {
    // Save rdi on the stack, then take one of two paths before reloading it.
    let mut bytes = vec![
        0x48,
        0x83,
        0xec,
        24,
        0x48,
        0x89,
        0x7c,
        0x24,
        8,
        0x85,
        0xf6,
        0x74,
        change.len() as u8,
    ];
    bytes.extend(change);
    bytes.extend([0x31, 0xff, 0x48, 0x8b, 0x7c, 0x24, 8]);
    bytes.extend([
        0xe8,
        59 - bytes.len() as u8,
        0,
        0,
        0,
        0x48,
        0x83,
        0xc4,
        24,
        0xc3,
    ]);
    fixture(X86_64, CC::SysVAmd64, bytes, 1)
}

#[test]
fn spill_survives_disjoint_stores_and_merges_full_width_reuse() {
    for (change, count) in [
        (&[0x90][..], 1),
        (&[0x48, 0x89, 0x34, 0x24], 1),                // adjacent slot
        (&[0x48, 0x89, 0x74, 0x24, 8], 2),             // another source on one arm
        (&[0x48, 0x89, 0xe5, 0x48, 0x89, 0x75, 8], 2), // rbp aliases rsp
    ] {
        let p = spill(change);
        assert_eq!(
            p.types.function_signatures[&ENTRY].parameters.len(),
            count,
            "{change:x?}"
        );
    }
}

#[test]
fn uncertain_and_overlapping_writes_kill_stack_provenance() {
    for change in [
        &[0x88, 0x44, 0x24, 11][..],                    // one byte
        &[0x48, 0x89, 0x74, 0x24, 4],                   // unaligned partial overlap
        &[0x48, 0x89, 0xe5, 0x89, 0x75, 12],            // partial write through frame alias
        &[0x4c, 0x8d, 0x54, 0x24, 8, 0x41, 0x89, 0x32], // through lea alias
        &[0x48, 0x89, 0x32],                            // unknown pointer
        &[0x48, 0x01, 0xd4],                            // dynamic SP
        &[0x48, 0x83, 0xc4, 16, 0x48, 0x83, 0xec, 16],  // reuse after deallocation
        &[0xff, 0xd0],                                  // unmodelled call
    ] {
        let p = spill(change);
        assert!(
            p.types.function_signatures[&ENTRY].parameters.is_empty(),
            "{change:x?}"
        );
    }
}

#[test]
fn headers_calls_and_saved_evidence_preserve_stack_positions() {
    for (arch, cc, args) in [
        (
            X86_64,
            CC::SysVAmd64,
            "dst, src, data, counter, r8, r9, arg6",
        ),
        (X86_64, CC::Win64, "counter, data, r8, r9, arg4"),
        (
            Arm64,
            CC::ArmAapcs,
            "arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8",
        ),
        (X86, CC::Cdecl, "arg0"),
    ] {
        let (mut p, n) = wrapper(arch, cc);
        let text = code(&mut p);
        assert!(
            text.contains(&format!("sub_1040({args});"))
                && text.contains(&format!(" arg{})", n - 1))
                && !text.contains("return;")
                && !text.contains("var_s")
                && !text.contains("__stack_input")
                && !text.contains("*sp"),
            "{text}"
        );
        let report = p.signature_evidence.clone();
        let path = std::env::temp_dir().join(format!("stack-{}.slre", uuid::Uuid::new_v4()));
        p.save_new(&path).unwrap();
        drop(p);
        let mut p = Project::read_snapshot(&path).unwrap();
        assert_eq!(report, p.signature_evidence);
        assert_eq!(code(&mut p), text);
        propagate(&mut p);
        assert_eq!(report, p.signature_evidence);
        assert_eq!(code(&mut p), text);
        p.types.function_signatures.remove(&LEAF);
        propagate(&mut p);
        assert!(!p.types.function_signatures.contains_key(&ENTRY));
        assert!(p.signature_evidence.is_empty());
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn pushes_use_the_old_sp_and_the_callee_argument_order() {
    // At each push the next incoming word is eight bytes above the current sp.
    for cc in [CC::Cdecl, CC::Stdcall] {
        let mut p = fixture(
            X86,
            cc,
            vec![
                0xff, 0x74, 0x24, 8, 0xff, 0x74, 0x24, 8, 0xe8, 51, 0, 0, 0, 0xc3,
            ],
            2,
        );
        let sig = p.types.function_signatures.get_mut(&LEAF).unwrap();
        sig.parameters[1].type_ref = parse_type_str("char *");
        propagate(&mut p);
        let inferred = &p.types.function_signatures[&ENTRY];
        assert_eq!(inferred.parameters.len(), 2);
        assert_eq!(inferred.parameters[1].type_ref, parse_type_str("char *"));
        let text = code(&mut p);
        assert!(text.contains("sub_1040(arg0, arg1);"), "{text}");
    }
    let mut p = fixture(
        X86_64,
        CC::SysVAmd64,
        vec![
            0xff, 0x74, 0x24, 8, 0xe8, 55, 0, 0, 0, 0x48, 0x83, 0xc4, 8, 0xc3,
        ],
        7,
    );
    let text = code(&mut p);
    assert!(
        text.contains("sub_1040(dst, src, data, counter, r8, r9, arg6);"),
        "{text}"
    );
}

#[test]
fn home_space_local_saves_and_multiword_parameters_are_not_arguments() {
    let (mut p, _) = wrapper(X86_64, CC::Win64);
    // Move the outgoing write into the fourth register's home space.
    p.memory_map.write_data(ENTRY + 13, &[24]).unwrap();
    propagate(&mut p);
    assert_eq!(p.types.function_signatures[&ENTRY].parameters.len(), 4);
    let (mut p, _) = wrapper(X86, CC::Cdecl);
    p.types
        .function_signatures
        .insert(LEAF, signature(1, "uint64_t"));
    propagate(&mut p);
    assert!(!p.types.function_signatures.contains_key(&ENTRY));
    let (mut p, _) = wrapper(X86_64, CC::SysVAmd64);
    p.types.function_signatures.remove(&LEAF);
    p.types
        .function_signatures
        .insert(ENTRY, signature(7, "uint64_t"));
    propagate(&mut p);
    // Only the known caller return type can constrain this leaf.
    let evidence = &p.signature_evidence[&LEAF];
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].parameter, None);
    assert!(p.types.function_signatures[&LEAF].parameters.is_empty());
}

#[test]
fn explicitly_read_stack_argument_can_be_constrained_by_a_typed_caller() {
    let (mut p, _) = wrapper(X86, CC::Cdecl);
    p.types.function_signatures.remove(&LEAF);
    let mut caller = signature(1, "uint32_t");
    caller.return_type = parse_type_str("void");
    p.types.function_signatures.insert(ENTRY, caller);
    p.memory_map
        .write_data(LEAF, &[0x8b, 0x44, 0x24, 4, 0xc3])
        .unwrap();
    propagate(&mut p);
    let sig = &p.types.function_signatures[&LEAF];
    assert_eq!(sig.parameters[0].type_ref, parse_type_str("uint32_t"));
    assert_eq!(sig.source, SignatureSource::Inferred);
}

#[test]
fn spilled_result_reaches_consumer_only_if_every_path_preserves_it() {
    for (change, preserved) in [(&[0x90][..], true), (&[0x88, 0x44, 0x24, 11], false)] {
        // Call the producer at +48, save rax, conditionally overwrite one
        // byte, then load the slot into the first argument of the consumer.
        let mut bytes = vec![
            0xe8,
            43,
            0,
            0,
            0,
            0x48,
            0x83,
            0xec,
            24,
            0x48,
            0x89,
            0x44,
            0x24,
            8,
            0x85,
            0xf6,
            0x74,
            change.len() as u8,
        ];
        bytes.extend(change);
        bytes.extend([0x48, 0x8b, 0x7c, 0x24, 8]);
        bytes.extend([
            0xe8,
            59 - bytes.len() as u8,
            0,
            0,
            0,
            0x48,
            0x83,
            0xc4,
            24,
            0xc3,
        ]);
        bytes.resize(48, 0x90);
        bytes.push(0xc3);
        let mut p = fixture(X86_64, CC::SysVAmd64, bytes, 0);
        p.edit_function(ENTRY, FunctionChange::Split(ENTRY + 48))
            .unwrap();
        p.types.function_signatures.remove(&LEAF);
        p.types
            .function_signatures
            .insert(ENTRY + 48, signature(0, "uint64_t"));
        propagate(&mut p);
        if preserved {
            let sig = &p.types.function_signatures[&LEAF];
            assert_eq!(sig.parameters[0].type_ref, parse_type_str("uint64_t"));
            let text = code(&mut p);
            assert!(
                text.contains("call_value_1000 = sub_1030(") && !text.contains("int64_t result;"),
                "{text}"
            );
        } else {
            assert!(!p.types.function_signatures.contains_key(&LEAF));
        }
    }
}

#[test]
fn narrow_stack_updates_do_not_create_full_word_arguments() {
    for prefix in [
        // push ax moves ESP by two bytes. [esp+8] then spans two inputs.
        &[0x66, 0x50, 0x8b, 0x44, 0x24, 8][..],
        // mov sp, ax destroys the known position of ESP.
        &[0x66, 0x89, 0xc4, 0x8b, 0x44, 0x24, 4],
    ] {
        let mut bytes = prefix.to_vec();
        bytes.push(0x50);
        bytes.extend([0xe8, 59 - bytes.len() as u8, 0, 0, 0, 0xc3]);
        let p = fixture(X86, CC::Cdecl, bytes, 1);
        assert!(
            p.types.function_signatures[&ENTRY].parameters.is_empty(),
            "{prefix:x?}"
        );
    }
}

fn integer_wrapper(arch: Architecture, prefix: &[u8], target: &str) -> Project {
    let (mut bytes, cc) = match arch {
        Arm64 => (prefix.to_vec(), CC::ArmAapcs),
        X86 => (prefix.to_vec(), CC::Cdecl),
        _ => (prefix.to_vec(), CC::SysVAmd64),
    };
    if arch == Arm64 {
        bytes.extend((0x94000000u32 + (64 - bytes.len() as u32) / 4).to_le_bytes());
        bytes.extend(0xd65f03c0u32.to_le_bytes());
    } else {
        bytes.extend([0xe8, 59 - bytes.len() as u8, 0, 0, 0, 0xc3]);
    }
    let mut p = fixture(arch, cc, bytes, 1);
    let mut sig = signature(1, target);
    sig.return_type = parse_type_str("uint32_t");
    p.types.function_signatures.insert(LEAF, sig);
    propagate(&mut p);
    p
}

fn pair_wrapper(cc: CC, offsets: &[u8], wide: &str) -> Project {
    // Push the trailing uint32_t, then the high and low halves of arg0.
    let mut bytes = Vec::new();
    for &offset in offsets {
        bytes.extend([0xff, 0x74, 0x24, offset]);
    }
    bytes.extend([0xe8, 59 - bytes.len() as u8, 0, 0, 0, 0xc3]);
    let mut p = fixture(X86, cc, bytes, 2);
    let mut sig = signature(2, "uint32_t");
    sig.parameters[0].type_ref = parse_type_str(wide);
    p.types.function_signatures.insert(LEAF, sig);
    propagate(&mut p);
    p
}

#[test]
fn integer_extensions_preserve_source_width_and_sign() {
    for (arch, bytes, source, target) in [
        (X86_64, &[0x40, 0x0f, 0xbe, 0xff][..], "int8_t", "int32_t"),
        (X86_64, &[0x40, 0x0f, 0xb6, 0xff], "uint8_t", "int32_t"),
        (X86_64, &[0x40, 0x0f, 0xb6, 0xff], "uint8_t", "uint64_t"),
        (X86_64, &[0x0f, 0xbf, 0xff], "int16_t", "int32_t"),
        (X86_64, &[0x0f, 0xb7, 0xff], "uint16_t", "int32_t"),
        (X86_64, &[0x48, 0x63, 0xff], "int32_t", "int64_t"),
        (X86_64, &[0x89, 0xff], "uint32_t", "uint32_t"),
        (X86, &[0x0f, 0xbe, 0x44, 0x24, 4, 0x50], "int8_t", "int32_t"),
        (
            X86,
            &[0x0f, 0xb7, 0x44, 0x24, 4, 0x50],
            "uint16_t",
            "int32_t",
        ),
        (Arm64, &0x13001c00u32.to_le_bytes(), "int8_t", "int32_t"),
        (Arm64, &0x53003c00u32.to_le_bytes(), "uint16_t", "int32_t"),
    ] {
        let mut p = integer_wrapper(arch, bytes, target);
        let sig = &p.types.function_signatures[&ENTRY];
        assert_eq!(sig.parameters.len(), 1, "{arch:?} {bytes:x?}");
        assert_eq!(sig.parameters[0].type_ref, parse_type_str(source));
        assert_eq!(
            p.types.function_signatures[&LEAF].parameters[0].type_ref,
            parse_type_str(target)
        );
        let row = p.signature_evidence[&ENTRY].last().unwrap();
        assert_eq!(
            (row.anchor.function, row.transfers, row.applied),
            (LEAF, 1, true)
        );
        assert_eq!(row.anchor.type_name, source);
        assert_eq!(
            row.anchor.promoted_to.as_deref(),
            (source != target).then_some(target)
        );
        let text = code(&mut p);
        assert!(
            text.contains(&format!("sub_1000({source} "))
                && text.contains("sub_1040(")
                && !text.contains("__stack_input")
                && !text.contains("result;")
                && !text.contains("dst = dst;")
                && !text.contains("var_s"),
            "{text}"
        );
    }
}

#[test]
fn integer_projections_require_consistent_evidence() {
    for (bytes, target) in [
        (&[0x40, 0x0f, 0xbe, 0xff][..], "char *"),
        (&[0x40, 0x0f, 0xbe, 0xff], "int64_t"), // sign-extend to 32, clear upper bits
        (&[0x89, 0xff], "uint64_t"),
        (&[0x89, 0xf8, 0x0f, 0xb6, 0xfc], "int32_t"), // AH is not the low byte
        (
            &[
                0x85, 0xf6, 0x74, 6, 0x40, 0x0f, 0xbe, 0xff, 0xeb, 4, 0x40, 0x0f, 0xb6, 0xff,
            ],
            "int32_t",
        ),
    ] {
        let p = integer_wrapper(X86_64, bytes, target);
        assert!(
            p.types.function_signatures[&ENTRY].parameters.is_empty(),
            "{bytes:x?}"
        );
    }
}

#[test]
fn narrow_spill_requires_an_exact_reload() {
    // Store dil in the red zone, then sign-extend it after a branch.
    for (change, expected) in [(&[0x90][..], true), (&[0x88, 0x44, 0x24, 0xf8], false)] {
        let mut bytes = vec![
            0x40,
            0x88,
            0x7c,
            0x24,
            0xf8,
            0x85,
            0xf6,
            0x74,
            change.len() as u8,
        ];
        bytes.extend(change);
        bytes.extend([0x0f, 0xbe, 0x7c, 0x24, 0xf8]);
        let p = integer_wrapper(X86_64, &bytes, "int32_t");
        let params = &p.types.function_signatures[&ENTRY].parameters;
        assert_eq!(params.len(), usize::from(expected));
        if expected {
            assert_eq!(params[0].type_ref, parse_type_str("int8_t"));
        }
    }
}

#[test]
fn multiword_stack_arguments_keep_logical_positions() {
    for cc in [CC::Cdecl, CC::Stdcall] {
        for wide in ["int64_t", "uint64_t"] {
            let mut p = pair_wrapper(cc, &[12, 12, 12], wide);
            let sig = &p.types.function_signatures[&ENTRY];
            assert_eq!(sig.parameters.len(), 2);
            assert_eq!(sig.parameters[0].type_ref, parse_type_str(wide));
            assert_eq!(sig.parameters[1].type_ref, parse_type_str("uint32_t"));
            let text = code(&mut p);
            assert!(
                text.contains("sub_1040(arg0, arg1);")
                    && !text.contains("arg2")
                    && !text.contains("var_s"),
                "{text}"
            );
            propagate(&mut p);
            assert_eq!(code(&mut p), text);
        }
    }
    for offsets in [&[12, 8, 16][..], &[12, 12], &[12, 8, 12]] {
        let p = pair_wrapper(CC::Cdecl, offsets, "uint64_t");
        assert!(
            p.types.function_signatures[&ENTRY].parameters.is_empty(),
            "{offsets:?}"
        );
    }
}

#[test]
fn arm64_integer_reload_distinguishes_signed_and_unsigned_loads() {
    for (store, load, expected) in [
        (0x390003e0, 0x39c003e0, "int8_t"),
        (0x390003e0, 0x394003e0, "uint8_t"),
        (0x790003e0, 0x79c003e0, "int16_t"),
        (0x790003e0, 0x794003e0, "uint16_t"),
        (0x380003e0, 0x38c003e0, "int8_t"),
        (0x380003e0, 0x384003e0, "uint8_t"),
        (0x780003e0, 0x78c003e0, "int16_t"),
        (0x780003e0, 0x784003e0, "uint16_t"),
    ] {
        // Allocate 16 bytes, spill and reload W0 at SP, then release the frame.
        let prefix: Vec<_> = [0xd10043ffu32, store, load, 0x910043ff]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let p = integer_wrapper(Arm64, &prefix, "int32_t");
        let params = &p.types.function_signatures[&ENTRY].parameters;
        assert_eq!(params.len(), 1, "{load:x}");
        assert_eq!(params[0].type_ref, parse_type_str(expected));
    }
}

#[test]
fn reanalysis_retracts_promotions_and_preserves_a_manual_signature() {
    let mut p = integer_wrapper(X86_64, &[0x40, 0x0f, 0xbe, 0xff], "int32_t");
    let report = p.signature_evidence.clone();
    propagate(&mut p);
    assert_eq!(p.signature_evidence, report);
    let mut manual = signature(1, "uint16_t");
    manual.return_type = parse_type_str("uint32_t");
    p.types.function_signatures.insert(ENTRY, manual.clone());
    propagate(&mut p);
    assert_eq!(
        p.types.function_signatures[&ENTRY].source,
        SignatureSource::Manual
    );
    assert_eq!(
        p.types.function_signatures[&ENTRY].parameters[0].type_ref,
        manual.parameters[0].type_ref
    );
    let row = p.signature_evidence[&ENTRY].last().unwrap();
    assert!(row.conflict.is_some() && !row.applied && row.confidence == 0);
    p.types.function_signatures.remove(&LEAF);
    propagate(&mut p);
    assert_eq!(
        p.types.function_signatures[&ENTRY].source,
        SignatureSource::Manual
    );
    assert_eq!(
        p.types.function_signatures[&ENTRY].parameters[0].type_ref,
        manual.parameters[0].type_ref
    );
    assert!(!p.signature_evidence.contains_key(&ENTRY));
}

#[test]
fn split_register_copies_and_reordered_arguments_bind_once() {
    // Load both halves in separate registers, then use pushes or stores.
    let load = [0x8b, 0x44, 0x24, 4, 0x8b, 0x54, 0x24, 8];
    for tail in [
        &[0x52, 0x50][..],
        &[0x83, 0xec, 8, 0x89, 4, 0x24, 0x89, 0x54, 0x24, 4],
    ] {
        let mut bytes = load.to_vec();
        bytes.extend(tail);
        let mut p = integer_wrapper(X86, &bytes, "uint64_t");
        let text = code(&mut p);
        assert!(
            text.contains("sub_1000(uint64_t arg0)")
                && text.contains("sub_1040(arg0);")
                && !text.contains("result;")
                && !text.contains("*sp")
                && !text.contains("var_s"),
            "{text}"
        );
    }

    let mut p = pair_wrapper(CC::Cdecl, &[4, 16, 16], "uint64_t");
    let text = code(&mut p);
    assert!(
        text.contains("sub_1000(uint32_t arg0, uint64_t arg1)")
            && text.contains("sub_1040(arg1, arg0);"),
        "{text}"
    );
}
