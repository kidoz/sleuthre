use re_core::{
    arch::Architecture,
    memory::{MemorySegment, Permissions},
    project::{FunctionChange, Project},
};
const ENTRY: u64 = 0x1000;
fn sample(arch: Architecture, data: Vec<u8>) -> Project {
    let mut p = Project::new("review".into(), "fixture".into());
    p.arch = arch;
    let size = data.len() as u64;
    p.memory_map
        .add_segment(MemorySegment {
            name: "text".into(),
            start: ENTRY,
            data,
            size,
            permissions: Permissions::EXECUTE,
        })
        .unwrap();
    p.edit_function(ENTRY, FunctionChange::Create(ENTRY + size))
        .unwrap();
    p
}
fn reopen(mut p: Project) -> Project {
    let path = std::env::temp_dir().join(format!("pseudocode_{}.slre", uuid::Uuid::new_v4()));
    p.save_new(&path).unwrap();
    drop(p);
    let p = Project::read_snapshot(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    p
}
fn code(p: &mut Project) -> String {
    p.decompile_at(&p.disassembler().unwrap(), ENTRY)
        .unwrap()
        .text
}
fn reused_slot() -> Vec<u8> {
    vec![
        0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc, 0x89, 0x75, 0xfc, 0x03, 0x45, 0xfc, 0xc3,
    ]
}
#[test]
fn split_only_changes_the_reviewed_definition_and_reads() {
    let arm = [
        0xb90007e0u32,
        0xb94007e2,
        0xb90007e1,
        0xb94007e3,
        0x0b030040,
        0xd65f03c0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    for (arch, data, step) in [
        (Architecture::X86_64, reused_slot(), 3),
        (Architecture::Arm64, arm, 4),
    ] {
        let mut p = sample(arch, data);
        let before = code(&mut p);
        let candidates = p.stack_lifetimes(ENTRY).unwrap();
        assert_eq!(candidates.len(), 1, "{before}");
        let life = &candidates[0];
        assert_eq!(life.definition, ENTRY + step * 2);
        assert_eq!(life.reads, [ENTRY + step * 3]);
        assert!(
            p.set_stack_split(ENTRY, life, Some(("int", false)))
                .is_err()
        );
        p.set_stack_split(ENTRY, life, Some(("second", true)))
            .unwrap();
        let after = code(&mut p);
        assert!(
            after.contains("int32_t second;")
                && after.matches("second").count() == 3
                && after.contains(&life.original),
            "{after}"
        );
        p.undo().unwrap();
        assert_eq!(code(&mut p), before);
        p.redo().unwrap();
        let mut p = reopen(p);
        assert_eq!(code(&mut p), after);
        p.set_stack_split(ENTRY, life, None).unwrap();
        assert_eq!(code(&mut p), before);
    }
}
#[test]
fn reject_ambiguous_stack_lifetimes() {
    for addition in [
        vec![0x75, 3], // Both definitions reach the same read.
        vec![0x48, 0x8d, 0x55, 0xfc],
        vec![0x88, 0x45, 0xfd],
    ] {
        let mut bytes = reused_slot();
        bytes.splice(6..6, addition);
        let p = sample(Architecture::X86_64, bytes);
        assert!(p.stack_lifetimes(ENTRY).unwrap().is_empty());
    }
}

fn propagate(p: &mut Project) {
    use re_core::analysis::pipeline::{AnalysisConfig, reanalyze_with_cancellation};
    let config = AnalysisConfig {
        discover_functions: false,
        recursive_descent: false,
        run_analysis_passes: false,
        ..Default::default()
    };
    reanalyze_with_cancellation(p, &config, None, |_| {}).unwrap();
}

fn signature(name: &str, ret: &str) -> re_core::types::FunctionSignature {
    use re_core::types::*;
    FunctionSignature {
        name: name.into(),
        return_type: parse_type_str(ret),
        parameters: vec![],
        calling_convention: String::new(),
        is_variadic: false,
        source: SignatureSource::Manual,
    }
}

#[test]
fn reanalysis_transfers_register_copies_and_retracts_stale_inferences() {
    use re_core::{
        project::ListingKind,
        types::{SignatureSource, parse_type_str},
    };
    // Producer @ +16, consumer @ +20. Transfer via two copies on x64,
    // or via the shared return / first argument register on AArch64.
    let x86 = vec![
        0xe8, 11, 0, 0, 0, 0x48, 0x89, 0xc1, 0x48, 0x89, 0xcf, 0xe8, 4, 0, 0, 0, 0xc3, 0x90, 0x90,
        0x90, 0x48, 0x89, 0xf8, 0xc3,
    ];
    let arm = [
        0x94000004u32,
        0x94000004,
        0xd65f03c0,
        0xd503201f,
        0xd65f03c0,
        0xd65f03c0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    for (arch, bytes, call, length) in [
        (Architecture::X86_64, x86, 11, 5),
        (Architecture::Arm64, arm, 4, 4),
    ] {
        let mut p = sample(arch, bytes);
        p.edit_function(ENTRY, FunctionChange::Split(ENTRY + 16))
            .unwrap();
        p.edit_function(ENTRY + 16, FunctionChange::Split(ENTRY + 20))
            .unwrap();
        p.types
            .function_signatures
            .insert(ENTRY + 16, signature("source", "uint32_t"));
        propagate(&mut p);
        let inferred = &p.types.function_signatures[&(ENTRY + 20)];
        assert_eq!(inferred.source, SignatureSource::Inferred);
        assert_eq!(inferred.parameters[0].type_ref, parse_type_str("uint32_t"));
        let sink = p
            .decompile_at(&p.disassembler().unwrap(), ENTRY + 20)
            .unwrap()
            .text;
        assert!(sink.contains("(uint32_t "), "{sink}");
        let mut p = reopen(p);
        p.set_listing_kind(ENTRY + call, ENTRY + call + length, ListingKind::Data)
            .unwrap();
        propagate(&mut p);
        assert!(!p.types.function_signatures.contains_key(&(ENTRY + 20)));
        assert_eq!(
            p.types.function_signatures[&(ENTRY + 16)].source,
            SignatureSource::Manual
        );
    }
}

#[test]
fn cross_call_conflicts_and_void_returns_do_not_create_parameter_types() {
    use re_core::analysis::{
        functions::Function,
        type_propagation::{CallFlowFact, TypePropagator},
    };
    let mut p = Project::new("types".into(), "fixture".into());
    for a in 1..=6 {
        p.functions.add_function(Function {
            name: format!("sub_{a}"),
            start_address: a,
            end_address: Some(a + 1),
            calling_convention: Default::default(),
            stack_frame_size: 0,
        });
    }
    for (a, ty) in [(1, "uint32_t"), (2, "char *"), (3, "void")] {
        p.types.function_signatures.insert(a, signature("seed", ty));
    }
    let facts = [(1, 4), (5, 4), (5, 6), (2, 6), (3, 4)].map(|(producer, callee)| CallFlowFact {
        producer,
        callee,
        slot: 0,
    });
    for mut graph in [facts.to_vec(), facts.into_iter().rev().collect()] {
        graph.push(CallFlowFact {
            producer: 3,
            callee: 5,
            slot: 0,
        });
        let info = TypePropagator::new(&p.functions, &p.xrefs, &p.type_libs, &p.imports)
            .with_call_flow_facts(graph)
            .propagate(&Default::default(), &p.types);
        for a in 4..=6 {
            assert!(info.get(&a).and_then(|i| i.signature.as_ref()).is_none());
        }
    }
}

#[test]
fn edit_independent_operands_keep_utf8_spans_and_reject_stale_targets() {
    use re_core::{
        il::hlil::AnnotationKind,
        project::{ExpressionChange::*, ExpressionTarget},
    };
    let mut p = sample(Architecture::X86_64, vec![0x89, 0xf8, 0x83, 0xc0, 5, 0xc3]);
    p.functions.functions.get_mut(&ENTRY).unwrap().name = "résultat".into();
    let ds = p.disassembler().unwrap();
    let original = p.decompile_at(&ds, ENTRY).unwrap();
    let start = original.text.find("dst + 5").expect(&original.text);
    let at = |i| ExpressionTarget::at(&original, start + i).unwrap();
    let (left, root, right) = (at(0), at(4), at(6));
    let bytes = p.memory_map.get_data(ENTRY, 6).unwrap().to_vec();
    assert!(p.set_expression(ENTRY, &left, Some(Integer(7))).is_err());
    assert!(
        p.set_expression(
            ENTRY,
            &left,
            Some(Cast {
                bits: 17,
                signed: false
            })
        )
        .is_err()
    );
    p.set_expression(
        ENTRY,
        &left,
        Some(Cast {
            bits: 16,
            signed: true,
        }),
    )
    .unwrap();
    assert!(!p.decompilation_cache.contains_key(&ENTRY));
    assert!(p.set_expression(ENTRY, &root, Some(Complement)).is_err());
    p.set_expression(ENTRY, &right, Some(Integer(42))).unwrap();
    let changed = p.decompile_at(&ds, ENTRY).unwrap();
    assert!(
        changed.text.contains("(int16_t)(dst) + 0x2a"),
        "{}",
        changed.text
    );
    for a in &changed.annotations {
        let text = changed.text.get(a.start..a.end).unwrap();
        if matches!(&a.kind,AnnotationKind::Local(n) if n=="dst") {
            assert_eq!(text, "dst");
        }
    }
    assert_eq!(
        changed
            .annotations
            .iter()
            .filter(|a| matches!(a.kind, AnnotationKind::Expression { edited: true, .. }))
            .count(),
        2
    );
    assert_eq!(p.memory_map.get_data(ENTRY, 6).unwrap(), bytes);
    p.undo().unwrap();
    assert!(code(&mut p).contains("(int16_t)(dst) + 5"));
    p.redo().unwrap();
    let mut p = reopen(p);
    propagate(&mut p);
    assert_eq!(code(&mut p), changed.text);
    p.memory_map.write_data(ENTRY + 4, &[8]).unwrap();
    assert!(code(&mut p).contains(" + 8"));
    assert!(p.set_expression(ENTRY, &right, Some(Integer(3))).is_err());
    p.set_expression(ENTRY, &right, None).unwrap();
    p.set_expression(ENTRY, &left, None).unwrap();
    assert!(p.expression_edits(ENTRY).is_empty());
}

#[test]
fn split_names_and_expression_changes_are_independent() {
    use re_core::project::{ExpressionChange::*, ExpressionTarget};
    let mut p = sample(Architecture::X86_64, reused_slot());
    let life = p.stack_lifetimes(ENTRY).unwrap().pop().unwrap();
    p.set_stack_split(ENTRY, &life, Some(("later", false)))
        .unwrap();
    let c = p.decompile_at(&p.disassembler().unwrap(), ENTRY).unwrap();
    let target = ExpressionTarget::at(&c, c.text.rfind("later").unwrap()).unwrap();
    for change in [Negate, Complement, LogicalNot] {
        p.set_expression(ENTRY, &target, Some(change)).unwrap();
        assert!(code(&mut p).contains(&change.preview(&target).unwrap()));
    }
    p.set_stack_split(ENTRY, &life, None).unwrap();
    assert!(!code(&mut p).contains("later"));
    p.undo().unwrap();
    assert!(code(&mut p).contains("!(later)"));
}

#[test]
fn unique_stack_writes_survive_branches_and_loop_backedges() {
    // Loop over the first lifetime, then read the second one in a separate loop.
    let mut loops = reused_slot();
    loops.splice(12..12, [0x75, 0xfb]);
    loops.splice(6..6, [0x75, 0xf8]);
    // A branch around the entire second lifetime.
    let mut branch = reused_slot();
    branch.splice(6..6, [0x75, 6]);
    let arm = [
        0xb90007e0u32,
        0xb94007e2,
        0xb90007e1,
        0xb94007e3,
        0x35ffffe3,
        0x0b030040,
        0xd65f03c0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect::<Vec<_>>();
    // ADD and SUB W0, W2, #1 truncate the result without defining flags.
    // Reanalysis must not infer a new signature from the truncation.
    let arm_imm = |word: u32| {
        let mut bytes = arm.clone();
        bytes[20..24].copy_from_slice(&word.to_le_bytes());
        bytes
    };
    for (arch, bytes, read) in [
        (Architecture::X86_64, loops, 11),
        (Architecture::X86_64, branch, 11),
        (Architecture::Arm64, arm_imm(0x11000440), 12),
        (Architecture::Arm64, arm_imm(0x51000440), 12),
        (Architecture::Arm64, arm, 12),
    ] {
        let mut p = sample(arch, bytes);
        let before = code(&mut p);
        let lives = p.stack_lifetimes(ENTRY).unwrap();
        assert_eq!(lives.len(), 1, "{before}");
        assert_eq!(lives[0].reads, [ENTRY + read], "{before}");
        p.set_stack_split(ENTRY, &lives[0], Some(("later", false)))
            .unwrap();
        let after = code(&mut p);
        assert_eq!(after.matches("later").count(), 3, "{after}");
        p.undo().unwrap();
        assert_eq!(code(&mut p), before);
        p.redo().unwrap();
        let mut p = reopen(p);
        propagate(&mut p);
        assert_eq!(code(&mut p), after);
    }
}

fn inferred_through(arch: Architecture, mut data: Vec<u8>, table: Option<Permissions>) -> bool {
    use re_core::types::parse_type_str;
    assert!(data.len() <= 32);
    data.resize(32, if arch == Architecture::Arm64 { 0 } else { 0x90 });
    if arch == Architecture::Arm64 {
        data.extend(
            [0xd65f03c0u32, 0xd65f03c0]
                .into_iter()
                .flat_map(u32::to_le_bytes),
        );
    } else {
        data.extend([0xc3, 0x90, 0x90, 0x90, 0x48, 0x89, 0xf8, 0xc3]);
    }
    let mut p = sample(arch, data);
    if let Some(permissions) = table {
        p.memory_map
            .add_segment(MemorySegment {
                name: "table".into(),
                start: 0x2000,
                size: 8,
                data: (ENTRY + 36).to_le_bytes().to_vec(),
                permissions,
            })
            .unwrap();
    }
    p.edit_function(ENTRY, FunctionChange::Split(ENTRY + 32))
        .unwrap();
    p.edit_function(ENTRY + 32, FunctionChange::Split(ENTRY + 36))
        .unwrap();
    p.types
        .function_signatures
        .insert(ENTRY + 32, signature("source", "uint64_t"));
    propagate(&mut p);
    p.types
        .function_signatures
        .get(&(ENTRY + 36))
        .and_then(|s| s.parameters.first())
        .is_some_and(|arg| arg.type_ref == parse_type_str("uint64_t"))
}

#[test]
fn infer_across_memory_and_known_indirect_calls() {
    // Spill and reload the return value, then call a register-held address.
    let x86 = vec![
        0xe8, 27, 0, 0, 0, 0x48, 0x89, 0x45, 0xf8, 0x48, 0x8b, 0x7d, 0xf8, 0xb9, 0x24, 0x10, 0, 0,
        0xff, 0xd1, 0xc3,
    ];
    assert!(inferred_through(Architecture::X86_64, x86.clone(), None));
    let mut narrow = x86.clone();
    narrow.splice(5..13, [0x89, 0x45, 0xf8, 0x8b, 0x7d, 0xf8]);
    assert!(!inferred_through(Architecture::X86_64, narrow, None));
    let mut via_slot = x86.clone();
    via_slot.splice(18..20, [0x48, 0x89, 0x4d, 0xf0, 0xff, 0x55, 0xf0]);
    assert!(inferred_through(Architecture::X86_64, via_slot, None));
    for clobber in [
        vec![0x88, 0x45, 0xfa],
        vec![0x48, 0x89, 0x0a],
        vec![0x48, 0x83, 0xc5, 8],
    ] {
        let mut bad = x86.clone();
        bad.splice(9..9, clobber);
        assert!(!inferred_through(Architecture::X86_64, bad, None));
    }
    let arm = [
        0x94000008u32,
        0xf90007e0,
        0xd2800000,
        0xf94007e0,
        0xd2820489,
        0xd63f0120,
        0xd65f03c0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    assert!(inferred_through(Architecture::Arm64, arm, None));
}

#[test]
fn only_resolve_read_only_pointer_tables() {
    let x86 = vec![
        0xe8, 27, 0, 0, 0, 0x48, 0x89, 0xc7, 0xff, 0x15, 0xf2, 0x0f, 0, 0, 0xc3,
    ];
    for (permissions, expected) in [
        (Some(Permissions::READ), true),
        (Some(Permissions::READ | Permissions::WRITE), false),
        (None, false),
    ] {
        assert_eq!(
            inferred_through(Architecture::X86_64, x86.clone(), permissions),
            expected
        );
    }
}

#[test]
fn rewrite_operators_and_simplify_only_supported_expressions() {
    use re_core::{
        il::{hlil::AnnotationKind, llil::BinOp},
        project::{ExpressionChange::*, ExpressionTarget},
    };
    for (bytes, token, change, expected) in [
        (
            vec![0x89, 0xf8, 0x83, 0xc0, 5, 0xc3],
            " + ",
            Operator(BinOp::Mul),
            "((dst) * (5))",
        ),
        (
            vec![0x89, 0xf8, 0x09, 0xf8, 0xc3],
            " | ",
            Simplify,
            "return dst;",
        ),
    ] {
        let mut p = sample(Architecture::X86_64, bytes);
        let ds = p.disassembler().unwrap();
        let raw = p.decompile_at(&ds, ENTRY).unwrap();
        let root = ExpressionTarget::at(&raw, raw.text.find(token).expect(&raw.text)).unwrap();
        if change != Simplify {
            assert!(Simplify.preview(&root).is_err());
        }
        assert!(Operator(BinOp::UDiv).preview(&root).is_err());
        assert!(Expand.preview(&root).is_err());
        p.set_expression(ENTRY, &root, Some(change)).unwrap();
        let edited = p.decompile_at(&ds, ENTRY).unwrap();
        assert!(edited.text.contains(expected), "{}", edited.text);
        for a in &edited.annotations {
            let text = edited.text.get(a.start..a.end).unwrap();
            assert!(!text.is_empty());
            if matches!(&a.kind,AnnotationKind::Local(n) if n=="dst") {
                assert_eq!(text, "dst");
            }
        }
        p.undo().unwrap();
        assert_eq!(code(&mut p), raw.text);
        p.redo().unwrap();
        let mut p = reopen(p);
        propagate(&mut p);
        assert_eq!(code(&mut p), edited.text);
        p.set_expression(ENTRY, &root, None).unwrap();
        assert_eq!(code(&mut p), raw.text);
    }
}

#[test]
fn expansion_uses_the_actual_fold_and_rejects_changed_inputs() {
    use re_core::project::{ExpressionChange::Expand, ExpressionTarget};
    let arm = [0xd28000e0u32, 0x91001400, 0xd65f03c0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    for (arch, bytes) in [
        (
            Architecture::X86_64,
            vec![0xb8, 7, 0, 0, 0, 0x83, 0xc0, 5, 0xc3],
        ),
        (Architecture::Arm64, arm),
    ] {
        let mut p = sample(arch, bytes);
        let ds = p.disassembler().unwrap();
        let raw = p.decompile_at(&ds, ENTRY).unwrap();
        let target = ExpressionTarget::at(&raw, raw.text.rfind("0xc").expect(&raw.text)).unwrap();
        let mut stale = target.clone();
        if let Some(re_core::il::hlil::Calculation::Folded { left, right, .. }) =
            &mut stale.calculation
        {
            *left = 6;
            *right = 6;
        }
        assert!(p.set_expression(ENTRY, &stale, Some(Expand)).is_err());
        p.set_expression(ENTRY, &target, Some(Expand)).unwrap();
        let after = code(&mut p);
        assert!(after.contains("((uint64_t)7 + 5)"), "{after}");
        p.undo().unwrap();
        assert_eq!(code(&mut p), raw.text);
        p.redo().unwrap();
        let mut p = reopen(p);
        propagate(&mut p);
        assert_eq!(code(&mut p), after);
    }
}

#[test]
fn split_can_reach_an_earlier_address_via_a_backward_jump() {
    let mut bytes = reused_slot();
    bytes.splice(
        6..,
        [
            0xeb, 4, 0x03, 0x45, 0xfc, 0xc3, 0x89, 0x75, 0xfc, 0xeb, 0xf7,
        ],
    );
    let mut p = sample(Architecture::X86_64, bytes);
    let lives = p.stack_lifetimes(ENTRY).unwrap();
    assert_eq!(lives.len(), 1, "{}", code(&mut p));
    assert_eq!(lives[0].definition, ENTRY + 12);
    assert_eq!(lives[0].reads, [ENTRY + 8]);
    p.set_stack_split(ENTRY, &lives[0], Some(("later", false)))
        .unwrap();
    let mut p = reopen(p);
    assert_eq!(code(&mut p).matches("later").count(), 3);
}

fn recover(p: &mut Project) {
    use re_core::analysis::pipeline::{AnalysisConfig, reanalyze_with_cancellation};
    let config = AnalysisConfig {
        discover_functions: false,
        recursive_descent: false,
        run_analysis_passes: true,
        type_propagation: true,
        ..Default::default()
    };
    reanalyze_with_cancellation(p, &config, None, |_| {}).unwrap();
}

#[test]
fn reviewed_layout_follows_field_edits_across_calls_and_project_reopen() {
    use re_core::types::{CompoundType, parse_type_str};
    // Both functions read offset zero and write offset eight. The caller
    // passes the same object through the first ABI argument.
    let x86 = vec![
        0x8b, 7, 0x89, 0x47, 8, 0xe8, 6, 0, 0, 0, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x8b, 7,
        0x89, 0x47, 8, 0xc3,
    ];
    let arm = [
        0xb9400001u32,
        0xb9000801,
        0x94000002,
        0xd65f03c0,
        0xb9400001,
        0xb9000801,
        0xd65f03c0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    for (arch, bytes, base) in [
        (Architecture::X86_64, x86, "rdi"),
        (Architecture::Arm64, arm, "x0"),
    ] {
        let mut p = sample(arch, bytes);
        let callee = ENTRY + 16;
        p.edit_function(ENTRY, FunctionChange::Split(callee))
            .unwrap();
        recover(&mut p);
        let c = p
            .struct_candidates
            .iter()
            .find(|c| c.function == callee && c.base == base)
            .unwrap();
        assert_eq!(c.layout_size(), Some(12), "{c:?}");
        assert_eq!(c.fields[0].offset, 0);
        assert!(
            p.accept_struct_candidate(callee, base, "bad name")
                .is_none()
        );
        p.accept_struct_candidate(callee, base, "Record").unwrap();
        let ds = p.disassembler().unwrap();
        let before = p.decompile_at(&ds, callee).unwrap().text;
        assert!(
            before.contains("Record*")
                && before.contains("->field_0")
                && before.contains("->field_8 ="),
            "{before}"
        );
        p.undo().unwrap();
        assert!(!p.decompile_at(&ds, callee).unwrap().text.contains("Record"));
        p.redo().unwrap();
        recover(&mut p);
        let caller = code(&mut p);
        let param = if arch == Architecture::Arm64 {
            "arg0"
        } else {
            "dst"
        };
        assert!(
            caller.contains(&format!("sub_1010({param});")) && caller.contains("void sub_1000("),
            "{caller}"
        );
        assert!(
            caller.contains("Record*") && caller.contains("->field_8 ="),
            "{caller}"
        );
        let CompoundType::Struct { fields, .. } = p.types.get_type("Record").unwrap() else {
            panic!()
        };
        let mut edited = fields[1].clone();
        edited.name = "count".into();
        edited.type_ref = parse_type_str("int32_t");
        p.decompile_at(&ds, callee).unwrap();
        p.edit_field("Record", Some(1), Some((edited, 12))).unwrap();
        assert!(
            !p.decompilation_cache.contains_key(&ENTRY)
                && !p.decompilation_cache.contains_key(&callee)
        );
        let changed = code(&mut p);
        assert!(
            changed.contains("int32_t count;")
                && changed.contains("->count =")
                && changed.contains("_gap_4[4]"),
            "{changed}"
        );
        p.undo().unwrap();
        assert_eq!(code(&mut p), caller);
        p.redo().unwrap();
        let mut p = reopen(p);
        recover(&mut p);
        assert_eq!(code(&mut p), changed);
        assert!(
            p.decompile_at(&ds, callee)
                .unwrap()
                .text
                .contains("->count =")
        );
        p.set_struct_candidate_status(
            callee,
            base,
            re_core::analysis::struct_inference::EvidenceStatus::Proposed,
        )
        .unwrap();
        recover(&mut p);
        assert!(!code(&mut p).contains("Record*"));
    }
}

#[test]
fn reject_ambiguous_layouts_and_detect_small_pairs() {
    for (last, valid) in [(4, true), (2, false)] {
        let mut p = sample(Architecture::X86_64, vec![0x8b, 7, 0x89, 0x47, last, 0xc3]);
        recover(&mut p);
        assert_eq!(p.struct_candidates.len(), 1);
        assert_eq!(
            p.accept_struct_candidate(ENTRY, "rdi", "Pair").is_some(),
            valid
        );
    }
    let mut p = sample(
        Architecture::X86_64,
        vec![0x8b, 0x47, 8, 0x88, 0x47, 8, 0xc3],
    );
    recover(&mut p);
    assert_eq!(p.struct_candidates.len(), 1);
    assert!(p.accept_struct_candidate(ENTRY, "rdi", "Mixed").is_none());
}

#[test]
fn layout_tracks_full_register_copies_but_not_partial_or_clobbered_addresses() {
    // mov rcx,rdi; mov eax,[rcx]; mov [rdi+8],eax
    for (copy, expected) in [
        (vec![0x48, 0x89, 0xf9], 2),
        (vec![0x89, 0xf9], 1),
        (vec![0x48, 0x89, 0xf9, 0x31, 0xc9], 1),
    ] {
        let mut bytes = copy;
        bytes.extend([0x8b, 1, 0x89, 0x47, 8, 0xc3]);
        let mut p = sample(Architecture::X86_64, bytes);
        recover(&mut p);
        let c = p
            .struct_candidates
            .iter()
            .find(|c| c.base == "rdi")
            .unwrap();
        assert_eq!(c.fields.len(), expected, "{c:?}");
        if expected == 2 {
            p.accept_struct_candidate(ENTRY, "rdi", "Pair").unwrap();
            let text = code(&mut p);
            assert!(
                text.contains("dst->field_0") && text.contains("dst->field_8"),
                "{text}"
            );
        }
    }
}

#[test]
fn structure_propagation_stops_at_clobbers_and_protects_manual_types() {
    use re_core::types::{FunctionParameter, parse_type_str};
    for clobber in [true, false] {
        let mut bytes = vec![0x90; 16];
        if clobber {
            bytes[..2].copy_from_slice(&[0x31, 0xff]);
        }
        bytes[2..8].copy_from_slice(&[0xe8, 9, 0, 0, 0, 0xc3]);
        bytes.extend([0x8b, 7, 0x89, 0x47, 8, 0xc3]);
        let mut p = sample(Architecture::X86_64, bytes);
        p.edit_function(ENTRY, FunctionChange::Split(ENTRY + 16))
            .unwrap();
        recover(&mut p);
        p.accept_struct_candidate(ENTRY + 16, "rdi", "Record")
            .unwrap();
        if !clobber {
            let mut sig = signature("main", "void");
            sig.parameters.push(FunctionParameter {
                name: "keep".into(),
                type_ref: parse_type_str("uint64_t"),
            });
            p.types.function_signatures.insert(ENTRY, sig);
        }
        recover(&mut p);
        if clobber {
            assert!(!p.types.function_signatures.contains_key(&ENTRY));
        } else {
            assert_eq!(
                p.types.function_signatures[&ENTRY].parameters[0].type_ref,
                parse_type_str("uint64_t")
            );
        }
    }
}

#[test]
fn explicit_parameter_names_survive_recovery_and_moved_fields_use_byte_offsets() {
    use re_core::types::{CompoundType, FunctionParameter, parse_type_str};
    let mut p = sample(Architecture::X86_64, vec![0x8b, 7, 0x89, 0x47, 8, 0xc3]);
    recover(&mut p);
    let mut sig = signature("copy", "uint32_t");
    sig.parameters.push(FunctionParameter {
        name: "item".into(),
        type_ref: parse_type_str("uint64_t"),
    });
    p.types.function_signatures.insert(ENTRY, sig);
    p.accept_struct_candidate(ENTRY, "rdi", "Pair").unwrap();
    let before = code(&mut p);
    assert!(
        before.contains("Pair* item")
            && before.contains("item->field_8 =")
            && before.contains("item->field_0"),
        "{before}"
    );
    let CompoundType::Struct { fields, .. } = p.types.get_type("Pair").unwrap() else {
        panic!()
    };
    let mut field = fields[1].clone();
    field.offset = 12;
    p.edit_field("Pair", Some(1), Some((field, 16))).unwrap();
    let moved = code(&mut p);
    assert!(
        !moved.contains("item->field_8") && moved.contains("(uint64_t)item + 8"),
        "{moved}"
    );
    p.undo().unwrap();
    assert_eq!(code(&mut p), before);
}

fn aggregate(arch: Architecture) -> Project {
    // Two {u32,u16,u16} records, three u32 cells and two views at +28.
    let mut bytes = Vec::new();
    for (offset, width) in [
        (0, 4),
        (4, 2),
        (6, 2),
        (8, 4),
        (12, 2),
        (14, 2),
        (16, 4),
        (20, 4),
        (24, 4),
        (28, 4),
        (28, 2),
    ] {
        if arch == Architecture::X86_64 {
            if width == 2 {
                bytes.push(0x66);
            }
            bytes.extend([0x89, 0x77, offset]);
        } else {
            let op = if width == 4 {
                0xb9000001u32
            } else {
                0x79000001
            };
            bytes.extend((op | (u32::from(offset / width) << 10)).to_le_bytes());
        }
    }
    if arch == Architecture::X86_64 {
        bytes.extend([0x8b, 0x47, 28, 0xc3]);
    } else {
        bytes.extend(
            [0xb9401c00u32, 0xd65f03c0]
                .into_iter()
                .flat_map(u32::to_le_bytes),
        );
    }
    let mut p = sample(arch, bytes);
    recover(&mut p);
    p
}

#[test]
fn grouped_records_arrays_and_unions_roundtrip() {
    use re_core::types::{CompoundType, TypeRef};
    for (arch, base) in [(Architecture::X86_64, "rdi"), (Architecture::Arm64, "x0")] {
        let mut p = aggregate(arch);
        let c = &p.struct_candidates[0];
        let plan = c
            .grouped_layout("Packet")
            .unwrap_or_else(|| panic!("{c:?}"));
        assert_eq!(plan.len(), 3, "{plan:?}");
        assert!(p.accept_struct_candidate(ENTRY, base, "Packet").is_none());
        let before = code(&mut p);
        p.accept_grouped_layout(ENTRY, base, "Packet").unwrap();
        let grouped = code(&mut p);
        for fragment in [
            "Packet_item_0 items_0[2];",
            "uint32_t items_10[3];",
            "typedef union Packet_view_1c",
            "->items_0[0].field_0",
            "->items_0[1].field_6",
            "->items_10[2]",
            "->view_1c.u16",
            "->view_1c.u32",
        ] {
            assert!(grouped.contains(fragment), "{fragment}\n{grouped}");
        }
        let CompoundType::Struct { fields, size, .. } = p.types.get_type("Packet").unwrap() else {
            panic!()
        };
        assert_eq!(*size, 32);
        assert_eq!(p.types.size_of(&fields[0].type_ref), 16);
        assert!(matches!(
            fields[1].type_ref,
            TypeRef::Array { count: 3, .. }
        ));
        assert_eq!(grouped.matches("typedef struct Packet_item_0").count(), 1);
        p.undo().unwrap();
        assert_eq!(code(&mut p), before);
        for ty in &plan {
            assert!(p.types.get_type(ty.name()).is_none());
        }
        p.redo().unwrap();
        assert_eq!(code(&mut p), grouped);
        let CompoundType::Struct { fields, .. } = p.types.get_type("Packet_item_0").unwrap() else {
            panic!()
        };
        let mut f = fields[0].clone();
        f.name = "id".into();
        p.edit_field("Packet_item_0", Some(0), Some((f, 4)))
            .unwrap();
        assert!(!p.decompilation_cache.contains_key(&ENTRY));
        let edited = code(&mut p);
        assert!(
            edited.contains("items_0[0].id") && edited.contains("items_0[1].id"),
            "{edited}"
        );
        let mut p = reopen(p);
        recover(&mut p);
        let text = code(&mut p);
        assert!(
            text.contains("items_0[1].id") && text.contains("view_1c.u16"),
            "{text}"
        );
    }
}

#[test]
fn grouped_layout_rejects_crossing_ranges_and_collisions() {
    use re_core::types::CompoundType;
    let mut p = aggregate(Architecture::X86_64);
    p.create_type(CompoundType::Struct {
        name: "Packet_view_1c".into(),
        size: 4,
        fields: vec![],
    });
    assert!(p.accept_grouped_layout(ENTRY, "rdi", "Packet").is_none());
    assert!(p.types.get_type("Packet_item_0").is_none());
    assert!(p.types.get_type("Packet").is_none());
    let mut p = sample(Architecture::X86_64, vec![0x89, 7, 0x89, 0x47, 2, 0xc3]);
    recover(&mut p);
    assert!(p.accept_grouped_layout(ENTRY, "rdi", "Crossing").is_none());
    let mut p = sample(
        Architecture::X86_64,
        vec![0x89, 0x37, 0x66, 0x89, 0x77, 2, 0xc3],
    );
    recover(&mut p);
    p.accept_grouped_layout(ENTRY, "rdi", "Word").unwrap();
    let text = code(&mut p);
    assert!(
        text.contains("view_0.u32") && text.contains("view_0.parts.field_2"),
        "{text}"
    );
}

#[test]
fn scaled_access_must_match_the_observed_array_stride() {
    for scale in [0x8f, 0xcf] {
        // Three stores at +8, +12, +16 followed by a variable-index read.
        let mut p = sample(
            Architecture::X86_64,
            vec![
                0x89, 0x77, 8, 0x89, 0x77, 12, 0x89, 0x77, 16, 0x8b, 0x44, scale, 8, 0xc3,
            ],
        );
        recover(&mut p);
        p.accept_grouped_layout(ENTRY, "rdi", "Buffer").unwrap();
        let text = code(&mut p);
        assert!(
            text.contains("items_8[0]") && text.contains("items_8[2]"),
            "{text}"
        );
        assert_eq!(text.contains("items_8[counter]"), scale == 0x8f, "{text}");
    }
}

#[test]
fn separated_records_retain_gaps_and_propagate_across_calls() {
    // Two pairs of words at 0 and 16, with eight bytes of unknown storage in between.
    let mut data = vec![0xe8, 11, 0, 0, 0, 0xc3];
    data.resize(16, 0x90);
    data.extend([
        0x89, 0x37, 0x89, 0x77, 4, 0x89, 0x77, 16, 0x89, 0x77, 20, 0xc3,
    ]);
    let mut p = sample(Architecture::X86_64, data);
    p.edit_function(ENTRY, FunctionChange::Split(ENTRY + 16))
        .unwrap();
    recover(&mut p);
    p.accept_grouped_layout(ENTRY + 16, "rdi", "PairSet")
        .unwrap();
    recover(&mut p);
    let caller = code(&mut p);
    assert!(
        caller.contains("PairSet* dst") && caller.contains("sub_1010(dst);"),
        "{caller}"
    );
    let body = p
        .decompile_at(&p.disassembler().unwrap(), ENTRY + 16)
        .unwrap()
        .text;
    assert!(
        body.contains("part_0.field_0")
            && body.contains("part_10.field_4")
            && body.contains("_gap_8[8]"),
        "{body}"
    );
    assert_eq!(body.matches("typedef struct PairSet_item_0").count(), 1);
}

fn wrapper_chain(arch: Architecture) -> Project {
    // Two direct wrappers, each 16 bytes, followed by a typed leaf.
    let mut bytes = vec![];
    for _ in 0..2 {
        if arch == Architecture::Arm64 {
            for word in [0xa9bf7bfdu32, 0x94000003, 0xa8c17bfd, 0xd65f03c0] {
                bytes.extend(word.to_le_bytes());
            }
        } else {
            bytes.extend([0xe8, 11, 0, 0, 0, 0xc3]);
            bytes.extend([0x90; 10]);
        }
    }
    if arch == Architecture::Arm64 {
        bytes.extend(0xb9400000u32.to_le_bytes());
        bytes.extend(0xd65f03c0u32.to_le_bytes());
    } else {
        bytes.extend([0x8b, 7, 0xc3]);
    }
    let mut p = sample(arch, bytes);
    for a in [ENTRY, ENTRY + 16] {
        p.edit_function(a, FunctionChange::Split(a + 16)).unwrap();
    }
    let mut sig = signature("read_word", "uint32_t");
    sig.parameters.push(re_core::types::FunctionParameter {
        name: "p".into(),
        type_ref: re_core::types::parse_type_str("uint32_t *"),
    });
    p.types.function_signatures.insert(ENTRY + 32, sig);
    p
}

#[test]
fn wrappers_carry_arguments_and_results_with_persistent_scores() {
    use re_core::types::{SignatureSource, parse_type_str};
    for arch in [Architecture::X86_64, Architecture::Arm64] {
        let mut p = wrapper_chain(arch);
        propagate(&mut p);
        for (addr, distance, confidence) in [(ENTRY, 2, 80), (ENTRY + 16, 1, 90)] {
            let sig = &p.types.function_signatures[&addr];
            assert_eq!(sig.source, SignatureSource::Inferred);
            assert_eq!(sig.parameters[0].type_ref, parse_type_str("uint32_t *"));
            assert_eq!(sig.return_type, parse_type_str("uint32_t"));
            let report = &p.signature_evidence[&addr];
            assert_eq!(report.len(), 2);
            for (slot, e) in [None, Some(0)].into_iter().zip(report) {
                assert_eq!(e.parameter, slot);
                assert_eq!(e.anchor.function, ENTRY + 32);
                assert_eq!(e.anchor.parameter, slot);
                assert_eq!(e.anchor.source, Some(SignatureSource::Manual));
                assert_eq!(
                    (e.transfers, e.confidence, e.sources),
                    (distance, confidence, 1)
                );
                assert!(e.applied && e.conflict.is_none());
            }
        }
        let text = code(&mut p);
        assert!(
            text.contains("uint32_t sub_1000(uint32_t* "),
            "{arch:?}: {text}"
        );
        let arg = if arch == Architecture::Arm64 {
            "arg0"
        } else {
            "dst"
        };
        assert!(
            text.contains(&format!("return sub_1010({arg});")) && !text.contains("return;"),
            "{text}"
        );
        let leaf = p
            .decompile_at(&p.disassembler().unwrap(), ENTRY + 32)
            .unwrap()
            .text;
        assert!(
            leaf.contains("uint32_t* p)") && leaf.contains("(p)"),
            "{leaf}"
        );
        let report = p.signature_evidence.clone();
        let mut p = reopen(p);
        assert_eq!(p.signature_evidence, report);
        propagate(&mut p);
        assert_eq!(p.signature_evidence, report);
        p.types.function_signatures.remove(&(ENTRY + 32));
        propagate(&mut p);
        assert!(p.types.function_signatures.is_empty());
        assert!(p.signature_evidence.is_empty());
    }
}

#[test]
fn signature_conflicts_are_local_to_a_slot_and_retract_on_override() {
    use re_core::{analysis::functions::CallingConvention, project::CallPrototype, types::*};
    // Both callers forward their first argument and return the callee's value.
    let mut p = wrapper_chain(Architecture::X86_64);
    p.memory_map
        .write_data(ENTRY + 1, &27i32.to_le_bytes())
        .unwrap();
    let target = ENTRY + 32;
    let original = p.types.function_signatures.remove(&target).unwrap();
    let mut other = original.clone();
    other.parameters[0].type_ref = parse_type_str("char *");
    p.types.function_signatures.insert(ENTRY, original);
    p.types.function_signatures.insert(ENTRY + 16, other);
    propagate(&mut p);
    let sig = &p.types.function_signatures[&target];
    assert!(sig.parameters.is_empty());
    assert_eq!(sig.return_type, parse_type_str("uint32_t"));
    let report = &p.signature_evidence[&target];
    assert_eq!((report[0].confidence, report[0].sources), (95, 2));
    assert_eq!(report[1].confidence, 0);
    assert!(!report[1].applied);
    assert_ne!(
        report[1].anchor.type_name,
        report[1].conflict.as_ref().unwrap().type_name
    );
    let mut p = reopen(p);
    assert!(p.signature_evidence[&target][1].conflict.is_some());
    p.set_call_prototype(
        ENTRY + 16,
        Some(CallPrototype {
            convention: CallingConvention::SysVAmd64,
            parameters: vec!["char *".into()],
        }),
    )
    .unwrap();
    propagate(&mut p);
    assert_eq!(
        p.types.function_signatures[&target].parameters[0].type_ref,
        parse_type_str("uint32_t *")
    );
    assert_eq!(
        p.types.function_signatures[&(ENTRY + 16)].parameters[0].type_ref,
        parse_type_str("char *")
    );
    assert!(
        p.signature_evidence[&target]
            .iter()
            .all(|e| e.applied && e.confidence == 90)
    );
    assert!(!p.signature_evidence.contains_key(&ENTRY));
}

#[test]
fn wrapper_clobbers_on_any_path_stop_transfers() {
    for after in [
        &[0x31, 0xc0, 0xc3][..],
        &[0x89, 0xc0, 0xc3],
        &[0x75, 2, 0x31, 0xc0, 0xc3],
    ] {
        let mut p = wrapper_chain(Architecture::X86_64);
        p.memory_map
            .write_data(ENTRY, &[0x89, 0xff, 0xe8, 9, 0, 0, 0])
            .unwrap();
        p.memory_map.write_data(ENTRY + 7, after).unwrap();
        propagate(&mut p);
        assert!(!p.types.function_signatures.contains_key(&ENTRY));
        assert!(!p.signature_evidence.contains_key(&ENTRY));
    }
}

#[test]
fn repeated_edges_and_cycles_do_not_boost_scores_or_fill_argument_gaps() {
    use re_core::analysis::type_propagation::{CallFlowFact, TypePropagator};
    let mut p = wrapper_chain(Architecture::X86_64);
    let known = ENTRY + 32;
    let other = ENTRY + 16;
    // A diamond links two returns through two argument positions. Slot 0
    // of ENTRY stays unknown even though slot 1 has a direct source.
    let mut facts = [
        (known, ENTRY, 1),
        (known, other, 0),
        (other, ENTRY, 1),
        (other, other, 0),
        (known, ENTRY, 1),
        (known, ENTRY, usize::MAX),
    ]
    .map(|(producer, callee, slot)| CallFlowFact {
        producer,
        callee,
        slot,
    });
    let infer = |p: &Project, facts: Vec<_>| {
        TypePropagator::new(&p.functions, &p.xrefs, &p.type_libs, &p.imports)
            .with_call_flow_facts(facts)
            .propagate(&Default::default(), &p.types)
    };
    let info = infer(&p, facts.to_vec());
    let row = &info[&ENTRY].signature_evidence[0];
    assert_eq!(
        (row.parameter, row.confidence, row.sources),
        (Some(1), 90, 1)
    );
    assert!(!row.applied && info[&ENTRY].signature.is_none());
    let ret = &info[&other].signature_evidence[0];
    assert_eq!(
        (ret.parameter, ret.confidence, ret.transfers),
        (None, 80, 2)
    );
    facts.reverse();
    let reversed = infer(&p, facts.to_vec());
    for addr in [ENTRY, other] {
        assert_eq!(
            info[&addr].signature_evidence,
            reversed[&addr].signature_evidence
        );
    }
    p.types
        .function_signatures
        .get_mut(&known)
        .unwrap()
        .return_type = re_core::types::TypeRef::Primitive(re_core::types::PrimitiveType::F64);
    assert!(!infer(&p, facts.to_vec()).contains_key(&ENTRY));
}

#[test]
fn wrapper_argument_order_follows_register_copies_across_calling_conventions() {
    use re_core::{analysis::functions::CallingConvention, types::*};
    let mut p = wrapper_chain(Architecture::X86_64);
    // SysV argument 0 in rdi becomes Microsoft x64 argument 0 in rcx.
    p.memory_map
        .write_data(ENTRY, &[0x48, 0x89, 0xf9, 0xe8, 8, 0, 0, 0, 0xc3])
        .unwrap();
    for a in [ENTRY + 16, ENTRY + 32] {
        p.functions
            .functions
            .get_mut(&a)
            .unwrap()
            .calling_convention = CallingConvention::Win64;
    }
    propagate(&mut p);
    let sig = &p.types.function_signatures[&ENTRY];
    assert_eq!(sig.parameters.len(), 1);
    assert_eq!(sig.parameters[0].type_ref, parse_type_str("uint32_t *"));
    let text = code(&mut p);
    assert!(text.contains("return sub_1010(dst);"), "{text}");
}

mod branch_signatures {
    use super::*;
    use re_core::types::{FunctionParameter, SignatureSource, parse_type_str};

    fn branched(arch: Architecture, mut body: Vec<u8>, second: &str) -> Project {
        // Keep leaf addresses fixed so alternate branch bodies use the same signatures.
        assert!(body.len() <= 32);
        body.resize(
            32,
            if arch == Architecture::X86_64 {
                0x90
            } else {
                0
            },
        );
        for _ in 0..3 {
            if arch == Architecture::Arm64 {
                body.extend(0xd65f03c0u32.to_le_bytes());
            } else {
                body.extend([0xc3, 0x90, 0x90, 0x90]);
            }
        }
        let mut p = sample(arch, body);
        for (start, end) in [(0, 32), (32, 36), (36, 40)] {
            p.edit_function(ENTRY + start, FunctionChange::Split(ENTRY + end))
                .unwrap();
        }
        for (offset, ret) in [(32, "uint32_t"), (36, second)] {
            let mut s = signature("leaf", ret);
            s.parameters.push(FunctionParameter {
                name: "value".into(),
                type_ref: parse_type_str("uint64_t"),
            });
            p.types.function_signatures.insert(ENTRY + offset, s);
        }
        propagate(&mut p);
        p
    }

    fn choose(arch: Architecture, separate: bool, second: &str) -> Project {
        let bytes = if arch == Architecture::X86_64 {
            // test rdi,rdi; jz +7; call first; jmp end (or ret); call second; ret
            let mut bytes = vec![
                0x48, 0x85, 0xff, 0x74, 7, 0xe8, 22, 0, 0, 0, 0xeb, 5, 0xe8, 19, 0, 0, 0, 0xc3,
            ];
            if separate {
                bytes[10..12].copy_from_slice(&[0xc3, 0x90]);
            }
            bytes
        } else {
            // cbz x0,second; bl first; b end (or ret); bl second; ret
            [
                0xb4000060u32,
                0x94000007,
                if separate { 0xd65f03c0 } else { 0x14000002 },
                0x94000006,
                0xd65f03c0,
            ]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect()
        };
        branched(arch, bytes, second)
    }

    #[test]
    fn shared_and_separate_exits_agree_across_architectures() {
        for arch in [Architecture::X86_64, Architecture::Arm64] {
            for separate in [false, true] {
                let mut p = choose(arch, separate, "uint32_t");
                let sig = &p.types.function_signatures[&ENTRY];
                assert_eq!(sig.source, SignatureSource::Inferred);
                assert_eq!(sig.parameters[0].type_ref, parse_type_str("uint64_t"));
                assert_eq!(sig.return_type, parse_type_str("uint32_t"));
                let evidence = &p.signature_evidence[&ENTRY];
                assert_eq!(evidence.len(), 2);
                assert!(
                    evidence
                        .iter()
                        .all(|e| e.applied && e.sources == 2 && e.confidence == 95)
                );
                let text = code(&mut p);
                let name = if arch == Architecture::X86_64 {
                    "dst"
                } else {
                    "arg0"
                };
                for leaf in ["sub_1020", "sub_1024"] {
                    assert_eq!(
                        text.matches(&format!("{leaf}({name})")).count(),
                        1,
                        "{arch:?} {separate} {text}"
                    );
                }
                assert!(
                    !text.contains("return;") && text.contains("return "),
                    "{text}"
                );
                let report = p.signature_evidence.clone();
                let mut p = reopen(p);
                assert_eq!(p.signature_evidence, report);
                propagate(&mut p);
                assert_eq!(code(&mut p), text);
            }
        }
    }

    #[test]
    fn zero_branch_defers_to_forwarded_pointer_types_and_reports_conflicts() {
        let mut p = choose(Architecture::Arm64, false, "uint32_t");
        for offset in [32, 36] {
            let sig = p
                .types
                .function_signatures
                .get_mut(&(ENTRY + offset))
                .unwrap();
            sig.parameters[0].type_ref = parse_type_str("char *");
        }
        propagate(&mut p);
        let sig = &p.types.function_signatures[&ENTRY];
        assert_eq!(sig.parameters[0].type_ref, parse_type_str("char *"));
        let text = code(&mut p);
        assert!(
            text.contains("sub_1020(arg0)") && text.contains("sub_1024(arg0)"),
            "{text}"
        );

        let other = p.types.function_signatures.get_mut(&(ENTRY + 36)).unwrap();
        other.parameters[0].type_ref = parse_type_str("uint64_t");
        propagate(&mut p);
        let evidence = p.signature_evidence[&ENTRY]
            .iter()
            .find(|e| e.parameter == Some(0))
            .unwrap();
        assert!(!evidence.applied && evidence.conflict.is_some());
        assert_eq!(evidence.sources, 2);
    }

    #[test]
    fn conflicting_or_void_return_keeps_independent_argument() {
        for arch in [Architecture::X86_64, Architecture::Arm64] {
            for separate in [false, true] {
                for second in ["char *", "void"] {
                    let p = choose(arch, separate, second);
                    let sig = &p.types.function_signatures[&ENTRY];
                    assert_eq!(sig.parameters.len(), 1);
                    assert_eq!(sig.return_type, parse_type_str("void"));
                    let result = p.signature_evidence[&ENTRY]
                        .iter()
                        .find(|e| e.parameter.is_none());
                    if second == "void" {
                        assert!(result.is_none());
                    } else {
                        let e = result.unwrap();
                        assert!(!e.applied && e.confidence == 0);
                        assert_ne!(e.anchor.type_name, e.conflict.as_ref().unwrap().type_name);
                    }
                }
            }
        }
    }

    #[test]
    fn joined_argument_requires_every_path_to_preserve_width() {
        for narrow in [false, true] {
            let mut bytes = vec![
                0x85, 0xd2, 0x74, 3, 0x48, 0x89, 0xf7, 0xe8, 20, 0, 0, 0, 0xc3,
            ];
            if narrow {
                bytes[4] = 0x90;
            }
            let p = branched(Architecture::X86_64, bytes, "void");
            let sig = &p.types.function_signatures[&ENTRY];
            assert_eq!(sig.parameters.len(), if narrow { 0 } else { 2 });
            assert!(
                sig.parameters
                    .iter()
                    .all(|p| p.type_ref == parse_type_str("uint64_t"))
            );
            assert_eq!(sig.return_type, parse_type_str("uint32_t"));
        }
    }

    #[test]
    fn loop_backedge_can_invalidate_a_provisional_argument() {
        for kill in [false, true] {
            let mut bytes = vec![
                0x85, 0xff, 0x74, 4, 0x90, 0x90, 0xeb, 0xf8, 0xe8, 19, 0, 0, 0, 0xc3,
            ];
            if kill {
                bytes[4..6].copy_from_slice(&[0x31, 0xff]);
            }
            let p = branched(Architecture::X86_64, bytes, "void");
            assert_eq!(
                p.types.function_signatures[&ENTRY].parameters.len(),
                usize::from(!kill)
            );
        }
    }

    #[test]
    fn unreachable_clobber_is_ignored_but_unknown_edges_block_a_result() {
        // The jump skips an early return that overwrites eax.
        let p = branched(
            Architecture::X86_64,
            vec![0xeb, 3, 0x31, 0xc0, 0xc3, 0xe8, 22, 0, 0, 0, 0xc3],
            "void",
        );
        assert_eq!(
            p.types.function_signatures[&ENTRY].return_type,
            parse_type_str("uint32_t")
        );
        for tail in [
            &[0x75, 0x70, 0xc3][..],
            &[0x75, 1, 0xc3, 0xff, 0xe2],
            &[0x75, 1, 0xc3, 0xff, 0xd2, 0xc3],
        ] {
            let mut body = vec![0xe8, 27, 0, 0, 0];
            body.extend(tail);
            let p = branched(Architecture::X86_64, body, "void");
            assert!(
                p.signature_evidence
                    .get(&ENTRY)
                    .is_none_or(|rows| rows.iter().all(|e| e.parameter.is_some()))
            );
        }
    }

    #[test]
    fn local_override_removes_one_arm_and_reanalysis_restores_it() {
        use re_core::{analysis::functions::CallingConvention, project::CallPrototype};
        let mut p = choose(Architecture::X86_64, false, "uint32_t");
        let before = code(&mut p);
        let report = p.signature_evidence.clone();
        p.set_call_prototype(
            ENTRY + 12,
            Some(CallPrototype {
                convention: CallingConvention::SysVAmd64,
                parameters: vec!["uint64_t".into()],
            }),
        )
        .unwrap();
        propagate(&mut p);
        let rows = &p.signature_evidence[&ENTRY];
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].parameter, rows[0].sources, rows[0].confidence),
            (Some(0), 1, 90)
        );
        assert!(!code(&mut p).contains("call_value_"));
        p.set_call_prototype(ENTRY + 12, None).unwrap();
        propagate(&mut p);
        assert_eq!(report, p.signature_evidence);
        assert_eq!(before, code(&mut p));
    }

    #[test]
    fn separate_return_of_input_does_not_read_an_uninitialized_call_result() {
        // test rdi,rdi; je leaf; mov rax,rdi; ret; leaf: call second; ret
        let mut p = branched(
            Architecture::X86_64,
            vec![
                0x48, 0x85, 0xff, 0x74, 4, 0x48, 0x89, 0xf8, 0xc3, 0xe8, 22, 0, 0, 0, 0xc3,
            ],
            "uint64_t",
        );
        let text = code(&mut p);
        assert!(
            text.contains("return dst;")
                && text.matches("return call_value_").count() == 1
                && text.contains("sub_1024(dst)"),
            "{text}"
        );
    }

    #[test]
    fn shared_return_of_input_or_call_preserves_both_paths() {
        let mut p = branched(
            Architecture::X86_64,
            vec![
                0x48, 0x85, 0xff, 0x74, 5, 0x48, 0x89, 0xf8, 0xeb, 5, 0xe8, 21, 0, 0, 0, 0xc3,
            ],
            "uint64_t",
        );
        let text = code(&mut p);
        assert!(
            text.contains("call_value_100a = dst;")
                && text.contains("return call_value_100a;")
                && text.contains("sub_1024(dst)"),
            "{text}"
        );
    }

    #[test]
    fn arm64_partial_write_on_one_path_kills_the_return() {
        // bl first; cbz x1, done; mov w0,w1; done: ret
        let body = [0x94000008u32, 0xb4000041, 0x2a0103e0, 0xd65f03c0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let p = branched(Architecture::Arm64, body, "void");
        let sig = &p.types.function_signatures[&ENTRY];
        assert_eq!(sig.return_type, parse_type_str("void"));
        assert_eq!(sig.parameters.len(), 1);
    }

    #[test]
    fn merged_call_results_constrain_a_later_argument() {
        for second in ["uint32_t", "void", "uint64_t"] {
            let bytes = vec![
                0x48, 0x85, 0xff, 0x74, 7, 0xe8, 22, 0, 0, 0, 0xeb, 5, 0xe8, 19, 0, 0, 0, 0x48,
                0x89, 0xc7, 0xe8, 15, 0, 0, 0, 0xc3,
            ];
            let mut p = branched(Architecture::X86_64, bytes, second);
            let sink = ENTRY + 40;
            if second == "uint32_t" {
                let text = code(&mut p);
                assert!(
                    text.contains("void sub_1000(uint64_t dst)")
                        && text.contains("sub_1028(call_value_1005);"),
                    "{text}"
                );
                assert_eq!(
                    p.types.function_signatures[&sink].parameters[0].type_ref,
                    parse_type_str(second)
                );
            } else {
                assert!(!p.types.function_signatures.contains_key(&sink));
                assert_eq!(p.signature_evidence.contains_key(&sink), second != "void");
            }
        }
    }
}
