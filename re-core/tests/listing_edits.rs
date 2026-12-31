use re_core::{
    analysis::{
        functions::CallingConvention as CC,
        pipeline::{analyze_binary, reanalyze_with_cancellation},
    },
    arch::Architecture,
    memory::{MemorySegment, Permissions},
    project::{CallPrototype, FunctionChange::*, ListingKind as Kind, Project},
};
const ENTRY: u64 = 0x140001000;
const CALL: u64 = ENTRY + 11;
fn pe() -> Project {
    analyze_binary(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/triage.pe")
            .as_path(),
        |_| {},
    )
    .unwrap()
    .project
}
fn reopen(mut p: Project) -> Project {
    let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
    p.save_new(&path).unwrap();
    // Windows requires closing both SQLite handles before unlinking the fixture.
    drop(p);
    let result = Project::read_snapshot(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    result
}
fn reanalyze(p: &mut Project) {
    reanalyze_with_cancellation(p, &Default::default(), None, |_| {}).unwrap();
}

#[test]
fn classification_controls_listing_xrefs_decompilation_and_history() {
    let mut p = pe();
    let ds = p.disassembler().unwrap();
    let original = p.decompile_at(&ds, ENTRY).unwrap();
    let bytes = p.memory_map.get_data(CALL, 6).unwrap().to_vec();
    assert!(p.xrefs.from_address_xrefs.contains_key(&CALL));
    p.set_listing_kind(CALL, CALL + 6, Kind::Data).unwrap();
    assert!(p.cached_decompilation(ENTRY).is_none());
    assert_eq!(
        p.listing_instructions(&ds, CALL, 6).unwrap()[0].mnemonic,
        ".byte"
    );
    assert!(
        !p.decompile_at(&ds, ENTRY)
            .unwrap()
            .text
            .contains("OutputDebugStringA")
    );
    assert!(!p.xrefs.from_address_xrefs.contains_key(&CALL));
    p.undo().unwrap();
    assert_eq!(p.decompile_at(&ds, ENTRY).unwrap().text, original.text);
    p.redo().unwrap();
    let mut p = reopen(p);
    reanalyze(&mut p);
    assert!(!p.xrefs.from_address_xrefs.contains_key(&CALL));
    assert_eq!(p.memory_map.get_data(CALL, 6).unwrap(), bytes);
    p.set_listing_kind(CALL + 2, CALL + 4, Kind::Undefined)
        .unwrap();
    assert_eq!(p.listing_kind(CALL + 4), Kind::Data);
    assert_eq!(
        p.listing_instructions(&ds, CALL, 6).unwrap()[2].mnemonic,
        "??"
    );
    p.set_listing_kind(CALL, CALL + 6, Kind::Code).unwrap();
    assert!(p.xrefs.from_address_xrefs.contains_key(&CALL));
    p.set_listing_kind(ENTRY, ENTRY + 4, Kind::Undefined)
        .unwrap();
    reanalyze(&mut p);
    assert!(p.functions.get_function(ENTRY).is_none());
    let mut p = reopen(p);
    p.set_listing_kind(ENTRY, ENTRY + 4, Kind::Auto).unwrap();
    assert!(p.functions.get_function(ENTRY).is_some());
}

#[test]
fn boundary_edits_are_atomic_persistent_and_reversible() {
    let mut p = pe();
    let end = ENTRY + 22;
    p.edit_function(ENTRY, Resize(end)).unwrap();
    let generation = p.edit_generation();
    for change in [
        Split(ENTRY + 1),
        Split(end),
        Resize(ENTRY - 1),
        Resize(u64::MAX),
        Create(end),
    ] {
        assert!(p.edit_function(ENTRY, change).is_err());
    }
    assert_eq!(generation, p.edit_generation());
    p.edit_function(ENTRY, Split(CALL)).unwrap();
    assert_eq!(
        p.functions.get_function(CALL).unwrap().end_address,
        Some(end)
    );
    assert!(p.edit_function(ENTRY, Resize(end)).is_err());
    p.edit_function(ENTRY, MergeNext).unwrap();
    p.undo().unwrap();
    assert!(p.functions.get_function(CALL).is_some());
    p.redo().unwrap();
    let mut p = reopen(p);
    reanalyze(&mut p);
    assert!(p.functions.get_function(CALL).is_none());
    assert_eq!(
        p.functions.get_function(ENTRY).unwrap().end_address,
        Some(end)
    );
    p.edit_function(ENTRY, Resize(CALL)).unwrap();
    p.edit_function(CALL, Create(end)).unwrap();
    assert_eq!(p.functions.find_function_containing(CALL + 2), Some(CALL));
}

#[test]
fn call_override_is_local_and_survives_reopen() {
    let mut p = pe();
    let ds = p.disassembler().unwrap();
    let original = p.decompile_at(&ds, ENTRY).unwrap();
    let proto = CallPrototype {
        convention: CC::Win64,
        parameters: vec!["const char *".into(), "uint32_t".into()],
    };
    assert!(p.set_call_prototype(ENTRY, Some(proto.clone())).is_err());
    p.set_call_prototype(CALL, Some(proto.clone())).unwrap();
    let changed = p.decompile_at(&ds, ENTRY).unwrap();
    assert!(changed.annotations.iter().any(|a|matches!(&a.kind,re_core::il::hlil::AnnotationKind::UnresolvedArgument{call,register,index} if *call==CALL && register=="rdx" && *index==1)));
    assert!(
        changed
            .text
            .contains("OutputDebugStringA((const char *)0x140002000LL, (uint32_t)"),
        "{}",
        changed.text
    );
    p.undo().unwrap();
    assert_eq!(p.decompile_at(&ds, ENTRY).unwrap().text, original.text);
    p.redo().unwrap();
    let mut p = reopen(p);
    reanalyze(&mut p);
    assert_eq!(p.call_prototype(CALL), Some(&proto));
    assert_eq!(p.decompile_at(&ds, ENTRY).unwrap().text, changed.text);
    p.set_call_prototype(CALL, None).unwrap();
    assert_eq!(p.decompile_at(&ds, ENTRY).unwrap().text, original.text);
}

#[test]
fn aarch64_boundaries_and_calls_validate_alignment_and_abi() {
    let mut p = Project::new("arm".into(), "arm".into());
    p.arch = Architecture::Arm64;
    let data = vec![0x20, 0, 0x80, 0xd2, 0x03, 0, 0, 0x94, 0xc0, 3, 0x5f, 0xd6];
    p.memory_map
        .add_segment(MemorySegment {
            name: "text".into(),
            start: 4096,
            size: 12,
            data,
            permissions: Permissions::EXECUTE,
        })
        .unwrap();
    assert!(p.edit_function(4097, Create(4101)).is_err());
    p.edit_function(4096, Create(4108)).unwrap();
    let proto = |cc| {
        Some(CallPrototype {
            convention: cc,
            parameters: vec!["uint32_t".into()],
        })
    };
    assert!(p.set_call_prototype(4100, proto(CC::Win64)).is_err());
    p.set_call_prototype(4100, proto(CC::ArmAapcs)).unwrap();
    let code = p.decompile_at(&p.disassembler().unwrap(), 4096).unwrap();
    assert!(code.text.contains("(uint32_t)1"), "{}", code.text);
}

#[test]
fn range_edit_preserves_incoming_references_and_rejects_split_instructions() {
    use re_core::analysis::xrefs::{Xref, XrefType};
    let mut p = pe();
    let x = Xref {
        from_address: ENTRY,
        to_address: CALL,
        xref_type: XrefType::DataRead,
    };
    p.xrefs.add_xref(x);
    p.set_listing_kind(CALL, CALL + 6, Kind::Code).unwrap();
    assert!(p.set_listing_kind(CALL + 1, CALL + 4, Kind::Data).is_err());
    p.set_listing_kind(CALL, CALL + 6, Kind::Data).unwrap();
    assert!(
        p.xrefs.to_address_xrefs[&CALL]
            .iter()
            .any(|e| e.from_address == ENTRY)
    );
    assert!(!p.xrefs.from_address_xrefs.contains_key(&CALL));
    p.undo().unwrap();
    assert!(p.xrefs.from_address_xrefs.contains_key(&CALL));
    assert!(
        p.xrefs.to_address_xrefs[&CALL]
            .iter()
            .any(|e| e.from_address == ENTRY)
    );
}

#[test]
fn cancelled_discovery_does_not_remove_pinned_boundaries() {
    use re_core::analysis::pipeline::AnalysisCancellation;
    let mut p = pe();
    p.edit_function(ENTRY, Resize(ENTRY + 22)).unwrap();
    p.edit_function(ENTRY, Split(CALL)).unwrap();
    let cancel = AnalysisCancellation::new();
    assert!(
        reanalyze_with_cancellation(&mut p, &Default::default(), Some(&cancel), |_| cancel
            .cancel())
        .is_err()
    );
    assert_eq!(
        p.functions.get_function(ENTRY).unwrap().end_address,
        Some(CALL)
    );
    assert_eq!(
        p.functions.get_function(CALL).unwrap().end_address,
        Some(ENTRY + 22)
    );
    let mut p = reopen(p);
    reanalyze(&mut p);
    assert_eq!(
        p.functions.get_function(CALL).unwrap().end_address,
        Some(ENTRY + 22)
    );
}

#[test]
fn sysv_override_changes_one_of_two_calls_to_the_same_callee() {
    let mut p = Project::new("two_calls".into(), "two".into());
    p.arch = Architecture::X86_64;
    let data = vec![
        0xbf, 7, 0, 0, 0, 0xe8, 22, 0, 0, 0, 0xbf, 9, 0, 0, 0, 0xe8, 12, 0, 0, 0, 0xc3,
    ];
    p.memory_map
        .add_segment(MemorySegment {
            name: "text".into(),
            start: 4096,
            size: data.len() as u64,
            data,
            permissions: Permissions::EXECUTE,
        })
        .unwrap();
    p.edit_function(4096, Create(4117)).unwrap();
    let proto = |parameters| {
        Some(CallPrototype {
            convention: CC::SysVAmd64,
            parameters,
        })
    };
    assert!(
        p.set_call_prototype(4101, proto(vec!["uint32_t".into(); 7]))
            .is_err()
    );
    assert!(
        p.set_call_prototype(4101, proto(vec!["unknown".into()]))
            .is_err()
    );
    p.set_call_prototype(4101, proto(vec!["uint32_t".into()]))
        .unwrap();
    let code = p.decompile_at(&p.disassembler().unwrap(), 4096).unwrap();
    assert!(
        code.text.contains("((uint32_t)7)")
            && code.text.contains("(9)")
            && !code.text.contains("(uint32_t)9"),
        "{}",
        code.text
    );
}
