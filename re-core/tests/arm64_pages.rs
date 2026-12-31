use re_core::{
    analysis::{
        functions::{CallingConvention, Function},
        strings::{DiscoveredString, StringEncoding},
        xrefs::{XrefManager, XrefType},
    },
    arch::{Architecture, Endianness},
    loader::{Import, Symbol, SymbolKind},
    memory::{MemorySegment, Permissions},
    project::{ListingKind, Project},
};

const ADR: u32 = 0x10010909; // adr x9, +0x2120
const PAGE: u32 = 0xd0000009; // adrp x9, +2 pages
const NEXT_PAGE: u32 = 0xf0000009; // adrp x9, +3 pages
const SUB: u32 = 0xd13b812a; // sub x10,x9,#0xee0
const ADD: u32 = 0x91048120; // add x0,x9,#0x120
const LOAD: u32 = 0xf9409521; // ldr x1,[x9,#0x128]
const BASE: u32 = 0x9104812a; // add x10,x9,#0x120
const READ_SLOT: u32 = 0xf9400540; // ldr x0,[x10,#8]
const WRITE_COUNTER: u32 = 0xf9000940; // str x0,[x10,#16]
const COPY: u32 = 0xaa0903ea; // mov x10,x9
const COPY_AGAIN: u32 = 0xaa0a03eb; // mov x11,x10
const COPIED_LOAD: u32 = 0xf9409540; // ldr x0,[x10,#0x128]
const RET: u32 = 0xd65f03c0;

fn image(pc: u64, words: &[u32], base: u64, size: usize, order: Endianness) -> Project {
    let mut p = Project::new("pages".into(), "pages.bin".into());
    p.arch = Architecture::Arm64;
    p.types.arch = p.arch;
    p.endianness = order;
    let code: Vec<_> = words
        .iter()
        .flat_map(|w| match order {
            Endianness::Little => w.to_le_bytes(),
            Endianness::Big => w.to_be_bytes(),
        })
        .collect();
    let end = pc + code.len() as u64;
    for (name, start, data, permissions) in [
        ("text", pc, code, Permissions::EXECUTE | Permissions::READ),
        ("data", base, vec![0; size], Permissions::READ),
    ] {
        p.memory_map
            .add_segment(MemorySegment {
                name: name.into(),
                start,
                size: data.len() as u64,
                data,
                permissions,
            })
            .unwrap();
    }
    p.functions.add_function(Function {
        name: "example".into(),
        start_address: pc,
        end_address: Some(end),
        stack_frame_size: 0,
        calling_convention: CallingConvention::ArmAapcs,
    });
    p
}

fn fixture(words: &[u32]) -> Project {
    let mut p = image(0x1000, words, 0x3000, 0x200, Endianness::Little);
    p.memory_map.write_data(0x3120, b"test\0").unwrap();
    p.strings.strings.push(DiscoveredString {
        address: 0x3120,
        value: "test".into(),
        length: 4,
        section_name: "data".into(),
        encoding: StringEncoding::Ascii,
    });
    p.imports.push(Import {
        name: "external_item".into(),
        library: "demo".into(),
        address: 0x3128,
    });
    p.symbols.push(Symbol {
        name: "counter".into(),
        address: 0x3130,
        size: 8,
        kind: SymbolKind::Object,
    });
    scan(&mut p);
    p
}

fn scan(p: &mut Project) {
    p.xrefs
        .scan_all(
            &p.memory_map,
            &p.disassembler().unwrap(),
            &p.functions,
            &p.strings.strings,
        )
        .unwrap();
}

fn check(refs: &XrefManager, site: u64, target: u64, kinds: &[XrefType]) {
    let expected: Vec<_> = kinds.iter().map(|&kind| (target, kind)).collect();
    check_targets(refs, site, &expected);
}

fn check_targets(refs: &XrefManager, site: u64, expected: &[(u64, XrefType)]) {
    let outgoing = &refs.from_address_xrefs[&site];
    assert_eq!(outgoing.len(), expected.len());
    for &(target, kind) in expected {
        assert_eq!(
            outgoing
                .iter()
                .filter(|x| (x.from_address, x.to_address, x.xref_type) == (site, target, kind))
                .count(),
            1
        );
        assert_eq!(
            refs.to_address_xrefs[&target]
                .iter()
                .filter(|x| x.from_address == site && x.xref_type == kind)
                .count(),
            1
        );
    }
}

#[test]
fn page_consumers_resolve_strings_import_slots_and_globals() {
    use XrefType::*;
    // The last LDR overwrites its base. The following ADD must stay unresolved.
    let mut p = fixture(&[PAGE, ADD, LOAD, 0xf9409929, ADD, RET]);
    let verify = |p: &Project| {
        assert_eq!(p.xrefs.from_address_xrefs.len(), 3);
        check(&p.xrefs, 0x1004, 0x3120, &[DataRead, StringRef]);
        check(&p.xrefs, 0x1008, p.imports[0].address, &[DataRead]);
        check(&p.xrefs, 0x100c, p.symbols[0].address, &[DataRead]);
    };
    verify(&p);
    scan(&mut p);
    verify(&p);
    let mut refs = XrefManager::new();
    for _ in 0..2 {
        refs.scan_string_xrefs(
            &p.memory_map,
            &p.disassembler().unwrap(),
            &p.functions,
            &p.strings.strings,
        )
        .unwrap();
    }
    assert_eq!(refs.from_address_xrefs.len(), 1);
    check(&refs, 0x1004, 0x3120, &[StringRef]);

    let path = std::env::temp_dir().join(format!("pages_{}.slre", uuid::Uuid::new_v4()));
    p.save_new(&path).unwrap();
    drop(p);
    let reopened = Project::read_snapshot(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    verify(&reopened);
}

#[test]
fn patch_refreshes_both_reference_indexes_through_history_and_reopen() {
    let mut p = fixture(&[PAGE, LOAD, RET]);
    let verify = |p: &Project, target, absent| {
        check(&p.xrefs, 0x1004, target, &[XrefType::DataRead]);
        assert!(!p.xrefs.to_address_xrefs.contains_key(&absent));
    };
    verify(&p, 0x3128, 0x3130);
    assert!(p.patch_memory(0x100b, &[1, 2]).is_err());
    assert!(!p.can_undo());
    p.patch_memory(0x1005, &[0x99]).unwrap();
    verify(&p, 0x3130, 0x3128);
    p.undo().unwrap();
    verify(&p, 0x3128, 0x3130);
    p.redo().unwrap();
    verify(&p, 0x3130, 0x3128);
    p.patch_memory(0x1000, &NEXT_PAGE.to_le_bytes()).unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
    assert!(p.xrefs.to_address_xrefs.is_empty());
    p.undo().unwrap();
    let path = std::env::temp_dir().join(format!("patch_{}.slre", uuid::Uuid::new_v4()));
    p.save_new(&path).unwrap();
    drop(p);
    verify(&Project::read_snapshot(&path).unwrap(), 0x3130, 0x3128);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn page_offsets_use_the_producer_pc_and_transfer_width() {
    for order in [Endianness::Little, Endianness::Big] {
        // ADRP is at the last instruction of the page. Other consumers are
        // in the following page. Use a negative page delta and a shifted ADD.
        let mut p = image(
            0x5ffc,
            &[0xd0ffffe9, 0xf9400120, 0xb9412522, 0x3dc04d23, 0x91400520],
            0x3000,
            0x1001,
            order,
        );
        scan(&mut p);
        for (site, target) in [
            (0x6000, 0x3000),
            (0x6004, 0x3124),
            (0x6008, 0x3130),
            (0x600c, 0x4000),
        ] {
            check(&p.xrefs, site, target, &[XrefType::DataRead]);
        }
    }
}

#[test]
fn page_recovery_rejects_clobbers_joins_and_incomplete_transfers() {
    for words in [
        vec![PAGE, 0xa9bf0520, LOAD], // pre-indexed STP
        vec![PAGE, 0xa8c10520, LOAD], // post-indexed LDP
        vec![PAGE, 0xa94007e0],       // SP base
        vec![PAGE, 0xa9400120, LOAD], // LDP x0,x0 constrained unpredictable
        vec![PAGE, 0x52800069, 0xa9400520],
        vec![0x54000040, PAGE, 0xa9000520],
        vec![PAGE, 0xa9400520, 0x17ffffff],
        vec![PAGE, 0xf8008d20, LOAD],       // pre-indexed store
        vec![PAGE, 0xf8008520, LOAD],       // post-indexed store
        vec![PAGE, 0xf8226920],             // register offset store
        vec![PAGE, 0xf85f83e0],             // LDUR from SP
        vec![PAGE, 0xf8480920, LOAD],       // LDTR, unprivileged
        vec![PAGE, 0xf8080920, LOAD],       // STTR, unprivileged
        vec![PAGE, 0x52800069, 0xf8480120], // W9 clobber
        vec![0x54000040, PAGE, 0xf8080120], // bypass ADRP
        vec![PAGE, 0xf8480120, 0x17ffffff], // backward edge
        vec![PAGE, 0xf9009be0],             // SP base
        vec![PAGE, 0x52800069, 0xf9009920],
        vec![0x54000040, PAGE, 0xf9009920],
        vec![PAGE, 0xf9009920, 0x17ffffff],
        vec![PAGE, 0x52800069, ADD], // mov w9,#3
        vec![PAGE, 0xd63f0020, ADD], // blr x1
        vec![PAGE, RET, ADD],
        vec![PAGE, 0xf8636921],       // register offset
        vec![PAGE, 0xf8408d21, ADD],  // writeback
        vec![PAGE, 0x11048120],       // add w0,w9,#0x120
        vec![PAGE, ADD, 0x17ffffff],  // backward jump to consumer
        vec![0x54000040, PAGE, LOAD], // conditional path bypasses ADRP
    ] {
        let p = fixture(&words);
        assert!(
            p.xrefs
                .from_address_xrefs
                .values()
                .flatten()
                .all(|x| !matches!(
                    x.xref_type,
                    XrefType::DataRead | XrefType::DataWrite | XrefType::StringRef
                )),
            "{words:x?}"
        );
    }
    for (pc, base, size) in [
        (0x1000, 0x3128, 7),
        (0x1000, 0x4000, 16),
        (u64::MAX - 0xfff, 0x1128, 8),
    ] {
        let mut p = image(pc, &[PAGE, LOAD], base, size, Endianness::Little);
        scan(&mut p);
        assert!(p.xrefs.from_address_xrefs.is_empty());
    }
}

#[test]
fn page_reference_tracks_listing_boundaries_and_undo() {
    let mut p = fixture(&[PAGE, 0xd503201f, ADD, RET]);
    let verify = |p: &Project| {
        check(
            &p.xrefs,
            0x1008,
            0x3120,
            &[XrefType::DataRead, XrefType::StringRef],
        )
    };
    verify(&p);
    p.set_listing_kind(0x1004, 0x1008, ListingKind::Data)
        .unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
    p.undo().unwrap();
    verify(&p);
    p.redo().unwrap();
    assert!(p.xrefs.to_address_xrefs.is_empty());
    p.set_listing_kind(0x1004, 0x1008, ListingKind::Code)
        .unwrap();
    verify(&p);
}

#[test]
fn page_reference_does_not_cross_a_function_split_in_marked_code() {
    use re_core::project::FunctionChange;
    let mut p = fixture(&[PAGE, ADD, RET]);
    p.set_listing_kind(0x1000, 0x100c, ListingKind::Code)
        .unwrap();
    p.edit_function(0x1000, FunctionChange::Split(0x1004))
        .unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
    p.undo().unwrap();
    check(
        &p.xrefs,
        0x1004,
        0x3120,
        &[XrefType::DataRead, XrefType::StringRef],
    );
}

#[test]
fn page_arithmetic_does_not_wrap_into_mapped_memory() {
    // ADRP below zero, then a shifted ADD back into the low mapping.
    let mut p = image(
        0x1000,
        &[0xd0ffffe9, 0x91400920],
        0x2000,
        1,
        Endianness::Little,
    );
    // A wrapped calculation would yield 0x1000, inside the code segment.
    scan(&mut p);
    assert!(p.xrefs.from_address_xrefs.is_empty());

    let mut p = image(
        u64::MAX - 0x2fff,
        &[PAGE, 0xf93ffd20],
        0x6ff8,
        8,
        Endianness::Little,
    );
    scan(&mut p);
    assert!(p.xrefs.from_address_xrefs.is_empty());

    // ADRP computes the final page. The ADD itself would wrap to zero.
    let mut p = image(
        u64::MAX - 0x2fff,
        &[PAGE, 0x91400520],
        0,
        1,
        Endianness::Little,
    );
    scan(&mut p);
    assert!(p.xrefs.from_address_xrefs.is_empty());
}

#[test]
fn page_symbols_in_decompiled_output() {
    use re_core::il::hlil::AnnotationKind;

    for (consumer, expected, target) in [
        (0xa9528520, "return *((uint64_t *)(external_item));", 0x3128),
        (0xa9528121, "return *((uint64_t *)(counter));", 0x3130),
        (0xa9528129, "return *((uint64_t *)(counter));", 0x3130), // LDP x9,x0,[x9,#0x128]
        (0xa9128520, "*((uint64_t *)(external_item)) = arg0;", 0x3128),
        (0xa9128520, "*((uint64_t *)(counter)) = arg1;", 0x3130),
        (0x3904c120, "*((uint8_t *)(counter)) = arg0;", 0x3130),
        (0x79026120, "*((uint16_t *)(counter)) = arg0;", 0x3130),
        (0xb9013120, "*((uint32_t *)(counter)) = arg0;", 0x3130),
        (0xf9009920, "*((uint64_t *)(counter)) = arg0;", 0x3130),
        (0x9104c120, "return counter;", 0x3130),
        (0xf9409520, "return *((uint64_t *)(external_item));", 0x3128),
        (0xf9409920, "return *((uint64_t *)(counter));", 0x3130),
    ] {
        let mut p = fixture(&[PAGE, consumer, RET]);
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(code.text.contains(expected), "{}", code.text);
        assert!(
            code.annotations
                .iter()
                .any(|a| matches!(a.kind,AnnotationKind::Global(addr) if addr==target))
        );
    }
}

#[test]
fn stores_preserve_the_page_and_distinguish_writes_from_reads() {
    use XrefType::*;
    // STR X9 and STR W9 read their source. Only LDR X9 destroys the page.
    let mut p = fixture(&[
        PAGE, 0xf9009929, 0xb9013129, 0xf900913f, LOAD, 0xf9409929, 0xf9009920, RET,
    ]);
    let verify = |p: &Project| {
        assert_eq!(p.xrefs.from_address_xrefs.len(), 5);
        check(&p.xrefs, 0x1004, 0x3130, &[DataWrite]);
        check(&p.xrefs, 0x1008, 0x3130, &[DataWrite]);
        check(&p.xrefs, 0x100c, 0x3120, &[DataWrite]); // str xzr over a string
        check(&p.xrefs, 0x1010, 0x3128, &[DataRead]);
        check(&p.xrefs, 0x1014, 0x3130, &[DataRead]);
    };
    verify(&p);
    scan(&mut p);
    verify(&p);
    let mut refs = XrefManager::new();
    refs.scan_string_xrefs(
        &p.memory_map,
        &p.disassembler().unwrap(),
        &p.functions,
        &p.strings.strings,
    )
    .unwrap();
    assert!(refs.from_address_xrefs.is_empty());

    p.set_listing_kind(0x1000, 0x1004, ListingKind::Data)
        .unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
    p.undo().unwrap();
    verify(&p);
    p.redo().unwrap();
    assert!(p.xrefs.to_address_xrefs.is_empty());
    p.undo().unwrap();

    let path = std::env::temp_dir().join(format!("stores_{}.slre", uuid::Uuid::new_v4()));
    p.save_new(&path).unwrap();
    drop(p);
    let reopened = Project::read_snapshot(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    verify(&reopened);
}

#[test]
fn stores_scale_offsets_and_require_the_full_transfer() {
    for order in [Endianness::Little, Endianness::Big] {
        for (word, offset, width) in [
            (0xf9000120, 0, 8),      // x0
            (0x39048520, 0x121, 1),  // strb w0
            (0x79024521, 0x122, 2),  // strh w1
            (0xb901253f, 0x124, 4),  // wzr
            (0x3d04c529, 0x131, 1),  // b9
            (0x7d026529, 0x132, 2),  // h9
            (0xbd012529, 0x124, 4),  // s9
            (0xfd009529, 0x128, 8),  // d9
            (0x3d804d29, 0x130, 16), // q9
            (0xf93ffd20, 0x7ff8, 8), // x0, maximum imm12
        ] {
            let target = 0x3000 + offset;
            let words = [0xd0ffffe9, word]; // negative ADRP at the end of a page
            let mut p = image(0x5ffc, &words, target, width, order);
            scan(&mut p);
            check(&p.xrefs, 0x6000, target, &[XrefType::DataWrite]);
            if width > 1 {
                let mut short = image(0x5ffc, &words, target, width - 1, order);
                scan(&mut short);
                assert!(short.xrefs.from_address_xrefs.is_empty());
            }
        }
    }
}

#[test]
fn partial_stores_to_declared_globals_keep_their_width() {
    use re_core::types::{PrimitiveType, TypeRef, VariableInfo, VariableLocation};

    let mut p = fixture(&[PAGE, 0x3904c120, 0xf9009920, RET]);
    p.types.global_variables.insert(
        0x3130,
        VariableInfo {
            name: "total".into(),
            type_ref: TypeRef::Primitive(PrimitiveType::U64),
            location: VariableLocation::Address(0x3130),
        },
    );
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.text.contains("*((uint8_t *)(&total)) = arg0;"),
        "{}",
        code.text
    );
    assert!(code.text.contains("total = arg0;"), "{}", code.text);
}

#[test]
fn paired_references_survive_rescans_listing_edits_and_reopen() {
    use XrefType::*;
    // STP X9,X9 preserves X9. The string is the first element in one load
    // and the second in another, but neither store should claim a string use.
    let mut p = fixture(&[PAGE, 0xa9122529, 0xa9520520, 0xa9518520, 0xa9128520, RET]);
    let verify = |p: &Project| {
        assert_eq!(p.xrefs.from_address_xrefs.len(), 4);
        check_targets(
            &p.xrefs,
            0x1004,
            &[(0x3120, DataWrite), (0x3128, DataWrite)],
        );
        check_targets(
            &p.xrefs,
            0x1008,
            &[(0x3120, DataRead), (0x3120, StringRef), (0x3128, DataRead)],
        );
        check_targets(
            &p.xrefs,
            0x100c,
            &[(0x3118, DataRead), (0x3120, DataRead), (0x3120, StringRef)],
        );
        check_targets(
            &p.xrefs,
            0x1010,
            &[(0x3128, DataWrite), (0x3130, DataWrite)],
        );
    };
    verify(&p);
    scan(&mut p);
    verify(&p);
    let mut strings = XrefManager::new();
    for _ in 0..2 {
        strings
            .scan_string_xrefs(
                &p.memory_map,
                &p.disassembler().unwrap(),
                &p.functions,
                &p.strings.strings,
            )
            .unwrap();
    }
    assert_eq!(strings.from_address_xrefs.len(), 2);
    for site in [0x1008, 0x100c] {
        check(&strings, site, 0x3120, &[StringRef]);
    }
    p.set_listing_kind(0x1004, 0x1008, ListingKind::Data)
        .unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
    p.undo().unwrap();
    verify(&p);
    p.redo().unwrap();
    assert!(p.xrefs.to_address_xrefs.is_empty());
    p.undo().unwrap();

    let path = std::env::temp_dir().join(format!("pairs_{}.slre", uuid::Uuid::new_v4()));
    p.save_new(&path).unwrap();
    drop(p);
    let reopened = Project::read_snapshot(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    verify(&reopened);
}

#[test]
fn pairs_use_signed_element_offsets_and_require_both_elements() {
    use XrefType::*;
    for order in [Endianness::Little, Endianness::Big] {
        for (word, first, width, kind) in [
            (0x29600520, 0x2f00, 4, DataRead),   // w0,w1,#-256
            (0x291f8520, 0x30fc, 4, DataWrite),  // w0,w1,#252
            (0xa9600520, 0x2e00, 8, DataRead),   // x0,x1,#-512
            (0xa91ffd3f, 0x31f8, 8, DataWrite),  // xzr,xzr,#504
            (0x2d5f8520, 0x30fc, 4, DataRead),   // s0,s1,#252
            (0x6d200520, 0x2e00, 8, DataWrite),  // d0,d1,#-512
            (0xad600520, 0x2c00, 16, DataRead),  // q0,q1,#-1024
            (0xad1f8520, 0x33f0, 16, DataWrite), // q0,q1,#1008
        ] {
            let words = [0xd0ffffe9, word];
            let mut p = image(0x5ffc, &words, first, width * 2, order);
            scan(&mut p);
            check_targets(
                &p.xrefs,
                0x6000,
                &[(first, kind), (first + width as u64, kind)],
            );
            for (base, len) in [(first, 2 * width - 1), (first + width as u64, width)] {
                let mut short = image(0x5ffc, &words, base, len, order);
                scan(&mut short);
                assert!(short.xrefs.from_address_xrefs.is_empty());
            }
        }
    }
}

#[test]
fn paired_loads_invalidate_both_integer_destinations_only() {
    use XrefType::*;
    for (word, first, width) in [
        (0xa9528529, 0x3128, 8), // x9,x1
        (0xa952a521, 0x3128, 8), // x1,x9
        (0x29500529, 0x3080, 4), // w9,w1
        (0x29502521, 0x3080, 4), // w1,w9
    ] {
        let p = fixture(&[PAGE, word, ADD, RET]);
        assert_eq!(p.xrefs.from_address_xrefs.len(), 1);
        check_targets(
            &p.xrefs,
            0x1004,
            &[(first, DataRead), (first + width, DataRead)],
        );
    }
    let p = fixture(&[PAGE, 0xad498529, LOAD, RET]); // q9,q1
    check_targets(&p.xrefs, 0x1004, &[(0x3130, DataRead), (0x3140, DataRead)]);
    check(&p.xrefs, 0x1008, 0x3128, &[DataRead]);
}

#[test]
fn pairs_can_straddle_adjacent_segments_but_never_wrap() {
    let mut p = image(
        0x1000,
        &[PAGE, 0xa97f8520, 0xa93f8520],
        0x2ff8,
        8,
        Endianness::Little,
    );
    p.memory_map
        .add_segment(MemorySegment {
            name: "next".into(),
            start: 0x3000,
            size: 8,
            data: vec![0; 8],
            permissions: Permissions::READ,
        })
        .unwrap();
    scan(&mut p);
    for (site, kind) in [(0x1004, XrefType::DataRead), (0x1008, XrefType::DataWrite)] {
        check_targets(&p.xrefs, site, &[(0x2ff8, kind), (0x3000, kind)]);
    }
    // Page zero minus 512 must not turn into a high address.
    let mut p = image(
        0x2000,
        &[0xd0ffffe9, 0xa9600520],
        u64::MAX - 511,
        16,
        Endianness::Little,
    );
    scan(&mut p);
    assert!(p.xrefs.from_address_xrefs.is_empty());
}

#[test]
fn explicit_function_end_keeps_pairs_across_the_fallback_limit() {
    // The consumer begins exactly at the 64 KiB limit for an unknown end.
    let mut words = vec![0xd503201f; 0x4000 - 1];
    words.extend([PAGE, 0xa9400520, RET]);
    let mut p = image(0x1000, &words, 0x12000, 16, Endianness::Little);
    scan(&mut p);
    check_targets(
        &p.xrefs,
        0x11000,
        &[(0x12000, XrefType::DataRead), (0x12008, XrefType::DataRead)],
    );
    p.set_listing_kind(0x1004, 0x1008, ListingKind::Data)
        .unwrap();
    assert_eq!(p.xrefs.from_address_xrefs[&0x11000].len(), 2);
    p.undo().unwrap();
    p.functions.functions.get_mut(&0x1000).unwrap().end_address = None;
    scan(&mut p);
    assert!(p.xrefs.from_address_xrefs.is_empty());
}

#[test]
fn unscaled_transfers_use_signed_bytes_and_check_the_full_width() {
    use XrefType::*;
    for order in [Endianness::Little, Endianness::Big] {
        for (word, target, width, kind) in [
            (0xf8500120, 0x2f00, 8, DataRead),   // LDUR X0, #-256
            (0xf80ff120, 0x30ff, 8, DataWrite),  // STUR X0, #255
            (0xb85ff120, 0x2fff, 4, DataRead),   // LDUR W0, #-1
            (0xb8003120, 0x3003, 4, DataWrite),  // STUR W0, #3
            (0x384ff120, 0x30ff, 1, DataRead),   // LDURB
            (0x38100120, 0x2f00, 1, DataWrite),  // STURB
            (0x78401120, 0x3001, 2, DataRead),   // LDURH
            (0x781fd120, 0x2ffd, 2, DataWrite),  // STURH
            (0x389ff120, 0x2fff, 1, DataRead),   // LDURSB X0
            (0x78dfd120, 0x2ffd, 2, DataRead),   // LDURSH W0
            (0xb89fc120, 0x2ffc, 4, DataRead),   // LDURSW X0
            (0x3c5fe129, 0x2ffe, 1, DataRead),   // B9
            (0x7c1ff129, 0x2fff, 2, DataWrite),  // H9
            (0xbc503129, 0x2f03, 4, DataRead),   // S9
            (0xfc0fd129, 0x30fd, 8, DataWrite),  // D9
            (0x3cc81129, 0x3081, 16, DataRead),  // Q9
            (0x3c901129, 0x2f01, 16, DataWrite), // Q9
            (0xf8400120, 0x3000, 8, DataRead),   // implicit zero
            (0xf81f8120, 0x2ff8, 8, DataWrite),  // STUR X0, #-8
        ] {
            let words = [0xd0ffffe9, word]; // negative ADRP at a page boundary
            let mut p = image(0x5ffc, &words, target, width, order);
            scan(&mut p);
            check(&p.xrefs, 0x6000, target, &[kind]);
            if width > 1 {
                let mut short = image(0x5ffc, &words, target, width - 1, order);
                scan(&mut short);
                assert!(short.xrefs.from_address_xrefs.is_empty());
            }
        }
        // Underflow below page zero must not resolve in a high mapping.
        let mut p = image(0x2000, &[0xd0ffffe9, 0xf8500120], u64::MAX - 255, 8, order);
        scan(&mut p);
        assert!(p.xrefs.from_address_xrefs.is_empty());
    }
}

#[test]
fn unscaled_transfers_track_sources_destinations_and_strings() {
    use XrefType::*;
    // STUR X9/W9, LDUR Q9 and STUR XZR preserve X9. Each final load
    // writes to X9 or its W alias, invalidating the following ADD.
    for (last, target) in [
        (0xf8488129, 0x3088),
        (0xb8484129, 0x3084),
        (0x38c80129, 0x3080),
    ] {
        let mut p = fixture(&[
            PAGE, 0xf8080129, 0xb8084129, 0x3cc81129, 0xf808813f, 0xf8480120, last, ADD, RET,
        ]);
        p.memory_map.write_data(0x3080, b"test\0").unwrap();
        p.strings.strings[0].address = 0x3080;
        scan(&mut p);
        assert_eq!(p.xrefs.from_address_xrefs.len(), 6);
        check(&p.xrefs, 0x1004, 0x3080, &[DataWrite]);
        check(&p.xrefs, 0x1008, 0x3084, &[DataWrite]);
        check(&p.xrefs, 0x100c, 0x3081, &[DataRead]);
        check(&p.xrefs, 0x1010, 0x3088, &[DataWrite]);
        check(&p.xrefs, 0x1014, 0x3080, &[DataRead, StringRef]);
        let kinds: &[XrefType] = if target == 0x3080 {
            &[DataRead, StringRef]
        } else {
            &[DataRead]
        };
        check(&p.xrefs, 0x1018, target, kinds);
        p.set_listing_kind(0x1000, 0x1004, ListingKind::Data)
            .unwrap();
        assert!(p.xrefs.to_address_xrefs.is_empty());
        p.undo().unwrap();
        check(&p.xrefs, 0x1004, 0x3080, &[DataWrite]);
        check(&p.xrefs, 0x1018, target, kinds);
    }
}

#[test]
fn unscaled_integer_accesses_keep_width_extension_and_symbol_annotations() {
    use re_core::il::hlil::AnnotationKind;

    for (word, target, expected) in [
        (0xf85f8120, 0x2ff8, "return *((uint64_t *)(counter));"),
        (0xf8080120, 0x3080, "*((uint64_t *)(counter)) = arg0;"),
        (0x38100120, 0x2f00, "*((uint8_t *)(counter)) = arg0;"),
        (0x78080120, 0x3080, "*((uint16_t *)(counter)) = arg0;"),
        (
            0x389ff120,
            0x2fff,
            "return (int8_t)*((uint8_t *)(counter));",
        ),
        (
            0x38dff120,
            0x2fff,
            "return (uint32_t)((int8_t)*((uint8_t *)(counter)));",
        ),
        (
            0xb89fc120,
            0x2ffc,
            "return (int32_t)*((uint32_t *)(counter));",
        ),
        (
            0x78dfd120,
            0x2ffd,
            "return (uint32_t)((int16_t)sleuthre_load_u16((uintptr_t)(counter)));",
        ),
        (
            0xf8481120,
            0x3081,
            "return sleuthre_load_u64((uintptr_t)(counter));",
        ),
        (
            0xf8081120,
            0x3081,
            "sleuthre_store_u64((uintptr_t)(counter), arg0);",
        ),
    ] {
        let mut p = image(
            0x1000,
            &[PAGE, word, RET],
            0x2f00,
            0x300,
            Endianness::Little,
        );
        p.symbols.push(Symbol {
            name: "counter".into(),
            address: target,
            size: 8,
            kind: SymbolKind::Object,
        });
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(code.text.contains(expected), "{}", code.text);
        assert!(code.annotations.iter().any(
            |a| matches!(a.kind,AnnotationKind::Global(addr) if addr==target)
                && code.text.get(a.start..a.end) == Some("counter")
        ));
        assert_eq!(
            code.text.contains("memcpy("),
            expected.contains("sleuthre_")
        );
    }
}

#[test]
fn unscaled_partial_loads_do_not_read_an_entire_declared_global() {
    use re_core::types::{PrimitiveType, TypeRef, VariableInfo, VariableLocation};

    for (word, expected) in [
        (0x38480120, "return *((uint8_t *)(&total));"),
        (0x78880120, "return (int16_t)*((uint16_t *)(&total));"),
        (0xf8480120, "return total;"),
    ] {
        let mut p = fixture(&[PAGE, word, RET]);
        p.types.global_variables.insert(
            0x3080,
            VariableInfo {
                name: "total".into(),
                type_ref: TypeRef::Primitive(PrimitiveType::U64),
                location: VariableLocation::Address(0x3080),
            },
        );
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(code.text.contains(expected), "{}", code.text);
    }
}

#[test]
fn added_base_keeps_navigation_and_distinct_memory_references() {
    use XrefType::*;
    // X9 still holds the page, X10 holds the string address. Loading into
    // X10 only invalidates the latter, after resolving the load itself.
    let mut p = fixture(&[
        PAGE,
        BASE,
        READ_SLOT,
        WRITE_COUNTER,
        0xf9400140,
        0xf9000140,
        0xf940054a,
        READ_SLOT,
        LOAD,
        RET,
    ]);
    let verify = |p: &Project| {
        assert_eq!(p.xrefs.from_address_xrefs.len(), 7);
        check(&p.xrefs, 0x1004, 0x3120, &[DataRead, StringRef]);
        check(&p.xrefs, 0x1008, 0x3128, &[DataRead]);
        check(&p.xrefs, 0x100c, 0x3130, &[DataWrite]);
        check(&p.xrefs, 0x1010, 0x3120, &[DataRead, StringRef]);
        check(&p.xrefs, 0x1014, 0x3120, &[DataWrite]);
        check(&p.xrefs, 0x1018, 0x3128, &[DataRead]);
        check(&p.xrefs, 0x1020, 0x3128, &[DataRead]);
    };
    verify(&p);
    scan(&mut p);
    verify(&p);
    p.set_listing_kind(0x1004, 0x1008, ListingKind::Data)
        .unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
    p.undo().unwrap();
    verify(&p);
    p.redo().unwrap();
    assert!(p.xrefs.to_address_xrefs.is_empty());
    p.undo().unwrap();

    let path = std::env::temp_dir().join(format!("base_{}.slre", uuid::Uuid::new_v4()));
    p.save_new(&path).unwrap();
    drop(p);
    let reopened = Project::read_snapshot(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    verify(&reopened);
}

#[test]
fn derived_bases_support_in_place_updates_and_multiple_uses() {
    use XrefType::*;
    let p = fixture(&[
        PAGE, 0x91048129, // add x9,x9,#0x120
        0xf9400520, 0xf9000920, // load at +8, store at +16
        0x9100212a, // add x10,x9,#8
        0x52800069, // mov w9,#3 leaves the copy intact
        0xf85f8140, // ldur x0,[x10,#-8]
        0xa97f8540, // ldp x0,x1,[x10,#-8]
        0xfd40054a, // ldr d10,[x10,#8]
        0xf900094a, // str x10,[x10,#16]
        0x9100214a, // add x10,x10,#8
        0xa9008540, // stp x0,x1,[x10,#8]
        RET,
    ]);
    check(&p.xrefs, 0x1008, 0x3128, &[DataRead]);
    check(&p.xrefs, 0x100c, 0x3130, &[DataWrite]);
    check(&p.xrefs, 0x1010, 0x3128, &[DataRead]);
    check(&p.xrefs, 0x1018, 0x3120, &[DataRead, StringRef]);
    check_targets(
        &p.xrefs,
        0x101c,
        &[(0x3120, DataRead), (0x3120, StringRef), (0x3128, DataRead)],
    );
    check(&p.xrefs, 0x1020, 0x3130, &[DataRead]);
    check(&p.xrefs, 0x1024, 0x3138, &[DataWrite]);
    check(&p.xrefs, 0x1028, 0x3130, &[DataRead]);
    check_targets(
        &p.xrefs,
        0x102c,
        &[(0x3138, DataWrite), (0x3140, DataWrite)],
    );
}

#[test]
fn derived_bases_respect_joins_clobbers_and_boundaries() {
    use re_core::project::FunctionChange;
    for clobber in [
        0x5280006a, // mov w10,#3
        0x1104812a, // add w10,w9,#0x120
        0x8b02012a, // add x10,x9,x2
        0x9104810a, // add x10,x8,#0x120, unknown source
        0xb940094a, // ldr w10,[x10,#8]
        0xf8408540, // ldr x0,[x10],#8
        0xd63f0020, // blr x1
    ] {
        let p = fixture(&[PAGE, BASE, clobber, WRITE_COUNTER, RET]);
        assert!(
            !p.xrefs.from_address_xrefs.contains_key(&0x100c),
            "{clobber:x}"
        );
    }
    for words in [
        [0x54000040, PAGE, BASE, READ_SLOT], // branch into ADD
        [PAGE, BASE, READ_SLOT, 0x17fffffe], // back edge to ADD
    ] {
        let p = fixture(&words);
        assert!(
            p.xrefs
                .from_address_xrefs
                .values()
                .flatten()
                .all(|x| x.xref_type == XrefType::Jump)
        );
    }
    // A branch directly into LDR leaves the earlier ADD reference valid.
    let p = fixture(&[0x54000060, PAGE, BASE, READ_SLOT]);
    check(
        &p.xrefs,
        0x1008,
        0x3120,
        &[XrefType::DataRead, XrefType::StringRef],
    );
    assert!(!p.xrefs.from_address_xrefs.contains_key(&0x100c));
    let p = fixture(&[PAGE, BASE, READ_SLOT, 0x17ffffff]); // back edge to LDR
    check(
        &p.xrefs,
        0x1004,
        0x3120,
        &[XrefType::DataRead, XrefType::StringRef],
    );
    assert!(!p.xrefs.from_address_xrefs.contains_key(&0x1008));
    let p = fixture(&[PAGE, 0x9104813f, 0xf94007e0, RET]); // ADD SP then LDR from SP
    assert!(!p.xrefs.from_address_xrefs.contains_key(&0x1008));
    let mut p = fixture(&[PAGE, BASE, READ_SLOT, RET]);
    p.edit_function(0x1000, FunctionChange::Split(0x1008))
        .unwrap();
    assert!(!p.xrefs.from_address_xrefs.contains_key(&0x1008));
    p.undo().unwrap();
    check(&p.xrefs, 0x1008, 0x3128, &[XrefType::DataRead]);
}

#[test]
fn derived_base_can_be_unmapped_but_must_not_wrap() {
    for order in [Endianness::Little, Endianness::Big] {
        // Negative page displacement, shifted ADD, then a scaled load.
        // Only the final transfer is mapped.
        let words = [0xd0ffffe9, 0x9140052a, 0xf9409940];
        let mut p = image(0x5ffc, &words, 0x4130, 8, order);
        scan(&mut p);
        assert_eq!(p.xrefs.from_address_xrefs.len(), 1);
        check(&p.xrefs, 0x6004, 0x4130, &[XrefType::DataRead]);
        let mut short = image(0x5ffc, &words, 0x4130, 7, order);
        scan(&mut short);
        assert!(short.xrefs.from_address_xrefs.is_empty());

        // Overflow either at ADD or when applying the final load offset.
        for (add, target) in [(0x9140052a, 8), (0x913ffd2a, 7)] {
            let mut p = image(u64::MAX - 0x2fff, &[PAGE, add, READ_SLOT], target, 8, order);
            scan(&mut p);
            assert!(p.xrefs.from_address_xrefs.is_empty());
        }
    }
}

#[test]
fn decompiled_addresses_respect_the_destination_width() {
    use re_core::il::hlil::AnnotationKind;

    let pc = 0x1_0000_1000;
    for (operation, load, expected) in [
        (BASE, READ_SLOT, 0x1_0000_3128),
        (0x1104812a, READ_SLOT, 0x3128), // ADD W10,W9,#0x120
        // Subtract 8, then load at offset 0x130 from the previous page.
        (0xd100212a, 0xf9409940, 0x1_0000_3128), // SUB X10,X9,#8
        (0x5100212a, 0xf9409940, 0x3128),        // SUB W10,W9,#8
        (COPY, COPIED_LOAD, 0x1_0000_3128),
        (0x2a0903ea, COPIED_LOAD, 0x3128), // MOV W10,W9
    ] {
        let mut p = image(
            pc,
            &[PAGE, operation, load, RET],
            0x1_0000_3000,
            0x200,
            Endianness::Little,
        );
        for (address, name) in [(0x1_0000_3128, "wide"), (0x3128, "narrow")] {
            p.symbols.push(Symbol {
                name: name.into(),
                address,
                size: 8,
                kind: SymbolKind::Object,
            });
        }
        scan(&mut p);
        if expected > u32::MAX as u64 {
            check(&p.xrefs, pc + 8, expected, &[XrefType::DataRead]);
        } else {
            assert!(p.xrefs.from_address_xrefs.is_empty());
        }
        let code = p.decompile_at(&p.disassembler().unwrap(), pc).unwrap();
        assert!(
            code.annotations
                .iter()
                .any(|a| matches!(a.kind,AnnotationKind::Global(address) if address==expected)),
            "{}",
            code.text
        );
    }
}

#[test]
fn copies_before_and_after_add_keep_independent_addresses() {
    use XrefType::*;
    // Copy the page into X10, replace X9, then add 0x120 to X10.
    // Copying that result into X11 keeps it live when X10 is overwritten.
    let mut p = fixture(&[
        PAGE,
        COPY,
        0x52800069,
        COPIED_LOAD,
        0x9104814a,
        COPY_AGAIN,
        0x5280006a,
        0xf9400560,
        0xf9000960,
        RET,
    ]);
    let verify = |p: &Project| {
        assert_eq!(p.xrefs.from_address_xrefs.len(), 4);
        check(&p.xrefs, 0x100c, 0x3128, &[DataRead]);
        check(&p.xrefs, 0x1010, 0x3120, &[DataRead, StringRef]);
        check(&p.xrefs, 0x101c, 0x3128, &[DataRead]);
        check(&p.xrefs, 0x1020, 0x3130, &[DataWrite]);
    };
    verify(&p);
    scan(&mut p);
    verify(&p);
    p.set_listing_kind(0x1014, 0x1018, ListingKind::Data)
        .unwrap();
    assert_eq!(p.xrefs.from_address_xrefs.len(), 2);
    assert!(!p.xrefs.to_address_xrefs.contains_key(&0x3130));
    p.undo().unwrap();
    verify(&p);
    p.redo().unwrap();
    assert_eq!(p.xrefs.from_address_xrefs.len(), 2);
}

#[test]
fn register_copies_keep_the_original_page_and_create_no_reference() {
    use XrefType::*;
    for order in [Endianness::Little, Endianness::Big] {
        // Negative ADRP at the end of a page. An X self-copy and vector
        // move to V10 preserve X10. Loading W10 kills only that copy.
        let mut p = image(
            0x5ffc,
            &[
                0xd0ffffe9,
                COPY,
                0xaa0a03ea,
                0x4ea91d2a,
                0xf9011940,
                0xb940094a,
                COPIED_LOAD,
                LOAD,
                RET,
            ],
            0x3000,
            0x300,
            order,
        );
        scan(&mut p);
        assert_eq!(p.xrefs.from_address_xrefs.len(), 3);
        check(&p.xrefs, 0x600c, 0x3230, &[DataWrite]);
        check(&p.xrefs, 0x6010, 0x3008, &[DataRead]);
        check(&p.xrefs, 0x6018, 0x3128, &[DataRead]);
    }

    let p = fixture(&[PAGE, 0x91048129, COPY, 0xf9400140, 0xf9000140, RET]);
    assert_eq!(p.xrefs.from_address_xrefs.len(), 3);
    check(&p.xrefs, 0x1004, 0x3120, &[DataRead, StringRef]);
    check(&p.xrefs, 0x100c, 0x3120, &[DataRead, StringRef]);
    check(&p.xrefs, 0x1010, 0x3120, &[DataWrite]);
}

#[test]
fn byte_operations_on_v9_preserve_the_page_in_x9() {
    for order in [Endianness::Little, Endianness::Big] {
        for word in [
            0x4e221c29, // and v9.16b,v1.16b,v2.16b
            0x0e621c29, // bic v9.8b,v1.8b,v2.8b
            0x4ea21c29, // orr v9.16b,v1.16b,v2.16b
            0x0ee21c29, // orn v9.8b,v1.8b,v2.8b
            0x6e221c29, // eor v9.16b,v1.16b,v2.16b
            0x2e621c29, // bsl v9.8b,v1.8b,v2.8b
            0x6ea21c29, // bit v9.16b,v1.16b,v2.16b
            0x2ee21c29, // bif v9.8b,v1.8b,v2.8b
            0x6e205829, // not v9.16b,v1.16b
            0x2e205829, // mvn v9.8b,v1.8b
            0x0e228429, // add v9.8b,v1.8b,v2.8b
            0x2e228429, // sub v9.8b,v1.8b,v2.8b
            0x4e228429, // add v9.16b,v1.16b,v2.16b
            0x6e228429, // sub v9.16b,v1.16b,v2.16b
            0x0e229c29, // mul v9.8b,v1.8b,v2.8b
            0x4e229c29, // mul v9.16b,v1.16b,v2.16b
            0x2e20b829, // neg v9.8b,v1.8b
            0x6e20b829, // neg v9.16b,v1.16b
            0x0e229429, // mla v9.8b,v1.8b,v2.8b
            0x4e229429, // mla v9.16b,v1.16b,v2.16b
            0x2e229429, // mls v9.8b,v1.8b,v2.8b
            0x6e229429, // mls v9.16b,v1.16b,v2.16b
            0x0e226c29, // smin v9.8b,v1.8b,v2.8b
            0x2e226c29, // umin v9.8b,v1.8b,v2.8b
            0x0e226429, // smax v9.8b,v1.8b,v2.8b
            0x2e226429, // umax v9.8b,v1.8b,v2.8b
            0x4e226c29, // smin v9.16b,v1.16b,v2.16b
            0x6e226c29, // umin v9.16b,v1.16b,v2.16b
            0x4e226429, // smax v9.16b,v1.16b,v2.16b
            0x6e226429, // umax v9.16b,v1.16b,v2.16b
            0x2e228c29, // cmeq v9.8b,v1.8b,v2.8b
            0x4e223429, // cmgt v9.16b,v1.16b,v2.16b
            0x0e223c29, // cmge v9.8b,v1.8b,v2.8b
            0x6e223429, // cmhi v9.16b,v1.16b,v2.16b
            0x2e223c29, // cmhs v9.8b,v1.8b,v2.8b
            0x4e209829, // cmeq v9.16b,v1.16b,#0
            0x0e208829, // cmgt v9.8b,v1.8b,#0
            0x6e208829, // cmge v9.16b,v1.16b,#0
            0x0e20a829, // cmlt v9.8b,v1.8b,#0
            0x6e209829, // cmle v9.16b,v1.16b,#0
        ] {
            let mut p = image(0x1000, &[PAGE, word, LOAD, RET], 0x3000, 0x200, order);
            scan(&mut p);
            assert_eq!(p.xrefs.from_address_xrefs.len(), 1);
            check(&p.xrefs, 0x1008, 0x3128, &[XrefType::DataRead]);
        }
        // Scalar arithmetic overwrites the tracked page.
        for word in [
            0xca020029, // eor x9,x1,x2
            0x8b020029, // add x9,x1,x2
            0xcb020029, // sub x9,x1,x2
            0x9b027c29, // mul x9,x1,x2
            0xcb0103e9, // neg x9,x1
        ] {
            let mut p = image(0x1000, &[PAGE, word, LOAD, RET], 0x3000, 0x200, order);
            scan(&mut p);
            assert!(p.xrefs.from_address_xrefs.is_empty());
        }
    }
}

#[test]
fn only_full_width_register_moves_propagate_a_page() {
    for overwrite in [
        0x2a0903ea, // mov w10,w9
        0x2a0a03ea, // mov w10,w10
        0xaa1f03ea, // mov x10,xzr
        0xaa0803ea, // mov x10,x8 (unknown)
        0xd280240a, // mov x10,#0x120
        0x910003ea, // mov x10,sp
        0xaa0907ea, // orr x10,xzr,x9,lsl #1
        0xaa08012a, // orr x10,x9,x8
    ] {
        let p = fixture(&[PAGE, COPY, overwrite, COPIED_LOAD, LOAD, RET]);
        assert_eq!(p.xrefs.from_address_xrefs.len(), 1, "{overwrite:x}");
        check(&p.xrefs, 0x1010, 0x3128, &[XrefType::DataRead]);
    }
    for discard in [0xaa0903ff, 0x9100013f] {
        // mov xzr,x9 or mov sp,x9
        let p = fixture(&[PAGE, discard, 0xf94007e0, RET]); // ldr x0,[sp,#8]
        assert!(p.xrefs.from_address_xrefs.is_empty());
    }
}

#[test]
fn copies_cannot_bypass_branch_or_function_boundaries() {
    use re_core::project::FunctionChange;
    for words in [
        vec![0x54000040, PAGE, COPY, COPIED_LOAD], // branch into MOV
        vec![0x54000060, PAGE, COPY, COPIED_LOAD], // branch into load
        vec![PAGE, COPY, COPY_AGAIN, 0xf9409560, 0x17fffffd], // back edge to first MOV
        vec![PAGE, COPY, 0xd63f0020, COPIED_LOAD], // indirect call
    ] {
        let p = fixture(&words);
        assert!(
            !p.xrefs.to_address_xrefs.contains_key(&0x3128),
            "{words:x?}"
        );
    }
    let mut p = fixture(&[PAGE, COPY, COPIED_LOAD, RET]);
    p.edit_function(0x1000, FunctionChange::Split(0x1008))
        .unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
    p.undo().unwrap();
    check(&p.xrefs, 0x1008, 0x3128, &[XrefType::DataRead]);
}

#[test]
fn a_word_copy_truncates_a_derived_address_before_further_copies() {
    // At a high PC the ADD produces 0x1_0000_3120. MOV W10,W9 clears
    // the upper half before MOV X11,X10 and the final LDR at offset 8.
    let pc = 0x1_0000_1000;
    let mut p = image(
        pc,
        &[PAGE, 0x91048129, 0x2a0903ea, COPY_AGAIN, 0xf9400560, RET],
        0x1_0000_3000,
        0x200,
        Endianness::Little,
    );
    scan(&mut p);
    check(&p.xrefs, pc + 4, 0x1_0000_3120, &[XrefType::DataRead]);
    assert_eq!(p.xrefs.from_address_xrefs.len(), 1);
    let code = p.decompile_at(&p.disassembler().unwrap(), pc).unwrap();
    assert!(
        code.text.contains("return *((uint64_t *)(0x3128));"),
        "{}",
        code.text
    );
}

#[test]
fn subtraction_reaches_the_previous_page_and_survives_listing_edits() {
    use XrefType::*;
    let mut p = fixture(&[NEXT_PAGE, SUB, READ_SLOT, WRITE_COUNTER, RET]);
    let verify = |p: &Project| {
        assert_eq!(p.xrefs.from_address_xrefs.len(), 3);
        check(&p.xrefs, 0x1004, 0x3120, &[DataRead, StringRef]);
        check(&p.xrefs, 0x1008, 0x3128, &[DataRead]);
        check(&p.xrefs, 0x100c, 0x3130, &[DataWrite]);
    };
    verify(&p);
    scan(&mut p);
    verify(&p);
    p.set_listing_kind(0x1004, 0x1008, ListingKind::Data)
        .unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
    assert!(p.xrefs.to_address_xrefs.is_empty());
    p.undo().unwrap();
    verify(&p);
    p.redo().unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
}

#[test]
fn shifted_subtraction_preserves_the_page_through_copies_and_updates() {
    use XrefType::*;
    for order in [Endianness::Little, Endianness::Big] {
        let words = [
            NEXT_PAGE, COPY, 0xd140054a, // sub x10,x10,#1,lsl #12
            0x9104c14a, // add x10,x10,#0x130
            COPY_AGAIN, 0xd100414a, // sub x10,x10,#16
            READ_SLOT, 0xf9000160, // str x0,[x11]
            SUB,        // original X9 is still 0x4000
            RET,
        ];
        // Only 0x3120 through 0x3137 are mapped. The SUB to 0x3000 still supplies the ADD.
        let mut p = image(0x1000, &words, 0x3120, 24, order);
        scan(&mut p);
        assert_eq!(p.xrefs.from_address_xrefs.len(), 5);
        check(&p.xrefs, 0x100c, 0x3130, &[DataRead]);
        check(&p.xrefs, 0x1014, 0x3120, &[DataRead]);
        check(&p.xrefs, 0x1018, 0x3128, &[DataRead]);
        check(&p.xrefs, 0x101c, 0x3130, &[DataWrite]);
        check(&p.xrefs, 0x1020, 0x3120, &[DataRead]);
    }
}

#[test]
fn subtraction_rejects_underflow_even_if_a_later_add_would_wrap_back() {
    // 0x3000 - 0x4000 must invalidate X10 even though adding 0x4000
    // would otherwise bring the address back into mapped memory.
    for base in [0x3000, u64::MAX - 0xfff] {
        let mut p = image(
            0x1000,
            &[
                PAGE, COPY, 0xd140112a, READ_SLOT, 0x9140114a, READ_SLOT, RET,
            ],
            base,
            16,
            Endianness::Little,
        );
        scan(&mut p);
        assert!(p.xrefs.from_address_xrefs.is_empty());
    }
    // Subtracting exactly the page address can legitimately reach zero.
    let mut p = image(
        0x1000,
        &[PAGE, 0xd1400d2a, READ_SLOT, RET],
        0,
        16,
        Endianness::Little,
    );
    scan(&mut p);
    check(&p.xrefs, 0x1004, 0, &[XrefType::DataRead]);
    check(&p.xrefs, 0x1008, 8, &[XrefType::DataRead]);
}

#[test]
fn subtraction_requires_a_known_base_and_unflagged_64_bit_immediate_form() {
    for overwrite in [
        0x513b812a, // sub w10,w9,#0xee0
        0xf13b812a, // subs x10,x9,#0xee0
        0xcb02012a, // sub x10,x9,x2
        0xd13b810a, // sub x10,x8,#0xee0 (unknown source)
        0xd13b83ea, // sub x10,sp,#0xee0
    ] {
        let p = fixture(&[NEXT_PAGE, SUB, overwrite, READ_SLOT, RET]);
        assert_eq!(p.xrefs.from_address_xrefs.len(), 1, "{overwrite:x}");
        check(
            &p.xrefs,
            0x1004,
            0x3120,
            &[XrefType::DataRead, XrefType::StringRef],
        );
    }
    for words in [
        [0x54000040, NEXT_PAGE, SUB, READ_SLOT], // branch into SUB
        [NEXT_PAGE, SUB, READ_SLOT, 0x17fffffe], // back edge to SUB
    ] {
        let p = fixture(&words);
        assert!(
            p.xrefs
                .from_address_xrefs
                .values()
                .flatten()
                .all(|x| x.xref_type == XrefType::Jump)
        );
    }
}

#[test]
fn adr_tracks_exact_addresses_through_copies_and_arithmetic() {
    use XrefType::*;
    let mut p = fixture(&[
        ADR, COPY, 0x9100414a, // add x10,x10,#16
        0xd100214a, // sub x10,x10,#8
        0xf9000540, // str x0,[x10,#8]
        0xa9408121, // ldp x1,x0,[x9,#8]
        0xf9400129, // ldr x9,[x9] overwrites only the original
        0xf9400129, READ_SLOT, RET,
    ]);
    let verify = |p: &Project| {
        assert_eq!(p.xrefs.from_address_xrefs.len(), 7);
        check(&p.xrefs, 0x1000, 0x3120, &[DataRead, StringRef]);
        check(&p.xrefs, 0x1008, 0x3130, &[DataRead]);
        check(&p.xrefs, 0x100c, 0x3128, &[DataRead]);
        check(&p.xrefs, 0x1010, 0x3130, &[DataWrite]);
        check_targets(&p.xrefs, 0x1014, &[(0x3128, DataRead), (0x3130, DataRead)]);
        check(&p.xrefs, 0x1018, 0x3120, &[DataRead, StringRef]);
        check(&p.xrefs, 0x1020, 0x3130, &[DataRead]);
    };
    verify(&p);
    scan(&mut p);
    verify(&p);
    let mut strings = XrefManager::new();
    for _ in 0..2 {
        strings
            .scan_string_xrefs(
                &p.memory_map,
                &p.disassembler().unwrap(),
                &p.functions,
                &p.strings.strings,
            )
            .unwrap();
    }
    assert_eq!(strings.from_address_xrefs.len(), 2);
    for site in [0x1000, 0x1018] {
        check(&strings, site, 0x3120, &[StringRef]);
    }
    p.set_listing_kind(0x1000, 0x1004, ListingKind::Data)
        .unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
    assert!(p.xrefs.to_address_xrefs.is_empty());
    p.undo().unwrap();
    verify(&p);
    p.redo().unwrap();
    assert!(p.xrefs.from_address_xrefs.is_empty());
}

#[test]
fn adr_uses_signed_byte_offsets_from_the_instruction_pc() {
    use XrefType::*;
    for order in [Endianness::Little, Endianness::Big] {
        for (pc, word, target) in [
            (0x5ffc, 0x30fe8929, 0x3121),               // -0x2edb
            (0x10_0120, 0x10800009, 0x120),             // -2^20
            (0x1_0000_1004, 0x707fffe9, 0x1_0010_1003), // 2^20 - 1
        ] {
            let mut p = image(
                pc,
                &[word, 0xb85ff120, 0xb81ff120, RET],
                target - 1,
                4,
                order,
            );
            scan(&mut p);
            check(&p.xrefs, pc, target, &[DataRead]);
            check(&p.xrefs, pc + 4, target - 1, &[DataRead]);
            check(&p.xrefs, pc + 8, target - 1, &[DataWrite]);
        }
    }
}

#[test]
fn adr_validates_the_address_and_each_transfer_independently() {
    // ADR points outside the segment. LDUR X0,[X9,#-8] needs all eight bytes.
    for size in [7, 8] {
        let mut p = image(
            0x1000,
            &[0x10010949, 0xf85f8120, RET],
            0x3120,
            size,
            Endianness::Little,
        );
        scan(&mut p);
        if size == 8 {
            assert_eq!(p.xrefs.from_address_xrefs.len(), 1);
            check(&p.xrefs, 0x1004, 0x3120, &[XrefType::DataRead]);
        } else {
            assert!(p.xrefs.from_address_xrefs.is_empty());
        }
    }
    for (pc, word, wrapped) in [
        (0x1000, 0x10ff0009, u64::MAX - 0xfff), // -0x2000
        (u64::MAX - 0xfff, 0x10008009, 0),      // +0x1000
    ] {
        let mut p = image(
            pc,
            &[word, COPY, READ_SLOT, RET],
            wrapped,
            16,
            Endianness::Little,
        );
        scan(&mut p);
        assert!(p.xrefs.from_address_xrefs.is_empty());
    }
    let p = fixture(&[0x1001091f, 0xf94007e0, RET]); // ADR XZR, then load via SP
    assert!(p.xrefs.from_address_xrefs.is_empty());
}

#[test]
fn a_branch_can_bypass_an_adr_use_but_never_the_direct_reference() {
    use XrefType::*;
    // The branch jumps over ADR to MOV. The direct address remains valid.
    let p = fixture(&[0x54000040, 0x100108e9, COPY, READ_SLOT, RET]);
    assert_eq!(p.xrefs.from_address_xrefs.len(), 2);
    check(&p.xrefs, 0x1000, 0x1008, &[Jump]);
    check(&p.xrefs, 0x1004, 0x3120, &[DataRead, StringRef]);
    // A branch back to the ADR itself re-establishes the base.
    let p = fixture(&[ADR, COPY, READ_SLOT, 0x17fffffd]);
    check(&p.xrefs, 0x1000, 0x3120, &[DataRead, StringRef]);
    check(&p.xrefs, 0x1008, 0x3128, &[DataRead]);
    check(&p.xrefs, 0x100c, 0x1000, &[Jump]);
}

#[test]
fn adr_replaces_an_existing_page_and_stops_at_function_boundaries() {
    use re_core::il::hlil::AnnotationKind;
    use re_core::project::FunctionChange;

    let mut p = fixture(&[PAGE, 0x100108e9, COPY, READ_SLOT, RET]);
    check(
        &p.xrefs,
        0x1004,
        0x3120,
        &[XrefType::DataRead, XrefType::StringRef],
    );
    check(&p.xrefs, 0x100c, 0x3128, &[XrefType::DataRead]);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.text.contains("return *((uint64_t *)(external_item));"),
        "{}",
        code.text
    );
    assert!(
        code.annotations
            .iter()
            .any(|a| matches!(a.kind, AnnotationKind::Global(0x3128)))
    );

    p.edit_function(0x1000, FunctionChange::Split(0x1008))
        .unwrap();
    assert_eq!(p.xrefs.from_address_xrefs.len(), 1);
    check(
        &p.xrefs,
        0x1004,
        0x3120,
        &[XrefType::DataRead, XrefType::StringRef],
    );
    p.undo().unwrap();
    check(&p.xrefs, 0x100c, 0x3128, &[XrefType::DataRead]);
}

#[test]
fn literal_loads_require_the_full_pool_entry_in_both_byte_orders() {
    for order in [Endianness::Little, Endianness::Big] {
        for (word, size) in [
            (0x18010980, 4),  // ldr w0
            (0x58010980, 8),  // ldr x0
            (0x98010980, 4),  // ldrsw x0
            (0x1c010980, 4),  // ldr s0
            (0x5c010980, 8),  // ldr d0
            (0x9c010980, 16), // ldr q0
            (0x5801099f, 8),  // ldr xzr still reads memory
        ] {
            let mut p = image(0x1000, &[word, RET], 0x3130, size, order);
            scan(&mut p);
            check(&p.xrefs, 0x1000, 0x3130, &[XrefType::DataRead]);
            let mut short = image(0x1000, &[word, RET], 0x3130, size - 1, order);
            scan(&mut short);
            assert!(short.xrefs.from_address_xrefs.is_empty(), "{word:x}");
        }
    }
    let p = fixture(&[0xd8010980, RET]); // PRFM is a prefetch hint
    assert!(p.xrefs.from_address_xrefs.is_empty());
}

#[test]
fn literal_offsets_are_signed_words_relative_to_the_load() {
    for (pc, word, target) in [
        (0x5ffc, 0x58fe8960, 0x3128),
        (0x10_0120, 0x58800000, 0x120),             // -2^20 bytes
        (0x1_0000_1004, 0x587fffe0, 0x1_0010_1000), // 2^20 - 4 bytes
    ] {
        let mut p = image(pc, &[word, RET], target, 8, Endianness::Little);
        scan(&mut p);
        check(&p.xrefs, pc, target, &[XrefType::DataRead]);
    }
    for (pc, word, wrapped) in [
        (0x1000, 0x18ff0000, u64::MAX - 0xfff),
        (u64::MAX - 0xfff, 0x18008000, 0),
    ] {
        let mut p = image(pc, &[word, RET], wrapped, 4, Endianness::Little);
        scan(&mut p);
        assert!(p.xrefs.from_address_xrefs.is_empty());
    }
    let p = fixture(&[0x18000000, RET]); // offset zero reads the instruction itself
    check(&p.xrefs, 0x1000, 0x1000, &[XrefType::DataRead]);
}

#[test]
fn literal_loads_clobber_only_the_integer_destination() {
    use XrefType::*;
    for (word, preserves_x9) in [
        (0x180108e9, false), // w9
        (0x580108e9, false), // x9
        (0x980108e9, false), // ldrsw x9
        (0x1c0108e9, true),  // s9
        (0x5c0108e9, true),  // d9
        (0x9c0108e9, true),  // q9
        (0x580108ea, true),  // x10
    ] {
        let p = fixture(&[PAGE, word, LOAD, RET]);
        check(&p.xrefs, 0x1004, 0x3120, &[DataRead, StringRef]);
        if preserves_x9 {
            check(&p.xrefs, 0x1008, 0x3128, &[DataRead]);
        } else {
            assert!(!p.xrefs.from_address_xrefs.contains_key(&0x1008));
        }
    }
    // Even an unmapped literal overwrites the destination.
    let p = fixture(&[PAGE, 0x58002009, LOAD, RET]);
    assert!(p.xrefs.from_address_xrefs.is_empty());
}

#[test]
fn literal_references_survive_branch_targets_rescans_and_listing_edits() {
    use XrefType::*;
    let mut p = fixture(&[0x54000020, 0x580108e0, 0x58010900, 0x58010920, RET]);
    let verify = |p: &Project| {
        assert_eq!(p.xrefs.from_address_xrefs.len(), 4);
        check(&p.xrefs, 0x1000, 0x1004, &[Jump]);
        check(&p.xrefs, 0x1004, 0x3120, &[DataRead, StringRef]);
        check(&p.xrefs, 0x1008, 0x3128, &[DataRead]);
        check(&p.xrefs, 0x100c, 0x3130, &[DataRead]);
    };
    verify(&p);
    scan(&mut p);
    verify(&p);
    p.set_listing_kind(0x1004, 0x1008, ListingKind::Data)
        .unwrap();
    assert!(!p.xrefs.to_address_xrefs.contains_key(&0x3120));
    check(&p.xrefs, 0x1008, 0x3128, &[DataRead]);
    p.undo().unwrap();
    verify(&p);
    p.redo().unwrap();
    assert!(!p.xrefs.from_address_xrefs.contains_key(&0x1004));
}

fn analyze_transfers(p: &mut Project) {
    use re_core::analysis::pipeline::{AnalysisConfig, reanalyze_with_cancellation};
    let config = AnalysisConfig {
        discover_functions: false,
        recursive_descent: false,
        run_analysis_passes: false,
        ..Default::default()
    };
    reanalyze_with_cancellation(p, &config, None, |_| {}).unwrap();
}

#[test]
fn literal_loads_preserve_integer_width_and_scalar_precision() {
    use re_core::il::hlil::AnnotationKind;
    for (word, expected) in [
        (0x18010980, "return *((uint32_t *)(counter));"),
        (0x58010980, "return *((uint64_t *)(counter));"),
        (0x98010980, "return (int32_t)*((uint32_t *)(counter));"),
        (
            0x1c010980,
            "return sleuthre_f32_from_bits(*((uint32_t *)(counter)));",
        ),
        (
            0x5c010980,
            "return sleuthre_f64_from_bits(*((uint64_t *)(counter)));",
        ),
    ] {
        let mut p = fixture(&[word, RET]);
        analyze_transfers(&mut p);
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(code.text.contains(expected), "{word:x} {}", code.text);
        assert!(
            code.annotations
                .iter()
                .any(|a| matches!(a.kind, AnnotationKind::Global(0x3130)))
        );
    }
}

#[test]
fn a_declared_floating_literal_is_already_typed() {
    use re_core::types::{PrimitiveType, TypeRef, VariableInfo, VariableLocation};

    for (word, ty) in [
        (0x1c010980, PrimitiveType::F32),
        (0x5c010980, PrimitiveType::F64),
    ] {
        let mut p = fixture(&[word, RET]);
        p.types.global_variables.insert(
            0x3130,
            VariableInfo {
                name: "factor".into(),
                type_ref: TypeRef::Primitive(ty),
                location: VariableLocation::Address(0x3130),
            },
        );
        analyze_transfers(&mut p);
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(code.text.contains("return factor;"), "{}", code.text);
    }
}

#[test]
fn vector_literal_and_indirect_loads_return_all_sixteen_bytes() {
    use re_core::il::hlil::AnnotationKind;

    for (words, address) in [
        (vec![0x9c010980, RET], "counter"),       // ldr q0, literal
        (vec![PAGE, 0x3dc04d20, RET], "counter"), // ldr q0,[x9,#0x130]
        (vec![0x3dc00400, RET], "arg0 + 0x10"),   // ldr q0,[x0,#16]
    ] {
        let mut p = fixture(&words);
        analyze_transfers(&mut p);
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(
            code.text.contains("sleuthre_vec128 example("),
            "{}",
            code.text
        );
        assert!(
            code.text.contains(&format!(
                "return sleuthre_load_v128((uintptr_t)({address}));"
            )),
            "{}",
            code.text
        );
        assert!(
            code.text
                .contains("memcpy(&value, (const void *)addr, sizeof(value));")
        );
        if address == "counter" {
            assert!(code.annotations.iter().any(|a| matches!(
                a.kind,
                AnnotationKind::Global(0x3130)
            ) && code.text.get(a.start..a.end)
                == Some("counter")));
        }
    }
}

#[test]
fn vector_stores_keep_vector_inputs_and_temporaries() {
    let mut p = fixture(&[0x3d800000, RET]); // str q0,[x0]
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.text
            .contains("void example(int64_t arg0, sleuthre_vec128 q0)"),
        "{}",
        code.text
    );
    assert!(
        code.text
            .contains("sleuthre_store_v128((uintptr_t)(arg0), q0);")
    );
    assert!(
        code.text
            .contains("memcpy((void *)addr, &value, sizeof(value));")
    );

    for (words, copies) in [
        (vec![0x3dc0001f, 0x3d80003f, RET], 1),      // q31
        (vec![0x3cc10400, 0x3c810420, RET], 1),      // post-indexed q0
        (vec![0xad400801, 0xad000821, RET], 2),      // paired q1, q2
        (vec![ADR, 0x3cdff123, 0x3c801123, RET], 1), // overlapping unaligned addresses
    ] {
        let mut p = fixture(&words);
        analyze_transfers(&mut p);
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(code.text.contains("void example("), "{}", code.text);
        assert_eq!(
            code.text.matches("sleuthre_vec128 q").count(),
            copies,
            "{}",
            code.text
        );
        assert_eq!(
            code.text.matches("sleuthre_load_v128((uintptr_t)").count(),
            copies
        );
        assert_eq!(
            code.text.matches("sleuthre_store_v128((uintptr_t)").count(),
            copies
        );
        assert!(!code.text.contains("->field_"));
    }
}

#[test]
fn vector_copies_use_addresses_of_declared_globals() {
    use re_core::types::{PrimitiveType, TypeRef, VariableInfo, VariableLocation};
    let mut p = fixture(&[PAGE, 0x3dc04921, 0x3d804d21, RET]);
    for (address, name) in [(0x3120, "src_bytes"), (0x3130, "dst_bytes")] {
        p.types.global_variables.insert(
            address,
            VariableInfo {
                name: name.into(),
                type_ref: TypeRef::Array {
                    element: Box::new(TypeRef::Primitive(PrimitiveType::U8)),
                    count: 16,
                },
                location: VariableLocation::Address(address),
            },
        );
    }
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.text
            .contains("q1 = sleuthre_load_v128((uintptr_t)(&src_bytes));"),
        "{}",
        code.text
    );
    assert!(
        code.text
            .contains("sleuthre_store_v128((uintptr_t)(&dst_bytes), q1);"),
        "{}",
        code.text
    );
}

#[test]
fn vector_spill_and_reload_keep_a_full_width_stack_slot() {
    // sub sp,sp,#32; str q0,[sp,#16]; ldr q0,[sp,#16]; add sp,sp,#32; ret
    let mut p = fixture(&[0xd10083ff, 0x3d8007e0, 0x3dc007e0, 0x910083ff, RET]);
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.text
            .contains("sleuthre_vec128 example(sleuthre_vec128 q0)"),
        "{}",
        code.text
    );
    assert!(code.text.contains("sleuthre_vec128 var_s10;"));
    assert!(code.text.contains("var_s10 = q0;"));
    assert!(code.text.contains("return var_s10;"));
}

#[test]
fn vector_copy_chain_preserves_full_width_loads_stores_and_origins() {
    use re_core::il::hlil::AnnotationKind;

    // Copy Q1 via Q31 to Q2. Neither MOV reads the pool a second time.
    let mut p = fixture(&[
        PAGE, 0x3dc04921, // ldr q1,[x9,#0x120]
        0x4ea11c3f, // mov v31.16b,v1.16b
        0x4ebf1fe2, // mov v2.16b,v31.16b
        0x3d804d22, // str q2,[x9,#0x130]
        RET,
    ]);
    analyze_transfers(&mut p);
    check(&p.xrefs, 0x1010, 0x3130, &[XrefType::DataWrite]);
    for site in [0x1008, 0x100c] {
        assert!(!p.xrefs.from_address_xrefs.contains_key(&site));
    }
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert_eq!(
        code.text.matches("sleuthre_load_v128((uintptr_t)").count(),
        1,
        "{}",
        code.text
    );
    for (site, assignment) in [(0x1008, "q31 = q1;"), (0x100c, "q2 = q31;")] {
        assert!(
            code.annotations.iter().any(
                |a| matches!(a.kind, AnnotationKind::Instruction(pc) if pc == site)
                    && code.text[a.start..a.end].contains(assignment)
            ),
            "{}",
            code.text
        );
    }
    for reg in ["q1", "q31", "q2"] {
        assert!(code.text.contains(&format!("sleuthre_vec128 {reg};")));
    }
    assert!(
        code.text
            .contains("sleuthre_store_v128((uintptr_t)(counter), q2);")
    );
    assert!(!code.text.contains("simd Move") && !code.text.contains("immintrin"));
}

#[test]
fn vector_copy_keeps_the_old_source_when_the_register_is_reloaded() {
    let mut p = fixture(&[
        0x3dc00000, // ldr q0,[x0]
        0x4ea01c01, // mov v1.16b,v0.16b
        0x3dc00400, // ldr q0,[x0,#16]
        0x3d800021, // str q1,[x1]
        0x3d800420, // str q0,[x1,#16]
        RET,
    ]);
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    let mut rest = code.text.as_str();
    for line in [
        "q0_1 = sleuthre_load_v128((uintptr_t)(arg0));",
        "q1 = q0_1;",
        "q0_2 = sleuthre_load_v128((uintptr_t)(arg0 + 0x10));",
        "sleuthre_store_v128((uintptr_t)(arg1), q1);",
        "sleuthre_store_v128((uintptr_t)(arg1 + 0x10), q0_2);",
    ] {
        rest = rest
            .split_once(line)
            .unwrap_or_else(|| panic!("missing {line} in {}", code.text))
            .1;
    }
}

#[test]
fn vector_copies_keep_input_and_return_types_without_redundant_moves() {
    for (words, signature, result) in [
        (
            vec![0x4ea01c00, RET],
            "sleuthre_vec128 example(sleuthre_vec128 q0)",
            "return q0;",
        ),
        (
            vec![0x4ea01c00, 0x3d800000, RET],
            "void example(int64_t arg0, sleuthre_vec128 q0)",
            "sleuthre_store_v128((uintptr_t)(arg0), q0);",
        ),
        (
            vec![0x9c010901, 0x4ea11c22, 0x4ea21c40, RET],
            "sleuthre_vec128 example(void)",
            "return q2;",
        ),
        // Q2 is never consumed. Q1 still holds the incoming Q0.
        (
            vec![0x4ea01c01, 0x4ea11c22, 0x4ea11c20, RET],
            "sleuthre_vec128 example(sleuthre_vec128 q0)",
            "return q1;",
        ),
    ] {
        let mut p = fixture(&words);
        analyze_transfers(&mut p);
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(
            code.text.contains(signature) && code.text.contains(result),
            "{}",
            code.text
        );
        assert!(!code.text.contains("q0 = q0;"));
        if words[0] == 0x4ea01c01 {
            assert!(!code.text.contains("q2"), "{}", code.text);
        }
    }
}

#[test]
fn vector_return_requires_a_definition_on_both_paths() {
    for words in [
        // The taken edge jumps straight to a shared return.
        vec![0xb4000040, 0x4f05e4a0, RET],
        // Only the fallthrough arm produces a vector.
        vec![0xb4000060, 0x4f05e4a0, RET, 0xd2800020, RET],
        // Only the taken arm produces a vector.
        vec![0xb4000060, 0xd2800020, RET, 0x4f05e4a0, RET],
    ] {
        let mut p = fixture(&words);
        analyze_transfers(&mut p);
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(
            !code.text.contains("sleuthre_vec128 example("),
            "{}",
            code.text
        );
    }
}

#[test]
fn vector_copy_does_not_remove_an_independent_stack_restore() {
    // Spill and restore the incoming Q0 while copying Q1 through Q2.
    let mut p = fixture(&[
        0xd10083ff, // sub sp,sp,#32
        0x3dc00001, // ldr q1,[x0]
        0x3d8007e0, // str q0,[sp,#16]
        0x4ea11c22, // mov v2.16b,v1.16b
        0x3dc007e0, // ldr q0,[sp,#16]
        0x3d800022, // str q2,[x1]
        0x910083ff, // add sp,sp,#32
        RET,
    ]);
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    for line in [
        "var_s10 = q0;",
        "q2 = q1;",
        "q0 = var_s10;",
        "sleuthre_store_v128((uintptr_t)(arg1), q2);",
    ] {
        assert!(code.text.contains(line), "{}", code.text);
    }
}

#[test]
fn narrow_vector_self_copy_survives_return_folding_and_store_cleanup() {
    use re_core::il::hlil::AnnotationKind;

    let mov = 0x0ea01c00; // mov v0.8b,v0.8b
    let mut p = fixture(&[mov, RET]);
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.text.contains("return sleuthre_low64_le(q0);"),
        "{}",
        code.text
    );

    let mut p = fixture(&[mov, 0x3d800000, RET]); // str q0,[x0]
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.annotations
            .iter()
            .any(|a| matches!(a.kind, AnnotationKind::Instruction(0x1000))
                && code.text[a.start..a.end].contains("q0 = sleuthre_low64_le(q0);")),
        "{}",
        code.text
    );
    assert!(
        code.text
            .contains("sleuthre_store_v128((uintptr_t)(arg0), q0);")
    );
}

#[test]
fn movi_byte_fills_preserve_all_immediates_and_their_instruction_origins() {
    use re_core::il::hlil::AnnotationKind;

    for (base, narrow) in [(0x0f00e41f, true), (0x4f00e41f, false)] {
        for imm in 0..=255u32 {
            // MOVI splits imm8 across bits 18:16 and 9:5.
            let movi = base | ((imm >> 5) << 16) | ((imm & 31) << 5);
            let mut p = fixture(&[movi, 0x3d80001f, RET]); // str q31,[x0]
            assert!(p.xrefs.from_address_xrefs.is_empty());
            let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
            let fill = format!("sleuthre_splat_u8(0x{imm:02x})");
            let assignment = if narrow && imm != 0 {
                format!("q31 = sleuthre_low64_le({fill});")
            } else {
                format!("q31 = {fill};")
            };
            assert!(
                code.annotations.iter().any(|a| matches!(
                    a.kind,
                    AnnotationKind::Instruction(0x1000)
                ) && code.text[a.start..a.end]
                    .contains(&assignment)),
                "{}",
                code.text
            );
            assert!(code.text.contains("void example(int64_t arg0)"));
            assert!(
                code.text
                    .contains("sleuthre_store_v128((uintptr_t)(arg0), q31);")
            );
            assert!(!code.text.contains("immintrin"));
        }
    }
}

#[test]
fn movi_16b_removes_overwritten_fills_and_returns_the_last_q0() {
    let mut p = fixture(&[
        0x4f05e4a0, // movi v0.16b,#0xa5
        0x4f00e400, // movi v0.16b,#0
        RET,
    ]);
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.text.contains("sleuthre_vec128 example(void)"),
        "{}",
        code.text
    );
    assert!(
        code.text.contains("return sleuthre_splat_u8(0x00);"),
        "{}",
        code.text
    );
    assert!(!code.text.contains("0xa5"));
}

#[test]
fn movi_8b_replaces_both_halves_of_a_previous_full_width_return() {
    let mut p = fixture(&[
        0x4f07e7e0, // movi v0.16b,#0xff
        0x0f04e400, // movi v0.8b,#0x80
        RET,
    ]);
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.text.contains("sleuthre_vec128 example(void)"),
        "{}",
        code.text
    );
    assert!(
        code.text
            .contains("return sleuthre_low64_le(sleuthre_splat_u8(0x80));"),
        "{}",
        code.text
    );
    assert!(!code.text.contains("0xff"));
}

#[test]
fn equal_source_eor_returns_zero_without_a_vector_input() {
    use re_core::il::hlil::AnnotationKind;

    // EOR V0, V31, V31 in both widths, followed by the self-zeroing forms.
    for eor in [0x6e3f1fe0, 0x2e3f1fe0, 0x6e201c00, 0x2e201c00] {
        let mut p = fixture(&[eor, RET]);
        analyze_transfers(&mut p);
        assert!(p.xrefs.from_address_xrefs.is_empty());
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(
            code.text.contains("sleuthre_vec128 example(void)"),
            "{}",
            code.text
        );
        assert!(!code.text.contains("immintrin") && !code.text.contains("low64"));
        assert!(
            code.annotations
                .iter()
                .any(|a| matches!(a.kind, AnnotationKind::Instruction(0x1000))
                    && code.text[a.start..a.end].contains("sleuthre_splat_u8(0x00)")),
            "{:#x}: {}",
            eor,
            code.text
        );
    }
}

#[test]
fn vector_eor_tracks_both_sources_and_discards_dead_inputs() {
    use re_core::il::hlil::AnnotationKind;

    let mut p = fixture(&[
        0x4f02e6a2, // movi v2.16b,#0x55
        0x6e221c20, // eor v0.16b,v1.16b,v2.16b
        0x6e201fe0, // eor v0.16b,v31.16b,v0.16b
        0x3d800000, // str q0,[x0]
        RET,
    ]);
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert_eq!(
        code.text.matches(" = sleuthre_xor_v128(").count(),
        2,
        "{}",
        code.text
    );
    for pc in [0x1004, 0x1008] {
        assert!(
            code.annotations.iter().any(
                |a| matches!(a.kind, AnnotationKind::Instruction(addr) if addr == pc)
                    && code.text[a.start..a.end].contains("sleuthre_xor_v128(")
            ),
            "{}",
            code.text
        );
    }

    let mut p = fixture(&[0x4f02e6a2, 0x6e221c20, 0x4f00e400, RET]);
    analyze_transfers(&mut p);
    let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
    assert!(
        code.text.contains("sleuthre_vec128 example(void)"),
        "{}",
        code.text
    );
    assert!(!code.text.contains("0x55") && !code.text.contains("sleuthre_xor_v128"));
}

#[test]
fn comparing_a_byte_vector_with_itself_needs_no_input_parameter() {
    let zero = "sleuthre_splat_u8(0x00)";
    let ones = "sleuthre_splat_u8(0xff)";
    let low_ones = "sleuthre_low64_le(sleuthre_splat_u8(0xff))";
    // Each instruction compares Q1 with itself and returns the mask in Q0.
    for (word, result) in [
        (0x2e218c20, low_ones), // cmeq .8b
        (0x6e218c20, ones),     // cmeq .16b
        (0x0e213420, zero),     // cmgt .8b
        (0x4e213420, zero),     // cmgt .16b
        (0x0e213c20, low_ones), // cmge .8b
        (0x4e213c20, ones),     // cmge .16b
        (0x2e213420, zero),     // cmhi .8b
        (0x6e213420, zero),     // cmhi .16b
        (0x2e213c20, low_ones), // cmhs .8b
        (0x6e213c20, ones),     // cmhs .16b
    ] {
        let mut p = fixture(&[word, RET]);
        analyze_transfers(&mut p);
        assert!(p.xrefs.from_address_xrefs.is_empty());
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(
            code.text.contains("sleuthre_vec128 example(void)"),
            "{}",
            code.text
        );
        assert!(
            code.text.contains(&format!("return {result};")),
            "{}",
            code.text
        );
    }
}

#[test]
fn equal_source_byte_operations_keep_only_the_required_vector_inputs() {
    // All operations write Q0 and use Q1 for both sources.
    for (word, result) in [
        (0x4e216c20, "q1"),                           // smin .16b
        (0x0e216c20, "sleuthre_low64_le(q1)"),        // smin .8b
        (0x6e216c20, "q1"),                           // umin .16b
        (0x2e216c20, "sleuthre_low64_le(q1)"),        // umin .8b
        (0x4e216420, "q1"),                           // smax .16b
        (0x0e216420, "sleuthre_low64_le(q1)"),        // smax .8b
        (0x6e216420, "q1"),                           // umax .16b
        (0x2e216420, "sleuthre_low64_le(q1)"),        // umax .8b
        (0x4e219c20, "sleuthre_mul_u8_v128(q1, q1)"), // mul .16b
        (
            0x0e219c20,
            "sleuthre_low64_le(sleuthre_mul_u8_v128(q1, q1))",
        ), // mul .8b
        (0x4e218420, "sleuthre_add_u8_v128(q1, q1)"), // add .16b
        (
            0x0e218420,
            "sleuthre_low64_le(sleuthre_add_u8_v128(q1, q1))",
        ), // add .8b
        (0x6e218420, "sleuthre_splat_u8(0x00)"),      // sub .16b
        (0x2e218420, "sleuthre_splat_u8(0x00)"),      // sub .8b
        (0x4e211c20, "q1"),                           // and .16b
        (0x0e211c20, "sleuthre_low64_le(q1)"),        // and .8b
        (0x4ea11c20, "q1"),                           // orr .16b (mov)
        (0x0ea11c20, "sleuthre_low64_le(q1)"),        // orr .8b (mov)
        (0x4e611c20, "sleuthre_splat_u8(0x00)"),      // bic .16b
        (0x0e611c20, "sleuthre_splat_u8(0x00)"),      // bic .8b
    ] {
        let mut p = fixture(&[word, RET]);
        analyze_transfers(&mut p);
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        let param = if result.contains("q1") {
            "sleuthre_vec128 q1"
        } else {
            "void"
        };
        assert!(
            code.text
                .contains(&format!("sleuthre_vec128 example({param})")),
            "{}",
            code.text
        );
        assert!(
            code.text.contains(&format!("return {result};")),
            "{}",
            code.text
        );
    }
}

#[test]
fn vector_negation_and_complement_returns_track_only_live_inputs() {
    for (word, params, result) in [
        (0x6e20b820, "sleuthre_vec128 q1", "sleuthre_neg_u8_v128(q1)"),
        (
            0x2e20b820,
            "sleuthre_vec128 q1",
            "sleuthre_low64_le(sleuthre_neg_u8_v128(q1))",
        ),
        (0x6e205800, "sleuthre_vec128 q0", "sleuthre_not_v128(q0)"),
        (
            0x2e205800,
            "sleuthre_vec128 q0",
            "sleuthre_low64_le(sleuthre_not_v128(q0))",
        ),
        (
            0x4ee01c20,
            "sleuthre_vec128 q0, sleuthre_vec128 q1",
            "sleuthre_orn_v128(q1, q0)",
        ),
        // Identical ORN sources produce ones regardless of the incoming bits.
        (0x4ee11c20, "void", "sleuthre_splat_u8(0xff)"),
        (
            0x0eff1fe0,
            "void",
            "sleuthre_low64_le(sleuthre_splat_u8(0xff))",
        ),
        (
            0x0ee01c00,
            "void",
            "sleuthre_low64_le(sleuthre_splat_u8(0xff))",
        ),
    ] {
        let mut p = fixture(&[word, RET]);
        analyze_transfers(&mut p);
        assert!(p.xrefs.from_address_xrefs.is_empty());
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(
            code.text
                .contains(&format!("sleuthre_vec128 example({params})")),
            "{}",
            code.text
        );
        assert!(
            code.text.contains(&format!("return {result};")),
            "{}",
            code.text
        );
    }
}

#[test]
fn ternary_byte_operations_keep_only_live_inputs_in_register_order() {
    let three = "sleuthre_vec128 q0, sleuthre_vec128 q1, sleuthre_vec128 q2";
    let two = "sleuthre_vec128 q0, sleuthre_vec128 q1";
    for (word, params, result) in [
        (0x4e229420, three, "sleuthre_mla_u8_v128(q0, q1, q2)"),
        (0x6e229420, three, "sleuthre_mls_u8_v128(q0, q1, q2)"),
        // Aliased operands reuse the incoming accumulator without extra parameters.
        (
            0x0e209400,
            "sleuthre_vec128 q0",
            "sleuthre_low64_le(sleuthre_mla_u8_v128(q0, q0, q0))",
        ),
        (
            0x2e209420,
            two,
            "sleuthre_low64_le(sleuthre_mls_u8_v128(q0, q1, q0))",
        ),
        (0x6e621c20, three, "sleuthre_bit_select_v128(q0, q1, q2)"), // bsl
        (0x6ea21c20, three, "sleuthre_bit_select_v128(q2, q1, q0)"), // bit
        (0x6ee21c20, three, "sleuthre_bit_select_v128(q2, q0, q1)"), // bif
        // BSL with equal choices drops the old Q0 mask.
        (0x6e611c20, "sleuthre_vec128 q1", "q1"),
        // BIT and BIF inserting Q0 into itself ignore the mask but clear the high half.
        (0x2ea11c00, "sleuthre_vec128 q0", "sleuthre_low64_le(q0)"),
        (0x2ee11c00, "sleuthre_vec128 q0", "sleuthre_low64_le(q0)"),
        // The old destination also serves as the insertion mask.
        (0x6ea01c20, two, "sleuthre_and_v128(q0, q1)"),
        (0x6ee01c20, two, "sleuthre_or_v128(q0, q1)"),
    ] {
        let mut p = fixture(&[word, RET]);
        analyze_transfers(&mut p);
        assert!(p.xrefs.from_address_xrefs.is_empty());
        let code = p.decompile_at(&p.disassembler().unwrap(), 0x1000).unwrap();
        assert!(
            code.text
                .contains(&format!("sleuthre_vec128 example({params})")),
            "{}",
            code.text
        );
        assert!(
            code.text.contains(&format!("return {result};")),
            "{}",
            code.text
        );
    }
}
