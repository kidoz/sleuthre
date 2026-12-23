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

const PAGE: u32 = 0xd0000009; // adrp x9, +2 pages
const ADD: u32 = 0x91048120; // add x0,x9,#0x120
const LOAD: u32 = 0xf9409521; // ldr x1,[x9,#0x128]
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
    let outgoing = &refs.from_address_xrefs[&site];
    assert_eq!(outgoing.len(), kinds.len());
    for (xref, &kind) in outgoing.iter().zip(kinds) {
        assert_eq!(
            (xref.from_address, xref.to_address, xref.xref_type),
            (site, target, kind)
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
        vec![PAGE, 0xf8008d20, LOAD], // pre-indexed store
        vec![PAGE, 0xf8008520, LOAD], // post-indexed store
        vec![PAGE, 0xf8226920],       // register offset store
        vec![PAGE, 0xf81f8120],       // unscaled store
        vec![PAGE, 0xf9009be0],       // SP base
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
