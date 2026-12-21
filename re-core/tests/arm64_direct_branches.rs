use re_core::{
    analysis::{
        cfg::{ControlFlowGraph, EdgeKind},
        functions::{CallingConvention, Function},
        xrefs::XrefType,
    },
    arch::{Architecture, Endianness},
    disasm::Disassembler,
    memory::{MemorySegment, Permissions},
    project::{ListingKind, Project},
};

const ENTRY: u64 = 0x1000;
const RET: u32 = 0xd65f03c0;

fn project(start: u64, data: Vec<u8>) -> Project {
    let mut p = Project::new("branches".into(), "fixture".into());
    p.arch = Architecture::Arm64;
    let size = data.len() as u64;
    p.memory_map
        .add_segment(MemorySegment {
            name: "text".into(),
            start,
            data,
            size,
            permissions: Permissions::EXECUTE,
        })
        .unwrap();
    p.functions.add_function(Function {
        name: "entry".into(),
        start_address: start,
        end_address: Some(start + size),
        calling_convention: CallingConvention::ArmAapcs,
        stack_frame_size: 0,
    });
    p
}

fn scan(p: &mut Project, ds: &Disassembler) {
    p.xrefs.scan_xrefs(&p.memory_map, ds, &p.functions).unwrap();
}

fn edge(p: &Project, from: u64, to: u64, kind: XrefType) {
    let outgoing = &p.xrefs.from_address_xrefs[&from];
    assert_eq!(outgoing.len(), 1);
    assert_eq!((outgoing[0].to_address, outgoing[0].xref_type), (to, kind));
    assert_eq!(
        p.xrefs.to_address_xrefs[&to]
            .iter()
            .filter(|x| x.from_address == from && x.xref_type == kind)
            .count(),
        1
    );
}

#[test]
fn direct_branches_cover_all_conditions_in_both_byte_orders() {
    // All B.cond encodings branch forward to RET. BL, B go back to entry.
    let words: Vec<u32> = (0..16)
        .map(|cc| 0x54000000 | ((16 - cc) << 5) | cc)
        .chain([RET, 0x97ffffef, 0x17ffffee])
        .collect();
    for order in [Endianness::Little, Endianness::Big] {
        let data = words
            .iter()
            .flat_map(|w| match order {
                Endianness::Little => w.to_le_bytes(),
                Endianness::Big => w.to_be_bytes(),
            })
            .collect();
        let mut p = project(ENTRY, data);
        let ds = Disassembler::with_endianness(p.arch, order).unwrap();
        scan(&mut p, &ds);
        scan(&mut p, &ds);
        assert_eq!(p.xrefs.from_address_xrefs.len(), 18);
        for cc in 0..16 {
            edge(&p, ENTRY + 4 * cc, ENTRY + 64, XrefType::Jump);
            let mut cfg = ControlFlowGraph::new();
            cfg.build_for_function(&p.memory_map, &ds, ENTRY + 4 * cc)
                .unwrap();
            let from = cfg.addr_to_node[&(ENTRY + 4 * cc)];
            let to = cfg.addr_to_node[&(ENTRY + 64)];
            let kind = if cc < 14 {
                EdgeKind::ConditionalTrue
            } else {
                EdgeKind::Unconditional
            };
            assert_eq!(cfg.graph[cfg.graph.find_edge(from, to).unwrap()], kind);
            assert_eq!(cfg.graph.edges(from).count(), if cc < 14 { 2 } else { 1 });
        }
        edge(&p, ENTRY + 68, ENTRY, XrefType::Call);
        edge(&p, ENTRY + 72, ENTRY, XrefType::Jump);
    }
}

#[test]
fn direct_call_at_segment_end_survives_listing_edits_and_reopen() {
    // B skips over the leaf to BL. A call has a fallthrough in the CFG,
    // while the jump points directly to its destination.
    let words = [0x14000002, RET, 0x97ffffff, RET, 0x97fffffd];
    let mut p = project(ENTRY, words.iter().flat_map(|w| w.to_le_bytes()).collect());
    let ds = p.disassembler().unwrap();
    scan(&mut p, &ds);
    let check = |p: &Project| {
        edge(p, ENTRY, ENTRY + 8, XrefType::Jump);
        edge(p, ENTRY + 8, ENTRY + 4, XrefType::Call);
        edge(p, ENTRY + 16, ENTRY + 4, XrefType::Call);
        assert_eq!(p.xrefs.to_address_xrefs[&(ENTRY + 4)].len(), 2);
    };
    check(&p);
    let mut cfg = ControlFlowGraph::new();
    cfg.build_for_function(&p.memory_map, &ds, ENTRY).unwrap();
    let from = cfg.addr_to_node[&(ENTRY + 8)];
    let to = cfg.addr_to_node[&(ENTRY + 12)];
    assert_eq!(
        cfg.graph[cfg.graph.find_edge(from, to).unwrap()],
        EdgeKind::CallFallthrough
    );
    assert!(!cfg.addr_to_node.contains_key(&(ENTRY + 4)));
    p.set_listing_kind(ENTRY + 16, ENTRY + 20, ListingKind::Data)
        .unwrap();
    assert!(!p.xrefs.from_address_xrefs.contains_key(&(ENTRY + 16)));
    assert_eq!(p.xrefs.to_address_xrefs[&(ENTRY + 4)].len(), 1);
    p.undo().unwrap();
    check(&p);
    p.redo().unwrap();
    p.set_listing_kind(ENTRY + 16, ENTRY + 20, ListingKind::Code)
        .unwrap();
    check(&p);

    let path = std::env::temp_dir().join(format!("branches_{}.slre", uuid::Uuid::new_v4()));
    p.save_new(&path).unwrap();
    drop(p);
    let reopened = Project::read_snapshot(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    check(&reopened);
}

#[test]
fn direct_discovery_follows_taken_edges_and_only_bl_creates_a_function() {
    // B.NE +8; RET; BL +4; RET. Targets are small absolute addresses.
    let words = [0x54000041, RET, 0x94000001, RET];
    for start in [0, u64::MAX - 0xff] {
        let mut p = project(start, words.iter().flat_map(|w| w.to_le_bytes()).collect());
        let ds = p.disassembler().unwrap();
        scan(&mut p, &ds);
        edge(&p, start, start + 8, XrefType::Jump);
        edge(&p, start + 8, start + 12, XrefType::Call);
        p.functions
            .discover_functions_recursive(&p.memory_map, &ds)
            .unwrap();
        assert!(p.functions.get_function(start + 8).is_none());
        assert!(p.functions.get_function(start + 12).is_some());
    }
}

#[test]
fn direct_scan_skips_indirect_branches_and_truncated_words() {
    let mut data: Vec<_> = [0xd61f0000u32, 0xd63f0020, 0xd4200000]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    data.extend_from_slice(&0x94000001u32.to_le_bytes()[..3]);
    let mut p = project(ENTRY, data);
    let ds = p.disassembler().unwrap();
    scan(&mut p, &ds);
    assert!(p.xrefs.from_address_xrefs.is_empty());
    assert!(p.xrefs.to_address_xrefs.is_empty());
    assert!(ds.decode_one(&p.memory_map, ENTRY + 12, |_| ()).is_err());
}
