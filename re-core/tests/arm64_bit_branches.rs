mod common;

use common::*;
use re_core::{
    analysis::{
        cfg::{ControlFlowGraph, EdgeKind},
        functions::CallingConvention,
        xrefs::{XrefManager, XrefType},
    },
    arch::Architecture::Arm64,
    project::Project,
};

const RET: u32 = 0xd65f03c0;

fn arm(words: &[u32]) -> Project {
    let bytes = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    fixture(Arm64, CallingConvention::ArmAapcs, bytes, 0)
}

#[test]
fn bit_branch_discovers_the_taken_call_and_both_successors() {
    // TBZ W0,#0,+8 or TBNZ X0,#63,+8. Only the taken edge reaches BL.
    for branch in [0x36000040, 0xb7f80040] {
        let mut p = arm(&[branch, RET, 0x94000002, RET, RET]);
        let disasm = p.disassembler().unwrap();
        let mut cfg = ControlFlowGraph::new();
        cfg.build_for_function(&p.memory_map, &disasm, ENTRY)
            .unwrap();
        let from = cfg.addr_to_node[&ENTRY];
        for (offset, kind) in [
            (8, EdgeKind::ConditionalTrue),
            (4, EdgeKind::ConditionalFalse),
        ] {
            let to = cfg.addr_to_node[&(ENTRY + offset)];
            assert_eq!(cfg.graph[cfg.graph.find_edge(from, to).unwrap()], kind);
        }
        let mut refs = XrefManager::new();
        refs.scan_xrefs(&p.memory_map, &disasm, &p.functions)
            .unwrap();
        let targets = &refs.from_address_xrefs[&ENTRY];
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].xref_type, XrefType::Jump);
        assert_eq!(targets[0].to_address, ENTRY + 8);

        assert!(p.functions.get_function(ENTRY + 16).is_none());
        p.functions
            .discover_functions_recursive(&p.memory_map, &disasm)
            .unwrap();
        assert!(p.functions.get_function(ENTRY + 16).is_some());
    }
}

#[test]
fn bit_branch_loop_retains_its_counter_and_backward_reference() {
    // add w0,w0,#1; tbz w0,#3,-4; ret
    let mut p = arm(&[0x11000400, 0x361fffe0, RET]);
    let mut refs = XrefManager::new();
    refs.scan_xrefs(&p.memory_map, &p.disassembler().unwrap(), &p.functions)
        .unwrap();
    let targets = &refs.from_address_xrefs[&(ENTRY + 4)];
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].to_address, ENTRY);
    assert_eq!(targets[0].xref_type, XrefType::Jump);
    let text = code(&mut p);
    for expected in [
        "uint32_t sub_1000(uint32_t arg0)",
        "do {",
        "while (((uint32_t)arg0 & (uint32_t)8) == 0)",
        "return arg0;",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    propagate(&mut p);
    assert_eq!(text, code(&mut p));
}
