use re_core::{
    analysis::{
        functions::CallingConvention as CC,
        pipeline::{AnalysisConfig, reanalyze_with_cancellation},
    },
    arch::Architecture::{self, Arm64, X86},
    memory::{MemorySegment, Permissions},
    project::{FunctionChange, Project},
    types::{FunctionParameter, FunctionSignature, SignatureSource, parse_type_str},
};

pub const ENTRY: u64 = 0x1000;
pub const LEAF: u64 = 0x1040;

pub fn propagate(p: &mut Project) {
    let conf = AnalysisConfig {
        discover_functions: false,
        recursive_descent: false,
        run_analysis_passes: false,
        ..Default::default()
    };
    reanalyze_with_cancellation(p, &conf, None, |_| {}).unwrap();
}

pub fn signature(count: usize, word: &str) -> FunctionSignature {
    FunctionSignature {
        name: "target".into(),
        parameters: (0..count)
            .map(|i| FunctionParameter {
                name: format!("p{i}"),
                type_ref: parse_type_str(word),
            })
            .collect(),
        return_type: parse_type_str(word),
        source: SignatureSource::Manual,
        is_variadic: false,
        calling_convention: String::new(),
    }
}

pub fn fixture(arch: Architecture, cc: CC, mut bytes: Vec<u8>, n: usize) -> Project {
    assert!(bytes.len() <= 64);
    bytes.resize(64, if arch == Arm64 { 0 } else { 0x90 });
    if arch == Arm64 {
        bytes.extend(0xd65f03c0u32.to_le_bytes());
    } else {
        bytes.extend([0xc3, 0x90, 0x90, 0x90, 0x90]);
    }
    let mut p = Project::new("stack".into(), "demo".into());
    p.arch = arch;
    p.types.arch = arch;
    let size = bytes.len() as u64;
    p.memory_map
        .add_segment(MemorySegment {
            name: "text".into(),
            start: ENTRY,
            data: bytes,
            size,
            permissions: Permissions::EXECUTE,
        })
        .unwrap();
    p.edit_function(ENTRY, FunctionChange::Create(ENTRY + size))
        .unwrap();
    p.edit_function(ENTRY, FunctionChange::Split(LEAF)).unwrap();
    for f in p.functions.functions.values_mut() {
        f.calling_convention = cc;
    }
    p.types.function_signatures.insert(
        LEAF,
        signature(n, if arch == X86 { "uint32_t" } else { "uint64_t" }),
    );
    propagate(&mut p);
    p
}

pub fn code(p: &mut Project) -> String {
    p.decompile_at(&p.disassembler().unwrap(), ENTRY)
        .unwrap()
        .text
}
