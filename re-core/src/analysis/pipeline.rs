use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::Result;
use crate::analysis::passes::{
    HeuristicNamePass, ImportThunkNamePass, SignaturePass, SuspiciousNamePass,
};
use crate::analysis::type_propagation::{FunctionIl, SignatureFlow, TypePropagator};
use crate::arch::Architecture;
use crate::debuginfo;
use crate::disasm::Disassembler;
use crate::loader::{self, BinaryFormat, LoadedBinary};
use crate::plugin::{AnalysisFinding, PluginManager};
use crate::project::{Project, RawImageMapping};
use crate::signatures::SignatureDatabase;

/// Configuration for which analysis stages to run.
/// All stages are enabled by default.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisConfig {
    pub discover_functions: bool,
    pub recursive_descent: bool,
    pub scan_strings: bool,
    pub scan_xrefs: bool,
    pub scan_constants: bool,
    pub scan_vtables: bool,
    pub extract_debug_info: bool,
    pub type_propagation: bool,
    pub run_analysis_passes: bool,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            discover_functions: true,
            recursive_descent: true,
            scan_strings: true,
            scan_xrefs: true,
            scan_constants: true,
            scan_vtables: true,
            extract_debug_info: true,
            type_propagation: true,
            run_analysis_passes: true,
        }
    }
}

impl AnalysisConfig {
    pub const NONE: Self = Self {
        discover_functions: false,
        recursive_descent: false,
        scan_strings: false,
        scan_xrefs: false,
        scan_constants: false,
        scan_vtables: false,
        extract_debug_info: false,
        type_propagation: false,
        run_analysis_passes: false,
    };

    pub fn for_mode(mode: AnalysisMode) -> Self {
        match mode {
            AnalysisMode::QuickTriage => Self {
                discover_functions: true,
                recursive_descent: false,
                scan_strings: true,
                scan_xrefs: false,
                scan_constants: true,
                scan_vtables: false,
                extract_debug_info: false,
                type_propagation: false,
                run_analysis_passes: true,
            },
            AnalysisMode::Normal => Self::default(),
            AnalysisMode::Deep => Self::default(),
            AnalysisMode::Custom => Self::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AnalysisMode {
    QuickTriage,
    Normal,
    Deep,
    Custom,
}

impl AnalysisMode {
    pub const ALL_PRESETS: [Self; 3] = [Self::QuickTriage, Self::Normal, Self::Deep];

    pub fn label(self) -> &'static str {
        match self {
            Self::QuickTriage => "Quick triage",
            Self::Normal => "Normal",
            Self::Deep => "Deep",
            Self::Custom => "Custom",
        }
    }
}

impl std::fmt::Display for AnalysisMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Clone, Default)]
pub struct AnalysisCancellation {
    cancelled: Arc<AtomicBool>,
}

impl AnalysisCancellation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

/// Describes which stage the analysis pipeline is currently executing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalysisStage {
    LoadingBinary,
    DiscoveringFunctions,
    RecursiveDescent,
    ScanningXrefs,
    ScanningStrings,
    StringXrefs,
    ScanningConstants,
    ExtractingDebugInfo,
    DebugInfoUnavailable,
    TypePropagation,
    RunningAnalysisPasses,
    Done,
}

impl std::fmt::Display for AnalysisStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoadingBinary => write!(f, "Loading binary..."),
            Self::DiscoveringFunctions => write!(f, "Discovering functions..."),
            Self::RecursiveDescent => write!(f, "Recursive descent..."),
            Self::ScanningXrefs => write!(f, "Scanning cross-references..."),
            Self::ScanningStrings => write!(f, "Scanning strings..."),
            Self::StringXrefs => write!(f, "Scanning string references..."),
            Self::ScanningConstants => write!(f, "Scanning constants..."),
            Self::ExtractingDebugInfo => write!(f, "Extracting debug info..."),
            Self::DebugInfoUnavailable => {
                write!(f, "No original container available for debug info")
            }
            Self::TypePropagation => write!(f, "Propagating types..."),
            Self::RunningAnalysisPasses => write!(f, "Running analysis passes..."),
            Self::Done => write!(f, "Done"),
        }
    }
}

/// The complete result of the analysis pipeline.
pub struct AnalysisResult {
    pub project: Project,
    pub findings: Vec<AnalysisFinding>,
    pub func_xref_counts: HashMap<u64, (usize, usize)>,
    pub entry_point: u64,
    pub summary: String,
}

pub(crate) fn platform_string(arch: Architecture, format: BinaryFormat) -> String {
    let os = match format {
        BinaryFormat::Elf => "linux",
        BinaryFormat::Pe => "windows",
        BinaryFormat::MachO => "macos",
        BinaryFormat::Raw => "unknown",
    };
    let arch_str = match arch {
        Architecture::X86_64 => "x86_64",
        Architecture::X86 => "x86",
        Architecture::Arm64 => "arm64",
        Architecture::Arm => "arm",
        Architecture::Mips => "mips",
        Architecture::Mips64 => "mips64",
        Architecture::RiscV32 => "riscv32",
        Architecture::RiscV64 => "riscv64",
    };
    format!("{}_{}", os, arch_str)
}

/// Resolve CodeView names beside the selected PE, including Windows paths
/// encountered on Unix. Only the leaf is ever passed to filesystem APIs.
fn sibling_pdb_info(
    binary: &Path,
    embedded: Option<&Path>,
    arch: Architecture,
    image_base: u64,
) -> debuginfo::DebugInfo {
    let fallback = binary.with_extension("pdb");
    let fallback_name = fallback.file_name().and_then(|s| s.to_str());
    let embedded_name = embedded
        .and_then(Path::to_str)
        .and_then(|s| s.rsplit(['/', '\\']).next())
        .filter(|name| Some(*name) != fallback_name);
    for name in [embedded_name, fallback_name].into_iter().flatten() {
        if let Some(path) = sibling_pdb_path(binary, name)
            && let Ok(file) = open_regular_sibling(&path)
            && let Ok(info) = debuginfo::extract_pdb(file, arch, image_base)
        {
            return info;
        }
    }
    debuginfo::DebugInfo::default()
}

fn sibling_pdb_path(binary: &Path, name: &str) -> Option<PathBuf> {
    (crate::formats::filename::is_safe_file_name(name)
        && name.to_ascii_lowercase().ends_with(".pdb"))
    .then(|| binary.with_file_name(name))
}

fn open_regular_sibling(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            // FILE_ATTRIBUTE_REPARSE_POINT
            return Err(std::io::Error::other("PDB is a reparse point"));
        }
    }
    if !metadata.is_file() {
        return Err(std::io::Error::other("PDB is not a regular file"));
    }
    Ok(file)
}

/// Run the full analysis pipeline on a binary file.
///
/// `on_progress` is called at each stage; pass `|_| {}` to ignore progress.
/// The `Disassembler` (which wraps the `!Send` Capstone) is created and
/// dropped entirely within this function, so callers on background threads
/// never need to send it across thread boundaries.
pub fn analyze_binary(
    path: &Path,
    mut on_progress: impl FnMut(AnalysisStage),
) -> Result<AnalysisResult> {
    analyze_binary_with_config(path, &AnalysisConfig::default(), None, &mut on_progress)
}

pub fn analyze_binary_with_config(
    path: &Path,
    config: &AnalysisConfig,
    cancellation: Option<&AnalysisCancellation>,
    mut on_progress: impl FnMut(AnalysisStage),
) -> Result<AnalysisResult> {
    analyze_file(
        path,
        config,
        cancellation,
        &mut on_progress,
        loader::load_binary_from_bytes,
    )
    .map(|(analysis, _)| analysis)
}

/// Analyze a binary and capture its immutable triage report from the same file read.
/// Every built-in preset includes the string and constant scans used by the report.
pub fn analyze_binary_with_triage(
    path: &Path,
    mode: AnalysisMode,
    cancellation: Option<&AnalysisCancellation>,
    on_progress: impl FnMut(AnalysisStage),
) -> Result<(AnalysisResult, super::triage::TriageReport)> {
    analyze_file_with_triage(
        path,
        mode,
        cancellation,
        on_progress,
        loader::load_binary_from_bytes,
    )
}

/// Analyze and report on one file snapshot using the supplied image loader.
pub fn analyze_file_with_triage(
    path: &Path,
    mode: AnalysisMode,
    cancellation: Option<&AnalysisCancellation>,
    on_progress: impl FnMut(AnalysisStage),
    load: impl FnOnce(&[u8]) -> Result<LoadedBinary>,
) -> Result<(AnalysisResult, super::triage::TriageReport)> {
    let (mut analysis, bytes) = analyze_file(
        path,
        &AnalysisConfig::for_mode(mode),
        cancellation,
        on_progress,
        load,
    )?;
    check_cancelled(cancellation)?;
    let report = super::triage::TriageReport::from_analysis(&bytes, &analysis);
    check_cancelled(cancellation)?;
    analysis.project.analysis_recipe = Some(crate::project::AnalysisRecipe::new(mode));
    Ok((analysis, report))
}

fn analyze_file(
    path: &Path,
    config: &AnalysisConfig,
    cancellation: Option<&AnalysisCancellation>,
    mut on_progress: impl FnMut(AnalysisStage),
    load: impl FnOnce(&[u8]) -> Result<LoadedBinary>,
) -> Result<(AnalysisResult, Vec<u8>)> {
    // --- Load (read file once, reuse bytes for debug info later) ---
    check_cancelled(cancellation)?;
    on_progress(AnalysisStage::LoadingBinary);
    let raw_bytes = loader::read_binary(path)?;
    check_cancelled(cancellation)?;
    let loaded = load(&raw_bytes)?;

    let result =
        analyze_loaded_with_bytes(path, loaded, &raw_bytes, config, cancellation, on_progress)?;
    Ok((result, raw_bytes))
}

/// Run the full analysis pipeline on an already-loaded binary.
/// Useful when the caller already has `LoadedBinary` (e.g. raw binaries).
pub fn analyze_loaded(
    path: &Path,
    loaded: LoadedBinary,
    on_progress: impl FnMut(AnalysisStage),
) -> Result<AnalysisResult> {
    // In-memory callers may only have a display path, with no backing file.
    let raw_bytes = match loader::read_binary(path) {
        Err(crate::Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        other => other?,
    };
    analyze_loaded_with_bytes(
        path,
        loaded,
        &raw_bytes,
        &AnalysisConfig::default(),
        None,
        on_progress,
    )
}

fn analyze_loaded_with_bytes(
    path: &Path,
    loaded: LoadedBinary,
    raw_bytes: &[u8],
    config: &AnalysisConfig,
    cancellation: Option<&AnalysisCancellation>,
    mut on_progress: impl FnMut(AnalysisStage),
) -> Result<AnalysisResult> {
    check_cancelled(cancellation)?;
    let mut project = Project::with_arch(
        path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string(),
        path.to_path_buf(),
        loaded.arch,
    );
    if loaded.format != BinaryFormat::Raw && !raw_bytes.is_empty() {
        project.analysis_source = Some(path.to_owned());
    }
    project.memory_map = loaded.memory_map;
    project.imports = loaded.imports;
    project.exports = loaded.exports;
    project.symbols.clone_from(&loaded.symbols);
    project.libraries = loaded.libraries;
    project.endianness = loaded.endianness;
    project.binary_format = loaded.format;
    project.raw_mapping = loaded.raw_source.map(|source| RawImageMapping {
        source,
        endianness: loaded.endianness,
        entry_point: loaded.entry_point,
    });
    project.image_base = loaded.image_base;
    project.view_address = project
        .memory_map
        .contains_address(loaded.entry_point)
        .then_some(loaded.entry_point);

    // --- Disassembler (created and dropped in this scope) ---
    let disasm = project.disassembler().ok();

    // --- Function discovery ---
    if config.discover_functions {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::DiscoveringFunctions);
    }
    if config.discover_functions
        && let Some(ref ds) = disasm
    {
        let _ = project.functions.discover_functions(
            &project.memory_map,
            ds,
            loaded.entry_point,
            loaded.arch,
        );
        project.functions.apply_symbols(&loaded.symbols);
    }

    // --- PE exception table ---
    // `.pdata` is authoritative for x86-64 function ranges: adopt its starts
    // and ends and drop prologue-sweep false positives before descent runs.
    let exception_stats = if config.discover_functions {
        apply_exception_tables(&mut project)
    } else {
        crate::analysis::exception_tables::ExceptionTableStats::default()
    };

    if config.recursive_descent {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::RecursiveDescent);
    }
    if config.recursive_descent
        && let Some(ref ds) = disasm
    {
        let _ = project
            .functions
            .discover_functions_recursive(&project.memory_map, ds);
    }

    // --- Calling conventions + stack frame sizes ---
    // Format-aware so x86-64 PE functions get the Microsoft x64 convention
    // (and SysV elsewhere); feeds the ABI used by backward type inference.
    if let Some(ref ds) = disasm {
        check_cancelled(cancellation)?;
        project.functions.analyze_calling_conventions(
            &project.memory_map,
            ds,
            loaded.arch,
            loaded.format,
        );
    }

    // --- Strings (scan before xrefs so we can do a single unified pass) ---
    if config.scan_strings {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::ScanningStrings);
        project.strings.scan_memory(&project.memory_map);
    }

    // --- Xrefs: single pass for code, data, and string xrefs ---
    if config.scan_xrefs
        && let Some(ref ds) = disasm
    {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::ScanningXrefs);
        project.scan_listing_xrefs(ds)?;
    }

    // --- Constants ---
    if config.scan_constants {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::ScanningConstants);
        project.constants.scan(&project.memory_map);
    }

    // --- VTables: scan for arrays of code pointers and link them to known
    //     COM/C++ class definitions so virtual call resolution works without
    //     manual class-editor input.
    if config.scan_vtables {
        check_cancelled(cancellation)?;
        let vt_result = crate::analysis::vtable::analyze_with_order(
            &project.memory_map,
            project.arch,
            project.endianness,
        );
        crate::analysis::vtable::auto_link_vtables_to_classes(&vt_result, &mut project.types);
    }

    // --- Debug info ---
    let mut debug_type_count = 0usize;
    let mut debug_sig_count = 0usize;
    let mut debug_info = debuginfo::DebugInfo::default();
    let mut pdb_debug = debuginfo::DebugInfo::default();
    if config.extract_debug_info {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::ExtractingDebugInfo);
        debug_info = debuginfo::extract_debug_info(raw_bytes, loaded.arch).unwrap_or_default();

        if loaded.format == BinaryFormat::Pe {
            pdb_debug = sibling_pdb_info(
                path,
                loaded.debug_info_path.as_deref(),
                loaded.arch,
                loaded.image_base,
            );
        }
    }

    for di in [&debug_info, &pdb_debug] {
        debug_sig_count += di.function_signatures.len();
        debug_type_count += di.types.len();
        project.apply_debug_info(di);
    }

    // --- Type libraries ---
    let platform = platform_string(loaded.arch, loaded.format);
    project.type_libs.load_for_platform(&platform);

    // --- Type propagation ---
    if config.type_propagation {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::TypePropagation);
        propagate_types(&mut project, disasm.as_ref(), &debug_info, cancellation)?;
    }

    // --- Analysis passes ---
    let mut findings = Vec::new();
    if config.run_analysis_passes {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::RunningAnalysisPasses);
        let mut pm = PluginManager::default();
        pm.register_analysis_pass(Box::new(SuspiciousNamePass));
        pm.register_analysis_pass(Box::new(HeuristicNamePass));
        pm.register_analysis_pass(Box::new(ImportThunkNamePass::new(&project.imports)));

        let sig_db = SignatureDatabase::builtin(loaded.arch);
        pm.register_analysis_pass(Box::new(SignaturePass::new(sig_db)));

        findings = pm
            .run_all_analysis_passes(
                &project.memory_map,
                &mut project.functions,
                &project.xrefs,
                &project.strings,
            )
            .unwrap_or_default();

        // Struct-pointer inference runs outside the plugin manager so its full
        // per-access evidence lands on the project (reviewable in the UI), not
        // just prose findings. Prior review statuses are carried over.
        let mut candidates = disasm.as_ref().map_or_else(Vec::new, |decoder| {
            crate::analysis::struct_inference::infer_with_decoder(
                &project.memory_map,
                &project.functions,
                decoder,
            )
        });
        crate::analysis::struct_inference::merge_candidate_statuses(
            &mut candidates,
            &project.struct_candidates,
        );
        findings.extend(crate::analysis::struct_inference::findings_from_candidates(
            &candidates,
        ));
        project.struct_candidates = candidates;
    }

    // --- Build xref counts ---
    let mut func_xref_counts = HashMap::new();
    for &addr in project.functions.functions.keys() {
        let xrefs_in = project
            .xrefs
            .to_address_xrefs
            .get(&addr)
            .map(|v| v.len())
            .unwrap_or(0);
        let xrefs_out = project
            .xrefs
            .from_address_xrefs
            .get(&addr)
            .map(|v| v.len())
            .unwrap_or(0);
        func_xref_counts.insert(addr, (xrefs_in, xrefs_out));
    }

    // --- Summary ---
    let func_count = project.functions.functions.len();
    let import_count = project.imports.len();
    let export_count = project.exports.len();
    let sym_count = loaded.symbols.len();
    let lib_count = project.libraries.len();

    let mut summary = format!(
        "Loaded '{}': {} functions, {} symbols, {} imports, {} exports, {} libraries",
        path.display(),
        func_count,
        sym_count,
        import_count,
        export_count,
        lib_count,
    );
    if debug_sig_count > 0 || debug_type_count > 0 {
        summary.push_str(&format!(
            ", {} debug signatures, {} debug types",
            debug_sig_count, debug_type_count
        ));
    }
    if exception_stats.entries > 0 {
        summary.push_str(&format!(
            ", {} exception-table functions ({} added, {} sized, {} false positives dropped)",
            exception_stats.entries,
            exception_stats.added,
            exception_stats.sized,
            exception_stats.removed,
        ));
    }

    on_progress(AnalysisStage::Done);

    Ok(AnalysisResult {
        project,
        findings,
        func_xref_counts,
        entry_point: loaded.entry_point,
        summary,
    })
}

/// Adopt PE exception-table function ranges for x86-64 images.
///
/// No-op for other formats/architectures and for binaries without a `.pdata`
/// section.
fn apply_exception_tables(
    project: &mut Project,
) -> crate::analysis::exception_tables::ExceptionTableStats {
    if project.binary_format != BinaryFormat::Pe || project.arch != Architecture::X86_64 {
        return Default::default();
    }
    let entries = crate::analysis::exception_tables::parse_pe_x64_runtime_functions(
        &project.memory_map,
        project.image_base,
    );
    project.functions.apply_runtime_functions(&entries)
}

fn propagate_types(
    project: &mut Project,
    disasm: Option<&Disassembler>,
    debug_info: &debuginfo::DebugInfo,
    cancellation: Option<&AnalysisCancellation>,
) -> Result<()> {
    // Lift each function to IL with explicit call ABI effects so the
    // propagator can run backward inference across calls. Cancellation-aware;
    // functions whose arch ABI is unmodelled or that fail to lift are skipped.
    //
    // Each function's IL is summarized into call-flow facts and then
    // dropped: retaining every function's MLIL at once costs gigabytes on a
    // large binary, and inference only ever reads the facts.
    //
    // Functions are independent, so the lift is split across threads. Each
    // worker builds its own `Disassembler` (Capstone is `!Send`) and takes a
    // contiguous chunk; concatenating the chunk results in order reproduces
    // the sequential fact order exactly.
    let propagator = TypePropagator::new(
        &project.functions,
        &project.xrefs,
        &project.type_libs,
        &project.imports,
    );
    let seeds = propagator.signature_seeds(debug_info, &project.types);
    let mut call_flow_facts = Vec::new();
    let mut flows = Vec::new();
    if let Some(decoder) = disasm {
        let order = decoder.endianness;
        let functions = &project.functions.functions;
        let overrides = project.call_overrides();
        let imports: std::collections::HashSet<_> =
            project.imports.iter().map(|i| i.address).collect();
        let imports = &imports;
        let seeds = &seeds;
        let funcs: Vec<_> = functions
            .values()
            .filter_map(|func| {
                use std::ops::Bound::{Excluded, Unbounded};
                let start = func.start_address;
                let next = functions
                    .range((Excluded(start), Unbounded))
                    .next()
                    .map_or(u64::MAX, |(&a, _)| a);
                let end = func
                    .end_address
                    .unwrap_or_else(|| start.saturating_add(0x400))
                    .min(next)
                    .min(start.saturating_add(0x4000));
                if end <= start {
                    return None;
                }
                let stop = project.code_limit(start, end);
                (stop > start).then_some((func, stop))
            })
            .collect();
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(funcs.len())
            .max(1);
        let chunk_len = funcs.len().div_ceil(workers).max(1);
        let memory = &project.memory_map;
        let (arch, format) = (project.arch, project.binary_format);
        let per_chunk: Vec<_> = std::thread::scope(|scope| -> Result<_> {
            let handles: Vec<_> = funcs
                .chunks(chunk_len)
                .map(|chunk| {
                    scope.spawn(move || -> Result<_> {
                        let mut out = Vec::new();
                        let mut flow = SignatureFlow::default();
                        let d = Disassembler::with_endianness(arch, order)?;
                        for &(func, stop) in chunk {
                            if cancellation.is_some_and(AnalysisCancellation::is_cancelled) {
                                break;
                            }
                            let callee_abi = |site, target| {
                                if overrides.contains_key(&site)
                                    || !(functions.contains_key(&target)
                                        || imports.contains(&target))
                                {
                                    return None;
                                }
                                let cc = functions
                                    .get(&target)
                                    .map_or(func.calling_convention, |f| f.calling_convention);
                                super::abi::abi_registers(arch, cc, format)
                            };
                            if let Some((il, _)) = FunctionIl::lift(
                                memory,
                                &d,
                                arch,
                                format,
                                func,
                                Some(stop),
                                |il, abi| {
                                    if matches!(
                                        arch,
                                        Architecture::X86
                                            | Architecture::X86_64
                                            | Architecture::Arm64
                                    ) {
                                        flow.inspect(
                                            il,
                                            func.start_address,
                                            abi,
                                            callee_abi,
                                            seeds,
                                        );
                                    }
                                },
                            ) {
                                crate::analysis::type_propagation::extract_with_abi(
                                    &il,
                                    &mut out,
                                    arch.pointer_size(),
                                    callee_abi,
                                    |slot| {
                                        if imports.contains(&slot) {
                                            return Some(slot);
                                        }
                                        super::type_propagation::read_pointer(
                                            memory,
                                            slot,
                                            arch.pointer_size(),
                                            order,
                                        )
                                        .filter(|target| functions.contains_key(target))
                                    },
                                );
                            }
                        }
                        Ok((out, flow))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| crate::Error::Internal("Type analysis worker failed".into()))?
                })
                .collect()
        })?;
        // A cancellation observed mid-lift leaves the facts partial; fail
        // here rather than propagating types from an incomplete picture.
        check_cancelled(cancellation)?;
        for (facts, flow) in per_chunk {
            call_flow_facts.extend(facts);
            flows.push(flow);
        }
    }
    let propagator = propagator
        .with_call_flow_facts(call_flow_facts)
        .with_flows(project, flows);
    let type_info = propagator.propagate_seeded(&seeds);
    check_cancelled(cancellation)?;
    // Guesses from an earlier run must never become their own evidence.
    project
        .types
        .function_signatures
        .retain(|_, s| !s.source.is_inferred());
    project.signature_evidence.clear();
    for (addr, info) in type_info {
        if !info.signature_evidence.is_empty() {
            project
                .signature_evidence
                .insert(addr, info.signature_evidence);
        }
        if let Some(ref sig) = info.signature {
            project
                .types
                .function_signatures
                .entry(addr)
                .or_insert_with(|| sig.clone());
            if let Some(func) = project.functions.functions.get_mut(&addr)
                && func.name.starts_with("sub_")
            {
                func.name.clone_from(&sig.name);
            }
        }
    }
    Ok(())
}

fn check_cancelled(cancellation: Option<&AnalysisCancellation>) -> Result<()> {
    if cancellation.is_some_and(AnalysisCancellation::is_cancelled) {
        return Err(crate::error::Error::Analysis(
            "Analysis cancelled".to_string(),
        ));
    }
    Ok(())
}

/// Re-run selected analysis stages on an existing project.
///
/// This is useful after manual edits (e.g., defining new types, adding
/// signatures) to propagate changes without reloading the binary.
pub fn reanalyze(
    project: &mut Project,
    config: &AnalysisConfig,
    on_progress: impl FnMut(AnalysisStage),
) -> Vec<AnalysisFinding> {
    reanalyze_with_cancellation(project, config, None, on_progress).unwrap_or_default()
}

pub fn reanalyze_with_cancellation(
    project: &mut Project,
    config: &AnalysisConfig,
    cancellation: Option<&AnalysisCancellation>,
    on_progress: impl FnMut(AnalysisStage),
) -> Result<Vec<AnalysisFinding>> {
    reanalyze_with_source(project, config, None, cancellation, on_progress)
}

/// Reopened snapshots can use a caller-selected original container. The
/// snapshot itself never supplies a filesystem path for debug extraction.
pub fn reanalyze_with_source(
    project: &mut Project,
    config: &AnalysisConfig,
    source: Option<&Path>,
    cancellation: Option<&AnalysisCancellation>,
    mut on_progress: impl FnMut(AnalysisStage),
) -> Result<Vec<AnalysisFinding>> {
    check_cancelled(cancellation)?;
    if *config == AnalysisConfig::NONE {
        return Err(crate::Error::Analysis(
            "Select at least one analysis stage".into(),
        ));
    }
    if config.extract_debug_info {
        if let Some(path) = source.or_else(|| project.analysis_source()) {
            on_progress(AnalysisStage::ExtractingDebugInfo);
            check_cancelled(cancellation)?;
            let bytes = loader::read_binary(path)?;
            if let Some(report) = &project.triage_report {
                use sha2::{Digest, Sha256};
                if hex::encode(Sha256::digest(&bytes)) != report.sha256 {
                    return Err(crate::Error::DebugInfo(
                        "Original file SHA-256 mismatch".into(),
                    ));
                }
            } else if source.is_some() {
                return Err(crate::Error::DebugInfo(
                    "Missing original file identity".into(),
                ));
            }
            check_cancelled(cancellation)?;
            let info = debuginfo::extract_debug_info(&bytes, project.arch)?;
            let pdb = if project.binary_format == BinaryFormat::Pe {
                let name = loader::pe_debug_path(&bytes)?;
                Some(sibling_pdb_info(
                    path,
                    name.as_deref(),
                    project.arch,
                    project.image_base,
                ))
            } else {
                None
            };
            check_cancelled(cancellation)?;
            project.analysis_source = Some(path.to_owned());
            project.merge_debug_info(info);
            if let Some(pdb) = pdb {
                project.merge_debug_info(pdb);
            }
        } else {
            // In-memory and legacy projects still support the other stages.
            on_progress(AnalysisStage::DebugInfoUnavailable);
            if *config
                == (AnalysisConfig {
                    extract_debug_info: true,
                    ..AnalysisConfig::NONE
                })
            {
                return Err(crate::Error::DebugInfo(
                    "Select the original binary for debug extraction".into(),
                ));
            }
        }
    }
    // Source validation failures leave a clean project clean. Subsequent
    // stages may change persistent state even if a later pass is cancelled.
    project.mark_edited();
    let pinned = project.pinned_functions();
    let result = reanalyze_inner(project, config, cancellation, &mut on_progress, &pinned);
    for f in pinned {
        project.functions.add_function(f);
    }
    project.enforce_listing();
    result
}

fn reanalyze_inner(
    project: &mut Project,
    config: &AnalysisConfig,
    cancellation: Option<&AnalysisCancellation>,
    mut on_progress: impl FnMut(AnalysisStage),
    pinned: &[crate::analysis::functions::Function],
) -> Result<Vec<AnalysisFinding>> {
    // Even a cancelled run can complete some passes before it returns.
    project.clear_decompilations();
    let disasm = project.disassembler().ok();

    if config.discover_functions {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::DiscoveringFunctions);
        if let Some(ref ds) = disasm {
            // Get entry point from first function or 0
            let entry = project
                .functions
                .functions
                .keys()
                .next()
                .copied()
                .unwrap_or(0);
            let _ =
                project
                    .functions
                    .discover_functions(&project.memory_map, ds, entry, project.arch);
        }
        apply_exception_tables(project);
    }

    if config.recursive_descent {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::RecursiveDescent);
        if let Some(ref ds) = disasm {
            let _ = project
                .functions
                .discover_functions_recursive(&project.memory_map, ds);
        }
    }

    for f in pinned {
        project.functions.add_function(f.clone());
    }
    project.enforce_listing();
    if config.scan_strings {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::ScanningStrings);
        project.strings.scan_memory(&project.memory_map);
    }

    if config.scan_xrefs
        && let Some(ref ds) = disasm
    {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::ScanningXrefs);
        project.scan_listing_xrefs(ds)?;
    }

    if config.scan_constants {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::ScanningConstants);
        project.constants.scan(&project.memory_map);
    }

    if config.scan_vtables {
        check_cancelled(cancellation)?;
        let vt_result = crate::analysis::vtable::analyze_with_order(
            &project.memory_map,
            project.arch,
            project.endianness,
        );
        crate::analysis::vtable::auto_link_vtables_to_classes(&vt_result, &mut project.types);
    }

    let mut findings = Vec::new();
    if config.run_analysis_passes {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::RunningAnalysisPasses);
        let mut pm = PluginManager::default();
        pm.register_analysis_pass(Box::new(SuspiciousNamePass));
        pm.register_analysis_pass(Box::new(HeuristicNamePass));
        pm.register_analysis_pass(Box::new(ImportThunkNamePass::new(&project.imports)));

        let sig_db = SignatureDatabase::builtin(project.arch);
        pm.register_analysis_pass(Box::new(SignaturePass::new(sig_db)));

        findings = pm
            .run_all_analysis_passes(
                &project.memory_map,
                &mut project.functions,
                &project.xrefs,
                &project.strings,
            )
            .unwrap_or_default();

        // Re-run struct-pointer inference with evidence, preserving the
        // analyst's accept/reject decisions from the previous run.
        let mut candidates = disasm.as_ref().map_or_else(Vec::new, |decoder| {
            crate::analysis::struct_inference::infer_with_decoder(
                &project.memory_map,
                &project.functions,
                decoder,
            )
        });
        crate::analysis::struct_inference::merge_candidate_statuses(
            &mut candidates,
            &project.struct_candidates,
        );
        findings.extend(crate::analysis::struct_inference::findings_from_candidates(
            &candidates,
        ));
        project.struct_candidates = candidates;
    }

    // Refresh reviewed evidence before using it as a type constraint.
    if config.type_propagation {
        check_cancelled(cancellation)?;
        on_progress(AnalysisStage::TypePropagation);
        propagate_types(project, disasm.as_ref(), &Default::default(), cancellation)?;
    }

    check_cancelled(cancellation)?;
    on_progress(AnalysisStage::Done);
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_pdb_candidates_are_sibling_files_only() {
        let binary = Path::new("samples").join("program.exe");
        assert_eq!(
            sibling_pdb_path(&binary, "program.PDB"),
            Some(binary.with_file_name("program.PDB"))
        );
        for name in [
            "../symbols.pdb",
            r"other\symbols.pdb",
            "NUL.pdb",
            "program.txt",
            "program.pdb:stream",
        ] {
            assert!(sibling_pdb_path(&binary, name).is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn automatic_pdb_open_refuses_links_and_directories() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        let regular = dir.join("regular.pdb");
        std::fs::write(&regular, b"debug data").unwrap();
        let link = dir.join("linked.pdb");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert_eq!(
            open_regular_sibling(&regular)
                .unwrap()
                .metadata()
                .unwrap()
                .len(),
            10
        );
        assert!(open_regular_sibling(&link).is_err());
        assert!(open_regular_sibling(&dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stage_display() {
        assert_eq!(
            AnalysisStage::LoadingBinary.to_string(),
            "Loading binary..."
        );
        assert_eq!(AnalysisStage::Done.to_string(), "Done");
    }

    #[test]
    fn analysis_mode_presets_are_distinct() {
        let quick = AnalysisConfig::for_mode(AnalysisMode::QuickTriage);
        assert!(quick.discover_functions);
        assert!(!quick.recursive_descent);
        assert!(!quick.extract_debug_info);

        let normal = AnalysisConfig::for_mode(AnalysisMode::Normal);
        assert!(normal.recursive_descent);
        assert!(normal.extract_debug_info);
    }

    #[test]
    fn cancellation_flag_round_trips() {
        let cancellation = AnalysisCancellation::new();
        assert!(!cancellation.is_cancelled());
        cancellation.cancel();
        assert!(cancellation.is_cancelled());
    }

    #[test]
    fn reanalysis_cancelled_during_pass_preserves_edits_and_invalidates_cache() {
        let cancel = AnalysisCancellation::new();
        let mut project = Project::new("test".into(), "test.bin".into());
        project.comments.insert(16, "keep".into());
        project.decompilation_cache.insert(16, Default::default());
        let result = reanalyze_with_cancellation(
            &mut project,
            &AnalysisConfig::default(),
            Some(&cancel),
            |_| cancel.cancel(),
        );
        assert!(result.is_err());
        assert_eq!(project.comments[&16], "keep");
        assert!(project.decompilation_cache.is_empty());
    }

    #[test]
    fn debug_only_reanalysis_checks_the_original_before_applying_changes() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let binary = dir.join("triage.pe");
        let (analysis, report) =
            analyze_binary_with_triage(&binary, AnalysisMode::QuickTriage, None, |_| {}).unwrap();
        let mut p = analysis.project;
        p.triage_report = Some(report.into());
        let config = AnalysisConfig {
            extract_debug_info: true,
            ..AnalysisConfig::NONE
        };
        let mut stages = Vec::new();
        reanalyze_with_cancellation(&mut p, &config, None, |s| stages.push(s)).unwrap();
        assert_eq!(
            stages,
            [AnalysisStage::ExtractingDebugInfo, AnalysisStage::Done]
        );
        let db_path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
        p.comments.insert(16, "keep".into());
        p.save_new(&db_path).unwrap();
        drop(p);
        let mut p = Project::load(&db_path).unwrap();
        assert!(p.analysis_source().is_none());
        p.decompilation_cache.insert(16, Default::default());
        let generation = p.edit_generation();
        assert!(reanalyze_with_cancellation(&mut p, &config, None, |_| {}).is_err());
        let wrong = dir.join("two-regions.raw");
        let err = reanalyze_with_source(&mut p, &config, Some(&wrong), None, |_| {}).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));
        assert!(p.analysis_source().is_none());
        assert_eq!(p.edit_generation(), generation);
        assert!(p.decompilation_cache.contains_key(&16));
        reanalyze_with_source(&mut p, &config, Some(&binary), None, |_| {}).unwrap();
        assert_eq!(p.analysis_source(), Some(binary.as_path()));
        assert_eq!(p.comments[&16], "keep");
        assert!(p.decompilation_cache.is_empty());
        drop(p);
        std::fs::remove_file(db_path).unwrap();
    }

    #[test]
    fn reanalysis_observes_cancelled_token() {
        let cancellation = AnalysisCancellation::new();
        cancellation.cancel();
        let mut project = Project::new("test".into(), PathBuf::from("test.bin"));
        let err = reanalyze_with_cancellation(
            &mut project,
            &AnalysisConfig::default(),
            Some(&cancellation),
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("Analysis cancelled"));
    }
}
