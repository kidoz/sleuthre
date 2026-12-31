use std::path::Path;
use std::process::Command;

#[test]
fn triage_matches_the_reference_report_on_each_run() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../re-core/tests/fixtures/triage.pe");
    let expected = include_str!("../../re-core/tests/fixtures/triage.json");
    for _ in 0..2 {
        let output = Command::new(env!("CARGO_BIN_EXE_re-cli"))
            .arg("triage")
            .arg(&fixture)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::str::from_utf8(&output.stdout).unwrap(), expected);
    }
}

#[test]
fn markdown_export_matches_the_fixture() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../re-core/tests/fixtures/triage.pe");
    let output = Command::new(env!("CARGO_BIN_EXE_re-cli"))
        .args(["triage", "--format", "markdown"])
        .arg(&fixture)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::str::from_utf8(&output.stdout).unwrap(),
        include_str!("../../re-core/tests/fixtures/triage.md")
    );
}

fn two_region_command(subcommand: &str) -> Command {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../re-core/tests/fixtures/two-regions.raw");
    let mut command = Command::new(env!("CARGO_BIN_EXE_re-cli"));
    command.arg(subcommand).arg(fixture);
    command
}

const EIGHT_BYTE_SHA256: &str = "9ac2197d9258257b1ae8463e4214e4cd0a578bc1517f2415928b91be4283fc48";

#[test]
fn raw_triage_exports_the_same_mapped_regions_in_json_and_markdown() {
    let mut command = two_region_command("triage");
    command.args([
        "--arch",
        "mips",
        "--region",
        "high:4:4:0x8000",
        "--region",
        "low:0:4:0x1000",
        "--byte-order",
        "little",
        "--entry",
        "0x8001",
    ]);
    let run = |cmd: &mut Command| {
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let first = run(&mut command);
    assert_eq!(first, run(&mut command));
    assert_eq!(
        first,
        include_str!("../../re-core/tests/fixtures/two-regions.json")
    );
    let report: serde_json::Value = serde_json::from_str(&first).unwrap();
    assert_eq!(report["sha256"], EIGHT_BYTE_SHA256);
    assert_eq!(report["format"], "Raw");
    assert_eq!(report["architecture"], "MIPS");
    assert_eq!(report["byte_order"], "Little");
    assert_eq!(report["entry_point"], "0x8001");
    let segments = report["segments"].as_array().unwrap();
    assert_eq!(segments.len(), 2);
    let md = run(command.args(["--format", "markdown"]));
    for field in [
        EIGHT_BYTE_SHA256,
        "Raw (MIPS)",
        "Byte order: Little",
        "Entry point: `0x8001`",
    ] {
        assert!(md.contains(field), "{md}");
    }
    for (seg, (name, offset, start)) in segments
        .iter()
        .zip([("low", 0, "0x1000"), ("high", 4, "0x8000")])
    {
        assert_eq!(seg["name"], name);
        assert_eq!(seg["file_offset"], offset);
        assert_eq!(seg["start"], start);
        assert_eq!(seg["size"], 4);
        let row = md
            .lines()
            .find(|line| line.contains(&format!("{start}  \"{name}\"")))
            .unwrap();
        assert!(
            row.contains("4 bytes") && row.contains(&format!("file offset {offset:#x}")),
            "{row}"
        );
    }
}

#[test]
fn raw_and_triage_report_the_same_overlap() {
    let error = |cmd| {
        let output = two_region_command(cmd)
            .args([
                "--arch",
                "mips",
                "--region",
                "low:0:4:0x1000",
                "--region",
                "high:4:4:0x1002",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
        String::from_utf8(output.stderr).unwrap()
    };
    let raw = error("raw");
    assert!(raw.contains("overlaps"));
    assert_eq!(error("triage"), raw);
}

#[test]
fn partial_and_whole_file_mappings_hash_all_original_bytes() {
    for (flag, value, offset, length, order) in [
        ("--region", "tail:4:4:0x9000", 4, 4, "Big"),
        ("--base", "0x9000", 0, 8, "Little"),
    ] {
        let output = two_region_command("triage")
            .args(["--arch", "mips", flag, value])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["sha256"], EIGHT_BYTE_SHA256);
        assert_eq!(report["entropy"], 3.0);
        assert_eq!(report["entry_point"], "0x9000");
        assert_eq!(report["byte_order"], order);
        assert_eq!(report["segments"][0]["file_offset"], offset);
        assert_eq!(report["segments"][0]["size"], length);
    }
}

#[test]
fn pe_preview_recovers_the_win64_argument_and_excludes_unreachable_bytes() {
    let output = Command::new(env!("CARGO_BIN_EXE_re-cli"))
        .args(["decompile", "--address", "0x140001000"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../re-core/tests/fixtures/triage.pe"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("OutputDebugStringA(0x140002000LL);"));
    assert!(text.trim_end().ends_with("return;\n}"));
    assert!(!text.contains("goto"));
}

#[test]
fn replay_refuses_an_unversioned_database_without_migration() {
    let path = std::env::temp_dir().join(format!("cli-old-{}.slre", std::process::id()));
    drop(re_core::db::Database::open(&path).unwrap());
    let before = std::fs::read(&path).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_re-cli"))
        .arg("replay")
        .arg(&path)
        .arg("unused")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("before reading a snapshot"));
    assert_eq!(before, std::fs::read(&path).unwrap());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn replay_verifies_a_saved_snapshot_and_rejects_another_file() {
    use re_core::analysis::pipeline::{AnalysisMode, analyze_binary_with_triage};
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../re-core/tests/fixtures");
    let path =
        std::env::temp_dir().join(format!("sleuthre_cli_replay_{}.slre", std::process::id()));
    let pe = dir.join("triage.pe");
    let (mut analysis, report) =
        analyze_binary_with_triage(&pe, AnalysisMode::Normal, None, |_| {}).unwrap();
    analysis.project.triage_report = Some(report.into());
    analysis.project.save_new(&path).unwrap();
    drop(analysis);
    let run = |file: &Path| {
        Command::new(env!("CARGO_BIN_EXE_re-cli"))
            .arg("replay")
            .arg(&path)
            .arg(file)
            .output()
            .unwrap()
    };
    let before = std::fs::read(&path).unwrap();
    let ok = run(&pe);
    let wrong = run(&dir.join("two-regions.raw"));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_file(path).unwrap();
    assert!(ok.status.success());
    assert!(String::from_utf8_lossy(&ok.stdout).contains("matched"));
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("SHA-256 mismatch"));
}

#[test]
fn decompile_project_reads_analyst_edits_without_modifying_snapshot() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../re-core/tests/fixtures/triage.pe");
    let mut p = re_core::analysis::pipeline::analyze_binary(&fixture, |_| {})
        .unwrap()
        .project;
    p.set_call_prototype(
        0x14000100b,
        Some(re_core::project::CallPrototype {
            convention: re_core::analysis::functions::CallingConvention::Win64,
            parameters: vec!["const char *".into()],
        }),
    )
    .unwrap();
    let expected = p
        .decompile_at(&p.disassembler().unwrap(), 0x140001000)
        .unwrap()
        .text;
    let path = std::env::temp_dir().join(format!("cli-snapshot-{}.slre", std::process::id()));
    p.save_new(&path).unwrap();
    drop(p);
    let bytes = std::fs::read(&path).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_re-cli"))
        .args(["decompile", "--project", "--address", "0x140001000"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        expected.trim()
    );
    assert!(expected.contains("OutputDebugStringA((const char *)"));
    assert_eq!(bytes, std::fs::read(&path).unwrap());
    std::fs::remove_file(path).unwrap();
}
