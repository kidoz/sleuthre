use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn raw(fixture: &str, args: &[&str]) -> Output {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../re-core/tests/fixtures");
    Command::new(env!("CARGO_BIN_EXE_re-cli"))
        .arg("raw")
        .arg(fixtures.join(fixture))
        .args(args)
        .output()
        .unwrap()
}

fn instructions(output: Output) -> Vec<Value> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn maps_two_file_slices_and_preserves_the_gap() {
    let regions = ["--region", "low:0:4:0x1000", "--region", "high:4:4:0x8000"];
    let options = [
        "--arch",
        "mips",
        "--byte-order",
        "little",
        "--entry",
        "0x8001",
    ];
    let output = raw("two-regions.raw", &[&regions[..], &options].concat());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "MIPS, entry=0x8001, byte order=Little",
        "low: file offset 0x0, length 0x4, start 0x1000",
        "high: file offset 0x4, length 0x4, start 0x8000",
    ] {
        assert!(summary.contains(expected), "{summary}");
    }
    // x86 can decode a single byte, so the CLI can inspect even the tail of a region.
    for (address, expected) in [
        ("0x1001", Some("42")),
        ("0x8001", Some("46")),
        ("0x1004", None),
    ] {
        let options = [
            "--arch", "x86", "--entry", address, "--count", "1", "--json",
        ];
        let result = instructions(raw("two-regions.raw", &[&regions[..], &options].concat()));
        assert_eq!(
            result.first().map(|i| i["bytes"].as_str().unwrap()),
            expected
        );
    }
}

#[test]
fn rejects_overlapping_or_malformed_mappings() {
    let common = ["--arch", "mips", "--region", "low:0:4:0x1000"];
    for (extra, messages) in [
        (
            ["--region", "high:4:4:0x1002"],
            &["overlaps", "'low'", "'high'"][..],
        ),
        (
            ["--region", "high:4:5:0x8000"],
            &["high", "exceeds input size"],
        ),
        (["--region", "high:four:4:0x8000"], &["invalid file offset"]),
        (["--region", "high:4:4"], &["NAME:FILE_OFFSET:LENGTH:START"]),
        (["--base", "0x2000"], &["--base", "--region"]),
        (["--byte-order", "unknown"], &["little or big"]),
    ] {
        let output = raw("two-regions.raw", &[&common[..], &extra].concat());
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        for msg in messages {
            assert!(error.contains(msg), "{error}");
        }
    }
}

#[test]
fn decodes_four_byte_mips_regions_in_the_selected_order() {
    // Both halves encode addiu $t0, $zero, 1, in opposite byte orders.
    for (order, region, address) in [
        ("little", "code:0:4:0x1000", "0x1000"),
        ("big", "code:4:4:0x8000", "0x8000"),
    ] {
        let decoded = instructions(raw(
            "mips-addiu.raw",
            &[
                "--arch",
                "mips",
                "--region",
                region,
                "--byte-order",
                order,
                "--json",
            ],
        ));
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0]["address"], address);
        assert_eq!(decoded[0]["mnemonic"], "addiu");
        assert_eq!(decoded[0]["operands"], "$t0, $zero, 1");
    }
}

#[test]
fn base_maps_the_whole_file_with_an_optional_entry() {
    let decoded = instructions(raw(
        "two-regions.raw",
        &[
            "--arch", "x86", "--base", "0x4000", "--entry", "0x4007", "--count", "1", "--json",
        ],
    ));
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0]["address"], "0x4007");
    assert_eq!(decoded[0]["bytes"], "48");
}

#[test]
fn mips_defaults_preserve_legacy_decoding_and_the_region_loader_default() {
    for (option, value, expected) in [
        ("--base", "0x1000", "01 00 08 24"),
        ("--region", "code:4:4:0x1000", "24 08 00 01"),
    ] {
        let decoded = instructions(raw(
            "mips-addiu.raw",
            &["--arch", "mips", option, value, "--count", "1", "--json"],
        ));
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0]["bytes"], expected);
        assert_eq!(decoded[0]["mnemonic"], "addiu");
        assert_eq!(decoded[0]["operands"], "$t0, $zero, 1");
    }
}

#[test]
fn big_endian_elf_uses_the_same_decoder_before_and_after_save() {
    use re_core::analysis::pipeline::analyze_loaded;
    use re_core::loader::load_binary;
    use re_core::project::Project;
    // ELF32 MSB, one executable PT_LOAD with addiu $sp, $sp, -32.
    let mut image = vec![0u8; 256];
    image[..7].copy_from_slice(b"\x7fELF\x01\x02\x01");
    for (offset, value) in [(16, 2u16), (18, 8), (40, 52), (42, 32), (44, 1), (46, 40)] {
        image[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    }
    for (offset, value) in [
        (20, 1u32),
        (24, 0x1000),
        (28, 52),
        (52, 1),
        (56, 256),
        (60, 0x1000),
        (64, 0x1000),
        (68, 8),
        (72, 8),
        (76, 5),
        (80, 256),
    ] {
        image[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    image.extend_from_slice(&[0x27, 0xbd, 0xff, 0xe0, 0, 0, 0, 0]);
    let path = std::env::temp_dir().join(format!("sleuthre-mips-{}.elf", std::process::id()));
    let db = path.with_extension("slre");
    std::fs::write(&path, image).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_re-cli"))
        .arg("disasm")
        .arg(&path)
        .args(["--address", "0x1000", "--count", "1", "--json"])
        .output()
        .unwrap();
    assert_eq!(instructions(output)[0]["mnemonic"], "addiu");
    let check = |p: &Project| {
        let insn = p
            .disassembler()
            .unwrap()
            .disassemble_one(&p.memory_map, 0x1000)
            .unwrap();
        assert_eq!(insn.mnemonic, "addiu");
    };
    let mut p = analyze_loaded(&path, load_binary(&path).unwrap(), |_| {})
        .unwrap()
        .project;
    check(&p);
    p.save_new(&db).unwrap();
    drop(p);
    std::fs::remove_file(path).unwrap();
    check(&Project::load(&db).unwrap());
    std::fs::remove_file(db).unwrap();
}
