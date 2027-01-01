//! Run each case in a fresh process to measure peak resident memory separately.
use re_core::analysis::{entropy::compute_entropy_map, strings::StringsManager};
use re_core::memory::{MemoryMap, MemorySegment, Permissions};
use re_core::project::Project;
use std::time::Instant;

const SIZE: usize = 32 * 1024 * 1024;
const BASE: u64 = 0x400000;

fn fixture(data: Vec<u8>) -> MemoryMap {
    let mut memory = MemoryMap::default();
    memory
        .add_segment(MemorySegment {
            name: ".data".into(),
            start: BASE,
            size: data.len() as u64,
            data,
            permissions: Permissions::READ,
        })
        .unwrap();
    memory
}

fn strings() {
    let memory = fixture([b'A', 0].repeat(SIZE / 2));
    let mut strings = StringsManager::default();
    let start = Instant::now();
    strings.scan_memory(&memory);
    let elapsed = start.elapsed();
    assert_eq!(strings.strings.len(), 1);
    let string = &strings.strings[0];
    assert_eq!(string.address, BASE);
    assert_eq!(string.value.len(), SIZE / 2);
    assert!(string.value.bytes().all(|b| b == b'A'));
    println!("strings {:.3} ms", elapsed.as_secs_f64() * 1000.);
}

fn entropy() {
    let memory = fixture((0..SIZE).map(|i| i as u8).collect());
    let start = Instant::now();
    let map = compute_entropy_map(&memory, 256, 256);
    let elapsed = start.elapsed();
    assert_eq!(map.samples.len(), SIZE / 256);
    assert!(map.samples.iter().all(|s| s.entropy == 8.));
    println!("entropy {:.3} ms", elapsed.as_secs_f64() * 1000.);
}

fn snapshots() {
    let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
    let mut project = Project::new("bench".into(), "fixture".into());
    project.memory_map = fixture(vec![0x55; SIZE]);
    let start = Instant::now();
    project.save_new(&path).unwrap();
    println!(
        "image_create {:.3} ms",
        start.elapsed().as_secs_f64() * 1000.
    );
    for index in 0..5 {
        project.set_comment(BASE + index, Some("review"));
        let start = Instant::now();
        project.save(&path).unwrap();
        println!(
            "comment_save {:.3} ms",
            start.elapsed().as_secs_f64() * 1000.
        );
    }
    for index in 0..5 {
        project
            .memory_map
            .write_data(BASE + 65535 + index, &[0x77])
            .unwrap();
        let start = Instant::now();
        project.save(&path).unwrap();
        println!("patch_save {:.3} ms", start.elapsed().as_secs_f64() * 1000.);
    }
    drop(project);
    let read = Project::read_snapshot(&path).unwrap();
    assert_eq!(read.comments().len(), 5);
    assert_eq!(
        read.memory_map.get_data(BASE + 65534, 7).unwrap(),
        [0x55, 0x77, 0x77, 0x77, 0x77, 0x77, 0x55]
    );
    drop(read);
    std::fs::remove_file(path).unwrap();
}

// Exercise the initial write of a large analysis separately from mapped bytes.
fn xrefs() {
    use re_core::analysis::xrefs::{Xref, XrefType};

    const COUNT: u64 = 300_000;
    let target = |index: u64| BASE + 16 * (index % 8192);
    let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
    let mut project = Project::new("bench".into(), "fixture".into());
    for index in 0..COUNT {
        project.xrefs.add_xref(Xref {
            from_address: BASE + index * 4,
            to_address: target(index),
            xref_type: XrefType::Call,
        });
    }
    let start = Instant::now();
    project.save_new(&path).unwrap();
    println!(
        "xref_create {:.3} ms",
        start.elapsed().as_secs_f64() * 1000.
    );
    project.set_comment(BASE, Some("review"));
    let start = Instant::now();
    project.save(&path).unwrap();
    println!("xref_save {:.3} ms", start.elapsed().as_secs_f64() * 1000.);
    drop(project);
    let read = Project::read_snapshot(&path).unwrap();
    assert_eq!(read.comments()[&BASE], "review");
    let edges = &read.xrefs.from_address_xrefs;
    assert_eq!(edges.len() as u64, COUNT);
    for index in 0..COUNT {
        let rows = &edges[&(BASE + index * 4)];
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].to_address, target(index));
        assert_eq!(rows[0].xref_type, XrefType::Call);
    }
    drop(read);
    std::fs::remove_file(path).unwrap();
}

fn dense() {
    use re_core::analysis::functions::Function;
    use re_core::project::UndoCommand;

    let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
    let mut project = Project::new("bench".into(), "fixture".into());
    project.memory_map = fixture(vec![0x90; 65536]);
    for address in (BASE..BASE + 65536).step_by(16) {
        project.functions.add_function(Function {
            name: format!("fn_{address:x}"),
            start_address: address,
            end_address: Some(address + 16),
            calling_convention: Default::default(),
            stack_frame_size: 0,
        });
        project.set_comment(address, Some("Check the return value"));
        project.execute(UndoCommand::AddBookmark {
            address,
            note: "Investigate".into(),
        });
        project.execute(UndoCommand::AddTag {
            address,
            tag: "review".into(),
        });
    }
    project.save_new(&path).unwrap();
    for index in 0..10 {
        project.set_comment(BASE + index * 16, Some("Reviewed"));
        let start = Instant::now();
        project.save(&path).unwrap();
        println!("dense_save {:.3} ms", start.elapsed().as_secs_f64() * 1000.);
    }
    drop(project);
    let read = Project::read_snapshot(&path).unwrap();
    assert_eq!(read.functions.functions.len(), 4096);
    assert_eq!(read.comments().len(), 4096);
    assert_eq!(
        read.comments()
            .values()
            .filter(|v| *v == "Reviewed")
            .count(),
        10
    );
    assert_eq!(read.bookmarks().len(), 4096);
    assert_eq!(read.tags().len(), 4096);
    drop(read);
    std::fs::remove_file(path).unwrap();
}

fn main() {
    for case in std::env::args().skip(1) {
        match case.as_str() {
            "strings" => strings(),
            "entropy" => entropy(),
            "snapshots" => snapshots(),
            "dense" => dense(),
            "xrefs" => xrefs(),
            "--bench" | "--test" => (),
            _ => panic!("Expected strings, entropy, snapshots, dense or xrefs"),
        }
    }
}
