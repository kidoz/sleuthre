//! Exercise on-disk compatibility and SQLite recovery across a process exit.
use re_core::project::{Project, ProposalOrigin, ReviewDecision};
use std::path::PathBuf;

// The v0.8.2 re-mcp binary opened triage.pe, proposed a comment at its entry
// point and saved the project. Every test works on its own disposable copy.
const FIXTURE: &[u8] = include_bytes!("fixtures/triage-v0.8.2.slre.gz");
const ENTRY: u64 = 0x140001000;

fn path(id: uuid::Uuid) -> PathBuf {
    std::env::temp_dir().join(format!("compat-{id}.slre"))
}

fn copy_fixture(id: uuid::Uuid) -> PathBuf {
    let path = path(id);
    let mut file = std::fs::File::create_new(&path).unwrap();
    std::io::copy(&mut flate2::read::GzDecoder::new(FIXTURE), &mut file).unwrap();
    path
}

#[test]
fn previous_release_keeps_proposals_and_recipe_after_incremental_save() {
    let path = copy_fixture(uuid::Uuid::new_v4());
    let mut p = Project::load(&path).unwrap();
    assert_eq!(p.analysis_recipe.as_ref().unwrap().version, "0.8.2");
    assert_eq!(p.pending_actions().len(), 1);
    let proposal = &p.pending_actions()[0];
    assert_eq!(proposal.origin, ProposalOrigin::Mcp);
    let id = proposal.id;
    p.review_action(id, ReviewDecision::Accepted).unwrap();
    p.save(&path).unwrap();
    drop(p);
    let saved = Project::read_snapshot(&path).unwrap();
    assert_eq!(saved.comments()[&ENTRY], "Review entry point");
    assert!(saved.pending_actions().is_empty());
    assert_eq!(saved.review_history()[0].proposal.id, id);
    assert_eq!(saved.analysis_recipe.as_ref().unwrap().version, "0.8.2");
    // Resaving cannot attest that the current engine produced the old report.
    assert!(!saved.analysis_recipe.as_ref().unwrap().is_current());
    assert!(saved.prepare_replay().is_err());
    drop(saved);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn interrupted_transaction_recovers_on_next_writable_open() {
    const CHILD: &str = "SLEUTHRE_TEST_INTERRUPTED_SNAPSHOT";
    if let Ok(value) = std::env::var(CHILD) {
        let path = path(uuid::Uuid::parse_str(&value).unwrap());
        let db = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=DELETE;
            BEGIN IMMEDIATE;
            DELETE FROM functions;
            UPDATE metadata SET value='partial' WHERE key='revision';",
        )
        .unwrap();
        // Force dirty pages out, then exit without running SQLite's drop handler.
        db.cache_flush().unwrap();
        std::process::exit(42);
    }
    let id = uuid::Uuid::new_v4();
    let path = copy_fixture(id);
    let original = std::fs::read(&path).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "interrupted_transaction_recovers_on_next_writable_open",
        ])
        .env(CHILD, id.to_string())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(42));
    assert_ne!(std::fs::read(&path).unwrap(), original);
    assert!(path.with_extension("slre-journal").is_file());
    let mut project = Project::load(&path).unwrap();
    assert!(project.functions.functions.contains_key(&ENTRY));
    assert_eq!(project.pending_actions().len(), 1);
    assert!(!path.with_extension("slre-journal").exists());
    project.set_bookmark(ENTRY, Some("after recovery"));
    project.save(&path).unwrap();
    drop(project);
    let reopened = Project::read_snapshot(&path).unwrap();
    assert_eq!(reopened.bookmarks()[&ENTRY], "after recovery");
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}
