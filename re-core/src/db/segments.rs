//! Update mapped bytes within the same revision transaction as the rest of the snapshot.
use super::{Database, as_i64, col_u64};
use crate::memory::{MemorySegment, Permissions};
use crate::{Error, Result};
use rusqlite::{MAIN_DB, OptionalExtension, params};
use std::collections::HashSet;

const BLOCK: usize = 64 * 1024;

impl Database {
    /// Called after the size preflight. Read directly into the final buffer
    /// instead of asking SQLite to materialize the whole BLOB as a column.
    pub(super) fn read_segment_blobs(
        &self,
        mut remaining: u64,
    ) -> rusqlite::Result<Vec<MemorySegment>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, start, size, rowid, permissions, typeof(data) = 'blob'
             FROM segments ORDER BY start",
        )?;
        let rows = stmt.query_map([], |row| {
            let size = col_u64(row, 2)?;
            let id = row.get(3)?;
            let is_blob: bool = row.get(5)?;
            let blob = self.conn.blob_open(MAIN_DB, "segments", "data", id, true)?;
            // Standalone callers may not hold a read transaction across the preflight.
            if !is_blob || blob.len() as u64 != size || size > remaining {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Blob,
                    "Invalid segment data or allocation limit exceeded".into(),
                ));
            }
            remaining -= size;
            let mut data = vec![0; blob.len()];
            if !data.is_empty() {
                blob.read_at_exact(&mut data, 0)?;
            }
            blob.close()?;
            Ok(MemorySegment {
                name: row.get(0)?,
                start: col_u64(row, 1)?,
                size,
                data,
                permissions: Permissions::from_bits_truncate(row.get(4)?),
            })
        })?;
        rows.collect()
    }

    /// Compare the actual bytes because callers can mutate the public memory map
    /// without going through the undo stack. No dirty state survives a rollback.
    pub(crate) fn sync_segments(&self, segments: &[MemorySegment]) -> Result<()> {
        let mut remaining = crate::loader::MAX_TOTAL_SEGMENT_SIZE;
        let mut live = HashSet::with_capacity(segments.len());
        for seg in segments {
            if seg.size != seg.data.len() as u64 || !live.insert(seg.start) {
                return Err(Error::Database(format!(
                    "Invalid or duplicate segment at {:#x}",
                    seg.start
                )));
            }
            remaining = remaining.checked_sub(seg.size).ok_or_else(|| {
                Error::Database("Project segment data exceeds allocation limit".into())
            })?;
        }
        self.update_segments(segments, &live)
            .map_err(|e| Error::Database(e.to_string()))
    }

    fn update_segments(
        &self,
        segments: &[MemorySegment],
        live: &HashSet<u64>,
    ) -> rusqlite::Result<()> {
        let mut stale = Vec::new();
        {
            let mut list = self.conn.prepare("SELECT start FROM segments")?;
            let mut rows = list.query([])?;
            while let Some(row) = rows.next()? {
                let address = col_u64(row, 0)?;
                if !live.contains(&address) {
                    stale.push(as_i64(address));
                }
            }
        }
        for start in stale {
            self.conn
                .prepare_cached("DELETE FROM segments WHERE start=?1")?
                .execute([start])?;
        }

        let mut lookup = self.conn.prepare_cached(
            "SELECT rowid FROM segments WHERE start=?1 AND name IS ?2 AND size=?3
             AND permissions=?4 AND typeof(data)='blob' AND length(data)=?3",
        )?;
        let mut scratch = Vec::new();
        for seg in segments {
            let args = params![
                as_i64(seg.start),
                seg.name,
                as_i64(seg.size),
                seg.permissions.bits()
            ];
            let existing: Option<i64> = lookup.query_row(args, |r| r.get(0)).optional()?;
            let rowid = if let Some(id) = existing {
                id
            } else {
                // Reserve the exact length without binding another full-size copy.
                self.conn
                    .prepare_cached(
                        "INSERT OR REPLACE INTO segments (start, name, size, permissions, data)
                     VALUES (?1, ?2, ?3, ?4, zeroblob(?3))",
                    )?
                    .execute(args)?;
                self.conn.last_insert_rowid()
            };
            if seg.data.is_empty() {
                continue;
            }
            let mut blob = self
                .conn
                .blob_open(MAIN_DB, "segments", "data", rowid, false)?;
            if existing.is_none() {
                blob.write_at(&seg.data, 0)?;
            } else {
                scratch.resize(BLOCK.min(seg.data.len()), 0);
                for (i, bytes) in seg.data.chunks(BLOCK).enumerate() {
                    let offset = i * BLOCK;
                    let old = &mut scratch[..bytes.len()];
                    blob.read_at_exact(old, offset)?;
                    if old != bytes {
                        blob.write_at(bytes, offset)?;
                    }
                }
            }
            blob.close()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database() -> Database {
        let db = Database {
            conn: rusqlite::Connection::open_in_memory().unwrap(),
            db_path: Default::default(),
        };
        db.init_schema().unwrap();
        db
    }

    fn segment(start: u64, length: usize) -> MemorySegment {
        MemorySegment {
            start,
            size: length as u64,
            name: "data".into(),
            permissions: Permissions::READ,
            data: vec![0x55; length],
        }
    }

    #[test]
    fn unchanged_and_patched_segments_keep_their_rows_and_roll_back_together() {
        let db = database();
        let mut segments = [segment(0, BLOCK * 2 + 1), segment(u64::MAX - 2, 2)];
        let revision = db
            .write_revision(None, || db.sync_segments(&segments))
            .unwrap();
        db.conn
            .execute_batch(
                "CREATE TEMP TRIGGER no_replacement BEFORE INSERT ON segments
             BEGIN SELECT RAISE(FAIL, 'unexpected segment replacement'); END;",
            )
            .unwrap();
        let revision = db
            .write_revision(Some(&revision), || db.sync_segments(&segments))
            .unwrap();
        segments[0].data[BLOCK - 1..=BLOCK].copy_from_slice(&[1, 2]);
        segments[0].data[BLOCK * 2] = 3;
        segments[1].data[1] = 4;
        let failed = db.write_revision(Some(&revision), || {
            db.sync_segments(&segments)?;
            Err(Error::Database("cancel snapshot".into()))
        });
        assert!(failed.is_err());
        assert!(
            db.load_segments()
                .unwrap()
                .iter()
                .all(|s| s.data.iter().all(|b| *b == 0x55))
        );
        db.write_revision(Some(&revision), || db.sync_segments(&segments))
            .unwrap();
        let saved = db.load_segments().unwrap();
        for seg in segments {
            assert_eq!(
                saved.iter().find(|s| s.start == seg.start).unwrap().data,
                seg.data
            );
        }
        assert!(
            db.write_revision(Some(&revision), || db.sync_segments(&[]))
                .is_err()
        );
        assert_eq!(db.load_segments().unwrap().len(), 2);
    }

    #[test]
    fn segment_read_requires_blob_storage_and_rechecks_budget() {
        let db = database();
        db.save_segment(&segment(0, 4)).unwrap();
        assert!(db.read_segment_blobs(3).is_err());
        db.conn
            .execute("UPDATE segments SET data='abcd'", [])
            .unwrap();
        assert!(db.load_segments().is_err());
    }

    #[test]
    fn segment_sync_replaces_metadata_and_removes_obsolete_ranges() {
        let db = database();
        let initial = [segment(1, 3), segment(8, 3)];
        let revision = db
            .write_revision(None, || db.sync_segments(&initial))
            .unwrap();
        let mut changed = segment(1, 4);
        changed.name = "renamed".into();
        changed.permissions |= Permissions::EXECUTE;
        changed.data[3] = 42;
        let revision = db
            .write_revision(Some(&revision), || {
                db.sync_segments(&[changed, segment(16, 0)])
            })
            .unwrap();
        let saved = db.load_segments().unwrap();
        assert_eq!(saved.len(), 2);
        assert_eq!(saved[0].name, "renamed");
        assert!(saved[0].permissions.contains(Permissions::EXECUTE));
        assert_eq!(saved[0].data, [0x55, 0x55, 0x55, 42]);
        assert_eq!(saved[1].start, 16);
        assert!(saved[1].data.is_empty());
        let mut bad = segment(0, 3);
        bad.size = 4;
        assert!(
            db.write_revision(Some(&revision), || db.sync_segments(&[bad]))
                .is_err()
        );
        assert_eq!(db.load_segments().unwrap()[0].data, saved[0].data);
        db.write_revision(Some(&revision), || db.sync_segments(&[]))
            .unwrap();
        assert!(db.load_segments().unwrap().is_empty());
    }
}
