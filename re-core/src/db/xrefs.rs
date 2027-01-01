//! Keep the stored cross-reference names and their decoding in one place.
use super::{Database, as_i64, col_u64};
use crate::analysis::xrefs::{Xref, XrefType};
use crate::{Error, Result};
use rusqlite::{Row, params};

fn xref_name(value: XrefType) -> &'static str {
    match value {
        XrefType::Call => "Call",
        XrefType::Jump => "Jump",
        XrefType::DataRead => "DataRead",
        XrefType::DataWrite => "DataWrite",
        XrefType::StringRef => "StringRef",
    }
}

// Borrow SQLite's text only for this row. Unknown legacy names must stay
// distinct from real calls when comparing a snapshot against stored rows.
pub(super) fn stored_type(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<XrefType>> {
    let value = row.get_ref(column)?;
    let name = value.as_str().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(column, value.data_type(), Box::new(e))
    })?;
    Ok(match name {
        "Call" => Some(XrefType::Call),
        "Jump" => Some(XrefType::Jump),
        "DataRead" => Some(XrefType::DataRead),
        "DataWrite" => Some(XrefType::DataWrite),
        "StringRef" => Some(XrefType::StringRef),
        _ => None,
    })
}

impl Database {
    pub(super) fn ensure_xref_indexes(&self) -> Result<()> {
        self.conn
            .execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_xrefs_from ON xrefs(from_address);
                 CREATE INDEX IF NOT EXISTS idx_xrefs_to ON xrefs(to_address);",
            )
            .map_err(|e| Error::Database(e.to_string()))
    }

    pub fn save_xref(&self, xref: &Xref) -> Result<()> {
        self.write_row(
            "INSERT OR REPLACE INTO xrefs (from_address, to_address, xref_type) VALUES (?1, ?2, ?3)",
            params![as_i64(xref.from_address), as_i64(xref.to_address), xref_name(xref.xref_type)],
        )
    }

    pub fn load_xrefs(&self) -> Result<Vec<Xref>> {
        let mut stmt = self
            .conn
            .prepare("SELECT from_address, to_address, xref_type FROM xrefs")
            .map_err(|e| Error::Database(e.to_string()))?;
        stmt.query_map([], |row| {
            Ok(Xref {
                from_address: col_u64(row, 0)?,
                to_address: col_u64(row, 1)?,
                xref_type: stored_type(row, 2)?.unwrap_or(XrefType::Call),
            })
        })
        .and_then(|rows| rows.collect())
        .map_err(|e| Error::Database(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::Project;

    #[test]
    fn round_trip_xrefs() {
        let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
        let db = Database::open(&path).unwrap();
        let types = [
            XrefType::Call,
            XrefType::Jump,
            XrefType::DataRead,
            XrefType::DataWrite,
            XrefType::StringRef,
        ];
        for kind in types {
            db.save_xref(&Xref {
                from_address: u64::MAX,
                to_address: 32,
                xref_type: kind,
            })
            .unwrap();
        }
        let loaded = db.load_xrefs().unwrap();
        assert_eq!(loaded.len(), types.len());
        for kind in types {
            assert!(
                loaded.iter().any(|r| r.from_address == u64::MAX
                    && r.to_address == 32
                    && r.xref_type == kind)
            );
        }
        drop(db);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unknown_stored_type_is_normalized_on_resave() {
        let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
        let mut project = Project::new("test".into(), "fixture".into());
        project.save_new(&path).unwrap();
        drop(project);
        let db = Database::open_existing(&path).unwrap();
        db.conn
            .execute("INSERT INTO xrefs VALUES (1, 2, 'legacy')", [])
            .unwrap();
        drop(db);
        let mut loaded = Project::load(&path).unwrap();
        assert_eq!(
            loaded.xrefs.from_address_xrefs[&1][0].xref_type,
            XrefType::Call
        );
        loaded.save(&path).unwrap();
        drop(loaded);
        let db = Database::read_only(&path).unwrap();
        let stored: String = db
            .conn
            .query_row("SELECT xref_type FROM xrefs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(stored, "Call");
        assert_eq!(db.load_xrefs().unwrap().len(), 1);
        drop(db);
        std::fs::remove_file(path).unwrap();
    }
}
