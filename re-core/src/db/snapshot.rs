//! Compare one table at a time inside the project's revision transaction.
//! Public analysis collections can change without an undo command, so the
//! database itself is the baseline. No dirty flags survive rollback or Save As.
use super::{Database, as_i64, col_u64, encoding_name, profile_fields, symbol_kind, xref_name};
use crate::il::hlil::DecompiledCode;
use crate::project::Project;
use crate::types::{TypeAnnotation, VariableInfo};
use crate::{Error, Result};
use rusqlite::{Row, types::ValueRef};
use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::Hash;

struct Snapshot<'a> {
    db: &'a Database,
    create: bool,
}

fn sql_error(error: rusqlite::Error) -> Error {
    Error::Database(error.to_string())
}

fn text(row: &Row<'_>, index: usize, value: &str) -> bool {
    matches!(row.get_ref(index), Ok(ValueRef::Text(bytes)) if bytes == value.as_bytes())
}

fn json(row: &Row<'_>, index: usize, value: &impl serde::Serialize) -> Result<bool> {
    let encoded = serde_json::to_string(value).map_err(|e| Error::Database(e.to_string()))?;
    Ok(text(row, index, &encoded))
}

fn address(row: &Row<'_>) -> rusqlite::Result<u64> {
    col_u64(row, 1)
}

fn name<'a>(row: &Row<'_>) -> rusqlite::Result<Cow<'a, str>> {
    row.get(1).map(Cow::Owned)
}

fn address_label<'a>(row: &Row<'_>) -> rusqlite::Result<(u64, Cow<'a, str>)> {
    Ok((address(row)?, Cow::Owned(row.get(2)?)))
}

impl Snapshot<'_> {
    /// Table and column names are fixed literals below. Only row IDs and
    /// bound values from the existing per-table writers reach write queries.
    fn sync<K: Eq + Hash, T: Copy>(
        &self,
        table: &'static str,
        columns: &'static str,
        items: impl Iterator<Item = (K, T)>,
        key: impl Fn(&Row<'_>) -> rusqlite::Result<K>,
        same: impl Fn(&Row<'_>, T) -> Result<bool>,
        write: impl Fn(T) -> Result<()>,
    ) -> Result<()> {
        if self.create {
            for (_, item) in items {
                write(item)?;
            }
            return Ok(());
        }
        // Keep input order and the existing last-write-wins behavior for
        // repeated keys (e.g. multiple symbols at one address).
        let mut pending = Vec::with_capacity(items.size_hint().0);
        let mut index = HashMap::with_capacity(items.size_hint().0);
        for (key, item) in items {
            if let Some(previous) = index.insert(key, pending.len()) {
                pending[previous] = None;
            }
            pending.push(Some(item));
        }
        if pending.is_empty() {
            self.db
                .conn
                .execute(&format!("DELETE FROM {table}"), [])
                .map_err(sql_error)?;
            return Ok(());
        }
        let mut removed = Vec::new();
        {
            let query = format!("SELECT rowid, {columns} FROM {table}");
            let mut select = self.db.conn.prepare_cached(&query).map_err(sql_error)?;
            let mut rows = select.query([]).map_err(sql_error)?;
            while let Some(row) = rows.next().map_err(sql_error)? {
                let key = key(row).map_err(sql_error)?;
                if let Some(&slot) = index.get(&key) {
                    if let Some(item) = pending[slot]
                        && same(row, item)?
                    {
                        pending[slot] = None;
                    }
                } else {
                    removed.push(row.get::<_, i64>(0).map_err(sql_error)?);
                }
            }
        }
        // Finish the read cursor before modifying its table.
        if !removed.is_empty() {
            let query = format!("DELETE FROM {table} WHERE rowid=?1");
            let mut delete = self.db.conn.prepare_cached(&query).map_err(sql_error)?;
            for id in removed {
                delete.execute([id]).map_err(sql_error)?;
            }
        }
        for item in pending.into_iter().flatten() {
            write(item)?;
        }
        Ok(())
    }

    fn analysis(&self, p: &Project) -> Result<()> {
        self.sync(
            "functions",
            "start_address, name, end_address, calling_convention, stack_frame_size",
            p.functions.functions.values().map(|f| (f.start_address, f)),
            address,
            |r, f| {
                Ok(text(r, 2, &f.name)
                    && r.get::<_, Option<i64>>(3).map_err(sql_error)? == f.end_address.map(as_i64)
                    && json(r, 4, &f.calling_convention)?
                    && r.get::<_, Option<i64>>(5).map_err(sql_error)?
                        == Some(as_i64(f.stack_frame_size)))
            },
            |f| self.db.save_function(f),
        )?;
        self.sync(
            "xrefs",
            "from_address, to_address, xref_type",
            p.xrefs.to_address_xrefs.values().flatten().map(|x| {
                (
                    (
                        x.from_address,
                        x.to_address,
                        Cow::Borrowed(xref_name(x.xref_type)),
                    ),
                    x,
                )
            }),
            |r| Ok((address(r)?, col_u64(r, 2)?, Cow::Owned(r.get(3)?))),
            |_, _| Ok(true),
            |x| self.db.save_xref(x),
        )?;
        if self.create {
            // SQLite can sort the completed table once per index. The primary
            // key still enforces uniqueness throughout the initial write.
            self.db.ensure_xref_indexes()?;
        }
        self.sync(
            "strings",
            "address, value, length, section_name, encoding",
            p.strings.strings.iter().map(|s| (s.address, s)),
            address,
            |r, s| {
                Ok(text(r, 2, &s.value)
                    && col_u64(r, 3).map_err(sql_error)? == s.length as u64
                    && text(r, 4, &s.section_name)
                    && text(r, 5, encoding_name(s.encoding)))
            },
            |s| self.db.save_string(s),
        )?;
        self.sync(
            "constants",
            "address, value_hex, description",
            p.constants.constants.iter().map(|c| (c.address, c)),
            address,
            |r, c| Ok(text(r, 2, &c.value_hex) && text(r, 3, &c.description)),
            |c| self.db.save_constant(c),
        )?;
        self.sync(
            "imports",
            "name, library, address",
            p.imports.iter().map(|i| {
                (
                    (
                        Cow::Borrowed(i.name.as_str()),
                        Cow::Borrowed(i.library.as_str()),
                        i.address,
                    ),
                    i,
                )
            }),
            |r| Ok((name(r)?, Cow::Owned(r.get(2)?), col_u64(r, 3)?)),
            |_, _| Ok(true),
            |i| self.db.save_import(i),
        )?;
        self.sync(
            "exports",
            "address, name",
            p.exports.iter().map(|e| (e.address, e)),
            address,
            |r, e| Ok(text(r, 2, &e.name)),
            |e| self.db.save_export(e),
        )?;
        self.sync(
            "symbols",
            "address, name, size, kind",
            p.symbols.iter().map(|s| (s.address, s)),
            address,
            |r, s| {
                Ok(text(r, 2, &s.name)
                    && col_u64(r, 3).map_err(sql_error)? == s.size
                    && text(r, 4, symbol_kind(s.kind)))
            },
            |s| self.db.save_symbol(s),
        )
    }

    fn annotations(&self, p: &Project) -> Result<()> {
        self.sync(
            "comments",
            "address, text",
            p.comments().iter().map(|(&a, s)| (a, (a, s))),
            address,
            |r, (_, s)| Ok(text(r, 2, s)),
            |(a, s)| self.db.set_comment(a, s),
        )?;
        self.sync(
            "bookmarks",
            "address, note",
            p.bookmarks().iter().map(|(&a, s)| (a, (a, s))),
            address,
            |r, (_, s)| Ok(text(r, 2, s)),
            |(a, s)| self.db.save_bookmark(a, s),
        )?;
        self.sync(
            "tags",
            "address, tag",
            p.tags().iter().flat_map(|(&a, tags)| {
                tags.iter()
                    .map(move |t| ((a, Cow::Borrowed(t.as_str())), (a, t)))
            }),
            address_label,
            |_, _| Ok(true),
            |(a, t)| self.db.save_tag(a, t),
        )?;
        self.sync(
            "struct_overlays",
            "address, label, type_name, count",
            p.struct_overlays
                .iter()
                .map(|s| ((s.address, Cow::Borrowed(s.label.as_str())), s)),
            address_label,
            |r, s| {
                Ok(text(r, 3, &s.type_name) && col_u64(r, 4).map_err(sql_error)? == s.count as u64)
            },
            |s| self.db.save_struct_overlay(s),
        )?;
        self.sync(
            "struct_candidates",
            "function, base, data",
            p.struct_candidates
                .iter()
                .map(|c| ((c.function, Cow::Borrowed(c.base.as_str())), c)),
            address_label,
            |r, c| json(r, 3, c),
            |c| self.db.save_struct_candidate(c),
        )?;
        self.sync(
            "debug_profiles",
            "name, transport, address, exe_path, args, arch_override, save_args",
            p.debug_profiles()
                .iter()
                .map(|d| (Cow::Borrowed(d.name.as_str()), d)),
            name,
            |r, d| {
                let (transport, args) = profile_fields(d)?;
                Ok(text(r, 2, transport)
                    && text(r, 3, &d.address)
                    && text(r, 4, &d.exe_path)
                    && text(r, 5, &args)
                    && r.get::<_, Option<String>>(6).map_err(sql_error)? == d.arch_override
                    && r.get::<_, i64>(7).map_err(sql_error)? == i64::from(d.save_args))
            },
            |d| self.db.save_debug_profile(d),
        )
    }
}

impl Database {
    pub(crate) fn sync_analysis<'a>(
        &self,
        p: &Project,
        create: bool,
        annotations: impl Iterator<Item = &'a TypeAnnotation>,
        globals: impl Iterator<Item = (&'a u64, &'a VariableInfo)>,
        cache: &HashMap<u64, DecompiledCode>,
    ) -> Result<()> {
        let snapshot = Snapshot { db: self, create };
        snapshot.analysis(p)?;
        snapshot.annotations(p)?;
        snapshot.sync(
            "user_types",
            "name, kind, data",
            p.types.types.values().map(|t| (Cow::Borrowed(t.name()), t)),
            name,
            |r, t| Ok(text(r, 2, t.kind_name()) && json(r, 3, t)?),
            |t| self.save_type(t),
        )?;
        snapshot.sync(
            "type_annotations",
            "address, type_ref, name",
            annotations.map(|t| (t.address, t)),
            address,
            |r, t| Ok(json(r, 2, &t.type_ref)? && text(r, 3, &t.name)),
            |t| self.save_type_annotation(t),
        )?;
        snapshot.sync(
            "classes",
            "name, base, vtable_label, vtable_address",
            p.types
                .classes
                .iter()
                .map(|(n, c)| (Cow::Borrowed(n.as_str()), (n, c))),
            name,
            |r, (_, c)| {
                Ok(r.get::<_, Option<String>>(2).map_err(sql_error)? == c.base
                    && r.get::<_, Option<String>>(3).map_err(sql_error)? == c.vtable_label
                    && r.get::<_, Option<i64>>(4).map_err(sql_error)?
                        == c.vtable_address.map(as_i64))
            },
            |(n, c)| self.save_class(n, c),
        )?;
        snapshot.sync(
            "source_lines",
            "address, file, line, column",
            p.types.source_lines.iter().map(|(&a, s)| (a, (a, s))),
            address,
            |r, (_, s)| {
                Ok(text(r, 2, &s.file)
                    && r.get::<_, u32>(3).map_err(sql_error)? == s.line
                    && r.get::<_, Option<i64>>(4).map_err(sql_error)? == s.column.map(i64::from))
            },
            |(a, s)| self.save_source_line(a, s),
        )?;
        snapshot.sync(
            "function_signatures",
            "address, data",
            p.types
                .function_signatures
                .iter()
                .map(|(&a, s)| (a, (a, s))),
            address,
            |r, (_, s)| json(r, 2, s),
            |(a, s)| self.save_function_signature(a, s),
        )?;
        snapshot.sync(
            "global_variables",
            "address, data",
            globals.map(|(&a, s)| (a, (a, s))),
            address,
            |r, (_, s)| json(r, 2, s),
            |(a, s)| self.save_global_variable(a, s),
        )?;
        snapshot.sync(
            "local_variables",
            "function_address, data",
            p.types.local_variables.iter().map(|(&a, s)| (a, (a, s))),
            address,
            |r, (_, s)| json(r, 2, s),
            |(a, s)| self.save_local_variables(a, s),
        )?;
        snapshot.sync(
            "decompilation_cache",
            "address, data",
            cache.iter().map(|(&a, s)| (a, (a, s))),
            address,
            |r, (_, s)| json(r, 2, s),
            |(a, s)| self.save_decompiled_code(a, s),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::functions::Function;
    use crate::analysis::xrefs::{Xref, XrefType};
    use crate::loader::{Symbol, SymbolKind};
    use crate::types::SourceLineInfo;

    #[test]
    fn initial_xref_indexes_commit_and_roll_back_with_the_rows() {
        let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
        std::fs::File::create_new(&path).unwrap();
        let db = Database::open_new_snapshot(&path).unwrap();
        let mut project = Project::new("test".into(), "fixture".into());
        project.xrefs.add_xref(Xref {
            from_address: 16,
            to_address: 32,
            xref_type: XrefType::Call,
        });
        let indexes = || {
            db.conn
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE type='index' AND tbl_name='xrefs'
                     AND name IN ('idx_xrefs_from', 'idx_xrefs_to')",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
        };
        let write = || {
            Snapshot {
                db: &db,
                create: true,
            }
            .analysis(&project)
        };
        assert_eq!(indexes(), 0);
        let failed = db.write_revision(None, || {
            write()?;
            assert_eq!(indexes(), 2);
            Err(Error::Database("abort initial save".into()))
        });
        assert!(failed.is_err());
        assert_eq!(indexes(), 0);
        assert!(db.load_xrefs().unwrap().is_empty());
        db.write_revision(None, write).unwrap();
        assert_eq!(indexes(), 2);
        drop(db);
        let reopened = Database::read_only(&path).unwrap();
        let rows = reopened.load_xrefs().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].from_address, rows[0].to_address), (16, 32));
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn one_edit_writes_only_its_row_and_failed_changes_can_be_retried() {
        let path = std::env::temp_dir().join(format!("{}.slre", uuid::Uuid::new_v4()));
        let mut p = Project::new("test".into(), "fixture".into());
        let high = u64::MAX - 16;
        for address in [1, high] {
            p.set_comment(address, Some("before"));
            p.set_bookmark(address, Some("note"));
            p.set_tag(address, "review", true);
            p.functions.add_function(Function {
                name: "original".into(),
                start_address: address,
                end_address: None,
                calling_convention: Default::default(),
                stack_frame_size: 0,
            });
            p.types.source_lines.insert(
                address,
                SourceLineInfo {
                    file: "main.c".into(),
                    line: 42,
                    column: None,
                },
            );
        }
        for kind in [XrefType::Call, XrefType::Jump] {
            p.xrefs.add_xref(Xref {
                from_address: 1,
                to_address: high,
                xref_type: kind,
            });
        }
        for name in ["first", "last"] {
            p.symbols.push(Symbol {
                name: name.into(),
                address: high,
                size: 2,
                kind: SymbolKind::Object,
            });
        }
        p.save_new(&path).unwrap();
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE writes (table_name TEXT)")
            .unwrap();
        for table in [
            "functions",
            "comments",
            "bookmarks",
            "tags",
            "symbols",
            "xrefs",
            "source_lines",
        ] {
            for op in ["INSERT", "UPDATE", "DELETE"] {
                db.execute_batch(&format!(
                    "CREATE TRIGGER record_{table}_{op} AFTER {op} ON {table}
                     BEGIN INSERT INTO writes VALUES ('{table}'); END;"
                ))
                .unwrap();
            }
        }
        p.save(&path).unwrap();
        p.set_comment(high, Some("after"));
        p.save(&path).unwrap();
        let writes = || {
            db.query_row("SELECT COUNT(*) FROM writes", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(writes(), 1);
        assert_eq!(
            db.query_row("SELECT table_name FROM writes", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "comments"
        );

        // Direct changes bypass edit_generation. All must participate in rollback.
        p.functions.functions.remove(&1);
        p.functions.functions.get_mut(&high).unwrap().end_address = Some(high + 2);
        p.symbols.pop();
        p.xrefs.to_address_xrefs.get_mut(&high).unwrap().pop();
        p.set_tag(high, "review", false);
        p.set_tag(high, "done", true);
        p.set_bookmark(1, None);
        p.set_comment(1, None);
        p.types.source_lines.get_mut(&high).unwrap().column = Some(7);
        db.execute_batch(
            "CREATE TRIGGER reject_line BEFORE INSERT ON source_lines
            BEGIN SELECT RAISE(ABORT, 'stop snapshot'); END;",
        )
        .unwrap();
        assert!(p.save(&path).is_err());
        assert_eq!(writes(), 1);
        let before = Project::read_snapshot(&path).unwrap();
        assert_eq!(before.functions.functions.len(), 2);
        assert_eq!(before.comments()[&high], "after");
        assert_eq!(before.symbols[0].name, "last");
        assert!(before.has_tag(high, "review"));
        drop(before);
        db.execute_batch("DROP TRIGGER reject_line").unwrap();
        p.save(&path).unwrap();
        let changed = writes();
        p.save(&path).unwrap();
        assert_eq!(writes(), changed);
        let after = Project::read_snapshot(&path).unwrap();
        assert_eq!(after.functions.functions.len(), 1);
        assert_eq!(after.functions.functions[&high].end_address, Some(high + 2));
        assert_eq!(after.symbols[0].name, "first");
        assert_eq!(after.xrefs.to_address_xrefs[&high].len(), 1);
        assert_eq!(after.tags()[&high], ["done"]);
        assert_eq!(after.types.source_lines[&high].column, Some(7));
        assert_eq!(after.bookmarks().len(), 1);
        assert_eq!(after.comments().len(), 1);
        drop(after);
        drop(db);
        drop(p);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unwinding_during_save_releases_transaction_for_retry() {
        let db = Database {
            conn: rusqlite::Connection::open_in_memory().unwrap(),
            db_path: Default::default(),
        };
        db.init_schema().unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            db.write_revision(None, || {
                db.set_comment(1, "partial")?;
                panic!("worker interrupted");
            })
        }));
        assert!(result.is_err());
        assert!(db.load_comments().unwrap().is_empty());
        db.write_revision(None, || db.set_comment(1, "retry"))
            .unwrap();
        assert_eq!(db.load_comments().unwrap()[&1], "retry");
    }
}
