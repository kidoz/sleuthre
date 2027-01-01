//! Deterministic interchange of analyst-authored project state.
use super::Project;
use crate::Result;

/// Changed records in a successful [`Project::import_jsonl`] batch.
#[derive(Debug, Clone, Default)]
pub struct ImportStats {
    pub comments: usize,
    pub renames: usize,
    pub bookmarks: usize,
    pub tags: usize,
    pub overlays: usize,
    pub types: usize,
}

impl Project {
    /// Export the project's analyst-authored state as deterministic JSON Lines
    /// so that changes can be diffed and merged via git.
    ///
    /// Each line is an independent JSON document tagged with a `kind`. Lines
    /// are emitted in a stable order (addresses ascending, names alphabetical)
    /// so that semantically identical projects produce byte-identical output.
    /// Only human-editable data is exported — reproducible analysis artifacts
    /// (functions, xrefs, strings) are intentionally omitted so the export
    /// stays small and focused on user intent.
    pub fn export_jsonl(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();

        // 1. Metadata header (stable first line).
        let meta = serde_json::json!({
            "kind": "meta",
            "name": self.name,
            "arch": self.arch.display_name(),
            "format": format!("{:?}", self.binary_format),
            "version": 1,
        });
        let _ = writeln!(out, "{}", meta);

        // 2. Comments, ordered by address.
        let mut comments: Vec<_> = self.comments.iter().collect();
        comments.sort_by_key(|(a, _)| **a);
        for (&address, text) in comments {
            let rec = serde_json::json!({
                "kind": "comment",
                "address": format!("0x{:x}", address),
                "text": text,
            });
            let _ = writeln!(out, "{}", rec);
        }

        // 3. Function renames (only those diverging from auto-generated names).
        let mut funcs: Vec<_> = self.functions.functions.values().collect();
        funcs.sort_by_key(|f| f.start_address);
        for func in funcs {
            let auto = format!("sub_{:x}", func.start_address);
            if func.name != auto {
                let rec = serde_json::json!({
                    "kind": "rename",
                    "address": format!("0x{:x}", func.start_address),
                    "name": func.name,
                });
                let _ = writeln!(out, "{}", rec);
            }
        }

        // 4. Bookmarks.
        for (&address, note) in self.bookmarks.iter() {
            let rec = serde_json::json!({
                "kind": "bookmark",
                "address": format!("0x{:x}", address),
                "note": note,
            });
            let _ = writeln!(out, "{}", rec);
        }

        // 5. Tags.
        for (&address, tags) in self.tags.iter() {
            let mut sorted = tags.clone();
            sorted.sort();
            for tag in sorted {
                let rec = serde_json::json!({
                    "kind": "tag",
                    "address": format!("0x{:x}", address),
                    "tag": tag,
                });
                let _ = writeln!(out, "{}", rec);
            }
        }

        self.write_layout_jsonl(&mut out);
        out
    }

    pub(super) fn write_layout_jsonl(&self, out: &mut String) {
        use std::fmt::Write;

        // 6. Struct overlays.
        let mut overlays = self.struct_overlays.clone();
        overlays.sort_by(|a, b| a.address.cmp(&b.address).then(a.label.cmp(&b.label)));
        for overlay in &overlays {
            let rec = serde_json::json!({
                "kind": "overlay",
                "address": format!("0x{:x}", overlay.address),
                "type_name": overlay.type_name,
                "count": overlay.count,
                "label": overlay.label,
            });
            let _ = writeln!(out, "{}", rec);
        }

        // 7. User-defined types, alphabetical.
        let mut type_names: Vec<&String> = self.types.types.keys().collect();
        type_names.sort();
        for name in type_names {
            if let Some(ty) = self.types.types.get(name) {
                let rec = serde_json::json!({
                    "kind": "type",
                    "name": name,
                    "definition": ty,
                });
                let _ = writeln!(out, "{}", rec);
            }
        }
    }

    /// Add or replace records from [`Self::export_jsonl`] as one validated batch.
    /// Unknown record kinds and renames without a local function are skipped.
    /// A changed batch starts new undo history, like an accepted merge.
    pub fn import_jsonl(&mut self, content: &str) -> Result<ImportStats> {
        super::merge::import_records(self, content)
    }
}
