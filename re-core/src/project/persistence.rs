//! SQLite snapshot persistence shared by the desktop and headless readers.
use super::{DebugProfile, Project, RawImageMapping};
use crate::analysis::triage::TriageReport;
use crate::arch::{Architecture, Endianness};
use crate::db::Database;
use crate::loader::BinaryFormat;
use crate::{Error, Result};
use std::path::PathBuf;
use std::sync::Arc;

const DECOMPILER_CACHE_VERSION: &str = "55";

impl Project {
    /// Autosave only to the database owned by this session. For a newly
    /// analyzed binary reserve a distinct recovery file before the first save.
    pub fn autosave(&mut self) -> Result<PathBuf> {
        if let Some(db) = &self.db {
            let path = db.path().to_owned();
            self.save(&path)?;
            return Ok(path);
        }
        let path = self
            .path
            .with_extension(format!("recovery-{}.slre", uuid::Uuid::new_v4()));
        self.save_new(&path)?;
        Ok(path)
    }

    /// Create a new project snapshot without replacing an existing file.
    pub fn save_new(&mut self, path: &std::path::Path) -> Result<()> {
        self.save_snapshot(path, true)
    }

    pub fn analysis_source(&self) -> Option<&std::path::Path> {
        self.analysis_source.as_deref()
    }

    pub fn database_path(&self) -> Option<&std::path::Path> {
        self.db.as_ref().map(Database::path)
    }

    pub fn debug_profiles(&self) -> &[DebugProfile] {
        &self.debug_profiles
    }

    pub fn save_debug_profile(&mut self, profile: DebugProfile) -> Result<()> {
        if let Some(db) = &self.db {
            self.saved_revision =
                Some(db.write_revision(self.saved_revision.as_deref(), || {
                    db.save_debug_profile(&profile)
                })?);
        } else {
            self.mark_edited();
        }
        self.debug_profiles.retain(|p| p.name != profile.name);
        self.debug_profiles.push(profile);
        Ok(())
    }

    pub fn delete_debug_profile(&mut self, name: &str) -> Result<bool> {
        if !self.debug_profiles.iter().any(|p| p.name == name) {
            return Ok(false);
        }
        if let Some(db) = &self.db {
            self.saved_revision =
                Some(db.write_revision(self.saved_revision.as_deref(), || {
                    db.delete_debug_profile(name)
                })?);
        } else {
            self.mark_edited();
        }
        self.debug_profiles.retain(|p| p.name != name);
        Ok(true)
    }

    pub(super) fn validate_triage_report(&self) -> Result<()> {
        let Some(report) = &self.triage_report else {
            return Ok(());
        };
        if report.schema_version != TriageReport::SCHEMA_VERSION {
            return Err(Error::Database(format!(
                "Unsupported triage report version {}",
                report.schema_version
            )));
        }
        if report.format != self.binary_format
            || report.architecture != self.arch.display_name()
            || report.sha256.len() != 64
            || !report.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || !(0.0..=8.0).contains(&report.entropy)
        {
            return Err(Error::Database("Invalid triage report header".into()));
        }
        Ok(())
    }

    /// Only overwrite the destination whose revision we own.
    pub fn save(&mut self, db_path: &std::path::Path) -> Result<()> {
        if self.database_path() == Some(db_path) {
            self.save_snapshot(db_path, false)
        } else {
            self.save_new(db_path)
        }
    }

    fn save_snapshot(&mut self, db_path: &std::path::Path, create: bool) -> Result<()> {
        if let Some(mapping) = &self.raw_mapping {
            mapping.validate(self)?;
        }
        self.validate_triage_report()?;
        let new_db = if create {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(db_path)?;
            Some(Database::open(db_path)?)
        } else {
            None
        };
        let db = new_db
            .as_ref()
            .or(self.db.as_ref())
            .ok_or_else(|| Error::Database("No open project database".into()))?;
        let expected = if create {
            None
        } else {
            self.saved_revision.as_deref()
        };
        let revision = db.write_revision(expected, || {
            db.clear_all()?;
            db.set_metadata(
                "pending_actions",
                &serde_json::to_string(&self.pending_actions)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "review_history",
                &serde_json::to_string(&self.review_history)
                    .map_err(|e| Error::Database(format!("Cannot save review history: {e}")))?,
            )?;
            db.set_metadata("decompiler_version", DECOMPILER_CACHE_VERSION)?;
            if let Some(address) = self.view_address {
                db.set_metadata("view_address", &address.to_string())?;
            }

            for seg in &self.memory_map.segments {
                db.save_segment(seg)?;
            }
            for func in self.functions.functions.values() {
                db.save_function(func)?;
            }
            for (&addr, text) in &self.comments {
                db.set_comment(addr, text)?;
            }

            // Persist xrefs
            for xrefs in self.xrefs.to_address_xrefs.values() {
                for xref in xrefs {
                    db.save_xref(xref)?;
                }
            }

            // Persist strings
            for s in &self.strings.strings {
                db.save_string(s)?;
            }

            // Persist constants
            for c in &self.constants.constants {
                db.save_constant(c)?;
            }

            // Persist imports/exports/symbols
            for import in &self.imports {
                db.save_import(import)?;
            }
            for export in &self.exports {
                db.save_export(export)?;
            }
            for sym in &self.symbols {
                db.save_symbol(sym)?;
            }

            // Persist types
            for ty in self.types.types.values() {
                db.save_type(ty)?;
            }
            // Older snapshots stored overlay-generated annotations alongside
            // user annotations. New snapshots can reconstruct the former exactly.
            db.set_metadata("annotation_storage", "explicit")?;
            for ann in self.types.annotations.values() {
                if self.overlay_derived_globals.get(&ann.address) == Some(&true)
                    && self
                        .types
                        .global_variables
                        .get(&ann.address)
                        .is_some_and(|global| {
                            global.name == ann.name && global.type_ref == ann.type_ref
                        })
                {
                    continue;
                }
                db.save_type_annotation(ann)?;
            }

            // Persist bookmarks
            for (&addr, note) in &self.bookmarks {
                db.save_bookmark(addr, note)?;
            }

            // Persist tags
            for (&addr, tags) in &self.tags {
                for tag in tags {
                    db.save_tag(addr, tag)?;
                }
            }

            // Persist function signatures
            for (&addr, sig) in &self.types.function_signatures {
                db.save_function_signature(addr, sig)?;
            }

            // Persist global variables. Entries derived from struct overlays
            // are skipped — they are re-derived on load, so persisting them
            // would strand copies when the overlay is later removed.
            for (&addr, var) in &self.types.global_variables {
                if self.overlay_derived_globals.contains_key(&addr) {
                    continue;
                }
                db.save_global_variable(addr, var)?;
            }

            // Persist local variables
            for (&addr, vars) in &self.types.local_variables {
                db.save_local_variables(addr, vars)?;
            }

            // Persist source lines
            for (&addr, info) in &self.types.source_lines {
                db.save_source_line(addr, info)?;
            }

            // Persist decompilation cache
            for (&addr, code) in &self.decompilation_cache {
                db.save_decompiled_code(addr, code)?;
            }

            // Persist struct overlays
            for overlay in &self.struct_overlays {
                db.save_struct_overlay(overlay)?;
            }

            // Persist struct-inference candidates (evidence + review status)
            for cand in &self.struct_candidates {
                db.save_struct_candidate(cand)?;
            }

            // Persist class metadata (vtable address + base class).
            for (name, info) in &self.types.classes {
                db.save_class(name, info)?;
            }

            // Persist debugger launch/attach profiles.
            for profile in &self.debug_profiles {
                db.save_debug_profile(profile)?;
            }

            // Persist the binary's architecture and format so a reopened project
            // disassembles/decompiles correctly (otherwise it defaults to x86_64).
            db.set_metadata(
                "arch",
                &serde_json::to_string(&self.arch).map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "binary_format",
                &serde_json::to_string(&self.binary_format)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "endianness",
                &serde_json::to_string(&self.endianness)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata("image_base", &self.image_base.to_string())?;
            db.set_metadata(
                "raw_mapping",
                &serde_json::to_string(&self.raw_mapping)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "triage_report",
                &serde_json::to_string(&self.triage_report.as_deref())
                    .map_err(|e| Error::Database(format!("Cannot save triage report: {e}")))?,
            )?;
            db.set_metadata(
                "analysis_recipe",
                &serde_json::to_string(&self.analysis_recipe)
                    .map_err(|e| Error::Database(format!("Cannot save analysis recipe: {e}")))?,
            )?;
            db.set_metadata(
                "pseudocode_edits",
                &serde_json::to_string(&self.decisions)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "listing_edits",
                &serde_json::to_string(&self.listing)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata(
                "signature_evidence",
                &serde_json::to_string(&self.signature_evidence)
                    .map_err(|e| Error::Database(e.to_string()))?,
            )?;
            db.set_metadata("schema_version", &Database::SCHEMA_VERSION.to_string())?;

            Ok(())
        })?;
        if let Some(db) = new_db {
            self.db = Some(db);
        }
        self.saved_revision = Some(revision);
        Ok(())
    }

    pub fn load(db_path: &std::path::Path) -> Result<Self> {
        Self::load_database(db_path, Database::open_existing(db_path)?, true)
    }

    /// Detached snapshot for headless readers. Never migrate or create tables.
    pub fn read_snapshot(db_path: &std::path::Path) -> Result<Self> {
        Self::load_database(db_path, Database::read_only(db_path)?, false)
    }

    fn load_database(db_path: &std::path::Path, db: Database, attached: bool) -> Result<Self> {
        db.begin_read_transaction()?;
        if !attached
            && db
                .get_metadata("schema_version")?
                .and_then(|v| v.parse().ok())
                != Some(Database::SCHEMA_VERSION)
        {
            return Err(Error::Database(
                "Open and save this project in the desktop app before reading a snapshot".into(),
            ));
        }

        let arch = match db.get_metadata("arch")? {
            Some(value) => serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid architecture: {e}")))?,
            None => Architecture::default(),
        };
        let mut project = Project::with_arch(
            db_path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string(),
            db_path.to_path_buf(),
            arch,
        );

        for seg in db.load_segments()? {
            if seg.size != seg.data.len() as u64 {
                return Err(Error::Database(format!(
                    "Invalid segment '{}' in project database: declared size 0x{:x} but data length is 0x{:x}",
                    seg.name,
                    seg.size,
                    seg.data.len()
                )));
            }
            project.memory_map.add_segment(seg)?;
        }
        for func in db.load_functions()? {
            project.functions.add_function(func);
        }
        project.comments = db.load_comments()?;

        // Restore xrefs
        for xref in db.load_xrefs()? {
            project.xrefs.add_xref(xref);
        }

        // Restore strings
        project.strings.strings = db.load_strings()?;

        // Restore constants
        project.constants.constants = db.load_constants()?;

        // Restore imports/exports/symbols
        project.imports = db.load_imports()?;
        project.exports = db.load_exports()?;
        project.symbols = db.load_symbols()?;

        // Restore types
        for ty in db.load_types()? {
            project.types.add_type(ty);
        }
        for ann in db.load_type_annotations()? {
            project.types.annotate(ann);
        }

        // Restore bookmarks
        project.bookmarks = db.load_bookmarks()?;

        // Restore tags
        project.tags = db.load_tags()?;

        // Restore function signatures
        project.types.function_signatures = db.load_function_signatures()?;
        if let Some(data) = db.get_metadata("signature_evidence")? {
            project.signature_evidence = serde_json::from_str(&data)
                .map_err(|e| Error::Database(format!("Invalid signature evidence: {e}")))?;
        }

        // Restore global variables
        project.types.global_variables = db.load_global_variables()?;

        // Restore local variables
        project.types.local_variables = db.load_local_variables()?;

        // Restore source lines
        project.types.source_lines = db.load_source_lines()?;

        // Restore decompilation cache
        if db.get_metadata("decompiler_version")?.as_deref() == Some(DECOMPILER_CACHE_VERSION) {
            project.decompilation_cache = db.load_decompilation_cache()?;
            for (&address, code) in &project.decompilation_cache {
                let (callees, types) = code.dependencies();
                project.cache_deps.set_dependencies(address, callees, types);
            }
        }

        // Restore struct overlays
        project.struct_overlays = db.load_struct_overlays()?;

        // Restore struct-inference candidates
        project.struct_candidates = db.load_struct_candidates()?;

        // Re-derive overlay globals (they are deliberately not persisted).
        project.derive_overlay_globals(db.get_metadata("annotation_storage")?.is_none());

        // Restore class metadata.
        project.types.classes = db.load_classes()?;

        // Restore debugger profiles.
        project.debug_profiles = db.load_debug_profiles()?;

        if let Some(v) = db.get_metadata("binary_format")?
            && let Ok(format) = serde_json::from_str(&v)
        {
            project.binary_format = format;
        }
        project
            .type_libs
            .load_for_platform(&crate::analysis::pipeline::platform_string(
                project.arch,
                project.binary_format,
            ));
        if let Some(value) = db.get_metadata("raw_mapping")? {
            let mapping: Option<RawImageMapping> = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid raw mapping: {e}")))?;
            if let Some(mapping) = mapping {
                project.raw_mapping = Some(mapping);
            }
        }
        // Older projects only recorded byte order for raw mappings.
        project.endianness = match db.get_metadata("endianness")? {
            Some(value) => serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid byte order: {e}")))?,
            None => project
                .raw_mapping
                .as_ref()
                .map_or(Endianness::Little, |m| m.endianness),
        };
        if let Some(mapping) = &project.raw_mapping {
            mapping.validate(&project)?;
        }
        if let Some(value) = db.get_metadata("triage_report")? {
            let report: Option<TriageReport> = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid triage report: {e}")))?;
            project.triage_report = report.map(Arc::new);
            project.validate_triage_report()?;
        }
        if let Some(value) = db.get_metadata("analysis_recipe")? {
            project.analysis_recipe = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid analysis recipe: {e}")))?;
        }
        if let Some(v) = db.get_metadata("image_base")?
            && let Ok(base) = v.parse::<u64>()
        {
            project.image_base = base;
        }
        project.view_address = db
            .get_metadata("view_address")?
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|&address| project.memory_map.contains_address(address));
        if project.binary_format == BinaryFormat::MachO && !project.strings.strings.is_empty() {
            project.strings.scan_macho_cstrings(&project.memory_map);
        }

        if let Some(value) = db.get_metadata("pseudocode_edits")? {
            project.decisions = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid pseudocode edits: {e}")))?;
            project.validate_decisions()?;
        }
        if let Some(value) = db.get_metadata("listing_edits")? {
            project.listing = serde_json::from_str(&value)
                .map_err(|e| Error::Database(format!("Invalid listing edits: {e}")))?;
            project.validate_listing()?;
        }
        project.saved_revision = db.get_metadata("revision")?;
        if let Some(history) = db.get_metadata("review_history")? {
            project.review_history = serde_json::from_str(&history)
                .map_err(|e| Error::Database(format!("Invalid review history: {e}")))?;
        }
        if let Some(actions) = db.get_metadata("pending_actions")? {
            project.restore_proposals(&actions)?;
        }
        db.commit_transaction()?;
        if attached {
            project.db = Some(db);
        }
        Ok(project)
    }
}
