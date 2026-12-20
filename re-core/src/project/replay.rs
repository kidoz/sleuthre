//! Replay only from a caller-selected file, never a path supplied by a saved project.
use super::Project;
use crate::analysis::pipeline::{
    AnalysisCancellation, AnalysisConfig, AnalysisMode, analyze_file_with_triage,
};
use crate::analysis::triage::TriageReport;
use crate::arch::Architecture;
use crate::loader::{self, BinaryFormat, RawRegion};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisRecipe {
    pub version: String,
    pub mode: AnalysisMode,
    pub settings: AnalysisConfig,
}

impl AnalysisRecipe {
    pub(crate) fn new(mode: AnalysisMode) -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").into(),
            mode,
            settings: AnalysisConfig::for_mode(mode),
        }
    }

    pub fn is_current(&self) -> bool {
        self.version == env!("CARGO_PKG_VERSION")
            && self.settings == AnalysisConfig::for_mode(self.mode)
    }
}

/// Small, owned handle for a worker. No live project state crosses the thread boundary.
pub struct Replay {
    recipe: AnalysisRecipe,
    original: Arc<TriageReport>,
    arch: Architecture,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplayOutcome {
    Matched,
    Changed(Vec<&'static str>),
}

impl Project {
    pub fn prepare_replay(&self) -> Result<Replay> {
        let (Some(recipe), Some(original)) = (&self.analysis_recipe, &self.triage_report) else {
            return Err(Error::Analysis(
                "No recorded analysis recipe or triage report".into(),
            ));
        };
        if !recipe.is_current() {
            return Err(Error::Analysis(
                "Stale analysis version or preset settings".into(),
            ));
        }
        self.validate_triage_report()?;
        if original.format == BinaryFormat::Raw {
            let Some(mapping) = &self.raw_mapping else {
                return Err(Error::Analysis("Missing raw mapping".into()));
            };
            mapping.validate(self)?;
            if original.byte_order != Some(mapping.endianness)
                || original.entry_point.0 != mapping.entry_point
                || original.segments.len() != mapping.source.file_offsets.len()
                || original.segments.iter().any(|s| {
                    s.file_offset.is_none()
                        || mapping.source.file_offsets.get(&s.start.0).copied() != s.file_offset
                        || self.memory_map.segment_at(s.start.0).is_none_or(|seg| {
                            seg.start != s.start.0 || seg.name != s.name || seg.size != s.size
                        })
                })
            {
                return Err(Error::Analysis(
                    "Recorded raw mapping differs from the project".into(),
                ));
            }
        }
        Ok(Replay {
            recipe: recipe.clone(),
            original: Arc::clone(original),
            arch: self.arch,
        })
    }
}

impl Replay {
    pub fn run(self, source: &Path) -> Result<ReplayOutcome> {
        self.run_with_cancellation(source, None)
    }

    pub fn run_with_cancellation(
        self,
        source: &Path,
        cancel: Option<&AnalysisCancellation>,
    ) -> Result<ReplayOutcome> {
        let old = &self.original;
        // The loader receives the very same bounded buffer the pipeline will analyze.
        let (_, new) = analyze_file_with_triage(
            source,
            self.recipe.mode,
            cancel,
            |_| {},
            |bytes| {
                if hex::encode(Sha256::digest(bytes)) != old.sha256 {
                    return Err(Error::Analysis(
                        "SHA-256 mismatch. Replay stopped before analysis.".into(),
                    ));
                }
                if old.format != BinaryFormat::Raw {
                    return loader::load_binary_from_bytes(bytes);
                }
                let invalid = || Error::Analysis("Invalid recorded raw mapping".into());
                let regions = old
                    .segments
                    .iter()
                    .map(|s| {
                        Ok(RawRegion {
                            name: s.name.clone(),
                            file_offset: usize::try_from(s.file_offset.ok_or_else(invalid)?)
                                .map_err(|_| invalid())?,
                            length: usize::try_from(s.size).map_err(|_| invalid())?,
                            start: s.start.0,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                loader::load_raw_regions(
                    bytes,
                    &regions,
                    self.arch,
                    old.byte_order.ok_or_else(invalid)?,
                    Some(old.entry_point.0),
                )
            },
        )?;
        let mut changed = Vec::new();
        if old.format != new.format
            || old.architecture != new.architecture
            || old.byte_order != new.byte_order
            || old.entry_point != new.entry_point
            || old.entropy != new.entropy
            || old.schema_version != new.schema_version
            || old.sha256 != new.sha256
        {
            changed.push("header");
        }
        if old.segments != new.segments {
            changed.push("segments");
        }
        if old.imports != new.imports {
            changed.push("imports");
        }
        if old.findings != new.findings {
            changed.push("findings");
        }
        Ok(if changed.is_empty() {
            ReplayOutcome::Matched
        } else {
            ReplayOutcome::Changed(changed)
        })
    }
}
