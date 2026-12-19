use re_core::{loader::Export, project::Project};

use super::symbols::Symbol;

impl Symbol for Export {
    const CATEGORY: &'static str = "Section";
    const IMPORT: bool = false;

    fn name(&self) -> &str {
        &self.name
    }

    fn address(&self) -> Option<u64> {
        Some(self.address)
    }

    fn category<'a>(&'a self, project: &'a Project) -> &'a str {
        project
            .memory_map
            .segment_at(self.address)
            .map_or("Unmapped", |segment| &segment.name)
    }
}
