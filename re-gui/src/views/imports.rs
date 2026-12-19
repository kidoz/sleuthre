use re_core::{loader::Import, project::Project};

use super::symbols::Symbol;

impl Symbol for Import {
    const CATEGORY: &'static str = "Library";
    const IMPORT: bool = true;

    fn name(&self) -> &str {
        &self.name
    }

    fn address(&self) -> Option<u64> {
        // Unresolved imports may all share zero, even in a zero-based image.
        (self.address != 0).then_some(self.address)
    }

    fn category<'a>(&'a self, _: &'a Project) -> &'a str {
        if self.library.is_empty() {
            "Unknown library"
        } else {
            &self.library
        }
    }
}
