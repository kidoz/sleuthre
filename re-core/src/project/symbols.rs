//! Shared symbol import for the interactive and scripted editors.
use super::Project;
use crate::import::symbols::ImportedSymbol;

impl Project {
    pub fn import_symbols(&mut self, symbols: &[ImportedSymbol]) -> usize {
        let mut applied = 0usize;
        for sym in symbols {
            if self.functions.get_function(sym.address).is_some() {
                if let Ok(true) = self.rename_function(sym.address, &sym.name) {
                    applied += 1;
                }
            } else {
                self.mark_edited();
                self.clear_decompilations();
                self.symbols.push(crate::loader::Symbol {
                    name: sym.name.clone(),
                    address: sym.address,
                    size: 0,
                    kind: crate::loader::SymbolKind::Function,
                });
                applied += 1;
            }
            if let Some(comment) = &sym.comment {
                self.set_comment(sym.address, Some(comment));
            }
        }
        applied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adding_an_unmatched_symbol_marks_the_project_and_invalidates_cached_names() {
        let mut p = Project::new("test".into(), "test".into());
        p.decompilation_cache.insert(0x1000, Default::default());
        let generation = p.edit_generation();
        let n = p.import_symbols(&[ImportedSymbol {
            address: 0x2000,
            name: "target".into(),
            symbol_type: None,
            comment: None,
        }]);
        assert_eq!(n, 1);
        assert_eq!(p.symbols[0].name, "target");
        assert_ne!(p.edit_generation(), generation);
        assert!(p.decompilation_cache.is_empty());
    }
}
