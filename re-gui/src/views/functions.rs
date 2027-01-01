//! Sorting and filtering for the virtualized Functions panel.
use std::collections::HashSet;

use re_core::project::Project;
use serde::{Deserialize, Serialize};

use super::preview::AddressIndex;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Sort {
    Address,
    Name,
    Size,
    XrefsIn,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Category {
    #[default]
    All,
    User,
    Library,
    Exports,
    Unnamed,
    Tagged,
}

impl Category {
    pub const ALL: [Self; 6] = [
        Self::All,
        Self::User,
        Self::Library,
        Self::Exports,
        Self::Unnamed,
        Self::Tagged,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All functions",
            Self::User => "User",
            Self::Library => "Imports",
            Self::Exports => "Exports",
            Self::Unnamed => "Unnamed",
            Self::Tagged => "Tagged",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct FunctionOptions {
    pub query: String,
    pub category: Category,
    pub tag: Option<String>,
    pub bookmarked: bool,
    /// None means address order while browsing, relevance while searching.
    pub sort: Option<Sort>,
    pub ascending: bool,
}

impl Default for FunctionOptions {
    fn default() -> Self {
        Self {
            query: String::new(),
            category: Category::All,
            tag: None,
            bookmarked: false,
            sort: None,
            ascending: true,
        }
    }
}

impl FunctionOptions {
    pub fn filtered(&self) -> bool {
        !self.query.is_empty()
            || self.category != Category::All
            || self.tag.is_some()
            || self.bookmarked
    }

    pub fn clear_filters(&mut self) {
        self.query.clear();
        self.category = Category::All;
        self.tag = None;
        self.bookmarked = false;
    }

    pub fn column(&self) -> Option<Sort> {
        self.sort
            .or_else(|| self.query.trim().is_empty().then_some(Sort::Address))
    }

    pub fn select_column(&mut self, column: Sort) {
        self.ascending = self.column() != Some(column) || !self.ascending;
        self.sort = Some(column);
    }

    pub fn rows(&self, project: &Project, index: &AddressIndex) -> Vec<u64> {
        let exports: HashSet<_> = if self.category == Category::Exports {
            project.exports.iter().map(|e| e.address).collect()
        } else {
            HashSet::new()
        };
        let query = self.query.trim().to_lowercase();
        let hex = query.strip_prefix("0x").unwrap_or(&query);
        let search_address = !hex.is_empty() && hex.bytes().all(|c| c.is_ascii_hexdigit());
        let mut rows = Vec::new();
        let mut ranked = Vec::new();
        for (&addr, f) in &project.functions.functions {
            let category_match = match self.category {
                Category::All => true,
                Category::User => !index.imports.contains_key(&addr),
                Category::Library => index.imports.contains_key(&addr),
                Category::Exports => exports.contains(&addr),
                Category::Unnamed => {
                    f.name.is_empty() || f.name.starts_with("sub_") || f.name.starts_with("fcn_")
                }
                Category::Tagged => project
                    .tags()
                    .get(&addr)
                    .is_some_and(|tags| !tags.is_empty()),
            };
            if !category_match
                || (self.bookmarked && !project.bookmarks().contains_key(&addr))
                || self.tag.as_ref().is_some_and(|tag| {
                    !project
                        .tags()
                        .get(&addr)
                        .is_some_and(|tags| tags.contains(tag))
                })
            {
                continue;
            }

            if !query.is_empty() {
                let name = if search_address && query.starts_with("0x") {
                    None
                } else {
                    match_rank(&f.name.to_lowercase(), &query)
                };
                let address = if search_address {
                    let text = format!("{addr:08x}");
                    let digits = hex.trim_start_matches('0');
                    if text.trim_start_matches('0') == digits {
                        Some((0, 0))
                    } else {
                        text.find(hex)
                            .map(|pos| (if pos == 0 { 1 } else { 2 }, pos))
                    }
                } else {
                    None
                };
                let Some(rank) = name.into_iter().chain(address).min() else {
                    continue;
                };
                if self.sort.is_none() {
                    ranked.push((rank, addr));
                    continue;
                }
            }
            rows.push(addr);
        }
        let functions = &project.functions.functions;
        let Some(column) = self.column() else {
            ranked.sort_unstable();
            return ranked.into_iter().map(|(_, addr)| addr).collect();
        };
        // Start with ascending addresses for stable ties in either direction.
        match column {
            Sort::Address => {
                if !self.ascending {
                    rows.reverse();
                }
            }
            Sort::Name => sort_column(&mut rows, self.ascending, |addr| {
                functions[addr].name.to_lowercase()
            }),
            Sort::Size => sort_column(&mut rows, self.ascending, |addr| {
                functions[addr]
                    .end_address
                    .and_then(|end| end.checked_sub(*addr))
            }),
            Sort::XrefsIn => sort_column(&mut rows, self.ascending, |addr| {
                project.xrefs.to_address_xrefs.get(addr).map_or(0, Vec::len)
            }),
        }
        rows
    }
}

fn sort_column<K: Ord>(rows: &mut [u64], ascending: bool, key: impl Fn(&u64) -> K) {
    if ascending {
        rows.sort_by_cached_key(key);
    } else {
        rows.sort_by_cached_key(|addr| std::cmp::Reverse(key(addr)));
    }
}

// Lower ranks win. Prefer exact names, prefixes and substrings over scattered letters.
fn match_rank(name: &str, query: &str) -> Option<(u8, usize)> {
    if name == query {
        return Some((0, 0));
    }
    if let Some(pos) = name.find(query) {
        return Some((if pos == 0 { 1 } else { 2 }, pos));
    }
    let mut chars = query.chars();
    let mut wanted = chars.next()?;
    for (pos, ch) in name.chars().enumerate() {
        if ch == wanted {
            let Some(next) = chars.next() else {
                return Some((3, pos));
            };
            wanted = next;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use re_core::analysis::functions::Function;
    use re_core::analysis::xrefs::{Xref, XrefType};
    use re_core::loader::{Export, Import};

    fn sample() -> Project {
        let mut project = Project::new("sample".into(), "test.bin".into());
        for (start_address, name) in [
            (0x10, "run_event_and_dispatch"),
            (0x20, "io_read"),
            (0x30, "read_config"),
            (0x40, "READ"),
            (0xab, "sub_AB"),
        ] {
            project.functions.add_function(Function {
                name: name.into(),
                start_address,
                end_address: Some(start_address + 8),
                calling_convention: Default::default(),
                stack_frame_size: 0,
            });
        }
        project
    }

    #[test]
    fn search_ranks_names_and_accepts_hex_addresses() {
        let project = sample();
        let index = AddressIndex::new(&project);
        let mut options = FunctionOptions::default();
        for (query, expected) in [
            (" rEaD ", vec![0x40, 0x30, 0x20, 0x10]),
            ("0X0000AB", vec![0xab]),
            ("000030", vec![0x30]),
            ("no_match", vec![]),
        ] {
            options.query = query.into();
            assert_eq!(options.rows(&project, &index), expected, "{query}");
        }
    }

    #[test]
    fn categories_combine_with_tags_and_entry_bookmarks() {
        let mut project = sample();
        project.imports.push(Import {
            name: "READ".into(),
            library: "io".into(),
            address: 0x40,
        });
        project.exports.push(Export {
            name: "io_read".into(),
            address: 0x20,
        });
        project.set_tag(0x20, "io", true);
        project.set_tag(0x30, "io", true);
        project.set_bookmark(0x30, Some(""));
        project.set_bookmark(0x21, Some(""));
        let index = AddressIndex::new(&project);
        let mut options = FunctionOptions::default();
        for (category, expected) in [
            (Category::User, vec![0x10, 0x20, 0x30, 0xab]),
            (Category::Library, vec![0x40]),
            (Category::Exports, vec![0x20]),
            (Category::Unnamed, vec![0xab]),
            (Category::Tagged, vec![0x20, 0x30]),
        ] {
            options.category = category;
            assert_eq!(options.rows(&project, &index), expected);
        }
        options.category = Category::User;
        options.tag = Some("io".into());
        options.bookmarked = true;
        options.query = "read".into();
        assert_eq!(options.rows(&project, &index), [0x30]);
        options.clear_filters();
        assert!(!options.filtered());
        assert_eq!(options.rows(&project, &index).len(), 5);
    }

    #[test]
    fn explicit_sort_overrides_ranking_and_preserves_address_ties() {
        let mut project = sample();
        project.xrefs.add_xref(Xref {
            from_address: 0x20,
            to_address: 0x30,
            xref_type: XrefType::Call,
        });
        project
            .functions
            .functions
            .get_mut(&0x40)
            .unwrap()
            .end_address = Some(0x60);
        let index = AddressIndex::new(&project);
        let mut options = FunctionOptions {
            query: "read".into(),
            ..Default::default()
        };
        options.select_column(Sort::Name);
        assert_eq!(options.rows(&project, &index), [0x20, 0x40, 0x30, 0x10]);
        options.select_column(Sort::Size);
        assert_eq!(options.rows(&project, &index), [0x10, 0x20, 0x30, 0x40]);
        options.select_column(Sort::XrefsIn);
        options.select_column(Sort::XrefsIn);
        assert_eq!(options.rows(&project, &index), [0x30, 0x10, 0x20, 0x40]);
        options.clear_filters();
        assert_eq!(
            options.rows(&project, &index),
            [0x30, 0x10, 0x20, 0x40, 0xab]
        );
    }
}
