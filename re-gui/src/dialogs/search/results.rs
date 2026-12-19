use std::ops::Range;

use re_core::project::Project;

use super::Scope;
use crate::layout::truncate_str;
use crate::views::strings::{excerpt, find_text};

// Keep only a page of snippets. Continuing a broad query resumes at the next
// candidate, including candidates overlapping the last byte match.
const PAGE: usize = 500;

pub(super) struct Hit {
    pub address: Option<u64>,
    pub text: String,
    pub matched: Range<usize>,
    pub kind: Scope,
    pub row: usize,
}

pub(super) enum Line {
    Heading(String, usize),
    Result(usize),
}

#[derive(Clone, Copy, Default)]
enum Source {
    Functions(u64),
    Imports(usize),
    Exports(usize),
    Strings(usize),
    Bytes(usize, usize),
    #[default]
    Done,
}

#[derive(Default)]
pub(super) struct Results {
    pub hits: Vec<Hit>,
    pub lines: Vec<Line>,
    pub message: String,
    pub pattern: Vec<Option<u8>>,
    scope: Scope,
    query: String,
    source: Source,
    pages: Vec<Source>,
    next: Option<Source>,
    group: Option<usize>,
}

impl Results {
    pub fn new(project: &Project, scope: Scope, input: &str) -> Self {
        let mut results = Self {
            scope,
            query: input.trim().to_lowercase(),
            ..Default::default()
        };
        if results.query.is_empty() {
            return results;
        }
        if matches!(scope, Scope::All | Scope::Address) {
            let digits = results.query.strip_prefix("0x").unwrap_or(&results.query);
            if let Ok(addr) = u64::from_str_radix(digits, 16)
                && let Some(segment) = project.memory_map.segment_at(addr)
            {
                let text = format!(
                    "{} + {:#x}",
                    truncate_str(&segment.name, 64),
                    addr - segment.start
                );
                results.push(Scope::Address, Some(addr), text, 0..0, None);
            } else if scope == Scope::Address {
                results.message = if u64::from_str_radix(digits, 16).is_ok() {
                    "This address is outside the mapped segments."
                } else {
                    "Enter a hexadecimal address, for example 0x401000."
                }
                .into();
            }
        }
        results.group = None;
        results.source = match scope {
            Scope::All | Scope::Functions => Source::Functions(0),
            Scope::Imports => Source::Imports(0),
            Scope::Exports => Source::Exports(0),
            Scope::Strings => Source::Strings(0),
            Scope::Hex => match crate::dialogs::parse_hex_pattern(input) {
                Ok(bytes) => {
                    results.pattern = bytes;
                    Source::Bytes(0, 0)
                }
                Err(message) => {
                    results.message = truncate_str(&message, 120);
                    Source::Done
                }
            },
            Scope::Address => Source::Done,
        };
        results
    }

    fn push(
        &mut self,
        kind: Scope,
        address: Option<u64>,
        text: String,
        matched: Range<usize>,
        section: Option<&str>,
    ) {
        // Look ahead one hit so a full final page never offers an empty page.
        if self.hits.len() == PAGE {
            self.next = Some(self.source);
            return;
        }
        let heading = *self.group.get_or_insert_with(|| {
            let title = section.map_or_else(
                || kind.title().to_string(),
                |s| {
                    format!(
                        "{}   ·   {}",
                        kind.title(),
                        truncate_str(s, 48).replace(['\n', '\r'], " ")
                    )
                },
            );
            self.lines.push(Line::Heading(title, 0));
            self.lines.len() - 1
        });
        if let Line::Heading(_, count) = &mut self.lines[heading] {
            *count += 1;
        }
        self.hits.push(Hit {
            address,
            text,
            matched,
            kind,
            row: self.lines.len(),
        });
        self.lines.push(Line::Result(self.hits.len() - 1));
    }

    fn text(&mut self, kind: Scope, address: Option<u64>, value: &str) {
        if let Some(range) = find_text(value, &self.query) {
            let (text, matched) = excerpt(value, range, 26, 160);
            self.push(kind, address, text, matched, None);
        }
    }

    fn next_group(&mut self, source: Source) {
        self.group = None;
        self.source = if self.scope == Scope::All {
            source
        } else {
            Source::Done
        };
    }

    pub fn busy(&self) -> bool {
        !matches!(self.source, Source::Done) && self.next.is_none()
    }

    pub fn has_more(&self) -> bool {
        self.next.is_some()
    }

    pub fn page(&self) -> usize {
        self.pages.len() + 1
    }

    pub fn next_page(&mut self) {
        let Some(next) = self.next else { return };
        self.source = next;
        self.pages.push(next);
        self.clear_page();
    }

    pub fn previous_page(&mut self, project: &Project) {
        self.pages.pop();
        if let Some(source) = self.pages.last() {
            self.source = *source;
            self.clear_page();
        } else {
            *self = Self::new(project, self.scope, &self.query);
        }
    }

    fn clear_page(&mut self) {
        self.next = None;
        self.hits.clear();
        self.lines.clear();
        self.group = None;
    }

    // Break work across frames. No worker owns a project snapshot, so changing
    // the query or closing the dialog immediately cancels the previous search.
    pub fn advance(&mut self, project: &Project) {
        let mut budget = 8192usize;
        while self.busy() && budget > 0 {
            match self.source {
                Source::Functions(first) => {
                    let mut iter = project.functions.functions.range(first..);
                    while self.busy() && budget > 0 {
                        let Some((&addr, function)) = iter.next() else {
                            self.next_group(Source::Imports(0));
                            break;
                        };
                        budget -= 1;
                        self.text(Scope::Functions, Some(addr), &function.name);
                        if addr == u64::MAX {
                            self.next_group(Source::Imports(0));
                            break;
                        }
                        self.source = Source::Functions(addr + 1);
                    }
                }
                Source::Imports(i) => {
                    let Some(import) = project.imports.get(i) else {
                        self.next_group(Source::Exports(0));
                        continue;
                    };
                    let address = (import.address != 0).then_some(import.address);
                    if let Some(range) = find_text(&import.name, &self.query) {
                        let (mut text, matched) = excerpt(&import.name, range, 26, 160);
                        if !import.library.is_empty() {
                            text.push_str("  ·  ");
                            text.push_str(
                                &truncate_str(&import.library, 60).replace(['\n', '\r'], " "),
                            );
                        }
                        self.push(Scope::Imports, address, text, matched, None);
                    } else if let Some(range) = find_text(&import.library, &self.query) {
                        let (mut text, matched) = excerpt(&import.library, range, 26, 100);
                        text.push_str("  ·  ");
                        text.push_str(&truncate_str(&import.name, 64).replace(['\n', '\r'], " "));
                        self.push(Scope::Imports, address, text, matched, None);
                    }
                    self.source = Source::Imports(i + 1);
                    budget -= 1;
                }
                Source::Exports(i) => {
                    let Some(export) = project.exports.get(i) else {
                        self.next_group(Source::Strings(0));
                        continue;
                    };
                    self.text(Scope::Exports, Some(export.address), &export.name);
                    self.source = Source::Exports(i + 1);
                    budget -= 1;
                }
                Source::Strings(i) => {
                    let Some(string) = project.strings.strings.get(i) else {
                        self.source = Source::Done;
                        continue;
                    };
                    self.text(Scope::Strings, Some(string.address), &string.value);
                    self.source = Source::Strings(i + 1);
                    budget = budget.saturating_sub(1 + string.value.len() / 64);
                }
                Source::Bytes(index, offset) => {
                    self.bytes(project, index, offset);
                    break;
                }
                Source::Done => break,
            }
        }
    }

    fn bytes(&mut self, project: &Project, mut index: usize, mut offset: usize) {
        let len = self.pattern.len();
        let mut budget = 1_048_576 / len.max(1);
        while self.busy() && budget > 0 {
            let Some(segment) = project.memory_map.segments.get(index) else {
                self.source = Source::Done;
                break;
            };
            let size = segment.data.len().min(segment.size as usize);
            let data = &segment.data[..size];
            let Some(window) = data.get(offset..offset + len) else {
                self.group = None;
                index += 1;
                offset = 0;
                budget -= 1;
                self.source = Source::Bytes(index, 0);
                continue;
            };
            if self
                .pattern
                .iter()
                .zip(window)
                .all(|(p, b)| p.is_none_or(|v| v == *b))
                && let Some(addr) = segment.start.checked_add(offset as u64)
            {
                let snippet = &data[offset..(offset + 16).min(size)];
                let text = snippet
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let marked = (len * 3 - 1).min(text.len());
                self.push(Scope::Hex, Some(addr), text, 0..marked, Some(&segment.name));
            }
            offset += 1;
            budget -= 1;
            self.source = Source::Bytes(index, offset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use re_core::analysis::strings::{DiscoveredString, StringEncoding};
    use re_core::loader::Import;
    use re_core::memory::{MemorySegment, Permissions};

    fn sample(size: usize) -> Project {
        let mut project = Project::new("test".into(), "fixture".into());
        project
            .memory_map
            .add_segment(MemorySegment {
                name: ".data".into(),
                start: 0x1000,
                size: size as u64,
                data: vec![0x41; size],
                permissions: Permissions::READ,
            })
            .unwrap();
        project
    }

    #[test]
    fn project_search_pages_overlap_without_losing_or_repeating_matches() {
        let project = sample(PAGE * 2 + 1);
        let mut results = Results::new(&project, Scope::Hex, "41 ??");
        results.advance(&project);
        assert!(results.has_more());
        assert_eq!(results.hits.len(), PAGE);
        assert_eq!(
            results.hits.last().unwrap().address,
            Some(0x1000 + PAGE as u64 - 1)
        );
        results.next_page();
        results.advance(&project);
        assert_eq!(results.hits.len(), PAGE);
        assert_eq!(results.hits[0].address, Some(0x1000 + PAGE as u64));
        assert!(!results.has_more());
        results.previous_page(&project);
        results.advance(&project);
        assert_eq!(results.hits[0].address, Some(0x1000));
        assert_eq!(results.page(), 1);
    }

    #[test]
    fn project_search_validates_patterns_and_respects_segment_boundaries() {
        let mut project = sample(2);
        let mut second = project.memory_map.segments[0].clone();
        second.start += 2;
        project.memory_map.add_segment(second).unwrap();
        let mut results = Results::new(&project, Scope::Hex, "41 41 41");
        results.advance(&project);
        assert!(results.hits.is_empty());
        assert!(
            !Results::new(&project, Scope::Hex, "41 4?")
                .message
                .is_empty()
        );
        assert!(
            !Results::new(&project, Scope::Address, "0x1004")
                .message
                .is_empty()
        );
        assert!(
            !Results::new(&project, Scope::Address, "xyz")
                .message
                .is_empty()
        );
        let mut results = Results::new(&project, Scope::All, "0X1000");
        results.advance(&project);
        assert_eq!(results.hits[0].address, Some(0x1000));
    }

    #[test]
    fn project_search_highlights_original_unicode_and_handles_unresolved_imports() {
        let mut project = sample(32);
        project.imports.push(Import {
            name: "open".into(),
            library: "LibİO".into(),
            address: 0,
        });
        let value = format!("{}İO trace", "界".repeat(75));
        project.strings.strings.push(DiscoveredString {
            address: 0x1000,
            encoding: StringEncoding::Utf16Le,
            length: value.len(),
            value,
            section_name: ".data".into(),
        });
        let mut results = Results::new(&project, Scope::All, "İo");
        results.advance(&project);
        assert_eq!(results.hits.len(), 2);
        assert!(results.hits[0].destination(&project).is_none());
        assert!(results.hits[1].text.starts_with('…'));
        for hit in results.hits {
            assert_eq!(&hit.text[hit.matched], "İO");
        }
    }
}
