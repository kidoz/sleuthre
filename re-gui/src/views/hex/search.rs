use eframe::egui;
use std::ops::Range;

use crate::dialogs::parse_hex_pattern;

#[derive(Default)]
pub(super) struct Search {
    query: String,
    text: bool,
    pending: Option<Scan>,
    status: String,
    repeat: bool,
}

// Search in bounded batches to keep the UI responsive even on large segments.
// Candidate offsets wrap once. The bytes within a match never wrap.
struct Scan {
    pattern: Vec<Option<u8>>,
    backwards: bool,
    next: usize,
    remaining: usize,
    wrapped: bool,
}

impl Scan {
    fn new(
        pattern: Vec<Option<u8>>,
        len: usize,
        cursor: usize,
        backwards: bool,
        repeat: bool,
    ) -> Self {
        let remaining = len.checked_sub(pattern.len()).map_or(0, |n| n + 1);
        let start = if backwards {
            cursor
                .checked_sub(usize::from(repeat))
                .map(|i| i.min(remaining.saturating_sub(1)))
        } else {
            cursor
                .checked_add(usize::from(repeat))
                .filter(|&i| i < remaining)
        };
        Self {
            pattern,
            backwards,
            next: start.unwrap_or_else(|| {
                if backwards {
                    remaining.saturating_sub(1)
                } else {
                    0
                }
            }),
            remaining,
            wrapped: start.is_none(),
        }
    }

    fn advance(&mut self, data: &[u8]) -> Option<Range<usize>> {
        let len = self.pattern.len();
        let budget = 1_048_576 / len.max(1);
        for _ in 0..self.remaining.min(budget) {
            let at = self.next;
            self.remaining -= 1;
            let bytes = data.get(at..at.checked_add(len)?)?;
            if self
                .pattern
                .iter()
                .zip(bytes)
                .all(|(p, b)| p.is_none_or(|v| v == *b))
            {
                return Some(at..at + len);
            }
            if self.backwards {
                if at == 0 {
                    self.next = data.len() - len;
                    self.wrapped = true;
                } else {
                    self.next -= 1;
                }
            } else if at + len == data.len() {
                self.next = 0;
                self.wrapped = true;
            } else {
                self.next += 1;
            }
        }
        None
    }
}

impl Search {
    pub(super) fn reset(&mut self) {
        self.repeat = false;
        self.pending = None;
        self.status.clear();
    }

    pub(super) fn matched(&mut self, wrapped: bool) {
        self.repeat = true;
        self.status = if wrapped {
            "Wrapped".into()
        } else {
            String::new()
        };
    }

    fn pattern(&self) -> Result<Vec<Option<u8>>, String> {
        if self.text {
            return Ok(self.query.bytes().map(Some).collect());
        }
        let query = self.query.trim();
        if query.len() > 2
            && query.len().is_multiple_of(2)
            && query.bytes().all(|b| b.is_ascii_hexdigit())
        {
            // All characters are ASCII and the length is even.
            return (0..query.len())
                .step_by(2)
                .map(|i| {
                    u8::from_str_radix(&query[i..i + 2], 16)
                        .map(Some)
                        .map_err(|e| e.to_string())
                })
                .collect();
        }
        parse_hex_pattern(query)
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        data: &[u8],
        cursor: usize,
        active: bool,
    ) -> Option<(Range<usize>, bool)> {
        let id = ui.scope_id().with("find_bytes");
        let focused = active && ui.memory(|m| m.has_focus(id));
        let mut backwards =
            focused && ui.input_mut(|i| i.consume_key(egui::Modifiers::SHIFT, egui::Key::Enter));
        let mut find = backwards
            || (focused
                && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter)));
        if active
            && (focused || self.pending.is_some())
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.reset();
            self.query.clear();
            ui.memory_mut(|m| m.surrender_focus(id));
        }
        ui.horizontal_wrapped(|ui| {
            let width = (ui.available_width() - 268.0).clamp(112.0, 360.0);
            let mode = self.text;
            ui.selectable_value(&mut self.text, false, "Hex");
            ui.selectable_value(&mut self.text, true, "Text");
            let field = egui::TextEdit::singleline(&mut self.query)
                .id(id).desired_width(width).char_limit(512)
                .hint_text(if self.text { "Find UTF-8 text" } else { "Find bytes   48 8B ??" });
            let hint = "Search this segment. Enter finds the next match, Shift+Enter finds the previous one.";
            if ui.add(field).on_hover_text(hint).changed() || mode != self.text {
                self.reset();
            }
            let enabled = !self.query.is_empty();
            if ui.add_enabled(enabled, egui::Button::new("Previous")).clicked() {
                backwards = true;
                find = true;
            }
            find |= ui.add_enabled(enabled, egui::Button::new("Next")).clicked();
            if enabled && ui.button("Clear").clicked() {
                self.query.clear();
                self.reset();
            }
            if !self.status.is_empty() {
                ui.weak(&self.status);
            }
        });
        if find && !self.query.is_empty() {
            match self.pattern() {
                Ok(pattern) => {
                    self.pending = Some(Scan::new(
                        pattern,
                        data.len(),
                        cursor,
                        backwards,
                        self.repeat,
                    ));
                    self.status = "Searching…".into();
                }
                Err(message) => {
                    self.status = crate::layout::truncate_str(&message, 80);
                    ui.ctx().request_repaint();
                }
            }
        }
        let scan = self.pending.as_mut()?;
        let hit = scan.advance(data);
        ui.ctx().request_repaint();
        if let Some(range) = hit {
            return Some((range, scan.wrapped));
        }
        if scan.remaining == 0 {
            self.status = "No match in segment".into();
            self.pending = None;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_scan_wraps_and_keeps_overlapping_matches() {
        let data = b"ABABA";
        for (cursor, backwards, repeat, expected, wrapped) in [
            (0, false, false, 0, false),
            (0, false, true, 2, false),
            (2, false, true, 0, true),
            (4, true, false, 2, false),
            (0, true, true, 2, true),
            (2, true, true, 0, false),
        ] {
            let mut scan = Scan::new(
                vec![Some(b'A'), None, Some(b'A')],
                data.len(),
                cursor,
                backwards,
                repeat,
            );
            assert_eq!(scan.advance(data), Some(expected..expected + 3));
            assert_eq!(scan.wrapped, wrapped);
        }
        let mut scan = Scan::new(vec![Some(b'A'); 2], data.len(), 4, false, false);
        assert!(scan.advance(data).is_none());
        assert_eq!(scan.remaining, 0);
        let mut scan = Scan::new(vec![None; 6], data.len(), 2, true, false);
        assert!(scan.advance(data).is_none());
    }

    #[test]
    fn hex_search_parses_compact_and_wildcard_bytes_and_utf8() {
        let mut search = Search {
            query: "DeAdBeEf".into(),
            ..Default::default()
        };
        assert_eq!(
            search.pattern().unwrap(),
            [Some(222), Some(173), Some(190), Some(239)]
        );
        search.query = "ca ?? fe".into();
        assert_eq!(search.pattern().unwrap(), [Some(202), None, Some(254)]);
        for value in [" ", "f", "123", "aa ?f", "é"] {
            search.query = value.into();
            assert!(search.pattern().is_err());
        }
        search.text = true;
        assert_eq!(search.pattern().unwrap(), [Some(0xc3), Some(0xa9)]);
    }

    #[test]
    fn hex_scan_continues_across_frame_boundaries() {
        let mut data = vec![0; 65536];
        data[65535] = 1;
        let mut pattern = vec![None; 32];
        pattern[31] = Some(1);
        let mut scan = Scan::new(pattern, data.len(), 0, false, false);
        assert_eq!(scan.advance(&data), None);
        assert_eq!(scan.advance(&data), Some(65504..65536));
    }
}
