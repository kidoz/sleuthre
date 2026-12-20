//! A dockable view of the project's two command stacks, in original edit order.
use eframe::egui;
use re_core::project::{Project, StructOverlay, TypeEdit, UndoCommand};
use re_core::types::{ClassInfo, CompoundType, StructField};

use super::strings::{append_highlighted, excerpt, find_text};
use crate::app::{SleuthreApp, Tab};
use crate::layout::truncate_str;
use crate::theme::SyntaxColors;

fn short(text: &str) -> String {
    truncate_str(text, 128).replace(['\r', '\n', '\t'], " ")
}

fn field((_, f): &(usize, StructField)) -> String {
    format!(
        "+{:#X}   {}  {}",
        f.offset,
        short(&f.type_ref.display_name()),
        short(&f.name)
    )
}

fn overlay(o: &StructOverlay) -> String {
    format!(
        "{:08X}   {}   {}[{}]",
        o.address,
        short(&o.label),
        short(&o.type_name),
        o.count
    )
}

fn class(info: &ClassInfo) -> String {
    let base = info
        .base
        .as_deref()
        .map(short)
        .unwrap_or_else(|| "none".into());
    let label = info
        .vtable_label
        .as_deref()
        .map(short)
        .unwrap_or_else(|| "none".into());
    let addr = info
        .vtable_address
        .map(|a| format!(" at {a:08X}"))
        .unwrap_or_default();
    format!("Base {base}   ·   Vtable {label}{addr}")
}

fn bytes(data: &[u8]) -> String {
    let mut text = data
        .iter()
        .take(24)
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    if data.len() > 24 {
        text.push_str(&format!(" … ({} bytes)", data.len()));
    }
    text
}

struct Entry {
    title: String,
    before: Option<String>,
    after: Option<String>,
}

impl Entry {
    fn new(title: String, before: Option<String>, after: Option<String>) -> Self {
        Self {
            title,
            before,
            after,
        }
    }

    fn change(kind: &str, target: &str, before: Option<String>, after: Option<String>) -> Self {
        let verb = match (&before, &after) {
            (None, _) => "Add",
            (_, None) => "Remove",
            _ => "Edit",
        };
        Self::new(format!("{verb} {kind}  ·  {target}"), before, after)
    }

    fn type_edit(edit: &TypeEdit) -> Self {
        match edit {
            TypeEdit::Definition { ty, created, .. } => {
                let detail = match ty {
                    CompoundType::Struct { fields, size, .. }
                    | CompoundType::Union { fields, size, .. } => {
                        format!("{size} bytes  ·  {} fields", fields.len())
                    }
                    CompoundType::Enum { variants, .. } => format!("{} variants", variants.len()),
                    CompoundType::Typedef { target, .. } => short(&target.display_name()),
                };
                let verb = if *created { "Create" } else { "Delete" };
                let title = format!("{verb} {}  ·  {}", ty.kind_name(), short(ty.name()));
                if *created {
                    Self::new(title, None, Some(detail))
                } else {
                    Self::new(title, Some(detail), None)
                }
            }
            TypeEdit::Rename { before, after, .. } => Self::new(
                format!("Rename type  ·  {} → {}", short(before), short(after)),
                Some(short(before)),
                Some(short(after)),
            ),
            TypeEdit::Class {
                owner,
                before,
                after,
            } => Self::change(
                "class",
                &short(owner),
                before.as_ref().map(class),
                after.as_ref().map(class),
            ),
            TypeEdit::Field {
                owner,
                before,
                after,
                old_size,
                new_size,
            } => {
                let name = after
                    .as_ref()
                    .or(before.as_ref())
                    .map_or("", |(_, f)| &f.name);
                let mut row = Self::change(
                    "field",
                    &format!("{}.{}", short(owner), short(name)),
                    before.as_ref().map(field),
                    after.as_ref().map(field),
                );
                if old_size != new_size {
                    row.title
                        .push_str(&format!("   {old_size} → {new_size} bytes"));
                }
                row
            }
            TypeEdit::Variant {
                owner,
                before,
                after,
                ..
            } => {
                let name = after
                    .as_ref()
                    .or(before.as_ref())
                    .map_or("", |(name, _)| name);
                let variant = |(name, n): &(String, i64)| format!("{} = {n}", short(name));
                Self::change(
                    "variant",
                    &format!("{}::{}", short(owner), short(name)),
                    before.as_ref().map(variant),
                    after.as_ref().map(variant),
                )
            }
            TypeEdit::Overlay { before, after, .. } => {
                let label = after.as_ref().or(before.as_ref()).map_or("", |o| &o.label);
                Self::change(
                    "overlay",
                    &short(label),
                    before.as_ref().map(overlay),
                    after.as_ref().map(overlay),
                )
            }
        }
    }

    fn from_command(cmd: &UndoCommand, query: &str) -> Self {
        use UndoCommand::*;
        // Find matches in long notes before reducing them to a preview.
        let preview = |s: &str| {
            if !query.is_empty()
                && let Some(range) = find_text(s, query)
            {
                excerpt(s, range, 36, 100).0
            } else {
                short(s)
            }
        };
        let note = |s: &String| {
            if s.is_empty() {
                "No note".to_string()
            } else {
                preview(s)
            }
        };
        match cmd {
            Pseudocode(edit) => Self::new(edit.description.clone(), None, None),
            Listing(edit) => Self::new(edit.description.clone(), None, None),
            TypeEdit(edit) => Self::type_edit(edit),
            Rename {
                address,
                old_name,
                new_name,
            } => Self::new(
                format!("Rename function  ·  {address:08X}"),
                Some(preview(old_name)),
                Some(preview(new_name)),
            ),
            Comment {
                address,
                old_comment,
                new_comment,
            } => Self::change(
                "comment",
                &format!("{address:08X}"),
                old_comment.as_deref().map(preview),
                new_comment.as_deref().map(preview),
            ),
            SetBookmark {
                address,
                before,
                after,
            } => Self::change(
                "bookmark",
                &format!("{address:08X}"),
                before.as_ref().map(note),
                after.as_ref().map(note),
            ),
            AddBookmark { address, note: n } => {
                Self::change("bookmark", &format!("{address:08X}"), None, Some(note(n)))
            }
            RemoveBookmark { address, note: n } => {
                Self::change("bookmark", &format!("{address:08X}"), Some(note(n)), None)
            }
            SetLocalType {
                function,
                variable,
                old,
                new,
            } => Self::change(
                "local type",
                &format!("{}  ·  {function:08X}", preview(variable)),
                old.as_ref().map(|v| preview(&v.type_ref.display_name())),
                Some(preview(&new.type_ref.display_name())),
            ),
            AddTag { address, tag } => {
                Self::change("tag", &format!("{address:08X}"), None, Some(preview(tag)))
            }
            RemoveTag { address, tag } => {
                Self::change("tag", &format!("{address:08X}"), Some(preview(tag)), None)
            }
            RenameTag {
                address,
                before,
                after,
            } => Self::new(
                format!("Rename tag  ·  {address:08X}"),
                Some(preview(before)),
                Some(preview(after)),
            ),
            PatchMemory {
                address,
                old_bytes,
                new_bytes,
            } => Self::new(
                format!("Patch memory  ·  {address:08X}"),
                Some(bytes(old_bytes)),
                Some(bytes(new_bytes)),
            ),
            AcceptStructCandidate {
                function,
                base,
                type_name,
                old_status,
                ..
            } => Self::new(
                format!("Accept struct  ·  {} at {function:08X}", preview(base)),
                Some(format!("{old_status:?}")),
                Some(preview(type_name)),
            ),
            SetCandidateStatus {
                function,
                base,
                old_status,
                new_status,
            } => Self::new(
                format!("Review candidate  ·  {} at {function:08X}", preview(base)),
                Some(format!("{old_status:?}")),
                Some(format!("{new_status:?}")),
            ),
        }
    }

    fn values(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.title)
            .chain(&self.before)
            .chain(&self.after)
    }

    fn matches(&self, query: &str) -> bool {
        self.values()
            .any(|value| value.to_lowercase().contains(query))
    }

    fn row_title(&self, query: &str) -> (String, std::ops::Range<usize>) {
        if !query.is_empty() {
            for (i, value) in self.values().enumerate() {
                if let Some(range) = find_text(value, query) {
                    let (mut text, matched) = excerpt(value, range, 26, 128);
                    if i != 0 {
                        text.push_str("   ·   ");
                        text.push_str(&self.title);
                    }
                    return (text, matched);
                }
            }
        }
        (self.title.clone(), 0..0)
    }
}

pub(crate) fn title(cmd: &UndoCommand) -> String {
    Entry::from_command(cmd, "").title
}

fn command(project: &Project, i: usize) -> Option<&UndoCommand> {
    project.undo_stack.get(i).or_else(|| {
        let total = project.undo_stack.len() + project.redo_stack.len();
        project.redo_stack.get(total.checked_sub(i + 1)?)
    })
}

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Scope {
    #[default]
    All,
    Applied,
    Undone,
}

#[derive(Default)]
pub(crate) struct History {
    query: String,
    scope: Scope,
    generation: Option<u64>,
    rows: Vec<usize>,
    selected: usize,
    confirming: bool,
}

impl History {
    fn refresh(&mut self, project: &Project, query: &str) {
        let applied = project.undo_stack.len();
        let total = applied + project.redo_stack.len();
        self.rows.clear();
        // Keep only stack positions, never copies of patches or type definitions.
        self.rows.extend((0..total).rev().filter(|&i| {
            let visible = match self.scope {
                Scope::All => true,
                Scope::Applied => i < applied,
                Scope::Undone => i >= applied,
            };
            visible
                && (query.is_empty()
                    || command(project, i)
                        .is_some_and(|cmd| Entry::from_command(cmd, query).matches(query)))
        }));
        self.selected = self
            .rows
            .iter()
            .position(|&i| i < applied)
            .unwrap_or(self.rows.len().saturating_sub(1));
        self.generation = Some(project.edit_generation());
        self.confirming = false;
    }

    fn show(
        &mut self,
        ui: &mut egui::Ui,
        project: &Project,
        syntax: &SyntaxColors,
        active: bool,
        enabled: bool,
    ) -> Option<usize> {
        let applied = project.undo_stack.len();
        let undone = project.redo_stack.len();
        let total = applied + undone;
        let mut target = None;
        let id = ui.scope_id().with("history_query");
        let focused = ui.memory(|m| m.has_focus(id));
        let key = |key| {
            active
                && (focused || ui.memory(|m| m.focused().is_none()))
                && ui.input_mut(|i| {
                    i.modifiers.is_none() && i.consume_key(egui::Modifiers::NONE, key)
                })
        };
        let movement = if key(egui::Key::ArrowDown) {
            1
        } else if key(egui::Key::ArrowUp) {
            -1
        } else {
            0
        };
        if movement != 0 {
            ui.memory_mut(|m| m.move_focus(egui::FocusDirection::None));
        }
        let escape = key(egui::Key::Escape);
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            let width = ui.available_width();
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .id(id)
                    .desired_width(if width > 490.0 {
                        (width - 288.0).min(510.0)
                    } else {
                        (width - 75.0).max(64.0)
                    })
                    .char_limit(128)
                    .hint_text("Find edit, name, address or value…"),
            );
            changed = field.changed();
            if ui
                .add_enabled(!self.query.is_empty(), egui::Button::new("Clear"))
                .clicked()
                || (escape && !self.confirming)
            {
                self.query.clear();
                changed = true;
                if !escape {
                    field.request_focus();
                }
            }
            if ui
                .add_enabled(enabled && applied > 0, egui::Button::new("Undo last"))
                .clicked()
            {
                target = applied.checked_sub(1);
            }
            if ui
                .add_enabled(enabled && undone > 0, egui::Button::new("Redo next"))
                .clicked()
            {
                target = Some(applied + 1);
            }
        });
        if escape {
            self.confirming = false;
        }
        let query = self.query.trim().to_lowercase();
        ui.horizontal_wrapped(|ui| {
            for (scope, name) in [
                (Scope::All, format!("All {total}")),
                (Scope::Applied, format!("Applied {applied}")),
                (Scope::Undone, format!("Undone {undone}")),
            ] {
                changed |= ui.selectable_value(&mut self.scope, scope, name).changed();
            }
            if query.is_empty() {
                ui.weak("This session");
            }
        });
        let reset = changed || self.generation != Some(project.edit_generation());
        if reset {
            self.refresh(project, &query);
        }
        if !query.is_empty() {
            ui.weak(format!("{} of {total} edits", self.rows.len()));
        }
        ui.separator();
        if self.rows.is_empty() {
            let message = if total == 0 {
                "No undoable edits yet. Edit a field, add a comment or apply an overlay to start this list."
            } else {
                "No matching edits. Clear the search or choose All."
            };
            ui.weak(message);
            return target;
        }
        let previous = self.selected;
        self.selected = self
            .selected
            .saturating_add_signed(movement)
            .min(self.rows.len() - 1);
        let height = ui.spacing().interact_size.y.max(25.0);
        let step = height + ui.spacing().item_spacing.y;
        let reserve = if ui.available_width() > 560.0 {
            166.0
        } else {
            188.0
        };
        let slots = ((ui.available_height() - reserve) / step).floor().max(1.0);
        egui::ScrollArea::vertical()
            .id_salt("edits")
            .max_height(slots * step - ui.spacing().item_spacing.y)
            .min_scrolled_height(height)
            .auto_shrink([false, true])
            .show_rows(ui, height, self.rows.len(), |ui, range| {
                if reset || previous != self.selected {
                    let top =
                        ui.max_rect().top() + (self.selected as f32 - range.start as f32) * step;
                    ui.scroll_to_rect(
                        egui::Rect::from_min_size(
                            egui::pos2(ui.max_rect().left(), top),
                            egui::vec2(1.0, height),
                        ),
                        None,
                    );
                }
                for pos in range {
                    let i = self.rows[pos];
                    let Some(cmd) = command(project, i) else {
                        continue;
                    };
                    let (status, color) = if i >= applied {
                        ("Undone", syntax.text_dim)
                    } else if i + 1 == applied {
                        ("Current", syntax.label)
                    } else {
                        ("Applied", syntax.link)
                    };
                    // Truncate the whole line at its right edge so a long title
                    // never squeezes the edit number or status out of its column.
                    let mut line = egui::text::LayoutJob::default();
                    line.append(
                        &format!("#{:03}  {status:<9}", i + 1),
                        0.0,
                        egui::TextFormat::simple(
                            egui::TextStyle::Monospace.resolve(ui.style()),
                            color,
                        ),
                    );
                    let entry = Entry::from_command(cmd, &query);
                    let (text, matched) = entry.row_title(&query);
                    append_highlighted(
                        &mut line,
                        &text,
                        matched,
                        egui::TextStyle::Body.resolve(ui.style()),
                        syntax.text,
                        syntax,
                    );
                    let row =
                        egui::Button::selectable(self.selected == pos, (line, egui::Atom::grow()))
                            .truncate();
                    if ui
                        .add_sized([ui.available_width() - 8.0, height], row)
                        .clicked()
                    {
                        self.selected = pos;
                    }
                }
            });
        if previous != self.selected {
            self.confirming = false;
        }
        let i = self.rows[self.selected];
        let entry = Entry::from_command(command(project, i)?, &query);
        let destination = if i < applied { i } else { i + 1 };
        let count = destination.abs_diff(applied);
        let verb = if destination < applied {
            "Undo"
        } else {
            "Redo"
        };
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("#{:03}   {}", i + 1, entry.title));
        });
        for (label, value) in [("Before", entry.before), ("After", entry.after)] {
            ui.horizontal_wrapped(|ui| {
                ui.add_sized(
                    [50.0, 20.0],
                    egui::Label::new(egui::RichText::new(label).weak()),
                );
                if let Some(value) = value {
                    ui.monospace(value);
                } else {
                    ui.weak("—");
                }
            });
        }
        if self.confirming {
            ui.weak(format!(
                "{verb} all {count} edits through #{:03}, including any hidden by filters?",
                i + 1
            ));
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        enabled,
                        egui::Button::new(format!("Confirm {}", verb.to_lowercase())),
                    )
                    .clicked()
                {
                    target = Some(destination);
                }
                if ui.button("Cancel").clicked() {
                    self.confirming = false;
                }
            });
        } else {
            ui.horizontal_wrapped(|ui| {
                let label = if count == 1 {
                    format!("{verb} this edit")
                } else {
                    format!("{verb} {count} edits…")
                };
                if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
                    if count == 1 {
                        target = Some(destination);
                    } else {
                        self.confirming = true;
                    }
                }
                if undone > 0 {
                    ui.weak("A new edit clears the redo list.");
                }
            });
        }
        target
    }
}

impl SleuthreApp {
    pub(crate) fn history_step(&mut self, redo: bool) {
        if let Some(p) = &self.project {
            let position = p.undo_stack.len();
            self.move_history(if redo {
                position + 1
            } else {
                position.saturating_sub(1)
            });
        }
    }

    fn move_history(&mut self, target: usize) {
        let Some(p) = &mut self.project else { return };
        let start = p.undo_stack.len();
        if target == start || target > start + p.redo_stack.len() {
            return;
        }
        let redo = target > start;
        let count = start.abs_diff(target);
        for _ in 0..count {
            let result = if redo { p.redo() } else { p.undo() };
            if count == 1
                && let Some(msg) = result
            {
                self.output.push_str(&format!("{msg}\n"));
            }
        }
        if count > 1 {
            let verb = if redo { "Redid" } else { "Undid" };
            self.output.push_str(&format!("{verb} {count} edits\n"));
        }
        // Traversing existing edits must not broadcast them as fresh proposals.
        self.last_published_undo_idx = p.undo_stack.len();
    }

    pub(crate) fn show_edit_history(&mut self, ui: &mut egui::Ui) {
        let Some(project) = &self.project else {
            ui.weak("Open a project to see its edit history.");
            return;
        };
        let enabled = !self.any_modal_active();
        let active =
            enabled && self.active_tab == Tab::EditHistory && !egui::Popup::is_any_open(ui.ctx());
        let target = egui::ScrollArea::vertical()
            .id_salt("history_panel")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.edit_history
                    .show(ui, project, &self.syntax, active, enabled)
            })
            .inner;
        if let Some(target) = target {
            self.move_history(target);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_history_finds_late_unicode_matches_in_previous_notes() {
        let cmd = UndoCommand::SetBookmark {
            address: 0x401000,
            before: Some(format!("{} RÉSUMÉ", "先".repeat(220))),
            after: Some("review".into()),
        };
        let entry = Entry::from_command(&cmd, "résumé");
        assert!(entry.matches("résumé"));
        let (row, range) = entry.row_title("résumé");
        assert_eq!(&row[range], "RÉSUMÉ");
        assert!(row.contains("00401000"));
    }
}
