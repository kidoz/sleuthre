//! Review and edit project annotations without moving the workspace cursor.
use eframe::egui;
use re_core::project::{Project, UndoCommand};

use super::browser::{Browser, Location, LocationRows, destination, query_field};
use crate::app::{SleuthreApp, Tab};
use crate::layout::truncate_str;
use crate::theme::SyntaxColors;
use crate::views::preview::AddressIndex;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Comment,
    Tag(usize),
    Bookmark,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::Comment => "Comment",
            Self::Tag(_) => "Tag",
            Self::Bookmark => "Bookmark",
        }
    }

    fn color(self, syntax: &SyntaxColors) -> egui::Color32 {
        match self {
            Self::Comment => syntax.comment,
            Self::Tag(_) => syntax.keyword,
            Self::Bookmark => syntax.label,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    address: u64,
    kind: Kind,
}

impl Entry {
    fn location(self, project: &Project) -> Location<'_> {
        let address = self.address;
        let text = match self.kind {
            Kind::Comment => project.comments.get(&address),
            Kind::Tag(i) => project.tags.get(&address).and_then(|tags| tags.get(i)),
            Kind::Bookmark => project.bookmarks.get(&address),
        };
        Location {
            address,
            text: text.map(String::as_str).unwrap_or_default(),
        }
    }

    fn command(self, before: &str, after: Option<&str>) -> UndoCommand {
        let address = self.address;
        match self.kind {
            Kind::Comment => UndoCommand::Comment {
                address,
                old_comment: Some(before.into()),
                new_comment: after.filter(|s| !s.is_empty()).map(String::from),
            },
            Kind::Tag(_) => match after {
                Some(tag) => UndoCommand::RenameTag {
                    address,
                    before: before.into(),
                    after: tag.into(),
                },
                None => UndoCommand::RemoveTag {
                    address,
                    tag: before.into(),
                },
            },
            Kind::Bookmark => UndoCommand::SetBookmark {
                address,
                before: Some(before.into()),
                after: after.map(String::from),
            },
        }
    }
}

struct Editor {
    entry: Entry,
    value: String,
    focus: bool,
}

impl Editor {
    fn show(
        &mut self,
        ui: &mut egui::Ui,
        project: &Project,
        stale: bool,
    ) -> (bool, Option<UndoCommand>) {
        let entry = self.entry;
        let before = entry.location(project).text;
        let mut done = false;
        let mut command = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("{} at {:08X}", entry.kind.label(), entry.address));
            let field = egui::TextEdit::singleline(&mut self.value)
                .id_salt("annotation_value")
                .desired_width((ui.available_width() - 208.0).max(120.0));
            let enter = super::edit_field(ui, field, &mut self.focus);
            let mut value = self.value.as_str();
            let mut error = None;
            if stale {
                error = Some("The project changed. Cancel and reopen this edit.");
            } else if let Kind::Tag(_) = entry.kind {
                value = value.trim();
                if value.is_empty() {
                    error = Some("Enter a tag name.");
                } else if value != before
                    && project
                        .tags
                        .get(&entry.address)
                        .is_some_and(|tags| tags.iter().any(|tag| tag == value))
                {
                    error = Some("This function already has that tag.");
                }
            }
            let clear = entry.kind == Kind::Comment && value.is_empty();
            if ui
                .add_enabled(
                    error.is_none(),
                    egui::Button::new(if clear { "Remove comment" } else { "Save" }),
                )
                .clicked()
                || (error.is_none() && enter)
            {
                done = true;
                if value != before {
                    command = Some(entry.command(before, Some(value)));
                }
            }
            if ui.button("Cancel").clicked() {
                done = true;
            }
            if !clear
                && ui
                    .add_enabled(!stale, egui::Button::new("Remove"))
                    .on_hover_text(format!(
                        "Remove this {}. Undo restores it.",
                        entry.kind.label().to_lowercase()
                    ))
                    .clicked()
            {
                command = Some(entry.command(before, None));
                done = true;
            }
            if let Some(message) = error {
                ui.colored_label(ui.visuals().error_fg_color, message);
            }
        });
        (done, command)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Scope {
    #[default]
    All,
    Comments,
    Tags,
    Bookmarks,
}

#[derive(Default)]
pub(crate) struct Annotations {
    pub(crate) active: bool,
    opening: bool,
    resume: bool,
    scope: Scope,
    query: String,
    rows: Vec<Entry>,
    total: usize,
    selected: usize,
    generation: u64,
    editor: Option<Editor>,
}

impl Annotations {
    pub(crate) fn open(&mut self) {
        *self = Self {
            active: true,
            opening: true,
            ..Default::default()
        };
    }

    fn refresh(&mut self, project: &Project, index: &AddressIndex, cursor: u64, preserve: bool) {
        let previous = self.rows.get(self.selected).copied();
        let query = self.query.trim().to_lowercase();
        self.rows.clear();
        self.total = 0;
        let mut add = |address, kind| {
            let entry = Entry { address, kind };
            self.total += 1;
            if entry.location(project).matches(project, index, &query) {
                self.rows.push(entry);
            }
        };
        if matches!(self.scope, Scope::All | Scope::Comments) {
            for &address in project.comments.keys() {
                add(address, Kind::Comment);
            }
        }
        if matches!(self.scope, Scope::All | Scope::Tags) {
            for (&address, tags) in &project.tags {
                for i in 0..tags.len() {
                    add(address, Kind::Tag(i));
                }
            }
        }
        if matches!(self.scope, Scope::All | Scope::Bookmarks) {
            for &address in project.bookmarks.keys() {
                add(address, Kind::Bookmark);
            }
        }
        self.rows.sort_unstable();
        self.selected = if preserve {
            self.rows
                .iter()
                .position(|e| Some(*e) == previous)
                .unwrap_or_else(|| self.selected.min(self.rows.len().saturating_sub(1)))
        } else if query.is_empty() {
            self.rows
                .iter()
                .position(|e| e.address == cursor)
                .unwrap_or(0)
        } else {
            0
        };
        self.generation = project.edit_generation();
    }

    fn controls(
        &mut self,
        ui: &mut egui::Ui,
        project: &Project,
        index: &AddressIndex,
        cursor: u64,
    ) -> bool {
        ui.horizontal(|ui| {
            ui.heading("Annotations");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").on_hover_text("Escape").clicked() {
                    ui.close();
                }
            });
        });
        let previous = self.scope;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.scope, Scope::All, "All");
            ui.selectable_value(&mut self.scope, Scope::Comments, "Comments");
            ui.selectable_value(&mut self.scope, Scope::Tags, "Tags");
            ui.selectable_value(&mut self.scope, Scope::Bookmarks, "Bookmarks");
        });
        let focus = self.opening || self.resume || previous != self.scope;
        let changed = query_field(
            ui,
            &mut self.query,
            "Filter by text, address, name or section…",
            focus,
        );
        let reset = self.editor.is_none()
            && (focus || changed || self.generation != project.edit_generation());
        if reset {
            self.refresh(
                project,
                index,
                cursor,
                !changed && !self.opening && previous == self.scope,
            );
        }
        self.opening = false;
        self.resume = false;
        let count = if self.query.trim().is_empty() {
            self.total.to_string()
        } else {
            format!("{} of {}", self.rows.len(), self.total)
        };
        ui.weak(format!(
            "{count} annotation{}",
            if self.total == 1 { "" } else { "s" }
        ));
        reset
    }
}

impl SleuthreApp {
    pub(super) fn show_annotations(&mut self, ctx: &egui::Context) {
        if !self.annotations.active {
            return;
        }
        let cursor = self.cursor();
        let Some(project) = &self.project else {
            self.annotations = Default::default();
            return;
        };
        let state = &mut self.annotations;
        let editing = state.editor.is_some();
        let mut jump = None;
        let mut finish = false;
        let mut command = None;
        let modal = egui::Modal::new(egui::Id::unique("annotations")).show(ctx, |ui| {
            let browser = Browser::new(ui, state.opening || state.resume || editing);
            let reset = ui
                .add_enabled_ui(!editing, |ui| {
                    state.controls(ui, project, &self.address_index, cursor)
                })
                .inner;
            let previous = state.selected;
            browser.move_selection(&mut state.selected, state.rows.len());
            let mut accept = browser.enter;
            browser.panes(
                ui,
                state,
                |ui, state| {
                    if editing {
                        ui.disable();
                    }
                    if state.rows.is_empty() {
                        ui.weak(if state.query.trim().is_empty() {
                        "Add a comment, tag a function or bookmark an address to review it here."
                    } else {
                        "No matches. Clear the filter or choose another category."
                    });
                    } else {
                        let list = LocationRows {
                            project,
                            index: &self.address_index,
                            syntax: &self.syntax,
                            query: &state.query,
                        };
                        let reveal = reset || previous != state.selected;
                        accept |=
                            list.show(ui, state.rows.len(), &mut state.selected, reveal, |i| {
                                let entry = state.rows[i];
                                let prefix =
                                    egui::RichText::new(format!("{:<9}", entry.kind.label()))
                                        .monospace()
                                        .size(12.0)
                                        .color(entry.kind.color(&self.syntax));
                                (entry.location(project), Some(prefix))
                            });
                    }
                    reset || previous != state.selected
                },
                |ui, state| {
                    let Some(&entry) = state.rows.get(state.selected) else {
                        ui.weak("Select an annotation to preview its location.");
                        return;
                    };
                    ui.strong(entry.kind.label());
                    if entry.kind != Kind::Comment
                        || project.memory_map.segment_at(entry.address).is_none()
                    {
                        let text = entry.location(project).text;
                        let label = if text.is_empty() {
                            "No bookmark note".into()
                        } else {
                            truncate_str(text, 256)
                        };
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(label).color(entry.kind.color(&self.syntax)),
                            )
                            .wrap(),
                        );
                    }
                    self.address_index.show(
                        ui,
                        project,
                        self.disasm.as_ref(),
                        &self.syntax,
                        entry.address,
                    );
                },
            );
            if let Some(editor) = &mut state.editor {
                (finish, command) =
                    editor.show(ui, project, state.generation != project.edit_generation());
            } else if let Some(&entry) = state.rows.get(state.selected) {
                ui.horizontal_wrapped(|ui| {
                    let target = destination(project, entry.address);
                    let title = match target {
                        Some(Tab::HexView) => "Open in Hex View",
                        Some(_) => "Open in Disassembly",
                        None => "Open",
                    };
                    if ui
                        .add_enabled(target.is_some(), egui::Button::new(title))
                        .clicked()
                        || accept
                    {
                        jump = target.map(|tab| (entry.address, tab));
                    }
                    let action = match entry.kind {
                        Kind::Comment => "Edit comment",
                        Kind::Tag(_) => "Edit tag",
                        Kind::Bookmark => "Edit note",
                    };
                    if ui.button(action).on_hover_text("F2").clicked()
                        || ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F2))
                    {
                        state.editor = Some(Editor {
                            entry,
                            value: entry.location(project).text.into(),
                            focus: true,
                        });
                    }
                    if ui.available_size_before_wrap().x > 340.0 {
                        ui.weak("↑ ↓  Preview    F2  Edit    Enter  Open    Esc  Close");
                    }
                });
            } else {
                ui.weak("Esc  Close");
            }
        });
        if editing && (finish || modal.should_close()) {
            state.editor = None;
            state.resume = true;
            if let Some(command) = command
                && let Some(project) = &mut self.project
            {
                project.execute(command);
            }
        } else if let Some((address, tab)) = jump {
            state.active = false;
            self.jump_to(address);
            self.focus_or_open_tab(tab);
        } else if modal.should_close() {
            state.active = false;
        }
    }
}
