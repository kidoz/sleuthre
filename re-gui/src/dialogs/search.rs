//! Project-wide search. The selected result is local until the user opens it.
mod results;

use eframe::egui;
use re_core::project::Project;

use crate::app::{SleuthreApp, Tab};
use crate::theme::SyntaxColors;
use crate::views::strings::highlighted_text;
use results::{Hit, Line, Results};

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Scope {
    #[default]
    All,
    Functions,
    Imports,
    Exports,
    Strings,
    Hex,
    Address,
}

impl Scope {
    fn title(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Functions => "Functions",
            Self::Imports => "Imports",
            Self::Exports => "Exports",
            Self::Strings => "Strings",
            Self::Hex => "Hex pattern",
            Self::Address => "Address",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::All => "Find a name, library, string or address…",
            Self::Functions => "Function name…",
            Self::Imports => "Import or library name…",
            Self::Exports => "Export name…",
            Self::Strings => "String contents…",
            Self::Hex => "Hex bytes separated by spaces, e.g. 48 89 ??",
            Self::Address => "Hexadecimal address, e.g. 0x401000",
        }
    }
}

#[derive(Default)]
pub(crate) struct Search {
    pub(crate) active: bool,
    opening: bool,
    query: String,
    scope: Scope,
    results: Results,
    selected: usize,
}

impl Search {
    pub(crate) fn open(&mut self) {
        self.active = true;
        self.opening = true;
    }

    fn controls(&mut self, ui: &mut egui::Ui, project: &Project) -> bool {
        ui.horizontal(|ui| {
            ui.heading("Project search");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").on_hover_text("Escape").clicked() {
                    ui.close();
                }
            });
        });
        let previous = self.scope;
        ui.horizontal_wrapped(|ui| {
            for scope in [
                Scope::All,
                Scope::Functions,
                Scope::Imports,
                Scope::Exports,
                Scope::Strings,
                Scope::Hex,
                Scope::Address,
            ] {
                ui.selectable_value(&mut self.scope, scope, scope.title());
            }
        });
        let changed_scope = previous != self.scope;
        let mut reset = self.opening || changed_scope;
        ui.horizontal(|ui| {
            let mut field = egui::TextEdit::singleline(&mut self.query)
                .id(ui.scope_id().with("project_query"))
                .hint_text(self.scope.hint())
                .char_limit(256)
                .desired_width((ui.available_width() - 68.0).max(64.0))
                .show(ui);
            let clear = ui
                .add_enabled(!self.query.is_empty(), egui::Button::new("Clear"))
                .clicked();
            if reset || clear {
                field.response.request_focus();
                field
                    .state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::select_all(&field.galley)));
                field.state.store(ui.ctx(), field.response.id);
            }
            if clear {
                self.query.clear();
            }
            reset |= clear || field.response.changed();
        });
        if reset {
            self.results = Results::new(project, self.scope, &self.query);
            self.selected = 0;
        }
        self.opening = false;
        reset
    }

    fn status(&mut self, ui: &mut egui::Ui, project: &Project) -> bool {
        let mut changed_page = false;
        ui.horizontal_wrapped(|ui| {
            let count = self.results.hits.len();
            if self.query.trim().is_empty() {
                ui.weak("Type to search this project.");
            } else if !self.results.message.is_empty() {
                ui.colored_label(ui.visuals().error_fg_color, &self.results.message);
            } else if self.results.busy() {
                ui.weak(format!("Searching…   {count} found"));
            } else if count == 0 {
                ui.weak("No matches found.");
            } else {
                let noun = if count == 1 { "match" } else { "matches" };
                ui.weak(format!("{count} {noun}"));
            }
            if self.results.page() > 1 || self.results.has_more() {
                ui.weak(format!("·   Page {}", self.results.page()));
                if ui
                    .add_enabled(self.results.page() > 1, egui::Button::new("Previous"))
                    .clicked()
                {
                    self.results.previous_page(project);
                    changed_page = true;
                }
                if ui
                    .add_enabled(self.results.has_more(), egui::Button::new("Next"))
                    .clicked()
                {
                    self.results.next_page();
                    changed_page = true;
                }
            }
        });
        if changed_page {
            self.selected = 0;
            ui.ctx().request_repaint();
        }
        changed_page
    }

    fn list(&mut self, ui: &mut egui::Ui, syntax: &SyntaxColors, reset: bool, moved: bool) -> bool {
        let height = ui.spacing().interact_size.y.max(24.0);
        let mut open = false;
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt("matches")
            .auto_shrink([false, false]);
        if reset {
            scroll = scroll.vertical_scroll_offset(0.0);
        }
        scroll.show_rows(ui, height, self.results.lines.len(), |ui, range| {
            if moved && let Some(hit) = self.results.hits.get(self.selected) {
                let step = height + ui.spacing().item_spacing.y;
                let top = ui.max_rect().top() + (hit.row as f32 - range.start as f32) * step;
                ui.scroll_to_rect(
                    egui::Rect::from_min_size(
                        egui::pos2(ui.max_rect().left(), top),
                        egui::vec2(1.0, height),
                    ),
                    None,
                );
            }
            for row in range {
                let size = [ui.available_width() - 8.0, height];
                ui.spacing_mut().item_spacing.x = 9.0;
                match &self.results.lines[row] {
                    Line::Heading(title, count) => {
                        let heading = egui::Button::new((
                            egui::RichText::new(title).strong(),
                            egui::Atom::grow(),
                            count.to_string(),
                        ))
                        .sense(egui::Sense::hover())
                        .truncate();
                        ui.add_sized(size, heading);
                    }
                    Line::Result(i) => {
                        let hit = &self.results.hits[*i];
                        let address = hit
                            .address
                            .map_or_else(|| "Unresolved".to_owned(), |addr| format!("{addr:08X}"));
                        let mut label = egui::RichText::new(address).monospace().color(syntax.link);
                        if hit.kind == Scope::Address {
                            label = label.background_color(syntax.label.gamma_multiply(0.30));
                        }
                        let job = hit.label(ui, syntax);
                        let button = egui::Button::selectable(
                            *i == self.selected,
                            (label, job, egui::Atom::grow()),
                        )
                        .truncate();
                        let response = ui
                            .add_sized(size, button)
                            .on_hover_text("Click to preview, double-click to open");
                        if response.clicked() {
                            self.selected = *i;
                            open = response.double_clicked();
                        }
                    }
                }
            }
        });
        open
    }
}

impl Hit {
    fn label(&self, ui: &egui::Ui, syntax: &SyntaxColors) -> egui::text::LayoutJob {
        let color = if self.kind == Scope::Strings {
            syntax.string
        } else {
            syntax.text
        };
        highlighted_text(
            self.text.clone(),
            self.matched.clone(),
            egui::TextStyle::Monospace.resolve(ui.style()),
            color,
            syntax,
        )
    }

    fn destination(&self, project: &Project) -> Option<(u64, Tab)> {
        let addr = self.address?;
        let segment = project.memory_map.segment_at(addr)?;
        if addr - segment.start >= segment.data.len() as u64 {
            return None;
        }
        let tab = if matches!(self.kind, Scope::Hex | Scope::Strings)
            || !project.memory_map.is_executable(addr)
        {
            Tab::HexView
        } else {
            Tab::Disassembly
        };
        Some((addr, tab))
    }
}

impl Search {
    fn preview(
        &self,
        ui: &mut egui::Ui,
        project: &Project,
        index: &crate::views::preview::AddressIndex,
        disasm: Option<&re_core::disasm::Disassembler>,
        syntax: &SyntaxColors,
    ) {
        if let Some(hit) = self.results.hits.get(self.selected) {
            ui.horizontal(|ui| {
                ui.strong("Preview");
                ui.weak(format!("·   {}", hit.kind.title()));
            });
            if let Some(address) = hit.address {
                let title = match hit.kind {
                    Scope::Address => None,
                    Scope::Hex => {
                        ui.add(egui::Label::new(hit.label(ui, syntax)).truncate());
                        None
                    }
                    _ => Some(hit.label(ui, syntax)),
                };
                index.show_with_title(ui, project, disasm, syntax, address, title);
            } else {
                ui.add(egui::Label::new(hit.label(ui, syntax)).wrap());
                ui.weak("This import has no resolved address.");
            }
        } else if self.query.trim().is_empty() {
            ui.weak("Select a result to inspect its location, references and nearby bytes or instructions.");
        }
    }
}

impl SleuthreApp {
    pub(super) fn show_search_dialog(&mut self, ctx: &egui::Context) {
        if !self.search.active {
            return;
        }
        if self.project.is_none() {
            self.search = Default::default();
            return;
        };
        let key =
            |k| !self.search.opening && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, k));
        let up = key(egui::Key::ArrowUp);
        let down = key(egui::Key::ArrowDown);
        let page_up = key(egui::Key::PageUp);
        let page_down = key(egui::Key::PageDown);
        let mut open = key(egui::Key::Enter);
        let mut references = false;
        let modal = egui::Modal::new(egui::Id::unique("project_search")).show(ctx, |ui| {
            let project = self.project.as_ref()?;
            let screen = ctx.content_rect();
            let width = (screen.width() - 52.0).clamp(260.0, 880.0);
            let height = (screen.height() - 216.0).clamp(96.0, 368.0);
            ui.set_width(width);
            let mut reset = self.search.controls(ui, project);
            self.search.results.advance(project);
            if self.search.results.busy() {
                ctx.request_repaint();
            }
            reset |= self.search.status(ui, project);
            let previous = self.search.selected;
            ui.separator();
            let split = width >= 660.0;
            let list_width = if split { width * 0.56 } else { width };
            let list_height = if split || height < 215.0 {
                height
            } else {
                height * 0.55
            };
            let lines = (list_height / (24.0 + ui.spacing().item_spacing.y)).floor() as usize;
            let step = if page_up || page_down {
                lines.max(1)
            } else {
                1
            };
            if up || page_up {
                self.search.selected = previous.saturating_sub(step);
            } else if down || page_down {
                self.search.selected =
                    (previous + step).min(self.search.results.hits.len().saturating_sub(1));
            }
            let preview = |ui: &mut egui::Ui, search: &Search, max_height: f32| {
                let mut scroll = egui::ScrollArea::vertical()
                    .id_salt("location")
                    .max_height(max_height)
                    .auto_shrink([false, false]);
                if reset || search.selected != previous {
                    scroll = scroll.vertical_scroll_offset(0.0);
                }
                scroll.show(ui, |ui| {
                    ui.vertical(|ui| {
                        search.preview(
                            ui,
                            project,
                            &self.address_index,
                            self.disasm.as_ref(),
                            &self.syntax,
                        )
                    })
                });
            };
            let list_size = egui::vec2(list_width, list_height);
            ui.allocate_ui_with_layout(
                egui::vec2(width, list_height),
                egui::Layout::left_to_right(egui::Align::Min),
                |ui| {
                    ui.set_height(list_height);
                    ui.allocate_ui_with_layout(
                        list_size,
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(list_width);
                            ui.set_height(list_height);
                            if self.search.query.trim().is_empty() {
                                ui.strong("In this project");
                                for (scope, count) in [
                                    (Scope::Functions, project.functions.functions.len()),
                                    (Scope::Imports, project.imports.len()),
                                    (Scope::Exports, project.exports.len()),
                                    (Scope::Strings, project.strings.strings.len()),
                                ] {
                                    ui.weak(format!("{}    {count}", scope.title()));
                                }
                            } else {
                                open |= self.search.list(
                                    ui,
                                    &self.syntax,
                                    reset,
                                    self.search.selected != previous,
                                );
                            }
                        },
                    );
                    if split {
                        ui.separator();
                        preview(ui, &self.search, height);
                    }
                },
            );
            if !split && height > list_height {
                ui.separator();
                preview(ui, &self.search, height - list_height);
            }
            ui.separator();
            let destination = self
                .search
                .results
                .hits
                .get(self.search.selected)
                .and_then(|hit| hit.destination(project));
            ui.horizontal_wrapped(|ui| {
                let label = match destination {
                    Some((_, Tab::HexView)) => "Open in Hex View",
                    Some(_) => "Open in Disassembly",
                    None => "Open",
                };
                open |= ui
                    .add_enabled(destination.is_some(), egui::Button::new(label))
                    .clicked();
                references = ui
                    .add_enabled(destination.is_some(), egui::Button::new("Xrefs"))
                    .clicked();
                if ui.available_size_before_wrap().x > 278.0 {
                    ui.weak("↑ ↓  Preview    Enter  Open    Esc  Close");
                }
            });
            destination
        });
        if (open || references)
            && let Some((address, tab)) = modal.inner
        {
            let len = self.search.results.pattern.len();
            self.search.active = false;
            if references {
                self.xref_address = Some(address);
            } else {
                self.jump_to(address);
                self.focus_or_open_tab(tab);
                if len > 0
                    && let Some(end) = address.checked_add(len as u64)
                {
                    self.hex_evidence = Some(address..end);
                }
            }
        } else if modal.should_close() {
            self.search.active = false;
        }
    }
}
