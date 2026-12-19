//! Searchable type library and a local, expandable layout preview.
mod editor;

use eframe::egui;
use re_core::project::Project;
use re_core::types::{CompoundType, StructField, TypeRef};

use self::editor::{Dialog, Draft};
use super::strings::{excerpt, find_text, highlighted_text};
use crate::app::{SleuthreApp, Tab};
use crate::layout::truncate_str;
use crate::theme::SyntaxColors;

/// Drop cached decompilation only for functions that the dependency graph
/// records as referencing this type. Falls back to a full clear if the graph
/// has no entry — that case is conservative and matches the legacy behavior.
fn invalidate_type(project: &mut Project, type_name: &str) {
    project.mark_edited();
    let dependents = project.cache_deps.dependents_of_type(type_name);
    if dependents.is_empty() {
        project.decompilation_cache.clear();
        return;
    }
    for addr in dependents {
        project.decompilation_cache.remove(&addr);
        project.cache_deps.forget(addr);
    }
}

fn compact(text: &str) -> String {
    truncate_str(text, 96).replace(['\n', '\r', '\t'], " ")
}

// A typedef chain can be cyclic. Keep previews bounded even for malformed imports.
pub(super) fn width(project: &Project, ty: &TypeRef, depth: usize) -> Option<usize> {
    if depth >= 32 {
        return None;
    }
    match ty {
        TypeRef::Named(name) => type_size(project, project.types.get_type(name)?, depth + 1),
        TypeRef::Array { element, count } => {
            width(project, element, depth + 1)?.checked_mul(*count)
        }
        TypeRef::Const(t) | TypeRef::Volatile(t) => width(project, t, depth + 1),
        _ => Some(ty.size(project.arch)),
    }
}

fn type_size(project: &Project, ty: &CompoundType, depth: usize) -> Option<usize> {
    match ty {
        CompoundType::Typedef { target, .. } => width(project, target, depth),
        _ => Some(ty.size(project.arch)),
    }
}

fn fields(ty: &CompoundType) -> &[StructField] {
    match ty {
        CompoundType::Struct { fields, .. } | CompoundType::Union { fields, .. } => fields,
        _ => &[],
    }
}

fn members(ty: &CompoundType) -> usize {
    match ty {
        CompoundType::Enum { variants, .. } => variants.len(),
        _ => fields(ty).len(),
    }
}

fn find_member(ty: &CompoundType, query: &str) -> Option<usize> {
    let offset = query
        .strip_prefix('+')
        .unwrap_or(query)
        .strip_prefix("0x")
        .and_then(|hex| usize::from_str_radix(hex, 16).ok());
    match ty {
        CompoundType::Enum { variants, .. } => variants.iter().position(|(name, value)| {
            name.to_lowercase().contains(query) || value.to_string() == query
        }),
        CompoundType::Typedef { .. } => None,
        _ => fields(ty).iter().position(|f| {
            f.name.to_lowercase().contains(query)
                || f.type_ref.display_name().to_lowercase().contains(query)
                || Some(f.offset) == offset
        }),
    }
}

struct Hit {
    name: String,
    member: Option<usize>,
}

#[derive(Default)]
pub(crate) struct Browser {
    query: String,
    kind: Option<&'static str>,
    generation: Option<u64>,
    hits: Vec<Hit>,
    selected: usize,
    expanded: Option<usize>,
    draft: Option<Draft>,
    dialog: Option<Dialog>,
    reveal: bool,
}

impl Browser {
    pub(crate) fn editing(&self, tab: Tab) -> bool {
        self.dialog.is_some() || (tab == Tab::Structures && self.draft.is_some())
    }

    fn refresh(&mut self, project: &Project, prefer: Option<&str>) {
        let query = self.query.trim().to_lowercase();
        let matches = |ty: &CompoundType| {
            if self.kind.is_some_and(|k| ty.kind_name() != k) {
                return None;
            }
            let alias_match = match ty {
                CompoundType::Typedef { target, .. } if !query.is_empty() => {
                    target.display_name().to_lowercase().contains(&query)
                }
                _ => false,
            };
            let member =
                if query.is_empty() || ty.name().to_lowercase().contains(&query) || alias_match {
                    None
                } else {
                    Some(find_member(ty, &query)?)
                };
            Some(Hit {
                name: ty.name().into(),
                member,
            })
        };
        let hits: Vec<_> = project.types.types.values().filter_map(matches).collect();
        let previous = self.hits.get(self.selected).map(|h| h.name.as_str());
        let target = prefer.or(previous);
        self.selected = hits
            .iter()
            .position(|h| Some(h.name.as_str()) == target)
            .unwrap_or(0);
        self.hits = hits;
        self.generation = Some(project.edit_generation());
        self.select(self.selected, project);
    }

    fn select(&mut self, i: usize, project: &Project) {
        self.selected = i;
        self.expanded = self.hits.get(i).and_then(|hit| {
            hit.member.or_else(|| {
                project
                    .types
                    .get_type(&hit.name)
                    .and_then(|ty| (members(ty) > 0).then_some(0))
            })
        });
        self.reveal = true;
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, project: &Project, active: bool) -> bool {
        let search = ui.scope_id().with("type_filter");
        let focused = ui.memory(|m| m.has_focus(search));
        let keys = active && (focused || ui.memory(|m| m.focused().is_none()));
        let key = |k| {
            keys && ui
                .input_mut(|i| i.modifiers.is_none() && i.consume_key(egui::Modifiers::NONE, k))
        };
        let delta = if key(egui::Key::ArrowDown) {
            1
        } else if key(egui::Key::ArrowUp) {
            -1
        } else {
            0
        };
        let enter = key(egui::Key::Enter);
        let escape = focused && key(egui::Key::Escape);
        if delta != 0 {
            ui.memory_mut(|m| m.move_focus(egui::FocusDirection::None));
        }
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            let width = ui.available_width();
            let input = egui::TextEdit::singleline(&mut self.query)
                .id(search)
                .desired_width(if width > 490.0 {
                    (width - 276.0).min(510.0)
                } else {
                    (width - 74.0).max(64.0)
                })
                .char_limit(256)
                .hint_text("Find type, field, variant or offset…");
            let response = ui.add(input);
            changed = response.changed();
            if ui
                .add_enabled(!self.query.is_empty(), egui::Button::new("Clear"))
                .clicked()
                || escape
            {
                self.query.clear();
                changed = true;
                if !escape {
                    response.request_focus();
                }
            }
            if ui.button("+ New Struct").clicked() {
                self.dialog = Some(Dialog::new_type(false));
            }
            if ui.button("+ New Enum").clicked() {
                self.dialog = Some(Dialog::new_type(true));
            }
        });
        ui.horizontal_wrapped(|ui| {
            changed |= ui.selectable_value(&mut self.kind, None, "All").changed();
            for (kind, label) in [
                ("struct", "Structs"),
                ("union", "Unions"),
                ("enum", "Enums"),
                ("typedef", "Aliases"),
            ] {
                changed |= ui
                    .selectable_value(&mut self.kind, Some(kind), label)
                    .changed();
            }
            if self.draft.is_none()
                && (changed || self.generation != Some(project.edit_generation()))
            {
                self.refresh(project, None);
            }
            ui.weak(format!(
                "{} of {} types",
                self.hits.len(),
                project.types.types.len()
            ));
            if ui.available_size_before_wrap().x > 310.0 {
                ui.weak("↑ ↓  Browse    Enter  Expand or collapse    F2  Edit");
            }
        });
        ui.separator();
        if delta != 0 && !self.hits.is_empty() {
            if focused || self.expanded.is_none() {
                let next = self
                    .selected
                    .saturating_add_signed(delta)
                    .min(self.hits.len() - 1);
                self.select(next, project);
                if !focused {
                    self.expanded = None;
                }
            } else if let Some(ty) = project.types.get_type(&self.hits[self.selected].name) {
                self.expanded = Some(
                    self.expanded
                        .unwrap_or_default()
                        .saturating_add_signed(delta)
                        .min(members(ty).saturating_sub(1)),
                );
                self.reveal = true;
            }
        }
        if enter && !self.hits.is_empty() {
            if focused || self.expanded.is_none() {
                self.select(self.selected, project);
                ui.memory_mut(|m| m.surrender_focus(search));
            } else {
                self.expanded = None;
            }
        }
        keys && !focused && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F2))
    }

    fn list(&mut self, ui: &mut egui::Ui, project: &Project, syntax: &SyntaxColors) {
        let query = self.query.trim().to_lowercase();
        let height = ui.spacing().interact_size.y.max(24.0);
        egui::ScrollArea::vertical()
            .id_salt("type_names")
            .min_scrolled_height(height)
            .auto_shrink([false, false])
            .show_rows(ui, height, self.hits.len(), |ui, range| {
                if self.reveal {
                    scroll_to(ui, range.start, self.selected, height);
                }
                for i in range {
                    let hit = &self.hits[i];
                    let Some(ty) = project.types.get_type(&hit.name) else {
                        continue;
                    };
                    let kind = egui::RichText::new(format!("{:<7}", ty.kind_name()))
                        .monospace()
                        .size(12.0)
                        .color(syntax.keyword);
                    let name = match (!query.is_empty())
                        .then(|| find_text(&hit.name, &query))
                        .flatten()
                    {
                        Some(r) => excerpt(&hit.name, r, 16, 96),
                        None => (compact(&hit.name), 0..0),
                    };
                    let label = highlighted_text(
                        name.0,
                        name.1,
                        egui::TextStyle::Body.resolve(ui.style()),
                        syntax.text,
                        syntax,
                    );
                    let row = egui::Button::selectable(
                        self.selected == i,
                        (kind, label, egui::Atom::grow()),
                    )
                    .truncate();
                    if ui
                        .add_sized([ui.available_width() - 8.0, height], row)
                        .on_hover_text(compact(&hit.name))
                        .clicked()
                    {
                        self.select(i, project);
                    }
                }
            });
    }
}

fn scroll_to(ui: &egui::Ui, first: usize, index: usize, height: f32) {
    let top = ui.max_rect().top()
        + (index as f32 - first as f32) * (height + ui.spacing().item_spacing.y);
    ui.scroll_to_rect(
        egui::Rect::from_min_size(
            egui::pos2(ui.max_rect().left(), top),
            egui::vec2(1.0, height),
        ),
        None,
    );
}

struct Preview<'a> {
    project: &'a Project,
    syntax: &'a SyntaxColors,
    cursor: Option<u64>,
}

#[derive(Default)]
enum Action {
    #[default]
    None,
    Class(String),
    Overlay(String),
    Hex(u64),
    Definition(String),
}

impl Preview<'_> {
    fn detail(&self, ui: &mut egui::Ui, state: &mut Browser, edit: bool) -> Action {
        let mut action = Action::None;
        if let Some(draft) = &mut state.draft {
            ui.strong(compact(&draft.owner));
            draft.show(ui, self.project);
            return action;
        }
        let Some(hit) = state.hits.get(state.selected) else {
            return action;
        };
        let Some(ty) = self.project.types.get_type(&hit.name) else {
            return action;
        };
        let name = ty.name();
        let size = type_size(self.project, ty, 0)
            .map(|n| format!("{n} bytes"))
            .unwrap_or_else(|| "Unknown size".into());
        ui.horizontal(|ui| {
            ui.colored_label(self.syntax.keyword, ty.kind_name());
            ui.add(egui::Label::new(egui::RichText::new(compact(name)).strong()).truncate());
            ui.weak(size);
            if !matches!(ty, CompoundType::Typedef { .. }) {
                let noun = if matches!(ty, CompoundType::Enum { .. }) {
                    "variant"
                } else {
                    "field"
                };
                let n = members(ty);
                ui.weak(format!("·  {n} {noun}{}", if n == 1 { "" } else { "s" }));
            }
        });
        let is_struct = matches!(ty, CompoundType::Struct { .. });
        ui.horizontal_wrapped(|ui| {
            if !matches!(ty, CompoundType::Typedef { .. }) {
                let label = if matches!(ty, CompoundType::Enum { .. }) {
                    "+ Add Variant"
                } else {
                    "+ Add Field"
                };
                if ui.button(label).clicked() {
                    state.draft = Some(Draft::new(self.project, ty, None));
                }
            }
            if matches!(ty, CompoundType::Struct { .. } | CompoundType::Union { .. })
                && ui
                    .add_enabled(
                        ty.size(self.project.arch) > 0,
                        egui::Button::new("Apply overlay…"),
                    )
                    .on_disabled_hover_text("Add a field to give the type a size")
                    .clicked()
            {
                action = Action::Overlay(name.into());
            }
            if ui.button("Rename").clicked() {
                state.dialog = Some(Dialog::rename(name));
            }
            if is_struct && ui.button("Edit Class…").clicked() {
                action = Action::Class(name.into());
            }
            if ui
                .menu_button("More", |ui| {
                    if ui.button("Delete type…").clicked() {
                        ui.close();
                        return true;
                    }
                    false
                })
                .inner
                == Some(true)
            {
                state.dialog = Some(Dialog::delete(name));
            }
        });
        if let CompoundType::Typedef { target, .. } = ty {
            ui.separator();
            ui.weak("Alias of");
            ui.monospace(compact(&target.display_name()));
            self.definition_link(ui, target, &mut action);
            return action;
        }
        if is_struct && let Some(info) = self.project.types.classes.get(name) {
            ui.horizontal_wrapped(|ui| {
                if let Some(base) = &info.base {
                    ui.weak("Inherits");
                    if ui.link(compact(base)).clicked() {
                        action = Action::Definition(base.clone());
                    }
                }
                if let Some(label) = &info.vtable_label {
                    ui.monospace(compact(label));
                }
                if let Some(addr) = info.vtable_address {
                    ui.monospace(format!("vtable {addr:#X}"));
                }
            });
            if let Some(base) = info
                .base
                .as_deref()
                .and_then(|b| self.project.types.get_type(b))
            {
                egui::CollapsingHeader::new(format!("{} inherited fields", fields(base).len()))
                    .id_salt(name)
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("base")
                            .max_height(90.0)
                            .show_rows(ui, 20.0, fields(base).len(), |ui, range| {
                                for f in &fields(base)[range] {
                                    ui.add_sized(
                                        [ui.available_width(), 20.0],
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "+{:#04X}  {}  {}",
                                                f.offset,
                                                compact(&f.type_ref.display_name()),
                                                compact(&f.name)
                                            ))
                                            .monospace(),
                                        )
                                        .truncate(),
                                    );
                                }
                            });
                    });
            }
        }
        let count = members(ty);
        let is_enum = matches!(ty, CompoundType::Enum { .. });
        ui.separator();
        if count == 0 {
            ui.weak(if is_enum {
                "No variants. Add a variant to define its value."
            } else {
                "No fields. Add a field to start the layout."
            });
            return action;
        }
        let height = ui.spacing().interact_size.y.max(23.0);
        let preview = if state.expanded.is_some() { 94.0 } else { 0.0 };
        let step = height + ui.spacing().item_spacing.y;
        let slots = ((ui.available_height() - preview) / step).floor().max(1.0);
        let list_height = slots * step - ui.spacing().item_spacing.y;
        let query = state.query.trim().to_lowercase();
        egui::ScrollArea::vertical()
            .id_salt(("members", name))
            .min_scrolled_height(height)
            .max_height(list_height)
            .auto_shrink([false, true])
            .show_rows(ui, height, count, |ui, range| {
                if state.reveal
                    && let Some(i) = state.expanded
                {
                    scroll_to(ui, range.start, i, height);
                }
                for i in range {
                    let selected = state.expanded == Some(i);
                    let arrow = if selected { "▼" } else { "▶" };
                    let (offset, datatype, member) = match ty {
                        CompoundType::Enum { variants, .. } => (
                            format!("{:>6}", variants[i].1),
                            String::new(),
                            &variants[i].0,
                        ),
                        _ => {
                            let f = &fields(ty)[i];
                            (
                                format!("+{:#06X}", f.offset),
                                f.type_ref.display_name(),
                                &f.name,
                            )
                        }
                    };
                    let offset = egui::RichText::new(format!("{arrow}  {offset} "))
                        .monospace()
                        .color(self.syntax.link);
                    let type_label = egui::RichText::new(if is_enum {
                        String::new()
                    } else {
                        format!("{:<12}", truncate_str(&datatype, 16))
                    })
                    .monospace()
                    .color(self.syntax.label);
                    let (text, matched) = if !query.is_empty()
                        && let Some(range) = find_text(member, &query)
                    {
                        excerpt(member, range, 16, 96)
                    } else {
                        (compact(member), 0..0)
                    };
                    let label = highlighted_text(
                        text,
                        matched,
                        egui::TextStyle::Monospace.resolve(ui.style()),
                        self.syntax.text,
                        self.syntax,
                    );
                    let row = egui::Button::selectable(
                        selected,
                        (offset, type_label, label, egui::Atom::grow()),
                    )
                    .truncate();
                    let response = ui
                        .add_sized([ui.available_width() - 8.0, height], row)
                        .on_hover_text(format!("{}  {}", compact(&datatype), compact(member)));
                    if response.double_clicked() {
                        state.draft = Some(Draft::new(self.project, ty, Some(i)));
                    } else if response.clicked() {
                        state.expanded = (!selected).then_some(i);
                    }
                }
            });
        if let Some(i) = state.expanded.filter(|&i| i < count) {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.strong(if is_enum { "Variant" } else { "Field preview" });
                let label = if is_enum {
                    "Edit variant"
                } else {
                    "Edit field"
                };
                if ui.button(label).on_hover_text("F2").clicked() || edit {
                    state.draft = Some(Draft::new(self.project, ty, Some(i)));
                }
                if let Some(field) = fields(ty).get(i) {
                    self.definition_link(ui, &field.type_ref, &mut action);
                }
            });
            if let CompoundType::Enum { variants, .. } = ty {
                let (key, value) = &variants[i];
                ui.monospace(format!("{} = {value}  ({value:#X})", compact(key)));
            } else {
                self.field_preview(ui, name, &fields(ty)[i], &mut action);
            }
        }
        action
    }

    fn definition_link(&self, ui: &mut egui::Ui, mut ty: &TypeRef, action: &mut Action) {
        while let TypeRef::Pointer(t)
        | TypeRef::Const(t)
        | TypeRef::Volatile(t)
        | TypeRef::Array { element: t, .. } = ty
        {
            ty = t;
        }
        if let TypeRef::Named(name) = ty
            && self.project.types.get_type(name).is_some()
            && ui.link(format!("Show {}", compact(name))).clicked()
        {
            *action = Action::Definition(name.clone());
        }
    }

    fn field_preview(
        &self,
        ui: &mut egui::Ui,
        name: &str,
        field: &StructField,
        action: &mut Action,
    ) {
        let size = width(self.project, &field.type_ref, 0);
        let bytes = size.map_or("Unknown size".into(), |n| format!("{n} bytes"));
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(self.syntax.label, compact(&field.type_ref.display_name()));
            ui.strong(compact(&field.name));
            ui.weak(format!("+{:#X}  ·  {bytes}", field.offset));
            if let Some(bits) = field.bit_size {
                ui.weak(format!(
                    "{bits} bits at bit {}",
                    field.bit_offset.unwrap_or_default()
                ));
            }
        });
        let overlay = self
            .project
            .struct_overlays
            .iter()
            .find(|o| o.type_name == name && o.count > 0);
        let Some(base) = overlay.map(|o| o.address).or(self.cursor) else {
            return;
        };
        let Some(addr) = base.checked_add(field.offset as u64) else {
            ui.weak("Field address out of range");
            return;
        };
        let source = if overlay.is_some() {
            "Overlay"
        } else {
            "Cursor"
        };
        let data = self.project.memory_map.segment_at(addr).and_then(|seg| {
            let offset = usize::try_from(addr - seg.start).ok()?;
            let n = size?.min(16).min(
                usize::try_from(seg.size)
                    .unwrap_or(usize::MAX)
                    .saturating_sub(offset),
            );
            seg.data
                .get(offset..offset.checked_add(n)?)
                .filter(|s| !s.is_empty())
        });
        ui.horizontal_wrapped(|ui| {
            ui.weak(format!("{source} + {:#X}", field.offset));
            if let Some(bytes) = data {
                if ui
                    .link(format!("{addr:08X}"))
                    .on_hover_text("Open field in Hex View")
                    .clicked()
                {
                    *action = Action::Hex(addr);
                }
                let text = bytes
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                ui.monospace(text);
            } else {
                ui.weak("No byte preview");
            }
        });
    }
}

impl SleuthreApp {
    pub(crate) fn show_structures(&mut self, ui: &mut egui::Ui) {
        let Some(project) = &self.project else {
            ui.weak("Open a binary to browse project types.");
            return;
        };
        let active = self.active_tab == Tab::Structures
            && !self.any_modal_active()
            && !egui::Popup::is_any_open(ui.ctx());
        let preview = Preview {
            project,
            syntax: &self.syntax,
            cursor: self.selected_address(),
        };
        let state = &mut self.structures;
        let editing = state.draft.is_some();
        let edit = ui
            .add_enabled_ui(!editing, |ui| state.toolbar(ui, project, active))
            .inner;
        if state.hits.is_empty() && !editing {
            ui.weak(if project.types.types.is_empty() {
                "Create a struct or enum to start the type library."
            } else {
                "No matching types. Clear the search or choose All."
            });
            return;
        }
        let split = ui.available_width() >= 640.0;
        let width = if split {
            (ui.available_width() * 0.32).clamp(204.0, 340.0)
        } else {
            ui.available_width()
        };
        let height = if split {
            ui.available_height()
        } else {
            let step = ui.spacing().interact_size.y.max(24.0) + ui.spacing().item_spacing.y;
            (ui.available_height() * 0.29 / step)
                .round()
                .clamp(2.0, 5.0)
                * step
                - ui.spacing().item_spacing.y
        };
        let mut action = Action::None;
        let layout = if split {
            egui::Layout::left_to_right(egui::Align::Min)
        } else {
            egui::Layout::top_down(egui::Align::Min)
        };
        ui.with_layout(layout, |ui| {
            if !editing || split {
                ui.allocate_ui_with_layout(
                    egui::vec2(width, height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(width);
                        ui.set_height(height);
                        if editing {
                            ui.disable();
                        }
                        state.list(ui, project, &self.syntax);
                    },
                );
                ui.separator();
            }
            ui.vertical(|ui| {
                egui::ScrollArea::vertical()
                    .id_salt("type_details")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        action = preview.detail(ui, state, edit);
                    });
            });
        });
        state.reveal = false;
        if let Some(mut draft) = state.draft.take_if(|draft| draft.finished) {
            if let Some(project) = &mut self.project
                && let Some(index) = draft.apply(project)
            {
                state.refresh(project, None);
                if state
                    .hits
                    .get(state.selected)
                    .is_some_and(|hit| hit.name == draft.owner)
                {
                    state.expanded = index;
                }
            }
            return;
        }
        match action {
            Action::None => {}
            Action::Hex(addr) => {
                self.jump_to(addr);
                self.deferred_tab = Some(Tab::HexView);
            }
            Action::Definition(name) => {
                state.show_type(project, &name);
            }
            Action::Overlay(name) => {
                self.data_inspector
                    .add(project, self.selected_address(), Some(name));
            }
            Action::Class(name) => {
                self.class_edit_active = true;
                let info = project.types.classes.get(&name);
                self.class_edit_target = name;
                self.class_edit_base = info.and_then(|c| c.base.clone()).unwrap_or_default();
                self.class_edit_vtable_label = info
                    .and_then(|c| c.vtable_label.clone())
                    .unwrap_or_default();
                self.class_edit_vtable_addr = info
                    .and_then(|c| c.vtable_address)
                    .map(|a| format!("0x{a:X}"))
                    .unwrap_or_default();
            }
        }
    }
}

impl Browser {
    pub(super) fn show_type(&mut self, project: &Project, name: &str) {
        self.query.clear();
        self.kind = None;
        self.refresh(project, Some(name));
    }
}
