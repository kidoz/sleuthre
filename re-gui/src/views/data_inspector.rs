//! Typed views of project memory with a shared Hex View selection.
mod editor;
mod fields;

use eframe::egui;
use re_core::arch::Endianness;
use re_core::project::{Project, StructOverlay};

use self::editor::Editor;
use self::fields::{Field, Group, Rows, Tree, data, hex};
use crate::app::{SleuthreApp, Tab};
use crate::layout::truncate_str;
use crate::theme::SyntaxColors;

fn layout<'a>(project: &'a Project, o: &StructOverlay) -> Result<(Group<'a>, usize), &'static str> {
    let ty = project
        .types
        .get_type(&o.type_name)
        .ok_or("Select an existing struct or union.")?;
    let group = Group::from_type(ty).ok_or("Choose a struct or union with a nonzero size.")?;
    let stride = ty.size(project.arch);
    let len = stride
        .checked_mul(o.count)
        .ok_or("Overlay size is too large.")?;
    data(project, o.address, len)
        .ok_or("The entire overlay must fit in one segment with available bytes.")?;
    Ok((group, stride))
}

#[derive(Default)]
pub(crate) struct Inspector {
    editor: Option<Editor>,
    index: usize,
    element: usize,
    tree: Tree,
    selection: Vec<usize>,
    last_cursor: Option<u64>,
    reveal: bool,
    padding: Option<u64>,
}

#[derive(Default)]
enum Action {
    #[default]
    None,
    Select(u64, usize, bool),
    Follow(u64, u64),
    Definition(String),
    Types,
}

struct View<'a> {
    project: &'a Project,
    syntax: &'a SyntaxColors,
    cursor: u64,
    order: Endianness,
    active: bool,
}

impl Inspector {
    pub(crate) fn editing(&self) -> bool {
        self.editor.is_some()
    }

    pub(super) fn follow_cursor(&mut self) {
        self.last_cursor = None;
    }

    fn reset(&mut self, index: usize) {
        self.index = index;
        self.element = 0;
        self.tree = Tree::default();
        self.selection.clear();
        self.padding = None;
        self.reveal = true;
    }

    fn synchronize(&mut self, project: &Project, cursor: u64) {
        if self.last_cursor == Some(cursor) || self.editor.is_some() {
            return;
        }
        self.last_cursor = Some(cursor);
        self.padding = None;
        // Keep the user's choice when overlays overlap.
        for i in std::iter::once(self.index).chain(0..project.struct_overlays.len()) {
            let Some(o) = project.struct_overlays.get(i) else {
                continue;
            };
            let Some(delta) = cursor.checked_sub(o.address) else {
                continue;
            };
            let Ok((group, stride)) = layout(project, o) else {
                continue;
            };
            let elem = (delta / stride as u64) as usize;
            if elem >= o.count {
                continue;
            }
            if self.index != i {
                self.reset(i);
            }
            self.element = elem;
            self.selection.clear();
            group.locate(
                project,
                cursor - delta % stride as u64,
                cursor,
                &mut self.selection,
            );
            if let Some((_, parent)) = self.selection.split_last() {
                self.tree.expand(parent);
            } else {
                self.padding = Some(cursor);
            }
            self.reveal = true;
            return;
        }
    }

    fn show(&mut self, ui: &mut egui::Ui, view: &View) -> Action {
        let project = view.project;
        let overlays = &project.struct_overlays;
        let mut action = Action::None;
        if self.index >= overlays.len() {
            self.reset(0);
        }
        self.synchronize(project, view.cursor);
        let previous = (self.index, self.element);
        let compact = ui.available_width() < 540.0;
        ui.horizontal_wrapped(|ui| {
            if let Some(o) = overlays.get(self.index) {
                let width = (ui.available_width() - 268.0).clamp(100.0, 390.0);
                egui::ComboBox::from_id_salt("overlay")
                    .width(width)
                    .truncate()
                    .selected_text(if compact {
                        truncate_str(&o.label, 22)
                    } else {
                        format!("{}   ·   {:08X}", truncate_str(&o.label, 44), o.address)
                    })
                    .show_ui(ui, |ui| {
                        for (idx, item) in overlays.iter().enumerate() {
                            let name = format!(
                                "{:08X}   {}   ·   {}",
                                item.address,
                                truncate_str(&item.label, 36),
                                truncate_str(&item.type_name, 36)
                            );
                            if ui.selectable_label(idx == self.index, name).clicked() {
                                self.reset(idx);
                            }
                        }
                    });
                if ui.button("Edit overlay").clicked() {
                    self.edit(project);
                }
            }
            if ui.button("+ Add overlay").clicked() {
                self.add(project, Some(view.cursor), None);
            }
            if overlays.len() > 1 {
                ui.weak(format!("{} of {}", self.index + 1, overlays.len()));
            }
        });
        if overlays.is_empty() {
            ui.separator();
            ui.strong("Inspect a structure in memory");
            ui.label(
                "Apply a struct or union at the current address to see its fields and values.",
            );
            if ui.button("Open Structures").clicked() {
                action = Action::Types;
            }
            return action;
        }
        let o = &overlays[self.index];
        let Ok((group, stride)) = layout(project, o) else {
            ui.weak(format!(
                "{} at {:08X} is unavailable. Edit the overlay to repair it.",
                truncate_str(&o.type_name, 40),
                o.address
            ));
            return action;
        };
        self.element = self.element.min(o.count - 1);
        ui.horizontal_wrapped(|ui| {
            if ui
                .link(truncate_str(&o.type_name, 42))
                .on_hover_text("Open type definition")
                .clicked()
            {
                action = Action::Definition(o.type_name.clone());
            }
            if o.count > 1 {
                let mut number = self.element + 1;
                ui.label(if compact { "Item" } else { "Element" });
                if ui
                    .add_enabled(number > 1, egui::Button::new("◀"))
                    .on_hover_text("Previous element")
                    .clicked()
                {
                    number -= 1;
                }
                ui.add(
                    egui::DragValue::new(&mut number)
                        .range(1..=o.count)
                        .speed(0.1),
                );
                ui.weak(format!("of {}", o.count));
                if ui
                    .add_enabled(number < o.count, egui::Button::new("▶"))
                    .on_hover_text("Next element")
                    .clicked()
                {
                    number += 1;
                }
                self.element = number - 1;
            }
            ui.monospace(format!(
                "{:08X}",
                o.address + (self.element * stride) as u64
            ));
            let order = match (view.order, compact) {
                (Endianness::Little, true) => "LE",
                (Endianness::Big, true) => "BE",
                (Endianness::Little, false) => "Little endian",
                (Endianness::Big, false) => "Big endian",
            };
            ui.weak(if compact {
                format!("{stride}B {order}")
            } else {
                format!("{stride} bytes  ·  {order}")
            });
        });
        let base = o.address + (self.element * stride) as u64;
        let sync = previous != (self.index, self.element);
        self.table(ui, view, group, base, sync).unwrap_or(action)
    }

    fn table(
        &mut self,
        ui: &mut egui::Ui,
        view: &View,
        group: Group<'_>,
        base: u64,
        mut sync: bool,
    ) -> Option<Action> {
        let project = view.project;
        let rows = Rows::build(project, &self.tree, group, base);
        if rows.len == 0 {
            ui.weak("This definition has no fields.");
            return None;
        }
        let mut current = rows.position(&self.selection).unwrap_or_default();
        let key = |key| {
            view.active
                && ui.input_mut(|i| {
                    i.modifiers.is_none() && i.consume_key(egui::Modifiers::NONE, key)
                })
        };
        if key(egui::Key::ArrowDown) {
            if self.padding.is_none() {
                current = (current + 1).min(rows.len - 1);
            }
            sync = true;
        }
        if key(egui::Key::ArrowUp) {
            current = current.saturating_sub(1);
            sync = true;
        }
        let mut open = key(egui::Key::Enter);
        let right = key(egui::Key::ArrowRight);
        let left = key(egui::Key::ArrowLeft);
        if sync || left || right {
            ui.memory_mut(|m| m.move_focus(egui::FocusDirection::None));
        }
        let mut toggle = left || right;
        if left
            && let Some((_, path)) = rows.get(project, current)
            && !self.tree.open(&path)
            && path.len() > 1
        {
            current = rows.position(&path[..path.len() - 1]).unwrap_or_default();
            toggle = false;
            sync = true;
        }
        let columns = Columns::new(ui.available_width() - 10.0);
        ui.separator();
        let (header, _) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 18.0), egui::Sense::hover());
        columns.draw(
            ui,
            header,
            ["Offset", "Field", "Type", "Value"],
            [view.syntax.text_dim; 4],
            true,
        );
        let height = ui.spacing().interact_size.y.max(25.0);
        let footer = if ui.available_width() < 540.0 {
            102.0
        } else {
            94.0
        };
        let step = height + ui.spacing().item_spacing.y;
        let slots = ((ui.available_height() - footer) / step).floor().max(1.0);
        let reveal = std::mem::take(&mut self.reveal) || sync;
        egui::ScrollArea::vertical()
            .id_salt("typed_fields")
            .min_scrolled_height(height)
            .max_height(step * slots - ui.spacing().item_spacing.y)
            .auto_shrink([false, true])
            .show_rows(ui, height, rows.len, |ui, range| {
                if reveal {
                    let top = ui.max_rect().top() + (current as f32 - range.start as f32) * step;
                    ui.scroll_to_rect(
                        egui::Rect::from_min_size(
                            egui::pos2(ui.max_rect().left(), top),
                            egui::vec2(1.0, height),
                        ),
                        None,
                    );
                }
                for i in range {
                    let Some((field, path)) = rows.get(project, i) else {
                        continue;
                    };
                    let expanded = self.tree.open(&path);
                    let expandable = field.expandable(project, path.len());
                    let (rect, response) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width() - 6.0, height),
                        egui::Sense::click(),
                    );
                    let selected = current == i && (sync || self.padding.is_none());
                    if selected || response.hovered() {
                        let fill = if selected {
                            ui.visuals().selection.bg_fill
                        } else {
                            ui.visuals().widgets.hovered.weak_bg_fill
                        };
                        ui.painter().rect_filled(rect, 4.0, fill);
                    }
                    let offset = format!("+{:#04X}", field.address - base);
                    let arrow = if expanded {
                        "▼"
                    } else if expandable {
                        "▶"
                    } else {
                        " "
                    };
                    let indent = "  ".repeat((path.len() - 1).min(5));
                    let name = format!("{indent}{arrow} {}", field.name());
                    let ty = truncate_str(&field.ty.display_name(), 72);
                    let (value, pointer) = field.value(project, view.order);
                    let color = if pointer.is_some() {
                        view.syntax.link
                    } else if expandable {
                        view.syntax.text_dim
                    } else {
                        view.syntax.number
                    };
                    columns.draw(
                        ui,
                        rect,
                        [&offset, &name, &ty, &value],
                        [view.syntax.link, view.syntax.text, view.syntax.label, color],
                        false,
                    );
                    let clicked = response.clicked();
                    let double = response.double_clicked();
                    response
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(format!(
                            "{:08X}  ·  {ty} {}\n{value}",
                            field.address,
                            field.name()
                        ));
                    if clicked {
                        current = i;
                        toggle = expandable && !double;
                        sync = true;
                        open = double;
                    }
                }
            });
        if let Some(addr) = self.padding
            && !sync
        {
            ui.separator();
            ui.weak(format!(
                "No field covers {addr:08X}. Select a field to inspect its bytes."
            ));
            return None;
        }
        self.padding = None;
        if let Some((field, path)) = rows.get(project, current) {
            if toggle && field.expandable(project, path.len()) {
                if left || (!right && self.tree.open(&path)) {
                    self.tree.collapse(&path);
                } else {
                    self.tree.expand(&path);
                }
                self.reveal = true;
            }
            self.selection = path;
            return view.details(ui, &field, open, sync);
        }
        None
    }
}

struct Columns {
    starts: [f32; 5],
}
impl Columns {
    fn new(width: f32) -> Self {
        let offset = if width >= 440.0 { 85.0 } else { 64.0 };
        let value = if width >= 540.0 {
            width * 0.66
        } else {
            width * 0.55
        };
        let ty = if width >= 540.0 { width * 0.41 } else { value };
        Self {
            starts: [0.0, offset, ty, value, width],
        }
    }

    fn draw(
        &self,
        ui: &egui::Ui,
        rect: egui::Rect,
        labels: [&str; 4],
        colors: [egui::Color32; 4],
        heading: bool,
    ) {
        let font = if heading {
            egui::TextStyle::Body
        } else {
            egui::TextStyle::Monospace
        }
        .resolve(ui.style());
        for i in 0..4 {
            let mut cell = rect;
            cell.min.x += self.starts[i] + 5.0;
            cell.max.x = rect.left() + self.starts[i + 1] - 3.0;
            if cell.width() <= 0.0 {
                continue;
            }
            ui.painter()
                .with_clip_rect(cell.intersect(ui.clip_rect()))
                .text(
                    cell.left_center(),
                    egui::Align2::LEFT_CENTER,
                    labels[i],
                    font.clone(),
                    colors[i],
                );
        }
    }
}

impl View<'_> {
    fn details(&self, ui: &mut egui::Ui, field: &Field, open: bool, sync: bool) -> Option<Action> {
        let mut action = None;
        let bytes = field.bytes(self.project);
        let (value, pointer) = field.value(self.project, self.order);
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.strong(field.name());
            ui.colored_label(
                self.syntax.label,
                truncate_str(&field.ty.display_name(), 64),
            );
            ui.monospace(format!("{:08X}", field.address));
            if let Some(n) = field.size {
                ui.weak(format!("{n} byte{}", if n == 1 { "" } else { "s" }));
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.monospace(value);
            if let Some(bytes) = bytes {
                ui.weak(if bytes.len() > 16 {
                    "First 16 bytes"
                } else {
                    "Bytes"
                });
                ui.monospace(hex(bytes));
            }
        });
        ui.horizontal_wrapped(|ui| {
            let clicked = ui
                .add_enabled(bytes.is_some(), egui::Button::new("Open in Hex View"))
                .on_hover_text("Enter or double-click")
                .on_disabled_hover_text("Field has no available byte range")
                .clicked();
            if let Some(bytes) = bytes
                && (sync || clicked || open)
            {
                action = Some(Action::Select(field.address, bytes.len(), clicked || open));
            }
            if let Some(target) = pointer
                && ui
                    .add_enabled(
                        data(self.project, target, 1).is_some(),
                        egui::Button::new("Follow pointer"),
                    )
                    .on_disabled_hover_text("Pointer target is not mapped")
                    .clicked()
            {
                action = Some(Action::Follow(field.address, target));
            }
            if ui.available_size_before_wrap().x > 300.0 {
                ui.weak("↑ ↓  Select    ← →  Collapse or expand");
            }
        });
        action
    }
}

impl SleuthreApp {
    pub(crate) fn show_data_inspector(&mut self, ui: &mut egui::Ui) {
        let cursor = self.cursor();
        let active = self.active_tab == Tab::DataInspector
            && !self.any_modal_active()
            && !egui::Popup::is_any_open(ui.ctx())
            && ui.memory(|m| m.focused().is_none());
        let Some(project) = &self.project else {
            ui.weak("Open a binary to inspect typed data.");
            return;
        };
        let view = View {
            project,
            syntax: &self.syntax,
            cursor,
            order: self.hex_view.order.unwrap_or(project.endianness),
            active,
        };
        let action = egui::ScrollArea::vertical()
            .id_salt("inspector_content")
            .auto_shrink([false, false])
            .show(ui, |ui| self.data_inspector.show(ui, &view))
            .inner;
        match action {
            Action::None => {}
            Action::Types => self.deferred_tab = Some(Tab::Structures),
            Action::Definition(name) => {
                self.structures.show_type(project, &name);
                self.deferred_tab = Some(Tab::Structures);
            }
            Action::Select(addr, len, open) => {
                if self.cursor() != addr {
                    self.jump_to(addr);
                } else {
                    self.select_instruction(addr);
                }
                self.hex_view.select_field(addr + (len - 1) as u64);
                self.data_inspector.last_cursor = Some(addr);
                if open {
                    self.deferred_tab = Some(Tab::HexView);
                }
            }
            Action::Follow(from, target) => {
                let tab = if project.memory_map.is_executable(target) {
                    Tab::Disassembly
                } else {
                    Tab::HexView
                };
                self.follow_reference(from, target);
                self.deferred_tab = Some(tab);
            }
        }
    }
}
