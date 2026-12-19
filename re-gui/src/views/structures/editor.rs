use eframe::egui;
use re_core::project::Project;
use re_core::types::{CompoundType, PrimitiveType, StructField, TypeRef, parse_type_str};

use super::{compact, fields, invalidate_type, members, width};
use crate::app::SleuthreApp;

fn parse_offset(text: &str) -> Option<usize> {
    let s = text.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

fn parse_field_type(text: &str, depth: usize) -> Result<TypeRef, &'static str> {
    let s = text.trim();
    if s.is_empty() || depth >= 24 {
        return Err("Enter a field type with fewer than 24 nested parts.");
    }
    if let Some(t) = s.strip_suffix('*') {
        return Ok(TypeRef::Pointer(Box::new(parse_field_type(t, depth + 1)?)));
    }
    if let Some((t, count)) = s.strip_suffix(']').and_then(|v| v.rsplit_once('[')) {
        let count = parse_offset(count)
            .filter(|n| *n != 0)
            .ok_or("Enter a positive array length.")?;
        return Ok(TypeRef::Array {
            element: Box::new(parse_field_type(t, depth + 1)?),
            count,
        });
    }
    if let Some(t) = s.strip_prefix("const ") {
        return Ok(TypeRef::Const(Box::new(parse_field_type(t, depth + 1)?)));
    }
    if let Some(t) = s.strip_prefix("volatile ") {
        return Ok(TypeRef::Volatile(Box::new(parse_field_type(t, depth + 1)?)));
    }
    if s.contains(['[', ']', '*', '(', ')']) {
        return Err("Use a named type, a pointer or an array such as char[16].");
    }
    Ok(match s {
        "ssize_t" => TypeRef::Primitive(PrimitiveType::ISize),
        "wchar_t" => TypeRef::Primitive(PrimitiveType::WChar),
        _ => parse_type_str(s),
    })
}

enum Change {
    Field(StructField, usize),
    Variant(String, i64),
    Remove,
}

pub(super) struct Draft {
    pub owner: String,
    generation: u64,
    index: Option<usize>,
    name: String,
    input: String,
    datatype: String,
    focus: bool,
    change: Option<Change>,
    pub finished: bool,
}

impl Draft {
    pub fn new(project: &Project, ty: &CompoundType, index: Option<usize>) -> Self {
        let mut draft = Self {
            owner: ty.name().into(),
            generation: project.edit_generation(),
            index,
            name: format!("field_{}", members(ty)),
            input: "0x0".into(),
            datatype: "int32_t".into(),
            focus: true,
            change: None,
            finished: false,
        };
        if let CompoundType::Enum { variants, .. } = ty {
            (draft.name, draft.input) = index
                .and_then(|i| variants.get(i))
                .map(|(name, val)| (name.clone(), val.to_string()))
                .unwrap_or_else(|| {
                    (
                        format!("VALUE_{}", variants.len()),
                        variants.len().to_string(),
                    )
                });
        } else if let Some(field) = index.and_then(|i| fields(ty).get(i)) {
            draft.name = field.name.clone();
            draft.input = format!("{:#X}", field.offset);
            draft.datatype = field.type_ref.display_name();
        } else if let CompoundType::Struct { size, .. } = ty {
            draft.input = format!("{size:#X}");
        }
        draft
    }

    fn validate(&self, project: &Project, ty: &CompoundType) -> Result<Change, &'static str> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("Enter a name.");
        }
        if let CompoundType::Enum { variants, .. } = ty {
            if variants
                .iter()
                .enumerate()
                .any(|(i, (key, _))| Some(i) != self.index && key == name)
            {
                return Err("Variant name already exists.");
            }
            let value = self
                .input
                .trim()
                .parse()
                .map_err(|_| "Enter a signed decimal integer.")?;
            return Ok(Change::Variant(name.into(), value));
        }
        if fields(ty)
            .iter()
            .enumerate()
            .any(|(i, f)| Some(i) != self.index && f.name == name)
        {
            return Err("Field name already exists.");
        }
        let offset =
            parse_offset(&self.input).ok_or("Use a decimal offset or hexadecimal with 0x.")?;
        let original = self.index.and_then(|i| fields(ty).get(i));
        // Preserve imported declarators, including function pointers, on name-only edits.
        let type_ref = if let Some(f) = original
            && f.type_ref.display_name() == self.datatype.trim()
        {
            f.type_ref.clone()
        } else {
            parse_field_type(&self.datatype, 0)?
        };
        let mut inner = &type_ref;
        while let TypeRef::Array { element: t, .. } | TypeRef::Const(t) | TypeRef::Volatile(t) =
            inner
        {
            inner = t;
        }
        if matches!(inner,TypeRef::Named(name) if name==&self.owner) {
            return Err("Use a pointer for a self-reference.");
        }
        let size = width(project, &type_ref, 0)
            .ok_or("Unknown or oversized type. Define it first or use a pointer.")?;
        let end = offset
            .checked_add(size)
            .ok_or("Field range exceeds the address space.")?;
        if size == 0 || end > isize::MAX as usize {
            return Err("Enter a nonzero, addressable field size and offset.");
        }
        Ok(Change::Field(
            StructField {
                name: name.into(),
                type_ref,
                offset,
                bit_offset: original.and_then(|f| f.bit_offset),
                bit_size: original.and_then(|f| f.bit_size),
            },
            end,
        ))
    }

    pub fn show(&mut self, ui: &mut egui::Ui, project: &Project) {
        let Some(ty) = project.types.get_type(&self.owner) else {
            ui.weak("This definition no longer exists.");
            self.finished =
                ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape));
            return;
        };
        let variant = matches!(ty, CompoundType::Enum { .. });
        ui.separator();
        let noun = if variant { "variant" } else { "field" };
        let verb = if self.index.is_some() { "Edit" } else { "Add" };
        ui.strong(format!("{verb} {noun}"));
        let mut enter = false;
        for (label, text) in [
            ("Name", &mut self.name),
            (if variant { "Value" } else { "Offset" }, &mut self.input),
            ("Type", &mut self.datatype),
        ] {
            if label == "Type" && variant {
                break;
            }
            ui.horizontal(|ui| {
                ui.add_sized([52.0, 20.0], egui::Label::new(label));
                let editor = egui::TextEdit::singleline(text)
                    .desired_width(ui.available_width().min(440.0))
                    .id_salt(("type_edit", label));
                enter |= crate::dialogs::edit_field(ui, editor, &mut self.focus);
            });
        }
        if !variant {
            ui.horizontal_wrapped(|ui| {
                for t in [
                    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int32_t", "float", "double",
                    "void*", "char*",
                ] {
                    if ui.small_button(t).clicked() {
                        self.datatype = t.into();
                    }
                }
            });
        }
        let stale = project.edit_generation() != self.generation;
        let result = if stale {
            Err("Project changed. Cancel and reopen this edit.")
        } else {
            self.validate(project, ty)
        };
        match &result {
            Ok(Change::Field(f, end)) => {
                ui.weak(format!(
                    "{} bytes  ·  ends at {end:#X} (exclusive)",
                    end - f.offset
                ));
            }
            Err(error) => {
                ui.colored_label(ui.visuals().error_fg_color, *error);
            }
            _ => {}
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(result.is_ok(), egui::Button::new(format!("Save {noun}")))
                .clicked()
                || (enter && result.is_ok())
            {
                self.change = result.ok();
                self.finished = true;
            }
            if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.finished = true;
            }
            if self.index.is_some() && !stale {
                ui.menu_button(format!("Remove {noun}…"), |ui| {
                    ui.weak("This cannot be undone.");
                    if ui.button("Confirm removal").clicked() {
                        self.change = Some(Change::Remove);
                        self.finished = true;
                        ui.close();
                    }
                });
            }
        });
    }

    pub fn apply(&mut self, project: &mut Project) -> Option<Option<usize>> {
        if project.edit_generation() != self.generation {
            return None;
        }
        let ty = project.types.types.get_mut(&self.owner)?;
        let change = self.change.take()?;
        let selected = match ty {
            CompoundType::Struct { fields, size, .. }
            | CompoundType::Union { fields, size, .. } => {
                match change {
                    Change::Field(field, end) => {
                        let offset = field.offset;
                        let name = field.name.clone();
                        if let Some(i) = self.index {
                            *fields.get_mut(i)? = field;
                        } else {
                            fields.push(field);
                        }
                        // Imported sizes can include padding. Never silently shrink the declared layout.
                        *size = (*size).max(end);
                        fields.sort_by_key(|f| f.offset);
                        fields
                            .iter()
                            .position(|f| f.offset == offset && f.name == name)
                    }
                    Change::Remove => {
                        fields.remove(self.index.filter(|&i| i < fields.len())?);
                        None
                    }
                    _ => return None,
                }
            }
            CompoundType::Enum { variants, .. } => match change {
                Change::Variant(key, val) => {
                    if let Some(i) = self.index {
                        *variants.get_mut(i)? = (key, val);
                        Some(i)
                    } else {
                        variants.push((key, val));
                        Some(variants.len() - 1)
                    }
                }
                Change::Remove => {
                    variants.remove(self.index.filter(|&i| i < variants.len())?);
                    None
                }
                _ => return None,
            },
            _ => return None,
        };
        invalidate_type(project, &self.owner);
        Some(selected)
    }
}

enum Operation {
    CreateStruct,
    CreateEnum(Vec<(String, String)>),
    Rename(String),
    Delete(String),
}

pub(super) struct Dialog {
    operation: Operation,
    name: String,
    focus: bool,
}

impl Dialog {
    pub fn new_type(is_enum: bool) -> Self {
        if is_enum {
            Self {
                operation: Operation::CreateEnum(vec![("VALUE_0".into(), "0".into())]),
                name: "NewEnum".into(),
                focus: true,
            }
        } else {
            Self {
                operation: Operation::CreateStruct,
                name: "NewStruct".into(),
                focus: true,
            }
        }
    }
    pub fn rename(name: &str) -> Self {
        Self {
            operation: Operation::Rename(name.into()),
            name: name.into(),
            focus: true,
        }
    }
    pub fn delete(name: &str) -> Self {
        Self {
            operation: Operation::Delete(name.into()),
            name: name.into(),
            focus: false,
        }
    }

    fn show(&mut self, ui: &mut egui::Ui, project: &Project) -> bool {
        ui.set_width((ui.ctx().content_rect().width() - 60.0).clamp(210.0, 420.0));
        if let Operation::Delete(name) = &self.operation {
            ui.heading("Delete type");
            ui.label(format!(
                "Remove {} from the project? This cannot be undone.",
                compact(name)
            ));
            let in_use = project.struct_overlays.iter().any(|o| o.type_name == *name)
                || project
                    .types
                    .classes
                    .values()
                    .any(|c| c.base.as_ref() == Some(name));
            if in_use {
                ui.weak("Remove the overlay or base class reference first.");
            }
            return ui
                .horizontal(|ui| {
                    let confirm = ui
                        .add_enabled(!in_use, egui::Button::new("Delete type"))
                        .clicked();
                    if ui.button("Cancel").clicked() {
                        ui.close();
                    }
                    confirm
                })
                .inner;
        }
        let rename = matches!(self.operation, Operation::Rename(_));
        ui.heading(match &self.operation {
            Operation::Rename(old) => format!("Rename {}", compact(old)),
            Operation::CreateEnum(_) => "New enum".into(),
            _ => "New struct".into(),
        });
        let input = egui::TextEdit::singleline(&mut self.name)
            .hint_text("Type name")
            .desired_width(f32::INFINITY);
        let mut enter = crate::dialogs::edit_field(ui, input, &mut self.focus);
        let mut error = None;
        if let Operation::CreateEnum(rows) = &mut self.operation {
            enter = false;
            ui.label("Variants");
            egui::ScrollArea::vertical()
                .max_height(ui.ctx().content_rect().height() * 0.4)
                .show(ui, |ui| {
                    let mut remove = None;
                    for (i, (key, val)) in rows.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(key)
                                    .desired_width((ui.available_width() - 145.0).max(46.0)),
                            );
                            ui.label("=");
                            ui.add(egui::TextEdit::singleline(val).desired_width(68.0));
                            if ui
                                .small_button("×")
                                .on_hover_text("Remove variant")
                                .clicked()
                            {
                                remove = Some(i);
                            }
                        });
                    }
                    if let Some(i) = remove {
                        rows.remove(i);
                    }
                });
            if ui.button("+ Add Variant").clicked() {
                let n = rows.len();
                rows.push((format!("VALUE_{n}"), n.to_string()));
            }
            let mut keys = std::collections::HashSet::new();
            if rows.iter().any(|(k, v)| {
                k.trim().is_empty() || !keys.insert(k.trim()) || v.trim().parse::<i64>().is_err()
            }) {
                error = Some("Enter unique variant names and signed decimal values.");
            }
        }
        let name = self.name.trim();
        if name.is_empty() {
            error = Some("Enter a type name.");
        } else if project.types.get_type(name).is_some() || project.types.classes.contains_key(name)
        {
            error = Some("Choose an unused type name.");
        }
        if let Some(message) = error {
            ui.colored_label(ui.visuals().error_fg_color, message);
        }
        ui.horizontal(|ui| {
            let confirm = ui
                .add_enabled(
                    error.is_none(),
                    egui::Button::new(if rename { "Rename type" } else { "Create" }),
                )
                .clicked();
            if ui.button("Cancel").clicked() {
                ui.close();
            }
            confirm || (enter && error.is_none())
        })
        .inner
    }
}

impl SleuthreApp {
    pub(crate) fn show_type_dialog(&mut self, ctx: &egui::Context) {
        let Some(dialog) = &mut self.structures.dialog else {
            return;
        };
        let Some(project) = &mut self.project else {
            self.structures.dialog = None;
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("type_dialog"))
            .show(ctx, |ui| dialog.show(ui, project));
        if modal.inner {
            let name = dialog.name.trim().to_owned();
            match &dialog.operation {
                Operation::CreateStruct => project.types.add_type(CompoundType::Struct {
                    name: name.clone(),
                    size: 0,
                    fields: vec![],
                }),
                Operation::CreateEnum(rows) => project.types.add_type(CompoundType::Enum {
                    name: name.clone(),
                    size: 4,
                    variants: rows
                        .iter()
                        .filter_map(|(k, v)| Some((k.trim().into(), v.trim().parse().ok()?)))
                        .collect(),
                }),
                Operation::Rename(old) => {
                    if project.types.rename_type(old, &name) {
                        for overlay in &mut project.struct_overlays {
                            if overlay.type_name == *old {
                                overlay.type_name.clone_from(&name);
                            }
                        }
                        project.sync_overlay_globals();
                    }
                }
                Operation::Delete(old) => {
                    project.types.remove_type(old);
                    project.types.classes.remove(old);
                }
            }
            invalidate_type(project, &name);
            self.structures.dialog = None;
            self.structures.show_type(project, &name);
        } else if modal.should_close() {
            self.structures.dialog = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structures_checked_offsets_and_array_sizes_preserve_the_original_definition() {
        let mut p = Project::new("types".into(), "types.bin".into());
        let ty = CompoundType::Struct {
            name: "Record".into(),
            size: 0,
            fields: vec![],
        };
        p.types.add_type(ty.clone());
        let mut draft = Draft::new(&p, &ty, None);
        draft.datatype = "uint16_t[4]".into();
        draft.input = "10".into();
        let Ok(Change::Field(field, end)) = draft.validate(&p, &ty) else {
            panic!()
        };
        assert_eq!((field.offset, end), (10, 18));
        for offset in ["0xGG".into(), usize::MAX.to_string(), "-1".into()] {
            draft.input = offset;
            assert!(draft.validate(&p, &ty).is_err());
        }
        draft.input = "0x10".into();
        for datatype in [
            "Unknown".into(),
            "Record".into(),
            "char[0]".into(),
            "*".repeat(256),
            format!("uint64_t[{}]", usize::MAX),
        ] {
            draft.datatype = datatype;
            assert!(draft.validate(&p, &ty).is_err());
        }
        draft.datatype = "Record*".into();
        draft.change = draft.validate(&p, &ty).ok();
        p.mark_edited();
        assert_eq!(draft.apply(&mut p), None);
        assert!(fields(&p.types.types["Record"]).is_empty());
    }

    #[test]
    fn structures_renaming_a_bitfield_and_moving_it_preserves_metadata_and_padding() {
        let mut p = Project::new("types".into(), "types.bin".into());
        let ty = CompoundType::Struct {
            name: "Flags".into(),
            size: 64,
            fields: vec![
                StructField {
                    name: "low".into(),
                    type_ref: parse_type_str("uint8_t"),
                    offset: 0,
                    bit_size: Some(3),
                    bit_offset: Some(2),
                },
                StructField {
                    name: "next".into(),
                    type_ref: parse_type_str("uint32_t"),
                    offset: 4,
                    bit_size: None,
                    bit_offset: None,
                },
            ],
        };
        p.types.add_type(ty.clone());
        let mut draft = Draft::new(&p, &ty, Some(0));
        draft.name = "status".into();
        draft.input = "0x10".into();
        draft.change = draft.validate(&p, &ty).ok();
        assert_eq!(draft.apply(&mut p), Some(Some(1)));
        let f = &fields(&p.types.types["Flags"])[1];
        assert_eq!(
            (&*f.name, f.offset, f.bit_size, f.bit_offset),
            ("status", 16, Some(3), Some(2))
        );
        assert_eq!(p.types.types["Flags"].size(p.arch), 64);
    }
}
