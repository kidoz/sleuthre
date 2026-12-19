use eframe::egui;
use re_core::project::{Project, StructOverlay};

use super::fields::Group;
use super::{Inspector, layout};
use crate::app::{SleuthreApp, Tab};
use crate::layout::truncate_str;

pub(super) struct Editor {
    index: Option<usize>,
    generation: u64,
    label: String,
    address: String,
    name: String,
    count: String,
    focus: bool,
    removing: bool,
}

enum Change {
    Save(StructOverlay),
    Remove(usize),
}

impl Inspector {
    pub(super) fn edit(&mut self, project: &Project) {
        let Some(o) = project.struct_overlays.get(self.index) else {
            return;
        };
        self.editor = Some(Editor {
            index: Some(self.index),
            generation: project.edit_generation(),
            label: o.label.clone(),
            address: format!("{:#X}", o.address),
            name: o.type_name.clone(),
            count: o.count.to_string(),
            focus: true,
            removing: false,
        });
    }

    pub(in crate::views) fn add(
        &mut self,
        project: &Project,
        address: Option<u64>,
        name: Option<String>,
    ) {
        let name = name
            .or_else(|| {
                project
                    .types
                    .types
                    .values()
                    .find(|ty| Group::from_type(ty).is_some())
                    .map(|ty| ty.name().into())
            })
            .unwrap_or_default();
        self.editor = Some(Editor {
            index: None,
            generation: project.edit_generation(),
            label: String::new(),
            address: address.map(|a| format!("{a:#X}")).unwrap_or_default(),
            name,
            count: "1".into(),
            focus: true,
            removing: false,
        });
    }
}

impl Editor {
    fn validate(&self, project: &Project) -> Result<StructOverlay, &'static str> {
        let text = self.address.trim();
        let address =
            if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16)
            } else {
                text.parse()
            }
            .map_err(|_| "Use a decimal address or hexadecimal with 0x.")?;
        let count = self
            .count
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0 && *n <= i64::MAX as usize)
            .ok_or("Count must be a positive whole number.")?;
        let label = if self.label.trim().is_empty() {
            format!("overlay_{address:X}")
        } else {
            self.label.trim().into()
        };
        if project
            .struct_overlays
            .iter()
            .enumerate()
            .any(|(i, o)| Some(i) != self.index && o.address == address && o.label == label)
        {
            return Err("That label already exists at this address.");
        }
        let overlay = StructOverlay {
            address,
            count,
            type_name: self.name.trim().into(),
            label,
        };
        layout(project, &overlay)?;
        Ok(overlay)
    }

    fn show(&mut self, ui: &mut egui::Ui, project: &Project) -> Option<Change> {
        ui.set_width((ui.ctx().content_rect().width() - 60.0).clamp(240.0, 430.0));
        let existing = self.index.and_then(|i| project.struct_overlays.get(i));
        ui.heading(if existing.is_some() {
            "Edit overlay"
        } else {
            "Add overlay"
        });
        if let Some(o) = existing {
            ui.weak(format!(
                "{} at {:#X}",
                truncate_str(&o.label, 42),
                o.address
            ));
        }
        if self.generation != project.edit_generation() {
            ui.weak("The project changed. Close and reopen this editor.");
            if ui.button("Close").clicked() {
                ui.close();
            }
            return None;
        }
        if self.removing
            && let Some(index) = self.index
        {
            ui.label(
                "Remove this overlay? Its bytes and type definition will stay in the project.",
            );
            return ui
                .horizontal(|ui| {
                    if ui.button("Confirm removal").clicked() {
                        return Some(Change::Remove(index));
                    }
                    if ui.button("Cancel").clicked() {
                        self.removing = false;
                    }
                    None
                })
                .inner;
        }
        let mut enter = false;
        for (label, hint, text) in [
            ("Label", "Generated from address if blank", &mut self.label),
            ("Address", "0x… or decimal", &mut self.address),
            ("Count", "Elements", &mut self.count),
            ("Type", "Struct or union name", &mut self.name),
        ] {
            ui.horizontal(|ui| {
                ui.add_sized([64.0, 20.0], egui::Label::new(label));
                let editor = egui::TextEdit::singleline(text)
                    .hint_text(hint)
                    .id_salt(label)
                    .desired_width(ui.available_width());
                enter |= crate::dialogs::edit_field(ui, editor, &mut self.focus);
            });
        }
        let query = self.name.trim().to_lowercase();
        let exact = project.types.get_type(self.name.trim()).is_some();
        egui::ScrollArea::vertical()
            .id_salt("type_choices")
            .max_height(88.0)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for ty in project
                        .types
                        .types
                        .values()
                        .filter(|ty| {
                            Group::from_type(ty).is_some()
                                && (exact || ty.name().to_lowercase().contains(&query))
                        })
                        .take(32)
                    {
                        if ui
                            .selectable_label(ty.name() == self.name, truncate_str(ty.name(), 36))
                            .clicked()
                        {
                            self.name = ty.name().to_owned();
                        }
                    }
                });
            });
        let result = self.validate(project);
        match &result {
            Ok(o) => {
                let size = project.types.types[&o.type_name].size(project.arch) * o.count;
                ui.monospace(format!(
                    "{:08X} – {:08X}  ·  {size} bytes",
                    o.address,
                    o.address + (size - 1) as u64
                ));
            }
            Err(error) => {
                ui.colored_label(ui.visuals().error_fg_color, *error);
            }
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            let label = if existing.is_some() {
                "Save overlay"
            } else {
                "Apply overlay"
            };
            if ui
                .add_enabled(result.is_ok(), egui::Button::new(label))
                .clicked()
                || (enter && result.is_ok())
            {
                return result.ok().map(Change::Save);
            }
            if ui.button("Cancel").clicked() {
                ui.close();
            }
            if existing.is_some() && ui.button("Remove…").clicked() {
                self.removing = true;
            }
            None
        })
        .inner
    }
}

impl SleuthreApp {
    pub(crate) fn show_overlay_dialog(&mut self, ctx: &egui::Context) {
        let cursor = self.cursor();
        let inspector = &mut self.data_inspector;
        let Some(editor) = &mut inspector.editor else {
            return;
        };
        let Some(project) = &mut self.project else {
            inspector.editor = None;
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("overlay_editor"))
            .show(ctx, |ui| editor.show(ui, project));
        if let Some(change) = modal.inner {
            let mut reset = true;
            let index = match change {
                Change::Save(o) => {
                    if let Some(i) = editor.index {
                        if let Some(current) = project.struct_overlays.get_mut(i) {
                            reset = current.address != o.address
                                || current.type_name != o.type_name
                                || current.count != o.count;
                            if reset || current.label != o.label {
                                *current = o;
                                project.mark_edited();
                                project.sync_overlay_globals();
                            }
                        }
                        i
                    } else {
                        project.add_struct_overlay(o);
                        project.struct_overlays.len() - 1
                    }
                }
                Change::Remove(i) => {
                    project.remove_struct_overlay(i);
                    i.min(project.struct_overlays.len().saturating_sub(1))
                }
            };
            inspector.editor = None;
            if reset {
                inspector.reset(index);
                inspector.last_cursor = Some(cursor);
            }
            self.focus_or_open_tab(Tab::DataInspector);
        } else if modal.should_close() {
            inspector.editor = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use re_core::memory::{MemorySegment, Permissions};
    use re_core::types::CompoundType;

    #[test]
    fn data_inspector_rejects_bad_counts_addresses_and_short_backing_data() {
        let mut p = Project::new("overlay".into(), "overlay.bin".into());
        p.memory_map
            .add_segment(MemorySegment {
                start: 0x1000,
                name: "raw".into(),
                data: vec![0; 8],
                size: 8,
                permissions: Permissions::READ,
            })
            .unwrap();
        p.types.add_type(CompoundType::Union {
            name: "Word".into(),
            size: 4,
            fields: vec![],
        });
        let mut state = Inspector::default();
        state.add(&p, Some(0x1000), None);
        let mut editor = state.editor.unwrap();
        editor.count = "2".into();
        assert_eq!(editor.validate(&p).unwrap().label, "overlay_1000");
        for count in ["0", "-1", "3", "one", "9223372036854775807"] {
            editor.count = count.into();
            assert!(editor.validate(&p).is_err());
        }
        editor.count = "1".into();
        for address in ["0x1005", "0xFFFF_FFFF", "0xffffffffffffffff", "0"] {
            editor.address = address.into();
            assert!(editor.validate(&p).is_err());
        }
        editor.address = "4096".into();
        editor.name = "Unknown".into();
        assert!(editor.validate(&p).is_err());
        editor.name = "Word".into();
        p.memory_map.segments[0].data.truncate(3);
        assert!(editor.validate(&p).is_err());
        assert!(p.struct_overlays.is_empty());
    }
}
