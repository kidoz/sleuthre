use crate::app::SleuthreApp;
use eframe::egui;
use re_core::{
    il::lifetimes::StackLifetime,
    project::{ExpressionChange, ExpressionTarget, Project},
};

pub(crate) struct PseudocodeDialog {
    entry: u64,
    mode: Mode,
    error: String,
}

enum Mode {
    Stack {
        choices: Vec<StackLifetime>,
        index: usize,
        name: String,
        signed: bool,
    },
    Expression {
        target: ExpressionTarget,
        change: ExpressionChange,
        number: String,
    },
}

fn parse_number(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        s.parse()
    }
    .map_err(|_| "Enter an unsigned integer in decimal or 0x hexadecimal".into())
}

impl PseudocodeDialog {
    pub(crate) fn stack(p: &Project, entry: u64, site: Option<u64>) -> Self {
        let (mut choices, error) = match p.stack_lifetimes(entry) {
            Ok(v) => (v, String::new()),
            Err(e) => (vec![], e.to_string()),
        };
        for s in p.stack_splits(entry) {
            if !choices.contains(&s.lifetime) {
                choices.push(s.lifetime.clone());
            }
        }
        let index = choices
            .iter()
            .position(|l| site.is_some_and(|site| site == l.definition || l.reads.contains(&site)))
            .unwrap_or(0);
        let mut d = Self {
            entry,
            error,
            mode: Mode::Stack {
                choices,
                index,
                name: String::new(),
                signed: false,
            },
        };
        d.reset_name(p);
        d
    }

    fn reset_name(&mut self, p: &Project) {
        if let Mode::Stack {
            choices,
            index,
            name,
            signed,
        } = &mut self.mode
            && let Some(l) = choices.get(*index)
        {
            let existing = p.stack_splits(self.entry).iter().find(|s| &s.lifetime == l);
            *name = existing.map_or_else(
                || format!("{}_{:x}", l.original, l.definition),
                |s| s.name.clone(),
            );
            *signed = existing.is_some_and(|s| s.signed);
        }
    }

    pub(crate) fn expression(p: &Project, entry: u64, t: ExpressionTarget) -> Self {
        let existing = p
            .expression_edits(entry)
            .iter()
            .find(|e| e.target.instruction == t.instruction && e.target.path == t.path);
        let target = existing.map_or(t, |e| e.target.clone());
        let change = existing.map_or(
            ExpressionChange::Cast {
                bits: 32,
                signed: false,
            },
            |e| e.change,
        );
        let number = if let ExpressionChange::Integer(n) = change {
            n.to_string()
        } else {
            String::new()
        };
        Self {
            entry,
            error: String::new(),
            mode: Mode::Expression {
                target,
                change,
                number,
            },
        }
    }

    fn fields(&mut self, p: &Project, ui: &mut egui::Ui) -> (bool, bool) {
        use ExpressionChange::*;
        ui.set_width(390.);
        match &mut self.mode {
            Mode::Stack {
                choices,
                index,
                name,
                signed,
            } => {
                ui.heading("Split stack variable");
                if choices.is_empty() {
                    ui.label("No independent overwrite with a later read was found. Conflicting writes, mixed widths and escaped addresses can make a split ambiguous.");
                    return (false, false);
                }
                let description =
                    |l: &StackLifetime| format!("{} · write at {:#x}", l.original, l.definition);
                let before = *index;
                egui::ComboBox::from_id_salt("lifetime")
                    .selected_text(description(&choices[*index]))
                    .show_ui(ui, |ui| {
                        for (i, l) in choices.iter().enumerate() {
                            ui.selectable_value(index, i, description(l));
                        }
                    });
                if before != *index {
                    self.reset_name(p);
                    self.error.clear();
                    return (false, false);
                }
                let life = &choices[*index];
                ui.label(format!(
                    "{:?} {:+} · {} bytes · {} reads",
                    life.base,
                    life.offset,
                    life.width,
                    life.reads.len()
                ));
                egui::ScrollArea::vertical().max_height(90.).show_rows(
                    ui,
                    18.,
                    life.reads.len(),
                    |ui, range| {
                        for &a in &life.reads[range] {
                            ui.monospace(format!("Read at {a:#x}"));
                        }
                    },
                );
                ui.label("New local name");
                ui.text_edit_singleline(name);
                ui.checkbox(signed, "Signed integer");
                ui.weak("Earlier uses keep their original name and type.");
                (
                    true,
                    p.stack_splits(self.entry)
                        .iter()
                        .any(|s| &s.lifetime == life),
                )
            }
            Mode::Expression {
                target,
                change,
                number,
            } => {
                ui.heading("Edit expression");
                ui.label(format!("Instruction {:#x}", target.instruction));
                ui.monospace(&target.original);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .selectable_label(matches!(change, Cast { .. }), "Cast")
                        .clicked()
                    {
                        *change = Cast {
                            bits: 32,
                            signed: false,
                        };
                    }
                    ui.selectable_value(change, Negate, "Negate");
                    ui.selectable_value(change, LogicalNot, "Logical NOT");
                    ui.selectable_value(change, Complement, "Bitwise NOT");
                    if target.literal
                        && ui
                            .selectable_label(matches!(change, Integer(_)), "Integer")
                            .clicked()
                    {
                        *change = Integer(0);
                    }
                });
                if Expand.preview(target).is_ok() {
                    ui.selectable_value(change, Expand, "Expand calculation");
                }
                if Simplify.preview(target).is_ok() {
                    ui.selectable_value(change, Simplify, "Simplify");
                }
                if let Some(re_core::il::hlil::Calculation::Binary { op, .. }) = target.calculation
                {
                    ui.label("Replace operator");
                    ui.horizontal_wrapped(|ui| {
                        for &candidate in ExpressionChange::OPERATORS {
                            if candidate.to_string() != op.to_string() {
                                ui.selectable_value(
                                    change,
                                    Operator(candidate),
                                    candidate.to_string(),
                                );
                            }
                        }
                    });
                }
                match change {
                    Cast { bits, signed } => {
                        ui.horizontal(|ui| {
                            for n in [8, 16, 32, 64] {
                                ui.selectable_value(bits, n, format!("{n} bits"));
                            }
                            ui.checkbox(signed, "Signed");
                        });
                    }
                    Integer(value) => {
                        ui.add(
                            egui::TextEdit::singleline(number)
                                .hint_text("Decimal or 0x hexadecimal"),
                        );
                        if let Ok(n) = parse_number(number) {
                            *value = n;
                        }
                    }
                    _ => {}
                }
                let valid = !matches!(change, Integer(_)) || parse_number(number).is_ok();
                if valid && let Ok(text) = change.preview(target) {
                    ui.label("Preview");
                    ui.monospace(text);
                } else {
                    ui.label("Enter a valid integer.");
                }
                ui.weak("This changes pseudocode only. Analysis and binary bytes stay unchanged.");
                (
                    valid,
                    p.expression_edits(self.entry)
                        .iter()
                        .any(|e| e.target == *target),
                )
            }
        }
    }

    fn apply(&self, p: &mut Project, clear: bool) -> Result<String, String> {
        match &self.mode {
            Mode::Stack {
                choices,
                index,
                name,
                signed,
            } => p.set_stack_split(
                self.entry,
                choices.get(*index).ok_or("Select a lifetime")?,
                (!clear).then_some((name.trim(), *signed)),
            ),
            Mode::Expression { target, change, .. } => {
                p.set_expression(self.entry, target, (!clear).then_some(*change))
            }
        }
        .map_err(|e| e.to_string())
    }
}

impl SleuthreApp {
    pub(crate) fn show_pseudocode_dialog(&mut self, ctx: &egui::Context) {
        let (Some(d), Some(p)) = (&mut self.pseudocode_dialog, &mut self.project) else {
            return;
        };
        let response = egui::Modal::new(egui::Id::unique("pseudocode_edit")).show(ctx, |ui| {
            let (valid, saved) = d.fields(p, ui);
            if !d.error.is_empty() {
                ui.colored_label(ui.visuals().error_fg_color, &d.error);
            }
            ui.separator();
            ui.horizontal(|ui| {
                let apply = ui.add_enabled(valid, egui::Button::new("Apply")).clicked();
                let clear = saved && ui.button("Clear edit").clicked();
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                (apply, clear)
            })
            .inner
        });
        let (apply, clear) = response.inner;
        if response.should_close() {
            self.pseudocode_dialog = None;
        } else if apply || clear {
            match d.apply(p, clear) {
                Ok(msg) => {
                    self.output.push_str(&format!("{msg}\n"));
                    self.pseudocode_dialog = None;
                }
                Err(e) => d.error = e,
            }
        }
    }
}
