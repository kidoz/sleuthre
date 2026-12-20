use crate::app::SleuthreApp;
use eframe::egui;
use re_core::{
    analysis::functions::CallingConvention,
    arch::Architecture,
    project::{CallPrototype, FunctionChange, ListingKind, Project},
};

#[derive(PartialEq, Clone, Copy)]
enum Action {
    Mark(ListingKind),
    Create,
    Resize,
    Split,
    Merge,
    Prototype,
    Clear,
}

pub(crate) struct ListingDialog {
    address: u64,
    action: Action,
    end: String,
    convention: CallingConvention,
    params: String,
    error: String,
    impact: Option<(u64, String)>,
}

impl ListingDialog {
    pub(crate) fn new(p: &Project, address: u64, size: usize) -> Self {
        let proto = p.call_prototype(address);
        let convention = proto.map_or_else(
            || match p.arch {
                Architecture::Arm64 => CallingConvention::ArmAapcs,
                _ if p.binary_format == re_core::loader::BinaryFormat::Pe => {
                    CallingConvention::Win64
                }
                _ => CallingConvention::SysVAmd64,
            },
            |v| v.convention,
        );
        Self {
            address,
            action: Action::Mark(ListingKind::Data),
            end: format!("{:#x}", address.saturating_add(size as u64)),
            convention,
            params: proto.map_or_else(String::new, |v| v.parameters.join(", ")),
            error: String::new(),
            impact: None,
        }
    }

    fn apply(&self, p: &mut Project) -> Result<String, String> {
        use Action::*;
        let end = || {
            u64::from_str_radix(self.end.trim().trim_start_matches("0x"), 16)
                .map_err(|_| "Enter a hexadecimal address".to_string())
        };
        match self.action {
            Mark(k) => p.set_listing_kind(self.address, end()?, k),
            Prototype => p.set_call_prototype(
                self.address,
                Some(CallPrototype {
                    convention: self.convention,
                    parameters: if self.params.trim().is_empty() {
                        vec![]
                    } else {
                        self.params.split(',').map(|s| s.trim().into()).collect()
                    },
                }),
            ),
            Clear => p.set_call_prototype(self.address, None),
            op => p.edit_function(
                self.address,
                match op {
                    Create => FunctionChange::Create(end()?),
                    Resize => FunctionChange::Resize(end()?),
                    Split => FunctionChange::Split(end()?),
                    Merge => FunctionChange::MergeNext,
                    _ => unreachable!(),
                },
            ),
        }
        .map_err(|e| e.to_string())
    }

    fn fields(&mut self, ui: &mut egui::Ui, p: &Project) {
        use Action::*;
        ui.set_width(410.);
        ui.heading(format!("Edit listing at {:#x}", self.address));
        ui.label(format!(
            "Current classification   {:?}",
            p.listing_kind(self.address)
        ));
        let old = self.action;
        ui.horizontal(|ui| {
            for (name, k) in [
                ("Code", ListingKind::Code),
                ("Data", ListingKind::Data),
                ("Undefined", ListingKind::Undefined),
                ("Automatic", ListingKind::Auto),
            ] {
                ui.selectable_value(&mut self.action, Mark(k), name);
            }
        });
        ui.separator();
        if let Some(f) = p.functions.get_function(self.address) {
            ui.label(format!(
                "{}   ·   {}",
                f.name,
                f.end_address
                    .map_or("unknown end".into(), |e| format!("end {e:#x}"))
            ));
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.action, Resize, "Set end");
                ui.selectable_value(&mut self.action, Split, "Split");
                ui.selectable_value(&mut self.action, Merge, "Merge with next");
            });
        } else {
            ui.selectable_value(&mut self.action, Create, "Create function");
        }
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.action, Prototype, "Call prototype");
            if p.call_prototype(self.address).is_some() {
                ui.selectable_value(&mut self.action, Clear, "Clear prototype");
            }
        });
        if old != self.action {
            self.error.clear();
        }
        ui.separator();
        match self.action {
            Merge => {
                ui.label("Keep the first function’s name and remove the next entry. Address annotations stay in place.");
            }
            Clear => {
                ui.label("Restore automatic argument recovery for this call.");
            }
            Prototype => {
                ui.horizontal(|ui| {
                    for cc in [
                        CallingConvention::Win64,
                        CallingConvention::SysVAmd64,
                        CallingConvention::ArmAapcs,
                    ] {
                        if (p.arch == Architecture::Arm64) == (cc == CallingConvention::ArmAapcs) {
                            ui.selectable_value(&mut self.convention, cc, cc.to_string());
                        }
                    }
                });
                ui.label(
                    "Register parameter types, comma-separated. Leave blank for no arguments.",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.params)
                        .hint_text("const char *, uint32_t"),
                );
            }
            _ => {
                ui.label(if self.action == Split {
                    "New function start (hex)"
                } else {
                    "End address, exclusive (hex)"
                });
                ui.text_edit_singleline(&mut self.end);
                if matches!(
                    self.action,
                    Mark(ListingKind::Data | ListingKind::Undefined)
                ) {
                    if let Ok(end) =
                        u64::from_str_radix(self.end.trim().trim_start_matches("0x"), 16)
                        && end
                            .checked_sub(self.address)
                            .is_some_and(|n| (1..=65536).contains(&n))
                    {
                        if self.impact.as_ref().is_none_or(|(e, _)| *e != end) {
                            let range = self.address..end;
                            let entries = p.functions.functions.range(range.clone()).count();
                            let refs: usize = range
                                .clone()
                                .filter_map(|a| p.xrefs.from_address_xrefs.get(&a))
                                .map(Vec::len)
                                .sum();
                            let instructions = p
                                .disassembler()
                                .and_then(|ds| {
                                    p.listing_instructions(
                                        &ds,
                                        self.address,
                                        (end - self.address) as usize,
                                    )
                                })
                                .map_or(0, |rows| {
                                    rows.iter()
                                        .filter(|i| !matches!(i.mnemonic.as_str(), ".byte" | "??"))
                                        .count()
                                });
                            self.impact = Some((
                                end,
                                format!(
                                    "In range   {instructions} instructions · {entries} function entries · {refs} outgoing references"
                                ),
                            ));
                        }
                        if let Some((_, summary)) = &self.impact {
                            ui.label(summary);
                        }
                    }
                    ui.weak("Function entries will be hidden. Automatic restores them.");
                }
            }
        }
        if !self.error.is_empty() {
            ui.colored_label(ui.visuals().error_fg_color, &self.error);
        }
    }
}

impl SleuthreApp {
    pub(crate) fn show_listing_dialog(&mut self, ctx: &egui::Context) {
        let (Some(d), Some(p)) = (&mut self.listing_dialog, &mut self.project) else {
            return;
        };
        let response = egui::Modal::new(egui::Id::unique("listing_edit")).show(ctx, |ui| {
            d.fields(ui, p);
            ui.horizontal(|ui| {
                let apply = ui.button("Apply").clicked();
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                apply
            })
            .inner
        });
        if response.should_close() {
            self.listing_dialog = None;
        } else if response.inner {
            match d.apply(p) {
                Ok(msg) => {
                    self.output.push_str(&format!("{msg}\n"));
                    self.listing_dialog = None;
                }
                Err(e) => d.error = e,
            }
        }
    }
}
