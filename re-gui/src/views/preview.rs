//! Read-only location previews shared by jump results and instruction targets.
use eframe::egui;
use re_core::disasm::Disassembler;
use re_core::project::Project;

use crate::theme::SyntaxColors;

/// One operand can have multiple classifications, e.g. both a read and a string.
/// Follow it only when the analysis identifies a single mapped destination.
pub(crate) fn target(project: &Project, origin: u64) -> Option<u64> {
    let refs = project.xrefs.from_address_xrefs.get(&origin)?;
    let address = refs.first()?.to_address;
    (address != origin
        && project.memory_map.contains_address(address)
        && refs.iter().all(|xref| xref.to_address == address))
    .then_some(address)
}

/// Render the first incoming reference and return the site only on activation.
pub(super) fn first_reference(
    ui: &mut egui::Ui,
    project: &Project,
    disasm: Option<&Disassembler>,
    syntax: &SyntaxColors,
    addr: u64,
) -> Option<u64> {
    let mut action = None;
    if let Some(first) = project
        .xrefs
        .to_address_xrefs
        .get(&addr)
        .and_then(|r| r.first())
    {
        let site = first.from_address;
        let instruction = disasm
            .filter(|_| project.memory_map.is_executable(site))
            .and_then(|d| d.disassemble_one(&project.memory_map, site).ok())
            .map_or_else(String::new, |i| format!("{} {}", i.mnemonic, i.op_str));
        ui.horizontal(|ui| {
            ui.weak("From");
            let label = egui::RichText::new(format!("{site:08X}  {instruction}"))
                .monospace()
                .color(syntax.link);
            if ui
                .add_enabled(
                    project.memory_map.contains_address(site),
                    egui::Button::new(label).frame(false).truncate(),
                )
                .on_hover_text("Open the first reference")
                .clicked()
            {
                action = Some(site);
            }
        });
    } else {
        ui.weak("No incoming references.");
    }
    action
}

// Keep only indices. Function and variable names are read live after a rename.
#[derive(Default)]
pub(crate) struct AddressIndex {
    pub imports: std::collections::HashMap<u64, usize>,
    labels: std::collections::HashMap<u64, Label>,
    symbol_count: usize,
}

#[derive(Clone, Copy)]
enum Label {
    String(usize),
    Export(usize),
    Symbol(usize),
}

impl AddressIndex {
    pub fn new(project: &Project) -> Self {
        let mut index = Self {
            imports: project
                .imports
                .iter()
                .enumerate()
                .map(|(i, v)| (v.address, i))
                .collect(),
            ..Default::default()
        };
        for (i, string) in project.strings.strings.iter().enumerate() {
            index.labels.insert(string.address, Label::String(i));
        }
        for (i, export) in project.exports.iter().enumerate() {
            index.labels.insert(export.address, Label::Export(i));
        }
        index.update_symbols(project);
        index
    }

    pub fn update_symbols(&mut self, project: &Project) {
        for (i, symbol) in project.symbols.iter().enumerate().skip(self.symbol_count) {
            if !symbol.name.is_empty() {
                self.labels.insert(symbol.address, Label::Symbol(i));
            }
        }
        self.symbol_count = project.symbols.len();
    }

    pub fn label(&self, project: &Project, address: u64) -> Option<String> {
        use crate::layout::truncate_str;
        let name = if let Some(function) = project.functions.get_function(address) {
            &function.name
        } else if let Some(import) = self
            .imports
            .get(&address)
            .and_then(|&i| project.imports.get(i))
        {
            &import.name
        } else if let Some(global) = project.types.global_variables.get(&address) {
            &global.name
        } else {
            match *self.labels.get(&address)? {
                Label::String(i) => {
                    let value = &project.strings.strings.get(i)?.value;
                    return Some(format!("{:?}", truncate_str(value, 80)));
                }
                Label::Export(i) => &project.exports.get(i)?.name,
                Label::Symbol(i) => &project.symbols.get(i)?.name,
            }
        };
        Some(truncate_str(name, 100).replace(['\n', '\r'], " "))
    }

    pub fn location(&self, project: &Project, address: u64) -> Option<String> {
        self.label(project, address).or_else(|| {
            let start = project.functions.find_function_containing(address)?;
            if start < project.memory_map.segment_at(address)?.start
                || !project.memory_map.is_executable(address)
            {
                return None;
            }
            let function = project.functions.get_function(start)?;
            Some(format!(
                "{} + {:#x}",
                crate::layout::truncate_str(&function.name, 60),
                address.checked_sub(start)?
            ))
        })
    }

    pub fn show(
        &self,
        ui: &mut egui::Ui,
        project: &Project,
        disasm: Option<&Disassembler>,
        syntax: &SyntaxColors,
        address: u64,
    ) {
        self.show_with_title(ui, project, disasm, syntax, address, None);
    }

    /// Search can supply an excerpt with the original match emphasized.
    pub(crate) fn show_with_title(
        &self,
        ui: &mut egui::Ui,
        project: &Project,
        disasm: Option<&Disassembler>,
        syntax: &SyntaxColors,
        address: u64,
        title: Option<egui::text::LayoutJob>,
    ) {
        let Some(segment) = project.memory_map.segment_at(address) else {
            ui.weak(format!("{address:08X}  ·  Unmapped address"));
            return;
        };
        let references = project
            .xrefs
            .to_address_xrefs
            .get(&address)
            .map_or(0, Vec::len);
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(format!("{address:08X}"))
                    .monospace()
                    .color(syntax.link),
            );
            ui.add(
                egui::Label::new(format!(
                    "{} + {:#x}  ·  {references} xrefs",
                    crate::layout::truncate_str(&segment.name, 64).replace(['\n', '\r'], " "),
                    address - segment.start
                ))
                .truncate(),
            );
        });
        let custom_title = title.is_some();
        if let Some(mut label) = title {
            label.wrap.max_rows = 3;
            label.wrap.break_anywhere = true;
            ui.add(egui::Label::new(label).wrap());
        } else if let Some(name) = self.location(project, address) {
            ui.add(egui::Label::new(egui::RichText::new(name).color(syntax.label)).wrap());
        }
        if let Some(import) = self
            .imports
            .get(&address)
            .and_then(|&i| project.imports.get(i))
        {
            if !custom_title {
                ui.weak(format!(
                    "Import · {}",
                    crate::layout::truncate_str(&import.library, 80)
                ));
            }
        } else if let Some(global) = project.types.global_variables.get(&address) {
            ui.weak(format!("Global · {}", global.type_ref.display_name()));
        } else if let Some(Label::String(i)) = self.labels.get(&address)
            && let Some(string) = project.strings.strings.get(*i)
        {
            let encoding = match string.encoding {
                re_core::analysis::strings::StringEncoding::Ascii => "ASCII",
                re_core::analysis::strings::StringEncoding::Utf16Le => "UTF-16 LE",
                re_core::analysis::strings::StringEncoding::Utf16Be => "UTF-16 BE",
            };
            ui.weak(format!("{encoding} string"));
        }
        if let Some(comment) = project.comments().get(&address) {
            ui.label(
                egui::RichText::new(crate::layout::truncate_str(comment, 180))
                    .color(syntax.comment),
            );
        }
        if project.memory_map.is_executable(address)
            && let Some(disasm) = disasm
        {
            let mut pc = address;
            for _ in 0..3 {
                if pc - segment.start >= segment.size {
                    break;
                }
                let Ok(insn) = disasm.disassemble_one(&project.memory_map, pc) else {
                    break;
                };
                let line = format!("{:<8} {}", insn.mnemonic, insn.op_str);
                ui.add(
                    egui::Label::new(egui::RichText::new(line).monospace().color(syntax.text))
                        .truncate(),
                );
                let Some(next) = pc.checked_add(insn.bytes.len() as u64) else {
                    return;
                };
                pc = next;
            }
            if pc != address {
                return;
            }
        }
        let Some(bytes) = usize::try_from(address - segment.start)
            .ok()
            .and_then(|offset| segment.data.get(offset..))
        else {
            return;
        };
        for chunk in bytes.chunks(8).take(3) {
            let hex = chunk
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            let ascii: String = chunk
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '·'
                    }
                })
                .collect();
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!("{hex:<23}  {ascii}"))
                        .monospace()
                        .color(syntax.text),
                )
                .truncate(),
            );
        }
    }
}
