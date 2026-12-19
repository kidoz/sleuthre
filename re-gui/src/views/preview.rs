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

pub(crate) fn name<'a>(
    project: &'a Project,
    imports: &std::collections::HashMap<u64, usize>,
    address: u64,
) -> Option<&'a str> {
    project
        .functions
        .get_function(address)
        .map(|f| f.name.as_str())
        .or_else(|| {
            imports
                .get(&address)
                .and_then(|&i| project.imports.get(i))
                .map(|imp| imp.name.as_str())
        })
}

pub(crate) fn show(
    ui: &mut egui::Ui,
    project: &Project,
    disasm: Option<&Disassembler>,
    syntax: &SyntaxColors,
    address: u64,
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
                segment.name,
                address - segment.start
            ))
            .truncate(),
        );
    });
    if let Some(function) = project.functions.functions.get(&address) {
        ui.add(
            egui::Label::new(egui::RichText::new(&function.name).color(syntax.label)).truncate(),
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
