use eframe::egui;

mod archives;
mod bytecode;
mod callgraph;
pub(crate) mod data_inspector;
pub(crate) mod debugger;
pub(crate) mod decompiler;
mod diff;
mod disassembly;
pub(crate) mod edit_history;
pub(crate) mod entropy;
mod exports;
pub(crate) mod functions;
mod graph;
mod graph_layout;
pub(crate) mod graph_navigation;
pub(crate) mod graph_utils;
pub(crate) mod hex;
pub(crate) mod image_preview;
mod imports;
pub(crate) mod inference_evidence;
mod operands;
pub(crate) mod preview;
mod signatures;
mod source_compare;
pub(crate) mod strings;
pub(crate) mod structures;
pub(crate) mod symbols;
mod tabular;
pub(crate) mod triage;
pub(crate) mod xrefs;

/// Virtual rows must match the painted monospace buttons, including vertical padding.
fn code_row_height(ui: &egui::Ui) -> f32 {
    (ui.text_style_height(&egui::TextStyle::Monospace).ceil() + ui.spacing().button_padding.y * 2.0)
        .max(ui.spacing().interact_size.y)
}

// In a wrapping toolbar the full width may overlap controls already on this line.
fn browser_hint(ui: &mut egui::Ui, destination: &str) {
    let remaining = ui.available_size_before_wrap().x;
    if remaining > 284.0 {
        ui.allocate_ui_with_layout(
            egui::vec2(remaining, ui.spacing().interact_size.y),
            egui::Layout::right_to_left(egui::Align::Center),
            |ui| {
                ui.weak(format!(
                    "↑ ↓  Preview    Enter  {destination}    X  References"
                ));
            },
        );
    }
}
