use eframe::egui;

mod archives;
mod bytecode;
mod callgraph;
mod data_inspector;
pub(crate) mod debugger;
mod decompiler;
mod diff;
mod disassembly;
mod entropy;
mod exports;
pub(crate) mod functions;
mod graph;
mod graph_layout;
pub(crate) mod graph_navigation;
pub(crate) mod graph_utils;
mod hex;
pub(crate) mod image_preview;
mod imports;
pub(crate) mod inference_evidence;
mod operands;
pub(crate) mod preview;
mod signatures;
mod source_compare;
mod strings;
mod structures;
mod tabular;
pub(crate) mod triage;
pub(crate) mod xrefs;

/// Virtual rows must match the painted monospace buttons, including vertical padding.
fn code_row_height(ui: &egui::Ui) -> f32 {
    (ui.text_style_height(&egui::TextStyle::Monospace).ceil() + ui.spacing().button_padding.y * 2.0)
        .max(ui.spacing().interact_size.y)
}

/// Use the same cell geometry for the header and every virtualized row.
fn column(ui: &mut egui::Ui, width: f32, text: egui::RichText, clickable: bool) -> egui::Response {
    let label = egui::Label::new(text.monospace())
        .truncate()
        .halign(egui::Align::Min);
    let label = if clickable {
        label.selectable(false).sense(egui::Sense::click())
    } else {
        label
    };
    let size = egui::vec2(width, code_row_height(ui));
    let response = ui
        .allocate_ui_with_layout(
            size,
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_size(size);
                ui.add(label)
            },
        )
        .inner;
    if clickable {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

fn column_header(ui: &mut egui::Ui, columns: &[(&str, f32)]) {
    ui.horizontal(|ui| {
        for &(name, width) in columns {
            column(ui, width, egui::RichText::new(name).strong(), false);
        }
    });
    ui.separator();
}
