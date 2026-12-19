use crate::app::{GraphLayoutMode, SleuthreApp};
use crate::views::graph_utils::{GenericGraph, GraphEdge, GraphLine, GraphNode};
use eframe::egui;
use petgraph::visit::EdgeRef;
use re_core::analysis::cfg::EdgeKind;

impl SleuthreApp {
    pub(crate) fn show_graph(&mut self, ui: &mut egui::Ui) {
        self.ensure_cfg();
        let (project, disasm, cfg) = match (&self.project, &self.disasm, &self.current_cfg) {
            (Some(p), Some(d), Some(c)) if c.graph.node_count() > 0 => (p, d, c),
            _ => {
                ui.label("No CFG available. Select a function and press Space.");
                return;
            }
        };

        self.graph_view
            .set_root(self.cfg_target.unwrap_or(self.current_address));
        let cursor = self.cursor();
        let mut reveal = self.revealed_graph != Some(cursor);
        self.revealed_graph = Some(cursor);
        let in_graph = cfg
            .graph
            .node_weights()
            .any(|block| block.instructions.contains(&cursor));
        let layout = self.graph_options.layout_mode;
        let action = ui
            .horizontal_wrapped(|ui| {
                let compact = ui.available_width() < 720.0;
                if compact {
                    ui.menu_button("Layout", |ui| graph_controls(ui, &mut self.graph_options));
                } else {
                    graph_controls(ui, &mut self.graph_options);
                }
                if ui.available_size_before_wrap().x < 200.0 {
                    ui.end_row();
                }
                let action = GenericGraph::zoom_controls(ui, self.graph_view.zoom);
                if in_graph {
                    if ui
                        .button("Locate")
                        .on_hover_text(format!("Reveal instruction {cursor:08X}"))
                        .clicked()
                    {
                        reveal = true;
                    }
                } else {
                    ui.weak("Outside graph").on_hover_text(format!(
                        "{cursor:08X} is outside the current control-flow graph."
                    ));
                }
                if !self.graph_view.collapsed.is_empty() && ui.button("Expand all").clicked() {
                    self.graph_view.collapsed.clear();
                    reveal = true;
                }
                action
            })
            .inner;
        ui.separator();

        let mut gg = GenericGraph::new();
        gg.reveal_selection = reveal || layout != self.graph_options.layout_mode;
        let mut node_map = std::collections::HashMap::new();

        for node_idx in cfg.graph.node_indices() {
            let block = &cfg.graph[node_idx];
            let mut lines = Vec::new();
            for &address in &block.instructions {
                if let Ok(insn) = disasm.disassemble_one(&project.memory_map, address) {
                    let linked = super::preview::target(project, address).is_some();
                    lines.push(GraphLine::Instruction {
                        address,
                        arch: project.arch,
                        mnemonic_color: self.syntax.mnemonic_color(&insn),
                        linked,
                        mnemonic: insn.mnemonic,
                        operands: insn.op_str,
                    });
                }
            }
            let gg_node = GraphNode {
                title: format!("Block 0x{:X}", block.start_address),
                lines,
                address: block.start_address,
            };
            let gg_idx = gg.graph.add_node(gg_node);
            node_map.insert(node_idx, gg_idx);
        }

        for edge in cfg.graph.edge_references() {
            let src = node_map[&edge.source()];
            let tgt = node_map[&edge.target()];
            let kind = *edge.weight();

            let (color, label) = match kind {
                EdgeKind::ConditionalTrue => (self.syntax.edge_true, Some("T".to_string())),
                EdgeKind::ConditionalFalse => (self.syntax.edge_false, Some("F".to_string())),
                EdgeKind::Unconditional => (self.syntax.edge_unconditional, None),
                EdgeKind::CallFallthrough => (self.syntax.edge_fallthrough, None),
                EdgeKind::Switch => (self.syntax.edge_unconditional, None),
            };

            let is_back_edge =
                cfg.graph[edge.target()].start_address <= cfg.graph[edge.source()].start_address;

            gg.graph.add_edge(
                src,
                tgt,
                GraphEdge {
                    color,
                    is_back_edge,
                    label,
                },
            );
        }

        gg.entry_node = cfg
            .addr_to_node
            .get(&self.cfg_target.unwrap_or(self.current_address))
            .and_then(|idx| node_map.get(idx))
            .copied();

        if let Some(click) = gg.show_with_options(
            ui,
            &mut self.graph_view,
            &self.syntax,
            cursor,
            &self.graph_options,
            action,
        ) {
            if click.follow
                && let Some(to) = super::preview::target(project, click.address)
            {
                self.follow_reference(click.address, to);
            } else {
                self.select_and_reveal_instruction(click.address);
            }
            ui.ctx().request_repaint();
        }
    }
}

fn graph_controls(ui: &mut egui::Ui, options: &mut crate::app::GraphOptions) {
    ui.selectable_value(
        &mut options.layout_mode,
        GraphLayoutMode::Hierarchical,
        "Hierarchical",
    );
    ui.selectable_value(
        &mut options.layout_mode,
        GraphLayoutMode::Compact,
        "Compact",
    );
    ui.separator();
    ui.checkbox(&mut options.show_edge_labels, "Edge labels");
    ui.checkbox(&mut options.show_minimap, "Minimap");
}
