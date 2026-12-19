use eframe::egui;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use std::collections::{HashMap, HashSet, VecDeque};

pub enum GraphLine {
    Text(String),
    Instruction {
        address: u64,
        mnemonic: String,
        operands: String,
        colors: (egui::Color32, egui::Color32),
    },
}

impl GraphLine {
    fn width_chars(&self) -> usize {
        match self {
            Self::Text(text) => text.len(),
            Self::Instruction {
                address,
                mnemonic,
                operands,
                ..
            } => {
                let digits = (u64::BITS - address.leading_zeros()).div_ceil(4) as usize;
                digits.max(8) + 2 + mnemonic.len().max(7) + 1 + operands.len()
            }
        }
    }

    fn job(
        &self,
        font: egui::FontId,
        syntax: &crate::theme::SyntaxColors,
        cursor: u64,
        dimmed: bool,
    ) -> egui::text::LayoutJob {
        let mut job = egui::text::LayoutJob::default();
        let mut append = |text: &str, color| {
            let color = if dimmed { syntax.text_dim } else { color };
            job.append(text, 0.0, egui::TextFormat::simple(font.clone(), color));
        };
        match self {
            Self::Text(text) => append(text, syntax.text),
            Self::Instruction {
                address,
                mnemonic,
                operands,
                colors,
            } => {
                append(
                    &format!("{address:08X}  "),
                    if *address == cursor {
                        syntax.link
                    } else {
                        syntax.address
                    },
                );
                append(&format!("{mnemonic:<7} "), colors.0);
                append(operands, colors.1);
            }
        }
        job
    }
}

pub struct GraphNode {
    pub title: String,
    pub lines: Vec<GraphLine>,
    pub address: u64,
}

pub struct GraphEdge {
    pub color: egui::Color32,
    pub is_back_edge: bool,
    pub label: Option<String>,
}

pub struct GraphClick {
    pub address: u64,
    pub follow: bool,
}

pub struct GenericGraph {
    pub reveal_selection: bool,
    pub graph: DiGraph<GraphNode, GraphEdge>,
    pub entry_node: Option<NodeIndex>,
}

impl GenericGraph {
    pub fn new() -> Self {
        Self {
            graph: DiGraph::new(),
            reveal_selection: false,
            entry_node: None,
        }
    }

    pub fn show(
        &self,
        ui: &mut egui::Ui,
        zoom: &mut f32,
        syntax: &crate::theme::SyntaxColors,
        current_addr: u64,
    ) -> Option<u64> {
        let fit = ui.horizontal(|ui| Self::zoom_controls(ui, zoom)).inner;
        ui.separator();
        self.show_with_options(
            ui,
            zoom,
            syntax,
            current_addr,
            &crate::app::GraphOptions {
                layout_mode: crate::app::GraphLayoutMode::Hierarchical,
                show_edge_labels: true,
                show_minimap: true,
            },
            fit,
        )
        .map(|click| click.address)
    }

    pub fn zoom_controls(ui: &mut egui::Ui, zoom: &mut f32) -> bool {
        if ui.button("−").on_hover_text("Zoom out").clicked() {
            *zoom = (*zoom - 0.1).max(0.3);
        }
        ui.label(format!("{:.0}%", *zoom * 100.0));
        if ui.button("+").on_hover_text("Zoom in").clicked() {
            *zoom = (*zoom + 0.1).min(3.0);
        }
        if ui.button("Reset").clicked() {
            *zoom = 1.0;
        }
        ui.button("Fit")
            .on_hover_text("Fit graph to viewport")
            .clicked()
    }

    pub fn show_with_options(
        &self,
        ui: &mut egui::Ui,
        zoom: &mut f32,
        syntax: &crate::theme::SyntaxColors,
        current_addr: u64,
        options: &crate::app::GraphOptions,
        fit: bool,
    ) -> Option<GraphClick> {
        let mut selection = None;

        if self.graph.node_count() == 0 {
            ui.label("Empty graph.");
            return None;
        }

        let available_size = ui.available_size();
        let zoom_val = if fit { 1.0 } else { *zoom };

        // --- Layout Calculation ---
        let entry = self
            .entry_node
            .unwrap_or_else(|| self.graph.node_indices().next().unwrap());

        let mut layer_of: HashMap<NodeIndex, usize> = HashMap::new();
        let mut queue = VecDeque::new();
        layer_of.insert(entry, 0);
        queue.push_back(entry);

        while let Some(node) = queue.pop_front() {
            let next_layer = layer_of[&node] + 1;
            for succ in self.graph.neighbors(node) {
                if let std::collections::hash_map::Entry::Vacant(e) = layer_of.entry(succ) {
                    e.insert(next_layer);
                    queue.push_back(succ);
                }
            }
        }

        // Ensure all nodes have a layer
        for node_idx in self.graph.node_indices() {
            layer_of.entry(node_idx).or_insert(0);
        }

        let max_layer = layer_of.values().copied().max().unwrap_or(0);
        let mut layers: Vec<Vec<NodeIndex>> = vec![Vec::new(); max_layer + 1];
        for node_idx in self.graph.node_indices() {
            let layer = layer_of[&node_idx];
            layers[layer].push(node_idx);
        }

        // Sort nodes within layers by address for stability
        for layer in &mut layers {
            layer.sort_by_key(|&n| self.graph[n].address);
        }

        // --- Compute sizes and positions ---
        let is_compact = options.layout_mode == crate::app::GraphLayoutMode::Compact;
        let min_node_width: f32 = if is_compact { 140.0 } else { 180.0 };
        let char_width = ui
            .painter()
            .layout_no_wrap("0".into(), egui::FontId::monospace(13.0), syntax.text)
            .size()
            .x;
        let node_padding: f32 = 16.0; // horizontal padding inside node

        let mut node_sizes: HashMap<NodeIndex, egui::Vec2> = HashMap::new();
        for node_idx in self.graph.node_indices() {
            let node = &self.graph[node_idx];
            let max_chars = node.title.len().max(
                node.lines
                    .iter()
                    .map(GraphLine::width_chars)
                    .max()
                    .unwrap_or(0),
            );
            let content_w = max_chars as f32 * char_width + node_padding;
            let w = content_w.max(min_node_width) * zoom_val;
            let h = (node.lines.len() as f32 * 19.0 * zoom_val) + 28.0 * zoom_val;
            node_sizes.insert(node_idx, egui::vec2(w, h));
        }

        let h_gap = if is_compact { 20.0 } else { 40.0 } * zoom_val;
        let v_gap = if is_compact { 30.0 } else { 60.0 } * zoom_val;
        let padding = if is_compact { 15.0 } else { 30.0 } * zoom_val;

        let mut layer_widths = vec![0.0f32; layers.len()];
        let mut layer_heights = vec![0.0f32; layers.len()];

        for (i, layer) in layers.iter().enumerate() {
            let mut total_w = 0.0;
            let mut max_h: f32 = 0.0;
            for &node_idx in layer {
                let size = node_sizes[&node_idx];
                total_w += size.x;
                max_h = max_h.max(size.y);
            }
            total_w += h_gap * (layer.len().saturating_sub(1)) as f32;
            layer_widths[i] = total_w;
            layer_heights[i] = max_h;
        }

        let bounds = egui::vec2(
            layer_widths.iter().copied().fold(0.0f32, f32::max) + padding * 2.0,
            layer_heights.iter().sum::<f32>()
                + v_gap * layers.len().saturating_sub(1) as f32
                + 2.0 * padding,
        );
        let factor = if fit {
            *zoom = ((available_size.x - 4.0) / bounds.x)
                .min((available_size.y - 4.0) / bounds.y)
                .clamp(0.3, 3.0);
            for size in node_sizes.values_mut() {
                *size *= *zoom;
            }
            for dim in layer_widths.iter_mut().chain(layer_heights.iter_mut()) {
                *dim *= *zoom;
            }
            *zoom
        } else {
            1.0
        };
        let zoom_val = zoom_val * factor;
        let (padding, h_gap, v_gap) = (padding * factor, h_gap * factor, v_gap * factor);
        let canvas_width = (layer_widths.iter().copied().fold(0.0f32, f32::max) + padding * 2.0)
            .max(available_size.x);
        let mut node_pos: HashMap<NodeIndex, egui::Pos2> = HashMap::new();
        let mut current_y = padding;

        for (i, layer) in layers.iter().enumerate() {
            let start_x = padding + (canvas_width - padding * 2.0 - layer_widths[i]) / 2.0;
            let mut current_x = start_x;
            for &node_idx in layer {
                node_pos.insert(node_idx, egui::pos2(current_x, current_y));
                current_x += node_sizes[&node_idx].x + h_gap;
            }
            current_y += layer_heights[i] + v_gap;
        }

        let canvas_height = bounds.y * factor;

        // --- Rendering ---
        let mut scroll = egui::ScrollArea::both();
        if fit {
            scroll = scroll.scroll_offset(egui::Vec2::ZERO);
        }
        scroll.show(ui, |ui| {
            let (canvas_rect, response) = ui.allocate_exact_size(
                egui::vec2(canvas_width, canvas_height),
                egui::Sense::hover(),
            );
            let origin = canvas_rect.min.to_vec2();
            let painter = ui.painter_at(canvas_rect);

            // Handle zoom shortcut
            if response.hovered() {
                let scroll = ui.input(|i| i.smooth_scroll_delta.y);
                if ui.input(|i| i.modifiers.command) && scroll != 0.0 {
                    *zoom = (*zoom + scroll * 0.002).clamp(0.3, 3.0);
                }
            }

            let mut node_rects = HashMap::new();
            let mut selected_node = None;
            for node_idx in self.graph.node_indices() {
                let pos = node_pos[&node_idx] + origin;
                let size = node_sizes[&node_idx];
                let rect = egui::Rect::from_min_size(pos, size);
                node_rects.insert(node_idx, rect);

                let node_data = &self.graph[node_idx];
                if node_data.address == current_addr
                    || node_data.lines.iter().any(|line| matches!(line, GraphLine::Instruction { address, .. } if *address == current_addr))
                {
                    selected_node = Some(node_idx);
                }
            }

            let mouse_pos = ui
                .input(|input| input.pointer.hover_pos())
                .filter(|pos| response.contains_pointer() && ui.clip_rect().contains(*pos));
            let hovered_node = mouse_pos.and_then(|mp| {
                node_rects
                    .iter()
                    .find(|(_, r)| r.contains(mp))
                    .map(|(n, _)| *n)
            });

            // Active node for highlighting: hovered takes priority, then selected
            let active_node = hovered_node.or(selected_node);

            let mut highlight_nodes = HashSet::new();
            if let Some(hn) = active_node {
                highlight_nodes.insert(hn);
                for succ in self.graph.neighbors(hn) {
                    highlight_nodes.insert(succ);
                }
                for pred in self
                    .graph
                    .neighbors_directed(hn, petgraph::Direction::Incoming)
                {
                    highlight_nodes.insert(pred);
                }
            }

            // Pre-compute per-node outgoing/incoming port positions so edges
            // don't all depart/arrive at the center.
            let margin = 20.0 * zoom_val;

            // Collect outgoing edges per source, sorted by target x-position
            let mut outgoing: HashMap<NodeIndex, Vec<(NodeIndex, petgraph::graph::EdgeIndex)>> =
                HashMap::new();
            let mut incoming: HashMap<NodeIndex, Vec<(NodeIndex, petgraph::graph::EdgeIndex)>> =
                HashMap::new();
            for edge in self.graph.edge_references() {
                outgoing
                    .entry(edge.source())
                    .or_default()
                    .push((edge.target(), edge.id()));
                incoming
                    .entry(edge.target())
                    .or_default()
                    .push((edge.source(), edge.id()));
            }

            // Sort outgoing by target center-x, incoming by source center-x
            for targets in outgoing.values_mut() {
                targets.sort_by(|a, b| {
                    let ax = node_rects[&a.0].center().x;
                    let bx = node_rects[&b.0].center().x;
                    ax.partial_cmp(&bx).unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            for sources in incoming.values_mut() {
                sources.sort_by(|a, b| {
                    let ax = node_rects[&a.0].center().x;
                    let bx = node_rects[&b.0].center().x;
                    ax.partial_cmp(&bx).unwrap_or(std::cmp::Ordering::Equal)
                });
            }

            // Build port-position map: edge_id -> (from_pos, to_pos)
            let mut port_positions: HashMap<petgraph::graph::EdgeIndex, (egui::Pos2, egui::Pos2)> =
                HashMap::new();

            // Assign outgoing (bottom) ports
            let mut out_port_x: HashMap<(NodeIndex, petgraph::graph::EdgeIndex), f32> =
                HashMap::new();
            for (&node, targets) in &outgoing {
                let rect = node_rects[&node];
                let usable = rect.width() - 2.0 * margin;
                let count = targets.len();
                for (i, &(_, edge_id)) in targets.iter().enumerate() {
                    let x = if count == 1 {
                        rect.center().x
                    } else {
                        rect.min.x + margin + usable * (i as f32) / (count as f32 - 1.0)
                    };
                    out_port_x.insert((node, edge_id), x);
                }
            }

            // Assign incoming (top) ports
            let mut in_port_x: HashMap<(NodeIndex, petgraph::graph::EdgeIndex), f32> =
                HashMap::new();
            for (&node, sources) in &incoming {
                let rect = node_rects[&node];
                let usable = rect.width() - 2.0 * margin;
                let count = sources.len();
                for (i, &(_, edge_id)) in sources.iter().enumerate() {
                    let x = if count == 1 {
                        rect.center().x
                    } else {
                        rect.min.x + margin + usable * (i as f32) / (count as f32 - 1.0)
                    };
                    in_port_x.insert((node, edge_id), x);
                }
            }

            // Build final port positions
            for edge in self.graph.edge_references() {
                let src = edge.source();
                let tgt = edge.target();
                let eid = edge.id();
                let src_rect = node_rects[&src];
                let tgt_rect = node_rects[&tgt];

                let from_x = out_port_x
                    .get(&(src, eid))
                    .copied()
                    .unwrap_or(src_rect.center().x);
                let to_x = in_port_x
                    .get(&(tgt, eid))
                    .copied()
                    .unwrap_or(tgt_rect.center().x);

                let from = egui::pos2(from_x, src_rect.max.y);
                let to = egui::pos2(to_x, tgt_rect.min.y);
                port_positions.insert(eid, (from, to));
            }

            // Draw Edges
            for edge in self.graph.edge_references() {
                let src = edge.source();
                let tgt = edge.target();
                let weight = edge.weight();

                let is_highlighted =
                    active_node.is_none() || active_node == Some(src) || active_node == Some(tgt);
                let alpha = if is_highlighted { 255 } else { 40 };
                let color = egui::Color32::from_rgba_premultiplied(
                    weight.color.r(),
                    weight.color.g(),
                    weight.color.b(),
                    alpha,
                );

                let stroke = egui::Stroke::new(1.5 * zoom_val, color);
                let arrow_size = 6.0 * zoom_val;

                if weight.is_back_edge {
                    // Route back edge around nodes via the side
                    let src_rect = node_rects[&src];
                    let tgt_rect = node_rects[&tgt];
                    let canvas_cx = canvas_rect.center().x;

                    // Choose side: go right if source is left of center, else left
                    let go_right = src_rect.center().x < canvas_cx;
                    let offset = 30.0 * zoom_val;

                    let from = if go_right {
                        egui::pos2(src_rect.max.x, src_rect.center().y)
                    } else {
                        egui::pos2(src_rect.min.x, src_rect.center().y)
                    };
                    let to = if go_right {
                        egui::pos2(tgt_rect.max.x, tgt_rect.center().y)
                    } else {
                        egui::pos2(tgt_rect.min.x, tgt_rect.center().y)
                    };

                    let ctrl_x = if go_right {
                        src_rect.max.x.max(tgt_rect.max.x) + offset
                    } else {
                        src_rect.min.x.min(tgt_rect.min.x) - offset
                    };
                    let ctrl1 = egui::pos2(ctrl_x, from.y);
                    let ctrl2 = egui::pos2(ctrl_x, to.y);

                    let bezier = egui::epaint::CubicBezierShape::from_points_stroke(
                        [from, ctrl1, ctrl2, to],
                        false,
                        egui::Color32::TRANSPARENT,
                        stroke,
                    );
                    painter.add(bezier);

                    // Sideways arrowhead pointing inward
                    let dir_x = if go_right { -1.0 } else { 1.0 };
                    painter.line_segment(
                        [to, to + egui::vec2(dir_x * arrow_size, -arrow_size * 0.5)],
                        stroke,
                    );
                    painter.line_segment(
                        [to, to + egui::vec2(dir_x * arrow_size, arrow_size * 0.5)],
                        stroke,
                    );
                } else {
                    let (from, to) = port_positions[&edge.id()];

                    let mid_y = (from.y + to.y) / 2.0;
                    let ctrl1 = egui::pos2(from.x, mid_y);
                    let ctrl2 = egui::pos2(to.x, mid_y);
                    let bezier = egui::epaint::CubicBezierShape::from_points_stroke(
                        [from, ctrl1, ctrl2, to],
                        false,
                        egui::Color32::TRANSPARENT,
                        stroke,
                    );
                    painter.add(bezier);

                    // Downward arrowhead
                    painter.line_segment(
                        [to, to + egui::vec2(-arrow_size * 0.5, -arrow_size)],
                        stroke,
                    );
                    painter
                        .line_segment([to, to + egui::vec2(arrow_size * 0.5, -arrow_size)], stroke);

                    // Branch label at midpoint
                    if options.show_edge_labels
                        && let Some(ref label) = weight.label
                    {
                        let mid = egui::pos2(
                            (from.x + to.x) / 2.0 + 6.0 * zoom_val,
                            (from.y + to.y) / 2.0,
                        );
                        painter.text(
                            mid,
                            egui::Align2::LEFT_CENTER,
                            label,
                            egui::FontId::monospace(10.0 * zoom_val),
                            color,
                        );
                    }
                }
            }

            // Draw Nodes
            for node_idx in self.graph.node_indices() {
                let rect = node_rects[&node_idx];
                let node = &self.graph[node_idx];

                let selected = Some(node_idx) == selected_node;
                // Keep the selected row legible while inspecting another path.
                let is_dimmed =
                    !selected && active_node.is_some() && !highlight_nodes.contains(&node_idx);
                let bg_color = if is_dimmed {
                    let c = syntax.block_bg;
                    egui::Color32::from_rgba_premultiplied(c.r(), c.g(), c.b(), 100)
                } else {
                    syntax.block_bg
                };

                let border = if selected || Some(node_idx) == active_node {
                    egui::Stroke::new(2.0 * zoom_val, syntax.link)
                } else {
                    egui::Stroke::new(1.0 * zoom_val, syntax.block_border)
                };

                painter.rect_filled(rect, 4.0, bg_color);
                painter.rect_stroke(rect, 4.0, border, egui::StrokeKind::Outside);

                let node_resp = ui
                    .interact(rect, ui.scope_id().with(node_idx), egui::Sense::click())
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if node_resp.clicked() {
                    selection = Some(GraphClick {
                        address: node.address,
                        follow: false,
                    });
                }

                painter.text(
                    rect.min + egui::vec2(4.0 * zoom_val, 4.0 * zoom_val),
                    egui::Align2::LEFT_TOP,
                    &node.title,
                    egui::FontId::monospace(12.0 * zoom_val),
                    syntax.link,
                );

                for (i, line) in node.lines.iter().enumerate() {
                    let row = egui::Rect::from_min_size(
                        rect.min + egui::vec2(2.0, 20.0 + i as f32 * 19.0) * zoom_val,
                        egui::vec2(rect.width() - 4.0 * zoom_val, 19.0 * zoom_val),
                    );
                    if let GraphLine::Instruction { address, .. } = *line {
                        let hovered = node_resp.hover_pos().is_some_and(|p| row.contains(p));
                        if node_resp.clicked()
                            && node_resp
                                .interact_pointer_pos()
                                .is_some_and(|p| row.contains(p))
                        {
                            selection = Some(GraphClick {
                                address,
                                // Two quick clicks on different rows share a block ID.
                                follow: address == current_addr && node_resp.double_clicked(),
                            });
                        }
                        if address == current_addr {
                            if self.reveal_selection && !fit {
                                // Keep the address visible even in a very wide block.
                                let clip = ui.clip_rect();
                                let mut target = row;
                                target.max.x =
                                    target.right().min(target.left() + clip.width() * 0.9);
                                if !clip.contains_rect(target) {
                                    ui.scroll_to_rect(target, Some(egui::Align::Center));
                                }
                            }
                            painter.rect_filled(row, 2.0, syntax.selection_bg);
                            painter.vline(
                                row.left() + zoom_val,
                                row.y_range(),
                                egui::Stroke::new(3.0 * zoom_val, syntax.link),
                            );
                        } else if hovered {
                            painter.rect_filled(row, 2.0, syntax.selection_bg.gamma_multiply(0.55));
                        }
                    }
                    if !painter.clip_rect().intersects(row) {
                        continue;
                    }
                    let job = line.job(egui::FontId::monospace(13.0 * zoom_val), syntax, current_addr, is_dimmed);
                    painter.galley(row.min + egui::vec2(4.0, 2.0) * zoom_val, painter.layout_job(job), syntax.text);
                }
            }

            // --- Minimap overlay ---
            if options.show_minimap
                && let Some(minimap_rect) = minimap_position(
                    canvas_rect.intersect(ui.clip_rect()),
                    node_rects.values().copied(),
                )
            {
                let minimap_origin = minimap_rect.min;
                let minimap_w = minimap_rect.width();
                let minimap_h = minimap_rect.height();

                // Semi-transparent background
                painter.rect_filled(
                    minimap_rect,
                    4.0,
                    egui::Color32::from_rgba_unmultiplied(0, 0, 0, 140),
                );
                painter.rect_stroke(
                    minimap_rect,
                    4.0,
                    egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(80, 80, 80)),
                    egui::StrokeKind::Outside,
                );

                if canvas_width > 0.0 && canvas_height > 0.0 {
                    let scale_x = minimap_w / canvas_width;
                    let scale_y = minimap_h / canvas_height;
                    let scale = scale_x.min(scale_y);

                    // Draw scaled-down node rectangles
                    for node_idx in self.graph.node_indices() {
                        let pos = node_pos[&node_idx];
                        let size = node_sizes[&node_idx];
                        let mini_rect = egui::Rect::from_min_size(
                            egui::pos2(
                                minimap_origin.x + pos.x * scale,
                                minimap_origin.y + pos.y * scale,
                            ),
                            egui::vec2((size.x * scale).max(2.0), (size.y * scale).max(1.0)),
                        );
                        let color = if Some(node_idx) == selected_node {
                            syntax.link
                        } else {
                            egui::Color32::from_rgb(100, 100, 100)
                        };
                        painter.rect_filled(mini_rect, 0.0, color);
                    }
                }
            }
        });

        selection
    }
}

/// Prefer the top right, but never paint the minimap over a basic block.
fn minimap_position(
    viewport: egui::Rect,
    nodes: impl Iterator<Item = egui::Rect> + Clone,
) -> Option<egui::Rect> {
    let area = viewport.shrink(8.0);
    let size = egui::vec2(120.0, 80.0);
    [
        egui::Align2::RIGHT_TOP,
        egui::Align2::RIGHT_BOTTOM,
        egui::Align2::LEFT_TOP,
        egui::Align2::LEFT_BOTTOM,
    ]
    .into_iter()
    .map(|anchor| anchor.align_size_within_rect(size, area))
    .find(|rect| {
        area.contains_rect(*rect) && !nodes.clone().any(|node| node.intersects(rect.expand(4.0)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimap_moves_or_yields_to_code() {
        let area = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(440.0, 250.0));
        let code = egui::Rect::from_min_size(egui::pos2(40.0, 30.0), egui::vec2(360.0, 90.0));
        let map = minimap_position(area, [code].into_iter()).unwrap();
        assert!(area.contains_rect(map) && !map.intersects(code));
        assert_eq!(minimap_position(area, [area].into_iter()), None);
    }
}
