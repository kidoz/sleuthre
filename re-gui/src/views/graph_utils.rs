use super::graph_navigation::{GraphView, ViewAction};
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
        arch: re_core::arch::Architecture,
        mnemonic_color: egui::Color32,
        linked: bool,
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
                arch,
                mnemonic_color,
                linked,
            } => {
                append(
                    &format!("{address:08X}  "),
                    if *address == cursor {
                        syntax.link
                    } else {
                        syntax.address
                    },
                );
                append(&format!("{mnemonic:<7} "), *mnemonic_color);
                super::operands::append(operands, *arch, syntax, *linked, append);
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

impl GraphNode {
    fn foldable(&self) -> bool {
        matches!(self.lines.first(), Some(GraphLine::Instruction { .. }))
    }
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
        view: &mut GraphView,
        syntax: &crate::theme::SyntaxColors,
        current_addr: u64,
    ) -> Option<u64> {
        let action = ui.horizontal(|ui| Self::zoom_controls(ui, view.zoom)).inner;
        ui.separator();
        self.show_with_options(
            ui,
            view,
            syntax,
            current_addr,
            &crate::app::GraphOptions {
                layout_mode: crate::app::GraphLayoutMode::Hierarchical,
                show_edge_labels: true,
                show_minimap: true,
            },
            action,
        )
        .map(|click| click.address)
    }

    pub(super) fn zoom_controls(ui: &mut egui::Ui, zoom: f32) -> ViewAction {
        let mut action = ViewAction::None;
        if ui.button("−").on_hover_text("Zoom out").clicked() {
            action = ViewAction::Zoom(-0.1);
        }
        ui.label(format!("{:.0}%", zoom * 100.0)).on_hover_text(
            "Drag or scroll to pan. Pinch or hold Ctrl / Cmd and scroll to zoom at the pointer.",
        );
        if ui.button("+").on_hover_text("Zoom in").clicked() {
            action = ViewAction::Zoom(0.1);
        }
        if ui
            .button("Reset")
            .on_hover_text("Reset pan and zoom")
            .clicked()
        {
            action = ViewAction::Reset;
        }
        if ui
            .button("Fit")
            .on_hover_text("Fit graph to viewport")
            .clicked()
        {
            action = ViewAction::Fit;
        }
        action
    }

    pub(super) fn show_with_options(
        &self,
        ui: &mut egui::Ui,
        view: &mut GraphView,
        syntax: &crate::theme::SyntaxColors,
        current_addr: u64,
        options: &crate::app::GraphOptions,
        action: ViewAction,
    ) -> Option<GraphClick> {
        let mut selection = None;

        if self.graph.node_count() == 0 {
            ui.label("Empty graph.");
            return None;
        }

        let available_size = ui.available_size();
        if available_size.x < 1.0 || available_size.y < 1.0 {
            return None;
        }
        let selected_node = self.graph.node_indices().find(|&index| {
            let node = &self.graph[index];
            node.address == current_addr || node.lines.iter().any(|line| {
                matches!(line, GraphLine::Instruction { address, .. } if *address == current_addr)
            })
        });
        if self.reveal_selection
            && let Some(index) = selected_node
        {
            view.collapsed.remove(&self.graph[index].address);
        }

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
            let title_width = node.title.len() + if node.foldable() { 3 } else { 0 };
            let max_chars = title_width.max(
                node.lines
                    .iter()
                    .map(GraphLine::width_chars)
                    .max()
                    .unwrap_or(0),
            );
            let w = (max_chars as f32 * char_width + node_padding).max(min_node_width);
            let h = if view.collapsed.contains(&node.address) {
                24.0
            } else {
                node.lines.len() as f32 * 19.0 + 28.0
            };
            node_sizes.insert(node_idx, egui::vec2(w, h));
        }

        let h_gap = if is_compact { 20.0 } else { 40.0 };
        let v_gap = if is_compact { 30.0 } else { 60.0 };
        let padding = if is_compact { 15.0 } else { 30.0 };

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
        let canvas_width = bounds.x;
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

        ui.scope(|ui| {
            let (viewport, response) = ui.allocate_exact_size(available_size, egui::Sense::drag());
            ui.set_clip_rect(ui.clip_rect().intersect(viewport));
            view.navigate(&response, bounds, action);
            let zoom_val = view.zoom;
            if self.reveal_selection && !matches!(action, ViewAction::Fit)
                && let Some(index) = selected_node
            {
                let node = &self.graph[index];
                let line = node.lines.iter().position(|line| {
                    matches!(line, GraphLine::Instruction { address, .. } if *address == current_addr)
                });
                let pos = view.canvas(viewport, bounds).min + node_pos[&index].to_vec2() * zoom_val;
                let row = egui::Rect::from_min_size(
                    pos + egui::vec2(0.0, line.map_or(0.0, |i| 20.0 + 19.0 * i as f32)) * zoom_val,
                    egui::vec2(node_sizes[&index].x, 19.0) * zoom_val,
                );
                view.reveal(viewport, row);
            }
            let canvas_rect = view.canvas(viewport, bounds);
            let painter = ui.painter_at(viewport);
            let mut node_rects = HashMap::new();
            for node_idx in self.graph.node_indices() {
                let pos = canvas_rect.min + node_pos[&node_idx].to_vec2() * zoom_val;
                let size = node_sizes[&node_idx] * zoom_val;
                node_rects.insert(node_idx, egui::Rect::from_min_size(pos, size));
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

                if !viewport.intersects(rect) {
                    continue;
                }
                painter.rect_filled(rect, 4.0, bg_color);
                painter.rect_stroke(rect, 4.0, border, egui::StrokeKind::Outside);

                let node_resp = ui.interact(rect, ui.scope_id().with(node_idx), egui::Sense::click())
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                let folded = view.collapsed.contains(&node.address);
                let title_x = if node.foldable() { 22.0 } else { 4.0 };
                let fold_click = node.foldable() && fold_handle(&node_resp, &painter, syntax, folded, zoom_val);
                if fold_click {
                    if folded {
                        view.collapsed.remove(&node.address);
                    } else {
                        view.collapsed.insert(node.address);
                    }
                    ui.ctx().request_repaint();
                }
                if node_resp.clicked() && !fold_click {
                    selection = Some(GraphClick { address: node.address, follow: false });
                }

                painter.text(
                    rect.min + egui::vec2(title_x, 4.0) * zoom_val,
                    egui::Align2::LEFT_TOP,
                    &node.title,
                    egui::FontId::monospace(12.0 * zoom_val),
                    syntax.link,
                );
                if folded {
                    let count = match node.lines.len() { 1 => "1 line".to_owned(), n => format!("{n} lines") };
                    if rect.width() > (node.title.len() + count.len() + 6) as f32 * char_width * zoom_val {
                        painter.text(
                            rect.right_center() - egui::vec2(8.0 * zoom_val, 0.0),
                            egui::Align2::RIGHT_CENTER,
                            count,
                            egui::FontId::monospace(11.0 * zoom_val),
                            syntax.text_dim,
                        );
                    }
                    continue;
                }

                for (i, line) in node.lines.iter().enumerate() {
                    let row = egui::Rect::from_min_size(
                        rect.min + egui::vec2(2.0, 20.0 + i as f32 * 19.0) * zoom_val,
                        egui::vec2(rect.width() - 4.0 * zoom_val, 19.0 * zoom_val),
                    );
                    if !painter.clip_rect().intersects(row) {
                        continue;
                    }
                    if let GraphLine::Instruction { address, .. } = *line {
                        let hovered = node_resp.hover_pos().is_some_and(|p| row.contains(p));
                        if node_resp.clicked() && !fold_click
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
                    let job = line.job(egui::FontId::monospace(13.0 * zoom_val), syntax, current_addr, is_dimmed);
                    painter.galley(row.min + egui::vec2(4.0, 2.0) * zoom_val, painter.layout_job(job), syntax.text);
                }
            }

            if options.show_minimap
                && let Some(map) = view.minimap(ui, viewport, canvas_rect, node_rects.values().copied())
            {
                painter.rect_filled(map.rect, 5.0, ui.visuals().extreme_bg_color);
                painter.rect_stroke(map.rect, 5.0, egui::Stroke::new(1.0, syntax.block_border), egui::StrokeKind::Inside);
                let mini = painter.with_clip_rect(map.rect.shrink(2.0));
                for edge in self.graph.edge_references() {
                    mini.line_segment([
                        map.to_map(node_rects[&edge.source()].center_bottom()),
                        map.to_map(node_rects[&edge.target()].center_top()),
                    ], egui::Stroke::new(1.0, edge.weight().color));
                }
                for (&index, &rect) in &node_rects {
                    let block = map.project(rect);
                    let color = if Some(index) == selected_node { syntax.link } else { syntax.text_dim };
                    mini.rect_filled(egui::Rect::from_center_size(block.center(), block.size().max(egui::Vec2::splat(2.0))), 1.0, color);
                }
                let visible = map.project(viewport).intersect(map.content);
                mini.rect_filled(visible, 2.0, syntax.link.gamma_multiply(0.12));
                mini.rect_stroke(visible, 2.0, egui::Stroke::new(1.25, syntax.link), egui::StrokeKind::Inside);
            }
        });

        selection
    }
}

/// Keep the fold target in the header, separate from instruction hit testing.
fn fold_handle(
    response: &egui::Response,
    painter: &egui::Painter,
    syntax: &crate::theme::SyntaxColors,
    folded: bool,
    zoom: f32,
) -> bool {
    let size = 20.0 * zoom;
    let handle = egui::Rect::from_min_size(response.rect.min, egui::Vec2::splat(size));
    if response.hover_pos().is_some_and(|p| handle.contains(p)) {
        painter.rect_filled(handle, 3.0, syntax.selection_bg);
        response.clone().on_hover_text(if folded {
            "Expand block"
        } else {
            "Collapse block"
        });
    }
    let dir = if folded { egui::Vec2::X } else { egui::Vec2::Y };
    let r = size * 0.19;
    let tip = handle.center() + dir * (r * 0.5);
    let base = tip - dir * r;
    painter.add(egui::Shape::line(
        vec![base + dir.rot90() * r, tip, base - dir.rot90() * r],
        egui::Stroke::new((1.6 * zoom).max(1.0), syntax.link),
    ));
    response.clicked()
        && response
            .interact_pointer_pos()
            .is_some_and(|p| handle.contains(p))
}
