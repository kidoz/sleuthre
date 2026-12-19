use super::graph_navigation::{GraphView, ViewAction};
use eframe::egui;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use std::collections::{HashMap, HashSet};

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
    pub label: Option<&'static str>,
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
        let percent = if zoom < 0.01 {
            "<1%".into()
        } else {
            format!("{:.0}%", zoom * 100.0)
        };
        ui.add_sized([40.0, 18.0], egui::Label::new(percent)).on_hover_text(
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
            .on_hover_text(
                "Show the entire graph. In the block overview, click a block to read it at 100%.",
            )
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

        let layout = super::graph_layout::Layers::new(&self.graph, entry);
        let layers = &layout.rows;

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
        let v_gap = if is_compact { 42.0 } else { 64.0 };
        let padding = if is_compact { 24.0 } else { 32.0 };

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
            view.navigate(&response, bounds, action, ui.style().animation_time);
            if view.overview() && self.reveal_selection && !matches!(action, ViewAction::Fit)
                && let Some(index) = selected_node
            {
                let pos = view.canvas(viewport, bounds).min + node_pos[&index].to_vec2() * view.zoom;
                view.read_block(viewport, egui::Rect::from_min_size(pos, node_sizes[&index] * view.zoom));
                ui.ctx().request_repaint();
            }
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

            let labels_visible = options.show_edge_labels && !view.overview();
            let ports = layout.ports(&self.graph, &node_rects, canvas_rect, zoom_val);
            let mut routes = Vec::new();
            for edge in self.graph.edge_references() {
                let src = edge.source();
                let tgt = edge.target();
                let port = ports[edge.id().index()];
                let level = layout.level[src.index()];
                let bottom = node_rects[&src].top() + layer_heights[level] * zoom_val;
                let back = layout.level[tgt.index()] <= level;
                let color = if back { syntax.edge_back } else { edge.weight().color };
                let active = active_node == Some(src) || active_node == Some(tgt);
                let dimmed = active_node.is_some() && !active;
                let stroke = egui::Stroke::new(
                    (if active { 2.2 * zoom_val } else { 1.4 * zoom_val }).max(0.9),
                    if dimmed { color.gamma_multiply(0.5) } else { color },
                );
                let start = if port.side.is_none() && labels_visible && edge.weight().label.is_some() {
                    bottom.max(port.from.y + 21.0 * zoom_val)
                } else { bottom };
                let route = EdgeRoute::new(port.from, port.to, start, port.side, zoom_val);
                route.paint(&painter, stroke, zoom_val);
                if options.show_minimap {
                    routes.push((route, color));
                }
            }

            if labels_visible {
                for edge in self.graph.edge_references() {
                    let Some(label) = edge.weight().label else { continue };
                    let from = ports[edge.id().index()].from;
                    let center = from + egui::vec2(0.0, 13.0 * zoom_val);
                    let radius = 8.5 * zoom_val;
                    if !viewport.expand(radius).contains(center) { continue; }
                    let target = self.graph[edge.target()].address;
                    let description = if label == "T" { "Taken" } else { "Fallthrough" };
                    let hit = ui.interact(
                        egui::Rect::from_center_size(center, egui::Vec2::splat(2.0 * radius)),
                        ui.scope_id().with(("branch", edge.id())),
                        egui::Sense::click(),
                    ).on_hover_cursor(egui::CursorIcon::PointingHand)
                     .on_hover_text(format!("{description} · Select block {target:08X}"));
                    hit.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, format!("{description} {target:08X}")));
                    if hit.clicked() {
                        selection = Some(GraphClick { address: target, follow: false });
                    }
                    let color = edge.weight().color;
                    painter.circle_filled(center, radius, if hit.hovered() { syntax.selection_bg } else { syntax.block_bg });
                    painter.circle_stroke(center, radius, egui::Stroke::new(1.5 * zoom_val, color));
                    painter.text(center, egui::Align2::CENTER_CENTER, label, egui::FontId::monospace(12.0 * zoom_val), syntax.text);
                }
            }

            // Draw Nodes
            let mut read_block = None;
            for node_idx in self.graph.node_indices() {
                let rect = node_rects[&node_idx];
                let node = &self.graph[node_idx];

                let selected = Some(node_idx) == selected_node;
                // Keep the selected row legible while inspecting another path.
                let is_dimmed =
                    !selected && active_node.is_some() && !highlight_nodes.contains(&node_idx);
                let bg_color = if selected && view.overview() {
                    syntax.link
                } else {
                    syntax.block_bg
                };

                let border = if selected || Some(node_idx) == active_node {
                    egui::Stroke::new((2.0 * zoom_val).max(1.2), syntax.link)
                } else {
                    egui::Stroke::new(zoom_val.max(0.8), syntax.block_border)
                };

                if !viewport.intersects(rect) {
                    continue;
                }
                painter.rect_filled(rect, 4.0, bg_color);
                painter.rect_stroke(rect, 4.0, border, egui::StrokeKind::Outside);

                let node_resp = ui.interact(rect, ui.scope_id().with(node_idx), egui::Sense::click())
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if view.overview() {
                    if node_resp.clicked() {
                        read_block = Some(rect);
                    }
                    node_resp.on_hover_text(format!("{} · Click to zoom to 100%", node.title));
                    continue;
                }
                let folded = view.collapsed.contains(&node.address);
                if !folded {
                    let header = egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), 20.0 * zoom_val));
                    let tint = if selected { syntax.link } else { syntax.text_dim };
                    painter.rect_filled(header, 3.0, tint.gamma_multiply(if selected { 0.15 } else { 0.09 }));
                }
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
                && let Some(map) = view.minimap(ui, viewport, canvas_rect, node_rects.values().map(|r| {
                    let mut area = *r;
                    if labels_visible {
                        area.max.y += 22.0 * zoom_val;
                    }
                    area
                }))
            {
                painter.rect_filled(map.rect, 5.0, ui.visuals().extreme_bg_color);
                painter.rect_stroke(map.rect, 5.0, egui::Stroke::new(1.0, syntax.block_border), egui::StrokeKind::Inside);
                let mini = painter.with_clip_rect(map.rect.shrink(2.0));
                for (route, color) in routes {
                    let path = route.points.iter().map(|&p| map.to_map(p)).collect();
                    mini.add(egui::Shape::line(path, egui::Stroke::new(1.0, color)));
                }
                for (&index, &rect) in &node_rects {
                    let block = map.project(rect);
                    let color = if Some(index) == selected_node { syntax.link } else { syntax.text_dim };
                    mini.rect_filled(egui::Rect::from_center_size(block.center(), block.size().max(egui::Vec2::splat(2.0))), 1.0, color);
                }
                let visible = map.project(viewport).intersect(map.content);
                mini.rect_filled(visible, 2.0, syntax.link.gamma_multiply(0.12));
                if let Some(selected) = selected_node {
                    let center = map.to_map(node_rects[&selected].center());
                    mini.circle_filled(center, 3.0, syntax.link);
                    mini.circle_stroke(center, 3.5, egui::Stroke::new(1.0, syntax.block_bg));
                }
                mini.rect_stroke(visible, 2.0, egui::Stroke::new(1.25, syntax.link), egui::StrokeKind::Inside);
            }
            if let Some(rect) = read_block {
                view.read_block(viewport, rect);
                ui.ctx().request_repaint();
            }
        });

        selection
    }
}

/// The same waypoints drive the canvas and the overview. A side route
/// always enters from above, including the case of a one-block loop.
struct EdgeRoute {
    points: [egui::Pos2; 6],
    side: bool,
}

impl EdgeRoute {
    fn new(from: egui::Pos2, to: egui::Pos2, bottom: f32, side: Option<f32>, zoom: f32) -> Self {
        let start = egui::pos2(from.x, bottom);
        let points = if let Some(x) = side {
            let below = bottom + 26.0 * zoom;
            let above = to.y - 14.0 * zoom;
            [
                from,
                egui::pos2(from.x, below),
                egui::pos2(x, below),
                egui::pos2(x, above),
                egui::pos2(to.x, above),
                to,
            ]
        } else {
            let mid = (bottom + to.y) * 0.5;
            [
                from,
                start,
                egui::pos2(from.x, mid),
                egui::pos2(to.x, mid),
                to,
                to,
            ]
        };
        Self {
            points,
            side: side.is_some(),
        }
    }

    fn paint(&self, painter: &egui::Painter, stroke: egui::Stroke, zoom: f32) {
        let [from, a, b, c, d, to] = self.points;
        if !painter
            .clip_rect()
            .intersects(egui::Rect::from_points(&self.points).expand(8.0 * zoom))
        {
            return;
        }
        if self.side {
            painter.add(egui::Shape::line(self.points.to_vec(), stroke));
        } else {
            if from != a {
                painter.line_segment([from, a], stroke);
            }
            painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                [a, b, c, d],
                false,
                egui::Color32::TRANSPARENT,
                stroke,
            ));
        }
        if zoom >= 0.4 {
            painter.add(egui::Shape::convex_polygon(
                vec![
                    to,
                    to + egui::vec2(-4.5, -8.0) * zoom,
                    to + egui::vec2(4.5, -8.0) * zoom,
                ],
                stroke.color,
                egui::Stroke::NONE,
            ));
        }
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
