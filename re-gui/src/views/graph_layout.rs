//! Layer a directed graph without treating an address decrease as a loop.
use super::graph_utils::{GraphEdge, GraphNode};
use eframe::egui::{Pos2, Rect, pos2};
use petgraph::Direction::Incoming;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::{DfsPostOrder, EdgeRef};
use std::collections::HashMap;

pub(super) struct Layers {
    pub rows: Vec<Vec<NodeIndex>>,
    pub level: Vec<usize>,
}

#[derive(Default, Clone, Copy)]
pub(super) struct Ports {
    pub from: Pos2,
    pub to: Pos2,
    pub side: Option<f32>,
}

impl Layers {
    pub fn new(graph: &DiGraph<GraphNode, GraphEdge>, entry: NodeIndex) -> Self {
        // Iterative DFS keeps long chains off the call stack. Reverse postorder
        // puts every forward predecessor before its join, even on unequal arms.
        let mut dfs = DfsPostOrder::new(graph, entry);
        let mut order = Vec::with_capacity(graph.node_count());
        for root in std::iter::once(entry).chain(graph.node_indices()) {
            dfs.move_to(root);
            while let Some(node) = dfs.next(graph) {
                order.push(node);
            }
            if order.len() == graph.node_count() {
                break;
            }
        }
        let mut level = vec![0; graph.node_count()];
        let mut visited = vec![false; graph.node_count()];
        for &node in order.iter().rev() {
            visited[node.index()] = true;
            for child in graph.neighbors(node) {
                if !visited[child.index()] {
                    level[child.index()] = level[child.index()].max(level[node.index()] + 1);
                }
            }
        }
        let mut rows = vec![Vec::new(); level.iter().copied().max().unwrap_or(0) + 1];
        for node in graph.node_indices() {
            rows[level[node.index()]].push(node);
        }

        // Keep children under their parents. Use address as a stable tiebreaker
        // for siblings, including call graph nodes built from unordered maps.
        let mut position = vec![0.0; graph.node_count()];
        for (i, row) in rows.iter_mut().enumerate() {
            row.sort_by_cached_key(|&node| {
                let mut sum = 0.0;
                let mut count = 0;
                for parent in graph.neighbors_directed(node, Incoming) {
                    if level[parent.index()] + 1 == i {
                        sum += position[parent.index()];
                        count += 1;
                    }
                }
                let center: f64 = sum / count.max(1) as f64;
                (center.to_bits(), graph[node].address)
            });
            for (slot, &node) in row.iter().enumerate() {
                position[node.index()] = slot as f64;
            }
        }
        Self { rows, level }
    }

    /// Sort ports by the first lane used by the edge. For a side route this
    /// keeps the branch on the outside of its siblings at both ends.
    pub fn ports(
        &self,
        graph: &DiGraph<GraphNode, GraphEdge>,
        nodes: &HashMap<NodeIndex, Rect>,
        canvas: Rect,
        zoom: f32,
    ) -> Vec<Ports> {
        let mut ports = vec![Ports::default(); graph.edge_count()];
        let mut outgoing = vec![Vec::new(); graph.node_count()];
        let mut incoming = vec![Vec::new(); graph.node_count()];
        for edge in graph.edge_references() {
            let from = edge.source();
            let to = edge.target();
            let i = edge.id().index();
            let a = nodes[&from].center().x;
            let b = nodes[&to].center().x;
            let src = self.level[from.index()];
            let dst = self.level[to.index()];
            if dst != src + 1 {
                let back = dst <= src;
                let mid = (a + b) * 0.5 - canvas.center().x;
                let left = if mid.abs() < zoom { !back } else { mid < 0.0 };
                let inset = if back { 6.0 } else { 15.0 } * zoom;
                ports[i].side = Some(if left {
                    canvas.left() + inset
                } else {
                    canvas.right() - inset
                });
            }
            outgoing[from.index()].push((ports[i].side.unwrap_or(b), i));
            incoming[to.index()].push((ports[i].side.unwrap_or(a), i));
        }
        let margin = 20.0 * zoom;
        for (groups, source) in [(outgoing, true), (incoming, false)] {
            for (index, mut edges) in groups.into_iter().enumerate() {
                let rect = nodes[&NodeIndex::new(index)];
                edges.sort_by(|a, b| a.0.total_cmp(&b.0));
                for (i, &(_, edge)) in edges.iter().enumerate() {
                    let x = if edges.len() == 1 {
                        rect.center().x
                    } else {
                        rect.left()
                            + margin
                            + (rect.width() - 2.0 * margin) * i as f32 / (edges.len() - 1) as f32
                    };
                    if source {
                        ports[edge].from = pos2(x, rect.bottom());
                    } else {
                        ports[edge].to = pos2(x, rect.top());
                    }
                }
            }
        }
        ports
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::Color32;

    fn graph(addresses: &[u64], edges: &[(usize, usize)]) -> DiGraph<GraphNode, GraphEdge> {
        let mut graph = DiGraph::new();
        for &address in addresses {
            graph.add_node(GraphNode {
                address,
                lines: vec![],
                title: String::new(),
            });
        }
        for &(from, to) in edges {
            graph.add_edge(
                NodeIndex::new(from),
                NodeIndex::new(to),
                GraphEdge {
                    color: Color32::WHITE,
                    label: None,
                },
            );
        }
        graph
    }

    #[test]
    fn joins_follow_the_longest_arm_even_at_a_lower_address() {
        let g = graph(
            &[30, 20, 40, 10, 50],
            &[(0, 1), (0, 3), (1, 2), (2, 3), (2, 1), (3, 3)],
        );
        let layers = Layers::new(&g, NodeIndex::new(0));
        assert_eq!(layers.level, [0, 1, 2, 3, 0]);
        assert_eq!(
            layers.rows.iter().map(Vec::len).sum::<usize>(),
            g.node_count()
        );
    }

    #[test]
    fn bypasses_and_loop_edges_use_outer_ports_and_separate_lanes() {
        let g = graph(&[1, 2, 3, 4], &[(0, 1), (0, 3), (1, 2), (2, 1), (2, 3)]);
        let layers = Layers::new(&g, NodeIndex::new(0));
        let canvas = Rect::from_min_max(pos2(0.0, 0.0), pos2(300.0, 500.0));
        let nodes = g
            .node_indices()
            .map(|n| {
                let top = 30.0 + n.index() as f32 * 120.0;
                (
                    n,
                    Rect::from_min_max(pos2(30.0, top), pos2(270.0, top + 60.0)),
                )
            })
            .collect();
        let ports = layers.ports(&g, &nodes, canvas, 1.0);
        assert!(ports[1].side.unwrap() < 30.0 && ports[3].side.unwrap() > 270.0);
        assert!(ports[1].from.x < ports[0].from.x);
        assert!(ports[3].from.x > ports[4].from.x);
        assert!(ports[3].to.x > ports[0].to.x);
    }

    #[test]
    fn children_follow_parent_order_and_callers_precede_the_root() {
        let g = graph(
            &[20, 10, 30, 50, 40, 5],
            &[(0, 1), (0, 2), (1, 3), (2, 4), (5, 0)],
        );
        let layers = Layers::new(&g, NodeIndex::new(0));
        assert_eq!(layers.level, [1, 2, 2, 3, 3, 0]);
        assert_eq!(layers.rows[3], [NodeIndex::new(3), NodeIndex::new(4)]);
    }
}
