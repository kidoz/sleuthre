//! Viewport state shared by the graph renderers. Coordinates are in egui points.
use eframe::egui::{self, Pos2, Rect, Vec2, vec2};
use std::collections::HashSet;

#[derive(Default, Clone, Copy)]
pub(super) enum ViewAction {
    #[default]
    None,
    Zoom(f32),
    Fit,
    Reset,
}

/// Pan is relative to the top center of the viewport, so resizing keeps the
/// graph horizontally centered without introducing a second scroll offset.
pub(crate) struct GraphView {
    pub(crate) zoom: f32,
    pan: Vec2,
    pub(super) collapsed: HashSet<u64>,
    root: Option<u64>,
    map_drag: Option<Rect>,
}

impl Default for GraphView {
    fn default() -> Self {
        Self {
            zoom: 1.0,
            pan: Vec2::ZERO,
            collapsed: HashSet::new(),
            root: None,
            map_drag: None,
        }
    }
}

impl GraphView {
    pub(super) fn set_root(&mut self, root: u64) {
        if self.root != Some(root) {
            *self = Self {
                zoom: self.zoom,
                root: Some(root),
                ..Default::default()
            };
        }
    }

    fn zoom_at(&mut self, anchor: Vec2, zoom: f32) {
        let next = zoom.clamp(0.3, 3.0);
        self.pan = anchor - (anchor - self.pan) * (next / self.zoom);
        self.zoom = next;
    }

    pub(super) fn canvas(&self, viewport: Rect, bounds: Vec2) -> Rect {
        let size = bounds * self.zoom;
        Rect::from_min_size(
            viewport.center_top() + self.pan - vec2(size.x * 0.5, 0.0),
            size,
        )
    }

    pub(super) fn navigate(&mut self, response: &egui::Response, bounds: Vec2, action: ViewAction) {
        let old_zoom = self.zoom;
        let viewport = response.rect;
        let center = viewport.center() - viewport.center_top();
        match action {
            ViewAction::Fit => {
                let ratio = (viewport.size() - Vec2::splat(4.0)) / bounds;
                self.zoom = ratio.x.min(ratio.y).clamp(0.3, 3.0);
                self.pan = vec2(
                    0.0,
                    ((viewport.height() - bounds.y * self.zoom) * 0.5).max(0.0),
                );
            }
            ViewAction::Reset => {
                self.pan = Vec2::ZERO;
                self.zoom = 1.0;
            }
            ViewAction::Zoom(delta) => self.zoom_at(center, self.zoom + delta),
            ViewAction::None => {}
        }

        if response.dragged() {
            self.pan += response.drag_delta();
            response.ctx.set_cursor_icon(egui::CursorIcon::Grabbing);
        } else if response.contains_pointer()
            && let Some(pointer) = response.ctx.pointer_hover_pos()
        {
            response.ctx.set_cursor_icon(egui::CursorIcon::Grab);
            let (zoom, scroll, modifier) = response.ctx.input(|i| {
                (
                    i.zoom_delta(),
                    i.smooth_scroll_delta,
                    i.modifiers.command || i.modifiers.ctrl,
                )
            });
            let anchor = pointer - viewport.center_top();
            if zoom != 1.0 {
                self.zoom_at(anchor, self.zoom * zoom);
            } else if modifier && scroll.y != 0.0 {
                self.zoom_at(anchor, self.zoom * (scroll.y * 0.003).exp());
            } else {
                self.pan += scroll;
            }
        }
        if self.zoom != old_zoom {
            response.ctx.request_repaint();
        }
        // Keep some of the graph within reach even after a large drag.
        let canvas = self.canvas(viewport, bounds);
        let margin =
            (viewport.size().min(canvas.size()) * 0.5).min(Vec2::splat(30.0 * self.zoom + 16.0));
        self.pan += (viewport.min + margin - canvas.max).max(Vec2::ZERO)
            + (viewport.max - margin - canvas.min).min(Vec2::ZERO);
    }

    pub(super) fn reveal(&mut self, viewport: Rect, mut row: Rect) {
        row.max.x = row.right().min(row.left() + viewport.width() * 0.9);
        let safe = viewport.shrink(3.0);
        if row.left() < safe.left() || row.right() > safe.right() {
            self.pan.x += viewport.center().x - row.center().x;
        }
        if row.top() < safe.top() || row.bottom() > safe.bottom() {
            self.pan.y += viewport.center().y - row.center().y;
        }
    }

    pub(super) fn minimap(
        &mut self,
        ui: &mut egui::Ui,
        viewport: Rect,
        canvas: Rect,
        nodes: impl Iterator<Item = Rect> + Clone,
    ) -> Option<MapTransform> {
        // Pin the overview during a drag even when the graph moves underneath it.
        let rect = self
            .map_drag
            .or_else(|| minimap_position(viewport, nodes))?;
        let map = MapTransform::new(rect, canvas);
        let response = ui
            .interact(
                rect,
                ui.scope_id().with("graph_map"),
                egui::Sense::click_and_drag(),
            )
            .on_hover_cursor(egui::CursorIcon::Crosshair);
        self.map_drag = response.dragged().then_some(rect);
        if (response.clicked() || response.dragged())
            && let Some(pos) = response.interact_pointer_pos()
        {
            self.pan += viewport.center() - map.to_canvas(pos);
            ui.ctx().request_repaint();
        }
        Some(map)
    }
}

/// Both drawing and hit testing use the same centered, aspect-preserving map.
pub(super) struct MapTransform {
    pub rect: Rect,
    pub content: Rect,
    canvas: Rect,
    scale: f32,
}

impl MapTransform {
    fn new(rect: Rect, canvas: Rect) -> Self {
        let ratio = rect.shrink(7.0).size() / canvas.size();
        let scale = ratio.x.min(ratio.y);
        let content = Rect::from_center_size(rect.center(), canvas.size() * scale);
        Self {
            rect,
            content,
            canvas,
            scale,
        }
    }

    pub fn to_map(&self, p: Pos2) -> Pos2 {
        self.content.min + (p - self.canvas.min) * self.scale
    }

    fn to_canvas(&self, p: Pos2) -> Pos2 {
        self.canvas.min + (self.content.clamp(p) - self.content.min) / self.scale
    }

    pub fn project(&self, rect: Rect) -> Rect {
        Rect::from_min_max(self.to_map(rect.min), self.to_map(rect.max))
    }
}

/// Prefer the top right, but never paint the minimap over a basic block.
fn minimap_position(
    viewport: egui::Rect,
    nodes: impl Iterator<Item = egui::Rect> + Clone,
) -> Option<egui::Rect> {
    let area = viewport.shrink(8.0);
    let size = egui::vec2(136.0, 92.0);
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
    fn modified_wheel_zooms_at_pointer_and_reset_restores_the_view() {
        let ctx = egui::Context::default();
        let bounds = vec2(840.0, 620.0);
        let viewport = Rect::from_min_size(Pos2::ZERO, vec2(400.0, 300.0));
        let cursor = egui::pos2(123.0, 97.0);
        let mut view = GraphView::default();
        let mut render = |events, action| {
            let input = egui::RawInput {
                screen_rect: Some(viewport),
                events,
                ..Default::default()
            };
            ctx.run_ui(input, |ui| {
                let response = ui.interact(
                    viewport,
                    ui.scope_id().with("test_graph"),
                    egui::Sense::drag(),
                );
                view.navigate(&response, bounds, action);
            })
            .textures_delta
            .clear();
            view.canvas(viewport, bounds)
        };
        let before = render(vec![egui::Event::PointerMoved(cursor)], ViewAction::None);
        let zoomed = render(
            vec![egui::Event::MouseWheel {
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Wheel,
                unit: egui::MouseWheelUnit::Point,
                delta: vec2(0.0, 60.0),
                modifiers: egui::Modifiers::COMMAND,
            }],
            ViewAction::None,
        );
        assert!(zoomed.width() > before.width());
        let anchor = |rect: Rect| (cursor - rect.min) / rect.size();
        assert!((anchor(zoomed) - anchor(before)).length() < 0.001);
        assert_eq!(
            render(vec![egui::Event::PointerGone], ViewAction::Reset),
            before
        );
        let fitted = render(vec![], ViewAction::Fit);
        assert!(viewport.contains_rect(fitted));
        assert!(viewport.center().distance(fitted.center()) < 0.01);
    }

    #[test]
    fn minimap_moves_or_yields_to_code() {
        let area = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(440.0, 250.0));
        let code = egui::Rect::from_min_size(egui::pos2(40.0, 30.0), egui::vec2(360.0, 90.0));
        let map = minimap_position(area, [code].into_iter()).unwrap();
        assert!(area.contains_rect(map) && !map.intersects(code));
        assert_eq!(minimap_position(area, [area].into_iter()), None);
    }
}
