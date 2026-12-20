//! Draw the saved pane tree without installing it or rendering any views.
use eframe::egui::{self, Color32, Rect};

use super::{Arrangement, Pane, window_rect};
use crate::app::SleuthreApp;
use crate::theme::SyntaxColors;

impl SleuthreApp {
    pub(super) fn layout_preview_beside_menu(&self, ui: &egui::Ui, name: &str, row: Rect) {
        let screen = ui.ctx().content_rect();
        let menu = ui.min_rect().expand(12.0);
        let right = screen.right() - menu.right();
        let left = menu.left() - screen.left();
        let (origin, space) = if right >= 300.0 || right >= left && right >= 170.0 {
            (egui::pos2(menu.right(), row.top()), right)
        } else if left >= 170.0 {
            (egui::pos2(menu.left() - left.min(352.0), row.top()), left)
        } else if screen.bottom() - menu.bottom() >= 190.0 {
            (menu.left_bottom(), screen.width())
        } else {
            // Keep the menu usable when the screen cannot fit both surfaces.
            return;
        };
        egui::Area::new(ui.scope_id().with("layout_preview"))
            .order(egui::Order::Tooltip)
            .interactable(false)
            .fixed_pos(origin)
            .show(ui.ctx(), |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_width((space.min(352.0) - 16.0).max(1.0));
                    self.show_layout_preview(ui, name);
                });
            });
    }

    pub(crate) fn show_layout_preview(&self, ui: &mut egui::Ui, name: &str) {
        let screen = ui.ctx().content_rect();
        let layouts = &self.workspace.layouts;
        ui.add(
            egui::Label::new(egui::RichText::new(format!("Preview · {name}")).strong()).truncate(),
        );
        // Closing the final tab deliberately leaves the last nonempty
        // arrangement on disk. Selecting the active layout won't reopen it.
        if name == layouts.active && self.dock_state.iter_all_tabs().next().is_none() {
            ui.weak("No open views");
            return;
        }
        let preset;
        let layout = match layouts.saved.get(name) {
            Some(layout) => layout,
            None => {
                preset = Arrangement::for_screen(name, screen);
                &preset
            }
        };
        let height = (screen.height() - 300.0).clamp(54.0, 124.0);
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), height),
            egui::Sense::hover(),
        );
        let painter = ui.painter_at(rect);
        let mut preview = Preview {
            layout,
            painter: &painter,
            colors: &self.syntax,
            panes: 0,
            tabs: 0,
        };
        if let Some(main) = &layout.main {
            preview.paint(main, rect);
        } else {
            painter.rect_filled(rect, 3.0, self.syntax.status_bar_bg);
        }
        for window in &layout.windows {
            let frame = window_rect(window.bounds, screen);
            let scaled = egui::emath::RectTransform::from_to(screen, rect).transform_rect(frame);
            painter.rect_filled(scaled.expand(2.0), 4.0, self.syntax.status_bar_bg);
            preview.paint(&window.pane, scaled);
        }
        let count = |n, noun| format!("{n} {noun}{}", if n == 1 { "" } else { "s" });
        let mut details = vec![count(preview.panes, "pane"), count(preview.tabs, "tab")];
        if !layout.windows.is_empty() {
            details.push(format!("{} floating", layout.windows.len()));
        }
        if !layout.pinned.is_empty() {
            details.push(format!("{} pinned", layout.pinned.len()));
        }
        if layout.inspector {
            details.push("Inspector".into());
        }
        if layout.output {
            details.push("Output".into());
        }
        ui.add(
            egui::Label::new(
                egui::RichText::new(details.join("  ·  "))
                    .color(self.syntax.text_dim)
                    .size(12.0),
            )
            .truncate(),
        );
    }
}

struct Preview<'a> {
    layout: &'a Arrangement,
    painter: &'a egui::Painter,
    colors: &'a SyntaxColors,
    panes: usize,
    tabs: usize,
}

impl Preview<'_> {
    fn paint(&mut self, pane: &Pane, rect: Rect) {
        match pane {
            Pane::Split {
                horizontal,
                fraction,
                children,
            } => {
                let (a, b) = if *horizontal {
                    rect.split_left_right_at_fraction(*fraction)
                } else {
                    rect.split_top_bottom_at_fraction(*fraction)
                };
                self.paint(&children[0], a);
                self.paint(&children[1], b);
            }
            Pane::Tabs { tabs, active } => {
                self.panes += 1;
                self.tabs += tabs.len();
                // Rebuilding a layout selects the focused tab in its group.
                let focused = tabs.contains(&self.layout.focused);
                let tab = if focused {
                    self.layout.focused
                } else {
                    tabs[*active]
                };
                let rect = rect.shrink(1.5);
                if !rect.is_positive() {
                    return;
                }
                let colors = self.colors;
                let (background, border, text) = if focused {
                    (
                        colors.block_bg.lerp_to_gamma(colors.link, 0.13),
                        colors.link,
                        colors.link,
                    )
                } else {
                    (colors.block_bg, colors.block_border, colors.text)
                };
                self.painter.rect(
                    rect,
                    4.0,
                    background,
                    (if focused { 1.5 } else { 1.0 }, border),
                    egui::StrokeKind::Inside,
                );
                let label = |tab| {
                    if self.layout.pinned.contains(&tab) {
                        format!("📌 {tab}")
                    } else {
                        format!("{tab}")
                    }
                };
                let secondary = tabs.len() > 1 && rect.height() >= 44.0;
                let y = if secondary { -8.0 } else { 0.0 };
                self.line(rect, label(tab), y, 13.0, text);
                if secondary {
                    let others = tabs
                        .iter()
                        .filter(|&&t| t != tab)
                        .map(|&t| label(t))
                        .collect::<Vec<_>>();
                    self.line(rect, others.join(" · "), 9.0, 11.5, colors.text_dim);
                }
            }
        }
    }

    fn line(&self, rect: Rect, label: String, y: f32, size: f32, color: Color32) {
        if rect.width() < 30.0 || rect.height() < 18.0 {
            return;
        }
        let mut job = egui::text::LayoutJob::simple_singleline(
            label,
            egui::FontId::proportional(size),
            color,
        );
        job.wrap.max_width = rect.width() - 10.0;
        job.wrap.max_rows = 1;
        job.wrap.break_anywhere = true;
        let galley = self.painter.layout_job(job);
        let pos = rect.center() + egui::vec2(0.0, y) - galley.size() * 0.5;
        self.painter.with_clip_rect(rect).galley(pos, galley, color);
    }
}
