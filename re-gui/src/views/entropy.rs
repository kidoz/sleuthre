use eframe::egui;

use crate::app::SleuthreApp;
use re_core::analysis::entropy::{EntropySample, entropy_samples};
use re_core::analysis::pipeline::AnalysisCancellation;
use re_core::memory::MemoryMap;

const WINDOW: usize = 256;
const MAX_COLUMNS: usize = 4096;

/// The chart follows sample order. The navigation band follows virtual
/// addresses, so gaps in a sparse image must stay empty there.
pub(crate) struct EntropyPlot {
    pub(crate) count: usize,
    average: f64,
    maximum: f64,
    min_address: u64,
    max_address: u64,
    peaks: Vec<EntropySample>,
    navigation: Vec<Option<f32>>,
}

impl EntropyPlot {
    pub(crate) fn build(
        memory: &MemoryMap,
        cancellation: &AnalysisCancellation,
    ) -> re_core::Result<Self> {
        let count: usize = memory
            .segments
            .iter()
            .map(|s| s.data.len().div_ceil(WINDOW))
            .sum();
        let min_address = memory.segments.first().map_or(0, |s| s.start);
        let max_address = memory
            .segments
            .last()
            .map_or(0, |s| s.start.saturating_add(s.size));
        let span = u128::from(max_address.saturating_sub(min_address).max(1));
        let bins = count.min(MAX_COLUMNS);
        let mut peaks: Vec<EntropySample> = Vec::with_capacity(bins);
        let mut navigation: Vec<Option<f32>> = vec![None; MAX_COLUMNS];
        let mut sum = 0.;
        let mut maximum = 0_f64;
        for (i, sample) in entropy_samples(memory, WINDOW, WINDOW).enumerate() {
            if i % 256 == 0 && cancellation.is_cancelled() {
                return Err(re_core::Error::Analysis("Analysis cancelled".into()));
            }
            sum += sample.entropy;
            maximum = maximum.max(sample.entropy);
            let start = u128::from(sample.address.saturating_sub(min_address));
            let end = start + sample.size as u128;
            let left = start * MAX_COLUMNS as u128 / span;
            let right = (end * MAX_COLUMNS as u128).div_ceil(span);
            let norm = (sample.entropy as f32 / 8.).clamp(0., 1.);
            for cell in &mut navigation
                [left.min(MAX_COLUMNS as u128) as usize..right.min(MAX_COLUMNS as u128) as usize]
            {
                *cell = Some(cell.unwrap_or(0.).max(norm));
            }
            let bin = (i as u64 * bins as u64 / count as u64) as usize;
            if bin == peaks.len() {
                peaks.push(sample);
            } else if sample.entropy > peaks[bin].entropy {
                peaks[bin] = sample;
            }
        }
        Ok(Self {
            count,
            average: sum / count.max(1) as f64,
            maximum,
            min_address,
            max_address,
            peaks,
            navigation,
        })
    }

    /// Use the same representative for painting, tooltips and clicks.
    fn peak(&self, column: usize, columns: usize) -> &EntropySample {
        let start = column * self.peaks.len() / columns;
        let end = (column + 1) * self.peaks.len() / columns;
        let mut best = &self.peaks[start];
        for sample in &self.peaks[start + 1..end] {
            if sample.entropy > best.entropy {
                best = sample;
            }
        }
        best
    }

    pub(crate) fn navigation_columns(
        &self,
        width: f32,
    ) -> impl ExactSizeIterator<Item = Option<f32>> + '_ {
        let columns = (width as usize).clamp(1, MAX_COLUMNS);
        (0..columns).map(move |i| {
            self.navigation[i * MAX_COLUMNS / columns..(i + 1) * MAX_COLUMNS / columns]
                .iter()
                .flatten()
                .copied()
                .reduce(f32::max)
        })
    }
}

impl SleuthreApp {
    pub(crate) fn show_entropy(&mut self, ui: &mut egui::Ui) {
        let Some(ref entropy_map) = self.entropy_map else {
            ui.centered_and_justified(|ui| {
                ui.label("Load a binary to view entropy analysis.");
            });
            return;
        };

        if entropy_map.count == 0 {
            ui.label("No entropy data available.");
            return;
        }

        // Legend
        ui.horizontal_wrapped(|ui| {
            ui.label("Entropy: ");
            let legend = [
                ("Low (data/padding)", egui::Color32::from_rgb(50, 80, 180)),
                ("Medium (code)", egui::Color32::from_rgb(50, 180, 80)),
                (
                    "High (packed/encrypted)",
                    egui::Color32::from_rgb(220, 60, 60),
                ),
            ];
            for (label, color) in legend {
                ui.label(egui::RichText::new("  ").background_color(color));
                ui.label(egui::RichText::new(label).size(10.0));
                ui.add_space(8.0);
            }
        });
        ui.separator();

        let total = entropy_map.count;
        let avail = ui.available_size();
        let bar_height = (avail.y - 60.0).max(100.0);

        // Summary stats
        let columns = (avail.x as usize).clamp(1, entropy_map.peaks.len());
        let mode = if columns < total {
            " | peak per column"
        } else {
            ""
        };
        ui.label(
            egui::RichText::new(format!(
                "{} samples | avg: {:.2} | max: {:.2} | range: {:08X}-{:08X}{mode}",
                total,
                entropy_map.average,
                entropy_map.maximum,
                entropy_map.min_address,
                entropy_map.max_address,
            ))
            .size(10.0)
            .color(egui::Color32::GRAY),
        );

        // Draw entropy bars
        let (response, painter) =
            ui.allocate_painter(egui::vec2(avail.x, bar_height), egui::Sense::click());
        let rect = response.rect;

        let bar_width = rect.width() / columns as f32;
        let sample_at = |x: f32| {
            let column = ((x - rect.left()) / bar_width) as usize;
            entropy_map.peak(column.min(columns - 1), columns)
        };

        for i in 0..columns {
            let sample = entropy_map.peak(i, columns);
            let x = rect.left() + i as f32 * bar_width;
            let norm = (sample.entropy as f32 / 8.0).clamp(0.0, 1.0);
            let height = norm * rect.height();
            let color = entropy_color(norm);

            let bar_rect = egui::Rect::from_min_max(
                egui::pos2(x, rect.bottom() - height),
                egui::pos2((x + bar_width).min(rect.right()), rect.bottom()),
            );
            painter.rect_filled(bar_rect, 0.0, color);
        }

        // Draw baseline
        painter.line_segment(
            [
                egui::pos2(rect.left(), rect.bottom()),
                egui::pos2(rect.right(), rect.bottom()),
            ],
            egui::Stroke::new(1.0_f32, egui::Color32::GRAY),
        );

        // Hover tooltip — collect data before any mutable borrow
        let mut hover_info = None;
        let mut click_addr = None;

        if response.hovered()
            && let Some(pos) = ui.input(|i| i.pointer.hover_pos())
        {
            let sample = sample_at(pos.x);
            let classification = if sample.entropy < 2.0 {
                "padding/data"
            } else if sample.entropy < 5.5 {
                "code/structured"
            } else if sample.entropy < 7.0 {
                "compressed/dense"
            } else {
                "encrypted/packed"
            };
            hover_info = Some(format!(
                "Address: {:08X}\nEntropy: {:.3}\nClass: {}",
                sample.address, sample.entropy, classification,
            ));
        }

        if response.clicked()
            && let Some(pos) = response.interact_pointer_pos()
        {
            click_addr = Some(sample_at(pos.x).address);
        }

        // Now render tooltip (no borrow on self.entropy_map needed)
        if let Some(info) = hover_info {
            response.on_hover_ui(|ui| {
                ui.label(info);
            });
        }

        // Handle click navigation (needs &mut self)
        if let Some(addr) = click_addr {
            self.jump_to(addr);
        }
    }
}

fn entropy_color(normalized: f32) -> egui::Color32 {
    if normalized < 0.35 {
        let t = normalized / 0.35;
        egui::Color32::from_rgb(
            (50.0 + t * 0.0) as u8,
            (80.0 + t * 100.0) as u8,
            (180.0 - t * 100.0) as u8,
        )
    } else if normalized < 0.7 {
        let t = (normalized - 0.35) / 0.35;
        egui::Color32::from_rgb(
            (50.0 + t * 170.0) as u8,
            (180.0 - t * 120.0) as u8,
            (80.0 - t * 60.0) as u8,
        )
    } else {
        let t = (normalized - 0.7) / 0.3;
        egui::Color32::from_rgb(
            (220.0 + t * 35.0).min(255.0) as u8,
            (60.0 - t * 40.0).max(20.0) as u8,
            (20.0 + t * 10.0) as u8,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use re_core::memory::{MemoryMap, MemorySegment, Permissions};

    #[test]
    fn peaks_keep_their_addresses_and_navigation_leaves_gaps() {
        let mut memory = MemoryMap::default();
        let size = WINDOW * MAX_COLUMNS;
        let last = u64::MAX - WINDOW as u64;
        for (start, data) in [(0, vec![0; size]), (last, (0..=255).collect())] {
            memory
                .add_segment(MemorySegment {
                    start,
                    size: data.len() as u64,
                    data,
                    permissions: Permissions::READ,
                    name: "test".into(),
                })
                .unwrap();
        }
        let cancel = AnalysisCancellation::new();
        let plot = EntropyPlot::build(&memory, &cancel).unwrap();
        assert_eq!(plot.count, MAX_COLUMNS + 1);
        assert_eq!(plot.average, 8. / plot.count as f64);
        assert_eq!(plot.maximum, 8.);
        assert_eq!(plot.peak(0, 1).address, last);
        assert_eq!(plot.peak(958, 959).address, last);
        assert_eq!(plot.peak(0, 959).address, 0);
        assert_eq!(
            plot.navigation_columns(3.).collect::<Vec<_>>(),
            [Some(0.), None, Some(1.)]
        );
        assert_eq!(plot.navigation_columns(0.).next(), Some(Some(1.)));
        cancel.cancel();
        assert!(EntropyPlot::build(&memory, &cancel).is_err());
    }

    fn frame(
        app: &mut SleuthreApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(960., 540.),
                )),
                events,
                ..Default::default()
            },
            |ui| app.show_entropy(ui),
        );
        output.textures_delta.clear();
        output
    }

    #[test]
    fn clicking_a_dense_bar_jumps_to_the_peak_it_displays() {
        let mut project = re_core::project::Project::new("test".into(), "fixture".into());
        let mut data = vec![0; MAX_COLUMNS * 2 * WINDOW];
        let offset = data.len() - WINDOW;
        data[offset..].copy_from_slice(&std::array::from_fn::<_, WINDOW, _>(|i| i as u8));
        project
            .memory_map
            .add_segment(MemorySegment {
                start: 0x1000,
                size: data.len() as u64,
                data,
                permissions: Permissions::READ,
                name: "test".into(),
            })
            .unwrap();
        let mut app = SleuthreApp::default();
        app.entropy_map =
            Some(EntropyPlot::build(&project.memory_map, &AnalysisCancellation::new()).unwrap());
        app.project = Some(project);
        let ctx = egui::Context::default();
        let mut draw = |events| frame(&mut app, &ctx, events);
        let frame = draw(vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Rect(bar) if bar.fill == entropy_color(1.) => Some(bar.rect.center()),
                _ => None,
            })
            .expect("the last window must be visible");
        for pressed in [true, false] {
            draw(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    pressed,
                    button: egui::PointerButton::Primary,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
        }
        assert_eq!(app.current_address, 0x1000 + offset as u64);
    }

    #[test]
    fn large_entropy_chart_bounds_frame_geometry() {
        let mut memory = MemoryMap::default();
        memory
            .add_segment(MemorySegment {
                name: "test".into(),
                start: 0x1000,
                size: 32 * 1024 * 1024,
                data: [0u8, 1].repeat(16 * 1024 * 1024),
                permissions: Permissions::READ,
            })
            .unwrap();
        let mut app = SleuthreApp::default();
        let plot = EntropyPlot::build(&memory, &AnalysisCancellation::new()).unwrap();
        assert_eq!(plot.count, 131072);
        assert_eq!(plot.peaks.len(), MAX_COLUMNS);
        assert_eq!(plot.average, 1.);
        assert_eq!(plot.maximum, 1.);
        app.entropy_map = Some(plot);
        let ctx = egui::Context::default();
        let mut draw = || frame(&mut app, &ctx, vec![]).shapes.len();
        draw();
        let start = std::time::Instant::now();
        let shapes = (0..8).map(|_| draw()).max().unwrap();
        eprintln!(
            "entropy frame {shapes} shapes, {:.3} ms/frame",
            start.elapsed().as_secs_f64() * 125.
        );
        assert!(
            shapes <= 960 + 32,
            "at most one bar per column plus the legend"
        );
    }
}
