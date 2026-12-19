//! Shared keyboard handling and responsive layout for a list with a location preview.
use eframe::egui;

pub(super) struct Browser {
    width: f32,
    height: f32,
    list_height: f32,
    movement: isize,
    pub enter: bool,
}

impl Browser {
    pub fn new(ui: &mut egui::Ui, opening: bool) -> Self {
        let screen = ui.ctx().content_rect();
        let width = (screen.width() - 52.0).clamp(260.0, 880.0);
        let height = (screen.height() - 216.0).clamp(96.0, 368.0);
        ui.set_width(width);
        let list_height = if width >= 660.0 || height < 215.0 {
            height
        } else {
            height * 0.55
        };
        let page = (list_height / (24.0 + ui.spacing().item_spacing.y)).floor() as isize;
        // A command-palette Enter may have opened this very dialog.
        let key = |k| !opening && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, k));
        let movement = if key(egui::Key::ArrowUp) {
            -1
        } else if key(egui::Key::ArrowDown) {
            1
        } else if key(egui::Key::PageUp) {
            -page
        } else if key(egui::Key::PageDown) {
            page
        } else {
            0
        };
        Self {
            width,
            height,
            list_height,
            movement,
            enter: key(egui::Key::Enter),
        }
    }

    pub fn move_selection(&self, selected: &mut usize, count: usize) {
        *selected = selected
            .saturating_add_signed(self.movement)
            .min(count.saturating_sub(1));
    }

    /// The list runs first so a click updates the adjoining preview in the same frame.
    pub fn panes<T>(
        &self,
        ui: &mut egui::Ui,
        state: &mut T,
        list: impl FnOnce(&mut egui::Ui, &mut T) -> bool,
        preview: impl Fn(&mut egui::Ui, &T),
    ) {
        let split = self.width >= 660.0;
        let width = if split { self.width * 0.56 } else { self.width };
        let mut reset = false;
        let show_preview = |ui: &mut egui::Ui, state: &T, height, reset| {
            let mut scroll = egui::ScrollArea::vertical()
                .id_salt("location")
                .max_height(height)
                .auto_shrink([false, false]);
            if reset {
                scroll = scroll.vertical_scroll_offset(0.0);
            }
            scroll.show(ui, |ui| ui.vertical(|ui| preview(ui, state)));
        };
        ui.separator();
        ui.allocate_ui_with_layout(
            egui::vec2(self.width, self.list_height),
            egui::Layout::left_to_right(egui::Align::Min),
            |ui| {
                ui.set_height(self.list_height);
                ui.allocate_ui_with_layout(
                    egui::vec2(width, self.list_height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(width);
                        ui.set_height(self.list_height);
                        reset = list(ui, state);
                    },
                );
                if split {
                    ui.separator();
                    show_preview(ui, state, self.height, reset);
                }
            },
        );
        if !split && self.height > self.list_height {
            ui.separator();
            show_preview(ui, state, self.height - self.list_height, reset);
        }
        ui.separator();
    }
}

pub(super) fn query_field(ui: &mut egui::Ui, query: &mut String, hint: &str, focus: bool) -> bool {
    ui.horizontal(|ui| {
        let mut field = egui::TextEdit::singleline(query)
            .id(ui.scope_id().with("query"))
            .hint_text(hint)
            .char_limit(256)
            .desired_width((ui.available_width() - 68.0).max(64.0))
            .show(ui);
        let clear = ui
            .add_enabled(!query.is_empty(), egui::Button::new("Clear"))
            .clicked();
        if focus || clear {
            field.response.request_focus();
            field
                .state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::select_all(&field.galley)));
            field.state.store(ui.ctx(), field.response.id);
        }
        if clear {
            query.clear();
        }
        clear || field.response.changed()
    })
    .inner
}
