mod close;
mod focus;
mod panes;
pub(crate) mod reopen;
pub(crate) mod switcher;

use eframe::egui;
use egui_dock::{TabViewer, tab_viewer::OnCloseResponse};

use crate::app::{
    CloseTabs, CodeComparison, CommandAction, CommandBarResult, CommandBarResultKind, NavBandLayer,
    PaneAction, SleuthreApp, Tab,
};
use crate::dialogs::locations::List;
use crate::theme::{SyntaxColors, ThemeMode, apply_theme};
use crate::views::functions::{Category, FunctionOptions, Sort};
use crate::views::preview;
use crate::workspace::layouts::{LayoutStep, PRESETS, SHORTCUTS};

const COMPARE_SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::SHIFT, egui::Key::F5);
const GRAPH_COMPARE_LABEL: &str = "Compare with graph";
const COMPARE_LABEL: &str = "Compare disassembly and pseudocode";
const SAVE_SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::S);
const SAVE_AS_SHORTCUT: egui::KeyboardShortcut = egui::KeyboardShortcut::new(
    egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT),
    egui::Key::S,
);
const OPEN_SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::O);
const GOTO_SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::G);
const PALETTE_SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::P);
const SEARCH_SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::F);
const ANNOTATIONS_SHORTCUT: egui::KeyboardShortcut = egui::KeyboardShortcut::new(
    egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT),
    egui::Key::A,
);
const BOOKMARKS_SHORTCUT: egui::KeyboardShortcut = egui::KeyboardShortcut::new(
    egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT),
    egui::Key::D,
);
const HISTORY_SHORTCUT: egui::KeyboardShortcut = egui::KeyboardShortcut::new(
    egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT),
    egui::Key::H,
);
const BOOKMARK_SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::D);
const EDIT_HISTORY_SHORTCUT: egui::KeyboardShortcut = egui::KeyboardShortcut::new(
    egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT),
    egui::Key::U,
);
const UNDO_SHORTCUT: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::Z);
const REDO_SHORTCUT: egui::KeyboardShortcut = egui::KeyboardShortcut::new(
    egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT),
    egui::Key::Z,
);

struct SleuthreTabViewer<'a> {
    listing_visible: bool,
    graph_visible: bool,
    pseudo_visible: bool,
    app: &'a mut SleuthreApp,
    focus_request: Option<Tab>,
    close_requests: Vec<Tab>,
    panes: panes::Panes,
    arrange: Option<(Tab, PaneAction)>,
    close_group: Option<(Tab, CloseTabs)>,
}

impl TabViewer for SleuthreTabViewer<'_> {
    type Tab = Tab;

    fn id(&mut self, tab: &mut Self::Tab) -> egui::Id {
        egui::Id::unique(*tab)
    }

    fn is_closeable(&self, tab: &Tab) -> bool {
        !self.app.workspace.layouts.is_pinned(*tab)
    }

    fn on_close(&mut self, tab: &mut Tab) -> OnCloseResponse {
        if !self.is_closeable(tab) {
            return OnCloseResponse::Ignore;
        }
        self.close_requests.push(*tab);
        OnCloseResponse::Close
    }

    fn on_tab_button(&mut self, tab: &mut Tab, response: &egui::Response) {
        if self.app.workspace.layouts.is_pinned(*tab) {
            response
                .clone()
                .on_hover_text("Pinned. Right-click to unpin this tab.");
        }
        if response.double_clicked() {
            self.focus_request = Some(*tab);
        }
    }

    fn context_menu(&mut self, ui: &mut egui::Ui, tab: &mut Tab, _: egui_dock::NodePath) {
        let enabled = self.app.project.is_some() && !self.app.any_modal_active();
        let pinned = self.app.workspace.layouts.is_pinned(*tab);
        if ui
            .add_enabled(
                enabled,
                egui::Button::new(if pinned { "Unpin Tab" } else { "Pin Tab" }),
            )
            .on_hover_text(if pinned {
                "Allow this tab to close"
            } else {
                "Protect this tab from closing"
            })
            .clicked()
        {
            self.app.workspace.layouts.toggle_pin(*tab);
            ui.close();
        }
        if ui
            .add_enabled(
                enabled,
                egui::Button::new("Focus this view")
                    .shortcut_text(ui.ctx().format_shortcut(&focus::SHORTCUT)),
            )
            .clicked()
        {
            self.focus_request = Some(*tab);
            ui.close();
        }
        if enabled {
            ui.separator();
            if let Some(action) = self.panes.menu(ui, *tab, &self.app.syntax) {
                self.arrange = Some((*tab, action));
            }
            ui.separator();
            if let Some(action) = self.app.close_tab_menu(ui, *tab, self.panes.tabs(*tab)) {
                self.close_group = Some((*tab, action));
            }
            ui.separator();
        }
    }

    fn scroll_bars(&self, tab: &Tab) -> [bool; 2] {
        // These views manage their own scroll offsets to reveal the selection.
        [!matches!(
            tab,
            Tab::Disassembly
                | Tab::Decompiler
                | Tab::Graph
                | Tab::CallGraph
                | Tab::Xrefs
                | Tab::Strings
                | Tab::Imports
                | Tab::Exports
                | Tab::HexView
                | Tab::DataInspector
                | Tab::EditHistory
        ); 2]
    }

    fn title(&mut self, tab: &mut Self::Tab) -> egui::WidgetText {
        self.app.workspace.layouts.tab_title(*tab).into()
    }

    fn ui(&mut self, ui: &mut egui::Ui, tab: &mut Self::Tab) {
        if self.app.workspace.switcher.raise == Some(*tab) {
            ui.ctx().move_to_top(ui.layer_id());
        }
        match tab {
            Tab::Disassembly => self.app.show_disassembly(ui, self.pseudo_visible),
            Tab::Graph => self.app.show_graph(ui),
            Tab::Decompiler => {
                self.app
                    .show_decompiler(ui, self.listing_visible, self.graph_visible)
            }
            Tab::HexView => self.app.show_hex_view(ui),
            Tab::Triage => self.app.show_triage(ui),
            Tab::Strings => self.app.show_strings(ui),
            Tab::Imports | Tab::Exports => self.app.show_symbols(ui, *tab),
            Tab::Structures => self.app.show_structures(ui),
            Tab::CallGraph => self.app.show_call_graph(ui),
            Tab::Xrefs => self.app.show_xrefs(ui),
            Tab::Entropy => self.app.show_entropy(ui),
            Tab::Signatures => self.app.show_signatures(ui),
            Tab::Diff => self.app.show_diff(ui),
            Tab::Archives => self.app.show_archives(ui),
            Tab::DataInspector => self.app.show_data_inspector(ui),
            Tab::EditHistory => self.app.show_edit_history(ui),
            Tab::SourceCompare => self.app.show_source_compare(ui),
            Tab::Tabular => self.app.show_tabular_data(ui),
            Tab::ImagePreview => {
                self.app.ensure_image_textures(ui.ctx());
                self.app.show_image_preview(ui);
            }
            Tab::Bytecode => self.app.show_bytecode(ui),
            Tab::Debugger => self.app.show_debugger(ui),
            Tab::InferenceEvidence => self.app.show_inference_evidence(ui),
        }
    }
}

impl eframe::App for SleuthreApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Cloned (cheap, Arc-backed) so we can pass `ui` mutably to the panel
        // helpers below while still handing the context to the window/overlay
        // helpers.
        let ctx = ui.ctx().clone();
        if self.theme_changed {
            apply_theme(&ctx, self.theme_mode);
            self.syntax = SyntaxColors::for_theme(self.theme_mode);
            self.theme_changed = false;
        }

        // Poll background loader
        self.poll_load();
        self.poll_triage_export();
        self.poll_reanalysis();
        self.restore_layout(&ctx);

        if self.trigger_decompile {
            self.focus_or_open_tab(Tab::Decompiler);
            self.decompile_current_function();
            self.trigger_decompile = false;
        }

        if self.trigger_inference_view {
            self.focus_or_open_tab(Tab::InferenceEvidence);
            self.trigger_inference_view = false;
        }

        // Deferred script execution (from file picker)
        if !self.script_input.is_empty() {
            let src = std::mem::take(&mut self.script_input);
            self.run_script(&src);
        }

        // Auto-save check
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        if self.last_save_time == 0.0 {
            self.last_save_time = now;
        }

        if now - self.last_save_time > 300.0
            && !self.is_loading()
            && self.workspace.pending.is_none()
        {
            if self.has_edits() || self.workspace.named {
                self.autosave_project();
            }
            self.last_save_time = now;
        }
        ctx.request_repaint_after(std::time::Duration::from_secs(30));
        if let Some(project) = &self.project
            && project.edit_generation() != self.last_edit
        {
            self.last_edit = project.edit_generation();
            self.address_index.update_symbols(project);
            self.cached_func_list_dirty = true;
            self.decompiled_target = None;
            self.cfg_target = None;
            self.current_cfg = None;
            // Keep the base so refreshing an edit doesn't reset the scroll position.
            self.disasm_cache.clear();
        }
        let title = self
            .project
            .as_ref()
            .map(|p| {
                format!(
                    "Sleuthre — {}{}",
                    p.name,
                    if self.has_edits() { " •" } else { "" }
                )
            })
            .unwrap_or_else(|| "Sleuthre".into());
        if self.workspace.title != title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.workspace.title = title;
        }

        // Keyboard shortcuts (only when no modal is active)
        if !self.view_switcher_input(&ctx) && !self.any_modal_active() {
            if ctx.input_mut(|i| i.consume_shortcut(&OPEN_SHORTCUT)) {
                self.open_binary(&ctx);
            } else if self.project.is_some()
                && ctx.input_mut(|i| i.consume_shortcut(&SAVE_AS_SHORTCUT))
            {
                self.save_project(true);
            } else if self.project.is_some()
                && ctx.input_mut(|i| i.consume_shortcut(&SAVE_SHORTCUT))
            {
                self.save_project(false);
            } else if ctx.input_mut(|i| i.consume_shortcut(&GOTO_SHORTCUT)) {
                self.open_command_bar(&ctx, "");
            } else if ctx.input_mut(|i| i.consume_shortcut(&PALETTE_SHORTCUT)) {
                self.open_command_bar(&ctx, ">");
            } else if self.project.is_some()
                && ctx.input_mut(|i| i.consume_shortcut(&SEARCH_SHORTCUT))
            {
                self.search.open();
            } else if self.project.is_some()
                && ctx.input_mut(|i| i.consume_shortcut(&ANNOTATIONS_SHORTCUT))
            {
                self.annotations.open();
            } else if self.project.is_some()
                && ctx.input_mut(|i| i.consume_shortcut(&EDIT_HISTORY_SHORTCUT))
            {
                self.focus_or_open_tab(Tab::EditHistory);
            } else if self.project.is_some()
                && ctx.input_mut(|i| i.consume_shortcut(&BOOKMARKS_SHORTCUT))
            {
                self.locations.open(List::Bookmarks);
            } else if self.project.is_some()
                && ctx.input_mut(|i| i.consume_shortcut(&HISTORY_SHORTCUT))
            {
                self.locations.open(List::History);
            } else if ctx.input_mut(|i| i.consume_shortcut(&BOOKMARK_SHORTCUT)) {
                self.open_bookmark();
            }
            let editing_text = ctx.text_edit_focused()
                || self.command_bar_active
                || egui::Popup::is_any_open(&ctx);
            if !editing_text && self.project.is_some() {
                if self.can_reopen_view() && reopen::shortcut_pressed(&ctx) {
                    self.reopen_last_view(&ctx);
                }
                if ctx.input_mut(|i| {
                    i.modifiers.is_none()
                        && i.events.iter().any(|e| {
                            matches!(
                                e,
                                egui::Event::Key {
                                    key: egui::Key::F11,
                                    pressed: true,
                                    repeat: false,
                                    ..
                                }
                            )
                        })
                        && i.consume_shortcut(&focus::SHORTCUT)
                }) {
                    self.toggle_focus(&ctx);
                }
                for (shortcut, name) in SHORTCUTS.iter().zip(PRESETS) {
                    if ctx.input_mut(|i| i.consume_shortcut(shortcut)) {
                        self.switch_layout(name, &ctx);
                        break;
                    }
                }
            }
            if !editing_text
                && self.project.is_some()
                && ctx.input_mut(|i| {
                    if !i.modifiers.is_none() || !i.consume_key(egui::Modifiers::NONE, egui::Key::G)
                    {
                        return false;
                    }
                    // The key press and its text event arrive in the same frame.
                    i.events.retain(
                        |e| !matches!(e, egui::Event::Text(t) if t.eq_ignore_ascii_case("g")),
                    );
                    true
                })
            {
                self.open_command_bar(&ctx, "");
            }
            if !editing_text
                && matches!(self.active_tab, Tab::Disassembly | Tab::Graph)
                && self.disasm.is_some()
                && ctx.input(|i| i.modifiers.is_none() && i.key_pressed(egui::Key::Enter))
                && ctx.memory(|m| m.focused().is_none())
                && let Some(target) = self
                    .project
                    .as_ref()
                    .and_then(|p| preview::target(p, self.cursor()))
                && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter))
            {
                self.jump_to(target);
            }
            if !editing_text && ctx.input_mut(|i| i.consume_shortcut(&COMPARE_SHORTCUT)) {
                self.compare_requested = self.can_compare_code().then_some(CodeComparison::Pair);
            }
            if !editing_text
                && let Some(address) = self.selected_address()
                && ctx.input_mut(|i| {
                    if !i.modifiers.is_none()
                        || !i.consume_key(egui::Modifiers::NONE, egui::Key::Semicolon)
                    {
                        return false;
                    }
                    i.events
                        .retain(|e| !matches!(e, egui::Event::Text(t) if t == ";"));
                    true
                })
            {
                self.open_comment(address);
            }
            if !editing_text {
                if ctx.input_mut(|i| i.consume_shortcut(&REDO_SHORTCUT)) {
                    self.history_step(true);
                } else if ctx.input_mut(|i| i.consume_shortcut(&UNDO_SHORTCUT)) {
                    self.history_step(false);
                }
            }
            ctx.input(|i| {
                if !editing_text
                    && self.project.is_some()
                    && i.modifiers.is_none()
                    && i.key_pressed(egui::Key::F5)
                {
                    self.trigger_decompile = true;
                }
                if !editing_text && i.modifiers.is_none() {
                    if self.project.is_some()
                        && i.events.iter().any(|e| {
                            matches!(
                                e,
                                egui::Event::Key {
                                    key: egui::Key::Space,
                                    pressed: true,
                                    repeat: false,
                                    ..
                                }
                            )
                        })
                    {
                        if self.active_tab == Tab::Graph {
                            self.focus_or_open_tab(Tab::Disassembly);
                        } else if self.code_target().is_some() && self.disasm.is_some() {
                            self.focus_or_open_tab(Tab::Graph);
                        }
                    }
                    if let Some(address) = self.selected_address() {
                        if i.key_pressed(egui::Key::N) {
                            self.open_rename(address);
                        }
                        if !matches!(self.active_tab, Tab::Strings | Tab::Imports | Tab::Exports)
                            && i.key_pressed(egui::Key::X)
                        {
                            self.xref_address = Some(address);
                        }
                    }
                }
                if !editing_text
                    && i.modifiers.alt
                    && i.key_pressed(egui::Key::ArrowLeft)
                    && let Some(ref mut project) = self.project
                    && let Some(addr) = project.navigate_back()
                {
                    self.current_address = addr;
                    self.reset_navigation_views();
                }
                if !editing_text
                    && i.modifiers.alt
                    && i.key_pressed(egui::Key::ArrowRight)
                    && let Some(ref mut project) = self.project
                    && let Some(addr) = project.navigate_forward()
                {
                    self.current_address = addr;
                    self.reset_navigation_views();
                }
            });
        }

        // Panels reserve space from the root `ui`, in order.
        if self.workspace.focus_origin.is_some()
            && self.compare_requested.is_some()
            && self.can_compare_code()
        {
            self.leave_focus();
        }
        let focused = self.workspace.focus_origin.is_some();
        if focused {
            self.show_focus_bar(ui);
            // The Functions panel normally flushes pending workspace preferences.
            self.update_workspace_preferences(&ctx, false);
        } else {
            self.show_top_panel(ui);
            self.show_status_bar(ui);
        }
        if !focused && self.output_panel_visible {
            self.show_bottom_panel(ui);
        }
        if !focused && self.project.is_some() {
            self.show_left_panel(ui);
            let fits = ui.available_width() >= 640.0;
            if self.workspace.inspector_fits != fits {
                self.workspace.inspector_fits = fits;
                ctx.request_repaint();
            }
            if self.workspace.inspector && fits {
                self.show_inspector(ui);
            }
        }
        if self.project.is_none()
            && self.dock_state.iter_all_tabs().count() == 1
            && self.dock_state.find_tab(&Tab::Disassembly).is_some()
        {
            egui::CentralPanel::default().show(ui, |ui| self.show_welcome(ui));
        } else {
            self.show_central_panel(ui);
        }
        // Windows / areas / overlays render on the context, independent of the
        // panel layout.
        self.track_layout(&ctx);
        self.show_layout_dialog(&ctx);
        self.show_shortcuts(&ctx);
        if self.workspace.pending.is_none() {
            self.show_modals(&ctx);
        }
        self.show_view_switcher(&ctx);
        if self.project.is_some() {
            self.workspace.switcher.visit(self.active_tab);
        }
        self.show_toasts(&ctx);
        self.show_loading_overlay(&ctx);
        self.broadcast_pending_undo_events();
        self.poll_plugin_results();
        self.apply_inbound_collab_events();
        self.poll_debugger_op();
        self.handle_transition(&ctx);
        // Worker channels can receive peer suggestions or a debugger reply while the UI is idle.
        if self.debugger_pending.is_some()
            || self.collab_broadcaster.is_some()
            || !self.plugin_jobs.is_empty()
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }
}

impl SleuthreApp {
    fn show_toasts(&mut self, ctx: &egui::Context) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();

        // Expire old toasts
        self.toasts.retain(|t| t.expires_at > now);

        if self.toasts.is_empty() {
            return;
        }

        if let Some(first) = self.toasts.first() {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(
                (first.expires_at - now).max(0.0),
            ));
        }
        // In Focus Mode the view's own controls occupy the top-right corner.
        let (anchor, offset) = if self.workspace.focus_origin.is_some() {
            (egui::Align2::RIGHT_BOTTOM, egui::vec2(-10.0, -10.0))
        } else {
            (egui::Align2::RIGHT_TOP, egui::vec2(-10.0, 40.0))
        };
        egui::Area::new(egui::Id::unique("toast_area"))
            .order(egui::Order::Foreground)
            .anchor(anchor, offset)
            .show(ctx, |ui| {
                ui.vertical(|ui| {
                    for toast in &self.toasts {
                        let (label, accent) = match toast.kind {
                            crate::app::ToastKind::Info => ("Info", self.syntax.link),
                            crate::app::ToastKind::Success => ("Done", self.syntax.ascii_text),
                            crate::app::ToastKind::Warning => {
                                ("Warning", ui.visuals().warn_fg_color)
                            }
                            crate::app::ToastKind::Error => ("Error", ui.visuals().error_fg_color),
                        };
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            ui.set_max_width(360.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.colored_label(accent, egui::RichText::new(label).strong());
                                ui.label(&toast.message);
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
            });
    }

    fn show_loading_overlay(&mut self, ctx: &egui::Context) {
        let Some(stage) = self.load_stage.clone() else {
            return;
        };
        // Semi-transparent backdrop
        egui::Area::new(egui::Id::unique("loading_backdrop"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::LEFT_TOP, [0.0, 0.0])
            .show(ctx, |ui| {
                let screen = ui.ctx().content_rect();
                ui.allocate_exact_size(screen.size(), egui::Sense::hover());
                ui.painter().rect_filled(
                    screen,
                    0.0,
                    egui::Color32::from_rgba_unmultiplied(0, 0, 0, 120),
                );
            });
        egui::Area::new(egui::Id::unique("loading_overlay"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style())
                    .inner_margin(egui::Margin::same(24))
                    .show(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.spinner();
                            ui.add_space(8.0);
                            ui.label(egui::RichText::new(stage).size(14.0));
                            ui.add_space(8.0);
                            if ui.button("Cancel analysis").clicked()
                                && let Some(cancel) = &self.load_cancel
                            {
                                cancel.cancel();
                            }
                        });
                    });
            });
    }

    fn show_status_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status_bar")
            .exact_size(26.0)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.style_mut().spacing.item_spacing.x = 10.0;
                    let width = ui.available_width();
                    ui.style_mut().override_font_id = Some(egui::FontId::proportional(12.0));
                    if let Some(project) = &self.project {
                        if width > 730.0 {
                            ui.add(egui::Label::new(truncate_str(&project.name, 24)).truncate())
                                .on_hover_text(&project.name);
                            ui.weak(format!("{:?} · {:?}", project.arch, project.binary_format));
                            ui.separator();
                        }
                        let cursor = self.cursor();
                        ui.label(
                            egui::RichText::new(format!("{cursor:08X}"))
                                .monospace()
                                .color(self.syntax.link),
                        );
                        if let Some(start) = self.function_at_cursor()
                            && let Some(f) = project.functions.functions.get(&start)
                        {
                            ui.label(
                                egui::RichText::new(format!(
                                    "{} + {:#x}",
                                    truncate_str(&f.name, 24),
                                    cursor - start
                                ))
                                .color(self.syntax.label),
                            )
                            .on_hover_text(&f.name);
                        } else if let Some(segment) = project.memory_map.segment_at(cursor) {
                            ui.label(&segment.name);
                        } else {
                            ui.label("Unmapped");
                        }
                    } else {
                        ui.weak("Sleuthre");
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.toggle_value(&mut self.output_panel_visible, "Output");
                        if let Some(p) = &self.project {
                            let count = p.pending_actions().len();
                            if count > 0 && ui.button(format!("Review ({count})")).clicked() {
                                self.approval_queue_open = true;
                            }
                            if width > 540.0 {
                                let state = if self.has_edits() {
                                    "Unsaved changes"
                                } else if self.workspace.named {
                                    "Saved"
                                } else if p.database_path().is_some() {
                                    "Recovery copy"
                                } else {
                                    "New project"
                                };
                                ui.label(state).on_hover_text(
                                    p.database_path().unwrap_or(&p.path).display().to_string(),
                                );
                            }
                        }
                    });
                });
            });
    }

    fn show_top_panel(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        egui::Panel::top("top_panel").show(ui, |ui| {
            self.show_menu_bar(ui, &ctx);
            if self.project.is_none() && !self.command_bar_active {
                return;
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.style_mut().spacing.item_spacing.x = 5.0;
                let wide = ui.available_width() >= 880.0;
                let narrow = ui.available_width() < 660.0;
                if ui
                    .add_enabled(!self.is_loading(), egui::Button::new("Open…"))
                    .on_hover_text("Open binary")
                    .clicked()
                {
                    self.open_binary(ui.ctx());
                }
                if !narrow {
                    if wide {
                        ui.label("Analysis");
                    }
                    egui::ComboBox::from_id_salt("analysis_mode_combo")
                        .selected_text(self.analysis_mode.label())
                        .width(110.0)
                        .show_ui(ui, |ui| {
                            for mode in re_core::analysis::pipeline::AnalysisMode::ALL_PRESETS {
                                if ui
                                    .selectable_label(self.analysis_mode == mode, mode.label())
                                    .clicked()
                                {
                                    self.analysis_mode = mode;
                                    self.reanalyze_config =
                                        re_core::analysis::pipeline::AnalysisConfig::for_mode(mode);
                                }
                            }
                        });
                }
                let has_project = self.project.is_some();
                if ui
                    .add_enabled(has_project, egui::Button::new("Save"))
                    .clicked()
                {
                    self.save_project(false);
                }
                ui.separator();
                if wide {
                    self.history_buttons(ui, false);
                    ui.separator();
                }
                if !narrow {
                    if ui
                        .add_enabled(has_project, egui::Button::new("Search"))
                        .clicked()
                    {
                        self.search.open();
                    }
                    ui.separator();
                }
                if ui
                    .add_enabled(
                        self.project.as_ref().is_some_and(|p| p.nav_position > 1),
                        egui::Button::new("←"),
                    )
                    .on_hover_text("Back · Alt+Left")
                    .clicked()
                    && let Some(ref mut project) = self.project
                    && let Some(addr) = project.navigate_back()
                {
                    self.current_address = addr;
                    self.reset_navigation_views();
                }
                if ui
                    .add_enabled(
                        self.project
                            .as_ref()
                            .is_some_and(|p| p.nav_position < p.nav_history.len()),
                        egui::Button::new("→"),
                    )
                    .on_hover_text("Forward · Alt+Right")
                    .clicked()
                    && let Some(ref mut project) = self.project
                    && let Some(addr) = project.navigate_forward()
                {
                    self.current_address = addr;
                    self.reset_navigation_views();
                }
                if has_project
                    && ui
                        .add(egui::Button::new(if wide { "History" } else { "▼" }))
                        .on_hover_text(format!(
                            "Navigation history · {}",
                            ctx.format_shortcut(&HISTORY_SHORTCUT)
                        ))
                        .clicked()
                {
                    self.locations.open(List::History);
                }
                ui.separator();

                // Command bar (replaces static address display and Goto button)
                self.show_command_bar(ui);
                if has_project
                    && !narrow
                    && ui
                        .add_enabled(
                            self.workspace.inspector_fits,
                            egui::Button::new("Inspector").selected(
                                self.workspace.inspector && self.workspace.inspector_fits,
                            ),
                        )
                        .on_disabled_hover_text(
                            "Widen the window or narrow the Functions panel to show the Inspector.",
                        )
                        .clicked()
                {
                    self.workspace.inspector = !self.workspace.inspector;
                    self.store_workspace();
                }
            });
            ui.separator();
            if self.project.is_some() {
                self.show_navigation_band(ui);
            }
        });
    }

    fn open_command_bar(&mut self, ctx: &egui::Context, input: &str) {
        self.command_bar_active = true;
        self.command_bar_input = input.to_owned();
        self.command_bar_results.clear();
        if !input.is_empty() {
            self.update_command_bar_results();
        }
        ctx.memory_mut(|memory| memory.request_focus(egui::Id::unique("command_bar")));
    }

    fn open_bookmark(&mut self) {
        let Some(address) = self.selected_address() else {
            return;
        };
        self.open_bookmark_at(address);
    }

    pub(crate) fn open_bookmark_at(&mut self, address: u64) {
        self.bookmark_address = Some(address);
        self.edit_focus = true;
        self.bookmark_input = self
            .project
            .as_ref()
            .and_then(|project| project.bookmarks.get(&address))
            .cloned()
            .unwrap_or_default();
    }

    fn show_command_bar(&mut self, ui: &mut egui::Ui) {
        let width = (ui.available_width()
            - if self.workspace.focus_origin.is_none()
                && self.project.is_some()
                && ui.available_width() > 230.0
            {
                90.0
            } else {
                10.0
            })
        .clamp(90.0, 660.0);
        let placeholder = if width >= 320.0 {
            format!(
                "Go to address, symbol or command…   {}",
                ui.ctx().format_shortcut(&GOTO_SHORTCUT)
            )
        } else {
            "Go to…".to_owned()
        };
        let response = ui.add(
            egui::TextEdit::singleline(&mut self.command_bar_input)
                .id(egui::Id::unique("command_bar"))
                .hint_text(placeholder)
                .desired_width(width),
        );

        if response.gained_focus() {
            self.command_bar_active = true;
        }
        if !self.command_bar_active {
            return;
        }
        if response.changed() {
            self.update_command_bar_results();
        }
        let mut accept = false;
        let mut close = false;
        let mut scroll_to_selection = response.changed();
        // A selected view can also bind Enter or Escape. Handle each key
        // once, before the destination is drawn in the same frame.
        ui.input_mut(|input| {
            let previous = self.command_bar_selected;
            if input.consume_key(input.modifiers, egui::Key::ArrowDown) {
                self.command_bar_selected =
                    (previous + 1).min(self.command_bar_results.len().saturating_sub(1));
            } else if input.consume_key(input.modifiers, egui::Key::ArrowUp) {
                self.command_bar_selected = previous.saturating_sub(1);
            }
            scroll_to_selection |= previous != self.command_bar_selected;
            accept = input.consume_key(input.modifiers, egui::Key::Enter);
            close = input.consume_key(input.modifiers, egui::Key::Escape);
        });
        if !close && !accept {
            let popup = egui::Popup::from_response(&response)
                .open(true)
                .width(
                    width
                        .max(380.0)
                        .min((ui.ctx().content_rect().width() - 24.0).max(1.0)),
                )
                .show(|ui| self.show_command_bar_dropdown(ui, scroll_to_selection));
            if let Some(popup) = popup {
                accept = popup.inner;
                if popup.response.contains_pointer() && ui.input(|i| i.pointer.any_down()) {
                    response.request_focus();
                }
            }
            close = !ui.memory(|m| m.has_focus(response.id));
        }
        if accept || close {
            response.surrender_focus();
            self.command_bar_input.clear();
            self.command_bar_active = false;
            let results = std::mem::take(&mut self.command_bar_results);
            if accept && let Some(result) = results.into_iter().nth(self.command_bar_selected) {
                self.execute_command_bar_result(result, ui.ctx());
            }
        }
    }

    fn update_command_bar_results(&mut self) {
        self.command_bar_results.clear();
        self.command_bar_selected = 0;

        let query = self.command_bar_input.trim_start().to_lowercase();
        if query.is_empty() {
            return;
        }
        if query.starts_with('>') {
            self.push_command_actions(&query);
            return;
        }
        if query.starts_with('@') || query.starts_with("view ") {
            self.push_command_views(&query);
            return;
        }

        // A hexadecimal address takes priority over fuzzy action and view matches.
        let digits = query.trim().strip_prefix("0x").unwrap_or(query.trim());
        if self.project.is_some()
            && let Ok(address) = u64::from_str_radix(digits, 16)
        {
            self.command_bar_results.push(CommandBarResult {
                label: format!("{address:08X}"),
                address,
                kind: CommandBarResultKind::Address,
            });
        }
        self.push_command_actions(&query);
        self.push_command_views(&query);
        if self.command_bar_results.len() >= 20 {
            self.command_bar_results.truncate(20);
            return;
        }

        let Some(ref project) = self.project else {
            self.command_bar_results.truncate(20);
            return;
        };

        // Check for scoped queries
        if let Some(rest) = query.strip_prefix("#string:") {
            for s in &project.strings.strings {
                if s.value.to_lowercase().contains(rest) {
                    self.command_bar_results.push(CommandBarResult {
                        label: format!("{:08X} \"{}\"", s.address, truncate_str(&s.value, 40)),
                        address: s.address,
                        kind: CommandBarResultKind::StringRef,
                    });
                    if self.command_bar_results.len() >= 20 {
                        break;
                    }
                }
            }
            return;
        }

        if let Some(rest) = query.strip_prefix("#import:") {
            for imp in &project.imports {
                if imp.name.to_lowercase().contains(rest) {
                    self.command_bar_results.push(CommandBarResult {
                        label: format!("{:08X} {} ({})", imp.address, imp.name, imp.library),
                        address: imp.address,
                        kind: CommandBarResultKind::Import,
                    });
                    if self.command_bar_results.len() >= 20 {
                        break;
                    }
                }
            }
            return;
        }

        // Functions (fuzzy subsequence match)
        for func in project.functions.functions.values() {
            if fuzzy_match(&func.name, &query) {
                self.command_bar_results.push(CommandBarResult {
                    label: format!("{:08X} {}", func.start_address, func.name),
                    address: func.start_address,
                    kind: CommandBarResultKind::Function,
                });
                if self.command_bar_results.len() >= 20 {
                    return;
                }
            }
        }

        // Imports
        for imp in &project.imports {
            if fuzzy_match(&imp.name, &query) {
                self.command_bar_results.push(CommandBarResult {
                    label: format!("{:08X} {}", imp.address, imp.name),
                    address: imp.address,
                    kind: CommandBarResultKind::Import,
                });
                if self.command_bar_results.len() >= 20 {
                    return;
                }
            }
        }

        // Exports
        for exp in &project.exports {
            if fuzzy_match(&exp.name, &query) {
                self.command_bar_results.push(CommandBarResult {
                    label: format!("{:08X} {}", exp.address, exp.name),
                    address: exp.address,
                    kind: CommandBarResultKind::Export,
                });
                if self.command_bar_results.len() >= 20 {
                    return;
                }
            }
        }

        // Strings
        for s in &project.strings.strings {
            if s.value.to_lowercase().contains(&query) {
                self.command_bar_results.push(CommandBarResult {
                    label: format!("{:08X} \"{}\"", s.address, truncate_str(&s.value, 40)),
                    address: s.address,
                    kind: CommandBarResultKind::StringRef,
                });
                if self.command_bar_results.len() >= 20 {
                    return;
                }
            }
        }
    }

    fn show_command_bar_dropdown(&mut self, ui: &mut egui::Ui, scroll_to_selection: bool) -> bool {
        if self.command_bar_results.is_empty() {
            if !self.command_bar_input.trim().is_empty() {
                ui.strong("No matches found");
            }
            ui.label("Search by name or hexadecimal address");
            ui.weak("> commands    @ views    #string:    #import:");
            return false;
        }

        let mut accept = false;
        let height = ui.ctx().content_rect().height();
        egui::ScrollArea::vertical()
            .id_salt("jump_results")
            .max_height((height - 260.0).clamp(56.0, 248.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (i, result) in self.command_bar_results.iter().enumerate() {
                    let (kind, color) = match result.kind {
                        CommandBarResultKind::Address => ("Address", self.syntax.link),
                        CommandBarResultKind::Function => ("Function", self.syntax.label),
                        CommandBarResultKind::Import => ("Import", self.syntax.keyword),
                        CommandBarResultKind::Export => ("Export", self.syntax.number),
                        CommandBarResultKind::StringRef => ("String", self.syntax.string),
                        CommandBarResultKind::Layout(_) => ("Layout", self.syntax.link),
                        CommandBarResultKind::View(_) => ("View", self.syntax.link),
                        CommandBarResultKind::Action(_) => ("Command", self.syntax.keyword),
                    };
                    let selected = i == self.command_bar_selected;
                    let prefix = egui::RichText::new(format!("{kind:<9}"))
                        .monospace()
                        .size(12.0)
                        .color(color);
                    let row = ui.add(
                        egui::Button::selectable(
                            selected,
                            (prefix, result.label.as_str(), egui::Atom::grow()),
                        )
                        .min_size(egui::vec2(ui.available_width(), 24.0))
                        .truncate(),
                    );
                    if selected && scroll_to_selection {
                        row.scroll_to_me(None);
                    }
                    if row.clicked()
                        || (row.hovered() && ui.input(|i| i.pointer.delta() != egui::Vec2::ZERO))
                    {
                        self.command_bar_selected = i;
                        accept = row.clicked();
                    }
                }
            });
        let selected = self.command_bar_results.get(self.command_bar_selected);
        match selected.map(|result| &result.kind) {
            Some(CommandBarResultKind::Action(CommandAction::ArrangeTab(action))) => {
                self.preview_pane_action(ui, *action);
            }
            Some(CommandBarResultKind::Layout(name)) if !accept => {
                ui.separator();
                self.show_layout_preview(ui, name);
            }
            _ => {}
        }
        if height > 350.0
            && let Some(project) = &self.project
            && let Some(result) = selected
            && !matches!(
                result.kind,
                CommandBarResultKind::Action(_)
                    | CommandBarResultKind::View(_)
                    | CommandBarResultKind::Layout(_)
            )
        {
            ui.separator();
            self.address_index.show(
                ui,
                project,
                self.disasm.as_ref(),
                &self.syntax,
                result.address,
            );
        }
        accept
    }

    fn execute_command_bar_result(&mut self, result: CommandBarResult, ctx: &egui::Context) {
        match result.kind {
            CommandBarResultKind::Address
            | CommandBarResultKind::Function
            | CommandBarResultKind::Import
            | CommandBarResultKind::Export
            | CommandBarResultKind::StringRef => {
                self.jump_to(result.address);
                if matches!(result.kind, CommandBarResultKind::StringRef) {
                    self.focus_or_open_tab(Tab::HexView);
                } else if !matches!(self.active_tab, Tab::Disassembly | Tab::HexView)
                    && !(matches!(self.active_tab, Tab::Graph | Tab::Decompiler)
                        && self.code_target().is_some())
                {
                    self.focus_or_open_tab(Tab::Disassembly);
                }
            }
            CommandBarResultKind::View(tab) => {
                self.focus_or_open_tab(tab);
            }
            CommandBarResultKind::Layout(name) => self.switch_layout(&name, ctx),
            CommandBarResultKind::Action(action) => self.execute_command_action(action, ctx),
        }
    }

    fn can_manage_active_tab(&self) -> bool {
        self.project.is_some()
            && !self.any_modal_active()
            && self.workspace.focus_origin.is_none()
            && self.dock_state.find_tab(&self.active_tab).is_some()
    }

    fn pin_action_label(&self) -> &'static str {
        if self.workspace.layouts.is_pinned(self.active_tab) {
            "Unpin Active Tab"
        } else {
            "Pin Active Tab"
        }
    }

    fn execute_command_action(&mut self, action: CommandAction, ctx: &egui::Context) {
        match action {
            CommandAction::OpenBinary => {
                if !self.is_loading() {
                    self.open_binary(ctx);
                }
            }
            CommandAction::OpenRawImage => self.open_raw_image(),
            CommandAction::SaveProject => {
                self.save_project(false);
            }
            CommandAction::Search => {
                self.search.open();
            }
            CommandAction::Annotations => self.annotations.open(),
            CommandAction::Bookmarks => self.locations.open(List::Bookmarks),
            CommandAction::History => self.locations.open(List::History),
            CommandAction::Reanalyze => {
                self.reanalyze_active = true;
            }
            CommandAction::Decompile => {
                self.trigger_decompile = true;
            }
            CommandAction::CompareCode => self.compare_requested = Some(CodeComparison::Pair),
            CommandAction::CompareWithGraph => {
                self.compare_requested = Some(CodeComparison::WithGraph)
            }
            CommandAction::ToggleFocus => self.toggle_focus(ctx),
            CommandAction::SwitchView => self.open_view_switcher(false),
            CommandAction::ReopenView => self.reopen_last_view(ctx),
            CommandAction::TogglePin => {
                if self.can_manage_active_tab() {
                    self.workspace.layouts.toggle_pin(self.active_tab);
                }
            }
            CommandAction::CloseTabs(action) => self.close_tabs(ctx, self.active_tab, action),
            CommandAction::ArrangeTab(action) => self.arrange_tab(ctx, self.active_tab, action),
            CommandAction::LayoutStep(step) => self.step_layout(ctx, step),
            CommandAction::ToggleOutput => {
                self.output_panel_visible =
                    self.workspace.focus_origin.is_some() || !self.output_panel_visible;
                self.leave_focus();
            }
            CommandAction::Findings => {
                self.show_findings_window = true;
            }
        }
    }

    fn push_command_actions(&mut self, query: &str) {
        let action_query = query.strip_prefix('>').unwrap_or(query).trim();
        if action_query.is_empty() && !query.starts_with('>') {
            return;
        }
        if self.project.is_some() && query.starts_with('>') && !action_query.is_empty() {
            for name in self.workspace.layouts.names() {
                if fuzzy_match(&format!("Layout · {name}"), action_query) {
                    self.command_bar_results.push(CommandBarResult {
                        label: name.into(),
                        address: 0,
                        kind: CommandBarResultKind::Layout(name.into()),
                    });
                }
            }
        }
        for (label, action, requires_project) in [
            ("Open Binary", CommandAction::OpenBinary, false),
            ("Open Raw Image", CommandAction::OpenRawImage, false),
            ("Save Project", CommandAction::SaveProject, true),
            ("Search", CommandAction::Search, true),
            ("Browse Annotations", CommandAction::Annotations, true),
            ("Browse Bookmarks", CommandAction::Bookmarks, true),
            ("Navigation History", CommandAction::History, true),
            ("Re-Analyze", CommandAction::Reanalyze, true),
            ("Decompile Current Function", CommandAction::Decompile, true),
            (COMPARE_LABEL, CommandAction::CompareCode, true),
            (GRAPH_COMPARE_LABEL, CommandAction::CompareWithGraph, true),
            ("Switch View", CommandAction::SwitchView, true),
            (reopen::LABEL, CommandAction::ReopenView, true),
            (self.pin_action_label(), CommandAction::TogglePin, true),
            ("Toggle Focus Mode", CommandAction::ToggleFocus, true),
            ("Toggle Output Panel", CommandAction::ToggleOutput, false),
            ("Show Analysis Findings", CommandAction::Findings, true),
        ] {
            if (requires_project && self.project.is_none())
                || (action == CommandAction::ToggleFocus && !self.can_focus_view())
                || (action == CommandAction::SwitchView && !self.can_switch_views())
                || (action == CommandAction::ReopenView && !self.can_reopen_view())
                || (action == CommandAction::TogglePin && !self.can_manage_active_tab())
                || (matches!(
                    action,
                    CommandAction::CompareCode | CommandAction::CompareWithGraph
                ) && !self.can_compare_code())
            {
                continue;
            }
            if fuzzy_match(label, action_query) {
                self.command_bar_results.push(CommandBarResult {
                    label: label.to_owned(),
                    address: 0,
                    kind: CommandBarResultKind::Action(action),
                });
            }
        }
        if query.starts_with('>') {
            for step in LayoutStep::ALL {
                if let Some(description) = self.layout_step_description(step)
                    && fuzzy_match(step.label(), action_query)
                {
                    self.command_bar_results.push(CommandBarResult {
                        label: format!("{} · {description}", step.label()),
                        address: 0,
                        kind: CommandBarResultKind::Action(CommandAction::LayoutStep(step)),
                    });
                }
            }
        }
        // Keep multi-tab operations out of ordinary address and symbol searches.
        if query.starts_with('>') && self.can_manage_active_tab() {
            self.push_pane_commands(action_query);
            for (action, label) in CloseTabs::OPTIONS {
                if fuzzy_match(label, action_query)
                    && !action
                        .targets(
                            self.pane_tabs(self.active_tab),
                            self.active_tab,
                            &self.workspace.layouts,
                        )
                        .is_empty()
                {
                    self.command_bar_results.push(CommandBarResult {
                        label: label.to_owned(),
                        address: 0,
                        kind: CommandBarResultKind::Action(CommandAction::CloseTabs(action)),
                    });
                }
            }
        }
    }

    fn push_command_views(&mut self, query: &str) {
        let view_query = query
            .strip_prefix("view ")
            .or_else(|| query.strip_prefix("@"))
            .unwrap_or(query)
            .trim();
        if view_query.is_empty() && !query.starts_with('@') && !query.starts_with("view ") {
            return;
        }
        for tab in [
            Tab::Disassembly,
            Tab::Graph,
            Tab::Decompiler,
            Tab::HexView,
            Tab::Triage,
            Tab::Strings,
            Tab::Imports,
            Tab::Exports,
            Tab::Structures,
            Tab::CallGraph,
            Tab::Xrefs,
            Tab::Entropy,
            Tab::Signatures,
            Tab::Diff,
            Tab::Archives,
            Tab::DataInspector,
            Tab::SourceCompare,
            Tab::Tabular,
            Tab::ImagePreview,
            Tab::Bytecode,
            Tab::Debugger,
            Tab::InferenceEvidence,
            Tab::EditHistory,
        ] {
            let label = tab.to_string();
            if fuzzy_match(&label, view_query) {
                self.command_bar_results.push(CommandBarResult {
                    label,
                    address: tab as u64,
                    kind: CommandBarResultKind::View(tab),
                });
            }
        }
    }

    fn history_buttons(&mut self, ui: &mut egui::Ui, menu: bool) {
        let enabled = !self.any_modal_active();
        for (redo, label, shortcut) in [
            (false, "Undo", UNDO_SHORTCUT),
            (true, "Redo", REDO_SHORTCUT),
        ] {
            let item = self.project.as_ref().and_then(|p| {
                if redo {
                    p.redo_stack.last()
                } else {
                    p.undo_stack.last()
                }
            });
            let mut button = egui::Button::new(label);
            if menu {
                button = button.shortcut_text(ui.ctx().format_shortcut(&shortcut));
            }
            let response = ui.add_enabled(enabled && item.is_some(), button);
            if let Some(cmd) = item {
                response.clone().on_hover_ui(|ui| {
                    ui.label(format!(
                        "{label} {}",
                        crate::views::edit_history::title(cmd)
                    ));
                });
            }
            if response.clicked() {
                self.history_step(redo);
                if menu {
                    ui.close();
                }
            }
        }
    }

    fn show_menu_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui
                    .add_enabled(
                        !self.is_loading(),
                        egui::Button::new("Open Binary…")
                            .shortcut_text(ctx.format_shortcut(&OPEN_SHORTCUT)),
                    )
                    .clicked()
                {
                    self.open_binary(ui.ctx());
                    ui.close();
                }
                if self.raw_image_button(ui) {
                    ui.close();
                }
                for (title, shortcut, save_as) in [
                    ("Save Project", SAVE_SHORTCUT, false),
                    ("Save Project As…", SAVE_AS_SHORTCUT, true),
                ] {
                    if ui
                        .add_enabled(
                            self.project.is_some(),
                            egui::Button::new(title).shortcut_text(ctx.format_shortcut(&shortcut)),
                        )
                        .clicked()
                    {
                        self.save_project(save_as);
                        ui.close();
                    }
                }
                if ui
                    .add_enabled(!self.is_loading(), egui::Button::new("Load Project..."))
                    .clicked()
                {
                    self.load_project();
                    ui.close();
                }
                if ui
                    .add_enabled(
                        self.project.is_some() && !self.is_loading(),
                        egui::Button::new("Review JSONL merge…"),
                    )
                    .clicked()
                {
                    self.merge_dialog = Some(Default::default());
                    ui.close();
                }
                if ui.button("Review changes…").clicked() {
                    self.approval_queue_open = true;
                    ui.close();
                }
                ui.separator();
                if ui.button("Import Symbols...").clicked() {
                    self.import_symbols_active = true;
                    self.import_symbols_preview = None;
                    self.import_symbols_path = String::new();
                    ui.close();
                }
                ui.separator();
                if ui.button("Quit").clicked() {
                    self.request_transition(crate::workspace::Transition::Quit);
                    ui.close();
                }
            });
            ui.menu_button("Edit", |ui| {
                self.history_buttons(ui, true);
                if ui
                    .add_enabled(
                        self.project.is_some(),
                        egui::Button::new("Edit History")
                            .shortcut_text(ctx.format_shortcut(&EDIT_HISTORY_SHORTCUT)),
                    )
                    .clicked()
                {
                    self.focus_or_open_tab(Tab::EditHistory);
                    ui.close();
                }
                ui.separator();
                let address = self.selected_address();
                if ui
                    .add_enabled(
                        self.function_at_cursor().is_some(),
                        egui::Button::new("Rename (N)"),
                    )
                    .on_disabled_hover_text("Select a function to rename")
                    .clicked()
                    && let Some(address) = address
                {
                    self.open_rename(address);
                    ui.close();
                }
                if ui
                    .add_enabled(address.is_some(), egui::Button::new("Comment (;)"))
                    .clicked()
                    && let Some(address) = address
                {
                    self.open_comment(address);
                    ui.close();
                }
                ui.separator();
                if ui
                    .add_enabled(
                        self.project.is_some(),
                        egui::Button::new("Browse Annotations…")
                            .shortcut_text(ctx.format_shortcut(&ANNOTATIONS_SHORTCUT)),
                    )
                    .clicked()
                {
                    self.annotations.open();
                    ui.close();
                }
            });
            ui.menu_button("Jump", |ui| {
                if ui
                    .add(
                        egui::Button::new("Go to Address")
                            .shortcut_text(ctx.format_shortcut(&GOTO_SHORTCUT)),
                    )
                    .clicked()
                {
                    ui.close();
                    self.open_command_bar(ctx, "");
                }
                ui.separator();
                if ui
                    .add_enabled(
                        self.selected_address().is_some(),
                        egui::Button::new("Bookmark")
                            .shortcut_text(ctx.format_shortcut(&BOOKMARK_SHORTCUT)),
                    )
                    .clicked()
                {
                    self.open_bookmark();
                    ui.close();
                }
                for (list, title, shortcut) in [
                    (List::Bookmarks, "Browse Bookmarks…", BOOKMARKS_SHORTCUT),
                    (List::History, "Navigation History…", HISTORY_SHORTCUT),
                ] {
                    if ui
                        .add_enabled(
                            self.project.is_some(),
                            egui::Button::new(title).shortcut_text(ctx.format_shortcut(&shortcut)),
                        )
                        .clicked()
                    {
                        self.locations.open(list);
                        ui.close();
                    }
                }
            });
            ui.menu_button("Search", |ui| {
                if ui
                    .add_enabled(
                        self.project.is_some(),
                        egui::Button::new("Search...")
                            .shortcut_text(ctx.format_shortcut(&SEARCH_SHORTCUT)),
                    )
                    .clicked()
                {
                    self.search.open();
                    ui.close();
                }
            });
            ui.menu_button("View", |ui| {
                if ui
                    .add_enabled(
                        self.can_focus_view(),
                        egui::Button::new("Focus Mode")
                            .shortcut_text(ctx.format_shortcut(&focus::SHORTCUT)),
                    )
                    .on_hover_text("Maximize the active view. You can also double-click a tab.")
                    .on_disabled_hover_text("Open a project and select a view.")
                    .clicked()
                {
                    self.toggle_focus(ctx);
                    ui.close();
                }
                let inspector = ui
                    .add_enabled(
                        self.project.is_some() && self.workspace.inspector_fits,
                        egui::Checkbox::new(&mut self.workspace.inspector, "Inspector"),
                    )
                    .on_disabled_hover_text(if self.project.is_some() {
                        "Widen the window or narrow the Functions panel to show the Inspector."
                    } else {
                        "Open a project to inspect a selection."
                    })
                    .changed();
                let compact = ui
                    .checkbox(&mut self.workspace.compact, "Compact rows")
                    .changed();
                if inspector || compact {
                    self.store_workspace();
                }
                ui.separator();
                if ui
                    .add_enabled(
                        self.code_target().is_some(),
                        egui::Button::new("Pseudocode (F5)"),
                    )
                    .on_disabled_hover_text("Select an executable address")
                    .clicked()
                {
                    self.trigger_decompile = true;
                    ui.close();
                }
                if ui
                    .add_enabled(
                        self.can_compare_code(),
                        egui::Button::new(COMPARE_LABEL)
                            .shortcut_text(ctx.format_shortcut(&COMPARE_SHORTCUT)),
                    )
                    .on_disabled_hover_text("Select a supported executable address")
                    .clicked()
                {
                    self.compare_requested = Some(CodeComparison::Pair);
                    ui.close();
                }
                if ui
                    .add_enabled(
                        self.can_compare_code(),
                        egui::Button::new(GRAPH_COMPARE_LABEL),
                    )
                    .on_hover_text("Show Disassembly, Graph and Pseudocode together")
                    .on_disabled_hover_text("Select a supported executable address")
                    .clicked()
                {
                    self.compare_requested = Some(CodeComparison::WithGraph);
                    ui.close();
                }
                ui.separator();
                ui.menu_button(
                    format!(
                        "Theme: {}",
                        match self.theme_mode {
                            ThemeMode::Dark => "Dark",
                            ThemeMode::Light => "Light",
                            ThemeMode::Solarized => "Solarized",
                        }
                    ),
                    |ui| {
                        for (label, mode) in [
                            ("Dark", ThemeMode::Dark),
                            ("Light", ThemeMode::Light),
                            ("Solarized", ThemeMode::Solarized),
                        ] {
                            if ui
                                .selectable_label(self.theme_mode == mode, label)
                                .clicked()
                            {
                                self.theme_mode = mode;
                                self.theme_changed = true;
                                self.store_workspace();
                                ui.close();
                            }
                        }
                    },
                );
                ui.separator();
                if ui.button("AI Naming Heuristics").clicked() {
                    self.run_ai_naming_heuristics();
                    ui.close();
                }
                ui.separator();
                if ui.button("Re-Analyze...").clicked() {
                    self.reanalyze_active = true;
                    ui.close();
                }
            });
            ui.menu_button("Debugger", |ui| {
                if ui.button("Open debugger panel").clicked() {
                    self.focus_or_open_tab(Tab::Debugger);
                    ui.close();
                }
            });
            ui.menu_button("Plugins", |ui| {
                if ui.button("Run Analysis Passes").clicked() {
                    if let Some(ref mut project) = self.project {
                        match self.plugin_manager.run_all_analysis_passes(
                            &project.memory_map,
                            &mut project.functions,
                            &project.xrefs,
                            &project.strings,
                        ) {
                            Ok(findings) => {
                                self.plugin_findings = findings;
                                self.show_findings_window = true;
                                self.output.push_str(&format!(
                                    "Analysis complete: {} findings.\n",
                                    self.plugin_findings.len()
                                ));
                            }
                            Err(e) => {
                                self.output.push_str(&format!("Analysis error: {}\n", e));
                            }
                        }
                    } else {
                        self.output.push_str("No project loaded.\n");
                    }
                    ui.close();
                }
                if ui.button("Show Findings").clicked() {
                    self.show_findings_window = true;
                    ui.close();
                }
            });
            ui.menu_button("Tools", |ui| {
                ui.menu_button("Plugins", |ui| {
                    if ui.button("Reload from disk").clicked() {
                        let report = self.plugins.reload_changed();
                        if report.is_empty() {
                            self.add_toast(
                                crate::app::ToastKind::Info,
                                "No plugin changes detected.".into(),
                            );
                        } else {
                            self.add_toast(
                                crate::app::ToastKind::Success,
                                format!(
                                    "Plugins: +{} ~{} -{}",
                                    report.added.len(),
                                    report.updated.len(),
                                    report.removed.len(),
                                ),
                            );
                        }
                        ui.close();
                    }
                    ui.separator();
                    let scripts: Vec<(String, String)> = self
                        .plugins
                        .scripts()
                        .iter()
                        .map(|s| (s.name.clone(), s.source.clone()))
                        .collect();
                    if scripts.is_empty() {
                        ui.label(
                            egui::RichText::new("No plugins discovered.")
                                .color(egui::Color32::GRAY)
                                .size(11.0),
                        );
                    }
                    for (name, source) in scripts {
                        if ui.button(format!("Run: {}", name)).clicked() {
                            self.submit_plugin_script(&name, &source);
                            ui.close();
                        }
                    }
                });
                ui.separator();
                if ui.button("Start Collab Server...").clicked() {
                    self.collab_dialog_active = true;
                    if self.collab_port_input.is_empty() {
                        self.collab_port_input = "0".into();
                    }
                    ui.close();
                }
                if self.collab_broadcaster.is_some() && ui.button("Stop Collab Server").clicked() {
                    self.collab_broadcaster = None;
                    self.collab_status = None;
                    self.add_toast(crate::app::ToastKind::Info, "Collab server stopped.".into());
                    ui.close();
                }
            });
            ui.menu_button("Windows", |ui| {
                if ui
                    .add_enabled(
                        self.can_switch_views(),
                        egui::Button::new("Switch View…")
                            .shortcut_text(ctx.format_shortcut(&switcher::SHORTCUT)),
                    )
                    .on_disabled_hover_text(
                        "Open a project and at least two views to switch between them.",
                    )
                    .clicked()
                {
                    self.open_view_switcher(false);
                    ui.close();
                }
                self.reopen_menu(ui);
                if ui
                    .add_enabled(
                        self.can_manage_active_tab(),
                        egui::Button::new(self.pin_action_label()),
                    )
                    .on_disabled_hover_text("Open a tab to pin it.")
                    .on_hover_text(self.active_tab.to_string())
                    .clicked()
                {
                    self.execute_command_action(CommandAction::TogglePin, ctx);
                    ui.close();
                }
                if self.can_manage_active_tab() {
                    ui.separator();
                    let panes = panes::Panes::capture(&self.dock_state);
                    if let Some(action) = panes.menu(ui, self.active_tab, &self.syntax) {
                        self.arrange_tab(ctx, self.active_tab, action);
                    }
                    ui.menu_button("Close Tabs", |ui| {
                        if let Some(action) = self.close_tab_menu(
                            ui,
                            self.active_tab,
                            self.pane_tabs(self.active_tab),
                        ) {
                            self.close_tabs(ctx, self.active_tab, action);
                            ui.close();
                        }
                    });
                }
                ui.separator();
                for (group, tabs) in [
                    (
                        "Code",
                        &[
                            Tab::Disassembly,
                            Tab::Graph,
                            Tab::Decompiler,
                            Tab::CallGraph,
                            Tab::Xrefs,
                            Tab::SourceCompare,
                        ][..],
                    ),
                    (
                        "Data",
                        &[
                            Tab::HexView,
                            Tab::Strings,
                            Tab::Imports,
                            Tab::Exports,
                            Tab::Structures,
                            Tab::DataInspector,
                        ][..],
                    ),
                    (
                        "Analysis",
                        &[
                            Tab::Triage,
                            Tab::Entropy,
                            Tab::Signatures,
                            Tab::Diff,
                            Tab::InferenceEvidence,
                            Tab::EditHistory,
                        ][..],
                    ),
                    (
                        "Files",
                        &[
                            Tab::Archives,
                            Tab::Tabular,
                            Tab::ImagePreview,
                            Tab::Bytecode,
                        ][..],
                    ),
                    ("Debugging", &[Tab::Debugger][..]),
                ] {
                    ui.menu_button(group, |ui| {
                        for &tab in tabs {
                            if ui.button(tab.to_string()).clicked() {
                                self.focus_or_open_tab(tab);
                                ui.close();
                            }
                        }
                    });
                }
            });
            ui.menu_button("Help", |ui| {
                ui.label(concat!("sleuthre v", env!("CARGO_PKG_VERSION")));
                ui.label("Open-source reverse engineering tool");
                ui.separator();
                if ui.button("Keyboard shortcuts…").clicked() {
                    self.workspace.show_shortcuts = true;
                    ui.close();
                }
            });
            if self.project.is_some() {
                self.layout_menu(ui);
            }
        });
    }

    fn show_shortcuts(&mut self, ctx: &egui::Context) {
        if !self.workspace.show_shortcuts {
            return;
        }
        let response = egui::Modal::new(egui::Id::unique("shortcuts")).show(ctx, |ui| {
            ui.heading("Keyboard shortcuts");
            ui.separator();
            egui::ScrollArea::vertical()
                .max_height((ctx.content_rect().height() - 112.0).max(80.0))
                .show(ui, |ui| {
                    egui::Grid::new("shortcut_list")
                        .spacing([32.0, 6.0])
                        .show(ui, |ui| {
                            for (shortcut, label) in [
                                (OPEN_SHORTCUT, "Open binary"),
                                (SAVE_SHORTCUT, "Save project"),
                                (SAVE_AS_SHORTCUT, "Save project as"),
                                (GOTO_SHORTCUT, "Go to address or symbol"),
                                (PALETTE_SHORTCUT, "Command palette"),
                                (BOOKMARK_SHORTCUT, "Bookmark"),
                                (ANNOTATIONS_SHORTCUT, "Browse annotations"),
                                (BOOKMARKS_SHORTCUT, "Browse bookmarks"),
                                (HISTORY_SHORTCUT, "Navigation history"),
                                (SEARCH_SHORTCUT, "Search"),
                                (COMPARE_SHORTCUT, COMPARE_LABEL),
                                (switcher::SHORTCUT, "Switch to recent view"),
                                (switcher::REVERSE, "Cycle views backward"),
                                (reopen::SHORTCUT, reopen::LABEL),
                                (focus::SHORTCUT, "Toggle Focus Mode"),
                                (EDIT_HISTORY_SHORTCUT, "Edit history"),
                                (SHORTCUTS[0], "Analysis layout"),
                                (SHORTCUTS[1], "Debugging layout"),
                                (SHORTCUTS[2], "Data inspection layout"),
                                (UNDO_SHORTCUT, "Undo"),
                                (REDO_SHORTCUT, "Redo"),
                            ] {
                                ui.monospace(ctx.format_shortcut(&shortcut));
                                ui.label(label);
                                ui.end_row();
                            }
                            for (key, label) in [
                                ("F5", "Pseudocode"),
                                ("Space", "Switch disassembly / graph"),
                                ("G", "Go to address or symbol"),
                                ("Enter", "Follow instruction target"),
                                ("N", "Rename function"),
                                (";", "Comment"),
                                ("X", "Cross references"),
                                ("Alt+← / →", "Back / Forward"),
                            ] {
                                ui.monospace(key);
                                ui.label(label);
                                ui.end_row();
                            }
                        });
                });
            if ui.button("Close").clicked() {
                ui.close();
            }
        });
        if response.should_close() {
            self.workspace.show_shortcuts = false;
        }
    }

    fn show_welcome_panel(&mut self, ui: &mut egui::Ui) {
        let available = ui.available_width();
        let wide = available >= 700.0;
        let width = available.min(if wide { 730.0 } else { 410.0 });
        ui.add_space((ui.available_height() * 0.16).min(120.0));
        ui.horizontal_top(|ui| {
            ui.add_space(((available - width) / 2.0 - ui.spacing().item_spacing.x).max(0.0));
            ui.vertical(|ui| {
                ui.set_width(width);
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(46.0, 46.0), egui::Sense::hover());
                    let center = rect.center() - egui::vec2(4.0, 4.0);
                    let painter = ui.painter();
                    painter.circle_stroke(center, 15.0, egui::Stroke::new(3.0, self.syntax.link));
                    painter.line_segment(
                        [
                            center + egui::vec2(11.0, 11.0),
                            center + egui::vec2(23.0, 23.0),
                        ],
                        egui::Stroke::new(4.0, self.syntax.text),
                    );
                    for (y, end) in [(-5.0, 6.0), (0.0, 8.0), (5.0, 2.0)] {
                        painter.hline(
                            center.x - 7.0..=center.x + end,
                            center.y + y,
                            egui::Stroke::new(2.0, self.syntax.label),
                        );
                    }
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new("Sleuthre").size(30.0).strong());
                    ui.label(
                        egui::RichText::new(env!("CARGO_PKG_VERSION")).color(self.syntax.text_dim),
                    );
                });
                ui.add_space(22.0);
                if wide {
                    ui.horizontal_top(|ui| {
                        ui.vertical(|ui| {
                            ui.set_width(300.0);
                            self.welcome_actions(ui);
                        });
                        ui.add_space(42.0);
                        ui.vertical(|ui| self.welcome_history(ui));
                    });
                } else {
                    self.welcome_actions(ui);
                    ui.add_space(20.0);
                    self.welcome_history(ui);
                }
            });
        });
    }

    fn welcome_actions(&mut self, ui: &mut egui::Ui) {
        ui.strong("Start");
        ui.separator();
        ui.add_space(6.0);
        ui.add_enabled_ui(!self.is_loading(), |ui| {
            let size = egui::vec2(ui.available_width(), 34.0);
            let shortcut = ui.ctx().format_shortcut(&OPEN_SHORTCUT);
            if ui
                .add(
                    egui::Button::new(("Open Binary…", egui::Atom::grow(), shortcut))
                        .min_size(size)
                        .fill(ui.visuals().selection.bg_fill),
                )
                .clicked()
            {
                self.open_binary(ui.ctx());
            }
            if ui
                .add(
                    egui::Button::new(("Load Project…", egui::Atom::grow(), ".slre"))
                        .min_size(size),
                )
                .clicked()
            {
                self.load_project();
            }
            if ui
                .add(egui::Button::new(("Open Raw Image…", egui::Atom::grow())).min_size(size))
                .on_hover_text("Choose an architecture and map file regions manually")
                .clicked()
            {
                self.open_raw_image();
            }
        });
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Analysis preset");
            egui::ComboBox::from_id_salt("welcome_mode")
                .selected_text(self.analysis_mode.label())
                .show_ui(ui, |ui| {
                    for mode in re_core::analysis::pipeline::AnalysisMode::ALL_PRESETS {
                        if ui
                            .selectable_value(&mut self.analysis_mode, mode, mode.label())
                            .changed()
                        {
                            self.reanalyze_config =
                                re_core::analysis::pipeline::AnalysisConfig::for_mode(mode);
                        }
                    }
                });
        });
        ui.add_space(12.0);
        ui.collapsing("Getting started", |ui| {
            ui.label("Open a binary with the Normal preset, then select a function on the left.");
            ui.label("Press Space for its graph or F5 for pseudocode. Select an instruction and press N to rename its function, or ; to comment.");
            ui.label("Choose Windows → Analysis → Triage to inspect the file summary. Select a finding to highlight its bytes.");
            ui.label("Use File → Save Project to keep your work in a .slre file.");
        });
        if ui.link("Keyboard shortcuts").clicked() {
            self.workspace.show_shortcuts = true;
        }
    }

    fn welcome_history(&mut self, ui: &mut egui::Ui) {
        if self.workspace.recovery.is_empty() && self.workspace.recent.is_empty() {
            ui.strong("Navigate a binary");
            ui.separator();
            ui.add_space(8.0);
            egui::Grid::new("welcome_keys")
                .spacing([18.0, 10.0])
                .show(ui, |ui| {
                    for (key, action) in [
                        ("G", "Find an address or symbol"),
                        ("Space", "Switch disassembly and graph"),
                        ("F5", "Show pseudocode"),
                        ("X", "Inspect cross-references"),
                        ("Enter", "Follow an instruction target"),
                        ("Alt + ←", "Return to the previous address"),
                    ] {
                        ui.label(egui::RichText::new(key).monospace().color(self.syntax.link));
                        ui.label(action);
                        ui.end_row();
                    }
                });
            return;
        }
        let mut load = None;
        ui.add_enabled_ui(!self.is_loading(), |ui| {
            for (title, paths) in [
                ("Recovery copies", &self.workspace.recovery),
                ("Recent projects", &self.workspace.recent),
            ] {
                if paths.is_empty() {
                    continue;
                }
                ui.strong(title);
                ui.separator();
                for path in paths {
                    let name = path.file_name().unwrap_or_default().to_string_lossy();
                    let dir = path
                        .parent()
                        .and_then(|p| p.file_name())
                        .unwrap_or_default()
                        .to_string_lossy();
                    let parent = egui::RichText::new(dir.as_ref())
                        .color(self.syntax.text_dim)
                        .small();
                    if ui
                        .add(
                            egui::Button::new((name.as_ref(), egui::Atom::grow(), parent))
                                .min_size(egui::vec2(ui.available_width(), 26.0))
                                .frame_when_inactive(false)
                                .truncate(),
                        )
                        .on_hover_text(path.display().to_string())
                        .clicked()
                    {
                        load = Some(path.clone());
                    }
                }
                ui.add_space(16.0);
            }
        });
        if let Some(path) = load {
            self.request_transition(crate::workspace::Transition::Load(path));
        }
    }

    pub(crate) fn show_welcome(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| self.show_welcome_panel(ui));
    }

    fn show_inspector(&mut self, ui: &mut egui::Ui) {
        let mut open = true;
        let panel = egui::Panel::right(("selection_inspector", self.workspace.layouts.revision))
            .default_size(self.workspace.layouts.sizes[1])
            .min_size(200.0)
            .max_size(ui.available_width() - 400.0)
            .resizable(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.strong("Inspector");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("×").on_hover_text("Close Inspector").clicked() {
                            open = false;
                        }
                    });
                });
                ui.separator();
                let Some(address) = self.selected_address() else {
                    ui.weak("Select a mapped address.");
                    return;
                };
                let Some(project) = &self.project else { return };
                let entry = self.function_at_cursor();
                let mut follow = None;
                egui::ScrollArea::vertical()
                    .max_height((ui.available_height() - 40.0).max(50.0))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(format!("{address:#X}"))
                                .monospace()
                                .color(self.syntax.link),
                        );
                        if let Some(segment) = project.memory_map.segment_at(address) {
                            ui.label(format!("{} + {:#x}", segment.name, address - segment.start));
                        }
                        if let Some(start) = entry
                            && let Some(f) = project.functions.functions.get(&start)
                        {
                            ui.add_space(12.0);
                            ui.strong("Function");
                            ui.label(&f.name);
                            ui.monospace(format!("{start:#X} + {:#x}", address - start));
                            let calls = project
                                .xrefs
                                .to_address_xrefs
                                .get(&start)
                                .into_iter()
                                .flatten()
                                .filter(|xref| {
                                    xref.xref_type == re_core::analysis::xrefs::XrefType::Call
                                })
                                .count();
                            if calls > 0
                                && ui
                                    .link(format!("Call sites ({calls})"))
                                    .on_hover_text("Show all references to this function")
                                    .clicked()
                            {
                                self.xref_address = Some(start);
                            }
                        }
                        ui.add_space(12.0);
                        if let Some(target) = preview::target(project, address) {
                            ui.strong("Instruction target");
                            if let Some(name) = self.address_index.label(project, target) {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&name).color(self.syntax.label),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(name);
                            }
                            if ui
                                .link(format!("→  {target:08X}"))
                                .on_hover_ui(|ui| {
                                    self.address_index.show(
                                        ui,
                                        project,
                                        self.disasm.as_ref(),
                                        &self.syntax,
                                        target,
                                    )
                                })
                                .clicked()
                            {
                                follow = Some(target);
                            }
                            ui.add_space(12.0);
                        }
                        let incoming = project
                            .xrefs
                            .to_address_xrefs
                            .get(&address)
                            .map_or(0, Vec::len);
                        if ui
                            .link(format!("References to selection ({incoming})"))
                            .clicked()
                        {
                            self.xref_address = Some(address);
                        }
                        for (label, text) in [
                            ("Comment", project.comments.get(&address)),
                            ("Bookmark", project.bookmarks.get(&address)),
                        ] {
                            ui.add_space(12.0);
                            ui.strong(label);
                            match text {
                                Some(s) if s.is_empty() => {
                                    ui.label("Bookmarked");
                                }
                                Some(s) => {
                                    ui.label(s);
                                }
                                None => {
                                    ui.weak("None");
                                }
                            }
                        }
                    });
                if let Some(to) = follow {
                    self.follow_reference(address, to);
                    self.focus_or_open_tab(Tab::Disassembly);
                }
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Comment").clicked() {
                        self.open_comment(address);
                    }
                    if ui.button("Bookmark").clicked() {
                        self.open_bookmark();
                    }
                });
            });
        self.workspace.layouts.sizes[1] = panel.response.rect.width();
        if !open {
            self.workspace.inspector = false;
            self.store_workspace();
        }
    }

    fn show_navigation_band(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let layers = [
                (NavBandLayer::Segments, "Segments"),
                (NavBandLayer::Functions, "Functions"),
                (NavBandLayer::AnalysisState, "Analysis"),
                (NavBandLayer::Entropy, "Entropy"),
            ];
            let label = layers
                .iter()
                .find(|(layer, _)| *layer == self.nav_band_layer)
                .map_or("Segments", |(_, label)| *label);
            egui::ComboBox::from_id_salt("band_layer")
                .selected_text(label)
                .width(106.0)
                .show_ui(ui, |ui| {
                    for (layer, label) in layers {
                        ui.selectable_value(&mut self.nav_band_layer, layer, label);
                    }
                });
            self.draw_navigation_band(ui);
        });
    }

    fn draw_navigation_band(&mut self, ui: &mut egui::Ui) {
        let (rect, response) =
            ui.allocate_at_least(egui::vec2(ui.available_width(), 14.0), egui::Sense::click());

        let painter = ui.painter();
        painter.rect_filled(rect, 0.0, self.syntax.nav_band_bg);

        if let Some(project) = &self.project {
            let min_addr = project
                .memory_map
                .segments
                .first()
                .map(|s| s.start)
                .unwrap_or(0);
            let max_addr = project
                .memory_map
                .segments
                .last()
                .map(|s| s.start + s.size)
                .unwrap_or(1);
            let total_size = (max_addr - min_addr) as f32;

            if total_size > 0.0 {
                match self.nav_band_layer {
                    NavBandLayer::Segments => {
                        for segment in &project.memory_map.segments {
                            let color = if segment
                                .permissions
                                .contains(re_core::memory::Permissions::EXECUTE)
                            {
                                self.syntax.nav_band_exec
                            } else {
                                self.syntax.nav_band_data
                            };
                            let start_ratio = (segment.start - min_addr) as f32 / total_size;
                            let size_ratio = segment.size as f32 / total_size;
                            let x = rect.min.x + (rect.width() * start_ratio);
                            let w = rect.width() * size_ratio;
                            let seg_rect = egui::Rect::from_min_size(
                                egui::pos2(x, rect.min.y),
                                egui::vec2(w, rect.height()),
                            );
                            painter.rect_filled(seg_rect, 0.0, color);
                        }
                    }
                    NavBandLayer::Functions => {
                        // Paint function ranges
                        for func in project.functions.functions.values() {
                            let func_size = func
                                .end_address
                                .unwrap_or(func.start_address + 0x10)
                                .saturating_sub(func.start_address);
                            let start_ratio = (func.start_address - min_addr) as f32 / total_size;
                            let size_ratio = (func_size as f32 / total_size).max(0.002);
                            let x = rect.min.x + (rect.width() * start_ratio);
                            let w = (rect.width() * size_ratio).max(1.0);
                            let color =
                                if self.address_index.imports.contains_key(&func.start_address) {
                                    self.syntax.nav_band_func_lib
                                } else {
                                    self.syntax.nav_band_func_user
                                };
                            let func_rect = egui::Rect::from_min_size(
                                egui::pos2(x, rect.min.y),
                                egui::vec2(w, rect.height()),
                            );
                            painter.rect_filled(func_rect, 0.0, color);
                        }
                    }
                    NavBandLayer::AnalysisState => {
                        // Color by coverage: functions = exec color, strings = string color,
                        // segments without functions = unexplored
                        for segment in &project.memory_map.segments {
                            let start_ratio = (segment.start - min_addr) as f32 / total_size;
                            let size_ratio = segment.size as f32 / total_size;
                            let x = rect.min.x + (rect.width() * start_ratio);
                            let w = rect.width() * size_ratio;
                            let seg_rect = egui::Rect::from_min_size(
                                egui::pos2(x, rect.min.y),
                                egui::vec2(w, rect.height()),
                            );
                            painter.rect_filled(seg_rect, 0.0, self.syntax.nav_band_unexplored);
                        }
                        // Overlay functions
                        for func in project.functions.functions.values() {
                            let func_size = func
                                .end_address
                                .unwrap_or(func.start_address + 0x10)
                                .saturating_sub(func.start_address);
                            let start_ratio = (func.start_address - min_addr) as f32 / total_size;
                            let size_ratio = (func_size as f32 / total_size).max(0.002);
                            let x = rect.min.x + (rect.width() * start_ratio);
                            let w = (rect.width() * size_ratio).max(1.0);
                            let func_rect = egui::Rect::from_min_size(
                                egui::pos2(x, rect.min.y),
                                egui::vec2(w, rect.height()),
                            );
                            painter.rect_filled(func_rect, 0.0, self.syntax.nav_band_exec);
                        }
                        // Overlay strings
                        for s in &project.strings.strings {
                            let start_ratio = (s.address - min_addr) as f32 / total_size;
                            let size_ratio = ((s.length as f32) / total_size).max(0.001);
                            let x = rect.min.x + (rect.width() * start_ratio);
                            let w = (rect.width() * size_ratio).max(1.0);
                            let str_rect = egui::Rect::from_min_size(
                                egui::pos2(x, rect.min.y),
                                egui::vec2(w, rect.height()),
                            );
                            painter.rect_filled(str_rect, 0.0, self.syntax.nav_band_string);
                        }
                    }
                    NavBandLayer::Entropy => {
                        if let Some(ref emap) = self.entropy_map {
                            for sample in &emap.samples {
                                let start_ratio = (sample.address - min_addr) as f32 / total_size;
                                let size_ratio = (sample.size as f32 / total_size).max(0.001);
                                let x = rect.min.x + (rect.width() * start_ratio);
                                let w = (rect.width() * size_ratio).max(1.0);
                                let norm = (sample.entropy as f32 / 8.0).clamp(0.0, 1.0);
                                let color = entropy_nav_color(norm);
                                let e_rect = egui::Rect::from_min_size(
                                    egui::pos2(x, rect.min.y),
                                    egui::vec2(w, rect.height()),
                                );
                                painter.rect_filled(e_rect, 0.0, color);
                            }
                        }
                    }
                }

                // Enhanced tooltips
                if let Some(hover_pos) = ui.input(|i| i.pointer.hover_pos())
                    && rect.contains(hover_pos)
                {
                    let ratio = (hover_pos.x - rect.min.x) / rect.width();
                    let hover_addr = min_addr + (total_size * ratio) as u64;

                    // Find segment at hover
                    let segment_info = project
                        .memory_map
                        .segments
                        .iter()
                        .find(|s| hover_addr >= s.start && hover_addr < s.start + s.size);

                    // Find function at hover
                    let func_info = project
                        .functions
                        .functions
                        .range(..=hover_addr)
                        .next_back()
                        .and_then(|(_, f)| {
                            let end = f.end_address.unwrap_or(f.start_address + 0x100);
                            if hover_addr < end { Some(f) } else { None }
                        });

                    egui::Tooltip::always_open(
                        ui.ctx().clone(),
                        ui.layer_id(),
                        ui.scope_id(),
                        egui::PopupAnchor::Pointer,
                    )
                    .show(|ui| {
                        ui.label(format!("Address: {:08X}", hover_addr));
                        if let Some(seg) = segment_info {
                            ui.label(format!(
                                "{}: {:08X} - {:08X} ({})",
                                seg.name,
                                seg.start,
                                seg.start + seg.size,
                                if seg
                                    .permissions
                                    .contains(re_core::memory::Permissions::EXECUTE)
                                {
                                    "Code"
                                } else {
                                    "Data"
                                }
                            ));
                        }
                        if let Some(func) = func_info {
                            ui.label(format!("Function: {}", func.name));
                        }
                    });
                }

                // Interaction: Jump to address on click
                if response.clicked()
                    && let Some(click_pos) = response.interact_pointer_pos()
                {
                    let ratio = (click_pos.x - rect.min.x) / rect.width();
                    let target_addr = min_addr + (total_size * ratio) as u64;

                    // In Functions layer, snap to nearest function start
                    let final_addr = if self.nav_band_layer == NavBandLayer::Functions {
                        project
                            .functions
                            .functions
                            .range(..=target_addr)
                            .next_back()
                            .map(|(_, f)| f.start_address)
                            .unwrap_or(target_addr)
                    } else {
                        target_addr
                    };

                    self.jump_to(final_addr);
                }

                let cursor_ratio = (self.cursor().saturating_sub(min_addr)) as f32 / total_size;
                let cursor_x = rect.min.x + (rect.width() * cursor_ratio);
                painter.text(
                    egui::pos2(cursor_x, rect.min.y - 2.0),
                    egui::Align2::CENTER_TOP,
                    "▼",
                    egui::FontId::proportional(12.0),
                    self.syntax.text,
                );
            }
        }
    }

    fn show_bottom_panel(&mut self, ui: &mut egui::Ui) {
        let panel = egui::Panel::bottom(("bottom_panel", self.workspace.layouts.revision))
            .resizable(true)
            .default_size(self.workspace.layouts.sizes[2])
            .max_size((ui.available_height() - 180.0).max(80.0))
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label("Output");
                        ui.add_space(4.0);
                        if ui.small_button("Clear").clicked() {
                            self.output.clear();
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Run Script...").clicked()
                                && let Some(path) = rfd::FileDialog::new()
                                    .add_filter("Rhai Scripts", &["rhai", "rs", "txt"])
                                    .pick_file()
                            {
                                match std::fs::read_to_string(&path) {
                                    Ok(src) => {
                                        self.output
                                            .push_str(&format!("Running {}...\n", path.display()));
                                        self.script_input = src;
                                    }
                                    Err(e) => {
                                        self.output
                                            .push_str(&format!("Error reading file: {}\n", e));
                                    }
                                }
                            }
                        });
                    });
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .stick_to_bottom(true)
                        .max_height(100.0)
                        .show(ui, |ui| {
                            ui.monospace(&self.output);
                        });
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(" Console ")
                                .background_color(egui::Color32::from_rgb(220, 220, 220))
                                .color(egui::Color32::BLACK),
                        );
                        let response = ui.add(
                            egui::TextEdit::singleline(&mut self.command_input).hint_text(
                                "Commands: help, goto, rename, script <expr>, run [path]",
                            ),
                        );

                        if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            self.execute_command();
                        }
                    });
                });
            });
        self.workspace.layouts.sizes[2] = panel.response.rect.height();
    }

    fn execute_command(&mut self) {
        let cmd = self.command_input.trim().to_string();
        self.command_input.clear();

        if cmd.is_empty() {
            return;
        }

        // Normalize syntax: goto(0x1000) -> goto 0x1000
        let normalized = cmd.replace("(", " ").replace(")", " ").replace(",", " ");
        let parts: Vec<&str> = normalized.split_whitespace().collect();

        match parts[0] {
            "g" | "goto" => {
                if parts.len() > 1 {
                    let addr_str = parts[1].trim_start_matches("0x").trim_start_matches("0X");
                    if let Ok(addr) = u64::from_str_radix(addr_str, 16) {
                        self.jump_to(addr);
                        self.add_toast(
                            crate::app::ToastKind::Info,
                            format!("Jumped to 0x{:X}", addr),
                        );
                    }
                }
            }
            "rename" => {
                if parts.len() > 2 {
                    let addr_str = parts[1].trim_start_matches("0x").trim_start_matches("0X");
                    if let Ok(addr) = u64::from_str_radix(addr_str, 16) {
                        let new_name = parts[2].trim_matches('"').to_string();
                        if let Some(ref mut project) = self.project {
                            let old_name = project
                                .functions
                                .functions
                                .get(&addr)
                                .map(|f| f.name.clone())
                                .unwrap_or_default();
                            project.execute(re_core::project::UndoCommand::Rename {
                                address: addr,
                                old_name,
                                new_name: new_name.clone(),
                            });
                            self.add_toast(
                                crate::app::ToastKind::Success,
                                format!("Renamed 0x{:X} to {}", addr, new_name),
                            );
                        }
                    }
                }
            }
            "comment" => {
                if parts.len() > 2 {
                    let addr_str = parts[1].trim_start_matches("0x").trim_start_matches("0X");
                    if let Ok(addr) = u64::from_str_radix(addr_str, 16) {
                        let text = parts[2..].join(" ").trim_matches('"').to_string();
                        if let Some(ref mut project) = self.project {
                            let old_comment = project.comments.get(&addr).cloned();
                            project.execute(re_core::project::UndoCommand::Comment {
                                address: addr,
                                old_comment,
                                new_comment: Some(text.clone()),
                            });
                            self.add_toast(
                                crate::app::ToastKind::Success,
                                format!("Added comment at 0x{:X}", addr),
                            );
                        }
                    }
                }
            }
            "list" | "ls" => {
                if let Some(ref project) = self.project {
                    self.output.push_str("Functions:\n");
                    for f in project.functions.functions.values().take(10) {
                        self.output
                            .push_str(&format!("  0x{:X} - {}\n", f.start_address, f.name));
                    }
                    self.output.push_str("  ...\n");
                }
            }
            "script" | "eval" => {
                // Evaluate inline Rhai script: script <expression>
                let script_src = parts[1..].join(" ");
                if script_src.is_empty() {
                    self.output.push_str("Usage: script <rhai expression>\n");
                } else {
                    self.run_script(&script_src);
                }
            }
            "run" | "load" => {
                // Load and run a Rhai script file: run <path>
                if parts.len() > 1 {
                    let path = parts[1..].join(" ").trim_matches('"').to_string();
                    let path = std::path::PathBuf::from(path);
                    if path.exists() {
                        match std::fs::read_to_string(&path) {
                            Ok(script_src) => {
                                self.output
                                    .push_str(&format!("Running {}...\n", path.display()));
                                self.run_script(&script_src);
                            }
                            Err(e) => {
                                self.output
                                    .push_str(&format!("Error reading file: {}\n", e));
                            }
                        }
                    } else {
                        self.output
                            .push_str(&format!("File not found: {}\n", path.display()));
                    }
                } else {
                    // Open file picker
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("Rhai Scripts", &["rhai", "rs", "txt"])
                        .pick_file()
                    {
                        match std::fs::read_to_string(&path) {
                            Ok(script_src) => {
                                self.output
                                    .push_str(&format!("Running {}...\n", path.display()));
                                self.run_script(&script_src);
                            }
                            Err(e) => {
                                self.output
                                    .push_str(&format!("Error reading file: {}\n", e));
                            }
                        }
                    }
                }
            }
            "help" => {
                self.output.push_str("Commands:\n");
                self.output
                    .push_str("  g/goto <addr>          - Jump to address\n");
                self.output
                    .push_str("  rename <addr> <name>   - Rename function\n");
                self.output
                    .push_str("  comment <addr> <text>  - Add comment\n");
                self.output
                    .push_str("  list                   - List first 10 functions\n");
                self.output
                    .push_str("  script <expr>          - Evaluate Rhai expression\n");
                self.output
                    .push_str("  run [path]             - Run a Rhai script file\n");
                self.output
                    .push_str("  help                   - Show this help\n");
            }
            _ => {
                self.add_toast(
                    crate::app::ToastKind::Error,
                    format!("Unknown command: {}", parts[0]),
                );
            }
        }
    }

    fn run_script(&mut self, source: &str) {
        let mut goto_addr = None;

        if let Some(ref mut project) = self.project {
            match self.script_engine.eval(source, project) {
                Ok(result) => {
                    for action in &result.actions {
                        match action {
                            re_core::scripting::ScriptAction::Rename { address, new_name } => {
                                let old_name = project
                                    .functions
                                    .functions
                                    .get(address)
                                    .map(|f| f.name.clone())
                                    .unwrap_or_default();
                                project.execute(re_core::project::UndoCommand::Rename {
                                    address: *address,
                                    old_name,
                                    new_name: new_name.clone(),
                                });
                                self.output.push_str(&format!(
                                    "Renamed 0x{:x} -> {}\n",
                                    address, new_name
                                ));
                            }
                            re_core::scripting::ScriptAction::Comment { address, text } => {
                                let old_comment = project.comments.get(address).cloned();
                                project.execute(re_core::project::UndoCommand::Comment {
                                    address: *address,
                                    old_comment,
                                    new_comment: Some(text.clone()),
                                });
                                self.output
                                    .push_str(&format!("Comment at 0x{:x}: {}\n", address, text));
                            }
                            re_core::scripting::ScriptAction::Goto(addr) => {
                                goto_addr = Some(*addr);
                                self.output.push_str(&format!("Jumped to 0x{:x}\n", addr));
                            }
                            re_core::scripting::ScriptAction::Print(msg) => {
                                self.output.push_str(msg);
                                self.output.push('\n');
                            }
                            re_core::scripting::ScriptAction::ImportSymbols { path } => {
                                match import_symbols_from_path(project, path) {
                                    Ok(n) => self.output.push_str(&format!(
                                        "Imported {} symbols from {}\n",
                                        n, path
                                    )),
                                    Err(e) => self
                                        .output
                                        .push_str(&format!("Import symbols failed: {}\n", e)),
                                }
                            }
                        }
                    }
                    if !result.output.is_empty() {
                        self.output.push_str("=> ");
                        self.output.push_str(&result.output);
                        self.output.push('\n');
                    }
                }
                Err(e) => {
                    self.output.push_str(&format!("Script error: {}\n", e));
                }
            }
        } else {
            self.output.push_str("No project loaded.\n");
        }

        if let Some(addr) = goto_addr {
            self.jump_to(addr);
        }
    }

    fn show_left_panel(&mut self, ui: &mut egui::Ui) {
        let Some(project) = &self.project else { return };
        let count = project.functions.functions.len();
        if self.cached_func_list_dirty || self.cached_func_count != count {
            self.cached_function_tags = project.all_tags();
            self.cached_bookmarks = project.bookmarks.keys().copied().collect();
            if let Some(tag) = &self.function_options.tag
                && self.cached_function_tags.binary_search(tag).is_err()
            {
                self.function_options.tag = None;
            }
        }
        let old_widths = self.function_widths;
        let mut changed = false;
        let panel = egui::Panel::left(("left_panel", self.workspace.layouts.revision))
            .resizable(true)
            .default_size(self.workspace.layouts.sizes[0])
            .min_size(250.0)
            .max_size((ui.available_width() - 440.0).max(250.0))
            .show(ui, |ui| {
                let options = &mut self.function_options;
                let enter = function_filters(ui, options, &self.cached_function_tags, count);
                let columns = function_columns(ui, options, &mut self.function_widths);
                let row_height = if self.workspace.compact { 18.0 } else { 23.0 };
                let mut jump = None;
                let mut toggle_bookmark = None;
                let mut edit_bookmark = None;
                let mut remove_tag = None;
                if let Some(project) = &self.project {
                    changed = self.cached_function_options != *options;
                    let needs_rebuild =
                        self.cached_func_list_dirty || changed || self.cached_func_count != count;
                    if needs_rebuild {
                        self.cached_func_list = options.rows(project, &self.address_index);
                        self.cached_function_options.clone_from(options);
                        self.cached_func_count = count;
                        self.cached_func_list_dirty = false;
                    }
                    if count == 0 {
                        ui.weak("No functions identified.");
                    } else if options.filtered() {
                        ui.horizontal_wrapped(|ui| {
                            if self.cached_func_list.is_empty() {
                                ui.weak("No matching functions.");
                            } else {
                                ui.weak(format!("{} of {count}", self.cached_func_list.len()));
                            }
                            if !options.query.trim().is_empty() {
                                if options.sort.is_none() {
                                    ui.weak("Best match");
                                } else if ui
                                    .link("Best match")
                                    .on_hover_text("Rank by search relevance")
                                    .clicked()
                                {
                                    options.sort = None;
                                    options.ascending = true;
                                    ui.ctx().request_repaint();
                                }
                            }
                        });
                    }
                    if enter {
                        jump = self.cached_func_list.first().copied();
                    }
                    let selected_function = self.function_at_cursor();
                    // Reveal a changed location once, then leave manual scrolling alone.
                    let reveal = !changed && selected_function != self.revealed_function;
                    self.revealed_function = selected_function;
                    let total = self.cached_func_list.len();
                    let reserved = 40.0 + 26.0 * self.cached_bookmarks.len().clamp(1, 5) as f32;
                    let mut list = egui::ScrollArea::vertical()
                        .id_salt("func_scroll")
                        .max_height((ui.available_height() - reserved).max(60.0));
                    if changed {
                        list = list.vertical_scroll_offset(0.0);
                    }
                    list.show_rows(ui, row_height, total, |ui, range| {
                        if reveal
                            && let Some(address) = selected_function
                            && let Some(index) =
                                self.cached_func_list.iter().position(|&a| a == address)
                        {
                            let step = row_height + ui.spacing().item_spacing.y;
                            let y =
                                ui.max_rect().top() + (index as f32 - range.start as f32) * step;
                            let rect = egui::Rect::from_min_size(
                                egui::pos2(ui.max_rect().left(), y),
                                egui::vec2(1.0, row_height),
                            );
                            if !ui.clip_rect().y_range().contains(rect.center().y) {
                                ui.scroll_to_rect(rect, Some(egui::Align::Center));
                            }
                        }
                        for &addr in &self.cached_func_list[range] {
                            let func = match project.functions.functions.get(&addr) {
                                Some(f) => f,
                                None => continue,
                            };
                            let selected = selected_function == Some(addr);
                            let (name_resp, toggle) = function_row(
                                ui,
                                project,
                                func,
                                &self.syntax,
                                &columns,
                                row_height,
                                (selected, self.address_index.imports.contains_key(&addr)),
                            );
                            if toggle {
                                toggle_bookmark = Some(addr);
                            }
                            if name_resp.clicked() {
                                jump = Some(addr);
                            }
                            name_resp.context_menu(|ui| {
                                let label = if project.bookmarks.contains_key(&addr) {
                                    "Edit bookmark…"
                                } else {
                                    "Bookmark with note…"
                                };
                                if ui.button(label).clicked() {
                                    edit_bookmark = Some(addr);
                                    ui.close();
                                }
                                if ui.button("Add tag…").clicked() {
                                    self.tag_address = Some(addr);
                                    self.edit_focus = true;
                                    self.tag_input.clear();
                                    ui.close();
                                }
                                // Show existing tags with remove option
                                if let Some(tags) = project.tags.get(&addr)
                                    && !tags.is_empty()
                                {
                                    ui.separator();
                                    ui.label(egui::RichText::new("Tags:").strong());
                                    for tag in tags {
                                        if ui.button(format!("  x  {}", tag)).clicked() {
                                            remove_tag = Some((addr, tag.clone()));
                                            ui.close();
                                        }
                                    }
                                }
                            });
                        }
                    });
                }

                if let Some(project) = &mut self.project {
                    use re_core::project::UndoCommand;
                    if let Some(address) = toggle_bookmark {
                        let before = project.bookmarks.get(&address).cloned();
                        let after = before.is_none().then(String::new);
                        project.execute(UndoCommand::SetBookmark {
                            address,
                            before,
                            after,
                        });
                        ui.ctx().request_repaint();
                    }
                    if let Some((address, tag)) = remove_tag {
                        project.execute(UndoCommand::RemoveTag { address, tag });
                    }
                }
                self.show_bookmarks(ui, row_height, &mut jump, &mut edit_bookmark);
                if let Some(addr) = edit_bookmark {
                    self.open_bookmark_at(addr);
                }
                if let Some(addr) = jump {
                    self.jump_to(addr);
                }
            });
        self.workspace.layouts.sizes[0] = panel.response.rect.width();
        self.update_workspace_preferences(ui.ctx(), changed || old_widths != self.function_widths);
    }

    fn show_bookmarks(
        &mut self,
        ui: &mut egui::Ui,
        row_height: f32,
        jump: &mut Option<u64>,
        edit_bookmark: &mut Option<u64>,
    ) {
        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Bookmarks");
            ui.weak(self.cached_bookmarks.len().to_string());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("Browse…")
                    .on_hover_text(format!(
                        "Browse bookmarks · {}",
                        ui.ctx().format_shortcut(&BOOKMARKS_SHORTCUT)
                    ))
                    .clicked()
                {
                    self.locations.open(List::Bookmarks);
                }
            });
        });
        if let Some(project) = &self.project {
            if self.cached_bookmarks.is_empty() {
                ui.weak(format!(
                    "No bookmarks. {} to add.",
                    ui.ctx().format_shortcut(&BOOKMARK_SHORTCUT)
                ));
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("bookmark_scroll")
                    .show_rows(ui, row_height, self.cached_bookmarks.len(), |ui, range| {
                        for &addr in &self.cached_bookmarks[range] {
                            let Some(note) = project.bookmarks.get(&addr) else {
                                continue;
                            };
                            let name = self
                                .address_index
                                .location(project, addr)
                                .unwrap_or_default();
                            let text = if note.is_empty() { &name } else { note };
                            let label = format!(
                                "{addr:08X}   {}",
                                truncate_str(text, 80).replace(['\n', '\r'], " ")
                            );
                            let row = ui
                                .add(
                                    egui::Button::selectable(
                                        self.cursor() == addr,
                                        (label, egui::Atom::grow()),
                                    )
                                    .min_size(egui::vec2(ui.available_width(), row_height))
                                    .truncate(),
                                )
                                .on_hover_text(format!("{addr:08X}  {name}\n{note}"));
                            if row.clicked() {
                                *jump = Some(addr);
                            }
                            if row.secondary_clicked() {
                                *edit_bookmark = Some(addr);
                            }
                        }
                    });
            }
        }
    }

    fn can_compare_code(&self) -> bool {
        self.disasm.is_some() && self.code_target().is_some()
    }

    fn compare_code_views(&mut self, available_width: f32, mode: CodeComparison) {
        use egui_dock::{Node, Split};

        self.reveal_disassembly = true;
        self.revealed_pseudocode = None;
        self.revealed_graph = None;
        self.focus_or_open_tab(Tab::Disassembly);

        // Only split tabs that share a pane. A user-arranged split stays in place.
        let tabs: &[Tab] = match mode {
            CodeComparison::Pair => &[Tab::Disassembly, Tab::Decompiler],
            CodeComparison::WithGraph => &[Tab::Disassembly, Tab::Decompiler, Tab::Graph],
        };
        for (index, &tab) in tabs.iter().enumerate().skip(1) {
            let Some(listing) = self.dock_state.find_tab(&Tab::Disassembly) else {
                return;
            };
            let node = listing.node_path();
            if let Some(path) = self.dock_state.find_tab(&tab) {
                let shared = tabs[..index].iter().any(|other| {
                    self.dock_state
                        .find_tab(other)
                        .is_some_and(|p| p.node_path() == path.node_path())
                });
                if !shared {
                    continue;
                }
                self.dock_state.remove_tab(path);
            }
            let width = self
                .dock_state
                .leaf(node)
                .ok()
                .map(|leaf| leaf.rect().width())
                .filter(|w| *w > 0.0)
                .unwrap_or(available_width);
            let (split, fraction) = match tab {
                Tab::Graph => (Split::Below, 0.46),
                _ if width >= 760.0 => (Split::Right, 0.5),
                _ if mode == CodeComparison::WithGraph => (Split::Below, 0.65),
                _ => (Split::Below, 0.5),
            };
            self.dock_state
                .split(node, split, fraction, Node::leaf(tab));
        }
        // Splitting changes node paths, so look up each tab again.
        for &tab in tabs.iter().rev() {
            self.focus_or_open_tab(tab);
        }
    }

    fn show_central_panel(&mut self, ui: &mut egui::Ui) {
        if let Some(mode) = self.compare_requested.take()
            && self.can_compare_code()
        {
            self.leave_focus();
            self.compare_code_views(ui.available_width(), mode);
        }

        let focused = self.workspace.focus_origin.is_some();
        if !focused && self.project.is_some() && self.dock_state.iter_all_tabs().next().is_none() {
            self.show_empty_dock(ui);
            return;
        }
        let mut dock_state = egui_dock::DockState::new(vec![self.active_tab]);
        let mut style = egui_dock::Style::from_egui(ui.style());
        if focused {
            // A single temporary leaf keeps the normal tab body's scroll and
            // widget IDs without mutating the real dock or its window surfaces.
            if let Some(egui_dock::Node::Leaf(leaf)) = dock_state.main_surface_mut().root_node_mut()
            {
                leaf.tab_bar_hidden = true;
            }
            style.tab.tab_body.hidden_tab_bar_drag_height = Some(0.0);
            style.buttons.show_tab_bar_size = 0.0;
            style.buttons.show_tab_bar_hover_expand = 0.0;
        } else {
            std::mem::swap(&mut self.dock_state, &mut dock_state);
        }
        style.tab_bar.height = 27.0;
        style.tab.focused.text_color = self.syntax.link;
        style.tab.active.text_color = self.syntax.text;
        style.tab.inactive.text_color = self.syntax.text_dim;
        style.tab.tab_body.inner_margin = egui::Margin::symmetric(8, 6);
        let visible = |tab| {
            dock_state.find_tab(&tab).is_some_and(|path| {
                dock_state
                    .leaf(path.node_path())
                    .is_ok_and(|leaf| !leaf.collapsed && leaf.active == path.tab)
            })
        };
        let mut viewer = SleuthreTabViewer {
            app: self,
            focus_request: None,
            close_requests: Vec::new(),
            close_group: None,
            arrange: None,
            // DockArea holds the live tree while the tab menu is open.
            panes: if egui::Popup::is_any_open(ui.ctx())
                || ui.input(|i| i.pointer.secondary_clicked())
            {
                panes::Panes::capture(&dock_state)
            } else {
                panes::Panes::default()
            },
            listing_visible: visible(Tab::Disassembly),
            graph_visible: visible(Tab::Graph),
            pseudo_visible: visible(Tab::Decompiler),
        };

        egui_dock::DockArea::new(&mut dock_state)
            .hidable_tab_bars(focused)
            .draggable_tabs(!focused)
            .tab_context_menus(!focused)
            .style(style)
            .show_inside(ui, &mut viewer);

        let request = viewer.focus_request;
        let close_group = viewer.close_group;
        let arrange = viewer.arrange;
        // The dock can ask to close every tab before a pinned sibling vetoes
        // removal of the pane or window. Record only actual closures.
        for tab in viewer.close_requests {
            if dock_state.find_tab(&tab).is_none() {
                self.remember_closed_view(tab);
            }
        }
        self.workspace.switcher.raise = None;
        if !focused {
            // Several leaves may be visible. Shortcuts belong to the focused one.
            if let Some((_, tab)) = dock_state.find_active_focused() {
                self.active_tab = *tab;
            }
            self.dock_state = dock_state;
            if let Some((tab, action)) = arrange {
                self.arrange_tab(ui.ctx(), tab, action);
            }
            if let Some((tab, action)) = close_group {
                self.close_tabs(ui.ctx(), tab, action);
            }
            if let Some(tab) = request {
                self.enter_focus(tab, ui.ctx());
            }
        }
        if self.compare_requested.is_some() {
            ui.ctx().request_repaint();
        }
        if let Some(tab) = self.deferred_tab.take() {
            self.focus_or_open_tab(tab);
            ui.ctx().request_repaint();
        }
        if let Some(index) = self.pending_triage_finding.take() {
            self.open_triage_finding(index);
            ui.ctx().request_repaint();
        }
    }
}

fn function_filters(
    ui: &mut egui::Ui,
    options: &mut FunctionOptions,
    tags: &[String],
    count: usize,
) -> bool {
    ui.horizontal(|ui| {
        ui.strong("Functions");
        ui.weak(count.to_string());
        if options.filtered() {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.link("Clear filters").clicked() {
                    options.clear_filters();
                }
            });
        }
    });
    let search = ui.add(
        egui::TextEdit::singleline(&mut options.query)
            .hint_text("Search name or hex address…")
            .char_limit(256)
            .desired_width(f32::INFINITY),
    ).on_hover_text("Type part of a name or address. Enter opens the first result. Escape clears the search.");
    let enter = search.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    if search.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        options.query.clear();
    }
    ui.horizontal_wrapped(|ui| {
        egui::ComboBox::from_id_salt("func_type_filter")
            .selected_text(options.category.label())
            .width(100.0)
            .show_ui(ui, |ui| {
                for category in Category::ALL {
                    ui.selectable_value(&mut options.category, category, category.label());
                }
            });
        if !tags.is_empty() {
            egui::ComboBox::from_id_salt("func_tag_filter")
                .selected_text(options.tag.as_deref().unwrap_or("All tags"))
                .width(78.0)
                .truncate()
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut options.tag, None, "All tags");
                    for tag in tags {
                        if ui
                            .selectable_label(
                                options.tag.as_ref() == Some(tag),
                                truncate_str(tag, 48),
                            )
                            .clicked()
                        {
                            options.tag = Some(tag.clone());
                        }
                    }
                });
        }
        ui.toggle_value(&mut options.bookmarked, "Bookmarked")
            .on_hover_text("Only functions bookmarked at their entry address");
    });
    ui.separator();

    enter
}

fn function_columns(
    ui: &mut egui::Ui,
    options: &mut FunctionOptions,
    widths: &mut [f32; 3],
) -> [f32; 4] {
    let width = (ui.available_width() - 10.0 - BOOKMARK_WIDTH).max(186.0);
    let [address, size, refs] = *widths;
    // Give the address enough room even when the sidebar is narrow.
    let name_min = (width - 150.0).clamp(52.0, 78.0);
    let scale = ((width - name_min) / (address + size + refs)).min(1.0);
    let columns = [
        address * scale,
        width - (address + size + refs) * scale,
        size * scale,
        refs * scale,
    ];

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.add_space(BOOKMARK_WIDTH);
        for (i, (label, sort)) in [
            ("Address", Sort::Address),
            ("Name", Sort::Name),
            ("Size", Sort::Size),
            ("Xrefs", Sort::XrefsIn),
        ]
        .into_iter()
        .enumerate()
        {
            let arrow = if options.column() != Some(sort) {
                ""
            } else if options.ascending {
                " ↑"
            } else {
                " ↓"
            };
            let heading = match sort {
                Sort::Address if columns[i] < 72.0 => "Addr",
                Sort::XrefsIn if columns[i] < 42.0 => "Refs",
                _ => label,
            };
            let response = ui.add_sized(
                [columns[i], 22.0],
                egui::Button::new(
                    egui::RichText::new(format!("{heading}{arrow}"))
                        .size(12.0)
                        .strong(),
                )
                .frame(false)
                .truncate(),
            );
            let response = response.on_hover_text(match sort {
                Sort::Address => "Sort by entry address",
                Sort::Name => "Sort by function name",
                Sort::Size => "Sort by size in bytes (hex)",
                Sort::XrefsIn => "Sort by incoming reference count",
            });
            if response.clicked() {
                options.select_column(sort);
            }
            if i < 3 {
                let rect = response.rect;
                ui.painter().vline(
                    rect.right(),
                    rect.y_range(),
                    ui.visuals().widgets.noninteractive.bg_stroke,
                );
                let handle = ui
                    .interact(
                        egui::Rect::from_center_size(
                            rect.right_center(),
                            egui::vec2(8.0, rect.height()),
                        ),
                        ui.scope_id().with(("column", i)),
                        egui::Sense::drag(),
                    )
                    .on_hover_cursor(egui::CursorIcon::ResizeHorizontal)
                    .on_hover_text("Drag to resize column");
                if handle.dragged() {
                    let delta = handle.drag_delta().x * if i == 0 { 1.0 } else { -1.0 };
                    widths[i] = (widths[i] + delta).clamp(if i == 0 { 68.0 } else { 38.0 }, 170.0);
                }
            }
        }
    });
    ui.separator();

    columns
}

const BOOKMARK_WIDTH: f32 = 22.0;

fn function_row(
    ui: &mut egui::Ui,
    project: &re_core::project::Project,
    func: &re_core::analysis::functions::Function,
    syntax: &SyntaxColors,
    columns: &[f32; 4],
    row_height: f32,
    (selected, library): (bool, bool),
) -> (egui::Response, bool) {
    let addr = func.start_address;
    let width: f32 = columns.iter().sum();
    let addr_label = format!("{addr:08X}");
    let size_label = func.end_address.map_or_else(
        || "—".to_owned(),
        |end| format!("{:X}", end.saturating_sub(addr)),
    );
    let count = project
        .xrefs
        .to_address_xrefs
        .get(&addr)
        .map_or(0, Vec::len)
        .to_string();
    let tags = project
        .tags
        .get(&addr)
        .map(|t| t.join(", "))
        .unwrap_or_default();
    let name = if tags.is_empty() {
        func.name.clone()
    } else {
        format!("{} · {tags}", func.name)
    };
    let (mut slot, _) = ui.allocate_exact_size(
        egui::vec2(width + BOOKMARK_WIDTH, row_height),
        egui::Sense::hover(),
    );
    let icon = egui::Rect::from_min_size(slot.min, egui::vec2(BOOKMARK_WIDTH, row_height));
    let marked = project.bookmarks.contains_key(&addr);
    let hint = if marked {
        "Remove function bookmark and note (Undo restores both)"
    } else {
        "Bookmark function"
    };
    let bookmark = ui
        .interact(
            icon,
            ui.scope_id().with(("bookmark", addr)),
            egui::Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(hint);
    bookmark.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::Role::Button,
            true,
            marked,
            format!("{hint} {addr_label}"),
        )
    });
    let color = if marked {
        syntax.label
    } else if bookmark.hovered() {
        syntax.link
    } else {
        syntax.text_dim.gamma_multiply(0.65)
    };
    let points = [
        (-4.5, 6.0),
        (-4.5, -6.0),
        (4.5, -6.0),
        (4.5, 6.0),
        (0.0, 2.5),
    ]
    .map(|(x, y)| icon.center() + egui::vec2(x, y));
    if marked {
        ui.painter().add(egui::Shape::convex_polygon(
            vec![points[0], points[1], points[2], points[4]],
            color,
            egui::Stroke::NONE,
        ));
        ui.painter().add(egui::Shape::convex_polygon(
            vec![points[2], points[3], points[4]],
            color,
            egui::Stroke::NONE,
        ));
    }
    ui.painter().add(egui::Shape::closed_line(
        points.to_vec(),
        egui::Stroke::new(1.2, color),
    ));
    slot.min.x = icon.right();
    let name_resp = ui.place(
        slot,
        egui::Button::selectable(selected, egui::Atom::grow())
            .min_size(slot.size())
            .frame_when_inactive(selected),
    );
    name_resp.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::Role::Button,
            true,
            selected,
            format!("{addr_label} {name}"),
        )
    });
    let rect = name_resp.rect;
    let mut x = rect.left();
    for (i, label) in [addr_label.as_str(), &name, &size_label, &count]
        .into_iter()
        .enumerate()
    {
        let cell = egui::Rect::from_min_size(
            egui::pos2(x, rect.top()),
            egui::vec2(columns[i], rect.height()),
        );
        let (font, color) = if i == 1 {
            (
                egui::FontId::proportional(13.0),
                if library { syntax.link } else { syntax.text },
            )
        } else {
            (egui::FontId::monospace(12.0), syntax.address)
        };
        let color = if selected { syntax.text } else { color };
        let painter = ui
            .painter()
            .with_clip_rect(cell.shrink2(egui::vec2(3.0, 0.0)));
        let mut job = egui::text::LayoutJob::simple_singleline(label.to_owned(), font, color);
        job.wrap.max_width = (cell.width() - 8.0).max(1.0);
        job.wrap.max_rows = 1;
        job.wrap.break_anywhere = true;
        let galley = painter.layout_job(job);
        let left = if i >= 2 {
            cell.center().x - galley.size().x * 0.5
        } else {
            cell.left() + 5.0
        };
        let top = cell.center().y - galley.size().y * 0.5;
        painter.galley(egui::pos2(left, top), galley, color);
        x += columns[i];
    }
    let response = name_resp.on_hover_text(format!(
        "{addr_label}  {name}\nSize {size_label} · {count} incoming references"
    ));
    (response, bookmark.clicked())
}

/// Case-insensitive subsequence match
fn fuzzy_match(haystack: &str, needle: &str) -> bool {
    let haystack = haystack.to_lowercase();
    let mut chars = needle.chars();
    let mut current = chars.next();
    for h in haystack.chars() {
        if let Some(c) = current {
            if h == c {
                current = chars.next();
            }
        } else {
            return true;
        }
    }
    current.is_none()
}

pub(crate) fn truncate_str(s: &str, max_len: usize) -> String {
    match s.char_indices().nth(max_len) {
        Some((offset, _)) => format!("{}…", &s[..offset]),
        None => s.to_owned(),
    }
}

fn entropy_nav_color(normalized: f32) -> egui::Color32 {
    if normalized < 0.35 {
        egui::Color32::from_rgb(50, 80, 180)
    } else if normalized < 0.7 {
        egui::Color32::from_rgb(50, 180, 80)
    } else {
        egui::Color32::from_rgb(220, 60, 60)
    }
}

impl SleuthreApp {
    /// Submit a plugin script to the background runner so the UI never
    /// blocks on long-running scripts. Snapshots the project state at the
    /// moment of submission; mutations come back asynchronously via
    /// [`Self::poll_plugin_results`].
    pub(crate) fn submit_plugin_script(&mut self, name: &str, source: &str) {
        let snapshot = self.snapshot_for_plugins();
        match self.plugin_runner.submit(source.to_string(), snapshot) {
            Ok(id) => {
                self.plugin_jobs.insert(id);
                self.add_toast(
                    crate::app::ToastKind::Info,
                    format!("Plugin '{}' running in background...", name),
                );
            }
            Err(e) => {
                self.add_toast(
                    crate::app::ToastKind::Error,
                    format!("Plugin submit failed: {}", e),
                );
            }
        }
    }

    fn snapshot_for_plugins(&self) -> re_core::scripting::ProjectSnapshot {
        use re_core::scripting::ProjectSnapshot;
        let Some(ref project) = self.project else {
            return ProjectSnapshot::default();
        };
        let functions: Vec<(u64, String, usize)> = project
            .functions
            .functions
            .values()
            .map(|f| {
                let size = f
                    .end_address
                    .and_then(|e| e.checked_sub(f.start_address))
                    .map(|s| s as usize)
                    .unwrap_or(0);
                (f.start_address, f.name.clone(), size)
            })
            .collect();
        let strings: Vec<(u64, String)> = project
            .strings
            .strings
            .iter()
            .map(|s| (s.address, s.value.clone()))
            .collect();
        let comments: Vec<(u64, String)> = project
            .comments
            .iter()
            .map(|(&a, t)| (a, t.clone()))
            .collect();
        ProjectSnapshot {
            functions,
            strings,
            comments,
            arch: project.arch.display_name().to_string(),
        }
    }

    /// Drain finished plugin results and apply their actions on the main
    /// thread. Called once per UI frame.
    pub(crate) fn poll_plugin_results(&mut self) {
        if self.reanalysis_receiver.is_some() {
            return;
        }
        let results = self.plugin_runner.poll();
        if results.is_empty() {
            return;
        }
        for msg in results {
            if !self.plugin_jobs.remove(&msg.id) {
                continue;
            }
            if let Some(err) = msg.error {
                self.add_toast(
                    crate::app::ToastKind::Error,
                    format!("Plugin job {} error: {}", msg.id, err),
                );
                continue;
            }
            for action in msg.actions {
                self.apply_script_action(action);
            }
            if !msg.output.is_empty() {
                self.output.push_str("=> ");
                self.output.push_str(&msg.output);
                self.output.push('\n');
            }
        }
    }

    fn apply_script_action(&mut self, action: re_core::scripting::ScriptAction) {
        use re_core::scripting::ScriptAction;
        let Some(ref mut project) = self.project else {
            return;
        };
        match action {
            ScriptAction::Rename { address, new_name } => {
                let old_name = project
                    .functions
                    .functions
                    .get(&address)
                    .map(|f| f.name.clone())
                    .unwrap_or_default();
                project.execute(re_core::project::UndoCommand::Rename {
                    address,
                    old_name,
                    new_name,
                });
            }
            ScriptAction::Comment { address, text } => {
                let old_comment = project.comments.get(&address).cloned();
                project.execute(re_core::project::UndoCommand::Comment {
                    address,
                    old_comment,
                    new_comment: Some(text),
                });
            }
            ScriptAction::Goto(addr) => {
                self.jump_to(addr);
            }
            ScriptAction::Print(msg) => {
                self.output.push_str(&msg);
                self.output.push('\n');
            }
            ScriptAction::ImportSymbols { path } => {
                if let Some(ref mut project) = self.project {
                    let _ = import_symbols_from_path(project, &path);
                }
            }
        }
    }

    /// Stage peer edits for explicit review.
    pub(crate) fn apply_inbound_collab_events(&mut self) {
        // Reanalysis temporarily owns the current project. Leave its events in the channel.
        if self.reanalysis_receiver.is_some() {
            return;
        }
        let Some(ref broadcaster) = self.collab_broadcaster else {
            return;
        };
        for event in broadcaster.drain_inbound() {
            self.receive_collab_event(&event);
        }
    }

    fn receive_collab_event(&mut self, event: &re_core::collab::CollabEvent) {
        use re_core::project::{PendingAction, ProposalOrigin};
        let Some(project) = &mut self.project else {
            return;
        };
        let Some(kind) = incoming_edit(event, project) else {
            return;
        };
        match project.enqueue_proposal(PendingAction {
            id: uuid::Uuid::new_v4(),
            kind,
            origin: ProposalOrigin::Peer(event.author.clone()),
            rationale: String::new(),
            confidence: None,
        }) {
            Ok(()) => self.approval_queue_open = true,
            Err(e) => self.add_toast(crate::app::ToastKind::Warning, e.to_string()),
        }
    }

    /// Drain any newly-executed `UndoCommand`s from the project's undo stack
    /// and publish them as `CollabEvent`s on the broadcaster, if one is
    /// running. This intercept point captures every mutation regardless of
    /// which dialog or shortcut produced it — wiring publish at each
    /// `execute()` call site would have been a 15-place patch.
    pub(crate) fn broadcast_pending_undo_events(&mut self) {
        let Some(ref bcast) = self.collab_broadcaster else {
            return;
        };
        let Some(ref project) = self.project else {
            return;
        };
        let stack_len = project.undo_stack.len();
        if stack_len <= self.last_published_undo_idx {
            self.last_published_undo_idx = stack_len;
            return;
        }
        let pending = &project.undo_stack[self.last_published_undo_idx..stack_len];
        for event in pending.iter().flat_map(undo_command_to_events) {
            if let Err(e) = bcast.publish(event) {
                self.output
                    .push_str(&format!("{e}. Some edits were not published.\n"));
                break;
            }
        }
        self.last_published_undo_idx = stack_len;
    }
}

fn incoming_edit(
    event: &re_core::collab::CollabEvent,
    project: &re_core::project::Project,
) -> Option<re_core::project::ActionKind> {
    use re_core::project::ActionKind;
    let payload = &event.payload;
    let parse_addr = |key: &str| -> Option<u64> {
        let value = payload.get(key)?;
        if let Some(address) = value.as_u64() {
            return Some(address);
        }
        let s = value.as_str()?;
        if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(rest, 16).ok()
        } else {
            s.parse().ok()
        }
    };
    Some(match event.kind.as_str() {
        "rename" => {
            let address = parse_addr("address")?;
            let new_name = payload.get("new_name")?.as_str()?.to_owned();
            let old_name = project.functions.get_function(address)?.name.clone();
            ActionKind::Rename {
                address,
                old_name,
                new_name,
            }
        }
        "comment" => {
            let address = parse_addr("address")?;
            let new_comment = match payload.get("text")? {
                serde_json::Value::Null => String::new(),
                text => text.as_str()?.to_owned(),
            };
            ActionKind::Comment {
                address,
                new_comment,
            }
        }
        "set_local_type" => {
            let function = parse_addr("function")?;
            let variable = payload.get("variable")?.as_str()?.to_owned();
            let type_name = payload.get("type")?.as_str()?.to_owned();
            ActionKind::SetLocalType {
                function,
                variable,
                type_name,
            }
        }
        "add_bookmark" | "remove_bookmark" => ActionKind::Bookmark {
            address: parse_addr("address")?,
            note: if event.kind == "add_bookmark" {
                Some(payload["note"].as_str()?.into())
            } else {
                None
            },
        },
        "add_tag" | "remove_tag" => ActionKind::Tag {
            address: parse_addr("address")?,
            tag: payload["tag"].as_str()?.into(),
            present: event.kind == "add_tag",
        },
        "accept_struct_candidate" | "accept_grouped_layout" => ActionKind::AcceptCandidate {
            grouped: event.kind == "accept_grouped_layout",
            function: parse_addr("function")?,
            base: payload["base"].as_str()?.into(),
            type_name: payload["type_name"].as_str()?.into(),
        },
        "set_candidate_status" => ActionKind::CandidateStatus {
            function: parse_addr("function")?,
            base: payload["base"].as_str()?.into(),
            status: evidence_status_from_str(payload["status"].as_str()?)?,
        },
        _ => return None,
    })
}

pub(crate) fn evidence_status_str(
    status: re_core::analysis::struct_inference::EvidenceStatus,
) -> &'static str {
    use re_core::analysis::struct_inference::EvidenceStatus;
    match status {
        EvidenceStatus::Proposed => "proposed",
        EvidenceStatus::Accepted => "accepted",
        EvidenceStatus::Rejected => "rejected",
    }
}

fn evidence_status_from_str(
    s: &str,
) -> Option<re_core::analysis::struct_inference::EvidenceStatus> {
    use re_core::analysis::struct_inference::EvidenceStatus;
    match s {
        "proposed" => Some(EvidenceStatus::Proposed),
        "accepted" => Some(EvidenceStatus::Accepted),
        "rejected" => Some(EvidenceStatus::Rejected),
        _ => None,
    }
}

fn undo_command_to_events(
    cmd: &re_core::project::UndoCommand,
) -> impl Iterator<Item = re_core::collab::CollabEvent> {
    use re_core::project::UndoCommand;
    let mut first = None;
    let (kind, payload) = match cmd {
        // Type-library commands are local. Peers have no review protocol for them.
        UndoCommand::Pseudocode(_) | UndoCommand::Listing(_) | UndoCommand::TypeEdit(_) => {
            return None.into_iter().chain(None);
        }
        UndoCommand::Rename {
            address,
            old_name,
            new_name,
        } => (
            "rename",
            serde_json::json!({
                "address": format!("0x{:x}", address),
                "old_name": old_name,
                "new_name": new_name,
            }),
        ),
        UndoCommand::Comment {
            address,
            new_comment,
            ..
        } => (
            "comment",
            serde_json::json!({
                "address": format!("0x{:x}", address),
                "text": new_comment,
            }),
        ),
        UndoCommand::SetLocalType {
            function,
            variable,
            new,
            ..
        } => (
            "set_local_type",
            serde_json::json!({"function": function, "variable": variable, "type": new.type_ref.display_name()}),
        ),
        UndoCommand::SetBookmark {
            address,
            before,
            after,
        } => (
            if after.is_some() {
                "add_bookmark"
            } else {
                "remove_bookmark"
            },
            serde_json::json!({"address": format!("0x{address:x}"), "note": after.as_ref().or(before.as_ref())}),
        ),
        UndoCommand::AddBookmark { address, note } => (
            "add_bookmark",
            serde_json::json!({"address": format!("0x{:x}", address), "note": note}),
        ),
        UndoCommand::RemoveBookmark { address, note } => (
            "remove_bookmark",
            serde_json::json!({"address": format!("0x{:x}", address), "note": note}),
        ),
        UndoCommand::PatchMemory {
            address, new_bytes, ..
        } => (
            "patch",
            serde_json::json!({
                "address": format!("0x{:x}", address),
                "len": new_bytes.len(),
            }),
        ),
        UndoCommand::RenameTag {
            address,
            before,
            after,
        } => {
            // Peers review tag membership changes individually. Publish the new tag first.
            first = Some(re_core::collab::CollabEvent {
                kind: "add_tag".into(),
                author: "local".into(),
                seq: 0,
                payload: serde_json::json!({"address": format!("0x{address:x}"), "tag": after}),
            });
            (
                "remove_tag",
                serde_json::json!({"address": format!("0x{address:x}"), "tag": before}),
            )
        }
        UndoCommand::AddTag { address, tag } => (
            "add_tag",
            serde_json::json!({"address": format!("0x{:x}", address), "tag": tag}),
        ),
        UndoCommand::RemoveTag { address, tag } => (
            "remove_tag",
            serde_json::json!({"address": format!("0x{:x}", address), "tag": tag}),
        ),
        UndoCommand::AcceptStructCandidate {
            function,
            base,
            type_name,
            grouped,
            ..
        } => (
            if *grouped {
                "accept_grouped_layout"
            } else {
                "accept_struct_candidate"
            },
            serde_json::json!({
                "function": format!("0x{:x}", function),
                "base": base,
                "type_name": type_name,
            }),
        ),
        UndoCommand::SetCandidateStatus {
            function,
            base,
            new_status,
            ..
        } => (
            "set_candidate_status",
            serde_json::json!({
                "function": format!("0x{:x}", function),
                "base": base,
                "status": evidence_status_str(*new_status),
            }),
        ),
    };
    first.into_iter().chain(Some(re_core::collab::CollabEvent {
        kind: kind.into(),
        author: "local".into(),
        seq: 0,
        payload,
    }))
}

/// Import symbols from a file, applying renames and comments to the project.
/// Returns the number of symbols applied.
pub(crate) fn import_symbols_from_path(
    project: &mut re_core::project::Project,
    path: &str,
) -> Result<usize, String> {
    use re_core::import::symbols::{detect_format, parse_symbols};

    let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let fmt = detect_format(&content);
    let symbols = parse_symbols(&content, fmt)?;

    let mut applied = 0usize;
    for sym in &symbols {
        let old_name = project
            .functions
            .functions
            .get(&sym.address)
            .map(|f| f.name.clone());
        match old_name {
            Some(old) if old != sym.name => {
                project.execute(re_core::project::UndoCommand::Rename {
                    address: sym.address,
                    old_name: old,
                    new_name: sym.name.clone(),
                });
                applied += 1;
            }
            None => {
                // No function record yet; register rename via symbols list and comments map.
                project.symbols.push(re_core::loader::Symbol {
                    name: sym.name.clone(),
                    address: sym.address,
                    size: 0,
                    kind: re_core::loader::SymbolKind::Function,
                });
                applied += 1;
            }
            _ => {}
        }
        if let Some(ref c) = sym.comment {
            let old_comment = project.comments.get(&sym.address).cloned();
            project.execute(re_core::project::UndoCommand::Comment {
                address: sym.address,
                old_comment,
                new_comment: Some(c.clone()),
            });
        }
    }
    Ok(applied)
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use re_core::analysis::functions::{CallingConvention, Function};
    use re_core::collab::CollabEvent;
    use re_core::project::{Project, ProposalOrigin, ReviewDecision};

    fn draw_review(
        app: &mut SleuthreApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000.0, 800.0),
            )),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |_| app.show_approval_queue(ctx));
        output.textures_delta.clear();
        output
    }

    fn click_review_button(app: &mut SleuthreApp, ctx: &egui::Context, button: &str) {
        draw_review(app, ctx, vec![]);
        let frame = draw_review(app, ctx, vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == button => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .expect("review button is visible");
        for pressed in [true, false] {
            draw_review(
                app,
                ctx,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        pressed,
                        button: egui::PointerButton::Primary,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
    }

    #[test]
    fn grouped_peer_layout_is_reviewed_and_rebuilt_from_local_evidence() {
        use re_core::analysis::struct_inference::{
            AccessKind, AccessSite, FieldEvidence, StructCandidate,
        };
        let mut project = Project::new("layout".into(), "fixture".into());
        project.struct_candidates.push(StructCandidate {
            function: 0x1000,
            function_name: "copy".into(),
            base: "rdi".into(),
            confidence: 0.7,
            status: Default::default(),
            accepted_type: None,
            prior_review: None,
            fields: vec![FieldEvidence {
                offset: 0,
                size: 4,
                accesses: [2, 4]
                    .into_iter()
                    .map(|size| AccessSite {
                        address: 0x1000 + u64::from(size),
                        kind: AccessKind::Write,
                        size,
                    })
                    .collect(),
            }],
        });
        project
            .accept_grouped_layout(0x1000, "rdi", "Word")
            .unwrap();
        let event = undo_command_to_events(project.undo_stack.last().unwrap())
            .next()
            .unwrap();
        assert_eq!(event.kind, "accept_grouped_layout");
        project.undo().unwrap();
        let mut app = SleuthreApp::default();
        app.project = Some(project);
        app.receive_collab_event(&event);
        let p = app.project.as_mut().unwrap();
        assert!(p.types.get_type("Word").is_none());
        p.approve_action(p.pending_actions()[0].id).unwrap();
        assert!(p.types.get_type("Word_view_0").is_some());
        p.undo().unwrap();
        assert!(p.types.get_type("Word_view_0").is_none());
    }

    #[test]
    fn tag_rename_produces_two_reviewable_peer_changes() {
        let mut app = SleuthreApp::default();
        let mut p = Project::new("sample".into(), "sample.bin".into());
        p.tags.insert(16, vec!["todo".into()]);
        app.project = Some(p);
        let rename = re_core::project::UndoCommand::RenameTag {
            address: 16,
            before: "todo".into(),
            after: "done".into(),
        };
        for event in undo_command_to_events(&rename) {
            app.receive_collab_event(&event);
        }
        let p = app.project.as_mut().unwrap();
        assert_eq!(p.tags[&16], ["todo"]);
        assert_eq!(p.pending_actions().len(), 2);
        p.approve_action(p.pending_actions()[0].id).unwrap();
        assert_eq!(p.tags[&16], ["todo", "done"]);
        p.approve_action(p.pending_actions()[0].id).unwrap();
        assert_eq!(p.tags[&16], ["done"]);
    }

    #[test]
    fn peer_bookmarks_and_tags_are_reviewed_and_undo_uses_local_state() {
        let mut app = SleuthreApp::default();
        let mut p = Project::new("sample".into(), "sample.bin".into());
        p.bookmarks.insert(16, "original".into());
        app.project = Some(p);
        for kind in ["add_bookmark", "add_tag"] {
            app.receive_collab_event(&CollabEvent {
                kind: kind.into(),
                author: "peer".into(),
                seq: 0,
                payload: serde_json::json!({"address":16,"note":"new","tag":"suspect"}),
            });
        }
        let p = app.project.as_mut().unwrap();
        assert_eq!(p.bookmarks[&16], "original");
        assert!(p.tags.is_empty());
        assert_eq!(p.pending_actions().len(), 2);
        p.approve_action(p.pending_actions()[0].id).unwrap();
        assert_eq!(p.bookmarks[&16], "new");
        p.undo().unwrap();
        assert_eq!(p.bookmarks[&16], "original");
    }

    #[test]
    fn peer_renames_are_reviewed_and_both_decisions_reopen_in_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("review.slre");
        let mut app = SleuthreApp::default();
        let mut project = Project::new("sample".into(), dir.path().join("sample.bin"));
        for (addr, name) in [(16, "first"), (32, "second")] {
            project.functions.add_function(Function {
                start_address: addr,
                end_address: None,
                name: name.into(),
                calling_convention: CallingConvention::default(),
                stack_frame_size: 0,
            });
        }
        app.project = Some(project);
        for (author, address, new_name) in [("Jo", "0x10", "parse"), ("Lee", "0x20", "decode")] {
            app.receive_collab_event(&CollabEvent {
                kind: "rename".into(),
                author: author.into(),
                seq: 0,
                payload: serde_json::json!({"address":address, "new_name":new_name}),
            });
        }
        let project = app.project.as_ref().unwrap();
        assert_eq!(project.pending_actions().len(), 2);
        assert!(project.review_history.is_empty());
        assert_eq!(project.functions.functions[&16].name, "first");
        let ctx = egui::Context::default();
        click_review_button(&mut app, &ctx, "Approve");
        click_review_button(&mut app, &ctx, "Reject");
        let project = app.project.as_mut().unwrap();
        assert_eq!(project.undo_stack.len(), 1);
        assert!(project.pending_actions().is_empty());
        project.save_new(&path).unwrap();
        drop(app);

        let mut app = SleuthreApp::default();
        app.load_project_from_path(&path);
        let project = app.project.as_ref().unwrap();
        assert!(project.pending_actions().is_empty());
        assert_eq!(project.functions.functions[&16].name, "parse");
        assert_eq!(project.functions.functions[&32].name, "second");
        let history = &project.review_history;
        assert_eq!(history.len(), 2);
        for (record, (outcome, author, before)) in history.iter().zip([
            (ReviewDecision::Accepted, "Jo", "first"),
            (ReviewDecision::Rejected, "Lee", "second"),
        ]) {
            assert_eq!(record.decision, outcome);
            assert_eq!(record.proposal.origin, ProposalOrigin::Peer(author.into()));
            assert_eq!(record.before.as_deref(), Some(before));
        }
        app.approval_queue_open = true;
        let ctx = egui::Context::default();
        draw_review(&mut app, &ctx, vec![]);
        let frame = draw_review(&mut app, &ctx, vec![]);
        let labels: Vec<_> = frame
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect();
        for text in [
            "Accepted",
            "Rejected",
            "Peer · Jo",
            "Peer · Lee",
            "Function name at 0x10",
            "Function name at 0x20",
            "Before   first",
            "Before   second",
            "Applied   parse",
            "Proposed   decode",
        ] {
            assert!(labels.contains(&text), "missing {text} in {labels:?}");
        }
    }
}
