//! Command bar search, results and actions.
use super::{
    COMPARE_LABEL, CloseTabs, CodeComparison, CommandAction, GOTO_SHORTCUT, GRAPH_COMPARE_LABEL,
    LayoutStep, List, SleuthreApp, Tab, egui, fuzzy_match, reopen, truncate_str,
};
use crate::app::{CommandBarResult, CommandBarResultKind};

impl SleuthreApp {
    pub(super) fn open_command_bar(&mut self, ctx: &egui::Context, input: &str) {
        self.command_bar_active = true;
        self.command_bar_input = input.to_owned();
        self.command_bar_results.clear();
        if !input.is_empty() {
            self.update_command_bar_results();
        }
        ctx.memory_mut(|memory| memory.request_focus(egui::Id::unique("command_bar")));
    }

    pub(super) fn open_bookmark(&mut self) {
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
            .and_then(|project| project.bookmarks().get(&address))
            .cloned()
            .unwrap_or_default();
    }

    pub(super) fn show_command_bar(&mut self, ui: &mut egui::Ui) {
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

    pub(super) fn can_manage_active_tab(&self) -> bool {
        self.project.is_some()
            && !self.any_modal_active()
            && self.workspace.focus_origin.is_none()
            && self.dock_state.find_tab(&self.active_tab).is_some()
    }

    pub(super) fn pin_action_label(&self) -> &'static str {
        if self.workspace.layouts.is_pinned(self.active_tab) {
            "Unpin Active Tab"
        } else {
            "Pin Active Tab"
        }
    }

    pub(super) fn execute_command_action(&mut self, action: CommandAction, ctx: &egui::Context) {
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
}
