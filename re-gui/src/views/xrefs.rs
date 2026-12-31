//! Shared browser for the docked function view and the address-specific X window.
use std::ops::Bound::{Excluded, Unbounded};

use eframe::egui;
use re_core::analysis::xrefs::{Xref, XrefType};
use re_core::disasm::Disassembler;
use re_core::project::Project;

use super::preview::AddressIndex;
use crate::app::{SleuthreApp, Tab};
use crate::theme::SyntaxColors;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Address(u64),
    Function(u64),
}

impl Scope {
    fn address(self) -> u64 {
        match self {
            Self::Address(addr) | Self::Function(addr) => addr,
        }
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Direction {
    #[default]
    Both,
    Incoming,
    Outgoing,
}

#[derive(Default)]
pub(crate) struct Browser {
    address_only: bool,
    query: String,
    kind: Option<XrefType>,
    direction: Direction,
    // Source addresses are indexed once per project, never for the quick popup.
    sources: Option<Vec<u64>>,
    key: Option<(Scope, u64)>,
    rows: Vec<Xref>,
    incoming: usize,
    matches: Vec<usize>,
    matching_incoming: usize,
    selected: usize,
}

struct Context<'a> {
    project: &'a Project,
    index: &'a AddressIndex,
    syntax: &'a SyntaxColors,
    disasm: Option<&'a Disassembler>,
}

impl Browser {
    fn collect(&mut self, project: &Project, scope: Scope) {
        let address = scope.address();
        if self
            .key
            .is_some_and(|(_, generation)| generation != project.edit_generation())
        {
            self.sources = None;
        }
        let refs = &project.xrefs;
        self.rows.clear();
        if let Some(incoming) = refs.to_address_xrefs.get(&address) {
            self.rows.extend_from_slice(incoming);
            self.rows.sort_by_key(|r| r.from_address);
        }
        self.incoming = self.rows.len();
        if let Scope::Function(entry) = scope {
            // A reference at the first instruction must not hide later sites.
            // Never infer an unknown extent beyond the next function or segment.
            let sources = self.sources.get_or_insert_with(|| {
                let mut keys: Vec<_> = refs.from_address_xrefs.keys().copied().collect();
                keys.sort_unstable();
                keys
            });
            let functions = &project.functions.functions;
            let end = functions
                .get(&entry)
                .and_then(|f| f.end_address)
                .or_else(|| {
                    functions
                        .range((Excluded(entry), Unbounded))
                        .next()
                        .map(|(&addr, _)| addr)
                });
            if let Some(segment) = project.memory_map.segment_at(entry) {
                let start = sources.partition_point(|&addr| addr < entry);
                for &site in &sources[start..] {
                    if site - segment.start >= segment.size || end.is_some_and(|end| site >= end) {
                        break;
                    }
                    if let Some(outgoing) = refs.from_address_xrefs.get(&site) {
                        self.rows.extend_from_slice(outgoing);
                    }
                }
            }
        } else if let Some(outgoing) = refs.from_address_xrefs.get(&address) {
            self.rows.extend_from_slice(outgoing);
        }
        self.rows[self.incoming..].sort_by_key(|r| (r.from_address, r.to_address));
        self.key = Some((scope, project.edit_generation()));
    }

    fn filter(&mut self, project: &Project, index: &AddressIndex) {
        let query = self.query.trim().to_lowercase();
        let hex = query.strip_prefix("0x").unwrap_or(&query);
        let address_query = !hex.is_empty() && hex.bytes().all(|c| c.is_ascii_hexdigit());
        let matches_location = |address| {
            if address_query {
                let digits = format!("{address:08x}");
                if digits.contains(hex)
                    || digits.trim_start_matches('0') == hex.trim_start_matches('0')
                {
                    return true;
                }
                if query.starts_with("0x") {
                    return false;
                }
            }
            index
                .location(project, address)
                .is_some_and(|s| s.to_lowercase().contains(&query))
        };
        self.matches.clear();
        for (i, r) in self.rows.iter().enumerate() {
            if self.kind.is_some_and(|kind| r.xref_type != kind) {
                continue;
            }
            if query.is_empty()
                || kind_name(r.xref_type).to_lowercase().contains(&query)
                || matches_location(r.from_address)
                || matches_location(r.to_address)
            {
                self.matches.push(i);
            }
        }
        self.matching_incoming = self.matches.partition_point(|&i| i < self.incoming);
    }

    fn visible(&self) -> &[usize] {
        match self.direction {
            Direction::Both => &self.matches,
            Direction::Incoming => &self.matches[..self.matching_incoming],
            Direction::Outgoing => &self.matches[self.matching_incoming..],
        }
    }

    fn filtered(&self) -> bool {
        !self.query.is_empty() || self.kind.is_some() || self.direction != Direction::Both
    }

    fn controls(&mut self, ui: &mut egui::Ui, search_id: egui::Id, escape: bool) -> bool {
        let previous = self.kind;
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            let width = (ui.available_width() - 112.0).max(64.0);
            changed = ui
                .add(
                    egui::TextEdit::singleline(&mut self.query)
                        .id(search_id)
                        .desired_width(width)
                        .char_limit(256)
                        .hint_text("Filter by address, name or type…"),
                )
                .on_hover_text("Search either address, symbol or reference type. Use ↑ and ↓ to select, Enter to open.")
                .changed();
            egui::ComboBox::from_id_salt("kind")
                .selected_text(self.kind.map_or("All types", kind_name))
                .width(94.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.kind, None, "All types");
                    for kind in [
                        XrefType::Call,
                        XrefType::Jump,
                        XrefType::DataRead,
                        XrefType::DataWrite,
                        XrefType::StringRef,
                    ] {
                        ui.selectable_value(&mut self.kind, Some(kind), kind_name(kind));
                    }
                });
        });
        if escape && self.filtered() {
            self.clear();
            return true;
        }
        changed || previous != self.kind
    }

    fn clear(&mut self) {
        self.query.clear();
        self.kind = None;
        self.direction = Direction::Both;
    }
}

fn kind_name(kind: XrefType) -> &'static str {
    match kind {
        XrefType::Call => "Call",
        XrefType::Jump => "Jump",
        XrefType::DataRead => "Read",
        XrefType::DataWrite => "Write",
        XrefType::StringRef => "String",
    }
}

fn kind_color(kind: XrefType, syntax: &SyntaxColors) -> egui::Color32 {
    match kind {
        XrefType::Call => syntax.keyword,
        XrefType::Jump => syntax.mnemonic,
        XrefType::DataRead => syntax.number,
        XrefType::DataWrite => syntax.string,
        XrefType::StringRef => syntax.comment,
    }
}

impl Context<'_> {
    /// Only visible rows decode their source instruction. The destination
    /// preview reuses the same address resolver as the listing and jump bar.
    fn row(
        &self,
        ui: &mut egui::Ui,
        r: Xref,
        incoming: bool,
        selected: bool,
        height: f32,
    ) -> Option<u64> {
        let address = if incoming {
            r.from_address
        } else {
            r.to_address
        };
        let mapped = self.project.memory_map.contains_address(address);
        let name = self
            .index
            .location(self.project, address)
            .unwrap_or_default();
        let kind = kind_name(r.xref_type);
        let syntax = self.syntax;
        let width = ui.available_width();
        let response = ui.add_enabled(
            mapped,
            egui::Button::selectable(selected, egui::Atom::grow())
                .frame_when_inactive(selected)
                .min_size(egui::vec2(width, height)),
        );
        let rect = response.rect;
        let painter = ui.painter_at(rect);
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let mut heading = egui::text::LayoutJob::default();
        for (text, color) in [
            (format!("{address:08X}  "), syntax.link),
            (format!("{kind:<7} "), kind_color(r.xref_type, syntax)),
            (
                if mapped {
                    name.clone()
                } else {
                    format!("Unmapped  {name}")
                },
                syntax.text,
            ),
        ] {
            heading.append(
                &text,
                0.0,
                egui::TextFormat::simple(
                    font.clone(),
                    if mapped { color } else { syntax.text_dim },
                ),
            );
        }
        let mut code = egui::text::LayoutJob::default();
        let mut append = |text: &str, color| {
            code.append(text, 0.0, egui::TextFormat::simple(font.clone(), color));
        };
        let site = r.from_address;
        if !incoming {
            append(&format!("{site:08X}  "), syntax.address);
        }
        if self.project.memory_map.is_executable(site)
            && let Some(insn) = self
                .disasm
                .and_then(|d| d.disassemble_one(&self.project.memory_map, site).ok())
        {
            append(
                &format!("{:<7} ", insn.mnemonic),
                syntax.mnemonic_color(&insn),
            );
            super::operands::append(&insn.op_str, self.project.arch, syntax, mapped, &mut append);
        } else if let Some(segment) = self.project.memory_map.segment_at(site)
            && let Ok(offset) = usize::try_from(site - segment.start)
            && let Some(byte) = segment.data.get(offset)
        {
            append(&format!("Byte  {byte:02X}"), syntax.bytes);
        } else {
            append("Source unavailable", syntax.text_dim);
        }

        let left = rect.left() + 50.0;
        let direction = if incoming { "From" } else { "To" };
        painter.text(
            rect.left_top() + egui::vec2(8.0, 3.0),
            egui::Align2::LEFT_TOP,
            direction,
            egui::FontId::proportional(12.0),
            syntax.text_dim,
        );
        for (mut job, y) in [(heading, rect.top() + 2.0), (code, rect.center().y)] {
            job.wrap.max_width = (rect.right() - left - 5.0).max(1.0);
            job.wrap.max_rows = 1;
            job.wrap.break_anywhere = true;
            painter.galley(egui::pos2(left, y), painter.layout_job(job), syntax.text);
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::Role::Button,
                mapped,
                selected,
                format!("{direction} {address:08X} {kind} {name}"),
            )
        });
        let mut jump = response.clicked().then_some(address);
        response.context_menu(|ui| {
            for (title, endpoint) in [("Source", r.from_address), ("Target", r.to_address)] {
                if ui
                    .add_enabled(
                        self.project.memory_map.contains_address(endpoint),
                        egui::Button::new(format!("{title}  {endpoint:08X}")),
                    )
                    .clicked()
                {
                    jump = Some(endpoint);
                    ui.close();
                }
            }
            if ui.button("Copy address").clicked() {
                ui.ctx().copy_text(format!("0x{address:X}"));
                ui.close();
            }
        });
        response
            .on_hover_ui(|ui| {
                self.index
                    .show(ui, self.project, self.disasm, syntax, address)
            })
            .on_disabled_hover_text("This address is outside the mapped segments.");
        jump
    }
}

#[derive(Default)]
struct Action {
    jump: Option<u64>,
    close: bool,
}

impl Browser {
    fn show(
        &mut self,
        ui: &mut egui::Ui,
        cx: &Context<'_>,
        scope: Scope,
        keyboard: bool,
        popup: bool,
    ) -> Action {
        let mut action = Action::default();
        let search = ui.scope_id().with("xref_search");
        let focused = ui.memory(|m| m.has_focus(search));
        let active = keyboard
            && !egui::Popup::is_any_open(ui.ctx())
            && (focused || ui.memory(|m| m.focused().is_none()));
        let key = |k| {
            active
                && ui
                    .input_mut(|i| i.modifiers.is_none() && i.consume_key(egui::Modifiers::NONE, k))
        };
        let up = key(egui::Key::ArrowUp);
        let down = key(egui::Key::ArrowDown);
        let enter = key(egui::Key::Enter);
        let escape = key(egui::Key::Escape);
        if escape && !self.filtered() {
            ui.memory_mut(|m| m.surrender_focus(search));
            action.close = popup;
        }
        let opening = popup && self.key.is_none();
        let refresh = self.key != Some((scope, cx.project.edit_generation()));
        if refresh {
            self.collect(cx.project, scope);
        }
        let edited = self.controls(ui, search, escape);
        // Request focus after rendering so the shortcut's X doesn't become a filter.
        if opening {
            ui.memory_mut(|m| m.request_focus(search));
        }
        if edited || refresh {
            self.filter(cx.project, cx.index);
        }
        let before = self.direction;
        let mut clear = false;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut self.direction,
                Direction::Both,
                format!("All ({})", self.matches.len()),
            );
            ui.selectable_value(
                &mut self.direction,
                Direction::Incoming,
                format!("Incoming ({})", self.matching_incoming),
            );
            ui.selectable_value(
                &mut self.direction,
                Direction::Outgoing,
                format!("Outgoing ({})", self.matches.len() - self.matching_incoming),
            );
            if self.filtered() && ui.link("Clear").clicked() {
                clear = true;
            }
        });
        if clear {
            self.clear();
            self.filter(cx.project, cx.index);
        }
        ui.separator();
        let reset = refresh || edited || clear || self.direction != before;
        if reset {
            self.selected = 0;
        }
        let total = self.visible().len();
        if total == 0 {
            ui.weak(if self.rows.is_empty() {
                "No references in this scope."
            } else {
                "No matching references. Clear the filters to see all."
            });
            return action;
        }
        if up {
            self.selected = self.selected.saturating_sub(1);
        } else if down {
            self.selected = (self.selected + 1).min(total - 1);
        }
        let index = self.visible()[self.selected];
        let r = self.rows[index];
        let other = if index < self.incoming {
            r.from_address
        } else {
            r.to_address
        };
        let mapped = cx.project.memory_map.contains_address(other);
        if enter && mapped {
            action.jump = Some(other);
        }

        let height = (ui.text_style_height(&egui::TextStyle::Monospace) * 2.0 + 6.0).ceil();
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt("xref_rows")
            .auto_shrink([false, true]);
        if reset {
            scroll = scroll.vertical_scroll_offset(0.0);
        }
        if popup {
            scroll = scroll.max_height((ui.ctx().content_rect().height() * 0.45).min(350.0));
        }
        scroll.show_rows(ui, height, total, |ui, range| {
            if up || down {
                let step = height + ui.spacing().item_spacing.y;
                let top = ui.max_rect().top() + (self.selected as f32 - range.start as f32) * step;
                let rect = egui::Rect::from_min_size(
                    egui::pos2(ui.max_rect().left(), top),
                    egui::vec2(1.0, height),
                );
                ui.scroll_to_rect(rect, None);
            }
            for pos in range {
                let i = self.visible()[pos];
                if pos > 0 && pos == self.matching_incoming && self.direction == Direction::Both {
                    ui.painter().hline(
                        ui.available_rect_before_wrap().x_range(),
                        ui.cursor().top() - 2.0,
                        ui.visuals().widgets.noninteractive.bg_stroke,
                    );
                }
                if let Some(addr) = cx.row(
                    ui,
                    self.rows[i],
                    i < self.incoming,
                    pos == self.selected,
                    height,
                ) {
                    action.jump = Some(addr);
                }
            }
        });
        if action.jump.is_some() {
            ui.memory_mut(|m| m.surrender_focus(search));
        }
        action
    }
}

impl SleuthreApp {
    pub(crate) fn reset_xrefs(&mut self) {
        self.xref_address = None;
        self.xref_popup = Browser::default();
        self.xref_browser = Browser::default();
    }

    fn reference_tab(&self, address: u64) -> Tab {
        if self.disasm.is_some()
            && self
                .project
                .as_ref()
                .is_some_and(|p| p.memory_map.is_executable(address))
        {
            Tab::Disassembly
        } else {
            Tab::HexView
        }
    }

    pub(crate) fn show_xref_dialog(&mut self, ctx: &egui::Context) {
        let (Some(addr), Some(project)) = (self.xref_address, &self.project) else {
            return;
        };
        let cx = Context {
            project,
            index: &self.address_index,
            syntax: &self.syntax,
            disasm: self.disasm.as_ref(),
        };
        let mut open = true;
        let mut action = Action::default();
        let size = ctx.content_rect().size();
        let width = 520.0_f32.min(size.x - 36.0).max(200.0);
        egui::Window::new(format!("References · {addr:08X}"))
            .id(egui::Id::unique("instruction_xrefs"))
            .default_width(width)
            .default_pos(
                ctx.content_rect().center() - egui::vec2(width * 0.5, (size.y * 0.3).min(200.0)),
            )
            .open(&mut open)
            .show(ctx, |ui| {
                ui.set_min_width(width.min(305.0));
                if let Some(label) = cx.index.location(project, addr) {
                    ui.add(
                        egui::Label::new(egui::RichText::new(label).color(cx.syntax.label))
                            .truncate(),
                    );
                }
                action = self
                    .xref_popup
                    .show(ui, &cx, Scope::Address(addr), true, true);
            });
        if let Some(destination) = action.jump {
            self.focus_or_open_tab(self.reference_tab(destination));
            self.follow_reference(addr, destination);
        }
        if !open || action.close || action.jump.is_some() {
            self.xref_address = None;
            self.xref_popup = Browser::default();
        }
    }

    pub(crate) fn show_xrefs(&mut self, ui: &mut egui::Ui) {
        let Some(project) = &self.project else {
            ui.label("Open a binary to inspect references.");
            return;
        };
        let cursor = self.cursor();
        let function = self.function_at_cursor();
        let keyboard = !self.any_modal_active() && self.active_tab == Tab::Xrefs;
        let cx = Context {
            project,
            index: &self.address_index,
            syntax: &self.syntax,
            disasm: self.disasm.as_ref(),
        };
        ui.horizontal_wrapped(|ui| {
            if function.is_some() {
                ui.selectable_value(&mut self.xref_browser.address_only, false, "Function")
                    .on_hover_text(
                        "Incoming at the function entry and outgoing from all its instructions",
                    );
                ui.selectable_value(&mut self.xref_browser.address_only, true, "Address")
                    .on_hover_text("Only references at the selected address");
                ui.separator();
            }
            ui.weak("↑ ↓  Select    Enter  Open");
        });
        let scope = function
            .filter(|_| !self.xref_browser.address_only)
            .map_or(Scope::Address(cursor), Scope::Function);
        let addr = scope.address();
        ui.horizontal(|ui| {
            ui.monospace(egui::RichText::new(format!("{addr:08X}")).color(cx.syntax.link));
            if let Some(label) = cx.index.location(project, addr) {
                ui.add(
                    egui::Label::new(egui::RichText::new(label).color(cx.syntax.label)).truncate(),
                );
            }
        });
        let action = self.xref_browser.show(ui, &cx, scope, keyboard, false);
        if let Some(destination) = action.jump {
            self.deferred_tab = Some(self.reference_tab(destination));
            self.follow_reference(cursor, destination);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use re_core::analysis::functions::Function;
    use re_core::memory::{MemorySegment, Permissions};

    fn sample() -> Project {
        let mut project = Project::new("refs".into(), "fixture".into());
        project
            .memory_map
            .add_segment(MemorySegment {
                name: "code".into(),
                start: 0x1000,
                size: 0x400,
                data: vec![0; 0x400],
                permissions: Permissions::READ | Permissions::EXECUTE,
            })
            .unwrap();
        project
            .memory_map
            .add_segment(MemorySegment {
                name: "data".into(),
                start: 0x3000,
                size: 16,
                data: vec![0; 16],
                permissions: Permissions::READ,
            })
            .unwrap();
        for (start_address, name) in [(0x1000, "entry"), (0x1200, "Worker")] {
            project.functions.add_function(Function {
                start_address,
                name: name.into(),
                end_address: None,
                calling_convention: Default::default(),
                stack_frame_size: 0,
            });
        }
        for (from_address, to_address, xref_type) in [
            (0x1204, 0x1000, XrefType::Call),
            (0x1130, 0x1200, XrefType::Jump),
            (0x1000, 0x3000, XrefType::DataRead),
            (0x1000, 0x3000, XrefType::StringRef),
            (0x1200, 0x1204, XrefType::Jump),
            (0x1400, 0x1200, XrefType::DataWrite),
        ] {
            project.xrefs.add_xref(Xref {
                from_address,
                to_address,
                xref_type,
            });
        }
        project
    }

    #[test]
    fn function_collects_entry_and_later_sites_up_to_the_next_function_or_segment_end() {
        let mut project = sample();
        let mut browser = Browser::default();
        browser.collect(&project, Scope::Function(0x1000));
        assert_eq!(browser.incoming, 1);
        assert_eq!(
            browser
                .rows
                .iter()
                .map(|r| r.from_address)
                .collect::<Vec<_>>(),
            [0x1204, 0x1000, 0x1000, 0x1130]
        );
        browser.collect(&project, Scope::Address(0x1000));
        assert_eq!(browser.rows.len(), 3);
        browser.collect(&project, Scope::Function(0x1200));
        assert_eq!(browser.rows.len() - browser.incoming, 2);
        project
            .functions
            .functions
            .get_mut(&0x1000)
            .unwrap()
            .end_address = Some(0x1130);
        browser.collect(&project, Scope::Function(0x1000));
        assert_eq!(browser.rows.len(), 3);
    }

    #[test]
    fn patched_instruction_adds_a_source_to_an_open_function_browser() {
        let mut project = sample();
        let mut browser = Browser::default();
        let scope = Scope::Function(0x1000);
        browser.collect(&project, scope);
        let has_call = |b: &Browser| {
            b.rows
                .iter()
                .any(|r| r.from_address == 0x1010 && r.to_address == 0x1200)
        };
        assert!(!has_call(&browser));
        // call 0x1200 at 0x1010, following eight two-byte ADD instructions.
        project
            .patch_memory(0x1010, &[0xe8, 0xeb, 0x01, 0, 0])
            .unwrap();
        browser.collect(&project, scope);
        assert!(has_call(&browser));
        project.undo().unwrap();
        browser.collect(&project, scope);
        assert!(!has_call(&browser));
    }

    #[test]
    fn direction_kind_name_and_address_filters_keep_distinct_records() {
        let project = sample();
        let index = AddressIndex::new(&project);
        let mut browser = Browser::default();
        browser.collect(&project, Scope::Function(0x1000));
        browser.query = "wOrKeR".into();
        browser.filter(&project, &index);
        assert_eq!(browser.visible(), [0, 3]);
        browser.direction = Direction::Outgoing;
        assert_eq!(browser.visible(), [3]);
        browser.query = "0X1130".into();
        browser.filter(&project, &index);
        assert_eq!(browser.visible(), [3]);
        browser.query = "0x0000000000003000".into();
        browser.kind = Some(XrefType::StringRef);
        browser.filter(&project, &index);
        assert_eq!(browser.visible(), [2]);
        browser.direction = Direction::Incoming;
        assert!(browser.visible().is_empty());
        browser.clear();
        browser.filter(&project, &index);
        assert_eq!(browser.visible().len(), 4);
    }
}
