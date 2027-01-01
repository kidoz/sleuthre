use super::*;

#[test]
fn worker_load_renders_and_reopens_a_saved_project() {
    let path = std::env::var_os("SLEUTHRE_TEST_BINARY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../re-core/tests/fixtures/triage.pe")
        });
    let ctx = egui::Context::default();
    let mut app = SleuthreApp::default();
    app.start_file_load(&ctx, path, re_core::loader::load_binary_from_bytes);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while app.is_loading() {
        assert!(std::time::Instant::now() < deadline, "worker timed out");
        app.poll_load();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(app.project.is_some(), "{}", app.output);
    assert!(app.entropy_map.as_ref().unwrap().count > 0);
    assert!(!draw(&mut app, &ctx, 1200.0, vec![]).shapes.is_empty());
    let dir = tempfile::tempdir().unwrap();
    let saved = dir.path().join("worker.slre");
    let count = app.project.as_ref().unwrap().functions.functions.len();
    assert!(count > 0);
    assert!(app.save_to(&saved));
    let address = app.current_address;
    app.project
        .as_mut()
        .unwrap()
        .set_comment(address, Some("worker edit"));
    app.save_project(false);
    assert!(app.finish_test_save());
    assert!(!app.has_edits());
    drop(app);
    let mut reopened = SleuthreApp::default();
    reopened.set_project(Project::load(&saved).unwrap());
    assert_eq!(
        reopened.project.as_ref().unwrap().functions.functions.len(),
        count
    );
    assert!(reopened.triage.is_some());
    assert_eq!(
        reopened.project.as_ref().unwrap().comments()[&address],
        "worker edit"
    );
    assert!(!draw(&mut reopened, &ctx, 1200.0, vec![]).shapes.is_empty());
}

fn fixture() -> SleuthreApp {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../re-core/tests/fixtures/triage.pe");
    let result = re_core::analysis::pipeline::analyze_binary_with_triage(
        &path,
        AnalysisMode::Normal,
        None,
        |_| {},
    )
    .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(LoadProgress::Done(Ok(Box::new(
        crate::app::LoadedAnalysis::new(result, None, &AnalysisCancellation::new()).unwrap(),
    ))))
    .unwrap();
    let mut app = SleuthreApp::default();
    app.load_receiver = Some(rx);
    app.poll_load();
    app
}

fn draw(
    app: &mut SleuthreApp,
    ctx: &egui::Context,
    width: f32,
    events: Vec<egui::Event>,
) -> egui::FullOutput {
    use eframe::App;
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(width, 560.0),
        )),
        events,
        ..Default::default()
    };
    let mut frame = eframe::Frame::_new_kittest();
    let mut output = ctx.run_ui(input, |ui| app.ui(ui, &mut frame));
    output.textures_delta.clear();
    output
}

fn click(app: &mut SleuthreApp, ctx: &egui::Context, text: &str) {
    click_at_width(app, ctx, 800.0, text);
}

fn click_at_width(app: &mut SleuthreApp, ctx: &egui::Context, width: f32, text: &str) {
    draw(app, ctx, width, vec![]);
    let frame = draw(app, ctx, width, vec![]);
    let pos = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == text => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing {text}"));
    click_at(app, ctx, width, pos);
}

fn click_at(app: &mut SleuthreApp, ctx: &egui::Context, width: f32, pos: egui::Pos2) {
    for pressed in [true, false] {
        draw(
            app,
            ctx,
            width,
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
fn symbol_and_string_links_open_the_selected_address() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    crate::setup_fonts(&ctx);
    app.focus_or_open_tab(Tab::Imports);
    click(&mut app, &ctx, "OutputDebugStringA");
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert_eq!(app.cursor(), 0x140003038);
    app.focus_or_open_tab(Tab::Strings);
    // Byte 80 is inside a multi-byte character.
    app.project.as_mut().unwrap().strings.strings[0].value = format!("{}界", "a".repeat(79));
    click(&mut app, &ctx, "14000304A");
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.cursor(), 0x14000304a);
    assert_eq!(
        app.project.as_mut().unwrap().navigate_back(),
        Some(0x140003038)
    );
}

#[test]
fn symbol_groups_and_xrefs_follow_the_preview_without_moving_the_cursor() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    app.project
        .as_mut()
        .unwrap()
        .imports
        .push(re_core::loader::Import {
            name: "MessageBoxW".into(),
            library: "USER32.dll".into(),
            address: 0x140003088,
        });
    app.focus_or_open_tab(Tab::Imports);
    click(&mut app, &ctx, "▼   KERNEL32.dll");
    let folded = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&folded, "OutputDebugStringA").is_none());
    assert!(graph_text(&folded, "MessageBoxW").is_some());
    click(&mut app, &ctx, "Expand all");
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowUp)]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::X)]);
    assert_eq!(app.xref_address, Some(0x140003038));
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    click(&mut app, &ctx, "Referenced");
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "1 of 2 imports").is_some());
    assert!(graph_text(&frame, "MessageBoxW").is_none());
    let source = graph_text(&frame, "14000100B  call").unwrap();
    click_at(&mut app, &ctx, 800.0, source + egui::vec2(12.0, 6.0));
    assert_eq!(app.cursor(), 0x14000100b);
    assert_eq!(
        app.project.as_mut().unwrap().navigate_back(),
        Some(0x140003038)
    );
}

#[test]
fn symbol_search_uses_export_sections_and_does_not_consume_typed_x() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.project.as_mut().unwrap().exports = vec![
        re_core::loader::Export {
            name: "Initialize".into(),
            address: 0x140001004,
        },
        re_core::loader::Export {
            name: "Constants".into(),
            address: 0x140002000,
        },
    ];
    app.focus_or_open_tab(Tab::Exports);
    draw(&mut app, &ctx, 1100.0, vec![]);
    let frame = draw(&mut app, &ctx, 1100.0, vec![]);
    let input = graph_text(&frame, "Name, section").unwrap();
    click_at(&mut app, &ctx, 1100.0, input + egui::vec2(12.0, 6.0));
    let result = draw(
        &mut app,
        &ctx,
        1100.0,
        vec![press(egui::Key::X), egui::Event::Text(".TeXt".into())],
    );
    assert!(app.xref_address.is_none());
    assert!(graph_text(&result, "1 of 2 exports").is_some());
    assert!(graph_text(&result, "Constants").is_none());
    draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert_eq!(app.cursor(), 0x140001004);
}

#[test]
fn symbol_preview_does_not_open_unresolved_or_unmapped_imports() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    app.project.as_mut().unwrap().imports = [0, u64::MAX]
        .into_iter()
        .map(|address| re_core::loader::Import {
            name: format!("unknown_{address:X}"),
            library: String::new(),
            address,
        })
        .collect();
    app.focus_or_open_tab(Tab::Imports);
    click(&mut app, &ctx, "unknown_0");
    for key in [
        egui::Key::Enter,
        egui::Key::X,
        egui::Key::ArrowDown,
        egui::Key::Enter,
        egui::Key::X,
    ] {
        let frame = draw(&mut app, &ctx, 800.0, vec![press(key)]);
        assert!(graph_text(&frame, "No mapped address").is_some());
        assert!(graph_text(&frame, "Group by library").is_none());
        assert_eq!(app.active_tab, Tab::Imports);
        assert!(app.xref_address.is_none());
        assert_eq!(app.cursor(), origin);
    }
}

#[test]
fn symbol_sort_and_filter_controls_handle_library_names_and_hex_addresses() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.project
        .as_mut()
        .unwrap()
        .imports
        .push(re_core::loader::Import {
            name: "Alpha".into(),
            library: "USER32.dll".into(),
            address: 0x140003080,
        });
    app.focus_or_open_tab(Tab::Imports);
    click(&mut app, &ctx, "Group by library");
    let width = 1150.0;
    let frame = draw(&mut app, &ctx, width, vec![]);
    let column = |frame: &egui::FullOutput, title: &str| {
        frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == title && t.pos.x > 350.0 => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap()
    };
    click_at(&mut app, &ctx, width, column(&frame, "Name"));
    let sorted = draw(&mut app, &ctx, width, vec![]);
    assert!(
        graph_text(&sorted, "Alpha").unwrap().y
            < graph_text(&sorted, "OutputDebugStringA").unwrap().y
    );
    click_at(&mut app, &ctx, width, column(&sorted, "Xrefs"));
    let sorted = draw(&mut app, &ctx, width, vec![]);
    assert!(
        graph_text(&sorted, "OutputDebugStringA").unwrap().y
            < graph_text(&sorted, "Alpha").unwrap().y
    );
    let input = graph_text(&sorted, "Name, library").unwrap();
    click_at(&mut app, &ctx, width, input + egui::vec2(12.0, 6.0));
    let frame = draw(
        &mut app,
        &ctx,
        width,
        vec![egui::Event::Text("user32".into())],
    );
    assert!(graph_text(&frame, "Alpha").is_some());
    assert!(graph_text(&frame, "OutputDebugStringA").is_none());
    draw(&mut app, &ctx, width, vec![press(egui::Key::Escape)]);
    let frame = draw(
        &mut app,
        &ctx,
        width,
        vec![egui::Event::Text("0X140003038".into())],
    );
    assert!(graph_text(&frame, "OutputDebugStringA").is_some());
    assert!(graph_text(&frame, "Alpha").is_none());
    let clear = graph_text(&frame, "Clear filters").unwrap();
    click_at(&mut app, &ctx, width, clear + egui::vec2(12.0, 6.0));
    let cleared = draw(&mut app, &ctx, width, vec![]);
    assert!(graph_text(&cleared, "Alpha").is_some());
}

#[test]
fn strings_preview_follows_keys_and_opens_references_at_the_preview_address() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    app.focus_or_open_tab(Tab::Strings);
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::X)]);
    assert_eq!(app.xref_address, Some(0x14000304a));
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(app.xref_address.is_none());
    click(&mut app, &ctx, "Referenced");
    click(&mut app, &ctx, "Xrefs (2)");
    assert_eq!(app.xref_address, Some(0x140002000));
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert_eq!(app.cursor(), 0x140001004);
    assert_eq!(
        app.project.as_mut().unwrap().navigate_back(),
        Some(0x140002000)
    );
}

#[test]
fn strings_search_handles_typed_shortcuts_and_enter_opens_the_match_in_hex() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::Strings);
    let width = 1280.0;
    draw(&mut app, &ctx, width, vec![]);
    let frame = draw(&mut app, &ctx, width, vec![]);
    let input = graph_text(&frame, "Search strings").unwrap();
    click_at(&mut app, &ctx, width, input + egui::vec2(12.0, 6.0));
    let single = draw(
        &mut app,
        &ctx,
        width,
        vec![press(egui::Key::X), egui::Event::Text("x".into())],
    );
    assert!(app.xref_address.is_none());
    assert!(graph_text(&single, "1 of 3 strings").is_some()); // fixture
    let none = draw(&mut app, &ctx, width, vec![egui::Event::Text("x".into())]);
    assert!(graph_text(&none, "No matching strings").is_some());
    draw(&mut app, &ctx, width, vec![press(egui::Key::Escape)]);
    let matched = draw(
        &mut app,
        &ctx,
        width,
        vec![egui::Event::Text("tRiAge".into())],
    );
    assert!(graph_text(&matched, "1 of 3 strings").is_some());
    draw(&mut app, &ctx, width, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.cursor(), 0x140002000);
}

#[test]
fn strings_encoding_and_sort_controls_update_the_visible_rows() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::Strings);
    click(&mut app, &ctx, "All encodings");
    click(&mut app, &ctx, "UTF-16 BE");
    let filtered = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&filtered, "No matching strings").is_some());
    click(&mut app, &ctx, "Clear filters");
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    let address_header = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.pos.x > 350.0 && t.galley.text() == "Address ↑" => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap();
    click_at(&mut app, &ctx, 800.0, address_header);
    let sorted = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(
        graph_text(&sorted, "140003064").unwrap().y < graph_text(&sorted, "140002000").unwrap().y
    );
    click(&mut app, &ctx, "sleuthre triage fixture");
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.cursor(), 0x140002000);
}

fn structures_fixture() -> SleuthreApp {
    use re_core::types::{CompoundType, StructField, parse_type_str};
    let mut app = fixture();
    let p = app.project.as_mut().unwrap();
    p.types.add_type(CompoundType::Struct {
        name: "Header".into(),
        size: 12,
        fields: [("id", 0, "uint32_t"), ("résumé", 4, "char*")]
            .into_iter()
            .map(|(name, offset, ty)| StructField {
                name: name.into(),
                offset,
                type_ref: parse_type_str(ty),
                bit_size: None,
                bit_offset: None,
            })
            .collect(),
    });
    p.types.add_type(CompoundType::Enum {
        name: "Mode".into(),
        size: 4,
        variants: vec![("Visible".into(), 1)],
    });
    p.add_struct_overlay(re_core::project::StructOverlay {
        address: 0x140002000,
        type_name: "Header".into(),
        count: 1,
        label: "sample".into(),
    });
    app.focus_or_open_tab(Tab::Structures);
    app
}

#[test]
fn structures_filter_expands_matched_field_and_hex_jump_preserves_origin() {
    let mut app = structures_fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    click(&mut app, &ctx, "Find type, field, variant or offset…");
    let filtered = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("RÉSUMÉ".into())],
    );
    assert!(graph_text(&filtered, "1 of 2 types").is_some());
    assert!(graph_text(&filtered, "Overlay + 0x4").is_some());
    assert!(graph_text(&filtered, "74 68 72 65").is_some());
    assert_eq!(app.cursor(), origin);
    click(&mut app, &ctx, "140002004");
    draw(&mut app, &ctx, 800.0, vec![]);
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.cursor(), 0x140002004);
    assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
}

#[test]
fn signature_badge_opens_scored_evidence_and_filters_conflicts() {
    use re_core::analysis::type_propagation::{SignatureAnchor, SignatureEvidence};
    use re_core::types::SignatureSource;
    let mut app = fixture();
    let ctx = egui::Context::default();
    let entry = 0x140001000;
    let width = 1280.;
    let anchor = SignatureAnchor {
        function: entry + 32,
        parameter: None,
        source: Some(SignatureSource::Manual),
        type_name: "uint32_t".into(),
        promoted_to: None,
    };
    let row = SignatureEvidence {
        parameter: None,
        confidence: 90,
        transfers: 1,
        sources: 1,
        anchor: anchor.clone(),
        conflict: None,
        applied: true,
    };
    app.project.as_mut().unwrap().signature_evidence.insert(
        entry,
        vec![
            row.clone(),
            SignatureEvidence {
                parameter: Some(1),
                anchor: SignatureAnchor {
                    parameter: Some(0),
                    type_name: "int8_t".into(),
                    promoted_to: Some("int32_t".into()),
                    ..anchor.clone()
                },
                ..row.clone()
            },
            SignatureEvidence {
                parameter: Some(0),
                confidence: 0,
                sources: 2,
                applied: false,
                conflict: Some(SignatureAnchor {
                    type_name: "char*".into(),
                    function: entry + 64,
                    ..anchor
                }),
                ..row
            },
        ],
    );
    app.current_address = entry;
    app.focus_or_open_tab(Tab::Decompiler);
    click_at_width(&mut app, &ctx, width, "⚠ signature conflict");
    let frame = draw(&mut app, &ctx, width, vec![]);
    assert_eq!(app.active_tab, Tab::InferenceEvidence);
    assert!(app.inference_signatures);
    assert_eq!(app.inference_filter, format!("{entry:#x}"));
    assert!(graph_text(&frame, "90/100").is_some());
    assert!(graph_text(&frame, "int8_t → int32_t · manual 0x140001020 arg0").is_some());
    assert!(graph_text(&frame, "uint32_t · manual 0x140001020 return vs char*").is_some());
    click_at_width(&mut app, &ctx, width, "Conflicts only");
    let frame = draw(&mut app, &ctx, width, vec![]);
    assert!(graph_text(&frame, "90/100").is_none());
    assert!(graph_text(&frame, "arg0").is_some());
    click_at_width(&mut app, &ctx, width, "Open 0x140001000");
    draw(&mut app, &ctx, width, vec![]);
    assert_eq!(app.active_tab, Tab::Decompiler);
    assert_eq!(app.current_address, entry);
}

#[test]
fn grouped_layout_preview_and_edit_select_the_correct_union_view() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let entry = 0x140001000;
    let width = 1280.;
    let p = app.project.as_mut().unwrap();
    let bytes = [0x89, 0x11, 0x66, 0x89, 0x11, 0xc3];
    p.memory_map.write_data(entry, &bytes).unwrap();
    p.edit_function(
        entry,
        re_core::project::FunctionChange::Resize(entry + bytes.len() as u64),
    )
    .unwrap();
    p.struct_candidates = re_core::analysis::struct_inference::infer_struct_candidates(
        &p.memory_map,
        &p.functions,
        p.arch,
    );
    p.struct_candidates.retain(|c| c.function == entry);
    let key = (entry, "rcx".into());
    app.inference_expanded.insert(key.clone());
    app.inference_type_names.insert(key.clone(), "A".repeat(64));
    app.focus_or_open_tab(Tab::InferenceEvidence);
    draw(&mut app, &ctx, width, vec![]);
    let frame = draw(&mut app, &ctx, width, vec![]);
    assert!(graph_text(&frame, "Suggested layout").is_some());
    assert!(graph_text(&frame, "Accept grouped layout").is_none());
    app.inference_type_names.insert(key, String::new());
    draw(&mut app, &ctx, width, vec![]);
    click_at_width(&mut app, &ctx, width, "Accept grouped layout");
    let frame = draw(&mut app, &ctx, width, vec![]);
    assert!(graph_text(&frame, "view_0.u16").is_some());
    assert!(graph_text(&frame, "view_0.u32").is_some());
    click_at_width(&mut app, &ctx, width, "Edit field");
    assert_eq!(app.active_tab, Tab::Structures);
    draw(&mut app, &ctx, width, vec![]);
    draw(&mut app, &ctx, width, vec![egui::Event::Text("low".into())]);
    click_at_width(&mut app, &ctx, width, "Save field");
    let p = app.project.as_mut().unwrap();
    let ds = p.disassembler().unwrap();
    let code = p.decompile_at(&ds, entry).unwrap().text;
    assert!(
        code.contains("->view_0.low =") && code.contains("->view_0.u32 ="),
        "{code}"
    );
    p.undo().unwrap();
    assert!(
        p.decompile_at(&ds, entry)
            .unwrap()
            .text
            .contains("->view_0.u16")
    );
}

#[test]
fn edit_a_recovered_member_from_the_evidence_panel() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let entry = 0x140001000;
    let width = 1280.;
    let p = app.project.as_mut().unwrap();
    let bytes = [0x8b, 1, 0x89, 0x41, 8, 0xc3];
    p.memory_map.write_data(entry, &bytes).unwrap();
    p.edit_function(
        entry,
        re_core::project::FunctionChange::Resize(entry + bytes.len() as u64),
    )
    .unwrap();
    p.struct_candidates = re_core::analysis::struct_inference::infer_struct_candidates(
        &p.memory_map,
        &p.functions,
        p.arch,
    );
    p.struct_candidates.retain(|c| c.function == entry);
    app.inference_expanded.insert((entry, "rcx".into()));
    app.focus_or_open_tab(Tab::InferenceEvidence);
    click_at_width(&mut app, &ctx, width, "Accept");
    click_at_width(&mut app, &ctx, width, "Edit field");
    assert_eq!(app.active_tab, Tab::Structures);
    let frame = draw(&mut app, &ctx, width, vec![]);
    assert!(graph_text(&frame, "Save field").is_some());
    draw(
        &mut app,
        &ctx,
        width,
        vec![egui::Event::Text("total".into())],
    );
    click_at_width(&mut app, &ctx, width, "Save field");
    let p = app.project.as_mut().unwrap();
    let ds = p.disassembler().unwrap();
    let code = p.decompile_at(&ds, entry).unwrap().text;
    assert!(
        code.contains("->total") && code.contains("->field_8 ="),
        "{code}"
    );
    p.undo().unwrap();
    assert!(
        p.decompile_at(&ds, entry)
            .unwrap()
            .text
            .contains("->field_0")
    );
}

#[test]
fn structures_inline_edit_and_cancel_keep_the_exact_field_target() {
    let mut app = structures_fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    draw(&mut app, &ctx, 1100.0, vec![]);
    draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::ArrowDown)]);
    draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::F2)]);
    let frame = draw(&mut app, &ctx, 1100.0, vec![]);
    assert!(graph_text(&frame, "Save field").is_some());
    draw(
        &mut app,
        &ctx,
        1100.0,
        vec![egui::Event::Text("summary".into())],
    );
    draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
    assert!(!app.any_modal_active());
    click(&mut app, &ctx, "Edit field");
    draw(&mut app, &ctx, 800.0, vec![]);
    let frame = draw(&mut app, &ctx, 800.0, vec![egui::Event::Text("id".into())]);
    assert!(graph_text(&frame, "Field name already exists.").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert!(app.any_modal_active());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(!app.any_modal_active());
    assert_eq!(app.cursor(), origin);
    let p = app.project.as_mut().unwrap();
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let file = dir.path().join("type-edit.slre");
    p.save(&file).unwrap();
    let loaded = Project::load(&file).unwrap();
    let re_core::types::CompoundType::Struct { fields, .. } = &loaded.types.types["Header"] else {
        panic!()
    };
    assert_eq!(fields[0].name, "id");
    assert_eq!(fields[1].name, "summary");
    assert_eq!(fields[1].type_ref.display_name(), "char*");
}

#[test]
fn structures_can_create_first_enum_and_edit_a_variant() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::Structures);
    click(&mut app, &ctx, "+ New Enum");
    click(&mut app, &ctx, "Create");
    click(&mut app, &ctx, "Edit variant");
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("Ready".into())],
    );
    click(&mut app, &ctx, "Save variant");
    click(&mut app, &ctx, "+ New Enum");
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "Choose an unused type name.").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    let p = app.project.as_ref().unwrap();
    let re_core::types::CompoundType::Enum { variants, .. } = &p.types.types["NewEnum"] else {
        panic!()
    };
    assert_eq!(variants, &[("Ready".into(), 0)]);
}

#[test]
fn structures_rename_preserves_overlay_and_adds_at_declared_size() {
    let mut app = structures_fixture();
    let ctx = egui::Context::default();
    click(&mut app, &ctx, "Rename");
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("Packet".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    click(&mut app, &ctx, "+ Add Field");
    click(&mut app, &ctx, "uint16_t");
    click(&mut app, &ctx, "Save field");
    let p = app.project.as_ref().unwrap();
    assert_eq!(p.struct_overlays[0].type_name, "Packet");
    assert_eq!(
        p.types.global_variables[&0x140002000]
            .type_ref
            .display_name(),
        "Packet"
    );
    let re_core::types::CompoundType::Struct { fields, size, .. } = &p.types.types["Packet"] else {
        panic!()
    };
    assert_eq!((*size, fields[2].offset), (14, 12));
    assert_eq!(fields[2].type_ref.display_name(), "uint16_t");
}

fn data_inspector_fixture() -> SleuthreApp {
    use re_core::types::{CompoundType, StructField, TypeRef, parse_type_str};
    let mut app = structures_fixture();
    let p = app.project.as_mut().unwrap();
    p.remove_struct_overlay(0);
    let field = |name: &str, type_ref, offset| StructField {
        name: name.into(),
        type_ref,
        offset,
        bit_size: None,
        bit_offset: None,
    };
    p.types.add_type(CompoundType::Struct {
        name: "Message".into(),
        size: 16,
        fields: vec![
            field("header", TypeRef::Named("Header".into()), 0),
            field(
                "colors",
                TypeRef::Array {
                    element: Box::new(parse_type_str("uint16_t")),
                    count: 2,
                },
                12,
            ),
        ],
    });
    p.add_struct_overlay(re_core::project::StructOverlay {
        address: 0x140002000,
        type_name: "Message".into(),
        count: 2,
        label: "messages".into(),
    });
    app.focus_or_open_tab(Tab::DataInspector);
    app
}

#[test]
fn data_inspector_tracks_nested_array_from_hex_and_selects_exact_field_bytes() {
    let mut app = data_inspector_fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::HexView);
    app.jump_to(0x14000201f);
    click(&mut app, &ctx, "Inspect fields");
    let preview = draw(&mut app, &ctx, 800.0, vec![]);
    assert_eq!(app.active_tab, Tab::DataInspector);
    assert!(graph_text(&preview, "[1]").is_some());
    assert!(graph_text(&preview, "14000201E").is_some());
    assert_eq!(app.cursor(), 0x14000201f);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowUp)]);
    assert_eq!(app.cursor(), 0x14000201c);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    let hex = draw(&mut app, &ctx, 800.0, vec![]);
    assert_eq!(app.active_tab, Tab::HexView);
    assert!(graph_text(&hex, "14000201C – 14000201D").is_some());
    assert_eq!(
        app.project.as_mut().unwrap().navigate_back(),
        Some(0x14000201f)
    );
}

#[test]
fn data_inspector_expansion_pointer_and_live_value_use_selected_element() {
    let mut app = data_inspector_fixture();
    let ctx = egui::Context::default();
    let target = 0x140002000_u64;
    let addr = target + 20;
    draw(&mut app, &ctx, 800.0, vec![]);
    click(&mut app, &ctx, "▶");
    assert_eq!(app.cursor(), target + 16);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowRight)]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
    assert_eq!(app.cursor(), addr);
    let p = app.project.as_mut().unwrap();
    p.execute(re_core::project::UndoCommand::PatchMemory {
        address: addr,
        old_bytes: p.memory_map.get_data(addr, 8).unwrap().to_vec(),
        new_bytes: target.to_le_bytes().to_vec(),
    });
    let after = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&after, "0x0000000140002000").is_some());
    click(&mut app, &ctx, "Follow pointer");
    assert_eq!(app.cursor(), target);
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(addr));
}

#[test]
fn data_inspector_can_edit_reopen_and_remove_overlay_without_changing_bytes() {
    let mut app = structures_fixture();
    let ctx = egui::Context::default();
    let address = 0x140002000;
    app.focus_or_open_tab(Tab::DataInspector);
    click(&mut app, &ctx, "Edit overlay");
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("banner".into())],
    );
    click(&mut app, &ctx, "Save overlay");
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let file = dir.path().join("overlay.slre");
    let p = app.project.as_mut().unwrap();
    assert_eq!(p.struct_overlays.len(), 1);
    assert_eq!(p.types.global_variables[&address].name, "banner");
    p.save(&file).unwrap();
    app.set_project(Project::load(&file).unwrap());
    assert_eq!(
        app.project.as_ref().unwrap().struct_overlays[0].label,
        "banner"
    );
    app.focus_or_open_tab(Tab::DataInspector);
    click(&mut app, &ctx, "Edit overlay");
    click(&mut app, &ctx, "Remove…");
    click(&mut app, &ctx, "Confirm removal");
    let p = app.project.as_ref().unwrap();
    assert!(p.struct_overlays.is_empty());
    assert!(!p.types.global_variables.contains_key(&address));
    assert_eq!(p.memory_map.get_data(address, 8).unwrap(), b"sleuthre");
}

#[test]
fn data_inspector_apply_from_structures_pins_address_and_rejects_duplicate() {
    let mut app = structures_fixture();
    let ctx = egui::Context::default();
    app.jump_to(0x140002000);
    click(&mut app, &ctx, "Apply overlay…");
    draw(&mut app, &ctx, 800.0, vec![]);
    app.focused_address = Some(0x140001000);
    let invalid = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("sample".into())],
    );
    assert!(graph_text(&invalid, "That label already exists").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert!(app.any_modal_active());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(!app.any_modal_active());
    click(&mut app, &ctx, "Apply overlay…");
    click(&mut app, &ctx, "Apply overlay");
    let p = app.project.as_ref().unwrap();
    assert_eq!(p.struct_overlays.len(), 2);
    assert_eq!(p.struct_overlays[1].address, 0x140001000);
    assert_eq!(p.struct_overlays[1].type_name, "Header");
    assert_eq!(app.active_tab, Tab::DataInspector);
}

#[test]
fn data_inspector_marks_padding_and_applies_at_the_start_of_a_hex_selection() {
    let mut app = structures_fixture();
    let ctx = egui::Context::default();
    let p = app.project.as_mut().unwrap();
    let Some(re_core::types::CompoundType::Struct { size, .. }) = p.types.types.get_mut("Header")
    else {
        panic!()
    };
    *size = 16;
    app.focus_or_open_tab(Tab::HexView);
    app.jump_to(0x14000200e);
    click(&mut app, &ctx, "Inspect fields");
    let preview = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&preview, "No field covers 14000200E").is_some());
    assert!(graph_text(&preview, "Open in Hex View").is_none());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
    assert_eq!(app.cursor(), 0x140002000);
    app.focus_or_open_tab(Tab::HexView);
    app.jump_to(0x140002020);
    let mut extend = press(egui::Key::ArrowRight);
    if let egui::Event::Key { modifiers, .. } = &mut extend {
        *modifiers = egui::Modifiers::SHIFT;
    }
    draw(&mut app, &ctx, 800.0, vec![extend]);
    assert_eq!(app.cursor(), 0x140002021);
    click(&mut app, &ctx, "Apply overlay…");
    click(&mut app, &ctx, "Apply overlay");
    assert_eq!(
        app.project.as_ref().unwrap().struct_overlays[1].address,
        0x140002020
    );
}

#[test]
fn narrow_graph_and_toolbars_keep_actions_visible() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    crate::setup_fonts(&ctx);
    for (tab, action) in [
        (Tab::Graph, "Fit"),
        (Tab::CallGraph, "Go"),
        (Tab::Structures, "+ New Enum"),
        (Tab::Signatures, "Scan Binary"),
        (Tab::Signatures, "Add"),
        (Tab::Bytecode, "Load Opcode Table (JSON)..."),
        (Tab::Debugger, "Attach"),
        (Tab::Debugger, "Delete"),
    ] {
        app.focus_or_open_tab(tab);
        for width in [800.0, 960.0] {
            draw(&mut app, &ctx, width, vec![]);
            let frame = draw(&mut app, &ctx, width, vec![]);
            let visible = |label: &str| {
                frame.shapes.iter().find_map(|s| match &s.shape {
                    egui::Shape::Text(t)
                        if t.galley.text() == label
                            && s.clip_rect.contains_rect(t.visual_bounding_rect()) =>
                    {
                        Some(t.visual_bounding_rect().center())
                    }
                    _ => None,
                })
            };
            let pos = visible(action).unwrap_or_else(|| panic!("{tab} at {width} clips {action}"));
            if tab == Tab::Graph {
                assert!((pos.y - visible("Reset").unwrap().y).abs() < 2.0);
            }
        }
    }
}

#[test]
fn hex_ascii_click_and_reverse_drag_select_without_editing() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    crate::setup_fonts(&ctx);
    app.workspace.inspector = false;
    app.focus_or_open_tab(Tab::HexView);
    app.jump_to(0x14000304a);
    draw(&mut app, &ctx, 1280.0, vec![]);
    let frame = draw(&mut app, &ctx, 1280.0, vec![]);
    let point = |line: &str, i| {
        let text = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().contains(line) => Some(t),
                _ => None,
            })
            .unwrap();
        let x = text
            .galley
            .pos_from_cursor(egui::text::CCursor::new(i))
            .left();
        text.pos + egui::vec2(x + 3.0, 6.0)
    };
    let start = point(".Output", 10);
    let end = point("DebugStringA", 11);
    click_at(&mut app, &ctx, 1280.0, end);
    assert_eq!(app.cursor(), 0x14000305b);
    assert!(app.hex_selected_addr.is_none());
    drag_pointer(&mut app, &ctx, end, start);
    let selected = draw(&mut app, &ctx, 1280.0, vec![]);
    assert!(graph_text(&selected, "18 bytes").is_some());
    assert_eq!(app.cursor(), 0x14000304a);
    assert!(!app.has_edits());
    assert!(app.hex_selected_addr.is_none());
    app.jump_to(0x140003060);
    let next = draw(&mut app, &ctx, 1280.0, vec![]);
    assert!(graph_text(&next, "1 byte").is_some());
}

#[test]
fn hex_search_selects_matches_and_preserves_history_on_misses() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::HexView);
    app.jump_to(0x140003000);
    draw(&mut app, &ctx, 1100.0, vec![]);
    let frame = draw(&mut app, &ctx, 1100.0, vec![]);
    let search = graph_text(&frame, "Find bytes").unwrap();
    click_at(&mut app, &ctx, 1100.0, search + egui::vec2(12.0, 6.0));
    draw(
        &mut app,
        &ctx,
        1100.0,
        vec![egui::Event::Text("4F ?? 74 70".into())],
    );
    let found = draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.cursor(), 0x14000304a);
    assert!(graph_text(&found, "4 bytes").is_some());
    assert!(app.hex_selected_addr.is_none());
    draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
    let wrapped = draw(&mut app, &ctx, 1100.0, vec![]);
    assert!(graph_text(&wrapped, "Wrapped").is_some());
    draw(
        &mut app,
        &ctx,
        1100.0,
        vec![egui::Event::Text(" FF FF".into())],
    );
    draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
    let missed = draw(&mut app, &ctx, 1100.0, vec![]);
    assert!(graph_text(&missed, "No match in segment").is_some());
    assert_eq!(app.cursor(), 0x14000304a);
    assert_eq!(
        app.project.as_mut().unwrap().navigate_back(),
        Some(0x140003000)
    );
}

#[test]
fn hex_inspector_respects_byte_order_and_segment_end() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::HexView);
    app.jump_to(0x14000304a);
    draw(&mut app, &ctx, 800.0, vec![]);
    let little = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&little, "30031").is_some());
    click(&mut app, &ctx, "Big endian");
    let big = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&big, "20341").is_some());
    let segment = app
        .project
        .as_ref()
        .unwrap()
        .memory_map
        .segment_at(app.cursor())
        .unwrap();
    app.jump_to(segment.start + segment.data.len() as u64 - 1);
    let tail = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&tail, "—").is_some());
    assert!(!app.has_edits());
}

#[test]
fn hex_keyboard_extends_selection_and_copies_only_selected_bytes() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::HexView);
    app.jump_to(0x14000304a);
    draw(&mut app, &ctx, 800.0, vec![]);
    let mut event = press(egui::Key::ArrowRight);
    if let egui::Event::Key { modifiers, .. } = &mut event {
        *modifiers = egui::Modifiers::SHIFT;
    }
    let selected = draw(&mut app, &ctx, 800.0, vec![event]);
    assert_eq!(app.cursor(), 0x14000304b);
    assert!(graph_text(&selected, "2 bytes").is_some());
    for (label, expected) in [("Copy hex", "4F 75"), ("Copy text", "Ou")] {
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        let pos = graph_text(&frame, label).unwrap() + egui::vec2(8.0, 6.0);
        let button = |pressed| egui::Event::PointerButton {
            pos,
            pressed,
            button: egui::PointerButton::Primary,
            modifiers: egui::Modifiers::NONE,
        };
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![egui::Event::PointerMoved(pos), button(true)],
        );
        let copied = draw(&mut app, &ctx, 800.0, vec![button(false)]);
        assert!(
            copied
                .platform_output
                .commands
                .iter()
                .any(|cmd| matches!(cmd, egui::OutputCommand::CopyText(text) if text == expected))
        );
    }
    let moved = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowLeft)]);
    assert!(graph_text(&moved, "1 byte").is_some());
    assert_eq!(app.cursor(), 0x14000304a);
    assert!(!app.has_edits());
}

#[test]
fn project_search_shortcut_previews_groups_and_opens_the_selected_match() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    let mut shortcut = press(egui::Key::F);
    if let egui::Event::Key { modifiers, .. } = &mut shortcut {
        *modifiers = egui::Modifiers::COMMAND;
    }
    draw(&mut app, &ctx, 1100.0, vec![shortcut]);
    assert!(app.search.active);
    let found = draw(
        &mut app,
        &ctx,
        1100.0,
        vec![egui::Event::Text("dEbUg".into())],
    );
    assert!(graph_text(&found, "2 matches").is_some());
    assert!(found.shapes.iter().any(|s| match &s.shape {
        egui::Shape::Text(t) => t.galley.job.sections.iter().any(|part| {
            part.format.background != egui::Color32::TRANSPARENT
                && t.galley.text().contains("OutputDebugStringA")
        }),
        _ => false,
    }));
    let preview = draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::ArrowDown)]);
    assert!(graph_text(&preview, "ASCII string").is_some());
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
    assert!(!app.search.active);
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.cursor(), 0x14000304a);
    assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
}

#[test]
fn project_search_opens_a_byte_range_and_escape_preserves_the_cursor() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.search.open();
    click(&mut app, &ctx, "Hex pattern");
    let matches = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("4F ?? 74 70".into())],
    );
    assert!(graph_text(&matches, "1 match").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.hex_evidence, Some(0x14000304a..0x14000304e));
    app.search.open();
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(!app.search.active);
    assert_eq!(app.cursor(), 0x14000304a);
    assert!(app.hex_selected_addr.is_none());
}

#[test]
fn project_search_click_previews_and_xrefs_target_the_result() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    app.search.open();
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("OutputDebug".into())],
    );
    click(&mut app, &ctx, "14000304A");
    assert_eq!(app.cursor(), origin);
    assert!(app.search.active);
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    let button = frame
        .shapes
        .iter()
        .rev()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "Xrefs" => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap();
    click_at(&mut app, &ctx, 800.0, button);
    assert_eq!(app.xref_address, Some(0x14000304a));
    assert!(!app.search.active);
    assert_eq!(app.cursor(), origin);
}

#[test]
fn project_search_reveals_offscreen_hits_and_resets_after_a_query_change() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    app.project.as_mut().unwrap().exports = (0..100)
        .map(|i| re_core::loader::Export {
            address: 0x140001000 + i,
            name: format!("Match_{i:03}"),
        })
        .collect();
    app.search.open();
    draw(&mut app, &ctx, 650.0, vec![]);
    draw(
        &mut app,
        &ctx,
        650.0,
        vec![egui::Event::Text("Match_".into())],
    );
    for _ in 0..4 {
        draw(&mut app, &ctx, 650.0, vec![press(egui::Key::PageDown)]);
    }
    let mut scrolled = draw(&mut app, &ctx, 650.0, vec![]);
    for _ in 0..20 {
        scrolled = draw(&mut app, &ctx, 650.0, vec![]);
    }
    let visible = scrolled
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t)
                if t.galley.text().starts_with("Match_")
                    && s.clip_rect.contains(t.visual_bounding_rect().center()) =>
            {
                Some(t.galley.text())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let current = visible.last().unwrap();
    assert_ne!(*current, "Match_000");
    assert!(visible.iter().filter(|name| *name == current).count() >= 2);
    assert_eq!(app.cursor(), origin);
    let reset = draw(&mut app, &ctx, 650.0, vec![egui::Event::Text("002".into())]);
    assert!(graph_text(&reset, "1 match").is_some());
    draw(&mut app, &ctx, 650.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert_eq!(app.cursor(), 0x140001002);
}

#[test]
fn project_search_invalid_address_does_not_navigate() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    app.search.open();
    draw(&mut app, &ctx, 800.0, vec![]);
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    let address = frame
        .shapes
        .iter()
        .rev()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "Address" => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap();
    click_at(&mut app, &ctx, 800.0, address);
    let invalid = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("0xdeadbeef".into())],
    );
    assert!(graph_text(&invalid, "This address is outside").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert!(app.search.active);
    assert_eq!(app.cursor(), origin);
    click(&mut app, &ctx, "Clear");
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("140001004".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.cursor(), 0x140001004);
    assert!(!app.search.active);
}

#[test]
fn hex_rows_keep_ascii_and_selection_visible_when_resizing() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    crate::setup_fonts(&ctx);
    app.workspace.inspector = true;
    app.focus_or_open_tab(Tab::HexView);
    let target = app.current_address + 0x180;
    app.jump_to(target);
    for (width, theme) in [
        (1280.0, ThemeMode::Dark),
        (960.0, ThemeMode::Light),
        (800.0, ThemeMode::Solarized),
        (1280.0, ThemeMode::Light),
    ] {
        app.theme_mode = theme;
        app.theme_changed = true;
        draw(&mut app, &ctx, width, vec![]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        let mut selected = false;
        let mut ascii = false;
        for shape in &frame.shapes {
            if let egui::Shape::Text(t) = &shape.shape {
                let text = t.galley.text().trim();
                let rect = t.visual_bounding_rect();
                if rect.left() < 350.0 || !shape.clip_rect.contains(rect.center()) {
                    continue;
                }
                if text == format!("{target:X}") {
                    selected = true;
                }
                if text.len() >= 4 && text.chars().all(|c| c == '.') {
                    assert!(
                        rect.right() <= shape.clip_rect.right() + 1.0,
                        "clipped ASCII at {width}"
                    );
                    ascii = true;
                }
            }
        }
        assert!(
            selected && ascii,
            "width {width}, selected {selected}, ASCII {ascii}"
        );
        assert_eq!(app.workspace.inspector_fits, width == 1280.0);
        assert!(app.workspace.inspector);
    }
}

#[test]
fn hex_edit_escape_then_enter_and_undo_use_the_clicked_byte() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    crate::setup_fonts(&ctx);
    app.focus_or_open_tab(Tab::HexView);
    let address = app.current_address + 1;
    let byte = |app: &SleuthreApp| {
        app.project
            .as_ref()
            .unwrap()
            .memory_map
            .get_data(address, 1)
            .unwrap()[0]
    };
    let key = |key| egui::Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    for exit in [egui::Key::Escape, egui::Key::Enter] {
        click(&mut app, &ctx, "83");
        assert_eq!(app.cursor(), address);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![egui::Event::Text("AB".into())]);
        assert_eq!(app.hex_edit_buffer, "AB");
        draw(&mut app, &ctx, 800.0, vec![key(exit)]);
        assert_eq!(app.hex_selected_addr, None);
        if exit == egui::Key::Escape {
            assert_eq!(byte(&app), 0x83);
            assert!(!app.has_edits());
        }
    }
    assert_eq!(byte(&app), 0xab);
    assert!(app.has_edits());
    app.project.as_mut().unwrap().undo().unwrap();
    assert_eq!(byte(&app), 0x83);
}

fn press(key: egui::Key) -> egui::Event {
    egui::Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    }
}

#[test]
fn jump_preview_preserves_selection_until_confirmed() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![press(egui::Key::G), egui::Event::Text("g".into())],
    );
    assert!(app.command_bar_active);
    assert!(app.command_bar_input.is_empty());
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("14000100B".into())],
    );
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(
        frame
            .shapes
            .iter()
            .any(|s| matches!(&s.shape, egui::Shape::Text(t)
        if t.galley.text().starts_with("call ") && t.galley.text().contains("rip")))
    );
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(!app.command_bar_active);
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::G)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("14000100B".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.cursor(), 0x14000100b);
    assert!(!app.command_bar_active);
}

#[test]
fn ambiguous_and_unmapped_references_do_not_auto_follow() {
    use crate::views::preview;
    use re_core::analysis::xrefs::{Xref, XrefType};
    let mut app = fixture();
    let project = app.project.as_mut().unwrap();
    let origin = 0x14000100b;
    let mut reference = Xref {
        from_address: origin,
        to_address: 0x140003038,
        xref_type: XrefType::DataRead,
    };
    project.xrefs.add_xref(reference);
    assert_eq!(preview::target(project, origin), Some(reference.to_address));
    reference.to_address = 0x140001000;
    project.xrefs.add_xref(reference);
    assert_eq!(preview::target(project, origin), None);
    reference.from_address = 0x140001011;
    reference.to_address = u64::MAX;
    project.xrefs.add_xref(reference);
    assert_eq!(preview::target(project, reference.from_address), None);
}

#[test]
fn function_ribbon_toggles_without_jumping_and_updates_filtered_rows() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let address = 0x140001000;
    app.focused_address = Some(address + 4);
    let ribbon = |app: &mut SleuthreApp| {
        draw(app, &ctx, 800.0, vec![]);
        let frame = draw(app, &ctx, 800.0, vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Path(p) if p.closed && p.points.len() == 5 && p.points[0].x < 32.0 => {
                    Some(egui::Rect::from_points(&p.points).center())
                }
                _ => None,
            })
            .expect("function bookmark ribbon");
        click_at(app, &ctx, 800.0, pos);
    };
    ribbon(&mut app);
    assert!(
        app.project
            .as_ref()
            .unwrap()
            .bookmarks()
            .contains_key(&address)
    );
    click(&mut app, &ctx, "Bookmarked");
    assert_eq!(app.cached_func_list, [address]);
    ribbon(&mut app);
    draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.cached_func_list.is_empty());
    assert_eq!(app.cursor(), address + 4);
    app.project.as_mut().unwrap().undo().unwrap();
    draw(&mut app, &ctx, 800.0, vec![]);
    assert_eq!(app.cached_func_list, [address]);
    assert_eq!(app.cached_bookmarks, [address]);
}

#[test]
fn tag_dialog_keeps_the_row_target_and_rejects_duplicates() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let address = 0x140001000;
    app.focused_address = Some(address + 4);
    for duplicate in [false, true] {
        app.tag_address = Some(address);
        app.tag_input = "review".into();
        app.edit_focus = true;
        let before = app.project.as_ref().unwrap().edit_generation();
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![]);
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        let project = app.project.as_ref().unwrap();
        assert_eq!(project.tags()[&address], ["review"]);
        assert_eq!(project.edit_generation() == before, duplicate);
        assert_eq!(app.tag_address.is_some(), duplicate);
        assert_eq!(app.cursor(), address + 4);
    }
}

fn location_shortcut(key: egui::Key) -> egui::Event {
    let mut event = press(key);
    if let egui::Event::Key { modifiers, .. } = &mut event {
        *modifiers = egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT);
    }
    event
}

#[test]
fn edit_history_filtered_range_requires_confirmation_and_preserves_cursor() {
    use re_core::project::UndoCommand;
    let mut app = fixture();
    let ctx = egui::Context::default();
    let address = app.cursor();
    let p = app.project.as_mut().unwrap();
    p.create_type(re_core::types::CompoundType::Struct {
        name: "Résumé".into(),
        fields: vec![],
        size: 0,
    });
    p.execute(UndoCommand::Comment {
        address,
        old_comment: None,
        new_comment: Some("review".into()),
    });
    p.execute(UndoCommand::AddTag {
        address,
        tag: "seen".into(),
    });
    draw(&mut app, &ctx, 800.0, vec![location_shortcut(egui::Key::U)]);
    assert_eq!(app.active_tab, Tab::EditHistory);
    click(&mut app, &ctx, "Find edit, name, address or value…");
    let filtered = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("RÉSUMÉ".into())],
    );
    assert!(graph_text(&filtered, "1 of 3 edits").is_some());
    click(&mut app, &ctx, "Undo 3 edits…");
    click(&mut app, &ctx, "Cancel");
    assert_eq!(app.project.as_ref().unwrap().applied_edits().len(), 3);
    click(&mut app, &ctx, "Undo 3 edits…");
    click(&mut app, &ctx, "Confirm undo");
    let p = app.project.as_ref().unwrap();
    assert_eq!(p.undone_edits().len(), 3);
    assert!(!p.types.types.contains_key("Résumé"));
    assert!(!p.comments().contains_key(&address));
    click(&mut app, &ctx, "Redo this edit");
    assert!(
        app.project
            .as_ref()
            .unwrap()
            .types
            .types
            .contains_key("Résumé")
    );
    click(&mut app, &ctx, "Redo next");
    assert_eq!(app.project.as_ref().unwrap().comments()[&address], "review");
    assert_eq!(app.cursor(), address);
}

#[test]
fn edit_history_shortcuts_restore_field_and_overlay() {
    let mut app = structures_fixture();
    let ctx = egui::Context::default();
    let size = |app: &SleuthreApp| {
        let re_core::types::CompoundType::Struct { size, .. } =
            &app.project.as_ref().unwrap().types.types["Header"]
        else {
            panic!()
        };
        *size
    };
    click(&mut app, &ctx, "+ Add Field");
    click(&mut app, &ctx, "uint16_t");
    click(&mut app, &ctx, "Save field");
    assert_eq!(size(&app), 14);
    draw(&mut app, &ctx, 800.0, vec![]);
    let mut undo = press(egui::Key::Z);
    if let egui::Event::Key { modifiers, .. } = &mut undo {
        *modifiers = egui::Modifiers::COMMAND;
    }
    draw(&mut app, &ctx, 800.0, vec![undo.clone()]);
    assert_eq!(size(&app), 12);
    draw(&mut app, &ctx, 800.0, vec![location_shortcut(egui::Key::Z)]);
    assert_eq!(size(&app), 14);
    app.focus_or_open_tab(Tab::EditHistory);
    click(&mut app, &ctx, "Find edit, name, address or value…");
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("Header".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![undo]);
    assert_eq!(size(&app), 14);
    click(&mut app, &ctx, "Undo last");
    click(&mut app, &ctx, "Undo last");
    assert!(app.project.as_ref().unwrap().struct_overlays.is_empty());
    click(&mut app, &ctx, "Redo next");
    let p = app.project.as_ref().unwrap();
    assert_eq!(p.types.global_variables[&0x140002000].name, "sample");
    assert_eq!(size(&app), 12);
}

#[test]
fn edit_history_new_edit_replaces_redo_and_saved_project_reopens_without_history() {
    let mut app = structures_fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::EditHistory);
    click(&mut app, &ctx, "Undo last");
    click(&mut app, &ctx, "Undone 1");
    let p = app.project.as_mut().unwrap();
    p.rename_type("Header", "Packet");
    assert!(p.undone_edits().is_empty());
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "Undone 0").is_some());
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let file = dir.path().join("history.slre");
    app.project.as_mut().unwrap().save(&file).unwrap();
    let loaded = Project::load(&file).unwrap();
    assert!(loaded.types.types.contains_key("Packet"));
    assert!(loaded.applied_edits().is_empty() && loaded.undone_edits().is_empty());
    app.set_project(loaded);
    app.focus_or_open_tab(Tab::EditHistory);
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "No undoable edits yet.").is_some());
}

#[test]
fn annotations_preview_each_kind_and_open_only_the_selected_destination() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let start = app.cursor();
    let data = 0x140002000;
    let p = app.project.as_mut().unwrap();
    p.set_comment(start, Some("Read greeting"));
    p.set_tag(start, "startup", true);
    p.set_bookmark(data, Some("Greeting"));
    let history = p.nav_history().to_vec();
    draw(&mut app, &ctx, 650.0, vec![location_shortcut(egui::Key::A)]);
    assert!(app.annotations.active);
    let frame = draw(&mut app, &ctx, 650.0, vec![press(egui::Key::ArrowDown)]);
    assert!(graph_text(&frame, "Edit tag").is_some());
    let filtered = draw(
        &mut app,
        &ctx,
        650.0,
        vec![egui::Event::Text("GReet".into())],
    );
    assert!(graph_text(&filtered, "2 of 3 annotations").is_some());
    assert!(graph_text(&filtered, "Edit comment").is_some());
    let frame = draw(&mut app, &ctx, 650.0, vec![press(egui::Key::ArrowDown)]);
    assert!(graph_text(&frame, "Open in Hex View").is_some());
    assert_eq!(app.cursor(), start);
    assert_eq!(app.project.as_ref().unwrap().nav_history(), history);
    draw(&mut app, &ctx, 650.0, vec![press(egui::Key::Enter)]);
    assert!(!app.annotations.active);
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.cursor(), data);
    assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(start));
}

#[test]
fn annotations_inline_comment_edit_refreshes_filter_and_undo_restores_the_match() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let start = app.cursor();
    let address = start + 4;
    app.project
        .as_mut()
        .unwrap()
        .set_comment(address, Some("Check résumé"));
    app.annotations.open();
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("RÉSUMÉ".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::F2)]);
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("Reviewed".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "No matches.").is_some());
    assert_eq!(
        app.project.as_ref().unwrap().comments()[&address],
        "Reviewed"
    );
    app.project.as_mut().unwrap().undo().unwrap();
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "1 of 1 annotation").is_some());
    assert_eq!(app.cursor(), start);
}

#[test]
fn annotations_tag_edit_rejects_duplicate_and_escape_cancels_only_the_edit() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let start = app.cursor();
    let p = app.project.as_mut().unwrap();
    p.set_tag(start, "pending", true);
    p.set_tag(start, "init", true);
    p.set_comment(start, Some("Message"));
    let before = p.edit_generation();
    app.annotations.open();
    click(&mut app, &ctx, "Tags");
    click(&mut app, &ctx, "Edit tag");
    draw(&mut app, &ctx, 800.0, vec![]);
    let frame = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text(" init ".into())],
    );
    assert!(graph_text(&frame, "This function already has that tag.").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(app.annotations.active);
    assert_eq!(app.project.as_ref().unwrap().edit_generation(), before);
    click(&mut app, &ctx, "Edit tag");
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text(" checked ".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    let p = app.project.as_mut().unwrap();
    assert_eq!(p.tags()[&start], ["checked", "init"]);
    p.undo().unwrap();
    assert_eq!(p.tags()[&start], ["pending", "init"]);
}

#[test]
fn annotations_stale_editor_cannot_replace_a_newer_comment() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let address = app.cursor();
    app.project
        .as_mut()
        .unwrap()
        .set_comment(address, Some("First"));
    app.annotations.open();
    click(&mut app, &ctx, "Edit comment");
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("Draft".into())],
    );
    app.project
        .as_mut()
        .unwrap()
        .execute(re_core::project::UndoCommand::Comment {
            address,
            old_comment: Some("First".into()),
            new_comment: Some("Newer".into()),
        });
    let frame = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert!(graph_text(&frame, "The project changed.").is_some());
    assert_eq!(app.project.as_ref().unwrap().comments()[&address], "Newer");
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "Edit comment").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(!app.annotations.active);
}

#[test]
fn annotations_unmapped_bookmark_allows_empty_note_and_undoable_removal() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    app.project
        .as_mut()
        .unwrap()
        .set_bookmark(u64::MAX, Some("Old"));
    app.annotations.open();
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.cursor(), origin);
    click(&mut app, &ctx, "Edit note");
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Backspace)]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.project.as_ref().unwrap().bookmarks()[&u64::MAX], "");
    click(&mut app, &ctx, "Edit note");
    click(&mut app, &ctx, "Remove");
    let p = app.project.as_mut().unwrap();
    assert!(!p.bookmarks().contains_key(&u64::MAX));
    p.undo().unwrap();
    assert_eq!(p.bookmarks()[&u64::MAX], "");
    p.undo().unwrap();
    assert_eq!(p.bookmarks()[&u64::MAX], "Old");
}

#[test]
fn locations_history_revisits_the_selected_occurrence_and_keeps_forward_entries() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    for address in [0x14000100b, 0x140002000, 0x14000100b, 0x140001020] {
        app.jump_to(address);
    }
    let history = app.project.as_ref().unwrap().nav_history().to_vec();
    draw(
        &mut app,
        &ctx,
        1100.0,
        vec![location_shortcut(egui::Key::H)],
    );
    assert!(app.locations.active);
    let frame = draw(
        &mut app,
        &ctx,
        1100.0,
        vec![egui::Event::Text("0X14000100B".into())],
    );
    assert!(graph_text(&frame, "2 of 5 visits").is_some());
    draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::ArrowDown)]);
    assert_eq!(app.cursor(), 0x140001020);
    assert_eq!(app.project.as_ref().unwrap().nav_position(), 5);
    draw(&mut app, &ctx, 1100.0, vec![press(egui::Key::Enter)]);
    assert!(!app.locations.active);
    assert_eq!(app.cursor(), 0x14000100b);
    assert_eq!(app.project.as_ref().unwrap().nav_position(), 2);
    assert_eq!(app.project.as_ref().unwrap().nav_history(), history);
    click(&mut app, &ctx, "→");
    assert_eq!(app.cursor(), 0x140002000);
    click(&mut app, &ctx, "←");
    assert_eq!(app.cursor(), 0x14000100b);
}

#[test]
fn locations_editing_a_bookmark_preserves_the_filter_and_undo_restores_the_note() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    let address = 0x140002000;
    let p = app.project.as_mut().unwrap();
    p.set_bookmark(origin, Some("Start"));
    p.set_bookmark(address, Some("Banner title"));
    click(&mut app, &ctx, "Browse…");
    let filtered = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("bAnNeR".into())],
    );
    assert!(graph_text(&filtered, "1 of 2 bookmarks").is_some());
    click(&mut app, &ctx, "Edit note");
    assert_eq!(app.bookmark_address, Some(address));
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("Banner updated".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert!(app.bookmark_address.is_none());
    let resumed = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&resumed, "1 of 2 bookmarks").is_some());
    assert_eq!(
        app.project.as_ref().unwrap().bookmarks()[&address],
        "Banner updated"
    );
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(!app.locations.active);
    let p = app.project.as_mut().unwrap();
    p.undo().unwrap();
    assert_eq!(p.bookmarks()[&address], "Banner title");
}

#[test]
fn locations_history_can_bookmark_a_preview_without_navigating() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    app.jump_to(0x140002000);
    app.locations.open(crate::dialogs::locations::List::History);
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
    click(&mut app, &ctx, "Bookmark…");
    assert_eq!(app.bookmark_address, Some(origin));
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("Saved visit".into())],
    );
    // The toolbar also has a Save button. Select the one in the topmost dialog.
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    let save = frame
        .shapes
        .iter()
        .rev()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "Save" => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap();
    click_at(&mut app, &ctx, 800.0, save);
    assert!(app.bookmark_address.is_none());
    assert_eq!(
        app.project.as_ref().unwrap().bookmarks()[&origin],
        "Saved visit"
    );
    click(&mut app, &ctx, "Edit note");
    click(&mut app, &ctx, "Remove");
    assert_eq!(app.cursor(), 0x140002000);
    let p = app.project.as_mut().unwrap();
    assert!(!p.bookmarks().contains_key(&origin));
    assert_eq!(p.nav_history(), [origin, 0x140002000]);
    p.undo().unwrap();
    assert_eq!(p.bookmarks()[&origin], "Saved visit");
}

#[test]
fn locations_search_supports_sections_symbols_and_unmapped_notes() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let start = app.cursor();
    let p = app.project.as_mut().unwrap();
    p.set_bookmark(start, Some(""));
    p.set_bookmark(0x140003038, Some("Output"));
    p.set_bookmark(u64::MAX, Some("Unavailable"));
    draw(&mut app, &ctx, 650.0, vec![location_shortcut(egui::Key::D)]);
    assert!(app.locations.active);
    assert!(app.bookmark_address.is_none());
    let miss = draw(
        &mut app,
        &ctx,
        650.0,
        vec![egui::Event::Text("Unavailable".into())],
    );
    assert!(
        graph_text(&miss, "Unmapped address").is_some()
            || graph_text(&miss, "FFFFFFFFFFFFFFFF  ·  Unmapped").is_some()
    );
    draw(&mut app, &ctx, 650.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.cursor(), start);
    assert!(app.locations.active);
    click(&mut app, &ctx, "Clear");
    let found = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("debugstring".into())],
    );
    assert!(graph_text(&found, "1 of 3 bookmarks").is_some());
    click(&mut app, &ctx, "Clear");
    let found = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text(".idata".into())],
    );
    assert!(graph_text(&found, "1 of 3 bookmarks").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.cursor(), 0x140003038);
    assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(start));
}

#[test]
fn undoing_a_bookmark_note_edit_restores_the_original_note() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let address = 0x140001000;
    app.project
        .as_mut()
        .unwrap()
        .set_bookmark(address, Some("original"));
    app.bookmark_address = Some(address);
    app.bookmark_input = "revised".into();
    app.edit_focus = true;
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    let project = app.project.as_mut().unwrap();
    assert_eq!(project.bookmarks()[&address], "revised");
    project.undo().unwrap();
    assert_eq!(project.bookmarks()[&address], "original");
}

#[test]
fn function_search_enter_navigates_and_escape_clears() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focused_address = Some(0x140001004);
    click(&mut app, &ctx, "Search name or hex address…");
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("0x140001000".into())],
    );
    assert_eq!(app.cursor(), 0x140001004);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.cursor(), 0x140001000);
    click(&mut app, &ctx, "0x140001000");
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(app.function_options.query.is_empty());
    assert_eq!(app.cursor(), 0x140001000);
}

#[test]
fn jumping_reveals_offscreen_function_without_changing_filters() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let project = app.project.as_mut().unwrap();
    let template = project.functions.functions.values().next().unwrap().clone();
    for index in 1..=90 {
        let mut f = template.clone();
        f.name = format!("worker_{index}");
        f.start_address += index;
        f.end_address = Some(f.start_address + 1);
        project.functions.add_function(f);
    }
    app.function_options.query = "worker".to_owned();
    draw(&mut app, &ctx, 800.0, vec![]);
    app.jump_to(template.start_address + 84);
    let mut visible = false;
    for _ in 0..35 {
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        visible = frame.shapes.iter().any(|s| matches!(&s.shape, egui::Shape::Text(t)
            if t.galley.text() == "worker_84" && s.clip_rect.contains(t.visual_bounding_rect().center())));
        if visible {
            break;
        }
    }
    assert!(visible);
    assert_eq!(app.function_options.query, "worker");
}

#[test]
fn listing_comment_is_editable_cancelable_and_undoable() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let addr = app.cursor();
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![press(egui::Key::Semicolon), egui::Event::Text(";".into())],
    );
    assert_eq!(app.comment_address, Some(addr));
    assert!(app.comment_input.is_empty());
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("note λ".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.comment_address, None);
    assert_eq!(app.project.as_ref().unwrap().comments()[&addr], "note λ");
    click(&mut app, &ctx, ";");
    assert_eq!(app.comment_address, Some(addr));
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("abandoned".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert_eq!(app.comment_address, None);
    let project = app.project.as_mut().unwrap();
    assert_eq!(project.comments()[&addr], "note λ");
    project.undo().unwrap();
    assert!(!project.comments().contains_key(&addr));
    project.redo().unwrap();
    assert_eq!(project.comments()[&addr], "note λ");
    assert_eq!(app.cursor(), addr);
}

#[test]
fn xref_keyboard_scrolls_to_an_offscreen_row_and_ignores_unmapped_destinations() {
    use re_core::analysis::xrefs::{Xref, XrefType};
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = 0x140001000;
    let project = app.project.as_mut().unwrap();
    for to_address in (origin + 1..=origin + 24).chain([u64::MAX]) {
        project.xrefs.add_xref(Xref {
            from_address: origin,
            to_address,
            xref_type: XrefType::Jump,
        });
    }
    app.xref_address = Some(origin);
    draw(&mut app, &ctx, 800.0, vec![]);
    let first = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&first, "FFFFFFFFFFFFFFFF  Jump").is_none());
    for _ in 0..24 {
        draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
    }
    let mut visible = false;
    for _ in 0..35 {
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        visible = frame.shapes.iter().any(|s| {
            matches!(&s.shape,egui::Shape::Text(t)
            if t.galley.text().starts_with("FFFFFFFFFFFFFFFF  Jump")
                && s.clip_rect.contains(t.visual_bounding_rect().center()))
        });
        if visible {
            break;
        }
    }
    assert!(visible);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.xref_address, Some(origin));
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowUp)]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.cursor(), origin + 24);
}

#[test]
fn xref_keyboard_previews_without_jumping_then_opens_code_and_keeps_origin() {
    use re_core::analysis::xrefs::{Xref, XrefType};
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = 0x14000100b;
    app.focused_address = Some(origin);
    for from_address in [0x140001011, 0x140001004] {
        app.project.as_mut().unwrap().xrefs.add_xref(Xref {
            from_address,
            to_address: 0x140001000,
            xref_type: XrefType::Jump,
        });
    }
    app.focus_or_open_tab(Tab::Xrefs);
    click(&mut app, &ctx, "Incoming (2)");
    let frame = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
    assert!(graph_text(&frame, "lea ").is_some());
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert_eq!(app.cursor(), 0x140001011);
    assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
}

#[test]
fn xref_address_scope_and_filter_open_data_in_hex() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = 0x140001004;
    app.focused_address = Some(origin);
    app.focus_or_open_tab(Tab::Xrefs);
    click(&mut app, &ctx, "Address");
    click(&mut app, &ctx, "Filter by address, name or type…");
    let frame = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("String".into())],
    );
    assert!(graph_text(&frame, "Outgoing (1)").is_some());
    assert!(graph_text(&frame, "140002000  String").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.cursor(), 0x140002000);
    assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
}

#[test]
fn xref_popup_escape_clears_search_then_closes_without_moving() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = 0x140001004;
    app.focused_address = Some(origin);
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![press(egui::Key::X), egui::Event::Text("x".into())],
    );
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "Outgoing (2)").is_some());
    let frame = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("missing_ref".into())],
    );
    assert!(graph_text(&frame, "No matching references").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert_eq!(app.xref_address, Some(origin));
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "Outgoing (2)").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(app.xref_address.is_none());
    assert_eq!(app.cursor(), origin);
}

#[test]
fn listing_badge_opens_both_reference_directions_and_follows_exact_origin() {
    use re_core::analysis::xrefs::{Xref, XrefType};
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = 0x140001004;
    let target = 0x140002000;
    let project = app.project.as_mut().unwrap();
    project.xrefs.add_xref(Xref {
        from_address: 0x140001000,
        to_address: origin,
        xref_type: XrefType::Jump,
    });
    assert_eq!(
        app.address_index.label(project, target).as_deref(),
        Some("\"sleuthre triage fixture\"")
    );
    let width = 1450.0;
    draw(&mut app, &ctx, width, vec![]);
    let frame = draw(&mut app, &ctx, width, vec![]);
    let center = |frame: &egui::FullOutput, prefix: &str| {
        frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().starts_with(prefix) => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {prefix}"))
    };
    click_at(&mut app, &ctx, width, center(&frame, "1 in · 2 out"));
    assert_eq!(app.xref_address, Some(origin));
    assert_eq!(app.cursor(), origin);
    draw(&mut app, &ctx, width, vec![]);
    let frame = draw(&mut app, &ctx, width, vec![]);
    center(&frame, "Incoming (1)");
    center(&frame, "Outgoing (2)");
    click_at(&mut app, &ctx, width, center(&frame, "140002000  String"));
    assert_eq!(app.xref_address, None);
    assert_eq!(app.cursor(), target);
    assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
}

#[test]
fn click_then_enter_or_double_click_follows_a_reference() {
    for double_click in [false, true] {
        let mut app = fixture();
        let ctx = egui::Context::default();
        draw(&mut app, &ctx, 800.0, vec![]);
        let frame = draw(&mut app, &ctx, 800.0, vec![]);
        let row = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().starts_with("140001004 ") => {
                    Some(t.galley.text().to_owned())
                }
                _ => None,
            })
            .unwrap();
        click(&mut app, &ctx, &row);
        assert_eq!(app.cursor(), 0x140001004);
        if double_click {
            click(&mut app, &ctx, &row);
        } else {
            draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
        }
        assert_eq!(app.cursor(), 0x140002000, "double_click={double_click}");
        assert_eq!(
            app.project.as_mut().unwrap().navigate_back(),
            Some(0x140001004)
        );
    }
}

#[test]
fn graph_toggle_and_follow_return_to_selected_instruction() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = 0x14000100b;
    app.focused_address = Some(origin);
    draw(&mut app, &ctx, 1280.0, vec![]);
    for tab in [Tab::Graph, Tab::Disassembly] {
        draw(&mut app, &ctx, 1280.0, vec![press(egui::Key::Space)]);
        assert_eq!(app.active_tab, tab);
        assert_eq!(app.cursor(), origin);
        let mut release = press(egui::Key::Space);
        if let egui::Event::Key { pressed, .. } = &mut release {
            *pressed = false;
        }
        draw(&mut app, &ctx, 1280.0, vec![release]);
    }
    draw(&mut app, &ctx, 1280.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.cursor(), 0x140003038);
    assert_eq!(app.project.as_mut().unwrap().navigate_back(), Some(origin));
}

#[test]
fn jump_results_accept_clicks_and_scoped_queries() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::G)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![press(egui::Key::Space), egui::Event::Text("@graph".into())],
    );
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert!(
        app.command_bar_results
            .iter()
            .all(|r| matches!(r.kind, CommandBarResultKind::View(_)))
    );
    click(&mut app, &ctx, "Graph");
    assert_eq!(app.active_tab, Tab::Graph);
    assert!(!app.command_bar_active);
}

fn layout_key(key: egui::Key) -> egui::Event {
    let mut event = press(key);
    if let egui::Event::Key { modifiers, .. } = &mut event {
        *modifiers = egui::Modifiers::COMMAND;
    }
    event
}

fn switch_key(key: egui::Key, reverse: bool) -> egui::Event {
    let mut event = press(key);
    if let egui::Event::Key { modifiers, .. } = &mut event {
        modifiers.ctrl = true;
        modifiers.shift = reverse;
    }
    event
}

fn switcher_fixture(ctx: &egui::Context) -> SleuthreApp {
    let mut app = fixture();
    for tab in [
        Tab::Disassembly,
        Tab::Strings,
        Tab::HexView,
        Tab::EditHistory,
    ] {
        app.focus_or_open_tab(tab);
        draw(&mut app, ctx, 800.0, vec![]);
    }
    app
}

fn tab_click(app: &mut SleuthreApp, ctx: &egui::Context, tab: Tab, button: egui::PointerButton) {
    let title = app.workspace.layouts.tab_title(tab);
    draw(app, ctx, 800.0, vec![]);
    let frame = draw(app, ctx, 800.0, vec![]);
    let pos = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == title => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing {tab} tab"));
    for pressed in [true, false] {
        draw(
            app,
            ctx,
            800.0,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    pressed,
                    button,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
    }
}

fn close_view(app: &mut SleuthreApp, ctx: &egui::Context, tab: Tab) {
    tab_click(app, ctx, tab, egui::PointerButton::Middle);
    assert!(app.dock_state.find_tab(&tab).is_none(), "{tab} still open");
}

fn pane_command(app: &mut SleuthreApp, ctx: &egui::Context, query: &str) {
    draw(app, ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(app, ctx, 800.0, vec![egui::Event::Text(query.into())]);
    assert!(
        matches!(
            app.command_bar_results.first().map(|r| &r.kind),
            Some(CommandBarResultKind::Action(CommandAction::ArrangeTab(_)))
        ),
        "{query}"
    );
    draw(app, ctx, 800.0, vec![press(egui::Key::Enter)]);
}

#[test]
fn arrange_tab_swap_keeps_whole_groups_and_focus_without_closing_tabs() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    close_view(&mut app, &ctx, Tab::HexView);
    app.workspace.layouts.toggle_pin(Tab::Strings);
    let root = egui_dock::NodeIndex::root();
    app.dock_state
        .main_surface_mut()
        .split_below(root, 0.62, vec![Tab::Imports, Tab::Exports]);
    app.focus_or_open_tab(Tab::Exports);
    app.focus_or_open_tab(Tab::EditHistory);
    let cursor = app.cursor();
    let history = app.project.as_ref().unwrap().nav_history().to_vec();
    let groups = |app: &SleuthreApp| {
        app.dock_state
            .iter_leaves()
            .map(|(_, leaf)| (leaf.tabs.clone(), leaf.active))
            .collect::<Vec<_>>()
    };
    let before = groups(&app);
    let ratio = |app: &SleuthreApp| match &app.dock_state.main_surface()[root] {
        egui_dock::Node::Vertical(split) => split.fraction,
        _ => panic!("missing split"),
    };
    tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
    let fraction = ratio(&app);
    click(&mut app, &ctx, "Swap Panes");
    click(&mut app, &ctx, "Docked");
    draw(&mut app, &ctx, 800.0, vec![]);
    assert_eq!(groups(&app), [before[1].clone(), before[0].clone()]);
    assert_eq!(ratio(&app), fraction);
    assert_eq!(app.active_tab, Tab::EditHistory);
    assert!(app.workspace.layouts.is_pinned(Tab::Strings));
    assert_eq!(app.workspace.closed_views.len(), 1);
    assert_eq!(app.workspace.closed_views[0].tab, Tab::HexView);
    assert_eq!(app.cursor(), cursor);
    assert_eq!(app.project.as_ref().unwrap().nav_history(), history);
}

#[test]
fn arrange_tab_swap_between_windows_round_trips_with_layout() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let file = dir.path().join("workspace.json");
    let ctx = egui::Context::default();
    let mut app = fixture();
    app.restore_workspace(file.clone());
    app.focus_or_open_tab(Tab::Strings);
    let window = app.dock_state.add_window(vec![Tab::Imports, Tab::HexView]);
    app.dock_state
        .get_window_state_mut(window)
        .unwrap()
        .set_position(egui::pos2(230.0, 170.0))
        .set_size(egui::vec2(440.0, 300.0));
    draw(&mut app, &ctx, 800.0, vec![]);
    pane_command(&mut app, &ctx, "swap imports");
    draw(&mut app, &ctx, 800.0, vec![]);
    let check = |app: &SleuthreApp| {
        assert!(
            app.dock_state
                .find_tab(&Tab::Imports)
                .unwrap()
                .surface
                .is_main()
        );
        assert!(
            app.dock_state
                .find_tab(&Tab::HexView)
                .unwrap()
                .surface
                .is_main()
        );
        assert_eq!(
            app.dock_state.find_tab(&Tab::Strings).unwrap().surface,
            window
        );
        assert_eq!(
            app.dock_state.find_tab(&Tab::Disassembly).unwrap().surface,
            window
        );
        assert_eq!(app.active_tab, Tab::Strings);
        assert!(app.workspace.closed_views.is_empty());
    };
    check(&app);
    app.store_workspace();
    let mut restored = fixture();
    restored.restore_workspace(file);
    draw(&mut restored, &egui::Context::default(), 800.0, vec![]);
    check(&restored);
}

#[test]
fn arrange_tab_equalize_weights_nested_panes_independently_per_window() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    let root = egui_dock::NodeIndex::root();
    let tree = app.dock_state.main_surface_mut();
    tree.split_right(root, 0.55, vec![Tab::Strings, Tab::Imports]);
    tree.split_right(root.right(), 0.65, vec![Tab::HexView]);
    let surface = app.dock_state.add_window(vec![Tab::EditHistory]);
    app.dock_state[surface].split_below(root, 0.7, vec![Tab::Exports]);
    app.dock_state
        .get_window_state_mut(surface)
        .unwrap()
        .set_position(egui::pos2(360.0, 170.0))
        .set_size(egui::vec2(390.0, 340.0));
    app.focus_or_open_tab(Tab::Disassembly);
    let floating_ratio = |app: &SleuthreApp| match &app.dock_state[surface][root] {
        egui_dock::Node::Vertical(split) => split.fraction,
        _ => panic!("missing floating split"),
    };
    click_at_width(&mut app, &ctx, 1320.0, "Windows");
    let initial = floating_ratio(&app);
    click_at_width(&mut app, &ctx, 1320.0, "Equalize Pane Sizes");
    draw(&mut app, &ctx, 1320.0, vec![]);
    let widths: Vec<_> = app
        .dock_state
        .iter_leaves()
        .filter(|(p, _)| p.surface.is_main())
        .map(|(_, leaf)| leaf.rect().width())
        .collect();
    assert_eq!(widths.len(), 3);
    assert!(
        widths.iter().all(|w| (w - widths[0]).abs() < 5.0),
        "{widths:?}"
    );
    assert_eq!(floating_ratio(&app), initial);
    assert_eq!(app.active_tab, Tab::Disassembly);
    app.focus_or_open_tab(Tab::EditHistory);
    pane_command(&mut app, &ctx, "equalize");
    assert_eq!(floating_ratio(&app), 0.5);
    assert_eq!(app.active_tab, Tab::EditHistory);
}

#[test]
fn arrange_tab_equalize_preview_can_be_canceled() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    let root = egui_dock::NodeIndex::root();
    app.dock_state
        .main_surface_mut()
        .split_below(root, 0.67, vec![Tab::Strings]);
    app.focus_or_open_tab(Tab::Strings);
    let ratio = |app: &SleuthreApp| match &app.dock_state.main_surface()[root] {
        egui_dock::Node::Vertical(split) => split.fraction,
        _ => panic!("missing vertical split"),
    };
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![]);
    let before = ratio(&app);
    assert_ne!(before, 0.5);
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("equalize".into())],
    );
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    let rect = app.dock_state.main_surface()[root].rect().unwrap();
    let (top, bottom) = rect.split_top_bottom_at_fraction(0.5);
    for expected in [top, bottom] {
        assert!(frame.shapes.iter().any(|s| matches!(&s.shape,
            egui::Shape::Rect(r) if r.stroke.color == app.syntax.link && r.rect == expected.shrink(2.0))));
    }
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert_eq!(ratio(&app), before);
    assert_eq!(app.active_tab, Tab::Strings);
}

#[test]
fn arrange_tab_equalize_compact_preview_matches_final_panes() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    let root = egui_dock::NodeIndex::root();
    let tree = app.dock_state.main_surface_mut();
    tree.split_right(root, 0.55, vec![Tab::Strings]);
    tree.split_right(root.right(), 0.65, vec![Tab::HexView]);
    app.focus_or_open_tab(Tab::Disassembly);
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("equalize".into())],
    );
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    draw(&mut app, &ctx, 800.0, vec![]);
    for (_, leaf) in app.dock_state.iter_leaves() {
        let expected = leaf.rect().shrink(2.0);
        assert!(
            frame.shapes.iter().any(|s| matches!(&s.shape,
            egui::Shape::Rect(r) if r.stroke.color == app.syntax.link
                && r.rect.min.distance(expected.min) < 4.0
                && r.rect.max.distance(expected.max) < 4.0)),
            "{expected:?}"
        );
    }
}

#[test]
fn arrange_tab_split_pinned_background_tab_and_restore_layout() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let file = dir.path().join("workspace.json");
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    app.restore_workspace(file.clone());
    app.workspace.layouts.toggle_pin(Tab::Strings);
    close_view(&mut app, &ctx, Tab::HexView);
    app.focus_or_open_tab(Tab::EditHistory);
    let cursor = app.cursor();
    let history = app.project.as_ref().unwrap().nav_history().to_vec();
    tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
    click(&mut app, &ctx, "Split Right");
    draw(&mut app, &ctx, 800.0, vec![]);
    let check = |app: &SleuthreApp| {
        assert!(matches!(
            app.dock_state.main_surface().root_node(),
            Some(egui_dock::Node::Horizontal(_))
        ));
        let right = app.dock_state.find_tab(&Tab::Strings).unwrap();
        assert_eq!(right.node, egui_dock::NodeIndex::root().right());
        assert_eq!(app.dock_state.iter_all_tabs().count(), 3);
        assert!(app.workspace.layouts.is_pinned(Tab::Strings));
        assert_eq!(app.active_tab, Tab::Strings);
    };
    check(&app);
    assert_eq!(app.workspace.closed_views.len(), 1);
    assert_eq!(app.workspace.closed_views[0].tab, Tab::HexView);
    assert_eq!(app.cursor(), cursor);
    assert_eq!(app.project.as_ref().unwrap().nav_history(), history);
    app.store_workspace();
    let mut restored = fixture();
    restored.restore_workspace(file);
    draw(&mut restored, &egui::Context::default(), 800.0, vec![]);
    check(&restored);
}

#[test]
fn arrange_tab_windows_split_below_and_move_last_tab_back() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    click(&mut app, &ctx, "Windows");
    click(&mut app, &ctx, "Split Below");
    assert!(matches!(
        app.dock_state.main_surface().root_node(),
        Some(egui_dock::Node::Vertical(_))
    ));
    assert_eq!(
        app.dock_state.find_tab(&Tab::EditHistory).unwrap().node,
        egui_dock::NodeIndex::root().right()
    );
    assert_eq!(app.active_tab, Tab::EditHistory);
    tab_click(
        &mut app,
        &ctx,
        Tab::EditHistory,
        egui::PointerButton::Secondary,
    );
    click(&mut app, &ctx, "Move to Another Pane");
    click(&mut app, &ctx, "Docked");
    assert_eq!(app.dock_state.iter_leaves().count(), 1);
    assert_eq!(app.active_tab, Tab::EditHistory);
    assert_eq!(app.dock_state.find_tab(&Tab::EditHistory).unwrap().tab.0, 3);
    assert!(app.workspace.closed_views.is_empty());
}

#[test]
fn arrange_tab_palette_moves_between_floating_and_docked_panes() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    let surface = app.dock_state.add_window(vec![Tab::Strings]);
    app.dock_state
        .get_window_state_mut(surface)
        .unwrap()
        .set_position(egui::pos2(230.0, 170.0))
        .set_size(egui::vec2(440.0, 300.0));
    app.focus_or_open_tab(Tab::Disassembly);
    pane_command(&mut app, &ctx, "move strings");
    assert!(app.dock_state.main_surface().is_empty());
    assert_eq!(
        app.dock_state.find_tab(&Tab::Disassembly).unwrap().surface,
        surface
    );
    pane_command(&mut app, &ctx, "split below");
    assert_eq!(app.dock_state.iter_leaves().count(), 2);
    pane_command(&mut app, &ctx, "move main");
    assert!(
        app.dock_state
            .find_tab(&Tab::Disassembly)
            .unwrap()
            .surface
            .is_main()
    );
    assert_eq!(app.active_tab, Tab::Disassembly);
    app.focus_or_open_tab(Tab::Strings);
    pane_command(&mut app, &ctx, "move disassembly");
    assert_eq!(app.dock_state.surfaces_count(), 1);
    assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
    assert_eq!(app.active_tab, Tab::Strings);
    assert!(app.workspace.closed_views.is_empty());
}

#[test]
fn arrange_tab_preview_and_escape_leave_the_dock_unchanged() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    let before = app
        .dock_state
        .main_surface()
        .root_node()
        .unwrap()
        .rect()
        .unwrap();
    let mut expected = before;
    expected.min.x = before.center().x;
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("split right".into())],
    );
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(frame.shapes.iter().any(|s| matches!(&s.shape,
        egui::Shape::Rect(r) if r.stroke.color == app.syntax.link && r.rect == expected.shrink(2.0))));
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert_eq!(app.dock_state.iter_leaves().count(), 1);
    assert_eq!(app.active_tab, Tab::EditHistory);
    assert!(app.workspace.closed_views.is_empty());
}

#[test]
fn arrange_tab_omits_unavailable_palette_actions() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    let actions = |app: &mut SleuthreApp| {
        draw(app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        let count = app
            .command_bar_results
            .iter()
            .filter(|r| {
                matches!(
                    r.kind,
                    CommandBarResultKind::Action(CommandAction::ArrangeTab(_))
                )
            })
            .count();
        draw(app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        count
    };
    assert_eq!(actions(&mut app), 0);
    app.focus_or_open_tab(Tab::Strings);
    assert_eq!(actions(&mut app), 2);
    focus_key(&mut app, &ctx, 800.0);
    assert!(app.workspace.focus_origin.is_some());
    assert_eq!(actions(&mut app), 0);
    assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
}

#[test]
fn close_tabs_other_uses_clicked_tab_preserves_pins_and_reopens_in_order() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    let cursor = app.cursor();
    let history = app.project.as_ref().unwrap().nav_history().to_vec();
    let order = |app: &SleuthreApp| {
        app.dock_state
            .iter_all_tabs()
            .map(|(_, t)| *t)
            .collect::<Vec<_>>()
    };
    let original = order(&app);
    app.workspace.layouts.toggle_pin(Tab::HexView);
    tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
    click(&mut app, &ctx, "Close Other Tabs");
    assert_eq!(order(&app), [Tab::Strings, Tab::HexView]);
    assert_eq!(app.active_tab, Tab::Strings);
    assert_eq!(app.workspace.closed_views.len(), 2);
    for tab in [Tab::Disassembly, Tab::EditHistory] {
        reopen_key(&mut app, &ctx);
        assert_eq!(app.active_tab, tab);
    }
    assert_eq!(order(&app), original);
    assert!(app.workspace.layouts.is_pinned(Tab::HexView));
    assert_eq!(app.cursor(), cursor);
    assert_eq!(app.project.as_ref().unwrap().nav_history(), history);
}

#[test]
fn close_tabs_to_right_skips_pins_and_other_panes() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    app.dock_state.main_surface_mut().split_below(
        egui_dock::NodeIndex::root(),
        0.55,
        vec![Tab::Imports, Tab::Exports],
    );
    app.focus_or_open_tab(Tab::Disassembly);
    app.workspace.layouts.toggle_pin(Tab::HexView);
    tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
    click(&mut app, &ctx, "Close Tabs to the Right");
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert_eq!(app.workspace.closed_views.len(), 1);
    assert_eq!(app.workspace.closed_views[0].tab, Tab::EditHistory);
    assert_eq!(app.dock_state.iter_all_tabs().count(), 5);
    assert!(app.dock_state.find_tab(&Tab::HexView).is_some());
    tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
    click(&mut app, &ctx, "Close Tabs to the Right");
    assert_eq!(app.workspace.closed_views.len(), 1);
    assert_eq!(app.workspace.closed_views[0].tab, Tab::EditHistory);
    assert!(app.workspace.layouts.is_pinned(Tab::HexView));
    assert_eq!(app.dock_state.iter_all_tabs().count(), 5);
}

#[test]
fn close_tabs_windows_menu_only_closes_unpinned_tabs_in_the_active_window() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    let surface = app
        .dock_state
        .add_window(vec![Tab::Strings, Tab::HexView, Tab::EditHistory]);
    app.dock_state
        .get_window_state_mut(surface)
        .unwrap()
        .set_position(egui::pos2(230.0, 170.0))
        .set_size(egui::vec2(440.0, 300.0));
    app.workspace.layouts.toggle_pin(Tab::HexView);
    app.focus_or_open_tab(Tab::Strings);
    click(&mut app, &ctx, "Windows");
    click(&mut app, &ctx, "Close Tabs");
    click(&mut app, &ctx, "Close Unpinned Tabs");
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
    assert!(app.dock_state.find_tab(&Tab::Disassembly).is_some());
    for tab in [Tab::Strings, Tab::EditHistory] {
        reopen_key(&mut app, &ctx);
        assert_eq!(app.dock_state.find_tab(&tab).unwrap().surface, surface);
    }
}

#[test]
fn close_tabs_palette_recovers_from_an_empty_workspace() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("close unpinned".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.workspace.closed_views.len(), 4);
    assert!(app.dock_state.iter_all_tabs().next().is_none());
    click(&mut app, &ctx, "Reopen Disassembly");
    assert!(app.dock_state.find_tab(&Tab::Disassembly).is_some());
    close_view(&mut app, &ctx, Tab::Disassembly);
    click(&mut app, &ctx, "Browse Views…");
    draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.command_bar_active);
    assert_eq!(app.command_bar_input, "@");
}

#[test]
fn close_tabs_palette_omits_unavailable_actions_and_focus_mode() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    let commands = |app: &mut SleuthreApp| {
        draw(app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(app, &ctx, 800.0, vec![egui::Event::Text("close".into())]);
        let result = app
            .command_bar_results
            .iter()
            .filter(|r| {
                matches!(
                    r.kind,
                    CommandBarResultKind::Action(CommandAction::CloseTabs(_))
                )
            })
            .count();
        draw(app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
        result
    };
    assert_eq!(commands(&mut app), 2);
    app.focus_or_open_tab(Tab::Disassembly);
    assert_eq!(commands(&mut app), 3);
    focus_key(&mut app, &ctx, 800.0);
    assert_eq!(commands(&mut app), 0);
    assert!(app.workspace.closed_views.is_empty());
}

#[test]
fn pinned_tab_context_menu_protects_a_background_tab_without_changing_focus() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    let cursor = app.cursor();
    tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
    click(&mut app, &ctx, "Pin Tab");
    assert!(app.workspace.layouts.is_pinned(Tab::Strings));
    assert_eq!(app.active_tab, Tab::EditHistory);
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "📌 Strings").is_some());
    tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Middle);
    assert!(app.dock_state.find_tab(&Tab::Strings).is_some());
    assert!(app.workspace.closed_views.is_empty());
    tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
    click(&mut app, &ctx, "Unpin Tab");
    close_view(&mut app, &ctx, Tab::Strings);
    assert_eq!(app.workspace.closed_views.len(), 1);
    assert_eq!(app.cursor(), cursor);
}

#[test]
fn pinned_tabs_block_group_close_in_docked_and_floating_panes() {
    for floating in [false, true] {
        let ctx = egui::Context::default();
        let mut app = fixture();
        if floating {
            let surface = app.dock_state.add_window(vec![Tab::Strings, Tab::HexView]);
            app.dock_state
                .get_window_state_mut(surface)
                .unwrap()
                .set_position(egui::pos2(230.0, 130.0))
                .set_size(egui::vec2(440.0, 300.0));
        } else {
            app.focus_or_open_tab(Tab::Strings);
        }
        app.focus_or_open_tab(Tab::HexView);
        click(&mut app, &ctx, "Windows");
        click(&mut app, &ctx, "Pin Active Tab");
        assert!(app.workspace.layouts.is_pinned(Tab::HexView));
        app.focus_or_open_tab(Tab::Strings);
        draw(&mut app, &ctx, 800.0, vec![]);
        let path = app.dock_state.find_tab(&Tab::HexView).unwrap();
        let rect = app.dock_state.leaf(path.node_path()).unwrap().rect();
        let close = rect.right_top() + egui::vec2(-12.0, 13.0);
        click_at(&mut app, &ctx, 800.0, close);
        assert!(app.dock_state.find_tab(&Tab::HexView).is_some());
        assert!(app.dock_state.find_tab(&Tab::Strings).is_some());
        assert!(app.workspace.closed_views.is_empty());
        app.workspace.layouts.toggle_pin(Tab::HexView);
        draw(&mut app, &ctx, 800.0, vec![]);
        click_at(&mut app, &ctx, 800.0, close);
        assert!(
            app.dock_state.find_tab(&Tab::HexView).is_none(),
            "floating = {floating}"
        );
        assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
    }
}

#[test]
fn pinned_tab_palette_and_layout_restoration_keep_pins_local_to_each_layout() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let file = dir.path().join("workspace.json");
    let ctx = egui::Context::default();
    let mut app = fixture();
    app.restore_workspace(file.clone());
    let run = |app: &mut SleuthreApp, query: &str| {
        draw(app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
        draw(app, &ctx, 800.0, vec![egui::Event::Text(query.into())]);
        draw(app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    };
    run(&mut app, "pin active tab");
    assert!(app.workspace.layouts.is_pinned(Tab::Disassembly));
    app.switch_layout("Analysis", &ctx);
    assert!(!app.workspace.layouts.is_pinned(Tab::Disassembly));
    app.switch_layout("Default", &ctx);
    let mut restored = fixture();
    restored.restore_workspace(file);
    draw(&mut restored, &ctx, 800.0, vec![]);
    assert!(restored.workspace.layouts.is_pinned(Tab::Disassembly));
    run(&mut restored, "unpin active tab");
    assert!(!restored.workspace.layouts.is_pinned(Tab::Disassembly));
}

fn reopen_key(app: &mut SleuthreApp, ctx: &egui::Context) {
    let key = switch_key(egui::Key::T, true);
    let mut release = key.clone();
    if let egui::Event::Key { pressed, .. } = &mut release {
        *pressed = false;
    }
    draw(app, ctx, 800.0, vec![key, release]);
}

#[test]
fn reopen_view_recovers_the_last_tab_selected_instruction_and_back_destination() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    let base = app.current_address;
    app.select_instruction(base + 4);
    close_view(&mut app, &ctx, Tab::Disassembly);
    app.jump_to(base + 11);
    reopen_key(&mut app, &ctx);
    assert!(app.dock_state.find_tab(&Tab::Disassembly).is_some());
    assert_eq!(app.current_address, base);
    assert_eq!(app.cursor(), base + 4);
    assert_eq!(
        app.project.as_mut().unwrap().navigate_back(),
        Some(base + 11)
    );
    assert!(app.workspace.closed_views.is_empty());
}

#[test]
fn reopen_view_preserves_tab_order_hex_selection_and_list_navigation() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    let tabs = |app: &SleuthreApp| {
        app.dock_state
            .iter_all_tabs()
            .map(|(_, t)| *t)
            .collect::<Vec<_>>()
    };
    let before = tabs(&app);
    let addr = app.cursor();
    app.focus_or_open_tab(Tab::HexView);
    app.hex_view.anchor = Some(addr + 3);
    close_view(&mut app, &ctx, Tab::HexView);
    close_view(&mut app, &ctx, Tab::Strings);
    app.jump_to(addr + 11);
    let history = app.project.as_ref().unwrap().nav_history().to_vec();
    reopen_key(&mut app, &ctx);
    assert_eq!(app.active_tab, Tab::Strings);
    assert_eq!(app.cursor(), addr + 11);
    assert_eq!(app.project.as_ref().unwrap().nav_history(), history);
    reopen_key(&mut app, &ctx);
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(app.cursor(), addr);
    assert_eq!(app.hex_view.anchor, Some(addr + 3));
    assert_eq!(tabs(&app), before);
}

#[test]
fn reopen_view_menu_restores_floating_window_and_palette_skips_open_tabs() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    app.focus_or_open_tab(Tab::Strings);
    close_view(&mut app, &ctx, Tab::Strings);
    app.dock_state.add_window(vec![Tab::Structures]);
    close_view(&mut app, &ctx, Tab::Structures);
    click(&mut app, &ctx, "Windows");
    click(&mut app, &ctx, "Reopen Closed View");
    assert_eq!(app.active_tab, Tab::Structures);
    assert!(
        !app.dock_state
            .find_tab(&Tab::Structures)
            .unwrap()
            .surface
            .is_main()
    );
    app.focus_or_open_tab(Tab::Disassembly);
    app.focus_or_open_tab(Tab::HexView);
    close_view(&mut app, &ctx, Tab::HexView);
    app.focus_or_open_tab(Tab::HexView);
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("reopen".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::Strings);
    assert!(app.workspace.closed_views.is_empty());
    assert_eq!(app.dock_state.iter_all_tabs().count(), 4);
}

#[test]
fn reopen_view_rebuilds_an_intact_split_from_focus_mode() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    app.dock_state.main_surface_mut().split_left(
        egui_dock::NodeIndex::root(),
        0.35,
        vec![Tab::HexView],
    );
    app.focus_or_open_tab(Tab::Disassembly);
    let ratio = |app: &SleuthreApp| match app.dock_state.main_surface().root_node() {
        Some(egui_dock::Node::Horizontal(split)) => split.fraction,
        _ => panic!("expected horizontal split"),
    };
    // The dock constrains the requested size to fit the available width.
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![]);
    let before = ratio(&app);
    close_view(&mut app, &ctx, Tab::HexView);
    focus_key(&mut app, &ctx, 800.0);
    assert!(app.workspace.focus_origin.is_some());
    reopen_key(&mut app, &ctx);
    assert!(app.workspace.focus_origin.is_none());
    assert_eq!(app.active_tab, Tab::HexView);
    assert_eq!(
        app.dock_state.find_tab(&Tab::HexView).unwrap().node,
        egui_dock::NodeIndex::root().left()
    );
    let after = ratio(&app);
    assert!((after - before).abs() < 0.01, "{before} vs {after}");
}

#[test]
fn reopen_view_recently_closed_selects_an_older_entry() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    close_view(&mut app, &ctx, Tab::Strings);
    close_view(&mut app, &ctx, Tab::HexView);
    click(&mut app, &ctx, "Windows");
    click(&mut app, &ctx, "Recently Closed");
    click(&mut app, &ctx, "Strings");
    assert_eq!(app.active_tab, Tab::Strings);
    assert_eq!(app.workspace.closed_views.len(), 1);
    assert_eq!(app.workspace.closed_views[0].tab, Tab::HexView);
    reopen_key(&mut app, &ctx);
    assert_eq!(app.active_tab, Tab::HexView);
}

#[test]
fn reopen_view_guards_input_and_clears_on_layout_and_project_changes() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    close_view(&mut app, &ctx, Tab::Strings);
    click(&mut app, &ctx, "Find edit, name, address or value…");
    reopen_key(&mut app, &ctx);
    assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    app.open_comment(app.cursor());
    reopen_key(&mut app, &ctx);
    assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    app.switch_layout("Analysis", &ctx);
    assert!(app.workspace.closed_views.is_empty());
    close_view(&mut app, &ctx, Tab::Graph);
    assert_eq!(app.workspace.closed_views.len(), 1);
    app.set_project(Project::new("other".into(), "other.bin".into()));
    assert!(app.workspace.closed_views.is_empty());
}

#[test]
fn view_switcher_quick_taps_toggle_recent_views_and_skip_closed_tabs() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    let cursor = app.cursor();
    let history = app.project.as_ref().unwrap().nav_history().to_vec();
    let order: Vec<_> = app.dock_state.iter_all_tabs().map(|(_, t)| *t).collect();
    for expected in [Tab::HexView, Tab::EditHistory] {
        draw(
            &mut app,
            &ctx,
            800.0,
            vec![switch_key(egui::Key::Tab, false)],
        );
        assert_eq!(app.active_tab, expected);
        assert!(!app.workspace.switcher.active());
    }
    assert_eq!(
        app.dock_state
            .iter_all_tabs()
            .map(|(_, t)| *t)
            .collect::<Vec<_>>(),
        order
    );
    let closed = app.dock_state.find_tab(&Tab::HexView).unwrap();
    app.dock_state.remove_tab(closed);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![switch_key(egui::Key::Tab, false)],
    );
    assert_eq!(app.active_tab, Tab::Strings);
    assert!(app.dock_state.find_tab(&Tab::HexView).is_none());
    assert_eq!(app.cursor(), cursor);
    assert_eq!(app.project.as_ref().unwrap().nav_history(), history);
}

#[test]
fn view_switcher_ctrl_release_commits_once_and_escape_preserves_recency() {
    use egui::{Key, Modifiers};
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    let before = serde_json::to_value(&app.workspace.layouts).unwrap();
    let hold = |app: &mut SleuthreApp, key: Key, reverse| {
        draw(
            app,
            &ctx,
            800.0,
            vec![
                egui::Event::ModifiersChanged(Modifiers::CTRL),
                switch_key(key, reverse),
            ],
        )
    };
    hold(&mut app, Key::Tab, false);
    let overlay = hold(&mut app, Key::Tab, false);
    assert!(graph_text(&overlay, "Release Ctrl to switch").is_some());
    assert_eq!(app.active_tab, Tab::EditHistory);
    assert_eq!(
        serde_json::to_value(&app.workspace.layouts).unwrap(),
        before
    );
    hold(&mut app, Key::ArrowDown, false);
    hold(&mut app, Key::Escape, false);
    assert!(!app.workspace.switcher.active());
    assert_eq!(app.active_tab, Tab::EditHistory);
    hold(&mut app, Key::Tab, false);
    hold(&mut app, Key::Tab, false);
    hold(&mut app, Key::Tab, true);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::ModifiersChanged(Modifiers::NONE)],
    );
    assert_eq!(app.active_tab, Tab::HexView);
    hold(&mut app, Key::Tab, true);
    hold(&mut app, Key::Enter, false);
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert!(!app.workspace.switcher.active());
    assert_eq!(app.cursor(), 0x140001000);
}

#[test]
fn view_switcher_menu_clicks_and_palette_reach_detached_tabs() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    app.dock_state.add_window(vec![Tab::Structures]);
    click(&mut app, &ctx, "Windows");
    click(&mut app, &ctx, "Switch View…");
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "Floating").is_some());
    click(&mut app, &ctx, "Floating");
    assert_eq!(app.active_tab, Tab::Structures);
    assert!(
        !app.dock_state
            .find_tab(&Tab::Structures)
            .unwrap()
            .surface
            .is_main()
    );
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
    assert!(app.command_bar_active, "palette did not open");
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("switch view".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert!(app.workspace.switcher.active());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::HexView);
}

#[test]
fn view_switcher_raises_the_selected_window_and_cancels_when_deactivated() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    for tab in [Tab::Strings, Tab::Structures] {
        let surface = app.dock_state.add_window(vec![tab]);
        app.dock_state
            .get_window_state_mut(surface)
            .unwrap()
            .set_position(egui::pos2(350.0, 100.0))
            .set_size(egui::vec2(375.0, 320.0));
        app.focus_or_open_tab(tab);
        draw(&mut app, &ctx, 1000.0, vec![]);
        draw(&mut app, &ctx, 1000.0, vec![]);
    }
    let front = ctx.top_layer_id().unwrap();
    let hold = vec![
        egui::Event::ModifiersChanged(egui::Modifiers::CTRL),
        switch_key(egui::Key::Tab, false),
    ];
    draw(&mut app, &ctx, 1000.0, hold);
    draw(
        &mut app,
        &ctx,
        1000.0,
        vec![egui::Event::WindowFocused(false)],
    );
    assert!(!app.workspace.switcher.active());
    assert_eq!(app.active_tab, Tab::Structures);
    assert_eq!(ctx.top_layer_id(), Some(front));
    draw(
        &mut app,
        &ctx,
        1000.0,
        vec![
            egui::Event::WindowFocused(true),
            switch_key(egui::Key::Tab, false),
        ],
    );
    assert_eq!(app.active_tab, Tab::Strings);
    assert_ne!(ctx.top_layer_id().unwrap(), front);
}

#[test]
fn view_switcher_honors_text_fields_modals_focus_mode_and_project_replacement() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    let cycle = |app: &mut SleuthreApp| {
        draw(app, &ctx, 800.0, vec![switch_key(egui::Key::Tab, false)]);
    };
    cycle(&mut app);
    assert_eq!(app.active_tab, Tab::Disassembly);
    app.focus_or_open_tab(Tab::EditHistory);
    click(&mut app, &ctx, "Find edit, name, address or value…");
    cycle(&mut app);
    assert_eq!(app.active_tab, Tab::EditHistory);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    app.open_comment(app.cursor());
    cycle(&mut app);
    assert_eq!(app.active_tab, Tab::EditHistory);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    focus_key(&mut app, &ctx, 800.0);
    assert_eq!(app.workspace.focus_origin, Some(Tab::EditHistory));
    app.focus_or_open_tab(Tab::Strings);
    draw(&mut app, &ctx, 800.0, vec![]);
    cycle(&mut app);
    assert_eq!(app.active_tab, Tab::EditHistory);
    cycle(&mut app);
    assert_eq!(app.active_tab, Tab::Strings);
    focus_key(&mut app, &ctx, 800.0);
    cycle(&mut app);
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![
            egui::Event::ModifiersChanged(egui::Modifiers::CTRL),
            switch_key(egui::Key::Tab, false),
        ],
    );
    assert!(app.workspace.switcher.active());
    app.set_project(Project::new("other".into(), "other.bin".into()));
    assert!(!app.workspace.switcher.active());
}

fn focus_key(app: &mut SleuthreApp, ctx: &egui::Context, width: f32) -> egui::FullOutput {
    let mut release = press(egui::Key::F11);
    if let egui::Event::Key { pressed, .. } = &mut release {
        *pressed = false;
    }
    draw(app, ctx, width, vec![press(egui::Key::F11)]);
    draw(app, ctx, width, vec![release])
}

#[test]
fn focus_mode_temporarily_maximizes_one_view_and_preserves_saved_dock() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let file = dir.path().join("workspace.json");
    let project_file = dir.path().join("focus.slre");
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.restore_workspace(file.clone());
    draw(&mut app, &ctx, 1440.0, vec![layout_key(egui::Key::Num1)]);
    app.workspace.inspector = true;
    app.output_panel_visible = true;
    app.focus_or_open_tab(Tab::Decompiler);
    app.dock_state.add_window(vec![Tab::EditHistory]);
    for _ in 0..3 {
        draw(&mut app, &ctx, 1440.0, vec![]);
    }
    let cursor = app.cursor();
    let arrangement = serde_json::to_value(&app.workspace.layouts).unwrap();
    let focused = focus_key(&mut app, &ctx, 1440.0);
    assert!(graph_text(&focused, "Restore layout").is_some());
    for hidden in [
        "Functions",
        "Inspector",
        "Output",
        "Edit History",
        "Layout  ·  Analysis",
    ] {
        assert!(graph_text(&focused, hidden).is_none(), "{hidden}");
    }
    assert_eq!(app.workspace.focus_origin, Some(Tab::Decompiler));
    assert_eq!(app.active_tab, Tab::Decompiler);
    assert_eq!(app.dock_state.surfaces_count(), 2);
    draw(
        &mut app,
        &ctx,
        1440.0,
        vec![location_shortcut(egui::Key::U)],
    );
    assert_eq!(app.active_tab, Tab::EditHistory);
    app.focus_or_open_tab(Tab::HexView);
    draw(&mut app, &ctx, 1440.0, vec![]);
    assert!(app.dock_state.find_tab(&Tab::HexView).is_none());
    assert_eq!(app.cursor(), cursor);
    assert!(app.save_to(&project_file));
    assert_eq!(
        serde_json::to_value(&app.workspace.layouts).unwrap(),
        arrangement
    );
    let mut restored = SleuthreApp::default();
    restored.restore_workspace(file);
    restored.load_project_from_path(&project_file);
    draw(&mut restored, &egui::Context::default(), 1440.0, vec![]);
    assert!(restored.workspace.focus_origin.is_none());
    assert_eq!(restored.active_tab, Tab::Decompiler);
    assert_eq!(restored.dock_state.surfaces_count(), 2);
    assert!(restored.workspace.inspector && restored.output_panel_visible);
    let full = focus_key(&mut app, &ctx, 1440.0);
    assert!(graph_text(&full, "Functions").is_some());
    assert!(graph_text(&full, "Restore layout").is_none());
    assert_eq!(app.active_tab, Tab::Decompiler);
    assert!(app.workspace.inspector && app.output_panel_visible);
    assert_eq!(app.cursor(), cursor);
    assert_eq!(app.dock_state.surfaces_count(), 2);
}

#[test]
fn focus_mode_double_click_and_restore_button_keep_navigation_and_edits() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    click(&mut app, &ctx, "Disassembly");
    click(&mut app, &ctx, "Disassembly");
    assert_eq!(app.workspace.focus_origin, Some(Tab::Disassembly));
    click(&mut app, &ctx, "Hex");
    assert_eq!(app.active_tab, Tab::HexView);
    app.jump_to(0x140002000);
    app.project
        .as_mut()
        .unwrap()
        .execute(re_core::project::UndoCommand::Comment {
            address: 0x140002000,
            old_comment: None,
            new_comment: Some("keep".into()),
        });
    click(&mut app, &ctx, "Restore layout");
    draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.workspace.focus_origin.is_none());
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert_eq!(app.dock_state.iter_all_tabs().count(), 1);
    assert_eq!(app.cursor(), 0x140002000);
    let p = app.project.as_mut().unwrap();
    assert_eq!(p.comments()[&0x140002000], "keep");
    assert_eq!(p.navigate_back(), Some(origin));
    assert!(p.can_undo());
}

#[test]
fn focus_mode_respects_editors_popups_and_layout_actions() {
    let ctx = egui::Context::default();
    let mut app = SleuthreApp::default();
    focus_key(&mut app, &ctx, 800.0);
    assert!(app.workspace.focus_origin.is_none());
    app = fixture();
    click(&mut app, &ctx, "View");
    focus_key(&mut app, &ctx, 800.0);
    assert!(app.workspace.focus_origin.is_none());
    click(&mut app, &ctx, "Focus Mode");
    assert!(app.workspace.focus_origin.is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::G)]);
    focus_key(&mut app, &ctx, 800.0);
    assert!(app.workspace.focus_origin.is_some() && app.command_bar_active);
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(app.workspace.focus_origin.is_some());
    app.open_comment(app.cursor());
    focus_key(&mut app, &ctx, 800.0);
    assert!(app.workspace.focus_origin.is_some() && app.comment_address.is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num3)]);
    assert!(app.workspace.focus_origin.is_none());
    assert_eq!(app.workspace.layouts.active, "Data inspection");
    assert_eq!(app.active_tab, Tab::HexView);
    focus_key(&mut app, &ctx, 800.0);
    draw(&mut app, &ctx, 800.0, vec![compare_key()]);
    assert!(app.workspace.focus_origin.is_none());
    assert!(app.dock_state.find_tab(&Tab::Decompiler).is_some());
}

#[test]
fn focus_mode_picker_and_palette_visit_temporary_views_without_adding_tabs() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::EditHistory);
    focus_key(&mut app, &ctx, 800.0);
    click(&mut app, &ctx, "Edit History");
    click(&mut app, &ctx, "Disassembly");
    assert_eq!(app.active_tab, Tab::Disassembly);
    click(&mut app, &ctx, "Disassembly");
    click(&mut app, &ctx, "More views…");
    draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.command_bar_active);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("strings".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::Strings);
    assert!(app.dock_state.find_tab(&Tab::Strings).is_none());
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("focus mode".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert!(app.workspace.focus_origin.is_none());
    assert_eq!(app.active_tab, Tab::EditHistory);
    assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
}

fn history_command(app: &mut SleuthreApp, ctx: &egui::Context, query: &str) {
    draw(app, ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(app, ctx, 800.0, vec![egui::Event::Text(query.into())]);
    assert!(
        matches!(
            app.command_bar_results.first().map(|r| &r.kind),
            Some(CommandBarResultKind::Action(CommandAction::LayoutStep(_)))
        ),
        "{query}"
    );
    draw(app, ctx, 800.0, vec![press(egui::Key::Enter)]);
}

#[test]
fn layout_history_menu_and_palette_keep_edits_and_navigation_intact() {
    use crate::workspace::layouts::LayoutStep::*;
    let ctx = egui::Context::default();
    let mut app = structures_fixture();
    app.focus_or_open_tab(Tab::Strings);
    draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.layout_step_description(Undo).is_none());
    pane_command(&mut app, &ctx, "split right");
    assert_eq!(app.dock_state.iter_leaves().count(), 2);
    app.jump_to(0x14000100B);
    let cursor = app.cursor();
    let project = app.project.as_ref().unwrap();
    let generation = project.edit_generation();
    let history = project.nav_history().to_vec();
    let edits = project.applied_edits().len();
    click(&mut app, &ctx, "Layout  ·  Default  ▾");
    click(&mut app, &ctx, "Undo Layout Change");
    assert_eq!(app.dock_state.iter_leaves().count(), 1);
    assert!(app.layout_step_description(Undo).is_none());
    assert!(app.layout_step_description(Redo).is_some());
    app.focus_or_open_tab(Tab::Disassembly);
    draw(&mut app, &ctx, 800.0, vec![]);
    history_command(&mut app, &ctx, "redo layout");
    assert_eq!(app.dock_state.iter_leaves().count(), 2);
    assert!(app.layout_step_description(Redo).is_none());
    history_command(&mut app, &ctx, "undo layout");
    assert_eq!(app.active_tab, Tab::Disassembly);
    assert_eq!(app.cursor(), cursor);
    let project = app.project.as_ref().unwrap();
    assert_eq!(project.nav_history(), history);
    assert_eq!(project.edit_generation(), generation);
    assert_eq!(project.applied_edits().len(), edits);
    app.workspace.layouts.toggle_pin(Tab::Strings);
    draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.layout_step_description(Redo).is_none());
    history_command(&mut app, &ctx, "undo layout");
    assert!(!app.workspace.layouts.is_pinned(Tab::Strings));
}

#[test]
fn layout_history_divider_drag_is_one_step() {
    use crate::workspace::layouts::LayoutStep::*;
    let ctx = egui::Context::default();
    let mut app = fixture();
    let root = egui_dock::NodeIndex::root();
    app.dock_state
        .main_surface_mut()
        .split_right(root, 0.5, vec![Tab::Strings]);
    let width = |app: &SleuthreApp| {
        app.dock_state.main_surface()[root.left()]
            .rect()
            .unwrap()
            .width()
    };
    draw(&mut app, &ctx, 1280.0, vec![]);
    draw(&mut app, &ctx, 1280.0, vec![]);
    let initial = width(&app);
    let start = app.dock_state.main_surface()[root].rect().unwrap().center();
    drag_pointer(&mut app, &ctx, start, start + egui::vec2(80.0, 0.0));
    draw(&mut app, &ctx, 1280.0, vec![]);
    let resized = width(&app);
    assert!(resized > initial + 50.0);
    app.step_layout(&ctx, Undo);
    draw(&mut app, &ctx, 1280.0, vec![]);
    assert_eq!(width(&app), initial);
    assert!(app.layout_step_description(Undo).is_none());
    app.step_layout(&ctx, Redo);
    draw(&mut app, &ctx, 1280.0, vec![]);
    assert_eq!(width(&app), resized);
}

#[test]
fn layout_history_batch_close_restores_selection_pins_and_reopen_order() {
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    app.workspace.layouts.toggle_pin(Tab::HexView);
    tab_click(&mut app, &ctx, Tab::Strings, egui::PointerButton::Secondary);
    click(&mut app, &ctx, "Close Other Tabs");
    let closed = |app: &SleuthreApp| {
        app.workspace
            .closed_views
            .iter()
            .map(|view| view.tab)
            .collect::<Vec<_>>()
    };
    let original = closed(&app);
    assert_eq!(original.len(), 2);
    history_command(&mut app, &ctx, "undo layout");
    assert_eq!(app.dock_state.iter_all_tabs().count(), 4);
    assert_eq!(app.active_tab, Tab::EditHistory);
    assert!(app.workspace.layouts.is_pinned(Tab::HexView));
    assert!(closed(&app).is_empty());
    history_command(&mut app, &ctx, "redo layout");
    assert_eq!(closed(&app), original);
    assert_eq!(app.active_tab, Tab::Strings);
    assert_eq!(app.dock_state.iter_all_tabs().count(), 2);
}

#[test]
fn layout_history_last_tab_and_recently_closed_round_trip() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    close_view(&mut app, &ctx, Tab::Disassembly);
    assert_eq!(app.workspace.closed_views.len(), 1);
    history_command(&mut app, &ctx, "undo layout");
    assert!(app.dock_state.find_tab(&Tab::Disassembly).is_some());
    assert!(app.workspace.closed_views.is_empty());
    history_command(&mut app, &ctx, "redo layout");
    assert_eq!(app.dock_state.iter_all_tabs().count(), 0);
    assert_eq!(app.workspace.closed_views.len(), 1);
    assert_eq!(app.workspace.closed_views[0].tab, Tab::Disassembly);
}

#[test]
fn layout_history_swap_restores_the_floating_group() {
    use crate::workspace::layouts::LayoutStep::*;
    let ctx = egui::Context::default();
    let mut app = fixture();
    let window = app.dock_state.add_window(vec![Tab::Imports, Tab::HexView]);
    app.dock_state
        .get_window_state_mut(window)
        .unwrap()
        .set_position(egui::pos2(230.0, 170.0))
        .set_size(egui::vec2(440.0, 300.0));
    app.focus_or_open_tab(Tab::Disassembly);
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![]);
    pane_command(&mut app, &ctx, "swap imports");
    history_command(&mut app, &ctx, "undo layout");
    for _ in 0..3 {
        draw(&mut app, &ctx, 800.0, vec![]);
    }
    assert!(
        app.dock_state
            .find_tab(&Tab::Disassembly)
            .unwrap()
            .surface
            .is_main()
    );
    assert_eq!(
        app.dock_state.find_tab(&Tab::Imports).unwrap().surface,
        window
    );
    assert!(app.layout_step_description(Redo).is_some());
    history_command(&mut app, &ctx, "redo layout");
    assert_eq!(
        app.dock_state.find_tab(&Tab::Disassembly).unwrap().surface,
        window
    );
    assert!(app.layout_step_description(Redo).is_none());
}

#[test]
fn layout_history_excludes_focus_and_screen_resize_and_resets_at_boundaries() {
    use crate::workspace::layouts::LayoutStep::*;
    let ctx = egui::Context::default();
    let mut app = fixture();
    let root = egui_dock::NodeIndex::root();
    app.dock_state
        .main_surface_mut()
        .split_right(root, 0.7, vec![Tab::Strings]);
    draw(&mut app, &ctx, 1320.0, vec![]);
    app.focus_or_open_tab(Tab::Strings);
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.layout_step_description(Undo).is_none());
    pane_command(&mut app, &ctx, "equalize");
    assert!(app.layout_step_description(Undo).is_some());
    focus_key(&mut app, &ctx, 800.0);
    assert!(app.layout_step_description(Undo).is_none());
    focus_key(&mut app, &ctx, 800.0);
    history_command(&mut app, &ctx, "undo layout");
    assert!(matches!(&app.dock_state.main_surface()[root],
        egui_dock::Node::Horizontal(split) if split.fraction > 0.55));
    assert!(app.layout_step_description(Redo).is_some());
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num1)]);
    assert!(app.layout_step_description(Redo).is_none());
    assert!(app.layout_step_description(Undo).is_none());
    app.workspace.inspector = true;
    draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.layout_step_description(Undo).is_some());
    app.set_project(fixture().project.take().unwrap());
    draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.layout_step_description(Undo).is_none());
    assert!(
        serde_json::to_value(&app.workspace.layouts)
            .unwrap()
            .get("history")
            .is_none()
    );
}

#[test]
fn layout_preview_menu_matches_preset_orientation_without_installing_it() {
    for width in [800.0, 1320.0] {
        let ctx = egui::Context::default();
        let mut app = fixture();
        click_at_width(&mut app, &ctx, width, "Layout  ·  Default  ▾");
        let menu = draw(&mut app, &ctx, width, vec![]);
        let pos = graph_text(&menu, "Data inspection").unwrap() + egui::vec2(10.0, 6.0);
        let before = serde_json::to_value(&app.workspace.layouts).unwrap();
        draw(&mut app, &ctx, width, vec![egui::Event::PointerMoved(pos)]);
        let frame = draw(&mut app, &ctx, width, vec![]);
        let header = graph_text(&frame, "Preview · Data inspection").expect("visible menu preview");
        let strings = graph_text(&frame, "Strings").unwrap();
        let structures = graph_text(&frame, "Structures").unwrap();
        if width == 800.0 {
            assert!(structures.y > strings.y + 40.0);
            assert!(header.x < pos.x);
        } else {
            assert!(structures.x > strings.x + 80.0);
            assert!(header.x > pos.x);
        }
        assert!(graph_text(&frame, "2 panes  ·  4 tabs").is_some());
        assert_eq!(
            serde_json::to_value(&app.workspace.layouts).unwrap(),
            before
        );
        assert_eq!(app.dock_state.iter_leaves().count(), 1);
        click_at(&mut app, &ctx, width, pos);
        assert_eq!(app.workspace.layouts.active, "Data inspection");
        assert_eq!(app.dock_state.iter_leaves().count(), 2);
        let frame = draw(&mut app, &ctx, width, vec![]);
        assert!(graph_text(&frame, "Preview ·").is_none());
    }
}

#[test]
fn layout_preview_palette_arrows_and_escape_preserve_history_and_focus() {
    use crate::workspace::layouts::LayoutStep::*;
    let ctx = egui::Context::default();
    let mut app = switcher_fixture(&ctx);
    close_view(&mut app, &ctx, Tab::Strings);
    app.step_layout(&ctx, Undo);
    draw(&mut app, &ctx, 800.0, vec![]);
    let before = serde_json::to_value(&app.workspace.layouts).unwrap();
    let selected = app.active_tab;
    let cursor = app.cursor();
    assert!(app.layout_step_description(Redo).is_some());
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("layout".into())],
    );
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "Preview · Analysis").is_some());
    let next = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::ArrowDown)]);
    assert!(graph_text(&next, "Preview · Debugging").is_some());
    assert!(graph_text(&next, "2 panes  ·  3 tabs").is_some());
    let frame = draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(graph_text(&frame, "Preview ·").is_none());
    assert_eq!(
        serde_json::to_value(&app.workspace.layouts).unwrap(),
        before
    );
    assert!(app.layout_step_description(Redo).is_some());
    assert_eq!(app.cursor(), cursor);
    assert_eq!(app.active_tab, selected);
    assert!(app.debugger_remote.is_none());
}

#[test]
fn layout_preview_empty_dock_does_not_show_the_saved_startup_tab() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    close_view(&mut app, &ctx, Tab::Disassembly);
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::P)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("layout default".into())],
    );
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "Preview · Default").is_some());
    assert!(graph_text(&frame, "1 pane").is_none());
    assert!(graph_text(&frame, "Disassembly").is_none());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Escape)]);
    assert!(app.dock_state.iter_all_tabs().next().is_none());
    assert_eq!(app.workspace.closed_views[0].tab, Tab::Disassembly);
}

#[test]
fn layout_preview_named_copy_shows_pins_panels_and_floating_tabs_before_enter() {
    let ctx = egui::Context::default();
    let mut app = fixture();
    app.workspace.layouts.dialog = Some(crate::workspace::layouts::Dialog::Save("Review".into()));
    click(&mut app, &ctx, "Save layout");
    assert_eq!(app.workspace.layouts.active, "Review");
    let root = egui_dock::NodeIndex::root();
    app.dock_state
        .main_surface_mut()
        .split_right(root, 0.6, vec![Tab::Strings, Tab::Imports]);
    app.workspace.layouts.toggle_pin(Tab::Strings);
    app.workspace.inspector = true;
    app.output_panel_visible = true;
    let window = app.dock_state.add_window(vec![Tab::HexView]);
    app.dock_state
        .get_window_state_mut(window)
        .unwrap()
        .set_position(egui::pos2(140.0, 100.0))
        .set_size(egui::vec2(350.0, 260.0));
    app.focus_or_open_tab(Tab::Strings);
    draw(&mut app, &ctx, 1320.0, vec![]);
    draw(&mut app, &ctx, 1320.0, vec![]);
    app.switch_layout("Default", &ctx);
    draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::P)]);
    draw(
        &mut app,
        &ctx,
        1320.0,
        vec![egui::Event::Text("layout review".into())],
    );
    let frame = draw(&mut app, &ctx, 1320.0, vec![]);
    for text in [
        "Preview · Review",
        "📌 Strings",
        "Hex View",
        "Imports",
        "3 panes  ·  4 tabs  ·  1 floating  ·  1 pinned  ·  Inspector  ·  Output",
    ] {
        assert!(graph_text(&frame, text).is_some(), "missing {text}");
    }
    assert_eq!(app.dock_state.iter_leaves().count(), 1);
    assert!(!app.workspace.inspector);
    assert!(!app.output_panel_visible);
    draw(&mut app, &ctx, 1320.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.workspace.layouts.active, "Review");
    assert_eq!(app.dock_state.iter_leaves().count(), 3);
    assert!(app.workspace.inspector && app.output_panel_visible);
    assert!(app.workspace.layouts.is_pinned(Tab::Strings));
    assert_eq!(app.active_tab, Tab::Strings);
}

#[test]
fn workspace_layout_shortcuts_preserve_project_and_restore_independent_panes() {
    let mut app = structures_fixture();
    let ctx = egui::Context::default();
    let origin = app.cursor();
    let generation = app.project.as_ref().unwrap().edit_generation();
    draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::Num1)]);
    assert!(matches!(
        app.dock_state.main_surface().root_node(),
        Some(egui_dock::Node::Horizontal(_))
    ));
    app.focus_or_open_tab(Tab::Xrefs);
    app.workspace.inspector = true;
    draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::Num2)]);
    assert!(app.dock_state.find_tab(&Tab::Debugger).is_some());
    assert!(!app.workspace.inspector);
    assert!(app.debugger_remote.is_none());
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num3)]);
    assert!(matches!(
        app.dock_state.main_surface().root_node(),
        Some(egui_dock::Node::Vertical(_))
    ));
    assert_eq!(app.active_tab, Tab::HexView);
    assert!(app.dock_state.find_tab(&Tab::DataInspector).is_some());
    draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::Num1)]);
    assert_eq!(app.active_tab, Tab::Xrefs);
    assert!(app.workspace.inspector);
    assert_eq!(app.cursor(), origin);
    let p = app.project.as_ref().unwrap();
    assert_eq!(p.edit_generation(), generation);
    assert_eq!(p.applied_edits().len(), 1);
}

#[test]
fn workspace_layout_save_switch_and_delete_from_menu_and_palette() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    click(&mut app, &ctx, "Layout  ·  Default  ▾");
    click(&mut app, &ctx, "Save layout as…");
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("Notes".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num2)]);
    assert_eq!(app.workspace.layouts.active, "Default");
    click(&mut app, &ctx, "Save layout");
    assert_eq!(app.workspace.layouts.active, "Notes");
    app.focus_or_open_tab(Tab::EditHistory);
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num3)]);
    assert_eq!(app.workspace.layouts.active, "Data inspection");
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::G)]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text(">layout notes".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![layout_key(egui::Key::Num1)]);
    assert_eq!(app.workspace.layouts.active, "Data inspection");
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert_eq!(app.active_tab, Tab::EditHistory);
    click(&mut app, &ctx, "Layout  ·  Notes  ▾");
    click(&mut app, &ctx, "Delete layout…");
    click(&mut app, &ctx, "Cancel");
    assert_eq!(app.workspace.layouts.active, "Notes");
    click(&mut app, &ctx, "Layout  ·  Notes  ▾");
    click(&mut app, &ctx, "Delete layout…");
    click(&mut app, &ctx, "Delete layout");
    assert_eq!(app.workspace.layouts.active, "Default");
    assert!(!app.workspace.layouts.names().any(|name| name == "Notes"));
    assert_eq!(app.active_tab, Tab::Disassembly);
}

#[test]
fn workspace_layout_reset_preserves_renamed_copy_and_rejects_reserved_names() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let file = dir.path().join("workspace.json");
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.restore_workspace(file.clone());
    app.focus_or_open_tab(Tab::EditHistory);
    click(&mut app, &ctx, "Layout  ·  Default  ▾");
    click(&mut app, &ctx, "Save layout as…");
    draw(&mut app, &ctx, 800.0, vec![]);
    let frame = draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("analysis".into())],
    );
    assert!(graph_text(&frame, "That layout name is already in use.").is_some());
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    assert!(app.any_modal_active());
    click(&mut app, &ctx, "Cancel");
    click(&mut app, &ctx, "Layout  ·  Default  ▾");
    click(&mut app, &ctx, "Save layout as…");
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text("Review".into())],
    );
    draw(&mut app, &ctx, 800.0, vec![press(egui::Key::Enter)]);
    click(&mut app, &ctx, "Layout  ·  Review  ▾");
    click(&mut app, &ctx, "Rename layout…");
    draw(&mut app, &ctx, 800.0, vec![]);
    draw(
        &mut app,
        &ctx,
        800.0,
        vec![egui::Event::Text(" log".into())],
    );
    click(&mut app, &ctx, "Rename");
    assert_eq!(app.workspace.layouts.active, "Review log");
    click(&mut app, &ctx, "Layout  ·  Review log  ▾");
    click(&mut app, &ctx, "Default");
    click(&mut app, &ctx, "Layout  ·  Default  ▾");
    click(&mut app, &ctx, "Reset layout…");
    click(&mut app, &ctx, "Reset layout");
    assert!(app.dock_state.find_tab(&Tab::EditHistory).is_none());
    let mut reopened = fixture();
    reopened.restore_workspace(file);
    draw(&mut reopened, &ctx, 800.0, vec![]);
    assert!(!reopened.workspace.layouts.names().any(|n| n == "Review"));
    reopened.switch_layout("Review log", &ctx);
    assert_eq!(reopened.active_tab, Tab::EditHistory);
}

#[test]
fn workspace_layout_reopens_with_split_ratios_focused_tab_and_floating_window() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let file = dir.path().join("workspace.json");
    let project_file = dir.path().join("layout.slre");
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.restore_workspace(file.clone());
    draw(&mut app, &ctx, 1320.0, vec![layout_key(egui::Key::Num1)]);
    let tree = app.dock_state.main_surface_mut();
    tree.split_below(
        egui_dock::NodeIndex::root().left(),
        0.62,
        vec![Tab::HexView, Tab::Strings],
    );
    app.dock_state.add_window(vec![Tab::EditHistory]);
    app.focus_or_open_tab(Tab::Strings);
    for _ in 0..3 {
        draw(&mut app, &ctx, 1320.0, vec![]);
    }
    let bounds = |app: &SleuthreApp| {
        app.dock_state[egui_dock::SurfaceIndex(1)]
            .root_node()
            .unwrap()
            .rect()
            .unwrap()
    };
    let original = bounds(&app);
    let egui_dock::Node::Vertical(before) =
        &app.dock_state.main_surface()[egui_dock::NodeIndex::root().left()]
    else {
        panic!()
    };
    let fraction = before.fraction;
    // The dock constrains the requested ratio to the available height.
    assert!(fraction > 0.55);
    assert!(app.save_to(&project_file));
    let mut restored = SleuthreApp::default();
    restored.restore_workspace(file);
    let ctx = egui::Context::default();
    draw(&mut restored, &ctx, 1320.0, vec![]);
    assert!(restored.project.is_none());
    assert_eq!(restored.dock_state.iter_all_tabs().count(), 1);
    restored.load_project_from_path(&project_file);
    draw(&mut restored, &ctx, 1320.0, vec![]);
    assert_eq!(restored.workspace.layouts.active, "Analysis");
    draw(&mut restored, &ctx, 1320.0, vec![]);
    let reopened = bounds(&restored);
    assert!(
        original.min.distance(reopened.min) < 2.0 && original.max.distance(reopened.max) < 2.0,
        "{original:?} vs {reopened:?}"
    );
    assert_eq!(restored.active_tab, Tab::Strings);
    let tree = restored.dock_state.main_surface();
    let egui_dock::Node::Vertical(split) = &tree[egui_dock::NodeIndex::root().left()] else {
        panic!()
    };
    assert!(
        (split.fraction - fraction).abs() < 0.01,
        "expected {fraction}, got {}",
        split.fraction
    );
    let path = restored.dock_state.find_tab(&Tab::Strings).unwrap();
    assert_eq!(
        restored.dock_state.leaf(path.node_path()).unwrap().tabs,
        [Tab::HexView, Tab::Strings]
    );
    assert_ne!(
        restored
            .dock_state
            .find_tab(&Tab::EditHistory)
            .unwrap()
            .surface
            .0,
        0
    );
}

fn compare_key() -> egui::Event {
    egui::Event::Key {
        key: egui::Key::F5,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::SHIFT,
    }
}

#[test]
fn compare_reuses_tabs_and_keeps_both_visible_at_different_widths() {
    for width in [800.0, 1280.0] {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::Decompiler);
        app.focus_or_open_tab(Tab::Strings);
        draw(&mut app, &ctx, width, vec![]);
        draw(&mut app, &ctx, width, vec![compare_key()]);
        draw(&mut app, &ctx, width, vec![]);
        let rect = |app: &SleuthreApp, tab| {
            let path = app.dock_state.find_tab(&tab).unwrap();
            let leaf = app.dock_state.leaf(path.node_path()).unwrap();
            assert_eq!(leaf.active, path.tab);
            leaf.viewport
        };
        let listing = rect(&app, Tab::Disassembly);
        let pseudo = rect(&app, Tab::Decompiler);
        if width == 800.0 {
            assert!(listing.bottom() < pseudo.top());
        } else {
            assert!(listing.right() < pseudo.left());
        }
        app.compare_requested = Some(CodeComparison::Pair);
        draw(&mut app, &ctx, width, vec![]);
        assert_eq!(rect(&app, Tab::Disassembly), listing);
        assert_eq!(rect(&app, Tab::Decompiler), pseudo);
        assert_eq!(app.dock_state.iter_all_tabs().count(), 3);
        assert!(app.dock_state.find_tab(&Tab::Strings).is_some());
    }
}

#[test]
fn graph_comparison_reuses_existing_panes_and_other_tabs() {
    for width in [800.0, 1280.0] {
        let mut app = fixture();
        let ctx = egui::Context::default();
        app.focus_or_open_tab(Tab::Graph);
        app.focus_or_open_tab(Tab::Strings);
        app.compare_requested = Some(CodeComparison::Pair);
        draw(&mut app, &ctx, width, vec![]);
        let mut previous = None;
        for _ in 0..2 {
            app.compare_requested = Some(CodeComparison::WithGraph);
            draw(&mut app, &ctx, width, vec![]);
            draw(&mut app, &ctx, width, vec![]);
            let panes = [Tab::Disassembly, Tab::Graph, Tab::Decompiler].map(|tab| {
                let path = app.dock_state.find_tab(&tab).unwrap();
                let leaf = app.dock_state.leaf(path.node_path()).unwrap();
                assert_eq!(leaf.active, path.tab);
                assert!(leaf.viewport.height() > 45.0);
                leaf.viewport
            });
            assert!(panes[0].bottom() < panes[1].top());
            assert!(!panes[2].intersects(panes[0]) && !panes[2].intersects(panes[1]));
            if let Some(old) = previous {
                assert_eq!(panes, old);
            }
            previous = Some(panes);
            assert_eq!(app.dock_state.iter_all_tabs().count(), 4);
            assert!(app.dock_state.find_tab(&Tab::Strings).is_some());
        }
    }
}

fn graph_text(frame: &egui::FullOutput, prefix: &str) -> Option<egui::Pos2> {
    frame.shapes.iter().find_map(|s| match &s.shape {
        egui::Shape::Text(t) if t.galley.text().starts_with(prefix) => Some(t.pos),
        _ => None,
    })
}

fn drag_pointer(app: &mut SleuthreApp, ctx: &egui::Context, start: egui::Pos2, end: egui::Pos2) {
    let button = |pos, pressed| egui::Event::PointerButton {
        pos,
        pressed,
        button: egui::PointerButton::Primary,
        modifiers: egui::Modifiers::NONE,
    };
    draw(
        app,
        ctx,
        1280.0,
        vec![egui::Event::PointerMoved(start), button(start, true)],
    );
    draw(app, ctx, 1280.0, vec![egui::Event::PointerMoved(end)]);
    draw(app, ctx, 1280.0, vec![button(end, false)]);
}

#[test]
fn graph_fit_overview_opens_a_distant_block_without_selecting_it() {
    use re_core::analysis::cfg::{BasicBlock, EdgeKind};
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::Graph);
    app.ensure_cfg();
    let origin = app.cursor();
    let mut graph = ControlFlowGraph::new();
    let mut previous = None;
    for address in origin..origin + 22 {
        let node = graph.add_block(BasicBlock {
            start_address: address,
            end_address: address + 1,
            instructions: vec![address],
        });
        if let Some(parent) = previous {
            graph.graph.add_edge(parent, node, EdgeKind::Unconditional);
        }
        previous = Some(node);
    }
    app.current_cfg = Some(graph);
    click(&mut app, &ctx, "Fit");
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(app.graph_view.zoom < 0.3);
    assert!(graph_text(&frame, "Block 0x").is_none());
    let blocks: Vec<_> = frame
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Rect(r)
                if r.fill == app.syntax.block_bg
                    && r.rect.height() < 12.0
                    && s.clip_rect.contains_rect(r.rect) =>
            {
                Some(r.rect)
            }
            _ => None,
        })
        .collect();
    assert_eq!(blocks.len(), 21); // The entry has the selection color.
    click_at(&mut app, &ctx, 800.0, blocks[20].center());
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert_eq!(app.graph_view.zoom, 1.0);
    assert_eq!(app.cursor(), origin);
    assert!(graph_text(&frame, "Block 0x140001015").is_some());
    click(&mut app, &ctx, "Locate");
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(graph_text(&frame, "Block 0x140001000").is_some());
}

#[test]
fn graph_branch_labels_select_the_taken_and_fallthrough_blocks() {
    use re_core::analysis::cfg::EdgeKind;
    let mut app = fixture();
    let ctx = egui::Context::default();
    let entry = 0x140001000;
    // A short conditional with a return on each arm.
    app.project
        .as_mut()
        .unwrap()
        .memory_map
        .write_data(entry, &[0x85, 0xc0, 0x74, 0x01, 0xc3, 0xc3])
        .unwrap();
    app.cfg_target = None;
    app.focus_or_open_tab(Tab::Graph);
    app.ensure_cfg();
    let cfg = app.current_cfg.as_ref().unwrap();
    assert!(
        cfg.graph
            .edge_weights()
            .any(|kind| *kind == EdgeKind::ConditionalTrue)
    );
    click(&mut app, &ctx, "T");
    assert_eq!(app.cursor(), entry + 5);
    click(&mut app, &ctx, "F");
    assert_eq!(app.cursor(), entry + 4);
    app.graph_options.show_edge_labels = false;
    let frame = draw(&mut app, &ctx, 800.0, vec![]);
    assert!(
        !frame
            .shapes
            .iter()
            .any(|shape| matches!(&shape.shape, egui::Shape::Text(t)
        if matches!(t.galley.text(), "T" | "F")))
    );
}

#[test]
fn graph_drag_and_zoom_preserve_pointer_anchor_and_selection() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::Graph);
    draw(&mut app, &ctx, 1280.0, vec![]);
    let frame = draw(&mut app, &ctx, 1280.0, vec![]);
    let row = |frame: &egui::FullOutput| graph_text(frame, "14000100B  call").unwrap();
    let start = row(&frame);
    let delta = egui::vec2(65.0, 43.0);
    let blank = start - egui::vec2(60.0, 0.0);
    drag_pointer(&mut app, &ctx, blank, blank + delta);
    let moved = row(&draw(&mut app, &ctx, 1280.0, vec![]));
    assert!(
        moved.distance(start + delta) < 1.0,
        "{start:?} -> {moved:?}"
    );
    let pointer = moved + egui::vec2(26.0, 6.0);
    let zoomed = draw(
        &mut app,
        &ctx,
        1280.0,
        vec![egui::Event::PointerMoved(pointer), egui::Event::Zoom(1.5)],
    );
    assert!((app.graph_view.zoom - 1.5).abs() < 0.001);
    assert!(row(&zoomed).distance(pointer + (moved - pointer) * 1.5) < 1.5);
    assert_eq!(app.cursor(), 0x140001000);
    assert_eq!(app.call_graph_view.zoom, 1.0);
}

#[test]
fn graph_minimap_click_and_drag_move_the_canvas_only() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::Graph);
    draw(&mut app, &ctx, 1280.0, vec![]);
    let frame = draw(&mut app, &ctx, 1280.0, vec![]);
    let map = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Rect(r) if r.rect.size() == egui::vec2(136.0, 92.0) => Some(r.rect),
            _ => None,
        })
        .expect("overview in free corner");
    let row = |frame: &egui::FullOutput| graph_text(frame, "Block 0x140001000").unwrap();
    click_at(&mut app, &ctx, 1280.0, map.center() - egui::vec2(0.0, 22.0));
    let centered = row(&draw(&mut app, &ctx, 1280.0, vec![]));
    assert!(centered.y > row(&frame).y + 60.0);
    drag_pointer(
        &mut app,
        &ctx,
        map.center(),
        map.center() + egui::vec2(0.0, 23.0),
    );
    let after = row(&draw(&mut app, &ctx, 1280.0, vec![]));
    assert!(after.y < centered.y - 100.0);
    assert_eq!(app.cursor(), 0x140001000);
}

#[test]
fn graph_fold_keeps_selection_and_reopens_on_external_selection() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    app.focus_or_open_tab(Tab::Graph);
    app.select_instruction(0x14000100b);
    draw(&mut app, &ctx, 1280.0, vec![]);
    let frame = draw(&mut app, &ctx, 1280.0, vec![]);
    let title = graph_text(&frame, "Block 0x140001000").unwrap();
    let handle = title + egui::vec2(-12.0, 6.0);
    click_at(&mut app, &ctx, 1280.0, handle);
    let folded = draw(&mut app, &ctx, 1280.0, vec![]);
    assert!(graph_text(&folded, "14000100B  call").is_none());
    assert!(graph_text(&folded, "Expand all").is_some());
    assert_eq!(app.cursor(), 0x14000100b);
    let next = |frame: &egui::FullOutput| graph_text(frame, "Block 0x140001011").unwrap().y;
    assert!(next(&folded) < next(&frame) - 40.0);
    app.select_instruction(0x140001004);
    let reopened = draw(&mut app, &ctx, 1280.0, vec![]);
    assert!(graph_text(&reopened, "140001004  lea").is_some());
    assert_eq!(next(&reopened), next(&frame));
}

#[test]
fn graph_row_selects_exact_instruction_then_follows_reference() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    crate::setup_fonts(&ctx);
    let width = 1280.0;
    app.graph_view.zoom = 0.9;
    app.compare_requested = Some(CodeComparison::WithGraph);
    draw(&mut app, &ctx, width, vec![]);
    let frame = draw(&mut app, &ctx, width, vec![]);
    let path = app.dock_state.find_tab(&Tab::Graph).unwrap();
    let graph = app.dock_state.leaf(path.node_path()).unwrap().viewport;
    let call = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t)
                if t.galley.text().starts_with("14000100B  call")
                    && graph.contains(t.visual_bounding_rect().center()) =>
            {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .expect("call inside first block");
    let history = app.project.as_ref().unwrap().nav_history().to_vec();
    click_at(&mut app, &ctx, width, call);
    let frame = draw(&mut app, &ctx, width, vec![]);
    assert_eq!(app.cursor(), 0x14000100b);
    assert_eq!(app.current_address, 0x140001000);
    assert_eq!(app.cfg_target, Some(0x140001000));
    assert_eq!(app.project.as_ref().unwrap().nav_history(), history);
    assert!(
        frame
            .shapes
            .iter()
            .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "Line 7"))
    );
    assert!(
        frame
            .shapes
            .iter()
            .any(|s| matches!(&s.shape, egui::Shape::Rect(r)
        if r.rect.contains(call) && r.fill == app.syntax.selection_bg))
    );
    click_at(&mut app, &ctx, width, call);
    assert_eq!(app.cursor(), 0x140003038);
    assert_eq!(
        app.project.as_mut().unwrap().navigate_back(),
        Some(0x14000100b)
    );
}

#[test]
fn pseudocode_selection_reveals_instruction_in_offscreen_graph_block() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let width = 1280.0;
    app.compare_requested = Some(CodeComparison::WithGraph);
    draw(&mut app, &ctx, width, vec![]);
    let frame = draw(&mut app, &ctx, width, vec![]);
    let path = app.dock_state.find_tab(&Tab::Graph).unwrap();
    let graph = app.dock_state.leaf(path.node_path()).unwrap().viewport;
    let selection_bg = app.syntax.selection_bg;
    let visible_return = |frame: &egui::FullOutput| {
        frame.shapes.iter().find_map(|s| {
            let egui::Shape::Text(t) = &s.shape else {
                return None;
            };
            let rect = t.visual_bounding_rect();
            (t.galley.text().starts_with("140001015  ret")
                && graph.intersect(s.clip_rect).contains_rect(rect))
            .then_some(rect.center())
        })
    };
    assert!(visible_return(&frame).is_none());
    let pos = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().starts_with("// Decompiled") => {
                Some(t.pos + t.galley.rows[7].rect().center().to_vec2())
            }
            _ => None,
        })
        .unwrap();
    click_at(&mut app, &ctx, width, pos);
    assert_eq!(app.cursor(), 0x140001015);
    for _ in 0..35 {
        let frame = draw(&mut app, &ctx, width, vec![]);
        if let Some(center) = visible_return(&frame) {
            assert!(frame.shapes.iter().any(|band| matches!(&band.shape,
                egui::Shape::Rect(r) if r.rect.contains(center) && r.fill == selection_bg)));
            return;
        }
    }
    panic!("Return instruction did not come into view");
}

#[test]
fn compare_reveals_offscreen_selection_in_both_panes() {
    let mut app = fixture();
    // Keep a genuinely long reachable function. The PE fixture ends at
    // its first return, so padding following it cannot supply extra rows.
    let mut bytes = [0x89, 0x07].repeat(80); // mov [rdi], eax
    bytes.push(0xc3);
    app.project
        .as_mut()
        .unwrap()
        .memory_map
        .write_data(0x140001000, &bytes)
        .unwrap();
    let ctx = egui::Context::default();
    app.decompile_current_function();
    let code = &app.decompiled_code;
    let (address, line) = code
        .annotations
        .iter()
        .rev()
        .find_map(|ann| match ann.kind {
            re_core::il::hlil::AnnotationKind::Instruction(a) => {
                Some((a, code.text[..ann.start].lines().count()))
            }
            _ => None,
        })
        .unwrap();
    assert!(line > 30);
    let prefix = format!("{address:08X} ");
    app.select_instruction(address);
    app.compare_requested = Some(CodeComparison::Pair);
    for _ in 0..35 {
        let frame = draw(&mut app, &ctx, 1280.0, vec![]);
        let mut listing_visible = false;
        let mut source_visible = false;
        for shape in &frame.shapes {
            if let egui::Shape::Text(t) = &shape.shape {
                if t.galley.text().starts_with(&prefix) {
                    listing_visible |= shape.clip_rect.contains(t.visual_bounding_rect().center());
                } else if t.galley.text().starts_with("// Decompiled") {
                    let pos = t.pos + t.galley.rows[line].rect().center().to_vec2();
                    source_visible = shape.clip_rect.y_range().contains(pos.y);
                }
            }
        }
        if listing_visible && source_visible {
            return;
        }
    }
    panic!(
        "Selection at {address:08X}, line {} stayed offscreen",
        line + 1
    );
}

#[test]
fn compare_links_instructions_and_source_lines_in_both_directions() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    crate::setup_fonts(&ctx);
    let width = 1280.0;
    app.compare_requested = Some(CodeComparison::Pair);
    draw(&mut app, &ctx, width, vec![]);
    let frame = draw(&mut app, &ctx, width, vec![]);
    let has_label = |frame: &egui::FullOutput, label: &str| {
        frame
            .shapes
            .iter()
            .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == label))
    };
    assert!(has_label(&frame, "No matching statement"));
    let row = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().starts_with("140001015 ") => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap();
    click_at(&mut app, &ctx, width, row);
    let frame = draw(&mut app, &ctx, width, vec![]);
    assert_eq!(app.cursor(), 0x140001015);
    assert!(has_label(&frame, "Line 8"));
    let call = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().starts_with("// Decompiled") => {
                let row = &t.galley.rows[6];
                Some(t.pos + row.rect().center().to_vec2())
            }
            _ => None,
        })
        .unwrap();
    // Separate the listing click from the double-click on the symbol.
    let _ = ctx.run_ui(
        egui::RawInput {
            predicted_dt: 1.0,
            ..Default::default()
        },
        |_| {},
    );
    draw(&mut app, &ctx, width, vec![]);
    click_at(&mut app, &ctx, width, call);
    let frame = draw(&mut app, &ctx, width, vec![]);
    assert_eq!(app.cursor(), 0x14000100b);
    assert_eq!(app.current_address, 0x140001000);
    assert!(has_label(&frame, "Line 7"));
    click_at(&mut app, &ctx, width, call);
    assert_eq!(app.cursor(), 0x140003038);
    assert_eq!(
        app.project.as_mut().unwrap().navigate_back(),
        Some(0x14000100b)
    );
}

#[test]
fn pseudocode_context_edits_apply_to_the_selected_operand_and_lifetime() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let entry = 0x140001000;
    let width = 1280.;
    let p = app.project.as_mut().unwrap();
    let bytes = [
        0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc, 0x89, 0x75, 0xfc, 0x03, 0x45, 0xfc, 0xc3,
    ];
    p.memory_map.write_data(entry, &bytes).unwrap();
    p.edit_function(
        entry,
        re_core::project::FunctionChange::Resize(entry + bytes.len() as u64),
    )
    .unwrap();
    app.compare_requested = Some(CodeComparison::Pair);
    let menu = |app: &mut SleuthreApp, token: &str| {
        draw(app, &ctx, width, vec![]);
        let frame = draw(app, &ctx, width, vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().starts_with("// Decompiled") => {
                    let (i, line) = t
                        .galley
                        .text()
                        .lines()
                        .enumerate()
                        .filter(|(_, l)| l.contains(token))
                        .last()?;
                    let row = &t.galley.rows[i];
                    let glyph = &row.glyphs[line.rfind(token)?];
                    Some(
                        t.pos
                            + egui::vec2(
                                row.pos.x + glyph.pos.x + glyph.advance_width * 0.5,
                                row.rect().center().y,
                            ),
                    )
                }
                _ => None,
            })
            .expect("visible stack operand");
        for pressed in [true, false] {
            draw(
                app,
                &ctx,
                width,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        pressed,
                        button: egui::PointerButton::Secondary,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
    };
    menu(&mut app, "var_4");
    click_at_width(&mut app, &ctx, width, "Split stack variable…");
    assert!(app.any_modal_active());
    click_at_width(&mut app, &ctx, width, "Apply");
    menu(&mut app, "var_4_140001006");
    click_at_width(&mut app, &ctx, width, "Edit expression…");
    click_at_width(&mut app, &ctx, width, "Negate");
    click_at_width(&mut app, &ctx, width, "Apply");
    draw(&mut app, &ctx, width, vec![]);
    assert!(
        app.decompiled_code.text.contains("-(var_4_140001006)"),
        "{}",
        app.decompiled_code.text
    );
    app.project.as_mut().unwrap().undo().unwrap();
    draw(&mut app, &ctx, width, vec![]);
    assert!(!app.decompiled_code.text.contains("-(var_4_140001006)"));
    menu(&mut app, "+");
    click_at_width(&mut app, &ctx, width, "Edit expression…");
    click_at_width(&mut app, &ctx, width, "^");
    click_at_width(&mut app, &ctx, width, "Apply");
    draw(&mut app, &ctx, width, vec![]);
    assert!(
        app.decompiled_code.text.contains(") ^ (var_4_140001006)"),
        "{}",
        app.decompiled_code.text
    );
}

#[test]
fn listing_modal_updates_linked_views_and_undo_restores_the_call() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let address = 0x14000100b;
    app.listing_dialog = Some(crate::dialogs::listing::ListingDialog::new(
        app.project.as_ref().unwrap(),
        address,
        6,
    ));
    assert!(app.any_modal_active());
    click(&mut app, &ctx, "Apply");
    assert!(app.listing_dialog.is_none());
    draw(&mut app, &ctx, 800., vec![]);
    assert!(
        app.disasm_cache
            .iter()
            .any(|i| i.address == address && i.mnemonic == ".byte")
    );
    app.decompile_current_function();
    assert!(!app.decompiled_code.text.contains("OutputDebugStringA"));
    app.ensure_cfg();
    assert!(
        !app.current_cfg
            .as_ref()
            .unwrap()
            .graph
            .node_weights()
            .any(|b| b.instructions.contains(&address))
    );
    app.project.as_mut().unwrap().undo().unwrap();
    draw(&mut app, &ctx, 800., vec![]);
    app.decompile_current_function();
    assert!(app.decompiled_code.text.contains("OutputDebugStringA"));
    app.listing_dialog = Some(crate::dialogs::listing::ListingDialog::new(
        app.project.as_ref().unwrap(),
        address,
        6,
    ));
    click(&mut app, &ctx, "Call prototype");
    click(&mut app, &ctx, "Apply");
    draw(&mut app, &ctx, 800., vec![]);
    app.decompile_current_function();
    assert!(
        app.decompiled_code.text.contains("OutputDebugStringA()"),
        "{}",
        app.decompiled_code.text
    );
}

#[test]
fn clicking_a_folded_argument_selects_the_defining_instruction() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let width = 1280.0;
    app.compare_requested = Some(CodeComparison::Pair);
    draw(&mut app, &ctx, width, vec![]);
    let frame = draw(&mut app, &ctx, width, vec![]);
    let pos = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().starts_with("// Decompiled") => {
                let row = &t.galley.rows[6];
                Some(t.pos + egui::vec2(row.rect().right() - 42.0, row.rect().center().y))
            }
            _ => None,
        })
        .unwrap();
    click_at(&mut app, &ctx, width, pos);
    let frame = draw(&mut app, &ctx, width, vec![]);
    assert_eq!(app.cursor(), 0x140001004);
    for label in ["Line 7", "Arguments"] {
        assert!(
            frame.shapes.iter().any(|s| matches!(&s.shape,
            egui::Shape::Text(t) if t.galley.text().contains(label))),
            "{label}"
        );
    }
    click_at_width(&mut app, &ctx, width, "Arguments");
    let args = draw(&mut app, &ctx, width, vec![]);
    assert!(
        args.shapes
            .iter()
            .any(|s| matches!(&s.shape, egui::Shape::Text(t)
        if t.galley.text().contains("lpOutputString")))
    );
    click_at_width(&mut app, &ctx, width, "Call 14000100B");
    assert_eq!(app.cursor(), 0x14000100b);
}

#[test]
fn value_preview_displays_hypothetical_call_use_and_clears() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    let width = 1280.0;
    app.select_instruction(0x140001004);
    app.compare_requested = Some(CodeComparison::Pair);
    draw(&mut app, &ctx, width, vec![]);
    click_at_width(&mut app, &ctx, width, "Value preview");
    draw(&mut app, &ctx, width, vec![]);
    app.value_probe.input = "1234".into();
    click_at_width(&mut app, &ctx, width, "Preview");
    let preview = draw(&mut app, &ctx, width, vec![]);
    assert!(
        preview
            .shapes
            .iter()
            .any(|s| matches!(&s.shape, egui::Shape::Text(t)
        if t.galley.text().contains("14000100B") && t.galley.text().contains("0x1234")))
    );
    assert!(
        app.decompiled_code
            .text
            .contains("OutputDebugStringA(0x140002000LL)")
    );
    click_at_width(&mut app, &ctx, width, "Clear");
    assert!(app.value_probe.input.is_empty());
}

#[test]
fn short_code_segment_displays_the_entry_instructions() {
    let mut app = fixture();
    let ctx = egui::Context::default();
    ctx.run_ui(Default::default(), |ui| app.show_disassembly(ui, false))
        .textures_delta
        .clear();
    assert_eq!(
        app.disasm_cache.first().map(|insn| insn.address),
        Some(0x140001000)
    );
    assert_eq!(app.disasm_cache[4].mnemonic, "ret");
}

#[test]
fn data_selection_does_not_display_previous_pseudocode() {
    let mut app = fixture();
    app.decompile_current_function();
    assert!(app.decompiled_code.text.contains("entry_point"));
    app.follow_reference(app.current_address, 0x140002000);
    let ctx = egui::Context::default();
    ctx.run_ui(Default::default(), |ui| {
        app.show_decompiler(ui, false, false)
    })
    .textures_delta
    .clear();
    assert!(!app.decompiled_code.text.contains("entry_point"));
    assert!(app.decompiled_code.annotations.is_empty());
}

#[test]
fn cursor_tracks_instruction_across_code_views_and_save() {
    let mut app = fixture();
    let entry = app.current_address;
    let instruction = entry + 4;
    app.focused_address = Some(instruction);
    app.ensure_cfg();
    app.decompile_current_function();
    assert_eq!(app.cfg_target, Some(entry));
    assert_eq!(app.decompiled_target, Some(entry));
    app.open_rename(instruction);
    assert_eq!(app.rename_address, Some(entry));
    assert_eq!(app.rename_input, "entry_point");
    app.rename_address = None;
    app.open_comment(instruction);
    assert_eq!(app.comment_address, Some(instruction));
    app.remember_view_address();
    assert_eq!(
        app.project.as_ref().unwrap().view_address,
        Some(instruction)
    );
    app.jump_to(0x140002000);
    app.ensure_cfg();
    assert!(app.current_cfg.is_none());
    assert_eq!(
        app.project.as_mut().unwrap().navigate_back(),
        Some(instruction)
    );
}

#[test]
fn switching_project_discards_old_plugin_results_and_closes_collaboration() {
    let mut app = SleuthreApp::default();
    app.set_project(Project::new("a".into(), "a".into()));
    app.collab_broadcaster = Some(re_core::collab::CollabBroadcaster::bind("127.0.0.1:0").unwrap());
    app.submit_plugin_script("first", r#"set_comment(1, "old");"#);
    app.set_project(Project::new("b".into(), "b".into()));
    assert!(app.collab_broadcaster.is_none());
    app.submit_plugin_script("second", r#"set_comment(2, "current");"#);
    // The worker is FIFO. Receiving the second result proves the first was drained.
    for _ in 0..200 {
        app.poll_plugin_results();
        if app.plugin_jobs.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let project = app.project.as_ref().unwrap();
    assert_eq!(project.comments()[&2], "current");
    assert!(!project.comments().contains_key(&1));
}

#[test]
fn reference_history_returns_to_the_selected_instruction() {
    let mut project = Project::new("sample".into(), "sample.exe".into());
    project.navigate_to(0x1000);
    let mut app = SleuthreApp::default();
    app.set_project(project);
    app.follow_reference(0x1004, 0x2000);
    app.follow_reference(0x2000, 0x3000);
    let project = app.project.as_mut().unwrap();
    assert_eq!(project.navigate_back(), Some(0x2000));
    assert_eq!(project.navigate_back(), Some(0x1004));
    assert_eq!(project.navigate_forward(), Some(0x2000));
}
