//! Tool argument dispatch and results for the current project.
use super::{
    MAX_DISASM_COUNT, MAX_SEARCH_RESULTS, MAX_TEXT_BYTES, McpServer, Page, RawMapping, Rows,
    bookmarks, confine_save_path, invalid_page, invalid_params, invalid_path, missing_param_error,
    propose, tool_result, tool_text_result, transport,
};
use re_core::analysis::cfg::ControlFlowGraph;
use re_core::analysis::pipeline::{AnalysisMode, analyze_file_with_triage};
use re_core::analysis::triage::ReportFormat;
use re_core::debuginfo;
use re_core::loader;
use re_core::project::{ActionKind, Project};
use re_core::signatures::SignatureDatabase;
use serde_json::{Value, json};

/// Accept addresses emitted by tools without passing them through a floating-point number.
fn parse_address(value: &Value) -> Option<u64> {
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    let text = value.as_str()?;
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    if !(1..=16).contains(&hex.len()) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn optional_string<'a>(args: &'a Value, key: &str, default: &'a str) -> Option<&'a str> {
    match args.get(key) {
        None => Some(default),
        Some(value) => value.as_str(),
    }
}

impl McpServer {
    pub(super) fn call_tool(&mut self, name: &str, args: Value, id: Value) -> Value {
        let page = if matches!(
            name,
            "get_xrefs" | "get_imports" | "get_exports" | "get_bookmarks" | "get_strings"
        ) {
            let Some(page) = Page::parse(&args) else {
                return invalid_page(&id);
            };
            page
        } else {
            Page::default()
        };
        match name {
            "open_project" => {
                let Some(path) = args.get("path").and_then(Value::as_str) else {
                    return missing_param_error(&id, "path");
                };
                let Some(path) = self
                    .input_path(path)
                    .filter(|p| p.extension().is_some_and(|x| x == "slre"))
                else {
                    return invalid_path(&id);
                };
                match Project::read_snapshot(&path) {
                    Ok(p) => {
                        self.disasm = p.disassembler().ok();
                        self.project = Some(p);
                        tool_text_result(&id, "Project snapshot loaded")
                    }
                    Err(e) => {
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32001,"message":e.to_string()}})
                    }
                }
            }
            "open_binary" => {
                let Some(path) = args.get("path").and_then(|p| p.as_str()) else {
                    return missing_param_error(&id, "path");
                };
                let raw = match args.get("raw").map(RawMapping::parse).transpose() {
                    Ok(mapping) => mapping,
                    Err(e) => {
                        return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":format!("Invalid raw mapping: {e}")}});
                    }
                };
                let Some(path) = self.input_path(path) else {
                    return invalid_path(&id);
                };
                let analysis = analyze_file_with_triage(
                    &path,
                    AnalysisMode::Normal,
                    None,
                    |_| {},
                    |bytes| match &raw {
                        Some(mapping) => loader::load_raw_regions(
                            bytes,
                            &mapping.regions,
                            mapping.arch,
                            mapping
                                .byte_order
                                .unwrap_or_else(|| mapping.arch.default_endianness()),
                            mapping.entry_point,
                        ),
                        None => loader::load_binary_from_bytes(bytes),
                    },
                );
                match analysis {
                    Ok((mut result, report)) => {
                        result.project.triage_report = Some(report.into());
                        self.disasm = result.project.disassembler().ok();
                        self.project = Some(result.project);
                        tool_text_result(&id, "Binary loaded successfully")
                    }
                    Err(e) => {
                        let code = if raw.is_some() && matches!(e, re_core::error::Error::Loader(_))
                        {
                            -32602
                        } else {
                            -32001
                        };
                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": e.to_string() } })
                    }
                }
            }
            "get_triage_report" => {
                let Some(params) = args.as_object().filter(|p| p.keys().all(|k| k == "format"))
                else {
                    return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Only the optional format parameter is supported"}});
                };
                let format = match params.get("format") {
                    None => ReportFormat::Json,
                    Some(value) => match value.as_str().and_then(|s| s.parse().ok()) {
                        Some(format) => format,
                        None => {
                            return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Expected json or markdown"}});
                        }
                    },
                };
                let Some(report) = self
                    .project
                    .as_ref()
                    .and_then(|p| p.triage_report.as_deref())
                else {
                    return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"Open a binary to get its triage report"}});
                };
                let mut buffer = transport::Buffer::<MAX_TEXT_BYTES>(Vec::new());
                match report.write(format, &mut buffer) {
                    Ok(()) => tool_text_result(
                        &id,
                        std::str::from_utf8(&buffer.0).expect("report writers emit UTF-8"),
                    ),
                    Err(e) => {
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32002,"message":e.to_string()}})
                    }
                }
            }
            "get_disasm" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let count = match args.get("count") {
                    None => 10,
                    Some(v) => v
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .unwrap_or(usize::MAX),
                };
                if count > MAX_DISASM_COUNT {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32602,
                            "message": format!("count exceeds maximum {}", MAX_DISASM_COUNT)
                        }
                    });
                }
                let Some(byte_limit) = count.checked_mul(15) else {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "count is too large" }
                    });
                };
                if let (Some(project), Some(disasm)) = (&self.project, &self.disasm) {
                    let size = project
                        .memory_map
                        .segment_at(addr)
                        .map_or(byte_limit, |segment| {
                            let remaining = segment.size - (addr - segment.start);
                            remaining.min(byte_limit as u64) as usize
                        });
                    match project.listing_instructions(disasm, addr, size) {
                        Ok(insns) => {
                            let result: Vec<_> = insns.into_iter().take(count).collect();
                            tool_result(&id, &result)
                        }
                        Err(e) => {
                            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32002, "message": e.to_string() } })
                        }
                    }
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "submit_rename" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let Some(name) = args
                    .get("name")
                    .and_then(|n| n.as_str())
                    .map(|s| s.to_string())
                else {
                    return missing_param_error(&id, "name");
                };
                let Some(rationale) = optional_string(&args, "rationale", "AI Suggestion") else {
                    return invalid_params(&id, "rationale must be a string");
                };
                if let Some(project) = &mut self.project {
                    let Some(func) = project.functions.get_function(addr) else {
                        return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32004,"message":"Unknown function"}});
                    };
                    let kind = ActionKind::Rename {
                        address: addr,
                        new_name: name,
                        old_name: func.name.clone(),
                    };
                    propose(project, kind, rationale.into(), &id)
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_xrefs" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let Some(direction @ ("to" | "from" | "both")) =
                    optional_string(&args, "direction", "both")
                else {
                    return invalid_params(&id, "direction must be to, from or both");
                };
                if let Some(project) = &self.project {
                    let to = project
                        .xrefs
                        .to_address_xrefs
                        .get(&addr)
                        .filter(|_| matches!(direction, "to" | "both"))
                        .into_iter()
                        .flatten()
                        .map(|x| (x, "to"));
                    let from = project
                        .xrefs
                        .from_address_xrefs
                        .get(&addr)
                        .filter(|_| matches!(direction, "from" | "both"))
                        .into_iter()
                        .flatten()
                        .map(|x| (x, "from"));
                    tool_result(&id, &page.rows(to.chain(from).map(|(xref, direction)| json!({
                        "from": format!("{:#x}", xref.from_address), "to":format!("{:#x}", xref.to_address),
                        "type":format!("{:?}",xref.xref_type), "direction": direction
                    }))))
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "add_comment" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let Some(text) = args
                    .get("text")
                    .and_then(|t| t.as_str())
                    .map(|s| s.to_string())
                else {
                    return missing_param_error(&id, "text");
                };
                if let Some(project) = &mut self.project {
                    propose(
                        project,
                        ActionKind::Comment {
                            address: addr,
                            new_comment: text,
                        },
                        "MCP comment proposal".into(),
                        &id,
                    )
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_strings" => {
                let Some(filter) = optional_string(&args, "filter", "") else {
                    return invalid_params(&id, "filter must be a string");
                };
                let page = Page {
                    limit: Some(page.limit.unwrap_or(100)),
                    ..page
                };
                if let Some(project) = &self.project {
                    let rows = project
                        .strings
                        .strings
                        .iter()
                        .filter(|s| filter.is_empty() || s.value.contains(filter));
                    tool_result(&id, &page.rows(rows))
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_cfg" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                if let (Some(project), Some(disasm)) = (&self.project, &self.disasm) {
                    let mut cfg = ControlFlowGraph::new();
                    match cfg.build_filtered(&project.memory_map, disasm, addr, |a, b| {
                        project.accepts_instruction(addr, a, b)
                    }) {
                        Ok(()) => {
                            let blocks: Vec<_> = cfg
                                .graph
                                .node_indices()
                                .map(|idx| {
                                    let block = &cfg.graph[idx];
                                    json!({
                                        "start": format!("0x{:x}", block.start_address),
                                        "end": format!("0x{:x}", block.end_address),
                                        "instruction_count": block.instructions.len()
                                    })
                                })
                                .collect();
                            tool_result(
                                &id,
                                &json!({"blocks": blocks, "edge_count": cfg.graph.edge_count()}),
                            )
                        }
                        Err(e) => {
                            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32002, "message": e.to_string() } })
                        }
                    }
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "save_project" => {
                let Some(path) = args.get("path").and_then(|p| p.as_str()) else {
                    return missing_param_error(&id, "path");
                };
                if let Some(project) = &mut self.project {
                    let resolved = match confine_save_path(
                        std::path::Path::new(path),
                        &project.path,
                    ) {
                        Ok(p) if p.starts_with(&self.workspace) => p,
                        Ok(_) => return invalid_path(&id),
                        Err(msg) => {
                            return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": msg } });
                        }
                    };
                    let saved = project.save(&resolved);
                    match saved {
                        Ok(()) => tool_text_result(
                            &id,
                            &format!("Project saved to {}", resolved.display()),
                        ),
                        Err(e) => {
                            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32003, "message": e.to_string() } })
                        }
                    }
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_decompilation" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let (Some(project), Some(disasm)) = (&mut self.project, &self.disasm) else {
                    return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"No project loaded"}});
                };
                match project.decompile_function(disasm, addr) {
                    Ok(Some(code)) => tool_text_result(&id, &code.text),
                    Ok(None) => {
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32004,"message":format!("No function found at address {addr:#x}")}})
                    }
                    Err(e) => {
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32002,"message":e.to_string()}})
                    }
                }
            }
            "search_memory" => {
                let Some(pattern_str) = args.get("pattern").and_then(|p| p.as_str()) else {
                    return missing_param_error(&id, "pattern");
                };
                let limit = match args.get("limit") {
                    None => 50,
                    Some(value) => match value.as_u64() {
                        Some(n) if n <= MAX_SEARCH_RESULTS => n as usize,
                        _ => {
                            return json!({"jsonrpc":"2.0", "id":id, "error":{"code":-32602, "message":"limit must be an integer from 0 to 1000"}});
                        }
                    },
                };
                if let Some(project) = &self.project {
                    let mut pattern: Vec<Option<u8>> = Vec::new();
                    for tok in pattern_str.split_whitespace() {
                        if tok == "??" {
                            pattern.push(None);
                        } else {
                            match u8::from_str_radix(tok, 16) {
                                Ok(byte) => pattern.push(Some(byte)),
                                Err(_) => {
                                    return json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": { "code": -32602, "message": format!("Invalid hex byte in pattern: '{}'", tok) }
                                    });
                                }
                            }
                        }
                    }
                    let results: Vec<String> = project
                        .memory_map
                        .search_bytes_limited(&pattern, limit)
                        .into_iter()
                        .map(|addr| format!("0x{:x}", addr))
                        .collect();
                    tool_result(&id, &results)
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_imports" => {
                let Some(filter) = optional_string(&args, "filter", "") else {
                    return invalid_params(&id, "filter must be a string");
                };
                if let Some(project) = &self.project {
                    let rows = project
                        .imports
                        .iter()
                        .filter(|imp| filter.is_empty() || imp.name.contains(filter));
                    tool_result(&id, &page.rows(rows))
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_exports" => {
                let Some(filter) = optional_string(&args, "filter", "") else {
                    return invalid_params(&id, "filter must be a string");
                };
                if let Some(project) = &self.project {
                    let rows = project
                        .exports
                        .iter()
                        .filter(|exp| filter.is_empty() || exp.name.contains(filter));
                    tool_result(&id, &page.rows(rows))
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "detect_patterns" => {
                let Some(project) = &self.project else {
                    return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"No project loaded"}});
                };
                let db = SignatureDatabase::builtin(project.arch);
                let matches = db.scan(&project.memory_map);
                tool_result(&id, &Rows(matches.iter().map(|m| json!({
                    "address":format!("{:#x}",m.address), "name":m.signature_name, "library":m.library
                }))))
            }
            "run_analysis_passes" => {
                if let Some(project) = &mut self.project {
                    let mut pm = re_core::plugin::PluginManager::default();
                    pm.register_analysis_pass(Box::new(
                        re_core::analysis::passes::SuspiciousNamePass,
                    ));

                    match pm.run_all_analysis_passes(
                        &project.memory_map,
                        &mut project.functions,
                        &project.xrefs,
                        &project.strings,
                    ) {
                        Ok(findings) => {
                            let result: Vec<_> = findings
                                .iter()
                                .map(|f| {
                                    json!({
                                        "address": format!("0x{:x}", f.address),
                                        "category": format!("{:?}", f.category),
                                        "message": f.message,
                                        "severity": f.severity
                                    })
                                })
                                .collect();
                            tool_result(&id, &result)
                        }
                        Err(e) => {
                            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32006, "message": e.to_string() } })
                        }
                    }
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_bookmarks" => {
                if let Some(project) = &self.project {
                    tool_result(&id, &page.rows(bookmarks(project)))
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "add_bookmark" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let Some(note) = optional_string(&args, "note", "") else {
                    return invalid_params(&id, "note must be a string");
                };
                if let Some(project) = &mut self.project {
                    propose(
                        project,
                        ActionKind::Bookmark {
                            address: addr,
                            note: Some(note.into()),
                        },
                        "MCP bookmark proposal".into(),
                        &id,
                    )
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_function_signature" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                if let Some(project) = &self.project {
                    if let Some(sig) = project.types.function_signatures.get(&addr) {
                        tool_result(&id, sig)
                    } else {
                        tool_text_result(&id, &format!("No signature found for 0x{:x}", addr))
                    }
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "load_pdb" => {
                let Some(path) = args.get("path").and_then(|p| p.as_str()) else {
                    return missing_param_error(&id, "path");
                };
                let Some(pdb_path) = self.input_path(path) else {
                    return invalid_path(&id);
                };
                if !self.allow_pdb_import {
                    return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32005,"message":"Explicit PDB import requires SLEUTHRE_ALLOW_PDB_IMPORT=1 at server startup"}});
                }
                if let Some(project) = &mut self.project {
                    match loader::read_binary(pdb_path).and_then(|bytes| {
                        debuginfo::extract_pdb_from_bytes(&bytes, project.arch, project.image_base)
                    }) {
                        Ok(debug_info) => {
                            let sig_count = debug_info.function_signatures.len();
                            let type_count = debug_info.types.len();
                            project.apply_debug_info(&debug_info);
                            tool_text_result(
                                &id,
                                &format!(
                                    "PDB loaded: {} signatures, {} types",
                                    sig_count, type_count
                                ),
                            )
                        }
                        Err(e) => {
                            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32005, "message": e.to_string() } })
                        }
                    }
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_source_line" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                if let Some(project) = &self.project {
                    if let Some(info) = project.types.source_lines.get(&addr) {
                        tool_result(&id, info)
                    } else {
                        tool_text_result(&id, &format!("No source line info for 0x{:x}", addr))
                    }
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } })
                }
            }
            "get_microcode" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let Some(tier @ ("llil" | "mlil")) = optional_string(&args, "tier", "mlil") else {
                    return invalid_params(&id, "tier must be llil or mlil");
                };
                let (Some(project), Some(disasm)) = (&self.project, &self.disasm) else {
                    return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } });
                };
                let Some(func) = project.functions.get_function(addr) else {
                    return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32004, "message": format!("No function at 0x{:x}", addr) } });
                };
                let instructions = match project.function_instructions(disasm, func.start_address) {
                    Ok(insns) => insns,
                    Err(e) => {
                        return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32002, "message": e.to_string() } });
                    }
                };
                let llil = re_core::il::lift_function(
                    disasm.arch,
                    &func.name,
                    func.start_address,
                    &instructions,
                );
                let text = if tier == "llil" {
                    format_llil(&llil)
                } else {
                    let mlil = project.ssa_listing(&llil);
                    format_mlil(&mlil)
                };
                tool_text_result(&id, &text)
            }
            "get_ssa_form" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let (Some(project), Some(disasm)) = (&self.project, &self.disasm) else {
                    return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } });
                };
                let Some(func) = project.functions.get_function(addr) else {
                    return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32004, "message": format!("No function at 0x{:x}", addr) } });
                };
                let instructions = match project.function_instructions(disasm, func.start_address) {
                    Ok(insns) => insns,
                    Err(e) => {
                        return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32002, "message": e.to_string() } });
                    }
                };
                let llil = re_core::il::lift_function(
                    disasm.arch,
                    &func.name,
                    func.start_address,
                    &instructions,
                );
                let mlil = project.ssa_listing(&llil);
                let ssa_vars = collect_ssa_vars(&mlil);
                tool_result(&id, &ssa_vars)
            }
            "rewrite_il" => {
                let Some(func_addr) = parse_address(&args["function"]) else {
                    return missing_param_error(&id, "function");
                };
                let Some(var_name) = args.get("variable").and_then(|v| v.as_str()) else {
                    return missing_param_error(&id, "variable");
                };
                let Some(type_str) = args.get("type").and_then(|t| t.as_str()) else {
                    return missing_param_error(&id, "type");
                };
                let Some(project) = &mut self.project else {
                    return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } });
                };
                if project.functions.get_function(func_addr).is_none()
                    || type_str.len() > 256
                    || type_str.trim().is_empty()
                    || var_name.is_empty()
                {
                    return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Invalid function, variable or type"}});
                }
                propose(
                    project,
                    ActionKind::SetLocalType {
                        function: func_addr,
                        variable: var_name.into(),
                        type_name: type_str.into(),
                    },
                    "MCP local type proposal".into(),
                    &id,
                )
            }
            "get_variable_uses" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let Some(var_name) = args.get("variable").and_then(|v| v.as_str()) else {
                    return missing_param_error(&id, "variable");
                };
                let version = match args.get("version") {
                    None => None,
                    Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                        Some(n) => Some(n),
                        None => {
                            return invalid_params(
                                &id,
                                "version must be an unsigned 32-bit integer",
                            );
                        }
                    },
                };
                let (Some(project), Some(disasm)) = (&self.project, &self.disasm) else {
                    return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } });
                };
                let Some(func) = project.functions.get_function(addr) else {
                    return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32004, "message": format!("No function at 0x{:x}", addr) } });
                };
                let instructions = match project.function_instructions(disasm, func.start_address) {
                    Ok(insns) => insns,
                    Err(e) => {
                        return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32002, "message": e.to_string() } });
                    }
                };
                let llil = re_core::il::lift_function(
                    disasm.arch,
                    &func.name,
                    func.start_address,
                    &instructions,
                );
                let mlil = project.ssa_listing(&llil);
                let all = collect_ssa_vars(&mlil);
                let filtered = all.iter().filter(|v| {
                    v["name"] == var_name && version.is_none_or(|want| v["version"] == want)
                });
                tool_result(&id, &Rows(filtered))
            }
            "diff_against_source" => {
                let Some(addr) = parse_address(&args["address"]) else {
                    return missing_param_error(&id, "address");
                };
                let (Some(project), Some(disasm)) = (&self.project, &self.disasm) else {
                    return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "No project loaded" } });
                };
                let Some(func) = project.functions.get_function(addr) else {
                    return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32004, "message": format!("No function at 0x{:x}", addr) } });
                };
                let original = match project.function_instructions(disasm, addr) {
                    Ok(insns) => insns,
                    Err(e) => {
                        return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32002, "message": e.to_string() } });
                    }
                };
                let pseudocode = project.decompile_instructions(addr, &original);
                match re_core::analysis::recompile_diff::recompile_and_diff_in(
                    &func.name,
                    &pseudocode.text,
                    &original,
                    disasm.arch,
                    project.endianness,
                    &self.workspace,
                ) {
                    Ok(result) => tool_result(&id, &result),
                    Err(e) => {
                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32003, "message": e.to_string() } })
                    }
                }
            }
            "merge_jsonl_3way" => {
                let Some(base) = args.get("base").and_then(|v| v.as_str()) else {
                    return missing_param_error(&id, "base");
                };
                let Some(left) = args.get("left").and_then(|v| v.as_str()) else {
                    return missing_param_error(&id, "left");
                };
                let Some(right) = args.get("right").and_then(|v| v.as_str()) else {
                    return missing_param_error(&id, "right");
                };
                match re_core::project::merge_jsonl_3way(base, left, right) {
                    Ok(result) => tool_result(
                        &id,
                        &json!({
                            "merged": result.merged,
                            "conflicts": result.conflict_count,
                            "left_adds": result.left_adds,
                            "right_adds": result.right_adds,
                            "shared_changes": result.shared_changes,
                        }),
                    ),
                    Err(e) => {
                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32603, "message": e.to_string() } })
                    }
                }
            }
            _ => {
                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "Tool not found" } })
            }
        }
    }
}

/// Format an LLIL function as a human-readable listing — one instruction per
/// line with its source address. Debug-format is used because LLIL does not
/// yet have a dedicated textual printer.
fn format_llil(func: &re_core::il::llil::LlilFunction) -> String {
    let mut out = String::new();
    out.push_str(&format!("; llil function @ 0x{:x}\n", func.entry));
    for inst in &func.instructions {
        for stmt in &inst.stmts {
            out.push_str(&format!("{:08x}: {:?}\n", inst.address, stmt));
        }
    }
    out
}

/// Format an MLIL function (SSA form) as a listing.
fn format_mlil(func: &re_core::il::mlil::MlilFunction) -> String {
    let mut out = String::new();
    out.push_str(&format!("; mlil function @ 0x{:x}\n", func.entry));
    for inst in &func.instructions {
        for stmt in &inst.stmts {
            out.push_str(&format!("{:08x}: {:?}\n", inst.address, stmt));
        }
    }
    out
}

/// Walk an MLIL function and return a sorted list of SSA variables together
/// with the addresses at which they appear.
fn collect_ssa_vars(func: &re_core::il::mlil::MlilFunction) -> Vec<serde_json::Value> {
    use re_core::il::mlil::{MlilExpr, MlilStmt};
    use std::collections::BTreeMap;

    fn walk_expr(expr: &MlilExpr, addr: u64, map: &mut BTreeMap<(String, u32), Vec<u64>>) {
        match expr {
            MlilExpr::Var(ssa) => {
                map.entry((ssa.name.clone(), ssa.version))
                    .or_default()
                    .push(addr);
            }
            MlilExpr::Load { addr: a, .. } => walk_expr(a, addr, map),
            MlilExpr::Cast { operand, .. } => walk_expr(operand, addr, map),
            MlilExpr::BinOp { left, right, .. } => {
                walk_expr(left, addr, map);
                walk_expr(right, addr, map);
            }
            MlilExpr::UnaryOp { operand, .. } => walk_expr(operand, addr, map),
            MlilExpr::Phi(vars) => {
                for v in vars {
                    map.entry((v.name.clone(), v.version))
                        .or_default()
                        .push(addr);
                }
            }
            MlilExpr::Call { target, args } => {
                walk_expr(target, addr, map);
                for a in args {
                    walk_expr(a, addr, map);
                }
            }
            MlilExpr::Select(args) => {
                for op in args.as_ref() {
                    walk_expr(op, addr, map);
                }
            }
            MlilExpr::VectorOp { operands, .. } => {
                for op in operands {
                    walk_expr(op, addr, map);
                }
            }
            MlilExpr::Const(_) => {}
        }
    }

    let mut map: BTreeMap<(String, u32), Vec<u64>> = BTreeMap::new();
    let mut phis = BTreeMap::new();
    for inst in &func.instructions {
        for stmt in &inst.stmts {
            match stmt {
                MlilStmt::Assign { dest, src } => {
                    map.entry((dest.name.clone(), dest.version))
                        .or_default()
                        .push(inst.address);
                    if let MlilExpr::Phi(inputs) = src {
                        phis.insert(
                            (dest.name.clone(), dest.version),
                            inputs.iter().map(|v| v.version).collect::<Vec<_>>(),
                        );
                    }
                    walk_expr(src, inst.address, &mut map);
                }
                MlilStmt::Store { addr, value, .. } => {
                    walk_expr(addr, inst.address, &mut map);
                    walk_expr(value, inst.address, &mut map);
                }
                MlilStmt::Jump { target } => walk_expr(target, inst.address, &mut map),
                MlilStmt::BranchIf { cond, target } => {
                    walk_expr(cond, inst.address, &mut map);
                    walk_expr(target, inst.address, &mut map);
                }
                MlilStmt::Call { target, args } => {
                    walk_expr(target, inst.address, &mut map);
                    for a in args {
                        walk_expr(a, inst.address, &mut map);
                    }
                }
                MlilStmt::Return | MlilStmt::Nop | MlilStmt::Unimplemented { .. } => {}
            }
        }
    }
    map.into_iter()
        .map(|((name, version), sites)| {
            let mut item = json!({
                "name": name,
                "version": version,
                "sites": sites.into_iter().map(|a| format!("0x{:x}", a)).collect::<Vec<_>>(),
            });
            if let Some(inputs) = phis.get(&(name, version)) {
                item["phi_inputs"] = json!(inputs);
            }
            item
        })
        .collect()
}
