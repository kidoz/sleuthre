mod catalog;
mod resources;
mod tools;
mod transport;

use anyhow::{Context, Result};
use re_core::arch::{Architecture, Endianness};
use re_core::disasm::Disassembler;
use re_core::loader::RawRegion;
use re_core::project::{ActionKind, PendingAction, Project};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io;
use std::path::PathBuf;
use transport::MAX_TEXT_BYTES;
use uuid::Uuid;

const MAX_SEARCH_RESULTS: u64 = 1000;
const MAX_DISASM_COUNT: usize = 1_000;

struct McpServer {
    workspace: PathBuf,
    allow_pdb_import: bool,
    project: Option<Project>,
    disasm: Option<Disassembler>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMapping {
    arch: Architecture,
    byte_order: Option<Endianness>,
    entry_point: Option<u64>,
    regions: Vec<RawRegion>,
}

impl RawMapping {
    fn schema() -> Value {
        json!({
            "type": "object",
            "description": "Map named file regions of a raw image. Offsets and lengths are in bytes.",
            "properties": {
                "arch": { "type": "string", "enum": ["x86", "x86_64", "arm", "arm64", "mips", "mips64", "riscv32", "riscv64"] },
                "byte_order": { "enum": ["little", "big", null], "description": "Defaults to the architecture's byte order." },
                "entry_point": { "type": ["integer", "null"], "minimum": 0, "description": "Defaults to the virtual start of the first region supplied." },
                "regions": {
                    "type": "array", "minItems": 1,
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string", "pattern": r"\S" },
                            "file_offset": { "type": "integer", "minimum": 0 },
                            "length": { "type": "integer", "minimum": 1 },
                            "start": { "type": "integer", "minimum": 0, "description": "Virtual start address." }
                        },
                        "required": ["name", "file_offset", "length", "start"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["arch", "regions"],
            "additionalProperties": false
        })
    }

    fn parse(value: &Value) -> Result<Self> {
        anyhow::ensure!(value.is_object(), "raw must be an object");
        anyhow::ensure!(
            value["arch"].is_string(),
            "raw.arch requires an architecture name"
        );
        anyhow::ensure!(
            value["byte_order"].is_null() || value["byte_order"].is_string(),
            "raw.byte_order must be little or big"
        );
        if let Some(regions) = value["regions"].as_array() {
            anyhow::ensure!(
                !regions.is_empty(),
                "raw.regions must contain at least one region"
            );
            anyhow::ensure!(
                regions.iter().all(Value::is_object),
                "each raw region must be an object"
            );
        }
        let mapping = Self::deserialize(value)?;
        for (index, region) in mapping.regions.iter().enumerate() {
            anyhow::ensure!(
                !region.name.trim().is_empty(),
                "raw.regions[{index}] requires a name"
            );
        }
        Ok(mapping)
    }
}

const MAX_PAGE: usize = 1000;

#[derive(Clone, Copy, Default, Deserialize)]
struct Page {
    #[serde(default)]
    offset: usize,
    limit: Option<usize>,
}

impl Page {
    fn parse(args: &Value) -> Option<Self> {
        let page = Self::deserialize(args).ok()?;
        (!args.get("limit").is_some_and(Value::is_null) && page.limit.is_none_or(|n| n <= MAX_PAGE))
            .then_some(page)
    }

    fn rows<I: Iterator + Clone>(self, rows: I) -> Rows<impl Iterator<Item = I::Item> + Clone> {
        Rows(
            rows.skip(self.offset)
                .take(self.limit.unwrap_or(usize::MAX)),
        )
    }
}

/// Stream lists through the capped writer without collecting the entire project.
struct Rows<I>(I);
impl<I: Iterator + Clone> serde::Serialize for Rows<I>
where
    I::Item: serde::Serialize,
{
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.clone())
    }
}

fn propose(project: &mut Project, kind: ActionKind, rationale: String, id: &Value) -> Value {
    if let Err(e) = project.enqueue_proposal(PendingAction {
        id: Uuid::new_v4(),
        kind,
        rationale,
        confidence: Some(0.9),
        origin: re_core::project::ProposalOrigin::Mcp,
    }) {
        return json!({"jsonrpc":"2.0", "id":id, "error":{"code":-32003,"message":e.to_string()}});
    }
    tool_text_result(
        id,
        "Change queued. Save the project and open the saved file in the GUI to review it.",
    )
}

fn invalid_page(id: &Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Expected nonnegative integer offset and integer limit from 0 to 1000"}})
}

fn invalid_path(id: &Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Expected a regular file inside the MCP workspace"}})
}

fn invalid_params(id: &Value, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32602, "message": message }
    })
}

fn missing_param_error(id: &Value, name: &str) -> Value {
    invalid_params(
        id,
        &format!("Missing or invalid required parameter: {name}"),
    )
}

/// Build a JSON-RPC tool result wrapping a plain text string.
fn tool_text_result(id: &Value, text: &str) -> Value {
    if text.len() > MAX_TEXT_BYTES {
        return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32002,"message":"Tool text exceeds 8 MiB"}});
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": text }] }
    })
}

/// Build a JSON-RPC tool result by serializing `data` to JSON text.
/// Returns a JSON-RPC error response if serialization fails.
fn tool_result(id: &Value, data: &impl serde::Serialize) -> Value {
    match transport::json_text(data) {
        Ok(text) => tool_text_result(id, &text),
        Err(e) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32603, "message": format!("Serialization error: {}", e) }
        }),
    }
}

/// Build a JSON-RPC resource result by serializing `data` to JSON text.
/// Returns a JSON-RPC error response if serialization fails.
fn resource_result(id: &Value, uri: &str, data: &impl serde::Serialize) -> Value {
    match transport::json_text(data) {
        Ok(text) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }] }
        }),
        Err(e) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32603, "message": format!("Serialization error: {}", e) }
        }),
    }
}

/// Confine an MCP-initiated project save to the workspace of the opened
/// binary: the resolved target must live in (or under) the binary's directory
/// and carry the `.slre` extension, so a misbehaving client cannot overwrite
/// arbitrary files the server process can write (per the project threat
/// model, MCP tools never write outside the workspace).
fn confine_save_path(
    target: &std::path::Path,
    binary_path: &std::path::Path,
) -> Result<PathBuf, String> {
    if target.extension().and_then(|e| e.to_str()) != Some("slre") {
        return Err("save path must use the .slre extension".into());
    }
    let workspace = binary_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
        .canonicalize()
        .map_err(|e| format!("cannot resolve workspace: {}", e))?;
    let file_name = target
        .file_name()
        .ok_or_else(|| "save path has no file name".to_string())?;
    // Relative paths resolve against the workspace. Canonicalizing the
    // parent (symlinks and `..` resolved) before the containment check
    // closes both escape routes.
    let parent_candidate = match target.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => workspace.join(p),
        None => workspace.clone(),
    };
    let parent = parent_candidate
        .canonicalize()
        .map_err(|e| format!("cannot resolve save directory: {}", e))?;
    if !parent.starts_with(&workspace) {
        return Err(format!(
            "save path must stay inside the project workspace {}",
            workspace.display()
        ));
    }
    let resolved = parent.join(file_name);
    // Refuse to write through a pre-existing symlink at the final component.
    if resolved.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
        return Err("save path is a symlink".into());
    }
    Ok(resolved)
}

impl McpServer {
    fn new(workspace: &std::path::Path) -> Result<Self> {
        let workspace = workspace
            .canonicalize()
            .context("Cannot resolve MCP workspace")?;
        anyhow::ensure!(workspace.is_dir(), "MCP workspace must be a directory");
        Ok(Self {
            workspace,
            allow_pdb_import: false,
            project: None,
            disasm: None,
        })
    }

    fn input_path(&self, path: &str) -> Option<PathBuf> {
        let resolved = self.workspace.join(path).canonicalize().ok()?;
        (resolved.starts_with(&self.workspace) && resolved.is_file()).then_some(resolved)
    }

    fn handle_request(&mut self, request: Value) -> Value {
        let invalid_request = || {
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32600, "message": "Invalid request"}
            })
        };
        let Some(method) = request["method"].as_str() else {
            return invalid_request();
        };
        if request["jsonrpc"] != "2.0" {
            return invalid_request();
        }
        // MCP notifications never invoke request handlers, even for a known tool.
        let Some(id) = request.get("id") else {
            return Value::Null;
        };
        if !(id.is_string() || id.is_i64() || id.is_u64()) {
            return invalid_request();
        }
        if request.get("params").is_some_and(|p| !p.is_object()) {
            return invalid_params(id, "params must be an object");
        }
        let params = &request["params"];

        match method {
            "ping" => json!({"jsonrpc":"2.0","id":id,"result":{}}),
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {},
                        "resources": {}
                    },
                    "serverInfo": { "name": "sleuthre-core", "version": env!("CARGO_PKG_VERSION") }
                }
            }),

            // --- Tool Management ---
            "tools/list" => catalog::tools(id),

            "tools/call" => {
                let Some(name) = params["name"].as_str().filter(|s| !s.is_empty()) else {
                    return missing_param_error(id, "name");
                };
                let args = match params.get("arguments") {
                    None => json!({}),
                    Some(args) if args.is_object() => args.clone(),
                    Some(_) => return invalid_params(id, "arguments must be an object"),
                };
                self.call_tool(name, args, id.clone())
            }

            // --- Resource Management ---
            "resources/list" => catalog::resources(id),
            "resources/templates/list" => catalog::resource_templates(id),

            "resources/read" => {
                let Some(uri) = params["uri"].as_str().filter(|s| !s.is_empty()) else {
                    return missing_param_error(id, "uri");
                };
                self.read_resource(uri, id.clone())
            }

            _ => {
                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": format!("Method not found: {}", method) } })
            }
        }
    }
}

fn bookmarks(project: &Project) -> impl Iterator<Item = Value> + Clone + '_ {
    project
        .bookmarks()
        .iter()
        .map(|(addr, note)| json!({"address": format!("{addr:#x}"),"note":note}))
}

fn main() -> Result<()> {
    let workspace = std::env::var_os("SLEUTHRE_WORKSPACE")
        .map(PathBuf::from)
        .unwrap_or_else(|| ".".into());
    let mut server = McpServer::new(&workspace)?;
    server.allow_pdb_import =
        std::env::var_os("SLEUTHRE_ALLOW_PDB_IMPORT").is_some_and(|v| v == "1");
    transport::serve(io::stdin().lock(), io::stdout().lock(), |request| {
        server.handle_request(request)
    })
    .context("MCP transport failed")
}

#[cfg(test)]
mod tests {
    fn test_server() -> McpServer {
        McpServer::new(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../re-core/tests/fixtures"))
            .unwrap()
    }
    use super::*;
    use re_core::analysis::triage::TriageReport;

    #[test]
    fn snapshot_keeps_overrides_and_workspace_confinement() {
        let mut server = test_server();
        server.call_tool("open_binary", json!({"path":"triage.pe"}), json!(1));
        let mut p = server.project.take().unwrap();
        p.set_call_prototype(
            0x14000100b,
            Some(re_core::project::CallPrototype {
                convention: re_core::analysis::functions::CallingConvention::Win64,
                parameters: vec!["const char *".into()],
            }),
        )
        .unwrap();
        let expected = p
            .decompile_at(&p.disassembler().unwrap(), 0x140001000)
            .unwrap()
            .text;
        let path = std::env::temp_dir().join(format!("{}.slre", Uuid::new_v4()));
        p.save_new(&path).unwrap();
        drop(p);
        let denied = server.call_tool("open_project", json!({"path":path}), json!(2));
        assert_eq!(denied["error"]["code"], -32602);
        let mut server = McpServer::new(&std::env::temp_dir()).unwrap();
        let open = server.call_tool("open_project", json!({"path":path}), json!(3));
        assert!(open["result"].is_object(), "{open}");
        let reply = server.call_tool(
            "get_decompilation",
            json!({"address":0x140001000u64}),
            json!(4),
        );
        assert_eq!(reply["result"]["content"][0]["text"], expected);
        assert!(expected.contains("OutputDebugStringA((const char *)"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn workspace_covers_binary_and_pdb_reads_and_preserves_previous_project() {
        let mut server = test_server();
        let ok = server.call_tool("open_binary", json!({"path":"triage.pe"}), json!(1));
        assert!(ok["result"].is_object(), "{ok}");
        let before = server.project.as_ref().unwrap().path.clone();
        let denied = server.call_tool("load_pdb", json!({"path":"triage.pe"}), json!(2));
        assert_eq!(denied["error"]["code"], -32005);
        server.allow_pdb_import = true;
        let outside = server.workspace.join("../raw_project.rs");
        assert!(outside.is_file());
        for tool in ["open_binary", "load_pdb"] {
            let response = server.call_tool(tool, json!({"path":outside}), json!(2));
            assert_eq!(response["error"]["code"], -32602);
            assert_eq!(server.project.as_ref().unwrap().path, before);
        }
    }

    #[test]
    fn bookmark_proposals_and_pages_preserve_tool_and_resource_shapes() {
        let mut server = test_server();
        let mut p = Project::new("sample".into(), "sample".into());
        p.set_bookmark(16, Some("first"));
        p.set_bookmark(32, Some("second"));
        server.project = Some(p);
        let reply = server.call_tool("add_bookmark", json!({"address":16,"note":"new"}), json!(1));
        assert!(reply["result"].is_object());
        let p = server.project.as_ref().unwrap();
        assert_eq!(p.pending_actions().len(), 1);
        assert_eq!(p.bookmarks()[&16], "first");
        let page = server.call_tool("get_bookmarks", json!({"limit":1,"offset":1}), json!(2));
        let resource =
            server.read_resource("sleuthre://project/bookmarks?offset=1&limit=1", json!(3));
        assert_eq!(
            page["result"]["content"][0]["text"],
            resource["result"]["contents"][0]["text"]
        );
        let items: Value =
            serde_json::from_str(page["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(items, json!([{"address":"0x20","note":"second"}]));
        for args in [
            json!({"limit":1001}),
            json!({"offset":-1}),
            json!({"limit":null}),
        ] {
            assert_eq!(
                server.call_tool("get_strings", args, json!(4))["error"]["code"],
                -32602
            );
        }
    }

    #[test]
    fn notifications_are_silent_and_cannot_queue_proposals() {
        let mut server = test_server();
        server.project = Some(Project::new("sample".into(), "sample".into()));
        let input = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"add_comment","arguments":{"address":16,"text":"ignored"}}}
{"jsonrpc":"2.0","id":"alive","method":"ping"}
"#;
        let mut output = Vec::new();
        transport::serve(&input[..], &mut output, |v| server.handle_request(v)).unwrap();
        assert!(server.project.unwrap().pending_actions().is_empty());
        let reply: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(reply, json!({"jsonrpc":"2.0","id":"alive","result":{}}));
    }

    #[test]
    fn invalid_requests_and_invalid_params_are_distinct() {
        let mut server = test_server();
        for request in [
            json!([]),
            json!({"method":"ping","id":1}),
            json!({"jsonrpc":"1.0","method":"ping","id":1}),
            json!({"jsonrpc":"2.0","method":false,"id":1}),
            json!({"jsonrpc":"2.0","method":"ping","id":null}),
            json!({"jsonrpc":"2.0","method":"ping","id":{}}),
            json!({"jsonrpc":"2.0","method":"ping","id":1.5}),
        ] {
            let reply = server.handle_request(request);
            assert_eq!(reply["error"]["code"], -32600, "{reply}");
            assert_eq!(reply.get("id"), Some(&Value::Null));
        }
        for (method, params) in [
            ("tools/list", json!([])),
            ("tools/call", json!({})),
            ("tools/call", json!({"name":"get_strings","arguments":null})),
            ("resources/read", json!({"uri":42})),
        ] {
            let reply = server.handle_request(json!({
                "jsonrpc":"2.0","method":method,"id":0,"params":params
            }));
            assert_eq!(reply["error"]["code"], -32602, "{reply}");
            assert_eq!(reply["id"], 0);
        }
    }

    #[test]
    fn optional_arguments_only_default_when_absent() {
        let mut server = test_server();
        server.project = Some(Project::new("sample".into(), "sample".into()));
        for (name, args) in [
            ("get_xrefs", json!({"address":0,"direction":"in"})),
            ("get_microcode", json!({"address":0,"tier":"invalid"})),
            ("get_strings", json!({"filter":false})),
            ("get_imports", json!({"filter":[]})),
            ("get_exports", json!({"filter":null})),
            ("add_bookmark", json!({"address":0,"note":false})),
            (
                "submit_rename",
                json!({"address":0,"name":"new","rationale":1}),
            ),
            (
                "get_variable_uses",
                json!({"address":0,"variable":"x","version":-1}),
            ),
            (
                "get_variable_uses",
                json!({"address":0,"variable":"x","version":4294967296u64}),
            ),
        ] {
            let reply = server.call_tool(name, args, json!(1));
            assert_eq!(reply["error"]["code"], -32602, "{name}: {reply}");
        }
        assert!(server.project.unwrap().pending_actions().is_empty());
    }

    #[test]
    fn hex_addresses_round_trip_from_results_without_precision_loss() {
        let mut server = test_server();
        let mut project = Project::new("sample".into(), "sample".into());
        project.set_bookmark(u64::MAX, Some("last"));
        server.project = Some(project);
        let result = server.call_tool("get_bookmarks", json!({}), json!(1));
        let rows: Value =
            serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let reply = server.call_tool(
            "add_comment",
            json!({"address":rows[0]["address"],"text":"last"}),
            json!(2),
        );
        assert!(reply["result"].is_object(), "{reply}");
        assert!(matches!(
            server.project.as_ref().unwrap().pending_actions()[0].kind,
            ActionKind::Comment {
                address: u64::MAX,
                ..
            }
        ));
        for bad in ["0x", "0x+1", "0x10000000000000000", "12", "0xff "] {
            let reply = server.call_tool("get_xrefs", json!({"address":bad}), json!(3));
            assert_eq!(reply["error"]["code"], -32602, "{bad}");
        }
    }

    #[test]
    fn resource_templates_cover_all_readable_pages() {
        let mut server = test_server();
        server.project = Some(Project::new("sample".into(), "sample".into()));
        let resources = server.handle_request(json!({
            "jsonrpc":"2.0","id":1,"method":"resources/list"
        }));
        let templates = server.handle_request(json!({
            "jsonrpc":"2.0","id":2,"method":"resources/templates/list"
        }));
        let resources = resources["result"]["resources"].as_array().unwrap();
        let templates = templates["result"]["resourceTemplates"].as_array().unwrap();
        assert_eq!(resources.len(), 7);
        assert_eq!(templates.len(), resources.len());
        for (resource, template) in resources.iter().zip(templates) {
            let base = resource["uri"].as_str().unwrap();
            assert_eq!(template["uriTemplate"], format!("{base}{{?offset,limit}}"));
            let uri = format!("{base}?offset=0&limit=1");
            let reply = server.handle_request(json!({
                "jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":uri}
            }));
            let content = &reply["result"]["contents"][0];
            assert_eq!(content["uri"], uri);
            assert_eq!(content["mimeType"], "application/json");
            assert_eq!(content["mimeType"], template["mimeType"]);
            assert_eq!(content["mimeType"], resource["mimeType"]);
        }
    }

    #[test]
    fn initialize_returns_protocol_version() {
        let mut server = test_server();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"});
        let resp = server.handle_request(req);
        let version = resp["result"]["protocolVersion"].as_str().unwrap();
        assert_eq!(version, "2024-11-05");
        assert_eq!(resp["result"]["serverInfo"]["name"], "sleuthre-core");
    }

    #[test]
    fn tools_list_returns_tools() {
        let mut server = test_server();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let resp = server.handle_request(req);
        let tools = resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 27);
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"open_binary"));
        assert!(names.contains(&"get_triage_report"));
        assert!(names.contains(&"get_disasm"));
        assert!(names.contains(&"get_xrefs"));
        assert!(names.contains(&"open_project"));
        for tool in tools {
            let properties = &tool["inputSchema"]["properties"];
            for key in ["address", "function"] {
                if let Some(schema) = properties.get(key) {
                    assert_eq!(schema["oneOf"][0]["type"], "integer");
                    assert_eq!(schema["oneOf"][1]["type"], "string");
                }
            }
        }
    }

    #[test]
    fn triage_tool_exports_the_open_sample_and_rejects_invalid_requests() {
        let mut server = test_server();
        let mut call = |name, args| {
            server.handle_request(json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }))
        };
        assert_eq!(
            call("get_triage_report", json!({}))["error"]["code"],
            -32000
        );
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../re-core/tests/fixtures/triage.pe");
        assert!(
            call("open_binary", json!({"path": fixture}))
                .get("result")
                .is_some()
        );
        let code = call("get_decompilation", json!({"address": 0x140001000_u64}));
        let text = code["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("OutputDebugStringA(0x140002000LL);"),
            "{text}"
        );
        assert!(text.trim_end().ends_with("return;\n}"));
        for (args, extension) in [(json!({}), "json"), (json!({"format": "markdown"}), "md")] {
            let response = call("get_triage_report", args);
            assert_eq!(
                response["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .as_bytes(),
                std::fs::read(fixture.with_extension(extension)).unwrap()
            );
        }
        for args in [
            json!({"format": 1}),
            json!({"format": "xml"}),
            json!({"path": "other"}),
        ] {
            assert_eq!(call("get_triage_report", args)["error"]["code"], -32602);
        }
    }

    #[test]
    fn raw_open_matches_the_shared_report_and_preserves_it_on_overlap() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../re-core/tests/fixtures/two-regions.raw");
        let mut server = test_server();
        let mut call = |name, args| {
            server.handle_request(json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }))
        };
        let mut args = json!({
            "path": fixture,
            "raw": {
                "arch": "mips", "byte_order": "little", "entry_point": 32769,
                "regions": [
                    {"name": "high", "file_offset": 4, "length": 4, "start": 32768},
                    {"name": "low", "file_offset": 0, "length": 4, "start": 4096}
                ]
            }
        });
        assert!(call("open_binary", args.clone())["result"].is_object());
        let before = call("get_triage_report", json!({}));
        assert_eq!(
            before["result"]["content"][0]["text"].as_str().unwrap(),
            include_str!("../../re-core/tests/fixtures/two-regions.json")
        );

        args["raw"]["regions"][0]["start"] = json!(4098);
        let error = call("open_binary", args);
        assert_eq!(error["error"]["code"], -32602);
        let message = error["error"]["message"].as_str().unwrap();
        assert!(
            ["high", "low", "overlaps"]
                .iter()
                .all(|word| message.contains(word)),
            "{message}"
        );
        assert_eq!(call("get_triage_report", json!({})), before);
        for (pattern, addresses) in [
            ("42", "[\"0x1001\"]"),
            ("46", "[\"0x8001\"]"),
            ("44 45", "[]"),
        ] {
            let result = call("search_memory", json!({"pattern":pattern}));
            assert_eq!(result["result"]["content"][0]["text"], addresses);
        }
    }

    #[test]
    fn raw_open_uses_architecture_and_first_region_defaults() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../re-core/tests/fixtures/mips-addiu.raw");
        let mut server = test_server();
        let opened = server.call_tool(
            "open_binary",
            json!({
                "path": fixture, "raw": { "arch": "mips", "regions": [
                    {"name": "code", "file_offset": 4, "length": 4, "start": 32768},
                    {"name": "low", "file_offset": 0, "length": 4, "start": 4096}
                ]}
            }),
            json!(1),
        );
        assert!(opened["result"].is_object(), "{opened}");
        let project = server.project.as_ref().unwrap();
        let report = project.triage_report.as_ref().unwrap();
        assert_eq!(report.byte_order, Some(Endianness::Big));
        assert_eq!(report.entry_point.0, 0x8000);
        let response = server.call_tool("get_disasm", json!({"address":32768,"count":1}), json!(2));
        let listing: Value =
            serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(listing[0]["mnemonic"], "addiu");
    }

    #[test]
    fn malformed_raw_options_fail_before_file_io() {
        let mut server = test_server();
        let region = json!({"name":"low","file_offset":0,"length":4,"start":4096});
        for raw in [
            Value::Null,
            json!({"arch":"mips", "regions":[]}),
            json!({"arch":"unknown", "regions":[region]}),
            json!({"arch":"mips", "byte_order":"middle", "regions":[region]}),
            json!({"arch":"mips", "regions":[region], "typo":1}),
            json!({"arch":"mips", "regions":[{"name":" ","length":4,"file_offset":0,"start":0}]}),
            json!({"arch":"mips", "regions":[{"name":"low","length":4,"file_offset":-1,"start":0}]}),
            json!({"arch":"mips", "regions":[["low", 0, 4, 4096]]}),
        ] {
            let response = server.call_tool(
                "open_binary",
                json!({"path":"missing-image","raw":raw}),
                json!(1),
            );
            assert_eq!(response["error"]["code"], -32602, "{raw}: {response}");
        }
    }

    #[test]
    fn oversized_triage_tool_result_returns_an_error_without_partial_content() {
        let mut server = test_server();
        let mut report =
            TriageReport::from_bytes(include_bytes!("../../re-core/tests/fixtures/triage.pe"))
                .unwrap();
        report.imports[0].name = "a".repeat(MAX_TEXT_BYTES);
        let mut project = Project::new("fixture".into(), PathBuf::new());
        project.triage_report = Some(report.into());
        server.project = Some(project);
        let response = server.call_tool("get_triage_report", json!({}), json!(1));
        assert_eq!(response["error"]["code"], -32002);
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .contains("8 MiB")
        );
        assert!(response.get("result").is_none());
    }

    #[test]
    fn proposals_survive_handoff_and_stale_saves_cannot_revert_review() {
        use re_core::analysis::functions::{CallingConvention, Function};
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        {
            let mut server = McpServer::new(&dir).unwrap();
            let mut project = Project::new("sample".into(), dir.join("sample.exe"));
            project.functions.add_function(Function {
                start_address: 16,
                end_address: None,
                name: "entry".into(),
                calling_convention: CallingConvention::default(),
                stack_frame_size: 0,
            });
            server.project = Some(project);
            let save = json!({"path":"handoff.slre"});
            for (name, args) in [
                ("submit_rename", json!({"address":16,"name":"main"})),
                ("add_comment", json!({"address":16,"text":"reviewed"})),
                (
                    "rewrite_il",
                    json!({"function":16,"variable":"v","type":"int"}),
                ),
                ("add_comment", json!({"address":17,"text":"reject this"})),
                ("save_project", save.clone()),
            ] {
                let response = server.call_tool(name, args, json!(1));
                assert!(response["error"].is_null(), "{response}");
            }
            let path = dir.join("handoff.slre");
            let mut reviewer = Project::load(&path).unwrap();
            assert_eq!(reviewer.functions.functions[&16].name, "entry");
            assert!(reviewer.comments().is_empty());
            assert!(reviewer.types.local_variables.is_empty());
            assert_eq!(reviewer.pending_actions().len(), 4);
            for _ in 0..3 {
                reviewer
                    .approve_action(reviewer.pending_actions()[0].id)
                    .unwrap();
            }
            reviewer
                .review_action(
                    reviewer.pending_actions()[0].id,
                    re_core::project::ReviewDecision::Rejected,
                )
                .unwrap();
            assert_eq!(
                reviewer.types.local_variables[&16][0]
                    .type_ref
                    .display_name(),
                "int32_t"
            );
            reviewer.autosave().unwrap();
            assert!(server.call_tool("save_project", save, json!(2))["error"].is_object());
            let saved = Project::load(&path).unwrap();
            assert!(saved.pending_actions().is_empty());
            assert_eq!(saved.review_history().len(), 4);
            assert_eq!(
                saved.review_history()[2].applied_value.as_deref(),
                Some("int32_t")
            );
            assert_eq!(
                saved.review_history()[0].proposal.origin,
                re_core::project::ProposalOrigin::Mcp
            );
            assert_eq!(saved.functions.functions[&16].name, "main");
            assert_eq!(saved.comments()[&16], "reviewed");
            assert!(!saved.comments().contains_key(&17));
            assert_eq!(saved.types.local_variables[&16].len(), 1);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn search_rejects_limits_outside_the_advertised_range() {
        let mut server = test_server();
        for limit in [json!(1001), json!(-1), json!(0.5)] {
            let response = server.call_tool(
                "search_memory",
                json!({"limit":limit,"pattern":"00"}),
                json!(1),
            );
            assert_eq!(response["error"]["code"], -32602);
        }
    }

    #[test]
    fn unknown_method_returns_error() {
        let mut server = test_server();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "nonexistent"});
        let resp = server.handle_request(req);
        assert!(resp["error"].is_object());
        assert_eq!(resp["error"]["code"], -32601);
    }

    #[test]
    fn tool_call_without_project_returns_error() {
        let mut server = test_server();
        let req = json!({
            "jsonrpc": "2.0", "id": 1,
            "method": "tools/call",
            "params": {"name": "get_disasm", "arguments": {"address": 0}}
        });
        let resp = server.handle_request(req);
        assert!(resp["error"].is_object(), "Expected error response");
        let msg = resp["error"]["message"].as_str().unwrap_or("");
        assert!(
            msg.to_lowercase().contains("no project"),
            "Expected 'no project' error, got: {}",
            msg
        );
    }

    #[test]
    fn get_disasm_rejects_excessive_count() {
        let mut server = test_server();
        let req = json!({
            "jsonrpc": "2.0", "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_disasm",
                "arguments": { "address": 0, "count": (MAX_DISASM_COUNT as u64) + 1 }
            }
        });
        let resp = server.handle_request(req);
        assert_eq!(resp["error"]["code"], -32602);
        let msg = resp["error"]["message"].as_str().unwrap();
        assert!(msg.contains("count exceeds maximum"));
    }

    #[test]
    fn helper_tool_text_result_format() {
        let id = json!(42);
        let resp = tool_text_result(&id, "hello");
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 42);
        assert_eq!(resp["result"]["content"][0]["text"], "hello");
    }

    #[test]
    fn confine_save_path_enforces_workspace_and_extension() {
        let workspace = std::env::temp_dir().join(format!("slre-mcp-test-{}", std::process::id()));
        std::fs::create_dir_all(&workspace).unwrap();
        let binary = workspace.join("sample.exe");

        // A bare file name lands inside the workspace.
        let ok = confine_save_path(std::path::Path::new("out.slre"), &binary).unwrap();
        assert_eq!(ok.parent().unwrap(), workspace.canonicalize().unwrap());

        // Wrong extension, absolute escape, and `..` traversal are rejected.
        assert!(confine_save_path(std::path::Path::new("out.txt"), &binary).is_err());
        assert!(confine_save_path(std::path::Path::new("/etc/pwned.slre"), &binary).is_err());
        assert!(confine_save_path(std::path::Path::new("../escape.slre"), &binary).is_err());

        std::fs::remove_dir_all(&workspace).ok();
    }

    #[test]
    fn helper_missing_param_error_format() {
        let id = json!(1);
        let resp = missing_param_error(&id, "path");
        assert_eq!(resp["error"]["code"], -32602);
        let msg = resp["error"]["message"].as_str().unwrap();
        assert!(msg.contains("path"));
    }
}
