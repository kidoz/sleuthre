//! MCP tool and resource descriptions.
use super::{MAX_DISASM_COUNT, MAX_PAGE, MAX_SEARCH_RESULTS, RawMapping};
use serde_json::{Value, json};

fn address_schema() -> Value {
    json!({
        "description": "Unsigned 64-bit address as an integer or a 0x-prefixed hex string.",
        "oneOf": [
            {"type": "integer", "minimum": 0, "maximum": u64::MAX},
            {"type": "string", "pattern": "^0[xX][0-9a-fA-F]{1,16}$"}
        ]
    })
}

pub(super) fn tools(id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "tools": [
                {
                    "name":"open_project",
                    "description":"Read a saved .slre project snapshot from the workspace with analyst corrections",
                    "inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}
                },
                {
                    "name": "open_binary",
                    "description": "Load a binary file (ELF/PE/Mach-O/raw) for analysis",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "path": { "type": "string" }, "raw": RawMapping::schema() },
                        "required": ["path"]
                    }
                },
                {
                    "name": "get_triage_report",
                    "description": "Return the opened sample's original triage report as UTF-8 text (up to 8 MiB).",
                    "annotations": { "readOnlyHint": true },
                    "inputSchema": {
                        "type": "object",
                        "properties": { "format": { "type": "string", "enum": ["json", "markdown"], "default": "json" } },
                        "additionalProperties": false
                    }
                },
                {
                    "name": "get_disasm",
                    "description": "Get disassembly listing at address",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema(),
                            "count": { "type": "integer", "minimum": 0, "maximum": MAX_DISASM_COUNT }
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "submit_rename",
                    "description": "Propose a new name for a function (requires user approval)",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema(),
                            "name": { "type": "string" },
                            "rationale": { "type": "string" }
                        },
                        "required": ["address", "name"]
                    }
                },
                {
                    "name": "get_xrefs",
                    "description": "Get cross-references for an address",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "offset": {"type":"integer","minimum":0},
                            "limit": {"type":"integer","minimum":0,"maximum":MAX_PAGE},
                            "address": address_schema(),
                            "direction": { "type": "string", "enum": ["to", "from", "both"] }
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "add_comment",
                    "description": "Propose adding or removing a comment for GUI approval",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema(),
                            "text": { "type": "string" }
                        },
                        "required": ["address", "text"]
                    }
                },
                {
                    "name": "get_strings",
                    "description": "Get discovered strings from the binary",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "offset": {"type":"integer","minimum":0},
                            "limit": {"type":"integer","minimum":0,"maximum":MAX_PAGE},
                            "filter": { "type": "string" }
                        }
                    }
                },
                {
                    "name": "get_cfg",
                    "description": "Get control flow graph for a function",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema()
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "save_project",
                    "description": "Save the current project to a file",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "get_decompilation",
                    "description": "Decompile a function at a given address into pseudocode",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema()
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "search_memory",
                    "description": "Search binary memory for byte patterns (hex bytes with ?? wildcards, e.g. '48 89 E5 ?? ??')",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "pattern": { "type": "string" },
                            "limit": { "type": "integer", "minimum": 0, "maximum": MAX_SEARCH_RESULTS }
                        },
                        "required": ["pattern"]
                    }
                },
                {
                    "name": "get_imports",
                    "description": "List imported functions, optionally filtered by name",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "offset": {"type":"integer","minimum":0},
                            "limit": {"type":"integer","minimum":0,"maximum":MAX_PAGE},
                            "filter": { "type": "string" }
                        }
                    }
                },
                {
                    "name": "get_exports",
                    "description": "List exported functions, optionally filtered by name",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "offset": {"type":"integer","minimum":0},
                            "limit": {"type":"integer","minimum":0,"maximum":MAX_PAGE},
                            "filter": { "type": "string" }
                        }
                    }
                },
                {
                    "name": "detect_patterns",
                    "description": "List built-in signature matches. Use submit_rename to propose a name.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {}
                    }
                },
                {
                    "name": "run_analysis_passes",
                    "description": "Run the built-in suspicious-name pass and return findings",
                    "inputSchema": {
                        "type": "object",
                        "properties": {}
                    }
                },
                {
                    "name": "get_bookmarks",
                    "description": "List all bookmarks as address-note pairs",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "offset": {"type":"integer","minimum":0},
                            "limit": {"type":"integer","minimum":0,"maximum":MAX_PAGE}}
                    }
                },
                {
                    "name": "add_bookmark",
                    "description": "Propose a bookmark with an optional note for GUI approval",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema(),
                            "note": { "type": "string" }
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "get_function_signature",
                    "description": "Get the typed function signature for a function at an address (from debug info or type libraries)",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema()
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "load_pdb",
                    "description": "Import debug symbols from a workspace PDB. Requires host opt-in via SLEUTHRE_ALLOW_PDB_IMPORT=1.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "get_source_line",
                    "description": "Get the source file and line number for an address (requires debug info)",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema()
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "get_microcode",
                    "description": "Return the LLIL/MLIL textual microcode for the function starting at the given address.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema(),
                            "tier": { "type": "string", "enum": ["llil", "mlil"], "default": "mlil" }
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "get_ssa_form",
                    "description": "Enumerate SSA variables with versions, instruction sites and optional phi inputs at a function entry.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema()
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "rewrite_il",
                    "description": "Propose a local variable type for GUI approval.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "function": address_schema(),
                            "variable": { "type": "string" },
                            "type": { "type": "string" }
                        },
                        "required": ["function", "variable", "type"]
                    }
                },
                {
                    "name": "get_variable_uses",
                    "description": "Report every instruction address that reads or writes the named SSA variable in a function.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema(),
                            "variable": { "type": "string" },
                            "version": { "type": "integer", "minimum": 0, "maximum": u32::MAX }
                        },
                        "required": ["address", "variable"]
                    }
                },
                {
                    "name": "diff_against_source",
                    "description": "Recompile the decompiled C for a function with the system C compiler and compare instruction-category histograms against the original.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "address": address_schema()
                        },
                        "required": ["address"]
                    }
                },
                {
                    "name": "merge_jsonl_3way",
                    "description": "Three-way merge of three JSONL project exports. Returns merged text plus conflict stats. Used for git-friendly async collab.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "base": { "type": "string" },
                            "left": { "type": "string" },
                            "right": { "type": "string" }
                        },
                        "required": ["base", "left", "right"]
                    }
                }
            ]
        }
    })
}

const RESOURCES: [(&str, &str); 7] = [
    ("sleuthre://project/functions", "Function List"),
    ("sleuthre://project/strings", "Extracted Strings"),
    ("sleuthre://project/xrefs", "Cross References"),
    ("sleuthre://project/comments", "User Comments"),
    ("sleuthre://project/imports", "Imported Functions"),
    ("sleuthre://project/exports", "Exported Functions"),
    ("sleuthre://project/bookmarks", "Bookmarks"),
];

pub(super) fn resources(id: &Value) -> Value {
    let resources =
        RESOURCES.map(|(uri, name)| json!({"uri":uri,"name":name,"mimeType":"application/json"}));
    json!({"jsonrpc":"2.0","id":id,"result":{"resources":resources}})
}

pub(super) fn resource_templates(id: &Value) -> Value {
    let templates = RESOURCES.map(|(uri, name)| {
        json!({
            "uriTemplate":format!("{uri}{{?offset,limit}}"),
            "name":name,
            "description":"Zero-based offset and optional limit from 0 to 1000.",
            "mimeType":"application/json"
        })
    });
    json!({"jsonrpc":"2.0","id":id,"result":{"resourceTemplates":templates}})
}
