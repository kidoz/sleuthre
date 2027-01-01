"""Smoke-test the local CLI and MCP binaries from a candidate build."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def run(binaries, version, workspace):
    suffix = ".exe" if os.name == "nt" else ""
    cli = binaries / ("re-cli" + suffix)
    mcp = binaries / ("re-mcp" + suffix)
    fixtures = Path("re-core/tests/fixtures")
    binary = workspace / "triage.pe"
    shutil.copyfile(fixtures / binary.name, binary)

    def invoke(*args):
        return subprocess.check_output([cli, *args], text=True, timeout=60).strip()

    if invoke("--version") != f"re-cli {version}":
        raise RuntimeError("CLI version does not match the candidate")
    golden = json.loads((fixtures / "triage.json").read_bytes())
    if json.loads(invoke("triage", binary)) != golden:
        raise RuntimeError("CLI triage differs from the checked-in PE report")

    def request(key, method, **params):
        return {"jsonrpc": "2.0", "id": key, "method": method, "params": params}

    def tool(key, name, **args):
        return request(key, "tools/call", name=name, arguments=args)

    entry = golden["entry_point"]
    uri = "sleuthre://project/functions"
    page = uri + "?offset=0&limit=1"
    requests = [
        request(1, "initialize", protocolVersion="2024-11-05", capabilities={},
                clientInfo={"name": "candidate-check", "version": "1"}),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        tool("load", "open_binary", path=binary.name),
        request("templates", "resources/templates/list"),
        request("page", "resources/read", uri=page),
        tool("invalid", "get_xrefs", address=entry, direction="invalid"),
        tool("numeric", "get_decompilation", address=int(entry, 16)),
        tool("save", "save_project", path="candidate.slre"),
        tool("reopen", "open_project", path="candidate.slre"),
        tool("hex", "get_decompilation", address=entry),
    ]
    payload = "".join(json.dumps(req) + "\n" for req in requests)
    output = subprocess.check_output(
        [mcp], input=payload, text=True, timeout=60,
        env=dict(os.environ, SLEUTHRE_WORKSPACE=str(workspace)),
    )
    replies = [json.loads(line) for line in output.splitlines()]
    if [r["id"] for r in replies] != [q["id"] for q in requests if "id" in q]:
        raise RuntimeError("Unexpected MCP response or missing request ID")
    results = {}
    for reply in replies:
        key = reply["id"]
        if reply.get("jsonrpc") != "2.0":
            raise RuntimeError("Unexpected JSON-RPC version")
        if key == "invalid":
            if reply.get("error", {}).get("code") != -32602 or "result" in reply:
                raise RuntimeError("Invalid MCP direction did not return Invalid params")
        elif "error" in reply or reply["result"].get("isError"):
            raise RuntimeError(f"MCP request {key} failed")
        else:
            results[key] = reply["result"]
    if results[1]["serverInfo"]["version"] != version:
        raise RuntimeError("MCP version does not match the candidate")
    templates = {t["uriTemplate"] for t in results["templates"]["resourceTemplates"]}
    if uri + "{?offset,limit}" not in templates:
        raise RuntimeError("Missing MCP functions template")
    content = results["page"]["contents"][0]
    rows = json.loads(content["text"])
    if content["uri"] != page or not isinstance(rows, list) or len(rows) != 1:
        raise RuntimeError("Unexpected MCP functions page")
    text = results["hex"]["content"][0]["text"].strip()
    if text != results["numeric"]["content"][0]["text"].strip():
        raise RuntimeError("Numeric and hexadecimal address results differ")
    if not text or invoke("decompile", "--project", workspace / "candidate.slre", "--address", entry) != text:
        raise RuntimeError("CLI and MCP disagree after the snapshot round trip")
    print(f"Verified {version} CLI, MCP, triage and snapshot round trip")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(sys.argv[1]).resolve(), sys.argv[2], Path(directory).resolve())
