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

    requests = [{"method": "initialize", "params": {
        "protocolVersion": "2024-11-05", "capabilities": {},
        "clientInfo": {"name": "candidate-check", "version": "1"},
    }}]
    entry = golden["entry_point"]
    for name, args in [
        ("open_binary", {"path": binary.name}),
        ("save_project", {"path": "candidate.slre"}),
        ("open_project", {"path": "candidate.slre"}),
        ("get_decompilation", {"address": int(entry, 16)}),
    ]:
        requests.append({"method": "tools/call", "params": {"name": name, "arguments": args}})
    payload = "".join(json.dumps(dict(req, jsonrpc="2.0", id=i)) + "\n"
                      for i, req in enumerate(requests, 1))
    output = subprocess.check_output(
        [mcp], input=payload, text=True, timeout=60,
        env=dict(os.environ, SLEUTHRE_WORKSPACE=str(workspace)),
    )
    replies = [json.loads(line) for line in output.splitlines()]
    if [r["id"] for r in replies] != list(range(1, len(requests) + 1)):
        raise RuntimeError("MCP reply IDs differ from the request sequence")
    for reply in replies:
        if "error" in reply or reply["result"].get("isError"):
            raise RuntimeError(f"MCP request {reply['id']} failed")
    if replies[0]["result"]["serverInfo"]["version"] != version:
        raise RuntimeError("MCP version does not match the candidate")
    text = replies[-1]["result"]["content"][0]["text"].strip()
    if not text or invoke("decompile", "--project", workspace / "candidate.slre", "--address", entry) != text:
        raise RuntimeError("CLI and MCP disagree after the snapshot round trip")
    print(f"Verified {version} CLI, MCP, triage and snapshot round trip")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(sys.argv[1]).resolve(), sys.argv[2], Path(directory).resolve())
