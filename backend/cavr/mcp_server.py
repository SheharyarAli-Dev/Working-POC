"""`asent mcp`: an MCP server (stdio) with one tool, `check_package(name, version)`. No dependency, no state.

Implements what the MCP specification 2025-06-18 needs for one tool
(https://modelcontextprotocol.io/specification/2025-06-18, read 2026-11-28): newline-delimited JSON-RPC 2.0 messages on
stdin / stdout, `initialize` (the answer names a protocol version this server speaks: the client's when it is in
`PROTOCOL_VERSIONS`, else the newest one here, as the spec's negotiation says), `notifications/*` (no answer), `ping`,
`tools/list` and `tools/call`. stdout carries only JSON-RPC: what a CAVR stage prints goes to stderr.

`check_package` is CAVR's `verify_request` on `pip install name==version`, with the remote-tracking base branch's policy
(`base_policy`) and the same shared run as the hook (`local_run`): deep stage when the sandbox image is there, repair
proposal for REJECTED. `name` must be a PEP 508 name and `version` an exact PEP 440 version, so no option, URL, path or
second requirement can get in. The result is `structuredContent` {status, rule, stage, reason, package, version, osv_ids,
deep, repair, policy, seconds} and the same JSON as text. Every verdict, also REJECTED, is a normal result; `isError` is
only for arguments that cannot be used and internal failures, and neither is ever "VERIFIED".

One request is answered at a time (a ping waits for a running check).

The tool only informs: it installs nothing, and its answer is not a permission. Installing still goes through the hook,
the venv guard and the pull request check.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from packaging.version import InvalidVersion, Version

from backend.cavr.local_run import CLOCK, DEADLINE_SECONDS, SETTINGS, LocalRun, bounded, evidence_lines
from backend.config import VERSION

PROTOCOL_VERSIONS = ("2025-06-18", "2024-11-05")  # newest first; 2025-03-26 would need JSON-RPC batches
NAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?")  # PEP 508 names; a length limit of 100
MAX_VERSION = 100
MAX_MESSAGE_BYTES = 1_000_000
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602
STATUSES = ("VERIFIED", "REJECTED", "BLOCK", "UNRESOLVED")
TOOL = {
    "name": "check_package",
    "title": "Check a Python package with ASENT CAVR",
    "description": "Verify one exact PyPI release (name, version) against this project's approved policy before it is "
                   "installed or added to a requirements file: allowlist and denylist, the real artifact's SHA-256, the "
                   "dependency tree, OSV advisories, the project's capability contract, and the sandbox when it is "
                   "needed. Returns VERIFIED, REJECTED, BLOCK or UNRESOLVED with the reason and, for REJECTED, a repair "
                   "proposal. It installs nothing. Only VERIFIED releases may be installed.",
    "inputSchema": {"type": "object", "additionalProperties": False, "required": ["name", "version"], "properties": {
        "name": {"type": "string", "description": "PyPI project name, without extras, for example pypdf"},
        "version": {"type": "string", "description": "one exact version, for example 6.21.4"}}},
    "outputSchema": {"type": "object", "required": ["status", "rule", "reason", "package", "version"], "properties": {
        "status": {"type": "string", "enum": list(STATUSES)}, "rule": {"type": ["string", "null"]},
        "stage": {"type": ["string", "null"]}, "reason": {"type": ["string", "null"]}, "package": {"type": "string"},
        "version": {"type": "string"}, "osv_ids": {"type": "array", "items": {"type": "string"}},
        "deep": {"type": ["string", "null"]}, "repair": {"type": ["string", "null"]},
        "policy": {"type": ["string", "null"]}, "seconds": {"type": "number"}}},
    "annotations": {"readOnlyHint": True, "openWorldHint": True},
}


class BadArguments(ValueError):
    pass


def serve(stdin, stdout, project, settings=None, deadline: float = DEADLINE_SECONDS) -> int:
    """Answer messages until stdin closes. `stdin` gives bytes lines, `stdout` takes bytes."""
    while True:
        line = stdin.readline(MAX_MESSAGE_BYTES + 1)
        if not line:
            return 0
        if len(line) > MAX_MESSAGE_BYTES:
            while line and not line.endswith(b"\n"):
                line = stdin.readline(MAX_MESSAGE_BYTES)
            reply = _error(None, INVALID_REQUEST, f"a message may have at most {MAX_MESSAGE_BYTES} bytes")
        elif not line.strip():
            continue
        else:
            reply = handle(line, project, settings, deadline)
        if reply is not None:
            stdout.write(json.dumps(reply).encode("ascii") + b"\n")
            stdout.flush()


def handle(line, project, settings=None, deadline: float = DEADLINE_SECONDS) -> dict | None:
    """The reply to one message, or None for a notification. Never raises."""
    try:
        message = json.loads(line)
    except (ValueError, RecursionError) as exc:
        return _error(None, PARSE_ERROR, f"not JSON: {exc}")
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return _error(None, INVALID_REQUEST, "not a JSON-RPC 2.0 request")
    identifier, method, params = message.get("id"), message["method"], message.get("params", {})
    if "id" not in message:
        return None  # a notification (notifications/initialized, notifications/cancelled, ...)
    if isinstance(identifier, bool) or not isinstance(identifier, (str, int)):
        return _error(None, INVALID_REQUEST, "id must be a string or an integer")
    if not isinstance(params, dict):
        return _error(identifier, INVALID_PARAMS, "params must be an object")
    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        return _result(identifier, {"protocolVersion": version, "capabilities": {"tools": {}},
                                    "serverInfo": {"name": "asent", "title": "ASENT CAVR", "version": VERSION},
                                    "instructions": "Call check_package before installing or pinning a Python package."})
    if method == "ping":
        return _result(identifier, {})
    if method == "tools/list":
        return _result(identifier, {"tools": [TOOL]})
    if method == "tools/call":
        if params.get("name") != TOOL["name"]:
            return _error(identifier, INVALID_PARAMS, f"unknown tool: {params.get('name')!r}")
        return _result(identifier, call(params.get("arguments"), project, settings, deadline))
    return _error(identifier, METHOD_NOT_FOUND, f"method not found: {method}")


def call(arguments, project, settings=None, deadline: float = DEADLINE_SECONDS) -> dict:
    """The tools/call result of check_package. Never raises."""
    try:
        name, version = _arguments(arguments)
    except BadArguments as exc:
        return _tool_error(str(exc))
    kind, value = bounded(lambda: check_package(name, version, project, settings, deadline), deadline)
    if kind == "late":
        return _tool_error(f"UNRESOLVED: CAVR did not finish within {deadline:g} s; treat the package as not verified")
    if kind == "error":
        return _tool_error(f"internal error, treat the package as not verified: {type(value).__name__}: {value}")
    return {"content": [{"type": "text", "text": json.dumps(value)}], "structuredContent": value, "isError": False}


def check_package(name: str, version: str, project, settings=None, deadline: float = DEADLINE_SECONDS) -> dict:
    from backend.cavr.base_policy import read_base_policy
    from backend.cavr.capture import parse_pip_command
    settings = {**SETTINGS, **(settings or {})}
    started = CLOCK()
    result = {"status": "UNRESOLVED", "rule": None, "stage": None, "reason": None, "package": name, "version": version,
              "osv_ids": [], "deep": None, "repair": None, "policy": None, "seconds": 0.0}
    policy = (settings["policy_reader"] or read_base_policy)(Path(project))
    if policy["result"] != "OK":
        return {**result, "stage": "policy", "rule": policy["rule"], "reason": policy["reason"],
                "seconds": round(CLOCK() - started, 2)}
    result["policy"] = policy["reason"]
    root = Path(policy["repository"])
    run = LocalRun(settings, started, deadline, what="check")
    verdict = run.verify(parse_pip_command(["pip", "install", f"{name}=={version}"], cwd=root), root, policy["policy"])
    repairs = run.repair(verdict, root, policy["policy"])
    packages = verdict.get("packages") or []
    source = packages[0] if len(packages) == 1 else verdict
    # VERIFIED only when the request and its one package both are.
    status = verdict["status"] if verdict["status"] != "VERIFIED" or (len(packages) == 1 and packages[0]["status"] == "VERIFIED") \
        else "UNRESOLVED"
    result.update(status=status, stage=source["stage"], rule=source["rule"], reason=source["reason"])
    if len(packages) == 1:
        package = packages[0]
        found = evidence_lines(package, repairs.get(f"{package['package']}=={package['version']}"), run.deep_note)
        result.update(osv_ids=found["osv_ids"], deep=found["deep"], repair=found["repair"])
    result["seconds"] = round(CLOCK() - started, 2)
    return result


def project_dir(environ=None) -> Path:
    """The project: CLAUDE_PROJECT_DIR (Claude Code sets it for the servers it starts), else the current folder."""
    environ = os.environ if environ is None else environ
    given = environ.get("CLAUDE_PROJECT_DIR")
    return Path(given) if given and Path(given).is_absolute() else Path.cwd()


def main() -> int:
    from backend.cavr.local_run import clean_git_environment
    clean_git_environment()
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer
    sys.stdout = sys.stderr  # for good: also a call that is late and still running can print nothing into the protocol
    try:
        return serve(stdin, stdout, project_dir())
    except (BrokenPipeError, KeyboardInterrupt):
        return 0


# --- internals ---------------------------------------------------------------------------------------------------

def _arguments(arguments) -> tuple[str, str]:
    if not isinstance(arguments, dict) or set(arguments) != {"name", "version"}:
        raise BadArguments("check_package takes exactly two arguments: name and version")
    name, version = arguments["name"], arguments["version"]
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise BadArguments(f"name is not a PyPI project name (no extras, options, URLs or paths): {str(name)[:100]!r}")
    usable = isinstance(version, str) and len(version) <= MAX_VERSION and version == version.strip()
    if usable:
        try:
            Version(version)
        except InvalidVersion:
            usable = False
    if not usable:
        raise BadArguments(f"version is not one exact version such as 6.21.4: {str(version)[:100]!r}")
    return name, version


def _tool_error(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}


def _result(identifier, result) -> dict:
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def _error(identifier, code, message) -> dict:
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}
