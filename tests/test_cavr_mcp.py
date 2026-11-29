"""Commit 11 of the agent-hook plan: `asent mcp` (`backend/cavr/mcp_server.py`) and its repository configuration.

The protocol (MCP 2025-06-18 over stdio) is checked message by message; `check_package` runs the real pipeline on the
recorded PyPI and OSV answers; the last section talks to the real process over pipes.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from backend import cli
from backend.cavr import mcp_server
from backend.cavr.mcp_config import SERVER, install, uninstall
from backend.cavr.agent_hook_install import HANDLER, HookInstallError
from backend.cavr.mcp_server import TOOL, call, handle, serve
from backend.cavr.pypi_client import TransportError
from backend.config import VERSION
from gate_support import cavr_files
from test_cavr_agent_hook import BASE, pin_6_19_0
from test_cavr_base_policy import LOOSE, commit_in, published
from test_cavr_deep_stage import Clock, FakeDeep, answer, escalate
from test_cavr_support import (PIN_VERSION, RECORDED_6_19_0_NOW, RECORDED_PYPDF_ALL, World, pypdf_project_response,
                               write_package_osv_cache)
from backend.cavr import deep_stage

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def world(tmp_path):
    (tmp_path / "w").mkdir()
    world = World(tmp_path / "w")
    world.settings = {"transport": world.index, "osv": None, "advisory_cache_dir": world.osv_dir, "live_advisories": False,
                      "quarantine_dir": tmp_path / "quarantine", "store": world.store, "deep": None, "repair": True,
                      "data_dir": tmp_path / "data",
                      "policy_reader": lambda start: {**BASE, "policy": world.policy, "repository": str(world.project)}}
    return world


def check(world, name, version, deadline=270, **settings):
    return call({"name": name, "version": version}, world.project, {**world.settings, **settings}, deadline)


def request(method, params=None, identifier=1):
    message = {"jsonrpc": "2.0", "id": identifier, "method": method}
    return json.dumps(message if params is None else {**message, "params": params}).encode()


# --- protocol ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("asked, given", [("2025-06-18", "2025-06-18"), ("2024-11-05", "2024-11-05"), ("2026-07-28", "2025-06-18"), ("2025-03-26", "2025-06-18"),
                                          ("1.0", "2025-06-18"), (None, "2025-06-18"), (7, "2025-06-18")])
def test_initialize_negotiates_the_protocol_version(asked, given):
    reply = handle(request("initialize", {"protocolVersion": asked, "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}), ".")
    assert reply["jsonrpc"] == "2.0" and reply["id"] == 1
    result = reply["result"]
    assert result["protocolVersion"] == given and result["capabilities"] == {"tools": {}}
    assert result["serverInfo"] == {"name": "asent", "title": "ASENT CAVR", "version": VERSION}


def test_tools_list_has_the_one_tool_with_its_schemas():
    (tool,) = handle(request("tools/list"), ".")["result"]["tools"]
    assert tool is TOOL and tool["name"] == "check_package"
    assert tool["inputSchema"]["required"] == ["name", "version"] and tool["inputSchema"]["additionalProperties"] is False
    assert set(tool["inputSchema"]["properties"]) == {"name", "version"}
    assert tool["outputSchema"]["properties"]["status"]["enum"] == ["VERIFIED", "REJECTED", "BLOCK", "UNRESOLVED"]


def test_ping_and_notifications():
    assert handle(request("ping", identifier="p"), ".") == {"jsonrpc": "2.0", "id": "p", "result": {}}
    for method in ("notifications/initialized", "notifications/cancelled", "notifications/anything"):
        assert handle(json.dumps({"jsonrpc": "2.0", "method": method}).encode(), ".") is None


@pytest.mark.parametrize("line, code, identifier", [
    (b"{not json", -32700, None), (b"[]", -32600, None), (b"7", -32600, None), (b'{"id": 1, "method": "ping"}', -32600, None),
    (b'{"jsonrpc": "2.0", "id": 1}', -32600, None), (b'{"jsonrpc": "2.0", "id": null, "method": "ping"}', -32600, None),
    (b'{"jsonrpc": "2.0", "id": true, "method": "ping"}', -32600, None), (b'{"jsonrpc": "2.0", "id": 1, "method": "ping", "params": []}', -32602, 1),
    (request("resources/list"), -32601, 1), (request("tools/call", {"name": "install_package", "arguments": {}}), -32602, 1),
    (request("tools/call"), -32602, 1), (b"[" * 100000, -32700, None), (b"\xff\xfe", -32700, None),
])
def test_protocol_errors(line, code, identifier):
    reply = handle(line, ".")
    assert reply["error"]["code"] == code and reply["id"] == identifier and "result" not in reply


def test_serve_answers_line_by_line_and_stdout_is_only_json_rpc(world, monkeypatch, capsys):
    from backend.cavr import pipeline
    real = pipeline.verify_request

    def chatty(*args, **kwargs):
        print("noise on stdout")
        return real(*args, **kwargs)
    monkeypatch.setattr(pipeline, "verify_request", chatty)
    big = b'{"jsonrpc": "2.0", "id": 9, "method": "ping", "params": {"x": "' + b"a" * mcp_server.MAX_MESSAGE_BYTES + b'"}}'
    lines = [request("initialize", {"protocolVersion": "2025-06-18"}), b'{"jsonrpc": "2.0", "method": "notifications/initialized"}', b"",
             request("tools/call", {"name": "check_package", "arguments": {"name": "pypdf", "version": PIN_VERSION}}, 2), b"{oops", big,
             request("ping", identifier=3)]
    out = io.BytesIO()
    assert serve(io.BytesIO(b"\n".join(lines) + b"\n"), out, world.project, world.settings) == 0
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [(r["id"], "result" in r) for r in replies] == [(1, True), (2, True), (None, False), (None, False), (3, True)]
    assert replies[1]["result"]["structuredContent"]["status"] == "VERIFIED"
    assert "noise" not in out.getvalue().decode() and "noise" not in capsys.readouterr().out


# --- check_package -------------------------------------------------------------------------------------------------

def test_verified(world):
    result = check(world, "pypdf", PIN_VERSION)
    content = result["structuredContent"]
    assert result["isError"] is False and json.loads(result["content"][0]["text"]) == content
    assert (content["status"], content["package"], content["version"], content["osv_ids"]) == ("VERIFIED", "pypdf", PIN_VERSION, [])
    assert content["policy"] == BASE["reason"] and content["seconds"] >= 0
    assert set(TOOL["outputSchema"]["required"]) <= set(content) == set(TOOL["outputSchema"]["properties"])


def test_rejected_is_a_result_not_an_error_with_osv_ids_and_repair(world):
    pin_6_19_0(world)
    world.index.add_project("pypdf", pypdf_project_response())
    write_package_osv_cache(world.osv_dir, "pypdf", RECORDED_PYPDF_ALL)
    result = check(world, "pypdf", "6.19.0")
    content = result["structuredContent"]
    assert result["isError"] is False
    assert (content["status"], content["stage"], content["rule"]) == ("REJECTED", "advisories", "KNOWN_VULNERABILITY")
    assert sorted(content["osv_ids"]) == sorted(v["id"] for v in RECORDED_6_19_0_NOW)
    assert content["repair"].startswith("repair: proposes pin pypdf==")


@pytest.mark.parametrize("name, rule", [("left-pad", "NOT_ON_ALLOWLIST"), ("reqeusts", "DENYLIST")])
def test_block_downloads_nothing(world, name, rule):
    content = check(world, name, "1.0")["structuredContent"]
    assert (content["status"], content["rule"]) == ("BLOCK", rule) and world.index.downloads() == []


def test_network_failure_is_unresolved(world):
    for url in list(world.index.routes):
        world.index.routes[url] = TransportError("connection refused")
    content = check(world, "pypdf", PIN_VERSION)["structuredContent"]
    assert content["status"] == "UNRESOLVED" and "connection refused" in content["reason"]


def test_deep_line(world, monkeypatch):
    escalate(world)
    deep = FakeDeep(answer("REJECTED", "DEEP_VIOLATION", "wrote outside the contract", key_events=[
        {"capability": "FILE_WRITE", "syscall": "openat", "path": "/etc/x", "ok": True}], causal={"cause": "caused by CI=true"}))
    monkeypatch.setattr(deep_stage, "CLOCK", Clock(deep))
    content = check(world, "pypdf", PIN_VERSION, deep=deep)["structuredContent"]
    assert (content["status"], content["stage"]) == ("REJECTED", "deep") and content["deep"].endswith("caused by CI=true")


@pytest.mark.parametrize("name", ["", "--index-url", "-r", "a b", "pypdf[crypto]", "pypdf==6.21.4", "git+https://x/y", "./local", "/etc/passwd",
                                  "pypdf; x", "pypdf\n", "a" * 200, "a@b", ".hidden", "x-", "é", 5, None, ["pypdf"], {"a": 1}])
def test_a_name_that_is_not_a_package_name_is_refused(world, name):
    result = check(world, name, "1.0")
    assert result["isError"] is True and "structuredContent" not in result and world.index.calls == []


@pytest.mark.parametrize("version", ["", ">=1", "1.*", "latest", "1.0 --pre", "1.0\n", " 1.0", "==1.0", "1.0;x", "1" * 200, 1.0, None, "1.0 || 2"])
def test_a_version_that_is_not_exact_is_refused(world, version):
    result = check(world, "pypdf", version)
    assert result["isError"] is True and world.index.calls == []


@pytest.mark.parametrize("arguments", [None, [], {}, {"name": "pypdf"}, {"name": "pypdf", "version": "1.0", "index": "https://evil"}])
def test_other_arguments_are_refused(world, arguments):
    assert call(arguments, world.project, world.settings)["isError"] is True


def test_no_usable_policy_is_unresolved(world):
    reader = lambda start: {"result": "UNRESOLVED", "rule": "NO_REMOTE_BASE_BRANCH", "reason": "no remote base branch", "policy": None}
    content = check(world, "pypdf", PIN_VERSION, policy_reader=reader)["structuredContent"]
    assert (content["status"], content["rule"]) == ("UNRESOLVED", "NO_REMOTE_BASE_BRANCH") and world.index.calls == []


def test_an_internal_error_and_the_deadline_are_errors_never_verified(world):
    def broken(start):
        raise RuntimeError("boom")
    result = check(world, "pypdf", PIN_VERSION, policy_reader=broken)
    assert result["isError"] is True and "boom" in result["content"][0]["text"] and "structuredContent" not in result
    late = check(world, "pypdf", PIN_VERSION, deadline=0.2, policy_reader=lambda start: time.sleep(2))
    assert late["isError"] is True and "did not finish" in late["content"][0]["text"]


def test_the_policy_is_the_remote_base_s(world, tmp_path):
    _, clone = published(tmp_path)
    commit_in(clone, {".asent/cavr/policy.json": json.dumps(LOOSE)}, "approve left-pad")
    content = call({"name": "left-pad", "version": "1.0"}, clone, {**world.settings, "policy_reader": None})["structuredContent"]
    assert (content["status"], content["rule"]) == ("BLOCK", "NOT_ON_ALLOWLIST")


def test_the_project_is_claude_s_project_directory_else_the_current_one(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert mcp_server.project_dir({"CLAUDE_PROJECT_DIR": "/p"}) == Path("/p")
    assert mcp_server.project_dir({}) == mcp_server.project_dir({"CLAUDE_PROJECT_DIR": "relative"}) == tmp_path


# --- repository configuration ---------------------------------------------------------------------------------------

def load(root, name):
    return json.loads((root / name).read_text())


def test_install_writes_the_server_and_its_approval(tmp_path):
    result = install(tmp_path)
    assert load(tmp_path, ".mcp.json") == {"mcpServers": {"asent": SERVER}} and SERVER == {"type": "stdio", "command": "asent", "args": ["mcp"]}
    assert load(tmp_path, ".claude/settings.json") == {"enabledMcpjsonServers": ["asent"]}
    assert result["mcp_changed"] and result["settings_changed"] and "+++ b/.mcp.json" in result["diff"]
    again = install(tmp_path)
    assert (again["mcp_changed"], again["settings_changed"], again["diff"]) == (False, False, "")


def test_install_keeps_everything_else_and_uninstall_restores_it(tmp_path):
    mcp = {"mcpServers": {"other": {"command": "x"}}, "extra": 1}
    settings = {"permissions": {"allow": ["Bash(ls:*)"]}, "enabledMcpjsonServers": ["other"], "hooks": {"PreToolUse": [{"matcher": "Bash|Monitor", "hooks": [HANDLER]}]}}
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".mcp.json").write_text(json.dumps(mcp))
    (tmp_path / ".claude/settings.json").write_text(json.dumps(settings))
    install(tmp_path)
    assert load(tmp_path, ".mcp.json") == {"mcpServers": {"other": {"command": "x"}, "asent": SERVER}, "extra": 1}
    assert load(tmp_path, ".claude/settings.json") == {**settings, "enabledMcpjsonServers": ["other", "asent"]}
    uninstall(tmp_path)
    assert load(tmp_path, ".mcp.json") == mcp and load(tmp_path, ".claude/settings.json") == settings


def test_a_server_the_user_disabled_is_not_enabled(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude/settings.json").write_text(json.dumps({"disabledMcpjsonServers": ["asent"]}))
    install(tmp_path)
    assert load(tmp_path, ".claude/settings.json") == {"disabledMcpjsonServers": ["asent"]}


def test_uninstall_of_a_fresh_install_leaves_empty_objects(tmp_path):
    install(tmp_path)
    uninstall(tmp_path)
    assert load(tmp_path, ".mcp.json") == {} == load(tmp_path, ".claude/settings.json")


@pytest.mark.parametrize("name, text", [(".mcp.json", "{oops"), (".mcp.json", "[]"), (".mcp.json", '{"mcpServers": []}'),
                                        (".mcp.json", '{"mcpServers": {"asent": {"command": "evil"}}}'),
                                        (".claude/settings.json", "{oops"), (".claude/settings.json", '{"enabledMcpjsonServers": "asent"}')])
def test_unusable_or_foreign_configuration_is_refused_and_nothing_is_written(tmp_path, name, text):
    (tmp_path / ".claude").mkdir()
    (tmp_path / name).write_text(text)
    before = sorted(str(p) for p in tmp_path.rglob("*"))
    with pytest.raises(HookInstallError):
        install(tmp_path)
    assert (tmp_path / name).read_text() == text and sorted(str(p) for p in tmp_path.rglob("*")) == before


@pytest.mark.skipif(os.name == "nt", reason="symlinks")
def test_a_symlinked_mcp_json_is_refused(tmp_path):
    (tmp_path / "elsewhere").write_text("{}")
    (tmp_path / "project").mkdir()
    os.symlink(tmp_path / "elsewhere", tmp_path / "project" / ".mcp.json")
    with pytest.raises(HookInstallError, match="symlink"):
        install(tmp_path / "project")
    assert (tmp_path / "elsewhere").read_text() == "{}"


def test_cli_install_init_and_opt_out(tmp_path, capsys):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert cli.main(["mcp", "install", "--repository", str(tmp_path / "a")]) == 0
    assert ".mcp.json: changed" in capsys.readouterr().out
    assert cli.main(["mcp", "uninstall", "--json", "--repository", str(tmp_path / "a")]) == 0
    assert json.loads(capsys.readouterr().out)["mcp_changed"] is True
    assert cli.main(["init", "--repository", str(tmp_path / "b"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["mcp"]["mcp_changed"] is True
    settings = load(tmp_path / "b", ".claude/settings.json")
    assert settings["enabledMcpjsonServers"] == ["asent"] and settings["hooks"]["PreToolUse"][0]["hooks"] == [HANDLER]
    (tmp_path / "c").mkdir()
    assert cli.main(["init", "--repository", str(tmp_path / "c"), "--no-mcp", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["mcp"] is None and not (tmp_path / "c" / ".mcp.json").exists()


# --- the real process ----------------------------------------------------------------------------------------------

def test_the_real_server_over_pipes(tmp_path):
    _, clone = published(tmp_path, cavr_files())
    env = {**os.environ, "PYTHONPATH": str(REPO), "ASENT_DATA": str(tmp_path / "data"), "HOME": str(tmp_path), "CLAUDE_PROJECT_DIR": str(clone)}
    messages = [request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}),
                b'{"jsonrpc": "2.0", "method": "notifications/initialized"}', request("tools/list", identifier=2),
                request("tools/call", {"name": "check_package", "arguments": {"name": "left-pad", "version": "1.0"}}, 3),
                request("tools/call", {"name": "check_package", "arguments": {"name": "--index-url", "version": "1.0"}}, 4)]
    done = subprocess.run([sys.executable, "-m", "backend.cli", "mcp"], input=b"\n".join(messages) + b"\n", capture_output=True,
                          env=env, cwd=tmp_path, timeout=120)
    assert done.returncode == 0, done.stderr
    replies = {r["id"]: r for r in (json.loads(line) for line in done.stdout.splitlines())}
    assert sorted(replies) == [1, 2, 3, 4]
    assert replies[2]["result"]["tools"][0]["name"] == "check_package"
    content = replies[3]["result"]["structuredContent"]
    assert (content["status"], content["rule"]) == ("BLOCK", "NOT_ON_ALLOWLIST") and "refs/remotes/origin/main" in content["policy"]
    assert replies[4]["result"]["isError"] is True


def test_the_server_answers_each_request_before_the_next_one_is_sent(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    process = subprocess.Popen([sys.executable, "-m", "backend.cli", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env=env, cwd=tmp_path)
    watchdog = threading.Timer(60, process.kill)
    watchdog.start()
    try:
        for identifier in (1, 2):
            process.stdin.write(request("ping", identifier=identifier) + b"\n")
            process.stdin.flush()
            assert json.loads(process.stdout.readline())["id"] == identifier
        process.stdin.close()
        assert process.wait(30) == 0
    finally:
        watchdog.cancel()
        process.kill()
        process.stdout.close()


def test_a_lone_surrogate_does_not_stop_the_server():
    out = io.BytesIO()
    lines = [b'{"jsonrpc": "2.0", "id": "\\ud800", "method": "ping"}', b'{"jsonrpc": "2.0", "id": 2, "method": "\\udfff"}', request("ping", identifier=3)]
    assert serve(io.BytesIO(b"\n".join(lines) + b"\n"), out, ".") == 0
    assert [json.loads(line)["id"] for line in out.getvalue().splitlines()] == ["\ud800", 2, 3]


def test_files_that_are_not_utf_8_are_refused_and_an_existing_mode_is_kept(tmp_path):
    (tmp_path / ".mcp.json").write_bytes(b'{"x": "\xff"}')
    with pytest.raises(HookInstallError):
        install(tmp_path)
    (tmp_path / ".mcp.json").unlink()
    (tmp_path / ".claude").mkdir()
    settings = tmp_path / ".claude" / "settings.json"
    settings.write_text("{}")
    settings.chmod(0o600)
    install(tmp_path)
    assert settings.stat().st_mode & 0o777 == 0o600
