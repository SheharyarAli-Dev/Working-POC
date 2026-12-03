import io
import json

from backend.integrations import codex_hook


def test_stop_runs_shared_gate_and_returns_repair_continuation(tmp_path, monkeypatch):
    (tmp_path / ".asent").mkdir()
    (tmp_path / ".asent/config.json").write_text("{}")
    (tmp_path / "asent-report.json").write_text("{}")
    runtime = tmp_path / "configured-asent-runtime"
    monkeypatch.setattr(codex_hook, "DATA", runtime)
    called = {}

    def runner(args, **kwargs):
        called.update(args=args, **kwargs)
        return type("Result", (), {"stdout": json.dumps({"decision": "BLOCK", "run_id": "run-1",
                                                           "reasons": ["CAVR: REJECTED"]}),
                                   "stderr": "", "returncode": 1})()

    output = io.StringIO()
    event = io.StringIO(json.dumps({"cwd": str(tmp_path), "stop_hook_active": False}))
    assert codex_hook.stop(event, runner=runner, environ={"XDG_STATE_HOME": str(tmp_path / "state")}, output=output) == 0
    reply = json.loads(output.getvalue())
    assert reply["decision"] == "block"
    assert "CAVR: REJECTED" in reply["reason"]
    assert called["args"][:3] == ["asent", "gate", "--json"]
    assert called["args"][called["args"].index("--head") + 1] == "WORKTREE"
    assert called["args"][called["args"].index("--runtime-dir") + 1] == str(runtime)
    assert (tmp_path / "state/asent/codex-hooks/runs.jsonl").is_file()


def test_stop_active_never_recurses(tmp_path):
    (tmp_path / ".asent").mkdir()
    (tmp_path / ".asent/config.json").write_text("{}")
    output = io.StringIO()
    event = io.StringIO(json.dumps({"cwd": str(tmp_path), "stop_hook_active": True}))
    def runner(*args, **kwargs):
        return type("Result", (), {"stdout": json.dumps({"decision": "BLOCK", "reasons": ["still blocked"]}),
                                   "stderr": "", "returncode": 1})()
    assert codex_hook.stop(event, runner=runner, environ={"XDG_STATE_HOME": str(tmp_path / "state")}, output=output) == 0
    reply = json.loads(output.getvalue())
    assert "ASENT BLOCK" in reply["systemMessage"]
    assert "still blocked" in reply["systemMessage"]
    assert "decision" not in reply


def test_project_hook_install_preserves_other_hooks_and_uninstall(tmp_path):
    path = tmp_path / ".codex/hooks.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "keep-me"}]}]}}))
    result = codex_hook.configure(tmp_path)
    assert result["changed"]
    doc = json.loads(path.read_text())
    assert doc["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"] == "keep-me"
    stop_hook = doc["hooks"]["Stop"][0]["hooks"][0]
    assert stop_hook["command"] == "asent hook codex-stop"
    codex_hook.configure(tmp_path, install=False)
    assert "Stop" not in json.loads(path.read_text())["hooks"]


def test_project_hook_refuses_symlink(tmp_path):
    target = tmp_path / "outside.json"
    target.write_text("{}")
    directory = tmp_path / "repo/.codex"
    directory.parent.mkdir()
    directory.symlink_to(target.parent)
    try:
        codex_hook.configure(directory.parent)
    except ValueError as exc:
        assert "symlink" in str(exc)
    else:
        raise AssertionError("symlink must be refused")
