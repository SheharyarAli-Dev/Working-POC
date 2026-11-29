"""Commit 4 of the agent-hook plan: `asent hook claude-code | install | uninstall`, and `asent init` writing the hook.

The CLI is called in-process (`cli.main`) for its output and exit codes, and as a real process through the
committed `.claude/hooks/asent-check.sh`, exactly as Claude Code runs it, for the end-to-end path.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from backend import cli
from backend.cavr.agent_hook_install import HANDLER
from gate_support import GateRepo, cavr_files, git

REPO = Path(__file__).resolve().parents[1]


def payload(command, cwd):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(cwd),
                       "tool_input": {"command": command, "description": "x"}})


# --- asent hook install / uninstall ---------------------------------------------------------------------------------

def test_hook_install_writes_the_files_and_prints_the_diff(tmp_path, capsys):
    assert cli.main(["hook", "install", "claude-code", "--repository", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "+++ b/.claude/settings.json" in out and '"onFailure": "block"' in out
    assert ".claude/hooks/asent-check.sh: written" in out and "Commit .claude/" in out
    assert json.loads((tmp_path / ".claude/settings.json").read_text())["hooks"]["PreToolUse"][0]["hooks"] == [HANDLER]
    assert cli.main(["hook", "install", "claude-code", "--repository", str(tmp_path)]) == 0
    assert "settings.json: unchanged" in capsys.readouterr().out


def test_hook_install_json_and_dry_run(tmp_path, capsys):
    assert cli.main(["hook", "install", "claude-code", "--repository", str(tmp_path), "--dry-run", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["settings_changed"] and result["dry_run"] and result["diff"]
    assert not (tmp_path / ".claude").exists()


def test_hook_install_refuses_broken_settings(tmp_path, capsys):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude/settings.json").write_text("{broken")
    assert cli.main(["hook", "install", "claude-code", "--repository", str(tmp_path)]) == 2
    assert "not valid JSON" in capsys.readouterr().err
    assert cli.main(["hook", "install", "claude-code", "--repository", str(tmp_path), "--json"]) == 2
    assert "not valid JSON" in json.loads(capsys.readouterr().out)["error"]


def test_hook_uninstall_removes_it(tmp_path, capsys):
    cli.main(["hook", "install", "claude-code", "--repository", str(tmp_path)])
    capsys.readouterr()
    assert cli.main(["hook", "uninstall", "--repository", str(tmp_path)]) == 0
    assert "asent-check.sh: removed" in capsys.readouterr().out
    assert json.loads((tmp_path / ".claude/settings.json").read_text()) == {}


def test_hook_install_defaults_to_the_repository_top_level(tmp_path, capsys, monkeypatch):
    repo = GateRepo(tmp_path / "repo")
    repo.commit({"app/x.py": "x = 1\n"})
    monkeypatch.chdir(repo.root / "app")
    assert cli.main(["hook", "install", "claude-code"]) == 0
    assert (repo.root / ".claude/settings.json").exists() and not (repo.root / "app/.claude").exists()


@pytest.mark.parametrize("argv", [["hook"], ["hook", "install"], ["hook", "install", "cursor"]])
def test_hook_usage_errors(argv, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(argv)
    assert stop.value.code == 2


# --- asent hook claude-code ----------------------------------------------------------------------------------------

def test_hook_claude_code_reads_stdin(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(payload("ls -la", tmp_path).encode())))
    assert cli.main(["hook", "claude-code"]) == 0
    assert capsys.readouterr() == ("", "")
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"not json")))
    assert cli.main(["hook", "claude-code"]) == 2
    assert capsys.readouterr().err.startswith("ASENT CAVR blocked")


# --- asent init ----------------------------------------------------------------------------------------------------

def test_init_also_writes_the_hook(tmp_path, capsys):
    (tmp_path / "requirements.txt").write_text("pypdf==6.21.4\n")
    assert cli.main(["init", "--repository", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert ".asent/config.json" in out and ".claude/hooks/asent-check.sh: written" in out
    assert (tmp_path / ".claude/hooks/asent-check.sh").exists()


def test_init_merges_with_existing_claude_settings(tmp_path, capsys):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude/settings.json").write_text(json.dumps({"permissions": {"allow": ["Bash(ls:*)"]}}))
    assert cli.main(["init", "--repository", str(tmp_path), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["starter"] is True and report["agent_hook"]["settings_changed"] is True
    settings = json.loads((tmp_path / ".claude/settings.json").read_text())
    assert settings["permissions"] == {"allow": ["Bash(ls:*)"]} and settings["hooks"]["PreToolUse"][0]["hooks"] == [HANDLER]


def test_init_no_agent_hook(tmp_path, capsys):
    assert cli.main(["init", "--repository", str(tmp_path), "--no-agent-hook", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["agent_hook"] is None
    assert not (tmp_path / ".claude" / "hooks").exists()
    assert "hooks" not in json.loads((tmp_path / ".claude/settings.json").read_text())  # only the MCP server's approval


def test_init_reports_a_hook_that_cannot_be_installed(tmp_path, capsys):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude/settings.json").write_text("[]")
    assert cli.main(["init", "--repository", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert ".asent/config.json" in captured.out  # the starter itself was written
    assert "Claude Code hook was not installed" in captured.err and "asent hook install claude-code" in captured.err
    assert (tmp_path / ".claude/settings.json").read_text() == "[]"


# --- end to end: the committed script runs the real CLI -------------------------------------------------------------

@pytest.fixture
def asent_bin(tmp_path):
    """An `asent` that runs this checkout's CLI with this interpreter, with its data in tmp_path."""
    wrapper = tmp_path / "bin" / "asent"
    wrapper.parent.mkdir()
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m backend.cli "$@"\n')
    wrapper.chmod(0o755)
    return wrapper


def run_hook(script, command, cwd, asent_bin, tmp_path):
    env = {"PATH": f"{asent_bin.parent}:/usr/bin:/bin", "PYTHONPATH": str(REPO), "HOME": str(tmp_path),
           "ASENT_DATA": str(tmp_path / "asent-data"), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run([shutil.which("sh"), str(script)], input=payload(command, cwd), capture_output=True,
                          text=True, env=env, cwd=cwd, timeout=120)


def test_the_committed_script_runs_asent_and_blocks_from_the_base_policy(tmp_path, asent_bin):
    origin = GateRepo(tmp_path / "origin")
    assert cli.main(["hook", "install", "claude-code", "--repository", str(origin.root)]) == 0
    origin.commit(cavr_files(), "asent")
    clone = tmp_path / "work"
    git(tmp_path, "clone", "-q", str(origin.root), str(clone))
    script = clone / ".claude/hooks/asent-check.sh"
    blocked = run_hook(script, "cd app && pip install left-pad==1.0 && pytest", clone, asent_bin, tmp_path)
    assert blocked.returncode == 2 and blocked.stdout == ""
    assert blocked.stderr.startswith("ASENT CAVR blocked this command")
    assert ": BLOCK (gate / NOT_ON_ALLOWLIST)" in blocked.stderr
    assert "Policy: .asent/ of refs/remotes/origin/main (origin/HEAD)" in blocked.stderr
    passed = run_hook(script, "git status && pytest -q", clone, asent_bin, tmp_path)
    assert (passed.returncode, passed.stdout, passed.stderr) == (0, "", "")
