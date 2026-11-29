"""Commit 3 of the agent-hook plan: the hook in `.claude/settings.json` and `.claude/hooks/asent-check.sh`.

`agent_hook_install.install / uninstall` must keep every other setting, be idempotent, refuse unsafe states before
writing anything, and show the diff. The script is run with `sh`, as Claude Code runs it, with a PATH that holds
no asent (fail-closed: an install is blocked with the install instructions) or a stand-in asent.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from backend.cavr import agent_hook_install as hooks
from backend.cavr.agent_hook_install import HANDLER, HookInstallError, install, script_text, uninstall
from gate_support import GateRepo, cavr_files, git

REPO = Path(__file__).resolve().parents[1]

INSTALL_HINT = "pipx install git+https://github.com/SheharyarAli-Dev/Working-POC"


def settings(root) -> dict:
    return json.loads((root / ".claude" / "settings.json").read_text())


def write_settings(root, value):
    (root / ".claude").mkdir(parents=True, exist_ok=True)
    text = value if isinstance(value, str) else json.dumps(value, indent=2)
    (root / ".claude" / "settings.json").write_text(text)
    return text


OTHER = {
    "permissions": {"allow": ["Bash(pytest:*)"], "deny": ["Read(./.env)"]},
    "env": {"FOO": "1"},
    "hooks": {
        "PostToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "ruff format"}]}],
        "PreToolUse": [{"matcher": "Edit|Write", "hooks": [{"type": "command", "command": "./guard.sh"}]},
                       {"matcher": "Bash", "hooks": [{"type": "command", "command": "./audit.sh", "timeout": 5}]}],
    },
}


# --- install ------------------------------------------------------------------------------------------------------

def test_install_in_a_fresh_project(tmp_path):
    result = install(tmp_path)
    assert settings(tmp_path) == {"hooks": {"PreToolUse": [{"matcher": "Bash|Monitor", "hooks": [HANDLER]}]}}
    # Shell form (no `args`): every Claude Code version runs it with `sh -c`, and the docs' quoting for a placeholder.
    assert HANDLER == {"type": "command", "command": 'sh "${CLAUDE_PROJECT_DIR}/.claude/hooks/asent-check.sh"',
                       "timeout": 300, "onFailure": "block", "statusMessage": "ASENT CAVR: checking package installs"}
    script = tmp_path / ".claude" / "hooks" / "asent-check.sh"
    assert script.read_text() == script_text() and script.stat().st_mode & stat.S_IXUSR
    assert result["settings_changed"] and result["script_change"] == "write"
    assert result["diff"].startswith("--- a/.claude/settings.json\n+++ b/.claude/settings.json\n")


def test_install_keeps_every_other_setting_and_adds_its_own_group(tmp_path):
    write_settings(tmp_path, OTHER)
    install(tmp_path)
    new = settings(tmp_path)
    assert {key: new[key] for key in ("permissions", "env")} == {key: OTHER[key] for key in ("permissions", "env")}
    assert new["hooks"]["PostToolUse"] == OTHER["hooks"]["PostToolUse"]
    edit, bash, ours = new["hooks"]["PreToolUse"]
    assert [edit, bash] == OTHER["hooks"]["PreToolUse"]
    assert ours == {"matcher": "Bash|Monitor", "hooks": [HANDLER]}


def test_the_matcher_covers_every_tool_whose_input_the_hook_rewrites():
    from backend.cavr.agent_hook import REWRITE_TOOLS
    assert set(hooks.MATCHER.split("|")) >= REWRITE_TOOLS


def test_install_twice_changes_nothing(tmp_path):
    write_settings(tmp_path, OTHER)
    install(tmp_path)
    before = (tmp_path / ".claude" / "settings.json").read_text()
    again = install(tmp_path)
    assert (again["settings_changed"], again["diff"], again["script_change"]) == (False, "", "unchanged")
    assert (tmp_path / ".claude" / "settings.json").read_text() == before


def test_an_outdated_or_duplicated_handler_of_ours_is_replaced_by_one(tmp_path):
    old = {**HANDLER, "timeout": 60}
    del old["onFailure"]
    write_settings(tmp_path, {"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [old, {"type": "command", "command": "./audit.sh"}]},
        {"matcher": "*", "hooks": [{"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/asent-check.sh'}]}]}})
    install(tmp_path)
    groups = settings(tmp_path)["hooks"]["PreToolUse"]
    assert groups == [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./audit.sh"}]},
                      {"matcher": "Bash|Monitor", "hooks": [HANDLER]}]


def test_the_first_version_s_exec_form_handler_is_migrated(tmp_path):
    first = {"type": "command", "command": "sh", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/asent-check.sh"],
             "timeout": 300, "onFailure": "block"}
    write_settings(tmp_path, {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [first]}]}})
    install(tmp_path)
    assert settings(tmp_path)["hooks"]["PreToolUse"] == [{"matcher": "Bash|Monitor", "hooks": [HANDLER]}]


def test_non_ascii_settings_are_kept_as_written(tmp_path):
    write_settings(tmp_path, json.dumps({"env": {"GREETING": "سلام"}}, indent=2, ensure_ascii=False))
    result = install(tmp_path)
    assert "سلام" in (tmp_path / ".claude" / "settings.json").read_text() and "\\u" not in result["diff"]


def test_dry_run_writes_nothing(tmp_path):
    text = write_settings(tmp_path, OTHER)
    result = install(tmp_path, dry_run=True)
    added = [line for line in result["diff"].splitlines() if line.startswith("+") and not line.startswith("+++")]
    assert result["settings_changed"] and any('"onFailure": "block"' in line for line in added)
    assert (tmp_path / ".claude" / "settings.json").read_text() == text
    assert not (tmp_path / ".claude" / "hooks").exists()


@pytest.mark.parametrize("content, words", [
    ("{not json", "not valid JSON"),
    ("[]", "not a JSON object"),
    ('{"hooks": []}', '"hooks"'),
    ('{"hooks": {"PreToolUse": {}}}', '"hooks.PreToolUse"'),
    ('{"hooks": {"PreToolUse": [{"matcher": "Bash"}]}}', '"hooks.PreToolUse"'),
])
def test_unusable_settings_are_refused_and_nothing_is_written(tmp_path, content, words):
    write_settings(tmp_path, content)
    with pytest.raises(HookInstallError, match=words):
        install(tmp_path)
    assert (tmp_path / ".claude" / "settings.json").read_text() == content
    assert not (tmp_path / ".claude" / "hooks").exists()


def test_a_symlinked_claude_directory_is_refused(tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    os.symlink(elsewhere, project / ".claude")
    with pytest.raises(HookInstallError, match="symlink"):
        install(project)
    assert list(elsewhere.iterdir()) == []


def test_a_foreign_file_at_the_script_path_is_refused(tmp_path):
    script = tmp_path / ".claude" / "hooks" / "asent-check.sh"
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\necho mine\n")
    with pytest.raises(HookInstallError, match="not written by asent"):
        install(tmp_path)
    assert script.read_text() == "#!/bin/sh\necho mine\n" and not (tmp_path / ".claude" / "settings.json").exists()


def test_an_older_script_of_ours_is_updated(tmp_path, monkeypatch):
    install(tmp_path)
    script = tmp_path / ".claude" / "hooks" / "asent-check.sh"
    older = script_text().replace("asent-check-version:", "asent-check-version: 0 was")
    script.write_text(older)
    monkeypatch.setattr(hooks, "SHIPPED", frozenset({hashlib.sha256(older.encode()).hexdigest()}))
    assert install(tmp_path)["script_change"] == "write" and script.read_text() == script_text()


def test_every_released_version_of_the_script_is_listed():
    """The versions on the remote base branch: their SHA-256 must be in SHIPPED (or be today's)."""
    path = "backend/cavr/hook_assets/asent-check.sh"
    log = subprocess.run(["git", "log", "--format=%H", "origin/master", "--", path], cwd=REPO, capture_output=True, text=True)
    commits = log.stdout.split()
    if log.returncode or not commits:
        pytest.skip("no origin/master here")
    for commit in commits:
        data = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=REPO, capture_output=True, check=True).stdout
        assert data == script_text().encode() or hashlib.sha256(data).hexdigest() in hooks.SHIPPED, commit


@pytest.mark.parametrize("edit", [lambda text: text + "# my change\n", lambda text: text.replace("exit 2", "exit 0")])
def test_a_script_a_person_edited_is_never_overwritten(tmp_path, edit):
    install(tmp_path)
    script = tmp_path / ".claude" / "hooks" / "asent-check.sh"
    script.write_text(edit(script_text()))
    with pytest.raises(HookInstallError, match="was changed"):
        install(tmp_path)
    assert script.read_text() == edit(script_text())


@pytest.mark.parametrize("ending", ["\r\n", "\r"])
def test_a_script_with_other_line_endings_is_not_the_same_script(tmp_path, ending):
    """With CR only, sh reads one comment and lets every command through; with CRLF, sh stops on every line."""
    install(tmp_path)
    script = tmp_path / ".claude" / "hooks" / "asent-check.sh"
    script.write_bytes(script_text().replace("\n", ending).encode())
    assert install(tmp_path)["script_change"] == "write" and script.read_bytes() == script_text().encode()


def test_settings_that_are_not_utf8_or_cannot_be_written_are_refused(tmp_path):
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    for data in (b'{"x": "\xff"}', b'{"x": "\\ud800"}', b"[" * 100_000):
        path.write_bytes(data)
        with pytest.raises(HookInstallError):
            install(tmp_path)
        assert path.read_bytes() == data and [p.name for p in path.parent.iterdir()] == ["settings.json"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_settings_keep_their_mode_and_line_endings(tmp_path, monkeypatch):
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    path.write_bytes(b'{\r\n  "model": "x"\r\n}\r\n')
    path.chmod(0o600)
    modes, real = [], os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (modes.append(os.stat(a).st_mode & 0o777), real(a, b)))
    old = os.umask(0)
    try:
        install(tmp_path)
    finally:
        os.umask(old)
    assert modes[0] == 0o600 and path.stat().st_mode & 0o777 == 0o600
    assert b"\r\n" in path.read_bytes() and b"\n" not in path.read_bytes().replace(b"\r\n", b"")


# --- uninstall ----------------------------------------------------------------------------------------------------

def test_uninstall_restores_the_settings_it_found(tmp_path):
    write_settings(tmp_path, OTHER)
    install(tmp_path)
    result = uninstall(tmp_path)
    assert settings(tmp_path) == OTHER
    assert result["script_change"] == "remove" and not (tmp_path / ".claude" / "hooks").exists()


def test_uninstall_of_a_fresh_install_leaves_an_empty_object(tmp_path):
    install(tmp_path)
    uninstall(tmp_path)
    assert settings(tmp_path) == {}


def test_uninstall_keeps_a_modified_script(tmp_path):
    install(tmp_path)
    script = tmp_path / ".claude" / "hooks" / "asent-check.sh"
    script.write_text(script.read_text() + "# my change\n")
    assert uninstall(tmp_path)["script_change"] == "kept-modified" and script.exists()


def test_uninstall_with_nothing_installed_changes_nothing(tmp_path):
    text = write_settings(tmp_path, OTHER)
    result = uninstall(tmp_path)
    assert (result["settings_changed"], result["script_change"]) == (False, "absent")
    assert (tmp_path / ".claude" / "settings.json").read_text() == text
    assert uninstall(tmp_path / ".claude")["settings_changed"] is False  # a directory without settings


def test_uninstall_refuses_unusable_settings(tmp_path):
    write_settings(tmp_path, "{broken")
    with pytest.raises(HookInstallError):
        uninstall(tmp_path)


# --- the script, run with sh ----------------------------------------------------------------------------------------

def payload(command, cwd="/project"):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": cwd,
                       "tool_input": {"command": command, "description": "x"}})


@pytest.fixture
def bare_path(tmp_path):
    """A PATH with only the tools the script needs: no asent, no python."""
    directory = tmp_path / "bare-bin"
    directory.mkdir()
    for tool in ("sh", "cat", "mktemp", "head", "grep", "tr", "rm", "sed"):
        os.symlink(shutil.which(tool), directory / tool)
    return directory


def run_script(script, stdin, path, env=None):
    environment = {"PATH": str(path), "HOME": "/nonexistent", **(env or {})}
    return subprocess.run([shutil.which("sh"), str(script)], input=stdin, capture_output=True, text=True,
                          env=environment, timeout=60)


def fake_asent(directory, body):
    asent = directory / "asent"
    asent.write_text("#!/bin/sh\n" + body)
    asent.chmod(0o755)
    return asent


@pytest.mark.parametrize("command", ["pip install pypdf==6.21.4", "cd app && python -m pip install x==1",
                                     "uv add requests", "p''ip install x==1", "poetry add x"])
def test_without_asent_an_install_is_blocked_with_the_install_instructions(tmp_path, bare_path, command):
    install(tmp_path)
    result = run_script(tmp_path / ".claude/hooks/asent-check.sh", payload(command), bare_path)
    assert result.returncode == 2 and result.stdout == ""
    assert "the asent command is not installed" in result.stderr and INSTALL_HINT in result.stderr


@pytest.mark.parametrize("command", ["ls -la", "pytest -q", "git status"])
def test_without_asent_other_commands_pass(tmp_path, bare_path, command):
    install(tmp_path)
    result = run_script(tmp_path / ".claude/hooks/asent-check.sh", payload(command), bare_path)
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


def test_asent_answers_are_passed_through(tmp_path, bare_path):
    install(tmp_path)
    script = tmp_path / ".claude/hooks/asent-check.sh"
    answer = '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask"}}'
    fake_asent(bare_path, f"cat >/dev/null\necho '{answer}'\nexit 0\n")
    allowed = run_script(script, payload("pip install x==1"), bare_path)
    assert (allowed.returncode, allowed.stdout.strip()) == (0, answer)
    fake_asent(bare_path, "cat >/dev/null\necho 'ASENT CAVR blocked this command (fail-closed); nothing was installed.' >&2\n"
                          "echo '- x==1: REJECTED' >&2\nexit 2\n")
    blocked = run_script(script, payload("pip install x==1"), bare_path)
    assert blocked.returncode == 2 and blocked.stderr.startswith("ASENT CAVR blocked") and "- x==1: REJECTED" in blocked.stderr


@pytest.mark.parametrize("command", ["cd app\npip install evil==1", "ls\tpip install evil==1", "ls\r\npip install x",
                                     "C:\\venv\\Scripts\\pip.exe install x", "pi\\p install x", 'p""ip install x',
                                     "python -mpip install x"])
def test_without_asent_installs_on_a_new_line_after_a_tab_or_in_a_windows_path_are_blocked(tmp_path, bare_path, command):
    install(tmp_path)
    result = run_script(tmp_path / ".claude/hooks/asent-check.sh", payload(command), bare_path)
    assert result.returncode == 2 and INSTALL_HINT in result.stderr, (command, result.stderr)


def test_a_real_block_is_passed_through_after_a_warning_line(tmp_path, bare_path):
    install(tmp_path)
    fake_asent(bare_path, "cat >/dev/null\necho 'SyntaxWarning: invalid escape sequence' >&2\n"
                          "echo 'ASENT CAVR blocked this command (fail-closed); nothing was installed.' >&2\n"
                          "echo '- x==1: REJECTED (advisories / KNOWN_VULNERABILITY)' >&2\nexit 2\n")
    result = run_script(tmp_path / ".claude/hooks/asent-check.sh", payload("ls"), bare_path)
    assert result.returncode == 2 and "REJECTED (advisories / KNOWN_VULNERABILITY)" in result.stderr
    assert INSTALL_HINT not in result.stderr  # the real answer, not the fallback


def test_asent_receives_the_hook_input_unchanged(tmp_path, bare_path):
    install(tmp_path)
    seen = tmp_path / "seen.json"
    fake_asent(bare_path, f'cat > "{seen}"\n[ "$1 $2" = "hook claude-code" ] || exit 9\nexit 0\n')
    stdin = payload("pip install 'a b'==1 \"x\\\\y\"")
    assert run_script(tmp_path / ".claude/hooks/asent-check.sh", stdin, bare_path).returncode == 0
    assert seen.read_text() == stdin


@pytest.mark.parametrize("body, words", [
    ("cat >/dev/null\necho 'usage: asent [-h]' >&2\necho \"asent: error: invalid choice: 'hook'\" >&2\nexit 2\n",
     "failed (exit 2: usage: asent"),
    ("cat >/dev/null\necho 'Traceback (most recent call last):' >&2\nexit 1\n", "failed (exit 1: Traceback"),
    ("cat >/dev/null\nexit 139\n", "failed (exit 139"),
])
def test_asent_failing_to_start_blocks_installs_only(tmp_path, bare_path, body, words):
    install(tmp_path)
    script = tmp_path / ".claude/hooks/asent-check.sh"
    fake_asent(bare_path, body)
    blocked = run_script(script, payload("pip install x==1"), bare_path)
    assert blocked.returncode == 2 and words in blocked.stderr and INSTALL_HINT in blocked.stderr
    assert run_script(script, payload("ls"), bare_path).returncode == 0


def test_asent_bin_names_the_executable(tmp_path, bare_path):
    install(tmp_path)
    elsewhere = tmp_path / "tools"
    elsewhere.mkdir()
    asent = fake_asent(elsewhere, "cat >/dev/null\necho 'ASENT CAVR blocked' >&2\nexit 2\n")
    result = run_script(tmp_path / ".claude/hooks/asent-check.sh", payload("ls"), bare_path, env={"ASENT_BIN": str(asent)})
    assert result.returncode == 2 and "ASENT CAVR blocked" in result.stderr


def test_a_fresh_clone_with_the_committed_files_blocks_installs_without_asent(tmp_path, bare_path):
    origin = GateRepo(tmp_path / "origin")
    install(origin.root)
    origin.commit(cavr_files(), "asent: .asent/ and the Claude Code hook")
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", str(origin.root), str(clone))
    assert settings(clone)["hooks"]["PreToolUse"] == [{"matcher": "Bash|Monitor", "hooks": [HANDLER]}]
    script = clone / ".claude" / "hooks" / "asent-check.sh"
    blocked = run_script(script, payload("pip install pypdf==6.21.4", cwd=str(clone)), bare_path)
    assert blocked.returncode == 2 and INSTALL_HINT in blocked.stderr
    assert run_script(script, payload("pytest -q", cwd=str(clone)), bare_path).returncode == 0


def test_the_script_is_posix_sh():
    if shutil.which("dash") is None:
        pytest.skip("dash is not installed")
    assert subprocess.run(["dash", "-n", str(hooks.TEMPLATE)], capture_output=True).returncode == 0


@pytest.mark.parametrize("name", ["pip", "pip3", "pip3.13t", "pipx", "uv", "uvx", "poetry", "pipenv", "pdm", "conda", "mamba", "micromamba", "easy_install",
                                  "pip-sync", "pip-review", "rye", "hatch", "pixi", "piptools"])
@pytest.mark.parametrize("form", ["{} install x", "python -m{} install x", "python -Im{} install x", "env -S '{} install x'", "x && /usr/bin/{} y", "{}.exe install x"])
def test_the_script_and_the_parser_know_the_same_installers(tmp_path, name, form):
    from backend.cavr.agent_command import mentions_installer
    command = form.format(name)
    assert mentions_installer(command)
    script = tmp_path / "asent-check.sh"
    script.write_text(script_text())
    done = subprocess.run(["sh", str(script)], input=json.dumps({"tool_input": {"command": command}}), capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin", "ASENT_BIN": "no-such-asent"})
    assert done.returncode == 2 and "fail-closed" in done.stderr
