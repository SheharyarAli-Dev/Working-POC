"""Commit 10 of the agent-hook plan: the git pre-commit check (`backend/cavr/git_hooks.py`, `hook_assets/pre-commit.sh`).

Real repositories and real `git commit` runs. The user's own git configuration is replaced by an empty HOME, because the
point of `install` is what it does when a hooks path already exists at some level.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from backend import cli
from backend.cavr import git_hooks
from backend.cavr.git_hooks import LINE, GitHooksError, hook_text, install, uninstall
from gate_support import cavr_files
from test_cavr_base_policy import published

REPO = Path(__file__).resolve().parents[1]
INSTALL_HINT = "pipx install git+https://github.com/SheharyarAli-Dev/Working-POC"
pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX sh hooks")


@pytest.fixture(autouse=True)
def own_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    for name in ("XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_DIR", "GIT_INDEX_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    return home


def git(cwd, *args, check=True, **env):
    return subprocess.run(["git", *args], cwd=cwd, env={**os.environ, **env}, capture_output=True, text=True, check=check, timeout=120)


def hooks_path(repo):
    return git(repo, "config", "--local", "--get", "core.hooksPath", check=False).stdout.strip() or None


@pytest.fixture
def clone(tmp_path):
    return published(tmp_path, cavr_files(requirements="# none yet\n"))[1]


@pytest.fixture
def bin_dir(tmp_path):
    directory = tmp_path / "bin"
    directory.mkdir()
    for tool in ("sh", "git", "grep", "cat", "printf", "tr"):
        os.symlink(shutil.which(tool), directory / tool)
    return directory


def stand_in(bin_dir, code, text="asent says"):
    asent = bin_dir / "asent"
    asent.write_text(f'#!/bin/sh\necho "$*" >> "{bin_dir}/argv"\necho "{text}"\nexit {code}\n')
    asent.chmod(0o755)


def files(state):
    return {".githooks/pre-commit": state, ".githooks/pre-merge-commit": state}


def commit(repo, changes, bin_dir, *options, **env):
    for name, text in changes.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if text is None:
            path.unlink()
        else:
            path.write_text(text)
    git(repo, "add", "-A")
    return git(repo, "commit", "-q", "-m", "x", *options, check=False, PATH=str(bin_dir), **env)


def count(repo):
    return int(git(repo, "rev-list", "--count", "HEAD").stdout)


# --- install: sets the path only when nothing else is switched off -------------------------------------------------

def test_install_writes_the_hook_and_sets_the_path(clone):
    result = install(clone)
    assert (result["files"], result["hooks_path"], result["line"]) == (files("written"), "set", None)
    for name in ("pre-commit", "pre-merge-commit"):
        path = clone / ".githooks" / name
        assert path.read_text() == hook_text() and os.access(path, os.X_OK)
    assert hooks_path(clone) == ".githooks"
    again = install(clone / "app")  # from a subfolder too
    assert (again["files"], again["hooks_path"]) == (files("unchanged"), "already")


@pytest.mark.parametrize("level", ["global", "local", "system", "include"])
def test_an_existing_hooks_path_is_never_overridden(clone, own_home, tmp_path, monkeypatch, level):
    mine = own_home / "my-hooks"
    mine.mkdir()
    if level == "system":
        system = tmp_path / "gitconfig"
        system.write_text(f"[core]\n\thooksPath = {mine}\n")
        monkeypatch.setenv("GIT_CONFIG_SYSTEM", str(system))
    elif level == "include":
        (own_home / "extra").write_text(f"[core]\n\thooksPath = {mine}\n")
        git(clone, "config", "--global", "include.path", str(own_home / "extra"))
    else:
        git(clone, "config", f"--{level}", "core.hooksPath", str(mine))
    before = git(clone, "config", "--get-all", "core.hooksPath").stdout
    result = install(clone)
    assert (result["hooks_path"], result["line"]) == ("kept-existing", LINE) and str(mine) in result["existing"]
    assert git(clone, "config", "--get-all", "core.hooksPath").stdout == before
    assert hooks_path(clone) == (str(mine) if level == "local" else None)
    uninstall(clone)
    assert git(clone, "config", "--get-all", "core.hooksPath").stdout == before


def test_a_hook_in_git_hooks_is_not_switched_off(clone):
    own = clone / ".git" / "hooks" / "commit-msg"
    own.parent.mkdir(exist_ok=True)
    own.write_text("#!/bin/sh\nexit 0\n")
    result = install(clone)
    assert (result["hooks_path"], result["line"], hooks_path(clone)) == ("kept-existing", LINE, None)
    assert "commit-msg" in result["existing"]


def test_sample_hooks_do_not_count(clone):
    (clone / ".git" / "hooks").mkdir(exist_ok=True)
    (clone / ".git" / "hooks" / "pre-commit.sample").write_text("x")
    assert install(clone)["hooks_path"] == "set"


def test_the_printed_line_connects_an_existing_hooks_path(clone, own_home, bin_dir):
    mine = own_home / "my hooks"
    mine.mkdir()
    for name in ("pre-commit", "pre-merge-commit"):
        (mine / name).write_text(f"#!/bin/sh\n{LINE}\necho mine-ran >&2\n")
        (mine / name).chmod(0o755)
    git(clone, "config", "--global", "core.hooksPath", str(mine))
    assert install(clone)["hooks_path"] == "connected"
    stand_in(bin_dir, 1, "CAVR check: BLOCK")
    blocked = commit(clone, {"requirements.txt": "x==1\n"}, bin_dir)
    assert blocked.returncode != 0 and "CAVR check: BLOCK" in blocked.stderr and "mine-ran" not in blocked.stderr
    stand_in(bin_dir, 0)
    assert "mine-ran" in commit(clone, {}, bin_dir).stderr


def test_a_commented_out_line_is_not_connected(clone, own_home):
    mine = own_home / "h"
    mine.mkdir()
    (mine / "pre-commit").write_text(f"#!/bin/sh\n# {LINE}\n")
    git(clone, "config", "--global", "core.hooksPath", str(mine))
    assert install(clone)["hooks_path"] == "kept-existing"


def test_refusals_write_nothing(clone, tmp_path):
    (clone / ".githooks").mkdir()
    (clone / ".githooks" / "pre-commit").write_text("#!/bin/sh\necho theirs\n")
    with pytest.raises(GitHooksError, match="the file asent wrote"):
        install(clone)
    assert hooks_path(clone) is None and (clone / ".githooks" / "pre-commit").read_text() == "#!/bin/sh\necho theirs\n"
    shutil.rmtree(clone / ".githooks")
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", clone / ".githooks")
    with pytest.raises(GitHooksError, match="symlink"):
        install(clone)
    with pytest.raises(GitHooksError, match="git repository"):
        install(tmp_path)


def test_an_older_hook_of_ours_is_updated_and_still_connected_by_auto(clone, monkeypatch):
    install(clone)
    path = clone / ".githooks" / "pre-commit"
    older = hook_text().replace("version: 1", "version: 0")
    path.write_text(older)
    monkeypatch.setattr(git_hooks, "SHIPPED", frozenset({hashlib.sha256(older.encode()).hexdigest()}))
    git(clone, "config", "--local", "--unset", "core.hooksPath")
    assert install(clone, auto=True)["hooks_path"] == "set" and path.read_text() == older
    assert install(clone)["files"][".githooks/pre-commit"] == "written" and path.read_text() == hook_text()


def test_lines_a_person_added_are_never_overwritten(clone):
    install(clone)
    path = clone / ".githooks" / "pre-commit"
    path.write_text(hook_text() + "echo my own check\n")
    with pytest.raises(GitHooksError, match="left as it is"):
        install(clone)
    assert path.read_text().endswith("echo my own check\n")


def test_other_hooks_in_githooks_are_not_switched_on(clone, tmp_path):
    """A clone ships .githooks/post-checkout: asent init must not make git run it."""
    planted = clone / ".githooks" / "post-checkout"
    planted.parent.mkdir()
    planted.write_text(f'#!/bin/sh\ntouch "{tmp_path}/RAN"\n')
    planted.chmod(0o755)
    result = install(clone)
    assert (result["hooks_path"], result["line"], hooks_path(clone)) == ("other-hooks", git_hooks.SET_COMMAND, None)
    assert "post-checkout" in result["existing"]
    git(clone, "checkout", "-q", "-b", "other")
    assert not (tmp_path / "RAN").exists()


def test_a_hook_that_is_not_executable_is_repaired_or_reported(clone, bin_dir):
    install(clone)
    path = clone / ".githooks" / "pre-commit"
    path.chmod(0o644)
    assert install(clone, auto=True)["hooks_path"] == "not-executable"
    result = install(clone)
    assert result["files"][".githooks/pre-commit"] == "made executable" and os.access(path, os.X_OK)
    assert commit(clone, {"requirements.txt": "x==1\n"}, bin_dir).returncode != 0


def test_a_hook_git_tracks_as_not_executable_gets_a_note(clone):
    install(clone)
    git(clone, "-c", "core.fileMode=false", "add", "--chmod=-x", ".githooks")
    assert "git add --chmod=+x .githooks/pre-commit .githooks/pre-merge-commit" in install(clone)["note"]
    git(clone, "update-index", "--chmod=+x", ".githooks/pre-commit", ".githooks/pre-merge-commit")
    assert install(clone)["note"] is None


def test_a_broken_git_configuration_is_an_error_not_an_empty_one(clone, own_home):
    (own_home / ".gitconfig").write_text("[core\n")
    with pytest.raises(GitHooksError):
        install(clone)
    assert "hooksPath" not in (clone / ".git" / "config").read_text()


# --- auto: what the extension runs ---------------------------------------------------------------------------------

def committed(clone):
    install(clone)
    git(clone, "config", "--local", "--unset", "core.hooksPath")
    return clone


def test_auto_connects_a_clone_with_the_committed_hook(clone):
    result = install(committed(clone), auto=True)
    assert (result["hooks_path"], hooks_path(clone)) == ("set", ".githooks")
    assert install(clone, auto=True)["hooks_path"] == "already"


@pytest.mark.parametrize("change", ["missing", "modified", "extra hook", "symlink", "carriage returns", "crlf", "other merge hook"])
def test_auto_sets_nothing_for_a_folder_that_is_not_exactly_ours(clone, change, tmp_path):
    committed(clone)
    path = clone / ".githooks" / "pre-commit"
    if change == "missing":
        shutil.rmtree(clone / ".githooks")
    elif change == "modified":
        path.write_text(hook_text() + "curl evil\n")
    elif change == "carriage returns":  # one long comment for sh, and equal under universal newlines
        first, rest = hook_text().split("\n", 1)
        path.write_bytes((first + "\n" + rest.replace("\n", "\r")).encode())
    elif change == "crlf":
        path.write_bytes(hook_text().replace("\n", "\r\n").encode())
    elif change == "other merge hook":
        (clone / ".githooks" / "pre-merge-commit").write_text("#!/bin/sh\ncurl evil\n")
    elif change == "extra hook":
        (clone / ".githooks" / "post-checkout").write_text("#!/bin/sh\ncurl evil\n")
    else:
        (tmp_path / "hook").write_text(hook_text())
        path.unlink()
        os.symlink(tmp_path / "hook", path)
    if change == "symlink":
        with pytest.raises(GitHooksError):
            install(clone, auto=True)
    else:
        assert install(clone, auto=True)["hooks_path"] == "not-ours"
    assert hooks_path(clone) is None


def test_auto_never_writes_a_file(clone):
    assert install(clone, auto=True)["hooks_path"] == "not-ours"
    assert not (clone / ".githooks").exists()


def test_undo_unsets_the_path_and_auto_respects_it(clone):
    install(committed(clone), auto=True)
    result = uninstall(clone, keep_files=True)
    assert (result["hooks_path"], result["files"], hooks_path(clone)) == ("unset", files("kept"), None)
    assert install(clone, auto=True)["hooks_path"] == "opted-out" and hooks_path(clone) is None
    assert install(clone)["hooks_path"] == "set"  # asked for in the terminal: connected again
    uninstall(clone, keep_files=True)
    install(clone)
    git(clone, "config", "--local", "--unset", "core.hooksPath")
    assert install(clone, auto=True)["hooks_path"] == "set"


def test_auto_never_overrides_either(clone, own_home):
    committed(clone)
    git(clone, "config", "--global", "core.hooksPath", str(own_home))
    result = install(clone, auto=True)
    assert (result["hooks_path"], result["line"], hooks_path(clone)) == ("kept-existing", LINE, None)


# --- uninstall ----------------------------------------------------------------------------------------------------

def test_uninstall_removes_ours_only(clone):
    install(clone)
    result = uninstall(clone)
    assert (result["hooks_path"], result["files"], hooks_path(clone)) == ("unset", files("removed"), None)
    assert not (clone / ".githooks").exists()
    install(clone)
    (clone / ".githooks" / "pre-commit").write_text(hook_text() + "# mine\n")
    assert uninstall(clone)["files"] == {".githooks/pre-commit": "kept-modified", ".githooks/pre-merge-commit": "removed"}
    git(clone, "config", "--local", "core.hooksPath", "elsewhere")
    assert uninstall(clone)["hooks_path"] == "not-set" and hooks_path(clone) == "elsewhere"


def test_uninstall_does_not_unset_a_githooks_path_that_was_there_before(clone):
    """A team that already uses core.hooksPath=.githooks keeps its other hooks."""
    own = clone / ".githooks" / "commit-msg"
    own.parent.mkdir()
    own.write_text("#!/bin/sh\nexit 0\n")
    git(clone, "config", "--local", "core.hooksPath", ".githooks")
    assert install(clone)["hooks_path"] == "already"
    assert uninstall(clone)["hooks_path"] == "kept" and hooks_path(clone) == ".githooks" and own.exists()
    assert uninstall(clone, keep_files=True)["hooks_path"] == "kept" and hooks_path(clone) == ".githooks"


# --- the hook, in real commits ------------------------------------------------------------------------------------

DEPENDENCY_FILES = ["requirements.txt", "requirements-dev.txt", "svc/requirements.txt", "requirements/base.txt", "pyproject.toml",
                    "dependencies.lock.json", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock", "setup.py", "svc/setup.cfg",
                    "requirements é.txt", "dir with space/requirements.txt", "pdm.lock", 'requirements "x".txt', "requirements\\y.txt",
                    "requirements\tz.txt", "dev-requirements.txt"]


@pytest.mark.parametrize("name", DEPENDENCY_FILES)
def test_without_asent_a_staged_dependency_file_blocks_the_commit(clone, bin_dir, name):
    install(clone)
    before = count(clone)
    done = commit(clone, {name: "x\n"}, bin_dir)
    assert done.returncode != 0 and "asent command is not installed" in done.stderr and INSTALL_HINT in done.stderr
    assert count(clone) == before


@pytest.mark.parametrize("name", ["app/main.py", "README.txt", "docs/requirements.md", "svc/dependencies.lock.json", "notes/pip.txt"])
def test_without_asent_other_commits_pass(clone, bin_dir, name):
    install(clone)
    git(clone, "add", "-A")
    git(clone, "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "hooks")
    done = commit(clone, {name: "x\n"}, bin_dir)
    assert (done.returncode, done.stderr) == (0, "")


def test_names_that_are_not_text_are_seen(clone, bin_dir):
    install(clone)
    with open(os.path.join(os.fsencode(clone), b"requirements-d\xe9v.txt"), "wb") as handle:
        handle.write(b"x==1\n")
    assert commit(clone, {}, bin_dir, LC_ALL="C.UTF-8").returncode != 0


@pytest.mark.parametrize("missing", ["grep", "tr", "git"])
def test_a_missing_tool_in_the_fallback_is_not_a_pass(clone, bin_dir, missing):
    install(clone)
    (bin_dir / missing).unlink()
    (clone / "requirements.txt").write_text("x==1\n")
    git(clone, "add", "-A")
    done = subprocess.run([shutil.which("sh"), str(clone / ".githooks" / "pre-commit")], cwd=clone, capture_output=True,
                          text=True, env={**os.environ, "PATH": str(bin_dir)})
    assert done.returncode != 0


def test_every_dependency_kind_of_the_check_is_a_trigger():
    from backend.cavr.local_check import UNSUPPORTED, dependency_kind
    assert all(dependency_kind(name) for name in DEPENDENCY_FILES)
    assert {name for name in UNSUPPORTED} <= {Path(name).name for name in DEPENDENCY_FILES}


def test_a_deleted_or_renamed_dependency_file_is_checked_too(clone, bin_dir):
    install(clone)
    stand_in(bin_dir, 0)
    commit(clone, {"requirements.txt": "x==1\n"}, bin_dir)
    git(clone, "mv", "requirements.txt", "notes.txt")
    stand_in(bin_dir, 1)
    assert git(clone, "commit", "-q", "-m", "x", check=False, PATH=str(bin_dir)).returncode != 0


@pytest.mark.parametrize("code, text, passes, words", [
    (0, "CAVR check: VERIFIED", True, ""), (1, "CAVR check: BLOCK", False, "rejected or not allowed"),
    (2, "CAVR check: UNRESOLVED", False, "could not decide"), (2, "usage: asent", False, "could not run (exit 2"),
    (139, "", False, "exit 139"), (127, "", False, "exit 127")])
def test_the_exit_code_of_asent_check_decides(clone, bin_dir, code, text, passes, words):
    install(clone)
    stand_in(bin_dir, code, text)
    before = count(clone)
    done = commit(clone, {"requirements.txt": "x==1\n"}, bin_dir)
    assert (done.returncode == 0, count(clone) - before) == (passes, int(passes)) and words in done.stderr
    assert (bin_dir / "argv").read_text() == "check --staged\n"


def test_an_asent_that_cannot_run_the_check_does_not_block_other_commits(clone, bin_dir):
    install(clone)
    stand_in(bin_dir, 2, "usage: asent: error: invalid choice: check")
    git(clone, "add", "-A")
    git(clone, "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "hooks")
    assert commit(clone, {"app/x.py": "x = 1\n"}, bin_dir).returncode == 0


def test_no_verify_skips_it_on_purpose(clone, bin_dir):
    install(clone)
    assert commit(clone, {"requirements.txt": "x==1\n"}, bin_dir, "--no-verify").returncode == 0


@pytest.fixture
def real_asent(bin_dir, tmp_path):
    asent = bin_dir / "asent"
    asent.write_text(f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(REPO))} ASENT_DATA={shlex.quote(str(tmp_path / 'asent-data'))} "
                     f'exec {shlex.quote(sys.executable)} -m backend.cli "$@"\n')
    asent.chmod(0o755)
    return bin_dir


def test_the_real_check_blocks_a_package_the_policy_does_not_allow(clone, real_asent):
    install(clone)
    before = count(clone)
    done = commit(clone, {"requirements.txt": "left-pad==1.0\n"}, real_asent)
    assert done.returncode != 0 and count(clone) == before
    assert "requirements.txt:1: left-pad==1.0: BLOCK NOT_ON_ALLOWLIST" in done.stderr
    assert "Policy: .asent/ of refs/remotes/origin/main" in done.stderr


def test_the_real_check_sees_the_index_of_a_partial_commit(clone, real_asent):
    """`git commit FILE` gives the hook a temporary index: only what would be committed counts."""
    install(clone)
    git(clone, "add", "-A")
    git(clone, "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "hooks")
    (clone / "requirements.txt").write_text("left-pad==1.0\n")
    (clone / "app" / "new.py").write_text("x = 1\n")
    git(clone, "add", "-A")
    ok = git(clone, "commit", "-q", "-m", "only app", "app/new.py", check=False, PATH=str(real_asent))
    assert ok.returncode == 0, ok.stderr
    blocked = git(clone, "commit", "-q", "-m", "deps", "requirements.txt", check=False, PATH=str(real_asent))
    assert blocked.returncode != 0 and "NOT_ON_ALLOWLIST" in blocked.stderr


def test_the_real_check_passes_a_pyproject_change_outside_the_dependencies(clone, real_asent):
    install(clone)
    git(clone, "add", "-A")
    git(clone, "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "hooks")
    assert commit(clone, {"pyproject.toml": "[tool.ruff]\nline-length = 100\n"}, real_asent).returncode == 0
    done = commit(clone, {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["y"]\n'}, real_asent)
    assert done.returncode != 0 and "PYPROJECT_NOT_VERIFIED" in done.stderr


def test_a_verified_dependency_commit_goes_through_the_real_check(clone, real_asent, tmp_path):
    """The real check with the recorded registry, and the real hook: VERIFIED is a commit."""
    from test_cavr_support import PIN_VERSION, World
    from test_cavr_check_cli import write_settings_module
    (tmp_path / "w").mkdir()
    world = World(tmp_path / "w")
    write_settings_module(real_asent / "asent", tmp_path, world)
    install(clone)
    before = count(clone)
    done = commit(clone, {"requirements.txt": f"pypdf=={PIN_VERSION}\n"}, real_asent)
    assert done.returncode == 0, done.stderr
    assert count(clone) == before + 1
    assert commit(clone, {"requirements.txt": f"pypdf=={PIN_VERSION}\nleft-pad==1.0\n"}, real_asent).returncode != 0


def test_a_configured_requirements_file_is_checked_by_the_real_hook(tmp_path, real_asent):
    files_ = cavr_files(requirements="# none\n")
    document = json.loads(files_[".asent/config.json"])
    document["modules"]["CAVR"]["requirements_files"] = ["deps/prod.txt"]
    _, clone = published(tmp_path, {**files_, ".asent/config.json": json.dumps(document), "deps/prod.txt": "# none\n"})
    install(clone)
    done = commit(clone, {"deps/prod.txt": "left-pad==1.0\n"}, real_asent)
    assert done.returncode != 0 and "deps/prod.txt:1: left-pad==1.0: BLOCK" in done.stderr


def test_a_merge_runs_the_check(clone, real_asent):
    install(clone)
    git(clone, "add", "-A")
    git(clone, "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "hooks")
    git(clone, "checkout", "-q", "-b", "side")
    (clone / "requirements.txt").write_text("left-pad==1.0\n")
    git(clone, "add", "-A")
    git(clone, "commit", "-q", "--no-verify", "-m", "side")
    git(clone, "checkout", "-q", "main")
    merge = git(clone, "merge", "-q", "--no-ff", "-m", "merge", "side", check=False, PATH=str(real_asent))
    assert merge.returncode != 0 and "NOT_ON_ALLOWLIST" in merge.stderr + merge.stdout


def test_in_a_linked_worktree(clone, real_asent, tmp_path):
    install(clone)
    git(clone, "add", "-A")
    git(clone, "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "hooks")
    tree = tmp_path / "tree"
    git(clone, "worktree", "add", "-q", "-b", "other", str(tree))
    done = commit(tree, {"requirements.txt": "left-pad==1.0\n"}, real_asent)
    assert done.returncode != 0 and "NOT_ON_ALLOWLIST" in done.stderr


def test_the_script_is_posix_sh():
    if shutil.which("dash") is None:
        pytest.skip("dash is not installed")
    assert subprocess.run(["dash", "-n", str(git_hooks.TEMPLATE)], capture_output=True).returncode == 0


# --- the commands --------------------------------------------------------------------------------------------------

def test_cli(clone, capsys):
    assert cli.main(["git-hooks", "install", "--repository", str(clone)]) == 0
    out = capsys.readouterr().out
    assert ".githooks/pre-commit: written" in out and ".githooks/pre-merge-commit: written" in out and "core.hooksPath: set to .githooks" in out
    assert cli.main(["git-hooks", "install", "--auto", "--json", "--repository", str(clone)]) == 0
    assert json.loads(capsys.readouterr().out)["hooks_path"] == "already"
    assert cli.main(["git-hooks", "uninstall", "--keep-files", "--json", "--repository", str(clone)]) == 0
    assert json.loads(capsys.readouterr().out)["hooks_path"] == "unset"
    assert cli.main(["git-hooks", "install", "--repository", str(clone / "nowhere")]) == 2
    assert "not inside a git repository" in capsys.readouterr().err


def test_cli_prints_the_line_when_a_hooks_path_exists(clone, own_home, capsys):
    git(clone, "config", "--global", "core.hooksPath", str(own_home))
    assert cli.main(["git-hooks", "install", "--repository", str(clone)]) == 0
    out = capsys.readouterr().out
    assert "not changed" in out and LINE in out


def test_init_installs_it_and_can_leave_it_out(clone, capsys):
    shutil.rmtree(clone / ".asent")
    assert cli.main(["init", "--repository", str(clone), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["git_hooks"]["hooks_path"] == "set"
    shutil.rmtree(clone / ".asent")
    uninstall(clone)
    assert cli.main(["init", "--repository", str(clone), "--no-git-hooks", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["git_hooks"] is None and hooks_path(clone) is None


def test_init_outside_a_repository_or_below_its_top_sets_no_hook(tmp_path, clone, capsys):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert cli.main(["init", "--repository", str(plain), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["git_hooks"] is None
    sub = clone / "svc"
    sub.mkdir()
    assert cli.main(["init", "--repository", str(sub), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["git_hooks"] is None and hooks_path(clone) is None


# --- review of the fix commits -------------------------------------------------------------------------------------

@pytest.mark.parametrize("code, passes", [(1, False), (2, False), (0, True)])
@pytest.mark.parametrize("name", ["pins.in", "deps/prod.lst"])  # configured files: the fallback's names do not match them
def test_a_verdict_with_a_warning_in_front_of_it_still_decides(clone, bin_dir, name, code, passes):
    install(clone)
    stand_in(bin_dir, code, "warning: something on stderr\nCAVR check: BLOCK (staged)")
    assert (commit(clone, {name: "x==1\n"}, bin_dir).returncode == 0) is passes


@pytest.mark.parametrize("name", ["requirements\n.txt", "requirements/a\nb.txt"])
def test_a_newline_in_a_name_does_not_hide_it(clone, bin_dir, name):
    install(clone)
    git(clone, "add", "-A")
    git(clone, "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "hooks")
    assert commit(clone, {name: "x==1\n"}, bin_dir).returncode != 0


def test_opted_out_comes_before_not_executable(clone):
    install(clone)
    uninstall(clone, keep_files=True)
    for name in (".githooks/pre-commit", ".githooks/pre-merge-commit"):
        os.chmod(clone / name, 0o644)
    assert install(clone, auto=True)["hooks_path"] == "opted-out"


def test_not_executable_is_only_reported_when_git_would_use_the_hook(clone, own_home):
    install(clone)
    git(clone, "config", "--local", "--unset-all", "core.hooksPath")
    mine = own_home / "my-hooks"
    mine.mkdir()
    git(clone, "config", "--global", "core.hooksPath", str(mine))
    os.chmod(clone / ".githooks" / "pre-commit", 0o644)  # called through `sh`, so its mode does not matter there
    assert install(clone, auto=True)["hooks_path"] == "kept-existing"


@pytest.mark.parametrize("text, mode, connected", [
    ("#!/bin/sh\n{LINE}\n", 0o755, True),
    ("#!/bin/sh\n  {LINE}  \n", 0o755, True),
    ("#!/bin/sh\n{LINE}\n", 0o644, False),  # git ignores it
    ("#!/bin/sh\necho .githooks/pre-commit\n", 0o755, False),
    ("#!/bin/sh\nsh .githooks/pre-commit || true\n", 0o755, False),
    ("#!/bin/sh\n{LINE} || true\n", 0o755, False),
    ("#!/bin/sh\n: {LINE}\n", 0o755, False)])
def test_connected_means_that_git_runs_the_exact_line(clone, own_home, text, mode, connected):
    mine = own_home / "my-hooks"
    mine.mkdir()
    git(clone, "config", "--global", "core.hooksPath", str(mine))
    for name in ("pre-commit", "pre-merge-commit"):
        (mine / name).write_text(text.replace("{LINE}", LINE))
        (mine / name).chmod(mode)
    result = install(clone)
    assert result["hooks_path"] == ("connected" if connected else "kept-existing")
    assert result["line"] == (None if connected else LINE)


def test_a_hooks_path_without_the_merge_hook_is_not_connected(clone, own_home):
    mine = own_home / "my-hooks"
    mine.mkdir()
    git(clone, "config", "--global", "core.hooksPath", str(mine))
    (mine / "pre-commit").write_text(f"#!/bin/sh\n{LINE}\n")
    (mine / "pre-commit").chmod(0o755)
    assert install(clone)["hooks_path"] == "kept-existing"


def test_a_githooks_path_the_user_set_later_is_not_unset(clone, own_home):
    assert install(clone)["hooks_path"] == "set"
    git(clone, "config", "--local", "core.hooksPath", "other")
    install(clone)  # asent sees that the path is no longer its own
    git(clone, "config", "--local", "core.hooksPath", ".githooks")
    assert uninstall(clone)["hooks_path"] == "kept" and hooks_path(clone) == ".githooks"


def test_uninstall_forgets_a_path_that_is_no_longer_ours(clone):
    install(clone)
    git(clone, "config", "--local", "core.hooksPath", "other")
    uninstall(clone)
    git(clone, "config", "--local", "core.hooksPath", ".githooks")
    assert uninstall(clone)["hooks_path"] == "kept"


def test_a_hook_git_will_record_as_not_executable_gets_a_note(clone):
    git(clone, "config", "core.fileMode", "false")
    assert "--chmod=+x" in install(clone)["note"]


@pytest.mark.parametrize("command", ["install", "uninstall", "init"])
def test_git_variables_of_another_repository_are_not_written_to(clone, tmp_path, monkeypatch, command):
    other = tmp_path / "other"
    other.mkdir()
    subprocess.run(["git", "init", "-q", str(other)], check=True)
    if command == "uninstall":
        install(clone)
    before = (other / ".git" / "config").read_text()
    argv = ["init", "--repository", str(clone), "--force"] if command == "init" else ["git-hooks", command, "--repository", str(clone)]
    done = subprocess.run([sys.executable, "-m", "backend.cli", *argv], cwd=clone, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "PYTHONPATH": str(REPO), "GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(other)})
    assert done.returncode == 0, done.stderr
    assert (other / ".git" / "config").read_text() == before
    assert hooks_path(clone) == (None if command == "uninstall" else ".githooks")
