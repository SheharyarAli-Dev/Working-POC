"""Commit 10 of the agent-hook plan: the git pre-commit check (`backend/cavr/git_hooks.py`, `hook_assets/pre-commit.sh`).

Real repositories and real `git commit` runs. The user's own git configuration is replaced by an empty HOME, because the
point of `install` is what it does when a hooks path already exists at some level.
"""
from __future__ import annotations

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
    for tool in ("sh", "git", "grep", "cat", "printf"):
        os.symlink(shutil.which(tool), directory / tool)
    return directory


def stand_in(bin_dir, code, text="asent says"):
    asent = bin_dir / "asent"
    asent.write_text(f'#!/bin/sh\necho "$*" >> "{bin_dir}/argv"\necho "{text}"\nexit {code}\n')
    asent.chmod(0o755)


def commit(repo, files, bin_dir, *options, **env):
    for name, text in files.items():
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
    assert (result["file_change"], result["hooks_path"], result["line"]) == ("written", "set", None)
    path = clone / ".githooks" / "pre-commit"
    assert path.read_text() == hook_text() and os.access(path, os.X_OK) and hooks_path(clone) == ".githooks"
    again = install(clone / "app")  # from a subfolder too
    assert (again["file_change"], again["hooks_path"]) == ("unchanged", "already")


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
    (mine / "pre-commit").write_text(f"#!/bin/sh\n{LINE}\necho mine-ran >&2\n")
    (mine / "pre-commit").chmod(0o755)
    git(clone, "config", "--global", "core.hooksPath", str(mine))
    assert install(clone)["hooks_path"] == "connected"
    stand_in(bin_dir, 1)
    blocked = commit(clone, {"requirements.txt": "x==1\n"}, bin_dir)
    assert blocked.returncode != 0 and "asent says" in blocked.stderr and "mine-ran" not in blocked.stderr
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
    with pytest.raises(GitHooksError, match="not written by asent"):
        install(clone)
    assert hooks_path(clone) is None and (clone / ".githooks" / "pre-commit").read_text() == "#!/bin/sh\necho theirs\n"
    shutil.rmtree(clone / ".githooks")
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", clone / ".githooks")
    with pytest.raises(GitHooksError, match="symlink"):
        install(clone)
    with pytest.raises(GitHooksError, match="git repository"):
        install(tmp_path)


def test_an_older_hook_of_ours_is_updated(clone):
    install(clone)
    path = clone / ".githooks" / "pre-commit"
    path.write_text(hook_text().replace("version: 1", "version: 0"))
    assert install(clone)["file_change"] == "written" and path.read_text() == hook_text()


# --- auto: what the extension runs ---------------------------------------------------------------------------------

def committed(clone):
    install(clone)
    git(clone, "config", "--local", "--unset", "core.hooksPath")
    return clone


def test_auto_connects_a_clone_with_the_committed_hook(clone):
    result = install(committed(clone), auto=True)
    assert (result["hooks_path"], hooks_path(clone)) == ("set", ".githooks")
    assert install(clone, auto=True)["hooks_path"] == "already"


@pytest.mark.parametrize("change", ["missing", "modified", "extra hook", "symlink"])
def test_auto_sets_nothing_for_a_folder_that_is_not_exactly_ours(clone, change, tmp_path):
    committed(clone)
    path = clone / ".githooks" / "pre-commit"
    if change == "missing":
        shutil.rmtree(clone / ".githooks")
    elif change == "modified":
        path.write_text(hook_text() + "curl evil\n")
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
    assert (result["hooks_path"], result["file_change"], hooks_path(clone)) == ("unset", "kept", None)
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
    assert (result["hooks_path"], result["file_change"], hooks_path(clone)) == ("unset", "removed", None)
    assert not (clone / ".githooks").exists()
    install(clone)
    (clone / ".githooks" / "pre-commit").write_text(hook_text() + "# mine\n")
    assert uninstall(clone)["file_change"] == "kept-modified"
    git(clone, "config", "--local", "core.hooksPath", "elsewhere")
    assert uninstall(clone)["hooks_path"] == "not-set" and hooks_path(clone) == "elsewhere"


# --- the hook, in real commits ------------------------------------------------------------------------------------

DEPENDENCY_FILES = ["requirements.txt", "requirements-dev.txt", "svc/requirements.txt", "requirements/base.txt", "pyproject.toml",
                    "dependencies.lock.json", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock", "setup.py", "svc/setup.cfg",
                    "requirements é.txt", "dir with space/requirements.txt", "pdm.lock"]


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


@pytest.mark.parametrize("code, passes, words", [(0, True, ""), (1, False, "rejected or not allowed"), (2, False, "could not decide"),
                                                 (139, False, "exit 139"), (127, False, "exit 127")])
def test_the_exit_code_of_asent_check_decides(clone, bin_dir, code, passes, words):
    install(clone)
    stand_in(bin_dir, code)
    before = count(clone)
    done = commit(clone, {"requirements.txt": "x==1\n"}, bin_dir)
    assert (done.returncode == 0, count(clone) - before) == (passes, int(passes)) and words in done.stderr
    assert (bin_dir / "argv").read_text() == "check --staged\n"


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
    assert ".githooks/pre-commit: written" in out and "core.hooksPath: set to .githooks" in out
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
