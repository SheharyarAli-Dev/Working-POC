"""The git pre-commit check: a committed `.githooks/pre-commit` and, only when nothing is switched off, core.hooksPath.

`install(repository)` writes `.githooks/pre-commit` (`hook_assets/pre-commit.sh`: `asent check --staged` when dependency
files are staged) and connects it:

    hooks_path "set"             no core.hooksPath at any level (local, worktree, global, system) and no hook in the
                                 repository's hooks folder: `core.hooksPath = .githooks` is set for this repository
    hooks_path "already"         core.hooksPath already is this .githooks folder
    hooks_path "connected"       the existing hooks folder's pre-commit already calls .githooks/pre-commit
    hooks_path "kept-existing"   there is another hooks path or hook: it is never overridden (setting core.hooksPath
                                 would switch those hooks off); `line` is what to add to its pre-commit
    hooks_path "opted-out"       `git config --local asent.hooks off` (what Undo records)

`install(auto=True)` is what the VS Code extension runs for a trusted folder: it writes no file and sets the path only
when `.githooks` holds exactly the pre-commit this version ships, byte for byte, so a repository cannot use it to get
other code run; otherwise "not-ours". `uninstall` unsets core.hooksPath when it is ours and removes an unmodified
pre-commit; `keep_files=True` (Undo) leaves the committed file and records the opt-out.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

HOOKS_DIR = ".githooks"
NAME = "pre-commit"
TEMPLATE = Path(__file__).resolve().parent / "hook_assets" / "pre-commit.sh"
MARKER = "# asent-pre-commit-version:"
LINE = f'sh "$(git rev-parse --show-toplevel)/{HOOKS_DIR}/{NAME}" || exit 1'
OPT_OUT = "asent.hooks"


class GitHooksError(ValueError):
    """The repository is not in a state that can be changed safely; nothing was written."""


def hook_text() -> str:
    return TEMPLATE.read_text(encoding="utf-8")


def install(repository, auto: bool = False) -> dict:
    top = _top(repository)
    path = top / HOOKS_DIR / NAME
    for part in (top / HOOKS_DIR, path):
        if part.is_symlink():
            raise GitHooksError(f"{part.relative_to(top)} is a symlink; refusing to write through it")
    current = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None
    result = {"repository": str(top), "file": f"{HOOKS_DIR}/{NAME}", "file_change": "unchanged", "hooks_path": None,
              "existing": None, "line": None}
    if auto:
        names = sorted(entry.name for entry in (top / HOOKS_DIR).iterdir()) if (top / HOOKS_DIR).is_dir() else []
        if current != hook_text() or names != [NAME]:
            return {**result, "hooks_path": "not-ours"}
        if _config(top, "--local", "--get", OPT_OUT) == ["off"]:
            return {**result, "hooks_path": "opted-out"}
    else:
        if (current is not None and MARKER not in current) or (path.exists() and not path.is_file()):
            raise GitHooksError(f"{HOOKS_DIR}/{NAME} exists and was not written by asent; add this line to it instead: "
                                "asent check --staged || exit 1")
        if current != hook_text():
            _write(path, hook_text())
            result["file_change"] = "written"
        _config(top, "--local", "--unset-all", OPT_OUT)
    return {**result, **_connect(top)}


def uninstall(repository, keep_files: bool = False) -> dict:
    top = _top(repository)
    path = top / HOOKS_DIR / NAME
    result = {"repository": str(top), "file": f"{HOOKS_DIR}/{NAME}", "file_change": "absent", "hooks_path": "not-set"}
    if _config(top, "--local", "--get-all", "core.hooksPath") == [HOOKS_DIR]:
        _config(top, "--local", "--unset-all", "core.hooksPath")
        result["hooks_path"] = "unset"
    if keep_files:
        _config(top, "--local", OPT_OUT, "off")
        result["file_change"] = "kept"
    elif path.is_file() and not path.is_symlink():
        if path.read_text(encoding="utf-8", errors="replace") == hook_text():
            path.unlink()
            result["file_change"] = "removed"
            try:
                path.parent.rmdir()  # only when empty
            except OSError:
                pass
        else:
            result["file_change"] = "kept-modified"
    return result


# --- internals ---------------------------------------------------------------------------------------------------

def _connect(top: Path) -> dict:
    set_at = _config(top, "--show-origin", "--get-all", "core.hooksPath") or []
    values = [entry.split("\t", 1)[-1] for entry in set_at]
    if values:
        effective = values[-1]
        directory = Path(os.path.normpath(top / os.path.expanduser(effective)))
        if directory == top / HOOKS_DIR:
            return {"hooks_path": "already"}
        existing = f"core.hooksPath = {effective}"
    else:
        directory = _hooks_folder(top)
        hooks = sorted(entry.name for entry in directory.iterdir() if not entry.name.endswith(".sample")) \
            if directory.is_dir() else []
        if not hooks:
            if _config(top, "--local", "core.hooksPath", HOOKS_DIR) is None:
                raise GitHooksError("git config core.hooksPath could not be set")
            return {"hooks_path": "set"}
        existing = f"{directory} holds {', '.join(hooks)}"
    if _calls_ours(directory / NAME):
        return {"hooks_path": "connected", "existing": existing}
    return {"hooks_path": "kept-existing", "existing": existing, "line": LINE}


def _calls_ours(path: Path) -> bool:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    return any(f"{HOOKS_DIR}/{NAME}" in line and not line.lstrip().startswith("#") for line in lines)


def _hooks_folder(top: Path) -> Path:
    found = _git(top, "rev-parse", "--git-path", "hooks")
    if not found:
        raise GitHooksError("the repository's hooks folder cannot be found")
    return Path(os.path.normpath(top / found))


def _top(repository) -> Path:
    from backend.gate.defaults import top_level
    root = Path(repository).expanduser()
    top = top_level(root) if root.is_dir() else None
    if top is None:
        raise GitHooksError(f"not inside a git repository: {root}")
    return top.resolve()


def _config(top: Path, *args):
    """`git config ARGS` with the user's real configuration: its output lines, or None when it failed (or is unset)."""
    out = _git(top, "config", *args)
    return None if out is None else [line for line in out.splitlines() if line] if out else []


def _git(top: Path, *args):
    try:
        done = subprocess.run(["git", *args], cwd=top, capture_output=True, text=True, timeout=30,
                              env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip("\n") if done.returncode == 0 else None


def _write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8")
    os.chmod(temporary, 0o755)
    os.replace(temporary, path)
