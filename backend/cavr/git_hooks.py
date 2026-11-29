"""The git check of staged dependency files: committed hooks in `.githooks/` and, only when nothing is switched off or
on by it, core.hooksPath.

`install(repository)` writes `.githooks/pre-commit` and `.githooks/pre-merge-commit` (a merge runs only the latter), both
`hook_assets/pre-commit.sh`, and connects them. `hooks_path` in the result:

    "set"            no core.hooksPath at any level (local, worktree, global, system), no hook in the repository's hooks
                     folder, and nothing but our hooks in .githooks: `core.hooksPath = .githooks` is set for this
                     repository (and recorded in asent.hooksPathSet)
    "already"        core.hooksPath already is this .githooks folder
    "connected"      the existing hooks folder's pre-commit and pre-merge-commit are executable and hold `LINE`
    "kept-existing"  there is another hooks path or hook: never overridden, because setting core.hooksPath would switch
                     those hooks off; `line` is what to add to its pre-commit and
                     pre-merge-commit
    "other-hooks"    .githooks holds other files too: setting the path would start running them, so it is not set;
                     `existing` names them and `line` is the command for a person who has read them
    "opted-out"      `git config --local asent.hooks off` (what Undo records)
    "not-executable" (auto) the path would be or is .githooks, and git would silently ignore the committed hook

`install(auto=True)` is what the VS Code extension runs for a trusted folder: it writes no file and sets the path only
when `.githooks` holds nothing but our hooks, byte for byte (this version's or an earlier one's, `SHIPPED`) and
executable, so a repository cannot use it to get other code run; otherwise "not-ours". A hook that a person edited is never
overwritten. `uninstall` unsets core.hooksPath only when asent set it and removes unmodified hooks; `keep_files=True` (Undo)
leaves the committed files and records the opt-out.

Not covered (README): `git commit --no-verify`, rebase, `git am`, cherry-pick and fast-forward run other hooks or none; a
branch without `.githooks/` has no hook; later commits can add hooks to `.githooks/`.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

HOOKS_DIR = ".githooks"
NAME = "pre-commit"
NAMES = (NAME, "pre-merge-commit")
TEMPLATE = Path(__file__).resolve().parent / "hook_assets" / "pre-commit.sh"
SHIPPED: frozenset[str] = frozenset()  # SHA-256 of the hook in earlier releases (they may be replaced)
LINE = f'sh "$(git rev-parse --show-toplevel)/{HOOKS_DIR}/{NAME}" || exit 1'
SET_COMMAND = f"git config core.hooksPath {HOOKS_DIR}"
OPT_OUT, SET_BY_US = "asent.hooks", "asent.hooksPathSet"


class GitHooksError(ValueError):
    """The repository is not in a state that can be changed safely; nothing was written."""


def hook_text() -> str:
    return TEMPLATE.read_text(encoding="utf-8")


def install(repository, auto: bool = False) -> dict:
    top = _top(repository)
    folder = top / HOOKS_DIR
    paths = {name: folder / name for name in NAMES}
    for part in (folder, *paths.values()):
        if part.is_symlink():
            raise GitHooksError(f"{part.relative_to(top)} is a symlink; refusing to write through it")
    result = {"repository": str(top), "files": {f"{HOOKS_DIR}/{name}": "unchanged" for name in NAMES}, "hooks_path": None,
              "existing": None, "line": None, "note": None}
    states = {name: _state(path) for name, path in paths.items()}
    others = sorted(entry.name for entry in folder.iterdir() if entry.name not in NAMES) if folder.is_dir() else []
    if auto:
        if _config(top, "--local", "--get", OPT_OUT) == ["off"]:
            return {**result, "hooks_path": "opted-out"}
        if states[NAME] not in ("ours", "older") or "foreign" in states.values() or others:
            return {**result, "hooks_path": "not-ours"}
        if any(states[name] != "absent" and not os.access(path, os.X_OK) for name, path in paths.items()):
            connection = _connect(top, others, dry_run=True)
            return {**result, **({"hooks_path": "not-executable"} if connection["hooks_path"] in ("set", "already") else connection)}
    else:
        for name, state in states.items():
            if state == "foreign":
                raise GitHooksError(f"{HOOKS_DIR}/{name} exists and is not (or no longer) the file asent wrote; it is left as it "
                                    "is. Add this line to it instead: asent check --staged || exit 1")
        for name, path in paths.items():
            if states[name] != "ours":
                _write(path, hook_text())
                result["files"][f"{HOOKS_DIR}/{name}"] = "written"
            elif not os.access(path, os.X_OK):
                os.chmod(path, 0o755)
                result["files"][f"{HOOKS_DIR}/{name}"] = "made executable"
        tracked = dict(reversed(line.split("\t", 1)) for line in (_git(top, "ls-files", "-s", "--", HOOKS_DIR) or "").splitlines())
        modes = [tracked.get(f"{HOOKS_DIR}/{name}") for name in NAMES]
        ignores_modes = _config(top, "--type=bool", "--get", "core.fileMode") == ["false"]
        if any(mode.startswith("100644") if mode else ignores_modes for mode in modes):
            result["note"] = ("git has the hooks as not executable, so clones would ignore them; run: "
                              f"git add --chmod=+x {' '.join(f'{HOOKS_DIR}/{name}' for name in NAMES)}")
        _config(top, "--local", "--unset-all", OPT_OUT)
    return {**result, **_connect(top, others)}


def uninstall(repository, keep_files: bool = False) -> dict:
    top = _top(repository)
    result = {"repository": str(top), "files": {}, "hooks_path": "not-set", "existing": None, "line": None, "note": None}
    _forget_if_changed(top)
    if _config(top, "--local", "--get-all", "core.hooksPath") == [HOOKS_DIR]:
        if _config(top, "--local", "--get", SET_BY_US) == ["true"]:
            _config(top, "--local", "--unset-all", "core.hooksPath")
            _config(top, "--local", "--unset-all", SET_BY_US)
            result["hooks_path"] = "unset"
        else:
            result["hooks_path"] = "kept"  # it was .githooks before asent: not ours to switch off
    if keep_files:
        _config(top, "--local", OPT_OUT, "off")
    for name in NAMES:
        path = top / HOOKS_DIR / name
        if not path.is_file() or path.is_symlink():
            continue
        if keep_files:
            state = "kept"
        elif _state(path) in ("ours", "older"):
            path.unlink()
            state = "removed"
        else:
            state = "kept-modified"
        result["files"][f"{HOOKS_DIR}/{name}"] = state
    if not keep_files:
        try:
            (top / HOOKS_DIR).rmdir()  # only when empty
        except OSError:
            pass
    return result


# --- internals ---------------------------------------------------------------------------------------------------

def _state(path: Path) -> str:
    """"absent", "ours" (exactly this version's bytes), "older" (an earlier release's) or "foreign"."""
    if not path.exists():
        return "absent"
    if not path.is_file():
        return "foreign"
    data = path.read_bytes()
    if data == TEMPLATE.read_bytes():
        return "ours"
    return "older" if hashlib.sha256(data).hexdigest() in SHIPPED else "foreign"


def _forget_if_changed(top: Path):
    """The path is no longer the one asent set: whatever is set from now on is the user's."""
    if _config(top, "--local", "--get-all", "core.hooksPath") != [HOOKS_DIR]:
        _config(top, "--local", "--unset-all", SET_BY_US)


def _connect(top: Path, others: list[str], dry_run: bool = False) -> dict:
    if not dry_run:
        _forget_if_changed(top)
    values = [entry.split("\t", 1)[-1] for entry in _config(top, "--show-origin", "--get-all", "core.hooksPath") or []]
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
            if others:
                return {"hooks_path": "other-hooks", "existing": f"{HOOKS_DIR} also holds {', '.join(others)}", "line": SET_COMMAND}
            if dry_run:
                return {"hooks_path": "set"}
            if _config(top, "--local", "core.hooksPath", HOOKS_DIR) is None or _config(top, "--local", SET_BY_US, "true") is None:
                raise GitHooksError("git config core.hooksPath could not be set")
            return {"hooks_path": "set"}
        existing = f"{directory} holds {', '.join(hooks)}"
    if all(_calls_ours(directory / name) for name in NAMES):
        return {"hooks_path": "connected", "existing": existing}
    return {"hooks_path": "kept-existing", "existing": existing, "line": LINE}


def _calls_ours(path: Path) -> bool:
    """git runs this hook (it is executable) and `LINE` is one of its lines, exactly: a failing check stops it."""
    try:
        lines = path.read_bytes().decode("utf-8", "replace").split("\n")
    except OSError:
        return False
    return os.access(path, os.X_OK) and any(line.strip(" \t") == LINE for line in lines)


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
    """`git config ARGS` with the user's real configuration: its output lines; None when the key is not set.

    A git that fails in any other way (broken configuration, timeout) is an error, never "not set".
    """
    out = _git(top, "config", *args)
    return None if out is None else [line for line in out.splitlines() if line]


def _git(top: Path, *args):
    """git's output, or None for exit 1 or 5 (git config: not set)."""
    try:
        done = subprocess.run(["git", *args], cwd=top, capture_output=True, text=True, timeout=30,
                              env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, subprocess.SubprocessError) as exc:
        raise GitHooksError(f"git {args[0]} failed: {exc}") from None
    if done.returncode not in (0, 1, 5):
        raise GitHooksError(f"git {args[0]} failed: {done.stderr.strip()}")
    return done.stdout.strip("\n") if done.returncode == 0 else None


def _write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    os.chmod(temporary, 0o755)
    os.replace(temporary, path)
