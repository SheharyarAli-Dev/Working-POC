"""The venv guard: every pip (and, while activated, uv and poetry) install in a project's venv goes through CAVR.

`install(repository)` writes into the project's virtual environment (`.venv`, else `venv`, or the one given):

    site-packages/asent_pip_guard.pth   one line, `import asent_pip_guard`: run at every start of that Python
    site-packages/asent_pip_guard.py    the guard (`hook_assets/asent_pip_guard.py`, stdlib only): a finder that
                                        answers only when pip itself is imported, wraps pip's entry points, and stops
                                        pip's install commands when they are reached any other way
    bin/uv, bin/poetry                  shims (POSIX), unless the venv has its own uv or poetry

`answer(payload)` is `asent guard check`, what the guard asks: {"tool", "argv", "cwd", "project"} on stdin. It is the
Claude Code hook's decision (`agent_hook.decide`) on the same command, with the policy of the repository that holds
the venv: {"decision": "allow"} when the command installs nothing, {"decision": "run", "argv": [...]} with the
hash-pinned pip arguments when every install is VERIFIED and rewritable, else {"decision": "block", "message"}.
Every error and the deadline block.

Nothing in the project is executed: the venv's Python is never started to find its site-packages. A symlinked venv, a
directory without pyvenv.cfg, or a foreign file at one of the paths is refused before anything is written.

Limits (documented in the README): the shims work only while the venv is activated; another interpreter's pip, a pip
started with another environment's Python, and code that calls what lies below pip's commands are not seen.
"""
from __future__ import annotations

import json
import os
import shlex
from pathlib import Path

from backend.cavr.agent_command import parse_command
from backend.cavr.agent_hook_install import same_text
from backend.cavr.local_run import CLOCK, DEADLINE_SECONDS, SETTINGS, bounded

VENV_NAMES = (".venv", "venv")
MODULE = "asent_pip_guard.py"
PTH = "asent_pip_guard.pth"
PTH_TEXT = "import asent_pip_guard\n"
TEMPLATE = Path(__file__).resolve().parent / "hook_assets" / MODULE
MARKER = b"# asent-guard-version:"
SHIM_MARKER = "# asent-guard-shim"
SHIPPED: frozenset[str] = frozenset()  # SHA-256 of the guard and the shims in earlier releases (they may be replaced)
TOOLS = ("uv", "poetry")
MAX_INPUT_BYTES = 1_000_000


class GuardError(ValueError):
    """The venv is not in a state that can be changed safely; nothing was written."""


# --- asent guard check -------------------------------------------------------------------------------------------

def check(stdin, stdout, settings=None, deadline: float = DEADLINE_SECONDS) -> int:
    """Read one payload, write one JSON answer. Always exit 0: the decision is in the answer."""
    try:
        data = stdin.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            raise ValueError(f"the input is larger than {MAX_INPUT_BYTES} bytes")
        result = answer(json.loads(data), settings, deadline)
    except Exception as exc:
        result = _blocked(f"the guard's input could not be used: {type(exc).__name__}: {exc}")
    stdout.write(json.dumps(result) + "\n")
    stdout.flush()
    return 0


def answer(payload, settings=None, deadline: float = DEADLINE_SECONDS) -> dict:
    """The decision for one command. Never raises."""
    from backend.cavr.agent_hook import NO_PIP_CONFIG, decide
    settings = {**SETTINGS, **(settings or {})}
    started = CLOCK()
    try:
        tool, argv, cwd, project = (payload[key] for key in ("tool", "argv", "cwd", "project"))
        if tool not in ("pip", *TOOLS) or not isinstance(argv, list) or not all(isinstance(word, str) for word in argv):
            raise ValueError("tool or argv is not usable")
        if not all(isinstance(path, str) and Path(path).is_absolute() for path in (cwd, project)):
            raise ValueError("cwd and project must be absolute paths")
        command = shlex.join([tool, *argv])
        installs = parse_command(command, Path(cwd))
    except Exception as exc:
        return _blocked(f"the guard's input could not be used: {type(exc).__name__}: {exc}")
    if not installs:
        return {"decision": "allow"}
    kind, value = bounded(lambda: decide(installs, command, "Bash", {"command": command}, Path(cwd), settings, started,
                                         deadline, policy_start=Path(project), what="guard"), deadline)
    if kind == "late":
        return _blocked(f"CAVR did not finish within {deadline:g} s (the guard's deadline)")
    if kind == "error":
        return _blocked(f"internal error in the CAVR guard: {type(value).__name__}: {value}")
    if not value.get("allow"):
        return {"decision": "block", "message": "\n".join(value["lines"])}
    output = value["output"]["hookSpecificOutput"]
    words = shlex.split(output["updatedInput"]["command"])
    start = [*shlex.split(NO_PIP_CONFIG), "pip", "install"]  # the guard sets PIP_CONFIG_FILE itself
    if tool != "pip" or words[:len(start)] != start:
        return _blocked("the rewritten command is not a pip install")
    return {"decision": "run", "argv": words[len(start) - 1:], "message": output["additionalContext"]}


def _blocked(why: str) -> dict:
    from backend.cavr.agent_hook import HEADER
    return {"decision": "block", "message": f"{HEADER}\n- {why}"}


# --- asent guard install / uninstall --------------------------------------------------------------------------------

def find_venv(root: Path) -> Path | None:
    return next((root / name for name in VENV_NAMES if (root / name / "pyvenv.cfg").is_file()), None)


def install(repository, venv=None) -> dict:
    """{"venv", "files": {path: "written" | "unchanged" | "kept-foreign" | "skipped"}}; venv None when there is none."""
    root, venv = _venv(repository, venv)
    if venv is None:
        return {"venv": None, "files": {}}
    plan = {}
    for directory in _site_packages(venv):
        plan[directory / MODULE] = (TEMPLATE.read_text(encoding="utf-8"), MARKER, 0o644)
        plan[directory / PTH] = (PTH_TEXT, None, 0o644)
    files = {}
    for path, (text, marker, _) in plan.items():
        files[path] = _state(path, text)
        if files[path] == "foreign":
            ours = marker and path.is_file() and marker in path.read_bytes()
            raise GuardError(f"{path} " + ("was changed after asent wrote it; move it away first, it is not overwritten" if ours
                                           else "exists and was not written by asent; move it away first"))
    shims = {} if os.name == "nt" else {venv / "bin" / tool: _shim_text(tool) for tool in TOOLS}
    for path, text in shims.items():
        state = _state(path, text)
        files[path] = "kept-foreign" if state == "foreign" else state
        if files[path] == "write":
            plan[path] = (text, SHIM_MARKER, 0o755)
    for path, (text, _, mode) in plan.items():
        if files[path] == "write":
            _write(path, text, mode)
            files[path] = "written"
    return {"venv": str(venv), "files": {str(path.relative_to(root)): state for path, state in files.items()}}


def uninstall(repository, venv=None) -> dict:
    """Removes the files this version writes; a modified (or other-version) one is kept and reported."""
    root, venv = _venv(repository, venv)
    if venv is None:
        return {"venv": None, "files": {}}
    candidates = {venv / "bin" / tool: _shim_text(tool) for tool in TOOLS}
    for directory in _site_packages(venv):
        candidates[directory / PTH] = PTH_TEXT  # first the .pth, so a start-up never imports a missing module
        candidates[directory / MODULE] = TEMPLATE.read_text(encoding="utf-8")
    files = {}
    for path, text in candidates.items():
        if not path.exists():
            continue
        if path.is_symlink() or not path.is_file() or path.read_bytes() != text.encode("utf-8"):
            files[path] = "kept"
            continue
        path.unlink()
        files[path] = "removed"
    return {"venv": str(venv), "files": {str(path.relative_to(root)): state for path, state in files.items()}}


def _venv(repository, venv):
    root = Path(repository).expanduser().resolve()
    if not root.is_dir():
        raise GuardError(f"not a directory: {root}")
    if venv is None:
        found = find_venv(root)
        if found is None:
            return root, None
    else:
        found = Path(os.path.normpath(root / Path(venv).expanduser()))
        if not (found / "pyvenv.cfg").is_file():
            raise GuardError(f"{found} is not a virtual environment (no pyvenv.cfg)")
    if found.resolve() != found or root not in found.parents:
        raise GuardError(f"{found} is a symlink or not inside {root}; the guard is only written inside the project")
    return root, found


def _site_packages(venv: Path) -> list[Path]:
    patterns = ("Lib/site-packages",) if os.name == "nt" else ("lib/python3*/site-packages",)
    found = [path for pattern in patterns for path in sorted(venv.glob(pattern)) if path.is_dir()]
    if not found:
        raise GuardError(f"no site-packages directory in {venv}")
    for path in [*found, venv / "bin"]:
        if path.exists() and path.resolve() != path:
            raise GuardError(f"{path} is a symlink; refusing to write through it")
    return found


def _state(path: Path, text: str) -> str:
    """"write" (absent, an earlier release's, or ours with other line endings), "unchanged" (byte for byte) or "foreign"."""
    if path.is_symlink():
        return "foreign"
    if not path.exists():
        return "write"
    if not path.is_file():
        return "foreign"
    current = path.read_bytes()
    if current == text.encode("utf-8"):
        return "unchanged"
    return "write" if same_text(current, text, SHIPPED) else "foreign"


def _shim_text(tool: str) -> str:
    # sh, not a Python shebang (a venv path may hold spaces); -I: nothing in the current folder is imported.
    return ("#!/bin/sh\n"
            f"{SHIM_MARKER}-version: 1 (`{tool}` in this environment is checked by CAVR: asent guard)\n"
            'here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 2\n'
            f"exec \"$here/python\" -I -c 'import sys, asent_pip_guard; asent_pip_guard.shim(\"{tool}\", sys.argv.pop(1))' "
            '"$here" "$@"\n')


def _write(path: Path, text: str, mode: int):
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    os.chmod(temporary, mode)
    os.replace(temporary, path)
