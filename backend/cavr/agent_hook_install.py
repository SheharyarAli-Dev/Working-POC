"""`asent hook install claude-code` / `asent hook uninstall claude-code`: the hook in a project's `.claude/`.

`install(repository)` writes two files, both meant to be committed so that every clone is connected:

    .claude/hooks/asent-check.sh   the hook script (`hook_assets/asent-check.sh`): runs `asent hook claude-code`
                                   and blocks installs, fail-closed, when asent is missing or fails
    .claude/settings.json          one PreToolUse handler, matcher "Bash|Monitor", merged into what is there:
                                   {"type": "command",
                                    "command": "sh \"${CLAUDE_PROJECT_DIR}/.claude/hooks/asent-check.sh\"",
                                    "timeout": 300, "onFailure": "block", "statusMessage": ...}

Why this form (https://code.claude.com/docs/en/hooks, read 2026-11-28):
- matcher "Bash|Monitor": a Bash-only matcher also runs for Monitor commands, "but its allow and updatedInput have
  no effect on them"; with a matcher that includes Monitor "the hook gets the Monitor call's own input, and allow
  and updatedInput apply", so a VERIFIED Monitor install is rewritten too.
- shell form, the placeholder in double quotes as the docs show it: every version runs it with `sh -c`. The exec
  form (`args`) has no documented minimum version, and a version that ignored `args` would run bare `sh` with the
  hook JSON on stdin as a script (review of PR 1). `sh` means the script's executable bit does not matter.
- `onFailure: "block"`: a script that cannot start, exits with another code than 0 or 2, or times out blocks the
  call (v2.1.295 or later; the hook's own deadline covers older versions). The timeout is in seconds.

Merging: every other key, hook event, matcher group and handler is kept as it is. Handlers of ours (the command or
an argument ends with `.claude/hooks/asent-check.sh`; older forms too) are replaced by one in a "Bash|Monitor"
group, and installing twice changes nothing.
A settings file that is not a JSON object, a `hooks` / `PreToolUse` of the wrong type, a symlinked `.claude/`,
`.claude/hooks/` or settings file, or a different file already at the script's path are refused before anything
is written. Writes are atomic (a temporary file, then `os.replace`). The result carries a unified diff of
settings.json and whether the script was written.

`uninstall(repository)` removes only our handler (and a matcher group, `PreToolUse` or `hooks` that becomes empty
because of it) and the script if it is still the file we wrote; a modified script is kept and reported.
"""
from __future__ import annotations

import copy
import difflib
import json
import os
from pathlib import Path

from backend.cavr.agent_hook import HOOK_TIMEOUT_SECONDS

SCRIPT_RELATIVE = ".claude/hooks/asent-check.sh"
SETTINGS_RELATIVE = ".claude/settings.json"
TEMPLATE = Path(__file__).resolve().parent / "hook_assets" / "asent-check.sh"
SCRIPT_MARKER = "# asent-check-version:"
MATCHER = "Bash|Monitor"
EVENT = "PreToolUse"
HANDLER = {"type": "command", "command": 'sh "${CLAUDE_PROJECT_DIR}/' + SCRIPT_RELATIVE + '"',
           "timeout": HOOK_TIMEOUT_SECONDS, "onFailure": "block",
           "statusMessage": "ASENT CAVR: checking package installs"}


class HookInstallError(ValueError):
    """The project's files are not in a state that can be changed safely; nothing was written."""


def script_text() -> str:
    return TEMPLATE.read_text(encoding="utf-8")


def is_ours(handler) -> bool:
    if not isinstance(handler, dict) or handler.get("type") != "command":
        return False
    words = [handler.get("command"), *(handler.get("args") or [] if isinstance(handler.get("args"), list) else [])]
    return any(isinstance(word, str) and word.rstrip("\"' ").endswith("/" + SCRIPT_RELATIVE) for word in words)


def install(repository, dry_run: bool = False) -> dict:
    root, settings_path, script_path = _paths(repository)
    old_text, settings = _read_settings(settings_path)
    new = copy.deepcopy(settings)
    groups = _event_groups(new, create=True)
    ours = [(group, handler) for group in groups for handler in group["hooks"] if is_ours(handler)]
    current = len(ours) == 1 and ours[0][0].get("matcher") == MATCHER and ours[0][1] == HANDLER
    if not current:
        # Remove every handler of ours (old versions, copies, other matchers), drop a group that held only ours,
        # then add the one handler to the first Bash group, or to a new one.
        kept = []
        for group in groups:
            handlers = [handler for handler in group["hooks"] if not is_ours(handler)]
            if handlers or len(handlers) == len(group["hooks"]):
                kept.append({**group, "hooks": handlers})
        target = next((group for group in kept if group.get("matcher") == MATCHER), None)
        if target is None:
            kept.append({"matcher": MATCHER, "hooks": [dict(HANDLER)]})
        else:
            target["hooks"].append(dict(HANDLER))
        new["hooks"][EVENT] = kept
    new_text = old_text if new == settings else json.dumps(new, indent=2, ensure_ascii=False) + "\n"
    script_change = _script_change(script_path, install=True)
    result = _result(root, settings_path, script_path, old_text, new_text, script_change)
    if not dry_run:
        if result["settings_changed"]:
            _write(settings_path, new_text, mode=0o644)
        if script_change == "write":
            _write(script_path, script_text(), mode=0o755)
    return result


def uninstall(repository, dry_run: bool = False) -> dict:
    root, settings_path, script_path = _paths(repository)
    old_text, settings = _read_settings(settings_path)
    new = copy.deepcopy(settings)
    hooks = new.get("hooks")
    if isinstance(hooks, dict) and isinstance(hooks.get(EVENT), list):
        groups = _event_groups(new, create=False)
        kept = []
        for group in groups:
            handlers = [handler for handler in group["hooks"] if not is_ours(handler)]
            if len(handlers) != len(group["hooks"]) and not handlers:
                continue  # the group held only ours
            kept.append({**group, "hooks": handlers})
        hooks[EVENT] = kept
        if not kept:
            del hooks[EVENT]
            if not hooks:
                del new["hooks"]
    new_text = (json.dumps(new, indent=2, ensure_ascii=False) + "\n") if new != settings else old_text
    script_change = _script_change(script_path, install=False)
    result = _result(root, settings_path, script_path, old_text, new_text, script_change)
    if not dry_run:
        if result["settings_changed"]:
            _write(settings_path, new_text, mode=0o644)
        if script_change == "remove":
            script_path.unlink()
            try:
                script_path.parent.rmdir()  # only when empty
            except OSError:
                pass
    return result


# --- internals ---------------------------------------------------------------------------------------------------

def _paths(repository):
    root = Path(repository).expanduser()
    if not root.is_dir():
        raise HookInstallError(f"not a directory: {root}")
    root = root.resolve()
    for relative in (".claude", ".claude/hooks", SETTINGS_RELATIVE, SCRIPT_RELATIVE):
        if (root / relative).is_symlink():
            raise HookInstallError(f"{relative} is a symlink; refusing to write through it")
    for relative in (".claude", ".claude/hooks"):
        if (root / relative).exists() and not (root / relative).is_dir():
            raise HookInstallError(f"{relative} exists and is not a directory")
    return root, root / SETTINGS_RELATIVE, root / SCRIPT_RELATIVE


def _read_settings(path: Path):
    if not path.exists():
        return "", {}
    if not path.is_file():
        raise HookInstallError(f"{SETTINGS_RELATIVE} is not a regular file")
    try:
        text = path.read_text(encoding="utf-8")
        settings = json.loads(text) if text.strip() else {}
    except ValueError as exc:  # JSONDecodeError, UnicodeDecodeError
        raise HookInstallError(f"{SETTINGS_RELATIVE} is not valid JSON ({exc}); fix it first, nothing was written") from None
    if not isinstance(settings, dict):
        raise HookInstallError(f"{SETTINGS_RELATIVE} is not a JSON object; nothing was written")
    _event_groups(copy.deepcopy(settings), create=False)  # type checks only
    return text, settings


def _event_groups(settings: dict, create: bool) -> list:
    hooks = settings.get("hooks")
    if hooks is None:
        if not create:
            return []
        hooks = settings["hooks"] = {}
    if not isinstance(hooks, dict):
        raise HookInstallError(f'"hooks" in {SETTINGS_RELATIVE} is not an object; nothing was written')
    groups = hooks.get(EVENT)
    if groups is None:
        if not create:
            return []
        groups = hooks[EVENT] = []
    if not isinstance(groups, list) or not all(isinstance(g, dict) and isinstance(g.get("hooks"), list) for g in groups):
        raise HookInstallError(f'"hooks.{EVENT}" in {SETTINGS_RELATIVE} is not a list of matcher groups with a '
                               '"hooks" list; nothing was written')
    return groups


def _script_change(path: Path, install: bool) -> str:
    """"write", "remove", "unchanged", "absent" or "kept-modified"; a foreign file there refuses an install."""
    wanted = script_text()
    if not path.exists():
        return "write" if install else "absent"
    if not path.is_file():
        raise HookInstallError(f"{SCRIPT_RELATIVE} exists and is not a regular file")
    current = path.read_text(encoding="utf-8", errors="replace")
    if current == wanted:
        return "unchanged" if install else "remove"
    if SCRIPT_MARKER not in current:
        if install:
            raise HookInstallError(f"{SCRIPT_RELATIVE} exists and was not written by asent; move it away first")
        return "kept-modified"
    return "write" if install else "kept-modified"


def _result(root, settings_path, script_path, old_text, new_text, script_change) -> dict:
    diff = "".join(difflib.unified_diff(old_text.splitlines(keepends=True), new_text.splitlines(keepends=True),
                                        fromfile=f"a/{SETTINGS_RELATIVE}", tofile=f"b/{SETTINGS_RELATIVE}"))
    return {"repository": str(root), "settings": str(settings_path), "script": str(script_path),
            "settings_changed": old_text != new_text, "diff": diff, "script_change": script_change}


def _write(path: Path, text: str, mode: int):
    """Write atomically; an existing file keeps its own mode (the executable bits of `mode` are added)."""
    if path.exists():
        mode = (path.stat().st_mode & 0o777) | (mode & 0o111)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8")
    os.chmod(temporary, mode)
    os.replace(temporary, path)
