"""Repository configuration of `asent mcp` for Claude Code: `.mcp.json` and its approval in `.claude/settings.json`.

`install(repository)` merges, keeping everything else:

    .mcp.json               {"mcpServers": {"asent": {"type": "stdio", "command": "asent", "args": ["mcp"]}}}
    .claude/settings.json   "enabledMcpjsonServers": [..., "asent"], unless "asent" is in "disabledMcpjsonServers"

https://code.claude.com/docs/en/mcp (read 2026-11-28): project servers in `.mcp.json` need approval; the list committed to
the project's `.claude/settings.json` gives it in a trusted folder and "is ignored in an untrusted folder", so a clone
that was never trusted still asks once. asent missing only means that the tool is not there: no install depends on it.

The approval is by name: once "asent" is approved, a later commit that changes its command in `.mcp.json` is approved
with it, so changes to that file are reviewed like code (README).

A file that is not a JSON object, a wrong type, a symlink, or another server already called "asent" is refused before
anything is written (`agent_hook_install.HookInstallError`). Writes are atomic; installing twice changes nothing.
"""
from __future__ import annotations

import copy
import difflib
import json
from pathlib import Path

from backend.cavr.agent_hook_install import SETTINGS_RELATIVE, HookInstallError, _write, json_text

MCP_RELATIVE = ".mcp.json"
NAME = "asent"
SERVER = {"type": "stdio", "command": "asent", "args": ["mcp"]}
ENABLED, DISABLED = "enabledMcpjsonServers", "disabledMcpjsonServers"


def install(repository, dry_run: bool = False) -> dict:
    root = _root(repository)
    mcp_text, mcp = _read(root, MCP_RELATIVE)
    settings_text, settings = _read(root, SETTINGS_RELATIVE)
    new_mcp, new_settings = copy.deepcopy(mcp), copy.deepcopy(settings)
    servers = new_mcp.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        raise HookInstallError(f'"mcpServers" in {MCP_RELATIVE} is not an object; nothing was written')
    if servers.get(NAME, SERVER) != SERVER:
        raise HookInstallError(f'{MCP_RELATIVE} already has another server called "{NAME}"; nothing was written')
    servers[NAME] = dict(SERVER)
    enabled, disabled = _list(settings, ENABLED), _list(settings, DISABLED)
    if NAME not in enabled and NAME not in disabled:
        new_settings[ENABLED] = [*enabled, NAME]
    return _finish(root, [(MCP_RELATIVE, mcp_text, mcp, new_mcp), (SETTINGS_RELATIVE, settings_text, settings, new_settings)], dry_run)


def uninstall(repository, dry_run: bool = False) -> dict:
    root = _root(repository)
    mcp_text, mcp = _read(root, MCP_RELATIVE)
    settings_text, settings = _read(root, SETTINGS_RELATIVE)
    new_mcp, new_settings = copy.deepcopy(mcp), copy.deepcopy(settings)
    servers = new_mcp.get("mcpServers")
    if isinstance(servers, dict) and servers.get(NAME) == SERVER:
        del servers[NAME]
        if not servers:
            del new_mcp["mcpServers"]
        left = [name for name in _list(settings, ENABLED) if name != NAME]
        if left:
            new_settings[ENABLED] = left
        else:
            new_settings.pop(ENABLED, None)
    return _finish(root, [(MCP_RELATIVE, mcp_text, mcp, new_mcp), (SETTINGS_RELATIVE, settings_text, settings, new_settings)], dry_run)


# --- internals ---------------------------------------------------------------------------------------------------

def _root(repository) -> Path:
    root = Path(repository).expanduser()
    if not root.is_dir():
        raise HookInstallError(f"not a directory: {root}")
    root = root.resolve()
    for relative in (".claude", SETTINGS_RELATIVE, MCP_RELATIVE):
        if (root / relative).is_symlink():
            raise HookInstallError(f"{relative} is a symlink; refusing to write through it")
    if (root / ".claude").exists() and not (root / ".claude").is_dir():
        raise HookInstallError(".claude exists and is not a directory")
    return root


def _read(root: Path, relative: str):
    path = root / relative
    if not path.exists():
        return "", {}
    if not path.is_file():
        raise HookInstallError(f"{relative} is not a regular file")
    try:
        text = path.read_text(encoding="utf-8")
        value = json.loads(text) if text.strip() else {}
    except (ValueError, RecursionError) as exc:  # JSONDecodeError, UnicodeDecodeError; too deeply nested
        raise HookInstallError(f"{relative} is not valid JSON ({exc}); fix it first, nothing was written") from None
    if not isinstance(value, dict):
        raise HookInstallError(f"{relative} is not a JSON object; nothing was written")
    return text, value


def _list(settings: dict, key: str) -> list:
    value = settings.get(key, [])
    if not isinstance(value, list):
        raise HookInstallError(f'"{key}" in {SETTINGS_RELATIVE} is not a list; nothing was written')
    return value


def _finish(root: Path, changes, dry_run: bool) -> dict:
    diff, changed = [], []
    for relative, old_text, old, new in changes:
        text = old_text if new == old else json_text(new, relative)
        changed.append((relative, text, text != old_text))
        diff += difflib.unified_diff(old_text.splitlines(keepends=True), text.splitlines(keepends=True),
                                     fromfile=f"a/{relative}", tofile=f"b/{relative}")
    if not dry_run:
        for relative, text, differs in changed:
            if differs:
                _write(root / relative, text, mode=0o644)
    return {"repository": str(root), "mcp_changed": changed[0][2], "settings_changed": changed[1][2], "diff": "".join(diff)}
