"""Codex Stop hook: run the shared ASENT gate and request one repair pass on non-accept."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from backend.config import DATA


def _emit(value):
    sys.stdout.write(json.dumps(value, separators=(",", ":")) + "\n")


def stop(input_stream=None, runner=subprocess.run, environ=None, output=None):
    env = os.environ if environ is None else environ
    stdout = sys.stdout if output is None else output
    try:
        event = json.load(input_stream or sys.stdin)
        root = Path(event.get("cwd") or env.get("PWD") or ".").resolve()
        already_continued = event.get("stop_hook_active") is True
        if not (root / ".asent" / "config.json").is_file():
            stdout.write(json.dumps({"systemMessage": "ASENT skipped: this repository has no reviewed .asent/config.json."}) + "\n")
            return 0
        proc = runner(["asent", "gate", "--json", "--repository", str(root), "--head", "WORKTREE",
                       "--output-dir", str(root), "--runtime-dir", str(DATA)],
                      cwd=str(root), text=True, capture_output=True, timeout=900)
        try:
            report = json.loads(proc.stdout)
        except (TypeError, json.JSONDecodeError):
            report = {}
        decision = report.get("decision") if isinstance(report, dict) else None
        run_id = report.get("run_id") if isinstance(report, dict) else None
        report_path = root / "asent-report.json"
        log_dir = Path(env.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "asent/codex-hooks"
        log_dir.mkdir(parents=True, exist_ok=True)
        with (log_dir / "runs.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps({"repository": str(root), "decision": decision, "run_id": run_id,
                                  "exit_code": proc.returncode, "report": str(report_path)}, separators=(",", ":")) + "\n")
        if decision not in ("ACCEPT", "REVIEW", "BLOCK"):
            message = (proc.stderr or proc.stdout or "ASENT did not produce a valid gate report")[-1500:]
            stdout.write(json.dumps({"systemMessage": f"ASENT gate could not be verified: {message}"}) + "\n")
            return 0
        summary = f"ASENT {decision}; report {report_path}" + (f"; run {run_id}" if run_id else "")
        if decision != "ACCEPT" and not already_continued:
            reason = "\n".join(report.get("reasons") or [])
            continuation = (f"ASENT ran the shared gate and returned {decision}. {reason}\n"
                            f"Read {report_path}, address the actual findings without weakening the trusted policy, "
                            "then stop so ASENT can verify once more.")
            stdout.write(json.dumps({"decision": "block", "reason": continuation}) + "\n")
        else:
            final = summary
            if decision != "ACCEPT":
                final += "; remaining findings: " + "; ".join(report.get("reasons") or [])
            stdout.write(json.dumps({"systemMessage": final}) + "\n")
        return 0
    except Exception as exc:  # hook protocol must always produce JSON on stdout
        stdout.write(json.dumps({"systemMessage": f"ASENT hook could not run: {type(exc).__name__}: {exc}"}) + "\n")
        return 0


def _read(path):
    if path.is_symlink():
        raise ValueError(f"refusing symlinked Codex hook config: {path}")
    if not path.exists():
        return {}, ""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict):
        raise ValueError(f"invalid Codex hook config: {path}")
    return data, path.read_text(encoding="utf-8")


def configure(repository, install=True, dry_run=False):
    root = Path(repository).resolve()
    directory = root / ".codex"
    path = directory / "hooks.json"
    if directory.is_symlink():
        raise ValueError(f"refusing symlinked Codex config directory: {directory}")
    data, old = _read(path)
    hooks = data.setdefault("hooks", {})
    entries = hooks.setdefault("Stop", [])
    if not isinstance(entries, list):
        raise ValueError("Codex hooks.Stop must be an array")
    command = "asent hook codex-stop"
    ours = lambda item: isinstance(item, dict) and item.get("type") == "command" and item.get("command") == command
    kept = [entry for entry in entries if not (isinstance(entry, dict) and isinstance(entry.get("hooks"), list)
            and any(ours(h) for h in entry["hooks"]))]
    if install:
        kept.append({"hooks": [{"type": "command", "command": command, "timeout": 900,
                                "statusMessage": "Running the ASENT shared gate"}]})
    if kept:
        hooks["Stop"] = kept
    else:
        hooks.pop("Stop", None)
        if not hooks:
            data.pop("hooks", None)
    new = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if not dry_run and new != old:
        directory.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(path.name + ".tmp")
        temp.write_text(new, encoding="utf-8")
        os.replace(temp, path)
    return {"path": str(path), "changed": new != old, "installed": install and not dry_run,
            "dry_run": dry_run, "diff": old != new}
