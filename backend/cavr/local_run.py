"""What every local capture point shares: one CAVR run with the base policy, a deadline and the evidence lines.

Used by the Claude Code hook (`agent_hook`), `asent check` (`local_check`), and through them the venv guard, the
pre-commit check and `asent mcp`, so that all of them give the same verdict and the same text.

`LocalRun.verify` is `pipeline.verify_request` with the run's store, quarantine, advisory cache and deep analyzer;
`LocalRun.repair` is `repair_proposal.propose_repair` for REJECTED packages with what is left of the deadline.
`evidence_lines` gives the OSV, deep and repair lines of one package. `SETTINGS` replaces the outside world in
tests (PyPI transport, OSV, store, deep analyzer, policy reader, data directory).
"""
from __future__ import annotations

import contextlib
import os
import sys
import threading
import time
from pathlib import Path

DEADLINE_SECONDS = 270
# Git sets some of these while a hook runs, for the repository the hook belongs to. A check reads the repository it was
# asked about, so they are dropped (GIT_INDEX_FILE is kept only for a check of what is staged there).
# Every GIT_* variable is dropped except these, which name no other repository, index or object.
KEPT_GIT_VARIABLES = {"GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT", "GIT_ASKPASS", "GIT_SSH",
                      "GIT_SSH_COMMAND", "GIT_EDITOR", "GIT_PAGER", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE",
                      "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE"}
DEEP_BUDGET = {"runs": 8, "run_seconds": 20, "package_seconds": 120, "gate_run_seconds": 150}  # fixed: part of the cache key
REPAIR_SECONDS = 60
REPAIR_MARGIN_SECONDS = 10
SETTINGS = {"transport": None, "osv": None, "advisory_cache_dir": None, "live_advisories": True, "quarantine_dir": None,
            "knowledge": None, "store": "default", "deep": "sandbox", "repair": True, "data_dir": None,
            "policy_reader": None}
CLOCK = time.monotonic


class LocalRun:
    """The CAVR context of one local call: store, data directories, deep stage, deadline and the time used."""

    def __init__(self, settings, started, deadline, what="hook"):
        from backend.config import DATA
        from backend.cavr.pipeline import default_quarantine_dir
        self.settings, self.started, self.deadline, self.what = settings, started, deadline, what
        self.data_root = Path(settings["data_dir"]) if settings["data_dir"] else Path(DATA) / "cavr"
        self.quarantine = Path(settings["quarantine_dir"]) if settings["quarantine_dir"] else default_quarantine_dir()
        self.advisory_cache = settings["advisory_cache_dir"] or self.data_root / "advisories"
        self.store = _store(settings["store"])
        self.deep, self.deep_note = self._deep(settings["deep"])
        self.seconds = {"verify": 0.0, "deep": 0.0, "repair": 0.0}

    def left(self) -> float:
        return self.deadline - (CLOCK() - self.started)

    def _deep(self, deep):
        if deep is None:
            return None, "deep stage off: no deep analyzer configured"
        if deep != "sandbox":
            return deep, "deep stage on (given analyzer)"
        try:
            from backend.cavr import sandbox_image
            from backend.cavr.sandbox_deep import SandboxDeepAnalyzer
            identity = sandbox_image.image_identity()
        except Exception as exc:
            return None, f"deep stage off: {type(exc).__name__}: {exc}"
        if not identity.get("ok"):
            return None, f"deep stage off: {identity.get('reason')}"
        analyzer = SandboxDeepAnalyzer(identity, self.quarantine, self.data_root / "deep", budget=DEEP_BUDGET)
        return analyzer, f"deep stage on (image {str(analyzer.image_id)[:19]}, at most {DEEP_BUDGET['gate_run_seconds']} s)"

    def verify(self, record, project, policy) -> dict:
        from backend.cavr.pipeline import verify_request
        settings = self.settings
        start = CLOCK()
        verdict = verify_request(record, project, policy, self.store, transport=settings["transport"],
                                 osv=settings["osv"], quarantine_dir=self.quarantine,
                                 advisory_cache_dir=self.advisory_cache, live_advisories=settings["live_advisories"],
                                 knowledge=settings["knowledge"], deep=self.deep)
        self.seconds["verify"] += CLOCK() - start
        for package in verdict.get("packages") or []:
            elapsed = ((package.get("evidence") or {}).get("deep") or {}).get("elapsed_seconds")
            if isinstance(elapsed, (int, float)):
                self.seconds["deep"] += elapsed
        return verdict

    def repair(self, verdict, project, policy, requirements_file=None) -> dict:
        """{"name==version": repair block} for every REJECTED package of `verdict`, within the time left."""
        repairs = {}
        if not self.settings["repair"]:
            return repairs
        from backend.cavr.repair_proposal import no_repair, not_attempted, propose_repair
        for package in verdict.get("packages") or []:
            if package.get("status") != "REJECTED":
                continue
            label = f"{package.get('package')}=={package.get('version')}"
            budget = min(REPAIR_SECONDS, self.left() - REPAIR_MARGIN_SECONDS)
            if budget <= 1:
                repairs[label] = not_attempted(package.get("package"), package.get("version"), package,
                                               "HOOK_DEADLINE", f"no time left inside the {self.what}'s deadline")
                continue
            start = CLOCK()
            try:
                repairs[label] = propose_repair(
                    verdict, package, project_dir=project, policy=policy, requirements_file=requirements_file,
                    budget_seconds=budget,
                    transport=self.settings["transport"], osv=self.settings["osv"],
                    advisory_cache_dir=self.advisory_cache, live_advisories=self.settings["live_advisories"],
                    knowledge=self.settings["knowledge"], work_dir=self.data_root / "repair")
            except Exception as exc:
                repairs[label] = no_repair(package.get("package"), package.get("version"), package,
                                           "INTERNAL_ERROR", f"repair failed: {type(exc).__name__}: {exc}")
            finally:
                self.seconds["repair"] += CLOCK() - start
        return repairs

    def time_line(self) -> str:
        seconds = self.seconds
        return (f"Time: {CLOCK() - self.started:.1f} s of the {self.what}'s {self.deadline:g} s (verification "
                f"{seconds['verify']:.1f} s, of which deep {seconds['deep']:.1f} s; repair {seconds['repair']:.1f} s).")


def _store(store):
    if store != "default":
        return store
    try:
        from backend.cavr.storage import CavrStorage
        return CavrStorage()
    except Exception:
        return None  # no cache and no log; the verdict itself does not depend on it


def evidence_lines(package: dict, repair: dict | None, deep_note: str | None) -> dict:
    """{"osv_ids", "osv", "deep", "repair"} of one package verdict; a line is None when there is nothing to say."""
    from backend.cavr.advisories import summarise_ids
    from backend.cavr.gate_adapter import deep_row as report_deep_row
    from backend.commands.report import cavr_deep
    evidence = package.get("evidence") or {}
    ids = [str(match.get("id")) for advisory in evidence.get("advisories") or []
           for match in advisory.get("affected") or []]
    deep = None
    deep_row = report_deep_row(evidence)
    if deep_row is not None:
        # The same text as `asent report` (backend/commands/report.py: cavr_deep), from a one-row report.
        report = {"modules": {"CAVR": {"evidence_id": "local"}}, "assurance": {"evidence": [{"evidence_id": "local",
                  "details": {"pipeline": [{"packages": [{"name": package.get("package"),
                                                          "version": package.get("version"), "deep": deep_row}]}]}}]}}
        deep = " ".join(line.strip().removeprefix("CAVR ") for line in cavr_deep(report)) or None
    elif package.get("escalated"):
        deep = f"deep: not run ({deep_note or 'no deep stage'})"
    return {"osv_ids": ids, "osv": f"OSV: {len(ids)} advisories: {summarise_ids(ids)}" if ids else None,
            "deep": deep, "repair": repair_line(repair) if repair is not None else None}


def repair_line(repair: dict) -> str:
    """One line for a repair block (backend/cavr/repair_proposal.py); the proposal is never applied."""
    if repair.get("result") != "PROPOSED":
        kind = "not attempted" if repair.get("result") == "NOT_ATTEMPTED" else "no repair found"
        return f"repair: {kind} ({repair.get('rule')}: {repair.get('reason')})"
    parts = []
    pin = repair.get("pin")
    if isinstance(pin, dict):
        parts.append(f"pin {pin.get('requirement')} (re-check {(pin.get('recheck') or {}).get('status')})")
    removal = repair.get("removal")
    if isinstance(removal, dict):
        parts.append(f"remove {removal.get('name')}")
    return f"repair: proposes {' or '.join(parts) or 'a change'}; not applied"


def clean_git_environment(keep_index: bool = False) -> None:
    """Drop git's variables from this process (for the one-shot commands, before any git process is started)."""
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        if name not in KEPT_GIT_VARIABLES and not (keep_index and name == "GIT_INDEX_FILE"):
            del os.environ[name]


def bounded(work, deadline: float):
    """Run `work()` in a thread: ("done", value), ("error", exception) or ("late", None) after `deadline` seconds.

    What the work prints goes to stderr, so it cannot corrupt a JSON answer on stdout. A late thread is a daemon:
    it ends with the process.
    """
    box = {}

    def target():
        try:
            with contextlib.redirect_stdout(sys.stderr):
                box["value"] = work()
        except BaseException as exc:  # the caller reports it as "unknown", never as a pass
            box["error"] = exc

    worker = threading.Thread(target=target, name="cavr-local", daemon=True)
    worker.start()
    worker.join(deadline)
    if "value" in box:
        return "done", box["value"]
    if "error" in box:
        return "error", box["error"]
    return "late", None
