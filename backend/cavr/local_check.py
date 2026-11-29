"""`asent check`: CAVR on changed dependency files, for the editor, the pre-commit hook and the terminal. Fail closed.

`check(start, files=None, staged=False)` verifies the dependency files of the repository containing `start`:

    files given            those files (they must be dependency files of the repository)
    no files               every dependency file that differs from the base, and untracked ones
    staged=True            only dependency files staged for commit (and among `files`, when given)

What is compared, per kind of file (`dependency_kind`):

    *requirements*.txt,    the edit base -> working tree (staged: HEAD -> index): only added or changed lines are
    and the base config's  verified, as the gate's verify "changed" does
    requirements_files     (manifest_parser.capture_requirements_edit)
    dependencies.lock.json a change re-checks every line of the base config's requirements files
    a file one of them     the same: `-r` in a file that did not change itself (`included`); `-c` files are UNRESOLVED
    includes
    pyproject.toml         UNRESOLVED when anything changed outside what is known to name no dependency
                           (`HARMLESS_TOOLS`, `HARMLESS_PROJECT_KEYS`): CAVR does not verify pyproject dependencies
    poetry.lock, uv.lock,  a change is UNRESOLVED: not verified by CAVR
    pylock.toml, *constraints*.txt, *requirements*.in, Pipfile, setup.py, ...

Which files are dependency files may not depend on a policy that cannot be read: the names in the base's config count,
and those in `.asent/config.json` of HEAD, the index and the working tree (`local_requirements_files`). What is allowed
is still only the base's policy.

The base and the policy are the remote-tracking base branch's (`base_policy.read_base_policy`). With `staged` the
project (lockfile, code for the capability contract) is the index itself, exported blob by blob, so the working tree
cannot stand in for what is committed. Symlinks are not followed.

The report (`SCHEMA`) has the worst status over all files: REJECTED, then BLOCK, then UNRESOLVED, then VERIFIED, and
`exit_code` 0 VERIFIED (also when nothing changed), 1 REJECTED or BLOCK, 2 UNRESOLVED (also every error and the
deadline). Each file has `rows`, one per checked line: line, origin, requirement, package, version, status, stage,
rule, reason, osv_ids, deep, repair. `check` never raises.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path, PurePosixPath

from backend.cavr.base_policy import read_base_policy
from backend.cavr.local_run import CLOCK, DEADLINE_SECONDS, SETTINGS, LocalRun, bounded, evidence_lines

SCHEMA = "asent.check.v1"
LOCKFILE = "dependencies.lock.json"
UNSUPPORTED = {"poetry.lock", "uv.lock", "pdm.lock", "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg"}
UNSUPPORTED_PATTERNS = ("pylock.toml", "pylock.*.toml", "*constraints*.txt", "*requirements*.in")
ORDER = ("REJECTED", "BLOCK", "UNRESOLVED", "VERIFIED")
EXIT_CODES = {"VERIFIED": 0, "REJECTED": 1, "BLOCK": 1, "UNRESOLVED": 2}
# What in pyproject.toml is known to name no dependency. Everything else counts, also a table nobody knew when this was
# written: a changed unknown table is UNRESOLVED, never VERIFIED.
HARMLESS_PROJECT_KEYS = {"name", "version", "description", "readme", "license", "license-files", "authors", "maintainers", "keywords",
                         "classifiers", "urls", "scripts", "gui-scripts", "entry-points", "requires-python"}
HARMLESS_TOOLS = {"ruff", "pytest", "mypy", "black", "isort", "coverage", "pylint", "flake8", "pyright", "basedpyright", "bandit",
                  "codespell", "towncrier", "vulture", "interrogate",
                  "pydocstyle", "typos", "autopep8", "yapf", "docformatter"}
MAX_FILE_BYTES = 1_000_000
MAX_INCLUDES = 200
CONFIG = ".asent/config.json"
INCLUDE = re.compile(r"^\s*(?:(-r|--requirement)|(-c|--constraint))(?:\s+|\s*=\s*|(?<=-[rc]))(\S+)", re.MULTILINE)
GIT_TIMEOUT = 60


class CheckError(Exception):
    """The check cannot be done; reported as UNRESOLVED (exit 2)."""


def dependency_kind(name: str) -> str | None:
    """"requirements", "pyproject", "lockfile" or "unsupported" for a repository-relative path; None for other files."""
    path = PurePosixPath(name)
    if fnmatch.fnmatchcase(path.name, "*requirements*.txt") or (path.suffix == ".txt" and "requirements" in path.parts[:-1]):
        return "requirements"
    if path.name == "pyproject.toml":
        return "pyproject"
    if name == LOCKFILE:
        return "lockfile"
    if path.name in UNSUPPORTED or any(fnmatch.fnmatchcase(path.name, pattern) for pattern in UNSUPPORTED_PATTERNS) \
            or (path.suffix == ".in" and "requirements" in path.parts[:-1]):
        return "unsupported"
    return None


def check(start, files=None, staged: bool = False, settings=None, deadline: float | None = None) -> dict:
    """The report of one check. Never raises."""
    deadline = DEADLINE_SECONDS if deadline is None else deadline
    settings = {**SETTINGS, **(settings or {})}
    started = CLOCK()
    report = {"schema": SCHEMA, "mode": "staged" if staged else "working-tree", "status": "UNRESOLVED", "exit_code": 2,
              "repository": None, "base": None, "policy": None, "files": [], "reasons": [], "time": None}
    kind, value = bounded(lambda: _check(Path(start), files, staged, settings, started, deadline, dict(report)), deadline)
    if kind == "done":
        return value
    if kind == "late":
        reason = f"CAVR did not finish within {deadline:g} s (the check's deadline)"
    elif isinstance(value, CheckError):
        reason = str(value)
    else:
        reason = f"internal error in the CAVR check: {type(value).__name__}: {value}"
    return {**report, "reasons": [reason]}


def render(report: dict) -> str:
    """The report as text."""
    lines = [f"CAVR check: {report['status']} ({report['mode']})"]
    lines += ["  " + reason for reason in report["reasons"]]
    for file in report["files"]:
        if not file["rows"]:
            lines.append(f"  {file['file']}: {file['status']} {file['rule']}: {file['reason']}")
        for row in file["rows"]:
            lines.append(f"  {row['origin']}: {row['requirement']}: {row['status']} {row['rule']}: {row['reason']}")
            lines += ["      " + row[key] for key in ("osv", "deep", "repair") if row.get(key)]
    if report["policy"]:
        lines.append(f"Policy: {report['policy']}.")
    if report["time"]:
        lines.append(report["time"])
    text = "\n".join(lines) + "\n"
    return text.encode("utf-8", "backslashreplace").decode("utf-8")  # a file name that is not text must not stop the print


# --- internals ---------------------------------------------------------------------------------------------------

def _check(start: Path, files, staged: bool, settings: dict, started: float, deadline: float, report: dict) -> dict:
    from backend.gate.defaults import top_level
    if not start.is_dir():
        raise CheckError(f"not a directory: {start}")
    start = start.resolve()
    top = top_level(start)
    if top is None:
        raise CheckError(f"{start} is not inside a git repository")
    top = top.resolve()
    report["repository"] = str(top)
    policy = (settings["policy_reader"] or read_base_policy)(top)
    report["base"] = policy.get("base")
    local, config_readable = local_requirements_files(top)
    kinds = included(top, {*(policy.get("requirements_files") or []), *local}, staged)
    kind = lambda name: kinds.get(name) or dependency_kind(name)
    asked = None if files is None else [_asked(top, start, name, kind) for name in files]
    if staged:
        head = _git(top, "rev-parse", "--verify", "--quiet", "HEAD^{commit}", check=False).decode().strip()
        before = head or _git(top, "hash-object", "-t", "tree", "--stdin", input=b"").decode().strip()
        changed = _names(_git(top, "diff-index", "--cached", "--name-only", "-z", "--no-renames", before))
        names = [name for name in changed if kind(name) and (asked is None or name in asked)]
        unknown = [name for name in changed if not kind(name)]
    else:
        before = (policy.get("base") or {}).get("sha")
        names = asked if asked is not None else _changed(top, before, kind)
        unknown = [] if asked is not None else _changed(top, before, lambda name: not kind(name))
    for name in asked or []:
        in_git = _git(top, "ls-files", "-z", "--", name) if staged else b""
        in_base = _git(top, "ls-tree", "-z", "--full-tree", before, "--", name) if before else b""
        if not in_git and not in_base and (staged or not os.path.lexists(top / name)):
            raise CheckError(f"{name}: no such file, neither {'staged nor in HEAD' if staged else 'here nor in the base'}")
    report["files"] = []
    if policy["result"] != "OK" and not config_readable and unknown:
        raise CheckError(f"neither the base policy ({policy['reason']}) nor {CONFIG} can be read, so which of the changed files are "
                         "dependency files is not known")
    if not names:
        report.update(status="VERIFIED", exit_code=0, reasons=["no dependency file " + ("is staged" if staged else "changed")])
        return report
    if policy["result"] != "OK":
        report["files"] = [{**_file(name, "UNRESOLVED", policy["rule"], policy["reason"]), "kind": kind(name)} for name in names]
    else:
        report["policy"] = policy["reason"]
        run = LocalRun(settings, started, deadline, what="check")
        with tempfile.TemporaryDirectory(prefix="asent-check-") as work:
            project = _index_export(top, Path(work)) if staged else top
            context = _Context(top, project, before, staged, policy, run, Path(work))
            report["files"] = [{**context.file(name, kind(name)), "kind": kind(name)} for name in names]
        report["time"] = run.time_line()
    statuses = [file["status"] for file in report["files"]]
    report["status"] = next(status for status in ORDER if status in statuses)
    report["exit_code"] = EXIT_CODES[report["status"]]
    report["reasons"] = []
    return report


class _Context:
    """One check: where the old and new versions of a file are, and the CAVR run."""

    def __init__(self, top, project, before, staged, policy, run, work):
        self.top, self.project, self.before, self.staged = top, project, before, staged
        self.policy, self.run, self.work = policy, run, work
        self.count = 0

    def file(self, name: str, kind: str) -> dict:
        try:
            old, new = self.old(name), self.new(name)
        except CheckError as exc:
            return _file(name, "UNRESOLVED", "FILE_UNREADABLE", str(exc))
        if kind == "requirements":
            return self.requirements(name, old, new)
        if old == new:
            return _file(name, "VERIFIED", "NO_DEPENDENCY_CHANGE", "unchanged")
        if kind == "pyproject":
            return _pyproject(name, old, new)
        if kind == "lockfile":
            return self.lockfile(name)
        return _file(name, "UNRESOLVED", "MANIFEST_NOT_VERIFIED",
                     f"CAVR does not verify {PurePosixPath(name).name}; the dependencies it names are not checked")

    def requirements(self, name, old, new) -> dict:
        from backend.cavr.manifest_parser import capture_requirements_edit
        record = capture_requirements_edit(self.snapshot(name, old), self.snapshot(name, new))
        return self.verified(name, record, name)

    def lockfile(self, name) -> dict:
        from backend.cavr.capture import parse_pip_command
        files = [f for f in self.policy["requirements_files"] if (self.project / f).is_file()]
        if not files:
            return _file(name, "UNRESOLVED", "NO_REQUIREMENTS_FILE",
                         "the lockfile changed and none of the configured requirements files exists to re-check")
        results = []
        for requirements in files:
            record = parse_pip_command(["pip", "install", "-r", requirements], cwd=self.project)
            results.append(self.verified(name, record, requirements))
        worst = min(results, key=lambda result: ORDER.index(result["status"]))
        return {**worst, "rows": [row for result in results for row in result["rows"]]}

    def verified(self, name, record, requirements_file) -> dict:
        project, policy = self.project, self.policy["policy"]
        verdict = self.run.verify(record, project, policy)
        repairs = self.run.repair(verdict, project, policy, requirements_file=requirements_file)
        rows = [self.row(item, None, "UNRESOLVED", "capture", "CAPTURE_INCOMPLETE", item["reason"])
                for key in ("unsupported", "errors") for item in record.get(key) or []]
        decisions = (verdict.get("gate") or {}).get("decisions") or []
        permitted = (verdict.get("gate") or {}).get("result") == "PERMITTED"
        for index, requirement in enumerate(record["requirements"]):
            decision = decisions[index] if index < len(decisions) else None
            rows.append(self.requirement_row(requirement, decision, permitted, verdict, repairs))
        rows.sort(key=lambda row: (row["origin"].rpartition(":")[0], row["line"] or 0))
        status = verdict["status"]
        worst = next((s for s in ORDER if s in [status, *(row["status"] for row in rows)]), "UNRESOLVED")
        return _file(name, worst, verdict["rule"], verdict["reason"], rows)

    def requirement_row(self, requirement, decision, permitted, verdict, repairs) -> dict:
        if decision is None:
            return self.row(requirement, None, "UNRESOLVED", "gate", verdict["rule"], verdict["reason"])
        if decision["result"] != "PERMITTED":
            return self.row(requirement, decision, decision["result"], "gate", decision["rule"], decision["reason"])
        if not permitted:
            return self.row(requirement, decision, "UNRESOLVED", "gate", "NOT_CHECKED",
                            "permitted by the requirement gate, but not verified because another line was not")
        packages = [p for p in verdict.get("packages") or []
                    if (p.get("package"), p.get("version")) == (decision["package"], decision["version"])]
        if not packages:
            return self.row(requirement, decision, "UNRESOLVED", "internal", "NO_PACKAGE_VERDICT",
                            "the pipeline returned no verdict for this line")
        package = min(packages, key=lambda p: ORDER.index(p["status"]) if p["status"] in ORDER else 0)
        found = evidence_lines(package, repairs.get(f"{package['package']}=={package['version']}"), self.run.deep_note)
        return self.row(requirement, decision, package["status"], package["stage"], package["rule"], package["reason"], found)

    def row(self, item, decision, status, stage, rule, reason, found=None) -> dict:
        origin = str(item.get("origin") or "").removeprefix(str(self.project.resolve()) + os.sep)
        line = origin.rpartition(":")[2]
        found = found or {}
        return {"line": int(line) if line.isdigit() else None, "origin": origin, "requirement": item.get("raw"),
                "package": (decision or {}).get("package"), "version": (decision or {}).get("version"),
                "status": status, "stage": stage, "rule": rule, "reason": reason,
                "osv_ids": found.get("osv_ids") or [], "osv": found.get("osv"), "deep": found.get("deep"),
                "repair": found.get("repair")}

    # --- the two versions of a file ---

    def old(self, name) -> bytes | None:
        entry = _git(self.top, "ls-tree", "-z", "--full-tree", self.before, "--", name)
        if not entry:
            return None
        mode, kind, obj = entry.split(b"\t", 1)[0].split()[:3]
        return self._blob(name, mode, obj)

    def new(self, name) -> bytes | None:
        if self.staged:
            entries = [e for e in _git(self.top, "ls-files", "-s", "-z", "--", name).split(b"\0") if e]
            if not entries:
                return None
            mode, obj, stage = entries[0].split(b"\t", 1)[0].split()
            if len(entries) != 1 or stage != b"0":
                raise CheckError(f"{name} has unresolved merge conflicts in the index")
            return self._blob(name, mode, obj)
        path = self.top / name
        if not os.path.lexists(path):
            return None
        if path.resolve() != path or not path.is_file():
            raise CheckError(f"{name} is a symlink (or lies behind one) or not a regular file; it is not read")
        with open(path, "rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise CheckError(f"{name} is larger than {MAX_FILE_BYTES} bytes")
        return data

    def _blob(self, name, mode, obj) -> bytes:
        if mode not in (b"100644", b"100755"):
            raise CheckError(f"{name} is not a regular file in git (mode {mode.decode()})")
        return _git(self.top, "cat-file", "blob", obj.decode())

    def snapshot(self, name, data: bytes | None) -> dict:
        from backend.cavr.manifest_parser import snapshot_requirements
        self.count += 1
        path = self.work / f"snapshot-{self.count}"
        if data is not None:
            path.write_bytes(data)
        snapshot = snapshot_requirements(path)
        if snapshot["error"]:
            snapshot["error"] = snapshot["error"].replace(str(path), name).replace(str(path.resolve()), name)
        snapshot["path"] = name  # the origin of every line reads "requirements.txt:3"
        return snapshot


def _file(name, status, rule, reason, rows=()) -> dict:
    return {"file": name, "kind": dependency_kind(name), "status": status, "rule": rule, "reason": reason, "rows": list(rows)}


def _pyproject(name, old, new) -> dict:
    if new is None:
        return _file(name, "VERIFIED", "NO_DEPENDENCY_CHANGE", "the file was removed")
    try:
        before, after = ({} if data is None else tomllib.loads(data.decode("utf-8")) for data in (old, new))
        changed = _dependency_tables(before) != _dependency_tables(after)
    except (ValueError, AttributeError) as exc:  # TOMLDecodeError and UnicodeDecodeError are ValueErrors
        return _file(name, "UNRESOLVED", "PYPROJECT_UNREADABLE", f"{name} cannot be read as TOML: {exc}")
    if not changed:
        return _file(name, "VERIFIED", "NO_DEPENDENCY_CHANGE", "no dependency table changed")
    return _file(name, "UNRESOLVED", "PYPROJECT_NOT_VERIFIED",
                 "a table that can name dependencies changed, and CAVR does not verify pyproject dependencies; list the "
                 "exact pins in a requirements file")


def _dependency_tables(document: dict) -> dict:
    """`document` without what is known to name no dependency."""
    left = {}
    for key, value in document.items():
        if key == "project" and isinstance(value, dict):
            value = {name: item for name, item in value.items() if name not in HARMLESS_PROJECT_KEYS}
        elif key == "tool" and isinstance(value, dict):
            value = {name: item for name, item in value.items() if name not in HARMLESS_TOOLS}
        if value not in ({}, None):
            left[key] = value
    return left


def local_requirements_files(top: Path) -> tuple[set[str], bool]:
    """The requirements files `.asent/config.json` of HEAD, the index and the working tree name, and whether all were readable."""
    texts, names, readable = [], set(), True
    for spec in (f"HEAD:{CONFIG}", f":{CONFIG}"):
        if _git(top, "rev-parse", "--verify", "--quiet", spec, check=False):
            texts.append(_git(top, "cat-file", "blob", spec, check=False))
    path = top / CONFIG
    if os.path.lexists(path):
        try:
            texts.append(path.read_bytes() if path.resolve() == path else b"")
        except OSError:
            readable = False
    for text in texts:
        try:
            names |= {PurePosixPath(name).as_posix() for name in json.loads(text)["modules"]["CAVR"]["requirements_files"]}
        except KeyError:
            pass  # it names none
        except (ValueError, TypeError, RecursionError):
            readable = False
    return names, readable


def included(top: Path, configured: set[str], staged: bool) -> dict[str, str]:
    """name -> kind for the configured files and every file that requirements files include, followed over several steps."""
    tracked = _names(_git(top, "ls-files", "-z")) + ([] if staged else _names(_git(top, "ls-files", "-z", "--others", "--exclude-standard",
                                                                                 user_config=True)))
    kinds = dict.fromkeys(configured, "requirements")
    waiting = sorted({*configured, *(name for name in tracked if dependency_kind(name) == "requirements")})
    seen = set(waiting)
    while waiting:
        name = waiting.pop()
        for flag, _, target in INCLUDE.findall(_text(top, name, staged)):
            path = os.path.normpath(os.path.join(os.path.dirname(name), target.strip("'\"")))
            if path.startswith(("..", "/")) or "://" in target or path in seen:
                continue
            if len(seen) >= MAX_INCLUDES + len(tracked):
                raise CheckError("the requirements files include too many files")
            seen.add(path)
            kinds[path] = "requirements" if flag else "unsupported"
            waiting.append(path)
    return kinds


def _text(top: Path, name: str, staged: bool) -> str:
    """The new version of a file for finding includes only; what cannot be read is refused when the file itself is checked."""
    if staged:
        data = _git(top, "cat-file", "blob", f":{name}", check=False)
    else:
        path = top / name
        try:
            data = b""
            if path.is_file() and path.resolve() == path:
                with open(path, "rb") as handle:
                    data = handle.read(MAX_FILE_BYTES)
        except OSError:
            data = b""
    return data.decode("utf-8", "replace")


def _asked(top: Path, start: Path, name, kind) -> str:
    path = Path(os.path.normpath(start / str(name)))
    try:
        relative = path.relative_to(top).as_posix()
    except ValueError:
        raise CheckError(f"{name} is not inside the repository {top}") from None
    if kind(relative) is None:
        raise CheckError(f"{relative} is not a dependency file CAVR checks (*requirements*.txt, the configured ones, pyproject.toml, "
                         f"{LOCKFILE}, {', '.join(sorted(UNSUPPORTED))})")
    return relative


def _changed(top: Path, base_sha: str | None, kind) -> list[str]:
    """Dependency files that differ from the base, and untracked ones; without a base, every dependency file."""
    names = _names(_git(top, "ls-files", "-z", "--others", "--exclude-standard", user_config=True))  # with global excludes
    if base_sha:
        names += _names(_git(top, "diff-index", "--name-only", "-z", "--no-renames", "--ignore-submodules", base_sha))
    else:
        names += _names(_git(top, "ls-files", "-z"))
    return sorted({name for name in names if kind(name)})


def _index_export(top: Path, work: Path) -> Path:
    from backend.integrations.git_adapter import export_commit
    tree = _git(top, "write-tree").decode().strip()
    try:
        return export_commit(top, tree, work / "index")
    except (ValueError, RuntimeError) as exc:
        raise CheckError(f"the staged files cannot be exported: {exc}") from None


def _names(output: bytes) -> list[str]:
    return [item.decode("utf-8", "surrogateescape") for item in output.split(b"\0") if item]


def _git(cwd, *args, input=None, check=True, user_config=False) -> bytes:
    """git's stdout. No hooks, fsmonitor, system or global config, prompts or replace objects; paths are literal."""
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
           "GIT_NO_REPLACE_OBJECTS": "1", "GIT_LITERAL_PATHSPECS": "1", "GIT_OPTIONAL_LOCKS": "0"}
    if user_config:
        del env["GIT_CONFIG_NOSYSTEM"], env["GIT_CONFIG_GLOBAL"]
        env.update({name: os.environ[name] for name in ("GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL") if name in os.environ})
    try:
        done = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args], cwd=cwd,
                              env=env, input=input, capture_output=True, timeout=GIT_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as exc:
        raise CheckError(f"git {args[0]} failed: {exc}") from None
    if done.returncode != 0:
        if check:
            raise CheckError(f"git {args[0]} failed: {done.stderr.decode('utf-8', 'replace').strip()}")
        return b""
    return done.stdout
