"""C1 capture for AI coding agents: the Claude Code PreToolUse hook (`asent hook claude-code`). Fail closed.

Claude Code runs the hook before every Bash tool call and writes one JSON object to its stdin
(https://code.claude.com/docs/en/hooks): `tool_name`, `tool_input` {command, description, timeout,
run_in_background}, `cwd`, and common fields. What the hook answers:

    no install in the command        exit 0, no output: the call goes through Claude Code's normal permission flow
    every install VERIFIED and       exit 0 with `hookSpecificOutput`: permissionDecision "ask" and `updatedInput`,
    rewritable                       the same tool_input with each install replaced by the hash-pinned install of
                                     exactly the verified tree (the pip shim's form: --require-hashes --no-deps
                                     --only-binary :all: -r <file of name==version --hash=sha256:...>, and no pip
                                     configuration file: env PIP_CONFIG_FILE=/dev/null), so pip cannot
                                     resolve or download anything CAVR did not check. "ask" shows the user the
                                     rewritten command; it never auto-approves.
    anything else                    exit 2 with a short message on stderr, which Claude Code gives to the agent:
                                     REJECTED / BLOCK (rule, reason, OSV ids, deep line and cause, repair proposal),
                                     UNRESOLVED (the reason), VERIFIED but not rewritable (why), a form the parser
                                     blocks, a malformed hook input, an internal error, or no answer within
                                     `DEADLINE_SECONDS`.

Exit codes other than 0 and 2 are never used: Claude Code treats them as non-blocking errors.

The policy is the base branch's `.asent/` (`base_policy.read_base_policy`), never the working tree's. The project
whose imports form the capability contract is the git top level. The deep stage runs, inside the deadline, when the
CAVR sandbox image passes its identity check; its budget (`local_run.DEEP_BUDGET`) is fixed, so its cache key is stable.
REJECTED packages get a repair proposal (`repair_proposal.propose_repair`) with what is left of the deadline.
The message and the allow context report the time used.

The run itself (`LocalRun`) and the evidence lines are shared with the other local checks (`local_run`), and so is
`SETTINGS`, which replaces the outside world in tests.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shlex
import sys
import threading
from pathlib import Path

from backend.cavr.agent_command import parse_command, rewrite_text
from backend.cavr.local_run import CLOCK, DEADLINE_SECONDS, SETTINGS, LocalRun, evidence_lines

HOOK_TIMEOUT_SECONDS = 300  # written into .claude/settings.json; DEADLINE_SECONDS (270) blocks before it
MAX_INPUT_BYTES = 1_000_000
MAX_LINES_PER_INSTALL = 8
EXIT_ALLOW, EXIT_BLOCK = 0, 2
# Tools whose input the hook may rewrite. The docs: with a matcher that includes Monitor "the hook gets the Monitor
# call's own input, and allow and updatedInput apply" (agent_hook_install.MATCHER is "Bash|Monitor"). Any other tool
# with a command is blocked even when VERIFIED.
REWRITE_TOOLS = {"Bash", "Monitor"}
# In front of the rewritten pip: `--isolated` still reads the global and the environment's pip.conf, where `[install]
# requirement` would add a package that was not verified. `env` works behind every wrapper (sudo, timeout, exec, ...).
NO_PIP_CONFIG = f"env PIP_CONFIG_FILE={os.devnull}"
# First line of the plan file (a comment for pip): the request the plan was made for, as a JSON list of pip arguments.
# A claim, never trusted: the venv guard verifies that request again and compares the plan it gets (venv_guard.answer).
REQUEST_PREFIX = "# asent-request: "
HEADER = "ASENT CAVR blocked this command (fail-closed); nothing was installed."

# pip install options that are carried into the hash-pinned install: they change where or how verbosely the
# verified files are installed, never which files.
CARRIED_OPTIONS = {"--user", "--target", "--prefix", "--root", "--upgrade", "--force-reinstall", "--ignore-installed",
                   "--quiet", "--verbose", "--no-warn-script-location", "--no-warn-conflicts", "--break-system-packages",
                   "--no-cache-dir", "--cache-dir", "--dry-run", "--compile", "--no-compile", "--proxy", "--cert",
                   "--client-cert", "--timeout", "--retries", "--resume-retries", "--progress-bar", "--log", "--no-color",
                   "--require-virtualenv", "--root-user-action", "--report", "--exists-action"}
# Options the pinned form already decides; they are dropped. Every other option makes the install not rewritable.
REDUNDANT_OPTIONS = {"--no-deps", "--require-hashes", "--isolated", "--disable-pip-version-check", "--no-input", "--pre",
                     "--prefer-binary", "--only-binary", "--no-build-isolation", "--use-pep517", "--no-use-pep517",
                     "--check-build-dependencies", "--no-clean", "--upgrade-strategy", "--ignore-requires-python",
                     "--debug"}


def main(stdin=None, stdout=None, stderr=None, *, environ=None, settings=None, deadline=DEADLINE_SECONDS) -> int:
    """Answer one hook call. Returns the exit code (0 or 2) after writing stdout / stderr. Never raises."""
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    environ = os.environ if environ is None else environ
    settings = {**SETTINGS, **(settings or {})}
    started = CLOCK()
    try:
        payload = _read_input(stdin)
        tool_name = payload.get("tool_name")
        tool_input = payload.get("tool_input")
        command = tool_input.get("command") if isinstance(tool_input, dict) else None
        if command is None and tool_name != "Bash":
            return EXIT_ALLOW  # not a shell command: nothing to capture
        if not isinstance(command, str):
            raise ValueError("tool_input.command is not a string")
        cwd = payload.get("cwd") or environ.get("CLAUDE_PROJECT_DIR")
        if not isinstance(cwd, str) or not Path(cwd).is_absolute():
            raise ValueError(f"cwd is not an absolute path: {cwd!r}")
        installs = parse_command(command, Path(cwd))
    except Exception as exc:
        return _block(stderr, [HEADER, f"- the hook input could not be used: {type(exc).__name__}: {exc}"])
    if not installs:
        return EXIT_ALLOW

    box = {}

    def work():
        try:
            with contextlib.redirect_stdout(sys.stderr):  # nothing a stage prints may corrupt the JSON answer
                box["answer"] = decide(installs, command, tool_name, tool_input, Path(cwd), settings, started, deadline)
        except BaseException as exc:  # an internal error blocks, never allows
            box["answer"] = {"allow": False, "lines": [HEADER, f"- internal error in the CAVR hook: "
                                                               f"{type(exc).__name__}: {exc}"]}

    worker = threading.Thread(target=work, name="cavr-hook", daemon=True)
    worker.start()
    worker.join(deadline)
    if worker.is_alive() or "answer" not in box:
        return _block(stderr, [HEADER, f"- CAVR did not finish within {deadline} s (the hook's deadline), so the "
                                       "install is blocked. Tell the user; a retry may hit the verdict cache."])
    answer = box["answer"]
    if not answer.get("allow"):
        return _block(stderr, answer["lines"])
    try:
        stdout.write(json.dumps(answer["output"]) + "\n")
        stdout.flush()
    except Exception as exc:
        return _block(stderr, [HEADER, f"- the answer could not be written: {type(exc).__name__}: {exc}"])
    return EXIT_ALLOW


def decide(installs, command, tool_name, tool_input, cwd: Path, settings: dict, started: float, deadline: float,
           policy_start: Path | None = None, what: str = "hook") -> dict:
    """{allow: False, lines} or {allow: True, output}. Runs CAVR on every install; may raise (main blocks then).

    The policy is that of the repository containing `policy_start` (default: `cwd`); `what` is the name in the time line.
    """
    from backend.cavr.base_policy import read_base_policy
    from backend.cavr.capture import parse_pip_command

    verifiable = [install for install in installs if install.problem is None]
    policy = (settings["policy_reader"] or read_base_policy)(policy_start or cwd) if verifiable else None
    run = LocalRun(settings, started, deadline, what) if verifiable and policy["result"] == "OK" else None

    rows = []
    for install in installs:
        row = {"install": install, "verdict": None, "record": None, "repairs": {}}
        if install.problem is None and run is not None:
            row["record"] = parse_pip_command(install.pip_argv, cwd=install.cwd)
            row["verdict"] = run.verify(row["record"], Path(policy["repository"]), policy["policy"])
            row["repairs"] = run.repair(row["verdict"], Path(policy["repository"]), policy["policy"])
        rows.append(row)

    statuses = [row["verdict"]["status"] if row["verdict"] else None for row in rows]
    if all(status == "VERIFIED" for status in statuses) and tool_name in REWRITE_TOOLS:
        rewrite = _rewrite(command, rows, run)
        if rewrite["ok"]:
            return {"allow": True, "output": _allow_output(tool_input, rewrite, rows, run, policy)}
        for row, why in rewrite["why"].items():
            rows[row]["not_rewritten"] = why
    return {"allow": False, "lines": _block_lines(rows, policy, run, tool_name)}


# --- the rewrite --------------------------------------------------------------------------------------------------

def _rewrite(command, rows, run) -> dict:
    """{ok, command, files} or {ok: False, why: {row index: reason}}: every install as the hash-pinned pip install."""
    from backend.cavr import pip_shim
    why, replacements, files, count = {}, [], [], 0
    for index, row in enumerate(rows):
        install = row["install"]
        if install.no_rewrite or install.span is None or not install.program_text:
            why[index] = install.no_rewrite or "this form of install cannot be rewritten"
            continue
        lines, problem = pip_shim.install_plan(row["verdict"])
        options, option_problem = carried_options(row["record"])
        if problem or option_problem:
            why[index] = problem or option_problem
            continue
        path = _write_plan(run.data_root, [REQUEST_PREFIX + json.dumps(install.pip_argv[1:]), *lines])
        files.append(str(path))
        count += len(lines)
        arguments = [*pip_shim.PIP_INSTALL_OPTIONS, *options, "-r", str(path)]
        replacements.append((install.span, f"{NO_PIP_CONFIG} {install.program_text} install "
                                           + " ".join(shlex.quote(a) for a in arguments)))
    if why:
        return {"ok": False, "why": why}
    return {"ok": True, "command": rewrite_text(command, replacements), "files": files, "count": count}


def carried_options(record) -> tuple[list[str], str | None]:
    """The user's pip options that the hash-pinned install keeps, or (_, why) when one cannot be carried."""
    carried = []
    for name, value in record.get("options") or []:
        if name in REDUNDANT_OPTIONS:
            continue
        if name not in CARRIED_OPTIONS:
            return [], f"the option {name} cannot be carried into the hash-pinned install"
        if isinstance(value, str) and "***@" in value:
            return [], f"the value of {name} holds a password that the capture redacted, so it cannot be carried"
        carried += [name] if value is None else [name, value]
    return carried, None


def _write_plan(data_root: Path, lines: list[str]) -> Path:
    text = "\n".join(lines) + "\n"
    directory = data_root / "hook"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"verified-{hashlib.sha256(text.encode()).hexdigest()[:16]}.txt"
    temporary = path.with_suffix(f".{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)
    return path


def _allow_output(tool_input, rewrite, rows, run, policy) -> dict:
    verified = ", ".join(f"{p['package']}=={p['version']}" for row in rows for p in row["verdict"].get("packages") or [])
    summary = (f"ASENT CAVR VERIFIED {verified or 'the request'} against {policy['reason']}. The install was rewritten "
               f"to install exactly the {rewrite['count']} verified file(s) (pip --require-hashes --no-deps); nothing else can be "
               "downloaded.")
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "ask",
        "permissionDecisionReason": summary,
        "updatedInput": {**tool_input, "command": rewrite["command"]},
        "additionalContext": f"{summary} {run.time_line()}",
    }}


# --- the block message --------------------------------------------------------------------------------------------

def _block_lines(rows, policy, run, tool_name) -> list[str]:
    from backend.cavr.capture import redact
    lines = [HEADER]
    kinds = set()
    for row in rows:
        install, verdict = row["install"], row["verdict"]
        label = _short(redact(install.raw))  # a URL password in the command is not repeated
        if install.problem:
            lines.append(f"- {label}: blocked: {install.problem}")
            kinds.add("UNRESOLVED")
            continue
        if verdict is None:
            lines.append(f"- {label}: UNRESOLVED ({policy['rule']}): {policy['reason']}")
            kinds.add("UNRESOLVED")
            continue
        status = verdict.get("status")
        if status == "VERIFIED":
            why = row.get("not_rewritten") or (f"the {tool_name} tool's input cannot be rewritten"
                                               if tool_name not in REWRITE_TOOLS else "it cannot be rewritten")
            lines.append(f"- {label}: VERIFIED, but it cannot run as the hash-pinned install of the verified files: {why}")
            kinds.add("NOT_REWRITABLE")
            continue
        kinds.add(status)
        lines.append(f"- {label}: {status} ({verdict.get('stage')} / {verdict.get('rule')}): {verdict.get('reason')}")
        request = verdict.get("request") or {}
        details = [f"  not captured ({item.get('reason')}): {item.get('raw')}"
                   for key in ("unsupported", "errors") for item in request.get(key) or []]
        lines += (details + _package_lines(row, run))[:MAX_LINES_PER_INSTALL]
    if policy is not None and policy.get("result") == "OK":
        lines.append(f"Policy: {policy['reason']}.")
    if run is not None:
        lines.append(run.time_line())
    lines.append(_advice(kinds))
    return lines


def _package_lines(row, run) -> list[str]:
    lines = []
    packages = row["verdict"].get("packages") or []
    for package in packages:
        if package.get("status") == "VERIFIED":
            continue
        name = f"{package.get('package')}=={package.get('version')}"
        if len(packages) > 1:
            lines.append(f"  {name}: {package.get('status')} ({package.get('stage')} / {package.get('rule')}): "
                         f"{package.get('reason')}")
        found = evidence_lines(package, row["repairs"].get(name), run.deep_note if run else None)
        lines += ["  " + found[key] for key in ("osv", "deep", "repair") if found[key]]
    return lines


def _advice(kinds) -> str:
    if kinds & {"REJECTED", "BLOCK"}:
        return ("Do not retry this install or work around the check. Use a proposed repair if it fits the task; "
                "otherwise tell the user why it was blocked.")
    if "NOT_REWRITABLE" in kinds and kinds <= {"NOT_REWRITABLE"}:
        return ("Run the install as a plain `pip install name==version` command (or `python -m pip install ...`) so "
                "CAVR can pin it to the verified files.")
    return ("CAVR could not decide, so the install is blocked (fail-closed). Tell the user the reason; do not work "
            "around the check.")


def _short(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _read_input(stdin) -> dict:
    data = stdin.read(MAX_INPUT_BYTES + 1)
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError(f"the hook input is larger than {MAX_INPUT_BYTES} bytes")
    payload = json.loads(data)
    if not isinstance(payload, dict):
        raise ValueError("the hook input is not a JSON object")
    return payload


def _block(stderr, lines) -> int:
    try:
        stderr.write("\n".join(lines) + "\n")
        stderr.flush()
    except Exception:
        pass  # exit 2 still blocks
    return EXIT_BLOCK
