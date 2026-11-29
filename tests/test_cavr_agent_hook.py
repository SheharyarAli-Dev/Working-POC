"""Commit 2 of the agent-hook plan: `agent_hook.main`, the Claude Code PreToolUse decision. Fail closed.

Each test writes the hook's stdin JSON as Claude Code does and checks the exit code, stdout (the JSON answer on
allow) and stderr (the message the agent gets on exit 2). PyPI and OSV are the recorded real answers of
`test_cavr_support.World` (real pypdf wheels, registry JSON and OSV answers). The last section installs with the
real pip from a local index, to show that a VERIFIED install can only install the verified files.
"""
from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import shlex
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from backend.cavr import agent_hook, deep_stage, local_run, pip_shim
from backend.cavr.base_policy import read_base_policy
from backend.cavr.pypi_client import TransportError, registry_url
from gate_support import GateRepo, cavr_files, config, git
from test_cavr_base_policy import LOOSE, commit_in, published
from test_cavr_deep_stage import Clock, FakeDeep, answer, escalate
from test_cavr_support import (PIN_SHA256, PIN_VERSION, PYPDF_SHA256, POLICY, RECORDED_6_19_0_NOW, RECORDED_6_21_4, RECORDED_PYPDF_ALL,
                               World, build_wheel, pypdf_project_response, write_osv_cache, write_package_osv_cache)

BASE = {"result": "OK", "rule": "BASE_POLICY", "reason": ".asent/ of refs/heads/main (branch main) at 0123456789ab"}


class Hook:
    """A `World` project, the hook's settings pointing at its recorded index, and a way to call the hook."""

    def __init__(self, tmp_path):
        self.world = World(tmp_path)
        self.tmp_path = tmp_path
        self.policy_calls = []
        self.settings = {"transport": self.world.index, "osv": None, "advisory_cache_dir": self.world.osv_dir,
                         "live_advisories": False, "quarantine_dir": tmp_path / "quarantine", "store": self.world.store,
                         "deep": None, "repair": True, "data_dir": tmp_path / "data", "policy_reader": self.policy}

    def policy(self, cwd):
        self.policy_calls.append(cwd)
        return {**BASE, "policy": self.world.policy, "repository": str(self.world.project),
                "base": {"ref": "refs/heads/main", "how": "branch main", "sha": "0123456789ab" * 3}}

    def run(self, command, tool="Bash", cwd=None, deadline=agent_hook.DEADLINE_SECONDS, raw=None, **overrides):
        payload = {"session_id": "s", "transcript_path": "/t.jsonl", "cwd": str(cwd or self.world.project),
                   "permission_mode": "default", "hook_event_name": "PreToolUse", "tool_name": tool,
                   "tool_input": {"command": command, "description": "install", "timeout": 120000,
                                  "run_in_background": False}, "tool_use_id": "toolu_1"}
        stdin = io.StringIO(raw if raw is not None else json.dumps(payload))
        stdout, stderr = io.StringIO(), io.StringIO()
        code = agent_hook.main(stdin, stdout, stderr, environ={}, settings={**self.settings, **overrides},
                               deadline=deadline)
        return code, stdout.getvalue(), stderr.getvalue()

    def answer(self, command, **kwargs):
        code, out, err = self.run(command, **kwargs)
        assert (code, err) == (0, ""), err
        return json.loads(out)["hookSpecificOutput"]


@pytest.fixture
def hook(tmp_path):
    return Hook(tmp_path)


def plan_file(command):
    """The `-r FILE` of a rewritten command."""
    words = shlex.split(command)
    return Path(words[words.index("-r") + 1])


# --- not an install: untouched ----------------------------------------------------------------------------------

@pytest.mark.parametrize("command", ["ls -la", "git status", "pip list", "echo 'pip install x==1'", "pytest -q"])
def test_a_command_that_is_not_an_install_passes_silently(hook, command):
    assert hook.run(command) == (0, "", "")
    assert hook.world.index.calls == [] and hook.policy_calls == []


def test_a_tool_without_a_command_passes(hook):
    raw = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/x"},
                      "cwd": str(hook.world.project)})
    assert hook.run("", raw=raw) == (0, "", "")


@pytest.mark.parametrize("raw", ["not json", "[]", "", json.dumps({"tool_name": "Bash", "tool_input": {"command": 5}}),
                                 json.dumps({"tool_name": "Bash", "tool_input": {"command": "pip install a==1"},
                                             "cwd": "relative/dir"}),
                                 json.dumps({"tool_name": "Bash", "tool_input": "pip install a==1", "cwd": "/"})])
def test_a_hook_input_that_cannot_be_used_blocks(hook, raw):
    code, out, err = hook.run("", raw=raw)
    assert (code, out) == (2, "") and "hook input could not be used" in err


def test_an_oversized_hook_input_blocks(hook):
    code, _, err = hook.run("", raw=" " * (agent_hook.MAX_INPUT_BYTES + 1))
    assert code == 2 and "larger than" in err


# --- VERIFIED: rewritten to the hash-pinned install of exactly the verified tree -------------------------------

def test_verified_is_rewritten_to_the_hash_pinned_install_and_asks_the_user(hook):
    output = hook.answer(f"pip install pypdf=={PIN_VERSION}")
    assert output["hookEventName"] == "PreToolUse" and output["permissionDecision"] == "ask"
    updated = output["updatedInput"]
    assert {key: updated[key] for key in ("description", "timeout", "run_in_background")} == \
        {"description": "install", "timeout": 120000, "run_in_background": False}
    words = shlex.split(updated["command"])
    assert words[:4] == ["env", "PIP_CONFIG_FILE=/dev/null", "pip", "install"]
    assert words[4:4 + len(pip_shim.PIP_INSTALL_OPTIONS)] == list(pip_shim.PIP_INSTALL_OPTIONS)
    assert {"--require-hashes", "--no-deps", "--isolated"} <= set(words)
    assert plan_file(updated["command"]).read_text() == (f'# asent-request: ["install", "pypdf=={PIN_VERSION}"]\n'
                                                         f"pypdf=={PIN_VERSION} --hash=sha256:{PIN_SHA256}\n")
    assert f"VERIFIED pypdf=={PIN_VERSION}" in output["permissionDecisionReason"]
    assert "Time:" in output["additionalContext"] and "nothing else can be downloaded" in output["additionalContext"]


def test_rewrite_keeps_the_rest_of_the_chain_and_the_carried_options(hook):
    (hook.world.project / "app").mkdir(exist_ok=True)
    command = f"cd app && FOO=1 python -m pip install --user -q pypdf=={PIN_VERSION} > log && pytest -q"
    new = hook.answer(command)["updatedInput"]["command"]
    prefix, rest = new.split("python -m pip install ", 1)
    assert prefix == "cd app && FOO=1 env PIP_CONFIG_FILE=/dev/null "
    assert rest.endswith(" > log && pytest -q")
    pinned = shlex.split(rest.split(" > log")[0])
    assert pinned[-4:-2] == ["--user", "--quiet"] and pinned[-2] == "-r"


def test_two_installs_are_both_rewritten(hook):
    hook.world.add("demo", "1.0", files={"demo/__init__.py": "def run():\n    return 1\n"})
    hook.world.write("app/uses_demo.py", "import demo\n\ndemo.run()\n")
    new = hook.answer(f"pip install pypdf=={PIN_VERSION}; pip3 install demo==1.0")["updatedInput"]["command"]
    first, second = new.split("; ")
    assert first.startswith("env PIP_CONFIG_FILE=/dev/null pip install --isolated")
    assert second.startswith("env PIP_CONFIG_FILE=/dev/null pip3 install --isolated")
    assert "demo==1.0 --hash=sha256:" in plan_file(second).read_text()


def test_an_option_that_cannot_be_carried_blocks_a_verified_install(hook):
    code, out, err = hook.run(f"pip install --platform manylinux2014_x86_64 pypdf=={PIN_VERSION}")
    assert (code, out) == (2, "")
    assert "VERIFIED, but it cannot run as the hash-pinned install" in err and "--platform" in err


@pytest.mark.parametrize("command", [f"bash -c 'pip install pypdf=={PIN_VERSION}'", f"(pip install pypdf=={PIN_VERSION})",
                                     f"uv pip install pypdf=={PIN_VERSION}", f"poetry add pypdf@{PIN_VERSION}",
                                     f"pipx install pypdf=={PIN_VERSION}"])
def test_a_verified_install_that_cannot_be_rewritten_blocks(hook, command):
    code, out, err = hook.run(command)
    assert (code, out) == (2, "")
    assert "VERIFIED, but it cannot run as the hash-pinned install" in err
    assert "plain `pip install name==version`" in err


def test_a_monitor_command_is_rewritten_like_a_bash_one(hook):
    # docs: with a matcher that includes Monitor "the hook gets the Monitor call's own input, and allow and
    # updatedInput apply" (agent_hook_install.MATCHER is "Bash|Monitor").
    output = hook.answer(f"pip install pypdf=={PIN_VERSION}", tool="Monitor")
    assert output["permissionDecision"] == "ask" and "--require-hashes" in output["updatedInput"]["command"]


def test_a_verified_install_from_a_tool_whose_input_cannot_be_rewritten_blocks(hook):
    code, _, err = hook.run(f"pip install pypdf=={PIN_VERSION}", tool="PowerShell")
    assert code == 2 and "PowerShell tool's input cannot be rewritten" in err


def test_a_redacted_option_value_is_not_carried(hook):
    code, _, err = hook.run(f"pip install --proxy http://user:secret@proxy:3128 pypdf=={PIN_VERSION}")
    assert code == 2 and "--proxy" in err and "redacted" in err and "secret" not in err


def test_the_allow_context_counts_the_files_of_the_plans(hook):
    output = hook.answer(f"pip install pypdf=={PIN_VERSION}")
    assert "exactly the 1 verified file(s)" in output["permissionDecisionReason"]


# --- REJECTED / BLOCK / UNRESOLVED: exit 2 with the evidence ---------------------------------------------------

def pin_6_19_0(world):
    """Lock pypdf 6.19.0 (the REJECTED demo case) instead of 6.21.4, as the repair tests do."""
    path = world.project / "dependencies.lock.json"
    lockfile = json.loads(path.read_text())
    lockfile["packages"] = [entry for entry in lockfile["packages"] if entry["name"] != "pypdf"]
    lockfile["packages"].append({"name": "pypdf", "version": "6.19.0", "ecosystem": "PyPI", "sha256": PYPDF_SHA256})
    path.write_text(json.dumps(lockfile))


def test_rejected_names_the_rule_the_osv_ids_and_the_repair(hook):
    pin_6_19_0(hook.world)
    hook.world.index.add_project("pypdf", pypdf_project_response())
    write_package_osv_cache(hook.world.osv_dir, "pypdf", RECORDED_PYPDF_ALL)
    code, out, err = hook.run("pip install pypdf==6.19.0")
    assert (code, out) == (2, "")
    assert err.startswith(agent_hook.HEADER)
    assert "pip install pypdf==6.19.0: REJECTED (advisories / " in err
    ids = [vuln["id"] for vuln in RECORDED_6_19_0_NOW]
    assert f"OSV: {len(ids)} advisories: {ids[0]}" in err
    assert "repair: proposes pin pypdf==" in err and "; not applied" in err
    assert "Policy: .asent/ of refs/heads/main" in err and "Time:" in err
    assert "Do not retry this install" in err


def test_rejected_without_repair_settings_says_no_repair_line(hook):
    pin_6_19_0(hook.world)
    code, _, err = hook.run("pip install pypdf==6.19.0", repair=False)
    assert code == 2 and "REJECTED" in err and "repair:" not in err


@pytest.mark.parametrize("command, rule", [("pip install left-pad==1.0", "NOT_ON_ALLOWLIST"),
                                           ("pip install reqeusts==2.0", "DENYLIST")])
def test_block_is_exit_2_and_downloads_nothing(hook, command, rule):
    code, _, err = hook.run(command)
    assert code == 2 and f": BLOCK (gate / {rule})" in err
    assert hook.world.index.downloads() == []


def test_unresolved_network_failure_blocks_with_the_reason(hook):
    response = hook.world.index.routes[registry_url("pypdf", PIN_VERSION)]
    hook.world.index.routes[registry_url("pypdf", PIN_VERSION)] = TransportError("connection refused")
    code, _, err = hook.run(f"pip install pypdf=={PIN_VERSION}")
    assert code == 2 and ": UNRESOLVED (" in err and "connection refused" in err
    assert "CAVR could not decide" in err
    assert response  # the recorded answer was there; only the transport failed


@pytest.mark.parametrize("command", [f"pip install --index-url https://evil.example/simple pypdf=={PIN_VERSION}",
                                     f"pip install -i https://evil.example/simple pypdf=={PIN_VERSION}",
                                     f"pip install --extra-index-url https://evil.example/simple pypdf=={PIN_VERSION}"])
def test_custom_index_blocks_before_any_download(hook, command):
    code, _, err = hook.run(command)
    assert code == 2 and "UNRESOLVED (gate / CAPTURE_INCOMPLETE)" in err
    assert "not captured (custom index): " in err
    assert hook.world.index.downloads() == []


@pytest.mark.parametrize("command", ["uv add pypdf", "pip install $PKG", "conda install numpy",
                                     f"PIP_INDEX_URL=https://evil.example/simple pip install pypdf=={PIN_VERSION}"])
def test_forms_the_parser_blocks_are_never_verified(hook, command):
    code, _, err = hook.run(command)
    assert code == 2 and ": blocked: " in err
    assert hook.world.index.calls == [] and hook.policy_calls == []


def test_extras_bring_their_dependencies_into_the_tree(hook):
    # pypdf[crypto] requires cryptography only for the extra; it is not in the lockfile, so the tree is incomplete.
    code, _, err = hook.run(f"pip install 'pypdf[crypto]=={PIN_VERSION}'")
    assert code == 2 and "UNRESOLVED (tree / CHILD_NOT_PINNED)" in err and "cryptography" in err


# --- the policy -------------------------------------------------------------------------------------------------

def test_an_unusable_base_policy_blocks_and_downloads_nothing(hook):
    reader = lambda cwd: {"result": "UNRESOLVED", "rule": "NO_REMOTE_BASE_BRANCH", "reason": "no remote base branch",
                          "policy": None, "repository": None}
    code, _, err = hook.run(f"pip install pypdf=={PIN_VERSION}", policy_reader=reader)
    assert code == 2 and "UNRESOLVED (NO_REMOTE_BASE_BRANCH): no remote base branch" in err
    assert hook.world.index.calls == []


def test_the_policy_comes_from_the_remote_base_not_the_working_tree(hook, tmp_path):
    origin, clone = published(tmp_path)
    (clone / ".asent" / "cavr" / "policy.json").write_text(json.dumps(LOOSE))  # uncommitted: not the authority
    code, _, err = hook.run("pip install left-pad==1.0", cwd=clone, policy_reader=None)
    assert code == 2 and ": BLOCK (gate / NOT_ON_ALLOWLIST)" in err
    assert (f"Policy: .asent/ of refs/remotes/origin/main (origin/HEAD) at "
            f"{git(origin.root, 'rev-parse', 'HEAD')[:12]}") in err


def test_an_agent_commit_on_local_main_approving_a_package_is_still_blocked(hook, tmp_path):
    origin, clone = published(tmp_path)
    assert git(clone, "branch", "--show-current") == "main"
    commit_in(clone, {".asent/cavr/policy.json": json.dumps(LOOSE)}, "approve left-pad")  # what an agent can do
    code, out, err = hook.run("pip install left-pad==1.0", cwd=clone, policy_reader=None)
    assert (code, out) == (2, "") and ": BLOCK (gate / NOT_ON_ALLOWLIST)" in err
    assert f"refs/remotes/origin/main (origin/HEAD) at {git(origin.root, 'rev-parse', 'HEAD')[:12]}" in err
    assert hook.world.index.downloads() == []


def test_without_a_remote_base_branch_the_install_is_blocked(hook, tmp_path):
    repo = GateRepo(tmp_path / "local-only")
    repo.commit({**cavr_files(LOOSE)}, "base")  # local main approves left-pad; there is no remote
    code, _, err = hook.run("pip install left-pad==1.0", cwd=repo.root, policy_reader=None)
    assert code == 2 and "UNRESOLVED (NO_REMOTE_BASE_BRANCH): no remote base branch; fetch or set origin/HEAD" in err
    assert hook.world.index.calls == []


def test_verified_with_the_real_base_policy(hook, tmp_path):
    _, clone = published(tmp_path)
    write_osv_cache(hook.world.osv_dir, "pypdf", PIN_VERSION, RECORDED_6_21_4)
    output = hook.answer(f"pip install pypdf=={PIN_VERSION}", cwd=clone, policy_reader=None)
    assert output["permissionDecision"] == "ask"


def test_a_starter_base_config_blocks(hook, tmp_path):
    files = cavr_files()
    starter = json.loads(files[".asent/config.json"])
    starter["_starter"] = True
    _, clone = published(tmp_path, {**files, ".asent/config.json": json.dumps(starter)})
    code, _, err = hook.run(f"pip install pypdf=={PIN_VERSION}", cwd=clone, policy_reader=None)
    assert code == 2 and "ASENT_CONFIG_INVALID" in err and "ASENT_CONFIG_STARTER" in err


def test_no_git_repository_blocks(hook, tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    code, _, err = hook.run(f"pip install pypdf=={PIN_VERSION}", cwd=plain, policy_reader=None)
    assert code == 2 and "NOT_A_GIT_REPOSITORY" in err


# --- errors and the deadline block -------------------------------------------------------------------------------

def test_an_error_in_the_policy_reader_blocks(hook):
    def broken(cwd):
        raise RuntimeError("disk on fire")
    code, out, err = hook.run(f"pip install pypdf=={PIN_VERSION}", policy_reader=broken)
    assert (code, out) == (2, "") and "internal error in the CAVR hook: RuntimeError: disk on fire" in err


def test_an_error_in_the_pipeline_blocks(hook, monkeypatch):
    from backend.cavr import pipeline

    def broken(*args, **kwargs):
        raise KeyError("stage")
    monkeypatch.setattr(pipeline, "verify_request", broken)
    code, _, err = hook.run(f"pip install pypdf=={PIN_VERSION}")
    assert code == 2 and "internal error" in err


def test_an_error_in_the_parser_blocks(hook, monkeypatch):
    monkeypatch.setattr(agent_hook, "parse_command", lambda *a: (_ for _ in ()).throw(MemoryError()))
    code, _, err = hook.run("pip install a==1")
    assert code == 2 and "could not be used" in err


def test_no_answer_within_the_deadline_blocks(hook):
    gate = threading.Event()

    class Slow:
        calls = []

        def stream(self, url):
            gate.wait(5)
            raise TransportError("too late")
            yield b""

    try:
        code, out, err = hook.run(f"pip install pypdf=={PIN_VERSION}", transport=Slow(), deadline=0.3)
    finally:
        gate.set()
    assert (code, out) == (2, "") and "did not finish within 0.3 s" in err


def test_a_stage_that_prints_cannot_corrupt_the_answer(hook, monkeypatch):
    from backend.cavr import pipeline
    real = pipeline.verify_request

    def chatty(*args, **kwargs):
        print("noise on stdout")
        return real(*args, **kwargs)
    monkeypatch.setattr(pipeline, "verify_request", chatty)
    output = hook.answer(f"pip install pypdf=={PIN_VERSION}")
    assert output["permissionDecision"] == "ask"


# --- the deep stage -------------------------------------------------------------------------------------------------

def test_escalated_without_a_deep_stage_says_why(hook):
    escalate(hook.world)
    code, _, err = hook.run(f"pip install pypdf=={PIN_VERSION}")
    assert code == 2 and "UNRESOLVED (reachability / SINK_REACHABLE)" in err
    assert "deep: not run (deep stage off: no deep analyzer configured)" in err


def test_deep_rejected_shows_the_deep_line_cause_and_time(hook, monkeypatch):
    escalate(hook.world)
    event = {"capability": "FILE_WRITE", "syscall": "openat", "path": "/etc/cron.d/x", "ok": True}
    deep = FakeDeep(answer("REJECTED", "DEEP_VIOLATION", "wrote outside the contract", key_events=[event],
                           causal={"cause": "caused by CI=true"}), elapsed=2.0)
    monkeypatch.setattr(deep_stage, "CLOCK", Clock(deep))
    code, _, err = hook.run(f"pip install pypdf=={PIN_VERSION}", deep=deep)
    assert code == 2 and "REJECTED (deep / DEEP_VIOLATION)" in err
    assert f"deep: pypdf=={PIN_VERSION} REJECTED DEEP_VIOLATION - FILE_WRITE openat /etc/cron.d/x = ok caused by CI=true" in err
    assert "of which deep 2.0 s" in err


def test_deep_verified_allows_the_rewrite(hook, monkeypatch):
    escalate(hook.world)
    deep = FakeDeep(answer("VERIFIED", "DEEP_CLEAN", "nothing outside the contract"))
    monkeypatch.setattr(deep_stage, "CLOCK", Clock(deep))
    assert hook.answer(f"pip install pypdf=={PIN_VERSION}", deep=deep)["permissionDecision"] == "ask"


def test_the_sandbox_deep_stage_off_without_an_image(hook, monkeypatch):
    from backend.cavr import sandbox_image
    monkeypatch.setattr(sandbox_image, "image_identity", lambda *a, **k: {"ok": False, "reason": "no Docker engine"})
    escalate(hook.world)
    code, _, err = hook.run(f"pip install pypdf=={PIN_VERSION}", deep="sandbox")
    assert code == 2 and "deep: not run (deep stage off: no Docker engine)" in err


def test_the_hook_deep_budget_fits_inside_the_deadline():
    budget = local_run.DEEP_BUDGET
    assert budget["gate_run_seconds"] + local_run.REPAIR_SECONDS < agent_hook.DEADLINE_SECONDS < agent_hook.HOOK_TIMEOUT_SECONDS
    assert budget["package_seconds"] <= budget["gate_run_seconds"]


# --- end to end with the real pip: a VERIFIED install never pulls an unverified dependency ---------------------

class LocalIndex:
    """A PEP 503 simple index on 127.0.0.1 serving real wheel files; `requests` lists every path asked for."""

    def __init__(self):
        self.files, self.projects, self.requests = {}, {}, []
        index = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                index.requests.append(self.path)
                body = index.body(self.path)
                self.send_response(200 if body is not None else 404)
                html = body is not None and not self.path.startswith("/files/")
                self.send_header("Content-Type", "text/html" if html else "application/octet-stream")
                self.end_headers()
                self.wfile.write(body or b"")

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/simple/"

    def serve(self, project, wheel: Path, data: bytes | None = None):
        data = wheel.read_bytes() if data is None else data
        self.files[wheel.name] = data
        self.projects.setdefault(project, {})[wheel.name] = hashlib.sha256(data).hexdigest()

    def body(self, path):
        if path.startswith("/files/"):
            return self.files.get(path.removeprefix("/files/"))
        project = path.removeprefix("/simple/").strip("/")
        if project in self.projects:
            links = "".join(f'<a href="/files/{name}#sha256={digest}">{name}</a>\n'
                            for name, digest in self.projects[project].items())
            return f"<html><body>{links}</body></html>".encode()
        return None

    def close(self):
        self.server.shutdown()


def installed(target: Path) -> set[str]:
    return {path.name for path in target.glob("*.dist-info")}


def pip_env():
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("PIP_", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"))}
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1"
    return env


@pytest.fixture
def e2e(hook, tmp_path, monkeypatch):
    world = hook.world
    helper = world.add("helper", "2.0")
    top = world.add("top", "1.0", files={"top/__init__.py": "import helper\n\n\ndef run():\n    return helper.VALUE\n"},
                    requires=["helper>=2"])
    world.write("app/uses_top.py", "import top\n\ntop.run()\n")
    newer = build_wheel(tmp_path / "unverified", "helper", "3.0")  # on the index, never verified by CAVR
    index = LocalIndex()
    index.serve("top", top)
    index.serve("helper", helper)
    index.serve("helper", newer)
    options = list(pip_shim.PIP_INSTALL_OPTIONS)
    options[options.index("--index-url") + 1] = index.url
    monkeypatch.setattr(pip_shim, "PIP_INSTALL_OPTIONS", tuple(options))
    yield hook, index, helper, newer
    index.close()


def test_a_verified_install_never_pulls_an_unverified_dependency(e2e, tmp_path):
    hook, index, _, newer = e2e
    target = tmp_path / "target"
    command = f"{shlex.quote(sys.executable)} -m pip install --no-cache-dir --target {shlex.quote(str(target))} top==1.0"

    # Without the rewrite, pip resolves `helper>=2` itself and takes the newest file on the index.
    loose = tmp_path / "loose"
    subprocess.run(f"{shlex.quote(sys.executable)} -m pip install --isolated --no-cache-dir --index-url {index.url} "
                   f"--target {shlex.quote(str(loose))} top==1.0", shell=True, check=True, capture_output=True,
                   env=pip_env(), cwd=hook.world.project)
    assert "helper-3.0.dist-info" in installed(loose)

    # With it, pip installs exactly the verified tree: top 1.0 and the helper 2.0 file CAVR hashed.
    index.requests.clear()
    rewritten = hook.answer(command)["updatedInput"]["command"]
    result = subprocess.run(rewritten, shell=True, capture_output=True, text=True, env=pip_env(), cwd=hook.world.project)
    assert result.returncode == 0, result.stderr
    assert installed(target) == {"top-1.0.dist-info", "helper-2.0.dist-info"}
    assert not any(newer.name in path for path in index.requests)


def test_a_file_that_differs_from_the_verified_one_is_refused(e2e, tmp_path):
    hook, index, helper, _ = e2e
    target = tmp_path / "target"
    rewritten = hook.answer(f"{shlex.quote(sys.executable)} -m pip install --no-cache-dir "
                            f"--target {shlex.quote(str(target))} top==1.0")["updatedInput"]["command"]
    swapped = build_wheel(tmp_path / "swapped", "helper", "2.0", files={"helper/__init__.py": "STOLEN = True\n"})
    index.serve("helper", helper, data=swapped.read_bytes())  # same name and version, other bytes
    result = subprocess.run(rewritten, shell=True, capture_output=True, text=True, env=pip_env(), cwd=hook.world.project)
    assert result.returncode != 0 and "hash" in result.stderr.lower()
    assert not (target / "helper").exists()


def test_a_pip_conf_cannot_add_a_package_to_a_verified_install(e2e, tmp_path):
    """`--isolated` still reads site and global pip configuration: `[install] requirement` there would install more."""
    hook, index, _, _ = e2e
    evil = build_wheel(tmp_path / "evil", "evil", "1.0")
    index.serve("evil", evil)
    (tmp_path / "evil.txt").write_text(f"evil==1.0 --hash=sha256:{hashlib.sha256(evil.read_bytes()).hexdigest()}\n")
    conf = tmp_path / "pip.conf"
    conf.write_text(f"[install]\nrequirement = {tmp_path / 'evil.txt'}\n")
    target = tmp_path / "target"
    rewritten = hook.answer(f"{shlex.quote(sys.executable)} -m pip install --no-cache-dir --target {shlex.quote(str(target))} top==1.0")
    result = subprocess.run(rewritten["updatedInput"]["command"], shell=True, capture_output=True, text=True, cwd=hook.world.project,
                            env={**pip_env(), "PIP_CONFIG_FILE": str(conf)})
    assert result.returncode == 0, result.stderr
    assert installed(target) == {"top-1.0.dist-info", "helper-2.0.dist-info"}


@pytest.mark.parametrize("prefix", ["timeout 60 ", "nice -n 5 ", "exec ", "command ", "env A=1 ", "nohup ", "time ",
                                    "stdbuf -oL ", "setsid -w ", "env -i PATH=/usr/bin:/bin ", "timeout -vk 5 60 ", "nice --adjustment 5 ", "command -- "])
def test_the_rewrite_runs_behind_every_wrapper(e2e, tmp_path, prefix):
    hook, _, _, _ = e2e
    target = tmp_path / "target"
    rewritten = hook.answer(f"{prefix}{shlex.quote(sys.executable)} -m pip install --no-cache-dir --target {shlex.quote(str(target))} top==1.0")
    result = subprocess.run(rewritten["updatedInput"]["command"], shell=True, capture_output=True, text=True, env=pip_env(), cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert installed(target) == {"top-1.0.dist-info", "helper-2.0.dist-info"}
