"""The CAVR policy a local check must use: the `.asent/` of the REMOTE-TRACKING base branch, never a local branch.

`read_base_policy(start) -> dict` is shared by every local capture point (the Claude Code hook, and later the venv
guard, the pre-commit check and `asent mcp`). It reads its authority like `asent gate` does, from a base commit's
`.asent/`, because an agent or a developer can edit the working tree's `.asent/` to approve their own change. The
base is a remote-tracking branch, because an agent can also commit to the local `main`; a remote-tracking branch
moves only on a fetch from, or a successful push to, the remote. So this is an authority only when the remote's
default branch is protected (changes only through pull requests with the required `asent gate` check). Local
branches are never read (unlike `gate.defaults.default_base`, which `asent gate` uses with explicit commits).

    1. the top level of the git work tree containing `start`        (gate.defaults.top_level)
    2. the remote-tracking base (`remote_base`): the branch origin/HEAD points at, else refs/remotes/origin/main,
       else refs/remotes/origin/master, each matched EXACTLY (`git show-ref --verify`, so a tag or local branch
       named `refs/remotes/origin/main` is not it) and never a symref; none of them -> UNRESOLVED
       NO_REMOTE_BASE_BRANCH, "no remote base branch; fetch or set origin/HEAD"
    3. that ref's commit SHA, which is what is exported (not the name)
    4. only `.asent/` of that commit, exported blob by blob, with replace objects ignored
       (git_adapter.export_commit(paths=[".asent"]) under GIT_NO_REPLACE_OBJECTS=1)
    5. the config loaded and checked like a gate run's               (project_config.loader.load)
    6. its CAVR module enabled, with a policy                        (config.documents["cavr_policy"])

The result always has the same keys: `result` "OK" or "UNRESOLVED", `rule`, `reason`, `policy` (the policy dict,
or None), `repository`, `base` {ref, how, sha}, `config_digest` and `requirements_files` (the configured ones). Anything that is not OK is UNRESOLVED, and
the caller blocks: no repository, no remote-tracking base, no `.asent/` on it, a starter or invalid config, CAVR
disabled. Never raises.

What this does not stop: a push to an unprotected default branch; and deliberate local ref manipulation, like
deleting the hook: rewriting the remote-tracking ref (`git update-ref`, `git fetch . main:refs/remotes/origin/main`,
a custom `remote.origin.fetch` refspec), `git remote set-head origin <a pushed branch>`, or pointing origin at
another repository. The required PR check (`asent gate`, which reads the pull request's real base commit, with
branch protection) is the guarantee.
"""
from __future__ import annotations

import contextlib
import os
import subprocess
import tempfile
from pathlib import Path

ASENT_DIR = ".asent"
ORIGIN_HEAD = "refs/remotes/origin/HEAD"
ORIGIN_FALLBACKS = ("main", "master")
NO_REMOTE_BASE = "no remote base branch; fetch or set origin/HEAD"


def remote_base(top) -> tuple[str | None, str | None, str | None]:
    """(ref, how, commit SHA) of the remote-tracking base branch of the repository at `top`, or (None, None, None).

    Only an existing ref under `refs/remotes/origin/` that is matched exactly and is not itself a symref is used,
    so a local branch, a tag, or a ref aliased to one is never the base.
    """
    target = _git(top, "symbolic-ref", "--quiet", ORIGIN_HEAD)
    if target and target.startswith("refs/remotes/origin/") and target != ORIGIN_HEAD:
        sha = _exact_commit(top, target)
        if sha:
            return target, "origin/HEAD", sha
    for branch in ORIGIN_FALLBACKS:
        ref = "refs/remotes/origin/" + branch
        sha = _exact_commit(top, ref)
        if sha:
            return ref, f"origin/{branch} (origin/HEAD not usable)", sha
    return None, None, None


def _exact_commit(top, ref) -> str | None:
    """The commit SHA of exactly `ref` (no name guessing), or None when it does not exist, is a symref or no commit."""
    if _git(top, "symbolic-ref", "--quiet", ref) is not None:
        return None  # an alias, possibly to a local branch
    sha = _git(top, "show-ref", "--verify", "--hash", ref)
    if not sha or len(sha.split()) != 1:
        return None
    return sha if _git(top, "cat-file", "-t", sha) == "commit" else None


def _git(cwd, *args):
    """git's stdout, or None. No hooks, system or global config, prompts or replace objects."""
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
           "GIT_NO_REPLACE_OBJECTS": "1"}
    try:
        done = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, env=env,
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


@contextlib.contextmanager
def _no_replace_objects():
    """GIT_NO_REPLACE_OBJECTS=1 for the git processes `export_commit` starts (it copies os.environ)."""
    old = os.environ.get("GIT_NO_REPLACE_OBJECTS")
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("GIT_NO_REPLACE_OBJECTS", None)
        else:
            os.environ["GIT_NO_REPLACE_OBJECTS"] = old


def read_base_policy(start) -> dict:
    result = {"result": "UNRESOLVED", "rule": None, "reason": None, "policy": None, "repository": None,
              "base": {"ref": None, "how": None, "sha": None}, "config_digest": None, "requirements_files": []}

    def fail(rule, reason):
        result.update(rule=rule, reason=reason)
        return result

    try:
        from backend.gate.defaults import top_level
        from backend.integrations.git_adapter import export_commit
        from backend.project_config.loader import load

        top = top_level(Path(start))
        if top is None:
            return fail("NOT_A_GIT_REPOSITORY", f"{start} is not inside a git repository, so there is no base branch "
                                                "whose .asent/ policy could be used")
        result["repository"] = str(top)
        ref, how, sha = remote_base(top)
        if ref is None:
            return fail("NO_REMOTE_BASE_BRANCH", NO_REMOTE_BASE)
        result["base"].update(ref=ref, how=how, sha=sha)
        with tempfile.TemporaryDirectory(prefix="asent-base-policy-") as work:
            try:
                with _no_replace_objects():
                    export = export_commit(top, sha, Path(work) / "base", paths=[ASENT_DIR])
            except (ValueError, RuntimeError) as exc:
                return fail("BASE_UNREADABLE", f"{ASENT_DIR}/ of the base branch {ref} cannot be exported: {exc}")
            config = load(export / ASENT_DIR)
        result["config_digest"] = config.digest
        if not config.valid:
            problems = "; ".join(config.problems[:3]) or "unknown problem"
            return fail("ASENT_CONFIG_INVALID", f"the {ASENT_DIR}/ config of the base branch {ref} cannot be used: {problems}")
        cavr = config.module("CAVR")
        if cavr is None or not cavr.enabled:
            why = config.disabled_reason("CAVR") if cavr is not None else "no CAVR section"
            return fail("CAVR_DISABLED", f"CAVR is not enabled in the base branch's {ASENT_DIR}/config.json ({why})")
        policy = config.documents.get("cavr_policy")
        if not isinstance(policy, dict):
            return fail("CAVR_POLICY_MISSING", f"the base branch's {ASENT_DIR}/ has no CAVR policy")
        result.update(result="OK", rule="BASE_POLICY", policy=policy, requirements_files=list(cavr.requirements_files),
                      reason=f"{ASENT_DIR}/ of {ref} ({how}) at {sha[:12]}")
        return result
    except Exception as exc:  # anything unexpected is "unknown": the caller blocks
        return fail("INTERNAL_ERROR", f"the base policy could not be read: {type(exc).__name__}: {exc}")
