"""The CAVR policy a local check must use: the `.asent/` of the repository's BASE branch, never the working tree.

`read_base_policy(start) -> dict` is shared by every local capture point (the Claude Code hook, and later the venv
guard, the pre-commit check and `asent mcp`). It answers like `asent gate` reads its authority: the base commit's
`.asent/`, because an agent or a developer can edit the working tree's `.asent/` to approve their own change.

    1. the top level of the git work tree containing `start`        (gate.defaults.top_level)
    2. its default branch: origin/HEAD, else main, else master      (gate.defaults.default_base)
    3. that branch's commit SHA                                      (git_adapter.resolve_commit)
    4. only `.asent/` of that commit, exported blob by blob          (git_adapter.export_commit(paths=[".asent"]))
    5. the config loaded and checked like a gate run's               (project_config.loader.load)
    6. its CAVR module enabled, with a policy                        (config.documents["cavr_policy"])

The result always has the same keys: `result` "OK" or "UNRESOLVED", `rule`, `reason`, `policy` (the policy dict,
or None), `repository`, `base` {ref, how, sha} and `config_digest`. Anything that is not OK is UNRESOLVED, and
the caller blocks: no repository, no default branch, no `.asent/` on it, a starter or invalid config, CAVR
disabled. Never raises.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

ASENT_DIR = ".asent"


def read_base_policy(start) -> dict:
    result = {"result": "UNRESOLVED", "rule": None, "reason": None, "policy": None, "repository": None,
              "base": {"ref": None, "how": None, "sha": None}, "config_digest": None}

    def fail(rule, reason):
        result.update(rule=rule, reason=reason)
        return result

    try:
        from backend.gate.defaults import default_base, top_level
        from backend.integrations.git_adapter import export_commit, resolve_commit
        from backend.project_config.loader import load

        top = top_level(Path(start))
        if top is None:
            return fail("NOT_A_GIT_REPOSITORY", f"{start} is not inside a git repository, so there is no base branch "
                                                "whose .asent/ policy could be used")
        result["repository"] = str(top)
        ref, how = default_base(top)
        if ref is None:
            return fail("NO_BASE_BRANCH", "the repository has no origin/HEAD and no 'main' or 'master' branch, so "
                                          "there is no base .asent/ policy")
        result["base"].update(ref=ref, how=how)
        try:
            sha = resolve_commit(top, ref)
        except ValueError as exc:
            return fail("BASE_UNREADABLE", f"the base branch {ref} cannot be read: {exc}")
        result["base"]["sha"] = sha
        with tempfile.TemporaryDirectory(prefix="asent-base-policy-") as work:
            try:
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
        result.update(result="OK", rule="BASE_POLICY", policy=policy,
                      reason=f"{ASENT_DIR}/ of {ref} ({how}) at {sha[:12]}")
        return result
    except Exception as exc:  # anything unexpected is "unknown": the caller blocks
        return fail("INTERNAL_ERROR", f"the base policy could not be read: {type(exc).__name__}: {exc}")
