"""Commit 2 of the agent-hook plan: `base_policy.read_base_policy` and `git_adapter.export_commit(paths=...)`.

Every local capture point reads the CAVR policy from the `.asent/` of the REMOTE-TRACKING base branch
(origin/HEAD's target, else origin/main, else origin/master), never from a local branch: an agent can commit to
local `main`, not to `origin/main`. These tests use real git repositories: an "origin" (`gate_support.GateRepo`)
and a clone of it, the agent's working copy (`published`).
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from backend.cavr.base_policy import NO_REMOTE_BASE, read_base_policy
from backend.integrations.git_adapter import export_commit
from gate_support import DISABLED, GateRepo, cavr_files, config, git
from test_cavr_support import POLICY

LOOSE = {**POLICY, "approved_requirements": POLICY["approved_requirements"] + ["left-pad==1.0"]}


def published(tmp_path, files=None, name="work") -> tuple[GateRepo, Path]:
    """An origin repository with `files` committed on main, and a clone of it (origin/HEAD set by `git clone`)."""
    origin = GateRepo(tmp_path / "origin")
    origin.commit(cavr_files() if files is None else files, "base")
    clone = tmp_path / name
    git(tmp_path, "clone", "-q", str(origin.root), str(clone))
    git(clone, "config", "user.email", "agent@example.invalid")
    git(clone, "config", "user.name", "agent")
    return origin, clone


def commit_in(clone: Path, files: dict, message="agent change") -> str:
    for relative, text in files.items():
        (clone / relative).parent.mkdir(parents=True, exist_ok=True)
        (clone / relative).write_text(text)
    git(clone, "add", "-A")
    git(clone, "commit", "-q", "-m", message)
    return git(clone, "rev-parse", "HEAD")


def test_ok_reads_the_remote_tracking_base_policy(tmp_path):
    origin, clone = published(tmp_path)
    sha = git(origin.root, "rev-parse", "HEAD")
    result = read_base_policy(clone / "app")  # from a subdirectory too
    assert result["result"] == "OK" and result["policy"]["approved_requirements"] == POLICY["approved_requirements"]
    assert result["repository"] == str(clone)
    assert result["base"] == {"ref": "refs/remotes/origin/main", "how": "origin/HEAD", "sha": sha}
    assert result["config_digest"] and sha[:12] in result["reason"]


def test_an_agent_commit_on_local_main_is_not_the_authority(tmp_path):
    _, clone = published(tmp_path)
    assert git(clone, "branch", "--show-current") == "main"
    local = commit_in(clone, {".asent/cavr/policy.json": json.dumps(LOOSE)}, "approve left-pad")
    result = read_base_policy(clone)
    assert result["result"] == "OK" and "left-pad==1.0" not in result["policy"]["approved_requirements"]
    assert result["base"]["sha"] != local


def test_feature_branch_and_working_tree_edits_are_not_the_authority(tmp_path):
    _, clone = published(tmp_path)
    git(clone, "checkout", "-q", "-b", "feature")
    commit_in(clone, {".asent/cavr/policy.json": json.dumps(LOOSE)})
    (clone / ".asent" / "cavr" / "policy.json").write_text(json.dumps({**LOOSE, "denied_packages": []}))
    result = read_base_policy(clone)
    assert result["result"] == "OK" and "left-pad==1.0" not in result["policy"]["approved_requirements"]


def test_a_fetched_change_on_the_remote_becomes_the_authority(tmp_path):
    origin, clone = published(tmp_path)
    origin.commit({".asent/cavr/policy.json": json.dumps(LOOSE)}, "reviewed: approve left-pad")
    assert "left-pad==1.0" not in read_base_policy(clone)["policy"]["approved_requirements"]  # not fetched yet
    git(clone, "fetch", "-q")
    assert "left-pad==1.0" in read_base_policy(clone)["policy"]["approved_requirements"]


def test_origin_main_without_origin_head(tmp_path):
    origin = GateRepo(tmp_path / "origin")
    sha = origin.commit(cavr_files())
    work = tmp_path / "work"
    work.mkdir()
    git(work, "init", "-q", "-b", "main")
    git(work, "remote", "add", "origin", str(origin.root))
    git(work, "fetch", "-q", "origin")
    git(work, "remote", "set-head", "origin", "-d")  # newer git sets origin/HEAD on fetch; a push setup has none
    assert git(work, "for-each-ref", "--format=%(refname)", "refs/remotes/origin") == "refs/remotes/origin/main"
    result = read_base_policy(work)
    assert result["result"] == "OK"
    assert result["base"] == {"ref": "refs/remotes/origin/main", "how": "origin/main (origin/HEAD not usable)", "sha": sha}


def test_origin_head_pointing_at_a_missing_branch_falls_back_to_origin_main(tmp_path):
    _, clone = published(tmp_path)
    git(clone, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/gone")
    result = read_base_policy(clone)
    assert result["result"] == "OK" and result["base"]["ref"] == "refs/remotes/origin/main"


@pytest.mark.parametrize("trick", [["tag", "refs/remotes/origin/main"], ["branch", "refs/remotes/origin/main"],
                                   ["tag", "refs/remotes/origin/master"], ["branch", "origin/main"]])
def test_a_local_tag_or_branch_named_like_the_remote_base_is_never_the_base(tmp_path, trick):
    repo = GateRepo(tmp_path / "repo")
    repo.commit(cavr_files(LOOSE))  # local main approves left-pad; no remote
    git(repo.root, *trick)
    result = read_base_policy(repo.root)
    assert (result["result"], result["rule"]) == ("UNRESOLVED", "NO_REMOTE_BASE_BRANCH"), result


def test_origin_head_pointing_at_a_local_branch_is_not_used(tmp_path):
    origin, clone = published(tmp_path)
    commit_in(clone, {".asent/cavr/policy.json": json.dumps(LOOSE)})
    git(clone, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/main")
    result = read_base_policy(clone)
    assert result["result"] == "OK" and result["base"]["sha"] == git(origin.root, "rev-parse", "HEAD")
    assert "left-pad==1.0" not in result["policy"]["approved_requirements"]
    assert result["base"]["how"] == "origin/main (origin/HEAD not usable)"


def test_a_remote_tracking_ref_that_is_a_symref_to_a_local_branch_is_not_used(tmp_path):
    _, clone = published(tmp_path)
    commit_in(clone, {".asent/cavr/policy.json": json.dumps(LOOSE)})
    git(clone, "remote", "set-head", "origin", "-d")
    git(clone, "symbolic-ref", "refs/remotes/origin/main", "refs/heads/main")
    result = read_base_policy(clone)
    assert (result["result"], result["rule"]) == ("UNRESOLVED", "NO_REMOTE_BASE_BRANCH"), result


def test_a_replace_object_cannot_swap_the_base_commit(tmp_path):
    origin, clone = published(tmp_path)
    agent = commit_in(clone, {".asent/cavr/policy.json": json.dumps(LOOSE)})
    git(clone, "replace", git(origin.root, "rev-parse", "HEAD"), agent)
    result = read_base_policy(clone)
    assert result["result"] == "OK" and "left-pad==1.0" not in result["policy"]["approved_requirements"]


@pytest.mark.parametrize("setup", ["local-only", "other-remote", "local-main-and-master"])
def test_without_a_remote_tracking_base_it_is_unresolved_whatever_the_local_branches_say(tmp_path, setup):
    repo = GateRepo(tmp_path / "repo")
    repo.commit(cavr_files())
    if setup == "other-remote":
        upstream = GateRepo(tmp_path / "upstream")
        upstream.commit(cavr_files())
        git(repo.root, "remote", "add", "upstream", str(upstream.root))
        git(repo.root, "fetch", "-q", "upstream")
    elif setup == "local-main-and-master":
        git(repo.root, "branch", "master")
    result = read_base_policy(repo.root)
    assert (result["result"], result["rule"]) == ("UNRESOLVED", "NO_REMOTE_BASE_BRANCH")
    assert result["reason"] == NO_REMOTE_BASE == "no remote base branch; fetch or set origin/HEAD"
    assert result["policy"] is None


@pytest.mark.parametrize("setup, rule", [
    ("plain", "NOT_A_GIT_REPOSITORY"),
    ("no-asent", "ASENT_CONFIG_INVALID"),
    ("starter", "ASENT_CONFIG_INVALID"),
    ("disabled", "CAVR_DISABLED"),
])
def test_anything_but_a_usable_base_policy_is_unresolved(tmp_path, setup, rule):
    if setup == "plain":
        root = tmp_path / "plain"
        root.mkdir()
    else:
        files = cavr_files()
        if setup == "no-asent":
            files = {name: data for name, data in files.items() if not name.startswith(".asent/")}
        elif setup == "starter":
            starter = json.loads(files[".asent/config.json"])
            starter["_starter"] = True
            files[".asent/config.json"] = json.dumps(starter)
        elif setup == "disabled":
            files[".asent/config.json"] = config(CAVR=DISABLED, SATRA=DISABLED, SABLE=DISABLED)
        _, root = published(tmp_path, files)
    result = read_base_policy(root)
    assert (result["result"], result["rule"]) == ("UNRESOLVED", rule), result["reason"]
    assert result["policy"] is None


def test_an_internal_fault_is_unresolved(monkeypatch, tmp_path):
    from backend.gate import defaults
    monkeypatch.setattr(defaults, "top_level", lambda path: (_ for _ in ()).throw(OSError("boom")))
    result = read_base_policy(tmp_path)
    assert (result["result"], result["rule"]) == ("UNRESOLVED", "INTERNAL_ERROR") and "boom" in result["reason"]


# --- export_commit(paths=...) -----------------------------------------------------------------------------------

def test_export_paths_limits_the_export(tmp_path):
    repo = GateRepo(tmp_path / "repo")
    sha = repo.commit({**cavr_files(), "big/data.bin": b"x" * 1000})
    out = export_commit(repo.root, sha, tmp_path / "out", paths=[".asent"])
    files = sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file())
    assert files == [".asent/cavr/policy.json", ".asent/config.json"]
    whole = export_commit(repo.root, sha, tmp_path / "whole")
    assert (whole / "big" / "data.bin").exists()


def test_export_paths_of_a_missing_directory_is_empty(tmp_path):
    repo = GateRepo(tmp_path / "repo")
    sha = repo.commit({"a.txt": "a"})
    out = export_commit(repo.root, sha, tmp_path / "out", paths=[".asent"])
    assert list(out.iterdir()) == []


@pytest.mark.parametrize("paths", [[], ["-x"], ["/abs"], [":(glob)*"], [""], [5], ["../outside"], [".asent/../.."]])
def test_export_paths_must_be_plain_relative_paths(tmp_path, paths):
    repo = GateRepo(tmp_path / "repo")
    sha = repo.commit({"a.txt": "a"})
    with pytest.raises(ValueError):
        export_commit(repo.root, sha, tmp_path / "out", paths=paths)


@pytest.mark.skipif(os.name == "nt", reason="symlinks")
def test_a_symlink_inside_the_exported_paths_is_refused(tmp_path):
    origin = GateRepo(tmp_path / "origin")
    origin.commit(cavr_files())
    os.symlink("/etc/passwd", origin.root / ".asent" / "link")
    sha = origin.commit({})
    with pytest.raises(ValueError, match="symlink"):
        export_commit(origin.root, sha, tmp_path / "out", paths=[".asent"])
    clone = tmp_path / "work"
    git(tmp_path, "clone", "-q", str(origin.root), str(clone))
    assert read_base_policy(clone)["rule"] == "BASE_UNREADABLE"
