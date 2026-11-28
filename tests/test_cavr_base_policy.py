"""Commit 2 of the agent-hook plan: `base_policy.read_base_policy` and `git_adapter.export_commit(paths=...)`.

Every local capture point reads the CAVR policy from the base branch's `.asent/`, like `asent gate`. These tests
use real git repositories (`gate_support.GateRepo`).
"""
from __future__ import annotations

import json
import os

import pytest

from backend.cavr.base_policy import read_base_policy
from backend.integrations.git_adapter import export_commit
from gate_support import DISABLED, GateRepo, cavr_files, config, git
from test_cavr_support import POLICY


def test_ok_reads_the_committed_base_policy(tmp_path):
    repo = GateRepo(tmp_path / "repo")
    sha = repo.commit(cavr_files())
    result = read_base_policy(repo.root / "app")  # from a subdirectory too
    assert result["result"] == "OK" and result["policy"]["approved_requirements"] == POLICY["approved_requirements"]
    assert result["repository"] == str(repo.root) and result["base"] == {"ref": "refs/heads/main", "how": "branch main", "sha": sha}
    assert result["config_digest"] and sha[:12] in result["reason"]


def test_working_tree_and_feature_branch_edits_are_not_the_authority(tmp_path):
    repo = GateRepo(tmp_path / "repo")
    repo.commit(cavr_files())
    git(repo.root, "checkout", "-q", "-b", "feature")
    loose = {**POLICY, "approved_requirements": POLICY["approved_requirements"] + ["left-pad==1.0"]}
    repo.commit({".asent/cavr/policy.json": json.dumps(loose)}, "approve myself")
    (repo.root / ".asent" / "cavr" / "policy.json").write_text(json.dumps({**loose, "denied_packages": []}))
    result = read_base_policy(repo.root)
    assert result["result"] == "OK" and "left-pad==1.0" not in result["policy"]["approved_requirements"]


def test_origin_head_is_preferred_to_main(tmp_path):
    origin = GateRepo(tmp_path / "origin")
    origin.commit(cavr_files())
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", str(origin.root), str(clone))
    result = read_base_policy(clone)
    assert result["result"] == "OK" and result["base"]["how"] == "origin/HEAD"


@pytest.mark.parametrize("setup, rule", [
    ("plain", "NOT_A_GIT_REPOSITORY"),
    ("no-branch", "NO_BASE_BRANCH"),
    ("no-asent", "ASENT_CONFIG_INVALID"),
    ("starter", "ASENT_CONFIG_INVALID"),
    ("disabled", "CAVR_DISABLED"),
])
def test_anything_but_a_usable_base_policy_is_unresolved(tmp_path, setup, rule):
    root = tmp_path / "repo"
    if setup == "plain":
        root.mkdir()
    elif setup == "no-branch":
        repo = GateRepo(root)
        git(root, "checkout", "-q", "-b", "other")  # before the first commit: no main, no master, no origin
        repo.commit(cavr_files())
        assert git(root, "branch", "--format=%(refname:short)") == "other"
    else:
        repo = GateRepo(root)
        files = cavr_files()
        if setup == "no-asent":
            files = {name: data for name, data in files.items() if not name.startswith(".asent/")}
        elif setup == "starter":
            starter = json.loads(files[".asent/config.json"])
            starter["_starter"] = True
            files[".asent/config.json"] = json.dumps(starter)
        elif setup == "disabled":
            files[".asent/config.json"] = config(CAVR=DISABLED, SATRA=DISABLED, SABLE=DISABLED)
        repo.commit(files)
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
    repo = GateRepo(tmp_path / "repo")
    repo.commit(cavr_files())
    os.symlink("/etc/passwd", repo.root / ".asent" / "link")
    sha = repo.commit({})
    with pytest.raises(ValueError, match="symlink"):
        export_commit(repo.root, sha, tmp_path / "out", paths=[".asent"])
    assert read_base_policy(repo.root)["rule"] == "BASE_UNREADABLE"
