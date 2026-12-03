import asyncio
import pytest
from backend.satra.settings import load_settings
from backend.satra import ingest
from backend.satra.live_pipeline import run_live_pipeline
from backend.satra.test_validator import run_tests_in_worktree


def test_host_execution_refused_without_docker(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.satra.test_validator.shutil.which", lambda _n: None)
    monkeypatch.setenv("SATRA_ALLOW_HOST_EXEC", "1")
    res = run_tests_in_worktree(tmp_path, ["tests"])
    assert res["passed"] is False and res["backend"] == "none"
    assert "without required SATRA seccomp" in res["reason"]


def test_live_pipeline_executes_real_engine():
    settings = load_settings()
    repo = ingest.ensure_repository(settings)
    sha = ingest.list_recent_commits(repo, limit=1)[0]["sha"]
    events, evidence = [], {}
    publish = lambda rid, kind, data: events.append((kind, data))
    asyncio.run(run_live_pipeline("t-live", sha, publish,
                                  lambda rid, rec: evidence.update(rec), lambda rid, rec: None))
    kinds = [k for k, _ in events]
    assert "run_error" not in kinds, events[-1]
    assert kinds[-1] == "run_completed"
    assert evidence["simulated"] is False and evidence["commit"] == sha
    assert len([k for k in kinds if k == "verification_gate_ticking"]) == 7
    assert evidence["executions"]["candidate"].get("backend") in ("docker", "podman", "HASH_PINNED_BUILTIN_SUBPROCESS", "host", None)
    assert ("candidate_validated" in kinds) or ("ollama_skipped" in kinds), "Ollama outcome must be reported"
    for kind, data in events:
        if kind == "candidate_validated":
            assert data["verdict_badge"] in ("ACCEPTED", "REJECTED")
            if data["verdict_badge"] == "ACCEPTED":
                assert all(c["passed"] for c in data["checklist"])
    print("DECISION", evidence["decision"], "OLLAMA", evidence["ollama"].get("called"), "REPAIR", bool(evidence["repair"]))


def test_live_pipeline_repair_reverification_in_real_docker(tmp_path, monkeypatch):
    """Fix 2 live verification: controlled local repo with an IDOR regression is repaired and re-verified in real Docker."""
    import shutil
    import subprocess
    from pathlib import Path

    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        pytest.skip("Docker daemon unavailable")

    repo_src = ingest.ensure_repository(load_settings())
    repo = tmp_path / "repo"
    subprocess.run(["git", "clone", "--no-hardlinks", str(repo_src), str(repo)], check=True, capture_output=True)
    head_sha = "6fcbbf7965bb5c4dbb64a9bf229695a4a934b49b"

    monkeypatch.setattr("backend.satra.live_pipeline.ingest.ensure_repository", lambda _s: repo)
    events, evidence, proof = [], {}, {}
    asyncio.run(run_live_pipeline(
        "t-fix2-docker", head_sha,
        lambda rid, kind, data: events.append((kind, data)),
        lambda rid, rec: evidence.update(rec),
        lambda rid, rec: proof.update(rec),
    ))
    kinds = [k for k, _ in events]
    assert "run_error" not in kinds, events[-1]
    assert kinds[-1] == "run_completed"
    assert evidence["pre_repair_decision"] in ("REJECTED", "INCONCLUSIVE"), (evidence.get("decision_reason"), evidence.get("repair"))
    assert evidence["repair"] and evidence["repair"]["reverified_in_sandbox"] is True, (evidence.get("decision_reason"), evidence.get("repair"))
    assert evidence["repair"]["reverification"]["verified"] is True
    assert evidence["repair"]["reverification"]["candidate"]["backend"] in ("docker", "podman")
    assert evidence["repair"]["reverification"]["oracle"]["accepted"] is True
    assert evidence["decision"] == "ACCEPTED"
    assert proof["decision"] == "ACCEPTED"
