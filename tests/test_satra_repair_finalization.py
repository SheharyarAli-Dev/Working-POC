"""Focused standalone repair finalization tests; all execution boundaries use temporary fixtures."""
import asyncio
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.satra import api
from backend.satra import live_pipeline


def _result(*, passed=2, failed=0, available=True, exit_code=None, reason=None):
    if exit_code is None:
        exit_code = 0 if available and failed == 0 else 1 if available else None
    verdict = "SATISFIED" if available and failed == 0 else "VIOLATED" if available else "INCONCLUSIVE"
    return {"available": available, "exit_code": exit_code, "passed": passed, "failed": failed,
            "errors": 0, "skipped": 0, "reason": reason, "backend": "temporary-test-boundary",
            "families": {"test_authz_idor": {"verdict": verdict, "status": verdict,
                                             "pruned": False, "passed": passed, "failed": failed}}}


def _run_pipeline(tmp_path, monkeypatch, post_candidate, post_repeat, post_oracle=None, inconsistent_repair=False):
    repository = tmp_path / "repo"
    baseline = tmp_path / "baseline"
    candidate = tmp_path / "candidate"
    for root in (repository, baseline, candidate):
        (root / "app").mkdir(parents=True)
        (root / "tests").mkdir()
        (root / "app/security.py").write_text("def can_access_invoice(user, invoice):\n    return True\n")
        (root / "tests/test_security.py").write_text("def test_nonowner_denied():\n    assert False\n")

    change_set = {"sha": "abcdef0123456789", "base": "1234567890abcdef", "author": "Test",
                  "message": "repair candidate", "files": [{"path": "app/security.py", "diff": "changed"}]}
    handle = {"root_commit": False, "baseline": str(baseline), "candidate": str(candidate)}
    contract = {"source_of_authority": {"policy_rule_id": "AUTHZ.IDOR.001"},
                "subject": "normal user", "action": "read another user's invoice",
                "expected_secure_outcome": {"denied_status": 403}, "invariant": "other owner is denied"}
    settings = SimpleNamespace(target_url="owner/repository", repair_budget=1)

    monkeypatch.setattr(live_pipeline, "load_settings", lambda: settings)
    monkeypatch.setattr(live_pipeline.ingest, "ensure_repository", lambda _settings: str(repository))
    monkeypatch.setattr(live_pipeline.ingest, "ingest_commit", lambda _repo, _sha: change_set)
    monkeypatch.setattr(live_pipeline.ingest, "prepare_run_dirs", lambda *_args: handle)
    monkeypatch.setattr(live_pipeline.ingest, "release_run_dirs", lambda _handle: None)
    monkeypatch.setattr(live_pipeline, "localize_change_set", lambda *_args: {
        "regions": [{"file": "app/security.py", "function": "can_access_invoice", "families": ["AUTHZ.IDOR.001"]}],
        "diff": "security change"})
    monkeypatch.setattr(live_pipeline, "verify_manifest", lambda: {"valid": True})
    monkeypatch.setattr(live_pipeline, "derive_contracts_for_regions", lambda _regions: [contract])
    def select(_regions, **_kwargs):
        return ({"test_authz_idor"},
                {"test_authz_idor": {"selected": True, "reason": "localized IDOR"}},
                {"selected_tests": ["test_authz_idor"], "pruned_tests": [],
                 "fallback": False, "reason": "localized IDOR"})

    monkeypatch.setattr(live_pipeline, "select_tests_for_regions", select)

    async def no_ollama(*_args, **_kwargs):
        return {"called": False, "accepted_tests": [], "candidates": []}

    monkeypatch.setattr(live_pipeline, "_ollama_stage", no_ollama)

    def repair_patch(root, _evidence):
        (Path(root) / "app/security.py").write_text(
            'def can_access_invoice(user, invoice):\n    return user["role"] == "admin" or invoice["owner_id"] == user["id"]\n')
        return ["app/security.py"]

    monkeypatch.setattr(live_pipeline, "propose", repair_patch)
    monkeypatch.setattr(live_pipeline, "restore_inline_ownership_guard", lambda *_args: [])
    raw_oracle = post_oracle or {"verdict": "PRESERVED_WITHIN_MODEL", "reason": "mutant killed",
                                 "kill_matrix": {"baseline_healthy": True, "candidate_mutant_survived": False,
                                                 "integrity_findings": []}}
    monkeypatch.setattr(live_pipeline, "judge_counterfactual_oracles", lambda *_args: raw_oracle)

    results = {
        "base": _result(),
        "cand": _result(passed=1, failed=1),
        "repeat": _result(),
        "post-repair-candidate": post_candidate,
        "post-repair-repeat": post_repeat,
    }
    calls = []

    def trusted_suite(_root, output, _families, **_kwargs):
        label = Path(output).name
        calls.append(label)
        return dict(results[label])

    monkeypatch.setattr(live_pipeline, "trusted_suite", trusted_suite)
    if inconsistent_repair:
        real_repair_stage = live_pipeline._repair_stage

        async def inconsistent_stage(*args, **kwargs):
            result = await real_repair_stage(*args, **kwargs)
            result["reverified_in_sandbox"] = False
            return result

        monkeypatch.setattr(live_pipeline, "_repair_stage", inconsistent_stage)
    events, evidence, proof = [], {}, {}
    publish = lambda _rid, kind, data: events.append((kind, data))
    asyncio.run(live_pipeline.run_live_pipeline(
        "test-repair-run", "abcdef0123456789", publish,
        lambda run_id, record: evidence.update({run_id: record}),
        lambda run_id, record: proof.update({run_id: record})))
    assert "test-repair-run" in evidence
    return evidence["test-repair-run"], proof["test-repair-run"], events, calls


def test_verified_repair_recomputes_consistent_accept_and_api_payload(tmp_path, monkeypatch):
    record, proof, _events, _calls = _run_pipeline(tmp_path, monkeypatch, _result(), _result())

    assert record["pre_repair_executions"]["candidate"]["failed"] == 1
    assert record["pre_repair_evaluation"]["final_verdict"] == "REVIEW"
    assert record["pre_repair_findings"]
    assert record["post_repair_executions"]["candidate"]["failed"] == 0
    assert record["post_repair_executions"]["repeat"]["failed"] == 0
    assert record["repair"]["reverified_in_sandbox"] is True
    assert record["repair"]["reverification"]["oracle"]["valid_counterfactual"] is True
    assert record["decision"] == "ACCEPTED"
    assert record["gate_passed"] is True
    assert record["evaluation"]["final_verdict"] == "ACCEPT"
    assert record["evaluation"]["gates_passed"] == record["evaluation"]["gates_total"] == 7
    assert record["executions"]["candidate"]["passed"] == 2
    assert record["findings"] == []
    assert proof["decision"] == record["decision"]
    assert proof["gate_passed"] == record["gate_passed"]
    assert proof["evaluation"] == record["evaluation"]
    assert proof["executions"] == record["executions"]

    monkeypatch.setattr(api, "RUN_EVIDENCE", {record["run_id"]: record})
    monkeypatch.setattr(api, "RUN_PROOFS", {record["run_id"]: proof})
    app = FastAPI()
    app.include_router(api.satra_router)
    with TestClient(app) as client:
        evidence_response = client.get("/api/satra/runs/%s/evidence" % record["run_id"])
        proof_response = client.get("/api/satra/runs/%s/proof" % record["run_id"])
    assert evidence_response.status_code == 200
    assert proof_response.status_code == 200
    evidence_response = evidence_response.json()
    proof_response = proof_response.json()
    assert evidence_response["decision"] == "ACCEPTED"
    assert evidence_response["gate_passed"] is True
    assert evidence_response["evaluation"]["final_verdict"] == "ACCEPT"
    assert evidence_response["executions"]["candidate"]["failed"] == 0
    assert proof_response["decision"] == evidence_response["decision"]
    assert proof_response["gate_passed"] == evidence_response["gate_passed"]


def test_successful_repair_operation_with_failing_post_verification_cannot_accept(tmp_path, monkeypatch):
    record, _proof, _events, _calls = _run_pipeline(
        tmp_path, monkeypatch, _result(passed=1, failed=1), _result())

    assert record["repair"]["failed"] is True
    assert record["repair"]["reverified_in_sandbox"] is False
    assert record["decision"] != "ACCEPTED"
    assert record["gate_passed"] is False
    assert record["evaluation"]["final_verdict"] != "ACCEPT"
    assert record["evaluation"]["gate_results"]["gate6_oracle_discrimination"]["passed"] is False
    assert record["executions"]["candidate"]["failed"] == 1
    assert record["pre_repair_executions"]["candidate"]["failed"] == 1


def test_incomplete_post_repair_evidence_cannot_accept(tmp_path, monkeypatch):
    unavailable = _result(available=False, exit_code=None, passed=0, reason="container unavailable")
    record, _proof, _events, _calls = _run_pipeline(tmp_path, monkeypatch, unavailable, _result())

    assert record["repair"]["reverified_in_sandbox"] is False
    assert "post-repair candidate suite did not pass" in record["repair"]["verification_reason"]
    assert record["executions"]["candidate"]["available"] is False
    assert record["decision"] != "ACCEPTED"
    assert record["gate_passed"] is False
    assert record["evaluation"]["final_verdict"] != "ACCEPT"


def test_inconsistent_repair_success_claim_cannot_accept(tmp_path, monkeypatch):
    record, _proof, _events, _calls = _run_pipeline(
        tmp_path, monkeypatch, _result(), _result(), inconsistent_repair=True)

    assert record["repair"]["reverification"]["verified"] is False
    assert "disagrees with the recorded post-repair executions/oracle" in record["repair"]["verification_reason"]
    assert record["decision"] != "ACCEPTED"
    assert record["gate_passed"] is False
    assert record["evaluation"]["final_verdict"] != "ACCEPT"
    assert record["oracle"]["diagnosis"] == "INCONCLUSIVE"

