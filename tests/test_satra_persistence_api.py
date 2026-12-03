"""Persistence tests for standalone SATRA API state across restarts and workers."""
from __future__ import annotations

import json

from fastapi import HTTPException
import pytest

from backend import config as backend_config
from backend.db.storage import Store
from backend.satra import api


def test_standalone_satra_persistence_survives_restart_and_rejects_mismatch(tmp_path, monkeypatch):
    monkeypatch.setattr(backend_config, "DATA", tmp_path)
    monkeypatch.setattr(api, "SATRA_STORE", None)
    monkeypatch.setattr(api, "RUN_HISTORY", {})
    monkeypatch.setattr(api, "RUN_EVIDENCE", {})
    monkeypatch.setattr(api, "RUN_PROOFS", {})
    monkeypatch.setattr(api, "AUDIT_LOGS", [])

    run_id = "satra-persist-001"
    evidence = {"run_id": run_id, "decision": "ACCEPTED", "simulated": False, "commit": "abc1234"}
    proof = {"run_id": run_id, "decision": "ACCEPTED", "image_digest": "sha256:test"}

    api.publish_satra_event(run_id, "step_done", {"step": 1})
    api._save_evidence(run_id, evidence)
    api._save_proof(run_id, proof)
    api._append_audit_log({"run_id": run_id, "action": "APPROVE"})

    # Simulate process restart / second worker: clear all in-memory dicts and store handle
    monkeypatch.setattr(api, "SATRA_STORE", None)
    monkeypatch.setattr(api, "RUN_HISTORY", {})
    monkeypatch.setattr(api, "RUN_EVIDENCE", {})
    monkeypatch.setattr(api, "RUN_PROOFS", {})
    monkeypatch.setattr(api, "AUDIT_LOGS", [])

    assert api.satra_evidence(run_id) == evidence
    assert api.satra_proof(run_id) == proof
    latest = api.satra_latest_run()
    assert latest["available"] is True and latest["run_id"] == run_id
    assert latest["evidence"] == evidence and latest["proof"] == proof
    assert api.satra_audit_logs()["count"] == 1
    assert Store(tmp_path).satra_events(run_id)[0]["type"] == "step_done"

    # Missing run fails with 404
    with pytest.raises(HTTPException) as missing_exc:
        api.satra_evidence("satra-does-not-exist")
    assert missing_exc.value.status_code == 404

    # Mismatched / tampered run_id in DB fails closed with 409
    store = Store(tmp_path)
    with store.connect() as conn:
        conn.execute(
            "UPDATE satra_records SET body = ? WHERE run_id = ? AND kind = 'evidence'",
            (json.dumps({"run_id": "other-run", "decision": "ACCEPTED"}), run_id),
        )
    monkeypatch.setattr(api, "RUN_EVIDENCE", {})
    with pytest.raises(HTTPException) as tampered_exc:
        api.satra_evidence(run_id)
    assert tampered_exc.value.status_code == 409
