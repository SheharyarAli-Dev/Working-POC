"""Focused regressions for the four verified SATRA defects.

Covers contract relevance/pairing, SQLi tagging, gate 4/5 semantics, expected baseline
violations, PR-aware selection and Docker runtime evidence capture. No test needs a Docker
daemon; the runtime-evidence tests use a deterministic subprocess fake.
"""
import json
import os
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from backend.satra import astscan, contract_runner, diff_localizer, security_contract
from backend.satra.contract_runner import TRUST_DIR
from backend.satra.decision_engine import (
    DecisionEngine, expected_baseline_violation_matches,
)


CREATE_APP_BASE = '''\
import sqlite3
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()


def create_app(data_dir):
    conn = sqlite3.connect(data_dir)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER, role TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS invoices (id INTEGER, owner_id INTEGER)")

    @app.get("/invoices/{invoice_id}")
    def read_invoice(invoice_id: int, user=Depends(current_user)):
        row = db.find(invoice_id)
        return row

    @app.get("/invoices")
    def search(search: str, user=Depends(current_user)):
        return conn.execute("SELECT * FROM invoices WHERE owner_id = ? AND desc LIKE ?",
                            (user["id"], search)).fetchall()
'''

CREATE_APP_IDOR_FIX = CREATE_APP_BASE.replace(
    '        row = db.find(invoice_id)\n        return row',
    '        row = db.find(invoice_id)\n'
    '        if user["role"] != "admin" and row["owner_id"] != user["id"]:\n'
    '            raise HTTPException(403, "forbidden")\n'
    '        return row',
)

CREATE_APP_REFORMATTED = CREATE_APP_BASE.replace(
    '    conn = sqlite3.connect(data_dir)',
    '    conn = sqlite3.connect(data_dir)\n\n    # formatting-only change',
).replace(
    'def create_app(data_dir):',
    'def create_app(data_dir):  # reformatted',
)


def _write(root, files):
    for name, text in files.items():
        path = Path(root) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _localize(tmp_path, head_text):
    base, head = tmp_path / "base", tmp_path / "head"
    _write(base, {"app/main.py": CREATE_APP_BASE})
    _write(head, {"app/main.py": head_text})
    return diff_localizer.localize(base, head)


def _selection_contract():
    return {"rule_id": "POL-INV-READ", "family": "AUTHZ.IDOR.001",
            "route": "GET /invoices/{invoice_id}", "expected_status": 403}


# --- 1. IDOR-only change selects the IDOR contract and IDOR tests ------------------------------

def test_idor_only_change_selects_idor_primary_and_prunes_sql_and_auth(tmp_path):
    loc = _localize(tmp_path, CREATE_APP_IDOR_FIX)
    functions = {region["function"] for region in loc["regions"]}
    assert "create_app.read_invoice" in functions
    assert "create_app" not in functions  # seed/DDL factory is not a changed region

    contracts = security_contract.derive_contracts_for_regions(loc["regions"])
    primary = security_contract.select_primary_contract(contracts, loc["regions"])

    assert primary is not None
    assert primary["family"] == "AUTHZ.IDOR.001"
    assert primary["source_of_authority"]["policy_rule_id"] == "POL-INV-READ"
    assert primary["cwe"] == "CWE-639"

    selected, selection_map, details = contract_runner.select_tests_for_regions(
        loc["regions"], return_details=True, contract=_selection_contract(),
        trusted_tests_dir=TRUST_DIR / "trusted_tests")

    assert selected == {"test_authz_idor"}
    assert selection_map["test_authz_idor"]["selected"] is True
    assert selection_map["test_sqli"]["selected"] is False
    assert "Pruned" in selection_map["test_sqli"]["reason"]
    assert details["fallback"] is False
    assert details["pruned_tests"] and "test_sqli" in details["pruned_tests"]
    assert details["optimization"]["claimed"] is True
    assert details["requested_tests"] == ["test_authz_idor"]
    assert details["selected_tests"] == ["test_authz_idor"]


# --- 2. Formatting-only change is not a security change ---------------------------------------

def test_formatting_only_change_produces_no_primary_contract(tmp_path):
    loc = _localize(tmp_path, CREATE_APP_REFORMATTED)
    assert loc["regions"] == []

    contracts = security_contract.derive_contracts_for_regions(loc["regions"])
    assert contracts == []
    assert security_contract.select_primary_contract(contracts, loc["regions"]) is None


# --- 3. Mismatched policy family is never paired with the region family -----------------------

def test_sql_region_is_not_paired_with_auth_policy_route():
    region = {"file": "app/main.py", "function": "create_invoice",
              "families": ["INJ.SQL.001"],
              "route": {"method": "POST", "path": "/invoices"}}
    contracts = security_contract.derive_contracts_for_regions([region])

    assert [contract["family"] for contract in contracts] == ["INJ.SQL.001"]
    policy_rule = contracts[0]["source_of_authority"]["policy_rule_id"]
    assert policy_rule == "RULE-INJ.SQL.001"
    assert policy_rule != "POL-INV-CREATE"
    assert security_contract.select_primary_contract(contracts, [region]) is None


# --- 4. Unknown primary rule fails gate 4 closed ----------------------------------------------

def _expected_decision_context(**overrides):
    context = {
        "allowlist_valid": True,
        "manifest_valid": True,
        "ast_localized": True,
        "regions": [{"file": "app/main.py", "function": "create_app.read_invoice"}],
        "contract": {"rule_id": "AUTHZ.IDOR.001", "family": "AUTHZ.IDOR.001"},
        "baseline_execution": {"available": True, "exit_code": 0, "passed": 5, "failed": 0,
                               "errors": 0},
        "candidate_execution": {"available": True, "exit_code": 0, "passed": 5, "failed": 0,
                                "errors": 0,
                                "families": {"test_authz_idor": {"verdict": "SATISFIED"}}},
        "oracle": {"accepted": True, "valid_counterfactual": True,
                   "diagnosis": "PRESERVED_WITHIN_MODEL"},
        "repeat_execution": {"available": True, "exit_code": 0, "passed": 5, "failed": 0,
                             "errors": 0,
                             "families": {"test_authz_idor": {"verdict": "SATISFIED"}}},
    }
    context.update(overrides)
    return context


def test_unknown_primary_rule_fails_gate_4_closed():
    evaluation = DecisionEngine().evaluate_gates(_expected_decision_context(
        contract={"rule_id": "UNKNOWN.RULE.999"}))
    gate = evaluation["gate_results"]["gate4_contract_synthesis"]
    assert gate["passed"] is False
    assert "no localized-family mapping" in gate["detail"]
    assert evaluation["final_verdict"] != "ACCEPT"


# --- 5 & 6. SQLi tagging is limited to request-derived route handlers -------------------------

def test_seed_and_ddl_only_execution_is_not_tagged_as_sqli():
    source = '''\
def create_app(data_dir):
    conn = sqlite3.connect(data_dir)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER)")
    conn.executemany("INSERT INTO users VALUES (?)", [(1,)])
'''
    node = dict(astscan.collect_functions(astscan.parse_source(source)))["create_app"]
    scan = astscan.scan_function(node)

    assert not (set(scan["kinds"]) & {"sql_string_built", "sql_parameterized", "sql_dynamic"})
    assert "INJ.SQL.001" not in astscan.families_for(scan["kinds"], scan["route"])


def test_request_derived_query_construction_is_tagged_as_sqli():
    source = '''\
@app.get("/invoices")
def search(search: str, user=Depends(current_user)):
    return conn.execute(f"SELECT * FROM invoices WHERE desc LIKE '%{search}%'").fetchall()
'''
    node = dict(astscan.collect_functions(astscan.parse_source(source)))["search"]
    scan = astscan.scan_function(node)

    assert "sql_string_built" in scan["kinds"]
    assert "INJ.SQL.001" in astscan.families_for(scan["kinds"], scan["route"])
    # The same unchanged sink is not a new SQL contract in an unrelated change.
    assert "INJ.SQL.001" not in astscan.families_for(
        scan["kinds"], scan["route"], changed_kinds={"ownership_compare"})


# --- 7. Expected baseline violations are distinguished from unrelated failures ----------------

EXPECTED_BASELINE = {"rule_id": "POL-INV-READ", "family": "AUTHZ.IDOR.001",
                     "families": ["test_authz_idor"]}


def _baseline(families, *, exit_code=1, passed=5, failed=2, errors=0, available=True):
    return {"available": available, "exit_code": exit_code, "passed": passed,
            "failed": failed, "errors": errors, "families": families}


def test_expected_baseline_idor_violation_can_support_accept():
    base = _baseline({
        "test_authz_idor": {"verdict": "VIOLATED", "pruned": False, "failed": 2},
        "test_sqli": {"verdict": "SATISFIED", "pruned": False, "failed": 0},
    })
    assert expected_baseline_violation_matches(base, EXPECTED_BASELINE) is True

    evaluation = DecisionEngine().evaluate_gates(_expected_decision_context(
        baseline_execution=base,
        expected_baseline_violation=EXPECTED_BASELINE,
    ))
    assert evaluation["final_verdict"] == "ACCEPT"
    assert evaluation["gate_results"]["gate5_sandbox_baseline_pass"]["expected_baseline_violation"] is True


def test_unrelated_baseline_failure_cannot_support_accept():
    # The expected IDOR obligation is not the failing one; an unexplained SQL failure remains.
    base = _baseline({
        "test_authz_idor": {"verdict": "SATISFIED", "pruned": False, "failed": 0},
        "test_sqli": {"verdict": "VIOLATED", "pruned": False, "failed": 2},
    })
    assert expected_baseline_violation_matches(base, EXPECTED_BASELINE) is False

    evaluation = DecisionEngine().evaluate_gates(_expected_decision_context(
        baseline_execution=base,
        expected_baseline_violation=EXPECTED_BASELINE,
    ))
    assert evaluation["final_verdict"] == "REVIEW"
    assert evaluation["gate_results"]["gate5_sandbox_baseline_pass"]["passed"] is False


def test_baseline_error_or_inconclusive_family_cannot_be_an_expected_violation():
    errored = _baseline({
        "test_authz_idor": {"verdict": "VIOLATED", "pruned": False, "failed": 2},
        "test_sqli": {"verdict": "INCONCLUSIVE", "pruned": False, "failed": 0},
    })
    assert expected_baseline_violation_matches(errored, EXPECTED_BASELINE) is False

    pruned = _baseline({"test_authz_idor": {"verdict": "NOT_RUN", "pruned": True, "failed": 0}})
    assert expected_baseline_violation_matches(pruned, EXPECTED_BASELINE) is False


# --- 8. Docker runtime evidence is real, bound and never invented -----------------------------

def _fake_docker(monkeypatch, tmp_path, *, network="none", image_id="sha256:" + "ab" * 32,
                 write_cid=True, container_id="cid123456"):
    seen = []

    def fake_run(command, **kwargs):
        seen.append(list(command))
        mode = command[1] if len(command) > 1 else ""
        if mode == "run":
            if write_cid and "--cidfile" in command:
                Path(command[command.index("--cidfile") + 1]).write_text(container_id, encoding="utf-8")
            image_at = command.index("asent-sandbox:local")
            container_cmd = command[image_at + 1:]
            user = command[command.index("-u") + 1] if "-u" in command else ""
            fake_run.container_cmd = container_cmd
            fake_run.user = user
            (Path(command[command.index("--cidfile") + 1]).parent / "junit.xml").write_text(
                '<testsuites><testsuite><testcase classname="trusted" name="test_ok"/></testsuite></testsuites>')
            return CompletedProcess(command, 0, "", "")
        if mode == "image":
            return CompletedProcess(command, 0, json.dumps(
                [{"Id": image_id, "RepoDigests": ["asent@sha256:" + "cd" * 32]}]), "")
        if mode == "inspect":
            return CompletedProcess(command, 0, json.dumps([{
                "Id": container_id,
                "Image": image_id,
                "Config": {"Image": "asent-sandbox:local", "User": getattr(fake_run, "user", ""),
                           "Cmd": getattr(fake_run, "container_cmd", [])},
                "HostConfig": {"NetworkMode": network, "ReadonlyRootfs": True,
                               "CapDrop": ["ALL"]},
            }]), "")
        if mode == "logs":
            return CompletedProcess(command, 0, "container log line", "")
        return CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(contract_runner, "verify_manifest", lambda: {"valid": True, "reason": "ok"})
    monkeypatch.setattr(contract_runner.shutil, "which",
                        lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setattr(contract_runner.pytest_runner, "get_seccomp_docker_args", lambda _r: ([], None))
    monkeypatch.setattr(contract_runner.subprocess, "run", fake_run)
    return seen


def test_real_runtime_evidence_is_captured_before_cleanup(tmp_path, monkeypatch):
    seen = _fake_docker(monkeypatch, tmp_path)
    result = contract_runner.run_contract_test(
        tmp_path, "trusted_tests/test_authz_idor.py", tmp_path / "out",
        run_id="run-runtime", execution_role="baseline", snapshot="sha-baseline")

    assert seen and seen[0][1] == "run"
    assert "--rm" not in seen[0]
    assert "--cidfile" in seen[0] and "--name" in seen[0]
    assert result["verdict"] == "SATISFIED"
    evidence = result["container_evidence"]
    assert evidence["container_id"] == "cid123456"
    assert evidence["image_id"] == "sha256:" + "ab" * 32
    assert evidence["logs"] == "container log line"
    assert evidence["removed"] is True
    assert evidence["run_id"] == "run-runtime"
    assert evidence["execution_role"] == "baseline"
    assert evidence["snapshot"] == "sha-baseline"
    assert evidence["verified"] is True
    assert result["runtime_evidence_verified"] is True
    assert result["assurance"] == "VERIFIED"
    assert any(command[1] == "rm" for command in seen)


def test_mismatched_runtime_configuration_is_not_presented_as_verified(tmp_path, monkeypatch):
    _fake_docker(monkeypatch, tmp_path, network="bridge")
    result = contract_runner.run_contract_test(
        tmp_path, "trusted_tests/test_authz_idor.py", tmp_path / "out",
        run_id="run-mismatch", execution_role="candidate", snapshot="sha-candidate")

    evidence = result["container_evidence"]
    assert evidence["verified"] is False
    assert result["runtime_evidence_verified"] is False
    assert result["assurance"] == "DOWNGRADED"
    assert any("network mode" in item for item in evidence["config_mismatches"])


def test_missing_container_id_is_not_invented(tmp_path, monkeypatch):
    _fake_docker(monkeypatch, tmp_path, write_cid=False)
    result = contract_runner.run_contract_test(
        tmp_path, "trusted_tests/test_authz_idor.py", tmp_path / "out",
        run_id="run-nocid", execution_role="candidate", snapshot="sha-candidate")

    evidence = result["container_evidence"]
    assert evidence["container_id"] is None
    assert result["runtime_evidence_verified"] is False
    assert result["assurance"] == "DOWNGRADED"
    assert any("container id" in item for item in evidence["config_mismatches"])
