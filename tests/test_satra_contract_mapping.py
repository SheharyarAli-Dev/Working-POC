from pathlib import Path

from backend.satra.contract_runner import select_tests_for_regions, trusted_tests_for_contract
from backend.satra.gate_mode import check_localized_coverage


IDOR = {
    "rule_id": "AUTHZ.IDOR.001",
    "route": "GET /invoices/{invoice_id}",
    "expected_status": 403,
    "scope": ["app/security.py", "app/main.py"],
    "counterfactual": {"target": "app/security.py::can_access_invoice"},
}
REGION = {"file": "app/security.py", "function": "can_access_invoice", "families": ["AUTHZ.IDOR.001"]}


def _suite(tmp_path, security_source):
    trusted = tmp_path / "base" / ".asent" / "satra" / "trusted_tests"
    trusted.mkdir(parents=True)
    (trusted / "test_security.py").write_text(security_source)
    return trusted


def test_invoicehub_general_filename_maps_to_real_trusted_idor_assertion():
    trusted = Path("tests/test_satra_data/invoicehub_gate/.asent/satra/trusted_tests")
    available = sorted(path.stem for path in trusted.glob("test_*.py"))
    selected, _map, details = select_tests_for_regions(
        [REGION], available, return_details=True, contract=IDOR, trusted_tests_dir=trusted)

    assert selected == {"test_security"}
    assert details["fallback"] is False
    assert details["contract_tests"] == {
        "test_security": ["test_nonowner_read_denied_without_state_change"]}


def test_path_traversal_selects_real_family_test_when_present():
    trusted = Path("backend/satra/trusted/trusted_tests")
    available = sorted(path.stem for path in trusted.glob("test_*.py"))
    selected, _mapping, details = select_tests_for_regions(
        [{"file": "app/files.py", "function": "download", "families": ["PATH.TRAV.001"]}],
        available, return_details=True)

    assert selected == {"test_path_traversal"}
    assert details["fallback"] is False


def test_general_test_marker_without_matching_behavior_is_not_credited(tmp_path):
    trusted = _suite(tmp_path, '''# AUTHZ.IDOR.001\ndef test_unrelated():\n    assert 1 + 1 == 2\n''')
    mapped = trusted_tests_for_contract(trusted, ["test_security"], IDOR)
    selected, _mapping, details = select_tests_for_regions(
        [REGION], ["test_security"], return_details=True, contract=IDOR, trusted_tests_dir=trusted)

    assert mapped == {}
    assert selected == {"test_security"}  # diagnostic full-suite fallback
    assert details["fallback"] is True
    assert details["contract_tests"] == {}


def test_candidate_added_test_cannot_become_frozen_contract_coverage(tmp_path):
    base = _suite(tmp_path, "def test_unrelated():\n    assert True\n")
    candidate_tests = tmp_path / "candidate" / ".asent" / "satra" / "trusted_tests"
    candidate_tests.mkdir(parents=True)
    (candidate_tests / "test_security.py").write_text('''# AUTHZ.IDOR.001\ndef test_nonowner_denied(client):\n    assert client.get("/invoices/2").status_code == 403\n''')

    assert trusted_tests_for_contract(base, ["test_security"], IDOR) == {}


def test_coverage_requires_same_trusted_test_to_pass_and_kill_counterfactual(tmp_path):
    trusted = _suite(tmp_path, '''def test_nonowner_denied(client):\n    # AUTHZ.IDOR.001: non-owner gets the configured denied status\n    assert client.get("/invoices/2").status_code == 403\n''')
    selected = {"test_security"}
    cases = lambda status, message="": {"available": True, "exit_code": 0 if status == "PASS" else 1,
                                         "tests": [{"classname": "test_security", "name": "test_nonowner_denied",
                                                    "status": status, "message": message}]}
    executions = {"trusted_baseline": cases("PASS"), "trusted_candidate": cases("PASS"),
                  "trusted_counterfactual": cases("FAIL", "AssertionError: expected denial")}

    result = check_localized_coverage([REGION], IDOR, trusted, ["test_security"], selected, executions)
    assert result["complete"] is True
    assert result["localized_regions"][0]["execution"]["counterfactual_assertion_killed"] is True

    executions["trusted_counterfactual"] = cases("PASS")
    result = check_localized_coverage([REGION], IDOR, trusted, ["test_security"], selected, executions)
    assert result["complete"] is False
    assert "did not pass baseline/head and kill" in result["issues"][0]
