import json
import hashlib
from typing import Dict, Any, List, Optional
from pathlib import Path

from backend.satra.security_contract import CONTRACT_LOCALIZED_FAMILY


def _expected_baseline_stems(expected):
    if not expected:
        return set()
    if isinstance(expected, dict):
        stems = expected.get("families") or expected.get("stems") or expected.get("test_families") or []
    else:
        stems = expected
    return {str(stem) for stem in stems if stem}


def expected_baseline_violation_matches(base_res, expected):
    """True only when the baseline failed exactly the trusted obligations the change must repair.

    Every expected family must be present, unpruned and VIOLATED. Any failing family outside the
    expected set, any runtime error or any INCONCLUSIVE family makes the baseline failure
    unrelated and therefore unacceptable evidence.
    """
    expected_stems = _expected_baseline_stems(expected)
    if not expected_stems or not base_res or not base_res.get("available"):
        return False
    if base_res.get("exit_code") == 0 or base_res.get("errors", 0) != 0:
        return False
    if base_res.get("passed", 0) <= 0:
        return False

    families = base_res.get("families") or {}
    if not isinstance(families, dict) or not expected_stems <= set(families):
        return False

    for stem in expected_stems:
        family = families.get(stem) or {}
        if family.get("pruned") or family.get("verdict") != "VIOLATED":
            return False

    for stem, family in families.items():
        if family.get("pruned"):
            continue
        if family.get("verdict") in ("INCONCLUSIVE", "ERROR") or family.get("status") == "ERROR":
            return False
        if family.get("verdict") == "VIOLATED" and stem not in expected_stems:
            return False
        if family.get("failed", 0) and stem not in expected_stems:
            return False
    return True


def expected_families_satisfied(result, expected):
    expected_stems = _expected_baseline_stems(expected)
    if not expected_stems:
        return True
    families = (result or {}).get("families") or {}
    return all((families.get(stem) or {}).get("verdict") == "SATISFIED" for stem in expected_stems)


def guard_oracle_with_baseline_health(oracle, baseline_healthy, baseline_reason):
    """A positive oracle result is not meaningful unless trusted baseline tests pass."""
    if baseline_healthy:
        return oracle
    explanation = "Trusted baseline is unhealthy; oracle result is INCONCLUSIVE and cannot support a positive diagnosis"
    if baseline_reason:
        explanation += ": " + baseline_reason
    return {
        **oracle,
        "accepted": False,
        "valid_counterfactual": False,
        "diagnosis": "INCONCLUSIVE",
        "reason": explanation,
    }


class DecisionEngine:
    """
    SATRA Phase 8: 7-Gate Matrix and Decision Engine.
    Evaluates verified security properties across 7 rigorous gates:
    Gate 1: Repository allowlist and commit validity
    Gate 2: Non-circular trusted specification & policy manifest integrity
    Gate 3: AST semantic localization (security boundary affected)
    Gate 4: Security Change Contract synthesis
    Gate 5: Sandboxed baseline test suite passage
    Gate 6: Counterfactual oracle discrimination (mutants killed, no weakened assertions)
    Gate 7: Deterministic repeatability across repeated execution
    """

    GATES = [
        "gate1_allowlist_validity",
        "gate2_trusted_manifest_integrity",
        "gate3_ast_localization",
        "gate4_contract_synthesis",
        "gate5_sandbox_baseline_pass",
        "gate6_oracle_discrimination",
        "gate7_repeatability",
    ]

    def evaluate_gates(self, context_dict: Dict[str, Any]) -> Dict[str, Any]:
        results = {}

        # Gate 1: Allowlist
        g1_ok = bool(context_dict.get("allowlist_valid", True))
        results["gate1_allowlist_validity"] = {
            "passed": g1_ok,
            "detail": "Commit originating from authorized allowlisted repository" if g1_ok else "Rejected: Untrusted repository"
        }

        # Gate 2: Trusted manifest integrity
        g2_ok = bool(context_dict.get("manifest_valid", True))
        results["gate2_trusted_manifest_integrity"] = {
            "passed": g2_ok,
            "detail": "Trusted policy and tests match signed SHA-256 manifest" if g2_ok else "Rejected: Tampered or unverified trusted assets"
        }

        # Gate 3: AST localization
        regions = context_dict.get("regions", [])
        g3_ok = bool(context_dict.get("ast_localized", True))
        results["gate3_ast_localization"] = {
            "passed": g3_ok,
            "regions_count": len(regions),
            "detail": f"AST localized {len(regions)} security-relevant regions"
        }

        # Gate 4: Contract synthesis. A non-empty rule id is not evidence: the rule must map to
        # a localized family, and the contract family must agree with that mapping.
        contract = context_dict.get("contract")
        rule_id = contract.get("rule_id") if contract else None
        mapped_family = CONTRACT_LOCALIZED_FAMILY.get(rule_id) if rule_id else None
        contract_family = contract.get("family") if contract else None
        g4_ok = bool(rule_id and mapped_family and (contract_family in (None, mapped_family)))
        if not contract:
            g4_detail = "No contract synthesized"
        elif not mapped_family:
            g4_detail = "Primary contract rule %s has no localized-family mapping" % rule_id
        elif not g4_ok:
            g4_detail = "Primary contract family %s disagrees with rule %s (%s)" % (
                contract_family, rule_id, mapped_family)
        else:
            g4_detail = "Security Change Contract established for localized family %s" % mapped_family
        results["gate4_contract_synthesis"] = {
            "passed": g4_ok,
            "rule_id": rule_id,
            "localized_family": mapped_family,
            "detail": g4_detail
        }

        # Gate 5: Sandbox baseline pass. A failure is acceptable only when it matches the exact
        # expected pre-repair security obligation and the runtime evidence is verified.
        base_res = context_dict.get("baseline_execution", {})
        expected_baseline = context_dict.get("expected_baseline_violation")
        baseline_clean = bool(base_res.get("available") and base_res.get("exit_code") == 0
                              and base_res.get("passed", 0) > 0)
        expected_violation = expected_baseline_violation_matches(base_res, expected_baseline)
        runtime_ok = bool(context_dict.get("runtime_evidence_verified", True))
        g5_ok = (baseline_clean or expected_violation) and runtime_ok
        if not runtime_ok:
            g5_detail = "Container runtime evidence is missing or does not match the requested sandbox configuration"
        elif expected_violation:
            g5_detail = "Baseline fails only the expected pre-repair obligation(s): %s" % ", ".join(
                sorted(_expected_baseline_stems(expected_baseline)))
        elif baseline_clean:
            g5_detail = "Baseline tests passed cleanly inside hardened sandbox"
        else:
            g5_detail = "Baseline tests failed or unavailable"
        results["gate5_sandbox_baseline_pass"] = {
            "passed": bool(g5_ok),
            "expected_baseline_violation": bool(expected_violation),
            "detail": g5_detail
        }

        # Gate 6: Oracle discrimination
        baseline_reason = ("baseline unavailable" if not base_res.get("available") else
                           "%s passed, %s failed, %s errors" % (base_res.get("passed", 0),
                                                                 base_res.get("failed", 0), base_res.get("errors", 0)))
        oracle = guard_oracle_with_baseline_health(context_dict.get("oracle", {}), bool(g5_ok), baseline_reason)
        candidate_executions = []
        if context_dict.get("candidate_execution") is not None:
            candidate_executions.append(("candidate", context_dict["candidate_execution"]))
        candidate_executions.extend(("additional_%d" % index, result) for index, result in
                                    enumerate(context_dict.get("additional_candidate_executions") or [], 1))
        candidate_checks = [{"label": label, "passed": bool(
            result.get("available") and result.get("exit_code") == 0 and result.get("passed", 0) > 0
            and result.get("failed", 0) == 0 and result.get("errors", 0) == 0),
            "available": result.get("available"), "exit_code": result.get("exit_code"),
            "passed_tests": result.get("passed", 0), "failed_tests": result.get("failed", 0),
            "errors": result.get("errors", 0), "reason": result.get("reason")}
            for label, result in candidate_executions]
        candidate_ok = all(check["passed"] for check in candidate_checks) if candidate_checks else None
        candidate_expected_ok = expected_families_satisfied(context_dict.get("candidate_execution"),
                                                            expected_baseline)
        g6_ok = bool(oracle.get("accepted") and oracle.get("valid_counterfactual")
                     and candidate_ok is not False and candidate_expected_ok)
        oracle_detail = oracle.get("reason", "Discriminates valid counterfactual without weakened assertions")
        if not candidate_expected_ok:
            oracle_detail = ("Candidate did not satisfy the expected repaired family/families: "
                             + ", ".join(sorted(_expected_baseline_stems(expected_baseline))) + "; " + oracle_detail)
        failed_candidate = next((check for check in candidate_checks if not check["passed"]), None)
        if failed_candidate:
            oracle_detail = "Candidate verification did not pass (%s): available=%s, exit=%s, passed=%s, failed=%s, errors=%s; %s" % (
                failed_candidate["label"], failed_candidate["available"], failed_candidate["exit_code"],
                failed_candidate["passed_tests"], failed_candidate["failed_tests"], failed_candidate["errors"], oracle_detail)
        results["gate6_oracle_discrimination"] = {
            "passed": bool(g6_ok),
            "diagnosis": oracle.get("diagnosis"),
            "detail": oracle_detail
        }

        # Gate 7: Repeatability. When a baseline violation is expected to be repaired, the same
        # expected family/families must be SATISFIED in the repeat run too.
        rep_res = context_dict.get("repeat_execution", {})
        repeat_expected_ok = expected_families_satisfied(rep_res, expected_baseline)
        g7_ok = (
            rep_res.get("available")
            and rep_res.get("exit_code") == 0
            and rep_res.get("passed", 1) > 0
            and rep_res.get("failed", 0) == 0
            and repeat_expected_ok
        )
        if not repeat_expected_ok:
            detail = ("Repeated run did not satisfy the expected repaired family/families: "
                      + ", ".join(sorted(_expected_baseline_stems(expected_baseline))))
        else:
            detail = ("Deterministic repeated test execution confirmed" if g7_ok
                      else "Non-deterministic or failed repeat run")
        results["gate7_repeatability"] = {
            "passed": bool(g7_ok),
            "detail": detail
        }

        all_passed = all(r["passed"] for r in results.values())
        blocked = not results["gate1_allowlist_validity"]["passed"] or not results["gate2_trusted_manifest_integrity"]["passed"]
        weakened = oracle.get("diagnosis") == "ORACLE_WEAKENED"

        if weakened or blocked:
            final_verdict = "BLOCK"
        elif all_passed:
            final_verdict = "ACCEPT"
        else:
            final_verdict = "REVIEW"

        return {
            "final_verdict": final_verdict,
            "gates_passed": sum(1 for r in results.values() if r["passed"]),
            "gates_total": len(self.GATES),
            "candidate_execution_checks": candidate_checks,
            "gate_results": results,
        }

    def generate_evidence_bundle(self, run_id: str, evaluation: Dict[str, Any], output_dir: Path) -> Path:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        bundle_file = out / f"evidence_{run_id}.json"
        bundle_data = {
            "run_id": run_id,
            "engine": "SATRA-RV",
            "version": "1.0.0",
            "evaluation": evaluation,
        }
        bundle_file.write_text(json.dumps(bundle_data, indent=2), encoding="utf-8")
        return bundle_file
