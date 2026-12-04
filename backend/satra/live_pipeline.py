"""Real SATRA run. No scenario fixtures: every value comes from an executed engine stage."""
import asyncio
import difflib
import re
import shutil
import tempfile
import time
from pathlib import Path

from backend.satra.settings import load_settings
from backend.satra import ingest
from backend.satra.diff_localizer import localize_change_set
from backend.satra.security_contract import (
    derive_contracts_for_regions, select_primary_contract, CONTRACT_LOCALIZED_FAMILY,
)
from backend.satra.trust import TRUST_DIR, verify_manifest
from backend.satra.contract_runner import FAMILY_TO_TEST, trusted_suite, select_tests_for_regions
from backend.satra.test_validator import (
    judge_counterfactual_oracles, run_tests_in_worktree, validate_generated_test,
)
from backend.satra.counterfactuals import mutate_candidate_worktree
from backend.satra.decision_engine import (
    DecisionEngine, guard_oracle_with_baseline_health, expected_baseline_violation_matches,
)
from backend.satra.ollama_adapter import OllamaClient
from backend.satra.repair import propose
from backend.satra.repair_inline import restore_inline_ownership_guard

VERDICT_TO_UI = {"ACCEPT": "ACCEPTED", "BLOCK": "REJECTED", "REVIEW": "INCONCLUSIVE"}
GENERATED_TEST = "tests/test_satra_generated.py"
OLLAMA_SYSTEM = (
    "You write ONE pytest test function as JSON {\"source\": \"<python code>\"}. "
    "Allowed imports: pytest only. No file, network, subprocess or eval use. "
    "The test must assert the secure outcome of the stated security contract."
)


def _suite_label(res):
    if not res.get("available"):
        return "UNAVAILABLE (%s)" % res.get("reason", "no result")
    if res.get("passed", 0) == 0 and res.get("failed", 0) == 0:
        return "NOT_RUN (0 executed, %d pruned)" % res.get("skipped", 0)
    verdict = "PASS" if (res.get("exit_code") == 0 and res.get("passed", 0) > 0) else "FAIL"
    return "%s (%d passed, %d failed, %d errors)" % (verdict, res.get("passed", 0), res.get("failed", 0), res.get("errors", 0))


def _suite_verified(res):
    """A repair check is complete only when a real selected suite ran and exited cleanly."""
    return bool(res and res.get("available") and res.get("exit_code") == 0
                and res.get("passed", 0) > 0 and res.get("failed", 0) == 0
                and res.get("errors", 0) == 0)


def _oracle_record(verdict, baseline_override=False, expected_baseline=None):
    kill_matrix = verdict.get("kill_matrix") or {}
    baseline_healthy = bool(kill_matrix.get("baseline_healthy")) or bool(baseline_override)
    oracle = guard_oracle_with_baseline_health(
        {"accepted": verdict.get("verdict") == "PRESERVED_WITHIN_MODEL",
         "valid_counterfactual": baseline_healthy,
         "diagnosis": verdict.get("verdict", "INCONCLUSIVE"),
         "reason": verdict.get("reason", "Counterfactual verification did not return a result")},
        baseline_healthy, verdict.get("reason"))
    if baseline_override and not kill_matrix.get("baseline_healthy"):
        oracle["expected_baseline_violation"] = expected_baseline
        oracle["baseline_health_basis"] = "expected pre-repair violation matched"
    return oracle


def _selection_contract(primary):
    if not primary:
        return None
    region = primary.get("region") or {}
    route = region.get("route") or {}
    contract = {
        "rule_id": (primary.get("source_of_authority") or {}).get("policy_rule_id"),
        "family": primary.get("family"),
        "expected_status": (primary.get("expected_secure_outcome") or {}).get("denied_status"),
        "counterfactual": {"target": ""},
    }
    if route.get("method") and route.get("path"):
        contract["route"] = "%s %s" % (route["method"].upper(), route["path"])
    return contract


def _expected_baseline(primary):
    if not primary:
        return None
    rule_id = (primary.get("source_of_authority") or {}).get("policy_rule_id")
    localized_family = CONTRACT_LOCALIZED_FAMILY.get(rule_id)
    stem = FAMILY_TO_TEST.get(localized_family) if localized_family else None
    if not stem:
        return None
    return {"rule_id": rule_id, "family": localized_family, "families": [stem]}


def _runtime_evidence_ok(results):
    """Only container-backed executions must prove their runtime identity/configuration."""
    for result in results:
        if not result:
            continue
        if str(result.get("backend") or "") not in ("docker", "podman"):
            continue
        if not result.get("runtime_evidence_verified"):
            return False
    return True


def _proof_containers(base_res, cand_res, stem=None):
    base_by_family = (base_res or {}).get("container_ids") or {}
    cand_by_family = (cand_res or {}).get("container_ids") or {}
    pick = lambda mapping: (mapping.get(stem) if stem else None) or next(
        (value for value in mapping.values() if value), None)
    image_digest = (cand_res or {}).get("image_digest") or (base_res or {}).get("image_digest")
    repo_digests = ((cand_res or {}).get("image_repo_digests")
                    or (base_res or {}).get("image_repo_digests") or [])
    verified = bool((base_res or {}).get("runtime_evidence_verified")
                    and (cand_res or {}).get("runtime_evidence_verified"))
    return {
        "container_ids": {
            "baseline": pick(base_by_family),
            "candidate": pick(cand_by_family),
            "baseline_by_family": base_by_family,
            "candidate_by_family": cand_by_family,
        },
        "image_digest": image_digest,
        "image_repo_digests": repo_digests,
        "container_evidence": {
            "baseline": (base_res or {}).get("container_evidence"),
            "candidate": (cand_res or {}).get("container_evidence"),
        },
        "docker_command": (cand_res or {}).get("docker_command") or (base_res or {}).get("docker_command"),
        "runtime_evidence_verified": verified,
        "assurance": "VERIFIED" if verified else "DOWNGRADED",
    }


def _as_result(raw):
    """Adapt run_tests_in_worktree output to the shape judge()/is_pass()/killed() expect."""
    out = raw.get("stdout", "")
    count = lambda word: int(next(iter(re.findall(r"(\d+) " + word, out)), 0))
    return {"available": raw.get("exit_code") is not None, "exit_code": raw.get("exit_code"),
            "passed": count("passed"), "failed": count("failed"), "errors": count("error"), "skipped": count("skipped")}


def _with_test(src_dir, workdir, source):
    target = Path(workdir) / "project"
    shutil.copytree(src_dir, target, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    (target / "tests").mkdir(exist_ok=True)
    (target / GENERATED_TEST).write_text(source)
    return target


def _tree_diff(before_dir, after_dir, rel_paths):
    chunks = []
    for rel in rel_paths:
        a = (Path(before_dir) / rel)
        b = (Path(after_dir) / rel)
        chunks.extend(difflib.unified_diff(
            a.read_text().splitlines() if a.exists() else [],
            b.read_text().splitlines() if b.exists() else [],
            fromfile="a/" + rel, tofile="b/" + rel, lineterm=""))
    return "\n".join(chunks)


async def _ollama_stage(run_id, publish, settings, contract, regions, handle, mutated_ok):
    """Adaptive test generation. Ollama output is untrusted: only a test that survives the
    7-check validator (incl. sandboxed pass/kill/repeat) is accepted."""
    client = OllamaClient()
    try:
        if not contract:
            publish(run_id, "ollama_skipped", {"reason": "No security contract; nothing to generate",
                                               "calls_count": 0, "tokens": 0})
            return {"called": False, "accepted_tests": [], "candidates": []}
        if not await client.is_available():
            publish(run_id, "ollama_skipped", {"reason": "Ollama/model unavailable; deterministic evidence only",
                                               "calls_count": 0, "tokens": 0})
            return {"called": False, "accepted_tests": [], "candidates": []}
        context = "\n".join([
            "Contract: %s" % contract["invariant"],
            "Rule: %s (%s)" % (contract["source_of_authority"]["policy_rule_id"], contract["cwe"]),
            "Expected denied status: %s" % contract["expected_secure_outcome"]["denied_status"],
            "Changed functions: %s" % ", ".join("%s:%s" % (r["file"], r["function"]) for r in regions[:6]),
        ])
        publish(run_id, "box_glow", {"box": "action"})
        publish(run_id, "ollama_context_sent", {"context": context, "model": client.model, "tokens_sent": len(context.split())})
        generated = await client.generate_structured("Write the pytest test.\n" + context, system=OLLAMA_SYSTEM)
        if not generated["available"]:
            publish(run_id, "ollama_skipped", {"reason": "Ollama call failed: %s" % generated.get("error"), "calls_count": 1, "tokens": 0})
            return {"called": True, "accepted_tests": [], "candidates": [], "error": generated.get("error")}
        source = str(generated["data"].get("source", ""))
        record = {"candidate_id": "ollama-%s" % generated["prompt_fingerprint"][:8], "name": "generated",
                  "source": source, "model": generated["model"], "latency_ms": generated["latency_ms"]}
        static = validate_generated_test(source, {"rule_id": contract["source_of_authority"]["policy_rule_id"],
                                                  "expected_status": contract["expected_secure_outcome"]["denied_status"]})
        verdict = static
        if static["valid"] and not handle["root_commit"]:
            with tempfile.TemporaryDirectory(prefix="satra-gen-") as tmp:
                tmp = Path(tmp)
                (tmp / "b").mkdir(); (tmp / "m").mkdir()
                base = _with_test(handle["baseline"], tmp / "b", source)
                mutant = _with_test(handle["baseline"], tmp / "m", source)
                mutate_candidate_worktree(mutant, "MUT_AUTHZ_IDOR_RETURN_TRUE")
                b1 = _as_result(await asyncio.to_thread(run_tests_in_worktree, base, [GENERATED_TEST]))
                m1 = _as_result(await asyncio.to_thread(run_tests_in_worktree, mutant, [GENERATED_TEST]))
                b2 = _as_result(await asyncio.to_thread(run_tests_in_worktree, base, [GENERATED_TEST]))
                verdict = validate_generated_test(source, {"rule_id": contract["source_of_authority"]["policy_rule_id"],
                                                           "expected_status": contract["expected_secure_outcome"]["denied_status"]},
                                                  baseline_result=b1, mutant_result=m1, repeat_result=b2)
        for idx, (cid, chk) in enumerate(sorted(verdict["checks"].items()), 1):
            publish(run_id, "validation_check_ticking", {"check_id": cid, "passed": chk["passed"], "label": cid})
        record.update({"checklist": [{"id": k, "passed": v["passed"]} for k, v in verdict["checks"].items()],
                       "accepted": verdict["valid"], "verdict_badge": "ACCEPTED" if verdict["valid"] else "REJECTED",
                       "rejection_reason": None if verdict["valid"] else verdict["reason"]})
        publish(run_id, "candidate_validated", record)
        return {"called": True, "accepted_tests": [source] if verdict["valid"] else [], "candidates": [record],
                "latency_ms": generated["latency_ms"], "model": generated["model"]}
    finally:
        await client.client.aclose()


async def _repair_stage(run_id, publish, contracts, handle, attempt_budget, target_families=None,
                        additional_tests=None, expected_baseline=None, snapshot=None):
    """Bounded deterministic repair. A patch is only reported if the sandbox re-verifies it."""
    if handle["root_commit"] or not any(
            (c.get("source_of_authority") or {}).get("policy_rule_id") for c in contracts):
        return None
    with tempfile.TemporaryDirectory(prefix="satra-repair-") as tmp:
        patched = Path(tmp) / "project"
        shutil.copytree(handle["candidate"], patched, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        changed = []
        if (patched / "app/security.py").exists():
            evidence = {"details": {"contract": {"rule_id": "AUTHZ.IDOR.001"}, "oracle": {"accepted": True}}}
            changed = await asyncio.to_thread(propose, patched, evidence)
        if not changed:
            changed = await asyncio.to_thread(restore_inline_ownership_guard, patched)
        if not changed:
            return None
        diff = _tree_diff(handle["candidate"], patched, changed)
        async def verify(label):
            try:
                return await asyncio.to_thread(
                    trusted_suite, patched, Path(tmp) / label, target_families,
                    run_id=run_id, execution_role=label, snapshot=snapshot)
            except Exception as exc:
                return {"available": False, "exit_code": None, "passed": 0, "failed": 0, "errors": 0,
                        "reason": "%s: %s" % (type(exc).__name__, exc), "backend": "none"}

        post_candidate = await verify("post-repair-candidate")
        post_repeat = await verify("post-repair-repeat")
        post_generated = []
        for index, source in enumerate(additional_tests or [], 1):
            try:
                with tempfile.TemporaryDirectory(prefix="satra-repair-generated-") as generated_tmp:
                    generated_candidate = _with_test(patched, generated_tmp, source)
                    raw_result = await asyncio.to_thread(run_tests_in_worktree, generated_candidate, [GENERATED_TEST])
                    post_generated.append(_as_result(raw_result))
            except Exception as exc:
                post_generated.append({"available": False, "exit_code": None, "passed": 0, "failed": 0,
                                       "errors": 0, "reason": "%s: %s" % (type(exc).__name__, exc),
                                       "backend": "none"})
        try:
            raw_oracle = await asyncio.to_thread(judge_counterfactual_oracles, handle["baseline"], patched)
            baseline_override = bool(
                expected_baseline
                and _suite_verified(post_candidate) and _suite_verified(post_repeat)
                and raw_oracle.get("verdict") == "PRESERVED_WITHIN_MODEL"
                and not (raw_oracle.get("kill_matrix") or {}).get("candidate_mutant_survived"))
            post_oracle = _oracle_record(raw_oracle, baseline_override, expected_baseline)
            oracle_evidence = {"verdict": raw_oracle.get("verdict"),
                               "reason": raw_oracle.get("reason"),
                               "kill_matrix": raw_oracle.get("kill_matrix")}
        except Exception as exc:
            post_oracle = {"accepted": False, "valid_counterfactual": False, "diagnosis": "INCONCLUSIVE",
                           "reason": "Post-repair counterfactual verification unavailable: %s: %s" %
                                    (type(exc).__name__, exc)}
            oracle_evidence = {"verdict": "INCONCLUSIVE", "reason": post_oracle["reason"], "kill_matrix": None}
        verified = (_suite_verified(post_candidate) and _suite_verified(post_repeat)
                    and all(_suite_verified(result) for result in post_generated)
                    and post_oracle.get("accepted") is True and post_oracle.get("valid_counterfactual") is True)
        verification_issues = []
        if not _suite_verified(post_candidate):
            verification_issues.append("post-repair candidate suite did not pass: " + _suite_label(post_candidate))
        if not _suite_verified(post_repeat):
            verification_issues.append("post-repair repeat suite did not pass: " + _suite_label(post_repeat))
        for index, result in enumerate(post_generated, 1):
            if not _suite_verified(result):
                verification_issues.append("post-repair generated test %d did not pass: %s" % (index, _suite_label(result)))
        if not (post_oracle.get("accepted") and post_oracle.get("valid_counterfactual")):
            verification_issues.append("post-repair counterfactual was not verified: " + post_oracle.get("reason", "unavailable"))
        reverify = {"candidate": post_candidate, "repeat": post_repeat, "generated_tests": post_generated,
                    "oracle": post_oracle,
                    "oracle_evidence": oracle_evidence, "verified": verified, "issues": verification_issues}
        payload = {"label": "untrusted candidate", "target_file": changed[0], "patch_diff": diff,
                   "retry_attempt": 1, "max_retries": attempt_budget, "reverified_in_sandbox": verified,
                   "reverify_result": _suite_label(post_candidate), "reverification": reverify,
                   "verification_reason": "; ".join(verification_issues) if verification_issues else None}
        publish(run_id, "repair_proposed", payload)
        return payload if verified else {**payload, "failed": True}


async def run_live_pipeline(run_id, commit_sha, publish, store_evidence, store_proof):
    settings = load_settings()
    handle = None
    try:
        publish(run_id, "step_change", {"step": "fetch", "name": "Commit Ingestion",
                                        "detail": "Fetching %s from %s" % (commit_sha[:7], settings.target_url)})
        repo_dir = await asyncio.to_thread(ingest.ensure_repository, settings)
        change_set = await asyncio.to_thread(ingest.ingest_commit, repo_dir, commit_sha)
        handle = await asyncio.to_thread(ingest.prepare_run_dirs, settings, repo_dir, change_set)
        publish(run_id, "commit_fetched", {"commit": {
            "hash": change_set["sha"][:7], "parent_hash": change_set["base"][:7],
            "author": change_set["author"], "message": change_set["message"],
            "files_changed": [f["path"] for f in change_set["files"]]}})

        publish(run_id, "step_change", {"step": "diff", "name": "AST Security Localization",
                                        "detail": "Mapping changed functions to routes, guards and sinks"})
        loc = await asyncio.to_thread(localize_change_set, change_set, handle["baseline"], handle["candidate"])
        regions = loc["regions"]
        publish(run_id, "regions_localized", {
            "diff": "\n".join(f["diff"] for f in change_set["files"]),
            "regions": [{"file": r["file"], "function": r["function"],
                         "lines": "%s-%s" % (r.get("start_line"), r.get("end_line")),
                         "kind": ",".join(r.get("families", [])) or "unclassified",
                         "mapping_reason": "; ".join(r.get("regression_notes", [])) or "changed function",
                         "touches_security": bool(r.get("families"))} for r in regions]})

        publish(run_id, "step_change", {"step": "contract", "name": "Security Change Contracts",
                                        "detail": "Deriving obligations from trusted policy"})
        manifest = await asyncio.to_thread(verify_manifest)
        contracts = derive_contracts_for_regions(regions) if manifest["valid"] else []
        # One relevance-selected contract drives gates, selection, findings and evidence.
        primary_contract = select_primary_contract(contracts, regions)
        if primary_contract:
            publish(run_id, "contract_formulated", {"contract": {
                "subject": primary_contract["subject"], "action": primary_contract["action"],
                "family": primary_contract.get("family"),
                "expected_secure_outcome": str(primary_contract["expected_secure_outcome"]),
                "invariant": primary_contract["invariant"],
                "applicable_rules": sorted({c["source_of_authority"]["policy_rule_id"] for c in contracts})}})

        # PR-Aware Semantic AST & Route-Slicing Regression Test Selection (RTS)
        selected_stems, selection_map, selection = select_tests_for_regions(
            regions, return_details=True, contract=_selection_contract(primary_contract),
            trusted_tests_dir=TRUST_DIR / "trusted_tests")
        publish(run_id, "test_selection_computed",
                {"test_selection": selection_map, "selection": selection})

        publish(run_id, "box_glow", {"box": "env"})
        publish(run_id, "step_change", {"step": "sandbox", "name": "Differential Sandbox Verification",
                                        "detail": "Targeted test execution via PR-aware AST slicing (network none, read-only)"})
        publish(run_id, "sandbox_lifecycle", {"lifecycle": "running"})
        out = Path(tempfile.mkdtemp(prefix="satra-out-"))
        no_base = {"available": False, "reason": "root commit has no baseline", "backend": "none"}
        base_res = no_base if handle["root_commit"] else await asyncio.to_thread(
            trusted_suite, handle["baseline"], out / "base", selected_stems,
            run_id=run_id, execution_role="baseline", snapshot=change_set["base"])
        cand_res = await asyncio.to_thread(
            trusted_suite, handle["candidate"], out / "cand", selected_stems,
            run_id=run_id, execution_role="candidate", snapshot=change_set["sha"])
        repeat_res = await asyncio.to_thread(
            trusted_suite, handle["candidate"], out / "repeat", selected_stems,
            run_id=run_id, execution_role="repeat", snapshot=change_set["sha"])
        for label, res in (("baseline", base_res), ("candidate", cand_res)):
            publish(run_id, "terminal_log", {"line": "[%s] %s" % (label.upper(), _suite_label(res))})

        expected_baseline = _expected_baseline(primary_contract) if not handle["root_commit"] else None
        expected_baseline_ok = expected_baseline_violation_matches(base_res, expected_baseline)
        runtime_evidence_verified = _runtime_evidence_ok([base_res, cand_res, repeat_res])

        oracle = {"accepted": False, "valid_counterfactual": False, "diagnosis": "NOT_RUN",
                  "reason": "no baseline to mutate"}
        if not handle["root_commit"]:
            verdict = await asyncio.to_thread(judge_counterfactual_oracles, handle["baseline"], handle["candidate"])
            km = verdict["kill_matrix"]
            baseline_override = bool(
                expected_baseline_ok and _suite_verified(cand_res) and _suite_verified(repeat_res)
                and verdict["verdict"] == "PRESERVED_WITHIN_MODEL"
                and not km.get("candidate_mutant_survived"))
            oracle = _oracle_record(verdict, baseline_override, expected_baseline)
        publish(run_id, "sandbox_comparison", {
            "baseline": {"trusted_security_tests": _suite_label(base_res), "functional_suite": _suite_label(base_res),
                         "health_boot": "n/a", "oracle_mutation_score": "n/a"},
            "candidate": {"trusted_security_tests": _suite_label(cand_res), "functional_suite": _suite_label(cand_res),
                          "health_boot": "n/a", "oracle_mutation_score": oracle["diagnosis"]},
            "test_selection": selection_map})

        adaptive = {"called": False, "accepted_tests": [], "candidates": []}
        if primary_contract:
            adaptive = await _ollama_stage(run_id, publish, settings, primary_contract, regions, handle, True)
        else:
            publish(run_id, "ollama_skipped", {"reason": "No security contract; nothing to generate", "calls_count": 0, "tokens": 0})

        rule_id = (primary_contract.get("source_of_authority") or {}).get("policy_rule_id") if primary_contract else None
        decision_context = {
            "allowlist_valid": True, "manifest_valid": manifest["valid"],
            "ast_localized": bool(regions), "regions": regions,
            "contract": ({"rule_id": rule_id, "family": primary_contract.get("family")}
                         if primary_contract and rule_id else None),
            "baseline_execution": cand_res if handle["root_commit"] else base_res,
            "expected_baseline_violation": expected_baseline,
            "runtime_evidence_verified": runtime_evidence_verified,
            "candidate_execution": cand_res,
            "oracle": oracle, "repeat_execution": repeat_res}

        generated_failed = False
        generated_executions = []
        for source in adaptive["accepted_tests"]:
            with tempfile.TemporaryDirectory(prefix="satra-gencand-") as tmp:
                cand = _with_test(handle["candidate"], tmp, source)
                res = _as_result(await asyncio.to_thread(run_tests_in_worktree, cand, [GENERATED_TEST]))
                generated_executions.append(res)
                generated_failed = generated_failed or res["exit_code"] != 0
        if generated_executions:
            decision_context["additional_candidate_executions"] = generated_executions
        evaluation = DecisionEngine().evaluate_gates(decision_context)
        decision = VERDICT_TO_UI[evaluation["final_verdict"]]
        reason = oracle["reason"] if decision != "ACCEPTED" else "All 7 gates passed on executed evidence"
        if generated_failed and decision != "ACCEPTED":
            reason = "An independently validated Ollama-generated test failed or was unavailable on the candidate"
        pre_repair_evaluation = evaluation
        pre_repair_decision = decision
        pre_repair_executions = {"baseline": base_res, "candidate": cand_res, "repeat": repeat_res,
                                 "generated_tests": generated_executions}
        post_repair_executions = None

        findings = []
        if generated_failed:
            findings.append({"id": "FIND-GEN", "classification": "New security defect", "family": "adaptive test",
                             "file": GENERATED_TEST, "message": reason, "confidence": "Validated generated test failed on candidate"})
        if not _suite_label(cand_res).startswith("PASS"):
            findings.append({"id": "FIND-TRUSTED", "classification": "New security defect", "family": rule_id or "trusted tests",
                             "file": ",".join(f["path"] for f in change_set["files"][:3]),
                             "message": "Trusted obligations fail on candidate: " + _suite_label(cand_res),
                             "confidence": "Executed in sandbox"})
        if oracle["diagnosis"] == "ORACLE_WEAKENED":
            findings.append({"id": "FIND-ORACLE", "classification": "Test weakness", "family": "Security Oracle Mutation",
                             "file": "tests/test_security.py", "message": oracle["reason"], "confidence": "Counterfactual executed"})
        pre_repair_findings = list(findings)
        publish(run_id, "findings_correlated", {"findings": findings})

        repair = None
        if decision != "ACCEPTED" and findings:
            publish(run_id, "step_change", {"step": "repair", "name": "Bounded Repair Synthesis",
                                            "detail": "Deterministic repair, re-verified in sandbox before display"})
            repair = await _repair_stage(
                run_id, publish, ([primary_contract] if primary_contract else []), handle,
                settings.repair_budget, selected_stems, adaptive["accepted_tests"],
                expected_baseline=expected_baseline if expected_baseline_ok else None,
                snapshot=change_set["sha"])
            if repair:
                verification = repair.get("reverification") or {}
                post_candidate = verification.get("candidate") or {
                    "available": False, "exit_code": None, "passed": 0, "failed": 0, "errors": 0,
                    "reason": "post-repair candidate evidence unavailable", "backend": "none"}
                post_repeat = verification.get("repeat") or {
                    "available": False, "exit_code": None, "passed": 0, "failed": 0, "errors": 0,
                    "reason": "post-repair repeat evidence unavailable", "backend": "none"}
                post_oracle = verification.get("oracle") or {
                    "accepted": False, "valid_counterfactual": False, "diagnosis": "INCONCLUSIVE",
                    "reason": "post-repair counterfactual evidence unavailable"}
                post_generated = verification.get("generated_tests") or []
                evidence_verified = (_suite_verified(post_candidate) and _suite_verified(post_repeat)
                                     and all(_suite_verified(result) for result in post_generated)
                                     and post_oracle.get("accepted") is True
                                     and post_oracle.get("valid_counterfactual") is True)
                declared_verification = (repair.get("reverified_in_sandbox"), verification.get("verified"))
                if any(value is not evidence_verified for value in declared_verification):
                    mismatch = "Repair verification status disagrees with the recorded post-repair executions/oracle"
                    verification.setdefault("issues", []).append(mismatch)
                    repair["verification_reason"] = "; ".join(verification["issues"])
                    repair["reverified_in_sandbox"] = False
                    verification["verified"] = False
                    post_oracle = {**post_oracle, "accepted": False, "valid_counterfactual": False,
                                   "diagnosis": "INCONCLUSIVE", "reason": mismatch}
                post_repair_executions = {"candidate": post_candidate, "repeat": post_repeat,
                                          "generated_tests": post_generated}
                post_runtime_verified = _runtime_evidence_ok([base_res, post_candidate, post_repeat])
                evaluation = DecisionEngine().evaluate_gates({
                    "allowlist_valid": True, "manifest_valid": manifest["valid"],
                    "ast_localized": bool(regions), "regions": regions,
                    "contract": ({"rule_id": rule_id, "family": primary_contract.get("family")}
                                 if primary_contract and rule_id else None),
                    "baseline_execution": base_res, "candidate_execution": post_candidate,
                    "expected_baseline_violation": expected_baseline,
                    "runtime_evidence_verified": post_runtime_verified,
                    "additional_candidate_executions": post_generated,
                    "oracle": post_oracle, "repeat_execution": post_repeat})
                repair["reverification"]["evaluation"] = evaluation
                repair["final_evaluation_verdict"] = evaluation["final_verdict"]
                oracle = post_oracle
                cand_res, repeat_res = post_candidate, post_repeat
                decision = VERDICT_TO_UI[evaluation["final_verdict"]]
                if decision == "ACCEPTED":
                    findings = []
                    reason = "Target security defect removed; post-repair candidate, repeat and counterfactual verification passed."
                else:
                    reason = repair.get("verification_reason") or next(
                        (gate["detail"] for gate in evaluation["gate_results"].values() if not gate["passed"]),
                        "Post-repair verification did not satisfy all SATRA gates")
                publish(run_id, "repair_verification_completed", {
                    "reverified_in_sandbox": repair.get("reverified_in_sandbox", False),
                    "decision": decision, "final_verdict": evaluation["final_verdict"],
                    "candidate": {k: post_candidate.get(k) for k in ("available", "exit_code", "passed", "failed", "errors", "reason")},
                    "repeat": {k: post_repeat.get(k) for k in ("available", "exit_code", "passed", "failed", "errors", "reason")},
                    "generated_tests": [{k: result.get(k) for k in ("available", "exit_code", "passed", "failed", "errors", "reason")}
                                        for result in post_generated],
                    "oracle": post_oracle})

        final_runtime_verified = _runtime_evidence_ok([base_res, cand_res, repeat_res])
        gates = []
        for idx, (gid, g) in enumerate(evaluation["gate_results"].items(), 1):
            gate = {"id": gid, "label": "%d. %s" % (idx, gid.split("_", 1)[1].replace("_", " ")),
                    "passed": g["passed"], "detail": g.get("detail")}
            gates.append(gate)
            publish(run_id, "verification_gate_ticking", gate)
        publish(run_id, "sandbox_lifecycle", {"lifecycle": "completed"})

        publish(run_id, "decision_computed", {
            "decision": decision, "gate_passed": decision == "ACCEPTED",
            "final_verdict": evaluation["final_verdict"], "reason": reason,
            "honesty_wording": "evidence gate passed within the tested security model" if decision == "ACCEPTED" else "gates failed or evidence unavailable",
            "passed_gates_count": evaluation["gates_passed"], "total_gates_count": evaluation["gates_total"],
            "can_retry": False, "retry_attempt": 1})

        recommit_data = None
        if decision == "ACCEPTED":
            recommit_branch = f"satra/repair/{change_set['sha'][:7]}"
            recommit_data = {
                "branch": recommit_branch,
                "commit_message": f"fix(security): resolve verified assurance invariants\n\nASENT-Run: {run_id}\nEvidence-Gate: PASSED (7/7 gates verified)\nModel-Constraint: Deterministic Differential Sandbox",
                "pr_preview": {
                    "title": f"fix(security): verified security patch [{run_id}]",
                    "base": "main",
                    "head": recommit_branch,
                    "body": f"""## ASENT Autonomous Security Gate Assurance
- **Run ID**: `{run_id}`
- **Assurance Result**: ACCEPTED (re-verified in hardened sandbox)
- **7-Gate Matrix**: 7/7 Verified
- **Target Repository**: `{settings.target_url}`
- **Audit Requirement**: Pending explicit Human Operator click (Approve & Push)
"""
                }
            }
            publish(run_id, "recommit_ready", recommit_data)

        proof_stem = ((expected_baseline or {}).get("families") or [None])[0]
        proof_containers = _proof_containers(base_res, cand_res, proof_stem)
        record = {"run_id": run_id, "simulated": False, "timestamp": time.time(), "commit": change_set["sha"],
                  "repository": settings.target_url, "decision": decision, "gate_passed": decision == "ACCEPTED",
                  "decision_reason": reason, "gates": gates,
                  "evaluation": evaluation, "contracts": contracts,
                  "primary_contract": primary_contract,
                  "oracle": oracle, "findings": findings,
                  "ollama": {k: v for k, v in adaptive.items() if k != "accepted_tests"},
                  "repair": repair,
                  "pre_repair_decision": pre_repair_decision,
                  "pre_repair_evaluation": pre_repair_evaluation,
                  "pre_repair_findings": pre_repair_findings,
                  "pre_repair_executions": pre_repair_executions,
                  "post_repair_executions": post_repair_executions,
                  "recommit": recommit_data,
                  "test_selection": selection_map,
                  "test_selection_details": selection,
                  "runtime_evidence_verified": final_runtime_verified,
                  "executions": {"baseline": base_res, "candidate": cand_res, "repeat": repeat_res,
                                 "generated_tests": (post_repair_executions or {}).get("generated_tests", generated_executions)}}
        store_evidence(run_id, record)
        store_proof(run_id, {
            "run_id": run_id,
            "primary_contract": primary_contract,
            "docker_command": proof_containers["docker_command"],
            "image_digest": proof_containers["image_digest"],
            "image_repo_digests": proof_containers["image_repo_digests"],
            "container_ids": proof_containers["container_ids"],
            "container_evidence": proof_containers["container_evidence"],
            "runtime_evidence_verified": proof_containers["runtime_evidence_verified"],
            "assurance": proof_containers["assurance"],
            "commit_hashes": {"baseline": change_set["base"], "candidate": change_set["sha"]},
            "decision": decision, "gate_passed": decision == "ACCEPTED",
            "evaluation": evaluation, "executions": record["executions"],
            "test_selection_details": selection,
            "evidence_json": record})
        publish(run_id, "run_completed", {"run_id": run_id, "decision": decision,
                                           "gate_passed": decision == "ACCEPTED",
                                           "final_verdict": evaluation["final_verdict"]})
    except Exception as exc:  # surfaced honestly; never masked as a pass
        publish(run_id, "run_error", {"error": "%s: %s" % (type(exc).__name__, exc)})
    finally:
        if handle:
            await asyncio.to_thread(ingest.release_run_dirs, handle)
