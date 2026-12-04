import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import ast
import uuid
from pathlib import Path
from xml.etree import ElementTree as ET

from backend.config import ROOT
from backend.satra.trust import TRUST_DIR, verify_manifest
from backend.satra.security_contract import CONTRACT_LOCALIZED_FAMILY
from backend.satra import pytest_runner


def _slug(value):
    return re.sub(r"[^a-zA-Z0-9_.-]+", "-", str(value or "run")).strip("-")[:40] or "run"


def _engine_run(engine, args, timeout=10):
    try:
        return subprocess.run([engine, *args], capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None


def _engine_json(engine, args, timeout=10):
    proc = _engine_run(engine, args, timeout=timeout)
    if proc is None or proc.returncode != 0 or not (proc.stdout or "").strip():
        return None
    try:
        return json.loads(proc.stdout)
    except (ValueError, TypeError):
        return None


def _engine_text(engine, args, timeout=10):
    proc = _engine_run(engine, args, timeout=timeout)
    if proc is None:
        return None
    text = ((proc.stdout or "") + (proc.stderr or "")).strip()
    return text or None


def _capture_container_evidence(engine, image, container_name, cid_file, expected):
    """Capture real container/image identity and the applied sandbox configuration."""
    evidence = {
        "container_id": None,
        "container_name": container_name,
        "image": image,
        "image_id": None,
        "image_repo_digests": [],
        "inspect": None,
        "logs": None,
        "config_mismatches": [],
        "error": None,
        "verified": False,
    }
    try:
        if cid_file.exists():
            evidence["container_id"] = cid_file.read_text(encoding="utf-8", errors="replace").strip() or None
    except OSError as exc:
        evidence["error"] = "container id file unreadable: %s" % exc

    target = evidence["container_id"] or container_name
    image_info = _engine_json(engine, ["image", "inspect", image])
    if isinstance(image_info, list) and image_info:
        entry = image_info[0] if isinstance(image_info[0], dict) else {}
        evidence["image_id"] = entry.get("Id")
        evidence["image_repo_digests"] = entry.get("RepoDigests") or []
    else:
        evidence["error"] = evidence["error"] or "image inspect unavailable"

    inspect_info = _engine_json(engine, ["inspect", target])
    if isinstance(inspect_info, list) and inspect_info and isinstance(inspect_info[0], dict):
        data = inspect_info[0]
        config = data.get("Config") or {}
        host = data.get("HostConfig") or {}
        evidence["inspect"] = {
            "id": data.get("Id"),
            "image": data.get("Image"),
            "config_image": config.get("Image"),
            "user": config.get("User"),
            "network_mode": host.get("NetworkMode"),
            "readonly_rootfs": host.get("ReadonlyRootfs"),
            "cap_drop": host.get("CapDrop"),
            "memory": host.get("Memory"),
            "nano_cpus": host.get("NanoCpus"),
            "pids_limit": host.get("PidsLimit"),
            "cmd": config.get("Cmd"),
        }
        mismatches = evidence["config_mismatches"]
        if not evidence["container_id"]:
            mismatches.append("container id was not captured")
        if not evidence["image_id"]:
            mismatches.append("image id was not captured")
        elif data.get("Image") != evidence["image_id"]:
            mismatches.append("running container image differs from the inspected image")
        if evidence["inspect"]["id"] != evidence["container_id"]:
            mismatches.append("inspected container id differs from the cidfile id")
        if (host.get("NetworkMode") or "") != expected.get("network_mode"):
            mismatches.append("network mode is %r, expected %r" % (host.get("NetworkMode"), expected.get("network_mode")))
        if bool(host.get("ReadonlyRootfs")) is not True:
            mismatches.append("read-only root filesystem is not enabled")
        if "ALL" not in (host.get("CapDrop") or []):
            mismatches.append("capability drop ALL is not applied")
        if expected.get("user") and (config.get("User") or "") != expected.get("user"):
            mismatches.append("container user is %r, expected %r" % (config.get("User"), expected.get("user")))
        if expected.get("cmd") and list(config.get("Cmd") or []) != list(expected.get("cmd")):
            mismatches.append("container command differs from the requested launch")
        evidence["verified"] = not mismatches
    else:
        evidence["error"] = evidence["error"] or "container inspect unavailable"

    evidence["logs"] = _engine_text(engine, ["logs", target])
    return evidence


def _remove_container(engine, target):
    if not target:
        return False
    return _engine_run(engine, ["rm", "-f", target], timeout=10) is not None


def run_contract_test(worktree_dir, test_rel_path, output_dir=None, timeout=30, run_id=None,
                      execution_role=None, snapshot=None, image="asent-sandbox:local"):
    start_time = time.perf_counter()
    manifest_check = verify_manifest()
    if not manifest_check["valid"]:
        return {
            "verdict": "INCONCLUSIVE",
            "reason": f"Trusted assets manifest check failed: {manifest_check['reason']}",
            "tests": [],
            "sandboxed": False
        }

    test_file = TRUST_DIR / test_rel_path
    if not test_file.exists():
        return {
            "verdict": "INCONCLUSIVE",
            "reason": f"Trusted test file does not exist: {test_rel_path}",
            "tests": [],
            "sandboxed": False
        }

    out_path = Path(output_dir) if output_dir else Path(tempfile.mkdtemp(prefix="satra-out-"))
    out_path.mkdir(parents=True, exist_ok=True)
    seccomp_args, seccomp_error = pytest_runner.get_seccomp_docker_args(True)
    if seccomp_error:
        return {"verdict": "INCONCLUSIVE", "reason": f"Required SATRA seccomp profile cannot be applied: {seccomp_error}",
                "tests": [], "sandboxed": False, "seccomp_args": []}
    engine = shutil.which("docker") or shutil.which("podman")
    if not engine:
        return {"verdict": "INCONCLUSIVE", "reason": "Docker/Podman unavailable; refusing to execute candidate code without required SATRA seccomp",
                "tests": [], "sandboxed": False, "seccomp_args": []}

    junit_xml = out_path / "junit.xml"
    work_root = Path(tempfile.mkdtemp(prefix="satra-ct-"))
    work = work_root / "project"
    shutil.copytree(worktree_dir, work, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    user_flag = ["-u", "%d:%d" % (os.getuid(), os.getgid())] if hasattr(os, "getuid") else []
    user_value = user_flag[1] if user_flag else ""
    container_name = "satra-%s-%s" % (_slug(run_id), uuid.uuid4().hex[:12])
    cid_file = out_path / "container.cid"
    container_cmd = ["python", "-m", "pytest", "-q", "-o", "addopts=", "-p", "no:cacheprovider",
                     "-c", "/trusted/trusted_pytest.ini", "--junitxml=/out/junit.xml", "--rootdir", "/trusted",
                     "/trusted/" + test_rel_path]
    cmd = [engine, "run", "--name", container_name, "--cidfile", str(cid_file), *user_flag,
           "--network", "none", "--read-only", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", *seccomp_args, "--memory", "512m", "--cpus", "1", "--pids-limit", "64",
           "--tmpfs", "/tmp:rw,nosuid,size=64m",
           "-v", str(work) + ":/work:rw", "-v", str(TRUST_DIR) + ":/trusted:ro", "-v", str(out_path) + ":/out:rw",
           "-w", "/work", "-e", "PYTHONPATH=/work", "-e", "PYTHONDONTWRITEBYTECODE=1",
           image, *container_cmd]
    expected_config = {"network_mode": "none", "user": user_value, "cmd": container_cmd, "image": image}

    proc = None
    timeout_hit = False
    failure_reason = None
    container_evidence = {"container_id": None, "container_name": container_name, "image": image,
                          "image_id": None, "image_repo_digests": [], "inspect": None, "logs": None,
                          "config_mismatches": ["evidence capture did not complete"], "error": None,
                          "verified": False}
    try:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            timeout_hit = True
            failure_reason = f"Execution timed out after {timeout} seconds"
        except Exception as e:
            failure_reason = f"Execution failed: {str(e)}"

        # Capture identity, inspect and logs while the container still exists.
        container_evidence = _capture_container_evidence(
            engine, image, container_name, cid_file, expected_config)
        container_evidence["run_id"] = run_id
        container_evidence["execution_role"] = execution_role
        container_evidence["snapshot"] = snapshot
        container_evidence["expected_config"] = expected_config
        container_evidence["launch_command"] = cmd
        container_evidence["exit_code"] = proc.returncode if proc is not None else None
    finally:
        removed = _remove_container(engine, container_evidence.get("container_id") or container_name)
        container_evidence["removed"] = removed
        shutil.rmtree(work_root, ignore_errors=True)

    runtime_verified = bool(container_evidence.get("verified"))
    assurance = "VERIFIED" if runtime_verified else "DOWNGRADED"
    if timeout_hit or failure_reason:
        return {
            "verdict": "INCONCLUSIVE",
            "reason": failure_reason,
            "tests": [],
            "sandboxed": True,
            "command": cmd,
            "container_evidence": container_evidence,
            "runtime_evidence_verified": runtime_verified,
            "container_id": container_evidence.get("container_id"),
            "image_id": container_evidence.get("image_id"),
            "assurance": assurance,
        }

    tests = []
    if junit_xml.exists():
        try:
            tree = ET.parse(junit_xml)
            for t in tree.getroot().iter("testcase"):
                err = t.find("error")
                fail = t.find("failure")
                skp = t.find("skipped")
                st = "ERROR" if err is not None else "FAIL" if fail is not None else "SKIP" if skp is not None else "PASS"
                detail = err if err is not None else fail
                tests.append({
                    "name": t.attrib.get("name"),
                    "status": st,
                    "message": detail.text if detail is not None else ""
                })
        except Exception:
            pass

    sanity_tests = [t for t in tests if t["name"].startswith("test_sanity_")]
    security_tests = [t for t in tests if not t["name"].startswith("test_sanity_")]

    if any(t["status"] in ("FAIL", "ERROR") for t in sanity_tests):
        verdict = "INCONCLUSIVE"
        reason = "Sanity pre-condition failed in test harness"
    elif not tests or any(t["status"] == "ERROR" for t in tests):
        verdict = "INCONCLUSIVE"
        reason = "Test harness encountered runtime errors or produced no results"
    elif any(t["status"] == "FAIL" for t in security_tests):
        verdict = "VIOLATED"
        reason = "Security obligation violated by target candidate code"
    elif all(t["status"] == "PASS" for t in security_tests) and security_tests:
        verdict = "SATISFIED"
        reason = "All security obligations satisfied without violation"
    else:
        verdict = "INCONCLUSIVE"
        reason = "No security tests evaluated"

    return {
        "verdict": verdict,
        "reason": reason,
        "exit_code": proc.returncode,
        "tests": tests,
        "passed": sum(1 for t in tests if t["status"] == "PASS"),
        "failed": sum(1 for t in tests if t["status"] == "FAIL"),
        "duration_ms": round((time.perf_counter() - start_time) * 1000, 2),
        "sandboxed": bool(engine),
        "mode": "container-hardened",
        "backend": Path(engine).name,
        "isolation": "container with network none and seccomp",
        "seccomp_args": seccomp_args,
        "command": cmd,
        "container_evidence": container_evidence,
        "runtime_evidence_verified": runtime_verified,
        "container_id": container_evidence.get("container_id"),
        "image_id": container_evidence.get("image_id"),
        "assurance": assurance,
    }


FAMILY_TO_TEST = {
    "AUTHZ.IDOR.001": "test_authz_idor",
    "AUTH.REQ.001": "test_auth_required",
    "AUTHZ.ROLE.001": "test_authz_idor",
    "INJ.SQL.001": "test_sqli",
    "PATH.TRAV.001": "test_path_traversal",
}


def _rule_test_functions(path, rule_id, contract):
    """Return test functions that name a frozen rule and assert its configured obligation.

    This is a conservative source-level selector, not proof of coverage: gate_mode also requires
    the exact tests to pass on baseline/head and to fail by assertion on the counterfactual.
    """
    try:
        source = Path(path).read_text(encoding="utf-8")
        tree = ast.parse(source)
    except (OSError, SyntaxError, UnicodeError):
        return []
    lines = source.splitlines()
    route = str(contract.get("route") or "")
    method, _, route_path = route.partition(" ")
    method = method.lower()
    expected_status = contract.get("expected_status")
    counterfactual = str((contract.get("counterfactual") or {}).get("target") or "")
    target_name = counterfactual.rsplit("::", 1)[-1]

    first_test_line = min((node.lineno for node in ast.walk(tree)
                           if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and
                           node.name.startswith("test_")), default=len(lines) + 1)
    module_declares_rule = rule_id in "\n".join(lines[:first_test_line - 1])

    def has_obligation_assertion(function):
        for node in ast.walk(function):
            if not isinstance(node, ast.Assert):
                continue
            for part in ast.walk(node.test):
                if isinstance(part, ast.Compare):
                    left = part.left
                    compares_status = (isinstance(left, ast.Attribute) and left.attr == "status_code" and
                                       any((isinstance(value, ast.Constant) and value.value == expected_status) or
                                           "denied_status" in (ast.get_source_segment(source, value) or "")
                                           for value in part.comparators))
                    if compares_status:
                        for call in ast.walk(function):
                            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and
                                    call.func.attr == method and call.args):
                                request_path = ast.get_source_segment(source, call.args[0]) or ""
                                if route_path and route_path.split("/{", 1)[0] in request_path:
                                    return True
                if (isinstance(part, ast.UnaryOp) and isinstance(part.op, ast.Not) and
                        isinstance(part.operand, ast.Call)):
                    call = part.operand
                    if isinstance(call.func, ast.Name) and call.func.id == target_name and len(call.args) >= 2:
                        return True
        return False

    found = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith("test_"):
            continue
        function_source = "\n".join(lines[node.lineno - 1:node.end_lineno])
        declares_rule = rule_id in function_source or module_declares_rule
        if declares_rule and has_obligation_assertion(node):
            found.append(node.name)
    return found


def trusted_tests_for_contract(trusted_tests_dir, available_stems, contract):
    """Map a frozen contract to qualifying functions in the frozen base trusted suite.

    Trusted suites declare localized families (``AUTHZ.IDOR.001``), while a synthesized contract
    may carry the frozen policy route id (``POL-INV-READ``). Prefer the contract's family marker
    and fall back to its rule id.
    """
    directory = Path(trusted_tests_dir)
    marker = contract.get("family") or contract.get("rule_id") or ""
    return {stem: functions for stem in sorted(set(available_stems))
            if (functions := _rule_test_functions(directory / (stem + ".py"), marker, contract))}


def select_tests_for_regions(regions, available_stems=None, return_details=False, contract=None,
                             trusted_tests_dir=None):
    """
    Semantic AST & Route-Slicing Test Selection (PR-Aware RTS).
    Maps modified AST functions, decorators, and routes to required test families.
    Returns:
      - selected_stems: set of test stems to execute
      - selection_map: dict of all families with selection status and reason
    """
    if available_stems is None:
        all_test_files = sorted((TRUST_DIR / "trusted_tests").glob("test_*.py"))
        all_stems = [f.stem for f in all_test_files]
    else:
        all_stems = sorted({Path(stem).stem for stem in available_stems
                            if isinstance(stem, (str, Path)) and Path(stem).stem.startswith("test_")})

    touched_families = set()
    touched_routes = set()
    touched_functions = set()

    for r in (regions or []):
        # Container scopes (factories such as create_app) are not the changed security
        # boundary, and a region whose changed lines do not intersect its own span is not
        # evidence for selecting tests from that function.
        if r.get("is_container"):
            continue
        changed_lines = r.get("changed_lines")
        start, end = r.get("start_line"), r.get("end_line")
        if changed_lines and start is not None and end is not None:
            if not any(start <= line <= end for line in changed_lines):
                continue
        for fam in r.get("families", []):
            touched_families.add(fam)
        if r.get("route"):
            touched_routes.add(r["route"].get("path", ""))
        if r.get("function"):
            touched_functions.add(r["function"])

    contract_family = None
    if contract:
        contract_family = contract.get("family") or CONTRACT_LOCALIZED_FAMILY.get(contract.get("rule_id"))

    selected_stems = set()
    for fam in touched_families:
        if fam in FAMILY_TO_TEST:
            selected_stems.add(FAMILY_TO_TEST[fam])
    if contract_family and not selected_stems and contract_family in FAMILY_TO_TEST:
        selected_stems.add(FAMILY_TO_TEST[contract_family])

    contract_tests = {}
    if contract and trusted_tests_dir is not None:
        contract_tests = trusted_tests_for_contract(trusted_tests_dir, all_stems, contract)
        if contract_family in touched_families:
            mapped_stem = FAMILY_TO_TEST.get(contract_family)
            if mapped_stem not in all_stems and contract_tests:
                selected_stems.discard(mapped_stem)
                selected_stems.update(contract_tests)
            elif mapped_stem in all_stems and mapped_stem not in contract_tests and contract_tests:
                selected_stems.update(contract_tests)

    # If no specific family was directly tagged but routes were touched, map routes
    if not selected_stems and touched_routes:
        for route_path in touched_routes:
            if "invoice" in route_path:
                selected_stems.add("test_authz_idor")
                selected_stems.add("test_auth_required")
            if "file" in route_path or "download" in route_path:
                selected_stems.add("test_path_traversal")
            if "search" in route_path:
                selected_stems.add("test_sqli")

    requested_stems = set(selected_stems)
    fallback_reason = None
    # A project may name its trusted tests differently from this selector's known family stems.
    # Never let that mismatch prune every configured test (or a partial suite): run all base-trusted tests.
    missing_stems = sorted(requested_stems - set(all_stems))
    if missing_stems:
        fallback_reason = "Mapped trusted test file(s) unavailable: " + ", ".join(missing_stems)
        selected_stems = set(all_stems)

    # If completely empty (e.g. unknown refactor), fail safe to full suite.
    if not selected_stems:
        selected_stems = set(all_stems)
        fallback_reason = fallback_reason or "No trusted test family could be selected; run the complete suite"

    selection_map = {}
    for stem in all_stems:
        is_sel = stem in selected_stems
        if is_sel:
            reasons = []
            if touched_families:
                reasons.append("AST invariant impact: " + ", ".join(sorted(touched_families)))
            if touched_functions:
                reasons.append("Function modified: " + ", ".join(sorted(touched_functions)))
            reason = "; ".join(reasons) if reasons else "Selected by semantic contract slice"
            if fallback_reason:
                reason = "Fail-safe full-suite fallback (" + fallback_reason + ")"
        else:
            reason = "Pruned (no AST code intersection or route touched in PR)"
        selection_map[stem] = {"selected": is_sel, "reason": reason}

    pruned_tests = sorted(set(all_stems) - selected_stems)
    optimized = bool(pruned_tests) and fallback_reason is None
    selection = {
        "available_tests": all_stems,
        "requested_tests": sorted(requested_stems),
        "selected_tests": sorted(selected_stems),
        "pruned_tests": pruned_tests,
        "fallback": fallback_reason is not None,
        "reason": fallback_reason or "Selected mapped trusted tests for the localized regions",
        "contract_tests": {stem: functions for stem, functions in contract_tests.items() if stem in selected_stems},
        "optimization": {
            "claimed": optimized,
            "reason": ("Pruned %d unrelated test family/families with localized evidence" % len(pruned_tests))
                      if optimized else "No optimization claimed; every available trusted family was selected",
        },
        "tests": selection_map,
    }
    return (selected_stems, selection_map, selection) if return_details else (selected_stems, selection_map)


def trusted_suite(worktree_dir, output_dir, target_families=None, run_id=None,
                  execution_role=None, snapshot=None):
    """Run trusted family tests against a worktree. If target_families is provided,
    only executes the impacted test families; unaffected test families are safely pruned."""
    families = {}
    all_test_files = sorted((TRUST_DIR / "trusted_tests").glob("test_*.py"))

    for test_file in all_test_files:
        stem = test_file.stem
        if target_families is not None and stem not in target_families:
            # Safely pruned by AST route-slicing
            families[stem] = {
                "verdict": "NOT_RUN",
                "status": "PRUNED",
                "reason": "PRUNED (No AST code intersection in candidate PR)",
                "tests": [],
                "passed": 0,
                "failed": 0,
                "sandboxed": False,
                "pruned": True,
            }
            continue

        rel = "trusted_tests/" + test_file.name
        families[stem] = run_contract_test(
            worktree_dir, rel, Path(output_dir) / stem, timeout=60,
            run_id=run_id, execution_role=execution_role, snapshot=snapshot)

    executed_families = [f for f in families.values() if not f.get("pruned")]
    has_executed = len(executed_families) > 0
    passed = sum(f.get("passed", 0) for f in executed_families)
    failed = sum(f.get("failed", 0) for f in executed_families)
    errors = sum(1 for f in executed_families for t in f.get("tests", []) if t["status"] == "ERROR")
    inconclusive = [n for n, f in families.items() if f["verdict"] == "INCONCLUSIVE"]

    if not has_executed:
        available = False
        exit_code = 1
        reason = "No test families executed; unexecuted tests cannot provide verification"
        backend = "none"
    else:
        all_executed_passed = (
            all(f["verdict"] == "SATISFIED" for f in executed_families)
            and failed == 0
            and errors == 0
            and passed > 0
        )
        available = bool(families) and not inconclusive
        exit_code = 0 if (available and all_executed_passed) else 1
        reason = "inconclusive families: %s" % ", ".join(inconclusive) if inconclusive else None
        backend = "docker" if all(f.get("sandboxed") for f in executed_families) else "host"

    container_ids, evidence_by_family = {}, {}
    image_id, image_repo_digests = None, []
    for name, family in families.items():
        evidence = family.get("container_evidence")
        evidence_by_family[name] = evidence
        if not evidence:
            continue
        container_ids[name] = evidence.get("container_id")
        if image_id is None and evidence.get("image_id"):
            image_id = evidence["image_id"]
        if not image_repo_digests and evidence.get("image_repo_digests"):
            image_repo_digests = evidence["image_repo_digests"]
    runtime_verified = bool(executed_families) and all(
        (family.get("container_evidence") or {}).get("verified") for family in executed_families)
    first_command = next((family.get("command") for family in executed_families
                          if family.get("command")), None)

    return {
        "available": available,
        "exit_code": exit_code,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": sum(1 for f in families.values() if f.get("pruned")),
        "families": {
            n: {
                "verdict": f["verdict"],
                "status": f.get("status", f["verdict"]),
                "reason": f["reason"],
                "pruned": f.get("pruned", False),
                "sandboxed": f.get("sandboxed", False),
                "passed": f.get("passed", 0),
                "failed": f.get("failed", 0),
                "runtime_evidence_verified": bool(
                    (f.get("container_evidence") or {}).get("verified")),
                "container_id": (f.get("container_evidence") or {}).get("container_id"),
                "image_id": (f.get("container_evidence") or {}).get("image_id"),
            }
            for n, f in families.items()
        },
        "container_ids": container_ids,
        "container_evidence": evidence_by_family,
        "image_digest": image_id,
        "image_repo_digests": image_repo_digests,
        "runtime_evidence_verified": runtime_verified,
        "command": first_command,
        "docker_command": " ".join(first_command) if first_command else None,
        "reason": reason,
        "backend": backend,
    }
