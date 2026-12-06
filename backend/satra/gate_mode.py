"""SATRA in a gate run: contract, trusted tests and counterfactual from the base `.asent/` config.

`analyze_configured(context, outdir, emit)` has the return shape of `analyzer.analyze`.
`analyzer.analyze` calls it for every gate run (`context.gate`); the built-in demo scenarios keep
the legacy InvoiceHub path. Nothing here reads the candidate's SRS.md or policy.json: the authority
is the frozen base config, so the change under review cannot switch SATRA off or rewrite its tests.

Steps (every pytest run is in a container with no network; without Docker/Podman: INCONCLUSIVE):

0. Gate image (`project_image.prepare`): the SATRA runner plus exactly the CAVR-approved wheels of the
   BASE commit's dependencies.lock.json, built before any test runs (a cached image is reused only
   when ASENT_SATRA_REUSE_IMAGES=1, for local development).
   No lockfile, an entry CAVR does not permit, a clash with the runner, a failed build: INCONCLUSIVE.
   There is no fallback to the shared asent-sandbox:local image. Test-run limits come from the base
   `.asent/satra/sandbox.json` (default 40 s / 512m, cap 180 s / 2g; outside that: INCONCLUSIVE).
1. Contract `rule_id` must be an enabled threat-repository SATRA rule, else INCONCLUSIVE.
   Then `harness_guard.suspicious(base, head)`: a head change to conftest.py, pytest/_pytest, site hooks,
   .pth files, native modules (.so/.pyd/.dylib, EXTENSION_SUFFIXES) or a .py they shadow, a plain file or a
   deletion at a base-ini pythonpath entry, non-test code importing a test module, pytest settings, or non-test code importing pytest / writing sys.modules → INCONCLUSIVE
   ("test-harness tampering suspected") before any image is built or test runs.
   Then `trusted_data.collect(base, trusted_data)`: each declared base path must hold only regular data
   files (no code, links or settings files), at most 1000 files / 20 MiB, else INCONCLUSIVE.
2. Trusted tests (base `.asent/satra/trusted_tests/`) on the base and on the head commit, mounted at
   /trusted/asent_assurance/ with the declared base data at /trusted/<path> (docs/satra/trusted-suite.md).
3. The project's own tests (`tests/`, when present) on the head commit.
4. Counterfactual: base copy with the contract's RETURN_TRUE target; the trusted tests must fail on
   it (killed), otherwise they cannot vouch for the contract: INCONCLUSIVE.
5. Oracle check, only when `project_security_tests` is configured: that file must pass the base twice
   and kill the mutant (`test_validator.judge`); otherwise it is listed as not checked.

    trusted base not passing / execution unavailable   INCONCLUSIVE
    trusted head failing                               REJECT  (APPLICATION_REGRESSION)
    project tests failing                              REJECT  (exit 1) / INCONCLUSIVE (other)
    mutant not killed                                  INCONCLUSIVE
    project security test weakened                     REJECT
    otherwise                                          ACCEPT
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from backend.orchestrator.hashing import copy_tree, digest, manifest, changed as changed_manifest_paths
from backend.satra import harness_guard, isolated_runner, project_image, pytest_runner, trusted_data
from backend.satra.counterfactuals import mutate_return_true
from backend.satra.diff_localizer import localize
from backend.satra.static_adapters import scan
from backend.satra.test_validator import is_pass, judge, killed, preflight
from backend.satra.decision_engine import guard_oracle_with_baseline_health
from backend.satra.contract_runner import FAMILY_TO_TEST, select_tests_for_regions, trusted_tests_for_contract
from backend.satra.security_contract import CONTRACT_LOCALIZED_FAMILY
from backend.threat_repo.repository import active

NO_ENGINE = "External code requires Docker/Podman; a gate run never executes repository code on the host"
BOUNDED = "Bounded to the configured contract, its trusted tests and one RETURN_TRUE counterfactual; other vulnerability families are not covered"

def _matching_test_cases(result, test_stem, function_names):
    names = set(function_names)
    matched = []
    for case in (result or {}).get("tests", []):
        classname = str(case.get("classname") or "").split(".")[-1]
        if classname and classname != test_stem:
            continue
        if str(case.get("name", "")).split("[", 1)[0] in names:
            matched.append(case)
    return matched


def check_localized_coverage(regions, contract, trusted_dir, available_tests, selected_tests, executions=None,
                             unlocalized_source_files=None):
    """Check that each security-relevant localized region is in the frozen contract's tested scope.

    Selector fallback is intentionally not used as coverage evidence: it controls which tests run,
    while this check controls whether those tests are relevant to the localized change.
    """
    rule_id = contract.get("rule_id")
    expected_family = CONTRACT_LOCALIZED_FAMILY.get(rule_id)
    scope = set(contract.get("scope") or [])
    available = set(available_tests)
    selected = set(selected_tests)
    covered, issues = [], []
    for file_name in sorted(set(unlocalized_source_files or [])):
        issues.append("changed application source %s has no security localization" % file_name)
    rule_tests = trusted_tests_for_contract(trusted_dir, available, contract) if trusted_dir is not None else {}

    for region in regions or []:
        families = sorted(set(region.get("families") or []))
        # These are the regions the localizer identified as security-sensitive or ambiguous.
        if not families and not region.get("route") and not region.get("syntax_error"):
            continue
        file_name = region.get("file")
        region_name = "%s%s" % (file_name or "<unknown file>",
                                 ("::" + region["function"]) if region.get("function") else "")
        if file_name not in scope:
            issues.append("%s is outside frozen contract scope" % region_name)
        if not families:
            issues.append("%s has an ambiguous/unclassified security localization" % region_name)
            continue
        if expected_family is None:
            issues.append("contract rule %s has no supported localized-family mapping" % rule_id)
        for family in families:
            stem = FAMILY_TO_TEST.get(family)
            trusted_test = stem if stem in available and stem in selected else None
            # General filenames qualify only through a rule marker plus an assertion that
            # structurally exercises the frozen route/status (or the contract's direct predicate).
            if family == expected_family:
                trusted_test = next((candidate for candidate in sorted(available & selected)
                                     if rule_tests.get(candidate)), None)
            if trusted_test is None:
                if stem is None:
                    issues.append("%s has no trusted test-family mapping for %s" % (region_name, family))
                else:
                    issues.append("trusted base suite lacks selected %s for %s" % (stem, family))
            if family != expected_family:
                issues.append("%s localizes to %s, not contract family %s" %
                              (region_name, family, expected_family or "<unsupported>"))
                continue
            if trusted_test is not None:
                functions = rule_tests.get(trusted_test, [])
                row = {"file": file_name, "function": region.get("function"), "family": family,
                       "trusted_test": trusted_test, "test_functions": functions}
                if executions is not None:
                    base_cases = _matching_test_cases(executions.get("trusted_baseline"), trusted_test, functions)
                    head_cases = _matching_test_cases(executions.get("trusted_candidate"), trusted_test, functions)
                    mutant_cases = _matching_test_cases(executions.get("trusted_counterfactual"), trusted_test, functions)
                    baseline_passed = bool(base_cases) and all(case.get("status") == "PASS" for case in base_cases)
                    candidate_passed = bool(head_cases) and all(case.get("status") == "PASS" for case in head_cases)
                    mutant_killed = any(case.get("status") == "FAIL" and
                                        ("AssertionError" in case.get("message", "") or
                                         "assert" in case.get("message", "")) for case in mutant_cases)
                    row["execution"] = {"baseline_passed": baseline_passed,
                                        "candidate_passed": candidate_passed,
                                        "counterfactual_assertion_killed": mutant_killed,
                                        "baseline_cases": [case.get("name") for case in base_cases],
                                        "candidate_cases": [case.get("name") for case in head_cases],
                                        "counterfactual_cases": [case.get("name") for case in mutant_cases]}
                    if not baseline_passed or not candidate_passed or not mutant_killed:
                        issues.append("%s trusted test did not pass baseline/head and kill the contract counterfactual" % trusted_test)
                covered.append(row)

    return {"complete": not issues and executions is not None, "rule_id": rule_id, "scope": sorted(scope),
            "localized_regions": covered, "issues": issues}


def _error_line(message):
    """The first line of the last block of pytest `E ` lines (the final exception's message, also after a chained
    traceback), else the message's last non-empty line; at most 300 characters."""
    lines = [line.strip() for line in (message or "").splitlines() if line.strip()]
    first, previous = None, False
    for line in lines:
        current = line.startswith("E ")
        if current and not previous:
            first = line[1:].strip()
        previous = current
    return (first if first is not None else lines[-1] if lines else "")[:300]


def describe(label, result):
    """One line for a reason: counts and the first failing test's error, or why the run is unavailable."""
    if not result.get("available"):
        return "%s unavailable: %s" % (label, result.get("reason") or "no result")
    text = "%s: %s passed, %s failed, %s errors" % (label, result.get("passed", 0), result.get("failed", 0), result.get("errors", 0))
    first = next((t for t in result.get("tests", []) if t["status"] in ("FAIL", "ERROR")), None)
    if first is not None:
        text += "; first: %s: %s" % (first["name"], _error_line(first["message"]))
    elif result.get("exit_code") not in (0, None):
        text += "; pytest exit code %s" % result["exit_code"]
    return text


def analyze_configured(context, outdir, emit):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    config = getattr(context, "config", None)
    cfg = config.module("SATRA") if config is not None and config.valid else None
    document = config.documents.get("satra_contract") if cfg is not None else None
    if cfg is None or not cfg.enabled or document is None:
        return "INCONCLUSIVE", {"mode": "configured", "reason": "no usable SATRA section and contract in the base .asent/ config"}, ["SATRA configuration unavailable"]

    details = localize(context.baseline, context.path)
    details["mode"] = "configured"
    contract = {**document, "authority": "base .asent/" + cfg.contract}
    contract["digest"] = digest(contract)
    details["contract"] = contract
    rule = contract["rule_id"]
    if rule not in {r["id"] for r in active(context.knowledge, "satra_rules")}:
        return "INCONCLUSIVE", {**details, "reason": "The contract rule is not an enabled threat-repository SATRA rule", "missing_rules": [rule]}, \
            ["Required independent knowledge cannot be waived by disabling it"]
    for region in details["regions"]:
        emit("satra.region_localized", region)
    emit("satra.contract_created", contract)
    details["static"] = scan(context.path, cfg.source_dirs or ["."])
    base_ini = Path(config.path) / cfg.pytest_ini if cfg.pytest_ini else None
    tampering = harness_guard.suspicious(context.baseline, context.path, pytest_ini=base_ini)
    if tampering:
        details["harness_tampering"] = tampering
        why = harness_guard.REASON + ": " + ", ".join(item["label"] for item in tampering)
        return "INCONCLUSIVE", {**details, "reason": why, "executions": {}}, \
            [harness_guard.REASON + "; a human must review the listed head changes before any SATRA result is trusted"]

    # Base data next to the trusted suite (/trusted/<path>): read and checked once, before any image is built.
    data, problem = trusted_data.collect(context.baseline, cfg.trusted_data)
    if problem:
        why = "Trusted data refused: " + problem
        return "INCONCLUSIVE", {**details, "reason": why, "executions": {}}, [why]
    details["trusted_data"] = trusted_data.summary(data)

    # Separate-process execution is supported only by a reviewed, frozen InvoiceHub adapter.
    # Never fall back to importing application code in the trusted pytest process.
    service_adapter = cfg.service.kind if cfg.service is not None else None
    invoicehub = config.config.project.name == "InvoiceHub"
    if invoicehub and service_adapter != isolated_runner.APP_ADAPTER:
        why = "InvoiceHub requires the reviewed isolated-service adapter in the frozen base .asent/ configuration"
        details["isolation"] = {"status": "UNAVAILABLE", "reason": why}
        return "INCONCLUSIVE", {**details, "reason": why, "executions": {}}, [why]
    if not invoicehub:
        details["isolation"] = {
            "status": "LOWER_ASSURANCE",
            "reason": "This project is outside the InvoiceHub vertical slice; legacy single-process trusted tests do not claim separate-process harness isolation",
        }
    else:
        details["isolation"] = {
            "status": "ENABLED", "adapter": service_adapter, "application": "candidate snapshot served over per-run Unix-domain socket",
            "trusted_tests": "separate runner container; candidate app source not mounted",
            "results": "runner-only writable mount; host validates frozen expected IDs and run identity",
        }

    caps = pytest_runner.availability()
    details["runtime_probes"] = {}
    for name in ("docker", "podman"):
        probe = caps.get(name) or {}
        available = bool(probe.get("available"))
        reason = probe.get("reason")
        if not available and not reason:
            reason = f"{name} not found on PATH" if not probe.get("path") else "probe failed without a diagnostic"
        details["runtime_probes"][name] = {
            "available": available,
            "path": probe.get("path"),
            "reason": reason,
        }
    engine = next((name for name in ("docker", "podman") if caps.get(name, {}).get("available")), None)
    if engine is None:
        return "INCONCLUSIVE", {**details, "reason": NO_ENGINE, "executions": {}}, [NO_ENGINE]
    if invoicehub and engine != "docker":
        why = "InvoiceHub separate-process execution currently requires Docker; Podman is not silently substituted"
        details["isolation"] = {"status": "UNAVAILABLE", "reason": why}
        return "INCONCLUSIVE", {**details, "reason": why, "executions": {}}, [why]

    limits, problem = project_image.sandbox_limits(config)
    details["sandbox_limits"] = limits
    if limits is None:
        return "INCONCLUSIVE", {**details, "reason": problem, "executions": {}}, [problem]
    image = project_image.prepare(context.baseline, config, engine)
    details["sandbox_image"] = {key: image.get(key) for key in (
        "status", "reason", "image", "key", "reused", "runner", "lockfile_sha256", "requirements_sha256",
        "packages", "provided_by_runner", "decisions", "build_log_tail")}
    emit("satra.sandbox_image", {key: details["sandbox_image"][key] for key in ("status", "reason", "image", "reused")})
    if image["status"] != "READY":
        why = "No approved gate image for this project: " + image["reason"]
        return "INCONCLUSIVE", {**details, "reason": why, "executions": {}}, [why]

    root = Path(config.path)
    trusted_dir = root / cfg.trusted_tests
    available_tests = sorted(path.stem for path in trusted_dir.glob("test_*.py") if path.is_file())
    selected_tests, _, selection = select_tests_for_regions(
        details["regions"], available_stems=available_tests, return_details=True,
        contract=contract, trusted_tests_dir=trusted_dir)
    details["test_selection"] = selection
    emit("satra.test_selection", selection)
    ini = root / cfg.pytest_ini if cfg.pytest_ini else None
    executions = {}
    gate_run_id = Path(outdir).parent.name

    def execute(label, path, trusted=False, targets=None, selected="all", suite_dir=None):
        if trusted and invoicehub:
            result = isolated_runner.run_isolated(
                path, outdir / label, adapter=service_adapter, trusted_tests_dir=suite_dir or trusted_dir,
                selected=selected, pytest_ini=ini, image=image["image"],
                timeout=limits["timeout_seconds"], memory=limits["memory"], trusted_data=data,
                run_id=gate_run_id, execution_role=label, contract_digest=contract["digest"],
                seccomp=True, engine=engine)
        else:
            result = pytest_runner.run_pytest(
                path, outdir / label, selected, trusted,
                trusted_tests_dir=(suite_dir or trusted_dir) if trusted else None,
                external=True, targets=targets, pytest_ini=ini if trusted else None,
                image=image["image"], timeout=limits["timeout_seconds"], memory=limits["memory"],
                trusted_data=data if trusted else None, seccomp=True)
            if trusted:
                result["isolation"] = "legacy single-process lower-assurance; candidate application code and pytest share one process"
                result["process_isolation"] = "NOT_PROVIDED"
        executions[label] = result
        emit("satra.test_result", {"label": label, **{k: v for k, v in result.items() if k not in ("stdout", "stderr", "tests", "command")}})
        return result

    baseline = execute("trusted_baseline", context.baseline, trusted=True, selected=selected_tests)
    candidate = execute("trusted_candidate", context.path, trusted=True, selected=selected_tests)
    has_tests = any(name.startswith("tests/") for name in context.manifest)
    ordinary = execute("ordinary_candidate", context.path, targets=["tests"]) if has_tests else None
    uncertainty = [BOUNDED]
    target = contract["counterfactual"]["target"]
    with tempfile.TemporaryDirectory(prefix="asent-satra-gate-") as scratch:
        scratch = Path(scratch)
        mutant = copy_tree(context.baseline, scratch / "mutant")
        made = mutate_return_true(mutant, target)
        independent = execute("trusted_counterfactual", mutant, trusted=True, selected=selected_tests) if made else {"available": False}
        feasible = bool(made) and is_pass(baseline) and killed(independent)
        validation = None
        if cfg.project_security_tests:
            test_file = cfg.project_security_tests
            base_oracle = Path(context.baseline) / test_file
            candidate_oracle = Path(context.path) / test_file
            if not base_oracle.is_file() or not candidate_oracle.is_file():
                validation = {"accepted": False, "diagnosis": "INCONCLUSIVE",
                              "reason": "Configured project security oracle is missing from base or candidate snapshot"}
            else:
                source = base_oracle.read_bytes()
                if digest(source) != digest(candidate_oracle.read_bytes()):
                    validation = {"accepted": False, "diagnosis": "INCONCLUSIVE",
                                  "reason": "Configured project security oracle changed in candidate; candidate-authored oracle was not executed"}
                else:
                    valid, reason = preflight(source.decode("utf-8", errors="strict"))
                    if not valid:
                        validation = {"accepted": False, "diagnosis": "INCONCLUSIVE",
                                      "reason": "Frozen base project security oracle is not supported: " + reason}
                    else:
                        oracle_suite = None
                        if invoicehub:
                            oracle_suite = scratch / "oracle-suite"
                            copy_tree(trusted_dir, oracle_suite)
                            (oracle_suite / "test_project_oracle.py").write_bytes(source)
                        testbase = copy_tree(context.baseline, scratch / "test_baseline")
                        testmutant = copy_tree(mutant, scratch / "test_mutant")
                        if not invoicehub:
                            for folder in (testbase, testmutant):
                                target_path = folder / test_file
                                target_path.parent.mkdir(parents=True, exist_ok=True)
                                target_path.write_bytes(source)
                        oracle_targets = None if invoicehub else [test_file]
                        oracle_selection = {"test_project_oracle"} if invoicehub else "all"
                        tb = execute("test_on_secure_baseline", testbase, trusted=invoicehub, targets=oracle_targets,
                                     selected=oracle_selection, suite_dir=oracle_suite)
                        tm = execute("test_on_counterfactual", testmutant, trusted=invoicehub, targets=oracle_targets,
                                     selected=oracle_selection, suite_dir=oracle_suite)
                        repeat = execute("test_baseline_repeat", testbase, trusted=invoicehub, targets=oracle_targets,
                                         selected=oracle_selection, suite_dir=oracle_suite)
                        validation = judge(tb, tm, repeat, feasible)
                        validation["oracle_source"] = "byte-identical tests frozen from base commit"
                        validation["oracle_sha256"] = digest(source)
                        if validation["diagnosis"] == "ORACLE_WEAKENED" and made:
                            original = execute("baseline_oracle_mutant", mutant, trusted=invoicehub,
                                               targets=oracle_targets, selected=oracle_selection, suite_dir=oracle_suite)
                            if not killed(original):
                                validation["diagnosis"] = "PRE_EXISTING_TEST_GAP"
        else:
            uncertainty.append("Oracle integrity not checked: no project security test configured (satra.project_security_tests)")
    base_manifest = manifest(context.baseline)
    changed_paths = changed_manifest_paths(base_manifest, context.manifest)
    source_dirs = tuple(str(folder).strip("/") + "/" for folder in (cfg.source_dirs or ["."])
                        if str(folder).strip("/") not in ("", "."))
    include_all_python = not source_dirs or "." in (cfg.source_dirs or [])
    changed_source_files = [path for path in changed_paths if path.endswith(".py") and
                            not path.startswith("tests/") and
                            (include_all_python or path.startswith(source_dirs))]
    localized_files = {region.get("file") for region in details["regions"] if region.get("file")}
    unlocalized_source_files = [path for path in changed_source_files if path not in localized_files]
    coverage = check_localized_coverage(details["regions"], contract, trusted_dir, available_tests,
                                        selected_tests, executions=executions,
                                        unlocalized_source_files=unlocalized_source_files)
    details["security_coverage"] = coverage
    emit("satra.security_coverage", coverage)
    oracle = {**(validation or {"accepted": None, "diagnosis": "NOT_CONFIGURED", "reason": "no project security test configured"}),
              "valid_counterfactual": feasible, "mutant_operator": "RETURN_TRUE " + target, "counterfactual_applied": bool(made)}
    oracle = guard_oracle_with_baseline_health(oracle, is_pass(baseline), describe("trusted baseline", baseline))
    details["oracle"] = oracle
    emit("satra.counterfactual_result", details["oracle"])
    details["executions"] = executions
    details["findings"] = []
    details["adaptive"] = {"available": False, "reason": "adaptive test generation is not used in gate runs", "validations": []}

    if not is_pass(baseline):
        status, why = "INCONCLUSIVE", "Trusted tests do not pass on the base commit, or execution is unavailable (" + describe("trusted baseline", baseline) + ")"
    elif not candidate.get("available") or candidate.get("exit_code") not in (0, 1):
        status, why = "INCONCLUSIVE", "Candidate test execution is incomplete"
    elif not is_pass(candidate):
        status, why = "REJECT", "Candidate violates the trusted contract tests"
        details["findings"].append({"family": "application security", "diagnosis": "APPLICATION_REGRESSION",
                                    "tests": [t["name"] for t in candidate.get("tests", []) if t["status"] in ("FAIL", "ERROR")]})
    elif ordinary is not None and not is_pass(ordinary):
        status = "REJECT" if ordinary.get("exit_code") == 1 else "INCONCLUSIVE"
        why = "Ordinary project tests do not provide a clean regression result"
    elif not made:
        status, why = "INCONCLUSIVE", "The contract's counterfactual target was not found: " + target
    elif not feasible:
        status, why = "INCONCLUSIVE", "The trusted tests do not detect the counterfactual, so they cannot vouch for the contract"
    elif validation is not None and validation["diagnosis"] == "INCONCLUSIVE":
        status, why = "INCONCLUSIVE", validation["reason"]
    elif validation is not None and not validation["accepted"]:
        status, why = "REJECT", validation["reason"]
        details["findings"].append({"family": "security test integrity", **validation})
    else:
        status, why = "ACCEPT", "Trusted contract tests pass on head and detect a valid counterfactual"
    if not coverage["complete"] and status == "ACCEPT":
        status = "INCONCLUSIVE"
        why = "Localized security changes are not covered by the frozen contract and trusted base suite: " + "; ".join(coverage["issues"])
        uncertainty.append("Security coverage incomplete: " + "; ".join(coverage["issues"]))
    if ordinary is None:
        uncertainty.append("No project tests/ directory; only the trusted contract tests ran")
    details["reason"] = why
    return status, details, uncertainty
