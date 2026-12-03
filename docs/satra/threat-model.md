# SATRA gate mode — threat model

Scope: The strict trusted-base contract and harness controls apply to gate runs
(`backend/satra/gate_mode.py::analyze_configured`). The built-in shared-workflow SATRA analyzer and the
alternate live pipeline use different trust models, but their container executions also require the SATRA
seccomp profile. The legacy contract runner and live-pipeline test validator refuse host execution when Docker/Podman or the profile is
unavailable, including when `SATRA_ALLOW_HOST_EXEC=1` is set. This threat model does not cover SABLE, CAVR,
or the shared orchestrator (see `docs/implementation-notes.md`).

## In short

- **InvoiceHub isolation is the control.** Its app and trusted runner are separate Docker containers, connected only
  by the bounded UDS protocol. The app has no trusted test or result mount; host validation binds the runner result
  to expected IDs and run/snapshot/contract/suite/image identity. See Fix 4 below.
- **The tripwire is a best-effort heuristic.** `harness_guard.py` flags head changes that look like attempts on the
  harness (conftest, pytest modules and settings, site hooks, native modules, test-module shims, pythonpath tricks)
  and sends them to a human as INCONCLUSIVE. It is static, it can be evaded, and it is not what keeps a run honest.
- **Legacy limit: in-process forging by code under test.** Non-InvoiceHub projects without a fixed adapter still use
  the older single-process runner, explicitly marked LOWER_ASSURANCE. It can be forged and must not claim Fix 4.
- **Remaining InvoiceHub limit:** candidate application code controls its responses. Separation prevents it from
  writing pytest results, but it does not prove arbitrary application behavior truthful or secure.

## What an ACCEPT claims

The base commit's trusted contract tests pass on the head, they fail on one RETURN_TRUE counterfactual of the
contract target, and the head's own tests (when present) pass. It is bounded to that contract and is evidence
for the shared gate, not a proof of security.

## Trust boundary

| Trusted | Not trusted (adversary-controlled) |
|---|---|
| Base commit and its frozen `.asent/` config (contract, trusted tests, ini, limits) | Every file of the head commit |
| ASENT host process, the container engine and its daemon | Anything the head's code does at run time |
| `asent-satra-runner:local` and the CAVR-approved, hash-pinned wheels of the base lockfile | The head's `.asent/`, SRS.md, policy files (ignored) |
| The threat repository's enabled SATRA rules | |

Adversary: the author of the pull request, who can add, change or delete any head file, including files that
are executed when the trusted tests import the code under test.

## Threats and controls

| Threat | Control | Where | Evidence |
|---|---|---|---|
| Head rewrites the trusted tests, contract or SRS | Tests and contract come from the frozen base `.asent/` | `gate_mode.py` | `test_trusted_tests_come_from_base_even_when_head_edits_them`, `test_candidate_srs_cannot_switch_satra_off_in_a_gate_run` |
| Head adds a package to the test image | Image built from the base lockfile, CAVR-approved wheels only | `project_image.py` | `test_head_cannot_add_a_package_to_the_gate_image` |
| Head code reaches the network or host | Container: `--network none`, read-only root, `--cap-drop ALL`, no-new-privileges, required `docker/satra-seccomp.json`, CPU/memory/pids limits; no host fallback without that profile | `pytest_runner.py`, `gate_mode.py`, `contract_runner.py`, `test_validator.py` | real gate-run tests, real seccomp-argument tests, missing-engine/profile fail-closed tests |
| Head replaces pytest (`pytest.py`, `pytest/`, `_pytest/`) or adds start-up hooks (`sitecustomize`, `usercustomize`, `.pth`) | `python -P -s`; head appended to the end of `sys.path` only after pytest is loaded | `pytest_runner.py`, `trusted_run_plugin.py` | `test_head_harness_files_do_not_change_the_trusted_result` |
| Head conftest or pytest settings (`pytest.ini`, `pyproject.toml`, `setup.cfg`, `tox.ini`) steer the trusted run | Trusted tests and base ini at `/trusted` (read-only); `-c /trusted/pytest.ini --rootdir=/trusted --confcutdir=/trusted`, autoload off, no cacheprovider | `pytest_runner.py` | same test, settings and conftest cases |
| Head plants or overwrites the results file | `--junitxml` on a fresh tmpfs directory outside `/work`; head `results.xml` files deleted first; file read without following links, size-capped, must agree with the exit code | `pytest_runner.py::read_results` | step 2 tests in `tests/test_satra_harness_isolation.py` |
| Head adds a native module (`.so`/`.pyd`/`.dylib`) that Python imports instead of the `.py` beside it | Tripwire: any added or changed native module → INCONCLUSIVE, "test-harness tampering suspected: native module <path>" | `harness_guard.py` | `test_native_module_beside_a_broken_module_makes_the_gate_inconclusive` |
| Head reaches pytest's public API through a test-named shim, hides a change behind a base native module, or replaces a `pythonpath` directory by a file (e.g. a zip) | Tripwire: non-test code importing a test module (relative imports too); a changed `.py` with a same-name native module in its folder; a plain file at, or deletion of, a base-ini `pythonpath` entry | `harness_guard.py` | `test_review_shim_with_test_report_makes_the_gate_inconclusive`, `test_base_native_module_beside_a_changed_py_makes_the_gate_inconclusive`, `test_zip_named_src_makes_the_gate_inconclusive` |
| Any attempt at the above | Tripwire: head changes to harness files, pytest settings, code importing _pytest or writing `sys.modules` (any `.py` file, test-named ones included), or non-test code importing pytest → INCONCLUSIVE, "test-harness tampering suspected" | `harness_guard.py` | `tests/test_satra_harness_guard.py` |
| Transient network drops cause build failure or wheel resolution failure misdiagnosed as network outage | Pip retries (`--retries 3`) with strict diagnostic classification (DNS/connection/timeout vs hash mismatch vs incompatible wheel vs build failure) | `project_image.py` | `test_dockerfile_uses_pip_retries`, `test_classify_build_failure_*` |
| Missing, unreadable, malformed, or engine-rejected required seccomp profile | Integrated paths require the profile; profile resolution and execution fail closed, with unavailable pytest evidence → SATRA INCONCLUSIVE / shared REVIEW; no unconfined retry | `gate_mode.py`, `pytest_runner.py`, `contract_runner.py`, `test_validator.py` | `test_seccomp_profile_validation_*`, fail-closed runner tests, real integrated gate execution metadata assertions |

## Stated limits (legacy and remaining)

1. **Legacy non-InvoiceHub projects run code under test in the same process as the trusted tests.** The trusted tests must import the head's
   modules to test them, so head code runs inside the pytest process with the same rights. A fully adversarial
   head can still make a failing trusted run look like a pass: it can patch pytest objects it reaches at run time
   (through `sys.modules`, `gc`, stack frames or `builtins`), replace the functions the tests call, write a
   consistent results file at the `--junitxml` path it reads from `sys.argv`, and exit 0. The isolation above
   removes the routes that need no code (files pytest loads by itself), and the tripwire makes the obvious code
   routes visible, but a static check can be evaded (for example `getattr(__import__("s" + "ys"), "modules")`).
   The test `test_known_limit_in_process_code_under_test_can_still_forge_results` is now a normal test that confirms
   this old path remains vulnerable and explicitly lower assurance. InvoiceHub's real Docker regression separately
   confirms this attack cannot write trusted results through its app process. **Even there, test-based assurance is
   bounded:** a malicious app may deliberately return secure-looking responses.
2. **The tripwire is a best-effort heuristic, not the control.** It has false positives (a legitimate new `conftest.py` or pytest setting goes
   to review) and false negatives (indirect imports, aliasing, dynamic code). It compares added and changed files
   only.
3. **The head's own tests use the head's configuration.** Ordinary project tests (`tests/`) run with the head's
   conftest and settings; the head controls them anyway. They can only add a REJECT, never stand in for the trusted
   tests. A configured project security oracle is run only from byte-identical base bytes; a missing or changed
   oracle is INCONCLUSIVE.
4. **The container engine is trusted.** A local attacker with access to the Docker daemon is out of scope. The host
   test harness (`container_on_host`) does not enforce read-only mounts; the real container path runs in CI.
5. **Results directory on tmpfs** uses the host's `/dev/shm` when it exists and is writable; otherwise a fresh
   system temporary directory (still outside `/work`, still removed after the run).

### Fix 4 update — InvoiceHub isolated harness

The same-process `sys.argv`/`atexit` JUnit-forgery limitation applies to the legacy runner for non-InvoiceHub
projects, which is explicitly labelled LOWER_ASSURANCE. InvoiceHub uses a separate app process/container and
trusted runner container, a root-owned per-run UDS path, no shared writable results mount, and host-side expected
ID/currentness checks; see `docs/satra/harness-isolation.md` Fix 4. The app runtime is capability-free after its
trusted bootstrap. Candidate HTTP/UDS responses remain untrusted: malformed/replayed/oversized responses fail closed,
and the candidate can still lie about its own application behavior. Docker daemon compromise remains out of scope.
