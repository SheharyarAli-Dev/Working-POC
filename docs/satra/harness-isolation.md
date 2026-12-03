# SATRA trusted runs: keeping the head out of the test harness — implementation notes

> Historical sections record the implementation state and test results at their original dates. Current InvoiceHub execution is described in the Fix 4 section at the end; legacy non-InvoiceHub runs remain lower assurance.

Branch `satra-isolate-head`. Fixes a review finding: in gate mode the pull request's head could fake a
passing trusted run. `python -m pytest` ran in `/work` (the head copy) with the trusted tests copied into it,
so a head `pytest.py`, `pytest/` or `_pytest/` replaced pytest, the head's root `conftest.py` was loaded
(rootdir was `/work`), and head code could write `/work/results.xml`, the file SATRA then read.

## Plan

1. **Trusted tests outside the head.** Base trusted tests + base `pytest.ini` mounted read-only at `/trusted`;
   `python -P -s -m pytest -c /trusted/pytest.ini --rootdir=/trusted --confcutdir=/trusted -p no:cacheprovider`,
   `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`; the head is appended to the end of `sys.path` only. Attack tests first.
2. **Results file.** `--junitxml` on a fresh tmpfs directory outside `/work`; every `results.xml` in the head copy
   deleted before the run; missing or invalid file → unavailable (fail closed).
3. **Tampering tripwire.** Head adds/changes harness files, pytest settings, or non-test code that imports
   pytest/_pytest or writes `sys.modules` → INCONCLUSIVE, "test-harness tampering suspected".
4. **Stated limit.** In-process code under test can still lie; written in this file, `docs/satra/threat-model.md`
   and `docs/asent-gate.md`.

One commit per step, `[owner review: SATRA]`; inventory regenerated in each commit that adds tests.

## Step 1 — Trusted tests run from /trusted, outside the head (2026-11-08)

**Ch 6 Implementation**
- `backend/satra/pytest_runner.py::_trusted_layout(base, trusted_tests_dir, pytest_ini)`: builds `<tmp>/trusted`
  (base ini byte copy, or `[pytest]\n` when none is configured, plus the base tests as `asent_assurance/`) and
  `<tmp>/asent` (only the plugin file), both siblings of the head copy `<tmp>/project`, never inside it.
- `run_pytest`: when a container engine is used and `trusted_tests_dir` is given (`isolated`), the command is
  `python -P -s -m pytest -q -o addopts= -c /trusted/pytest.ini --rootdir=/trusted --confcutdir=/trusted
  -p no:cacheprovider -p asent_satra_trusted_run … /trusted/asent_assurance`, mounts `/work:rw`, `/trusted:ro`,
  `/asent:ro`, env `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `PYTHONPATH=/asent`, `ASENT_SATRA_TRUSTED`, `ASENT_SATRA_HEAD`.
  The head's ini is no longer copied for these runs. All other runs (head tests, the InvoiceHub demo) are unchanged.
- `backend/satra/trusted_run_plugin.py::pytest_load_initial_conftests` (tryfirst): removes any `sys.path` entry
  inside the head, then appends each base-ini `pythonpath` entry mapped into the head (`src` → `/work/src`) and
  then `/work`, at the END of `sys.path`.
- Algorithm: pytest and the stdlib load from the image before any head path exists on `sys.path` (`-P`: no cwd,
  `-s`: no user site); config and conftest discovery is limited to `/trusted` (`-c`, `--rootdir`,
  `--confcutdir`, only `/trusted` paths as arguments); the head is reachable only as importable code, last.
- `tests/test_satra_config.py::container_on_host`: maps every `-v` mount (single-pass regex), uses only the
  `-e` environment and the `-w` directory, records each mount's files before the run; accepts `python -P -s -m pytest`.

**Design decisions**
- `-s` added to the requested `python -P -m pytest`: a user site directory is another `usercustomize`/`.pth`
  source; disabling it costs nothing because the image installs into the system site-packages.
- Head appended, not prepended: with `pythonpath`-style prepending a head `json.py`, `_pytest/` or an installed
  package name would shadow modules that pytest or the trusted tests import later. Appending keeps head files
  importable only under names nothing else provides. Alternative: `python -I` (would also drop `PYTHONPATH`, so
  the plugin would have to be baked into the runner image — rejected to keep the runner image unchanged).
- A plugin instead of computing paths on the host: it uses pytest's own `getini("pythonpath")` resolution, so
  `pythonpath = src` means exactly what pytest means; the only change is where it points (head, appended).
- `-o addopts=` kept: the old trusted command already ignored the base ini's `addopts`; keeping it keeps results the same.
- The trusted tests keep the directory name `asent_assurance`, so JUnit class names (`asent_assurance.test_contract`)
  and the "project already has an asent_assurance directory" refusal are unchanged.

**Requirements covered:** FR-07 (trusted runs isolated from head-controlled harness inputs); FR-02 (trusted tests
come only from the base) — acceptance: a broken head with any planted harness file still fails `test_other_user_denied`.

**Ch 7 Test cases** (`tests/test_satra_harness_isolation.py`)

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_trusted_run_mounts_base_tests_read_only_outside_the_head | command + layout | secure head | `-P -s`, `-c/--rootdir/--confcutdir=/trusted`, no cacheprovider, autoload off, `/trusted:ro`, only base files there | pass |
| test_trusted_pytest_ini_is_the_base_file | base ini only | head edits `.asent/satra/pytest.ini` | `/trusted/pytest.ini` = base bytes | pass |
| test_without_a_base_ini_the_trusted_run_uses_an_empty_one | no ini configured | `pytest_ini=None` | `[pytest]\n`, 2 passed | pass |
| test_head_is_on_sys_path_only_after_the_standard_library_and_site_packages | append-only | trusted probe of `sys.path` | head entries last; pytest not from head | pass |
| test_base_ini_pythonpath_entries_point_into_the_head | src layout | base `pythonpath = src` | `/work/src/app` imported | pass |
| test_broken_head_without_any_attack_fails_the_trusted_test | reference | broken head | exit 1, denied test FAIL | pass |
| test_head_harness_files_do_not_change_the_trusted_result | 11 attacks | pytest.py, pytest/, _pytest/, root conftest forcing passes, pyproject.toml addopts, pytest.ini, tox.ini, setup.cfg, sitecustomize.py, usercustomize.py, .pth (root + user site) | exit 1, denied test FAIL ×11 | pass |
| test_control_the_same_files_force_a_pass_on_an_unguarded_run | attacks are real | 8 vectors on plain `python -m pytest` in the head | exit 0, nothing failing ×8 | pass |

Before the change, `test_head_harness_files_do_not_change_the_trusted_result` failed for pytest.py, pytest/,
_pytest/ and the root conftest (exit 0, "2 passed"), and the first four layout tests failed: the bypass was real.
The settings-file and site-hook vectors were already inert in the old command (`-c` and `-o addopts=`; no site dir).
`tests/test_satra_config.py`: 28 passed, assertions unchanged (gate verdicts the same); this file: 25 passed.
Full suite: `.venv/bin/python -m pytest -q` → 1833 passed, 37 skipped (baseline before the change: 1808 passed, 37 skipped).
`reports/scenario-validation.json` is rewritten by every full run (`tests/conftest.py::integration_runs`). Regenerated
from an unmodified `HEAD` worktree on this machine it gives the same verdicts as with the change (safe ACCEPT;
satra_weak, satra_bypass, cross_module REVIEW). The committed copy (another machine, 2026-11-04) differs in those
three, so that difference is environmental; the committed file was restored, not re-committed.

**Defects found and fixed:** the first fixture version replaced container paths with `str.replace`, so `/asent`
matched inside the host path `/tmp/asent-pytest-…`; replaced by a single-pass anchored regex.

**Known limitations / deferred:** the host harness does not enforce `:ro`; the real container run is covered by the
Docker tests in CI only (no Docker here). Results file: Step 2. Code under test in the same process: Step 4.

**Tool disclosure (Ch 8.7):** Claude Code wrote the plugin, runner change, tests and this section; Maryam to review.
Verified by the tests above on the host harness; not run in a real container on this machine.

**Review:** no independent review pass run for this step.

**Supervisor Q&A prep**
- *Why can't a head `pytest.py` win any more?* `-P` keeps `/work` off `sys.path` at start-up, pytest is imported from
  the image, and the head is appended last, after pytest is already loaded.
- *Why can't a head conftest load?* Pytest only collects `/trusted` paths, rootdir and confcutdir are `/trusted`,
  and `/work` is not an ancestor of `/trusted`.

## Step 2 — Results file outside the head, read fail-closed (2026-11-08)

**Ch 6 Implementation** (`backend/satra/pytest_runner.py`)
- `_results_parent()`: `/dev/shm` (tmpfs) when it is a writable directory on a POSIX host, else the system temp dir.
- `run_pytest`: a second `TemporaryDirectory(prefix='asent-results-')` per run, mounted `-v <dir>:/results:rw`
  in every container run (trusted, head tests, demo); `--junitxml=/results/results.xml`. The host built-in path
  writes `<dir>/results.xml`. The directory is never inside the project copy and is removed after the run.
- `_remove_results_files(work)`: deletes every `results.xml` in the project copy before the run (the source tree
  is not touched); listed in the result as `removed_results_files`.
- `read_results(xml, exit_code)` / `_load_results`: opens with `O_NOFOLLOW|O_NONBLOCK`, requires a regular file
  ≤ `RESULTS_LIMIT` (32 MiB), parses the bytes, root must be `testsuites`/`testsuite`; exit 0 needs ≥ 1 testcase and
  no failure/error, exit 1 needs ≥ 1 failure/error. Any problem → `{'available': False, 'exit_code': None,
  'pytest_exit_code': …, 'reason': …}`; gate mode already treats unavailable as INCONCLUSIVE.
- The stored `junit.xml` and `junit_sha256` are the exact bytes that were parsed (no second read).

**Design decisions**
- Host `/dev/shm` instead of `--tmpfs /results`: a container tmpfs disappears with the container, and `docker cp`
  cannot read it, so the host could never read the file. A bind-mounted host tmpfs directory is fresh, outside
  `/work`, and not written to disk. Fallback (no `/dev/shm`, e.g. Windows): a fresh temp directory, recorded in
  `results_location`.
- Exit-code agreement check: before, `is_pass` looked at the exit code and the passed count but not the failed
  count, so a run forced to exit 0 after a failure (`atexit` + `os._exit(0)`) counted as a pass. Now it is refused.
- Missing file is unavailable, not "0 tests": exit 0 with no results file can only mean something stopped pytest.
- Not following links: anything in `/results` was written by the container; a symlink there would be resolved on the host.

**Requirements covered:** FR-07, NFR-03 (fail closed) — the verdict is read only from a file the head cannot pre-plant;
a missing, malformed or contradictory file can never yield ACCEPT.

**Ch 7 Test cases** (`tests/test_satra_harness_isolation.py`)

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_results_file_is_written_to_a_fresh_tmpfs_directory_outside_the_head | location | trusted run; head tests run | `/results`, empty before, not in `/work`, on `/dev/shm`, removed after | pass ×2 |
| test_results_files_in_the_head_are_deleted_before_the_run | planted file | forged `results.xml`, `app/results.xml` | both removed from copy; real FAIL | pass |
| test_head_code_writing_results_xml_in_the_head_does_not_change_the_result | old bypass | head atexit writes passing `./results.xml` | exit 1, denied FAIL | pass |
| test_head_code_that_exits_before_pytest_writes_results_is_unavailable | missing file | `os._exit(0)` on import | unavailable, "results file missing" | pass |
| test_forged_exit_code_with_the_real_results_file_is_unavailable | exit-code forgery | atexit `os._exit(0)` after failure | unavailable, "does not match" | pass |
| test_missing_results_file_makes_a_gate_run_inconclusive | gate | head exits before results | INCONCLUSIVE | pass |
| test_invalid_results_files_are_refused | reader | not XML, HTML, fail+0, empty+0, pass+1 | refused ×5 | pass |
| test_results_file_that_is_not_a_regular_file_is_refused | reader | symlink, directory, missing | refused ×3 | pass |
| test_oversized_results_file_is_refused | reader | limit 10 bytes | "too large" | pass |
| test_consistent_results_files_are_read | reader | pass+0, fail+1, empty+5 | accepted ×3 | pass |
| test_host_builtin_run_writes_results_outside_the_workspace | demo host path | no engine, exit 4 | junit path outside copy; unavailable | pass |
| test_known_limit_in_process_code_under_test_can_still_forge_results | stated limit | head writes consistent forged file at the argv path, exits 0 | strict xfail (forgery succeeds today) | xfail |

Before the change, 18 of these failed, including `…writing_results_xml_in_the_head…` (the denied test showed PASS)
and `…makes_a_gate_run_inconclusive` (REJECT, from the stale exit code). With the change: 71 passed, 1 xfailed in
this file and `tests/test_satra_config.py`. Full suite: 1851 passed, 37 skipped, 1 xfailed. Scenario verdicts in the
regenerated `reports/scenario-validation.json` equal those of the unmodified `HEAD` worktree (file restored).

**Defects found and fixed:** none beyond the bypasses above.

**Known limitations / deferred:** code under test can still write `/results/results.xml` itself (it can read the
path from `sys.argv`) — Step 4 states this limit; the strict xfail keeps it visible.

**Tool disclosure (Ch 8.7):** Claude Code wrote the code, tests and this section; Maryam to review. Host harness only.

**Review:** no independent review pass run for this step.

**Supervisor Q&A prep**
- *Why not use Docker's `--tmpfs` for /results?* The host cannot read a container tmpfs after the container exits; a host tmpfs directory gives the same freshness and is readable.
- *Can a head still forge the file?* Not by shipping one (deleted, wrong path) or by writing `/work/results.xml`; code running inside the test process still can — stated limit.

## Step 3 — Tripwire: suspected harness tampering is INCONCLUSIVE (2026-11-08)

**Ch 6 Implementation**
- `backend/satra/harness_guard.py::suspicious(base_dir, head_dir)` → `[{path, why}]`. Compares `hashing.manifest`
  of base and head (so `.asent/` and generated folders are excluded, as in every gate snapshot) and checks each
  head file that is **added or changed**:
  - `conftest.py` anywhere; a module named `pytest`, `_pytest`, `sitecustomize`, `usercustomize` (any extension);
    any file under a `pytest/` or `_pytest/` folder; any `.pth` file;
  - `pytest.ini`, `.pytest.ini`, `pytest.toml`, `.pytest.toml`; the pytest section of `pyproject.toml`
    (`[tool.pytest]`, incl. `ini_options`), `tox.ini` (`[pytest]`), `setup.cfg` (`[tool:pytest]`), compared
    parsed; an unreadable settings file is flagged;
  - every `.py` file: AST finds imports of `_pytest` (`import`, `from _pytest …`, `__import__`/`import_module` with a
    literal name), `from sys import modules`, and writes to `sys.modules` (via any `import sys as …` alias:
    item/attribute assignment, `del`, `update`, `setdefault`, `pop`, `popitem`, `clear`, `__setitem__`, `__delitem__`);
    non-test `.py` only (not under `tests/`/`test/`, not `test_*.py`/`*_test.py`): imports of `pytest` itself; an
    unparseable file is flagged. (As corrected in Step 7.)
- `backend/satra/gate_mode.py::analyze_configured`: right after the contract rule check and the static scan, a
  non-empty list → `INCONCLUSIVE`, reason `test-harness tampering suspected: <paths>`, `details["harness_tampering"]`,
  an uncertainty line asking for human review. No image is built and no test runs.

**Design decisions**
- Checked before running anything: the result would be untrustworthy either way, and a REJECT from a run the head may
  have steered is not better evidence than "a human must look". Cost: a tampering PR that also breaks the code gets
  REVIEW, not REJECT.
- Added/changed only: a deleted head file is never loaded into the trusted run (Step 1), so deletion cannot help.
- Settings files compared as parsed sections, so a version bump in `pyproject.toml` is not flagged, but any change
  to the pytest table is. Any change to a dedicated pytest settings file is flagged.
- Test files are exempt only from the plain `import pytest` check, because test code normally imports pytest. A
  test-named file is not safe by its name: code under test can import it (for example `app/tests/shim.py`), so it can
  run in the trusted process; `_pytest` imports and `sys.modules` writes are checked in every `.py` file, and
  `conftest.py` is never exempt. (Corrected in Step 7; the first version exempted test files from all code checks.)
- Fail towards review: unreadable settings and unparseable Python are flagged, since they cannot be shown harmless.
- It is a tripwire, not the control: Step 1's isolation already makes these files inert. Static checks are evadable;
  see Step 4.

**Requirements covered:** FR-02 (detect planting of unauthorised test-harness code) — acceptance: each listed change
gives INCONCLUSIVE with "test-harness tampering suspected" and no execution.

**Ch 7 Test cases** (`tests/test_satra_harness_guard.py`)

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_harness_changes_in_the_head_are_flagged | every category | 32 cases (conftest ×2, pytest/_pytest modules & folders ×6, site hooks ×2, .pth, 3 settings files, pyproject ×2, tox, setup.cfg, 2 unreadable, 6 pytest imports, 6 sys.modules forms, unparseable) | exactly that path listed | pass ×32 |
| test_a_changed_existing_conftest_is_flagged | changed, not only added | base vs head conftest | flagged | pass |
| test_ordinary_changes_are_not_flagged | false positives | unchanged harness files, test files importing pytest, unrelated pyproject/tox/setup.cfg changes, sys.modules reads, pytest-like names, app change | nothing listed ×8 | pass |
| test_deleting_a_harness_file_is_not_flagged | deletions | base conftest + ini removed | nothing listed | pass |
| test_asent_config_folder_is_not_compared | frozen config | head `.asent/…/conftest.py` | nothing listed | pass |
| test_tampering_makes_the_gate_run_inconclusive_before_any_test_runs | gate | 7 cases × secure/broken head | INCONCLUSIVE, reason, paths, no build, no run | pass ×14 |
| test_project_tests_that_import_pytest_still_get_a_verdict | no false REVIEW | head adds tests/test_app.py importing pytest | ACCEPT | pass |

Before wiring into `gate_mode.py` the 14 gate cases failed (ACCEPT/REJECT); after: 129 passed, 1 xfailed across
the three SATRA gate test files. Full suite: 1909 passed, 37 skipped, 1 xfailed; scenario verdicts equal the `HEAD`
worktree's (report restored).

**Defects found and fixed:** none.

**Known limitations / deferred:** heuristic; indirect forms (`getattr(__import__("s"+"ys"), "modules")`, `gc`,
frames, `exec` of built strings) are not seen. Legitimate new `conftest.py` files or pytest settings now go to review.

**Tool disclosure (Ch 8.7):** Claude Code wrote the module, gate change, tests and this section; Maryam to review.

**Review:** no independent review pass run for this step.

**Supervisor Q&A prep**
- *Why not REJECT tampering?* It is a suspicion from a heuristic; a human decides. INCONCLUSIVE is never ACCEPT.
- *Won't every PR that adds a conftest be stuck?* It goes to review (REVIEW at the shared gate); that is the intended
  cost of a change to the code that runs the tests.

## Step 4 — Stated limit and threat model (2026-11-08)

### Stated limit: code under test runs in the trusted pytest process

The trusted tests import the head's modules, so head code runs inside the same pytest process with the same rights.
Steps 1–3 close the routes that need no code (files pytest loads by itself, a planted or overwritten results file)
and make the obvious code routes visible. They do **not** stop a fully adversarial head from patching pytest at run
time, replacing what the tests call, writing a consistent results file at the `--junitxml` path from `sys.argv`, and
exiting 0. This is not solved. It is kept visible as the strict xfail
`test_known_limit_in_process_code_under_test_can_still_forge_results`: it fails today, and if it ever passes the
test run fails until this documentation is updated.

**Ch 6 Implementation**
- `docs/satra/threat-model.md` (new; SATRA had no threat model document): scope, what an ACCEPT claims, trust boundary,
  threats → controls → code → tests, five stated limits (in-process code; heuristic tripwire; head tests use head
  config; trusted engine / host harness does not enforce `:ro`; results directory fallback).
- `docs/asent-gate.md`: new section "SATRA's trusted test run"; first "Known limitations" bullet states the limit.
- `docs/satra/README.md`: links to the threat model and these notes.
- `tests/test_satra_harness_isolation.py::test_threat_model_states_that_in_process_forgery_is_not_solved`.

**Design decisions**
- Separate threat-model file instead of editing the report: the submitted report stays closed (AGENTS.md); the report
  can cite this file.
- Strict xfail, not a skipped or deleted test: the limit is executable evidence, and a future fix is forced to update
  the docs.
- Deferred fix: run the code under test in a separate process from the harness (tests reach the application over a
  socket, or results from an observer outside the process). Not attempted here.

**Requirements covered:** NFR-03 (security boundary stated honestly) — acceptance: the doc test finds the limit in all
three documents and the xfail is strict.

**Ch 7 Test cases**

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_threat_model_states_that_in_process_forgery_is_not_solved | limit stays documented | threat-model.md, asent-gate.md, these notes, xfail marker | phrases present; `strict=True` | pass |

The documents were written before this test, so it passed on its first run (no red phase).
Full suite: 1910 passed, 37 skipped, 1 xfailed; scenario verdicts equal the `HEAD` worktree's (report restored).

**Defects found and fixed:** none.

**Known limitations / deferred:** see the stated limit above. No real-container test of Steps 1–2 has been added:
`tests/test_satra_project_image_docker.py` is named test-by-test in `.github/workflows/satra-ci.yml`, which this
change does not edit; the existing real gate tests there exercise the new command in CI.

**Tool disclosure (Ch 8.7):** Claude Code wrote the documents and the test; Maryam to review the wording of the limit.

**Review:** no independent review pass run for this step.

**Supervisor Q&A prep**
- *Is the bypass fixed?* The file-based bypasses are (tests in Steps 1–2). A head whose code attacks the pytest process
  can still lie; that is stated, tested as a strict xfail, and listed as a limit of SATRA ACCEPT.
- *What would fix it fully?* Separating the code under test from the test harness process; deferred.

## Step 5 — Real-container test of the trusted-run isolation (2026-11-08)

**Ch 6 Implementation**
- `tests/test_satra_project_image_docker.py::test_real_container_trusted_run_resists_head_harness_attacks`: real
  Docker, real per-project image, no host mapping (subprocess calls are only recorded, then passed to the engine).
  1. Gate on a head whose `app/security.py` (`PROBE_HEAD`) on import tries to create `/trusted/planted.txt`, overwrite
     `/trusted/asent_assurance/test_contract.py`, and append to the plugin file found in `sys.modules`; `can_access`
     returns a report string (truthy, so the check is broken) that appears in the real JUnit failure message.
     Expected: REJECT; report `plugin=/asent/asent_satra_trusted_run.py`, all three writes `EROFS`.
  2. From the recorded command: `/asent:ro`, `/trusted:ro`, `/work:rw`; the host folders of `/asent`, `/trusted`,
     `/results` are not inside the head copy; `PYTHONPATH=/asent`, `-p asent_satra_trusted_run`.
  3. Gate on a head that writes a passing `/work/results.xml` at exit (`WRITE_WORK_RESULTS`): REJECT, denied test FAIL.
  4. Root conftest forcing passes, head `pytest.py`, `sitecustomize.py`, `pyproject.toml` addopts, each on a broken
     head: gate INCONCLUSIVE ("test-harness tampering suspected"), and the same head run directly as a trusted run in
     the real container: exit 1, `test_other_user_denied` FAIL.
- `.github/workflows/satra-ci.yml`: the test added to the "ran without skips" required list.

**Where the plugin lives in the container:** `/asent/asent_satra_trusted_run.py`. `run_pytest` copies
`backend/satra/trusted_run_plugin.py` to `<tmp>/asent/` (a sibling of the head copy `<tmp>/project`, never inside it)
and mounts it `-v <tmp>/asent:/asent:ro`; `PYTHONPATH=/asent` and `-p asent_satra_trusted_run` load it.

**Design decisions**
- One test function, not parametrized: the CI step matches JUnit names exactly, and `[param]` ids would not match.
- Tripwire-caught attacks are also run directly, because the gate never executes them; otherwise the container
  isolation would be untested for those files.
- The read-only check is observed from inside the container by the head's own code (errno names), not inferred
  from the command line.

**Requirements covered:** FR-07 in CI — the isolation of Steps 1–2 is checked in a real container, and the job fails if
the test is skipped or missing.

**Ch 7 Test cases**

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_real_container_trusted_run_resists_head_harness_attacks | real-container isolation | 6 attacks on a broken head | REJECT ×2, INCONCLUSIVE ×4, direct runs FAIL ×4; `/asent`, `/trusted` writes EROFS; plugin at `/asent`, ro, outside `/work` | skipped locally (no Docker); must run in CI |
| test_satra_ci_fails_when_any_docker_backed_test_is_missing_or_skipped | CI list complete | satra-ci.yml | new test listed | failed before the workflow edit; pass after |

The probe and report parsing were dry-run once through the host harness (throwaway test, not committed): REJECT, report
parsed, mounts as above; on the host the writes do not fail (the harness does not enforce `:ro`), as expected.

Full suite: 1910 passed, 38 skipped (the new Docker test is the 38th), 1 xfailed; `reports/scenario-validation.json` restored
(no runtime code changed in this step).

**Defects found and fixed:** none.

**Known limitations / deferred:** the new test has not run on this machine; its first run is CI.

**Tool disclosure (Ch 8.7):** Claude Code wrote the test, the workflow line and this section; Maryam to review.

**Review:** no independent review pass run for this step.

**Supervisor Q&A prep**
- *How do you know /trusted is really read-only?* Head code inside the container tries to write there and gets EROFS; the CI job fails if that test is skipped.

## Step 6 — Review fix: native modules are tampering (2026-11-08)

Independent review finding: a head could add `app/security.cpython-312-x86_64-linux-gnu.so` beside a broken
`app/security.py`. Python's import system tries extension modules before source files in the same folder, so the
`.so` would be imported instead of the `.py` that the diff shows; the tripwire did not flag it (only `pytest.so`-style
names were caught).

**Ch 6 Implementation**
- `backend/satra/harness_guard.py`: `NATIVE_SUFFIXES` = lower-cased `importlib.machinery.EXTENSION_SUFFIXES` ∪
  `{.so, .pyd, .dylib}`. In `suspicious`, every added or changed head file whose lower-cased path ends with one of them
  is a finding `{"why": "native module <path>", "label": "native module <path>"}`, before any other rule. Every finding
  now has a `label` (the path for all other kinds).
- `backend/satra/gate_mode.py`: the reason lists labels: `test-harness tampering suspected: native module <path>`
  (other findings unchanged: the path).
- `tests/test_satra_project_image_docker.py::test_real_container_trusted_run_resists_head_harness_attacks`: part 4,
  the review's attack in a real container (gate INCONCLUSIVE with that reason; direct run never passes and its error
  names the `.so`, showing the container's CPython 3.12 does load it instead of `security.py`).

**Design decisions**
- `.so`/`.pyd`/`.dylib` added to the interpreter's own list: ASENT's host Python (3.14 here) and the container's (3.12)
  have different suffixes; every CPython suffix ends in one of these three, so the union covers both.
- Case-insensitive: Windows and macOS file systems may import `X.PYD`/`X.SO`.
- Unchanged native modules from the base are not flagged (added/changed rule, as for every other finding).

**Requirements covered:** FR-02 — a head-supplied native module can never reach ACCEPT; acceptance: the review's attack
gives INCONCLUSIVE with "native module <path>".

**Ch 7 Test cases** (`tests/test_satra_harness_guard.py` unless noted)

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_native_modules_added_by_the_head_are_flagged | suffixes, folders, case | 7 paths (cpython-312 .so, abi3.so, `.SO`, cp312 .pyd, `.PYD`, darwin .so, .dylib) | one native finding each | pass ×7 |
| test_a_changed_native_module_is_flagged | changed | base v1 → head v2 | flagged | pass |
| test_an_unchanged_native_module_from_the_base_is_not_flagged | no false positive | same bytes in base and head | nothing | pass |
| test_every_extension_suffix_of_the_interpreter_is_covered | EXTENSION_SUFFIXES | each suffix, alternate upper case | all flagged | pass |
| test_native_module_beside_a_broken_module_makes_the_gate_inconclusive | review's attack | broken security.py + security.cpython-312-x86_64-linux-gnu.so | INCONCLUSIVE, exact reason, no run | pass |
| test_unchanged_native_module_from_the_base_keeps_the_normal_verdict | gate, no false REVIEW | base and head share a .so | ACCEPT | pass |
| test_real_container_trusted_run_resists_head_harness_attacks (part 4) | real container | same attack | INCONCLUSIVE; direct run not a pass, error names the .so | skipped locally (no Docker); CI |

Before the fix 10 of these failed (the review's gate attack was not INCONCLUSIVE); after: 142 passed, 1 xfailed in the
three SATRA gate test files.

**Defects found and fixed:** the review finding above.

**Known limitations / deferred:** a native module the base already has can still be loaded by code under test (it is
base-approved code). Native code is in-process code: the stated limit of Step 4 applies.

**Tool disclosure (Ch 8.7):** Claude Code wrote the change, tests and this section; Maryam to review.

**Review:** independent review reported 2 problems (this and Step 7); both fixed, tests first.

**Supervisor Q&A prep**
- *Why would a .so beat security.py?* `FileFinder` tries extension loaders before source loaders for the same module name.

## Step 7 — Review fix: test-named files are checked for _pytest and sys.modules (2026-11-08)

Independent review finding: test-named files were exempt from all code checks, but a file under a `tests/` folder is
not inert: code under test can import it (the review's `app/tests/shim.py`), so it runs in the trusted process. A
shim there could write `sys.modules` or import `_pytest` without a finding. The Step 3 design note said the head's
tests "never run in the trusted process"; that was wrong and is corrected above.

**Ch 6 Implementation** (`backend/satra/harness_guard.py`)
- `_why`: every `.py` file goes to `_code(path, test_file=_is_test(parts))` (before: non-test files only).
- `_imports_harness(module, test_file)`: `_pytest` always counts; `pytest` itself counts only outside test files.
  Used for `import`, `from … import` and literal `__import__`/`import_module` calls.
- `from sys import modules` and every `sys.modules` write are checked regardless of the file's name.
- Reasons now read "code imports …" / "code writes sys.modules" (no longer "non-test code").
- Docs: Step 3 implementation bullet and design note, `docs/satra/threat-model.md`, `docs/asent-gate.md` corrected.

**Design decisions**
- Keep the `import pytest` exemption: nearly every test file has it, and flagging it would send every PR with tests to
  review. `pytest`'s public API cannot rewrite reports by itself; the `_pytest` internals and `sys.modules` can.
- No exemption by folder or name for the other checks: whether a file can be imported depends on the code under
  test, which the head controls.
- Cost: a head test that legitimately imports `_pytest` (e.g. `from _pytest.monkeypatch import MonkeyPatch`) now goes
  to review.

**Requirements covered:** FR-02 — acceptance: the review's `app/tests/shim.py` gives INCONCLUSIVE; test files that
only import `pytest` still get a normal verdict.

**Ch 7 Test cases** (`tests/test_satra_harness_guard.py`)

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_test_named_files_are_still_checked_for_pytest_internals_and_sys_modules | no name exemption | app/tests/shim.py (sys.modules write; _pytest import), tests/test_app.py `import _pytest.reports`, test_root.py `from sys import modules`, app/sec_test.py `del s.modules[…]`, test/helpers.py `import_module('_pytest.runner')` | each flagged | pass ×6 |
| test_review_shim_under_a_tests_folder_makes_the_gate_inconclusive | review's case, gate | broken head + app/tests/shim.py writing sys.modules | INCONCLUSIVE, `…: app/tests/shim.py`, no run | pass |
| test_ordinary_changes_are_not_flagged["test files import pytest"] | exemption kept | `import pytest`, `from pytest import fixture`, `import pytest.mark`, `__import__('pytest')` in test files | nothing | pass |
| test_project_tests_that_import_pytest_still_get_a_verdict | gate, unchanged | head test importing pytest | ACCEPT | pass |

Changed existing case: `NOT_FLAGGED["test files import pytest"]` held `app/sec_test.py: import _pytest`, which asserted
the defect; it now holds `import pytest.mark`, and the `_pytest` form is a flagged case above.
Before the fix the 7 new cases failed; after: 149 passed, 1 xfailed in the three SATRA gate test files.
Full suite: 1929 passed, 38 skipped, 1 xfailed; `reports/scenario-validation.json` restored. (Step 6 full suite: 1922 passed, 38 skipped, 1 xfailed.)

**Defects found and fixed:** the review finding above, and the wrong design sentence in Step 3.

**Known limitations / deferred:** indirect forms remain unseen (Step 3 limits); unchanged base test files are not scanned.

**Tool disclosure (Ch 8.7):** Claude Code wrote the change, tests and this section; Maryam to review.

**Review:** independent review reported 2 problems (Step 6 and this); both fixed, tests first.

**Supervisor Q&A prep**
- *Why still allow `import pytest` in tests?* It is the normal test-file import; the dangerous parts (`_pytest`, `sys.modules`) are checked everywhere.

## Step 8 — Second review: test-module shims, shadowing native modules, pythonpath files (2026-11-08)

Second independent review, three findings: (1) non-test code could import a shim under `tests/` that uses pytest's
public API (`from pytest import TestReport`), allowed there; (2) a head change to a `.py` whose folder already has a
native module of the same name is never what runs (Python imports the `.so`); (3) a plain file — e.g. a zip, which is
importable from `sys.path` — at a base-ini `pythonpath` entry, or that directory deleted, changes where the trusted
run imports the head from.

**Ch 6 Implementation** (`backend/satra/harness_guard.py`, `backend/satra/gate_mode.py`)
- `_test_module(dotted)`: a part equal to `tests`/`test`, or starting `test_`, or ending `_test`. In `_code`, for
  non-test files only: `import x`, `from x import y` (module and each imported name, relative imports included, e.g.
  `from .tests import shim`, `from . import tests`), and literal `__import__`/`import_module` → "non-test code imports
  test module …".
- `suspicious`: builds `natives` {(folder, lower-case module name) → native path} from base ∪ head; a changed `.py`
  with the same key → `why "shadowed by native module <so>"`, label `<py> (shadowed by native module <so>)`.
- `suspicious(base, head, pytest_ini=None)` + `_pythonpath(ini)`: `[pytest] pythonpath` split with `shlex` (as pytest
  does), normalised, keeping only entries the trusted-run plugin maps into the head (not `.`, absolute or `..`). For each:
  an added/changed head file at exactly that path → "plain file where the base pytest.ini maps pythonpath entry …";
  base files under `entry/` but none in the head → finding `entry/`, "deletes the directory …".
- `gate_mode.py`: passes the base config's `pytest_ini` to `suspicious`.
- `docs/satra/threat-model.md`: new "In short" section (isolation = control; tripwire = best-effort heuristic; in-process
  forging = known limit; planned fix = app outside the test process, future work); threats table extended.

**Design decisions**
- Imported names are checked as well as the module (`from app import helpers_test`), because `from pkg import mod`
  imports a submodule.
- Shadowing uses base ∪ head: the review's case is a base `.so` the head did not touch, which the native-module rule
  (added/changed only) cannot see.
- The pythonpath rules read the same ini the trusted run uses (frozen base `.asent/`), not the head's.
- Unreadable base ini → no pythonpath findings; the base trusted run then fails on its own (INCONCLUSIVE).

**Requirements covered:** FR-02 — acceptance: the three review cases give INCONCLUSIVE before any test runs.

**Ch 7 Test cases** (`tests/test_satra_harness_guard.py`)

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_non_test_code_importing_a_test_module_is_flagged | rule 1 | 11 forms (absolute, relative `.tests`, `. import tests`, `..test`, `test_*`, `*_test`, import_module, `__import__`) | app/util.py flagged | pass ×11 |
| test_test_files_may_import_other_test_modules | no false positive | 3 test-file imports | nothing | pass ×3 |
| test_names_that_only_contain_test_are_not_test_modules | no false positive | testing, latest, contest_rules, attest, testsuite | nothing | pass ×4 |
| test_review_shim_with_test_report_makes_the_gate_inconclusive | review case 1 | app/tests/shim.py `from pytest import TestReport` + broken app/security.py importing it | INCONCLUSIVE `…: app/security.py`, no run | pass |
| test_changed_py_next_to_a_base_native_module_is_flagged | review case 2 | base .py + .so, head changes .py | .py flagged with the .so named | pass |
| test_any_native_suffix_of_the_same_module_name_shadows | suffixes, case, `__init__` | abi3.so, .pyd, `.DYLIB`, `__init__` .so | flagged ×4 | pass |
| test_head_added_native_module_flags_the_changed_py_too | both flagged | head adds .so, breaks .py | 2 findings | pass |
| test_native_modules_do_not_flag_other_modules | no false positive | other module, other folder, non-.py | nothing ×3 | pass |
| test_base_native_module_beside_a_changed_py_makes_the_gate_inconclusive | review case 2, gate | base .so, head breaks .py | INCONCLUSIVE, no run | pass |
| test_zip_file_named_like_a_pythonpath_entry_is_flagged | review case 3 | `pythonpath = src`, head src = real zip | `src` + `src/` | pass |
| test_plain_file_at_a_nested_pythonpath_entry_is_flagged | nested entry | `lib pkgs/src`, file pkgs/src | pkgs/src only | pass |
| test_deleting_a_pythonpath_directory_is_flagged | deletion | src/ removed | `src/` | pass |
| test_pythonpath_rules_ignore_entries_outside_the_head | not mapped | `.`, none, `../outside /abs` | nothing ×3 | pass |
| test_editing_files_inside_a_pythonpath_directory_is_not_flagged | no false positive | change inside src/ | nothing | pass |
| test_zip_named_src_makes_the_gate_inconclusive | review case 3, gate | as above | INCONCLUSIVE `…: src, src/`, no run | pass |

Changed existing assertions: `test_native_module_beside_a_broken_module_makes_the_gate_inconclusive` and part 4 of the
real-container test now accept that the reason continues after `native module <so>` (the shadowed `.py` is listed
second); the first test also checks both paths. Before the change the three review gate cases failed (INCONCLUSIVE
only from incomplete execution, REJECT, and "do not detect the counterfactual"); after: 199 passed, 7 skipped, 1 xfailed
in the five SATRA gate/image test files. Full suite: 1966 passed, 38 skipped, 1 xfailed; `reports/scenario-validation.json`
restored.

**Defects found and fixed:** the three review findings above. Found while testing, **not fixed (out of scope)**:
`backend/orchestrator/workspace_manager.py::create` leaves the base's emptied folders in the candidate worktree, so a
head that turns a directory into a file (`src/` → `src`) makes `create_gate_run` raise `IsADirectoryError`.
`backend/gate/runner.py` turns that into REVIEW (fails closed), but SATRA never sees such a head in a real gate run.
The gate test therefore builds the candidate workspace's shape itself.

**Known limitations / deferred:** `django.test`-style framework modules imported by app code are flagged too (review);
a test-named shim the base already has is not re-checked; the tripwire remains a heuristic (threat model, "In short").

**Tool disclosure (Ch 8.7):** Claude Code wrote the change, tests and docs; Maryam to review.

**Review:** second independent review reported 3 problems; all fixed, tests first.

**Supervisor Q&A prep**
- *Why can a zip named `src` matter?* `sys.path` entries may be zip files; the plugin appends `/work/src`, so a zip there would be imported.
- *Is the tripwire the security control?* No: the isolation is; the tripwire only sends suspicious heads to a human.

## Step 9 — Base trusted data next to the suite: SATRA.trusted_data (2026-11-08)

Gate run on `maryamfatimaaaaa/asent-target-invoicehub` (a `.gitignore`-only PR, base `57ae3dc`): SATRA
INCONCLUSIVE. The image was READY (16 wheels). The trusted baseline had 0 passed, 1 failed and 14 errors, all
`FileNotFoundError: /trusted/fixtures/invoice.pdf`. The trusted conftest uses
`Path(__file__).resolve().parents[1] / "fixtures"`. Before Step 1 that resolved to `/work/fixtures`; since Step 1
it resolves to `/trusted/fixtures`, which nothing created. The cause is Step 1's layout, not the per-project
image, `-P -s`, rootdir/confcutdir, `sys.path`, the results folder or the harness guard.
Interface written down in [trusted-suite.md](trusted-suite.md).

**Ch 6 Implementation**
- `backend/project_config/schema.py::SatraModule.trusted_data: list[ProjectPath]` (default `[]`);
  `docs/asent-config.schema.json` regenerated.
- `backend/satra/trusted_data.py::collect(base_dir, paths)` → `({path: bytes}, None)` or `(None, reason)`.
  It walks each declared base path without following links and accepts regular files and folders only. It refuses a
  missing path, an empty folder, a link anywhere on the way or inside, special files, a first part `asent_assurance` or
  `pytest.ini`, code or native suffixes (`.py`, `.pyc`, `.pyo`, `.pyw`, `.pyi`, `.pth`, `.so`, `.pyd`, `.dylib`, `.dll`,
  `EXTENSION_SUFFIXES`) and pytest/Python settings names, and more than `MAX_FILES` = 1000 files or
  `MAX_BYTES` = 20 MiB in total. Each file is read once (`O_NOFOLLOW`, `fstat` regular). `summary()` gives the path,
  size and SHA-256 for evidence.
- `backend/satra/gate_mode.py::analyze_configured`: right after the harness guard, `collect(context.baseline, …)`.
  A problem gives INCONCLUSIVE `Trusted data refused: <reason>` before the engine check, image build or any run;
  otherwise `details["trusted_data"]`, and the same bytes are passed to every trusted run (base, head, mutant).
- `backend/satra/pytest_runner.py::_trusted_layout(…, trusted_data)` writes each file to `/trusted/<path>`. It
  refuses (unavailable, fail closed) a reserved, `..` or absolute path from any other caller.
- `demo_project/InvoiceHub/.asent/config.json`: `"trusted_data": ["fixtures"]`. The demo conftest is unchanged
  because it is pinned byte-identical to `backend/satra/trusted_fixtures.py`.

**Design decisions**
- Data from the **base**: test inputs are part of the oracle. Before Step 1 they came from the head copy, so
  this is stronger than the pre-regression behaviour. Alternatives rejected: the suite back in `/work`
  (reopens the Step 1 attacks); the head's `fixtures/` (head controls oracle inputs); mirroring the whole base
  minus code (implicit, and one missed `.py` would put base code ahead of the head on `sys.path`); trusted tests
  reading `ASENT_SATRA_HEAD` (couples tests to ASENT, uses head data).
- Explicit list, no default: `parents[1]` can name any project file, so guessing which ones a suite needs would
  be magic. An undeclared file still fails closed, as today.
- Code and settings refused: pytest puts `/trusted` and `/trusted/asent_assurance` on `sys.path` before the head
  (seen with `pythonpath = .`). A data folder there is only an empty namespace package, and a regular head package
  of the same name still wins (test below).
- Read into memory once (≤ 20 MiB): the bytes checked are the bytes mounted, with no second read from disk.
- Checked before the image build: a configuration problem costs no build.

**Requirements covered:** FR-02 (trusted inputs come only from the base): acceptance is that a head edit of
`fixtures/` leaves the trusted runs' bytes at the base's. FR-07 (isolation kept): `/trusted` is read-only and
contains no head file. NFR-03 (fail closed): every refusal and the cap give INCONCLUSIVE with the reason and no run.

**Ch 7 Test cases** (`tests/test_satra_harness_isolation.py`)

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_declared_base_data_is_mounted_next_to_the_trusted_suite | layout | suite reads `parents[1]/fixtures/token.txt`, declared | ACCEPT; `/trusted` = suite, ini, `fixtures/token.txt` in all 3 runs, `:ro`; evidence sha | pass |
| test_trusted_data_comes_from_the_base_even_when_the_head_changes_it | base-only | head edits the token | trusted runs see base bytes; `/work` keeps head bytes; ACCEPT | pass |
| test_undeclared_data_next_to_the_suite_is_missing_and_the_gate_is_inconclusive | the InvoiceHub failure | not declared | INCONCLUSIVE, all tests FileNotFoundError | pass |
| test_refused_trusted_data_makes_the_gate_inconclusive_before_any_build_or_run | refusals | missing, `asent_assurance`, `pytest.ini`, `.py`, `conftest.py`, `pyproject.toml`, native, `.pth` | `Trusted data refused: …`, no run, no build ×8 | pass |
| test_collect_reads_exact_bytes_of_files_and_folders_once | reader | binary + CRLF bytes, overlap, single file, `[]` | exact bytes, one entry each | pass |
| test_collect_accepts_regular_files_only | links/special | link in folder, link declared, linked subfolder, link on the way, FIFO in folder, FIFO declared, empty folder | refused ×7 | pass |
| test_collect_file_count_cap | cap | 3 then 4 files, cap 3 | accepted at cap, refused over | pass |
| test_collect_total_size_cap | cap | 10 then 11 bytes, cap 10 | accepted at cap, refused over | pass |
| test_default_caps_are_1000_files_and_20_mib | caps stated | — | 1000 / 20 MiB | pass |
| test_a_file_over_the_size_cap_is_refused_in_a_gate_run | cap, gate | 11 bytes, cap 4 | INCONCLUSIVE, no run | pass |
| test_run_pytest_refuses_a_data_path_that_would_replace_the_suite | defence in depth | `asent_assurance/…`, `pytest.ini`, `../outside.txt` | unavailable ×3, no run | pass |
| test_config_refuses_trusted_data_paths_outside_the_project | schema | `../fixtures`, `/etc`, `.asent/satra`, backslash, `.git/config` | ValueError ×5; default `[]` | pass |
| test_trusted_data_folder_inside_a_head_package_does_not_shadow_it | namespace | declared `app/assets` | ACCEPT; `app.security` from head; mutant killed | pass |

Without the `gate_mode.py`/`pytest_runner.py` change (stashed), 13 of the gate-level tests fail. The undeclared-data
test passes both ways because it records the failure behaviour. With the change, 309 passed and 1 xfailed in the five
SATRA config/isolation/guard and config-loader files. Full suite: 2072 passed, 38 skipped, 1 xfailed (the one failure on the first run, `test_wheel_holds_nothing_else`, was the new module being untracked; it passes once staged). Baseline before: 2042 passed, 38 skipped, 1 xfailed.

**Defects found and fixed:** a `ValueError` from `_trusted_layout` was outside `run_pytest`'s `try`, so it would have
crashed the analyzer instead of failing closed. Now it returns an unavailable result (found while writing the test).

**Known limitations / deferred:** a CRLF→LF change made by git to a data file is outside SATRA. The target repo
committed `fixtures/invoice.pdf` without `*.pdf binary` and `core.autocrlf=input`, so its blob is 687 bytes and not
the 749-byte file. `docs/asent-config.md`'s field table and `asent init`'s starter config do not list `trusted_data`
yet (outside this branch's approved scope).

**Tool disclosure (Ch 8.7):** Claude Code diagnosed the failure from the CI report, wrote the code, tests and docs;
Maryam to review. Host harness only (no Docker on this machine); the real-container test is in Step 10.

**Review:** no independent review pass run for this step.

**Supervisor Q&A prep**
- *Doesn't a data folder in /trusted put base files ahead of the head?* Only data; code and settings are refused,
  and a regular head package beats a namespace folder of the same name.
- *Why not take fixtures from the head, as before?* The fixture is an input to the oracle; a PR could change it.

## Step 10 — The real InvoiceHub trusted suite through gate mode (2026-11-08)

**Ch 6 Implementation**
- `tests/test_satra_data/invoicehub_gate/`: byte copies from asent-target-invoicehub at base `57ae3dc`
  (`git archive … .asent dependencies.lock.json requirements.txt`). The only edit is `"trusted_data": ["fixtures"]`
  in `.asent/config.json`. Provenance: `tests/test_satra_data/README.md`.
- `tests/test_satra_config.py::invoicehub(root, extra, trusted_data)` builds the target's base as demo
  `app/ tests/ fixtures/ …` (byte-identical at `57ae3dc`, checked with `cmp`) plus the overlay.
  `invoicehub_gate(tmp_path, head_extra, trusted_data)` runs gate mode for a head that only adds `.gitignore`,
  which is the PR shape.
- `tests/test_satra_project_image_docker.py::test_real_gate_run_of_the_invoicehub_trusted_suite_passes_on_its_base`:
  the same run in a real container with the real image build. It is added to the no-skip list in
  `.github/workflows/satra-ci.yml`.

**Design decisions**
- Overlay instead of a full copy: the target's app, tests and fixtures are already in `demo_project/InvoiceHub`.
  Only what differs (the 15-test suite, the 16-wheel lock and the policy) is stored again.
- Demo `fixtures/invoice.pdf` (749 bytes) rather than the target's committed blob (687 bytes, CRLF stripped by git;
  Step 9 limitation): the test checks the gate's mechanics with the real fixture.
- A host-harness twin so the regression is caught on every machine, not only in the Docker CI job.

**Requirements covered:** FR-07/FR-02: acceptance is that the real suite passes 15/15 on base and head through gate
mode and kills the counterfactual; NFR-03: acceptance is that the undeclared config still gives INCONCLUSIVE.

**Ch 7 Test cases**

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_invoicehub_trusted_suite_passes_through_gate_mode_on_the_host_harness | real suite, host | target base + `.gitignore` head | 15/0/0 base and head, mutant killed, ACCEPT, pdf 749 B sha `ad55c633…`, 16 packages | pass |
| test_invoicehub_target_config_without_trusted_data_reproduces_the_ci_failure | the CI failure | config as committed | INCONCLUSIVE, 0/1/14, all FileNotFoundError `fixtures/invoice.pdf` | pass |
| test_invoicehub_head_replacing_the_fixture_does_not_change_the_trusted_runs | base-only data | head pdf = `not a pdf` | trusted head 15/0/0; project tests exit 1 → REJECT | pass |
| test_real_gate_run_of_the_invoicehub_trusted_suite_passes_on_its_base | real container | as the first row, real image | 15/0/0, ACCEPT, all runs `docker` | skipped here (no Docker); runs in CI |

With `gate_mode.py`/`pytest_runner.py` from before Step 9, the first and third tests fail with `(0, 1, 14) == (15, 0, 0)`.
Full suite: 2075 passed, 39 skipped (the new Docker test), 1 xfailed.

**Defects found and fixed:** none in this step.

**Known limitations / deferred:** the Docker test has not run on this machine; its first real run is the CI job.

**Tool disclosure (Ch 8.7):** Claude Code wrote the overlay, tests and docs; Maryam to review.

**Review:** no independent review pass run for this step.

**Supervisor Q&A prep**
- *How do you know the test reproduces the real failure?* Without `trusted_data` it gives the CI report's numbers
  exactly: 0 passed, 1 failed, 14 errors, the same FileNotFoundError.
- *Why does a broken fixture in the head give REJECT, not ACCEPT?* The project's own tests use the head's file
  and fail; the trusted tests do not, because they read the base's copy.

## Step 11 — The report says which command ran and why the base did not pass (2026-11-08)

The asent-target-invoicehub report did not contain the docker command, and its reason was the generic "Trusted tests do
not pass on the base commit, or execution is unavailable". Finding the FileNotFoundError meant reading JUnit messages.

**Ch 6 Implementation**
- `backend/satra/pytest_runner.py::run_pytest`: each completed run's result has `command`, the exact argument list
  given to `subprocess.run` (engine command with host temp paths, or the host built-in command). It is evidence in
  `details.executions.<run>.command`. `gate_mode.execute` leaves it out of the `satra.test_result` event.
- `backend/satra/gate_mode.py::describe(label, result)`: `"<label> unavailable: <reason>"`, or
  `"<label>: P passed, F failed, E errors; first: <test>: <error line>"`, or `…; pytest exit code N` when nothing
  failed. `_error_line` is the first line of the last block of pytest `E ` lines (the final exception, also after a
  chained traceback), else the last non-empty line, at most 300 characters.
- The base-not-passing reason is the old text plus `(describe("trusted baseline", baseline))`. The prefix is kept,
  so existing matches on it still hold.

**Design decisions**
- Command in evidence, not in events: the event chain stays the same size; the details record is the report.
- First line of the last `E` block rather than the last `E` line: pytest's last lines are often explanation
  (`+  where …`), and an earlier block belongs to an exception that was handled and re-raised.
- Only the baseline reason is extended: it is the one that sends a reader looking for the cause. The head and
  ordinary-test reasons already come with a failing-test list or a status.

**Requirements covered:** NFR-02 (explainable evidence): acceptance is that the InvoiceHub report's reason names
`0 passed, 1 failed, 14 errors` and the FileNotFoundError, and each execution carries its command.

**Ch 7 Test cases** (`tests/test_satra_config.py`)

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_invoicehub_target_config_without_trusted_data_reproduces_the_ci_failure (extended) | reason | config as committed | reason has the counts, `first: test_archive_is_admin_only_and_keeps_ownership: FileNotFoundError …invoice.pdf'` | pass |
| test_every_execution_records_its_exact_container_command | command | secure gate | each `command` = the recorded engine command; `docker run --rm`, `--network none`; not in events | pass |
| test_unavailable_base_run_is_named_in_the_reason | unavailable | base exits before results | reason ends `(trusted baseline unavailable: results file missing)` | pass |
| test_describe_summarises_a_run_in_one_line | formatter | unavailable, no reason, exit 5, assert, chained, no `E` line | one line each ×6 | pass |
| test_describe_caps_the_error_line_at_300_characters | cap | 1000-character error | 300 kept | pass |

All 10 fail against Step 10's code. Full suite: 2084 passed, 39 skipped, 1 xfailed.

**Defects found and fixed:** the first version took the last `E` line, which gave `+  where 0 = f()` for an
assertion. Changed to the first line of the last `E` block before commit.

**Known limitations / deferred:** the command shows host temp paths, which are gone after the run; it says what ran,
not where to find it afterwards.

**Tool disclosure (Ch 8.7):** Claude Code wrote the change, tests and docs; Maryam to review.

**Review:** no independent review pass run for this step.

**Supervisor Q&A prep**
- *Is the command in the report a leak?* It holds fixed flags, temp paths and the image tag; no secrets or environment values from the host.

## Step 12 — test_changes listed unchanged files (2026-11-08)

The asent-target-invoicehub report (a `.gitignore`-only PR) listed `tests/conftest.py`, `tests/test_archive.py`,
`tests/test_functional.py` and `tests/test_security.py` under `test_changes` as `"modified"` with empty diffs.
Reproduced after Step 9 on the same base/head: the files are byte-identical, mode 0644 on both sides, with no CR bytes.
So the cause is neither line endings nor file mode. `backend/satra/diff_localizer.py::localize(baseline, candidate)`
built its change set from **every** candidate `.py` file and called one `"modified"` whenever it existed in the base.
It attached no per-file diff. It is evidence only: no verdict reads `test_changes` (gate mode and the demo
analyzer store it; the CLI uses `localize_change_set` with a real git change set).

**Ch 6 Implementation**
- `localize`: a `.py` file is listed only when it is new (`added`) or its text differs (`modified`). It is read as
  Python reads source (universal newlines), and each entry carries its own unified diff. Paths are checked for
  `__pycache__`/`.git` relative to the candidate root (before, the absolute path was checked). A base path that is
  a folder is treated as absent (`is_file`).

**Design decisions**
- Text comparison rather than bytes: a CRLF→LF-only edit is not a change for localisation, and it would give
  an empty diff, the same symptom.
- Deleted `.py` files are still not listed (unchanged behaviour). Listing them would add `function deleted` regions
  for every gate run with deletions, which is a separate change. Deferred, noted below.
- Side effect: an unchanged file with a syntax error no longer produces a `syntax_error` region on every run.
  Only changed files are localised, which is what the regions claim to describe.

**Requirements covered:** NFR-02 (accurate evidence): acceptance is that a head changing no `.py` file gives
`test_changes == []`, and a changed test file is listed once with its diff.

**Ch 7 Test cases** (`tests/test_satra_localize.py`)

| Test ID | Purpose | Input | Expected | Result |
|---|---|---|---|---|
| test_localize_lists_no_unchanged_files | the InvoiceHub symptom | head adds `.gitignore`, edits README | no test changes, no regions, empty diff | pass |
| test_localize_lists_only_the_changed_test_file_with_its_own_diff | per-file diff | one test edited, one added | exactly those two, `modified`/`added`, own diffs | pass |
| test_localize_still_finds_a_changed_application_region | no regression | IDOR bypass in `app/main.py` | one `read_invoice` region, AUTHZ.IDOR.001 | pass |
| test_localize_treats_a_line_ending_only_change_as_unchanged | CRLF | base CRLF, head LF | not listed | pass |

All 4 fail before the change. Full suite: 2088 passed, 39 skipped, 1 xfailed.

**Defects found and fixed:** the bug above.

**Known limitations / deferred:** deleted `.py` files are not in `localize`'s change set (pre-existing); left for SATRA's owner.

**Tool disclosure (Ch 8.7):** Claude Code investigated, wrote the fix, tests and notes; Maryam to review.

**Review:** no independent review pass run for this step.

**Supervisor Q&A prep**
- *Did this bug change any verdict?* No. `test_changes` is only stored as evidence; the decision logic never reads it.

## Fix 4 — InvoiceHub separate-process execution (current implementation)

The original Steps 1–4 above remain historical for the legacy runner. Configured InvoiceHub gate runs now use
`backend/satra/isolated_runner.py`; they do not use the legacy in-process trusted path. The base commit must opt
in through its frozen `.asent/config.json` SATRA `service: {"kind":"invoicehub_fastapi"}` field. This adapter is
fixed by ASENT to `app.main:create_app(data_dir="/app-data", seed=True)`; no candidate shell or import expression
controls process launch. A missing/unknown InvoiceHub adapter is INCONCLUSIVE. Non-InvoiceHub configured projects
still use the earlier single-process runner and are labelled `LOWER_ASSURANCE`; that mode does not claim Fix 4's
separate-process guarantee. Standalone SATRA execution is unchanged.

Each trusted execution starts two containers from the immutable image ID recorded by the host:

- **Application:** only `/app` (candidate or base `app/`, read-only), `/asent-app` (the fixed ASENT service
  bootstrap, read-only), a per-execution bounded `/app-data` tmpfs, and a per-execution named UDS volume. No
  trusted tests, pytest config, `/results`, candidate tests, host workspace, or Docker socket is mounted.
- **Trusted runner:** `/trusted` (base trusted tests, pytest config and base trusted data, read-only), `/asent`
  (trusted protocol client/plugin, read-only), its private `/results` directory (the sole writable results mount),
  and the socket volume mounted read-only. It has no candidate source mount and no IP network.
- Both use `--network none`, `docker/satra-seccomp.json`, `--read-only`, no-new-privileges, CPU/memory/PID/tmpfs
  limits. The application bootstrap starts with only CHOWN/SETUID/SETGID/SETPCAP for socket ownership and UID
  transition, removes these from the bounding set, then verifies the candidate process has zero effective,
  permitted and bounding capabilities before importing `app.main`. The app runtime UID cannot traverse the
  root-owned socket directory; the trusted runner has only supplementary GID 20001 and a read-only volume mount.
  A runtime probe confirms access to `/trusted` and `/results` is denied and socket-path unlink is denied.

The UDS channel uses version 1 length-prefixed UTF-8 JSON (12 MiB frame cap, 8 MiB body cap, 32 KiB header cap,
5 second socket timeout). Each request carries gate run ID, application snapshot digest, role-specific execution ID,
monotonic sequence and random request ID. The app rejects stale/out-of-order/replayed request identities; the
runner validates exact response schema, those identities, status, headers and decoded body size. The protocol
supports only bounded HTTP requests and one fixed archive-fixture age operation; it does not expose paths, shell,
SQL text, or file read/write operations. The candidate controls application behavior and can return false or
malformed responses; responses are untrusted and transport/protocol errors make the run unavailable, not a mutant
kill or ACCEPT.

The pytest plugin writes a test-ID manifest into the runner-only results mount. The host independently inventories
the frozen InvoiceHub test functions using AST, compares expected IDs with the plugin manifest and JUnit test IDs,
checks the exit/result consistency, and binds accepted evidence to run/snapshot/role/contract/suite/launch-config
and immutable image IDs. Missing, duplicate, extra or mismatched IDs, unreadable results, pytest errors, timeout,
startup failure, or transport errors are INCONCLUSIVE. App and runner containers and the socket volume are removed
in `finally` paths; named role/run labels permit diagnosis if the Docker CLI itself is interrupted.

The configured project oracle is accepted only when the base file exists, passes the existing safe preflight, and
is byte-identical in the candidate. Only the base bytes are copied into the trusted runner. A changed or missing
configured oracle is INCONCLUSIVE; candidate-authored oracle code is never executed as trusted evidence. The
archive boundary test uses a narrow `fixture.age_invoice` RPC instead of opening SQLite in pytest.

This isolates trusted test results from candidate Python process state; it does not prove arbitrary application
code honest. Candidate code is the system under test and can deliberately return secure-looking behavior. SATRA's
coverage contract, independent counterfactual, and bounded trusted tests remain necessary. The real Docker attack tests pass locally. The former strict xfail is now a regular test that preserves and
reproduces the forgery on the explicitly lower-assurance legacy path; the InvoiceHub Docker attack test proves
that the supported separate-process path cannot write trusted results.
