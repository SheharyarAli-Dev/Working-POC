# ASENT — Final Evaluation Defence Guide & Evidence Inventory

**Project**: ASENT — Integrated Security Assurance for AI-Assisted Software Development (FYP ID: `F26-033-ASENT`, FAST-NUCES Islamabad)  
**Team & Module Ownership**:
- **Muhammad Ali Sajjad (23I-0110)** — **SABLE** (Terraform/IAM infrastructure security continuity)
- **Maryam Fatima (23I-3007)** — **CAVR** (Dependency & supply-chain security)
- **Syed Sheharyar Ali (23I-0097)** — **SATRA-RV** (Application-code security & trusted regression testing; repository owner)

> **Official evaluation schedule / rubric note**: The official final-evaluation date and final-specific GCR/department rubric are not present in this repository and remain unverified.

---

## 1. What ASENT Does and Why It Exists

AI coding assistants can introduce subtle security regressions across dependencies, application authorization logic, and infrastructure-as-code (IaC) during routine edits or refactors. ASENT acts as a local, fail-closed, evidence-driven assurance gate:

1. An AI-assisted worktree change is captured (via the Codex Stop hook `backend/integrations/codex_hook.py` or `asent gate` CLI).
2. Trusted configuration and rules are read from `.asent/` at the **base** commit (`backend/project_config/schema.py`, `backend/gate/runner.py`), preventing a candidate change from weakening its own policy.
3. Applicable modules (**CAVR**, **SATRA-RV**, **SABLE**) analyze the same base/candidate snapshots and persist SHA-256-checked evidence into SQLite WAL storage (`backend/db/storage.py`).
4. The shared gate (`backend/orchestrator/final_gate.py`) combines module verdicts into one overall decision:
   - **ACCEPT** (exit code `0`)
   - **BLOCK** (exit code `1`)
   - **REVIEW** (exit code `2`)
5. The same persisted run is exposed to the CLI (`asent-report.json`), React dashboard (`RunWorkflowModule.tsx`), and VS Code extension (`vscode-asent/src/backend.ts`).

---

## 2. Role of Each Module

| Module | Owner | Question Answered | Module Verdicts |
|---|---|---|---|
| **CAVR** | Maryam Fatima | Are introduced/changed dependencies safe and permitted? | `VERIFIED`, `REJECTED`, `UNRESOLVED` |
| **SATRA-RV** | Syed Sheharyar Ali | Do frozen trusted security tests still pass against the changed app? | `PASS`, `FAIL`, `INCONCLUSIVE` |
| **SABLE** | Muhammad Ali Sajjad | Does the Terraform/IAM refactor preserve baseline security obligations? | `PRESERVED`, `REGRESSED`, `UNKNOWN` |

---

## 3. Muhammad Ali's SABLE Contribution & Source-Code Flow

### Standalone UI / Evaluation Path
`frontend/src/components/SableModule.tsx` → `backend/sable/api.py` → `backend/sable/hcl_parser.py` → `backend/sable/correspondence.py` → `backend/sable/authorization.py` → evidence & proof tabs.

### Integrated Gate Path
`backend/gate/runner.py` → `backend/sable/analyzer.py` → `hcl_parser.py` / `correspondence.py` / `authorization.py` → `backend/integrations/tooling.py` (`resolve_terraform`, `optional_scan`).

### How Terraform/HCL Is Parsed and Analyzed
1. **HCL Parsing (`hcl_parser.py`)**: Uses pinned `python-hcl2==8.1.4` to normalize `.tf` / `.tf.json` files into modeled AWS S3 buckets, IAM roles, and IAM role policies, flagging unsupported constructs explicitly.
2. **Resource Correspondence (`correspondence.py`)**: Matches baseline S3/IAM resources to candidate successors across renames, `moved` blocks, splits, merges, and module moves using weighted structural/identity signals and confidence thresholds. Ambiguous or underdetermined matches stay `UNKNOWN`.
3. **Obligation Projection & Authorization (`authorization.py`, `policy_semantics.py`)**: Projects baseline obligations onto the matched successor and checks for privilege widening (e.g., `s3:*`, `Resource: *`), weakening, misbinding to a wrong bucket, or unresolved dynamic role bindings (`var.additional_role` → `UNKNOWN`).
4. **Optional Terraform CLI Validation (`backend/integrations/tooling.py`, `backend/sable/api.py`)**: `resolve_terraform()` locates `ASENT_TERRAFORM_BIN`, `PATH`, or `~/.local/bin/terraform` and runs `terraform init -backend=false -input=false` + `terraform validate` offline against a local plugin cache (`DATA/tf-plugin-cache`). Never runs `terraform apply` or accesses AWS.

---

## 4. How SATRA Protects Trusted Tests (Fix 1–5)

- **Fix 1 (`gate_mode.py`)**: Uncovered security-relevant changes fail closed to `INCONCLUSIVE` rather than silently becoming `ACCEPT`.
- **Fix 2 (`live_pipeline.py`)**: Post-repair acceptance requires re-running candidate, repeat, and counterfactual checks; missing/failing post-repair verification keeps the run unverified while preserving `pre_repair_evaluation`.
- **Fix 3 (`contract_runner.py`)**: Maps frozen contract rules (`AUTHZ.IDOR.001`) to trusted tests using explicit rule references and structural assertion checks.
- **Fix 4 & 4.1 (`isolated_runner.py`, `invoicehub_service.py`, `uds_protocol.py`)**:
  - Runs candidate app code in an isolated **application container** (read-only `/app`, `--network none`, `--read-only`, `--cap-drop ALL`, seccomp, no `/trusted` or `/results` mounts) and frozen tests in a separate **trusted-runner container** communicating over a per-run Unix-domain socket (`/run/asent/transport/app.sock`).
  - Verifies copied snapshot SHA-256 before launch, attests actual `docker inspect` runtime configuration (`_verify_effective_config`), captures `atexit` shutdown logs via `docker logs --follow` before `--rm` removal, and downgrades passing runs if cleanup or shutdown evidence is unconfirmed.
  - Unsupported projects remain explicitly `LOWER_ASSURANCE` with `process_isolation: NOT_PROVIDED`.
- **Fix 5 & Persistence (`backend/db/storage.py`, `backend/satra/api.py`, `SatraModule.tsx`)**:
  - Standalone SATRA runs, events, evidence, proofs, and audit logs persist in SQLite WAL (`asent.sqlite3`) across restarts/workers with SHA-256 integrity checks.
  - Simulated standalone scenarios are explicitly marked `"simulated": True` in evidence and proof payloads.

---

## 5. How the Unified Gate Combines Module Verdicts

`backend/orchestrator/final_gate.py` (`decide`):
- Any `REJECT` / `REJECTED` / `FAIL` / `REGRESSED` → overall **`BLOCK`** (exit `1`).
- Otherwise any `INCONCLUSIVE` / `UNRESOLVED` / `UNKNOWN` / `REVIEW` / config problem / head `.asent/` modification → overall **`REVIEW`** (exit `2`).
- Only when all applicable enabled modules pass with valid, non-stale, integrity-checked evidence → overall **`ACCEPT`** (exit `0`).

---

## 6. What ASENT Cannot Currently Guarantee (Honest Limitations)

- **SABLE**: Bounded to modeled Terraform/HCL S3 and IAM constructs; no live AWS validation, no `terraform apply`, no universal HCL coverage. Research cases not yet independently reviewed remain unreviewed; comparator `B4` shares SABLE correspondence/authorization code and is an internal comparator.
- **SATRA**: InvoiceHub must configure `modules.SATRA.service = {"kind": "invoicehub_fastapi"}` in the `.asent/config.json` frozen at the gate base; a head-only change does not activate it. This is currently the only isolated-service adapter. Flask and other unsupported frameworks remain `LOWER_ASSURANCE` / `NOT_PROVIDED` on the legacy single-process path. See [SATRA adapter configuration](asent-config.md#satra-isolated-service-adapter).
- **GUI / External Tools**: Automated browser visual inspection (`browser` subagent hit quota 429; `playwright` not installed) and Linux GUI VS Code Extension Development Host (`xvfb-run` absent) were not executed interactively in WSL; VS Code extension was verified with 161 unit + `ASENT_REAL` CLI tests, and the live dashboard HTTP API was verified directly against `uvicorn`.

---

## 7. Final Evidence Inventory (Verified in Current Session)

- **Repository / Branch**: `https://github.com/SheharyarAli-Dev/Working-POC.git`, local `master` & `origin/satra-sable-integration`
- **Terraform CLI**: `Terraform v1.17.3` (`linux_amd64`, SHA-256 verified) at `/home/muhammad_ali_sajjad/.local/bin/terraform`
- **Live Server Run IDs (`uvicorn 127.0.0.1:8765`)**:
  - Integrated `ACCEPT`: `a89fe3bc0bfe` (`sable_preserved` → `SABLE=PRESERVED, CAVR=VERIFIED, SATRA=ACCEPT`)
  - Integrated `REVIEW`: `a0cadeef4363` (`sable_unknown` → `SABLE=UNKNOWN, CAVR=VERIFIED, SATRA=ACCEPT`)
  - Integrated `BLOCK`: `7c5590678dc5` (`sable_regressed` → `SABLE=REGRESSED, CAVR=VERIFIED, SATRA=ACCEPT`)
  - Standalone SABLE + real Terraform validate: `PRESERVED`, `tool_results.terraform_validate = {"available": True, "real_tool": True, "exit_code": 0, "stdout": "Success! The configuration is valid."}`
- **Verified Test Suites**:
  - `pytest tests/test_satra_isolated_runner_hardening.py tests/test_satra_isolated_protocol.py -v` → **14 passed** (exit `0`)
  - `pytest tests/test_satra_process_isolation_docker.py -v` → **7 passed** (exit `0`, real Docker, 0 leftover containers/volumes)
  - `pytest tests/test_satra_persistence_api.py tests/test_satra_repair_finalization.py tests/test_satra_decision_and_repair.py -v` → **20 passed** (exit `0`)
  - `pytest tests/test_satra_config.py -k test_invoicehub_localized_safe_idor_change_receives_accept -v` → **1 passed** (exit `0`, real Docker)
  - `pytest tests/test_satra_live_pipeline.py -v` → **3 passed** (exit `0`, real Docker Fix 2 repair)
  - `pytest tests/test_sable*.py tests/test_modules.py -k "not terraform_cli_validation" -q` → **169 passed, 6 deselected** (exit `0`)
  - `pytest tests/test_sable_terraform_cli_validation.py -v` → **7 passed** (exit `0`, real Terraform v1.17.3 across all 6 SABLE fixtures + `resolve_terraform`)
  - `pytest tests/test_cavr_check_cli.py tests/test_gate_git_export.py -q` → **132 passed** (exit `0`)
  - `pytest tests/test_codex_hook.py tests/test_cli_gate.py -q` → **21 passed** (exit `0`)
  - `pytest tests/test_e2e_workflow.py -v` → **1 passed** (exit `0`, real `codex_hook` → `scripts/asent` → SQLite → `TestClient`)
  - `node --test frontend/test/*.test.mjs` → **14 passed** (exit `0`); `cd frontend && npm run build` → **exit `0`**
  - `cd vscode-asent && ASENT_REAL=/home/muhammad_ali_sajjad/Working-POC/scripts/asent ASENT_PYTHON=/home/muhammad_ali_sajjad/asent_verification/.venv/bin/python npm test` → **161 passing** (exit `0`)
  - `python scripts/satra_test_inventory.py --check && git diff --check` → **PASS** (exit `0`, 306 SATRA tests indexed)
