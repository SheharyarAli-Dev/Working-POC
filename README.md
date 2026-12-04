# ASENT: Assurance for Software Evolution & Network-boundary Transitions

> **Local Evidence-Driven Assurance Prototype for AI-Assisted Software Changes**  
> Final Year Project (FYP-I) — FAST National University of Computer and Emerging Sciences, Islamabad

[![CI](https://github.com/muhammadalisajjad-dev/ASENT/actions/workflows/ci.yml/badge.svg)](https://github.com/muhammadalisajjad-dev/ASENT/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python: 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)](requirements.lock.txt)

---

## 1. Executive Summary

Autonomous and LLM-assisted code generation rapidly produces pull requests, refactorings, and infrastructure updates. However, automated changes frequently introduce silent security regressions, broken authorization bindings, or malicious supply-chain dependencies.

**ASENT** is an automated, evidence-driven assurance system that evaluates candidate changes across multiple security boundaries before they can merge or deploy. Instead of treating testing as a monolithic green/red indicator, ASENT coordinates three specialized, bounded analyzers and collects tamper-evident proof records at a unified orchestrator to render an authoritative **ACCEPT**, **REVIEW**, or **BLOCK** verdict.

```
                           +--------------------------------------+
                           |   Candidate Pull Request / Commit    |
                           +--------------------------------------+
                                              |
                     +------------------------+------------------------+
                     |                                                 |
                     v                                                 v
   +------------------------------------+            +------------------------------------+
   |               CAVR                 |            |              SATRA-RV              |
   |   Dependency & Supply Chain        |            |   Application Code Contracts       |
   | - Provenance & wheel verification  |            | - AST localization & diffing       |
   | - Known vulnerability checks (OSV) |            | - Route-slicing test selection     |
   | - Manifest SHA-256 fingerprinting  |            | - Hardened Docker sandbox (tmpfs,  |
   +------------------------------------+            |   read-only root, network=none)    |
                     |                               +------------------------------------+
                     |                                                 |
                     +------------------------+------------------------+
                                              |
                                              v
                             +------------------------------------+
                             |               SABLE                |
                             |   Infrastructure as Code & IAM     |
                             | - Terraform refactor continuity    |
                             | - S3 & IAM policy authorization    |
                             | - Graph correspondence engine      |
                             | - Deterministic SQLite persistence |
                             +------------------------------------+
                                              |
                                              v
                             +------------------------------------+
                             |     ASENT Shared Orchestrator      |
                             |   Freshness & Integrity Gate       |
                             | - Stale-evidence invalidation      |
                             | - Fail-closed ambiguity handling   |
                             | - Final Verdict: ACCEPT/REVIEW/BLK |
                             +------------------------------------+
```

---

## 2. Project Team & Attribution

This project is developed as a joint Final Year Project by:

| Team Member | Academic Email | Primary Module Responsibility |
| :--- | :--- | :--- |
| **Muhammad Ali Sajjad** | `i230110@isb.nu.edu.pk` | **SABLE**: Infrastructure-as-Code continuity, Terraform AST correspondence, IAM authorization projection, SQLite evidence persistence, research evaluation oracle, WSL2 Linux & cross-platform portability. |
| **Maryam Fatima** | `i233007@isb.nu.edu.pk` | **CAVR**: Continuous Automated Vulnerability Remediation, dependency supply-chain analysis, wheel inspection, OSV advisory caching, and manifest integrity. |
| **Syed Sheharyar Ali** | `sheharyar.ali.job@gmail.com` | **SATRA-RV**: Security Architecture Threat Risk Assessment & Runtime Verification, AST diff localization, PR-aware regression test selection (RTS), Docker sandbox isolation. |

---

## 3. Specialized Module Roles

### 3.1 CAVR — Continuous Automated Vulnerability Remediation
- **Scope**: Package supply chain, third-party libraries, and wheel artifacts.
- **Key Capabilities**:
  - Offline-capable OSV vulnerability advisory caching.
  - Strict path-traversal and directory containment enforcement during package extraction.
  - Deterministic SHA-256 manifest pinning across POSIX and Windows checkouts.
  - Fail-closed behavior on missing or unverified advisory caches (`UNRESOLVED`).

### 3.2 SATRA-RV — Threat Risk Assessment & Runtime Verification
- **Scope**: Application-level source code security contracts and test suites.
- **Key Capabilities**:
  - **AST Differential Localization**: Pinpoints modified functions, routes, and decorators between base and candidate commits.
  - **PR-Aware Regression Test Selection (RTS)**: Maps modified AST regions to security invariant test families (`AUTHZ.IDOR`, `AUTH.REQ`, `INJ.SQL`, `PATH.TRAV`), safely pruning unaffected tests while preventing test leakage.
  - **Hardened Docker Sandbox**: Integrated gate tests run in an approved per-project container with `--network none`, `--read-only` root filesystem, dropped Linux capabilities (`--cap-drop ALL`), `no-new-privileges`, the required dedicated SATRA seccomp profile, memory/CPU/PID ceilings, and isolated `tmpfs` mounts. Missing or rejected seccomp protection makes SATRA INCONCLUSIVE.
  - **Restricted Loopback Audit Hook**: Limits internal test harness communications strictly to ephemeral loopback ports, forbidding connections to sensitive host services (Docker daemon, cloud metadata `169.254.169.254`, SSH, database ports).

### 3.3 SABLE — Structural Architecture & Binding Legality Evaluator
- **Scope**: Terraform Infrastructure-as-Code (IaC) and IAM security policies.
- **Key Capabilities**:
  - **Structural Refactor Continuity**: Evaluates whether an infrastructure refactoring (resource renames, modularization, `moved {}` blocks) preserves pre-existing security obligations.
  - **Graph Correspondence**: Models AWS S3 buckets, IAM roles, and identity policy attachments as a directed dependency graph via `python-hcl2` and NetworkX.
  - **Deterministic Evidence Persistence**: Stores cryptographic proof records, decision hashes, and timestamps in SQLite with tamper detection.
  - **Fail-Closed Semantics**: Ambiguous bindings, wildened resource scopes, or missing baselines result in `REGRESSED` or `UNKNOWN` verdicts—never false acceptance.

---

## 4. Getting Started

### 4.0 Install the `asent` command (no checkout needed)

pipx is recommended: it gives `asent` its own virtual environment (see the import-name note below).

```bash
pipx install git+https://github.com/SheharyarAli-Dev/Working-POC
# or, inside a virtual environment you manage:
pip install git+https://github.com/SheharyarAli-Dev/Working-POC
# or the wheel built by CI (Actions → "Package" → artifact asent-wheel), which also bundles the dashboard UI:
pipx install ./asent-1.0.0-py3-none-any.whl
```

Needs Python 3.12 or newer and git. Docker is needed for SATRA's sandboxed test runs: without it an enabled
SATRA is INCONCLUSIVE and the gate decides REVIEW. An install from git has no dashboard UI (`frontend/dist` is
not in git), so `asent dashboard` then serves the API only; the CI wheel includes the UI.

**Quick start**, inside the repository you want to gate:

```bash
asent doctor          # what is missing (Docker, images, git, Python), each with the exact fix; changes nothing
asent init            # writes a starter .asent/; review every file, then remove "_starter" from .asent/config.json
git add .asent && git commit -m "Add reviewed ASENT config"
# ... make a change on a branch and commit it ...
asent gate            # base: the default branch (origin/HEAD, else main, else master), head: HEAD
asent report          # prints the asent-report.json the last gate run wrote
asent dashboard       # the dashboard at http://127.0.0.1:8000/ (this machine only)
asent --version
```

`asent gate` exits 0 ACCEPT, 1 BLOCK, 2 REVIEW, writes `asent-report.json` and `asent-summary.md` to the
repository top level, and takes `--base`, `--head`, `--repository`, `--output-dir` to override the defaults. With
no default branch it decides REVIEW and says to pass `--base`. `asent doctor` prints the `docker build` commands
for the two sandbox images (`asent-sandbox:local`, `asent-satra-runner:local`) using the Dockerfiles inside the
installed package; it never builds them itself.

**For editors and scripts:** every command above takes `--json` and then prints exactly one JSON document on
stdout: `gate --json` the gate report (same content as `asent-report.json`), `report --json` that file,
`doctor --json` `{"schema": "asent.doctor.v1", "ready", "checks": [{"id", "label", "status", "required",
"detail", "fix"}], ...}` (exit 1 when not ready), `dashboard --json` one line `{"url", "api", "ui_bundled",
"data_dir"}` before serving, `init --json` the files written, `--version --json` `{"name", "version"}`.
Errors under `--json` are `{"error": "..."}` with exit 2.

**VS Code extension (optional).** `vscode-asent/` shows these results in VS Code: a report panel, the last
decision in the status bar and CAVR findings in the Problems tab. It only runs the installed `asent --json`.
Install it from the VSIX: Actions → "VS Code extension" → artifact `asent-vscode-vsix`, then Extensions view →
`…` → Install from VSIX (in WSL/Remote, install it from the connected window). Details:
[vscode-asent/README.md](vscode-asent/README.md).

**Allowed hosts.** The dashboard answers only requests whose `Host` is `127.0.0.1`, `localhost` or `[::1]`
(any port, so the Vite dev proxy on 5173 works). Any other or missing `Host` gets 400 on every route, including
the event stream. This stops a web page from reaching the dashboard through DNS rebinding. To reach it under
another name (for example a Docker container opened by LAN IP or service name), list the names explicitly:
`ASENT_ALLOWED_HOSTS=asent.internal,192.168.1.20` (comma-separated, no `*`, port or scheme; IPv6 as `[addr]`;
empty by default). An invalid entry stops the server at startup.

`asent report --run RUN_ID` reads a dashboard run's report from the server (it used to be `asent report RUN_ID`).
An installed `asent` keeps its run data, advisory cache and SATRA workspace in `~/.local/share/asent`
(`$XDG_DATA_HOME/asent`; `ASENT_DATA` overrides the run data folder); a checkout keeps using the repository.

**Known limitation:** the importable Python package is called `backend`. Installed next to another package of that
name in the same environment, one would overwrite the other; pipx avoids this by giving `asent` its own
environment. Renaming it would touch every module and test, so it is left for later.

### 4.1 Prerequisites
- **Python**: 3.12 (strictly pinned via `requirements.lock.txt`)
- **Node.js**: 18.x or 20.x with npm (for frontend dashboard)
- **Operating System**: Linux (Ubuntu 22.04/24.04 recommended), WSL2, or Windows 11
- **Docker**: Optional for host-level evaluation; **required** for SATRA-RV container sandbox isolation tests.

### 4.2 Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/muhammadalisajjad-dev/ASENT.git
   cd ASENT
   ```

2. **Create and activate a virtual environment**:
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # On Windows: .venv\Scripts\activate
   ```

3. **Install pinned dependencies**:
   ```bash
   pip install --upgrade pip
   pip install -r requirements.lock.txt
   ```

4. **Build the frontend (optional for web UI)**:
   ```bash
   cd frontend
   npm ci
   npm run build
   cd ..
   ```

### 4.3 Running the Test Suite

ASENT includes over 1,500 tests covering unit functionality, contracts, sandboxing, and full integrated workflows:

```bash
# Run all unit and module contract tests (~1,500 tests)
pytest tests/ -m "not integration"

# Run SATRA sandbox isolation tests (verifies Docker isolation or host fallback)
pytest tests/test_satra_sandbox.py -v

# Run SABLE IaC continuity and persistence tests
pytest tests/test_sable_*.py -v

# Run CAVR dependency and manifest tests
pytest tests/test_cavr_*.py -v

# Run the full integrated ASENT orchestrator verification suite
pytest tests/test_integration.py -v
```

### 4.4 Launching the Prototype Server

To start the local FastAPI orchestrator and serve the user dashboard:
```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
Navigate to `http://localhost:8000` to interact with the Run Workflow interface.

### Gating any git repository (no server)

With the installed command this is `asent gate` (section 4.0). From a checkout,
`scripts/asent gate --repository PATH --base REF --head REF` decides one change of any repository that has a
reviewed `.asent/` folder (start with `scripts/asent init`) and exits 0 ACCEPT, 1 BLOCK, 2 REVIEW. See
[docs/asent-gate.md](docs/asent-gate.md) (usage, GitHub Actions, what each module needs) and
[docs/asent-config.md](docs/asent-config.md) (the `.asent/` schema).

### Using ASENT with an AI coding agent

CAVR can check the packages an AI coding agent installs, before the install runs. For Claude Code this is a
PreToolUse hook on the Bash and Monitor tools ([hooks reference](https://code.claude.com/docs/en/hooks)).

**Set up once per repository; every clone is then connected.** `asent init` writes the hook together with the
starter `.asent/` (`asent init --no-agent-hook` skips it). In a repository that already has `.asent/`, run
`asent hook install claude-code`. Both print the diff of `.claude/settings.json`, merge with what is there, and
write `.claude/hooks/asent-check.sh`. Commit `.asent/` and `.claude/`:

```bash
asent init                      # or, with .asent/ already there: asent hook install claude-code
git add .asent .claude .githooks .mcp.json && git commit -m "ASENT config and local checks"
asent hook uninstall            # removes only the ASENT handler and the unmodified script
```

What the agent sees, for every Bash (or Monitor) command it runs:

| The command | What happens |
| :--- | :--- |
| no package install (`pytest`, `git status`, `pip list`, ...) | passes untouched (the check took 0.21–0.28 s per command on the development machine) |
| `pip install X==Y`, `python -m pip install ...`, `-r requirements.txt`, also inside `&&` chains | CAVR's `verify_request` on exactly what would be installed, with the `.asent/` policy of the **remote-tracking base branch** (origin/HEAD's branch, else `origin/main`, else `origin/master`): never the working tree's and never a local branch, so a commit the agent makes on its local `main` changes nothing (a push to the remote's `main` would: protect that branch, see below) |
| VERIFIED | the install is rewritten to the hash-pinned install of exactly the verified files (`--require-hashes --no-deps --only-binary :all: -r <file>`, without any pip configuration file), and Claude Code asks the user to approve the rewritten command. pip cannot resolve or download anything CAVR did not check |
| REJECTED, BLOCK | blocked (exit 2); the agent gets the rule, the reason, the OSV ids, the deep line with its cause and the repair proposal if there is one |
| UNRESOLVED, an internal error, no answer within 270 s | blocked, with the reason (fail-closed) |
| uv pip, pipx, poetry add; `bash -c '...'`, `su -c`, `$(...)`, loops; pip run through another program (`poetry run`, `conda run`, `docker exec`, `flock`, ...) | verified when possible, but blocked even when VERIFIED: their text cannot be rewritten to the pinned form |
| any other uv, poetry, pipx, conda, pipenv, pdm, rye or pip subcommand that is not known to install nothing (`uv add`, `uv remove`, `uv run`, `poetry install`, `pip download`, ...), and a pip install after an option asent does not know | blocked |
| `--index-url`, `PIP_INDEX_URL=...`, computed arguments or subcommands (`pip install $PKG`, `pip $SUB`), a shell reading a pipe (`echo 'pip install x' \| sh`) | blocked |
| no remote-tracking base branch (no `origin`, nothing fetched) | installs are blocked: UNRESOLVED "no remote base branch; fetch or set origin/HEAD" |
| asent not installed, or failing to start | commands that name a package installer are blocked with the install instructions; other commands pass |

The deep stage runs inside the hook when Docker and the CAVR sandbox image are there (at most 150 s of
sandbox time per command), and the message reports the time used. Installs stay blocked until `.asent/` is reviewed
(the starter flag removed), on the remote's default branch, and fetched.

Needs Claude Code v2.1.295 or later for `onFailure: "block"` (a hook that cannot start or times out then blocks
too); on older versions the hook's own 270 s deadline still blocks. Monitor commands reach the hook from v2.1.314.
Interactive Claude Code sessions run project hooks only after the workspace trust dialog has been accepted. In a headless
session (`claude -p`) nobody can approve the rewritten command, so a VERIFIED install is denied with the reason
(observed with 2.1.332).

**These local checks can be bypassed on purpose.** A developer or an agent can delete `.claude/`, set
`disableAllHooks`, work in an untrusted folder, install from code it writes and runs (`python -c`, a script, a
script piped to a shell), run pip through a program the hook does not know (or on another host with `ssh`), or
rewrite the remote-tracking ref itself (`git update-ref`, `git fetch . main:refs/remotes/origin/main`, a custom
fetch refspec, `git remote set-head origin <a pushed branch>`) or point `origin` elsewhere. A remote-tracking ref
also moves on a successful `git push`, so the default branch must be protected: changes only through pull
requests, with the `asent gate` check required. (A tag or local branch named like `refs/remotes/origin/main`, a
symref to a local branch, and `git replace` objects are not used.)
The hook stops the common, honest mistakes early and tells the agent why; **the guarantee is the required
`asent gate` check on every pull request**: the template `docs/gate/asent-pr.yml` (calling
`.github/workflows/asent-gate.yml`, see [docs/asent-gate.md](docs/asent-gate.md)), made a required status check in
branch protection on the default branch (pull requests only, this check required). It runs on the pull
request's commits with the base commit's `.asent/`, and no local setting can switch it off.

### The same check without a particular tool

The Claude Code hook is one capture point. The others give the same verdict with the same policy (the remote-tracking
base branch's `.asent/`), and `asent init` sets them all up; each has its own command and an opt-out.

| Capture point | Set up by | What it does |
| :--- | :--- | :--- |
| `asent check [FILE...] [--staged] [--json]` | nothing | verifies changed dependency files: the added or changed lines of `*requirements*.txt`, of the configured requirements files and of files they include with `-r` (remote base → working tree; `--staged`: HEAD → index), every configured requirements line when `dependencies.lock.json` changes. In `pyproject.toml` a change outside what is known to name no dependency, and `poetry.lock`, `uv.lock`, `pylock.toml`, `*constraints*.txt`, `requirements*.in`, `Pipfile`, `setup.py`, ... are UNRESOLVED (CAVR does not verify them), and so is a file that does not exist. Exit 0 VERIFIED (or nothing changed), 1 REJECTED / BLOCK, 2 UNRESOLVED |
| VS Code extension | installing it; trusted folders only | on save of a dependency file runs `asent check` in the background (1.5 s after the last save; a newer save stops the older run) and shows the result in Problems. REJECTED / BLOCK are errors; UNRESOLVED and a check that could not run are warnings |
| venv guard | `asent init` (`--no-venv-guard`), `asent guard install` / `uninstall` | `pip`, `pip3` and `python -m pip` of the project's `.venv` / `venv`, activated or not, ask CAVR before every command that is not known to install nothing. VERIFIED runs the hash-pinned install of exactly the verified files; anything else, also asent missing, is blocked. Other pip commands and every other Python start are unaffected (measured: about 1 ms per start). Shims check `uv` and `poetry` while the venv is activated (unless the venv has its own); their installs are always blocked, as in the hook. Not guarded: `uvx`, `pipenv`, `pdm`, `python -m uv`, `setup.py`, a second venv in the project |
| git pre-commit | `asent init` (`--no-git-hooks`), `asent git-hooks install` / `uninstall` | committed `.githooks/pre-commit` and `pre-merge-commit` run `asent check --staged` and block the commit or merge on anything but VERIFIED; without asent, when a dependency file is staged |
| MCP server | `asent init` (`--no-mcp`), `asent mcp install` / `uninstall` | `asent mcp` has one tool, `check_package(name, version)`, which returns the verdict, the reason, the OSV ids and the repair. It informs an agent and installs nothing. `.mcp.json` and `enabledMcpjsonServers` connect Claude Code; in a folder you have not trusted yet Claude Code asks first |

Commit what `asent init` writes: `git add .asent .claude .githooks .mcp.json`. The venv guard is per machine, because a
venv is not committed: run `asent guard install` after creating one. `core.hooksPath` is per clone: `asent git-hooks
install` sets it, and so does the VS Code extension in a trusted folder (with an Undo button), in both cases only when
`.githooks` holds nothing but the hooks asent ships, so that nobody else's hooks are switched on.

**An existing `core.hooksPath` (or a hook in `.git/hooks`) is never overridden**, because setting another path would
switch those hooks off. asent then prints the one line to add to the existing pre-commit and pre-merge-commit hooks, and the extension shows
it: `sh "$(git rev-parse --show-toplevel)/.githooks/pre-commit" || exit 1`. A hook file a person edited is never overwritten.

**Every check on this page runs on the developer's machine, so it can be bypassed on purpose**: `git commit
--no-verify`, rebase, `git am`, cherry-pick and fast-forwards (git runs no pre-commit hook for them), a branch without
`.githooks/`, deleting or editing `.claude/`, `.githooks/`, `.mcp.json` or the guard's files, `disableAllHooks`, an
untrusted folder, another Python's pip, `uv` or `poetry` without the venv activated, code that calls pip's internals below its commands, a
program asent does not know, or rewritten git refs. They catch ordinary mistakes early and explain them. **The required
`asent gate` check on every pull request is the guarantee**: it runs outside the developer's machine on the pull
request's commits with the base commit's `.asent/`. Make it a required status check and protect the default branch
(pull requests only).

Also note: a hooks path that points into the repository means that later commits can add other git hooks to
`.githooks/`, which git then runs; and the approval of the MCP server is by name, so a later commit that changes its
command in `.mcp.json` is approved with it in a trusted folder. Review changes to `.githooks/`, `.claude/` and `.mcp.json`
like code. A symlink or submodule anywhere in the index makes `asent check --staged` UNRESOLVED.

A recorded run of every case: [docs/cavr-demo.md](docs/cavr-demo.md), "Using ASENT with an AI coding agent" and
"The same check without a particular tool".

---

## 5. Scope & Explicit Capabilities

To maintain academic and scientific integrity, ASENT explicitly documents its evaluation boundaries:

| Dimension | Supported & Verified | Explicitly Out-of-Scope / Unsupported |
| :--- | :--- | :--- |
| **Cloud IaC** | AWS S3 bucket resources, IAM roles, and attached inline identity policies defined in Terraform/HCL2. | Live AWS API validation, GCP/Azure providers, AWS Organization SCPs, or unmodeled resource types. |
| **Refactoring** | Direct renames, explicit `moved {}` blocks, and unambiguous 1-to-1 resource mappings. | Autonomous multi-way bucket splits, non-deterministic identity mergers, or unconstrained dynamic HCL loops. |
| **Sandbox** | Linux Docker container isolation with restricted loopback, dropped caps, and read-only mounts. | Production-grade multi-tenant Kubernetes sandboxing or Windows native container isolation. |
| **Research Baseline** | Transparent, independent `moved_only` regex comparator (`B4`) strictly segregated from SABLE core logic. | Claiming comparative benchmark superiority on unreviewed test cases; unreviewed benchmarks report metrics as `UNMEASURED`. |

---

## 6. Repository Layout

```
ASENT/
├── backend/
│   ├── cavr/               # CAVR dependency analysis & vulnerability pipeline
│   ├── satra/              # SATRA-RV contract runner, AST localizer & RTS
│   ├── sable/              # SABLE Terraform parser, correspondence & proof engine
│   ├── orchestrator/       # Shared assurance gate, evidence collector & verdict logic
│   └── main.py             # FastAPI entrypoint
├── frontend/               # React + TypeScript + Vite assurance dashboard
├── tests/                  # Over 1,500 automated tests (unit, contract, integration)
├── scripts/                # CI helper scripts and sandbox build utilities
├── .github/workflows/      # Automated CI/CD pipelines (Ubuntu Linux)
├── requirements.lock.txt   # Fully reproducible, hash-pinned Python dependencies
└── README.md               # Repository documentation
```

---

## 7. License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
