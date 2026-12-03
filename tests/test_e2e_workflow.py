"""End-to-end ASENT workflow test: Codex Stop hook -> asent CLI -> CAVR + SATRA + SABLE -> persisted run -> API."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from backend import config as backend_config
from backend.integrations import codex_hook
from backend.orchestrator.hashing import copy_tree
from backend.orchestrator.service import Service
from backend import main as backend_main


ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo_project" / "InvoiceHub"
OVERLAY = ROOT / "tests" / "test_satra_data" / "invoicehub_gate"
ASENT_BIN = ROOT / "scripts" / "asent"
PYTHON_BIN = ROOT / ".." / "asent_verification" / ".venv" / "bin" / "python"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "user.email=asent@example.local", "-c", "user.name=ASENT E2E", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def test_end_to_end_codex_hook_cli_modules_persistence_and_api(tmp_path, monkeypatch):
    repo = tmp_path / "e2e-repo"
    runtime_dir = tmp_path / "runtime"
    state_dir = tmp_path / "state"
    copy_tree(DEMO, repo)
    shutil.copytree(OVERLAY, repo, dirs_exist_ok=True)

    # Enable CAVR, SATRA, and SABLE in base .asent/config.json
    cfg_path = repo / ".asent" / "config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["modules"]["CAVR"] = {
        "enabled": True,
        "policy": "cavr/policy.json",
        "requirements_files": ["requirements.txt"],
        "verify": "changed",
    }
    cfg["modules"]["SABLE"] = {
        "enabled": True,
        "terraform_dirs": ["infra"],
        "obligations": "sable/obligations.json",
    }
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    (repo / ".asent" / "cavr").mkdir(parents=True, exist_ok=True)
    (repo / ".asent" / "cavr" / "policy.json").write_text(
        json.dumps({
            "approved_requirements": ["fastapi==0.141.1"],
            "denied_packages": [{"name": "left-pad", "reason": "disallowed package"}],
            "project_task_description": "InvoiceHub FastAPI web service",
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    (repo / ".asent" / "sable").mkdir(parents=True, exist_ok=True)
    (repo / ".asent" / "sable" / "obligations.json").write_text(
        json.dumps({
            "obligations": [{
                "id": "invoice-data",
                "principal": "aws_iam_role.app",
                "protected_asset": "aws_s3_bucket.invoice_data",
                "actions": ["s3:GetObject", "s3:PutObject"],
            }]
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("fastapi==0.141.1\n", encoding="utf-8")

    _git(repo, "init", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "trusted baseline")

    # Actual code change in candidate worktree: denied dependency + SABLE wildcard regression
    (repo / "requirements.txt").write_text("fastapi==0.141.1\nleft-pad==1.0\n", encoding="utf-8")
    tf_file = next((repo / "infra").glob("*.tf"))
    tf_file.write_text(
        tf_file.read_text(encoding="utf-8").replace("s3:GetObject", "s3:*"),
        encoding="utf-8",
    )

    monkeypatch.setattr(codex_hook, "DATA", runtime_dir)
    env = {**os.environ, "XDG_STATE_HOME": str(state_dir)}
    if PYTHON_BIN.exists():
        env["ASENT_PYTHON"] = str(PYTHON_BIN)

    def real_cli_runner(cmd, **kwargs):
        actual_cmd = [str(ASENT_BIN), *cmd[1:]] if cmd[0] == "asent" else cmd
        return subprocess.run(actual_cmd, env=env, **kwargs)

    out = io.StringIO()
    exit_code = codex_hook.stop(
        input_stream=io.StringIO(json.dumps({"cwd": str(repo), "stop_hook_active": False})),
        runner=real_cli_runner,
        environ=env,
        output=out,
    )
    assert exit_code == 0
    hook_payload = json.loads(out.getvalue())
    assert hook_payload["decision"] == "block"

    report = json.loads((repo / "asent-report.json").read_text(encoding="utf-8"))
    run_id = report["run_id"]
    assert report["decision"] == "BLOCK", (report.get("reasons"), report.get("modules"))
    assert report["modules"]["CAVR"]["status"] == "REJECTED"
    assert report["modules"]["SABLE"]["status"] == "REGRESSED"
    assert report["modules"]["SATRA"]["status"] in ("PASS", "INCONCLUSIVE", "REVIEW", "BLOCK", "FAIL", None)

    # Verify the exact same persisted run is served by the dashboard/extension API
    monkeypatch.setattr(backend_config, "DATA", runtime_dir)
    monkeypatch.setattr(backend_main, "service", Service(runtime_dir))
    client = TestClient(backend_main.app, base_url="http://127.0.0.1:8000")

    runs_resp = client.get("/api/runs")
    assert runs_resp.status_code == 200
    assert any(r["run_id"] == run_id for r in runs_resp.json())

    run_resp = client.get(f"/api/runs/{run_id}")
    assert run_resp.status_code == 200
    run_data = run_resp.json()
    assert run_data["run_id"] == run_id
    assert run_data["final_decision"] == "BLOCK", run_data

    ev_resp = client.get(f"/api/runs/{run_id}/evidence")
    assert ev_resp.status_code == 200
    modules = {item["analyzer"]: item["status"] for item in ev_resp.json()}
    assert modules["CAVR"] == "REJECTED"
    assert modules["SABLE"] == "REGRESSED"
