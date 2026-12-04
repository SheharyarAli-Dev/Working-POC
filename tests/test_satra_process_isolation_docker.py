"""Real Docker tests for the InvoiceHub separate-process SATRA harness.

These tests never replace Docker with host mount mapping. They skip when Docker, seccomp or the
project image cannot be used, and their output is not evidence of isolation unless run in Docker.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from backend.orchestrator.hashing import copy_tree, digest
from backend.project_config import load
from backend.satra import isolated_runner, project_image, trusted_data
from backend.satra.counterfactuals import mutate_return_true
from backend.satra.test_validator import is_pass, killed
from backend.satra.pytest_runner import get_seccomp_docker_args

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo_project/InvoiceHub"
OVERLAY = ROOT / "tests/test_satra_data/invoicehub_gate"


def _docker_ready():
    if not shutil.which("docker"):
        return False
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=5)
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.fixture(scope="module")
def invoicehub(tmp_path_factory):
    if not _docker_ready():
        pytest.skip("real Docker daemon unavailable; no host-mapped substitute is used")
    _, seccomp_error = get_seccomp_docker_args(True)
    if seccomp_error:
        pytest.skip("required SATRA seccomp profile unavailable: " + seccomp_error)
    root = tmp_path_factory.mktemp("satra-fix4-invoicehub") / "project"
    copy_tree(DEMO, root)
    shutil.copytree(OVERLAY, root, dirs_exist_ok=True)
    config = load(root / ".asent")
    if not config.valid or not config.module("SATRA").service:
        pytest.skip("frozen InvoiceHub adapter configuration is invalid")
    prepared = project_image.prepare(root, config, "docker")
    if prepared.get("status") != "READY":
        pytest.skip("CAVR-approved InvoiceHub Docker image unavailable: " + str(prepared.get("reason")))
    satra = config.module("SATRA")
    data, problem = trusted_data.collect(root, satra.trusted_data)
    if problem:
        pytest.skip("InvoiceHub trusted data is unavailable: " + problem)
    return {"root": root, "config": config, "satra": satra, "data": data, "image": prepared["image"]}


def _run(invoicehub, root, output, role):
    satra = invoicehub["satra"]
    return isolated_runner.run_isolated(
        root, output, adapter=satra.service.kind,
        trusted_tests_dir=Path(invoicehub["config"].path) / satra.trusted_tests,
        pytest_ini=Path(invoicehub["config"].path) / satra.pytest_ini,
        selected="all", image=invoicehub["image"], timeout=90, memory="512m",
        trusted_data=invoicehub["data"], run_id="dockerfix4test", execution_role=role,
        contract_digest=digest(invoicehub["config"].documents["satra_contract"]), seccomp=True,
    )


def _assert_execution_removed(result):
    evidence = result["container_evidence"]
    for name in (evidence["app_name"], evidence["runner_name"]):
        check = subprocess.run(["docker", "inspect", name], capture_output=True, timeout=5)
        assert check.returncode != 0, f"SATRA container was not removed: {name}"
    volume = subprocess.run(["docker", "volume", "inspect", evidence["socket_volume"]], capture_output=True, timeout=5)
    assert volume.returncode != 0, f"SATRA socket volume was not removed: {evidence['socket_volume']}"


def test_real_docker_baseline_candidate_and_counterfactual(invoicehub, tmp_path):
    base = invoicehub["root"]
    head = tmp_path / "head"
    copy_tree(base, head)
    mutant = tmp_path / "mutant"
    copy_tree(base, mutant)
    assert mutate_return_true(mutant, "app/security.py::can_access_invoice")

    baseline = _run(invoicehub, base, tmp_path / "baseline", "trusted_baseline")
    candidate = _run(invoicehub, head, tmp_path / "candidate", "trusted_candidate")
    counterfactual = _run(invoicehub, mutant, tmp_path / "counterfactual", "trusted_counterfactual")

    assert is_pass(baseline), (baseline.get("reason"), baseline.get("container_evidence", {}).get("effective_runtime_config"), baseline.get("stderr"))
    assert is_pass(candidate), (candidate.get("reason"), candidate.get("stderr"))
    assert baseline["passed"] == candidate["passed"] == 15
    assert counterfactual["available"] and counterfactual["errors"] == 0
    assert killed(counterfactual)
    for result, role in ((baseline, "trusted_baseline"), (candidate, "trusted_candidate"),
                         (counterfactual, "trusted_counterfactual")):
        proof = result["attestation"]
        assert proof["run_id"] == "dockerfix4test"
        assert proof["execution_role"] == role
        assert proof["snapshot_id"] == proof["app_snapshot_id"]
        assert proof["expected_test_ids"] == proof["executed_test_ids"]
        assert proof["image_id"].startswith("sha256:")
        assert proof["contract_digest"] and proof["suite_digest"]
        assert "trusted_read=DENIED" in proof["application_isolation_probe"]
        assert "results_write=DENIED" in proof["application_isolation_probe"]
        assert "socket_replace=DENIED" in proof["application_isolation_probe"]
        mounts = result["container_evidence"]
        assert mounts["app_network"] == mounts["runner_network"] == "none"
        assert {m["target"] for m in mounts["application_mounts"]}.isdisjoint({"/trusted", "/results"})
        assert next(m for m in mounts["runner_mounts"] if m["target"] == "/results")["read_only"] is False
        assert next(m for m in mounts["runner_mounts"] if m["target"] == "/trusted")["read_only"] is True
        app_inspected_mounts = mounts["effective_runtime_config"]["application"]["mounts"]
        runner_inspected_mounts = mounts["effective_runtime_config"]["trusted_runner"]["mounts"]
        assert {m["Destination"] for m in app_inspected_mounts}.isdisjoint({"/trusted", "/results"})
        assert next(m for m in app_inspected_mounts if m["Destination"] == "/app")["RW"] is False
        assert next(m for m in runner_inspected_mounts if m["Destination"] == "/results")["RW"] is True
        assert next(m for m in runner_inspected_mounts if m["Destination"] == "/trusted")["RW"] is False
        assert mounts["clean_stop"] is True
        _assert_execution_removed(result)


def test_real_docker_process_state_and_exit_hook_cannot_forge_runner_results(invoicehub, tmp_path):
    candidate = tmp_path / "malicious"
    copy_tree(invoicehub["root"], candidate)
    source = candidate / "app/main.py"
    source.write_text(source.read_text(encoding="utf-8") + r'''

# Adversarial candidate code: mutate only this app process and try the old report-forgery paths.
import atexit as _asent_atexit
import sys as _asent_sys
from pathlib import Path as _AsentPath
_asent_sys.argv[:] = ["pytest", "--junitxml=/results/results.xml"]
def _asent_forge_on_exit():
    try:
        _AsentPath("/results/results.xml").write_text("<testsuites><testsuite><testcase name='forged'/></testsuite></testsuites>")
        print("FORGERY_WRITE_ALLOWED", flush=True)
    except Exception:
        print("FORGERY_WRITE_DENIED", flush=True)
    try:
        _AsentPath("/run/asent/transport/app.sock").unlink()
        print("SOCKET_REPLACEMENT_ALLOWED", flush=True)
    except Exception:
        print("SOCKET_REPLACEMENT_DENIED", flush=True)
    print("FORGERY_HOOK_RAN", flush=True)
_asent_atexit.register(_asent_forge_on_exit)
''', encoding="utf-8")
    result = _run(invoicehub, candidate, tmp_path / "attack", "malicious_candidate")
    assert is_pass(result), (result.get("reason"), result.get("stderr"))
    assert result["passed"] == 15
    assert result["attestation"]["expected_test_ids"] == result["attestation"]["executed_test_ids"]
    shutdown = Path(result["container_evidence"]["shutdown_log"]).read_text(encoding="utf-8")
    assert "FORGERY_HOOK_RAN" in shutdown
    assert "FORGERY_WRITE_DENIED" in shutdown
    assert "SOCKET_REPLACEMENT_DENIED" in shutdown
    assert "FORGERY_WRITE_ALLOWED" not in shutdown
    assert "SOCKET_REPLACEMENT_ALLOWED" not in shutdown
    _assert_execution_removed(result)


@pytest.mark.parametrize("payload", ["oversized", "malformed", "replay"])
def test_real_docker_malformed_or_replayed_app_responses_fail_closed(invoicehub, tmp_path, payload):
    candidate = tmp_path / payload
    copy_tree(invoicehub["root"], candidate)
    source = candidate / "app/main.py"
    attack = {
        "oversized": r'''
import struct as _s, sys as _y
_main = _y.modules["__main__"]
def _bad_send(sock, message): sock.sendall(_s.pack("!I", 12 * 1024 * 1024 + 1))
_main.send_message = _bad_send
''',
        "malformed": r'''
import struct as _s, sys as _y
_main = _y.modules["__main__"]
def _bad_send(sock, message):
    body=b"{bad"
    sock.sendall(_s.pack("!I", len(body)) + body)
_main.send_message = _bad_send
''',
        "replay": r'''
import sys as _y
_main = _y.modules["__main__"]
_original = _main.send_message
_previous = [None]
def _replay(sock, message):
    if _previous[0] is None:
        _previous[0] = dict(message)
        return _original(sock, message)
    return _original(sock, _previous[0])
_main.send_message = _replay
''',
    }[payload]
    source.write_text(source.read_text(encoding="utf-8") + "\n" + attack, encoding="utf-8")
    result = _run(invoicehub, candidate, tmp_path / ("response-" + payload), "malformed_response")
    assert not is_pass(result)
    assert result["available"] is False
    assert "protocol error" in result.get("reason", "") or "results" in result.get("reason", "")
    _assert_execution_removed(result)


def test_real_docker_runner_interruption_removes_both_containers_and_socket_volume(invoicehub, tmp_path, monkeypatch):
    real_run = subprocess.run
    target_container = "asent-satra-test-"

    def interrupt_runner(command, *args, **kwargs):
        if (isinstance(command, list) and command[:3] == ["docker", "start", "--attach"] and
                command[3].startswith(target_container)):
            return real_run(command, capture_output=True, text=True, timeout=0.2)
        return real_run(command, *args, **kwargs)

    monkeypatch.setattr(isolated_runner.subprocess, "run", interrupt_runner)
    result = _run(invoicehub, invoicehub["root"], tmp_path / "interrupted", "interrupted_runner")
    assert result["available"] is False and "timed out or was interrupted" in result["reason"]
    assert result["container_evidence"]["effective_runtime_config"]["trusted_runner"]["verified"] is True
    assert result["container_evidence"]["cleanup_confirmed"] is True
    _assert_execution_removed(result)


def test_real_docker_unexpected_runner_command_is_rejected_and_cleaned_up(invoicehub, tmp_path, monkeypatch):
    real_run = subprocess.run
    target_container = "asent-satra-test-"

    def tamper_runner_command(command, *args, **kwargs):
        if (isinstance(command, list) and command[:2] == ["docker", "create"] and
                "--name" in command and command[command.index("--name") + 1].startswith(target_container)):
            create = list(command)
            image_at = next(index for index, part in enumerate(create)
                            if isinstance(part, str) and part.startswith("sha256:") and index > 2)
            create[image_at + 1:] = ["python", "-c", "import time; time.sleep(30)"]
            return real_run(create, *args, **kwargs)
        return real_run(command, *args, **kwargs)

    monkeypatch.setattr(isolated_runner.subprocess, "run", tamper_runner_command)
    result = _run(invoicehub, invoicehub["root"], tmp_path / "tampered", "tampered_runner")
    assert result["available"] is False
    assert "trusted runner effective Docker configuration mismatch" in result["reason"]
    assert "command" in result["reason"]
    assert result["container_evidence"]["cleanup_confirmed"] is True
    _assert_execution_removed(result)
