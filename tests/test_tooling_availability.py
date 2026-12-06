import subprocess
import time

from backend.gate import runner
from backend.integrations import tooling


def test_docker_info_completing_after_four_seconds_is_available(monkeypatch):
    observed_timeouts = []
    probe_duration = 4.1

    monkeypatch.setattr(
        tooling.shutil,
        "which",
        lambda name: "/usr/bin/docker" if name == "docker" else None,
    )

    def run(command, *, capture_output, text, timeout):
        assert command == ["docker", "info"]
        observed_timeouts.append(timeout)
        if probe_duration > timeout:
            raise subprocess.TimeoutExpired(command, timeout)
        time.sleep(probe_duration)
        return subprocess.CompletedProcess(command, 0, "Server Version: 29.9.3\n", "")

    monkeypatch.setattr(tooling.subprocess, "run", run)

    result = tooling.availability()

    assert observed_timeouts == [20]
    assert result["docker"] == {
        "available": True,
        "path": "/usr/bin/docker",
        "reason": None,
    }


def test_gate_tools_keep_failure_diagnostics(monkeypatch):
    monkeypatch.setattr(
        tooling,
        "availability",
        lambda: {
            "docker": {
                "available": False,
                "path": "/usr/bin/docker",
                "reason": "docker info timed out after 20 seconds",
            },
            "podman": {
                "available": False,
                "path": None,
                "reason": "podman not found on PATH",
            },
        },
    )

    tools, diagnostics = runner._tools()

    assert tools == {"docker": False, "podman": False}
    assert diagnostics == {
        "docker": {
            "path": "/usr/bin/docker",
            "reason": "docker info timed out after 20 seconds",
        },
        "podman": {"path": None, "reason": "podman not found on PATH"},
    }
