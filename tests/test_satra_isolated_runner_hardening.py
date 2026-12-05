"""Focused lifecycle, launch-identity, and snapshot-copy tests for Fix 4.1."""
from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.orchestrator.hashing import digest
from backend.satra import isolated_runner


def _result(code=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)


def _runner_case(tmp_path, monkeypatch, failure):
    root = tmp_path / "project"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text("app = True\n")
    tests = tmp_path / "trusted"
    tests.mkdir()
    (tests / "test_contract.py").write_text("def test_contract():\n    assert True\n")
    seccomp = Path(__file__).resolve().parents[1] / "docker" / "satra-seccomp.json"
    monkeypatch.setattr(isolated_runner.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(isolated_runner, "_image_id", lambda *_: "sha256:" + "a" * 64)
    monkeypatch.setattr(isolated_runner.pytest_runner, "get_seccomp_docker_args",
                        lambda _: (["--security-opt", "seccomp=" + str(seccomp)], None))
    monkeypatch.setattr(isolated_runner.pytest_runner, "_results_parent", lambda: (str(tmp_path), "test tmpfs"))
    monkeypatch.setattr(isolated_runner.pytest_runner, "_trusted_layout",
                        lambda scratch, *_args, **_kwargs: (Path(scratch) / "trusted", Path(scratch) / "plugin"))
    if failure == "snapshot_mismatch":
        safe_copy = isolated_runner._safe_app_copy

        def corrupt_copy(source, destination, frozen_files):
            safe_copy(source, destination, frozen_files)
            (Path(destination) / "main.py").write_text("app = False\n")

        monkeypatch.setattr(isolated_runner, "_safe_app_copy", corrupt_copy)
    state = {"volume": False, "containers": set(), "running": set(), "commands": []}

    def docker(_engine, args, timeout=10):
        state["commands"].append(list(args))
        if args[:2] == ["volume", "create"]:
            name = args[-1]
            state["volume"] = True
            if failure == "volume_create_timeout":
                raise subprocess.TimeoutExpired(["docker", *args], timeout)
            return _result(stdout=name + "\n")
        if args[:1] == ["create"]:
            name = args[args.index("--name") + 1]
            state["containers"].add(name)
            if failure == "app_create_timeout" and name.startswith("asent-satra-app-"):
                raise subprocess.TimeoutExpired(["docker", *args], timeout)
            return _result(stdout="created\n")
        if args[:1] == ["start"] and len(args) == 2:
            name = args[1]
            state["running"].add(name)
            if failure == "app_start_timeout":
                raise subprocess.TimeoutExpired(["docker", *args], timeout)
            return _result()
        if args[:2] == ["volume", "inspect"]:
            return _result(stdout="present") if state["volume"] else _result(1, stderr="Error: No such volume: " + args[-1])
        if args[:1] == ["inspect"]:
            name = args[-1]
            if name in state["containers"]:
                return _result(stdout="exists")
            return _result(1, stderr="Error: No such object: " + name)
        if args[:1] == ["stop"]:
            state["running"].discard(args[-1])
            return _result()
        if args[:1] == ["logs"]:
            return _result(stdout="ASENT_APP_STOPPED\n")
        if args[:1] == ["rm"]:
            name = args[-1]
            state["containers"].discard(name)
            state["running"].discard(name)
            return _result()
        if args[:2] == ["volume", "rm"]:
            state["volume"] = False
            return _result()
        return _result(0)

    monkeypatch.setattr(isolated_runner, "_docker", docker)
    monkeypatch.setattr(isolated_runner, "_inspect_container",
                        lambda _engine, name: ({"State": {"Running": name in state["running"]}}, None))
    monkeypatch.setattr(isolated_runner, "_verify_effective_config", lambda *_: [])
    result = isolated_runner.run_isolated(
        root, tmp_path / "output", adapter=isolated_runner.APP_ADAPTER, trusted_tests_dir=tests,
        selected="all", image="sha256:" + "a" * 64, timeout=1, run_id="hardening-test",
        contract_digest="contract", suite_digest=None, seccomp=True,
    )
    return result, state


@pytest.mark.parametrize("failure", ["volume_create_timeout", "app_create_timeout", "app_start_timeout"])
def test_partial_creation_timeout_always_cleans_by_preallocated_names(tmp_path, monkeypatch, failure):
    result, state = _runner_case(tmp_path, monkeypatch, failure)
    evidence = result["container_evidence"]
    assert result["available"] is False
    assert evidence["cleanup_confirmed"] is True, evidence["cleanup"]
    assert evidence["cleanup"]["confirmed"] is True
    assert state["volume"] is False
    assert not state["containers"]
    assert any(command[:1] == ["rm"] and evidence["app_name"] in command for command in state["commands"])
    assert any(command[:2] == ["volume", "rm"] and evidence["socket_volume"] in command for command in state["commands"])
    if failure == "volume_create_timeout":
        assert "timed out" in result["reason"].lower()
    elif failure == "app_create_timeout":
        assert "timed out" in result["reason"].lower()
    else:
            assert "timed out" in result["reason"].lower()


@pytest.mark.parametrize("kind", ["container", "volume"])
def test_resource_removal_failure_is_not_confirmed(tmp_path, monkeypatch, kind):
    remaining = {"container": True, "volume": True}

    def docker(_engine, args, timeout=10):
        if args[:1] == ["rm"] or args[:2] == ["volume", "rm"]:
            return _result(1, stderr="daemon refused removal")
        if args[:1] == ["inspect"] or args[:2] == ["volume", "inspect"]:
            return _result(stdout="present") if remaining["container" if args[0] == "inspect" else "volume"] else _result(1, stderr="No such object")
        return _result(1, stderr="No such object")

    monkeypatch.setattr(isolated_runner, "_docker", docker)
    name = "named-resource"
    record = isolated_runner._remove_resource("docker", kind, name)
    assert record["remove_returncode"] == 1
    assert record["confirmed_absent"] is False
    assert record["post_inspect_returncode"] == 0


def test_unconfirmed_cleanup_downgrades_passing_execution_and_keeps_prior_failure():
    result = {"available": True, "exit_code": 0, "passed": 4, "failed": 0, "errors": 0}
    cleanup = {"confirmed": False, "resources": [{"kind": "volume", "name": "v", "confirmed_absent": False}],
               "clean_stop": False, "shutdown_log": None}
    updated = isolated_runner._with_cleanup_result(result, cleanup, {})
    assert updated["available"] is False
    assert updated["exit_code"] is None
    assert updated["pre_cleanup_result"]["available"] is True
    assert "cleanup unconfirmed" in updated["reason"]


def test_unavailable_shutdown_evidence_downgrades_passing_execution():
    result = {"available": True, "exit_code": 0, "passed": 4, "failed": 0, "errors": 0}
    cleanup = {"confirmed": True, "resources": [{"kind": "container", "name": "app", "confirmed_absent": True}],
               "clean_stop": False, "shutdown_log": None}
    updated = isolated_runner._with_cleanup_result(result, cleanup, {})
    assert updated["available"] is False
    assert updated["exit_code"] is None
    assert updated["pre_cleanup_result"]["available"] is True
    assert "shutdown evidence unavailable" in updated["reason"]


def test_launch_identity_changes_with_bootstrap_and_security_configuration():
    base = {"image_id": "sha256:image", "bootstrap_sha256": "a", "protocol_sha256": "p",
            "seccomp_path": "/profile", "seccomp_sha256": "s", "app_config": {"network_mode": "none"},
            "runner_config": {"cap_drop": ["ALL"]}}
    original = digest(isolated_runner._launch_identity(**base))
    changed_bootstrap = {**base, "bootstrap_sha256": "b"}
    changed_network = {**base, "app_config": {"network_mode": "bridge"}}
    changed_capabilities = {**base, "runner_config": {"cap_drop": []}}
    assert original != digest(isolated_runner._launch_identity(**changed_bootstrap))
    assert original != digest(isolated_runner._launch_identity(**changed_network))
    assert original != digest(isolated_runner._launch_identity(**changed_capabilities))


def test_effective_docker_configuration_mismatch_fails_closed():
    expected = {"image_id": "sha256:image", "command": ["python"], "workdir": "/trusted", "user": "1:2",
                "env": {"ASENT_RUN_ID": "r"}, "labels": {"role": "runner"}, "cap_add": [], "group_add": [],
                "memory_bytes": 1024, "nano_cpus": 1, "pids_limit": 2, "shm_bytes": 3, "security_options": [],
                "tmpfs": {}, "mounts": []}
    info = {"Image": "sha256:image", "Config": {"Image": "sha256:image", "Cmd": ["python"],
             "Entrypoint": [], "WorkingDir": "/trusted", "User": "1:2", "Env": ["ASENT_RUN_ID=r"],
             "Labels": {"role": "runner"}}, "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True,
             "Privileged": False, "CapDrop": ["ALL"], "CapAdd": [], "GroupAdd": [], "Memory": 1024,
             "NanoCpus": 1, "PidsLimit": 2, "ShmSize": 3, "AutoRemove": True, "PidMode": "",
             "SecurityOpt": [], "Tmpfs": {}}, "Mounts": [], "NetworkSettings": {"Networks": {}}}
    assert isolated_runner._verify_effective_config(info, expected) == []
    info["HostConfig"]["NetworkMode"] = "bridge"
    info["HostConfig"]["CapAdd"] = ["SYS_ADMIN"]
    mismatches = isolated_runner._verify_effective_config(info, expected)
    assert "container network mode is not none" in mismatches
    assert any("container capabilities differ" in item for item in mismatches)


def test_seccomp_verification_handles_absent_present_unexpected_and_duplicate():
    base_expected = {"image_id": "sha256:image", "command": ["python"], "workdir": "/trusted", "user": "1:2",
                     "env": {"ASENT_RUN_ID": "r"}, "labels": {"role": "runner"}, "cap_add": [], "group_add": [],
                     "memory_bytes": 1024, "nano_cpus": 1, "pids_limit": 2, "shm_bytes": 3, "security_options": [],
                     "tmpfs": {}, "mounts": []}
    base_info = {"Image": "sha256:image", "Config": {"Image": "sha256:image", "Cmd": ["python"],
                 "Entrypoint": [], "WorkingDir": "/trusted", "User": "1:2", "Env": ["ASENT_RUN_ID=r"],
                 "Labels": {"role": "runner"}}, "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True,
                 "Privileged": False, "CapDrop": ["ALL"], "CapAdd": [], "GroupAdd": [], "Memory": 1024,
                 "NanoCpus": 1, "PidsLimit": 2, "ShmSize": 3, "AutoRemove": True, "PidMode": "",
                 "SecurityOpt": [], "Tmpfs": {}}, "Mounts": [], "NetworkSettings": {"Networks": {}}}

    # Expected absent, observed unexpected
    unexpected = {**base_info, "HostConfig": {**base_info["HostConfig"], "SecurityOpt": ["seccomp=unconfined"]}}
    assert any("security options differ" in item for item in isolated_runner._verify_effective_config(unexpected, base_expected))

    # Expected present with digest, observed matching JSON profile
    policy = {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}
    policy_json = '{"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}'
    expected_with_seccomp = {**base_expected, "security_options": ["seccomp=/tmp/seccomp.json"],
                             "seccomp_policy_digest": digest(policy)}
    matching_info = {**base_info, "HostConfig": {**base_info["HostConfig"], "SecurityOpt": ["seccomp=" + policy_json]}}
    assert isolated_runner._verify_effective_config(matching_info, expected_with_seccomp) == []

    # Expected present, observed duplicate seccomp options
    duplicate_info = {**base_info, "HostConfig": {**base_info["HostConfig"],
                      "SecurityOpt": ["seccomp=" + policy_json, "seccomp=" + policy_json]}}
    assert any("security options differ" in item for item in isolated_runner._verify_effective_config(duplicate_info, expected_with_seccomp))

    # Expected present, observed mismatched digest
    mismatched_info = {**base_info, "HostConfig": {**base_info["HostConfig"],
                       "SecurityOpt": ['seccomp={"defaultAction": "SCMP_ACT_ALLOW"}']}}
    assert any("security options differ" in item for item in isolated_runner._verify_effective_config(mismatched_info, expected_with_seccomp))


def test_copied_snapshot_mismatch_aborts_before_any_docker_resource_creation(tmp_path, monkeypatch):
    result, state = _runner_case(tmp_path, monkeypatch, "snapshot_mismatch")
    assert result["available"] is False
    assert "copied application snapshot digest differs" in result["reason"]
    assert result["container_evidence"]["copied_app_snapshot_digest"] != result["container_evidence"]["app_snapshot_digest"]
    assert not any(command[:2] == ["volume", "create"] or command[:1] == ["create"] for command in state["commands"])


def _mount_expected(**overrides):
    expected = {"image_id": "sha256:image", "command": ["python"], "workdir": "/app", "user": "",
                "env": {"ASENT_RUN_ID": "r"}, "labels": {"role": "application"},
                "cap_add": ["CHOWN", "SETUID"], "group_add": [], "memory_bytes": 1024,
                "nano_cpus": 1_000_000_000, "pids_limit": 64, "shm_bytes": 16 * 1024 * 1024,
                "security_options": [], "tmpfs": {},
                "mounts": [
                    {"type": "bind", "source": "/tmp/scratch/app", "target": "/app", "read_only": True},
                    {"type": "bind", "source": "/tmp/scratch/asent-app", "target": "/asent-app", "read_only": True},
                    {"type": "volume", "source": "asent-satra-uds-abc", "target": "/run/asent", "read_only": False},
                ]}
    expected.update(overrides)
    return expected


def _mount_info(mounts, *, log_config=None):
    return {"Image": "sha256:image",
            "Config": {"Image": "sha256:image", "Cmd": ["python"], "Entrypoint": [], "WorkingDir": "/app",
                       "User": "", "Env": ["ASENT_RUN_ID=r"], "Labels": {"role": "application"}},
            "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False,
                           "CapDrop": ["ALL"], "CapAdd": ["CHOWN", "SETUID"], "GroupAdd": [], "Memory": 1024,
                           "NanoCpus": 1_000_000_000, "PidsLimit": 64, "ShmSize": 16 * 1024 * 1024,
                           "AutoRemove": True, "PidMode": "", "SecurityOpt": [], "Tmpfs": {},
                           "LogConfig": log_config or {"Type": "json-file", "Config": {}}},
            "Mounts": mounts, "NetworkSettings": {"Networks": {}}}


def _base_mounts():
    return [
        {"Type": "bind", "Source": "/tmp/scratch/app", "Destination": "/app", "RW": False,
         "Propagation": "rprivate"},
        {"Type": "bind", "Source": "/tmp/scratch/asent-app", "Destination": "/asent-app", "RW": False,
         "Propagation": "rprivate"},
        {"Type": "volume", "Name": "asent-satra-uds-abc",
         "Source": "/var/lib/docker/volumes/asent-satra-uds-abc/_data",
         "Destination": "/run/asent", "RW": True, "Propagation": ""},
    ]


def test_application_container_explicitly_selects_json_file_logging(tmp_path, monkeypatch):
    result, _ = _runner_case(tmp_path, monkeypatch, "volume_create_timeout")
    command = result["container_evidence"]["application_command"]
    assert "--log-driver" in command
    assert command[command.index("--log-driver") + 1] == "json-file"
    assert command[command.index("--log-opt") + 1] == "max-size=1m"
    assert "max-file=1" in command
    launch = result["container_evidence"]["intended_launch_configuration"]["application"]
    assert launch["log_driver"] == "json-file"
    assert launch["log_config"] == {"max-size": "1m", "max-file": "1"}


def test_effective_log_driver_and_options_are_verified():
    expected = _mount_expected(log_driver="json-file", log_config={"max-size": "1m", "max-file": "1"})
    matching = _mount_info(_base_mounts(), log_config={"Type": "json-file",
                                                       "Config": {"max-size": "1m", "max-file": "1"}})
    assert isolated_runner._verify_effective_config(matching, expected) == []

    wrong_driver = _mount_info(_base_mounts(), log_config={"Type": "local",
                                                           "Config": {"max-size": "1m", "max-file": "1"}})
    problems = isolated_runner._verify_effective_config(wrong_driver, expected)
    assert any("container log driver differs" in item for item in problems)

    wrong_options = _mount_info(_base_mounts(), log_config={"Type": "json-file", "Config": {"max-size": "2m"}})
    problems = isolated_runner._verify_effective_config(wrong_options, expected)
    assert any("container log configuration differs" in item for item in problems)


def test_equivalent_mount_representations_are_accepted():
    expected = _mount_expected()

    # Baseline: matching mounts with Docker's normal representation.
    assert isolated_runner._verify_effective_config(_mount_info(_base_mounts()), expected) == []

    # Volume reported by Source only (no Name), as some engines do.
    volume_without_name = _base_mounts()
    volume_without_name[2] = {"Type": "volume",
                              "Source": "/var/lib/docker/volumes/asent-satra-uds-abc/_data",
                              "Destination": "/run/asent", "RW": True}
    assert isolated_runner._verify_effective_config(_mount_info(volume_without_name), expected) == []

    # tmpfs surfaced inside .Mounts; verified separately through HostConfig.Tmpfs.
    tmpfs_listed = _base_mounts() + [{"Type": "tmpfs", "Destination": "/tmp", "RW": True}]
    assert isolated_runner._verify_effective_config(_mount_info(tmpfs_listed), expected) == []

    # Docker Desktop may surface its own /etc runtime files; ignore only Docker's files.
    runtime_listed = _base_mounts() + [
        {"Type": "bind", "Source": "/var/lib/docker/containers/abc/hosts", "Destination": "/etc/hosts", "RW": False},
        {"Type": "bind", "Source": "/var/lib/docker/containers/abc/hostname", "Destination": "/etc/hostname", "RW": False},
        {"Type": "bind", "Source": "/var/lib/docker/containers/abc/resolv.conf", "Destination": "/etc/resolv.conf", "RW": False},
    ]
    assert isolated_runner._verify_effective_config(_mount_info(runtime_listed), expected) == []

    # Bind source with a trailing slash normalises to the same resolved path.
    trailing_slash = _base_mounts()
    trailing_slash[0] = {"Type": "bind", "Source": "/tmp/scratch/app/", "Destination": "/app", "RW": False}
    assert isolated_runner._verify_effective_config(_mount_info(trailing_slash), expected) == []


def test_genuine_mount_mismatches_are_rejected_with_full_diagnostic():
    expected = _mount_expected()

    # A writable /app mount must fail closed.
    writable_app = _base_mounts()
    writable_app[0] = {"Type": "bind", "Source": "/tmp/scratch/app", "Destination": "/app", "RW": True}
    problems = isolated_runner._verify_effective_config(_mount_info(writable_app), expected)
    assert any("effective container mounts differ" in item for item in problems)
    mount_problem = next(item for item in problems if "effective container mounts differ" in item)
    assert "intended=" in mount_problem and "effective=" in mount_problem
    assert "/app" in mount_problem and '"propagation"' in mount_problem

    # An extra unexpected writable bind mount must fail closed.
    extra_mount = _base_mounts() + [
        {"Type": "bind", "Source": "/tmp/evil", "Destination": "/data", "RW": True}]
    problems = isolated_runner._verify_effective_config(_mount_info(extra_mount), expected)
    assert any("effective container mounts differ" in item for item in problems)

    # A different socket volume identity must fail closed.
    wrong_volume = _base_mounts()
    wrong_volume[2] = {"Type": "volume", "Name": "some-other-volume",
                       "Source": "/var/lib/docker/volumes/some-other-volume/_data",
                       "Destination": "/run/asent", "RW": True}
    problems = isolated_runner._verify_effective_config(_mount_info(wrong_volume), expected)
    assert any("effective container mounts differ" in item for item in problems)

    # The /etc runtime filter is narrow: a non-Docker source over /etc/hosts is still a mismatch.
    hostile_etc = _base_mounts() + [
        {"Type": "bind", "Source": "/tmp/scratch/evil-hosts", "Destination": "/etc/hosts", "RW": True}]
    problems = isolated_runner._verify_effective_config(_mount_info(hostile_etc), expected)
    assert any("effective container mounts differ" in item for item in problems)

