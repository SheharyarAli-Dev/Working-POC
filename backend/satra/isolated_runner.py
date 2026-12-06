"""InvoiceHub-only SATRA execution with distinct application and trusted pytest containers."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path, PurePosixPath

from backend.orchestrator.hashing import copy_tree, digest, manifest
from backend.satra import pytest_runner

APP_UID, APP_GID, RUNNER_GID = 10001, 10002, 20001
APP_ADAPTER = "invoicehub_fastapi"
APP_SOCKET = "/run/asent/transport/app.sock"


def _failure(reason, **fields):
    return {"available": False, "exit_code": None, "reason": reason, "tests": [], **fields}


def _docker(engine, args, timeout=10):
    return subprocess.run([engine, *args], capture_output=True, text=True, timeout=timeout)


def _image_id(engine, image):
    result = _docker(engine, ["image", "inspect", "--format", "{{.Id}}", image])
    value = result.stdout.strip()
    return value if result.returncode == 0 and value.startswith("sha256:") else None


def _memory_bytes(value):
    match = re.fullmatch(r"\s*(\d+)\s*([bkmg]?)\s*", str(value).lower())
    if not match:
        raise ValueError("unsupported Docker memory limit: " + str(value))
    return int(match.group(1)) * {"": 1, "b": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[match.group(2)]


def _tmpfs_options(value):
    options = set()
    for item in str(value).split(","):
        key, separator, raw = item.partition("=")
        if separator and key == "size":
            raw = str(_memory_bytes(raw))
        options.add(key + ("=" + raw if separator else ""))
    return options


def _capability_set(values):
    return {str(value).upper().removeprefix("CAP_") for value in (values or [])}


# Docker injects these runtime files as bind mounts on some engines (notably Docker Desktop)
# without exposing them on others. Only Docker's own files are ignored; user-supplied mounts
# are still compared strictly.
DOCKER_RUNTIME_MOUNT_FILES = {"/etc/hosts": "hosts", "/etc/hostname": "hostname",
                              "/etc/resolv.conf": "resolv.conf"}


def _normalise_bind_source(value):
    """Canonicalise a bind-mount source without changing its resolved location."""
    if not value:
        return value
    normalised = str(value).replace("\\", "/")
    try:
        return str(Path(normalised).resolve())
    except (OSError, RuntimeError):
        return os.path.normpath(normalised)


def _volume_name_from_source(value):
    """Recover a named volume's identity from a mount source path when Docker omits Name."""
    if not value:
        return value
    normalised = str(value).replace("\\", "/").rstrip("/")
    parts = PurePosixPath(normalised).parts
    if len(parts) >= 2 and parts[-1] == "_data":
        return parts[-2]
    return PurePosixPath(normalised).name


def _canonical_mount(entry, *, observed):
    """Normalise a bind/volume mount into the security-relevant fields we compare.

    Docker Desktop may report the same mount as a volume Name, a volume Source path, an
    empty Propagation or a differently-resolved bind path. Those are represented canonically
    here so equivalent deployments compare equal while genuine differences remain visible.
    """
    if observed:
        mount_type = (entry.get("Type") or "").lower() or None
        target = entry.get("Destination")
        source = entry.get("Source")
        if mount_type == "volume":
            source = entry.get("Name") or _volume_name_from_source(source)
        elif mount_type == "bind":
            source = _normalise_bind_source(source)
        read_only = not bool(entry.get("RW"))
        propagation = entry.get("Propagation") or ""
    else:
        mount_type = (entry.get("type") or "").lower() or None
        target = entry.get("target")
        source = entry.get("source")
        if mount_type == "bind":
            source = _normalise_bind_source(source)
        elif mount_type == "volume" and isinstance(source, str) and "/" in source:
            source = _volume_name_from_source(source)
        read_only = bool(entry.get("read_only"))
        propagation = ""
    return {"type": mount_type, "source": source, "target": target,
            "read_only": read_only, "propagation": propagation}


def _is_docker_runtime_mount(mount):
    """True only for Docker's own /etc/{hosts,hostname,resolv.conf} runtime bind mounts."""
    expected_filename = DOCKER_RUNTIME_MOUNT_FILES.get(mount.get("target"))
    if expected_filename is None:
        return False
    source = str(mount.get("source") or "").replace("\\", "/").rstrip("/")
    return PurePosixPath(source).name == expected_filename


# Docker Desktop on WSL2 stages host bind mounts under this opaque prefix before handing them
# to the engine. The trailing component is a staging identifier, NOT a content digest.
DOCKER_DESKTOP_STAGED_BIND_PREFIX = "/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/"


def _is_docker_desktop_staged_source(value):
    """True only for Docker Desktop's WSL bind-mount staging path (identity is never inferred)."""
    if not value:
        return False
    return str(value).replace("\\", "/").startswith(DOCKER_DESKTOP_STAGED_BIND_PREFIX)


def _canonical_propagation(value):
    """Docker's default bind propagation is rprivate; an empty value means that default."""
    text = str(value or "").strip().lower()
    return "rprivate" if text in ("", "rprivate") else text


def _launch_identity(*, image_id, bootstrap_sha256, protocol_sha256, seccomp_path,
                     seccomp_sha256, app_config, runner_config):
    """Canonical, content-addressed description of both container launch policies."""
    return {
        "version": 2,
        "adapter": APP_ADAPTER,
        "image_id": image_id,
        "bootstrap_sha256": bootstrap_sha256,
        "protocol_sha256": protocol_sha256,
        "seccomp": {"path": str(seccomp_path), "sha256": seccomp_sha256},
        "application": app_config,
        "trusted_runner": runner_config,
    }


def _inspect_container(engine, name):
    result = _docker(engine, ["inspect", name], timeout=10)
    if result.returncode != 0:
        return None, result.stderr[-2000:] or "docker inspect failed"
    try:
        value = json.loads(result.stdout)
        if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
            raise ValueError("unexpected inspect response")
        return value[0], None
    except (ValueError, TypeError) as exc:
        return None, "invalid docker inspect response: " + str(exc)


def _verify_effective_config(info, expected, content_verifier=None):
    """Compare observed Docker state with the controller's security-critical launch policy.

    A Docker Desktop staged bind source is accepted only when content_verifier independently
    confirms the mounted content against trusted digests; the source path itself is never trusted.
    """
    problems = []
    config = info.get("Config") or {}
    host = info.get("HostConfig") or {}
    actual_image = info.get("Image")
    if actual_image != expected["image_id"] or config.get("Image") != expected["image_id"]:
        problems.append("container image identity differs")
    if (config.get("Cmd") != expected["command"] or config.get("Entrypoint") not in (None, []) or
            (config.get("WorkingDir") or "") != expected["workdir"]):
        problems.append("container command, entrypoint, or working directory differs")
    log_config = host.get("LogConfig") or {}
    if expected.get("log_config"):
        expected_driver = expected.get("log_driver")
        if expected_driver and log_config.get("Type") != expected_driver:
            problems.append("container log driver differs (observed=%r expected=%r)" %
                            (log_config.get("Type"), expected_driver))
        if log_config.get("Config") != expected["log_config"]:
            problems.append("container log configuration differs (observed=%r expected=%r)" %
                            (log_config.get("Config"), expected["log_config"]))
    if config.get("User", "") != expected["user"]:
        problems.append("container user differs")
    env = {}
    for item in config.get("Env") or []:
        key, separator, value = item.partition("=")
        if separator:
            env[key] = value
    if any(env.get(key) != value for key, value in expected["env"].items()):
        problems.append("container environment differs")
    labels = config.get("Labels") or {}
    if any(labels.get(key) != value for key, value in expected["labels"].items()):
        problems.append("container labels differ")

    if host.get("NetworkMode") != "none":
        problems.append("container network mode is not none")
    if not host.get("ReadonlyRootfs") or host.get("Privileged"):
        problems.append("read-only root or privileged mode differs")
    if _capability_set(host.get("CapDrop")) != {"ALL"} or _capability_set(host.get("CapAdd")) != _capability_set(expected["cap_add"]):
        problems.append("container capabilities differ (observed_add=%r observed_drop=%r expected_add=%r)" %
                        (host.get("CapAdd"), host.get("CapDrop"), expected["cap_add"]))
    if set(host.get("GroupAdd") or []) != set(expected["group_add"]):
        problems.append("container supplementary groups differ")
    if host.get("Memory") != expected["memory_bytes"]:
        problems.append("container memory limit differs")
    if host.get("NanoCpus") != expected["nano_cpus"]:
        problems.append("container CPU limit differs")
    if host.get("PidsLimit") != expected["pids_limit"]:
        problems.append("container PID limit differs")
    if host.get("ShmSize") != expected["shm_bytes"]:
        problems.append("container shared-memory limit differs")
    if host.get("AutoRemove") is not True:
        problems.append("container auto-remove setting differs")
    if host.get("PidMode") not in (None, "") or host.get("Privileged") is not False:
        problems.append("container PID namespace or privilege setting differs")

    observed_security = list(host.get("SecurityOpt") or [])
    expected_security = list(expected["security_options"])
    observed_other = set()
    observed_seccomp = []
    for item in observed_security:
        if item.startswith("seccomp="):
            observed_seccomp.append(item.partition("=")[2])
        else:
            observed_other.add("no-new-privileges:true" if item == "no-new-privileges" else item)
    expected_other = {item for item in expected_security if not item.startswith("seccomp=")}
    expected_seccomp = [item.partition("=")[2] for item in expected_security if item.startswith("seccomp=")]
    if not expected_seccomp:
        seccomp_matches = not observed_seccomp
    elif len(expected_seccomp) == 1 and len(observed_seccomp) == 1:
        actual_profile = observed_seccomp[0]
        if actual_profile.startswith("{"):
            try:
                seccomp_matches = digest(json.loads(actual_profile)) == expected.get("seccomp_policy_digest")
            except (ValueError, TypeError):
                seccomp_matches = False
        else:
            seccomp_matches = str(Path(actual_profile).resolve()) == str(Path(expected_seccomp[0]).resolve())
    else:
        seccomp_matches = False
    if observed_other != expected_other or not seccomp_matches:
        problems.append("container security options differ (observed_non_seccomp=%r expected_non_seccomp=%r seccomp_policy_matches=%s)" %
                        (sorted(observed_other), sorted(expected_other), seccomp_matches))

    actual_tmpfs = host.get("Tmpfs") or {}
    if set(actual_tmpfs) != set(expected["tmpfs"]) or any(
            _tmpfs_options(actual_tmpfs.get(path, "")) != _tmpfs_options(options)
            for path, options in expected["tmpfs"].items()):
        problems.append("container tmpfs settings differ (intended=%r effective=%r)" %
                        ({path: sorted(_tmpfs_options(options)) for path, options in expected["tmpfs"].items()},
                         {path: sorted(_tmpfs_options(options)) for path, options in actual_tmpfs.items()}))

    intended_mounts = [_canonical_mount(item, observed=False) for item in expected["mounts"]]
    effective_mounts = [_canonical_mount(item, observed=True) for item in (info.get("Mounts") or [])]
    # tmpfs mounts are verified through HostConfig.Tmpfs; some engines also list them here.
    effective_mounts = [item for item in effective_mounts
                        if item["type"] != "tmpfs" and not _is_docker_runtime_mount(item)]

    intended_by_target = {item["target"]: item for item in intended_mounts}
    effective_by_target = {}
    mount_problems = []
    for item in effective_mounts:
        if item["target"] in effective_by_target:
            mount_problems.append("duplicate effective mount at %s" % item["target"])
        else:
            effective_by_target[item["target"]] = item
    for target in sorted(set(intended_by_target) | set(effective_by_target)):
        intended = intended_by_target.get(target)
        effective = effective_by_target.get(target)
        if intended is None:
            mount_problems.append("unexpected mount at %s (type=%s read_only=%s)" %
                                  (target, effective["type"], effective["read_only"]))
            continue
        if effective is None:
            mount_problems.append("missing mount at %s" % target)
            continue
        if intended["type"] != effective["type"]:
            mount_problems.append("mount type differs at %s (intended=%s effective=%s)" %
                                  (target, intended["type"], effective["type"]))
            continue
        if intended["read_only"] != effective["read_only"]:
            mount_problems.append("mount read-only state differs at %s (intended=%s effective=%s)" %
                                  (target, intended["read_only"], effective["read_only"]))
        if _canonical_propagation(intended["propagation"]) != _canonical_propagation(effective["propagation"]):
            mount_problems.append("mount propagation differs at %s (intended=%r effective=%r)" %
                                  (target, intended["propagation"], effective["propagation"]))
        if intended["type"] == "volume":
            if intended["source"] != effective["source"]:
                mount_problems.append("volume identity differs at %s (intended=%s effective=%s)" %
                                      (target, intended["source"], effective["source"]))
        elif intended["type"] == "bind":
            if intended["source"] == effective["source"]:
                continue
            if not _is_docker_desktop_staged_source(effective["source"]):
                mount_problems.append("bind source differs at %s (intended=%s effective=%s)" %
                                      (target, intended["source"], effective["source"]))
                continue
            if content_verifier is None:
                mount_problems.append("staged bind mount at %s cannot be content-verified without a trusted verifier" % target)
                continue
            verified, detail = content_verifier(target)
            if not verified:
                mount_problems.append("staged bind mount content at %s could not be independently verified: %s" %
                                      (target, detail))
    if mount_problems:
        problems.append("effective container mounts differ (intended=%s effective=%s): %s" %
                        (json.dumps(intended_mounts, sort_keys=True),
                         json.dumps(effective_mounts, sort_keys=True), "; ".join(mount_problems)))
    networks = set(((info.get("NetworkSettings") or {}).get("Networks") or {}).keys())
    if networks and networks != {"none"}:
        problems.append("effective container network attachments differ")
    return problems


def _exported_mount_digest(engine, container, target, destination):
    """Digest a mount's content from a daemon export, hashed by this trusted host process.

    The Docker daemon (not the untrusted application process) reads the mounted content, and
    the manifest/digest is computed here on the host. Returns (digest, problem).
    """
    copied = _docker(engine, ["cp", container + ":" + target + "/.", str(destination)], timeout=30)
    if copied.returncode != 0:
        return None, "docker daemon could not export %s: %s" % (target, (copied.stderr or "")[-300:])
    try:
        return digest(manifest(destination)), None
    except (OSError, ValueError) as exc:
        return None, "exported content for %s cannot be manifested: %s" % (target, exc)


def _mount_content_verifier(engine, container, expected_digests):
    """Build a fail-closed verifier mapping each mount target to its own trusted digest."""
    def verify(target):
        expected = expected_digests.get(target)
        if expected is None:
            return False, "no trusted digest is defined for mount target " + str(target)
        with tempfile.TemporaryDirectory(prefix="asent-mount-verify-") as verify_dir:
            actual, problem = _exported_mount_digest(engine, container, target, verify_dir)
        if problem:
            return False, problem
        if actual != expected:
            return False, "content digest mismatch for %s (observed=%s expected=%s)" % (target, actual, expected)
        return True, actual
    return verify


def _not_found(kind, stderr):
    text = (stderr or "").lower()
    common = ("no such object", "no such container", "no such volume", "no such network")
    return any(token in text for token in common)


def _inspect_resource(engine, kind, name):
    args = ["volume", "inspect", name] if kind == "volume" else ["inspect", name]
    try:
        result = _docker(engine, args, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc), None
    if result.returncode != 0:
        return (False, result.stderr[-1000:], result.returncode) if _not_found(kind, result.stderr) else (None, result.stderr[-1000:], result.returncode)
    return True, result.stdout[-1000:], result.returncode


REMOVAL_CONFIRM_ATTEMPTS = 10
REMOVAL_CONFIRM_INTERVAL_SECONDS = 0.2


def _remove_resource(engine, kind, name):
    """Always issue name-based removal, then independently verify absence.

    Docker can still report the resource immediately after removal: a container created with
    --rm is removed asynchronously, and its volume cannot be removed until that finishes.
    Retry the same name-based removal for a bounded period; if the resource is still present
    afterwards the result stays unconfirmed, so the caller still fails closed.
    """
    command = ["volume", "rm", "--force", name] if kind == "volume" else ["rm", "--force", name]
    removal_code = None
    removal_error = None
    exists = None
    inspection = None
    inspect_code = None
    attempts = 0
    while attempts < REMOVAL_CONFIRM_ATTEMPTS:
        attempts += 1
        try:
            removal = _docker(engine, command, timeout=20)
            removal_code = removal.returncode
            removal_error = removal.stderr[-1000:]
        except (OSError, subprocess.SubprocessError) as exc:
            removal_code = None
            removal_error = str(exc)
        exists, inspection, inspect_code = _inspect_resource(engine, kind, name)
        if exists is False:
            break
        if attempts < REMOVAL_CONFIRM_ATTEMPTS:
            time.sleep(REMOVAL_CONFIRM_INTERVAL_SECONDS)
    return {"kind": kind, "name": name, "remove_returncode": removal_code,
            "remove_error": removal_error or None, "post_inspect_returncode": inspect_code,
            "post_inspect": inspection, "confirmed_absent": exists is False,
            "removal_attempts": attempts}


def _cleanup_resources(engine, app_name, runner_name, volume_name, shutdown_log_path=None):
    records = []
    app_before, app_inspection, app_inspect_code = _inspect_resource(engine, "container", app_name)
    clean_stop = False
    shutdown_log = None
    if app_before is True:
        try:
            details, problem = _inspect_container(engine, app_name)
            running = bool(details and (details.get("State") or {}).get("Running"))
            if running:
                log_box = {}

                def _capture_logs():
                    try:
                        log_box["result"] = _docker(engine, ["logs", "--follow", "--tail", "200", app_name], timeout=15)
                    except (OSError, subprocess.SubprocessError) as exc:
                        log_box["error"] = str(exc)

                log_thread = threading.Thread(target=_capture_logs, daemon=True)
                log_thread.start()
                time.sleep(0.05)
                stopped = _docker(engine, ["stop", "--time", "3", app_name], timeout=10)
                log_thread.join(timeout=5)
                logs = log_box.get("result")
                if logs is None and stopped.returncode == 0:
                    logs = _docker(engine, ["logs", "--tail", "200", app_name], timeout=10)
                if logs is not None:
                    shutdown_log = logs.stdout + logs.stderr
                    clean_stop = stopped.returncode == 0 and logs.returncode == 0 and "ASENT_APP_STOPPED" in shutdown_log
                    if shutdown_log_path:
                        try:
                            Path(shutdown_log_path).write_text(shutdown_log[-12000:])
                        except OSError:
                            pass
        except (OSError, subprocess.SubprocessError):
            pass
    records.append(_remove_resource(engine, "container", runner_name))
    app_record = _remove_resource(engine, "container", app_name)
    app_record["pre_inspect_returncode"] = app_inspect_code
    app_record["pre_inspect"] = app_inspection
    records.append(app_record)
    records.append(_remove_resource(engine, "volume", volume_name))
    return {"confirmed": all(item["confirmed_absent"] for item in records), "resources": records,
            "clean_stop": clean_stop, "shutdown_log": shutdown_log}


class _ExecutionAbort(Exception):
    def __init__(self, result):
        super().__init__(result.get("reason", "SATRA isolated execution aborted"))
        self.result = result


def _with_cleanup_result(result, cleanup, container_evidence):
    result = result or _failure("isolated execution ended without a result", container_evidence=container_evidence)
    container_evidence["cleanup"] = cleanup
    container_evidence["cleanup_confirmed"] = cleanup["confirmed"]
    container_evidence["clean_stop"] = cleanup["clean_stop"]
    if cleanup["shutdown_log"] is not None:
        shutdown_path = cleanup.get("shutdown_log_path")
        if shutdown_path:
            container_evidence["shutdown_log"] = shutdown_path
        else:
            container_evidence["shutdown_log_text"] = cleanup["shutdown_log"]
    if cleanup["confirmed"] and (cleanup["clean_stop"] or not result.get("available")):
        return result
    result["pre_cleanup_result"] = {key: result.get(key) for key in ("available", "exit_code", "passed", "failed", "errors", "reason")}
    result["available"] = False
    result["exit_code"] = None
    problems = ["%s %s remains or its removal could not be confirmed" % (item["kind"], item["name"])
                for item in cleanup["resources"] if not item["confirmed_absent"]]
    if not cleanup["clean_stop"] and result["pre_cleanup_result"].get("available"):
        problems.append("application shutdown evidence unavailable or unclean stop")
    cleanup_reason = "cleanup unconfirmed: " + "; ".join(problems)
    previous = result.get("reason") or ("pytest execution returned exit code %s" % result.get("pre_cleanup_result", {}).get("exit_code"))
    result["reason"] = previous + "; " + cleanup_reason
    result["cleanup_error"] = cleanup_reason
    return result


def _safe_app_copy(root, destination, frozen_files):
    """Copy only eligible frozen app files; excluded runtime/cache files are not mounted."""
    source = Path(root) / "app"
    destination = Path(destination)
    if not source.is_dir() or source.is_symlink():
        raise ValueError("InvoiceHub snapshot has no regular app/ directory")
    for base, dirs, names in os.walk(source, followlinks=False):
        if any((Path(base) / name).is_symlink() for name in dirs + names):
            raise ValueError("symlink in InvoiceHub app source is not supported")
    destination.mkdir(parents=True)
    for relative in sorted(frozen_files):
        relative_path = PurePosixPath(relative)
        if relative_path.is_absolute() or ".." in relative_path.parts:
            raise ValueError("unsafe path in frozen InvoiceHub app manifest")
        source_file = source.joinpath(*relative_path.parts)
        if source_file.is_symlink() or not source_file.is_file():
            raise ValueError("frozen InvoiceHub app file is missing or unsafe")
        target = destination.joinpath(*relative_path.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_file, target, follow_symlinks=False)


def _selected_files(suite, selected):
    suite = Path(suite)
    available = {path.stem for path in suite.glob("test_*.py") if path.is_file()}
    if selected == "all":
        paths = ["asent_assurance"]
    elif isinstance(selected, str):
        requested = {selected}
        paths = ["asent_assurance/" + selected + ".py"] if selected in available else ["asent_assurance"]
    elif isinstance(selected, (set, frozenset, list, tuple)):
        requested = {item for item in selected if isinstance(item, str)}
        paths = (["asent_assurance/" + name + ".py" for name in sorted(requested)]
                 if requested and requested <= available else ["asent_assurance"])
    else:
        paths = ["asent_assurance"]
    result = []
    for item in paths:
        if item == "asent_assurance":
            result.extend(sorted(suite.glob("test_*.py")))
        else:
            result.append(suite / Path(item).name)
    return paths, result


def _expected_nodeids(test_files):
    """Static expected IDs for the bounded InvoiceHub suite; dynamic parametrization fails closed."""
    found = []
    for path in test_files:
        if not path.is_file() or path.is_symlink():
            raise ValueError("selected frozen trusted test is missing or unsafe")
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError) as exc:
            raise ValueError("selected trusted test cannot be inventoried: " + str(exc)) from exc
        relative = "asent_assurance/" + path.name
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                if node.decorator_list:
                    raise ValueError("decorated/dynamic trusted tests are unsupported by the InvoiceHub isolated adapter")
                found.append(f"{relative}::{node.name}")
            elif isinstance(node, ast.ClassDef):
                for child in node.body:
                    if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                        if node.decorator_list or child.decorator_list:
                            raise ValueError("decorated/dynamic trusted tests are unsupported by the InvoiceHub isolated adapter")
                        found.append(f"{relative}::{node.name}::{child.name}")
    if not found:
        raise ValueError("trusted selection contains no statically identifiable tests")
    return sorted(found)


def _read_manifest(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
                return None
            with os.fdopen(fd, "r", closefd=False, encoding="utf-8") as handle:
                value = json.load(handle)
        finally:
            os.close(fd)
        return value if isinstance(value, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def _nodeid_key(value):
    parts = str(value).split("::")
    if len(parts) < 2:
        return None
    module = Path(parts[0]).stem
    return "::".join([module, *parts[1:]])


def _junit_key(case):
    classname = str(case.get("classname") or "").split(".")[-1]
    name = str(case.get("name") or "")
    return f"{classname}::{name}" if classname and name else None


def _ready(engine, name, run_id, snapshot_id, execution_id, timeout=20):
    expected = f"ASENT_READY:{run_id}:{snapshot_id}:{execution_id}"
    expected_privileges = "ASENT_APP_PRIVS:uid=10001;gid=10002;cap_eff=0000000000000000;cap_prm=0000000000000000;cap_bnd=0000000000000000"
    expected_probe = ("ASENT_APP_ISOLATION:trusted_read=DENIED:FileNotFoundError;results_read=DENIED:FileNotFoundError;"
                      "results_write=DENIED:FileNotFoundError;socket_replace=DENIED:PermissionError")
    deadline = time.monotonic() + timeout
    last = "application container did not report readiness"
    while time.monotonic() < deadline:
        inspect = _docker(engine, ["inspect", "--format", "{{.State.Running}}", name])
        if inspect.returncode != 0 or inspect.stdout.strip() != "true":
            logs = _docker(engine, ["logs", "--tail", "100", name])
            last = (logs.stdout + logs.stderr)[-4000:] or "application container exited before readiness"
            return False, last
        logs = _docker(engine, ["logs", "--tail", "100", name])
        combined = logs.stdout + logs.stderr
        if expected in combined.splitlines() and expected_privileges in combined.splitlines() and expected_probe in combined.splitlines():
            return True, combined[-4000:]
        time.sleep(0.15)
    logs = _docker(engine, ["logs", "--tail", "100", name])
    return False, (logs.stdout + logs.stderr)[-4000:] or last


def run_isolated(root, output, *, adapter, trusted_tests_dir, pytest_ini=None, selected="all", image,
                 timeout=40, memory="512m", trusted_data=None, run_id=None, execution_role="candidate",
                 contract_digest=None, suite_digest=None, extra_tests=None, seccomp=True, engine="docker"):
    """Run frozen tests in one container against a separate InvoiceHub application container.

    The application only receives app/ (read-only), bounded tmpfs data, the server code, and its
    per-run UDS volume. Only the pytest container receives trusted tests and /results.
    """
    started = time.perf_counter()
    if adapter != APP_ADAPTER:
        return _failure("no isolated application adapter for this frozen base configuration")
    if engine != "docker" or not shutil.which("docker"):
        return _failure("InvoiceHub process isolation requires the Docker engine")
    if not isinstance(run_id, str) or not run_id:
        return _failure("gate run identity is unavailable")
    try:
        snapshot_manifest = manifest(root)
        snapshot_id = digest(snapshot_manifest)
        expected_app_manifest = {name[len("app/"):]: value for name, value in snapshot_manifest.items()
                                 if name.startswith("app/")}
        if not expected_app_manifest:
            return _failure("InvoiceHub snapshot has no eligible app/ files")
        app_snapshot_digest = digest(expected_app_manifest)
        suite_files = sorted(Path(trusted_tests_dir).rglob("*"))
        suite_material = {path.relative_to(trusted_tests_dir).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in suite_files if path.is_file() and not path.is_symlink()}
        if pytest_ini is not None:
            suite_material["@pytest.ini"] = hashlib.sha256(Path(pytest_ini).read_bytes()).hexdigest()
        for name, value in (trusted_data or {}).items():
            suite_material["@trusted-data/" + name] = hashlib.sha256(value).hexdigest()
        if extra_tests:
            suite_material.update({"extra/" + name: hashlib.sha256(value if isinstance(value, bytes) else str(value).encode()).hexdigest()
                                   for name, value in extra_tests.items()})
        actual_suite_digest = digest(suite_material)
        if suite_digest is not None and suite_digest != actual_suite_digest:
            return _failure("trusted suite digest changed before isolated execution")
        suite_digest = actual_suite_digest
        if not contract_digest:
            return _failure("frozen contract digest is missing")
        image_id = _image_id(engine, image)
        if image_id is None:
            return _failure("SATRA gate image identity could not be verified")
        targets, selected_files = _selected_files(trusted_tests_dir, selected)
        expected_nodeids = _expected_nodeids(selected_files)
        seccomp_args, seccomp_error = pytest_runner.get_seccomp_docker_args(seccomp)
        if seccomp_error or not seccomp_args:
            return _failure("required SATRA seccomp profile unavailable or invalid: " + str(seccomp_error or "not enabled"))
        seccomp_path = Path(seccomp_args[1].split("=", 1)[1]).resolve()
        seccomp_sha256 = hashlib.sha256(seccomp_path.read_bytes()).hexdigest()
    except Exception as exc:
        return _failure("isolated execution preflight failed: " + str(exc))

    run_id = run_id[:64]
    execution_id = execution_role + "-" + uuid.uuid4().hex[:24]
    short = uuid.uuid4().hex[:20]
    app_name = "asent-satra-app-" + short
    runner_name = "asent-satra-test-" + short
    volume_name = "asent-satra-uds-" + short
    result_dir = Path(output)
    result_dir.mkdir(parents=True, exist_ok=True)
    for filename in ("app.stdout.log", "app.stderr.log", "runner.stdout.log", "runner.stderr.log"):
        (result_dir / filename).write_text("")
    container_evidence = {"engine": engine, "app_name": app_name, "runner_name": runner_name,
                          "app_image_id": image_id, "runner_image_id": image_id,
                          "app_network": "none", "runner_network": "none", "app_socket": APP_SOCKET,
                          "socket_volume": volume_name, "results_mount": "runner-only", "trusted_mount": "runner-only",
                          "snapshot_id": snapshot_id, "app_snapshot_digest": app_snapshot_digest,
                          "app_startup_log": str(result_dir / "app.stdout.log")}
    result = None
    try:
        # Docker Desktop rewrites /tmp binds and can remap runner paths sharing the app scratch root.
        with tempfile.TemporaryDirectory(prefix="asent-satra-isolated-", dir=Path.home()) as scratch,              tempfile.TemporaryDirectory(prefix="asent-satra-runner-", dir=Path.home()) as runner_scratch,              tempfile.TemporaryDirectory(prefix="asent-results-", dir=pytest_runner._results_parent()[0], ignore_cleanup_errors=True) as results:
            scratch = Path(scratch)
            app_source = scratch / "app"
            _safe_app_copy(root, app_source, expected_app_manifest)
            copied_app_digest = digest(manifest(app_source))
            container_evidence["copied_app_snapshot_digest"] = copied_app_digest
            if copied_app_digest != app_snapshot_digest:
                raise _ExecutionAbort(_failure("copied application snapshot digest differs from the frozen snapshot",
                                               container_evidence=container_evidence))

            service_source = scratch / "asent-app"
            service_source.mkdir()
            bootstrap_bytes = Path(__file__).with_name("invoicehub_service.py").read_bytes()
            protocol_bytes = Path(__file__).with_name("uds_protocol.py").read_bytes()
            (service_source / "invoicehub_service.py").write_bytes(bootstrap_bytes)
            (service_source / "uds_protocol.py").write_bytes(protocol_bytes)
            bootstrap_sha256 = hashlib.sha256(bootstrap_bytes).hexdigest()
            protocol_sha256 = hashlib.sha256(protocol_bytes).hexdigest()
            # Each bind mount has its own trusted tree digest; /app does not verify /asent-app.
            service_snapshot_digest = digest(manifest(service_source))
            trusted_root, plugin_root = pytest_runner._trusted_layout(runner_scratch, trusted_tests_dir, pytest_ini,
                                                                       trusted_data, extra_tests)
            app_expected_mount_digests = {"/app": app_snapshot_digest,
                                          "/asent-app": service_snapshot_digest}
            runner_expected_mount_digests = {"/trusted": digest(manifest(trusted_root)),
                                             "/asent": digest(manifest(plugin_root)),
                                             "/results": digest(manifest(results))}
            app_command = ["python", "-I", "/asent-app/invoicehub_service.py"]
            app_env = {"ASENT_RUN_ID": run_id, "ASENT_SNAPSHOT_ID": snapshot_id,
                       "ASENT_EXECUTION_ID": execution_id}
            app_mounts = [
                {"type": "bind", "source": str(app_source.resolve()), "target": "/app", "read_only": True},
                {"type": "bind", "source": str(service_source.resolve()), "target": "/asent-app", "read_only": True},
                {"type": "volume", "source": volume_name, "target": "/run/asent", "read_only": False},
            ]
            app_tmpfs = {"/tmp": "rw,nosuid,nodev,noexec,size=64m",
                         "/app-data": "rw,nosuid,nodev,noexec,size=64m,uid=%d,gid=%d,mode=0700" % (APP_UID, APP_GID)}
            app_cap_add = ["CHOWN", "SETUID", "SETGID", "SETPCAP"]
            app_labels = {"org.asent.satra.run": run_id, "org.asent.satra.role": "application"}

            env_values = {
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "/asent",
                "ASENT_SATRA_TRUSTED": "/trusted", "ASENT_SATRA_ISOLATED": "1",
                "ASENT_APP_SOCKET": APP_SOCKET, "ASENT_RUN_ID": run_id, "ASENT_SNAPSHOT_ID": snapshot_id,
                "ASENT_EXECUTION_ID": execution_id, "ASENT_CONTRACT_DIGEST": contract_digest,
                "ASENT_SUITE_DIGEST": suite_digest, "ASENT_IMAGE_ID": image_id,
                "ASENT_EXECUTION_ROLE": execution_role, "ASENT_TEST_MANIFEST": "/results/test-manifest.json",
                "ASENT_LAUNCH_CONFIG_DIGEST": "<computed-after-configuration>",
            }
            runner_command = ["python", "-P", "-s", "-m", "pytest", "-q", "-o", "addopts=", "-c", "/trusted/pytest.ini",
                              "--rootdir=/trusted", "--confcutdir=/trusted", "-p", "no:cacheprovider", "-p", pytest_runner.TRUSTED_PLUGIN,
                              "--junitxml=/results/results.xml", *["/trusted/" + target for target in targets]]
            runner_mounts = [
                {"type": "bind", "source": str(Path(trusted_root).resolve()), "target": "/trusted", "read_only": True},
                {"type": "bind", "source": str(Path(plugin_root).resolve()), "target": "/asent", "read_only": True},
                {"type": "bind", "source": str(Path(results).resolve()), "target": "/results", "read_only": False},
                {"type": "volume", "source": volume_name, "target": "/run/asent", "read_only": True},
            ]
            runner_user_args = pytest_runner.container_user_args(engine)
            runner_user = runner_user_args[1] if runner_user_args else ""
            runner_group_add = [str(RUNNER_GID)]
            seccomp_policy_digest = digest(json.loads(seccomp_path.read_text(encoding="utf-8")))
            app_config = {
                "image_id": image_id, "command": app_command, "entrypoint": None, "user": "", "group_add": [],
                "env": {**app_env, "ASENT_LAUNCH_CONFIG_DIGEST": "<computed-after-configuration>"},
                "labels": app_labels, "network_mode": "none", "readonly_rootfs": True, "privileged": False,
                "cap_drop": ["ALL"], "cap_add": app_cap_add,
                "security_options": ["no-new-privileges:true", "seccomp=" + str(seccomp_path)],
                "seccomp_policy_digest": seccomp_policy_digest,
                "memory_bytes": _memory_bytes(memory), "nano_cpus": 1_000_000_000, "pids_limit": 64,
                "shm_bytes": 16 * 1024 * 1024, "auto_remove": True, "tmpfs": app_tmpfs,
                "mounts": app_mounts, "workdir": "/app",
                "log_driver": "json-file", "log_config": {"max-size": "1m", "max-file": "1"},
            }
            runner_config = {
                "image_id": image_id, "command": runner_command, "entrypoint": None, "user": runner_user,
                "group_add": runner_group_add, "env": env_values,
                "labels": {"org.asent.satra.run": run_id, "org.asent.satra.role": "trusted-runner"},
                "network_mode": "none", "readonly_rootfs": True, "privileged": False,
                "cap_drop": ["ALL"], "cap_add": [],
                "security_options": ["no-new-privileges:true", "seccomp=" + str(seccomp_path)],
                "seccomp_policy_digest": seccomp_policy_digest,
                "memory_bytes": _memory_bytes(memory), "nano_cpus": 1_000_000_000, "pids_limit": 64,
                "shm_bytes": 16 * 1024 * 1024, "auto_remove": True,
                "tmpfs": {"/tmp": "rw,nosuid,nodev,noexec,size=64m"}, "mounts": runner_mounts,
                "workdir": "/trusted",
            }
            launch_config = _launch_identity(
                image_id=image_id, bootstrap_sha256=bootstrap_sha256, protocol_sha256=protocol_sha256,
                seccomp_path=seccomp_path, seccomp_sha256=seccomp_sha256,
                app_config=app_config, runner_config=runner_config)
            launch_config_digest = digest(launch_config)
            container_evidence["intended_launch_configuration"] = launch_config
            container_evidence["launch_config_digest"] = launch_config_digest
            app_env["ASENT_LAUNCH_CONFIG_DIGEST"] = launch_config_digest
            env_values["ASENT_LAUNCH_CONFIG_DIGEST"] = launch_config_digest
            app_config["env"]["ASENT_LAUNCH_CONFIG_DIGEST"] = launch_config_digest
            runner_config["env"]["ASENT_LAUNCH_CONFIG_DIGEST"] = launch_config_digest

            def _env_args(values):
                return [arg for key, value in values.items() for arg in ("-e", key + "=" + value)]

            def _mount_args(mounts):
                return [arg for item in mounts for arg in ("-v", item["source"] + ":" + item["target"] + ":" + ("ro" if item["read_only"] else "rw"))]

            common = ["--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                      *seccomp_args, "--memory", memory, "--cpus", "1", "--pids-limit", "64", "--shm-size", "16m"]
            app_create = [engine, "create", "--rm", "--name", app_name,
                          "--log-driver", "json-file",
                          "--log-opt", "max-size=1m", "--log-opt", "max-file=1",
                          "--label", "org.asent.satra.run=" + run_id,
                          "--label", "org.asent.satra.role=application",
                          *common, *[arg for cap in app_cap_add for arg in ("--cap-add", cap)],
                          *[arg for path, options in app_tmpfs.items() for arg in ("--tmpfs", path + ":" + options)],
                          *_mount_args(app_mounts), "-w", "/app", *_env_args(app_env), image_id, *app_command]
            container_evidence["application_command"] = app_create
            container_evidence["application_mounts"] = app_mounts
            container_evidence["runner_mounts"] = runner_mounts
            container_evidence["runner_command"] = [engine, "create", "--rm", "--name", runner_name,
                          "--label", "org.asent.satra.run=" + run_id,
                          "--label", "org.asent.satra.role=trusted-runner", *runner_user_args,
                          "--group-add", str(RUNNER_GID), *common,
                          "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m", *_mount_args(runner_mounts),
                          "-w", "/trusted", *_env_args(env_values), image_id, *runner_command]
            runner_create = container_evidence["runner_command"]
            container_evidence["effective_runtime_config"] = {}

            volume_attempted = True
            volume = _docker(engine, ["volume", "create", "--label", "org.asent.satra.run=" + run_id,
                                      "--label", "org.asent.satra.role=application-socket", volume_name])
            if volume.returncode != 0:
                raise _ExecutionAbort(_failure("could not create isolated UDS volume: " + volume.stderr[-1000:],
                                               container_evidence=container_evidence))
            if hashlib.sha256(seccomp_path.read_bytes()).hexdigest() != seccomp_sha256:
                raise _ExecutionAbort(_failure("SATRA seccomp profile changed during container preparation",
                                               container_evidence=container_evidence))

            app_create_attempted = True
            created = _docker(engine, app_create[1:], timeout=30)
            if created.returncode != 0:
                raise _ExecutionAbort(_failure("application container creation failed: " + created.stderr[-2000:],
                                               container_evidence=container_evidence))
            app_info, inspect_error = _inspect_container(engine, app_name)
            if app_info is None:
                raise _ExecutionAbort(_failure("application effective Docker configuration unavailable: " + inspect_error,
                                               container_evidence=container_evidence))
            container_evidence["expected_mount_content_digests"] = {
                "application": app_expected_mount_digests, "trusted_runner": runner_expected_mount_digests}
            mismatches = _verify_effective_config(
                app_info, app_config,
                content_verifier=_mount_content_verifier(engine, app_name, app_expected_mount_digests))
            container_evidence["effective_runtime_config"]["application"] = {
                "verified": not mismatches, "mismatches": mismatches, "observed_image_id": app_info.get("Image"),
                "network_mode": (app_info.get("HostConfig") or {}).get("NetworkMode"),
                "mounts": app_info.get("Mounts"), "security_opt": (app_info.get("HostConfig") or {}).get("SecurityOpt"),
                "user": (app_info.get("Config") or {}).get("User"),
                "groups": (app_info.get("HostConfig") or {}).get("GroupAdd"),
                "cap_add": (app_info.get("HostConfig") or {}).get("CapAdd"),
                "cap_drop": (app_info.get("HostConfig") or {}).get("CapDrop"),
                "limits": {key: (app_info.get("HostConfig") or {}).get(key) for key in
                           ("Memory", "NanoCpus", "PidsLimit", "ShmSize")},
                "tmpfs": (app_info.get("HostConfig") or {}).get("Tmpfs"),
            }
            if mismatches:
                raise _ExecutionAbort(_failure("application effective Docker configuration mismatch: " + "; ".join(mismatches),
                                               container_evidence=container_evidence))
            if hashlib.sha256(seccomp_path.read_bytes()).hexdigest() != seccomp_sha256:
                raise _ExecutionAbort(_failure("SATRA seccomp profile changed before application start",
                                               container_evidence=container_evidence))
            start_app = _docker(engine, ["start", app_name], timeout=30)
            if start_app.returncode != 0:
                raise _ExecutionAbort(_failure("application container start failed: " + start_app.stderr[-2000:],
                                               container_evidence=container_evidence))
            ready, app_logs = _ready(engine, app_name, run_id, snapshot_id, execution_id)
            (result_dir / "app.stdout.log").write_text(app_logs)
            if not ready:
                raise _ExecutionAbort(_failure("application startup/readiness failed: " + (app_logs[-1000:] or "no readiness marker"),
                                               container_evidence=container_evidence))
            container_evidence["application_isolation_probe"] = next(
                (line for line in app_logs.splitlines() if line.startswith("ASENT_APP_ISOLATION:")), None)

            runner_create_attempted = True
            created = _docker(engine, runner_create[1:], timeout=30)
            if created.returncode != 0:
                raise _ExecutionAbort(_failure("trusted runner container creation failed: " + created.stderr[-2000:],
                                               container_evidence=container_evidence))
            runner_info, inspect_error = _inspect_container(engine, runner_name)
            if runner_info is None:
                raise _ExecutionAbort(_failure("trusted runner effective Docker configuration unavailable: " + inspect_error,
                                               container_evidence=container_evidence))
            mismatches = _verify_effective_config(
                runner_info, runner_config,
                content_verifier=_mount_content_verifier(engine, runner_name, runner_expected_mount_digests))
            container_evidence["effective_runtime_config"]["trusted_runner"] = {
                "verified": not mismatches, "mismatches": mismatches, "observed_image_id": runner_info.get("Image"),
                "network_mode": (runner_info.get("HostConfig") or {}).get("NetworkMode"),
                "mounts": runner_info.get("Mounts"), "security_opt": (runner_info.get("HostConfig") or {}).get("SecurityOpt"),
                "user": (runner_info.get("Config") or {}).get("User"),
                "groups": (runner_info.get("HostConfig") or {}).get("GroupAdd"),
                "cap_add": (runner_info.get("HostConfig") or {}).get("CapAdd"),
                "cap_drop": (runner_info.get("HostConfig") or {}).get("CapDrop"),
                "limits": {key: (runner_info.get("HostConfig") or {}).get(key) for key in
                           ("Memory", "NanoCpus", "PidsLimit", "ShmSize")},
                "tmpfs": (runner_info.get("HostConfig") or {}).get("Tmpfs"),
            }
            if mismatches:
                raise _ExecutionAbort(_failure("trusted runner effective Docker configuration mismatch: " + "; ".join(mismatches),
                                               container_evidence=container_evidence))
            if hashlib.sha256(seccomp_path.read_bytes()).hexdigest() != seccomp_sha256:
                raise _ExecutionAbort(_failure("SATRA seccomp profile changed before trusted runner start",
                                               container_evidence=container_evidence))

            try:
                runner_result = _docker(engine, ["start", "--attach", runner_name], timeout=timeout + 20)
            except subprocess.TimeoutExpired as exc:
                out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout or ""
                err = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr or ""
                (result_dir / "runner.stdout.log").write_text(out[-12000:])
                (result_dir / "runner.stderr.log").write_text(err[-4000:])
                raise _ExecutionAbort(_failure("trusted runner timed out or was interrupted",
                                               container_evidence=container_evidence))
            (result_dir / "runner.stdout.log").write_text(runner_result.stdout[-12000:])
            (result_dir / "runner.stderr.log").write_text(runner_result.stderr[-4000:])
            tests, problem, data = pytest_runner._load_results(Path(results) / "results.xml", runner_result.returncode)
            runner_manifest = _read_manifest(Path(results) / "test-manifest.json")
            expected_identity = {"version": 1, "run_id": run_id, "snapshot_id": snapshot_id,
                                "execution_id": execution_id, "contract_digest": contract_digest,
                                "suite_digest": suite_digest, "image_id": image_id,
                                "launch_config_digest": launch_config_digest,
                                "execution_role": execution_role}
            if problem:
                raise _ExecutionAbort(_failure("trusted runner results are unavailable or invalid: " + problem,
                                               pytest_exit_code=runner_result.returncode,
                                               stdout=runner_result.stdout[-12000:], stderr=runner_result.stderr[-4000:],
                                               container_evidence=container_evidence))
            if not runner_manifest or any(runner_manifest.get(key) != value for key, value in expected_identity.items()):
                raise _ExecutionAbort(_failure("trusted runner test manifest identity is incomplete or inconsistent",
                                               pytest_exit_code=runner_result.returncode, container_evidence=container_evidence))
            reported_ids = runner_manifest.get("nodeids")
            if (not isinstance(reported_ids, list) or not all(isinstance(item, str) for item in reported_ids) or
                    len(reported_ids) != len(set(reported_ids))):
                raise _ExecutionAbort(_failure("trusted runner test manifest has no valid test ID list",
                                               container_evidence=container_evidence))
            expected_keys = {_nodeid_key(item) for item in expected_nodeids}
            reported_keys = {_nodeid_key(item) for item in reported_ids}
            actual_keys = {_junit_key(item) for item in tests}
            if (None in expected_keys | reported_keys | actual_keys or reported_keys != expected_keys or
                    actual_keys != expected_keys or len(tests) != len(actual_keys)):
                raise _ExecutionAbort(_failure("executed trusted test IDs do not match the host-expected frozen suite inventory",
                                               expected_test_ids=expected_nodeids, reported_test_ids=reported_ids,
                                               actual_test_ids=sorted(actual_keys - {None}), container_evidence=container_evidence))
            (result_dir / "junit.xml").write_bytes(data)
            (result_dir / "test-manifest.json").write_text(json.dumps(runner_manifest, indent=2, sort_keys=True) + "\n")
            result = {"available": True, "exit_code": runner_result.returncode, "tests": tests,
                      "passed": sum(item["status"] == "PASS" for item in tests),
                      "failed": sum(item["status"] == "FAIL" for item in tests),
                      "errors": sum(item["status"] == "ERROR" for item in tests),
                      "skipped": sum(item["status"] == "SKIP" for item in tests),
                      "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                      "backend": "docker-two-container-uds", "isolation": "separate application and trusted test-runner containers; network none; seccomp",
                      "junit_path": str(result_dir / "junit.xml"), "junit_sha256": hashlib.sha256(data).hexdigest(),
                      "stdout": runner_result.stdout[-12000:], "stderr": runner_result.stderr[-4000:],
                      "command": runner_create, "container_evidence": container_evidence,
                      "attestation": {**expected_identity, "app_snapshot_id": snapshot_id,
                                      "app_snapshot_digest": app_snapshot_digest,
                                      "copied_app_snapshot_digest": copied_app_digest,
                                      "expected_test_ids": expected_nodeids, "executed_test_ids": reported_ids,
                                      "bootstrap_sha256": bootstrap_sha256, "protocol_sha256": protocol_sha256,
                                      "seccomp_sha256": seccomp_sha256,
                                      "application_isolation_probe": container_evidence.get("application_isolation_probe"),
                                      "protocol_version": 1, "socket_permissions": "root:20001 0660; parent root:20001 0750",
                                      "candidate_capabilities": "effective, permitted, and bounding sets verified zero by app bootstrap"}}
            if result["errors"]:
                result.update(available=False, exit_code=None, pytest_exit_code=runner_result.returncode,
                              reason="trusted runner encountered an application transport/protocol error; incomplete evidence cannot support a decision")
    except _ExecutionAbort as exc:
        result = exc.result
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
        result = _failure("isolated execution failed: " + str(exc), container_evidence=container_evidence)
    finally:
        cleanup = _cleanup_resources(engine, app_name, runner_name, volume_name,
                                     shutdown_log_path=result_dir / "app.shutdown.log")
        cleanup["shutdown_log_path"] = str(result_dir / "app.shutdown.log") if cleanup["shutdown_log"] is not None else None
        result = _with_cleanup_result(result, cleanup, container_evidence)
    return result
