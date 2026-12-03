"""Trusted, minimal InvoiceHub ASGI adapter inside the constrained application container.

It binds the per-run UDS before importing candidate code, then drops to an unprivileged UID. The
socket directory and inode stay owned by root, so candidate code cannot unlink or replace them.
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import secrets
import signal
import socket
import sqlite3
import stat
import sys
import time
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent))
from uds_protocol import MAX_BODY_BYTES, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProtocolError, recv_message, send_message

SOCKET_DIR = Path("/run/asent/transport")
SOCKET_PATH = SOCKET_DIR / "app.sock"
APP_UID, APP_GID, RUNNER_GID = 10001, 10002, 20001


def _drop_to_candidate_uid():
    libc = ctypes.CDLL(None, use_errno=True)
    # Remove the startup-only capabilities from the bounding set before importing candidate code.
    for cap in (0, 6, 7, 8):  # CHOWN, SETGID, SETUID, SETPCAP
        if libc.prctl(24, cap, 0, 0, 0) != 0:  # PR_CAPBSET_DROP
            raise OSError(ctypes.get_errno(), "could not drop a startup capability")
    os.setgroups([])
    os.setresgid(APP_GID, APP_GID, APP_GID)
    os.setresuid(APP_UID, APP_UID, APP_UID)
    with open("/proc/self/status", encoding="ascii") as status:
        values = {line.split(":", 1)[0]: line.split(":", 1)[1].strip() for line in status if ":" in line}
    if int(values["CapEff"], 16) != 0 or int(values["CapPrm"], 16) != 0 or int(values["CapBnd"], 16) != 0:
        raise RuntimeError("candidate application process retained Linux capabilities")
    print("ASENT_APP_PRIVS:uid=%d;gid=%d;cap_eff=%s;cap_prm=%s;cap_bnd=%s" %
          (os.getuid(), os.getgid(), values["CapEff"], values["CapPrm"], values["CapBnd"]), flush=True)


def _probe_isolation():
    """Check denied mounts and socket-path protection as the exact candidate runtime UID."""
    def read_result(path):
        try:
            with open(path, "rb") as handle:
                handle.read(1)
            return "ALLOWED"
        except Exception as exc:
            return "DENIED:" + type(exc).__name__

    try:
        with open("/results/results.xml", "wb") as handle:
            handle.write(b"forged")
        results_write = "ALLOWED"
    except Exception as exc:
        results_write = "DENIED:" + type(exc).__name__
    try:
        SOCKET_PATH.unlink()
        socket_replace = "ALLOWED"
    except Exception as exc:
        socket_replace = "DENIED:" + type(exc).__name__
    trusted_read = read_result("/trusted/asent_assurance/test_security.py")
    results_read = read_result("/results/results.xml")
    report = ("ASENT_APP_ISOLATION:trusted_read=%s;results_read=%s;results_write=%s;socket_replace=%s" %
              (trusted_read, results_read, results_write, socket_replace))
    print(report, flush=True)
    if any(value.startswith("ALLOWED") for value in (trusted_read, results_read, results_write, socket_replace)):
        raise RuntimeError("candidate runtime can access trusted files/results or replace the app socket")
    return report


def _request(message, test_client, identity, seen):
    required = {"version", "run_id", "snapshot_id", "execution_id", "sequence", "request_id", "operation", "method", "path", "headers", "body_base64"}
    if set(message) != required:
        raise ProtocolError("request schema mismatch")
    if type(message.get("version")) is not int or any(message.get(key) != identity[key]
                                                      for key in ("version", "run_id", "snapshot_id", "execution_id")):
        raise ProtocolError("request identity mismatch")
    sequence = message.get("sequence")
    request_id = message.get("request_id")
    if type(sequence) is not int or sequence != identity["sequence"] + 1:
        raise ProtocolError("request sequence is replayed or out of order")
    if not isinstance(request_id, str) or len(request_id) != 32 or request_id in seen or len(seen) >= 10000:
        raise ProtocolError("request id is invalid, replayed, or over the run limit")
    seen.add(request_id)
    operation = message.get("operation")
    if operation == "fixture.age_invoice":
        encoded = message["body_base64"]
        if not isinstance(encoded, str) or len(encoded) > 5500:
            raise ProtocolError("fixture operation body exceeds the limit")
        body = base64.b64decode(encoded, validate=True)
        if len(body) > 4096:
            raise ProtocolError("fixture operation body exceeds the limit")
        payload = json.loads(body.decode("utf-8"))
        if set(payload) != {"invoice_id", "age_seconds"} or type(payload["invoice_id"]) is not int or type(payload["age_seconds"]) is not int:
            raise ProtocolError("archive fixture operation is invalid")
        age = payload["age_seconds"]
        if age < 0 or age > 365 * 24 * 60 * 60:
            raise ProtocolError("archive fixture age is outside its bound")
        with sqlite3.connect("/app-data/invoicehub.sqlite3", timeout=2) as db:
            changed = db.execute("UPDATE invoices SET created=? WHERE id=?", (time.time() - age, payload["invoice_id"])).rowcount
        status, headers, body = (204, {}, b"") if changed == 1 else (404, {}, b"")
    elif operation == "http.request":
        encoded = message["body_base64"]
        if not isinstance(encoded, str) or len(encoded) > ((MAX_BODY_BYTES + 2) // 3) * 4:
            raise ProtocolError("request body exceeds the limit")
        body = base64.b64decode(encoded, validate=True)
        if len(body) > MAX_BODY_BYTES:
            raise ProtocolError("request body exceeds the limit")
        headers = message["headers"]
        if (not isinstance(headers, dict) or any(not isinstance(k, str) for k in headers) or
                set(k.lower() for k in headers) - {"authorization", "accept", "content-type"} or
                any(not isinstance(k, str) or not isinstance(v, str) or len(v) > 8192 for k, v in headers.items())):
            raise ProtocolError("request headers are invalid")
        method, path = message["method"], message["path"]
        if (method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"} or not isinstance(path, str) or
                not path.startswith("/") or path.startswith("//") or len(path) > 4096 or "\x00" in path or ".." in path.split("?", 1)[0].split("/")):
            raise ProtocolError("request method or path is invalid")
        response = test_client.request(method, path, content=body, headers=headers)
        status = response.status_code
        headers = {key.lower(): value for key, value in response.headers.items() if key.lower() in {"content-type", "location"}}
        body = response.content
        if len(body) > MAX_BODY_BYTES:
            raise ProtocolError("application response body exceeds the limit")
    else:
        raise ProtocolError("unsupported protocol operation")
    identity["sequence"] = sequence
    return {"version": PROTOCOL_VERSION, "run_id": identity["run_id"], "snapshot_id": identity["snapshot_id"],
            "execution_id": identity["execution_id"], "sequence": sequence, "request_id": request_id,
            "status": status, "headers": headers, "body_base64": base64.b64encode(body).decode("ascii")}


def main():
    run_id = os.environ["ASENT_RUN_ID"]
    snapshot_id = os.environ["ASENT_SNAPSHOT_ID"]
    execution_id = os.environ["ASENT_EXECUTION_ID"]
    SOCKET_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(SOCKET_DIR, 0, RUNNER_GID)
    os.chmod(SOCKET_DIR, 0o750)
    try:
        SOCKET_PATH.unlink()
    except FileNotFoundError:
        pass
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(SOCKET_PATH))
    os.chown(SOCKET_PATH, 0, RUNNER_GID)
    os.chmod(SOCKET_PATH, 0o660)
    listener.listen(16)
    listener.settimeout(0.5)
    _drop_to_candidate_uid()
    _probe_isolation()

    # This adapter is intentionally fixed to InvoiceHub's reviewed factory; no shell or import
    # expression is accepted from candidate files or candidate configuration.
    # The read-only bind mount is the package directory itself (`/app/`), so its parent is the
    # import root for the reviewed InvoiceHub `app.*` package.
    sys.path.append("/")
    from fastapi.testclient import TestClient
    from app.main import create_app

    app = create_app(data_dir="/app-data", seed=True)
    with TestClient(app, base_url="http://invoicehub.invalid") as test_client:
        print("ASENT_READY:" + ":".join((run_id, snapshot_id, execution_id)), flush=True)
        identity = {"version": PROTOCOL_VERSION, "run_id": run_id, "snapshot_id": snapshot_id,
                    "execution_id": execution_id, "sequence": 0}
        seen = set()
        stopping = False

        def request_stop(_signum, _frame):
            nonlocal stopping
            stopping = True

        signal.signal(signal.SIGTERM, request_stop)
        while not stopping:
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with connection:
                connection.settimeout(5)
                try:
                    request = recv_message(connection)
                    response = _request(request, test_client, identity, seen)
                    send_message(connection, response)
                except Exception as exc:
                    # Malformed or incomplete protocol traffic closes this request; it can never
                    # produce a success-shaped response.
                    print("ASENT_PROTOCOL_REJECT:" + type(exc).__name__, flush=True)
                    continue
    print("ASENT_APP_STOPPED", flush=True)


if __name__ == "__main__":
    main()
