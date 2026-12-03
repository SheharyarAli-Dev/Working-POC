"""Trusted pytest-side client for the InvoiceHub application UDS protocol."""
from __future__ import annotations

import base64
import json
import os
import secrets
import socket
import urllib.parse
from itertools import count

from uds_protocol import MAX_BODY_BYTES, MAX_HEADER_BYTES, PROTOCOL_VERSION, ProtocolError, recv_message, send_message

_request_sequence = count(1)


class IsolatedResponse:
    def __init__(self, status_code, headers, body):
        self.status_code = status_code
        self.headers = {str(k).lower(): str(v) for k, v in headers.items()}
        self.content = body
        self.text = body.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self.content.decode("utf-8"))


class IsolatedClient:
    def __init__(self, socket_path=None):
        self.socket_path = socket_path or os.environ.get("ASENT_APP_SOCKET", "/run/asent/app.sock")
        self.run_id = os.environ["ASENT_RUN_ID"]
        self.snapshot_id = os.environ["ASENT_SNAPSHOT_ID"]
        self.execution_id = os.environ["ASENT_EXECUTION_ID"]

    @staticmethod
    def _multipart(files):
        boundary = "asent-" + secrets.token_hex(16)
        chunks = []
        for name, value in files.items():
            if not isinstance(value, tuple) or len(value) < 2:
                raise ValueError("files must use (filename, bytes[, content_type]) tuples")
            filename, content = value[:2]
            content_type = value[2] if len(value) > 2 else "application/octet-stream"
            if not isinstance(content, (bytes, bytearray)):
                raise ValueError("multipart file content must be bytes")
            chunks.extend([
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n".encode(),
                f"Content-Type: {content_type}\r\n\r\n".encode(), bytes(content), b"\r\n",
            ])
        chunks.append(f"--{boundary}--\r\n".encode())
        return b"".join(chunks), f"multipart/form-data; boundary={boundary}"

    def request(self, method, path, *, headers=None, json_body=None, data=None, files=None, params=None, operation="http.request"):
        method = str(method).upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}:
            raise ValueError("unsupported HTTP method")
        path = str(path)
        if params:
            path += ("&" if "?" in path else "?") + urllib.parse.urlencode(params, doseq=True)
        parsed = urllib.parse.urlsplit(path)
        if (not path.startswith("/") or path.startswith("//") or parsed.scheme or parsed.netloc or
                ".." in parsed.path.split("/") or "\x00" in path or "\r" in path or "\n" in path or len(path) > 4096):
            raise ValueError("invalid application path")
        body = b""
        outgoing = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        if any(k not in {"authorization", "accept", "content-type"} for k in outgoing):
            raise ValueError("unsupported request header")
        if json_body is not None:
            body = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            outgoing["content-type"] = "application/json"
        elif files is not None:
            body, outgoing["content-type"] = self._multipart(files)
        elif data is not None:
            body = data if isinstance(data, bytes) else str(data).encode("utf-8")
        if len(body) > MAX_BODY_BYTES or len(json.dumps(outgoing).encode()) > MAX_HEADER_BYTES:
            raise ValueError("request exceeds protocol limits")
        sequence = next(_request_sequence)
        request_id = secrets.token_hex(16)
        request = {
            "version": PROTOCOL_VERSION, "run_id": self.run_id, "snapshot_id": self.snapshot_id,
            "execution_id": self.execution_id, "sequence": sequence, "request_id": request_id,
            "operation": operation, "method": method, "path": path, "headers": outgoing,
            "body_base64": base64.b64encode(body).decode("ascii"),
        }
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
            channel.settimeout(5)
            channel.connect(self.socket_path)
            send_message(channel, request)
            response = recv_message(channel)
        expected = {"version", "run_id", "snapshot_id", "execution_id", "sequence", "request_id", "status", "headers", "body_base64"}
        if set(response) != expected:
            raise ProtocolError("application response has an unexpected schema")
        if (type(response["version"]) is not int or response["version"] != PROTOCOL_VERSION or response["run_id"] != self.run_id or
                response["snapshot_id"] != self.snapshot_id or response["execution_id"] != self.execution_id or
                response["sequence"] != sequence or response["request_id"] != request_id):
            raise ProtocolError("application response identity or sequence does not match this request")
        if type(response["status"]) is not int or not 100 <= response["status"] <= 599:
            raise ProtocolError("application response status is invalid")
        if not isinstance(response["headers"], dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in response["headers"].items()):
            raise ProtocolError("application response headers are invalid")
        if len(json.dumps(response["headers"]).encode()) > MAX_HEADER_BYTES:
            raise ProtocolError("application response headers exceed the limit")
        try:
            response_body = base64.b64decode(response["body_base64"], validate=True)
        except Exception as exc:
            raise ProtocolError("application response body is invalid base64") from exc
        if len(response_body) > MAX_BODY_BYTES:
            raise ProtocolError("application response body exceeds the limit")
        return IsolatedResponse(response["status"], response["headers"], response_body)

    def age_invoice(self, invoice_id, age_seconds):
        return self.request("POST", "/", json_body={"invoice_id": int(invoice_id), "age_seconds": int(age_seconds)},
                            operation="fixture.age_invoice")

    def get(self, path, *, headers=None, params=None):
        return self.request("GET", path, headers=headers, params=params)

    def post(self, path, *, headers=None, json=None, data=None, files=None):
        return self.request("POST", path, headers=headers, json_body=json, data=data, files=files)

    def delete(self, path, *, headers=None, params=None):
        return self.request("DELETE", path, headers=headers, params=params)
