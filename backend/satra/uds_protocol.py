"""Bounded, versioned JSON framing for the InvoiceHub SATRA UDS channel."""
from __future__ import annotations

import json
import socket
import struct
from typing import Any

PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 12 * 1024 * 1024
MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_HEADER_BYTES = 32 * 1024


class ProtocolError(ValueError):
    pass


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError(f"duplicate protocol key: {key}")
        result[key] = value
    return result


def recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ProtocolError("truncated protocol frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_message(sock: socket.socket) -> dict[str, Any]:
    size = struct.unpack("!I", recv_exact(sock, 4))[0]
    if size <= 0 or size > MAX_FRAME_BYTES:
        raise ProtocolError("protocol frame size is invalid")
    raw = recv_exact(sock, size)
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_no_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("protocol frame is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise ProtocolError("protocol message must be an object")
    return value


def send_message(sock: socket.socket, value: dict[str, Any]) -> None:
    try:
        raw = json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise ProtocolError("protocol message is not JSON serializable") from exc
    if not raw or len(raw) > MAX_FRAME_BYTES:
        raise ProtocolError("protocol frame exceeds the size limit")
    sock.sendall(struct.pack("!I", len(raw)) + raw)
