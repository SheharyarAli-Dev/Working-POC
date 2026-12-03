import socket
import struct
import threading

import pytest

from backend.satra.uds_protocol import MAX_FRAME_BYTES, ProtocolError, recv_message, send_message


def test_protocol_round_trip_uses_length_prefixed_json():
    left, right = socket.socketpair()
    try:
        sender = threading.Thread(target=send_message, args=(left, {"version": 1, "body": "ok"}))
        sender.start()
        assert recv_message(right) == {"version": 1, "body": "ok"}
        sender.join()
    finally:
        left.close()
        right.close()


def test_protocol_rejects_oversized_and_truncated_frames():
    left, right = socket.socketpair()
    try:
        left.sendall(struct.pack("!I", MAX_FRAME_BYTES + 1))
        with pytest.raises(ProtocolError, match="size"):
            recv_message(right)
    finally:
        left.close()
        right.close()

    left, right = socket.socketpair()
    try:
        left.sendall(struct.pack("!I", 10) + b"{}")
        left.close()
        with pytest.raises(ProtocolError, match="truncated"):
            recv_message(right)
    finally:
        right.close()


def test_protocol_rejects_duplicate_json_keys():
    left, right = socket.socketpair()
    try:
        body = b'{"version":1,"version":2}'
        left.sendall(struct.pack("!I", len(body)) + body)
        with pytest.raises(ProtocolError, match="duplicate"):
            recv_message(right)
    finally:
        left.close()
        right.close()
