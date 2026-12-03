"""Focused regression tests for backend.main.local_origin CSRF/origin guard."""
from __future__ import annotations

from fastapi.testclient import TestClient

from backend.main import app


def test_same_origin_loopback_port_is_allowed():
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    resp = client.post(
        "/api/runs/nonexistent/events",
        headers={"Origin": "http://127.0.0.1:8765", "Host": "127.0.0.1:8765"},
    )
    assert resp.status_code != 403


def test_external_origin_is_rejected_with_403():
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    resp = client.post(
        "/api/satra/runs",
        json={"scenario": "clean_safe"},
        headers={"Origin": "https://evil.example", "Host": "127.0.0.1:8765"},
    )
    assert resp.status_code == 403
    assert resp.json() == {"detail": "Untrusted origin"}


def test_different_loopback_port_is_rejected_with_403():
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    resp = client.post(
        "/api/satra/runs",
        json={"scenario": "clean_safe"},
        headers={"Origin": "http://127.0.0.1:9999", "Host": "127.0.0.1:8765"},
    )
    assert resp.status_code == 403
    assert resp.json() == {"detail": "Untrusted origin"}


def test_existing_trusted_origins_remain_allowed():
    for origin in ("http://127.0.0.1:8000", "http://localhost:5173"):
        client = TestClient(app, base_url="http://127.0.0.1:8765")
        resp = client.post(
            "/api/runs/nonexistent/events",
            headers={"Origin": origin, "Host": "127.0.0.1:8765"},
        )
        assert resp.status_code != 403
