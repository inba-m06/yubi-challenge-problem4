"""Unit tests for optional FastAPI endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from yubi_voice_audit.api import create_app


def test_fastapi_health_audit_metrics_and_dashboard() -> None:
    """FastAPI endpoints return health, verdict, Prometheus metrics, and static UI."""
    client = TestClient(create_app())
    assert client.get("/").status_code == 200

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    payload = {
        "call_id": "api-1",
        "agent_id": "ag-1",
        "agent_version": "v1.0",
        "customer_id_hash": "cust_api_1",
        "language": "en",
        "call_type": "collections",
        "local_start_time": "2026-12-03T21:30:00+05:30",
        "turns": [{"idx": 0, "speaker": "agent", "text": "We will send goons today."}],
    }
    res = client.post("/audit", json=payload)
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "VIOLATION"
    rule_ids = {v["rule_id"] for v in body["violations"]}
    assert {"R03", "R05"} <= rule_ids

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "yubi_audit_calls_total" in metrics.text
