"""GUI retirement and four-workspace Jobs path acceptance (#283-B / #355)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


def test_legacy_live_route_is_retired_with_410(client: TestClient) -> None:
    response = client.post(
        "/api/pipeline/live",
        json={"case_id": "cwe476-null-deref-stderr-01", "mode": "live"},
    )
    assert response.status_code == 410, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "legacy_live_repair_retired"
    assert any("/api/pipeline/live" in item for item in detail["problems"])
    assert any("RepairJobV1" in item for item in detail["problems"])


def test_legacy_live_action_removed_from_chat_ui_and_probe() -> None:
    task = (ROOT / "app" / "static" / "ui" / "chat" / "chat-task.mjs").read_text(
        encoding="utf-8"
    )
    g4 = (ROOT / "app" / "g4.py").read_text(encoding="utf-8")
    api = (ROOT / "app" / "api.py").read_text(encoding="utf-8")

    assert "/api/pipeline/live" not in task
    assert "pipelineLive" not in task
    assert "pipeline_live" not in task
    assert "runEvolve" not in task
    assert "mode = 'replay'" in task
    assert "mode === 'replay'" in task
    assert "The legacy live repair action is retired" in task
    assert "pipeline_live_supported" not in g4
    assert '@router.post("/pipeline/live"' in api
    assert "legacy_live_repair_retired" in api
    assert "RepairJobV1" in api
    assert '@router.get("/workspaces/jobs"' in api
