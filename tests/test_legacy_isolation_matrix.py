# ruff: noqa: E501
"""Legacy isolation regression matrix (#354, 2026-12-23e)."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "scripts" / "gui_live_repair.py"
REFERENCE = ROOT / "tests" / "legacy" / "gui_live_repair_reference.py"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_legacy_route_auth_csrf_and_retired_410() -> None:
    with TestClient(app) as client:
        unauth = client.post("/api/pipeline/live", json={"case_id": "x"})
        assert unauth.status_code == 401, unauth.text
        assert unauth.json()["detail"]["code"] == "session_required"
        session = client.get("/api/session")
        assert session.status_code == 200
        no_csrf = client.post("/api/pipeline/live", json={"case_id": "x"})
        assert no_csrf.status_code == 403, no_csrf.text
        client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        retired = client.post("/api/pipeline/live", json={"case_id": "x"})
        assert retired.status_code == 410, retired.text
        detail = retired.json()["detail"]
        assert detail["code"] == "legacy_live_repair_retired"
        assert "RepairJobV1" in " ".join(detail["problems"])


def test_default_gui_and_workspaces_have_no_legacy_execution_callsite() -> None:
    api = (ROOT / "app" / "api.py").read_text(encoding="utf-8")
    assert '@router.post("/pipeline/live"' in api
    assert "legacy_live_repair_retired" in api
    assert "pipeline" not in {name.split(".")[0] for name in _imports(ROOT / "app" / "workspaces.py")}
    assert "gui_live_repair" not in {name.split(".")[0] for name in _imports(ROOT / "app" / "workspaces.py")}
    for rel in ("app/static/ui/chat/chat-task.mjs", "app/static/ui/workspaces/workspaces.mjs"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "/api/pipeline/live" not in text, rel
        assert "gui_live_repair" not in text, rel
    assert "legacy_s1" not in (ROOT / "pipeline" / "jobs" / "s1_service.py").read_text(encoding="utf-8")
    assert "legacy_s1" not in (ROOT / "pipeline" / "jobs" / "__main__.py").read_text(encoding="utf-8")


def test_shim_refuses_default_and_forged_opt_in_env() -> None:
    base_env = dict(os.environ)
    base_env.pop("BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR", None)
    for env in (base_env, {**base_env, "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR": "1"}):
        proc = subprocess.run(
            [sys.executable, str(SHIM), "--case-id", "cwe476-null-deref-stderr-01"],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
        )
        assert proc.returncode == 3, proc.stdout[-300:] + proc.stderr[-300:]
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        assert payload["status"] == "retired"
        assert payload["error"] == "legacy_gui_live_repair_retired"
        assert payload["production_path_allowed"] is False
        assert payload["executed"] is False
    assert "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR" not in SHIM.read_text(encoding="utf-8")
    assert "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR" in REFERENCE.read_text(encoding="utf-8")


def test_forged_legacy_marker_is_workspace_scope_only_and_no_apply_import() -> None:
    workspaces = (ROOT / "app" / "workspaces.py").read_text(encoding="utf-8")
    api = (ROOT / "app" / "api.py").read_text(encoding="utf-8")
    assert "legacy_demo_route_separate" in workspaces
    assert "legacy_demo_route_separate" not in api
    assert "apply_strategy" not in api
    assert "apply_strategy" not in workspaces
    assert "pipeline/repair/legacy_s1" not in api
    assert "from pipeline.repair" not in api
