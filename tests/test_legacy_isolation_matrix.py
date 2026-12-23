# ruff: noqa: E501
"""Legacy isolation regression matrix (#354, 2026-12-23e; reject-path extension 2026-12-24).

Covers the #354 retirement boundary end to end:

* /api/pipeline/live is retired (401/403 auth+CSRF, 410 with RepairJobV1 guidance);
* default GUI/workspaces have no legacy execution callsite and product code
  (app/, pipeline/jobs/) has no legacy_s1/apply_strategy/benchmark import;
* scripts/gui_live_repair.py always refuses, including forged opt-in env;
* legacy_demo_route_separate exists only as a workspace 409 refusal;
* legacy CLI/GUI/replay remain isolated facades and cannot restore old product
  execution;
* every legacy reject path leaves Apply=0 and Outcome=0.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import inspect
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import pipeline_replay, workspaces
from app.main import app
from pipeline.jobs import s1_service
from pipeline.repair import apply_plan, s1_engine

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "scripts" / "gui_live_repair.py"
REFERENCE = ROOT / "tests" / "legacy" / "gui_live_repair_reference.py"
LEGACY_MARKER = "legacy_demo_route_separate"
LEGACY_ENGINE_IMPORTERS = {
    "pipeline/repair/legacy_s1_cli.py",
    "benchmark/b-line/tools/strategy_engine.py",
}


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def _outcome_snapshot() -> dict[str, str]:
    """Hash every persisted Outcome-like file under var/tasks and var/artifacts."""
    snapshot: dict[str, str] = {}
    for directory in (ROOT / "var" / "tasks", workspaces.TASK_ARTIFACT_ROOT):
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if path.is_file() and "outcome" in path.name.lower():
                snapshot[path.relative_to(ROOT).as_posix()] = hashlib.sha256(
                    path.read_bytes()
                ).hexdigest()
    return snapshot


def _legacy_upload(client: TestClient) -> dict:
    fixture = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"

    def b64(data: bytes) -> str:
        return base64.b64encode(data).decode("ascii")

    response = client.post(
        "/api/tasks/upload",
        json={
            "binary_name": "vuln.elf",
            "binary_base64": b64(fixture.read_bytes()),
            "defect": "overflow",
            "case_files": [
                {
                    "name": "regression.json",
                    "content_base64": b64(json.dumps({"valid": ["", "A"]}).encode()),
                },
                {
                    "name": "poc.json",
                    "content_base64": b64(json.dumps({"invalid": ["A" * 64]}).encode()),
                },
            ],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


class _ApplySpy:
    """Spy on the real GUI runner / Jobs service / Apply boundaries."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def reset(self) -> None:
        self.calls.clear()

    def handler(self, name: str):
        def spy(*args, **kwargs):
            self.calls.append(name)
            raise AssertionError("Apply/runner boundary invoked: " + name)

        return spy


@pytest.fixture()
def apply_spy(monkeypatch: pytest.MonkeyPatch) -> _ApplySpy:
    spy = _ApplySpy()
    monkeypatch.setattr(workspaces, "_spawn_runner", spy.handler("workspaces._spawn_runner"))
    monkeypatch.setattr(s1_service, "execute_s1_job", spy.handler("s1_service.execute_s1_job"))
    monkeypatch.setattr(s1_engine, "apply_strategy", spy.handler("s1_engine.apply_strategy"))
    monkeypatch.setattr(apply_plan, "apply_guard_plan", spy.handler("apply_plan.apply_guard_plan"))
    return spy


@pytest.fixture()
def session_client() -> TestClient:
    with TestClient(app) as client:
        session = client.get("/api/session")
        assert session.status_code == 200
        client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield client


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

    # No app product module imports any pipeline module or calls apply_strategy.
    for path in (ROOT / "app").rglob("*.py"):
        imports = _imports(path)
        assert not any(name == "pipeline" or name.startswith("pipeline.") for name in imports), path
        text = path.read_text(encoding="utf-8")
        assert "apply_strategy" not in text, path
        assert "gui_live_repair_reference" not in text, path

    # pipeline/jobs is product code and may only import the current s1_engine,
    # never the legacy engine/CLI or the benchmark facade.
    for path in (ROOT / "pipeline" / "jobs").rglob("*.py"):
        imports = _imports(path)
        assert not any(
            "legacy_s1" in name or "gui_live_repair" in name or name.startswith("benchmark")
            for name in imports
        ), path

    # No static asset calls the retired live route or the legacy driver.
    for path in (ROOT / "app" / "static").rglob("*"):
        if path.is_file() and path.suffix in {".mjs", ".js", ".html", ".css"}:
            text = path.read_text(encoding="utf-8")
            assert "/api/pipeline/live" not in text, path
            assert "gui_live_repair" not in text, path

    # scripts/ must not import legacy modules; only the retired shim is special.
    for path in (ROOT / "scripts").rglob("*.py"):
        if path == SHIM:
            continue
        imports = _imports(path)
        assert not any(
            "legacy_s1" in name or "gui_live_repair" in name for name in imports
        ), path
        text = path.read_text(encoding="utf-8")
        assert "gui_live_repair_reference" not in text, path
        assert "strategy_engine" not in text, path


def test_shim_refuses_default_and_forged_opt_in_env(tmp_path: Path) -> None:
    base_env = dict(os.environ)
    base_env.pop("BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR", None)
    assert not any(
        name.startswith(("pipeline", "benchmark", "app")) for name in _imports(SHIM)
    )
    envs = [("default", base_env)] + [
        (f"forged-{value}", {**base_env, "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR": value})
        for value in ("1", "true", "yes")
    ]
    for label, env in envs:
        out = tmp_path / ("out-" + label)
        proc = subprocess.run(
            [
                sys.executable,
                str(SHIM),
                "--case-id",
                "cwe476-null-deref-stderr-01",
                "--out",
                str(out),
            ],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
        )
        assert proc.returncode == 3, label + ": " + proc.stdout[-300:] + proc.stderr[-300:]
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        assert payload["status"] == "retired", label
        assert payload["error"] == "legacy_gui_live_repair_retired", label
        assert payload["production_path_allowed"] is False, label
        assert payload["executed"] is False, label
        assert not out.exists(), label
    assert "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR" not in SHIM.read_text(encoding="utf-8")
    assert "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR" in REFERENCE.read_text(encoding="utf-8")


def test_forged_legacy_marker_is_workspace_scope_only_and_no_apply_import() -> None:
    workspaces_src = (ROOT / "app" / "workspaces.py").read_text(encoding="utf-8")
    api = (ROOT / "app" / "api.py").read_text(encoding="utf-8")
    assert LEGACY_MARKER in workspaces_src
    assert LEGACY_MARKER not in api
    assert "apply_strategy" not in api
    assert "apply_strategy" not in workspaces_src
    assert "pipeline/repair/legacy_s1" not in api
    assert "from pipeline.repair" not in api

    # The marker is only ever raised inside a workspace 409 WorkspaceError.
    raises = re.findall(
        r'WorkspaceError\(\s*409,\s*"' + LEGACY_MARKER + r'"', workspaces_src
    )
    assert raises and len(raises) == workspaces_src.count(LEGACY_MARKER)
    for path in (ROOT / "app").rglob("*.py"):
        if path.name == "workspaces.py":
            continue
        assert LEGACY_MARKER not in path.read_text(encoding="utf-8"), path
    for path in (ROOT / "app" / "static").rglob("*"):
        if path.is_file() and path.suffix in {".mjs", ".js", ".html", ".css"}:
            assert LEGACY_MARKER not in path.read_text(encoding="utf-8"), path


def test_legacy_marker_is_409_only_and_never_dispatches(
    session_client: TestClient, apply_spy: _ApplySpy
) -> None:
    body = _legacy_upload(session_client)
    job_id = body["job_id"]
    assert body["task"]["intake_mode"] == "legacy_fixture_demo"
    assert body["repair_job"]["intake_mode"] == "legacy_fixture_demo"
    assert apply_spy.calls == []

    task_path = ROOT / "var" / "tasks" / f"{job_id}.json"
    task_before = task_path.read_bytes()
    artifact_dir = workspaces.TASK_ARTIFACT_ROOT / job_id
    artifact_files_before = (
        sorted(str(p.relative_to(artifact_dir)) for p in artifact_dir.rglob("*"))
        if artifact_dir.is_dir()
        else []
    )
    listing_before = session_client.get("/api/workspaces/jobs")
    assert listing_before.status_code == 200
    assert all(row.get("job_id") != job_id for row in listing_before.json()["jobs"])
    outcomes_before = _outcome_snapshot()

    calls = [
        ("get", f"/api/workspaces/jobs/{job_id}", {}),
        ("put", f"/api/workspaces/jobs/{job_id}/authoring-request", {"json": {}}),
        ("post", f"/api/workspaces/jobs/{job_id}/authoring", {"json": {}}),
        ("post", f"/api/workspaces/jobs/{job_id}/approve", {"json": {}}),
        ("post", f"/api/workspaces/jobs/{job_id}/start", {"json": {}}),
        ("post", f"/api/workspaces/jobs/{job_id}/cancel", {"json": {}}),
    ]
    for method, path, kwargs in calls:
        response = getattr(session_client, method)(path, **kwargs)
        assert response.status_code == 409, (method, path, response.text)
        assert response.json()["detail"]["code"] == LEGACY_MARKER, (method, path)
        assert apply_spy.calls == [], (method, path, apply_spy.calls)
        assert _outcome_snapshot() == outcomes_before, (method, path)

    # A non-legacy missing job is a plain 404, never the legacy 409 marker.
    missing = session_client.get("/api/workspaces/jobs/tsk_0000000000000000")
    assert missing.status_code == 404, missing.text
    assert missing.json()["detail"]["code"] != LEGACY_MARKER

    assert task_path.read_bytes() == task_before
    artifact_files_after = (
        sorted(str(p.relative_to(artifact_dir)) for p in artifact_dir.rglob("*"))
        if artifact_dir.is_dir()
        else []
    )
    assert artifact_files_after == artifact_files_before
    assert not (artifact_dir / "outcome-v2.json").exists()
    listing_after = session_client.get("/api/workspaces/jobs")
    assert listing_after.status_code == 200
    assert listing_after.json() == listing_before.json()
    assert apply_spy.calls == []


def test_legacy_cli_gui_and_replay_cannot_restore_old_execution(
    tmp_path: Path,
) -> None:
    # Legacy engine CLI/importers: only the compatibility facade and the CLI
    # itself may import the legacy engine; no app/pipeline/jobs/scripts code.
    legacy_cli = ROOT / "pipeline" / "repair" / "legacy_s1_cli.py"
    assert "pipeline.repair.legacy_s1_engine" in _imports(legacy_cli)
    assert not any(
        name.startswith(("pipeline.verify", "pipeline.jobs", "pipeline.ai", "app", "benchmark"))
        for name in _imports(legacy_cli)
    )
    for directory in ("app", "pipeline", "scripts", "benchmark"):
        for path in (ROOT / directory).rglob("*.py"):
            rel = path.relative_to(ROOT).as_posix()
            if rel == "pipeline/repair/legacy_s1_engine.py" or rel in LEGACY_ENGINE_IMPORTERS:
                continue
            imports = _imports(path)
            assert not any(
                "legacy_s1_engine" in name or "legacy_s1_cli" in name for name in imports
            ), rel

    # The benchmark strategy-engine CLI is never invoked by product code.
    for directory in ("app", "pipeline/jobs", "scripts"):
        for path in (ROOT / directory).rglob("*.py"):
            if path == SHIM:
                continue
            assert "strategy_engine" not in path.read_text(encoding="utf-8"), path

    # Legacy CLI reject path: invalid request exits 2 and writes no output.
    out = tmp_path / "legacy-cli-out"
    outcomes_before = _outcome_snapshot()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pipeline.repair.legacy_s1_cli",
            "--artifact",
            str(tmp_path / "missing-strategy.json"),
            "--case-dir",
            str(tmp_path / "missing-case"),
            "--out",
            str(out),
        ],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 2, proc.stdout[-300:] + proc.stderr[-300:]
    assert not out.exists()
    assert _outcome_snapshot() == outcomes_before

    # Legacy GUI: the external reference launcher never invokes an in-repo
    # legacy driver or the retired live route.
    start_legacy = (ROOT / "scripts" / "start-legacy-gui.sh").read_text(encoding="utf-8")
    assert "BINARYREPAIR_LEGACY_DIR" in start_legacy
    assert "gui_live_repair.py" not in start_legacy
    assert "/api/pipeline/live" not in start_legacy

    # Replay is a frozen-candidate guest re-run only: stdlib-only imports, no
    # legacy engine, no live/apply mode, no task/Outcome writes, and its
    # verdict stays legacy_replay_evidence / claim_status unverified.
    replay_path = ROOT / "app" / "pipeline_replay.py"
    replay_imports = _imports(replay_path)
    assert not any(
        name.startswith(("pipeline", "app", "benchmark")) for name in replay_imports
    )
    replay_src = replay_path.read_text(encoding="utf-8")
    for token in (
        "legacy_s1",
        "gui_live_repair",
        "apply_strategy",
        "pipeline.repair",
        "pipeline.jobs",
        "pipeline.ai",
        "pipeline/live",
        "RepairJobOutcomeV2",
        "outcome",
        "approval",
        "release",
        "/api/tasks",
    ):
        assert token not in replay_src, token
    assert '"legacy_replay_evidence"' in replay_src
    assert '"claim_status": "unverified"' in replay_src
    assert list(inspect.signature(pipeline_replay.run_replay).parameters) == [
        "limactl",
        "vm",
        "timeout",
        "case_id",
    ]


def test_every_legacy_reject_path_is_apply_and_outcome_zero(
    session_client: TestClient,
    apply_spy: _ApplySpy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Positive control: the spies capture real calls and stop before execution.
    with pytest.raises(AssertionError, match="Apply/runner boundary invoked"):
        s1_service.execute_s1_job(None, None)
    assert apply_spy.calls == ["s1_service.execute_s1_job"]
    apply_spy.reset()

    outcomes_before = _outcome_snapshot()
    tasks_before = session_client.get("/api/tasks")
    jobs_before = session_client.get("/api/workspaces/jobs")
    assert tasks_before.status_code == 200 and jobs_before.status_code == 200
    tasks_snapshot = tasks_before.json()
    jobs_snapshot = jobs_before.json()

    # /api/pipeline/live: method, anonymous, CSRF, malformed-JSON and retired
    # body variants all reject without any Apply/Outcome or state change.
    with TestClient(app) as anonymous:
        assert anonymous.get("/api/pipeline/live").status_code == 405
        for body in (None, {}, {"case_id": "x", "mode": "live"}):
            kwargs = {} if body is None else {"json": body}
            response = anonymous.post("/api/pipeline/live", **kwargs)
            assert response.status_code == 401, response.text
            assert response.json()["detail"]["code"] == "session_required"
    with TestClient(app) as session_only:
        assert session_only.get("/api/session").status_code == 200
        no_csrf = session_only.post("/api/pipeline/live", json={"case_id": "x"})
        assert no_csrf.status_code == 403, no_csrf.text
        assert no_csrf.json()["detail"]["code"] == "request_forbidden"
        wrong_csrf = session_only.post(
            "/api/pipeline/live",
            json={"case_id": "x"},
            headers={"x-csrf-token": "0" * 64},
        )
        assert wrong_csrf.status_code == 403, wrong_csrf.text
        assert wrong_csrf.json()["detail"]["code"] == "request_forbidden"
    for kwargs in (
        {},
        {"json": {}},
        {"json": {"mode": "live"}},
        {"json": {"case_id": "cwe476-null-deref-stderr-01", "mode": "live"}},
        {"json": {"mode": "replay"}},
    ):
        response = session_client.post("/api/pipeline/live", **kwargs)
        assert response.status_code == 410, response.text
        detail = response.json()["detail"]
        assert detail["code"] == "legacy_live_repair_retired"
        assert any("/api/pipeline/live" in item for item in detail["problems"])
        assert any("RepairJobV1" in item for item in detail["problems"])
    malformed = session_client.post(
        "/api/pipeline/live",
        content="{not-json",
        headers={"content-type": "application/json"},
    )
    assert malformed.status_code == 422, malformed.text
    for method in ("put", "patch", "delete"):
        assert getattr(session_client, method)("/api/pipeline/live").status_code == 405
    assert apply_spy.calls == []
    assert _outcome_snapshot() == outcomes_before

    # /api/pipeline/replay: auth rejects and an unavailable guest reject path.
    with TestClient(app) as anonymous:
        assert anonymous.post("/api/pipeline/replay").status_code == 401
    with TestClient(app) as session_only:
        assert session_only.get("/api/session").status_code == 200
        assert session_only.post("/api/pipeline/replay").status_code == 403

    def _replay_unavailable() -> dict:
        raise pipeline_replay.ReplayError("guest unavailable in reject-path test")

    monkeypatch.setattr(pipeline_replay, "run_replay", _replay_unavailable)
    replay = session_client.post("/api/pipeline/replay")
    assert replay.status_code == 503, replay.text
    assert replay.json()["detail"]["code"] == "pipeline_replay_unavailable"
    assert apply_spy.calls == []
    assert _outcome_snapshot() == outcomes_before
    assert session_client.get("/api/tasks").json() == tasks_snapshot
    assert session_client.get("/api/workspaces/jobs").json() == jobs_snapshot
    assert apply_spy.calls == []
