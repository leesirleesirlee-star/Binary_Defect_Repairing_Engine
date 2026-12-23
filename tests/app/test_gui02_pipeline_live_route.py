"""GUI-02 route-security automation for the retired /api/pipeline/live route."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import workspaces
from app.main import app
from pipeline.jobs import s1_service
from pipeline.repair import apply_plan, s1_engine
from schemas import outcome_semantics as osem

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"
_spec = importlib.util.spec_from_file_location(
    "gui02_four_surface_support", Path(__file__).with_name("p0_four_surface_support.py")
)
assert _spec is not None and _spec.loader is not None
support = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(support)

ROUTE = "/api/pipeline/live"
LEGACY_BODY = {"case_id": "cwe476-null-deref-stderr-01", "mode": "live"}


class ApplySpy:
    """Spy on the real GUI runner / Jobs service / Apply boundaries."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    @property
    def count(self) -> int:
        return len(self.calls)

    def reset(self) -> None:
        self.calls.clear()

    def handler(self, name: str):
        def spy(*args: Any, **kwargs: Any) -> Any:
            self.calls.append(name)
            raise AssertionError("Apply/runner boundary invoked: " + name)

        return spy


@pytest.fixture()
def apply_spy(monkeypatch: pytest.MonkeyPatch) -> ApplySpy:
    spy = ApplySpy()
    monkeypatch.setattr(workspaces, "_spawn_runner", spy.handler("workspaces._spawn_runner"))
    monkeypatch.setattr(s1_service, "execute_s1_job", spy.handler("s1_service.execute_s1_job"))
    monkeypatch.setattr(s1_engine, "apply_strategy", spy.handler("s1_engine.apply_strategy"))
    monkeypatch.setattr(
        apply_plan, "apply_guard_plan", spy.handler("apply_plan.apply_guard_plan")
    )
    return spy


@pytest.fixture()
def session_client() -> TestClient:
    with TestClient(app) as client:
        session = client.get("/api/session")
        assert session.status_code == 200
        client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield client


def test_apply_spy_positive_control(apply_spy: ApplySpy) -> None:
    with pytest.raises(AssertionError, match="Apply/runner boundary invoked"):
        s1_service.execute_s1_job(None, None)
    assert apply_spy.calls == ["s1_service.execute_s1_job"]
    assert apply_spy.count == 1
    apply_spy.reset()
    assert apply_spy.count == 0


def test_pipeline_live_get_is_method_not_allowed_without_or_with_session(
    apply_spy: ApplySpy,
) -> None:
    with TestClient(app) as anonymous:
        response = anonymous.get(ROUTE)
        assert response.status_code == 405, response.text
        assert response.status_code != 200
        assert apply_spy.count == 0, apply_spy.calls
    with TestClient(app) as session_only:
        assert session_only.get("/api/session").status_code == 200
        response = session_only.get(ROUTE)
        assert response.status_code == 405, response.text
        assert response.status_code != 200
        assert apply_spy.count == 0, apply_spy.calls


def test_pipeline_live_post_requires_session_and_csrf(apply_spy: ApplySpy) -> None:
    with TestClient(app) as anonymous:
        for body in (None, {}, LEGACY_BODY):
            kwargs = {} if body is None else {"json": body}
            response = anonymous.post(ROUTE, **kwargs)
            assert response.status_code == 401, response.text
            assert response.json()["detail"]["code"] == "session_required"
            assert apply_spy.count == 0, apply_spy.calls

    with TestClient(app) as session_only:
        assert session_only.get("/api/session").status_code == 200
        response = session_only.post(ROUTE, json=LEGACY_BODY)
        assert response.status_code == 403, response.text
        assert response.json()["detail"]["code"] == "request_forbidden"
        assert apply_spy.count == 0, apply_spy.calls

        wrong = session_only.post(
            ROUTE,
            json=LEGACY_BODY,
            headers={"x-csrf-token": "0" * 64},
        )
        assert wrong.status_code == 403, wrong.text
        assert wrong.json()["detail"]["code"] == "request_forbidden"
        assert apply_spy.count == 0, apply_spy.calls


def test_pipeline_live_post_body_variants_are_retired_and_side_effect_free(
    session_client: TestClient,
    apply_spy: ApplySpy,
) -> None:
    tasks_before = session_client.get("/api/tasks")
    jobs_before = session_client.get("/api/workspaces/jobs")
    assert tasks_before.status_code == 200, tasks_before.text
    assert jobs_before.status_code == 200, jobs_before.text
    tasks_snapshot = tasks_before.json()
    jobs_snapshot = jobs_before.json()
    assert apply_spy.count == 0, apply_spy.calls

    variants: list[tuple[str, dict]] = [
        ("no_body", {}),
        ("empty_object", {"json": {}}),
        ("live_mode", {"json": {"mode": "live"}}),
        ("legacy_payload", {"json": LEGACY_BODY}),
        ("replay_mode", {"json": {"mode": "replay"}}),
    ]
    for name, kwargs in variants:
        response = session_client.post(ROUTE, **kwargs)
        assert response.status_code == 410, (name, response.text)
        detail = response.json()["detail"]
        assert detail["code"] == "legacy_live_repair_retired", name
        assert any(ROUTE in item for item in detail["problems"]), name
        assert any("RepairJobV1" in item for item in detail["problems"]), name
        assert apply_spy.count == 0, (name, apply_spy.calls)

    malformed = session_client.post(
        ROUTE,
        content="{not-json",
        headers={"content-type": "application/json"},
    )
    assert malformed.status_code == 422, malformed.text
    assert malformed.status_code != 200
    assert apply_spy.count == 0, apply_spy.calls

    assert session_client.get("/api/tasks").json() == tasks_snapshot
    assert session_client.get("/api/workspaces/jobs").json() == jobs_snapshot
    assert apply_spy.count == 0, apply_spy.calls


def test_pipeline_live_other_methods_are_method_not_allowed(
    session_client: TestClient,
    apply_spy: ApplySpy,
) -> None:
    for method in ("put", "patch", "delete"):
        response = getattr(session_client, method)(ROUTE)
        assert response.status_code == 405, (method, response.text)
        assert response.status_code != 200
        assert apply_spy.count == 0, (method, apply_spy.calls)


def _write_outcome(client: TestClient, mutate=None) -> tuple[str, Path]:
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    outcome = support.outcome(
        "RepairJobOutcomeV2-verified-example.json", job_id, mutate=mutate
    )
    path = support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    return job_id, path


def test_unknown_scope_claim_is_downgraded_without_verified_label(
    session_client: TestClient,
    apply_spy: ApplySpy,
) -> None:
    def mutate(document: dict[str, Any]) -> None:
        document["claim"]["verified_scope"]["scope_label"] = "UNKNOWN SCOPE"

    job_id, path = _write_outcome(session_client, mutate=mutate)
    assert apply_spy.count == 0, apply_spy.calls
    before = path.read_bytes()
    view = support.workspace(session_client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert "verified_scope_label_mismatch" in ev["integrity"]["issues"]
    assert ev["claim"]["verified_scope"] is None
    _, _, dom = support.gui_for(session_client, job_id)
    support.assert_no_verified_label(dom)
    assert path.read_bytes() == before
    assert apply_spy.count == 0, apply_spy.calls


def test_cross_binary_evidence_bundle_binding_is_downgraded(
    session_client: TestClient,
    apply_spy: ApplySpy,
) -> None:
    body = support.upload(session_client, support.general_payload())
    job_id = body["job_id"]
    bundle = json.loads(
        (EXAMPLES / "RepairVerificationEvidenceBundleV1-example.json").read_text(
            encoding="utf-8"
        )
    )
    bundle["job_id"] = job_id
    bundle["bindings"]["binary_sha256"] = "7" * 64

    def mutate(document: dict[str, Any]) -> None:
        document["bindings"]["verification_evidence_bundle_sha256"] = (
            osem.verification_evidence_bundle_sha256(bundle)
        )

    outcome = support.outcome(
        "RepairJobOutcomeV2-verified-example.json", job_id, mutate=mutate
    )
    bundle_path = support.write_task_artifact(
        job_id, "verification-evidence-bundle.json", bundle
    )
    outcome_path = support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    bundle_before = bundle_path.read_bytes()
    outcome_before = outcome_path.read_bytes()
    ev = support.workspace(session_client, job_id)["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert "evidence_bundle_original_mismatch" in ev["integrity"]["issues"]
    assert ev["claim"]["verified_scope"] is None
    _, _, dom = support.gui_for(session_client, job_id)
    support.assert_no_verified_label(dom)
    assert bundle_path.read_bytes() == bundle_before
    assert outcome_path.read_bytes() == outcome_before
    assert apply_spy.count == 0, apply_spy.calls
