"""Public-entry four-surface coverage for P0-8 residual ART-04/05/06 and EVI-06."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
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
_spec = importlib.util.spec_from_file_location(
    "residual_four_surface_support", Path(__file__).with_name("p0_four_surface_support.py")
)
assert _spec is not None and _spec.loader is not None
support = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(support)


class ApplySpy:
    def __init__(self) -> None:
        self.calls: list[str] = []

    @property
    def count(self) -> int:
        return len(self.calls)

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
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


def _bundle_path(job_id: str) -> Path:
    return ROOT / "var" / "artifacts" / job_id / "verification-evidence-bundle.json"


def _persisted_job(job_id: str) -> dict[str, Any]:
    task_path = ROOT / "var" / "tasks" / (job_id + ".json")
    task = json.loads(task_path.read_text(encoding="utf-8"))
    return task["repair_job"]


def _write_verified(client: TestClient) -> tuple[str, dict[str, Any], Path]:
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    outcome = support.outcome("RepairJobOutcomeV2-verified-example.json", job_id)
    path = support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    return job_id, outcome, path


def _inspect_cli(
    job_id: str, outcome: dict[str, Any], bundle: dict[str, Any] | None
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    payload = {
        "root": str(ROOT),
        "outcome": outcome,
        "evidence_bundle": bundle,
        "job": _persisted_job(job_id),
    }
    proc = subprocess.run(
        [sys.executable, "-m", "pipeline.jobs", "inspect-outcome"],
        cwd=ROOT,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc, json.loads(proc.stdout)


def _four_surface(
    client: TestClient,
    job_id: str,
    expected_issue: str,
    *,
    outcome: dict[str, Any] | None = None,
    bundle: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    outcome_path = ROOT / "var" / "artifacts" / job_id / "outcome-v2.json"
    bundle_path = _bundle_path(job_id)
    if outcome is None:
        outcome = json.loads(outcome_path.read_text(encoding="utf-8"))
    if bundle is None and bundle_path.is_file():
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    outcome_before = outcome_path.read_bytes()
    bundle_before = bundle_path.read_bytes() if bundle_path.is_file() else None

    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert expected_issue in ev["integrity"]["issues"]
    assert ev["integrity"]["ok"] is False
    assert ev["integrity"]["claim_preserved"] is False
    assert ev["integrity"]["verifier_executed"] is False
    assert ev["integrity"]["outcome_mutated"] is False

    _, _, dom = support.gui_for(client, job_id, view=view)
    support.assert_no_verified_label(dom)
    text = support.tab_text(dom, "evidence")
    assert "Candidate CAS integrity failed" in text
    assert expected_issue in text

    proc, cli = _inspect_cli(job_id, outcome, bundle)
    assert proc.returncode == 0
    assert cli["ok"] is False
    assert cli["status"] == "integrity_error"
    assert expected_issue in cli["issues"]
    assert cli["verifier_executed"] is False
    assert cli["outcome_mutated"] is False
    assert cli["job_binary"]["supplied"] is True

    assert outcome_path.read_bytes() == outcome_before
    if bundle_before is not None:
        assert bundle_path.read_bytes() == bundle_before
    return ev, cli


def test_art04_missing_candidate_cas_four_surfaces(
    client: TestClient, apply_spy: ApplySpy
) -> None:
    job_id, outcome, _ = _write_verified(client)
    candidate = ROOT / "var" / "artifacts" / "sha256" / outcome["bindings"]["candidate_sha256"]
    candidate.unlink()
    assert not candidate.exists()
    ev, _ = _four_surface(client, job_id, "candidate_artifact_missing")
    assert ev["integrity"]["candidate"]["available"] is False
    assert not candidate.exists()
    assert apply_spy.count == 0, apply_spy.calls


def test_art05_replaced_candidate_cas_four_surfaces(
    client: TestClient, apply_spy: ApplySpy
) -> None:
    job_id, outcome, _ = _write_verified(client)
    candidate_sha = outcome["bindings"]["candidate_sha256"]
    candidate = ROOT / "var" / "artifacts" / "sha256" / candidate_sha
    tampered = b"replaced-candidate-bytes"
    candidate.write_bytes(tampered)
    ev, _ = _four_surface(client, job_id, "candidate_artifact_sha_mismatch")
    assert ev["integrity"]["candidate"]["actual_sha256"] == hashlib.sha256(tampered).hexdigest()
    assert ev["integrity"]["candidate"]["actual_sha256"] != candidate_sha
    assert candidate.read_bytes() == tampered
    assert apply_spy.count == 0, apply_spy.calls


@pytest.mark.parametrize(
    "scenario, expected_issue",
    [
        ("outcome_candidate_diff", "manifest_candidate_mismatch"),
        ("manifest_candidate_diff", "manifest_candidate_mismatch"),
        ("all_three_inconsistent", "manifest_artifact_sha_mismatch"),
        ("manifest_missing", "manifest_artifact_missing"),
        ("manifest_replaced", "manifest_artifact_sha_mismatch"),
        ("manifest_binding_wrong", "manifest_artifact_missing"),
    ],
)
def test_art06_manifest_candidate_conflicts_four_surfaces(
    client: TestClient, apply_spy: ApplySpy, scenario: str, expected_issue: str
) -> None:
    job_id, outcome, _ = _write_verified(client)
    manifest_sha = outcome["bindings"]["edit_manifest_sha256"]
    manifest_path = ROOT / "var" / "artifacts" / "sha256" / manifest_sha
    if scenario == "outcome_candidate_diff":
        outcome = copy.deepcopy(outcome)
        outcome["bindings"]["candidate_sha256"] = "b" * 64
        support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    elif scenario == "manifest_candidate_diff":
        world = json.loads(manifest_path.read_text(encoding="utf-8"))
        world["preview"]["candidate_sha256_if_applied"] = "b" * 64
        other_bytes = json.dumps(world, sort_keys=True, separators=(",", ":")).encode()
        other_sha = hashlib.sha256(other_bytes).hexdigest()
        (manifest_path.parent / other_sha).write_bytes(other_bytes)
        outcome = copy.deepcopy(outcome)
        outcome["bindings"]["edit_manifest_sha256"] = other_sha
        support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    elif scenario == "all_three_inconsistent":
        outcome = copy.deepcopy(outcome)
        outcome["bindings"]["candidate_sha256"] = "b" * 64
        world = json.loads(manifest_path.read_text(encoding="utf-8"))
        world["preview"]["candidate_sha256_if_applied"] = "c" * 64
        manifest_path.write_text(json.dumps(world), encoding="utf-8")
        support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    elif scenario == "manifest_missing":
        manifest_path.unlink()
    elif scenario == "manifest_replaced":
        manifest_path.write_bytes(b"replaced-manifest-bytes")
    else:
        outcome = copy.deepcopy(outcome)
        outcome["bindings"]["edit_manifest_sha256"] = "d" * 64
        support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    _four_surface(client, job_id, expected_issue)
    assert apply_spy.count == 0, apply_spy.calls


def test_evi06_bundle_internal_binding_mismatch_four_surfaces(
    client: TestClient, apply_spy: ApplySpy
) -> None:
    job_id, outcome, _ = _write_verified(client)
    bundle_path = _bundle_path(job_id)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    bundle["bindings"]["candidate_sha256"] = "7" * 64
    bundle_sha = osem.verification_evidence_bundle_sha256(bundle)
    bundle_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    outcome = copy.deepcopy(outcome)
    outcome["bindings"]["verification_evidence_bundle_sha256"] = bundle_sha
    support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    ev, _ = _four_surface(
        client,
        job_id,
        "evidence_bundle_candidate_mismatch",
        outcome=outcome,
        bundle=bundle,
    )
    assert ev["integrity"]["evidence_bundle"]["computed_sha256"] == bundle_sha
    assert apply_spy.count == 0, apply_spy.calls
