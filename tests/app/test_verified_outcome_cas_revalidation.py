"""GUI Candidate CAS integrity revalidation tests (#355)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import workspaces
from app.main import app
from schemas import outcome_semantics as osem

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"

_spec = importlib.util.spec_from_file_location(
    "cas_integrity_support",
    Path(__file__).with_name("p0_four_surface_support.py"),
)
assert _spec is not None and _spec.loader is not None
support = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(support)


@pytest.fixture()
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


def _write_verified(
    client: TestClient, mutate=None, *, current_capability: bool = False
) -> tuple[str, dict[str, Any], Path]:
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    outcome = support.outcome(
        "RepairJobOutcomeV2-verified-example.json",
        job_id,
        mutate=mutate,
        current_capability=current_capability,
    )
    path = support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    return job_id, outcome, path


def _cas(sha: str) -> Path:
    return ROOT / "var" / "artifacts" / "sha256" / sha


def test_matching_candidate_cas_preserves_verified_claim(client: TestClient) -> None:
    job_id, outcome, path = _write_verified(client, current_capability=True)
    before = path.read_bytes()
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "verified"
    assert ev["claim"]["verification_label"] == "BINARY_REPAIR_VERIFIED"
    assert ev["claim"]["persisted_verification_label"] == "BINARY_REPAIR_VERIFIED"
    assert ev["claim"]["verified_scope"]["scope_label"] == "VERIFIED within declared scope"
    integrity = ev["integrity"]
    assert integrity["applicable"] is True
    assert integrity["ok"] is True
    assert integrity["status"] == "verified"
    assert integrity["claim_preserved"] is True
    assert integrity["issues"] == []
    assert integrity["candidate"]["available"] is True
    assert integrity["candidate"]["actual_sha256"] == outcome["bindings"]["candidate_sha256"]
    assert integrity["manifest"]["candidate_sha256"] == outcome["bindings"]["candidate_sha256"]
    assert integrity["verifier_executed"] is False
    assert integrity["outcome_mutated"] is False
    assert path.read_bytes() == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    text = support.tab_text(dom, "evidence")
    assert "BINARY_REPAIR_VERIFIED" in text
    assert "VERIFIED within declared scope" in text
    assert "legacy_s1_historical_verified_within_p0_scope" not in text
    assert "Candidate CAS Integrity" in text
    assert "verified" in text


def test_missing_candidate_artifact_downgrades(client: TestClient) -> None:
    job_id, outcome, path = _write_verified(client)
    before = path.read_bytes()
    candidate_sha = outcome["bindings"]["candidate_sha256"]
    _cas(candidate_sha).unlink()
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "verified"
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert "candidate_cas_integrity_failed" in ev["claim"]["reason_codes"]
    assert ev["integrity"]["ok"] is False
    assert ev["integrity"]["status"] == "integrity_error"
    assert "candidate_artifact_missing" in ev["integrity"]["issues"]
    assert path.read_bytes() == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    text = support.tab_text(dom, "evidence")
    assert "Candidate CAS integrity failed" in text
    assert "candidate_artifact_missing" in text
    support.assert_no_verified_label(dom)


def test_replaced_candidate_artifact_downgrades(client: TestClient) -> None:
    job_id, outcome, path = _write_verified(client)
    before = path.read_bytes()
    candidate_sha = outcome["bindings"]["candidate_sha256"]
    _cas(candidate_sha).write_bytes(b"replaced-candidate")
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert "candidate_artifact_sha_mismatch" in ev["integrity"]["issues"]
    assert ev["integrity"]["candidate"]["actual_sha256"] != candidate_sha
    assert path.read_bytes() == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    support.assert_no_verified_label(dom)


def test_missing_and_mismatched_manifest_downgrade(client: TestClient) -> None:
    job_id, outcome, path = _write_verified(client)
    before = path.read_bytes()
    manifest_sha = outcome["bindings"]["edit_manifest_sha256"]
    _cas(manifest_sha).unlink()
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert "manifest_artifact_missing" in ev["integrity"]["issues"]
    assert path.read_bytes() == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    support.assert_no_verified_label(dom)

    job2, outcome2, _ = _write_verified(client)
    candidate2 = outcome2["bindings"]["candidate_sha256"]
    other_manifest = {
        "schema_version": 2,
        "candidate_sha256": "b" * 64,
        "edits": [],
    }
    other_bytes = json.dumps(other_manifest, sort_keys=True, separators=(",", ":")).encode()
    import hashlib

    other_sha = hashlib.sha256(other_bytes).hexdigest()
    _cas(other_sha).write_bytes(other_bytes)
    outcome2["bindings"]["edit_manifest_sha256"] = other_sha
    support.write_task_artifact(job2, "outcome-v2.json", outcome2)
    ev2 = support.workspace(client, job2)["evidence_release"]
    assert ev2["claim"]["status"] == "unverified"
    assert "manifest_candidate_mismatch" in ev2["integrity"]["issues"]
    assert ev2["integrity"]["manifest"]["candidate_sha256"] == "b" * 64
    assert candidate2 != "b" * 64
    _, _, dom2 = support.gui_for(client, job2, view=support.workspace(client, job2))
    support.assert_no_verified_label(dom2)


def test_evidence_bundle_and_contract_capability_mismatch_downgrade(
    client: TestClient,
) -> None:
    job_id, outcome, _ = _write_verified(client)
    bundle = json.loads(
        (EXAMPLES / "RepairVerificationEvidenceBundleV1-example.json").read_text(encoding="utf-8")
    )
    bundle["job_id"] = job_id
    support.write_task_artifact(job_id, "verification-evidence-bundle.json", bundle)
    ev = support.workspace(client, job_id)["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert "evidence_bundle_binding_mismatch" in ev["integrity"]["issues"]
    _, _, dom = support.gui_for(client, job_id)
    text = support.tab_text(dom, "evidence")
    # The persisted evidence-bundle JSON itself contains verification_label /
    # verified_scope strings, so assert_no_verified_label would match that
    # historical document; the rendered claim state must not be VERIFIED.
    assert "Candidate CAS integrity failed" in text
    assert "evidence_bundle_binding_mismatch" in text
    assert "state: VERIFIED" not in text
    assert "VERIFICATION_LABEL_MISSING" not in text

    def mutate_contract(document: dict[str, Any]) -> None:
        document["claim"]["verified_scope"]["contract_sha256"] = "c" * 64

    job2, _, _ = _write_verified(client, mutate=mutate_contract)
    ev2 = support.workspace(client, job2)["evidence_release"]
    assert ev2["claim"]["status"] == "unverified"
    assert "contract_binding_missing_or_mismatch" in ev2["integrity"]["issues"]
    _, _, dom2 = support.gui_for(client, job2)
    support.assert_no_verified_label(dom2)

    def mutate_capability(document: dict[str, Any]) -> None:
        document["claim"]["verified_scope"]["capability_profile"] = {
            "capability_id": "cap-x",
            "version": "1",
            "sha256": "e" * 64,
        }
        document["bindings"]["capability_profile_sha256"] = "f" * 64

    job3, _, _ = _write_verified(client, mutate=mutate_capability)
    ev3 = support.workspace(client, job3)["evidence_release"]
    assert ev3["claim"]["status"] == "unverified"
    assert "capability_binding_invalid" in ev3["claim"]["reason_codes"]
    assert "capability_binding_invalid" in ev3["integrity"]["issues"]
    _, _, dom3 = support.gui_for(client, job3)
    support.assert_no_verified_label(dom3)


def test_integrity_cli_unavailable_fails_closed(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_id, _, path = _write_verified(client)
    before = path.read_bytes()

    def raise_unavailable(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise workspaces.WorkspaceError(502, "outcome_integrity_cli_failed")

    monkeypatch.setattr(workspaces, "_run_jobs_integrity_cli", raise_unavailable)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["integrity"]["ok"] is False
    assert "integrity_check_unavailable" in ev["integrity"]["issues"]
    assert path.read_bytes() == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    support.assert_no_verified_label(dom)


def test_non_verified_outcome_does_not_require_candidate_cas(client: TestClient) -> None:
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    outcome = support.outcome("RepairJobOutcomeV2-unverified-example.json", job_id)
    support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    ev = support.workspace(client, job_id)["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["integrity"]["applicable"] is False
    assert ev["integrity"]["status"] == "not_applicable"
    assert ev["integrity"]["ok"] is True


@pytest.mark.parametrize(
    "payload",
    [
        "not-json",
        json.dumps({"schema_version": 1, "ok": True}),
        json.dumps(
            {
                "schema_version": 1,
                "applicable": True,
                "ok": True,
                "status": "verified",
                "claim_preserved": True,
                "issues": [],
                "warnings": [],
                "verifier_executed": True,
                "outcome_mutated": False,
                "candidate": {},
                "manifest": {},
                "evidence_bundle": {},
            }
        ),
        json.dumps(
            {
                "schema_version": 1,
                "applicable": True,
                "ok": False,
                "status": "integrity_error",
                "claim_preserved": False,
                "issues": [],
                "warnings": [],
                "verifier_executed": False,
                "outcome_mutated": False,
                "candidate": {},
                "manifest": {},
                "evidence_bundle": {},
            }
        ),
    ],
)
def test_malformed_incomplete_integrity_cli_output_fails_closed(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    payload: str,
) -> None:
    import subprocess
    import types

    job_id, _, path = _write_verified(client)
    before = path.read_bytes()

    real_run = subprocess.run

    def fake_run(*args: Any, **kwargs: Any):
        command_args = args[0] if args else kwargs.get("args", [])
        if "inspect-outcome" not in [str(item) for item in command_args]:
            return real_run(*args, **kwargs)
        return types.SimpleNamespace(returncode=0, stdout=payload, stderr="")

    with monkeypatch.context() as scoped:
        scoped.setattr(subprocess, "run", fake_run)
        view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "verified"
    assert ev["integrity"]["ok"] is False
    assert "integrity_check_unavailable" in ev["integrity"]["issues"]
    assert path.read_bytes() == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    support.assert_no_verified_label(dom)


def test_nonlegacy_null_capability_downgrades(client: TestClient) -> None:
    def drop_legacy_marker(document: dict[str, Any]) -> None:
        document["mapped_from"] = None

    # Post-sunset app/CLI path has no clock override: null capability is rejected
    # by the G-4 sunset gate before legacy-source classification. The pre-sunset
    # capability_binding_missing_nonlegacy classification is covered by direct
    # API tests with an explicit pre-sunset now.
    job_id, _, path = _write_verified(client, mutate=drop_legacy_marker)
    before = path.read_bytes()
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "verified"
    assert "legacy_null_capability_stop_reached" in ev["integrity"]["issues"]
    assert ev["integrity"]["legacy_policy"] is None
    assert path.read_bytes() == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    support.assert_no_verified_label(dom)


def test_evidence_bundle_bound_to_another_job_downgrades_gui(client: TestClient) -> None:
    """P0-09 / #382 G-1: dedicated GUI coverage for EvidenceBundle other-job binding."""
    from schemas import outcome_semantics as osem

    job_id, outcome, path = _write_verified(client)
    before = path.read_bytes()
    bundle_path = ROOT / "var" / "artifacts" / job_id / "verification-evidence-bundle.json"
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    bundle["job_id"] = "tsk_ffffffffffffffff"
    bundle["request_fingerprint"] = "f" * 64
    bundle_path.write_text(json.dumps(bundle, indent=2) + chr(10), encoding="utf-8")
    outcome["bindings"]["verification_evidence_bundle_sha256"] = (
        osem.verification_evidence_bundle_sha256(bundle)
    )
    support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    before_outcome = path.read_bytes()
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "verified"
    assert ev["claim"]["verification_label"] is None
    assert "evidence_bundle_job_mismatch" in ev["integrity"]["issues"]
    assert ev["integrity"]["ok"] is False
    assert ev["integrity"]["claim_preserved"] is False
    assert ev["integrity"]["verifier_executed"] is False
    assert ev["integrity"]["outcome_mutated"] is False
    assert path.read_bytes() == before_outcome
    assert before != before_outcome
    _, _, dom = support.gui_for(client, job_id, view=view)
    support.assert_no_verified_label(dom)
    text = support.tab_text(dom, "evidence")
    assert "Candidate CAS integrity failed" in text
    assert "evidence_bundle_job_mismatch" in text


def test_outcome_binary_binding_mismatch_without_and_with_bundle(client: TestClient) -> None:
    def mutate(document: dict[str, Any]) -> None:
        document["bindings"]["binary_sha256"] = "b" * 64

    job_id, outcome, path = _write_verified(client, mutate=mutate)
    before = path.read_bytes()
    bundle_path = ROOT / "var" / "artifacts" / job_id / "verification-evidence-bundle.json"
    bundle_before = bundle_path.read_bytes()

    with_bundle = support.workspace(client, job_id)["evidence_release"]
    assert with_bundle["claim"]["status"] == "unverified"
    assert "outcome_binary_binding_mismatch" in with_bundle["integrity"]["issues"]
    assert with_bundle["integrity"]["job_binary"]["supplied"] is True
    assert with_bundle["integrity"]["job_binary"]["ok"] is False
    assert with_bundle["integrity"]["job_binary"]["reason"] == "outcome_binary_binding_mismatch"
    assert with_bundle["integrity"]["claim_preserved"] is False
    _, _, dom = support.gui_for(client, job_id)
    support.assert_no_verified_label(dom)
    assert path.read_bytes() == before
    assert bundle_path.read_bytes() == bundle_before

    bundle_path.unlink()
    without_bundle = support.workspace(client, job_id)["evidence_release"]
    assert without_bundle["claim"]["status"] == "unverified"
    assert "outcome_binary_binding_mismatch" in without_bundle["integrity"]["issues"]
    assert "evidence_bundle_missing" in without_bundle["integrity"]["issues"]
    assert path.read_bytes() == before


def test_bundle_binary_original_mismatch_with_matching_outcome(client: TestClient) -> None:
    job_id, outcome, path = _write_verified(client)
    bundle_path = ROOT / "var" / "artifacts" / job_id / "verification-evidence-bundle.json"
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    bundle["bindings"]["binary_sha256"] = "7" * 64
    bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    outcome["bindings"]["verification_evidence_bundle_sha256"] = (
        osem.verification_evidence_bundle_sha256(bundle)
    )
    support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    before_outcome = path.read_bytes()
    before_bundle = bundle_path.read_bytes()
    ev = support.workspace(client, job_id)["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert "evidence_bundle_original_mismatch" in ev["integrity"]["issues"]
    assert ev["integrity"]["job_binary"]["ok"] is True
    _, _, dom = support.gui_for(client, job_id)
    support.assert_no_verified_label(dom)
    assert path.read_bytes() == before_outcome
    assert bundle_path.read_bytes() == before_bundle


def test_three_way_binary_inconsistency_fails_closed(client: TestClient) -> None:
    job_id, outcome, path = _write_verified(client)
    bundle_path = ROOT / "var" / "artifacts" / job_id / "verification-evidence-bundle.json"
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    bundle["bindings"]["binary_sha256"] = "7" * 64
    bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    outcome["bindings"]["binary_sha256"] = "b" * 64
    outcome["bindings"]["verification_evidence_bundle_sha256"] = (
        osem.verification_evidence_bundle_sha256(bundle)
    )
    support.write_task_artifact(job_id, "outcome-v2.json", outcome)
    before = path.read_bytes()
    ev = support.workspace(client, job_id)["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert "outcome_binary_binding_mismatch" in ev["integrity"]["issues"]
    assert "evidence_bundle_original_mismatch" in ev["integrity"]["issues"]
    _, _, dom = support.gui_for(client, job_id)
    support.assert_no_verified_label(dom)
    assert path.read_bytes() == before


def test_tampered_persisted_job_binary_sha_fails_closed(client: TestClient) -> None:
    job_id, _, _ = _write_verified(client)
    task_path = ROOT / "var" / "tasks" / (job_id + ".json")
    task = json.loads(task_path.read_text(encoding="utf-8"))
    task["repair_job"]["binary"]["sha256"] = "c" * 64
    task_path.write_text(json.dumps(task), encoding="utf-8")
    response = client.get(f"/api/workspaces/jobs/{job_id}")
    if response.status_code == 409:
        assert response.json()["detail"]["code"] == "artifact_integrity_mismatch"
    else:
        assert response.status_code == 200, response.text
        ev = response.json()["evidence_release"]
        assert ev["claim"]["status"] == "unverified"
        assert ev["integrity"]["ok"] is False
        assert "outcome_binary_binding_mismatch" in ev["integrity"]["issues"]
