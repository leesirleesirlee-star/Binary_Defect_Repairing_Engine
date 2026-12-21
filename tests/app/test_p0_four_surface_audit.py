"""Consolidated B6/B7 four-surface audit for the unified GUI/Jobs/Evidence path.

Issue #355 / #283.  Every scenario below asserts, where the current code
supports it: (1) the API response / workspace projection, (2) persisted
task / RepairJobV1 / result / OutcomeV2 / evidence state, (3) the DOM rendered
by the real app/static/ui/workspaces/workspaces.mjs module in Node, and (4) the
public Jobs / Strategy Authoring CLI output.  Scenarios that have no public CLI
emitter or validator (the Jobs layer does not emit RepairJobOutcomeV2 /
evidence bundle / release envelope in this base) assert the strongest
available CLI checks and are listed as documented gaps in
docs/gui/p0-four-surface-audit.md.  No PASS is faked.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import journal, tasks, workspaces
from app.main import app
from pipeline.ai.strategy_authoring import APPROVAL_SCHEMA_VERSION, approval_digest
from pipeline.verify import two_proof_gate as gate
from schemas import capability_semantics as cap_sem
from schemas import outcome_semantics as osem
from tests.verify import two_proof_fixtures as fx

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"

_spec = importlib.util.spec_from_file_location(
    "p0_four_surface_support",
    Path(__file__).with_name("p0_four_surface_support.py"),
)
assert _spec is not None and _spec.loader is not None
support = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(support)


class _ManualPatch:
    def setattr(self, obj: Any, name: str, value: Any) -> None:
        setattr(obj, name, value)


@pytest.fixture()
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


@pytest.fixture(scope="module")
def supported_e2e() -> dict[str, Any]:
    """One real unregistered supported-ELF GUI run, shared read-only by tests."""
    original = workspaces._run_authoring_author
    try:
        with TestClient(app) as test_client:
            session = test_client.get("/api/session")
            assert session.status_code == 200
            test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
            prepared = support.prepare_e2e(test_client, _ManualPatch(), approve=True)
            job_id = prepared["job_id"]
            digest = prepared["digest"]
            start = test_client.post(
                f"/api/workspaces/jobs/{job_id}/start",
                json={"expected_review_binding_digest": digest},
                headers={"Idempotency-Key": "p0-audit-supported-run"},
            )
            assert start.status_code == 200, start.text
            run_id = start.json()["run_id"]
            view = support.wait_terminal(test_client, job_id)
            result_path = support.artifact_dir(job_id) / "s1-execution-result.json"
            result = support.read_json(result_path)
            result_bytes = result_path.read_bytes()
            result_sha_before_cli = hashlib.sha256(result_bytes).hexdigest()
            task_before_cli = json.dumps(tasks.get(job_id), sort_keys=True)
            cli_proc, cli_result = support.jobs_execute_s1(prepared["job"], prepared["descriptor"])
            assert cli_proc.returncode == 0, cli_proc.stderr
            assert cli_result is not None
            cli_errors = support.jobs_verify(prepared["job"])
            cli_job = support.jobs_build_general(prepared["job"])
            result_sha_after_cli = hashlib.sha256(result_path.read_bytes()).hexdigest()
            task_after_cli = json.dumps(tasks.get(job_id), sort_keys=True)
            data = {
                **prepared,
                "run_id": run_id,
                "view": view,
                "result": result,
                "result_path": result_path,
                "result_bytes": result_bytes,
                "result_sha_before_cli": result_sha_before_cli,
                "result_sha_after_cli": result_sha_after_cli,
                "task_unchanged_by_cli": task_before_cli == task_after_cli,
                "cli_result": cli_result,
                "cli_errors": cli_errors,
                "cli_job": cli_job,
            }
    finally:
        workspaces._run_authoring_author = original
    yield data


@pytest.fixture(scope="module")
def gate_world(tmp_path_factory) -> dict[str, Any]:
    return fx.build_world(tmp_path_factory.mktemp("p0-four-surface-gate"))


def _gate_eval(world: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    return gate.evaluate_two_proof_gate(**fx.base_gate_kwargs(world, **overrides))


def _write_outcome(job_id: str, document: dict, name: str = "outcome-v2.json") -> Path:
    return support.write_task_artifact(job_id, name, document)


def _bytes(path: Path) -> bytes:
    return path.read_bytes()


_APPROVAL_STRATEGY = (
    ROOT
    / "benchmark/b-line/demo-kit/bline-verified"
    / "cwe476-null-deref-stderr-01/strategy-artifact.json"
)


def _persist_test_only_approval_for_cli(job: dict[str, Any]) -> dict[str, Any]:
    """Test-only fixture: persist a valid approval so Option A reaches admission refusal.

    The public API intentionally refuses to approve unsupported, legacy or
    admission-mismatch tasks. This fixture writes the persisted approval and
    strategy CAS shape only after the API/persisted/GUI assertions; production
    code is unchanged. It does not accept an approval rejection as a substitute
    for the original admission/route refusal.
    """
    job_id = job["job_id"]
    provenance = job.get("provenance") if isinstance(job.get("provenance"), dict) else {}
    fingerprint = provenance.get("request_fingerprint")
    if not isinstance(fingerprint, str):
        raise AssertionError("test fixture requires job provenance request_fingerprint")
    data = _APPROVAL_STRATEGY.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    cas = ROOT / "var" / "artifacts" / "sha256" / sha
    cas.parent.mkdir(parents=True, exist_ok=True)
    cas.write_bytes(data)
    descriptor = {
        "artifact_ref": f"var/artifacts/sha256/{sha}",
        "size": len(data),
        "sha256": sha,
        "schema": "StrategyArtifactV1",
    }
    digest = approval_digest(job_id, fingerprint, descriptor)
    approval = {
        "approved": True,
        "binding_digest": digest,
        "strategy_sha256": sha,
        "job_request_fingerprint": fingerprint,
        "job_id": job_id,
        "strategy_artifact": descriptor,
        "schema_version": APPROVAL_SCHEMA_VERSION,
    }
    path = ROOT / "var" / "tasks" / f"{job_id}.json"
    task = json.loads(path.read_text(encoding="utf-8"))
    task["strategy_artifact"] = descriptor
    task["approval"] = approval
    task["review_binding_digest"] = digest
    path.write_text(json.dumps(task, indent=2) + "\n", encoding="utf-8")
    return descriptor


def _job_artifact_hashes(job_id: str) -> dict[str, str]:
    directory = support.artifact_dir(job_id)
    if not directory.is_dir():
        return {}
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(directory.iterdir())
        if path.is_file()
    }


# ---------------------------------------------------------------------------
# B6 positive / support matrix
# ---------------------------------------------------------------------------


def test_b6_registered_supported_elf_legacy_route_separation(client: TestClient) -> None:
    """Registered fixture is supported by bytes but cannot enter the unified path.

    app/g4.py routes a registry SHA match to the frozen legacy_fixture_demo
    adapter; the workspace API intentionally refuses legacy tasks.  This test
    records the API/persisted/GUI/CLI separation instead of faking a unified
    registered job; the supported unified flow uses an unregistered ELF below.
    """
    fixture = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"
    response = client.post(
        "/api/tasks/upload",
        json={
            "binary_name": "vuln.elf",
            "binary_base64": support.b64(fixture.read_bytes()),
            "defect": "overflow",
            "case_files": [
                {
                    "name": "regression.json",
                    "content_base64": support.b64(json.dumps({"valid": ["", "A"]}).encode()),
                },
                {
                    "name": "poc.json",
                    "content_base64": support.b64(json.dumps({"invalid": ["A" * 64]}).encode()),
                },
            ],
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    job_id = body["job_id"]
    job = body["repair_job"]
    # API: accepted by the legacy adapter, refused by the unified workspace.
    assert body["fixture_id"] == "stack-overflow-01"
    assert body["task"]["intake_mode"] == "legacy_fixture_demo"
    assert job["intake_mode"] == "legacy_fixture_demo"
    assert job["admission"]["status"] == "accepted"
    legacy = client.get(f"/api/workspaces/jobs/{job_id}")
    assert legacy.status_code == 409
    assert legacy.json()["detail"]["code"] == "legacy_demo_route_separate"
    listing = client.get("/api/workspaces/jobs").json()
    assert all(row["job_id"] != job_id for row in listing["jobs"])
    # Persisted: real legacy task + Job record, not a unified workspace job.
    stored = tasks.get(job_id)
    assert stored["intake_mode"] == "legacy_fixture_demo"
    assert stored["fixture_id"] == "stack-overflow-01"
    assert stored["repair_job"]["job_id"] == job_id
    # GUI: the dedicated detail entry has no generic task list, so it never
    # shows the legacy job; without a selected job it only shows guidance.
    dom = support.render_gui(
        None,
        tasks=listing["jobs"],
        task_id=None,
        tabs=["job"],
    )
    job_text = support.tab_text(dom, "job")
    assert job_id not in job_text
    assert "打开完整详情" in job_text
    assert "BINARY_REPAIR_VERIFIED" not in job_text
    # CLI: legacy Job is integrity-clean but refused by the public Jobs CLI.
    assert support.jobs_verify(job) == []
    descriptor = _persist_test_only_approval_for_cli(job)
    proc, _ = support.jobs_execute_s1(job, descriptor)
    assert proc.returncode == 2
    assert json.loads(proc.stdout) == {"error": "unsupported_intake_mode"}


def test_b6_unregistered_supported_elf_four_surfaces(
    client: TestClient, supported_e2e: dict[str, Any]
) -> None:
    job_id = supported_e2e["job_id"]
    job = supported_e2e["job"]
    result = supported_e2e["result"]
    cli_result = supported_e2e["cli_result"]
    # (1) API: upload -> authoring -> approval -> real start -> terminal view.
    assert job["intake_mode"] == "general_upload"
    assert "fixture_id" not in job
    assert job["admission"] == {
        "status": "accepted",
        "reason_codes": [],
        "policy_version": "RepairJobAdmissionV1",
    }
    view = support.workspace(client, job_id)
    assert view["execution"]["run_id"] == supported_e2e["run_id"]
    assert view["execution"]["status"] == "completed"
    assert view["execution"]["terminal"] is True
    assert view["business_lifecycle"]["lifecycle_state"] == "completed"
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "unverified"
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["verification"]["proofs"]["behaviour"]["status"] == "not_run"
    assert ev["verification"]["proofs"]["compliance"]["status"] == "passed"
    assert view["patch_review"]["candidate"]["available"] is True
    assert view["patch_review"]["manifest"]["available"] is True
    assert view["patch_review"]["diff"]["available"] is True
    assert view["patch_review"]["review"]["approved"] is True
    assert view["patch_review"]["start"]["can_start"] is False
    # (2) Persisted: task, journal, S1 result and content-addressed evidence.
    stored = tasks.get(job_id)
    assert stored["repair_job"]["job_id"] == job_id
    assert stored["approval"]["approved"] is True
    assert stored["strategy_artifact"] == supported_e2e["descriptor"]
    assert result["schema_version"] == "S1ExecutionResultV1"
    assert result["claim_status"] == "unverified"
    assert result["proofs"]["behaviour"]["status"] == "not_run"
    assert result["proofs"]["compliance"]["status"] == "passed"
    assert supported_e2e["result_path"].is_file()
    assert (
        hashlib.sha256(supported_e2e["result_bytes"]).hexdigest()
        == (view["evidence_release"]["provenance"]["result_sha256"])
    )
    files = set(_job_artifact_hashes(job_id))
    assert "s1-execution-result.json" in files
    assert (
        not {
            "outcome-v2.json",
            "verification-evidence-bundle.json",
            "release-envelope.json",
        }
        & files
    )
    assert ev["provenance"]["outcome_v2_persisted"] is False
    for key in (
        "candidate_sha256",
        "edit_manifest_sha256",
        "compliance_record_sha256",
        "behaviour_proof_sha256",
    ):
        sha = result["bindings"][key]
        assert (ROOT / "var" / "artifacts" / "sha256" / sha).is_file(), key
    records = journal.read_records(job_id)
    assert [row["seq"] for row in records] == list(range(1, len(records) + 1))
    kinds = [row["payload"].get("kind") for row in records if row["type"] == "user_response"]
    assert "general_s1_approval" in kinds
    assert "general_s1_execution_requested" in kinds
    # (3) GUI: rendered DOM from the actual workspaces.mjs module.
    view_api, rows, dom = support.gui_for(client, job_id)
    assert rows and rows[0]["job_id"] == job_id
    job_text = support.tab_text(dom, "job")
    assert job_id in job_text
    assert "accepted" in job_text
    assert "strategy_pending_review" not in job_text
    binary_text = support.tab_text(dom, "binary")
    assert "ELF64" in binary_text
    assert "EM_X86_64" in binary_text
    assert "supported" in binary_text.lower()
    patch_text = support.tab_text(dom, "patch")
    assert "authored" in patch_text
    assert "approved" in patch_text
    assert "true" in patch_text.lower()
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "behaviour" in evidence_text and "not_run" in evidence_text
    assert "compliance" in evidence_text and "passed" in evidence_text
    assert "ORACLE_INVALID" not in evidence_text
    support.assert_no_verified_label(dom)
    # (4) CLI: same public Jobs CLI on the same frozen job/strategy.
    assert supported_e2e["cli_errors"] == []
    assert supported_e2e["cli_job"] == job
    for key in (
        "schema_version",
        "job_id",
        "intake_mode",
        "input_context_sha256",
        "bindings",
        "proofs",
        "claim_status",
        "verdict_reason_codes",
    ):
        assert cli_result[key] == result[key], key
    assert cli_result["claim_status"] == "unverified"
    assert cli_result["job_id"] == view["job_id"] == job_id
    assert supported_e2e["result_sha_before_cli"] == supported_e2e["result_sha_after_cli"]
    assert supported_e2e["task_unchanged_by_cli"] is True


def test_b6_unsupported_elf_four_surfaces(client: TestClient) -> None:
    body = support.upload(
        client,
        support.general_payload(
            binary=support.minimal_elf(etype=3), name="pie.elf", contract=False
        ),
    )
    job_id = body["job_id"]
    job = body["repair_job"]
    reason_codes = job["admission"]["reason_codes"]
    # (1) API: upload 201 with explicit unsupported admission; workspace 200.
    assert body["admission"]["status"] == "unsupported"
    assert reason_codes == ["elf_unsupported_type"]
    view = support.workspace(client, job_id)
    assert view["job_workspace"]["admission"]["status"] == "unsupported"
    assert view["job_workspace"]["lifecycle_state"] == "unsupported"
    assert view["job_workspace"]["supported"] is False
    assert view["job_workspace"]["refusal"]["candidate_generated"] is False
    assert view["binary_finding"]["finding"]["status"] == "unsupported"
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unsupported"
    assert ev["failure_attribution"]["state"] == "UNSUPPORTED"
    assert ev["candidate"]["available"] is False
    assert view["patch_review"]["candidate"]["available"] is False
    authoring = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
    assert authoring.status_code == 409
    assert authoring.json()["detail"]["code"] == "needs_requirements"
    assert authoring.json()["detail"]["reason_codes"] == reason_codes
    start = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": "0" * 64},
        headers={"Idempotency-Key": "p0-audit-unsupported"},
    )
    assert start.status_code == 409
    assert start.json()["detail"]["code"] == "needs_requirements"
    # (2) Persisted: unsupported Job/task, no strategy/candidate/result artifacts.
    stored = tasks.get(job_id)
    assert stored["phase"] == "unsupported"
    assert stored["repair_job"]["admission"]["status"] == "unsupported"
    assert "strategy_artifact" not in stored
    assert _job_artifact_hashes(job_id) == {}
    # (3) GUI: UNSUPPORTED + refusal reason, no strategy/candidate/verified label.
    _, _, dom = support.gui_for(client, job_id)
    job_text = support.tab_text(dom, "job")
    assert "unsupported" in job_text
    assert "elf_unsupported_type" in job_text
    assert "no strategy, candidate or proof was produced" in job_text
    patch_text = support.tab_text(dom, "patch")
    assert "candidate.availablefalse" in patch_text
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNSUPPORTED" in evidence_text
    assert "elf_unsupported_type" in evidence_text
    support.assert_no_verified_label(dom)
    # (4) CLI: Jobs CLI reproduces the admission; execute refuses; verify clean.
    assert support.jobs_build_general(job) == job
    assert support.jobs_verify(job) == []
    descriptor = _persist_test_only_approval_for_cli(job)
    proc, _ = support.jobs_execute_s1(job, descriptor)
    assert proc.returncode == 2
    assert json.loads(proc.stdout) == {"error": "job_not_accepted"}


def test_b6_missing_capability_four_surfaces(
    client: TestClient, supported_e2e: dict[str, Any]
) -> None:
    job_id = supported_e2e["job_id"]
    result = supported_e2e["result"]
    cli_result = supported_e2e["cli_result"]
    # (1) API: no persisted capability binding -> unknown/fail closed, not faked.
    view = support.workspace(client, job_id)
    for capability in (
        view["binary_finding"]["capability"],
        view["evidence_release"]["capability"],
    ):
        assert capability["available"] is False
        assert capability["capability_id"] is None
        assert capability["version"] is None
        assert capability["profile_sha256"] is None
        assert capability["capability_profile_sha256"] is None
        assert capability["errors"] == []
        assert "No CapabilityProfileV1 binding is persisted" in capability["note"]
    # (2) Persisted: S1 result carries no capability binding and is unchanged.
    assert "capability_profile_sha256" not in result["bindings"]
    result_path = supported_e2e["result_path"]
    before = _bytes(result_path)
    assert hashlib.sha256(before).hexdigest() == supported_e2e["result_sha_after_cli"]
    # (3) GUI: Binary & Finding and Evidence & Release render unavailable + note.
    _, _, dom = support.gui_for(client, job_id)
    binary_text = support.tab_text(dom, "binary")
    assert "capability availablefalse" in binary_text
    assert "capability id—" in binary_text
    assert "No CapabilityProfileV1 binding is persisted" in binary_text or (
        "capability noteNo CapabilityProfileV1 binding is persisted" in binary_text
    )
    evidence_text = support.tab_text(dom, "evidence")
    assert "capability.availablefalse" in evidence_text
    assert "capability.errors—" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(result_path) == before
    # (4) CLI: direct execute-s1 result has the same missing binding and claim.
    assert cli_result["claim_status"] == "unverified"
    assert "capability_profile_sha256" not in cli_result["bindings"]
    assert cli_result["bindings"] == result["bindings"]
    assert supported_e2e["cli_errors"] == []


def test_b6_missing_proof_four_surfaces(client: TestClient, supported_e2e: dict[str, Any]) -> None:
    job_id = supported_e2e["job_id"]
    result = supported_e2e["result"]
    cli_result = supported_e2e["cli_result"]
    # (1) API: behaviour proof not_run => unverified, never verified.
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    claim = ev["claim"]
    assert claim["status"] == "unverified"
    assert claim["persisted_status"] == "unverified"
    assert "behaviour_missing" in claim["reason_codes"]
    assert claim["verification_label"] is None
    assert claim["verified_scope"] is None
    assert ev["proofs"]["behaviour"]["status"] == "not_run"
    assert ev["proofs"]["behaviour"]["reasons"] == ["guest_backend_unavailable"]
    assert ev["proofs"]["compliance"]["status"] == "passed"
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["attestation"]["available"] is False
    # (2) Persisted: result proofs + CAS records.
    assert result["claim_status"] == "unverified"
    assert result["proofs"]["behaviour"]["status"] == "not_run"
    assert result["proofs"]["compliance"]["status"] == "passed"
    assert "behaviour_missing" in result["verdict_reason_codes"]
    behaviour_sha = result["bindings"]["behaviour_proof_sha256"]
    behaviour_record = support.read_json(ROOT / "var" / "artifacts" / "sha256" / behaviour_sha)
    assert behaviour_record["status"] == "not_run"
    assert behaviour_record["reasons"] == ["guest_backend_unavailable"]
    before = _bytes(supported_e2e["result_path"])
    # (3) GUI: UNVERIFIED + behaviour not_run; no verified label/scope.
    _, _, dom = support.gui_for(client, job_id)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "behaviour_missing" in evidence_text
    assert "not_run" in evidence_text
    assert "compliance" in evidence_text and "passed" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(supported_e2e["result_path"]) == before
    # (4) CLI: same claim/proofs/bindings from direct execute-s1.
    assert cli_result["claim_status"] == "unverified"
    assert cli_result["proofs"] == result["proofs"]
    assert cli_result["bindings"] == result["bindings"]
    assert "behaviour_missing" in cli_result["verdict_reason_codes"]
    assert supported_e2e["cli_errors"] == []


# ---------------------------------------------------------------------------
# B7 negative matrix
# ---------------------------------------------------------------------------


def test_b7_missing_oracle_four_surfaces(client: TestClient, supported_e2e: dict[str, Any]) -> None:
    # Subcase A: real S1 result row (no OracleProfileV1 persisted at all).
    job_id = supported_e2e["job_id"]
    result = supported_e2e["result"]
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["oracle"]["available"] is False
    assert ev["oracle"]["state"] == "not_run"
    assert ev["oracle"]["profile_id"] is None
    assert "S1ExecutionResultV1 does not carry the V2 oracle fields" in ev["oracle"]["note"]
    assert "oracle_profile" not in result
    assert "oracle_validation_status" not in result
    _, _, dom = support.gui_for(client, job_id)
    evidence_text = support.tab_text(dom, "evidence")
    assert "oracle.statenot_run" in evidence_text
    assert "oracle_profilenull" in evidence_text
    assert "oracle_validation_statusnot_run" in evidence_text
    support.assert_no_verified_label(dom)
    assert supported_e2e["cli_result"]["claim_status"] == "unverified"
    assert "oracle_profile" not in supported_e2e["cli_result"]
    assert supported_e2e["cli_errors"] == []

    # Subcase B: persisted OutcomeV2 claims verified but carries no oracle fields.
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]

    def strip_oracle(doc: dict) -> None:
        verification = doc["verification"]
        verification.pop("oracle_profile", None)
        verification.pop("oracle_validation_status", None)
        verification.pop("oracle_validation_reason_codes", None)
        doc["bindings"].pop("oracle_profile_sha256", None)

    outcome = support.outcome(
        "RepairJobOutcomeV2-verified-example.json", job_id, mutate=strip_oracle
    )
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "verified"
    assert "verified_claim_incomplete" in ev["claim"]["integrity"]["issues"]
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["oracle"]["state"] == "not_run"
    assert ev["oracle"]["profile_id"] is None
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "verified_claim_incomplete" in evidence_text
    assert "oracle.statenot_run" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before
    # CLI: job integrity is unaffected; OutcomeV2 itself has no public CLI emitter.
    assert support.jobs_verify(job) == []
    assert support.jobs_build_general(job) == job


def test_b7_invalid_or_inconsistent_oracle_four_surfaces(client: TestClient) -> None:
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]
    # Subcase A: persisted OutcomeV2 with oracle_validation_status=invalid.
    outcome = support.outcome("RepairJobOutcomeV2-needs-requirements-example.json", job_id)
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "needs_requirements"
    assert ev["claim"]["state"] == "NEEDS_REQUIREMENTS"
    assert ev["claim"]["verified_scope"] is None
    assert ev["claim"]["verification_label"] is None
    assert ev["failure_attribution"]["state"] == "NEEDS_REQUIREMENTS"
    assert ev["failure_attribution"]["oracle_invalid"] is True
    assert ev["failure_attribution"]["oracle_label"] == "ORACLE_INVALID"
    assert ev["oracle"]["state"] == "ORACLE_INVALID"
    assert ev["oracle"]["oracle_invalid"] is True
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "NEEDS_REQUIREMENTS" in evidence_text
    assert "ORACLE_INVALID" in evidence_text
    assert "oracle_invalidtrue" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before
    assert support.jobs_verify(job) == []

    # Subcase B: inconsistent verified claim + invalid oracle must fail closed.
    def inconsistent_oracle(doc: dict) -> None:
        doc["verification"]["oracle_validation_status"] = "invalid"
        doc["verification"]["oracle_validation_reason_codes"] = [
            "oracle_invalid",
            "oracle_binding_mismatch",
        ]

    outcome = support.outcome(
        "RepairJobOutcomeV2-verified-example.json", job_id, mutate=inconsistent_oracle
    )
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "verified"
    assert "verified_claim_incomplete" in ev["claim"]["integrity"]["issues"]
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["failure_attribution"]["oracle_label"] == "ORACLE_INVALID"
    assert ev["oracle"]["state"] == "ORACLE_INVALID"
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "ORACLE_INVALID" in evidence_text
    assert "oracle_binding_mismatch" in evidence_text
    assert "verified_claim_incomplete" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before

    # Subcase C: inconsistent rejected claim + invalid oracle is UNCERTAIN, never
    # REJECTED, and still shows ORACLE_INVALID.
    def rejected_invalid_oracle(doc: dict) -> None:
        doc["verification"]["oracle_validation_status"] = "invalid"
        doc["verification"]["oracle_validation_reason_codes"] = ["oracle_invalid"]

    outcome = support.outcome(
        "RepairJobOutcomeV2-rejected-example.json", job_id, mutate=rejected_invalid_oracle
    )
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "uncertain"
    assert ev["failure_attribution"]["state"] == "UNCERTAIN"
    assert ev["failure_attribution"]["oracle_invalid"] is True
    assert ev["failure_attribution"]["oracle_label"] == "ORACLE_INVALID"
    assert ev["oracle"]["state"] == "ORACLE_INVALID"
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNCERTAIN" in evidence_text
    assert "ORACLE_INVALID" in evidence_text
    assert "REJECTED" not in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before
    assert support.jobs_verify(job) == []
    # CLI gap: Jobs CLI does not emit/validate OutcomeV2 oracle fields.
    assert support.jobs_build_general(job) == job


def test_b7_expired_oracle_model_gap_and_expiry_analogues_fail_closed(
    client: TestClient,
) -> None:
    """OracleProfileV1 has no expiry/valid_until field; expiry exists elsewhere.

    Checked against schemas/OracleProfileV1.schema.json and the contract/verify
    code: OracleProfileV1 is an immutable versioned profile without a time
    bound.  The closest expiry controls are capability certification
    valid_until and guest attestation expires_at, both enforced before a
    verified OutcomeV2 could be written.  The four-surface expiry scenario is
    therefore not applicable (documented gap); the invalid/missing oracle
    states are covered by the tests above.
    """
    schema = json.loads((ROOT / "schemas" / "OracleProfileV1.schema.json").read_text())
    schema_text = json.dumps(schema).lower()
    for token in ("valid_until", "expires", "expired", "expiry"):
        assert token not in schema_text, token
    assert "valid_until" not in json.dumps(schema.get("properties", {}))
    # Capability certification expiry analogue fails closed at the contract layer.
    stale = json.loads(
        (EXAMPLES / "CapabilityProfileV1-stale-example.json").read_text(encoding="utf-8")
    )
    now = "2026-12-18T00:00:00Z"
    deps = stale["certification"]["dependency_versions"]
    assert stale["certification"]["valid_until"] < now
    assert (
        cap_sem.derive_capability_status(stale, now=now, current_dependency_versions=deps)
        == "STALE"
    )
    assert (
        cap_sem.is_supported_within_scope(stale, now=now, current_dependency_versions=deps) is False
    )
    # The closest four-surface fail-closed state is ORACLE_INVALID; assert it is
    # reachable and never VERIFIED/REJECTED when the oracle is invalid.
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    _write_outcome(
        job_id,
        support.outcome("RepairJobOutcomeV2-needs-requirements-example.json", job_id),
    )
    view = support.workspace(client, job_id)
    assert view["evidence_release"]["oracle"]["state"] == "ORACLE_INVALID"
    assert view["evidence_release"]["claim"]["status"] == "needs_requirements"
    assert view["evidence_release"]["claim"]["status"] not in {"verified", "rejected"}


def test_b7_missing_capability_and_binding_mismatch_four_surfaces(
    client: TestClient,
) -> None:
    """#359 capability projection fails closed for missing/invalid bindings."""
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]

    def base_outcome() -> dict:
        return support.outcome("RepairJobOutcomeV2-verified-example.json", job_id)

    cases = []
    # 1) binding SHA present, verified_scope.capability_profile missing.
    doc = base_outcome()
    doc["bindings"]["capability_profile_sha256"] = "d" * 64
    cases.append(
        (
            "profile_missing",
            doc,
            ["capability_profile_missing"],
            {
                "available": False,
                "capability_id": None,
                "version": None,
                "profile_sha256": None,
                "capability_profile_sha256": "d" * 64,
            },
        )
    )
    # 2) profile <> binding canonical SHA mismatch.
    doc = base_outcome()
    profile = {
        "capability_id": "cap-elf64-x86-64-zero-cave",
        "version": "1",
        "sha256": "c" * 64,
    }
    doc["claim"]["verified_scope"]["capability_profile"] = profile
    doc["bindings"]["capability_profile_sha256"] = "d" * 64
    cases.append(
        (
            "binding_mismatch",
            doc,
            ["capability_profile_binding_mismatch"],
            {
                "available": False,
                "capability_id": profile["capability_id"],
                "version": "1",
                "profile_sha256": "c" * 64,
                "capability_profile_sha256": "d" * 64,
            },
        )
    )
    # 3) profile SHA is not a canonical SHA-256.
    doc = base_outcome()
    bad_profile = dict(profile)
    bad_profile["sha256"] = "not-a-sha"
    doc["claim"]["verified_scope"]["capability_profile"] = bad_profile
    doc["bindings"]["capability_profile_sha256"] = "c" * 64
    cases.append(
        (
            "profile_sha_invalid",
            doc,
            ["capability_profile_sha256_invalid"],
            {
                "available": False,
                "capability_id": bad_profile["capability_id"],
                "version": "1",
                "profile_sha256": None,
                "capability_profile_sha256": "c" * 64,
            },
        )
    )
    # 4) binding SHA is missing/invalid.
    doc = base_outcome()
    doc["claim"]["verified_scope"]["capability_profile"] = profile
    doc["bindings"]["capability_profile_sha256"] = "xyz"
    cases.append(
        (
            "binding_sha_invalid",
            doc,
            ["capability_binding_sha256_missing_or_invalid"],
            {
                "available": False,
                "capability_id": profile["capability_id"],
                "version": "1",
                "profile_sha256": "c" * 64,
                "capability_profile_sha256": None,
            },
        )
    )

    path = support.artifact_dir(job_id) / "outcome-v2.json"
    for label, document, expected_errors, expected in cases:
        path = _write_outcome(job_id, document)
        before = _bytes(path)
        view = support.workspace(client, job_id)
        for key in ("binary_finding", "evidence_release"):
            capability = view[key]["capability"]
            assert capability["available"] is expected["available"], (label, key)
            for field in (
                "capability_id",
                "version",
                "profile_sha256",
                "capability_profile_sha256",
            ):
                assert capability[field] == expected[field], (label, key, field)
            assert capability["errors"] == expected_errors, (label, key)
            assert "CapabilityProfileV1 binding is missing or invalid" in capability["note"]
        assert _bytes(path) == before
        _, _, dom = support.gui_for(client, job_id, view=view)
        binary_text = support.tab_text(dom, "binary")
        evidence_text = support.tab_text(dom, "evidence")
        assert "capability availablefalse" in binary_text, label
        assert "capability.availablefalse" in evidence_text, label
        for error in expected_errors:
            assert error in binary_text, (label, error)
            assert error in evidence_text, (label, error)
        if expected["capability_id"] is None:
            assert "capability id—" in binary_text, label
        assert _bytes(path) == before
        # CLI: job integrity and build-general stay clean; OutcomeV2 has no CLI.
        assert support.jobs_verify(job) == []
        assert support.jobs_build_general(job) == job

    # Xfail-documented policy gap lives in the dedicated test below.


def test_b7_capability_binding_mismatch_should_not_keep_verified_claim(
    client: TestClient,
) -> None:
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    outcome = support.outcome("RepairJobOutcomeV2-verified-example.json", job_id)
    outcome["claim"]["verified_scope"]["capability_profile"] = {
        "capability_id": "cap-elf64-x86-64-zero-cave",
        "version": "1",
        "sha256": "c" * 64,
    }
    outcome["bindings"]["capability_profile_sha256"] = "d" * 64
    _write_outcome(job_id, outcome)
    view = support.workspace(client, job_id)
    assert view["evidence_release"]["capability"]["available"] is False
    assert view["evidence_release"]["claim"]["status"] != "verified"


def test_b7_missing_proof_outcome_four_surfaces(client: TestClient) -> None:
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]

    def missing_behaviour_proof(doc: dict) -> None:
        doc["verification"]["proofs"]["behaviour"] = {"required": True, "status": "not_run"}

    outcome = support.outcome(
        "RepairJobOutcomeV2-verified-example.json",
        job_id,
        mutate=missing_behaviour_proof,
    )
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "verified"
    assert "verified_claim_incomplete" in ev["claim"]["integrity"]["issues"]
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["proofs"]["behaviour"]["status"] == "not_run"
    assert ev["proofs"]["compliance"]["status"] == "passed"
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "verified_claim_incomplete" in evidence_text
    assert "not_run" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before

    # Persisted unverified OutcomeV2 with both proofs missing renders honestly.
    outcome = support.outcome("RepairJobOutcomeV2-unverified-example.json", job_id)
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["proofs"]["behaviour"]["status"] == "not_run"
    assert ev["proofs"]["compliance"]["status"] == "not_run"
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "not_run" in evidence_text
    support.assert_no_verified_label(dom)
    # CLI: real-run missing proof parity is asserted in B6 above; OutcomeV2 has
    # no public CLI emitter/validator in this base.
    assert support.jobs_verify(job) == []
    assert support.jobs_build_general(job) == job


def test_b7_stale_approval_four_surfaces(client: TestClient, monkeypatch) -> None:
    prepared = support.prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    job = prepared["job"]
    descriptor = prepared["descriptor"]
    stored = tasks.get(job_id)
    approval = stored["approval"]
    contract_doc = json.loads((ROOT / job["contract"]["artifact_ref"]).read_text())
    # CLI positive control: persisted approval validates before tampering.
    proc, parsed = support.authoring_validate_approval(
        job=job,
        descriptor=descriptor,
        approval=approval,
        review_binding_digest=stored.get("review_binding_digest"),
        contract_doc=contract_doc,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert parsed["valid"] is True
    assert parsed["cas_verified"] is True
    # Forge the approval digest in the persisted task (same as attacker replay).
    forged = dict(approval)
    forged["binding_digest"] = "f" * 64
    forged["approved"] = True
    stored["approval"] = forged
    tasks.update(stored)
    # (1) API: stale approval visible; start refused; digest mismatch refused.
    view = support.workspace(client, job_id)
    review = view["patch_review"]["review"]
    assert review["approved"] is False
    assert review["approval_current"] is False
    assert review["status"] == "stale_approval"
    assert review["approval_errors"]
    assert view["patch_review"]["start"]["can_start"] is False
    start = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": prepared["digest"]},
        headers={"Idempotency-Key": "p0-audit-stale"},
    )
    assert start.status_code == 409
    assert start.json()["detail"]["code"] == "stale_approval"
    # (2) Persisted: task approval cleared + revoked with the exact reason.
    persisted = tasks.get(job_id)
    assert persisted["approval"]["approved"] is False
    assert persisted["approval"]["revoked"] is True
    assert persisted["approval"]["revoked_reason"]
    assert any("binding_digest" in item for item in persisted["approval"]["revoked_reason"])
    # (3) GUI: stale_approval + disabled Start + approval error rendered.
    _, _, dom = support.gui_for(client, job_id, view=view)
    patch_text = support.tab_text(dom, "patch")
    assert "stale_approval" in patch_text
    assert "approval.binding_digest is stale" in patch_text
    assert support.button(dom, "patch", "Start")["disabled"] is True
    # Re-approval is still possible with the current digest; Start stays off.
    assert support.button(dom, "patch", "批准当前策略绑定")["disabled"] is False
    support.assert_no_verified_label(dom)
    # (4) CLI: public authoring validate-approval rejects the same approval.
    proc, parsed = support.authoring_validate_approval(
        job=job,
        descriptor=descriptor,
        approval=forged,
        review_binding_digest=stored.get("review_binding_digest"),
        contract_doc=contract_doc,
    )
    assert proc.returncode == 3
    assert parsed["valid"] is False
    assert any("binding_digest is stale" in item for item in parsed["errors"])
    proc2, parsed2 = support.authoring_validate_approval(
        job=job,
        descriptor=descriptor,
        approval=persisted["approval"],
        review_binding_digest=persisted.get("review_binding_digest"),
        contract_doc=contract_doc,
    )
    assert proc2.returncode == 3
    assert parsed2["valid"] is False
    assert support.jobs_verify(job) == []


def test_b7_candidate_sha_mismatch_four_surfaces(
    client: TestClient, monkeypatch, gate_world: dict[str, Any]
) -> None:
    prepared = support.prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    job = prepared["job"]
    tampered = bytearray(gate_world["candidate_bytes"])
    tampered[0x300] ^= 0x5A
    result = _gate_eval(gate_world, candidate_bytes=bytes(tampered))
    assert result["claim_status"] != "verified"
    outcome = copy.deepcopy(result["outcome"])
    assert outcome["claim"]["status"] == "unverified"
    assert "proof_binding_mismatch" in outcome["claim"]["reason_codes"]
    assert outcome["claim"]["verification_label"] is None
    assert outcome["claim"]["verified_scope"] is None
    assert osem.validate_outcome_semantics(outcome) == []
    outcome["job"]["job_id"] = job_id
    assert osem.validate_outcome_semantics(outcome) == []
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    # (1) API: persisted verifier result renders unverified, never verified.
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "unverified"
    assert "proof_binding_mismatch" in ev["claim"]["reason_codes"]
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["proofs"]["behaviour"]["status"] == "uncertain"
    assert ev["proofs"]["compliance"]["status"] == "uncertain"
    assert _bytes(path) == before
    # (2) Persisted OutcomeV2 is the real verifier output (unmodified semantics).
    persisted = support.read_json(path)
    assert persisted["job"]["job_id"] == job_id
    assert osem.validate_outcome_semantics(persisted) == []
    assert _bytes(path) == before
    # (3) GUI: UNVERIFIED + proof_binding_mismatch; no verified label/scope.
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "proof_binding_mismatch" in evidence_text
    assert "uncertain" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before
    # (4) CLI: same job/strategy via Jobs CLI never claims verified; job clean.
    proc, cli_result = support.jobs_execute_s1(job, prepared["descriptor"])
    assert proc.returncode == 0, proc.stderr
    assert cli_result is not None
    assert cli_result["claim_status"] == "unverified"
    assert cli_result["job_id"] == job_id
    assert support.jobs_verify(job) == []
    assert _bytes(path) == before


def test_b7_manifest_candidate_mismatch_four_surfaces(
    client: TestClient, monkeypatch, gate_world: dict[str, Any]
) -> None:
    prepared = support.prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    job = prepared["job"]
    tampered = bytearray(gate_world["candidate_bytes"])
    tampered[0x300] ^= 0x5A
    manifest = json.loads(gate_world["manifest_bytes"].decode("utf-8"))
    manifest["candidate_sha256"] = hashlib.sha256(bytes(tampered)).hexdigest()
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    result = _gate_eval(
        gate_world,
        candidate_bytes=bytes(tampered),
        edit_manifest_bytes=manifest_bytes,
    )
    assert result["claim_status"] != "verified"
    outcome = copy.deepcopy(result["outcome"])
    assert outcome["claim"]["status"] == "unverified"
    assert "proof_binding_mismatch" in outcome["claim"]["reason_codes"]
    assert outcome["claim"]["verification_label"] is None
    assert osem.validate_outcome_semantics(outcome) == []
    outcome["job"]["job_id"] = job_id
    assert osem.validate_outcome_semantics(outcome) == []
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert "proof_binding_mismatch" in ev["claim"]["reason_codes"]
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["proofs"]["behaviour"]["status"] == "uncertain"
    assert ev["proofs"]["compliance"]["status"] == "uncertain"
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "proof_binding_mismatch" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before
    proc, cli_result = support.jobs_execute_s1(job, prepared["descriptor"])
    assert proc.returncode == 0, proc.stderr
    assert cli_result is not None
    assert cli_result["claim_status"] == "unverified"
    assert cli_result["job_id"] == job_id
    assert support.jobs_verify(job) == []
    assert _bytes(path) == before


def test_b7_contract_binding_error_verifier_outcome_four_surfaces(
    client: TestClient, monkeypatch, gate_world: dict[str, Any]
) -> None:
    prepared = support.prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    job = prepared["job"]
    result = _gate_eval(
        gate_world,
        frozen_context={
            **gate_world["frozen_context"],
            "contract_bytes": gate_world["contract_bytes"] + b" ",
        },
    )
    assert result["claim_status"] != "verified"
    outcome = copy.deepcopy(result["outcome"])
    assert outcome["claim"]["status"] == "unverified"
    assert "artifact_binding_mismatch" in outcome["claim"]["reason_codes"]
    assert outcome["claim"]["verification_label"] is None
    assert outcome["claim"]["verified_scope"] is None
    assert osem.validate_outcome_semantics(outcome) == []
    outcome["job"]["job_id"] = job_id
    assert osem.validate_outcome_semantics(outcome) == []
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert "artifact_binding_mismatch" in ev["claim"]["reason_codes"]
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["oracle"]["state"] == "not_run"
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "artifact_binding_mismatch" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before
    proc, cli_result = support.jobs_execute_s1(job, prepared["descriptor"])
    assert proc.returncode == 0, proc.stderr
    assert cli_result is not None
    assert cli_result["claim_status"] == "unverified"
    assert support.jobs_verify(job) == []
    assert _bytes(path) == before


def test_b7_admission_contract_binding_mismatch_four_surfaces(client: TestClient) -> None:
    binary = support.synthetic_binary()
    cases = [
        support.case("case-valid", "valid_regression", ["guard", "safe"]),
        support.case("case-invalid", "invalid_poc", ["guard", "null"]),
    ]
    contract = support.repair_contract(binary, cases)
    contract["case_set_sha256"] = "0" * 64
    body = support.upload(
        client,
        support.general_payload(binary=binary, cases=cases, contract_doc=contract),
    )
    job_id = body["job_id"]
    job = body["repair_job"]
    # (1) API: admission records contract_binding_mismatch; workspace re-hash
    # refuses with artifact_integrity_mismatch (fail closed, not a PASS view).
    assert body["admission"]["status"] == "analysis_only"
    assert body["admission"]["reason_codes"] == ["contract_binding_mismatch"]
    refused = client.get(f"/api/workspaces/jobs/{job_id}")
    assert refused.status_code == 409
    detail = refused.json()["detail"]
    assert detail["code"] == "artifact_integrity_mismatch"
    assert detail["problems"] == ["contract: case_set_sha256 binding mismatch"]
    authoring = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
    assert authoring.status_code == 409
    assert authoring.json()["detail"]["code"] == "artifact_integrity_mismatch"
    # (2) Persisted: analysis_only Job + task, no workspace artifacts.
    stored = tasks.get(job_id)
    assert stored["phase"] == "analysis_only"
    assert stored["repair_job"]["admission"]["reason_codes"] == ["contract_binding_mismatch"]
    assert stored["approval"]["approved"] is False
    assert _job_artifact_hashes(job_id) == {}
    # (3) GUI: the listing exposes analysis_only/contract mismatch above. The
    # workspace view is refused (409), so the dedicated detail entry has no
    # generic task list to render and only shows the empty-state guidance.
    listing = client.get("/api/workspaces/jobs").json()
    rows = [row for row in listing["jobs"] if row["job_id"] == job_id]
    assert len(rows) == 1
    assert rows[0]["phase"] == "analysis_only"
    assert rows[0]["reason_codes"] == ["contract_binding_mismatch"]
    dom = support.render_gui(None, tasks=rows, task_id=job_id, tabs=["job"])
    job_text = support.tab_text(dom, "job")
    assert "打开完整详情" in job_text
    assert "BINARY_REPAIR_VERIFIED" not in job_text
    # (4) CLI: Jobs verify returns the same problems as the API; build-general
    # reproduces the admission; execute-s1 refuses the job.
    assert support.jobs_verify(job) == detail["problems"]
    assert support.jobs_build_general(job) == job
    descriptor = _persist_test_only_approval_for_cli(job)
    proc, _ = support.jobs_execute_s1(job, descriptor)
    assert proc.returncode == 2
    assert json.loads(proc.stdout) == {"error": "job_not_accepted"}


def test_b7_tampered_verdict_four_surfaces(client: TestClient) -> None:
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]
    path = _write_outcome(
        job_id, support.outcome("RepairJobOutcomeV2-verified-example.json", job_id)
    )

    def assert_unverified(label: str, extra_issue: str | None = None) -> dict:
        before = _bytes(path)
        view = support.workspace(client, job_id)
        ev = view["evidence_release"]
        assert ev["claim"]["status"] == "unverified", label
        assert ev["claim"]["persisted_status"] == "verified", label
        assert ev["claim"]["verification_label"] is None, label
        assert ev["claim"]["verified_scope"] is None, label
        assert ev["failure_attribution"]["state"] == "UNVERIFIED", label
        assert ev["claim"]["integrity"]["consistent"] is False, label
        if extra_issue is not None:
            assert extra_issue in ev["claim"]["integrity"]["issues"], label
        assert _bytes(path) == before
        _, _, dom = support.gui_for(client, job_id, view=view)
        evidence_text = support.tab_text(dom, "evidence")
        assert "UNVERIFIED" in evidence_text, label
        if extra_issue is not None:
            assert extra_issue in evidence_text, label
        support.assert_no_verified_label(dom)
        assert _bytes(path) == before
        return view

    # Tamper 1: strip verification_label/verified_scope from a verified claim.
    def strip_label_scope(doc: dict) -> None:
        doc["claim"]["verification_label"] = None
        doc["claim"]["verified_scope"] = None

    _write_outcome(
        job_id,
        support.outcome(
            "RepairJobOutcomeV2-verified-example.json", job_id, mutate=strip_label_scope
        ),
    )
    assert_unverified("label_scope_stripped", "verified_claim_incomplete")

    # Tamper 2: claim written by AI / unsigned / no verdict-record hash.
    def forge_authority(doc: dict) -> None:
        doc["claim"]["writer"] = "ai"
        doc["claim"]["signed_by_verify"] = False
        doc["claim"]["verdict_record_sha256"] = None

    _write_outcome(
        job_id,
        support.outcome("RepairJobOutcomeV2-verified-example.json", job_id, mutate=forge_authority),
    )
    assert_unverified("authority_forged", "verified_claim_incomplete")

    # Tamper 3: forged REJECTED claim without a failed bound proof -> UNCERTAIN.
    def forge_rejected(doc: dict) -> None:
        doc["verification"]["proofs"]["behaviour"]["status"] = "not_run"
        doc["verification"]["proofs"]["compliance"]["status"] = "not_run"
        doc["verification"]["status"] = "not_run"

    _write_outcome(
        job_id,
        support.outcome("RepairJobOutcomeV2-rejected-example.json", job_id, mutate=forge_rejected),
    )
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "uncertain"
    assert ev["failure_attribution"]["state"] == "UNCERTAIN"
    assert "rejected_requires_valid_failed_proof" in ev["claim"]["integrity"]["issues"]
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNCERTAIN" in evidence_text
    assert "rejected_requires_valid_failed_proof" in evidence_text
    assert "REJECTED" not in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before

    # Tamper 4: persisted S1ExecutionResultV1 claiming verified alone.
    result_doc = json.loads(
        (EXAMPLES / "S1ExecutionResultV1-verified.json").read_text(encoding="utf-8")
    )
    result_doc["job_id"] = job_id
    path = _write_outcome(job_id, result_doc, name="s1-execution-result.json")
    (support.artifact_dir(job_id) / "outcome-v2.json").unlink(missing_ok=True)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["persisted_status"] == "verified"
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert "verification_evidence_bundle_missing" in ev["claim"]["reason_codes"]
    assert "verified_scope_missing" in ev["claim"]["reason_codes"]
    issues = ev["claim"]["integrity"]["issues"]
    assert "verification_evidence_bundle_missing" in issues
    assert "verified_scope_missing" in issues
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "UNVERIFIED" in evidence_text
    assert "verification_evidence_bundle_missing" in evidence_text
    assert "verified_scope_missing" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before
    # CLI: job artifacts remain clean; direct execute-s1 never emits verified.
    assert support.jobs_verify(job) == []
    assert support.jobs_build_general(job) == job

    # Positive control: a genuine persisted verified OutcomeV2 renders the label
    # and declared scope (so the fail-closed fix does not hide valid labels).
    verified = support.outcome("RepairJobOutcomeV2-verified-example.json", job_id)
    bundle = json.loads(
        (ROOT / "var" / "artifacts" / job_id / "verification-evidence-bundle.json").read_text(
            encoding="utf-8"
        )
    )
    release = json.loads(
        (EXAMPLES / "RepairReleaseEnvelopeV1-staged-example.json").read_text(encoding="utf-8")
    )
    release["job_id"] = job_id
    release["verification_evidence_bundle_sha256"] = verified["bindings"][
        "verification_evidence_bundle_sha256"
    ]
    _write_outcome(job_id, verified)
    support.write_task_artifact(job_id, "verification-evidence-bundle.json", bundle)
    support.write_task_artifact(job_id, "release-envelope.json", release)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "verified"
    assert ev["claim"]["verification_label"] == "legacy_s1_historical_verified_within_p0_scope"
    assert (
        ev["claim"]["verified_scope"]["scope_label"]
        == "legacy_s1_historical_verified_within_p0_scope"
    )
    assert ev["claim"]["persisted_verification_label"] == "BINARY_REPAIR_VERIFIED"
    assert "not general production VERIFIED" in " ".join(
        ev["claim"]["verified_scope"]["limitations"]
    )
    assert ev["evidence_bundle"]["available"] is True
    assert ev["release_envelope"]["available"] is True
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "legacy_s1_historical_verified_within_p0_scope" in evidence_text
    assert "not general production VERIFIED" in evidence_text
    assert "state: VERIFIED" in evidence_text


def test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces(
    client: TestClient, supported_e2e: dict[str, Any]
) -> None:
    # Subcase A: real S1 result only -> no bundle/release can exist; claim is
    # unverified and both independent concepts are explicitly unavailable.
    job_id = supported_e2e["job_id"]
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["evidence_bundle"]["available"] is False
    assert ev["evidence_bundle"]["concept"] == "RepairVerificationEvidenceBundleV1"
    assert ev["evidence_bundle"]["tooling"] == {"available": False, "issue": "#286"}
    assert "#286" in ev["evidence_bundle"]["unavailable_reason"]
    assert ev["release_envelope"]["available"] is False
    assert ev["release_envelope"]["concept"] == "RepairReleaseEnvelopeV1"
    assert ev["release_envelope"]["tooling"] == {"available": False, "issue": "#286"}
    assert "#286" in ev["release_envelope"]["unavailable_reason"]
    assert ev["release"]["status"] == "not_requested"
    files = set(_job_artifact_hashes(job_id))
    assert "s1-execution-result.json" in files
    assert "outcome-v2.json" not in files
    assert "verification-evidence-bundle.json" not in _job_artifact_hashes(job_id)
    assert "release-envelope.json" not in _job_artifact_hashes(job_id)
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "RepairVerificationEvidenceBundleV1" in evidence_text
    assert "RepairReleaseEnvelopeV1" in evidence_text
    assert "不可用：" in evidence_text
    assert "#286" in evidence_text
    assert "release.statusnot_requested" in evidence_text
    assert "availablefalse" in evidence_text
    support.assert_no_verified_label(dom)
    assert supported_e2e["cli_result"]["claim_status"] == "unverified"
    assert "evidence_bundle" not in supported_e2e["cli_result"]
    assert "release_envelope" not in supported_e2e["cli_result"]
    assert supported_e2e["cli_errors"] == []

    # Subcase B: persisted verified OutcomeV2 without bundle/release records.
    body = support.upload(client, support.general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]
    outcome_missing_bundle = support.outcome("RepairJobOutcomeV2-verified-example.json", job_id)
    path = _write_outcome(job_id, outcome_missing_bundle)
    before = _bytes(path)
    # Remove the matching bundle fixture to exercise the fail-closed missing
    # EvidenceBundle path: persisted verified OutcomeV2 must not render verified.
    (ROOT / "var" / "artifacts" / job_id / "verification-evidence-bundle.json").unlink()
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["persisted_status"] == "verified"
    assert ev["claim"]["verification_label"] is None
    assert "candidate_cas_integrity_failed" in ev["claim"]["reason_codes"]
    assert "evidence_bundle_missing" in ev["integrity"]["issues"]
    assert ev["evidence_bundle"]["available"] is False
    assert ev["evidence_bundle"]["error"] == "missing"
    assert ev["evidence_bundle"]["expected_bundle_sha256_from_outcome"] is not None
    assert "#286" in ev["evidence_bundle"]["unavailable_reason"]
    assert ev["release_envelope"]["available"] is False
    assert ev["release"]["status"] == "not_requested"
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "RepairVerificationEvidenceBundleV1" in evidence_text
    assert "RepairReleaseEnvelopeV1" in evidence_text
    assert "不可用：" in evidence_text
    assert "evidence_bundle_missing" in evidence_text
    assert "release.statusnot_requested" in evidence_text
    support.assert_no_verified_label(dom)
    assert _bytes(path) == before
    assert support.jobs_verify(job) == []
    assert support.jobs_build_general(job) == job

    # Subcase C: outcome says release staged but the envelope is missing ->
    # explicit release_envelope_missing warning, never a complete release.
    outcome = support.outcome("RepairJobOutcomeV2-release-staged-example.json", job_id)
    path = _write_outcome(job_id, outcome)
    before = _bytes(path)
    view = support.workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["release"]["status"] == "staged"
    assert ev["release"]["warning"] == "release_envelope_missing"
    assert ev["release_envelope"]["available"] is False
    assert ev["release_envelope"]["error"] == "missing"
    assert _bytes(path) == before
    _, _, dom = support.gui_for(client, job_id, view=view)
    evidence_text = support.tab_text(dom, "evidence")
    assert "release_envelope_missing" in evidence_text
    assert "staged" in evidence_text
    assert "不可用：" in evidence_text
    # The outcome example itself is verified; release completeness is separate
    # and explicitly unavailable with the re-computed warning.
    assert "state: VERIFIED" in evidence_text
    assert "release.warningrelease_envelope_missing" in evidence_text
    support.assert_no_verified_label(dom, tabs=("patch", "job", "binary"))
    assert _bytes(path) == before


# ---------------------------------------------------------------------------
# Architecture boundaries and cross-surface agreement
# ---------------------------------------------------------------------------


def test_architecture_gui_boundaries_and_no_verdict_write(
    client: TestClient, supported_e2e: dict[str, Any]
) -> None:
    # app/*.py imports: no pipeline.repair / pipeline.verify / pipeline.ai
    # (except the exact public strategy_authoring CLI string token).
    app_dir = ROOT / "app"
    forbidden = (
        "pipeline.repair",
        "pipeline.verify",
        "pipeline.ai",
        "app.backend",
        "requests",
        "httpx",
    )
    for source in sorted(app_dir.glob("*.py")):
        text = source.read_text(encoding="utf-8")
        if source.name == "workspaces.py":
            remainder = text.replace("pipeline.ai.strategy_authoring", "")
            assert "pipeline.ai" not in remainder, source.name
        else:
            assert "pipeline.ai" not in text, source.name
        for token in forbidden:
            if token == "pipeline.ai" and source.name == "workspaces.py":
                continue
            assert token not in text, (source.name, token)
    # Runtime import check: app.workspaces imports no pipeline modules.
    code = "\n".join(
        [
            "import sys",
            "import app.workspaces",
            "loaded = sorted(name for name in sys.modules if (",
            "    name == 'pipeline' or name.startswith('pipeline.')",
            "    or name == 'app.backend'))",
            "print('|'.join(loaded))",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == ""

    # GUI module: no pipeline imports, no verdict endpoint or verdict write.
    ui = (ROOT / "app" / "static" / "ui" / "workspaces" / "workspaces.mjs").read_text(
        encoding="utf-8"
    )
    for token in (
        "pipeline.repair",
        "pipeline.verify",
        "pipeline.ai",
        "app.backend",
        "innerHTML",
        "/verdict",
        "/api/pipeline/",
        "fetch(",
    ):
        if token == "fetch(":
            # Only the single api() helper performs fetch; no direct endpoints.
            assert ui.count("fetch(") == 1, token
            continue
        assert token not in ui, token
    # 6C-8: the only module import allowed is the local pure latest-request
    # gate; it cannot reach pipeline, backend, verifier or network internals.
    imports = [line.strip() for line in ui.splitlines() if line.startswith("import ")]
    assert imports == [
        "import {createLatestOnlyGate} from './view-request-gate.mjs?v=20261221a';",
    ]
    # Only public workspace/session/upload API paths are referenced.
    for path_token in (
        "/api/workspaces/jobs",
        "/api/session",
        "/api/tasks/upload",
    ):
        assert path_token in ui, path_token
    for forbidden_path in (
        "/api/tasks/",
        "/api/pipeline/live",
        "/api/tasks/{",
    ):
        if forbidden_path == "/api/tasks/":
            assert ui.count("/api/tasks/") == 1  # only /api/tasks/upload
        else:
            assert forbidden_path not in ui
    # No verdict mutation in the renderer (only reads/compares claim.status).
    for write_pattern in (
        r"claim\.status\s*=(?!=)",
        r"claim\.state\s*=(?!=)",
        r"\bverified\s*=\s*true",
        r"verified:\s*true",
        r"scope_label\s*=(?!=)",
    ):
        assert re.search(write_pattern, ui) is None, write_pattern

    # GUI consumes the persisted verifier result and does not write artifacts:
    # persisted S1 result + verified OutcomeV2 snapshots stay byte-identical
    # across API projection, DOM rendering (all four tabs) and CLI reads.
    job_id = supported_e2e["job_id"]
    before_dir = _job_artifact_hashes(job_id)
    result_before = supported_e2e["result_path"].read_bytes()
    view = support.workspace(client, job_id)
    _, _, dom = support.gui_for(client, job_id, view=view)
    support.tab_text(dom, "evidence")
    assert _job_artifact_hashes(job_id) == before_dir
    assert supported_e2e["result_path"].read_bytes() == result_before
    assert supported_e2e["cli_errors"] == []

    # API / persisted / GUI / CLI agreement on the same supported job.
    result = supported_e2e["result"]
    cli_result = supported_e2e["cli_result"]
    assert view["evidence_release"]["claim"]["status"] == result["claim_status"]
    assert cli_result["claim_status"] == result["claim_status"] == "unverified"
    assert cli_result["bindings"] == result["bindings"]
    assert cli_result["proofs"] == result["proofs"]
    assert cli_result["job_id"] == view["job_id"] == job_id
    assert (
        view["evidence_release"]["provenance"]["result_sha256"]
        == (supported_e2e["result_sha_before_cli"])
    )
    assert "state: UNVERIFIED" in support.tab_text(dom, "evidence")
    support.assert_no_verified_label(dom)

    # Legacy live execution remains retired in the same route surface.
    live = client.post(
        "/api/pipeline/live",
        json={"case_id": "cwe476-null-deref-stderr-01", "mode": "live"},
    )
    assert live.status_code == 410
    assert live.json()["detail"]["code"] == "legacy_live_repair_retired"


# ---------------------------------------------------------------------------
# GUI label fail-closed regression (exposed by the DOM audit)
# ---------------------------------------------------------------------------


def test_gui_renders_verified_label_only_for_verified_claim(
    client: TestClient, supported_e2e: dict[str, Any]
) -> None:
    # Unverified real run: evidence DOM must not show any verified label.
    job_id = supported_e2e["job_id"]
    _, _, dom = support.gui_for(client, job_id)
    support.assert_no_verified_label(dom)

    # Unsupported / needs-requirements / forged verified outcomes likewise.
    body = support.upload(
        client,
        support.general_payload(
            binary=support.minimal_elf(etype=3), name="pie.elf", contract=False
        ),
    )
    unsupported_id = body["job_id"]
    _, _, dom = support.gui_for(client, unsupported_id)
    support.assert_no_verified_label(dom)
    unsupported_text = support.tab_text(dom, "evidence")
    assert "verification_label—" in unsupported_text

    body = support.upload(client, support.general_payload())
    synthetic_id = body["job_id"]
    supported = support.outcome("RepairJobOutcomeV2-verified-example.json", synthetic_id)
    supported["claim"]["verification_label"] = None
    supported["claim"]["verified_scope"] = None
    _write_outcome(synthetic_id, supported)
    _, _, dom = support.gui_for(client, synthetic_id)
    support.assert_no_verified_label(dom)
    assert "verification_label—" in support.tab_text(dom, "evidence")

    # runtime_mitigation artifact kind must not leak MITIGATION_VERIFIED either.
    mitigation = support.outcome("RepairJobOutcomeV2-runtime-mitigation-example.json", synthetic_id)
    mitigation["claim"]["verification_label"] = None
    mitigation["claim"]["verified_scope"] = None
    _write_outcome(synthetic_id, mitigation)
    _, _, dom = support.gui_for(client, synthetic_id)
    support.assert_no_verified_label(dom)

    # Genuine verified OutcomeV2 still renders the label + scope.
    verified = support.outcome("RepairJobOutcomeV2-verified-example.json", synthetic_id)
    _write_outcome(synthetic_id, verified)
    _, _, dom = support.gui_for(client, synthetic_id)
    evidence_text = support.tab_text(dom, "evidence")
    assert "BINARY_REPAIR_VERIFIED" in evidence_text
    assert "VERIFIED within declared scope" in evidence_text
    assert "state: VERIFIED" in evidence_text
