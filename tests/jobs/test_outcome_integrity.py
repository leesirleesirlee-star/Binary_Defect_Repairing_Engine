"""Read-only Candidate CAS integrity inspection tests (#355)."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs.outcome_integrity import (
    OutcomeIntegrityError,
    inspect_verified_outcome_integrity,
)
from schemas import outcome_semantics as osem

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _world(tmp_path: Path) -> dict[str, Any]:
    cas = tmp_path / "var" / "artifacts" / "sha256"
    cas.mkdir(parents=True, exist_ok=True)
    candidate = b"candidate-fixture-bytes"
    candidate_sha = _sha(candidate)
    (cas / candidate_sha).write_bytes(candidate)
    manifest = json.loads(
        (
            ROOT
            / "benchmark/protocol/smoke/manifest/cases/heap-overflow-01"
            / "artifacts"
            / "edit-manifest.json"
        ).read_text(encoding="utf-8")
    )
    manifest["preview"]["candidate_sha256_if_applied"] = candidate_sha
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    manifest_sha = _sha(manifest_bytes)
    (cas / manifest_sha).write_bytes(manifest_bytes)
    outcome = json.loads(
        (EXAMPLES / "RepairJobOutcomeV2-verified-example.json").read_text(encoding="utf-8")
    )
    outcome["bindings"]["candidate_sha256"] = candidate_sha
    outcome["bindings"]["edit_manifest_sha256"] = manifest_sha
    bundle = json.loads(
        (EXAMPLES / "RepairVerificationEvidenceBundleV1-example.json").read_text(encoding="utf-8")
    )
    bundle["bindings"]["candidate_sha256"] = candidate_sha
    bundle["bindings"]["edit_manifest_sha256"] = manifest_sha
    outcome["bindings"]["verification_evidence_bundle_sha256"] = (
        osem.verification_evidence_bundle_sha256(bundle)
    )
    job = outcome["job"]
    source = {
        "schema_version": "S1ExecutionResultV1",
        "job_id": job["job_id"],
        "intake_mode": job["intake_mode"],
        "input_context_sha256": "1" * 64,
        "bindings": {
            "binary_sha256": outcome["bindings"]["binary_sha256"],
            "case_set_sha256": outcome["bindings"]["case_set_sha256"],
            "contract_sha256": outcome["bindings"]["contract_sha256"],
            "strategy_sha256": outcome["bindings"]["strategy_sha256"],
            "candidate_sha256": candidate_sha,
            "edit_manifest_sha256": manifest_sha,
            "compliance_record_sha256": "2" * 64,
            "behaviour_proof_sha256": outcome["bindings"]["behaviour_proof_sha256"],
        },
        "execution": {
            "backend": "github-linux",
            "status": "completed",
            "started_at": "2026-12-18T00:00:00Z",
        },
        "proofs": {
            "behaviour": {"status": "passed"},
            "compliance": {"status": "passed", "checker": "test-checker"},
        },
        "claim_status": "verified",
        "verdict_reason_codes": ["both_proofs_passed"],
    }
    artifact_dir = tmp_path / "var" / "artifacts" / job["job_id"]
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "s1-execution-result.json").write_text(
        json.dumps(source, sort_keys=True), encoding="utf-8"
    )
    outcome["mapped_from"] = {
        "source_schema": "S1ExecutionResultV1",
        "source_sha256": osem.domain_sha256_for("S1ExecutionResultV1", source),
        "source_status": "verified",
    }
    return {
        "cas": cas,
        "candidate": candidate,
        "candidate_sha": candidate_sha,
        "manifest": manifest,
        "manifest_bytes": manifest_bytes,
        "manifest_sha": manifest_sha,
        "outcome": outcome,
        "bundle": bundle,
        "source": source,
    }


SGT = timezone(timedelta(hours=8))
# G-4 legacy null-capability sunset is 2026-12-31T23:59:59+08:00. Tests that
# intentionally exercise pre-sunset legacy acceptance/error classification must
# pass an explicit pre-sunset clock instead of relying on wall-clock time.
PRE_SUNSET_NOW = datetime(2026, 12, 31, 23, 59, 58, tzinfo=SGT)
POST_SUNSET_NOW = datetime(2027, 1, 1, 0, 0, 0, tzinfo=SGT)


def _with_current_capability(
    world: dict[str, Any], *, preserve_mapped_from: bool = False
) -> dict[str, Any]:
    """Convert the legacy null-capability fixture into a current valid outcome.

    CLI inspection has no clock-injection seam. Tests of post-sunset valid
    paths therefore use a non-null capability profile/binding (the current
    OutcomeV2 contract) instead of relying on legacy null-capability acceptance.
    """
    outcome = world["outcome"]
    bundle = world["bundle"]
    capability = {"capability_id": "cap-test", "version": "1", "sha256": "a" * 64}
    outcome["claim"]["verified_scope"]["capability_profile"] = copy.deepcopy(capability)
    outcome["bindings"]["capability_profile_sha256"] = capability["sha256"]
    if not preserve_mapped_from:
        outcome["mapped_from"] = None
    bundle["verified_scope"] = copy.deepcopy(outcome["claim"]["verified_scope"])
    for key, value in outcome["bindings"].items():
        if key in bundle["bindings"]:
            bundle["bindings"][key] = value
    bundle["bindings"]["verifier_verdict_sha256"] = outcome["claim"]["verdict_record_sha256"]
    bundle_sha = osem.verification_evidence_bundle_sha256(bundle)
    outcome["bindings"]["verification_evidence_bundle_sha256"] = bundle_sha
    return world


def test_verified_outcome_with_matching_cas_is_preserved(tmp_path: Path) -> None:
    world = _world(tmp_path)
    before = copy.deepcopy(world["outcome"])
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=PRE_SUNSET_NOW,
    )
    assert result["applicable"] is True
    assert result["ok"] is True
    assert result["status"] == "verified"
    assert result["claim_preserved"] is True
    assert result["issues"] == []
    assert result["verifier_executed"] is False
    assert result["outcome_mutated"] is False
    assert result["candidate"]["available"] is True
    assert result["candidate"]["actual_sha256"] == world["candidate_sha"]
    assert result["manifest"]["available"] is True
    assert result["manifest"]["candidate_sha256"] == world["candidate_sha"]
    assert (
        result["evidence_bundle"]["computed_sha256"] == result["evidence_bundle"]["binding_sha256"]
    )
    assert "legacy_null_capability_allowed" in result["warnings"]
    assert result["capability_source"]["bundle_has_capability_fields"] is False
    assert result["capability_source"]["bundle_independently_declares_capability"] is False
    assert result["capability_source"]["outcome_binds_capability"] is True
    assert "verified_scope.capability_profile" in result["capability_source"]["authority"]
    assert result["legacy_source"]["canonical_domain_digest"] is True
    assert "map_s1_execution_result_to_outcome_v2" in result["legacy_source"]["mapping_validator"]
    assert world["outcome"] == before


def test_missing_candidate_cas_downgrades(tmp_path: Path) -> None:
    world = _world(tmp_path)
    (world["cas"] / world["candidate_sha"]).unlink()
    result = inspect_verified_outcome_integrity(world["outcome"], root=tmp_path)
    assert result["ok"] is False
    assert result["status"] == "integrity_error"
    assert result["claim_preserved"] is False
    assert "candidate_artifact_missing" in result["issues"]
    assert result["candidate"]["available"] is False


def test_replaced_candidate_downgrades(tmp_path: Path) -> None:
    world = _world(tmp_path)
    (world["cas"] / world["candidate_sha"]).write_bytes(b"tampered-candidate")
    result = inspect_verified_outcome_integrity(world["outcome"], root=tmp_path)
    assert result["ok"] is False
    assert "candidate_artifact_sha_mismatch" in result["issues"]
    assert result["candidate"]["actual_sha256"] != world["candidate_sha"]


def test_missing_manifest_downgrades(tmp_path: Path) -> None:
    world = _world(tmp_path)
    (world["cas"] / world["manifest_sha"]).unlink()
    result = inspect_verified_outcome_integrity(world["outcome"], root=tmp_path)
    assert result["ok"] is False
    assert "manifest_artifact_missing" in result["issues"]
    assert result["manifest"]["available"] is False


def test_manifest_candidate_mismatch_downgrades(tmp_path: Path) -> None:
    world = _world(tmp_path)
    manifest = dict(world["manifest"])
    manifest["preview"] = dict(manifest["preview"])
    manifest["preview"]["candidate_sha256_if_applied"] = "b" * 64
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    manifest_sha = _sha(manifest_bytes)
    (world["cas"] / manifest_sha).write_bytes(manifest_bytes)
    world["outcome"]["bindings"]["edit_manifest_sha256"] = manifest_sha
    result = inspect_verified_outcome_integrity(world["outcome"], root=tmp_path)
    assert result["ok"] is False
    assert "manifest_candidate_mismatch" in result["issues"]
    assert result["manifest"]["candidate_sha256"] == "b" * 64


def test_manifest_invalid_json_downgrades(tmp_path: Path) -> None:
    world = _world(tmp_path)
    bad = b"not-json"
    bad_sha = _sha(bad)
    (world["cas"] / bad_sha).write_bytes(bad)
    world["outcome"]["bindings"]["edit_manifest_sha256"] = bad_sha
    result = inspect_verified_outcome_integrity(world["outcome"], root=tmp_path)
    assert result["ok"] is False
    assert "manifest_invalid_json" in result["issues"]


def test_contract_case_set_and_capability_bindings_fail_closed(tmp_path: Path) -> None:
    world = _world(tmp_path)
    outcome = world["outcome"]
    outcome["claim"]["verified_scope"]["contract_sha256"] = "c" * 64
    result = inspect_verified_outcome_integrity(outcome, root=tmp_path)
    assert "contract_binding_missing_or_mismatch" in result["issues"]

    outcome = _world(tmp_path)["outcome"]
    outcome["claim"]["verified_scope"]["case_set_sha256"] = "d" * 64
    result = inspect_verified_outcome_integrity(outcome, root=tmp_path)
    assert "case_set_binding_missing_or_mismatch" in result["issues"]

    outcome = _world(tmp_path)["outcome"]
    outcome["claim"]["verified_scope"]["capability_profile"] = {
        "capability_id": "cap-x",
        "version": "1",
        "sha256": "e" * 64,
    }
    outcome["bindings"]["capability_profile_sha256"] = "f" * 64
    result = inspect_verified_outcome_integrity(outcome, root=tmp_path)
    assert "capability_binding_invalid" in result["issues"]

    outcome = _world(tmp_path)["outcome"]
    outcome["bindings"]["capability_profile_sha256"] = "f" * 64
    result = inspect_verified_outcome_integrity(outcome, root=tmp_path)
    assert "capability_binding_invalid" in result["issues"]
    assert "capability_profile_missing" in result["capability"]["errors"]


def test_evidence_bundle_binding_mismatch_downgrades(tmp_path: Path) -> None:
    world = _world(tmp_path)
    bundle = copy.deepcopy(world["bundle"])
    bundle["frozen_at"] = "2026-01-01T00:00:00Z"
    result = inspect_verified_outcome_integrity(
        world["outcome"], root=tmp_path, evidence_bundle=bundle
    )
    assert result["ok"] is False
    assert "evidence_bundle_binding_mismatch" in result["issues"]
    assert result["evidence_bundle"]["supplied"] is True

    outcome = copy.deepcopy(world["outcome"])
    outcome["bindings"]["verification_evidence_bundle_sha256"] = None
    result = inspect_verified_outcome_integrity(outcome, root=tmp_path)
    assert "evidence_bundle_binding_missing_or_invalid" in result["issues"]


def test_non_verified_outcome_is_not_applicable(tmp_path: Path) -> None:
    outcome = json.loads(
        (EXAMPLES / "RepairJobOutcomeV2-unverified-example.json").read_text(encoding="utf-8")
    )
    result = inspect_verified_outcome_integrity(outcome, root=tmp_path)
    assert result["applicable"] is False
    assert result["status"] == "not_applicable"
    assert result["ok"] is True
    assert result["claim_preserved"] is True


def test_invalid_request_shape_raises(tmp_path: Path) -> None:
    with pytest.raises(OutcomeIntegrityError):
        inspect_verified_outcome_integrity({}, root=tmp_path)
    with pytest.raises(OutcomeIntegrityError):
        inspect_verified_outcome_integrity({"schema_version": "WrongSchema"}, root=tmp_path)
    with pytest.raises(OutcomeIntegrityError):
        inspect_verified_outcome_integrity(
            {"schema_version": "RepairJobOutcomeV2"},
            root=tmp_path,
            evidence_bundle=[],
        )


def test_cli_inspect_outcome_reads_result_and_rejects_bad_input(tmp_path: Path) -> None:
    world = _with_current_capability(_world(tmp_path))
    payload = {
        "root": str(tmp_path),
        "outcome": world["outcome"],
        "evidence_bundle": world["bundle"],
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
    parsed = json.loads(proc.stdout)
    assert parsed["ok"] is True
    assert parsed["status"] == "verified"
    assert parsed["candidate"]["actual_sha256"] == world["candidate_sha"]

    bad = subprocess.run(
        [sys.executable, "-m", "pipeline.jobs", "inspect-outcome"],
        cwd=ROOT,
        input=json.dumps({"root": str(tmp_path), "outcome": None}),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert bad.returncode == 2
    assert json.loads(bad.stdout)["error"] == "invalid_request"


def test_evidence_bundle_missing_schema_and_internal_mismatches(tmp_path: Path) -> None:
    world = _world(tmp_path)
    result = inspect_verified_outcome_integrity(world["outcome"], root=tmp_path)
    assert result["ok"] is False
    assert "evidence_bundle_missing" in result["issues"]

    bad_schema = copy.deepcopy(world["bundle"])
    bad_schema.pop("policy_version")
    result = inspect_verified_outcome_integrity(
        world["outcome"], root=tmp_path, evidence_bundle=bad_schema
    )
    assert "evidence_bundle_schema_invalid" in result["issues"]

    for key, expected_issue in (
        ("candidate_sha256", "evidence_bundle_candidate_mismatch"),
        ("binary_sha256", "evidence_bundle_original_mismatch"),
        ("contract_sha256", "evidence_bundle_contract_mismatch"),
        ("case_set_sha256", "evidence_bundle_case_set_mismatch"),
        ("verifier_verdict_sha256", "evidence_bundle_verifier_record_mismatch"),
    ):
        bundle = copy.deepcopy(world["bundle"])
        bundle["bindings"][key] = "7" * 64
        # Keep the outer bundle hash matching by rebinding the outcome to it.
        outcome = copy.deepcopy(world["outcome"])
        outcome["bindings"]["verification_evidence_bundle_sha256"] = (
            osem.verification_evidence_bundle_sha256(bundle)
        )
        result = inspect_verified_outcome_integrity(outcome, root=tmp_path, evidence_bundle=bundle)
        assert expected_issue in result["issues"], (key, expected_issue, result["issues"])


def test_legacy_null_capability_requires_s1_mapped_marker(tmp_path: Path) -> None:
    world = _world(tmp_path)
    outcome = copy.deepcopy(world["outcome"])
    outcome["mapped_from"] = None
    result = inspect_verified_outcome_integrity(
        outcome,
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=PRE_SUNSET_NOW,
    )
    assert result["ok"] is False
    assert "capability_binding_missing_nonlegacy" in result["issues"]
    assert result["legacy_policy"] is None

    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=PRE_SUNSET_NOW,
    )
    assert result["ok"] is True
    assert result["legacy_policy"] == "LEGACY_S1_MAPPED_NULL_CAPABILITY_V1"
    assert "legacy_null_capability_allowed" in result["warnings"]


def test_legacy_null_capability_stops_at_sunset_boundary(tmp_path: Path) -> None:
    world = _world(tmp_path)
    sgt = timezone(timedelta(hours=8))
    last_allowed = PRE_SUNSET_NOW
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=last_allowed,
    )
    assert result["ok"] is True
    assert result["legacy_policy"] == "LEGACY_S1_MAPPED_NULL_CAPABILITY_V1"
    assert result["legacy_scope"] == "legacy_s1_historical_verified_within_p0_scope"

    at_cutoff = datetime(2026, 12, 31, 23, 59, 59, tzinfo=sgt)
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=at_cutoff,
    )
    assert result["ok"] is False
    assert "legacy_null_capability_stop_reached" in result["issues"]

    after_stop = POST_SUNSET_NOW
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=after_stop,
    )
    assert result["ok"] is False
    assert "legacy_null_capability_stop_reached" in result["issues"]
    assert result["legacy_policy"] is None
    assert result["legacy_scope"] is None
    assert "legacy_null_capability_allowed" not in result["warnings"]


def test_legacy_null_capability_stops_on_formal_p0_acceptance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import pipeline.jobs.outcome_integrity as integrity

    monkeypatch.setattr(integrity, "LEGACY_CAPABILITY_FORMAL_P0_ACCEPTED", True)
    world = _world(tmp_path)
    result = inspect_verified_outcome_integrity(
        world["outcome"], root=tmp_path, evidence_bundle=world["bundle"]
    )
    assert result["ok"] is False
    assert "legacy_null_capability_stop_reached" in result["issues"]
    assert result["legacy_policy"] is None


def test_legacy_null_capability_rejects_invalid_clock_and_production(tmp_path: Path) -> None:
    world = _world(tmp_path)
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now="not-a-datetime",  # type: ignore[arg-type]
    )
    assert result["ok"] is False
    assert "legacy_policy_clock_invalid" in result["issues"]

    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=datetime(2026, 12, 19, 16, 0),
    )
    assert result["ok"] is False
    assert "legacy_policy_clock_invalid" in result["issues"]

    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        production_mode=True,
    )
    assert result["ok"] is False
    assert "legacy_null_capability_production_forbidden" in result["issues"]
    assert result["legacy_policy"] is None


def test_legacy_null_capability_stops_at_p0_acceptance_time(tmp_path: Path) -> None:
    world = _world(tmp_path)
    sgt = timezone(timedelta(hours=8))
    accepted = datetime(2026, 12, 20, 10, 0, 0, tzinfo=sgt)
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=datetime(2026, 12, 20, 9, 59, 59, tzinfo=sgt),
        p0_accepted_at=accepted,
    )
    assert result["ok"] is True
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=accepted,
        p0_accepted_at=accepted,
    )
    assert result["ok"] is False
    assert "legacy_null_capability_stop_reached" in result["issues"]


def test_manifest_candidate_binding_conflict_is_rejected() -> None:
    from pipeline.jobs.outcome_integrity import _manifest_candidate_sha

    candidate = "a" * 64
    document = {
        "schema_version": 2,
        "candidate_sha256": candidate,
        "preview": {"candidate_sha256_if_applied": "b" * 64},
    }
    value, error = _manifest_candidate_sha(document)
    assert value is None
    assert error == "manifest_candidate_binding_conflict"


def test_runtime_mitigation_requires_contract_but_allows_unbound_execution_case_set(
    tmp_path: Path,
) -> None:
    cas = tmp_path / "var" / "artifacts" / "sha256"
    cas.mkdir(parents=True, exist_ok=True)
    outcome = json.loads(
        (EXAMPLES / "RepairJobOutcomeV2-runtime-mitigation-example.json").read_text(
            encoding="utf-8"
        )
    )
    outcome["job"]["job_id"] = "tsk_1234567890abcdef"
    mitigation = b"mitigation-bytes"
    mitigation_sha = _sha(mitigation)
    (cas / mitigation_sha).write_bytes(mitigation)
    outcome["bindings"]["mitigation_artifact_sha256"] = mitigation_sha
    cap_sha = "a" * 64
    outcome["claim"]["verified_scope"]["capability_profile"] = {
        "capability_id": "cap-test",
        "version": "1",
        "sha256": cap_sha,
    }
    outcome["bindings"]["capability_profile_sha256"] = cap_sha
    bundle = json.loads(
        (EXAMPLES / "RepairVerificationEvidenceBundleV1-example.json").read_text(encoding="utf-8")
    )
    bundle["job_id"] = outcome["job"]["job_id"]
    bundle["intake_mode"] = outcome["job"]["intake_mode"]
    bundle["request_fingerprint"] = outcome["job"]["request_fingerprint"]
    bundle["artifact_kind"] = "runtime_mitigation"
    bundle["verification_label"] = outcome["claim"]["verification_label"]
    bundle["verified_scope"] = copy.deepcopy(outcome["claim"]["verified_scope"])
    for key, value in outcome["bindings"].items():
        if key in bundle["bindings"]:
            bundle["bindings"][key] = value
    bundle["bindings"]["verifier_verdict_sha256"] = outcome["claim"]["verdict_record_sha256"]
    bundle_sha = osem.verification_evidence_bundle_sha256(bundle)
    outcome["bindings"]["verification_evidence_bundle_sha256"] = bundle_sha
    result = inspect_verified_outcome_integrity(outcome, root=tmp_path, evidence_bundle=bundle)
    assert result["ok"] is True, result["issues"]
    assert "execution_case_set_not_bound" in result["warnings"]

    broken = copy.deepcopy(outcome)
    broken["claim"]["verified_scope"]["contract_sha256"] = "c" * 64
    result = inspect_verified_outcome_integrity(broken, root=tmp_path, evidence_bundle=bundle)
    assert "contract_binding_missing_or_mismatch" in result["issues"]


def test_legacy_source_record_missing_or_tampered_downgrades(tmp_path: Path) -> None:
    world = _world(tmp_path)
    job = world["outcome"]["job"]
    source_path = tmp_path / "var" / "artifacts" / job["job_id"] / "s1-execution-result.json"
    original = source_path.read_text(encoding="utf-8")

    source_path.unlink()
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=PRE_SUNSET_NOW,
    )
    assert "legacy_source_record_missing" in result["issues"]

    source_path.write_text(original, encoding="utf-8")
    tampered = json.loads(original)
    tampered["bindings"]["candidate_sha256"] = "b" * 64
    source_path.write_text(json.dumps(tampered), encoding="utf-8")
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=PRE_SUNSET_NOW,
    )
    assert "legacy_source_hash_mismatch" in result["issues"]

    tampered = json.loads(original)
    tampered["bindings"]["candidate_sha256"] = "b" * 64
    # Rebind mapped_from to the tampered source so only binding equality fails.
    world["outcome"]["mapped_from"]["source_sha256"] = osem.domain_sha256_for(
        "S1ExecutionResultV1", tampered
    )
    source_path.write_text(json.dumps(tampered), encoding="utf-8")
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=PRE_SUNSET_NOW,
    )
    assert "legacy_source_binding_mismatch" in result["issues"]


def _job_for(
    world: dict[str, Any],
    *,
    job_id: str | None = None,
    binary_sha256: str | None = None,
) -> dict[str, Any]:
    outcome = world["outcome"]
    return {
        "schema_version": "RepairJobV1",
        "job_id": job_id if job_id is not None else outcome["job"]["job_id"],
        "binary": {
            "sha256": (
                binary_sha256
                if binary_sha256 is not None
                else outcome["bindings"]["binary_sha256"]
            )
        },
    }


def _cli_inspect(
    tmp_path: Path,
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    job: dict[str, Any] | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "root": str(tmp_path),
        "outcome": outcome,
        "evidence_bundle": bundle,
    }
    if job is not None:
        payload["job"] = job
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
    return json.loads(proc.stdout)


def test_job_binary_binding_matches_and_missing_bundle_keeps_policy(tmp_path: Path) -> None:
    world = _world(tmp_path)
    job = _job_for(world)
    missing_bundle = inspect_verified_outcome_integrity(
        world["outcome"], root=tmp_path, job=job, now=PRE_SUNSET_NOW
    )
    assert missing_bundle["job_binary"]["supplied"] is True
    assert missing_bundle["job_binary"]["ok"] is True
    assert "outcome_binary_binding_mismatch" not in missing_bundle["issues"]
    assert "job_binary_binding_not_checked" not in missing_bundle["warnings"]
    assert "evidence_bundle_missing" in missing_bundle["issues"]
    assert missing_bundle["ok"] is False
    assert missing_bundle["status"] == "integrity_error"

    matching = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        job=job,
        now=PRE_SUNSET_NOW,
    )
    assert matching["ok"] is True
    assert matching["status"] == "verified"
    assert matching["job_binary"]["expected_sha256"] == job["binary"]["sha256"]


def test_outcome_binary_binding_mismatch_without_or_with_bundle(tmp_path: Path) -> None:
    world = _world(tmp_path)
    job = _job_for(world)
    outcome = copy.deepcopy(world["outcome"])
    outcome["bindings"]["binary_sha256"] = "b" * 64
    before = copy.deepcopy(outcome)

    no_bundle = inspect_verified_outcome_integrity(outcome, root=tmp_path, job=job)
    assert no_bundle["ok"] is False
    assert no_bundle["status"] == "integrity_error"
    assert no_bundle["claim_preserved"] is False
    assert "outcome_binary_binding_mismatch" in no_bundle["issues"]
    assert no_bundle["job_binary"]["reason"] == "outcome_binary_binding_mismatch"
    assert outcome == before
    assert no_bundle["verifier_executed"] is False
    assert no_bundle["outcome_mutated"] is False

    with_bundle = inspect_verified_outcome_integrity(
        outcome, root=tmp_path, evidence_bundle=world["bundle"], job=job
    )
    assert with_bundle["ok"] is False
    assert "outcome_binary_binding_mismatch" in with_bundle["issues"]


def test_job_binary_mismatch_three_way_and_bundle_original_mismatch(tmp_path: Path) -> None:
    world = _world(tmp_path)
    job = _job_for(world)

    other_job = _job_for(world, binary_sha256="c" * 64)
    result = inspect_verified_outcome_integrity(
        world["outcome"], root=tmp_path, evidence_bundle=world["bundle"], job=other_job
    )
    assert result["ok"] is False
    assert "outcome_binary_binding_mismatch" in result["issues"]

    bundle = copy.deepcopy(world["bundle"])
    bundle["bindings"]["binary_sha256"] = "7" * 64
    bundle_sha = osem.verification_evidence_bundle_sha256(bundle)
    outcome = copy.deepcopy(world["outcome"])
    outcome["bindings"]["verification_evidence_bundle_sha256"] = bundle_sha
    result = inspect_verified_outcome_integrity(
        outcome, root=tmp_path, evidence_bundle=bundle, job=job
    )
    assert result["ok"] is False
    assert "evidence_bundle_original_mismatch" in result["issues"]

    outcome2 = copy.deepcopy(world["outcome"])
    outcome2["bindings"]["binary_sha256"] = "b" * 64
    job2 = _job_for(world, binary_sha256="c" * 64)
    bundle2 = copy.deepcopy(world["bundle"])
    bundle2["bindings"]["binary_sha256"] = "7" * 64
    outcome2["bindings"]["verification_evidence_bundle_sha256"] = (
        osem.verification_evidence_bundle_sha256(bundle2)
    )
    result2 = inspect_verified_outcome_integrity(
        outcome2, root=tmp_path, evidence_bundle=bundle2, job=job2
    )
    assert result2["ok"] is False
    assert "outcome_binary_binding_mismatch" in result2["issues"]
    assert "evidence_bundle_original_mismatch" in result2["issues"]


def test_job_identity_and_missing_job_binary_fail_closed(tmp_path: Path) -> None:
    world = _world(tmp_path)
    wrong_id = _job_for(world, job_id="tsk_ffffffffffffffff")
    result = inspect_verified_outcome_integrity(
        world["outcome"], root=tmp_path, evidence_bundle=world["bundle"], job=wrong_id
    )
    assert result["ok"] is False
    assert "job_identity_mismatch" in result["issues"]

    malformed = {"schema_version": "RepairJobV1", "job_id": world["outcome"]["job"]["job_id"]}
    result = inspect_verified_outcome_integrity(
        world["outcome"], root=tmp_path, evidence_bundle=world["bundle"], job=malformed
    )
    assert result["ok"] is False
    assert "job_binary_binding_missing_or_invalid" in result["issues"]

    with pytest.raises(OutcomeIntegrityError):
        inspect_verified_outcome_integrity(
            world["outcome"], root=tmp_path, job=["not-an-object"]
        )


def test_job_omitted_keeps_compatibility_warning(tmp_path: Path) -> None:
    world = _world(tmp_path)
    result = inspect_verified_outcome_integrity(
        world["outcome"],
        root=tmp_path,
        evidence_bundle=world["bundle"],
        now=PRE_SUNSET_NOW,
    )
    assert result["ok"] is True
    assert result["job_binary"]["supplied"] is False
    assert "job_binary_binding_not_checked" in result["warnings"]


def test_cli_inspect_outcome_with_job_and_bad_job(tmp_path: Path) -> None:
    world = _with_current_capability(_world(tmp_path))
    job = _job_for(world)
    matching = _cli_inspect(tmp_path, world["outcome"], world["bundle"], job)
    assert matching["ok"] is True
    assert matching["status"] == "verified"
    assert matching["job_binary"]["ok"] is True

    outcome = copy.deepcopy(world["outcome"])
    outcome["bindings"]["binary_sha256"] = "b" * 64
    mismatch = _cli_inspect(tmp_path, outcome, world["bundle"], job)
    assert mismatch["ok"] is False
    assert mismatch["status"] == "integrity_error"
    assert "outcome_binary_binding_mismatch" in mismatch["issues"]

    bad = subprocess.run(
        [sys.executable, "-m", "pipeline.jobs", "inspect-outcome"],
        cwd=ROOT,
        input=json.dumps(
            {
                "root": str(tmp_path),
                "outcome": world["outcome"],
                "evidence_bundle": world["bundle"],
                "job": ["bad"],
            }
        ),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert bad.returncode == 2
    assert json.loads(bad.stdout)["error"] == "invalid_request"


@pytest.mark.parametrize(
    "scenario, expected_issue",
    [
        ("missing_candidate", "candidate_artifact_missing"),
        ("replaced_candidate", "candidate_artifact_sha_mismatch"),
        ("missing_manifest", "manifest_artifact_missing"),
        ("manifest_candidate_mismatch", "manifest_candidate_mismatch"),
        ("bundle_internal_mismatch", "evidence_bundle_candidate_mismatch"),
    ],
)
def test_cli_inspect_outcome_covers_residual_integrity_cases(
    tmp_path: Path, scenario: str, expected_issue: str
) -> None:
    world = _world(tmp_path)
    job = _job_for(world)
    outcome = world["outcome"]
    bundle = world["bundle"]
    candidate_path = tmp_path / "var" / "artifacts" / "sha256" / world["candidate_sha"]
    manifest_path = tmp_path / "var" / "artifacts" / "sha256" / world["manifest_sha"]

    if scenario == "missing_candidate":
        candidate_path.unlink()
    elif scenario == "replaced_candidate":
        candidate_path.write_bytes(b"replaced-candidate")
    elif scenario == "missing_manifest":
        manifest_path.unlink()
    elif scenario == "manifest_candidate_mismatch":
        other = copy.deepcopy(world["manifest"])
        other["preview"]["candidate_sha256_if_applied"] = "b" * 64
        other_bytes = json.dumps(other, sort_keys=True, separators=(",", ":")).encode()
        other_sha = _sha(other_bytes)
        (manifest_path.parent / other_sha).write_bytes(other_bytes)
        outcome = copy.deepcopy(outcome)
        outcome["bindings"]["edit_manifest_sha256"] = other_sha
        bundle = copy.deepcopy(bundle)
        bundle["bindings"]["edit_manifest_sha256"] = other_sha
        outcome["bindings"]["verification_evidence_bundle_sha256"] = (
            osem.verification_evidence_bundle_sha256(bundle)
        )
    else:
        bundle = copy.deepcopy(bundle)
        bundle["bindings"]["candidate_sha256"] = "7" * 64
        outcome = copy.deepcopy(outcome)
        outcome["bindings"]["verification_evidence_bundle_sha256"] = (
            osem.verification_evidence_bundle_sha256(bundle)
        )

    result = _cli_inspect(tmp_path, outcome, bundle, job)
    assert result["ok"] is False
    assert result["status"] == "integrity_error"
    assert expected_issue in result["issues"]
    assert result["verifier_executed"] is False
    assert result["outcome_mutated"] is False
