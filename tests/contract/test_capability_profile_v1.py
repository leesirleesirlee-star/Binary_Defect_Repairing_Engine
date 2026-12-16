"""Contract tests for CapabilityProfileV1 and certification (ADR-0016, issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest

from schemas.capability_semantics import (
    capability_profile_errors,
    capability_profile_sha256,
    declaration_errors,
    dependency_changes,
    derive_capability_status,
    evidence_errors,
    is_supported_within_scope,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
EXAMPLES = SCHEMAS / "examples"
NOW = "2026-12-16T12:00:00Z"
AFTER_EXPIRY = "2027-03-16T00:00:00Z"


def _schema(name: str) -> dict:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _validator(name: str):
    schema = _schema(name)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _schema_errors(name: str, document: dict) -> list[str]:
    return [error.message for error in _validator(name).iter_errors(document)]


@pytest.mark.parametrize(
    "name",
    ["CapabilityProfileV1", "CapabilityDeclarationV1", "CapabilityEvidenceV1"],
)
def test_schema_is_valid_json_schema(name: str) -> None:
    _validator(name)


@pytest.mark.parametrize(
    ("example", "schema", "now"),
    [
        ("CapabilityProfileV1-supported-example.json", "CapabilityProfileV1", NOW),
        ("CapabilityProfileV1-experimental-example.json", "CapabilityProfileV1", NOW),
        ("CapabilityProfileV1-analysis-only-example.json", "CapabilityProfileV1", NOW),
        ("CapabilityProfileV1-unsupported-example.json", "CapabilityProfileV1", NOW),
        ("CapabilityProfileV1-stale-example.json", "CapabilityProfileV1", NOW),
        ("CapabilityProfileV1-revoked-example.json", "CapabilityProfileV1", NOW),
    ],
)
def test_profile_examples_validate(example: str, schema: str, now: str) -> None:
    document = _example(example)
    assert _schema_errors(schema, document) == []
    assert capability_profile_errors(document, now=now) == []


def test_declaration_and_evidence_standalone_examples_validate() -> None:
    declaration = _example("CapabilityDeclarationV1-example.json")
    evidence = _example("CapabilityEvidenceV1-example.json")
    assert _schema_errors("CapabilityDeclarationV1", declaration) == []
    assert _schema_errors("CapabilityEvidenceV1", evidence) == []
    assert declaration_errors(declaration) == []
    assert evidence_errors(evidence) == []
    assert declaration["capability_id"] == evidence["capability_id"]
    assert declaration["version"] == evidence["version"]


def test_supported_example_is_derived_supported_and_hash_bound() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    assert derive_capability_status(profile, now=NOW) == "SUPPORTED"
    assert capability_profile_errors(profile, now=NOW) == []
    assert is_supported_within_scope(profile, now=NOW) is True
    digest = capability_profile_sha256(profile)
    assert len(digest) == 64 and digest == digest.lower()
    reordered = json.loads(json.dumps(profile, sort_keys=False))
    reordered = {key: reordered[key] for key in reversed(list(reordered))}
    assert capability_profile_sha256(reordered) == digest
    changed = copy.deepcopy(profile)
    changed["known_limitations"].append("additional limitation")
    assert capability_profile_sha256(changed) != digest


def test_hand_written_supported_without_complete_evidence_is_rejected() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["evidence"]["tests"] = [
        test for test in profile["evidence"]["tests"] if test["kind"] == "positive"
    ]
    profile["evidence"]["evidence_refs"] = [
        ref for ref in profile["evidence"]["evidence_refs"] if ref["kind"] == "run_record"
    ]
    assert derive_capability_status(profile, now=NOW) == "EXPERIMENTAL"
    errors = capability_profile_errors(profile, now=NOW)
    assert "derived_status_mismatch: declared SUPPORTED but derived EXPERIMENTAL" in errors
    assert "supported_requires_complete_evidence" in errors
    assert "missing_negative_test" in errors
    assert "missing_attack_test" in errors
    assert "missing_compliance_proof_evidence" in errors
    assert "missing_behaviour_proof_evidence" in errors
    assert is_supported_within_scope(profile, now=NOW) is False


def test_hand_written_supported_without_certification_is_rejected() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["certification"].update(
        {
            "certification_version": 0,
            "certified_at": None,
            "valid_until": None,
            "derived_status": "SUPPORTED",
        }
    )
    assert derive_capability_status(profile, now=NOW) == "EXPERIMENTAL"
    errors = capability_profile_errors(profile, now=NOW)
    assert "supported_requires_complete_evidence" in errors
    assert "invalid_certification_version" in errors
    assert is_supported_within_scope(profile, now=NOW) is False


def test_failed_or_not_run_test_prevents_supported() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["evidence"]["tests"][0]["status"] = "failed"
    profile["evidence"]["tests"][1]["status"] = "not_run"
    assert derive_capability_status(profile, now=NOW) == "EXPERIMENTAL"
    errors = capability_profile_errors(profile, now=NOW)
    assert any(error.startswith("test_not_passed:") for error in errors)
    assert "supported_requires_complete_evidence" in errors


def test_missing_required_proof_type_or_oracle_prevents_supported() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["declaration"]["verification"]["proof_types"] = ["behaviour"]
    assert derive_capability_status(profile, now=NOW) == "EXPERIMENTAL"
    errors = capability_profile_errors(profile, now=NOW)
    assert "missing_required_proof_type:independent_compliance" in errors
    assert "supported_requires_complete_evidence" in errors

    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["declaration"]["verification"]["oracle_profile_ids"] = []
    assert derive_capability_status(profile, now=NOW) == "EXPERIMENTAL"
    assert "missing_oracle_profile_ids" in capability_profile_errors(profile, now=NOW)


def test_expired_certification_derives_stale_and_blocked_from_revocation() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    assert derive_capability_status(profile, now=AFTER_EXPIRY) == "STALE"
    stale_errors = capability_profile_errors(profile, now=AFTER_EXPIRY)
    assert "derived_status_mismatch: declared SUPPORTED but derived STALE" in stale_errors
    assert "supported_requires_complete_evidence" in stale_errors
    assert is_supported_within_scope(profile, now=AFTER_EXPIRY) is False

    profile["certification"]["derived_status"] = "STALE"
    assert capability_profile_errors(profile, now=AFTER_EXPIRY) == []
    assert is_supported_within_scope(profile, now=AFTER_EXPIRY) is False
    assert derive_capability_status(profile, now=NOW) == "SUPPORTED"
    assert capability_profile_errors(profile, now=NOW) != []


def test_revocation_derives_blocked() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["certification"].update(
        {
            "revoked_at": "2026-12-10T00:00:00Z",
            "revocation_reason": "security review found a proof gap",
            "derived_status": "SUPPORTED",
        }
    )
    assert derive_capability_status(profile, now=NOW) == "BLOCKED"
    errors = capability_profile_errors(profile, now=NOW)
    assert "derived_status_mismatch: declared SUPPORTED but derived BLOCKED" in errors
    profile["certification"]["derived_status"] = "BLOCKED"
    assert capability_profile_errors(profile, now=NOW) == []
    assert is_supported_within_scope(profile, now=NOW) is False

    profile["certification"]["revocation_reason"] = None
    assert "revocation_fields_incomplete" in capability_profile_errors(profile, now=NOW)


def test_dependency_change_derives_stale() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    current = copy.deepcopy(profile["certification"]["dependency_versions"])
    assert dependency_changes(profile, current) == []
    current["guest_image"] = "f" * 64
    assert dependency_changes(profile, current) == ["guest_image"]
    assert derive_capability_status(
        profile, now=NOW, current_dependency_versions=current
    ) == "STALE"
    errors = capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current
    )
    assert "derived_status_mismatch: declared SUPPORTED but derived STALE" in errors
    assert "supported_requires_complete_evidence" in errors
    profile["certification"]["derived_status"] = "STALE"
    assert capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current
    ) == []
    assert is_supported_within_scope(
        profile, now=NOW, current_dependency_versions=current
    ) is False

    missing = copy.deepcopy(profile["certification"]["dependency_versions"])
    missing.pop("verifier")
    assert dependency_changes(profile, missing) == ["verifier"]


def test_invalid_timestamps_and_certification_consistency() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["certification"]["certified_at"] = "not-a-timestamp"
    errors = capability_profile_errors(profile, now=NOW)
    assert "invalid_timestamp:certified_at" in errors

    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["certification"]["certified_at"] = "2026-12-20T00:00:00Z"
    profile["certification"]["valid_until"] = "2026-12-25T00:00:00Z"
    assert "certification_in_future" in capability_profile_errors(profile, now=NOW)

    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["certification"]["valid_until"] = profile["certification"]["certified_at"]
    assert "valid_until_not_after_certified_at" in capability_profile_errors(profile, now=NOW)

    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["certification"]["certification_version"] = 1
    profile["certification"]["certified_at"] = None
    profile["certification"]["valid_until"] = None
    assert "certification_version_without_dates" in capability_profile_errors(profile, now=NOW)

    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["certification"]["certification_version"] = 0
    assert "certified_dates_without_version" in capability_profile_errors(profile, now=NOW)


def test_duplicate_test_and_ref_ids_are_rejected() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["evidence"]["tests"].append(copy.deepcopy(profile["evidence"]["tests"][0]))
    profile["evidence"]["evidence_refs"].append(
        copy.deepcopy(profile["evidence"]["evidence_refs"][0])
    )
    errors = capability_profile_errors(profile, now=NOW)
    assert any(error.startswith("duplicate_test_id:") for error in errors)
    assert any(error.startswith("duplicate_evidence_ref_id:") for error in errors)
    assert is_supported_within_scope(profile, now=NOW) is False


def test_analysis_only_and_unsupported_derivation() -> None:
    declaration = _example("CapabilityDeclarationV1-example.json")
    evidence = _example("CapabilityEvidenceV1-example.json")
    profile = _example("CapabilityProfileV1-supported-example.json")

    analysis_only = copy.deepcopy(profile)
    analysis_only["declaration"]["repair"].update(
        {"backend_id": None, "backend_version": None, "strategy_atoms": []}
    )
    analysis_only["declaration"]["verification"].update(
        {"proof_types": [], "oracle_profile_ids": [], "verifier_id": "none"}
    )
    assert derive_capability_status(analysis_only, now=NOW) == "ANALYSIS_ONLY"

    unsupported = copy.deepcopy(analysis_only)
    unsupported["declaration"]["analysis"]["toolchain"] = []
    assert derive_capability_status(unsupported, now=NOW) == "UNSUPPORTED"
    assert declaration["repair"]["backend_id"] is not None
    assert evidence["schema_version"] == "CapabilityEvidenceV1"


def test_lifecycle_fields_are_required_for_supported() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["certification"]["recertification_triggers"] = []
    assert derive_capability_status(profile, now=NOW) == "EXPERIMENTAL"
    errors = capability_profile_errors(profile, now=NOW)
    assert "invalid_recertification_triggers" in errors
    assert "supported_requires_complete_evidence" in errors

    profile = _example("CapabilityProfileV1-supported-example.json")
    del profile["certification"]["dependency_versions"]["guest_image"]
    assert derive_capability_status(profile, now=NOW) == "EXPERIMENTAL"
    assert "missing_dependency_version:guest_image" in capability_profile_errors(profile, now=NOW)


def test_identity_and_limitations_are_validated() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["evidence"]["version"] = 2
    errors = capability_profile_errors(profile, now=NOW)
    assert "capability_version_mismatch: evidence" in errors

    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["known_limitations"] = []
    assert "known_limitations_required" in capability_profile_errors(profile, now=NOW)

    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["evidence"]["tests"][0]["evidence_sha256"] = "not-a-sha"
    errors = capability_profile_errors(profile, now=NOW)
    assert any(error.startswith("invalid_test_evidence_sha256") for error in errors)


def test_all_non_supported_examples_cannot_be_flipped_to_supported() -> None:
    for example, now in (
        ("CapabilityProfileV1-experimental-example.json", NOW),
        ("CapabilityProfileV1-analysis-only-example.json", NOW),
        ("CapabilityProfileV1-unsupported-example.json", NOW),
        ("CapabilityProfileV1-stale-example.json", NOW),
        ("CapabilityProfileV1-revoked-example.json", NOW),
    ):
        profile = _example(example)
        assert derive_capability_status(profile, now=now) != "SUPPORTED"
        profile["certification"]["derived_status"] = "SUPPORTED"
        errors = capability_profile_errors(profile, now=now)
        assert "derived_status_mismatch" in " ".join(errors)
        assert is_supported_within_scope(profile, now=now) is False
