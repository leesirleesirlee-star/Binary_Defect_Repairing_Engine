"""Contract tests for CapabilityProfileV1 and certification (ADR-0016, issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest

from schemas.capability_semantics import (
    SELF_DECLARED_MAX_STATUS,
    capability_profile_errors,
    capability_profile_sha256,
    capability_request_errors,
    capability_request_missing_fields,
    capability_request_scope_mismatches,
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


def _complete_profile() -> dict:
    return _example("CapabilityProfileV1-self-declared-complete-example.json")


def _current(profile: dict | None = None) -> dict:
    if profile is None:
        profile = _complete_profile()
    return copy.deepcopy(profile["certification"]["dependency_versions"])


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
        (
            "CapabilityProfileV1-self-declared-complete-example.json",
            "CapabilityProfileV1",
            NOW,
        ),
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
    assert (
        capability_profile_errors(
            document, now=now, current_dependency_versions=_current(_complete_profile())
        )
        == []
    )


def test_declaration_and_evidence_standalone_examples_validate() -> None:
    declaration = _example("CapabilityDeclarationV1-example.json")
    evidence = _example("CapabilityEvidenceV1-example.json")
    assert _schema_errors("CapabilityDeclarationV1", declaration) == []
    assert _schema_errors("CapabilityEvidenceV1", evidence) == []
    assert declaration_errors(declaration) == []
    assert evidence_errors(evidence) == []
    assert declaration["capability_id"] == evidence["capability_id"]
    assert declaration["version"] == evidence["version"]


def test_self_declared_complete_profile_is_experimental_and_hash_bound() -> None:
    profile = _complete_profile()
    current = _current(profile)
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current)
        == SELF_DECLARED_MAX_STATUS
    )
    assert SELF_DECLARED_MAX_STATUS == "EXPERIMENTAL"
    assert capability_profile_errors(profile, now=NOW, current_dependency_versions=current) == []
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False
    digest = capability_profile_sha256(profile)
    assert len(digest) == 64 and digest == digest.lower()
    reordered = {key: profile[key] for key in reversed(list(profile))}
    assert capability_profile_sha256(reordered) == digest
    changed = copy.deepcopy(profile)
    changed["known_limitations"].append("additional limitation")
    assert capability_profile_sha256(changed) != digest


def test_hand_written_supported_is_rejected_without_independent_attestation() -> None:
    profile = _complete_profile()
    profile["certification"]["derived_status"] = "SUPPORTED"
    current = _current(profile)
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current)
        == "EXPERIMENTAL"
    )
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "supported_requires_independent_attestation" in errors
    assert "derived_status_mismatch: declared SUPPORTED but derived EXPERIMENTAL" in errors
    assert "supported_requires_complete_evidence" in errors
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False


def test_forged_records_and_unsigned_evidence_cannot_create_supported() -> None:
    profile = _complete_profile()
    for test in profile["evidence"]["tests"]:
        test["command"] = "echo fake"
        test["evidence_sha256"] = "a" * 64
        test["run_record_sha256"] = "b" * 64
    for ref in profile["evidence"]["evidence_refs"]:
        ref["sha256"] = "c" * 64
    assert "independent_attestation" not in profile
    assert "signature" not in profile
    current = _current(profile)
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current)
        == "EXPERIMENTAL"
    )
    assert capability_profile_errors(profile, now=NOW, current_dependency_versions=current) == []
    profile["certification"]["derived_status"] = "SUPPORTED"
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "supported_requires_independent_attestation" in errors
    assert any(error.startswith("derived_status_mismatch:") for error in errors)
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False


def test_wrong_evidence_hashes_and_missing_artifacts_fail_closed() -> None:
    profile = _complete_profile()
    profile["evidence"]["tests"][0]["evidence_sha256"] = "not-a-sha"
    current = _current(profile)
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert any(error.startswith("invalid_test_evidence_sha256") for error in errors)
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False

    profile = _complete_profile()
    profile["evidence"]["evidence_refs"].append(
        {
            "ref_id": "ref-artifact-missing",
            "kind": "artifact",
            "sha256": "d" * 64,
        }
    )
    assert "missing_evidence_ref_path:ref-artifact-missing" in evidence_errors(profile["evidence"])
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False

    profile = _complete_profile()
    profile["evidence"]["evidence_refs"].append(
        {
            "ref_id": "ref-artifact-escape",
            "kind": "artifact",
            "sha256": "d" * 64,
            "path": "../outside.bin",
        }
    )
    assert "invalid_evidence_ref_path:ref-artifact-escape" in evidence_errors(profile["evidence"])


def test_self_declared_profile_without_complete_evidence_is_still_experimental() -> None:
    profile = _complete_profile()
    profile["evidence"]["tests"] = [
        test for test in profile["evidence"]["tests"] if test["kind"] == "positive"
    ]
    profile["evidence"]["evidence_refs"] = [
        ref for ref in profile["evidence"]["evidence_refs"] if ref["kind"] == "run_record"
    ]
    current = _current(profile)
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current)
        == "EXPERIMENTAL"
    )
    assert capability_profile_errors(profile, now=NOW, current_dependency_versions=current) == []
    profile["certification"]["derived_status"] = "SUPPORTED"
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "supported_requires_independent_attestation" in errors
    assert "missing_negative_test" in errors
    assert "missing_attack_test" in errors
    assert "missing_compliance_proof_evidence" in errors
    assert "missing_behaviour_proof_evidence" in errors
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False


def test_hand_written_supported_without_certification_is_rejected() -> None:
    profile = _complete_profile()
    profile["certification"].update(
        {
            "certification_version": 0,
            "certified_at": None,
            "valid_until": None,
            "derived_status": "SUPPORTED",
        }
    )
    current = _current(profile)
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current)
        == "EXPERIMENTAL"
    )
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "supported_requires_independent_attestation" in errors
    assert "invalid_certification_version" in errors
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False


def test_failed_or_not_run_test_cannot_be_supported() -> None:
    profile = _complete_profile()
    profile["evidence"]["tests"][0]["status"] = "failed"
    profile["evidence"]["tests"][1]["status"] = "not_run"
    current = _current(profile)
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current)
        == "EXPERIMENTAL"
    )
    profile["certification"]["derived_status"] = "SUPPORTED"
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert any(error.startswith("test_not_passed:") for error in errors)
    assert "supported_requires_complete_evidence" in errors


def test_missing_required_proof_type_or_oracle_is_reported_for_supported_claim() -> None:
    profile = _complete_profile()
    profile["declaration"]["verification"]["proof_types"] = ["behaviour"]
    profile["certification"]["derived_status"] = "SUPPORTED"
    current = _current(profile)
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "missing_required_proof_type:independent_compliance" in errors
    assert "supported_requires_complete_evidence" in errors

    profile = _complete_profile()
    profile["declaration"]["verification"]["oracle_profile_ids"] = []
    profile["certification"]["derived_status"] = "SUPPORTED"
    assert "missing_oracle_profile_ids" in capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current
    )


def test_omitted_now_uses_actual_utc_and_does_not_bypass_expiry() -> None:
    stale = _example("CapabilityProfileV1-stale-example.json")
    current = _current(stale)
    assert derive_capability_status(stale, current_dependency_versions=current) == "STALE"
    assert capability_profile_errors(stale, current_dependency_versions=current) == []
    assert is_supported_within_scope(stale, current_dependency_versions=current) is False

    complete = _complete_profile()
    assert derive_capability_status(complete, current_dependency_versions=current) == (
        "EXPERIMENTAL"
    )

    invalid_now = _complete_profile()
    assert (
        derive_capability_status(invalid_now, now="not-a-time", current_dependency_versions=current)
        == "STALE"
    )
    errors = capability_profile_errors(
        invalid_now, now="not-a-time", current_dependency_versions=current
    )
    assert "invalid_reference_time:now" in errors
    assert (
        is_supported_within_scope(
            invalid_now, now="not-a-time", current_dependency_versions=current
        )
        is False
    )


def test_omitted_or_incomplete_dependency_snapshot_fails_closed() -> None:
    profile = _complete_profile()
    assert derive_capability_status(profile, now=NOW) == "STALE"
    errors = capability_profile_errors(profile, now=NOW)
    assert "dependency_versions_missing" in errors
    assert "derived_status_mismatch: declared EXPERIMENTAL but derived STALE" in errors
    assert is_supported_within_scope(profile, now=NOW) is False

    current = _current(profile)
    current.pop("verifier")
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current) == "STALE"
    )
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "missing_current_dependency_version:verifier" in errors
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False

    stale = _example("CapabilityProfileV1-stale-example.json")
    stale_errors = capability_profile_errors(stale, now=NOW)
    assert "dependency_versions_missing" in stale_errors


def test_expired_certification_derives_stale_and_blocked_from_revocation() -> None:
    profile = _complete_profile()
    current = _current(profile)
    assert (
        derive_capability_status(profile, now=AFTER_EXPIRY, current_dependency_versions=current)
        == "STALE"
    )
    stale_errors = capability_profile_errors(
        profile, now=AFTER_EXPIRY, current_dependency_versions=current
    )
    assert "derived_status_mismatch: declared EXPERIMENTAL but derived STALE" in stale_errors
    assert (
        is_supported_within_scope(profile, now=AFTER_EXPIRY, current_dependency_versions=current)
        is False
    )

    profile["certification"]["derived_status"] = "STALE"
    assert (
        capability_profile_errors(profile, now=AFTER_EXPIRY, current_dependency_versions=current)
        == []
    )
    assert (
        is_supported_within_scope(profile, now=AFTER_EXPIRY, current_dependency_versions=current)
        is False
    )
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current)
        == "EXPERIMENTAL"
    )
    assert capability_profile_errors(profile, now=NOW, current_dependency_versions=current) != []


def test_revocation_derives_blocked() -> None:
    profile = _complete_profile()
    current = _current(profile)
    profile["certification"].update(
        {
            "revoked_at": "2026-12-10T00:00:00Z",
            "revocation_reason": "security review found a proof gap",
            "derived_status": "EXPERIMENTAL",
        }
    )
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current) == "BLOCKED"
    )
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "derived_status_mismatch: declared EXPERIMENTAL but derived BLOCKED" in errors
    profile["certification"]["derived_status"] = "BLOCKED"
    assert capability_profile_errors(profile, now=NOW, current_dependency_versions=current) == []
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False

    profile["certification"]["revocation_reason"] = None
    assert "revocation_fields_incomplete" in capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current
    )


def test_dependency_change_derives_stale() -> None:
    profile = _complete_profile()
    current = _current(profile)
    assert dependency_changes(profile, current) == []
    current["guest_image"] = "f" * 64
    assert dependency_changes(profile, current) == ["guest_image"]
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current) == "STALE"
    )
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "derived_status_mismatch: declared EXPERIMENTAL but derived STALE" in errors
    profile["certification"]["derived_status"] = "STALE"
    assert capability_profile_errors(profile, now=NOW, current_dependency_versions=current) == []
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False

    missing = copy.deepcopy(profile["certification"]["dependency_versions"])
    missing.pop("verifier")
    assert dependency_changes(profile, missing) == ["verifier"]


def test_invalid_timestamps_and_certification_consistency() -> None:
    profile = _complete_profile()
    current = _current(profile)
    profile["certification"]["certified_at"] = "not-a-timestamp"
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "invalid_timestamp:certified_at" in errors

    profile = _complete_profile()
    profile["certification"]["certified_at"] = "2026-12-20T00:00:00Z"
    profile["certification"]["valid_until"] = "2026-12-25T00:00:00Z"
    assert "certification_in_future" in capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current
    )

    profile = _complete_profile()
    profile["certification"]["valid_until"] = profile["certification"]["certified_at"]
    assert "valid_until_not_after_certified_at" in capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current
    )

    profile = _complete_profile()
    profile["certification"]["certification_version"] = 1
    profile["certification"]["certified_at"] = None
    profile["certification"]["valid_until"] = None
    assert "certification_version_without_dates" in capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current
    )

    profile = _complete_profile()
    profile["certification"]["certification_version"] = 0
    assert "certified_dates_without_version" in capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current
    )


def test_duplicate_test_and_ref_ids_are_rejected() -> None:
    profile = _complete_profile()
    current = _current(profile)
    profile["evidence"]["tests"].append(copy.deepcopy(profile["evidence"]["tests"][0]))
    profile["evidence"]["evidence_refs"].append(
        copy.deepcopy(profile["evidence"]["evidence_refs"][0])
    )
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert any(error.startswith("duplicate_test_id:") for error in errors)
    assert any(error.startswith("duplicate_evidence_ref_id:") for error in errors)
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False


def test_analysis_only_and_unsupported_derivation() -> None:
    declaration = _example("CapabilityDeclarationV1-example.json")
    evidence = _example("CapabilityEvidenceV1-example.json")
    profile = _complete_profile()
    current = _current(profile)

    analysis_only = copy.deepcopy(profile)
    analysis_only["declaration"]["repair"].update(
        {"backend_id": None, "backend_version": None, "strategy_atoms": []}
    )
    analysis_only["declaration"]["verification"].update(
        {"proof_types": [], "oracle_profile_ids": [], "verifier_id": "none"}
    )
    analysis_only["certification"]["derived_status"] = "ANALYSIS_ONLY"
    assert (
        derive_capability_status(analysis_only, now=NOW, current_dependency_versions=current)
        == "ANALYSIS_ONLY"
    )

    unsupported = copy.deepcopy(analysis_only)
    unsupported["declaration"]["analysis"]["toolchain"] = []
    unsupported["certification"]["derived_status"] = "UNSUPPORTED"
    assert (
        derive_capability_status(unsupported, now=NOW, current_dependency_versions=current)
        == "UNSUPPORTED"
    )
    assert declaration["repair"]["backend_id"] is not None
    assert evidence["schema_version"] == "CapabilityEvidenceV1"


def test_lifecycle_fields_required_for_a_supported_claim() -> None:
    profile = _complete_profile()
    current = _current(profile)
    profile["certification"]["derived_status"] = "SUPPORTED"
    profile["certification"]["recertification_triggers"] = []
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "invalid_recertification_triggers" in errors
    assert "supported_requires_complete_evidence" in errors

    profile = _complete_profile()
    profile["certification"]["derived_status"] = "SUPPORTED"
    del profile["certification"]["dependency_versions"]["guest_image"]
    current_missing = _current(_complete_profile())
    errors = capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current_missing
    )
    assert "missing_dependency_version:guest_image" in errors

    current_missing.pop("guest_image")
    errors = capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current_missing
    )
    assert "missing_current_dependency_version:guest_image" in errors


def test_identity_and_limitations_are_validated() -> None:
    profile = _complete_profile()
    current = _current(profile)
    profile["evidence"]["version"] = 2
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=current)
    assert "capability_version_mismatch: evidence" in errors

    profile = _complete_profile()
    profile["known_limitations"] = []
    assert "known_limitations_required" in capability_profile_errors(
        profile, now=NOW, current_dependency_versions=current
    )


def test_all_examples_cannot_be_flipped_to_supported() -> None:
    for example, now in (
        ("CapabilityProfileV1-self-declared-complete-example.json", NOW),
        ("CapabilityProfileV1-experimental-example.json", NOW),
        ("CapabilityProfileV1-analysis-only-example.json", NOW),
        ("CapabilityProfileV1-unsupported-example.json", NOW),
        ("CapabilityProfileV1-stale-example.json", NOW),
        ("CapabilityProfileV1-revoked-example.json", NOW),
    ):
        profile = _example(example)
        current = _current(_complete_profile())
        assert (
            derive_capability_status(profile, now=now, current_dependency_versions=current)
            != "SUPPORTED"
        )
        profile["certification"]["derived_status"] = "SUPPORTED"
        errors = capability_profile_errors(profile, now=now, current_dependency_versions=current)
        assert "supported_requires_independent_attestation" in errors
        assert "derived_status_mismatch" in " ".join(errors)
        assert (
            is_supported_within_scope(profile, now=now, current_dependency_versions=current)
            is False
        )


def _complete_request() -> dict:
    declaration = _complete_profile()["declaration"]
    return {
        key: copy.deepcopy(declaration[key])
        for key in (
            "format",
            "architecture",
            "environment",
            "binary_features",
            "defect",
            "analysis",
            "repair",
            "verification",
            "guest",
        )
    }


def test_capability_request_completeness_is_strict_by_default() -> None:
    request = _complete_request()
    assert capability_request_errors(request) == []
    assert capability_request_missing_fields([]) == []

    empty = capability_request_errors({})
    assert "missing_scope_fields:format" in empty
    assert "missing_scope_fields:architecture.isa" in empty
    assert "missing_scope_fields:repair.backend_id" in empty
    assert "missing_scope_fields:analysis.toolchain" in empty
    assert "architecture.isa" in capability_request_missing_fields(empty)

    partial = {"format": "elf"}
    partial_errors = capability_request_errors(partial)
    assert "missing_scope_fields:guest.guest_image_sha256" in partial_errors
    assert capability_request_errors(partial, require_complete_request=False) == []

    for path, mutate in (
        ("repair.strategy_atoms", lambda r: r["repair"].__setitem__("strategy_atoms", [])),
        ("verification.proof_types", lambda r: r["verification"].__setitem__("proof_types", [])),
        (
            "verification.oracle_profile_ids",
            lambda r: r["verification"].__setitem__("oracle_profile_ids", []),
        ),
        ("analysis.toolchain", lambda r: r["analysis"].__setitem__("toolchain", [])),
    ):
        broken = _complete_request()
        mutate(broken)
        assert f"missing_scope_fields:{path}" in capability_request_errors(broken)

    wrong_type = _complete_request()
    wrong_type["binary_features"]["pie"] = "no"
    assert "invalid_request:binary_features.pie_not_boolean" in capability_request_errors(
        wrong_type
    )
    unknown = _complete_request()
    unknown["extra"] = 1
    assert "invalid_request:unknown_field:extra" in capability_request_errors(unknown)
    non_object = capability_request_errors("not-a-request")
    assert non_object[0] == "invalid_request:not_object"
    assert "format" in capability_request_missing_fields(non_object)

    optional = _complete_request()
    optional["environment"].pop("loader", None)
    optional["environment"].pop("runtime", None)
    optional["defect"].pop("cwe", None)
    optional["defect"].pop("description", None)
    assert capability_request_errors(optional) == []


def test_capability_request_scope_mismatches_are_display_safe() -> None:
    profile = _complete_profile()
    request = _complete_request()
    assert capability_request_scope_mismatches(profile, request) == []
    request["format"] = "pe"
    request["verification"]["proof_types"] = ["behaviour", "unknown_proof"]
    request["analysis"]["toolchain"] = [{"tool_id": "ghidra", "tool_version": "11"}]
    mismatches = capability_request_scope_mismatches(profile, request)
    assert "scope_mismatch:format" in mismatches
    assert "scope_mismatch:verification.proof_types:unknown_proof" in mismatches
    assert "scope_mismatch:analysis.toolchain:ghidra" in mismatches
    assert capability_request_scope_mismatches(None, {}) == []
    assert capability_request_scope_mismatches({}, {}) == ["scope_mismatch:declaration"]


def test_partial_declared_dependency_versions_rejected_and_drift_detected() -> None:
    from schemas.capability_semantics import dependency_changes

    profile = _complete_profile()
    current = _current(profile)
    keys = list(profile["certification"]["dependency_versions"])
    partial = copy.deepcopy(profile)
    partial["certification"]["dependency_versions"] = {keys[0]: current[keys[0]]}
    errors = capability_profile_errors(partial, now=NOW, current_dependency_versions=current)
    for key in keys[1:]:
        assert f"missing_dependency_version:{key}" in errors
    assert is_supported_within_scope(partial, now=NOW, current_dependency_versions=current) is False
    assert set(dependency_changes(partial, current)) == set(keys[1:])
    drifted = copy.deepcopy(current)
    drifted[keys[-1]] = "9.9.9"
    assert keys[-1] in dependency_changes(partial, drifted)
    errors = capability_profile_errors(partial, now=NOW, current_dependency_versions=drifted)
    assert f"missing_dependency_version:{keys[-1]}" in errors
    assert (
        derive_capability_status(partial, now=NOW, current_dependency_versions=drifted) == "STALE"
    )

    # Declared has a key that current lacks; and current has an undeclared extra key.
    missing_current = copy.deepcopy(current)
    missing_current.pop(keys[0])
    assert keys[0] in dependency_changes(profile, missing_current)
    errors = capability_profile_errors(
        profile, now=NOW, current_dependency_versions=missing_current
    )
    assert f"missing_current_dependency_version:{keys[0]}" in errors
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=missing_current)
        == "STALE"
    )
    extra_current = copy.deepcopy(current)
    extra_current["unexpected_dependency"] = "1.0.0"
    assert "unexpected_dependency" in dependency_changes(profile, extra_current)
    errors = capability_profile_errors(profile, now=NOW, current_dependency_versions=extra_current)
    assert "invalid_current_dependency_key:unexpected_dependency" in errors
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=extra_current)
        == "STALE"
    )
