"""Tests for verifier capability-scope binding helpers (P1-1, issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest

from pipeline.verify.capability_scope import (
    CapabilityScopeError,
    capability_scope_from_profile,
    validate_capability_scope,
    verify_outcome_capability_binding,
)
from schemas.capability_semantics import capability_profile_sha256

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"
NOW = "2026-12-16T12:00:00Z"
AFTER_EXPIRY = "2027-03-16T00:00:00Z"


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _verified_outcome() -> tuple[dict, dict, dict]:
    profile = _example("CapabilityProfileV1-supported-example.json")
    scope = capability_scope_from_profile(profile, now=NOW)
    outcome = _example("RepairJobOutcomeV2-verified-example.json")
    outcome["bindings"]["capability_profile_sha256"] = scope["sha256"]
    outcome["claim"]["verified_scope"]["capability_profile"] = copy.deepcopy(scope)
    return profile, scope, outcome


def test_scope_from_profile_uses_string_version_and_canonical_hash() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    scope = capability_scope_from_profile(profile, now=NOW)
    assert scope == {
        "capability_id": profile["capability_id"],
        "version": "1",
        "sha256": capability_profile_sha256(profile),
    }
    assert isinstance(scope["version"], str)
    assert validate_capability_scope(scope, profile, now=NOW) == []


def test_scope_from_profile_rejects_invalid_and_non_supported_profiles() -> None:
    tampered = _example("CapabilityProfileV1-supported-example.json")
    tampered["evidence"]["tests"] = []
    with pytest.raises(CapabilityScopeError) as invalid:
        capability_scope_from_profile(tampered, now=NOW)
    assert invalid.value.code == "invalid_capability_profile"
    assert invalid.value.errors

    experimental = _example("CapabilityProfileV1-experimental-example.json")
    with pytest.raises(CapabilityScopeError) as unsupported:
        capability_scope_from_profile(experimental, now=NOW)
    assert unsupported.value.code == "capability_not_supported"
    assert "EXPERIMENTAL" in unsupported.value.detail
    scope = capability_scope_from_profile(experimental, now=NOW, require_supported=False)
    assert scope["capability_id"] == experimental["capability_id"]

    stale = _example("CapabilityProfileV1-stale-example.json")
    with pytest.raises(CapabilityScopeError) as stale_error:
        capability_scope_from_profile(stale, now=AFTER_EXPIRY)
    assert stale_error.value.code == "capability_not_supported"

    revoked = _example("CapabilityProfileV1-revoked-example.json")
    with pytest.raises(CapabilityScopeError) as revoked_error:
        capability_scope_from_profile(revoked, now=NOW)
    assert revoked_error.value.code == "capability_not_supported"
    assert "BLOCKED" in revoked_error.value.detail


def test_validate_capability_scope_detects_mismatches_and_extra_fields() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    scope = capability_scope_from_profile(profile, now=NOW)
    cases = [
        ({**scope, "capability_id": "other"}, "capability_scope_id_mismatch"),
        ({**scope, "version": "2"}, "capability_scope_version_mismatch"),
        ({**scope, "sha256": "f" * 64}, "capability_scope_sha256_mismatch"),
        ({**scope, "extra": "x"}, "capability_scope_unknown_field:extra"),
    ]
    for broken, expected in cases:
        errors = validate_capability_scope(broken, profile, now=NOW)
        assert expected in errors
    missing = {key: scope[key] for key in ("capability_id", "version")}
    assert "capability_scope_missing_field:sha256" in validate_capability_scope(
        missing, profile, now=NOW
    )
    assert "capability_scope_invalid:not_an_object" in validate_capability_scope(
        None, profile, now=NOW
    )


def test_validate_capability_scope_rejects_non_supported_and_tampered_profiles() -> None:
    experimental = _example("CapabilityProfileV1-experimental-example.json")
    scope = {
        "capability_id": experimental["capability_id"],
        "version": "1",
        "sha256": capability_profile_sha256(experimental),
    }
    assert validate_capability_scope(scope, experimental, now=NOW) == [
        "capability_not_supported:EXPERIMENTAL"
    ]
    assert validate_capability_scope(scope, experimental, now=NOW, require_supported=False) == []

    tampered = _example("CapabilityProfileV1-supported-example.json")
    tampered["evidence"]["tests"] = []
    errors = validate_capability_scope(scope, tampered, now=NOW)
    assert any(error.startswith("capability_profile_invalid:") for error in errors)
    assert any(error.startswith("capability_not_supported:") for error in errors)

    stale = _example("CapabilityProfileV1-stale-example.json")
    stale_scope = {
        "capability_id": stale["capability_id"],
        "version": "1",
        "sha256": capability_profile_sha256(stale),
    }
    assert "capability_not_supported:STALE" in validate_capability_scope(
        stale_scope, stale, now=AFTER_EXPIRY
    )

    stale["certification"]["derived_status"] = "SUPPORTED"
    errors = validate_capability_scope(stale_scope, stale, now=AFTER_EXPIRY)
    assert any(error.startswith("capability_profile_invalid:") for error in errors)


def test_verified_outcome_binding_with_profile_is_clean_and_schema_valid() -> None:
    profile, scope, outcome = _verified_outcome()
    assert verify_outcome_capability_binding(outcome, profile, now=NOW) == []
    schema = json.loads(
        (ROOT / "schemas" / "RepairJobOutcomeV2.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.Draft202012Validator(schema).validate(outcome)
    assert outcome["bindings"]["capability_profile_sha256"] == scope["sha256"]
    assert outcome["claim"]["verified_scope"]["capability_profile"] == scope


def test_outcome_binding_failures() -> None:
    profile, _scope, outcome = _verified_outcome()

    missing_binding = copy.deepcopy(outcome)
    missing_binding["bindings"]["capability_profile_sha256"] = None
    errors = verify_outcome_capability_binding(missing_binding, profile, now=NOW)
    assert "outcome_capability_binding_missing_or_invalid" in errors

    missing_scope = copy.deepcopy(outcome)
    missing_scope["claim"]["verified_scope"]["capability_profile"] = None
    errors = verify_outcome_capability_binding(missing_scope, profile, now=NOW)
    assert "outcome_capability_scope_missing" in errors

    wrong_binding = copy.deepcopy(outcome)
    wrong_binding["bindings"]["capability_profile_sha256"] = "f" * 64
    errors = verify_outcome_capability_binding(wrong_binding, profile, now=NOW)
    assert "outcome_capability_binding_mismatch" in errors

    wrong_scope = copy.deepcopy(outcome)
    wrong_scope["claim"]["verified_scope"]["capability_profile"]["capability_id"] = "other"
    errors = verify_outcome_capability_binding(wrong_scope, profile, now=NOW)
    assert "capability_scope_id_mismatch" in errors

    experimental = _example("CapabilityProfileV1-experimental-example.json")
    errors = verify_outcome_capability_binding(outcome, experimental, now=NOW)
    assert "capability_not_supported:EXPERIMENTAL" in errors
    assert "outcome_capability_binding_mismatch" in errors

    assert verify_outcome_capability_binding([], profile, now=NOW) == ["outcome_invalid"]
    broken_shape = copy.deepcopy(outcome)
    broken_shape["claim"] = None
    errors = verify_outcome_capability_binding(broken_shape, profile, now=NOW)
    assert "outcome_claim_invalid" in errors
