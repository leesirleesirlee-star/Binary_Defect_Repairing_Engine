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


def _complete() -> dict:
    return _example("CapabilityProfileV1-self-declared-complete-example.json")


def _current(profile: dict | None = None) -> dict:
    if profile is None:
        profile = _complete()
    return copy.deepcopy(profile["certification"]["dependency_versions"])


def _request(profile: dict | None = None) -> dict:
    if profile is None:
        profile = _complete()
    declaration = profile["declaration"]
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


def _scope(profile: dict | None = None) -> dict:
    if profile is None:
        profile = _complete()
    return {
        "capability_id": profile["capability_id"],
        "version": str(profile["version"]),
        "sha256": capability_profile_sha256(profile),
    }


def _outcome() -> tuple[dict, dict, dict]:
    profile = _complete()
    scope = _scope(profile)
    outcome = _example("RepairJobOutcomeV2-verified-example.json")
    outcome["bindings"]["capability_profile_sha256"] = scope["sha256"]
    outcome["claim"]["verified_scope"]["capability_profile"] = copy.deepcopy(scope)
    return profile, scope, outcome


def test_scope_from_profile_requires_complete_request_and_supported_status() -> None:
    profile = _complete()
    request = _request(profile)
    current = _current(profile)
    scope = capability_scope_from_profile(
        profile,
        request=request,
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
    )
    assert scope == _scope(profile)
    assert isinstance(scope["version"], str)

    with pytest.raises(CapabilityScopeError) as supported:
        capability_scope_from_profile(
            profile,
            request=request,
            now=NOW,
            current_dependency_versions=current,
        )
    assert supported.value.code == "capability_not_supported"
    assert "independent_verification_required" in supported.value.errors
    assert "EXPERIMENTAL" in supported.value.detail

    with pytest.raises(CapabilityScopeError) as missing_request:
        capability_scope_from_profile(
            profile,
            request={},
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert missing_request.value.code == "missing_scope_fields"
    assert any(error.startswith("missing_scope_fields:") for error in missing_request.value.errors)

    with pytest.raises(CapabilityScopeError) as missing_deps:
        capability_scope_from_profile(
            profile,
            request=request,
            now=NOW,
            require_supported=False,
        )
    assert missing_deps.value.code == "dependency_versions_missing"

    with pytest.raises(CapabilityScopeError) as mismatched:
        bad_request = _request(profile)
        bad_request["format"] = "pe"
        capability_scope_from_profile(
            profile,
            request=bad_request,
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert mismatched.value.code == "capability_scope_mismatch"
    assert "scope_mismatch:format" in mismatched.value.errors


def test_scope_from_profile_uses_actual_time_and_rejects_expiry_and_tampering() -> None:
    profile = _complete()
    request = _request(profile)
    current = _current(profile)
    with pytest.raises(CapabilityScopeError) as expired:
        capability_scope_from_profile(
            profile,
            request=request,
            now=AFTER_EXPIRY,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert expired.value.code == "invalid_capability_profile"
    assert any("derived_status_mismatch" in error for error in expired.value.errors)

    # Omitted now uses actual UTC (2026-12-17+): a self-declared profile whose
    # window ended 2020 and is stored EXPERIMENTAL must fail as STALE, not pass.
    expired_self_declared = _complete()
    expired_self_declared["certification"]["certified_at"] = "2020-01-01T00:00:00Z"
    expired_self_declared["certification"]["valid_until"] = "2020-01-02T00:00:00Z"
    with pytest.raises(CapabilityScopeError) as stale_error:
        capability_scope_from_profile(
            expired_self_declared,
            request=_request(expired_self_declared),
            current_dependency_versions=_current(expired_self_declared),
            require_supported=False,
        )
    assert stale_error.value.code == "invalid_capability_profile"
    assert any("derived_status_mismatch" in error for error in stale_error.value.errors)

    stale = _example("CapabilityProfileV1-stale-example.json")
    # The stale example is correctly stored STALE for actual UTC; it still must
    # never be bound as supported.
    stale_scope = capability_scope_from_profile(
        stale,
        request=_request(stale),
        current_dependency_versions=_current(stale),
        require_supported=False,
    )
    assert stale_scope == _scope(stale)
    with pytest.raises(CapabilityScopeError) as stale_supported:
        capability_scope_from_profile(
            stale,
            request=_request(stale),
            current_dependency_versions=_current(stale),
        )
    assert stale_supported.value.code == "capability_not_supported"
    assert "STALE" in stale_supported.value.detail

    forged = _complete()
    forged["certification"]["derived_status"] = "SUPPORTED"
    with pytest.raises(CapabilityScopeError) as forged_error:
        capability_scope_from_profile(
            forged,
            request=_request(forged),
            now=NOW,
            current_dependency_versions=_current(forged),
            require_supported=False,
        )
    assert any(
        "supported_requires_independent_attestation" in error for error in forged_error.value.errors
    )


def test_validate_capability_scope_detects_request_and_scope_mismatches() -> None:
    profile = _complete()
    request = _request(profile)
    current = _current(profile)
    scope = _scope(profile)
    assert (
        validate_capability_scope(
            scope,
            profile,
            request=request,
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
        == []
    )

    missing = validate_capability_scope(
        scope,
        profile,
        request={},
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
    )
    assert any(error.startswith("missing_scope_fields:") for error in missing)
    assert "format" in " ".join(missing)

    missing_deps = validate_capability_scope(
        scope,
        profile,
        request=request,
        now=NOW,
        require_supported=False,
    )
    assert "dependency_versions_missing" in missing_deps

    unsupported = validate_capability_scope(
        scope,
        profile,
        request=request,
        now=NOW,
        current_dependency_versions=current,
    )
    assert "capability_not_supported:EXPERIMENTAL" in unsupported
    assert "independent_verification_required" in unsupported

    cases = [
        ({**scope, "capability_id": "other"}, "capability_scope_id_mismatch"),
        ({**scope, "version": "2"}, "capability_scope_version_mismatch"),
        ({**scope, "sha256": "f" * 64}, "capability_scope_sha256_mismatch"),
        ({**scope, "extra": "x"}, "capability_scope_unknown_field:extra"),
    ]
    for broken, expected in cases:
        errors = validate_capability_scope(
            broken,
            profile,
            request=request,
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
        assert expected in errors
    missing_scope = {key: scope[key] for key in ("capability_id", "version")}
    assert "capability_scope_missing_field:sha256" in validate_capability_scope(
        missing_scope,
        profile,
        request=request,
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
    )
    assert "capability_scope_invalid:not_an_object" in validate_capability_scope(
        None,
        profile,
        request=request,
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
    )


def test_validate_capability_scope_rejects_non_supported_and_tampered_profiles() -> None:
    experimental = _example("CapabilityProfileV1-experimental-example.json")
    scope = _scope(experimental)
    assert (
        validate_capability_scope(
            scope,
            experimental,
            request=_request(experimental),
            now=NOW,
            current_dependency_versions=_current(experimental),
            require_supported=False,
        )
        == []
    )
    errors = validate_capability_scope(
        scope,
        experimental,
        request=_request(experimental),
        now=NOW,
        current_dependency_versions=_current(experimental),
    )
    assert "capability_not_supported:EXPERIMENTAL" in errors
    assert "independent_verification_required" in errors

    tampered = _complete()
    tampered["certification"]["derived_status"] = "SUPPORTED"
    errors = validate_capability_scope(
        _scope(tampered),
        tampered,
        request=_request(tampered),
        now=NOW,
        current_dependency_versions=_current(tampered),
        require_supported=False,
    )
    assert any(error.startswith("capability_profile_invalid:") for error in errors)
    assert any("supported_requires_independent_attestation" in error for error in errors)

    stale = _example("CapabilityProfileV1-stale-example.json")
    assert (
        validate_capability_scope(
            _scope(stale),
            stale,
            request=_request(stale),
            now=NOW,
            current_dependency_versions=_current(stale),
            require_supported=False,
        )
        == []
    )
    assert "capability_not_supported:STALE" in validate_capability_scope(
        _scope(stale),
        stale,
        request=_request(stale),
        now=AFTER_EXPIRY,
        current_dependency_versions=_current(stale),
    )

    stale["certification"]["derived_status"] = "SUPPORTED"
    errors = validate_capability_scope(
        _scope(stale),
        stale,
        request=_request(stale),
        now=NOW,
        current_dependency_versions=_current(stale),
        require_supported=False,
    )
    assert any(error.startswith("capability_profile_invalid:") for error in errors)


def test_outcome_binding_requires_complete_request_and_supported_status() -> None:
    profile, scope, outcome = _outcome()
    request = _request(profile)
    current = _current(profile)

    display_clean = verify_outcome_capability_binding(
        outcome,
        profile,
        request=request,
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
    )
    assert display_clean == []
    schema = json.loads(
        (ROOT / "schemas" / "RepairJobOutcomeV2.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.Draft202012Validator(schema).validate(outcome)
    assert outcome["bindings"]["capability_profile_sha256"] == scope["sha256"]
    assert outcome["claim"]["verified_scope"]["capability_profile"] == scope

    blocked = verify_outcome_capability_binding(
        outcome,
        profile,
        request=request,
        now=NOW,
        current_dependency_versions=current,
    )
    assert "capability_not_supported:EXPERIMENTAL" in blocked
    assert "independent_verification_required" in blocked

    missing_request = verify_outcome_capability_binding(
        outcome,
        profile,
        request={},
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
    )
    assert any(error.startswith("missing_scope_fields:") for error in missing_request)

    missing_deps = verify_outcome_capability_binding(
        outcome,
        profile,
        request=request,
        now=NOW,
        require_supported=False,
    )
    assert "dependency_versions_missing" in missing_deps

    partial_request = {"format": "elf"}
    partial = verify_outcome_capability_binding(
        outcome,
        profile,
        request=partial_request,
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
    )
    assert any(error.startswith("missing_scope_fields:") for error in partial)
    display_partial = verify_outcome_capability_binding(
        outcome,
        profile,
        request=partial_request,
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
        require_complete_request=False,
    )
    assert display_partial == []


def test_outcome_binding_failures() -> None:
    profile, _scope_value, outcome = _outcome()
    request = _request(profile)
    current = _current(profile)
    kwargs = {
        "request": request,
        "now": NOW,
        "current_dependency_versions": current,
        "require_supported": False,
    }

    missing_binding = copy.deepcopy(outcome)
    missing_binding["bindings"]["capability_profile_sha256"] = None
    errors = verify_outcome_capability_binding(missing_binding, profile, **kwargs)
    assert "outcome_capability_binding_missing_or_invalid" in errors

    missing_scope = copy.deepcopy(outcome)
    missing_scope["claim"]["verified_scope"]["capability_profile"] = None
    errors = verify_outcome_capability_binding(missing_scope, profile, **kwargs)
    assert "outcome_capability_scope_missing" in errors

    wrong_binding = copy.deepcopy(outcome)
    wrong_binding["bindings"]["capability_profile_sha256"] = "f" * 64
    errors = verify_outcome_capability_binding(wrong_binding, profile, **kwargs)
    assert "outcome_capability_binding_mismatch" in errors

    wrong_scope = copy.deepcopy(outcome)
    wrong_scope["claim"]["verified_scope"]["capability_profile"]["capability_id"] = "other"
    errors = verify_outcome_capability_binding(wrong_scope, profile, **kwargs)
    assert "capability_scope_id_mismatch" in errors

    experimental = _example("CapabilityProfileV1-experimental-example.json")
    errors = verify_outcome_capability_binding(
        outcome,
        experimental,
        request=_request(experimental),
        now=NOW,
        current_dependency_versions=_current(experimental),
        require_supported=False,
    )
    assert "outcome_capability_binding_mismatch" in errors

    assert verify_outcome_capability_binding([], profile, **kwargs) == ["outcome_invalid"]
    broken_shape = copy.deepcopy(outcome)
    broken_shape["claim"] = None
    errors = verify_outcome_capability_binding(broken_shape, profile, **kwargs)
    assert "outcome_claim_invalid" in errors
