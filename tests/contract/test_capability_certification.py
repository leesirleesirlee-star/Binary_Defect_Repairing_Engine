"""Tests for evidence-derived capability certification workflow (P1-1, issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from schemas.capability_certification import (
    CapabilityCertificationError,
    certify_capability_profile,
    invalidation_reasons,
    refresh_capability_status,
    revoke_capability_profile,
)
from schemas.capability_semantics import capability_profile_errors, is_supported_within_scope

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"
NOW = "2026-12-16T12:00:00Z"
AFTER_EXPIRY = "2027-03-16T00:00:00Z"


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _inputs() -> tuple[dict, dict, dict]:
    profile = _example("CapabilityProfileV1-supported-example.json")
    return (
        copy.deepcopy(profile["declaration"]),
        copy.deepcopy(profile["evidence"]),
        copy.deepcopy(profile),
    )


def _certify(**overrides: object) -> dict:
    declaration, evidence, profile = _inputs()
    kwargs: dict[str, object] = {
        "known_limitations": list(profile["known_limitations"]),
        "certified_at": profile["certification"]["certified_at"],
        "valid_until": profile["certification"]["valid_until"],
        "dependency_versions": copy.deepcopy(profile["certification"]["dependency_versions"]),
        "recertification_triggers": list(profile["certification"]["recertification_triggers"]),
        "certification_version": 1,
        "now": NOW,
    }
    kwargs.update(overrides)
    return certify_capability_profile(declaration, evidence, **kwargs)


def test_certify_rebuilds_supported_profile_with_derived_status() -> None:
    _declaration, _evidence, expected = _inputs()
    profile = _certify()
    assert profile == expected
    assert profile["certification"]["derived_status"] == "SUPPORTED"
    assert capability_profile_errors(profile, now=NOW) == []
    assert is_supported_within_scope(profile, now=NOW) is True


def test_incomplete_evidence_cannot_become_supported() -> None:
    declaration, evidence, profile = _inputs()
    evidence["tests"] = [test for test in evidence["tests"] if test["kind"] != "negative"]
    certified = certify_capability_profile(
        declaration,
        evidence,
        known_limitations=list(profile["known_limitations"]),
        certified_at=profile["certification"]["certified_at"],
        valid_until=profile["certification"]["valid_until"],
        dependency_versions=copy.deepcopy(profile["certification"]["dependency_versions"]),
        recertification_triggers=list(profile["certification"]["recertification_triggers"]),
        now=NOW,
    )
    assert certified["certification"]["derived_status"] == "EXPERIMENTAL"
    assert is_supported_within_scope(certified, now=NOW) is False
    assert capability_profile_errors(certified, now=NOW) == []


def test_missing_lifecycle_fields_yield_non_supported_not_unsupported_claim() -> None:
    profile = _certify(recertification_triggers=[], dependency_versions={})
    assert profile["certification"]["derived_status"] == "EXPERIMENTAL"
    assert is_supported_within_scope(profile, now=NOW) is False
    assert capability_profile_errors(profile, now=NOW) == []


def test_certify_rejects_invalid_inputs_fail_closed() -> None:
    declaration, evidence, profile = _inputs()
    known = list(profile["known_limitations"])
    dependency_versions = copy.deepcopy(profile["certification"]["dependency_versions"])
    triggers = list(profile["certification"]["recertification_triggers"])

    declaration["format"] = "not-a-format"
    with pytest.raises(CapabilityCertificationError) as invalid_decl:
        certify_capability_profile(
            declaration,
            evidence,
            known_limitations=known,
            certified_at=NOW,
            valid_until=AFTER_EXPIRY,
            dependency_versions=dependency_versions,
            recertification_triggers=triggers,
        )
    assert invalid_decl.value.code == "invalid_declaration"

    declaration, evidence, _profile = _inputs()
    evidence["tests"][0]["kind"] = "not-a-kind"
    with pytest.raises(CapabilityCertificationError) as invalid_evid:
        certify_capability_profile(
            declaration,
            evidence,
            known_limitations=known,
            certified_at=NOW,
            valid_until=AFTER_EXPIRY,
            dependency_versions=dependency_versions,
            recertification_triggers=triggers,
        )
    assert invalid_evid.value.code == "invalid_evidence"

    declaration, evidence, _profile = _inputs()
    evidence["capability_id"] = "different-capability"
    with pytest.raises(CapabilityCertificationError) as mismatch:
        certify_capability_profile(
            declaration,
            evidence,
            known_limitations=known,
            certified_at=NOW,
            valid_until=AFTER_EXPIRY,
            dependency_versions=dependency_versions,
            recertification_triggers=triggers,
        )
    assert mismatch.value.code == "capability_mismatch"

    with pytest.raises(CapabilityCertificationError) as no_limits:
        _certify(known_limitations=[])
    assert no_limits.value.code == "invalid_known_limitations"

    with pytest.raises(CapabilityCertificationError) as bad_window:
        _certify(certified_at=AFTER_EXPIRY, valid_until=NOW, now=NOW)
    assert bad_window.value.code == "invalid_capability_profile"
    assert any("valid_until_not_after_certified_at" in error for error in bad_window.value.errors)

    with pytest.raises(CapabilityCertificationError) as bad_time:
        _certify(certified_at="not-a-time", now=NOW)
    assert bad_time.value.code == "invalid_capability_profile"


def test_refresh_marks_expired_and_dependency_changed_profiles_stale() -> None:
    _declaration, _evidence, profile = _inputs()
    expired = refresh_capability_status(profile, now=AFTER_EXPIRY)
    assert expired["certification"]["derived_status"] == "STALE"
    assert profile["certification"]["derived_status"] == "SUPPORTED"
    assert capability_profile_errors(expired, now=AFTER_EXPIRY) == []
    assert is_supported_within_scope(expired, now=AFTER_EXPIRY) is False

    current = copy.deepcopy(profile["certification"]["dependency_versions"])
    current["guest_image"] = "f" * 64
    changed = refresh_capability_status(profile, now=NOW, current_dependency_versions=current)
    assert changed["certification"]["derived_status"] == "STALE"
    assert capability_profile_errors(changed, now=NOW, current_dependency_versions=current) == []
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False

    still_supported = refresh_capability_status(profile, now=NOW)
    assert still_supported["certification"]["derived_status"] == "SUPPORTED"
    assert capability_profile_errors(still_supported, now=NOW) == []

    malformed = copy.deepcopy(profile)
    malformed["known_limitations"] = []
    with pytest.raises(CapabilityCertificationError) as invalid:
        refresh_capability_status(malformed, now=NOW)
    assert invalid.value.code == "invalid_capability_profile"
    assert "known_limitations_required" in invalid.value.errors


def test_invalidation_reasons_are_explicit() -> None:
    _declaration, _evidence, profile = _inputs()
    assert invalidation_reasons(profile, now=NOW) == []
    assert invalidation_reasons(profile, now=AFTER_EXPIRY) == ["certification_expired"]
    current = copy.deepcopy(profile["certification"]["dependency_versions"])
    current["guest_image"] = "f" * 64
    assert invalidation_reasons(profile, now=NOW, current_dependency_versions=current) == [
        "dependency_changed:guest_image"
    ]
    assert invalidation_reasons(profile, now=AFTER_EXPIRY, current_dependency_versions=current) == [
        "certification_expired",
        "dependency_changed:guest_image",
    ]
    revoked = revoke_capability_profile(
        profile, revoked_at="2026-12-10T00:00:00Z", revocation_reason="review", now=NOW
    )
    assert invalidation_reasons(revoked, now=NOW) == ["revoked"]
    with pytest.raises(CapabilityCertificationError) as bad_time:
        invalidation_reasons(profile, now="not-a-time")
    assert bad_time.value.code == "invalid_reference_time"


def test_revocation_sets_blocked_and_validates() -> None:
    _declaration, _evidence, profile = _inputs()
    revoked = revoke_capability_profile(
        profile,
        revoked_at="2026-12-10T00:00:00Z",
        revocation_reason="security review found a proof gap",
        now=NOW,
    )
    assert revoked["certification"]["derived_status"] == "BLOCKED"
    assert revoked["certification"]["revoked_at"] == "2026-12-10T00:00:00Z"
    assert revoked["certification"]["revocation_reason"] == "security review found a proof gap"
    assert profile["certification"]["derived_status"] == "SUPPORTED"
    assert profile["certification"]["revoked_at"] is None
    assert capability_profile_errors(revoked, now=NOW) == []
    assert is_supported_within_scope(revoked, now=NOW) is False

    with pytest.raises(CapabilityCertificationError) as no_reason:
        revoke_capability_profile(
            profile, revoked_at="2026-12-10T00:00:00Z", revocation_reason=" ", now=NOW
        )
    assert no_reason.value.code == "invalid_revocation"
    with pytest.raises(CapabilityCertificationError) as bad_date:
        revoke_capability_profile(
            profile, revoked_at="bad-time", revocation_reason="review", now=NOW
        )
    assert bad_date.value.code == "invalid_revocation"
