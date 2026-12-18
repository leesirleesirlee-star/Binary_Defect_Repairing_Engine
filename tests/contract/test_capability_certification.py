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
    profile = _example("CapabilityProfileV1-self-declared-complete-example.json")
    return (
        copy.deepcopy(profile["declaration"]),
        copy.deepcopy(profile["evidence"]),
        copy.deepcopy(profile),
    )


def _current(profile: dict | None = None) -> dict:
    if profile is None:
        profile = _example("CapabilityProfileV1-self-declared-complete-example.json")
    return copy.deepcopy(profile["certification"]["dependency_versions"])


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
        "current_dependency_versions": _current(profile),
    }
    kwargs.update(overrides)
    return certify_capability_profile(declaration, evidence, **kwargs)


def test_certify_self_declared_complete_profile_is_experimental_not_supported() -> None:
    _declaration, _evidence, expected = _inputs()
    profile = _certify()
    assert profile == expected
    assert profile["certification"]["derived_status"] == "EXPERIMENTAL"
    assert capability_profile_errors(profile, now=NOW, current_dependency_versions=_current()) == []
    assert (
        is_supported_within_scope(profile, now=NOW, current_dependency_versions=_current()) is False
    )


def test_certify_never_defaults_reference_time_to_certified_at() -> None:
    _declaration, _evidence, _profile = _inputs()
    old_window = _certify(
        certified_at="2020-01-01T00:00:00Z",
        valid_until="2020-01-02T00:00:00Z",
        now=None,
    )
    assert old_window["certification"]["derived_status"] == "STALE"
    assert old_window["certification"]["derived_status"] != "SUPPORTED"
    assert capability_profile_errors(old_window, current_dependency_versions=_current()) == []
    assert is_supported_within_scope(old_window, current_dependency_versions=_current()) is False

    fresh = _certify(now=None)
    assert fresh["certification"]["derived_status"] == "EXPERIMENTAL"
    assert fresh["certification"]["derived_status"] != "SUPPORTED"


def test_forged_evidence_cannot_create_supported() -> None:
    declaration, evidence, profile = _inputs()
    for test in evidence["tests"]:
        test["command"] = "echo fake"
        test["evidence_sha256"] = "a" * 64
        test["run_record_sha256"] = "b" * 64
    for ref in evidence["evidence_refs"]:
        ref["sha256"] = "c" * 64
    certified = certify_capability_profile(
        declaration,
        evidence,
        known_limitations=list(profile["known_limitations"]),
        certified_at=profile["certification"]["certified_at"],
        valid_until=profile["certification"]["valid_until"],
        dependency_versions=copy.deepcopy(profile["certification"]["dependency_versions"]),
        recertification_triggers=list(profile["certification"]["recertification_triggers"]),
        now=NOW,
        current_dependency_versions=_current(profile),
    )
    assert certified["certification"]["derived_status"] == "EXPERIMENTAL"
    assert "independent_attestation" not in certified
    assert (
        is_supported_within_scope(certified, now=NOW, current_dependency_versions=_current(profile))
        is False
    )


def test_incomplete_evidence_is_experimental_not_supported() -> None:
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
        current_dependency_versions=_current(profile),
    )
    assert certified["certification"]["derived_status"] == "EXPERIMENTAL"
    assert (
        is_supported_within_scope(certified, now=NOW, current_dependency_versions=_current(profile))
        is False
    )
    assert (
        capability_profile_errors(certified, now=NOW, current_dependency_versions=_current(profile))
        == []
    )


def test_missing_lifecycle_fields_still_cap_at_experimental() -> None:
    profile = _certify(recertification_triggers=[], dependency_versions={})
    assert profile["certification"]["derived_status"] == "EXPERIMENTAL"
    assert (
        is_supported_within_scope(profile, now=NOW, current_dependency_versions=_current()) is False
    )
    assert capability_profile_errors(profile, now=NOW, current_dependency_versions=_current()) == []


def test_certify_requires_explicit_dependency_snapshot() -> None:
    with pytest.raises(CapabilityCertificationError) as missing:
        _certify(current_dependency_versions=None)
    assert missing.value.code == "dependency_versions_missing"

    changed = _current()
    changed["guest_image"] = "f" * 64
    profile = _certify(current_dependency_versions=changed)
    assert profile["certification"]["derived_status"] == "STALE"
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=changed) is False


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
            current_dependency_versions=_current(profile),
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
            current_dependency_versions=_current(profile),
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
            current_dependency_versions=_current(profile),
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


def test_refresh_requires_snapshot_and_recomputes_stale() -> None:
    _declaration, _evidence, profile = _inputs()
    current = _current(profile)
    expired = refresh_capability_status(
        profile, now=AFTER_EXPIRY, current_dependency_versions=current
    )
    assert expired["certification"]["derived_status"] == "STALE"
    assert profile["certification"]["derived_status"] == "EXPERIMENTAL"
    assert (
        capability_profile_errors(expired, now=AFTER_EXPIRY, current_dependency_versions=current)
        == []
    )
    assert (
        is_supported_within_scope(expired, now=AFTER_EXPIRY, current_dependency_versions=current)
        is False
    )

    drifted = copy.deepcopy(current)
    drifted["guest_image"] = "f" * 64
    changed = refresh_capability_status(profile, now=NOW, current_dependency_versions=drifted)
    assert changed["certification"]["derived_status"] == "STALE"
    assert capability_profile_errors(changed, now=NOW, current_dependency_versions=drifted) == []
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=drifted) is False

    still_experimental = refresh_capability_status(
        profile, now=NOW, current_dependency_versions=current
    )
    assert still_experimental["certification"]["derived_status"] == "EXPERIMENTAL"
    assert (
        capability_profile_errors(still_experimental, now=NOW, current_dependency_versions=current)
        == []
    )

    with pytest.raises(CapabilityCertificationError) as missing:
        refresh_capability_status(profile, now=NOW)
    assert missing.value.code == "dependency_versions_missing"

    malformed = copy.deepcopy(profile)
    malformed["known_limitations"] = []
    with pytest.raises(CapabilityCertificationError) as invalid:
        refresh_capability_status(malformed, now=NOW, current_dependency_versions=current)
    assert invalid.value.code == "invalid_capability_profile"
    assert "known_limitations_required" in invalid.value.errors


def test_invalidation_reasons_are_explicit_and_require_dependency_snapshot() -> None:
    _declaration, _evidence, profile = _inputs()
    current = _current(profile)
    assert invalidation_reasons(profile, now=NOW, current_dependency_versions=current) == []
    assert invalidation_reasons(profile, now=NOW) == ["dependency_versions_missing"]
    assert invalidation_reasons(profile, now=AFTER_EXPIRY, current_dependency_versions=current) == [
        "certification_expired"
    ]
    drifted = copy.deepcopy(current)
    drifted["guest_image"] = "f" * 64
    assert invalidation_reasons(profile, now=NOW, current_dependency_versions=drifted) == [
        "dependency_changed:guest_image"
    ]
    assert invalidation_reasons(profile, now=AFTER_EXPIRY, current_dependency_versions=drifted) == [
        "certification_expired",
        "dependency_changed:guest_image",
    ]
    revoked = revoke_capability_profile(
        profile,
        revoked_at="2026-12-10T00:00:00Z",
        revocation_reason="review",
        now=NOW,
        current_dependency_versions=current,
    )
    assert invalidation_reasons(revoked, now=NOW, current_dependency_versions=current) == [
        "revoked"
    ]
    with pytest.raises(CapabilityCertificationError) as bad_time:
        invalidation_reasons(profile, now="not-a-time", current_dependency_versions=current)
    assert bad_time.value.code == "invalid_reference_time"


def test_revocation_sets_blocked_and_requires_snapshot() -> None:
    _declaration, _evidence, profile = _inputs()
    current = _current(profile)
    revoked = revoke_capability_profile(
        profile,
        revoked_at="2026-12-10T00:00:00Z",
        revocation_reason="security review found a proof gap",
        now=NOW,
        current_dependency_versions=current,
    )
    assert revoked["certification"]["derived_status"] == "BLOCKED"
    assert revoked["certification"]["revoked_at"] == "2026-12-10T00:00:00Z"
    assert revoked["certification"]["revocation_reason"] == "security review found a proof gap"
    assert profile["certification"]["derived_status"] == "EXPERIMENTAL"
    assert profile["certification"]["revoked_at"] is None
    assert capability_profile_errors(revoked, now=NOW, current_dependency_versions=current) == []
    assert is_supported_within_scope(revoked, now=NOW, current_dependency_versions=current) is False

    with pytest.raises(CapabilityCertificationError) as missing:
        revoke_capability_profile(
            profile,
            revoked_at="2026-12-10T00:00:00Z",
            revocation_reason="review",
            now=NOW,
        )
    assert missing.value.code == "dependency_versions_missing"

    with pytest.raises(CapabilityCertificationError) as no_reason:
        revoke_capability_profile(
            profile,
            revoked_at="2026-12-10T00:00:00Z",
            revocation_reason=" ",
            now=NOW,
            current_dependency_versions=current,
        )
    assert no_reason.value.code == "invalid_revocation"
    with pytest.raises(CapabilityCertificationError) as bad_date:
        revoke_capability_profile(
            profile,
            revoked_at="bad-time",
            revocation_reason="review",
            now=NOW,
            current_dependency_versions=current,
        )
    assert bad_date.value.code == "invalid_revocation"


def test_partial_declared_dependency_versions_fail_closed_in_workflow() -> None:
    _declaration, _evidence, profile = _inputs()
    current = _current(profile)
    keys = list(profile["certification"]["dependency_versions"])
    partial = {keys[0]: current[keys[0]]}
    with pytest.raises(CapabilityCertificationError) as certify_error:
        _certify(dependency_versions=partial, current_dependency_versions=current)
    assert certify_error.value.code == "invalid_capability_profile"
    assert any(
        item.startswith("missing_dependency_version:") for item in certify_error.value.errors
    )

    mutated = copy.deepcopy(profile)
    mutated["certification"]["dependency_versions"] = partial
    with pytest.raises(CapabilityCertificationError) as refresh_error:
        refresh_capability_status(mutated, now=NOW, current_dependency_versions=current)
    assert refresh_error.value.code == "invalid_capability_profile"
    assert any(
        item.startswith("missing_dependency_version:") for item in refresh_error.value.errors
    )
    errors = capability_profile_errors(mutated, now=NOW, current_dependency_versions=current)
    assert any(item.startswith("missing_dependency_version:") for item in errors)
