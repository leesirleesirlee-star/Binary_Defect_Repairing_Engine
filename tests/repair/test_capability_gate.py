"""Tests for the repair capability gate (P1-1, issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from pipeline.repair.capability_gate import (
    CapabilityGateError,
    evaluate_repair_capability,
    require_repair_capability,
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


def test_self_declared_complete_profile_is_denied_with_backend_binding() -> None:
    profile = _complete()
    decision = evaluate_repair_capability(
        profile,
        _request(profile),
        now=NOW,
        current_dependency_versions=_current(profile),
    )
    assert decision["allowed"] is False
    assert decision["status"] == "EXPERIMENTAL"
    assert "status_experimental" in decision["reasons"]
    assert "self_declared_evidence_only" in decision["reasons"]
    assert "independent_verification_required" in decision["reasons"]
    assert decision["missing_scope_fields"] == []
    assert decision["request_errors"] == []
    assert decision["backend_id"] == "s1-direct-patch"
    assert decision["backend_version"] == "1.0.0"
    assert decision["strategy_atoms"] == ["write_stream", "skip_site", "branch_error_block"]
    assert decision["capability_profile_sha256"] == capability_profile_sha256(profile)
    assert decision["capability_id"] == profile["capability_id"]
    assert decision["version"] == profile["version"]
    with pytest.raises(CapabilityGateError) as denied:
        require_repair_capability(
            profile,
            _request(profile),
            now=NOW,
            current_dependency_versions=_current(profile),
        )
    assert denied.value.decision["allowed"] is False
    assert "status_experimental" in denied.value.reasons


def test_empty_and_partial_requests_are_denied_with_missing_scope_fields() -> None:
    profile = _complete()
    current = _current(profile)
    for request in ({}, {"format": "elf"}):
        decision = evaluate_repair_capability(
            profile, request, now=NOW, current_dependency_versions=current
        )
        assert decision["allowed"] is False
        assert decision["missing_scope_fields"]
        assert any(reason.startswith("missing_scope_fields:") for reason in decision["reasons"])
        with pytest.raises(CapabilityGateError) as denied:
            require_repair_capability(
                profile, request, now=NOW, current_dependency_versions=current
            )
        assert denied.value.decision["missing_scope_fields"]

    empty_lists = _request(profile)
    empty_lists["repair"]["strategy_atoms"] = []
    empty_lists["verification"]["proof_types"] = []
    empty_lists["analysis"]["toolchain"] = []
    decision = evaluate_repair_capability(
        profile, empty_lists, now=NOW, current_dependency_versions=current
    )
    assert decision["allowed"] is False
    assert "repair.strategy_atoms" in decision["missing_scope_fields"]
    assert "verification.proof_types" in decision["missing_scope_fields"]
    assert "analysis.toolchain" in decision["missing_scope_fields"]


def test_missing_dependency_snapshot_and_expiry_deny_repair() -> None:
    profile = _complete()
    request = _request(profile)
    missing_deps = evaluate_repair_capability(profile, request, now=NOW)
    assert missing_deps["allowed"] is False
    assert missing_deps["status"] == "STALE"
    assert "dependency_versions_missing" in missing_deps["reasons"]
    assert missing_deps["dependency_versions_provided"] is False
    with pytest.raises(CapabilityGateError):
        require_repair_capability(profile, request, now=NOW)

    expired = evaluate_repair_capability(
        profile,
        request,
        now=AFTER_EXPIRY,
        current_dependency_versions=_current(profile),
    )
    assert expired["allowed"] is False
    assert expired["status"] == "STALE"
    assert "status_stale" in expired["reasons"]

    # Omitted now uses actual UTC: an old self-declared window must not pass.
    old = _complete()
    old["certification"]["certified_at"] = "2020-01-01T00:00:00Z"
    old["certification"]["valid_until"] = "2020-01-02T00:00:00Z"
    omitted_now = evaluate_repair_capability(
        old,
        _request(old),
        current_dependency_versions=_current(old),
    )
    assert omitted_now["allowed"] is False
    assert omitted_now["status"] == "STALE"

    drifted = _current(profile)
    drifted["repair_backend"] = "s1-direct-patch@2.0.0"
    changed = evaluate_repair_capability(
        profile, request, now=NOW, current_dependency_versions=drifted
    )
    assert changed["allowed"] is False
    assert changed["status"] == "STALE"
    assert "status_stale" in changed["reasons"]


def test_non_supported_and_invalid_profiles_are_denied() -> None:
    current = _current(_complete())
    cases = [
        (
            "CapabilityProfileV1-experimental-example.json",
            "EXPERIMENTAL",
            "status_experimental",
        ),
        (
            "CapabilityProfileV1-self-declared-complete-example.json",
            "EXPERIMENTAL",
            "status_experimental",
        ),
        (
            "CapabilityProfileV1-analysis-only-example.json",
            "ANALYSIS_ONLY",
            "status_analysis_only",
        ),
        ("CapabilityProfileV1-unsupported-example.json", "UNSUPPORTED", "status_unsupported"),
        ("CapabilityProfileV1-stale-example.json", "STALE", "status_stale"),
        ("CapabilityProfileV1-revoked-example.json", "BLOCKED", "status_blocked"),
    ]
    for name, expected_status, expected_reason in cases:
        profile = _example(name)
        request = _request(_complete())
        decision = evaluate_repair_capability(
            profile, request, now=NOW, current_dependency_versions=current
        )
        assert decision["allowed"] is False
        assert decision["status"] == expected_status
        assert expected_reason in decision["reasons"]
        if expected_status in {"ANALYSIS_ONLY", "UNSUPPORTED"}:
            assert "repair_backend_missing" in decision["reasons"]
        with pytest.raises(CapabilityGateError) as denied:
            require_repair_capability(
                profile, request, now=NOW, current_dependency_versions=current
            )
        assert expected_reason in denied.value.reasons

    stale = _example("CapabilityProfileV1-stale-example.json")
    decision = evaluate_repair_capability(
        stale,
        _request(stale),
        now=AFTER_EXPIRY,
        current_dependency_versions=_current(stale),
    )
    assert decision["allowed"] is False
    assert decision["status"] == "STALE"

    forged = _complete()
    forged["certification"]["derived_status"] = "SUPPORTED"
    decision = evaluate_repair_capability(
        forged,
        _request(forged),
        now=NOW,
        current_dependency_versions=_current(forged),
    )
    assert decision["allowed"] is False
    assert decision["profile_errors"]
    assert any(
        "supported_requires_independent_attestation" in error
        for error in decision["profile_errors"]
    )
    assert any(reason.startswith("invalid_profile:") for reason in decision["reasons"])
    with pytest.raises(CapabilityGateError) as denied:
        require_repair_capability(
            forged,
            _request(forged),
            now=NOW,
            current_dependency_versions=_current(forged),
        )
    assert denied.value.decision["profile_errors"]


def test_scope_mismatch_and_invalid_request_deny_repair() -> None:
    profile = _complete()
    current = _current(profile)
    request = _request(profile)
    request["repair"]["backend_id"] = "binary-rewriter"
    decision = evaluate_repair_capability(
        profile, request, now=NOW, current_dependency_versions=current
    )
    assert decision["allowed"] is False
    assert "scope_mismatch:repair.backend_id" in decision["reasons"]

    request = _request(profile)
    request["repair"]["strategy_atoms"] = ["exit"]
    decision = evaluate_repair_capability(
        profile, request, now=NOW, current_dependency_versions=current
    )
    assert decision["allowed"] is False
    assert "scope_mismatch:repair.strategy_atoms:exit" in decision["reasons"]

    request = _request(profile)
    request["unexpected"] = 1
    decision = evaluate_repair_capability(
        profile, request, now=NOW, current_dependency_versions=current
    )
    assert decision["allowed"] is False
    assert "invalid_request:unknown_field:unexpected" in decision["reasons"]

    request = _request(profile)
    request["repair"]["backend_id"] = None
    decision = evaluate_repair_capability(
        profile, request, now=NOW, current_dependency_versions=current
    )
    assert decision["allowed"] is False
    assert "repair.backend_id" in decision["missing_scope_fields"]

    decision = evaluate_repair_capability(None, _request(), now=NOW)  # type: ignore[arg-type]
    assert decision["allowed"] is False
    assert "repair_backend_missing" in decision["reasons"]
