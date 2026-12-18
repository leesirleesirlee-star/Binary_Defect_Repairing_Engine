"""Tests for AI capability context helpers (P1-1, issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from pipeline.ai.capability_context import (
    CapabilityContextError,
    authoring_capability_context,
    authoring_context_from_registry,
    render_capability_prompt_block,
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


def test_execution_authoring_context_refuses_self_declared_profile() -> None:
    profile = _complete()
    with pytest.raises(CapabilityContextError) as supported:
        authoring_capability_context(
            profile,
            _request(profile),
            now=NOW,
            current_dependency_versions=_current(profile),
        )
    assert supported.value.code == "capability_not_supported"
    assert "status_experimental" in supported.value.reasons
    assert "self_declared_evidence_only" in supported.value.reasons
    assert "independent_verification_required" in supported.value.reasons


def test_display_context_is_explicitly_unsupported_and_prompt_safe() -> None:
    profile = _complete()
    context = authoring_capability_context(
        profile,
        _request(profile),
        now=NOW,
        current_dependency_versions=_current(profile),
        require_supported=False,
    )
    assert context["supported"] is False
    assert context["status"] == "EXPERIMENTAL"
    assert context["capability_id"] == profile["capability_id"]
    assert context["version"] == profile["version"]
    assert context["capability_profile_sha256"] == capability_profile_sha256(profile)
    assert context["evidence_trust"] == "self_declared"
    assert context["independent_verification_required"] is True
    assert context["self_declared_evidence_only"] is True
    assert context["missing_scope_fields"] == []
    assert context["dependency_versions_provided"] is True
    assert context["dependency_snapshot_complete"] is True
    assert context["dependency_snapshot_sha256"]
    assert "status_experimental" in context["reasons"]
    assert "self_declared_evidence_only" in context["reasons"]
    assert context["declared_scope"]["repair"]["backend_id"] == "s1-direct-patch"
    assert context["known_limitations"] == profile["known_limitations"]
    assert context["evidence_summary"]["counts"]["positive"]["passed"] == 1

    block = render_capability_prompt_block(context)
    assert block == render_capability_prompt_block(context)
    assert f"capability_profile_sha256: {capability_profile_sha256(profile)}" in block
    assert "status: EXPERIMENTAL" in block
    assert "evidence_trust: self_declared" in block
    assert "independent_verification_required: True" in block
    assert "known_limitations:" in block
    assert profile["known_limitations"][0] in block
    assert "declared_scope:" in block
    assert "PRIVATE KEY" not in block


def test_empty_and_partial_requests_raise_missing_scope_fields() -> None:
    profile = _complete()
    current = _current(profile)
    for request in ({}, {"format": "elf"}):
        with pytest.raises(CapabilityContextError) as missing:
            authoring_capability_context(
                profile,
                request,
                now=NOW,
                current_dependency_versions=current,
                require_supported=False,
            )
        assert missing.value.code == "missing_scope_fields"
        assert any(error.startswith("missing_scope_fields:") for error in missing.value.errors)
        assert missing.value.reasons

    empty_lists = _request(profile)
    empty_lists["repair"]["strategy_atoms"] = []
    empty_lists["verification"]["proof_types"] = []
    empty_lists["analysis"]["toolchain"] = []
    with pytest.raises(CapabilityContextError) as missing_lists:
        authoring_capability_context(
            profile,
            empty_lists,
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert missing_lists.value.code == "missing_scope_fields"
    joined = " ".join(missing_lists.value.errors)
    assert "missing_scope_fields:repair.strategy_atoms" in joined
    assert "missing_scope_fields:verification.proof_types" in joined
    assert "missing_scope_fields:analysis.toolchain" in joined

    partial_display = authoring_capability_context(
        profile,
        {"format": "elf"},
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
        require_complete_request=False,
    )
    assert partial_display["supported"] is False
    assert partial_display["status"] == "EXPERIMENTAL"
    assert partial_display["missing_scope_fields"] == []


def test_invalid_request_and_scope_mismatch_raise() -> None:
    profile = _complete()
    current = _current(profile)
    request = _request(profile)
    request["unexpected"] = 1
    with pytest.raises(CapabilityContextError) as malformed:
        authoring_capability_context(
            profile,
            request,
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert malformed.value.code == "invalid_capability_request"
    assert "invalid_request:unknown_field:unexpected" in malformed.value.errors

    request = _request(profile)
    request["format"] = "pe"
    with pytest.raises(CapabilityContextError) as mismatch:
        authoring_capability_context(
            profile,
            request,
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert mismatch.value.code == "capability_scope_mismatch"
    assert "scope_mismatch:format" in mismatch.value.errors

    request = _request(profile)
    request["binary_features"]["pie"] = "no"
    with pytest.raises(CapabilityContextError) as invalid_type:
        authoring_capability_context(
            profile,
            request,
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert invalid_type.value.code == "invalid_capability_request"


def test_missing_dependency_snapshot_and_expiry_fail_closed() -> None:
    profile = _complete()
    request = _request(profile)
    with pytest.raises(CapabilityContextError) as missing_deps:
        authoring_capability_context(profile, request, now=NOW, require_supported=False)
    assert missing_deps.value.code == "invalid_capability_profile"
    assert any("dependency_versions_missing" in error for error in missing_deps.value.errors)

    with pytest.raises(CapabilityContextError) as expired:
        authoring_capability_context(
            profile,
            request,
            now=AFTER_EXPIRY,
            current_dependency_versions=_current(profile),
            require_supported=False,
        )
    # The stored EXPERIMENTAL status disagrees with STALE at AFTER_EXPIRY, so
    # profile validation fails closed instead of yielding a context.
    assert expired.value.code == "invalid_capability_profile"
    assert any("derived_status_mismatch" in error for error in expired.value.errors)

    stale = _example("CapabilityProfileV1-stale-example.json")
    stale_context = authoring_capability_context(
        stale,
        _request(stale),
        now=NOW,
        current_dependency_versions=_current(stale),
        require_supported=False,
    )
    assert stale_context["supported"] is False
    assert stale_context["status"] == "STALE"
    assert "status_stale" in stale_context["reasons"]
    assert stale_context["evidence_trust"] == "self_declared"
    with pytest.raises(CapabilityContextError) as stale_not_supported:
        authoring_capability_context(
            stale,
            _request(stale),
            now=NOW,
            current_dependency_versions=_current(stale),
        )
    assert stale_not_supported.value.code == "capability_not_supported"


def test_forged_and_expired_profiles_never_yield_supported_context() -> None:
    profile = _complete()
    profile["certification"]["derived_status"] = "SUPPORTED"
    with pytest.raises(CapabilityContextError) as forged:
        authoring_capability_context(
            profile,
            _request(profile),
            now=NOW,
            current_dependency_versions=_current(profile),
            require_supported=False,
        )
    assert forged.value.code == "invalid_capability_profile"
    assert any(
        "supported_requires_independent_attestation" in error for error in forged.value.errors
    )

    old = _complete()
    old["certification"]["certified_at"] = "2020-01-01T00:00:00Z"
    old["certification"]["valid_until"] = "2020-01-02T00:00:00Z"
    with pytest.raises(CapabilityContextError) as omitted_now:
        authoring_capability_context(
            old,
            _request(old),
            current_dependency_versions=_current(old),
            require_supported=False,
        )
    assert omitted_now.value.code == "invalid_capability_profile"
    assert any("derived_status_mismatch" in error for error in omitted_now.value.errors)


def test_authoring_context_from_registry_requires_unique_supported_selection() -> None:
    profile = _complete()
    request = _request(profile)
    current = _current(profile)
    display = authoring_context_from_registry(
        [profile],
        request,
        now=NOW,
        current_dependency_versions=current,
        require_supported=False,
    )
    assert display["supported"] is False
    assert display["status"] == "EXPERIMENTAL"
    assert display["candidate_count"] == 1
    assert "self_declared_evidence_only" in display["reasons"]

    with pytest.raises(CapabilityContextError) as not_supported:
        authoring_context_from_registry(
            [profile],
            request,
            now=NOW,
            current_dependency_versions=current,
        )
    assert not_supported.value.code == "capability_not_supported"

    with pytest.raises(CapabilityContextError) as missing:
        authoring_context_from_registry(
            [profile],
            {},
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert missing.value.code == "missing_scope_fields"

    other = copy.deepcopy(profile)
    other["capability_id"] = "elf-x86-64-et-exec-stack-buffer-overflow-s1-alt"
    other["declaration"]["capability_id"] = other["capability_id"]
    other["evidence"]["capability_id"] = other["capability_id"]
    with pytest.raises(CapabilityContextError) as ambiguous:
        authoring_context_from_registry(
            [profile, other],
            request,
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert ambiguous.value.code == "ambiguous_capability_profiles"

    mismatched = _request(profile)
    mismatched["format"] = "pe"
    with pytest.raises(CapabilityContextError) as no_match:
        authoring_context_from_registry(
            [profile],
            mismatched,
            now=NOW,
            current_dependency_versions=current,
            require_supported=False,
        )
    assert no_match.value.code == "no_capability_profile_match"

    stale = _example("CapabilityProfileV1-stale-example.json")
    stale_ctx = authoring_context_from_registry(
        [stale],
        _request(stale),
        now=NOW,
        current_dependency_versions=_current(stale),
        require_supported=False,
    )
    assert stale_ctx["supported"] is False
    assert stale_ctx["status"] == "STALE"
    assert "status_stale" in stale_ctx["reasons"]
    assert stale_ctx["candidate_count"] == 1

    tampered = _complete()
    tampered["certification"]["derived_status"] = "SUPPORTED"
    with pytest.raises(CapabilityContextError) as invalid:
        authoring_context_from_registry(
            [tampered],
            _request(tampered),
            now=NOW,
            current_dependency_versions=_current(tampered),
            require_supported=False,
        )
    assert invalid.value.code == "invalid_capability_profile"
