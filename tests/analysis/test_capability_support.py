"""Tests for analysis capability-profile matching and support matrix (issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from pipeline.analyze.capability_support import (
    CapabilityRegistryError,
    evaluate_capability_support,
    load_capability_profiles,
    request_errors,
    scope_mismatches,
    select_capability_profile,
    support_matrix,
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
    """Build a complete normalized request from a profile declaration."""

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


def test_complete_request_against_self_declared_profile_is_experimental_not_supported() -> None:
    profile = _complete()
    current = _current(profile)
    result = evaluate_capability_support(
        profile, _request(profile), now=NOW, current_dependency_versions=current
    )
    assert result["supported"] is False
    assert result["status"] == "EXPERIMENTAL"
    assert "status_experimental" in result["reasons"]
    assert "self_declared_evidence_only" in result["reasons"]
    assert "independent_verification_required" in result["reasons"]
    assert result["scope_mismatches"] == []
    assert result["profile_errors"] == []
    assert result["request_errors"] == []
    assert result["missing_scope_fields"] == []
    assert result["dependency_versions_provided"] is True
    assert result["dependency_snapshot_complete"] is True
    assert result["dependency_snapshot_sha256"]
    assert result["evidence_trust"] == "self_declared"
    assert result["independent_verification_required"] is True
    assert result["self_declared_evidence_only"] is True
    assert result["capability_id"] == profile["capability_id"]
    assert result["version"] == profile["version"]
    assert result["capability_profile_sha256"] == capability_profile_sha256(profile)
    assert result["valid_until"] == "2027-03-16T00:00:00Z"


@pytest.mark.parametrize(
    ("section", "key", "value", "expected"),
    [
        ("format", None, "pe", "scope_mismatch:format"),
        ("architecture", "isa", "aarch64", "scope_mismatch:architecture.isa"),
        ("architecture", "bitness", 32, "scope_mismatch:architecture.bitness"),
        ("environment", "os", "darwin", "scope_mismatch:environment.os"),
        ("environment", "abi", "aarch64-linux", "scope_mismatch:environment.abi"),
        ("binary_features", "elf_type", "ET_DYN", "scope_mismatch:binary_features.elf_type"),
        ("binary_features", "pie", True, "scope_mismatch:binary_features.pie"),
        ("binary_features", "stripped", True, "scope_mismatch:binary_features.stripped"),
        ("binary_features", "linkage", "dynamic", "scope_mismatch:binary_features.linkage"),
        ("defect", "mechanism", "heap_buffer_overflow", "scope_mismatch:defect.mechanism"),
        ("defect", "site_kind", "call_site", "scope_mismatch:defect.site_kind"),
        ("repair", "backend_id", "binary-rewriter", "scope_mismatch:repair.backend_id"),
        (
            "verification",
            "verifier_id",
            "other-verifier",
            "scope_mismatch:verification.verifier_id",
        ),
        ("guest", "profile_id", "local-host-test", "scope_mismatch:guest.profile_id"),
    ],
)
def test_scope_mismatch_is_fail_closed(
    section: str, key: str | None, value: object, expected: str
) -> None:
    profile = _complete()
    request = _request(profile)
    if key is None:
        request[section] = value
    else:
        request[section][key] = value
    result = evaluate_capability_support(
        profile, request, now=NOW, current_dependency_versions=_current(profile)
    )
    assert result["supported"] is False
    assert expected in result["scope_mismatches"]
    assert expected in result["reasons"]


def test_empty_and_partial_requests_require_missing_scope_fields() -> None:
    profile = _complete()
    current = _current(profile)
    empty = evaluate_capability_support(profile, {}, now=NOW, current_dependency_versions=current)
    assert empty["supported"] is False
    assert "format" in empty["missing_scope_fields"]
    assert "architecture.isa" in empty["missing_scope_fields"]
    assert "repair.backend_id" in empty["missing_scope_fields"]
    assert "analysis.toolchain" in empty["missing_scope_fields"]
    assert any(reason.startswith("missing_scope_fields:") for reason in empty["reasons"])
    assert any(error.startswith("missing_scope_fields:") for error in empty["request_errors"])
    assert empty["scope_mismatches"] == []

    partial = {"format": "elf"}
    partial_result = evaluate_capability_support(
        profile, partial, now=NOW, current_dependency_versions=current
    )
    assert partial_result["supported"] is False
    assert "format" not in partial_result["missing_scope_fields"]
    assert "environment.os" in partial_result["missing_scope_fields"]
    assert "guest.guest_image_sha256" in partial_result["missing_scope_fields"]

    selection = select_capability_profile(
        [profile], {}, now=NOW, current_dependency_versions=current
    )
    assert selection["selected"] is None
    assert selection["supported"] is False
    assert selection["reason"] == "missing_scope_fields"
    assert "format" in selection["missing_scope_fields"]


def test_missing_lists_and_optional_fields() -> None:
    profile = _complete()
    current = _current(profile)
    request = _request(profile)
    assert request_errors(request) == []
    # Optional declaration fields may be omitted from a complete request.
    optional = _request(profile)
    optional["environment"].pop("loader", None)
    optional["environment"].pop("runtime", None)
    optional["defect"].pop("cwe", None)
    optional["defect"].pop("description", None)
    assert request_errors(optional) == []

    for path, mutate in (
        (
            "repair.strategy_atoms",
            lambda req: req["repair"].__setitem__("strategy_atoms", []),
        ),
        (
            "verification.proof_types",
            lambda req: req["verification"].__setitem__("proof_types", []),
        ),
        (
            "verification.oracle_profile_ids",
            lambda req: req["verification"].__setitem__("oracle_profile_ids", []),
        ),
        (
            "analysis.toolchain",
            lambda req: req["analysis"].__setitem__("toolchain", []),
        ),
    ):
        broken = _request(profile)
        mutate(broken)
        errors = request_errors(broken)
        assert f"missing_scope_fields:{path}" in errors
        result = evaluate_capability_support(
            profile, broken, now=NOW, current_dependency_versions=current
        )
        assert result["supported"] is False
        assert path in result["missing_scope_fields"]
        assert f"missing_scope_fields:{path}" in result["reasons"]


def test_display_only_partial_matching_is_allowed_only_when_explicit() -> None:
    profile = _complete()
    current = _current(profile)
    partial = {"format": "elf"}
    strict = evaluate_capability_support(
        profile, partial, now=NOW, current_dependency_versions=current
    )
    assert strict["supported"] is False
    assert strict["missing_scope_fields"]
    display = evaluate_capability_support(
        profile,
        partial,
        now=NOW,
        current_dependency_versions=current,
        require_complete_request=False,
    )
    assert display["supported"] is False  # self-assembled profile is never SUPPORTED
    assert display["missing_scope_fields"] == []
    assert display["request_errors"] == []
    assert display["scope_mismatches"] == []
    selected = select_capability_profile(
        [profile],
        partial,
        now=NOW,
        current_dependency_versions=current,
        require_complete_request=False,
    )
    assert selected["selected"] is not None
    assert selected["supported"] is False
    assert selected["status"] == "EXPERIMENTAL"


def test_invalid_requests_and_types_are_rejected() -> None:
    profile = _complete()
    current = _current(profile)
    request = _request(profile)
    request["unexpected"] = {"x": 1}
    assert "invalid_request:unknown_field:unexpected" in request_errors(request)
    result = evaluate_capability_support(
        profile, request, now=NOW, current_dependency_versions=current
    )
    assert result["supported"] is False
    assert "invalid_request:unknown_field:unexpected" in result["reasons"]

    request = _request(profile)
    request["binary_features"]["pie"] = "no"
    assert "invalid_request:binary_features.pie_not_boolean" in request_errors(request)
    assert (
        evaluate_capability_support(profile, request, now=NOW, current_dependency_versions=current)[
            "supported"
        ]
        is False
    )

    request = _request(profile)
    request["analysis"]["toolchain"] = [{"tool_id": "objdump"}]
    assert request_errors(request)
    request = _request(profile)
    request["verification"]["proof_types"] = "behaviour"
    assert "invalid_request:verification.proof_types_not_list" in request_errors(request)

    non_dict = evaluate_capability_support(
        profile, "not-a-request", now=NOW, current_dependency_versions=current
    )
    assert non_dict["supported"] is False
    assert non_dict["missing_scope_fields"]
    assert non_dict["request_errors"][0] == "invalid_request:not_object"


def test_missing_or_incomplete_dependency_snapshot_fails_closed() -> None:
    profile = _complete()
    request = _request(profile)
    missing = evaluate_capability_support(profile, request, now=NOW)
    assert missing["supported"] is False
    assert missing["status"] == "STALE"
    assert "dependency_versions_missing" in missing["reasons"]
    assert "dependency_versions_provided" in missing
    assert missing["dependency_versions_provided"] is False
    assert missing["dependency_snapshot_complete"] is False
    assert "dependency_versions_missing" in missing["profile_errors"]

    selection = select_capability_profile([profile], request, now=NOW)
    assert selection["selected"] is None
    assert selection["supported"] is False
    assert selection["reason"] == "invalid_capability_profile"

    incomplete = _current(profile)
    incomplete.pop("verifier")
    result = evaluate_capability_support(
        profile, request, now=NOW, current_dependency_versions=incomplete
    )
    assert result["supported"] is False
    assert result["status"] == "STALE"
    assert "dependency_snapshot_incomplete" in result["reasons"]
    assert "missing_current_dependency_version:verifier" in result["profile_errors"]
    assert result["dependency_snapshot_complete"] is False


def test_expired_and_dependency_changed_profiles_fail_closed() -> None:
    profile = _complete()
    request = _request(profile)
    current = _current(profile)
    expired = evaluate_capability_support(
        profile, request, now=AFTER_EXPIRY, current_dependency_versions=current
    )
    assert expired["supported"] is False
    assert expired["status"] == "STALE"
    assert "status_stale" in expired["reasons"]

    drifted = copy.deepcopy(current)
    drifted["guest_image"] = "f" * 64
    changed = evaluate_capability_support(
        profile, request, now=NOW, current_dependency_versions=drifted
    )
    assert changed["supported"] is False
    assert changed["status"] == "STALE"
    assert "status_stale" in changed["reasons"]
    assert (
        changed["dependency_snapshot_sha256"]
        != evaluate_capability_support(
            profile, request, now=NOW, current_dependency_versions=current
        )["dependency_snapshot_sha256"]
    )


def test_omitted_now_does_not_bypass_expiry() -> None:
    stale = _example("CapabilityProfileV1-stale-example.json")
    result = evaluate_capability_support(
        stale,
        _request(stale),
        current_dependency_versions=_current(stale),
    )
    assert result["supported"] is False
    assert result["status"] == "STALE"
    assert "status_stale" in result["reasons"]

    complete = _complete()
    result = evaluate_capability_support(
        complete,
        _request(complete),
        current_dependency_versions=_current(complete),
    )
    assert result["supported"] is False
    assert result["status"] == "EXPERIMENTAL"


def test_non_supported_examples_never_support() -> None:
    for name, expected_status, expected_reason in (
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
    ):
        profile = _example(name)
        current = _current(_complete())
        if expected_status in {"EXPERIMENTAL", "STALE", "BLOCKED"}:
            request = _request(profile)
        else:
            request = {}
        result = evaluate_capability_support(
            profile,
            request,
            now=NOW,
            current_dependency_versions=current,
            require_complete_request=expected_status in {"EXPERIMENTAL", "STALE", "BLOCKED"},
        )
        assert result["supported"] is False
        assert result["status"] == expected_status
        assert expected_reason in result["reasons"]


def test_tampered_profile_is_rejected() -> None:
    profile = _complete()
    profile["evidence"]["tests"] = [
        test for test in profile["evidence"]["tests"] if test["kind"] == "positive"
    ]
    result = evaluate_capability_support(
        profile,
        _request(profile),
        now=NOW,
        current_dependency_versions=_current(profile),
    )
    assert result["supported"] is False
    assert result["status"] == "EXPERIMENTAL"
    assert result["profile_errors"] == []
    assert "self_declared_evidence_only" in result["reasons"]

    profile["certification"]["derived_status"] = "SUPPORTED"
    result = evaluate_capability_support(
        profile,
        _request(profile),
        now=NOW,
        current_dependency_versions=_current(profile),
    )
    assert result["supported"] is False
    assert result["profile_errors"]
    assert any(reason.startswith("invalid_profile:") for reason in result["reasons"])


def test_list_and_toolchain_scope_matching() -> None:
    profile = _complete()
    current = _current(profile)
    request = _request(profile)
    request["verification"]["proof_types"] = ["behaviour"]
    result = evaluate_capability_support(
        profile, request, now=NOW, current_dependency_versions=current
    )
    assert result["scope_mismatches"] == []
    assert result["supported"] is False

    request = _request(profile)
    request["verification"]["proof_types"] = ["independent_compliance", "profile_spoof"]
    result = evaluate_capability_support(
        profile, request, now=NOW, current_dependency_versions=current
    )
    assert "scope_mismatch:verification.proof_types:profile_spoof" in result["reasons"]

    request = _request(profile)
    request["verification"]["oracle_profile_ids"] = ["OracleOutputV1"]
    result = evaluate_capability_support(
        profile, request, now=NOW, current_dependency_versions=current
    )
    assert "scope_mismatch:verification.oracle_profile_ids:OracleOutputV1" in result["reasons"]

    request = _request(profile)
    request["analysis"]["toolchain"] = [{"tool_id": "ghidra", "tool_version": "11"}]
    result = evaluate_capability_support(
        profile, request, now=NOW, current_dependency_versions=current
    )
    assert "scope_mismatch:analysis.toolchain:ghidra" in result["reasons"]


def test_support_matrix_is_display_only_and_never_supported() -> None:
    profiles = [
        _example(name)
        for name in (
            "CapabilityProfileV1-self-declared-complete-example.json",
            "CapabilityProfileV1-experimental-example.json",
            "CapabilityProfileV1-analysis-only-example.json",
            "CapabilityProfileV1-unsupported-example.json",
            "CapabilityProfileV1-stale-example.json",
            "CapabilityProfileV1-revoked-example.json",
        )
    ]
    current = _current(_complete())
    rows = support_matrix(profiles, now=NOW, current_dependency_versions=current)
    assert len(rows) == 6
    assert all(row["supported"] is False for row in rows)
    assert all(row["derived_status"] != "SUPPORTED" for row in rows)
    complete = next(
        row
        for row in rows
        if row["capability_id"] == "elf-x86-64-et-exec-stack-buffer-overflow-s1"
        and row["derived_status"] == "EXPERIMENTAL"
        and row["stored_status"] == "EXPERIMENTAL"
    )
    assert "self_declared_evidence_only" in complete["reasons"]
    assert complete["missing_scope_fields"] == []
    assert complete["dependency_versions_provided"] is True
    assert complete["dependency_snapshot_complete"] is True
    assert complete["dependency_snapshot_sha256"]
    assert complete["evidence_trust"] == "self_declared"

    no_deps_rows = support_matrix(profiles, now=NOW)
    assert all(row["supported"] is False for row in no_deps_rows)
    assert all(row["dependency_versions_provided"] is False for row in no_deps_rows)
    assert all(row["dependency_snapshot_sha256"] is None for row in no_deps_rows)


def test_select_capability_profile_refuses_ambiguity_and_invalid() -> None:
    profile = _complete()
    current = _current(profile)
    request = _request(profile)

    other = copy.deepcopy(profile)
    other["capability_id"] = "elf-x86-64-et-exec-stack-buffer-overflow-s1-alt"
    other["declaration"]["capability_id"] = other["capability_id"]
    other["evidence"]["capability_id"] = other["capability_id"]
    ambiguous = select_capability_profile(
        [profile, other], request, now=NOW, current_dependency_versions=current
    )
    assert ambiguous["selected"] is None
    assert ambiguous["reason"] == "ambiguous_capability_profiles"
    assert ambiguous["supported"] is False
    assert len(ambiguous["candidates"]) == 2

    tampered = copy.deepcopy(profile)
    tampered["capability_id"] = "elf-x86-64-et-exec-stack-buffer-overflow-s1-bad"
    tampered["declaration"]["capability_id"] = tampered["capability_id"]
    tampered["evidence"]["capability_id"] = tampered["capability_id"]
    tampered["certification"]["derived_status"] = "SUPPORTED"
    invalid = select_capability_profile(
        [tampered], request, now=NOW, current_dependency_versions=current
    )
    assert invalid["selected"] is None
    assert invalid["reason"] == "invalid_capability_profile"
    assert invalid["supported"] is False
    assert invalid["candidates"]

    mismatch = _request(profile)
    mismatch["format"] = "pe"
    plusminus = select_capability_profile(
        [profile], mismatch, now=NOW, current_dependency_versions=current
    )
    assert plusminus["selected"] is None
    assert plusminus["reason"] == "no_capability_profile_match"

    selected = select_capability_profile(
        [profile], request, now=NOW, current_dependency_versions=current
    )
    assert selected["selected"] is not None
    assert selected["supported"] is False
    assert selected["status"] == "EXPERIMENTAL"
    assert selected["reasons"]


def test_load_capability_profiles_requires_lifecycle_context_and_rejects_duplicates(
    tmp_path: Path,
) -> None:
    current = _current(_complete())
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "complete.json").write_text(json.dumps(_complete()), encoding="utf-8")
    (profiles_dir / "declaration.json").write_text(
        json.dumps(_example("CapabilityDeclarationV1-example.json")), encoding="utf-8"
    )
    loaded = load_capability_profiles([profiles_dir], now=NOW, current_dependency_versions=current)
    assert len(loaded) == 1
    with pytest.raises(CapabilityRegistryError) as missing_deps:
        load_capability_profiles([profiles_dir], now=NOW)
    assert missing_deps.value.code == "invalid_capability_profile"
    assert "dependency_versions_missing" in missing_deps.value.errors

    with pytest.raises(CapabilityRegistryError) as explicit:
        load_capability_profiles(
            [EXAMPLES / "CapabilityDeclarationV1-example.json"],
            now=NOW,
            current_dependency_versions=current,
        )
    assert explicit.value.code == "not_a_capability_profile"

    duplicate_dir = tmp_path / "duplicates"
    duplicate_dir.mkdir()
    (duplicate_dir / "a.json").write_text(json.dumps(_complete()), encoding="utf-8")
    (duplicate_dir / "b.json").write_text(json.dumps(_complete()), encoding="utf-8")
    with pytest.raises(CapabilityRegistryError) as duplicate:
        load_capability_profiles([duplicate_dir], now=NOW, current_dependency_versions=current)
    assert duplicate.value.code == "duplicate_capability_profile"


def test_scope_mismatches_handles_non_object_inputs() -> None:
    assert scope_mismatches(None, {}) == []
    assert scope_mismatches({}, {}) == ["scope_mismatch:declaration"]
