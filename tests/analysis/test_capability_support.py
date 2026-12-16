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

REQUEST = {
    "format": "elf",
    "architecture": {"isa": "x86-64", "bitness": 64, "endianness": "little"},
    "environment": {"os": "linux", "abi": "sysv-amd64"},
    "binary_features": {
        "elf_type": "ET_EXEC",
        "pie": False,
        "stripped": False,
        "relocation": "none",
        "linkage": "static",
    },
    "defect": {
        "mechanism": "stack_buffer_overflow",
        "site_kind": "memory_access",
        "cwe": "CWE-121",
    },
    "analysis": {"parser_version": "bdre-elf-1"},
    "repair": {"backend_id": "s1-direct-patch"},
    "verification": {
        "verifier_id": "m3-verify",
        "proof_types": ["independent_compliance", "behaviour"],
    },
    "guest": {"profile_id": "lima-vz-aarch64-qemu-x86-64-config-record"},
}


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _request() -> dict:
    return copy.deepcopy(REQUEST)


def test_supported_profile_matches_request_and_binds_hash() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    result = evaluate_capability_support(profile, REQUEST, now=NOW)
    assert result["supported"] is True
    assert result["status"] == "SUPPORTED"
    assert result["reasons"] == []
    assert result["scope_mismatches"] == []
    assert result["profile_errors"] == []
    assert result["request_errors"] == []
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
    profile = _example("CapabilityProfileV1-supported-example.json")
    request = _request()
    if key is None:
        request[section] = value
    else:
        request[section][key] = value
    result = evaluate_capability_support(profile, request, now=NOW)
    assert result["supported"] is False
    assert result["status"] == "SUPPORTED"
    assert expected in result["scope_mismatches"]
    assert expected in result["reasons"]


def test_list_and_toolchain_scope_matching() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    request = _request()
    request["verification"]["proof_types"] = ["behaviour"]
    assert evaluate_capability_support(profile, request, now=NOW)["supported"] is True

    request = _request()
    request["verification"]["proof_types"] = ["independent_compliance", "profile_spoof"]
    result = evaluate_capability_support(profile, request, now=NOW)
    assert result["supported"] is False
    assert "scope_mismatch:verification.proof_types:profile_spoof" in result["reasons"]

    request = _request()
    request["verification"]["oracle_profile_ids"] = ["OracleOutputV1"]
    result = evaluate_capability_support(profile, request, now=NOW)
    assert "scope_mismatch:verification.oracle_profile_ids:OracleOutputV1" in result["reasons"]

    request = _request()
    request["analysis"]["toolchain"] = [{"tool_id": "objdump", "tool_version": "2.40"}]
    assert evaluate_capability_support(profile, request, now=NOW)["supported"] is True

    request = _request()
    request["analysis"]["toolchain"] = [{"tool_id": "ghidra", "tool_version": "11"}]
    result = evaluate_capability_support(profile, request, now=NOW)
    assert result["supported"] is False
    assert "scope_mismatch:analysis.toolchain:ghidra" in result["reasons"]


def test_non_supported_examples_never_match_as_supported() -> None:
    request = _request()
    for name, expected_status, now, expected_reason in (
        (
            "CapabilityProfileV1-experimental-example.json",
            "EXPERIMENTAL",
            NOW,
            "status_experimental",
        ),
        (
            "CapabilityProfileV1-analysis-only-example.json",
            "ANALYSIS_ONLY",
            NOW,
            "status_analysis_only",
        ),
        ("CapabilityProfileV1-unsupported-example.json", "UNSUPPORTED", NOW, "status_unsupported"),
        ("CapabilityProfileV1-stale-example.json", "STALE", NOW, "status_stale"),
        ("CapabilityProfileV1-revoked-example.json", "BLOCKED", NOW, "status_blocked"),
    ):
        profile = _example(name)
        result = evaluate_capability_support(
            profile,
            request if expected_status in {"EXPERIMENTAL", "STALE", "BLOCKED"} else {},
            now=now,
        )
        assert result["supported"] is False
        assert result["status"] == expected_status
        assert expected_reason in result["reasons"]

    stale = _example("CapabilityProfileV1-stale-example.json")
    result = evaluate_capability_support(stale, request, now=AFTER_EXPIRY)
    assert result["status"] == "STALE" and result["supported"] is False
    assert "status_stale" in result["reasons"]


def test_tampered_supported_profile_is_rejected() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    profile["evidence"]["tests"] = [
        test for test in profile["evidence"]["tests"] if test["kind"] == "positive"
    ]
    result = evaluate_capability_support(profile, REQUEST, now=NOW)
    assert result["supported"] is False
    assert result["status"] == "EXPERIMENTAL"
    assert any(error.startswith("derived_status_mismatch") for error in result["profile_errors"])
    assert any(reason.startswith("invalid_profile:") for reason in result["reasons"])
    assert "status_experimental" in result["reasons"]


def test_dependency_change_makes_support_stale() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    current = copy.deepcopy(profile["certification"]["dependency_versions"])
    current["guest_image"] = "f" * 64
    result = evaluate_capability_support(
        profile, REQUEST, now=NOW, current_dependency_versions=current
    )
    assert result["supported"] is False
    assert result["status"] == "STALE"
    assert "status_stale" in result["reasons"]


def test_expired_supported_profile_is_stale() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    result = evaluate_capability_support(profile, REQUEST, now=AFTER_EXPIRY)
    assert result["supported"] is False
    assert result["status"] == "STALE"
    assert "status_stale" in result["reasons"]


def test_invalid_request_is_rejected() -> None:
    profile = _example("CapabilityProfileV1-supported-example.json")
    request = _request()
    request["unexpected"] = {"x": 1}
    assert request_errors(request) == ["invalid_request:unknown_field:unexpected"]
    result = evaluate_capability_support(profile, request, now=NOW)
    assert result["supported"] is False
    assert "invalid_request:unknown_field:unexpected" in result["reasons"]

    request = _request()
    request["analysis"]["toolchain"] = "not-a-list"
    assert "invalid_request:analysis.toolchain_not_list" in request_errors(request)
    assert scope_mismatches(profile, request) == ["scope_mismatch:analysis.toolchain"]


def test_load_capability_profiles_from_directory_and_failures(tmp_path: Path) -> None:
    supported = _example("CapabilityProfileV1-supported-example.json")
    (tmp_path / "profile.json").write_text(json.dumps(supported), encoding="utf-8")
    (tmp_path / "declaration.json").write_text(
        json.dumps(_example("CapabilityDeclarationV1-example.json")), encoding="utf-8"
    )
    loaded = load_capability_profiles([tmp_path], now=NOW)
    assert len(loaded) == 1
    assert loaded[0]["capability_id"] == supported["capability_id"]

    with pytest.raises(CapabilityRegistryError) as explicit_error:
        load_capability_profiles([tmp_path / "declaration.json"], now=NOW)
    assert explicit_error.value.code == "not_a_capability_profile"

    duplicate_dir = tmp_path / "duplicate"
    duplicate_dir.mkdir()
    (duplicate_dir / "a.json").write_text(json.dumps(supported), encoding="utf-8")
    (duplicate_dir / "b.json").write_text(json.dumps(supported), encoding="utf-8")
    with pytest.raises(CapabilityRegistryError) as duplicate_error:
        load_capability_profiles([duplicate_dir], now=NOW)
    assert duplicate_error.value.code == "duplicate_capability_profile"

    malformed_dir = tmp_path / "malformed"
    malformed_dir.mkdir()
    (malformed_dir / "broken.json").write_text("{not-json", encoding="utf-8")
    with pytest.raises(CapabilityRegistryError) as malformed_error:
        load_capability_profiles([malformed_dir], now=NOW)
    assert malformed_error.value.code == "unreadable_profile"

    invalid_dir = tmp_path / "invalid"
    invalid_dir.mkdir()
    tampered = copy.deepcopy(supported)
    tampered["evidence"]["tests"] = []
    (invalid_dir / "tampered.json").write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(CapabilityRegistryError) as invalid_error:
        load_capability_profiles([invalid_dir], now=NOW)
    assert invalid_error.value.code == "invalid_capability_profile"
    assert invalid_error.value.errors


def test_select_capability_profile_handles_unique_match_ambiguity_and_misses() -> None:
    supported = _example("CapabilityProfileV1-supported-example.json")
    experimental = _example("CapabilityProfileV1-experimental-example.json")
    selected = select_capability_profile([supported], REQUEST, now=NOW)
    assert selected["selected"] is not None
    assert selected["selected"]["capability_id"] == supported["capability_id"]
    assert selected["supported"] is True
    assert selected["status"] == "SUPPORTED"
    assert selected["reason"] is None

    ambiguous = select_capability_profile([supported, experimental], REQUEST, now=NOW)
    assert ambiguous["selected"] is None
    assert ambiguous["reason"] == "ambiguous_capability_profiles"
    assert len(ambiguous["candidates"]) == 2

    request = _request()
    request["binary_features"]["pie"] = True
    no_match = select_capability_profile([supported], request, now=NOW)
    assert no_match["selected"] is None
    assert no_match["reason"] == "no_capability_profile_match"

    request = _request()
    request["unexpected"] = 1
    invalid_request = select_capability_profile([supported], request, now=NOW)
    assert invalid_request["selected"] is None
    assert invalid_request["reason"] == "invalid_request"

    tampered = copy.deepcopy(supported)
    tampered["evidence"]["tests"] = []
    invalid = select_capability_profile([tampered], REQUEST, now=NOW)
    assert invalid["selected"] is None
    assert invalid["reason"] == "invalid_capability_profile"

    stale = _example("CapabilityProfileV1-stale-example.json")
    selected_stale = select_capability_profile([stale], REQUEST, now=AFTER_EXPIRY)
    assert selected_stale["selected"] is not None
    assert selected_stale["supported"] is False
    assert selected_stale["status"] == "STALE"


def test_support_matrix_reports_evidence_and_lifecycle() -> None:
    supported = _example("CapabilityProfileV1-supported-example.json")
    rows = support_matrix([supported], now=NOW)
    assert len(rows) == 1
    row = rows[0]
    assert row["capability_id"] == supported["capability_id"]
    assert row["derived_status"] == "SUPPORTED"
    assert row["stored_status"] == "SUPPORTED"
    assert row["supported"] is True
    assert row["certification_version"] == 1
    assert row["valid_until"] == "2027-03-16T00:00:00Z"
    assert row["revoked_at"] is None
    assert row["evidence_counts"] == {
        "positive": {"total": 1, "passed": 1},
        "negative": {"total": 1, "passed": 1},
        "attack": {"total": 1, "passed": 1},
    }
    assert row["evidence_ref_kinds"] == ["behaviour_proof", "compliance_proof", "run_record"]
    summary = row["declaration_summary"]
    assert summary["format"] == "elf"
    assert summary["architecture"]["isa"] == "x86-64"
    assert summary["elf_type"] == "ET_EXEC"
    assert summary["defect_mechanism"] == "stack_buffer_overflow"
    assert summary["site_kind"] == "memory_access"
    assert summary["repair_backend_id"] == "s1-direct-patch"
    assert summary["proof_types"] == ["independent_compliance", "behaviour"]
    assert summary["oracle_profile_ids"] == ["OracleExitV1"]
    assert summary["guest_profile_id"] == "lima-vz-aarch64-qemu-x86-64-config-record"
    assert row["capability_profile_sha256"] == capability_profile_sha256(supported)

    stale_rows = support_matrix(
        [_example("CapabilityProfileV1-stale-example.json")], now=AFTER_EXPIRY
    )
    assert stale_rows[0]["derived_status"] == "STALE"
    assert stale_rows[0]["supported"] is False
    revoked_rows = support_matrix([_example("CapabilityProfileV1-revoked-example.json")], now=NOW)
    assert revoked_rows[0]["derived_status"] == "BLOCKED"
    assert revoked_rows[0]["revoked_at"] == "2026-12-10T00:00:00Z"
    tampered = copy.deepcopy(supported)
    tampered["evidence"]["tests"] = []
    tampered_rows = support_matrix([tampered], now=NOW)
    assert tampered_rows[0]["supported"] is False
    assert tampered_rows[0]["profile_errors"]
