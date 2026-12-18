"""Tests for the persisted capability view producer (P1-1, issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from pipeline.analyze.capability_support import support_matrix
from pipeline.analyze.capability_view import (
    CAPABILITY_VIEW_SCHEMA_VERSION,
    CapabilityViewError,
    build_capability_view,
    main,
    normalize_reference_time,
    write_capability_view,
)
from schemas.capability_ids import DEPENDENCY_KEYS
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


def _retag(profile: dict, capability_id: str) -> dict:
    cloned = copy.deepcopy(profile)
    cloned["capability_id"] = capability_id
    cloned["declaration"]["capability_id"] = capability_id
    cloned["evidence"]["capability_id"] = capability_id
    return cloned


def _profiles() -> list[dict]:
    return [
        _retag(
            _example("CapabilityProfileV1-self-declared-complete-example.json"),
            "elf-x86-64-self-declared",
        ),
        _retag(
            _example("CapabilityProfileV1-experimental-example.json"),
            "elf-x86-64-experimental",
        ),
        _retag(_example("CapabilityProfileV1-stale-example.json"), "elf-x86-64-stale"),
        _retag(_example("CapabilityProfileV1-revoked-example.json"), "elf-x86-64-revoked"),
    ]


def _write_registry(directory: Path, profiles: list[dict]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for index, profile in enumerate(profiles):
        (directory / f"profile-{index}.json").write_text(json.dumps(profile), encoding="utf-8")


def _write_deps(path: Path, deps: dict | None = None) -> Path:
    path.write_text(json.dumps(deps if deps is not None else _current()), encoding="utf-8")
    return path


def test_normalize_reference_time() -> None:
    assert normalize_reference_time("2026-12-16T12:00:00Z") == "2026-12-16T12:00:00Z"
    assert normalize_reference_time("2026-12-16T20:00:00+08:00") == "2026-12-16T12:00:00Z"
    assert normalize_reference_time(None).endswith("Z")
    with pytest.raises(ValueError, match="invalid_reference_time"):
        normalize_reference_time("not-a-time")
    with pytest.raises(ValueError, match="invalid_reference_time"):
        normalize_reference_time("2026-12-16T12:00:00")


def test_build_capability_view_requires_complete_dependency_snapshot() -> None:
    profiles = _profiles()
    with pytest.raises(CapabilityViewError) as missing:
        build_capability_view(profiles, now=NOW)
    assert missing.value.code == "dependency_versions_missing"

    incomplete = _current()
    incomplete.pop("verifier")
    with pytest.raises(CapabilityViewError) as partial:
        build_capability_view(profiles, now=NOW, current_dependency_versions=incomplete)
    assert partial.value.code == "dependency_snapshot_incomplete"
    assert "verifier" in partial.value.detail

    current = _current()
    view = build_capability_view(profiles, now=NOW, current_dependency_versions=current)
    assert view["schema_version"] == CAPABILITY_VIEW_SCHEMA_VERSION
    assert view["ok"] is True
    assert view["registry_configured"] is True
    assert view["now"] == NOW
    assert view["errors"] == []
    assert view["dependency_versions_provided"] is True
    assert view["dependency_snapshot_complete"] is True
    assert view["dependency_snapshot_sha256"]
    assert view["evidence_trust"] == "self_declared"
    assert view["independent_verification_required"] is True
    assert view["counts_by_status"] == {"BLOCKED": 1, "EXPERIMENTAL": 2, "STALE": 1}
    assert "SUPPORTED" not in view["counts_by_status"]
    rows = view["capabilities"]
    assert rows == support_matrix(profiles, now=NOW, current_dependency_versions=current)
    assert all(row["supported"] is False for row in rows)
    assert all(row["derived_status"] != "SUPPORTED" for row in rows)
    rows_by_id = {row["capability_id"]: row for row in rows}
    complete_row = rows_by_id["elf-x86-64-self-declared"]
    assert complete_row["derived_status"] == "EXPERIMENTAL"
    assert complete_row["stored_status"] == "EXPERIMENTAL"
    assert "self_declared_evidence_only" in complete_row["reasons"]
    assert complete_row["capability_profile_sha256"] == capability_profile_sha256(profiles[0])
    assert complete_row["valid_until"] == "2027-03-16T00:00:00Z"
    assert complete_row["evidence_counts"] == {
        "positive": {"total": 1, "passed": 1},
        "negative": {"total": 1, "passed": 1},
        "attack": {"total": 1, "passed": 1},
    }
    assert rows_by_id["elf-x86-64-stale"]["derived_status"] == "STALE"
    assert rows_by_id["elf-x86-64-revoked"]["revoked_at"] == "2026-12-10T00:00:00Z"

    empty = build_capability_view([], now=NOW, current_dependency_versions=current)
    assert empty["ok"] is True
    assert empty["capabilities"] == []
    assert empty["counts_by_status"] == {}
    assert empty["now"] == NOW


def test_view_reflects_expiry_and_dependency_drift_without_supported_rows() -> None:
    profiles = _profiles()
    current = _current()
    expired = build_capability_view(profiles, now=AFTER_EXPIRY, current_dependency_versions=current)
    assert "SUPPORTED" not in expired["counts_by_status"]
    assert all(row["supported"] is False for row in expired["capabilities"])

    drifted = _current()
    drifted["guest_image"] = "f" * 64
    view = build_capability_view(profiles, now=NOW, current_dependency_versions=drifted)
    assert "SUPPORTED" not in view["counts_by_status"]
    assert all(row["supported"] is False for row in view["capabilities"])
    complete_row = next(
        row for row in view["capabilities"] if row["capability_id"] == "elf-x86-64-self-declared"
    )
    assert complete_row["derived_status"] == "STALE"
    assert "status_stale" in complete_row["reasons"]
    assert complete_row["profile_errors"]
    assert view["dependency_snapshot_sha256"]


def test_write_capability_view_is_atomic_and_deterministic(tmp_path: Path) -> None:
    view = build_capability_view(_profiles(), now=NOW, current_dependency_versions=_current())
    out = tmp_path / "nested" / "capability-view.json"
    written = write_capability_view(view, out)
    assert written == out
    first = out.read_bytes()
    write_capability_view(view, out)
    assert out.read_bytes() == first
    payload = json.loads(first)
    assert payload == view
    assert not list(out.parent.glob(".capability-view.json.*"))


def test_cli_writes_view_and_fails_closed(tmp_path: Path) -> None:
    registry = tmp_path / "registry"
    _write_registry(registry, _profiles())
    deps = _write_deps(tmp_path / "deps.json")
    out = tmp_path / "view.json"
    assert (
        main(
            [
                "--registry",
                str(registry),
                "--now",
                NOW,
                "--dependency-versions",
                str(deps),
                "--out",
                str(out),
            ]
        )
        == 0
    )
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == CAPABILITY_VIEW_SCHEMA_VERSION
    assert payload["counts_by_status"] == {
        "BLOCKED": 1,
        "EXPERIMENTAL": 2,
        "STALE": 1,
    }
    assert "SUPPORTED" not in payload["counts_by_status"]
    assert payload["evidence_trust"] == "self_declared"
    assert payload["independent_verification_required"] is True
    assert payload["dependency_snapshot_sha256"]

    with pytest.raises(SystemExit):
        main(["--registry", str(registry), "--now", NOW, "--out", str(out)])

    assert (
        main(
            [
                "--registry",
                str(registry),
                "--now",
                "bad",
                "--dependency-versions",
                str(deps),
                "--out",
                str(out),
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "--registry",
                str(tmp_path / "missing"),
                "--now",
                NOW,
                "--dependency-versions",
                str(deps),
                "--out",
                str(out),
            ]
        )
        == 1
    )

    non_object = tmp_path / "non-object.json"
    non_object.write_text("[1, 2]", encoding="utf-8")
    assert (
        main(
            [
                "--registry",
                str(registry),
                "--now",
                NOW,
                "--dependency-versions",
                str(non_object),
                "--out",
                str(out),
            ]
        )
        == 1
    )

    incomplete = _current()
    incomplete.pop("verifier")
    incomplete_path = _write_deps(tmp_path / "incomplete.json", incomplete)
    assert (
        main(
            [
                "--registry",
                str(registry),
                "--now",
                NOW,
                "--dependency-versions",
                str(incomplete_path),
                "--out",
                str(out),
            ]
        )
        == 1
    )

    tampered_dir = tmp_path / "tampered"
    tampered = _retag(
        _example("CapabilityProfileV1-self-declared-complete-example.json"),
        "elf-x86-64-tampered",
    )
    tampered["certification"]["derived_status"] = "SUPPORTED"
    _write_registry(tampered_dir, [tampered])
    assert (
        main(
            [
                "--registry",
                str(tampered_dir),
                "--now",
                NOW,
                "--dependency-versions",
                str(deps),
                "--out",
                str(out),
            ]
        )
        == 1
    )


def test_cli_dependency_versions_marks_changed_profile_invalid(tmp_path: Path) -> None:
    registry = tmp_path / "registry"
    _write_registry(
        registry,
        [
            _retag(
                _example("CapabilityProfileV1-self-declared-complete-example.json"),
                "elf-x86-64-self-declared",
            )
        ],
    )
    deps = _current()
    dependencies = _write_deps(tmp_path / "dependencies.json", deps)
    out = tmp_path / "view.json"
    args = [
        "--registry",
        str(registry),
        "--now",
        NOW,
        "--out",
        str(out),
        "--dependency-versions",
        str(dependencies),
    ]
    assert main(args) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["counts_by_status"] == {"EXPERIMENTAL": 1}
    assert "SUPPORTED" not in payload["counts_by_status"]
    assert payload["dependency_snapshot_sha256"]

    deps["guest_image"] = "f" * 64
    dependencies.write_text(json.dumps(deps), encoding="utf-8")
    assert main(args) == 1


def test_view_dependency_fields_cover_all_contract_keys() -> None:
    assert len(DEPENDENCY_KEYS) == 7
    assert set(_current()) == set(DEPENDENCY_KEYS)
