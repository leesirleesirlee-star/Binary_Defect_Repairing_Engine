"""Tests for the read-only GUI capability registry view (P1-1, issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.capabilities import CAPABILITY_VIEW_ENV, capability_listing
from app.main import app
from pipeline.analyze.capability_support import support_matrix
from schemas.capability_semantics import capability_profile_sha256

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"
NOW = "2026-12-16T12:00:00Z"


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _complete() -> dict:
    return _example("CapabilityProfileV1-self-declared-complete-example.json")


def _current() -> dict:
    return copy.deepcopy(_complete()["certification"]["dependency_versions"])


def _retag(profile: dict, capability_id: str) -> dict:
    cloned = copy.deepcopy(profile)
    cloned["capability_id"] = capability_id
    cloned["declaration"]["capability_id"] = capability_id
    cloned["evidence"]["capability_id"] = capability_id
    return cloned


def _view(now: str = NOW) -> dict:
    current = _current()
    complete = _retag(
        _example("CapabilityProfileV1-self-declared-complete-example.json"),
        "elf-x86-64-self-declared",
    )
    experimental = _retag(
        _example("CapabilityProfileV1-experimental-example.json"), "elf-x86-64-experimental"
    )
    stale = _retag(_example("CapabilityProfileV1-stale-example.json"), "elf-x86-64-stale")
    revoked = _retag(_example("CapabilityProfileV1-revoked-example.json"), "elf-x86-64-revoked")
    rows = support_matrix(
        [complete, experimental, stale, revoked],
        now=now,
        current_dependency_versions=current,
    )
    counts: dict[str, int] = {}
    for row in rows:
        status = row["derived_status"]
        counts[status] = counts.get(status, 0) + 1
    return {
        "schema_version": "CapabilityListViewV1",
        "ok": True,
        "registry_configured": True,
        "now": now,
        "dependency_versions_provided": True,
        "dependency_snapshot_complete": True,
        "dependency_snapshot_sha256": rows[0]["dependency_snapshot_sha256"],
        "evidence_trust": "self_declared",
        "independent_verification_required": True,
        "capabilities": rows,
        "counts_by_status": dict(sorted(counts.items())),
        "errors": [],
    }


def _write_view(path: Path, now: str = NOW) -> dict:
    view = _view(now)
    path.write_text(json.dumps(view), encoding="utf-8")
    return view


def test_missing_view_is_an_empty_unconfigured_view(tmp_path: Path) -> None:
    listing = capability_listing(tmp_path / "missing.json")
    assert listing["ok"] is True
    assert listing["registry_configured"] is False
    assert listing["now"] is None
    assert listing["dependency_versions_provided"] is False
    assert listing["dependency_snapshot_complete"] is False
    assert listing["dependency_snapshot_sha256"] is None
    assert listing["evidence_trust"] == "self_declared"
    assert listing["independent_verification_required"] is True
    assert listing["capabilities"] == []
    assert listing["counts_by_status"] == {}
    assert listing["errors"] == []


def test_view_listing_displays_evidence_expiry_and_revocation_without_supported(
    tmp_path: Path,
) -> None:
    view_path = tmp_path / "view.json"
    view = _write_view(view_path)
    listing = capability_listing(view_path)
    assert listing == view
    assert listing["counts_by_status"] == {
        "BLOCKED": 1,
        "EXPERIMENTAL": 2,
        "STALE": 1,
    }
    assert "SUPPORTED" not in listing["counts_by_status"]
    assert listing["evidence_trust"] == "self_declared"
    assert listing["independent_verification_required"] is True
    assert listing["dependency_versions_provided"] is True
    assert listing["dependency_snapshot_complete"] is True
    assert listing["dependency_snapshot_sha256"]
    rows = {row["capability_id"]: row for row in listing["capabilities"]}
    assert set(rows) == {
        "elf-x86-64-self-declared",
        "elf-x86-64-experimental",
        "elf-x86-64-stale",
        "elf-x86-64-revoked",
    }

    complete_row = rows["elf-x86-64-self-declared"]
    assert complete_row["derived_status"] == "EXPERIMENTAL"
    assert complete_row["stored_status"] == "EXPERIMENTAL"
    assert complete_row["supported"] is False
    assert "self_declared_evidence_only" in complete_row["reasons"]
    assert complete_row["valid_until"] == "2027-03-16T00:00:00Z"
    assert complete_row["revoked_at"] is None
    assert complete_row["certification_version"] == 1
    assert complete_row["evidence_counts"] == {
        "positive": {"total": 1, "passed": 1},
        "negative": {"total": 1, "passed": 1},
        "attack": {"total": 1, "passed": 1},
    }
    assert complete_row["evidence_ref_kinds"] == [
        "behaviour_proof",
        "compliance_proof",
        "run_record",
    ]
    assert complete_row["known_limitations"]
    assert complete_row["capability_profile_sha256"] == capability_profile_sha256(
        _retag(
            _example("CapabilityProfileV1-self-declared-complete-example.json"),
            "elf-x86-64-self-declared",
        )
    )

    assert rows["elf-x86-64-experimental"]["derived_status"] == "EXPERIMENTAL"
    assert rows["elf-x86-64-experimental"]["supported"] is False
    stale_row = rows["elf-x86-64-stale"]
    assert stale_row["derived_status"] == "STALE"
    assert stale_row["supported"] is False
    assert stale_row["valid_until"] == "2026-01-01T00:00:00Z"
    revoked_row = rows["elf-x86-64-revoked"]
    assert revoked_row["derived_status"] == "BLOCKED"
    assert revoked_row["supported"] is False
    assert revoked_row["revoked_at"] == "2026-12-10T00:00:00Z"


def test_malformed_and_invalid_views_fail_closed_without_rows(tmp_path: Path) -> None:
    malformed = tmp_path / "malformed.json"
    malformed.write_text("{not-json", encoding="utf-8")
    listing = capability_listing(malformed)
    assert listing["ok"] is False
    assert listing["registry_configured"] is True
    assert listing["capabilities"] == []
    assert listing["counts_by_status"] == {}
    assert listing["errors"] == [{"code": "unreadable_capability_view"}]

    invalid = tmp_path / "invalid.json"
    invalid.write_text(json.dumps({"schema_version": "Wrong"}), encoding="utf-8")
    listing = capability_listing(invalid)
    assert listing["ok"] is False
    assert listing["capabilities"] == []
    assert listing["errors"][0]["code"] == "invalid_capability_view"
    assert "schema_version_mismatch" in listing["errors"][0]["errors"]

    not_object = tmp_path / "list.json"
    not_object.write_text("[]", encoding="utf-8")
    assert capability_listing(not_object)["errors"][0]["errors"] == ["view_not_object"]


def test_views_claiming_supported_or_missing_lifecycle_metadata_are_rejected(
    tmp_path: Path,
) -> None:
    view = _view()
    forged = copy.deepcopy(view)
    row = forged["capabilities"][0]
    row["derived_status"] = "SUPPORTED"
    row["stored_status"] = "SUPPORTED"
    row["supported"] = True
    counts = copy.deepcopy(forged["counts_by_status"])
    counts["EXPERIMENTAL"] -= 1
    if counts["EXPERIMENTAL"] == 0:
        counts.pop("EXPERIMENTAL")
    counts["SUPPORTED"] = counts.get("SUPPORTED", 0) + 1
    forged["counts_by_status"] = dict(sorted(counts.items()))
    forged_path = tmp_path / "forged.json"
    forged_path.write_text(json.dumps(forged), encoding="utf-8")
    listing = capability_listing(forged_path)
    assert listing["ok"] is False
    assert listing["capabilities"] == []
    errors = listing["errors"][0]["errors"]
    assert "supported_claim_without_independent_verification" in errors
    assert "supported_status_without_independent_verification" in errors

    for mutate, expected in (
        (lambda v: v.pop("dependency_snapshot_sha256"), "dependency_snapshot_sha256_invalid"),
        (
            lambda v: v.__setitem__("dependency_versions_provided", False),
            "dependency_versions_provided_required",
        ),
        (
            lambda v: v.__setitem__("dependency_snapshot_complete", False),
            "dependency_snapshot_complete_required",
        ),
        (
            lambda v: v.__setitem__("evidence_trust", "independently_verified"),
            "evidence_trust_not_self_declared",
        ),
        (
            lambda v: v.__setitem__("independent_verification_required", False),
            "independent_verification_required_missing",
        ),
        (
            lambda v: v["counts_by_status"].__setitem__("STALE", 99),
            "counts_by_status_mismatch",
        ),
        (lambda v: v.__setitem__("now", None), "now_required"),
    ):
        broken = copy.deepcopy(view)
        mutate(broken)
        path = tmp_path / f"broken-{abs(hash(expected))}.json"
        path.write_text(json.dumps(broken), encoding="utf-8")
        listing = capability_listing(path)
        assert listing["ok"] is False
        assert listing["capabilities"] == []
        assert expected in listing["errors"][0]["errors"]


@pytest.fixture()
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


def test_capabilities_route_renders_persisted_view(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    view_path = tmp_path / "view.json"
    view = _write_view(view_path)
    monkeypatch.setenv(CAPABILITY_VIEW_ENV, str(view_path))
    response = client.get("/api/capabilities")
    assert response.status_code == 200
    payload = response.json()
    assert payload == view
    assert payload["counts_by_status"] == {
        "BLOCKED": 1,
        "EXPERIMENTAL": 2,
        "STALE": 1,
    }
    assert "SUPPORTED" not in payload["counts_by_status"]

    monkeypatch.setenv(CAPABILITY_VIEW_ENV, str(tmp_path / "missing.json"))
    unconfigured = client.get("/api/capabilities")
    assert unconfigured.status_code == 200
    assert unconfigured.json()["registry_configured"] is False
    assert unconfigured.json()["capabilities"] == []


def test_capabilities_route_requires_session() -> None:
    with TestClient(app) as fresh:
        response = fresh.get("/api/capabilities")
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "session_required"
