"""Tests for the bounded SMT formal-guard argument."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipeline.verify.formal_guard import prove_guard, prove_pseudo_plan

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = {
    entry["fixture_id"]: entry
    for entry in json.loads((ROOT / "fixtures" / "registry.json").read_text(encoding="utf-8"))[
        "fixtures"
    ]
}
FIXTURE_IDS = sorted(REGISTRY)

#: Registry evidence values that assert a completed repair, and therefore a
#: formal guard certificate. Analysis-only corpora (evidence "static_only": no
#: candidate, no repair declaration) legitimately have no repair certificate and
#: must not be required to prove one.
REPAIR_EVIDENCE_PREFIXES = ("signed", "guest_verified")


def _has_repair_evidence(entry: dict) -> bool:
    """Return true when the registry entry asserts a completed repair."""
    evidence = entry.get("evidence")
    return isinstance(evidence, str) and evidence.startswith(REPAIR_EVIDENCE_PREFIXES)


def _documents(fixture_id: str) -> tuple[dict, dict]:
    fixture = ROOT / "fixtures" / fixture_id
    contract = json.loads((fixture / "contract.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    return contract, manifest


def _certificate(fixture_id: str):
    contract, manifest = _documents(fixture_id)
    entry = REGISTRY[fixture_id]
    source = None
    roles = None
    if entry.get("primitives") == ["dsl_site_guard"]:
        template = json.loads(
            (ROOT / "fixtures" / fixture_id / "cases" / "template-guard.json").read_text(
                encoding="utf-8"
            )
        )
        source = template["guard_source"]
        roles = template["roles_used"]
    return prove_pseudo_plan(
        fixture_id=fixture_id,
        contract=contract,
        manifest=manifest,
        registry=entry,
        guard_source=source,
        roles_used=roles,
    )


@pytest.mark.parametrize("fixture_id", FIXTURE_IDS)
def test_all_registered_fixtures_have_a_formal_certificate(fixture_id: str) -> None:
    entry = REGISTRY[fixture_id]
    if not _has_repair_evidence(entry):
        # static_only / analysis-only corpora (e.g. the Juliet fixtures) carry no
        # candidate and no repair declaration, so no repair certificate is
        # claimed for them; requiring one here would be a false claim.
        pytest.skip(
            f"{fixture_id} is analysis-only (evidence={entry.get('evidence')!r}, "
            "no candidate/repair declaration): no formal repair certificate is claimed"
        )
    certificate = _certificate(fixture_id)
    assert certificate["status"] == "proved", certificate.get("reason")
    assert certificate["properties"]
    assert all(prop["status"] == "proved" for prop in certificate["properties"])
    assert certificate["certificate_sha256"]


def test_certificate_is_deterministic() -> None:
    first = _certificate("null-deref-01")
    second = _certificate("null-deref-01")
    assert first["certificate_sha256"] == second["certificate_sha256"]
    assert first["guard_source_sha256"] == second["guard_source_sha256"]


def test_scan_proof_uses_the_frozen_capacity() -> None:
    certificate = _certificate("heap-overflow-01")
    assert certificate["method"] == "z3-smt"
    assert certificate["capacity_bytes"] == 32
    assert certificate["cases_checked"] == 33
    ids = {prop["id"] for prop in certificate["properties"]}
    assert "accepted_implies_nul_within_capacity" in ids
    assert "rejected_implies_no_nul_within_capacity" in ids


def test_unrecognized_guard_shape_is_unsupported_never_proved() -> None:
    contract, manifest = _documents("over-read-01")
    certificate = prove_pseudo_plan(
        fixture_id="over-read-01",
        contract=contract,
        manifest=manifest,
        registry=REGISTRY["over-read-01"],
        guard_source="jmp .valid",
        roles_used=["destination"],
    )
    assert certificate["status"] == "unsupported"
    assert certificate["properties"] == []


def test_unknown_primitive_is_unsupported() -> None:
    contract, manifest = _documents("null-deref-01")
    certificate = prove_guard(
        plan={
            "defect_class": "null-pointer-dereference",
            "primitive": {"name": "imaginary"},
        },
        contract=contract,
        fixture_id="null-deref-01",
        manifest=manifest,
    )
    # prove_guard converts a formalisation failure into an unsupported certificate.
    assert certificate["status"] == "unsupported"
