"""Provenance/checksum test for the verbatim V2 D1-D12 original packet artifacts.

Docs-only artifact test: verifies exact source hashes, verbatim-copy provenance,
PENDING status and links to blank round-w templates. It makes no decisions.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS = REPO_ROOT / "docs" / "evolve"

PACKET = DOCS / "V2_D1_D12_ORIGINAL_DECISION_PACKET.md"
REQUEST = DOCS / "V2_D1_D12_ORIGINAL_M1_DECISION_REQUEST.md"
PROVENANCE = DOCS / "V2_D1_D12_PROVENANCE.md"

PACKET_SHA256 = "ffb062979a3010379fb391ed3b0eca77d99c93c15ed7d1dfd66cf9d4ddc25d38"
REQUEST_SHA256 = "f81a42bdfe0ea484d361a11120af95bfce5df91587a1b5e72936c3fd1c8aabbd"
M1_RECORD_SHA256 = "56fbbe146048bd9f5498bd9b8b975c3cf55b8000810b98646262fae89b39a436"
TEMPLATES_SHA256 = "e9e3d71f9dd463c57e36ea44ca334624dbbbae1110815b987c94a6be8ce01829"
OWNER_REQUEST_SHA256 = "6c43f4ac680067283b284d30925e5725a73afaf949e9b341c28d9cb8f6ce06bc"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_original_artifacts_are_present_and_hash_identical_to_sources() -> None:
    assert PACKET.is_file() and REQUEST.is_file() and PROVENANCE.is_file()
    assert _sha256(PACKET) == PACKET_SHA256
    assert _sha256(REQUEST) == REQUEST_SHA256
    assert PACKET.read_text(encoding="utf-8").strip()
    assert REQUEST.read_text(encoding="utf-8").strip()


def test_original_packet_contains_all_d1_to_d12_items_without_becoming_a_decision() -> None:
    packet = PACKET.read_text(encoding="utf-8")
    for index in range(1, 13):
        assert f"## D{index} " in packet, f"D{index} section missing"
    request = REQUEST.read_text(encoding="utf-8")
    assert "D1" in request and "D12" in request
    assert "PENDING" in packet and "PENDING" in request


def test_provenance_records_sources_m1_record_templates_and_pending_status() -> None:
    provenance = PROVENANCE.read_text(encoding="utf-8")
    for expected in (
        "round-2026-12-26-r/B1_D1_D12_ADR_DECISION_PACKET.md",
        "round-2026-12-26-s/M1_DECISION_REQUEST.md",
        PACKET_SHA256,
        REQUEST_SHA256,
        "round-2026-12-27-a/M1_Round13_DECISION_RECORD.md",
        M1_RECORD_SHA256,
        "round-2026-12-26-w/D1_D12_DECISION_RECORD_TEMPLATES.md",
        TEMPLATES_SHA256,
        "OWNER_EVIDENCE_AND_AUTHORIZATION_REQUEST.md",
        OWNER_REQUEST_SHA256,
        "PENDING",
        "byte-for-byte",
        "No paraphrase",
        "No new decisions",
    ):
        assert expected in provenance, f"missing provenance element: {expected}"
    assert "verifies" in provenance or "verification" in provenance.lower()
