"""Regression test for Charter PDF checker limitations wording (#275 follow-up)."""

from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "check_charter_pdf.py"
PDF = ROOT / "docs" / "charter" / "BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf"
SOURCE = ROOT / "docs" / "charter" / "BDRE_Charter_V2.0.1_source.md"


def test_checker_limitations_reflect_final_reviewed_publication() -> None:
    text = CHECKER.read_text(encoding="utf-8")
    # Stale statements contradicted by the final reviewed publication QA.
    assert "embeds CJK glyphs as Type 3 fonts" not in text
    assert "two page-60" not in text
    assert "detected glyph defects" not in text
    # Accurate limitations remain.
    assert "0 Type 3" in text
    assert "page-57" in text
    assert "cannot prove visual" in text
    assert "M1/owner publication acceptance" in text
    assert "governance approval, publication acceptance, or release authorization" in text
    assert "no PR was opened, approved or merged" not in text


def test_checker_cleanup_does_not_modify_frozen_publication_bytes() -> None:
    assert hashlib.sha256(PDF.read_bytes()).hexdigest() == (
        "b358d38a3e320548b1bd5aa7980243afba7d245be304a985970e4b93a9ff0f73"
    )
    assert hashlib.sha256(SOURCE.read_bytes()).hexdigest() == (
        "bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67"
    )
