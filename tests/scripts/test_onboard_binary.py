"""Tests for the onboarding adapter (analysis-only)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.onboard_binary import OnboardError, inspect_elf

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "null-deref-01"
CRASH = ROOT / "docs" / "plan" / "evidence" / "auto-localise-2026-12-12" / "null-deref-01.json"


def test_fixture_is_ready_and_has_a_cave_and_calls() -> None:
    crash = json.loads(CRASH.read_text(encoding="utf-8"))
    result = inspect_elf((FIXTURE / "vuln.elf").read_bytes(), crash)
    assert result["status"] == "ready"
    assert result["elf"]["type"] == "ET_EXEC"
    assert result["cave_candidates"]
    assert result["cave_candidates"][0]["size_bytes"] >= 64
    assert result["calls"]
    assert result["localisation"]["localized"] is True
    assert result["localisation"]["primary_call_site"] == "0x401432"
    assert result["draft"]["defect_site"] == "0x401432"
    assert result["draft"]["reserved_range"]


def test_without_crash_still_reports_calls_and_cave() -> None:
    result = inspect_elf((FIXTURE / "vuln.elf").read_bytes())
    assert result["status"] == "ready"
    assert result["localisation"] is None
    assert result["calls"]


def test_non_elf_is_rejected() -> None:
    with pytest.raises(OnboardError):
        inspect_elf(b"not an elf")


def test_truncated_elf_is_rejected() -> None:
    with pytest.raises(OnboardError):
        inspect_elf(b"\x7fELF" + b"\x00" * 20)


def test_pie_type_is_rejected() -> None:
    data = bytearray((FIXTURE / "vuln.elf").read_bytes())
    data[16:18] = (3).to_bytes(2, "little")  # e_type = ET_DYN
    with pytest.raises(OnboardError):
        inspect_elf(bytes(data))
