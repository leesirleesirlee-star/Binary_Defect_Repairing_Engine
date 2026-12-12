"""Tests for the offline benchmark harness."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from scripts.run_benchmark import inspect_fixture, main

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
CRASHES = ROOT / "docs" / "plan" / "evidence" / "auto-localise-2026-12-12"
EVIDENCE = ROOT / "docs" / "plan" / "evidence" / "auto-template-v5-2026-12-12"


def test_repo_corpus_is_analysed(tmp_path: Path) -> None:
    out = tmp_path / "bench.json"
    code = main(["--root", str(FIXTURES), "--crash-dir", str(CRASHES), "--out", str(out)])
    assert code == 0
    snapshot = json.loads(out.read_text(encoding="utf-8"))
    summary = snapshot["summary"]
    assert summary["fixtures"] == 7
    assert summary["formal_proved"] == 7
    assert summary["localisation_captured"] == 5
    assert summary["localisation_exact"] == 4
    assert summary["localisation_use_site_documented"] == 1
    assert summary["verdicts_scored"] == 0
    assert snapshot["invalid"] == []


def test_fixture_with_guest_evidence_is_scored(tmp_path: Path) -> None:
    fixture = tmp_path / "null-deref-01"
    shutil.copytree(FIXTURES / "null-deref-01", fixture)
    shutil.copytree(EVIDENCE / "guest", fixture / "guest")
    shutil.copy(EVIDENCE / "edit-manifest.json", fixture / "edit-manifest.json")
    shutil.copy(EVIDENCE / "candidate.elf", fixture / "candidate.elf")
    row = inspect_fixture(fixture, CRASHES)
    assert row["formal"]["status"] == "proved"
    assert row["verdict"]["scored"] is True
    assert row["verdict"]["verdict"] == "verified_against_stated_criteria"
    assert row["verdict"]["criteria"]["V0-identity"] == "pass"


def test_broken_entry_is_reported_not_crashing(tmp_path: Path) -> None:
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "contract.json").write_text("{}", encoding="utf-8")
    out = tmp_path / "out.json"
    code = main(["--root", str(tmp_path), "--out", str(out)])
    assert code == 2  # no analysable fixtures
    snapshot = json.loads(out.read_text(encoding="utf-8"))
    assert snapshot["invalid"][0]["fixture_id"] == "broken"
    assert "missing" in snapshot["invalid"][0]["error"]
