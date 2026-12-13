"""Tests for the offline benchmark harness."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from scripts.run_benchmark import _classify_reject, inspect_fixture, main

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
    registry_ids = {
        row["fixture_id"]
        for row in json.loads((FIXTURES / "registry.json").read_text(encoding="utf-8"))["fixtures"]
    }
    assert summary["fixtures"] == len(registry_ids)
    assert summary["formal_proved"] == 7
    assert summary["localisation_captured"] == 5
    assert summary["localisation_exact"] == 4
    assert summary["localisation_use_site_documented"] == 1
    assert summary["verdicts_scored"] == 0
    assert summary["total"] == len(registry_ids)
    assert summary["repair_rate"] == 0.0
    assert summary["unsupported_rate"] == 0.0
    assert summary["unmeasured_rate"] == 1.0
    assert summary["certification_rate"] is None
    assert summary["cost_per_case"]["measured"] == 0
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


def test_classify_reject_reason() -> None:
    assert _classify_reject({"V4-static-certificate": "fail"}) == "certificate"
    assert _classify_reject({"V2-valid-behaviour": "fail"}) == "cases"
    assert _classify_reject({"V3-invalid-response": "fail"}) == "cases"
    assert _classify_reject({"V0-identity": "fail"}) == "criteria:V0-identity"
    assert _classify_reject({"V0-identity": "pass"}) is None


def test_cost_and_hashes_are_read(tmp_path: Path) -> None:
    fixture = tmp_path / "null-deref-01"
    shutil.copytree(FIXTURES / "null-deref-01", fixture)
    (fixture / "cost.json").write_text(
        '{"llm_tokens": 9500, "guest_seconds": 12.5, "rounds": 1}', encoding="utf-8"
    )
    row = inspect_fixture(fixture, CRASHES)
    assert row["cost"]["measured"] is True
    assert row["cost"]["llm_tokens"] == 9500
    assert row["cost"]["rounds"] == 1
    assert set(row["hashes"]) == {
        "contract.json",
        "fixture-manifest.json",
        "vuln.elf",
        "cases/cases.json",
    }
    assert all(len(value) == 64 for value in row["hashes"].values())
