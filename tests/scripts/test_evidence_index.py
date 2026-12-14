"""Tests for the machine-checked B-line/S1/S2/S3 evidence ledger (plan/35)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from scripts.check_evidence_index import (
    check_evidence_index,
    validate_index,
    validate_sha256sums_file,
)

ROOT = Path(__file__).resolve().parents[2]
INDEX_PATH = ROOT / "benchmark" / "b-line" / "summary" / "evidence-index.json"


def _index() -> dict:
    return json.loads(INDEX_PATH.read_text(encoding="utf-8"))


def test_current_evidence_index_and_checksums_are_consistent() -> None:
    errors, report = check_evidence_index(ROOT)
    assert errors == []
    assert report["manifest"]["counts"] == {
        "total": 44,
        "supported": 19,
        "unsupported": 25,
    }
    assert report["manifest"]["distinct_binaries"] == {"total": 43, "supported": 18}
    assert report["gate"] == {"run_cases": 17, "verified_cases": 17}
    assert report["compliance"] == {
        "covered_case_count": 8,
        "behaviour_only_case_count": 11,
        "active_compliance_files": 20,
    }


def test_manifest_count_tamper_is_detected() -> None:
    bad = copy.deepcopy(_index())
    bad["manifest"]["counts"]["supported"] = 20
    errors, _ = validate_index(bad, ROOT)
    assert any("manifest: counts" in error for error in errors)


def test_wrong_canonical_gate_is_detected() -> None:
    bad = copy.deepcopy(_index())
    bad["gate"]["canonical_path"] = "benchmark/b-line/summary/2026-12-13-universality"
    errors, _ = validate_index(bad, ROOT)
    assert any("gate: canonical_path" in error for error in errors)
    assert any("historical and canonical paths must differ" in error for error in errors)


def test_unlisted_active_evidence_dir_is_detected() -> None:
    bad = copy.deepcopy(_index())
    bad["active_evidence_dirs"] = bad["active_evidence_dirs"][:-1]
    errors, _ = validate_index(bad, ROOT)
    assert any("active_evidence_dirs" in error for error in errors)


def test_compliance_coverage_tamper_is_detected() -> None:
    bad = copy.deepcopy(_index())
    bad["compliance"]["covered_cases"] = bad["compliance"]["covered_cases"][:-1]
    errors, _ = validate_index(bad, ROOT)
    assert any("compliance: covered_cases" in error for error in errors)


def test_checksum_mismatch_is_detected(tmp_path: Path) -> None:
    target = tmp_path / "sample.json"
    target.write_text("{}\n", encoding="utf-8")
    sums = tmp_path / "SHA256SUMS"
    wrong = "0" * 64
    sums.write_text(f"{wrong}  sample.json\n", encoding="utf-8")
    errors = validate_sha256sums_file(sums, complete=True)
    assert any("sha256 mismatch" in error for error in errors)

    right = hashlib.sha256(target.read_bytes()).hexdigest()
    sums.write_text(f"{right}  sample.json\n", encoding="utf-8")
    assert validate_sha256sums_file(sums, complete=True) == []
