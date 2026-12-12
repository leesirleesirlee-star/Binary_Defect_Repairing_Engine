"""Tests for the case-only oracle prototype (#102)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from pipeline.verify.case_oracle import (
    CaseOracleError,
    verify_cases_only,
)

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs" / "plan" / "evidence" / "auto-live-v5-2026-12-12"


def _documents():
    cases = json.loads(
        (ROOT / "fixtures" / "null-deref-01" / "cases" / "cases.json").read_text(encoding="utf-8")
    )
    original = json.loads((EVIDENCE / "guest" / "original.json").read_text(encoding="utf-8"))
    candidate = json.loads((EVIDENCE / "guest" / "candidate.json").read_text(encoding="utf-8"))
    return cases, original, candidate


def _case(observations, case_id):
    return next(case for case in observations["cases"] if case["id"] == case_id)


def test_correct_candidate_is_verified_by_cases_only() -> None:
    cases, original, candidate = _documents()
    result = verify_cases_only(cases, original, candidate)
    assert result["verdict"] == "verified"
    assert result["criteria_source"] == "cases-only"
    assert result["coverage"]["all_covered"] is True
    assert all(case["status"] == "pass" for case in result["cases"])


def test_deterministic_result_hash() -> None:
    cases, original, candidate = _documents()
    first = verify_cases_only(cases, original, candidate)
    second = verify_cases_only(cases, original, candidate)
    assert first["result_sha256"] == second["result_sha256"]


def test_tampered_candidate_stdout_is_rejected() -> None:
    cases, original, candidate = _documents()
    candidate = copy.deepcopy(candidate)
    _case(candidate, "valid-1")["stdout_b64"] = "WFlaCg=="  # XYZ\n
    result = verify_cases_only(cases, original, candidate)
    assert result["verdict"] == "rejected"
    row = next(case for case in result["cases"] if case["id"] == "valid-1")
    assert row["status"] == "fail"


def test_candidate_crash_on_invalid_case_is_rejected() -> None:
    cases, original, candidate = _documents()
    candidate = copy.deepcopy(candidate)
    invalid = _case(candidate, "invalid-32")
    invalid["exit_code"] = None
    invalid["signal"] = "SIGSEGV"
    result = verify_cases_only(cases, original, candidate)
    assert result["verdict"] == "rejected"
    row = next(case for case in result["cases"] if case["id"] == "invalid-32")
    assert any("crashed" in problem for problem in row["checks"][2]["problems"])


def test_missing_candidate_observation_is_unverified() -> None:
    cases, original, candidate = _documents()
    candidate = copy.deepcopy(candidate)
    candidate["cases"] = [case for case in candidate["cases"] if case["id"] != "valid-0"]
    result = verify_cases_only(cases, original, candidate)
    assert result["verdict"] == "unverified"
    assert any("missing" in problem for problem in result["problems"])


def test_tampered_original_observation_is_unverified() -> None:
    cases, original, candidate = _documents()
    original = copy.deepcopy(original)
    _case(original, "valid-1")["exit_code"] = 7
    result = verify_cases_only(cases, original, candidate)
    assert result["verdict"] == "unverified"
    assert any("original" in problem for problem in result["problems"])


def test_argv_mismatch_is_unverified() -> None:
    cases, original, candidate = _documents()
    candidate = copy.deepcopy(candidate)
    _case(candidate, "valid-1")["argv_sha256"] = "0" * 64
    result = verify_cases_only(cases, original, candidate)
    assert result["verdict"] == "unverified"


def test_duplicate_case_id_is_rejected_by_the_parser() -> None:
    cases, original, candidate = _documents()
    cases = copy.deepcopy(cases)
    cases["cases"].append(copy.deepcopy(cases["cases"][0]))
    with pytest.raises(CaseOracleError):
        verify_cases_only(cases, original, candidate)


def test_case_without_expected_candidate_is_rejected_by_the_parser() -> None:
    cases, original, candidate = _documents()
    cases = copy.deepcopy(cases)
    del cases["cases"][0]["expected_candidate"]
    with pytest.raises(CaseOracleError):
        verify_cases_only(cases, original, candidate)
