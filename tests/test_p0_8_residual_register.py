"""Tests for the P0-8 residual register and its validator."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "validate_p0_8_residual_register.py"
REGISTER = ROOT / "docs" / "acceptance" / "p0-8-residual-register.json"
MARKDOWN = ROOT / "docs" / "acceptance" / "p0-8-residual-register.md"


def run_validator(root: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), "--json", *extra],
        capture_output=True,
        text=True,
        check=False,
    )


def write_register(tmp_path: Path, data: dict) -> Path:
    target = tmp_path / "docs" / "acceptance"
    target.mkdir(parents=True, exist_ok=True)
    (target / "p0-8-residual-register.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    shutil.copy2(MARKDOWN, target / "p0-8-residual-register.md")
    return tmp_path


def base_data() -> dict:
    return json.loads(REGISTER.read_text(encoding="utf-8"))


def find_case(data: dict, case_id: str) -> dict:
    return next(case for case in data["cases"] if case["case_id"] == case_id)


def test_committed_register_passes() -> None:
    result = run_validator(ROOT, "--check-markdown")
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["ok"] is True
    assert report["cases"] == 36
    assert report["derived_counts"] == {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}
    assert report["errors"] == []


def test_register_has_all_36_unique_ids_and_nonempty_acceptance_fields() -> None:
    data = base_data()
    assert len(data["cases"]) == 36
    assert len({case["case_id"] for case in data["cases"]}) == 36
    for case in data["cases"]:
        for field in (
            "requirement", "owner_module", "blocking_dependency", "unlock_condition",
            "next_test", "acceptance_predicate", "side_effect_counter",
        ):
            assert str(case[field]).strip(), (case["case_id"], field)
        if case["result_status"] != "PASS":
            assert case["next_test"].strip()
            assert case["acceptance_predicate"].strip()


def mutate(tmp_path: Path, fn) -> dict:
    data = base_data()
    fn(data)
    return data


@pytest.mark.parametrize(
    "name, mutation",
    [
        ("missing_case", lambda d: d["cases"].pop()),
        ("duplicate_case", lambda d: d["cases"].append(copy.deepcopy(d["cases"][0]))),
        ("wrong_denominator", lambda d: d.__setitem__("frozen_denominator", 35)),
        ("wrong_counts", lambda d: d["counts"].__setitem__("PASS", 19)),
        (
            "nonpass_marked_pass",
            lambda d: find_case(d, "ART-04").__setitem__("result_status", "PASS"),
        ),
        ("pass_wrong_run", lambda d: d["cases"][0].__setitem__("run_id", "RUN_PR414_20261220")),
        (
            "pass_wrong_commit",
            lambda d: find_case(d, "ADM-01")["source_commit"].__setitem__("main_sha", "0" * 40),
        ),
        ("missing_owner", lambda d: find_case(d, "ART-04").__setitem__("owner_module", "")),
        ("missing_unlock", lambda d: find_case(d, "ART-04").__setitem__("unlock_condition", "")),
        ("missing_next_test", lambda d: find_case(d, "ART-04").__setitem__("next_test", "")),
        (
            "missing_predicate",
            lambda d: find_case(d, "ART-04").__setitem__("acceptance_predicate", ""),
        ),
        (
            "pass_missing_evidence",
            lambda d: find_case(d, "ADM-01").__setitem__("evidence_refs", []),
        ),
        (
            "bad_evidence_sha",
            lambda d: find_case(d, "ART-04")["evidence_refs"][0].__setitem__("sha256", "bad"),
        ),
        (
            "absolute_evidence_path",
            lambda d: find_case(d, "ART-04")["evidence_refs"][0].__setitem__(
                "path", "/etc/passwd"
            ),
        ),
        (
            "dotdot_evidence_path",
            lambda d: find_case(d, "ART-04")["evidence_refs"][0].__setitem__(
                "path", "../secret"
            ),
        ),
        ("matrix_sha_changed", lambda d: d.__setitem__("matrix_sha256", "0" * 64)),
        ("records_sha_changed", lambda d: d.__setitem__("records_sha256", "0" * 64)),
        ("unknown_status", lambda d: d["cases"][3].__setitem__("result_status", "ACCEPTED")),
    ],
)
def test_invalid_register_fails_closed(tmp_path: Path, name: str, mutation) -> None:
    data = mutate(tmp_path, mutation)
    root = write_register(tmp_path / name, data)
    result = run_validator(root)
    assert result.returncode != 0, name
    report = json.loads(result.stdout)
    assert report["ok"] is False
    assert report["errors"]


def test_markdown_drift_fails(tmp_path: Path) -> None:
    root = write_register(tmp_path, base_data())
    md = root / "docs" / "acceptance" / "p0-8-residual-register.md"
    text = md.read_text(encoding="utf-8").replace("| GUI-02 |", "| GUI-XX |")
    md.write_text(text, encoding="utf-8")
    result = run_validator(root, "--check-markdown")
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert "markdown_missing_case:GUI-02" in report["errors"]


def test_evidence_root_missing_or_mismatch_fails(tmp_path: Path) -> None:
    root = write_register(tmp_path / "repo", base_data())
    empty_evidence = tmp_path / "empty-evidence"
    empty_evidence.mkdir()
    result = run_validator(root, "--evidence-root", str(empty_evidence))
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert any(error.startswith("evidence_file_missing:") for error in report["errors"])

    data = base_data()
    target = "raw/p0_8_execution/main_p0_8_tests_output.txt"
    evidence = tmp_path / "evidence"
    (evidence / "raw" / "p0_8_execution").mkdir(parents=True)
    (evidence / target).write_text("wrong bytes", encoding="utf-8")
    for case in data["cases"]:
        if case["case_id"] == "ADM-01":
            for ref in case["evidence_refs"]:
                if ref["path"] == target:
                    ref["sha256"] = "0" * 64
                    break
    root2 = write_register(tmp_path / "repo2", data)
    result2 = run_validator(root2, "--evidence-root", str(evidence))
    assert result2.returncode != 0
    report2 = json.loads(result2.stdout)
    assert any(error.startswith("evidence_sha_mismatch:") for error in report2["errors"])
