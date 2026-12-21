"""Tests for the frozen P0-8 residual register validator (Wave 6C-4)."""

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
FIXTURE = ROOT / "tests" / "fixtures" / "p0_8_execution_records_v1.json"
RECORDS_REL = (
    "docs/evidence/p0-09-1-wave5a/raw/p0_8_execution/p0_8_execution_records_v1.json"
)


def run_validator(root: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), "--json", *extra],
        capture_output=True,
        text=True,
        check=False,
    )


def base_data() -> dict:
    return json.loads(REGISTER.read_text(encoding="utf-8"))


def find_case(data: dict, case_id: str) -> dict:
    return next(case for case in data["cases"] if case["case_id"] == case_id)


def write_root(
    tmp_path: Path,
    name: str,
    *,
    data: dict | None = None,
    include_records: bool = True,
    md_text: str | None = None,
) -> Path:
    root = tmp_path / name
    acceptance = root / "docs" / "acceptance"
    acceptance.mkdir(parents=True, exist_ok=True)
    (acceptance / "p0-8-residual-register.json").write_text(
        json.dumps(data if data is not None else base_data(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (acceptance / "p0-8-residual-register.md").write_text(
        md_text if md_text is not None else MARKDOWN.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    if include_records:
        records = root / RECORDS_REL
        records.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(FIXTURE, records)
    return root


def write_evidence_root(tmp_path: Path, name: str, *, include_records: bool = True) -> Path:
    pkg = tmp_path / name
    pkg.mkdir(parents=True, exist_ok=True)
    if include_records:
        records = pkg / "raw" / "p0_8_execution" / "p0_8_execution_records_v1.json"
        records.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(FIXTURE, records)
    return pkg


def test_committed_register_passes_with_source_records(tmp_path: Path) -> None:
    root = write_root(tmp_path, "ok")
    result = run_validator(root, "--check-markdown")
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["ok"] is True
    assert report["cases"] == 36
    assert report["derived_counts"] == {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}
    assert report["source_records_checked"] is True
    assert report["source_case_matches"] == 36
    assert report["errors"] == []


def test_register_has_all_36_unique_ids_and_required_fields() -> None:
    data = base_data()
    assert len(data["cases"]) == 36
    assert len({case["case_id"] for case in data["cases"]}) == 36
    for case in data["cases"]:
        for field in (
            "requirement", "owner_module", "blocking_dependency", "unlock_condition",
            "next_test", "acceptance_predicate", "side_effect_counter",
        ):
            assert str(case[field]).strip(), (case["case_id"], field)


def test_missing_source_records_fails_closed(tmp_path: Path) -> None:
    root = write_root(tmp_path, "missing", include_records=False)
    result = run_validator(root)
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert report["ok"] is False
    assert any(error.startswith("source_records_missing_or_unsafe:") for error in report["errors"])


def test_source_records_sha_modified_fails(tmp_path: Path) -> None:
    root = write_root(tmp_path, "sha")
    records = root / RECORDS_REL
    records.write_text(records.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    result = run_validator(root)
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert "source_records_sha_mismatch" in report["errors"]


def test_source_records_content_replaced_with_unchanged_register_fails(tmp_path: Path) -> None:
    root = write_root(tmp_path, "replaced")
    records = root / RECORDS_REL
    source = json.loads(records.read_text(encoding="utf-8"))
    source["records"][0]["result_status"] = "PARTIAL"
    records.write_text(json.dumps(source, indent=2) + "\n", encoding="utf-8")
    result = run_validator(root)
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert "source_records_sha_mismatch" in report["errors"]


def test_source_records_ref_unsafe_path_fails(tmp_path: Path) -> None:
    data = base_data()
    data["records_ref"] = "../outside.json"
    root = write_root(tmp_path, "badref", data=data, include_records=False)
    result = run_validator(root)
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert "unexpected_records_ref" in report["errors"]


def test_source_records_target_symlink_fails(tmp_path: Path) -> None:
    root = write_root(tmp_path, "symsource", include_records=False)
    external = tmp_path / "external-records.json"
    shutil.copy2(FIXTURE, external)
    target = root / RECORDS_REL
    target.parent.mkdir(parents=True, exist_ok=True)
    target.symlink_to(external)
    result = run_validator(root)
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert any("target_symlink" in error for error in report["errors"])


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
        ("pass_wrong_run", lambda d: find_case(d, "ADM-01").__setitem__("run_id", "RUN_PR414")),
        (
            "pass_wrong_commit",
            lambda d: find_case(d, "ADM-01")["source_commit"].__setitem__("main_sha", "0" * 40),
        ),
        ("missing_owner", lambda d: find_case(d, "ART-04").__setitem__("owner_module", "")),
        (
            "missing_unlock",
            lambda d: find_case(d, "ART-04").__setitem__("unlock_condition", ""),
        ),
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
        (
            "unknown_status",
            lambda d: find_case(d, "ART-04").__setitem__("result_status", "ACCEPTED"),
        ),
    ],
)
def test_invalid_register_fails_closed(tmp_path: Path, name: str, mutation) -> None:
    data = base_data()
    mutation(data)
    root = write_root(tmp_path, name, data=data)
    result = run_validator(root)
    assert result.returncode != 0, name
    report = json.loads(result.stdout)
    assert report["ok"] is False
    assert report["errors"]


@pytest.mark.parametrize(
    "name, mutation",
    [
        (
            "test_node_mismatch",
            lambda d: find_case(d, "ART-04").__setitem__("test_node", "tests/fake.py::fake"),
        ),
        ("run_id_mismatch", lambda d: find_case(d, "ART-04").__setitem__("run_id", "RUN_FAKE")),
        ("exit_code_mismatch", lambda d: find_case(d, "ART-04").__setitem__("exit_code", 1)),
        (
            "coverage_mismatch",
            lambda d: find_case(d, "ART-04").__setitem__("coverage_level", "NONE"),
        ),
        (
            "source_commit_mismatch",
            lambda d: find_case(d, "ART-04")["source_commit"].__setitem__("head_sha", "1" * 40),
        ),
        (
            "module_scope_mismatch",
            lambda d: find_case(d, "ART-04").__setitem__("module_scope", ["module:jobs"]),
        ),
        (
            "evidence_ref_sha_mismatch",
            lambda d: find_case(d, "ART-04")["evidence_refs"][0].__setitem__("sha256", "2" * 64),
        ),
        (
            "evidence_ref_unexpected",
            lambda d: find_case(d, "ART-04")["evidence_refs"].append(
                {"path": "raw/extra.txt", "sha256": "3" * 64, "package": "pr417-wave5a"}
            ),
        ),
        (
            "requirement_threat_mismatch",
            lambda d: find_case(d, "ART-04").__setitem__("requirement", "not the source threat"),
        ),
    ],
)
def test_register_source_field_mismatch_fails(tmp_path: Path, name: str, mutation) -> None:
    data = base_data()
    mutation(data)
    root = write_root(tmp_path, name, data=data)
    result = run_validator(root)
    assert result.returncode != 0, name
    report = json.loads(result.stdout)
    assert any(
        error.startswith("source_case_")
        or error.startswith("source_case_field_mismatch:")
        or error.startswith("unexpected_evidence_ref:")
        for error in report["errors"]
    ), report["errors"]


def test_markdown_status_drift_fails(tmp_path: Path) -> None:
    text = MARKDOWN.read_text(encoding="utf-8").replace(
        "### ART-04\n- result_status: PARTIAL",
        "### ART-04\n- result_status: PASS",
    )
    assert text != MARKDOWN.read_text(encoding="utf-8")
    root = write_root(tmp_path, "mdstatus", md_text=text)
    result = run_validator(root, "--check-markdown")
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert "markdown_mismatch" in report["errors"]


def test_markdown_owner_drift_fails(tmp_path: Path) -> None:
    text = MARKDOWN.read_text(encoding="utf-8").replace("### ART-04", "### ART-99")
    root = write_root(tmp_path, "mdcase", md_text=text)
    result = run_validator(root, "--check-markdown")
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert "markdown_mismatch" in report["errors"]


def test_markdown_missing_file_fails(tmp_path: Path) -> None:
    root = write_root(tmp_path, "mdmissing")
    (root / "docs" / "acceptance" / "p0-8-residual-register.md").unlink()
    result = run_validator(root, "--check-markdown")
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert "markdown_missing" in report["errors"]


def test_evidence_root_symlink_fails(tmp_path: Path) -> None:
    pkg = write_evidence_root(tmp_path, "pkg-real")
    link = tmp_path / "pkg-link"
    link.symlink_to(pkg, target_is_directory=True)
    root = write_root(tmp_path, "repo", include_records=False)
    result = run_validator(root, "--evidence-root", str(link))
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert any(
        "evidence_root_is_symlink" in error or "base_is_symlink" in error
        for error in report["errors"]
    )


def test_evidence_parent_symlink_fails(tmp_path: Path) -> None:
    pkg = write_evidence_root(tmp_path, "pkg-parent", include_records=False)
    outside = tmp_path / "outside-raw"
    outside.mkdir()
    (pkg / "raw").symlink_to(outside, target_is_directory=True)
    root = write_root(tmp_path, "repo", include_records=False)
    result = run_validator(root, "--evidence-root", str(pkg))
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert any("parent_symlink" in error for error in report["errors"])


def test_evidence_target_symlink_fails(tmp_path: Path) -> None:
    pkg = write_evidence_root(tmp_path, "pkg-target")
    outside = tmp_path / "outside-file.txt"
    outside.write_text("outside", encoding="utf-8")
    target = pkg / "raw" / "p0_8_execution" / "main_p0_8_tests_output.txt"
    target.symlink_to(outside)
    root = write_root(tmp_path, "repo", include_records=False)
    result = run_validator(root, "--evidence-root", str(pkg))
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert any("target_symlink" in error for error in report["errors"])


def test_evidence_sha_mismatch_fails(tmp_path: Path) -> None:
    pkg = write_evidence_root(tmp_path, "pkg-sha")
    target = pkg / "raw" / "p0_8_execution" / "main_p0_8_tests_output.txt"
    target.write_text("wrong evidence bytes", encoding="utf-8")
    root = write_root(tmp_path, "repo", include_records=False)
    result = run_validator(root, "--evidence-root", str(pkg))
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert any(error.startswith("evidence_sha_mismatch:") for error in report["errors"])


def test_evidence_missing_fails(tmp_path: Path) -> None:
    pkg = write_evidence_root(tmp_path, "pkg-missing")
    root = write_root(tmp_path, "repo", include_records=False)
    result = run_validator(root, "--evidence-root", str(pkg))
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert any(error.startswith("evidence_path_error:") for error in report["errors"])
