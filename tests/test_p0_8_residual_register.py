# ruff: noqa: E501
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
    data_for_refs = data if data is not None else base_data()
    for row in data_for_refs.get("residuals", []):
        if not isinstance(row, dict):
            continue
        for field in ("evidence_ref", "resolution_evidence"):
            rel = row.get(field)
            if not isinstance(rel, str) or rel == "NOT_RUN":
                continue
            if rel.startswith("/") or ".." in Path(rel).parts or "\\" in rel:
                continue
            src = ROOT / rel
            if src.is_file():
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest)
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


def test_residual_tracking_v2_shape_and_counts() -> None:
    data = base_data()
    assert data["schema_version"] == "p0-8-residual-register-v2"
    assert data["current_main_sha"] == "505f19150bdd4e3be09a1f439fe643ffe2d06170"
    assert data["base_main_sha"] == "cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0"
    assert len(data["residuals"]) == 10
    assert len({r["residual_id"] for r in data["residuals"]}) == 10
    assert all(r["m1_acceptance"] == "PENDING" for r in data["residuals"])
    counts = {s: sum(1 for r in data["residuals"] if r["status"] == s) for s in ("OPEN", "BLOCKED", "DEFERRED", "RESOLVED")}
    assert data["residual_counts"] == counts
    assert counts["RESOLVED"] == 0
    assert data["counts"] == {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}
    assert data["frozen_denominator"] == 36


def find_residual(data: dict, residual_id: str) -> dict:
    return next(r for r in data["residuals"] if r["residual_id"] == residual_id)


@pytest.mark.parametrize(
    "name, mutation, expected",
    [
        ("dup_id", lambda d: d["residuals"].append(copy.deepcopy(d["residuals"][0])), "duplicate_residual_id:P08-R001"),
        ("missing_desc", lambda d: find_residual(d, "P08-R001").__setitem__("description", ""), "bad_residual_field:P08-R001:description"),
        ("bad_status", lambda d: find_residual(d, "P08-R001").__setitem__("status", "NOT_RUN"), "bad_residual_status:P08-R001:NOT_RUN"),
        ("bad_severity", lambda d: find_residual(d, "P08-R001").__setitem__("severity", "Blocker"), "bad_residual_severity:P08-R001"),
        ("bad_surface", lambda d: find_residual(d, "P08-R001").__setitem__("affected_surface", "terminal"), "bad_residual_surface:P08-R001"),
        ("bad_owner", lambda d: find_residual(d, "P08-R001").__setitem__("owner", "M4"), "bad_residual_owner:P08-R001"),
        ("m2_accepts", lambda d: find_residual(d, "P08-R001").__setitem__("m1_acceptance", "ACCEPTED"), "m1_acceptance_must_be_pending_in_m2_register:P08-R001"),
        ("missing_evidence", lambda d: find_residual(d, "P08-R001").__setitem__("evidence_ref", "docs/does-not-exist.md"), "residual_evidence_ref_missing:P08-R001:docs/does-not-exist.md"),
        ("unsafe_evidence", lambda d: find_residual(d, "P08-R001").__setitem__("evidence_ref", "../secret"), "residual_evidence_ref_missing:P08-R001:../secret"),
        ("bad_head", lambda d: find_residual(d, "P08-R001").__setitem__("last_verified_head", "main"), "bad_last_verified_head:P08-R001"),
        ("bad_related_case", lambda d: find_residual(d, "P08-R001").__setitem__("related_case_ids", ["FAKE-01"]), "bad_related_case_ids:P08-R001"),
        ("empty_related_prs", lambda d: find_residual(d, "P08-R001").__setitem__("related_prs", []), "bad_related_prs:P08-R001"),
        ("count_mismatch", lambda d: d["residual_counts"].__setitem__("OPEN", 7), "residual_counts_mismatch"),
        ("resolved_no_evidence", lambda d: (find_residual(d, "P08-R001").__setitem__("status", "RESOLVED"), d["residual_counts"].__setitem__("OPEN", 5), d["residual_counts"].__setitem__("RESOLVED", 1)), "resolved_requires_resolution_evidence:P08-R001"),
        ("resolved_evidence_missing", lambda d: (find_residual(d, "P08-R001").__setitem__("status", "RESOLVED"), find_residual(d, "P08-R001").__setitem__("resolution_evidence", "docs/does-not-exist.md"), d["residual_counts"].__setitem__("OPEN", 5), d["residual_counts"].__setitem__("RESOLVED", 1)), "resolution_evidence_missing:P08-R001:docs/does-not-exist.md"),
        ("deferred_not_resolved", lambda d: (find_residual(d, "P08-R005").__setitem__("status", "DEFERRED"), d["residual_counts"].__setitem__("DEFERRED", 0), d["residual_counts"].__setitem__("RESOLVED", 1)), "residual_counts_mismatch"),
        ("official_without_capture", lambda d: d.__setitem__("official_observed", True), "official_observed_requires_api_capture_verified"),
        ("local_official", lambda d: (d.__setitem__("official_observed", True), d.__setitem__("capture_provenance", "offline_local")), "official_observed_requires_api_capture_verified"),
    ],
)
def test_invalid_residual_tracking_fails_closed(tmp_path: Path, name: str, mutation, expected: str) -> None:
    data = base_data()
    mutation(data)
    root = write_root(tmp_path, name, data=data)
    result = run_validator(root)
    assert result.returncode != 0, name
    report = json.loads(result.stdout)
    assert expected in report["errors"], report["errors"]


def test_resolved_residual_with_real_evidence_passes(tmp_path: Path) -> None:
    data = base_data()
    target = find_residual(data, "P08-R001")
    target["status"] = "RESOLVED"
    target["resolution_evidence"] = "docs/gui/p0-four-surface-audit.md"
    target["last_verified_head"] = "505f19150bdd4e3be09a1f439fe643ffe2d06170"
    data["residual_counts"]["OPEN"] -= 1
    data["residual_counts"]["RESOLVED"] += 1
    root = write_root(tmp_path, "resolved-ok", data=data)
    result = run_validator(root)
    assert result.returncode == 0, result.stdout
    report = json.loads(result.stdout)
    assert report["derived_residual_counts"] == {"OPEN": 5, "BLOCKED": 3, "DEFERRED": 1, "RESOLVED": 1}
    assert report["residuals"] == 10


def test_committed_markdown_includes_residual_section() -> None:
    text = MARKDOWN.read_text(encoding="utf-8")
    assert "## Residual Tracking" in text
    assert "### P08-R001" in text
    assert "### P08-R010" in text
    assert "- m1_acceptance: PENDING" in text
