"""Tests for the read-only SE-00/06B V2 corpus inventory script."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from scripts import evolve_corpus_inventory as inv


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_json(path: Path, value: object) -> None:
    _write_text(path, json.dumps(value, indent=2, sort_keys=True) + "\n")


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_fixture(
    root: Path,
    fixture_id: str,
    *,
    family: str,
    defect: str,
    cwe: str,
    binary_data: bytes,
    readme_license: str | None = "CC0 1.0 Universal",
) -> None:
    base = root / "fixtures" / fixture_id
    digest = _sha(binary_data)
    _write_bytes(base / "vuln.elf", binary_data)
    _write_json(
        base / "fixture-manifest.json",
        {
            "fixture_id": fixture_id,
            "binary": {"path": "vuln.elf", "sha256": digest},
            "provenance": {"kind": "synthetic-fixture"},
            "defect_class": defect,
            "cwe": cwe,
            "binary_family_id": family,
            "oracle_version": "oracle-v1",
        },
    )
    _write_json(
        base / "contract.json",
        {
            "fixture_id": fixture_id,
            "binary_sha256": digest,
            "defect_class": defect,
            "cwe": cwe,
        },
    )
    _write_json(base / "cases" / "cases.json", {"fixture_id": fixture_id, "cases": []})
    if readme_license is not None:
        _write_text(base / "README.md", f"# {fixture_id}\n\n- license: {readme_license}\n")


def _bline_entry(
    case_id: str,
    binary_data: bytes,
    *,
    defect: str,
    cwe: str,
) -> dict:
    digest = _sha(binary_data)
    return {
        "case_id": case_id,
        "corpus": "juliet-1.3",
        "engine_cwe": cwe,
        "defect_class": defect,
        "status": "compiled",
        "binary": {"path": f"cases/{case_id}/vuln.elf", "sha256": digest},
        "source": {"path": f"juliet/{case_id}.c", "sha256": _sha(("src-" + case_id).encode())},
    }


def _write_bline_case(
    root: Path,
    case_id: str,
    binary_data: bytes,
    *,
    defect: str,
    cwe: str,
) -> None:
    base = root / "benchmark" / "b-line" / "cases" / case_id
    digest = _sha(binary_data)
    _write_bytes(base / "vuln.elf", binary_data)
    _write_json(
        base / "fixture-manifest.json",
        {
            "fixture_id": case_id,
            "binary": {"path": "vuln.elf", "sha256": digest},
            "provenance": {"kind": "juliet"},
            "defect_class": defect,
            "cwe": cwe,
        },
    )
    _write_json(
        base / "contract.json",
        {"fixture_id": case_id, "binary_sha256": digest, "defect_class": defect, "cwe": cwe},
    )
    _write_json(base / "cases" / "cases.json", {"fixture_id": case_id, "cases": []})


def build_repo(tmp_path: Path) -> Path:
    """Create a small synthetic repository with fixtures, b-line and CVE metadata."""
    root = tmp_path / "repo"
    root.mkdir()
    _write_fixture(
        root,
        "fx-1",
        family="fam-alpha",
        defect="stack-buffer-overflow",
        cwe="CWE-121",
        binary_data=b"fixture-bin-fx-1",
    )
    _write_fixture(
        root,
        "fx-2",
        family="fam-beta",
        defect="heap-buffer-overflow",
        cwe="CWE-122",
        binary_data=b"fixture-bin-fx-2",
        readme_license="MIT",
    )
    _write_json(
        root / "fixtures" / "registry.json",
        {
            "schema_version": 1,
            "fixtures": [
                {
                    "fixture_id": "fx-1",
                    "defect_class": "stack-buffer-overflow",
                    "cwe": "CWE-121",
                    "evidence": "guest_verified",
                },
                {
                    "fixture_id": "fx-2",
                    "defect_class": "heap-buffer-overflow",
                    "cwe": "CWE-122",
                    "evidence": "guest_verified",
                },
            ],
        },
    )
    j1 = b"juliet-bin-1"
    j2 = b"juliet-bin-2"
    _write_bline_case(
        root,
        "juliet-case-1",
        j1,
        defect="stack-buffer-overflow",
        cwe="CWE-121",
    )
    _write_bline_case(
        root,
        "juliet-case-2",
        j2,
        defect="heap-buffer-overflow",
        cwe="CWE-122",
    )
    _write_json(
        root / "benchmark" / "b-line" / "manifest.json",
        {
            "schema_version": 1,
            "sources": {
                "juliet": {
                    "license": "CC0 1.0 Universal (Public Domain Dedication)",
                }
            },
            "juliet_cases": [
                _bline_entry(
                    "juliet-case-1",
                    j1,
                    defect="stack-buffer-overflow",
                    cwe="CWE-121",
                ),
                _bline_entry(
                    "juliet-case-2",
                    j2,
                    defect="heap-buffer-overflow",
                    cwe="CWE-122",
                ),
            ],
            "cve_candidates": [
                {
                    "cve": "CVE-2099-0001",
                    "product": "prog-one",
                    "status": "todo",
                    "todo_reason": "candidate not built in synthetic fixture",
                    "nvd": {"cve": "CVE-2099-0001"},
                    "poc": {"license": "MIT"},
                }
            ],
        },
    )
    _write_json(
        root / "benchmark" / "b-line" / "cve" / "candidates-spec.json",
        [{"cve": "CVE-2099-0001", "product": "prog-one", "target_kind": "userland-elf"}],
    )
    _write_json(
        root / "benchmark" / "b-line" / "cve" / "poc-evidence.json",
        {
            "records": [
                {
                    "cve": "CVE-2099-0001",
                    "product": "prog-one",
                    "poc": {"license": "MIT"},
                }
            ]
        },
    )
    _write_json(
        root / "benchmark" / "b-line" / "cve" / "nvd-cve-2.0.json",
        {"records": [{"cve": "CVE-2099-0001", "cwe_ids": ["CWE-787"]}]},
    )
    return root


def _case(inventory: dict, case_id: str) -> dict:
    matches = [case for case in inventory["cases"] if case["case_id"] == case_id]
    assert len(matches) == 1, case_id
    return matches[0]


def _snapshot(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): _sha(path.read_bytes())
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_inventory_extracts_fields_counts_and_minima(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    inventory = inv.collect_inventory(root)
    summary = inventory["summary"]
    readiness = inventory["readiness"]
    assert summary["total_cases"] == 5
    assert summary["cases_by_source"] == {
        "benchmark_bline": 2,
        "benchmark_cve": 1,
        "fixtures": 2,
    }
    assert summary["prepared_cases"] == 4
    assert summary["supported_cases"] == 4
    assert summary["prepared_supported_cases"] == 4
    assert summary["metadata_complete_supported_cases"] == 2
    assert summary["distinct_family_count"] == 5
    assert summary["explicit_family_count"] == 2
    assert summary["product_family_count"] == 1
    assert summary["fallback_family_count"] == 2
    assert summary["a_line_pending_family_count"] == 0
    assert summary["resolved_family_count"] == 5
    assert summary["explicit_family_case_count"] == 2
    assert summary["product_family_case_count"] == 1
    assert summary["fallback_family_case_count"] == 2
    assert summary["family_not_explicit_case_count"] == 2
    assert summary["distinct_defect_class_count"] == 3
    assert summary["distinct_binary_sha256_count"] == 4
    assert summary["binary_sha_verified_cases"] == 4
    assert summary["contract_sha_available_cases"] == 4
    assert summary["input_sha_available_cases"] == 4
    assert summary["license_present_cases"] == 4
    assert summary["provenance_present_cases"] == 4
    assert summary["oracle_version_present_cases"] == 2
    assert summary["sealed_final_test_cases"] == 0
    assert summary["sealed_custody_present"] is False
    assert summary["split_counts"] == {"fit": 0, "validation": 0, "sealed_final_test": 0}
    assert inventory["counts_by_family"] == {
        "fam-alpha": 1,
        "fam-beta": 1,
        "prog-one": 1,
        "binary:" + _sha(b"juliet-bin-1"): 1,
        "binary:" + _sha(b"juliet-bin-2"): 1,
    }
    assert inventory["counts_by_defect_class"] == {
        "CWE-787": 1,
        "heap-buffer-overflow": 2,
        "stack-buffer-overflow": 2,
    }
    fx1 = _case(inventory, "fx-1")
    assert fx1["source"] == "fixtures"
    assert fx1["binary_sha256_actual"] == _sha(b"fixture-bin-fx-1")
    assert fx1["binary_sha256_verified"] is True
    assert fx1["binary_family_id"] == "fam-alpha"
    assert fx1["family_basis"] == "explicit"
    assert fx1["defect_class"] == "stack-buffer-overflow"
    assert fx1["cwe"] == ["CWE-121"]
    assert fx1["license_present"] is True
    assert any("readme:" in item for item in fx1["license_evidence"])
    assert fx1["provenance_present"] is True
    assert fx1["oracle_version"] == "oracle-v1"
    assert fx1["prepared"] is True
    assert fx1["supported"] is True
    assert fx1["gaps"] == ["missing_split"]
    contract = (root / "fixtures" / "fx-1" / "contract.json").read_bytes()
    cases = (root / "fixtures" / "fx-1" / "cases" / "cases.json").read_bytes()
    assert fx1["contract_sha256"] == _sha(contract)
    assert fx1["input_sha256"] == _sha(cases)
    j1 = _case(inventory, "juliet-case-1")
    assert j1["binary_family_id"] == "binary:" + _sha(b"juliet-bin-1")
    assert j1["family_basis"] == "binary_sha_conservative"
    assert "family_not_explicit" in j1["gaps"]
    assert "missing_oracle_version" in j1["gaps"]
    assert j1["license_present"] is True
    assert any("sources.juliet.license" in item for item in j1["license_evidence"])
    assert j1["prepared"] is True
    assert j1["supported"] is True
    cve = _case(inventory, "CVE-2099-0001")
    assert cve["binary_family_id"] == "prog-one"
    assert cve["family_basis"] == "product"
    assert cve["defect_class"] is None
    assert cve["cwe"] == ["CWE-787"]
    assert cve["prepared"] is False
    assert cve["supported"] is False
    assert "candidate not built" in cve["unsupported_reason"]
    assert cve["poc_license"] == "MIT"
    assert cve["provenance_present"] is False
    assert "missing_provenance" in cve["gaps"]
    assert cve["license_present"] is False
    assert "missing_license" in cve["gaps"]
    assert "missing_binary" in cve["gaps"]
    assert "missing_contract_sha" in cve["gaps"]
    assert "missing_input_sha" in cve["gaps"]
    checks = readiness["se_00_minima"]
    bf = checks["binary_families"]
    assert bf["count"] == 2
    assert bf["minimum"] == 2
    assert bf["met"] is True
    assert bf["basis"] == "explicit_family_metadata_only"
    assert bf["explicit_family_count"] == 2
    assert bf["product_family_count"] == 1
    assert bf["fallback_family_count"] == 2
    assert bf["a_line_pending_family_count"] == 0
    assert bf["resolved_family_count"] == 5
    assert bf["explicit_family_case_count"] == 2
    assert bf["product_family_case_count"] == 1
    assert bf["fallback_family_case_count"] == 2
    assert checks["defect_classes"] == {"count": 3, "minimum": 2, "met": True}
    assert checks["sealed_final_test_cases"] == {
        "count": 0,
        "minimum": 40,
        "shortfall": 40,
        "met": False,
    }
    assert checks["sealed_custody_present"] is False
    assert readiness["status"] == "NOT_READY"
    assert readiness["v2_ready"] is False
    assert any("sealed_final_test" in item for item in readiness["blocking_gaps"])
    assert any("missing oracle_version" in item for item in readiness["blocking_gaps"])
    gap_codes = {gap["code"] for gap in inventory["global_gaps"]}
    assert "sealed_final_test_missing" in gap_codes
    assert "sealed_custody_missing" in gap_codes
    assert "sealed_target_shortfall" in gap_codes
    assert "missing_oracle_version" in gap_codes
    assert "binary_families_explicit_minimum_unmet" not in gap_codes
    assert inventory["se00_manifest"]["supplied"] is False
    assert inventory["sealed_custody"]["present"] is False
    assert "no declared SE-00 manifest" in inventory["sealed_custody"]["reason"]
    assert inventory["safety"] == {
        "sealed_labels_opened": False,
        "expected_outputs_parsed": False,
        "custody_fabricated": False,
        "license_fabricated": False,
        "oracle_version_fabricated": False,
        "formal_run_executed": False,
        "provider_calls": False,
        "guest_execution": False,
        "repo_data_writes": False,
    }


def test_missing_hashes_and_artifacts_are_reported(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    fx1 = root / "fixtures" / "fx-1"
    manifest = _read_json(fx1 / "fixture-manifest.json")
    manifest["binary"]["sha256"] = "0" * 64
    _write_json(fx1 / "fixture-manifest.json", manifest)
    (fx1 / "contract.json").unlink()
    fx2 = root / "fixtures" / "fx-2"
    manifest2 = _read_json(fx2 / "fixture-manifest.json")
    del manifest2["binary"]["sha256"]
    _write_json(fx2 / "fixture-manifest.json", manifest2)
    contract2 = _read_json(fx2 / "contract.json")
    del contract2["binary_sha256"]
    _write_json(fx2 / "contract.json", contract2)
    (fx2 / "vuln.elf").unlink()
    (fx2 / "cases" / "cases.json").unlink()
    inventory = inv.collect_inventory(root)
    case1 = _case(inventory, "fx-1")
    assert case1["binary_sha256_verified"] is False
    assert case1["binary_sha256_actual"] == _sha(b"fixture-bin-fx-1")
    assert case1["binary_sha256_declared"] == "0" * 64
    assert "binary_sha_mismatch" in case1["gaps"]
    assert "missing_contract_sha" in case1["gaps"]
    assert case1["prepared"] is False
    assert case1["supported"] is False
    assert "not_prepared" in case1["gaps"]
    case2 = _case(inventory, "fx-2")
    assert case2["binary_sha256_actual"] is None
    assert case2["binary_sha256_declared_values"] == []
    assert case2["binary_sha256"] is None
    assert "missing_binary" in case2["gaps"]
    assert "missing_binary_sha" in case2["gaps"]
    assert "missing_input_sha" in case2["gaps"]
    assert case2["prepared"] is False
    assert "binary_sha_mismatch" in {gap["code"] for gap in inventory["global_gaps"]}
    assert "missing_binary" in {gap["code"] for gap in inventory["global_gaps"]}
    assert inventory["readiness"]["status"] == "NOT_READY"
    assert any("binary SHA mismatch" in item for item in inventory["readiness"]["blocking_gaps"])


def test_missing_license_is_a_gap_and_poc_license_is_not_fabricated(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    readme = root / "fixtures" / "fx-1" / "README.md"
    _write_text(readme, "# fx-1\n\nNo license declared here.\n")
    inventory = inv.collect_inventory(root)
    fx1 = _case(inventory, "fx-1")
    assert fx1["license_present"] is False
    assert fx1["license_evidence"] == []
    assert "missing_license" in fx1["gaps"]
    cve = _case(inventory, "CVE-2099-0001")
    assert cve["poc_license"] == "MIT"
    assert cve["license_present"] is False
    assert cve["license_evidence"] == []
    assert "missing_license" in cve["gaps"]
    assert inventory["summary"]["license_present_cases"] == 3
    assert "missing_license" in {gap["code"] for gap in inventory["global_gaps"]}
    # A license file is real evidence and is detected without inventing terms.
    _write_text(root / "fixtures" / "fx-1" / "LICENSE-fx-1", "custom license\n")
    inventory = inv.collect_inventory(root)
    fx1 = _case(inventory, "fx-1")
    assert fx1["license_present"] is True
    assert any("license_file:" in item for item in fx1["license_evidence"])
    assert "missing_license" not in fx1["gaps"]


def test_ambiguous_family_from_conflicting_metadata_is_not_guessed(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    manifest_path = root / "fixtures" / "fx-1" / "fixture-manifest.json"
    manifest = _read_json(manifest_path)
    manifest["program_family"] = "fam-gamma"
    _write_json(manifest_path, manifest)
    inventory = inv.collect_inventory(root)
    fx1 = _case(inventory, "fx-1")
    assert fx1["family_ambiguous"] is True
    assert fx1["binary_family_id"] is None
    assert fx1["family_basis"] is None
    assert fx1["family_candidates"] == ["fam-alpha", "fam-gamma"]
    assert "ambiguous_family" in fx1["gaps"]
    assert "fam-gamma" not in inventory["counts_by_family"]
    assert "ambiguous_family" in {gap["code"] for gap in inventory["global_gaps"]}
    assert any("ambiguous family" in item for item in inventory["readiness"]["blocking_gaps"])
    # CVE product conflicts across candidate/spec/poc metadata are also ambiguous.
    spec_path = root / "benchmark" / "b-line" / "cve" / "candidates-spec.json"
    _write_json(spec_path, [{"cve": "CVE-2099-0001", "product": "prog-other"}])
    inventory = inv.collect_inventory(root)
    cve = _case(inventory, "CVE-2099-0001")
    assert cve["family_ambiguous"] is True
    assert cve["binary_family_id"] is None
    assert set(cve["family_candidates"]) == {"prog-one", "prog-other"}
    assert "ambiguous_family" in cve["gaps"]


def test_unreadable_metadata_is_reported_and_other_cases_survive(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    _write_text(root / "fixtures" / "fx-1" / "contract.json", "{not valid json")
    _write_text(
        root / "benchmark" / "b-line" / "cases" / "juliet-case-1" / "fixture-manifest.json",
        "[bad",
    )
    inventory = inv.collect_inventory(root)
    errors = inventory["metadata_errors"]
    assert len(errors) >= 2
    error_paths = {error["path"] for error in errors}
    assert "fixtures/fx-1/contract.json" in error_paths
    assert "benchmark/b-line/cases/juliet-case-1/fixture-manifest.json" in error_paths
    assert inventory["summary"]["total_cases"] == 5
    fx2 = _case(inventory, "fx-2")
    assert fx2["prepared"] is True
    assert fx2["supported"] is True
    fx1 = _case(inventory, "fx-1")
    assert fx1["prepared"] is False
    assert "unreadable_metadata" in fx1["gaps"]
    j1 = _case(inventory, "juliet-case-1")
    assert j1["prepared"] is False
    assert "unreadable_metadata" in j1["gaps"]
    j2 = _case(inventory, "juliet-case-2")
    assert j2["prepared"] is True
    assert inventory["readiness"]["v2_ready"] is False
    assert any(
        "unreadable metadata errors" in item for item in inventory["readiness"]["blocking_gaps"]
    )


def test_unsupported_status_conflict_and_extra_case_dir(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    _write_json(
        root / "benchmark" / "b-line" / "cases" / "juliet-case-2" / "unsupported.json",
        {
            "fixture_id": "juliet-case-2",
            "status": "unsupported",
            "unsupported_reason": "hardcoded variant cannot form an honest case set",
        },
    )
    (root / "benchmark" / "b-line" / "cases" / "juliet-case-2" / "contract.json").unlink()
    (root / "benchmark" / "b-line" / "cases" / "juliet-case-2" / "cases" / "cases.json").unlink()
    extra = root / "benchmark" / "b-line" / "cases" / "extra-case"
    _write_bytes(extra / "vuln.elf", b"extra-bin")
    _write_json(
        extra / "fixture-manifest.json",
        {
            "fixture_id": "extra-case",
            "binary": {"path": "vuln.elf", "sha256": _sha(b"extra-bin")},
            "provenance": {"kind": "synthetic-extra"},
            "defect_class": "use-after-free",
            "cwe": "CWE-416",
        },
    )
    _write_json(
        extra / "contract.json",
        {
            "fixture_id": "extra-case",
            "binary_sha256": _sha(b"extra-bin"),
            "defect_class": "use-after-free",
            "cwe": "CWE-416",
        },
    )
    _write_json(extra / "cases" / "cases.json", {"fixture_id": "extra-case", "cases": []})
    inventory = inv.collect_inventory(root)
    assert inventory["summary"]["total_cases"] == 6
    j2 = _case(inventory, "juliet-case-2")
    assert j2["prepared"] is False
    assert j2["supported"] is False
    assert j2["unsupported_reason"] == "hardcoded variant cannot form an honest case set"
    assert "status_conflict" in j2["gaps"]
    assert "not_prepared" in j2["gaps"]
    assert "unsupported" in j2["gaps"]
    extra_case = _case(inventory, "extra-case")
    assert extra_case["source"] == "benchmark_bline"
    assert "not_in_manifest" in extra_case["gaps"]
    assert extra_case["prepared"] is False
    assert extra_case["supported"] is False
    assert extra_case["split"] is None
    assert "missing_split" in extra_case["gaps"]
    assert "not_prepared" in extra_case["gaps"]
    assert "unsupported" in extra_case["gaps"]
    assert "unmanifested" in extra_case["unsupported_reason"]
    assert "missing_license" in extra_case["gaps"]
    gap_map = {gap["code"]: gap for gap in inventory["global_gaps"]}
    assert gap_map["status_conflict"]["count"] == 1
    assert gap_map["not_in_manifest"]["count"] == 1
    assert any(
        "manifest/case status conflict" in item for item in inventory["readiness"]["blocking_gaps"]
    )


def test_built_cve_case_extracts_unsupported_repair_and_license(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    manifest_path = root / "benchmark" / "b-line" / "manifest.json"
    manifest = _read_json(manifest_path)
    manifest["cve_candidates"].append(
        {
            "cve": "CVE-2099-0002",
            "product": "sudo",
            "status": "todo",
            "todo_reason": "synthetic built case",
        }
    )
    _write_json(manifest_path, manifest)
    spec_path = root / "benchmark" / "b-line" / "cve" / "candidates-spec.json"
    spec = _read_json(spec_path)
    spec.append({"cve": "CVE-2099-0002", "product": "sudo", "target_kind": "userland-elf"})
    _write_json(spec_path, spec)
    poc_path = root / "benchmark" / "b-line" / "cve" / "poc-evidence.json"
    poc = _read_json(poc_path)
    poc["records"].append({"cve": "CVE-2099-0002", "product": "sudo"})
    _write_json(poc_path, poc)
    nvd_path = root / "benchmark" / "b-line" / "cve" / "nvd-cve-2.0.json"
    nvd = _read_json(nvd_path)
    nvd["records"].append({"cve": "CVE-2099-0002", "cwe_ids": ["CWE-122"]})
    _write_json(nvd_path, nvd)
    base = root / "benchmark" / "b-line" / "cases-cve" / "CVE-2099-0002"
    binary = b"sudo-bin"
    _write_bytes(base / "vuln.elf", binary)
    _write_text(base / "license.md", "case license evidence\n")
    _write_json(
        base / "contract.json",
        {
            "fixture_id": "cve-2099-0002",
            "cve": "CVE-2099-0002",
            "product": "sudo",
            "defect_class": "heap-buffer-overflow",
            "cwe": "CWE-122",
            "binary_sha256": _sha(binary),
            "license": "license.md",
            "repair_status": "unsupported",
            "repair_status_reason": "not one of the audited libc gaps",
        },
    )
    _write_json(base / "cases" / "cases.json", {"fixture_id": "cve-2099-0002", "cases": []})
    _write_json(
        base / "site-info.json",
        {"fixture_id": "cve-2099-0002", "repair_status": "unsupported"},
    )
    inventory = inv.collect_inventory(root)
    built = _case(inventory, "cve-2099-0002")
    assert built["cve"] == "CVE-2099-0002"
    assert built["prepared"] is True
    assert built["supported"] is False
    assert built["unsupported_reason"] == "not one of the audited libc gaps"
    assert built["binary_sha256_verified"] is True
    assert built["binary_family_id"] == "sudo"
    assert built["family_basis"] == "product"
    assert built["defect_class"] == "heap-buffer-overflow"
    assert built["cwe"] == ["CWE-122"]
    assert built["license_present"] is True
    assert any("license.md" in item for item in built["license_evidence"])
    assert "unsupported" in built["gaps"]
    assert "missing_oracle_version" in built["gaps"]
    assert inventory["summary"]["prepared_cases"] == 5
    assert inventory["summary"]["supported_cases"] == 4


def test_no_sealed_labels_or_expected_outputs_are_opened_or_exported(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    sentinel = "SEALED-SENTINEL-DO-NOT-READ"
    _write_text(
        root / "fixtures" / "fx-1" / "sealed_labels.json",
        json.dumps({"expected": sentinel}),
    )
    _write_text(
        root / "fixtures" / "fx-1" / "cases" / "cases.json",
        json.dumps({"cases": [{"expected": sentinel}]}),
    )
    inventory = inv.collect_inventory(root)
    rendered = inv.render_json(inventory) + "\n" + inv.render_markdown(inventory)
    assert sentinel not in rendered
    assert inventory["metadata_errors"] == []
    fx1 = _case(inventory, "fx-1")
    assert not any("sealed_labels" in path for path in fx1["metadata_files"])
    assert inventory["safety"]["sealed_labels_opened"] is False
    assert inventory["safety"]["expected_outputs_parsed"] is False
    assert inventory["safety"]["custody_fabricated"] is False


def test_cli_out_writes_only_caller_path_and_supports_json_and_markdown(
    tmp_path: Path, capsys
) -> None:
    root = build_repo(tmp_path)
    before = _snapshot(root)
    out_json = tmp_path / "out" / "inventory.json"
    out_json.parent.mkdir()
    assert inv.main(["--repo-root", str(root), "--format", "json", "--out", str(out_json)]) == 0
    assert _snapshot(root) == before
    assert out_json.is_file()
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["schema_version"] == inv.SCHEMA_VERSION
    assert parsed["summary"]["total_cases"] == 5
    assert parsed["readiness"]["status"] == "NOT_READY"
    assert set(path.name for path in out_json.parent.iterdir()) == {"inventory.json"}
    out_md = tmp_path / "out" / "inventory.md"
    assert inv.main(["--repo-root", str(root), "--format", "markdown", "--out", str(out_md)]) == 0
    assert _snapshot(root) == before
    markdown = out_md.read_text(encoding="utf-8")
    assert "# SE-00/06B V2 corpus inventory and readiness report" in markdown
    assert "Readiness: **NOT_READY**" in markdown
    assert "## Blocking gaps" in markdown
    assert "sealed_final_test_missing" in markdown
    assert "| fx-1 | fixtures |" in markdown
    capsys.readouterr()
    assert inv.main(["--repo-root", str(root), "--format", "json"]) == 0
    stdout = capsys.readouterr().out
    assert json.loads(stdout)["summary"]["total_cases"] == 5
    assert _snapshot(root) == before
    assert inv.main(["--repo-root", str(tmp_path / "absent")]) == 2
    capsys.readouterr()


NOW = "2026-12-26T00:00:00+00:00"


def _write_cve_built(
    root: Path,
    *,
    cve: str = "CVE-2099-0001",
    product: str = "prog-one",
    defect: str = "stack-buffer-overflow",
    cwe: str = "CWE-121",
    binary_data: bytes = b"cve-bin",
    target_binary: object = None,
    provenance: bool = True,
    oracle_version: str = "oracle-v1",
) -> Path:
    base = root / "benchmark" / "b-line" / "cases-cve" / cve
    _write_bytes(base / "vuln.elf", binary_data)
    contract: dict = {
        "fixture_id": cve,
        "cve": cve,
        "product": product,
        "defect_class": defect,
        "cwe": cwe,
        "binary_sha256": _sha(binary_data),
        "license": "MIT",
        "oracle_version": oracle_version,
    }
    if provenance:
        contract["provenance"] = {"kind": "synthetic-cve"}
    if target_binary is not None:
        contract["target_binary"] = target_binary
    _write_json(base / "contract.json", contract)
    _write_json(base / "cases" / "cases.json", {"fixture_id": cve, "cases": []})
    _write_json(base / "site-info.json", {"fixture_id": cve})
    return base


def _manifest_case(inventory: dict, case_id: str) -> dict:
    case = _case(inventory, case_id)
    assert case["binary_sha256_actual"] is not None, case_id
    assert case["contract_sha256"] is not None, case_id
    assert case["input_sha256"] is not None, case_id
    return {
        "case_id": case_id,
        "binary_family_id": case["binary_family_id"] or ("family-" + case_id),
        "binary_sha256": case["binary_sha256_actual"],
        "defect_class": case["defect_class"] or (case["cwe"][0] if case["cwe"] else "CWE-787"),
        "license": "CC0-1.0",
        "contract_sha256": case["contract_sha256"],
        "input_sha256": case["input_sha256"],
        "provenance": {
            "source_kind": "synthetic",
            "source_ref": case_id,
            "source_sha256": _sha(("source-" + case_id).encode()),
        },
        "prepared": True,
        "supported": True,
        "unsupported_reason": None,
        "oracle_version": "oracle-v1",
    }


def _build_se00_manifest_for(inventory: dict, split_ids: dict[str, list[str]]) -> dict:
    cases = [
        _manifest_case(inventory, case_id)
        for split in ("fit", "validation", "sealed_final_test")
        for case_id in split_ids[split]
    ]
    by_id = {case["case_id"]: case for case in cases}
    split_sha = {
        split: inv.compute_se00_split_sha256(
            split, [by_id[case_id] for case_id in split_ids[split]]
        )
        for split in split_ids
    }
    custody = [
        {
            "split": split,
            "split_sha256": split_sha[split],
            "custody_person": "custodian-test",
            "access_log": [
                {
                    "actor": "custodian-test",
                    "action": "freeze",
                    "reason": "synthetic custody fixture freeze",
                    "timestamp": "2026-12-20T00:00:00+00:00",
                }
            ],
            "reason": "synthetic custody fixture",
            "timestamp": "2026-12-20T00:00:00+00:00",
            "expiry": "2099-01-01T00:00:00+00:00",
        }
        for split in ("fit", "validation", "sealed_final_test")
    ]
    manifest = {
        "schema_version": "EvolutionCorpusManifestV2",
        "corpus_id": "synthetic-se00-corpus",
        "protocol_sha256": _sha(b"synthetic-protocol"),
        "cases": cases,
        "splits": {split: list(split_ids[split]) for split in split_ids},
        "split_sha256": split_sha,
        "custody": custody,
    }
    manifest["manifest_sha256"] = inv.compute_se00_manifest_sha256(manifest)
    return manifest


def _build_se00_manifest(inventory: dict) -> dict:
    return _build_se00_manifest_for(
        inventory,
        {
            "fit": ["fx-1"],
            "validation": ["fx-2"],
            "sealed_final_test": ["juliet-case-1", "juliet-case-2", "CVE-2099-0001"],
        },
    )


def _reseal_manifest(manifest: dict) -> dict:
    by_id = {case["case_id"]: case for case in manifest["cases"]}
    manifest["split_sha256"] = {
        split: inv.compute_se00_split_sha256(
            split, [by_id[case_id] for case_id in manifest["splits"][split]]
        )
        for split in ("fit", "validation", "sealed_final_test")
    }
    for record in manifest["custody"]:
        if record["split"] in manifest["split_sha256"]:
            record["split_sha256"] = manifest["split_sha256"][record["split"]]
    return _rehash(manifest)


def _write_manifest(tmp_path: Path, manifest: dict) -> Path:
    manifest_path = tmp_path / "declared-se00-manifest.json"
    _write_json(manifest_path, manifest)
    return manifest_path


def _rehash(manifest: dict) -> dict:
    manifest["manifest_sha256"] = inv.compute_se00_manifest_sha256(manifest)
    return manifest


def test_declared_se00_manifest_populates_splits_and_sealed_custody(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    _write_cve_built(root)
    manifest = _build_se00_manifest(inv.collect_inventory(root))
    manifest_path = _write_manifest(tmp_path, manifest)
    before = _snapshot(root)
    inventory = inv.collect_inventory(root, se00_manifest_path=manifest_path, now=NOW)
    assert _snapshot(root) == before
    summary = inventory["summary"]
    assert summary["split_counts"] == {"fit": 1, "validation": 1, "sealed_final_test": 3}
    assert summary["sealed_final_test_cases"] == 3
    assert summary["sealed_custody_present"] is True
    assert summary["se00_manifest_supplied"] is True
    assert summary["se00_manifest_valid"] is True
    assert summary["se00_manifest_split_mapping_applied"] is True
    assert _case(inventory, "fx-1")["split"] == "fit"
    assert _case(inventory, "fx-2")["split"] == "validation"
    for case_id in ("juliet-case-1", "juliet-case-2", "CVE-2099-0001"):
        assert _case(inventory, case_id)["split"] == "sealed_final_test"
        assert _case(inventory, case_id)["split_source"].startswith("se00_manifest:")
    manifest_info = inventory["se00_manifest"]
    assert manifest_info["valid"] is True
    assert manifest_info["structural_valid"] is True
    assert manifest_info["split_mapping_applied"] is True
    assert manifest_info["errors"] == []
    assert manifest_info["mapped_case_ids"] == [
        "CVE-2099-0001",
        "fx-1",
        "fx-2",
        "juliet-case-1",
        "juliet-case-2",
    ]
    custody = inventory["sealed_custody"]
    assert custody["present"] is True
    assert custody["declared"] is True
    assert custody["valid"] is True
    assert custody["expired"] is False
    assert custody["split_sha_verified"] is True
    assert custody["custody_person"] == "custodian-test"
    gap_codes = {gap["code"] for gap in inventory["global_gaps"]}
    assert "sealed_custody_missing" not in gap_codes
    assert "sealed_final_test_missing" not in gap_codes
    assert "se00_manifest_invalid" not in gap_codes
    shortfall = [
        gap for gap in inventory["global_gaps"] if gap["code"] == "sealed_target_shortfall"
    ]
    assert shortfall and shortfall[0]["actual"] == 3 and shortfall[0]["shortfall"] == 37
    assert inventory["readiness"]["status"] == "NOT_READY"
    assert inventory["safety"]["sealed_labels_opened"] is False
    assert inventory["safety"]["custody_fabricated"] is False


def test_declared_se00_manifest_tampered_is_not_trusted(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    _write_cve_built(root)
    manifest = _build_se00_manifest(inv.collect_inventory(root))
    manifest["cases"][0]["license"] = "TAMPERED-WITHOUT-REHASH"
    manifest_path = _write_manifest(tmp_path, manifest)
    inventory = inv.collect_inventory(root, se00_manifest_path=manifest_path, now=NOW)
    summary = inventory["summary"]
    assert summary["split_counts"] == {"fit": 0, "validation": 0, "sealed_final_test": 0}
    assert summary["sealed_final_test_cases"] == 0
    assert summary["sealed_custody_present"] is False
    assert summary["se00_manifest_valid"] is False
    assert all(case["split"] is None for case in inventory["cases"])
    info = inventory["se00_manifest"]
    assert info["valid"] is False
    assert info["structural_valid"] is False
    assert info["split_mapping_applied"] is False
    codes = {err["code"] for err in info["errors"]}
    assert "manifest_hash_mismatch" in codes
    assert "split_hash_mismatch" in codes
    assert inventory["sealed_custody"]["present"] is False
    gap_codes = {gap["code"] for gap in inventory["global_gaps"]}
    assert "se00_manifest_invalid" in gap_codes
    assert "sealed_custody_missing" in gap_codes
    assert inventory["readiness"]["status"] == "NOT_READY"


def test_declared_se00_custody_expired_and_empty_access_log_not_counted(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    _write_cve_built(root)
    manifest = _build_se00_manifest(inv.collect_inventory(root))
    sealed = next(rec for rec in manifest["custody"] if rec["split"] == "sealed_final_test")
    sealed["timestamp"] = "2026-11-01T00:00:00+00:00"
    sealed["expiry"] = "2026-12-01T00:00:00+00:00"
    _rehash(manifest)
    manifest_path = _write_manifest(tmp_path, manifest)
    expired = inv.collect_inventory(root, se00_manifest_path=manifest_path, now=NOW)
    assert expired["se00_manifest"]["structural_valid"] is True
    assert expired["se00_manifest"]["split_mapping_applied"] is True
    assert expired["summary"]["split_counts"] == {
        "fit": 1,
        "validation": 1,
        "sealed_final_test": 3,
    }
    assert expired["se00_manifest"]["valid"] is False
    custody = expired["sealed_custody"]
    assert custody["present"] is False
    assert custody["valid"] is False
    assert custody["expired"] is True
    assert "sealed_custody_expired" in {err["code"] for err in custody["errors"]}
    gap_codes = {gap["code"] for gap in expired["global_gaps"]}
    assert "sealed_custody_missing" in gap_codes
    assert "sealed_custody_invalid" in gap_codes
    assert expired["readiness"]["status"] == "NOT_READY"

    # Hash-consistent tamper: empty sealed access_log fails closed even after rehash.
    manifest2 = _build_se00_manifest(inv.collect_inventory(root))
    sealed2 = next(rec for rec in manifest2["custody"] if rec["split"] == "sealed_final_test")
    sealed2["access_log"] = []
    _rehash(manifest2)
    manifest_path2 = _write_manifest(tmp_path, manifest2)
    tampered = inv.collect_inventory(root, se00_manifest_path=manifest_path2, now=NOW)
    assert tampered["se00_manifest"]["structural_valid"] is True
    assert tampered["se00_manifest"]["split_mapping_applied"] is True
    assert tampered["se00_manifest"]["valid"] is False
    assert tampered["sealed_custody"]["present"] is False
    assert tampered["sealed_custody"]["access_log_empty"] is True
    assert "sealed_custody_access_log_empty" in {
        err["code"] for err in tampered["sealed_custody"]["errors"]
    }
    assert tampered["readiness"]["status"] == "NOT_READY"


def test_declared_manifest_unknown_case_and_split_conflict_fail_closed(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    _write_cve_built(root)
    inventory0 = inv.collect_inventory(root)
    manifest = _build_se00_manifest(inventory0)
    manifest["splits"]["fit"] = ["fx-1", "missing-case"]
    manifest["cases"].append(_manifest_case(inventory0, "juliet-case-1"))
    # duplicate case_id / unknown reference are both invalid; recompute hashes to isolate structure.
    manifest["cases"][0]["case_id"] = "fx-1"
    manifest["split_sha256"] = {
        split: inv.compute_se00_split_sha256(
            split,
            [
                next(c for c in manifest["cases"] if c["case_id"] == case_id)
                for case_id in manifest["splits"][split]
                if any(c["case_id"] == case_id for c in manifest["cases"])
            ],
        )
        for split in ("fit", "validation", "sealed_final_test")
    }
    _rehash(manifest)
    manifest_path = _write_manifest(tmp_path, manifest)
    inventory = inv.collect_inventory(root, se00_manifest_path=manifest_path, now=NOW)
    assert inventory["se00_manifest"]["valid"] is False
    assert inventory["se00_manifest"]["split_mapping_applied"] is False
    assert all(case["split"] is None for case in inventory["cases"])
    codes = {err["code"] for err in inventory["se00_manifest"]["errors"]}
    assert codes & {"se00_manifest_unknown_case", "invalid_cases", "unknown_case_reference"}
    assert inventory["sealed_custody"]["present"] is False
    assert inventory["readiness"]["status"] == "NOT_READY"


def test_per_case_declared_split_populates_without_manifest_and_conflict_is_reported(
    tmp_path: Path,
) -> None:
    root = build_repo(tmp_path)
    fixture_manifest = root / "fixtures" / "fx-1" / "fixture-manifest.json"
    data = _read_json(fixture_manifest)
    data["split"] = "fit"
    _write_json(fixture_manifest, data)
    inventory = inv.collect_inventory(root)
    fx1 = _case(inventory, "fx-1")
    assert fx1["split"] == "fit"
    assert fx1["split_source"] is not None and "fixture-manifest.json:split" in fx1["split_source"]
    assert inventory["summary"]["split_counts"] == {
        "fit": 1,
        "validation": 0,
        "sealed_final_test": 0,
    }
    assert inventory["summary"]["sealed_custody_present"] is False
    assert inventory["se00_manifest"]["supplied"] is False
    assert _case(inventory, "fx-2")["split"] is None
    assert inventory["readiness"]["status"] == "NOT_READY"
    gap_codes = {gap["code"] for gap in inventory["global_gaps"]}
    assert "sealed_custody_missing" in gap_codes
    assert "sealed_final_test_missing" in gap_codes
    assert "sealed_target_shortfall" in gap_codes

    # Conflicting declared split fields are not guessed.
    contract = root / "fixtures" / "fx-1" / "contract.json"
    contract_data = _read_json(contract)
    contract_data["split"] = "validation"
    _write_json(contract, contract_data)
    conflicted = inv.collect_inventory(root)
    fx1_conflict = _case(conflicted, "fx-1")
    assert fx1_conflict["split"] is None
    assert "split_conflict" in fx1_conflict["gaps"]
    assert conflicted["summary"]["split_counts"] == {
        "fit": 0,
        "validation": 0,
        "sealed_final_test": 0,
    }
    assert any("split conflict" in item for item in conflicted["readiness"]["blocking_gaps"])
    assert conflicted["readiness"]["status"] == "NOT_READY"


def test_binary_family_minimum_counts_only_explicit_families(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    for fixture_id in ("fx-1", "fx-2"):
        manifest_path = root / "fixtures" / fixture_id / "fixture-manifest.json"
        data = _read_json(manifest_path)
        data.pop("binary_family_id", None)
        _write_json(manifest_path, data)
    inventory = inv.collect_inventory(root)
    summary = inventory["summary"]
    assert summary["explicit_family_count"] == 0
    assert summary["explicit_family_case_count"] == 0
    assert summary["product_family_count"] == 1
    assert summary["fallback_family_count"] == 4
    assert summary["fallback_family_case_count"] == 4
    assert summary["resolved_family_count"] == 5
    bf = inventory["readiness"]["se_00_minima"]["binary_families"]
    assert bf["count"] == 0
    assert bf["minimum"] == 2
    assert bf["met"] is False
    assert bf["explicit_family_count"] == 0
    assert bf["fallback_family_count"] == 4
    assert bf["product_family_count"] == 1
    assert bf["resolved_family_count"] == 5
    assert any(
        "explicit binary family minimum not met" in item
        for item in inventory["readiness"]["blocking_gaps"]
    )
    gap = next(
        gap
        for gap in inventory["global_gaps"]
        if gap["code"] == "binary_families_explicit_minimum_unmet"
    )
    assert gap["count"] == 0
    assert gap["minimum"] == 2
    assert gap["fallback_family_count"] == 4
    assert gap["product_family_count"] == 1
    assert inventory["readiness"]["status"] == "NOT_READY"


def test_cli_declared_manifest_and_now_are_read_only_and_required(tmp_path: Path, capsys) -> None:
    root = build_repo(tmp_path)
    _write_cve_built(root)
    manifest = _build_se00_manifest(inv.collect_inventory(root))
    manifest_path = _write_manifest(tmp_path, manifest)
    before = _snapshot(root)
    out = tmp_path / "out" / "declared.json"
    out.parent.mkdir()
    rc = inv.main(
        [
            "--repo-root",
            str(root),
            "--format",
            "json",
            "--out",
            str(out),
            "--se00-manifest",
            str(manifest_path),
            "--now",
            NOW,
        ]
    )
    assert rc == 0
    assert _snapshot(root) == before
    parsed = json.loads(out.read_text(encoding="utf-8"))
    assert parsed["summary"]["split_counts"]["sealed_final_test"] == 3
    assert parsed["summary"]["sealed_custody_present"] is True
    assert parsed["se00_manifest"]["valid"] is True
    assert parsed["readiness"]["status"] == "NOT_READY"
    assert set(path.name for path in out.parent.iterdir()) == {"declared.json"}
    md = tmp_path / "out" / "declared.md"
    assert (
        inv.main(
            [
                "--repo-root",
                str(root),
                "--format",
                "markdown",
                "--out",
                str(md),
                "--se00-manifest",
                str(manifest_path),
                "--now",
                NOW,
            ]
        )
        == 0
    )
    markdown = md.read_text(encoding="utf-8")
    assert "Declared SE-00 manifest" in markdown
    assert "sealed_custody: present=yes" in markdown
    assert "| fx-1 | fixtures | fam-alpha | fit |" in markdown
    assert _snapshot(root) == before
    capsys.readouterr()


def test_custody_only_and_manifest_plus_external_custody_inputs(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    _write_cve_built(root)
    baseline = inv.collect_inventory(root)
    manifest = _build_se00_manifest(baseline)
    custody_records = manifest["custody"]
    custody_path = tmp_path / "declared-custody.json"
    _write_json(custody_path, custody_records)

    # Custody-only evidence: present but split hash unverified (no manifest => no splits).
    custody_only = inv.collect_inventory(root, se00_custody_path=custody_path, now=NOW)
    assert custody_only["summary"]["split_counts"] == {
        "fit": 0,
        "validation": 0,
        "sealed_final_test": 0,
    }
    assert custody_only["summary"]["sealed_custody_present"] is True
    custody = custody_only["sealed_custody"]
    assert custody["present"] is True
    assert custody["split_sha_verified"] is False
    assert custody_only["se00_manifest"]["supplied"] is False
    gap_codes = {gap["code"] for gap in custody_only["global_gaps"]}
    assert "sealed_custody_split_hash_unverified" in gap_codes
    assert "sealed_final_test_missing" in gap_codes
    assert any(
        "split hash unverified" in item for item in custody_only["readiness"]["blocking_gaps"]
    )
    assert custody_only["readiness"]["status"] == "NOT_READY"

    # Manifest with empty inline custody + explicit --se00-custody uses the external file,
    # verifies its split hashes against the manifest and maps splits.
    manifest2 = _build_se00_manifest(baseline)
    manifest2["custody"] = []
    _rehash(manifest2)
    manifest_path = _write_manifest(tmp_path, manifest2)
    combined = inv.collect_inventory(
        root,
        se00_manifest_path=manifest_path,
        se00_custody_path=custody_path,
        now=NOW,
    )
    assert combined["se00_manifest"]["valid"] is True
    assert combined["se00_manifest"]["split_mapping_applied"] is True
    assert combined["se00_manifest"]["custody_source"] == _rel_custody(custody_path, tmp_path)
    assert combined["summary"]["split_counts"] == {
        "fit": 1,
        "validation": 1,
        "sealed_final_test": 3,
    }
    assert combined["sealed_custody"]["present"] is True
    assert combined["sealed_custody"]["split_sha_verified"] is True
    assert combined["readiness"]["status"] == "NOT_READY"


def _rel_custody(path: Path, base: Path) -> str:
    # externally supplied custody paths are recorded relative to the scanned repo root;
    # in this test the custody file is outside the repo, so it is recorded absolute.
    return path.as_posix()


def _build_43_case_corpus(tmp_path: Path, *, extra_unmanifested: bool) -> tuple[Path, dict, str]:
    """43 fully populated b-line cases; option to leave one unmanifested."""
    root = tmp_path / "repo43"
    root.mkdir()
    (root / "fixtures").mkdir()
    _write_json(root / "fixtures" / "registry.json", {"schema_version": 1, "fixtures": []})
    base = root / "benchmark" / "b-line"
    cases_dir = base / "cases"
    case_ids = [f"juliet-clean-{index:02d}" for index in range(43)]
    family_cycle = ("fam-a", "fam-b")
    defect_cycle = ("stack-buffer-overflow", "heap-buffer-overflow")
    cwe_cycle = ("CWE-121", "CWE-122")
    manifest_entries: list[dict] = []
    for index, case_id in enumerate(case_ids):
        family = family_cycle[index % 2]
        defect = defect_cycle[index % 2]
        cwe = cwe_cycle[index % 2]
        binary = f"clean-bin-{index}".encode()
        digest = _sha(binary)
        case_dir = cases_dir / case_id
        _write_bytes(case_dir / "vuln.elf", binary)
        _write_json(
            case_dir / "fixture-manifest.json",
            {
                "fixture_id": case_id,
                "binary": {"path": "vuln.elf", "sha256": digest},
                "provenance": {"kind": "synthetic-bline"},
                "defect_class": defect,
                "cwe": cwe,
                "binary_family_id": family,
                "oracle_version": "oracle-v1",
            },
        )
        _write_json(
            case_dir / "contract.json",
            {
                "fixture_id": case_id,
                "binary_sha256": digest,
                "defect_class": defect,
                "cwe": cwe,
                "oracle_version": "oracle-v1",
            },
        )
        _write_json(case_dir / "cases" / "cases.json", {"fixture_id": case_id, "cases": []})
        if not (extra_unmanifested and index == 42):
            manifest_entries.append(_bline_entry(case_id, binary, defect=defect, cwe=cwe))
    _write_json(
        base / "manifest.json",
        {
            "schema_version": 1,
            "sources": {"juliet": {"license": "CC0 1.0 Universal (Public Domain Dedication)"}},
            "juliet_cases": manifest_entries,
            "cve_candidates": [],
        },
    )
    inventory = inv.collect_inventory(root)
    if extra_unmanifested:
        split_ids = {
            "fit": [case_ids[0]],
            "validation": [case_ids[1]],
            "sealed_final_test": case_ids[2:42],
        }
    else:
        split_ids = {
            "fit": [case_ids[0]],
            "validation": [case_ids[1]],
            "sealed_final_test": case_ids[2:43],
        }
    manifest = _build_se00_manifest_for(inventory, split_ids)
    return root, manifest, case_ids[-1]


def test_43_case_manifest_coverage_incomplete_is_not_ready_and_blocks(tmp_path: Path) -> None:
    root, manifest, extra_id = _build_43_case_corpus(tmp_path, extra_unmanifested=True)
    manifest_path = _write_manifest(tmp_path, manifest)
    inventory = inv.collect_inventory(root, se00_manifest_path=manifest_path, now=NOW)
    summary = inventory["summary"]
    readiness = inventory["readiness"]
    assert summary["total_cases"] == 43
    assert summary["split_counts"] == {"fit": 1, "validation": 1, "sealed_final_test": 40}
    assert summary["sealed_final_test_cases"] == 40
    assert readiness["status"] == "NOT_READY"
    assert readiness["v2_ready"] is False
    assert readiness["all_cases_have_exactly_one_split"] is False
    assert readiness["non_blocking_gaps"] == []
    assert "all reported gaps/errors block readiness" in readiness["non_blocking_policy"]
    extra = _case(inventory, extra_id)
    assert extra["split"] is None
    assert extra["prepared"] is False
    assert extra["supported"] is False
    assert "not_in_manifest" in extra["gaps"]
    assert "not_in_se00_manifest" in extra["gaps"]
    assert "missing_split" in extra["gaps"]
    assert "not_prepared" in extra["gaps"]
    assert "unsupported" in extra["gaps"]
    # Manifest structural split mapping still works for the 42 covered cases, but
    # manifest validity/coverage fails and readiness is blocked.
    info = inventory["se00_manifest"]
    assert info["structural_valid"] is True
    assert info["split_mapping_applied"] is True
    assert info["valid"] is False
    assert info["coverage_valid"] is False
    assert info["unmanifested_inventory_case_ids"] == [extra_id]
    assert "inventory_case_not_in_manifest" in {err["code"] for err in info["errors"]}
    gap_map = {gap["code"]: gap for gap in inventory["global_gaps"]}
    assert gap_map["inventory_case_not_in_manifest"]["count"] == 1
    assert gap_map["not_in_manifest"]["count"] == 1
    assert gap_map["not_in_se00_manifest"]["count"] == 1
    assert gap_map["missing_split"]["count"] == 1
    assert gap_map["se00_manifest_invalid"]["error_codes"]  # includes coverage error
    # Every global gap code and every case gap code must be blocking.
    blocking = "\n".join(readiness["blocking_gaps"])
    for code in gap_map:
        assert code in blocking, code
    for case in inventory["cases"]:
        for gap in case["gaps"]:
            assert gap in blocking, gap
    assert any(
        "inventory coverage" in item or "does not cover" in item
        for item in readiness["blocking_gaps"]
    )


def test_all_43_manifested_clean_corpus_is_ready(tmp_path: Path) -> None:
    root, manifest, _ = _build_43_case_corpus(tmp_path, extra_unmanifested=False)
    manifest_path = _write_manifest(tmp_path, manifest)
    inventory = inv.collect_inventory(root, se00_manifest_path=manifest_path, now=NOW)
    readiness = inventory["readiness"]
    assert inventory["summary"]["total_cases"] == 43
    assert inventory["summary"]["split_counts"] == {
        "fit": 1,
        "validation": 1,
        "sealed_final_test": 41,
    }
    assert inventory["se00_manifest"]["valid"] is True
    assert inventory["se00_manifest"]["coverage_valid"] is True
    assert inventory["sealed_custody"]["present"] is True
    assert inventory["global_gaps"] == []
    assert readiness["blocking_gaps"] == []
    assert readiness["non_blocking_gaps"] == []
    assert readiness["all_cases_have_exactly_one_split"] is True
    assert readiness["status"] == "READY"
    assert readiness["v2_ready"] is True
    assert all(case["gaps"] == [] for case in inventory["cases"])
    assert all(case["split"] in inv.KNOWN_SPLITS for case in inventory["cases"])


def test_manifest_hashes_are_byte_bound_to_actual_files(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    _write_cve_built(root)
    manifest = _build_se00_manifest(inv.collect_inventory(root))
    manifest_path = _write_manifest(tmp_path, manifest)
    baseline = inv.collect_inventory(root, se00_manifest_path=manifest_path, now=NOW)
    assert baseline["se00_manifest"]["valid"] is True
    assert baseline["se00_manifest"]["structural_valid"] is True
    fx1_manifest = next(case for case in manifest["cases"] if case["case_id"] == "fx-1")
    assert fx1_manifest["binary_sha256"] == _sha(
        (root / "fixtures" / "fx-1" / "vuln.elf").read_bytes()
    )
    assert fx1_manifest["contract_sha256"] == _sha(
        (root / "fixtures" / "fx-1" / "contract.json").read_bytes()
    )
    assert fx1_manifest["input_sha256"] == _sha(
        (root / "fixtures" / "fx-1" / "cases" / "cases.json").read_bytes()
    )
    for field, code in (
        ("binary_sha256", "manifest_binary_sha256_mismatch"),
        ("contract_sha256", "manifest_contract_sha256_mismatch"),
        ("input_sha256", "manifest_input_sha256_mismatch"),
    ):
        bad = copy.deepcopy(manifest)
        target = next(case for case in bad["cases"] if case["case_id"] == "fx-1")
        target[field] = "0" * 64
        bad = _reseal_manifest(bad)
        bad_path = _write_manifest(tmp_path, bad)
        result = inv.collect_inventory(root, se00_manifest_path=bad_path, now=NOW)
        info = result["se00_manifest"]
        assert info["structural_valid"] is False
        assert info["valid"] is False
        assert info["split_mapping_applied"] is False
        assert code in {err["code"] for err in info["errors"]}
        assert all(case["split"] is None for case in result["cases"])
        assert result["readiness"]["status"] == "NOT_READY"
        assert any(code in item for item in result["readiness"]["blocking_gaps"])


def test_manifest_missing_actual_binary_contract_or_input_fails_closed(
    tmp_path: Path,
) -> None:
    for label, rel_path, expected_code in (
        ("binary", "fixtures/fx-1/vuln.elf", "manifest_actual_binary_missing"),
        ("contract", "fixtures/fx-1/contract.json", "manifest_actual_contract_missing"),
        ("input", "fixtures/fx-1/cases/cases.json", "manifest_actual_input_missing"),
    ):
        base = tmp_path / ("missing-" + label)
        base.mkdir()
        root = build_repo(base)
        _write_cve_built(root)
        manifest = _build_se00_manifest(inv.collect_inventory(root))
        manifest_path = _write_manifest(base, manifest)
        (root / rel_path).unlink()
        result = inv.collect_inventory(root, se00_manifest_path=manifest_path, now=NOW)
        info = result["se00_manifest"]
        assert info["structural_valid"] is False, label
        assert info["valid"] is False
        assert info["split_mapping_applied"] is False
        assert expected_code in {err["code"] for err in info["errors"]}, label
        assert all(case["split"] is None for case in result["cases"])
        assert result["readiness"]["status"] == "NOT_READY"
        assert any(expected_code in item for item in result["readiness"]["blocking_gaps"])
        assert _case(result, "fx-1")["prepared"] is False


def test_cve_target_binary_escapes_and_sealed_labels_rejected_not_opened(
    tmp_path: Path,
) -> None:
    root = build_repo(tmp_path)
    sentinel = "SEALED-SENTINEL-DO-NOT-READ"
    fx1_sealed = root / "fixtures" / "fx-1" / "sealed_labels.json"
    _write_text(fx1_sealed, json.dumps({"expected": sentinel}))
    cve_dir = root / "benchmark" / "b-line" / "cases-cve" / "CVE-2099-0001"
    cve_dir.mkdir(parents=True, exist_ok=True)
    _write_text(cve_dir / "sealed_labels.json", json.dumps({"expected": sentinel}))
    (cve_dir / "target-link").symlink_to("../../../../fixtures/fx-1/sealed_labels.json")
    for target in (
        str(fx1_sealed),
        "../../../../fixtures/fx-1/sealed_labels.json",
        "sealed_labels.json",
        "target-link",
        {"path": "../../../../fixtures/fx-1/sealed_labels.json"},
        {"path": "sealed_labels.json"},
        {"path": str(fx1_sealed)},
    ):
        _write_cve_built(root, target_binary=target)
        inventory = inv.collect_inventory(root)
        cve = _case(inventory, "CVE-2099-0001")
        assert "invalid_target_binary_path" in cve["gaps"], target
        assert cve["binary_path"] == "benchmark/b-line/cases-cve/CVE-2099-0001/vuln.elf"
        assert cve["binary_sha256_actual"] == _sha(b"cve-bin")
        assert cve["prepared"] is True
        rendered = inv.render_json(inventory) + "\n" + inv.render_markdown(inventory)
        assert sentinel not in rendered
        assert inventory["safety"]["sealed_labels_opened"] is False
        assert inventory["readiness"]["v2_ready"] is False
        assert any(
            "invalid_target_binary_path" in item for item in inventory["readiness"]["blocking_gaps"]
        )
    # A safe relative nested target binary inside the case dir is allowed.
    target_path = cve_dir / "bin" / "target.elf"
    _write_bytes(target_path, b"safe-target-bin")
    _write_cve_built(root, target_binary="bin/target.elf")
    inventory = inv.collect_inventory(root)
    cve = _case(inventory, "CVE-2099-0001")
    assert "invalid_target_binary_path" not in cve["gaps"]
    assert cve["binary_path"] == "benchmark/b-line/cases-cve/CVE-2099-0001/bin/target.elf"
    assert cve["binary_sha256_actual"] == _sha(b"safe-target-bin")
    assert inventory["metadata_errors"] == []
    assert inventory["safety"]["sealed_labels_opened"] is False
    # Structured target_binary {"path": ...} is also safely contained.
    _write_cve_built(root, target_binary={"path": "bin/target.elf", "sha256": "0" * 64})
    inventory = inv.collect_inventory(root)
    cve = _case(inventory, "CVE-2099-0001")
    assert "invalid_target_binary_path" not in cve["gaps"]
    assert cve["binary_path"] == "benchmark/b-line/cases-cve/CVE-2099-0001/bin/target.elf"
    assert cve["binary_sha256_actual"] == _sha(b"safe-target-bin")


def test_unregistered_fixture_and_cve_not_prepared_or_supported_and_blocks(
    tmp_path: Path,
) -> None:
    root = build_repo(tmp_path)
    _write_fixture(
        root,
        "fx-unregistered",
        family="fam-x",
        defect="use-after-free",
        cwe="CWE-416",
        binary_data=b"fixture-bin-unregistered",
    )
    _write_cve_built(root, cve="CVE-2099-9999")
    inventory = inv.collect_inventory(root)
    case = _case(inventory, "fx-unregistered")
    assert case["prepared"] is False
    assert case["supported"] is False
    assert "missing_registry_entry" in case["gaps"]
    assert "not_prepared" in case["gaps"]
    assert "unsupported" in case["gaps"]
    assert "unregistered" in case["unsupported_reason"]
    cve = _case(inventory, "CVE-2099-9999")
    assert cve["prepared"] is False
    assert cve["supported"] is False
    assert "unregistered_cve" in cve["gaps"]
    assert "not_prepared" in cve["gaps"]
    assert "unsupported" in cve["gaps"]
    assert "unregistered" in cve["unsupported_reason"]
    readiness = inventory["readiness"]
    assert readiness["status"] == "NOT_READY"
    gap_map = {gap["code"]: gap for gap in inventory["global_gaps"]}
    for code in (
        "missing_registry_entry",
        "unregistered_cve",
        "not_prepared",
        "unsupported",
        "missing_split",
    ):
        assert code in gap_map
        assert any(code in item for item in readiness["blocking_gaps"])


def test_oracle_version_conflict_stays_unresolved_and_blocks(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    contract_path = root / "fixtures" / "fx-1" / "contract.json"
    contract = _read_json(contract_path)
    contract["oracle_version"] = "oracle-v2"
    _write_json(contract_path, contract)
    inventory = inv.collect_inventory(root)
    fx1 = _case(inventory, "fx-1")
    assert fx1["oracle_version"] is None
    assert set(fx1["oracle_version_candidates"]) == {"oracle-v1", "oracle-v2"}
    assert "oracle_version_conflict" in fx1["gaps"]
    assert "missing_oracle_version" not in fx1["gaps"]
    assert inventory["summary"]["oracle_version_present_cases"] == 1
    assert inventory["readiness"]["status"] == "NOT_READY"
    assert any(
        "oracle_version_conflict" in item for item in inventory["readiness"]["blocking_gaps"]
    )
    assert any(gap["code"] == "oracle_version_conflict" for gap in inventory["global_gaps"])
    assert "oracle-v2" not in inventory["readiness"]["se_00_minima"]


def test_defect_class_conflict_stays_unresolved_and_blocks(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    contract_path = root / "fixtures" / "fx-1" / "contract.json"
    contract = _read_json(contract_path)
    contract["defect_class"] = "use-after-free"
    _write_json(contract_path, contract)
    inventory = inv.collect_inventory(root)
    fx1 = _case(inventory, "fx-1")
    assert fx1["defect_class"] is None
    assert fx1["defect_class_ambiguous"] is True
    assert set(fx1["defect_class_candidates"]) == {
        "stack-buffer-overflow",
        "use-after-free",
    }
    assert "defect_class_conflict" in fx1["gaps"]
    assert "missing_defect_class" not in fx1["gaps"]
    assert inv._defect_key(fx1) == "UNRESOLVED"
    assert "use-after-free" not in inventory["counts_by_defect_class"]
    assert inventory["readiness"]["status"] == "NOT_READY"
    assert any("defect_class_conflict" in item for item in inventory["readiness"]["blocking_gaps"])
    assert any(gap["code"] == "defect_class_conflict" for gap in inventory["global_gaps"])


def test_declared_evidence_requires_explicit_now_and_has_no_wall_clock(
    tmp_path: Path, capsys
) -> None:
    root = build_repo(tmp_path)
    _write_cve_built(root)
    manifest = _build_se00_manifest(inv.collect_inventory(root))
    manifest_path = _write_manifest(tmp_path, manifest)
    custody_path = tmp_path / "custody.json"
    _write_json(custody_path, manifest["custody"])
    with pytest.raises(ValueError, match="explicit now"):
        inv.collect_inventory(root, se00_manifest_path=manifest_path)
    with pytest.raises(ValueError, match="explicit now"):
        inv.collect_inventory(root, se00_custody_path=custody_path)
    with pytest.raises(ValueError, match="timezone-aware"):
        inv.collect_inventory(root, se00_manifest_path=manifest_path, now="not-a-date")
    out = tmp_path / "out" / "missing-now.json"
    out.parent.mkdir()
    rc = inv.main(
        [
            "--repo-root",
            str(root),
            "--format",
            "json",
            "--out",
            str(out),
            "--se00-manifest",
            str(manifest_path),
        ]
    )
    assert rc == 2
    assert not out.exists()
    captured = capsys.readouterr()
    assert "--now" in captured.err
    rc = inv.main(
        [
            "--repo-root",
            str(root),
            "--format",
            "json",
            "--out",
            str(out),
            "--se00-manifest",
            str(manifest_path),
            "--now",
            "not-a-date",
        ]
    )
    assert rc == 2
    assert not out.exists()
    capsys.readouterr()
    # Without declared evidence, no wall-clock is consulted or recorded.
    plain1 = inv.collect_inventory(root)
    plain2 = inv.collect_inventory(root)
    assert plain1 == plain2
    assert plain1["se00_manifest"]["checked_at"] is None
    assert plain1["sealed_custody"]["checked_at"] is None
    assert inv.render_json(plain1) == inv.render_json(plain2)
    # Explicit now is recorded and evaluates custody deterministically.
    ok = inv.collect_inventory(root, se00_manifest_path=manifest_path, now=NOW)
    assert ok["se00_manifest"]["checked_at"] == NOW
    assert ok["se00_manifest"]["valid"] is True


def test_provenance_requires_actual_source_or_structured_provenance(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    cve_dir = root / "benchmark" / "b-line" / "cases-cve" / "CVE-2099-0001"
    cve_dir.mkdir(parents=True, exist_ok=True)
    _write_text(cve_dir / "build.sh", "#!/bin/sh")
    inventory = inv.collect_inventory(root)
    cve = _case(inventory, "CVE-2099-0001")
    assert cve["source_provenance"] == []
    assert cve["provenance_present"] is False
    assert "missing_provenance" in cve["gaps"]
    assert inventory["summary"]["provenance_present_cases"] == 4
    # Actual source reference/hash counts as provenance.
    _write_cve_built(root, provenance=False)
    contract_path = cve_dir / "contract.json"
    contract = _read_json(contract_path)
    contract["source_ref"] = "https://example.invalid/cve-2099-0001"
    contract["source_sha256"] = _sha(b"source")
    _write_json(contract_path, contract)
    with_source = inv.collect_inventory(root)
    cve_source = _case(with_source, "CVE-2099-0001")
    assert cve_source["provenance_present"] is True
    assert any("source_ref+sha256" in item for item in cve_source["source_provenance"])
    assert "missing_provenance" not in cve_source["gaps"]
    assert with_source["summary"]["provenance_present_cases"] == 5
    # Structured provenance counts as provenance.
    _write_cve_built(root, provenance=True)
    structured = inv.collect_inventory(root)
    cve_structured = _case(structured, "CVE-2099-0001")
    assert cve_structured["provenance_present"] is True
    assert any(":provenance" in item for item in cve_structured["source_provenance"])
    assert structured["summary"]["provenance_present_cases"] == 5
