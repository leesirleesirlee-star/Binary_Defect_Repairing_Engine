"""Tests for the read-only SE-00/06B V2 corpus inventory script."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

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
    assert summary["provenance_present_cases"] == 5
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
    assert fx1["gaps"] == []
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
    assert extra_case["prepared"] is True
    assert extra_case["supported"] is True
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


def _manifest_case(inventory: dict, case_id: str) -> dict:
    case = _case(inventory, case_id)
    return {
        "case_id": case_id,
        "binary_family_id": case["binary_family_id"] or ("family-" + case_id),
        "binary_sha256": case["binary_sha256_actual"] or _sha(("binary-" + case_id).encode()),
        "defect_class": case["defect_class"] or (case["cwe"][0] if case["cwe"] else "CWE-787"),
        "license": "CC0-1.0",
        "contract_sha256": case["contract_sha256"] or _sha(("contract-" + case_id).encode()),
        "input_sha256": case["input_sha256"] or _sha(("input-" + case_id).encode()),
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


def _build_se00_manifest(inventory: dict) -> dict:
    split_ids = {
        "fit": ["fx-1"],
        "validation": ["fx-2"],
        "sealed_final_test": ["juliet-case-1", "juliet-case-2", "CVE-2099-0001"],
    }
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
        "splits": split_ids,
        "split_sha256": split_sha,
        "custody": custody,
    }
    manifest["manifest_sha256"] = inv.compute_se00_manifest_sha256(manifest)
    return manifest


def _write_manifest(tmp_path: Path, manifest: dict) -> Path:
    manifest_path = tmp_path / "declared-se00-manifest.json"
    _write_json(manifest_path, manifest)
    return manifest_path


def _rehash(manifest: dict) -> dict:
    manifest["manifest_sha256"] = inv.compute_se00_manifest_sha256(manifest)
    return manifest


def test_declared_se00_manifest_populates_splits_and_sealed_custody(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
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


def test_cli_declared_manifest_and_now_are_read_only_and_optional(tmp_path: Path, capsys) -> None:
    root = build_repo(tmp_path)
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


_ALINE_CLASSES = (
    ("stack-buffer-overflow", "CWE-121", "stack"),
    ("heap-buffer-overflow", "CWE-122", "heap"),
    ("null-pointer-dereference", "CWE-476", "null"),
    ("use-after-free", "CWE-416", "uaf"),
    ("uncontrolled-format-string", "CWE-134", "fmt"),
    ("buffer-over-read", "CWE-125", "overread"),
)


def _add_aline(
    root: Path,
    *,
    count: int = 60,
    reuse_count: int = 2,
    reuse_fixture: str = "fx-1",
) -> None:
    base = root / "benchmark" / "a-line"
    base.mkdir(parents=True, exist_ok=True)
    reuse_binary = (root / "fixtures" / reuse_fixture / "vuln.elf").read_bytes()
    registry_entries = []
    manifest_cases = []
    reused = 0
    for index in range(count):
        defect, cwe, slug = _ALINE_CLASSES[index % len(_ALINE_CLASSES)]
        case_id = f"a-line-{slug}-c{16 + index:03d}-v{index % 10:02d}"
        case_dir = base / case_id
        if slug == "fmt" and reused < reuse_count:
            binary_data = reuse_binary
            reused += 1
        else:
            binary_data = f"aline-bin-{index}".encode()
        digest = _sha(binary_data)
        _write_bytes(case_dir / "vuln.elf", binary_data)
        _write_json(
            case_dir / "fixture-manifest.json",
            {
                "fixture_id": case_id,
                "binary": {"path": "vuln.elf", "sha256": digest},
                "provenance": {
                    "kind": "builder-injected-assembly",
                    "base_fixture": "stack-overflow-01",
                },
                "defect_class": defect,
                "cwe": cwe,
            },
        )
        _write_json(
            case_dir / "contract.json",
            {
                "fixture_id": case_id,
                "binary_sha256": digest,
                "defect_class": defect,
                "cwe": cwe,
            },
        )
        _write_json(case_dir / "cases" / "cases.json", {"fixture_id": case_id, "cases": []})
        registry_entries.append(
            {
                "fixture_id": case_id,
                "defect_class": defect,
                "cwe": cwe,
                "evidence": "static_only",
                "primitives": ["static_only"],
            }
        )
        manifest_cases.append(
            {
                "case_id": case_id,
                "dir": case_id,
                "class": defect,
                "cwe": cwe,
                "sha256": {"vuln.elf": digest},
            }
        )
    _write_json(
        base / "registry.json",
        {"schema_version": 1, "fixtures": registry_entries},
    )
    _write_json(
        base / "manifest.json",
        {"schema_version": 1, "corpus": "a-line", "cases": manifest_cases},
    )


def test_aline_counts_reuse_static_only_denominator_and_gaps(tmp_path: Path) -> None:
    root = build_repo(tmp_path)
    _add_aline(root, count=60, reuse_count=2, reuse_fixture="fx-1")
    inventory = inv.collect_inventory(root)
    summary = inventory["summary"]
    aline_cases = [case for case in inventory["cases"] if case["source"] == "benchmark_aline"]
    assert len(aline_cases) == 60
    assert summary["total_cases"] == 65
    assert summary["cases_by_source"] == {
        "benchmark_aline": 60,
        "benchmark_bline": 2,
        "benchmark_cve": 1,
        "fixtures": 2,
    }
    assert inventory["hard_pool"] == {
        "total": 64,
        "non_aline": 4,
        "aline": 60,
        "reconciles": True,
        "definition": (
            "prepared executable candidate cases = non-a-line prepared cases + "
            "benchmark/a-line prepared cases"
        ),
        "note": (
            "hard pool includes static_only a-line cases whose inclusion requires an "
            "M1/Owner decision; hard pool is not a sealed/readiness/SUPPORTED claim"
        ),
    }
    assert summary["hard_pool_cases"] == 64
    assert summary["non_aline_prepared_cases"] == 4
    assert summary["a_line_cases"] == 60
    assert summary["a_line_hard_pool_cases"] == 60
    assert summary["hard_pool_reconciles"] is True
    assert summary["prepared_cases"] == 64
    assert summary["supported_cases"] == 4
    assert summary["prepared_supported_cases"] == 4
    assert summary["static_only_cases"] == 60
    assert summary["decision_pending_cases"] == 60
    assert summary["a_line_decision_pending"] is True
    assert summary["contract_sha_available_cases"] == 64
    assert summary["input_sha_available_cases"] == 64
    assert summary["license_present_cases"] == 4
    assert summary["oracle_version_present_cases"] == 2
    assert summary["binary_sha_verified_cases"] == 64
    assert summary["distinct_binary_sha256_count"] == 62
    assert summary["distinct_family_count"] == 6
    assert summary["distinct_defect_class_count"] == 7
    assert inventory["counts_by_family"][inv.A_LINE_FAMILY_ID] == 60
    assert inventory["a_line"]["case_count"] == 60
    assert inventory["a_line"]["homologous_family_id"] == inv.A_LINE_FAMILY_ID
    assert inventory["a_line"]["homologous_family_count"] == 1
    assert inventory["a_line"]["static_only_cases"] == 60
    assert inventory["a_line"]["prepared_cases"] == 60
    assert inventory["a_line"]["supported_cases"] == 0
    assert inventory["a_line"]["license_present_cases"] == 0
    assert inventory["a_line"]["oracle_version_present_cases"] == 0
    assert inventory["a_line"]["contract_sha_available_cases"] == 60
    assert inventory["a_line"]["input_sha_available_cases"] == 60
    assert inventory["a_line"]["binary_sha_verified_cases"] == 60
    assert inventory["a_line"]["distinct_binary_sha256_count"] == 59
    assert inventory["a_line"]["binary_reuse_cases"] == 2
    assert len(inventory["a_line"]["binary_reuse_case_ids"]) == 2
    assert inventory["a_line"]["binary_reuse_with"] == ["fixtures/fx-1"]
    assert inventory["a_line"]["decision_pending"] is True
    assert inventory["a_line"]["decision"] == "pending_m1_owner_decision"
    assert inventory["a_line"]["decision_requires"] == ["M1", "Owner"]
    for case in aline_cases:
        assert case["binary_family_id"] == inv.A_LINE_FAMILY_ID
        assert case["family_basis"] == inv.A_LINE_FAMILY_BASIS
        assert case["family_candidates"] == [inv.A_LINE_FAMILY_ID]
        assert case["static_only"] is True
        assert case["decision_pending"] is True
        assert case["family_decision_pending"] is True
        assert case["prepared"] is True
        assert case["supported"] is False
        assert "static_only" in case["gaps"]
        assert "a_line_decision_pending" in case["gaps"]
        assert "missing_license" in case["gaps"]
        assert "missing_oracle_version" in case["gaps"]
        assert "family_not_explicit" not in case["gaps"]
    reused = sorted(
        case["case_id"] for case in aline_cases if "binary_reuse_with_non_aline" in case["gaps"]
    )
    assert len(reused) == 2
    assert inventory["a_line"]["binary_reuse_case_ids"] == reused
    reuse_cases = [case for case in aline_cases if case["case_id"] in reused]
    for case in reuse_cases:
        assert "fixtures/fx-1" in case["binary_reuse_with"]
    assert all("binary_reuse_with_non_aline" in c["gaps"] for c in reuse_cases)
    fx1 = _case(inventory, "fx-1")
    assert "binary_reuse_with_aline" in fx1["gaps"]
    reuse_groups = [g for g in inventory["binary_reuse_groups"] if g["cross_source"]]
    assert len(reuse_groups) == 1
    assert reuse_groups[0]["cross_family"] is True
    assert set(reuse_groups[0]["case_ids"]) == {"fx-1", *reused}
    assert inventory["decision_pending"]["a_line_inclusion"]["pending"] is True
    assert inventory["decision_pending"]["a_line_inclusion"]["requires"] == ["M1", "Owner"]
    assert inventory["decision_pending"]["a_line_inclusion"]["blocks_readiness"] is True
    assert inventory["decision_pending"]["a_line_family_assignment"]["pending"] is True
    assert inventory["decision_pending"]["a_line_family_assignment"]["family_id"] == (
        inv.A_LINE_FAMILY_ID
    )
    readiness = inventory["readiness"]
    assert readiness["status"] == "NOT_READY"
    assert readiness["v2_ready"] is False
    assert readiness["a_line_inclusion_pending"] is True
    assert readiness["a_line_inclusion_requires"] == ["M1", "Owner"]
    assert readiness["se_00_minima"]["a_line_inclusion_decision_pending"] is True
    assert any("a-line inclusion/decision pending" in item for item in readiness["blocking_gaps"])
    assert any("a-line binary reuse" in item for item in readiness["blocking_gaps"])
    assert any("sealed_final_test" in item for item in readiness["blocking_gaps"])
    gap_map = {gap["code"]: gap for gap in inventory["global_gaps"]}
    assert gap_map["a_line_inclusion_pending_decision"]["decision_pending"] is True
    assert gap_map["a_line_inclusion_pending_decision"]["requires"] == ["M1", "Owner"]
    assert gap_map["a_line_family_assignment_pending_decision"]["family_id"] == (
        inv.A_LINE_FAMILY_ID
    )
    assert gap_map["a_line_static_only_cases"]["count"] == 60
    assert gap_map["a_line_binary_reuse_cases"]["count"] == 2
    assert gap_map["a_line_binary_reuse_cases"]["case_ids"] == reused
    assert gap_map["a_line_decision_pending"]["count"] == 60
    assert gap_map["static_only"]["count"] == 60
    assert gap_map["binary_reuse_with_non_aline"]["count"] == 2
    assert gap_map["binary_reuse_with_aline"]["count"] == 1
    assert inventory["metadata_errors"] == []


def test_aline_absent_keeps_zero_reconciliation_and_backwards_compatible_gaps(
    tmp_path: Path,
) -> None:
    root = build_repo(tmp_path)
    inventory = inv.collect_inventory(root)
    assert inventory["a_line"]["present"] is False
    assert inventory["a_line"]["case_count"] == 0
    assert inventory["a_line"]["decision_pending"] is False
    assert inventory["hard_pool"]["total"] == 4
    assert inventory["hard_pool"]["non_aline"] == 4
    assert inventory["hard_pool"]["aline"] == 0
    assert inventory["hard_pool"]["reconciles"] is True
    assert inventory["readiness"]["a_line_inclusion_pending"] is False
    assert not any("a-line" in item for item in inventory["readiness"]["blocking_gaps"])
    gap_codes = {gap["code"] for gap in inventory["global_gaps"]}
    assert "a_line_inclusion_pending_decision" not in gap_codes
    assert "a_line_binary_reuse_cases" not in gap_codes


def test_repository_aline_reconciliation_89_29_60() -> None:
    root = Path(__file__).resolve().parents[2]
    inventory = inv.collect_inventory(root)
    summary = inventory["summary"]
    readiness = inventory["readiness"]
    assert summary["total_cases"] == 154
    assert summary["cases_by_source"] == {
        "benchmark_aline": 60,
        "benchmark_bline": 44,
        "benchmark_cve": 41,
        "fixtures": 9,
    }
    assert inventory["hard_pool"] == {
        "total": 89,
        "non_aline": 29,
        "aline": 60,
        "reconciles": True,
        "definition": (
            "prepared executable candidate cases = non-a-line prepared cases + "
            "benchmark/a-line prepared cases"
        ),
        "note": (
            "hard pool includes static_only a-line cases whose inclusion requires an "
            "M1/Owner decision; hard pool is not a sealed/readiness/SUPPORTED claim"
        ),
    }
    assert summary["hard_pool_cases"] == 89
    assert summary["non_aline_prepared_cases"] == 29
    assert summary["a_line_cases"] == 60
    assert summary["a_line_hard_pool_cases"] == 60
    assert summary["hard_pool_reconciles"] is True
    assert summary["prepared_cases"] == 89
    assert summary["supported_cases"] == 26
    assert summary["prepared_supported_cases"] == 26
    assert summary["metadata_complete_supported_cases"] == 0
    assert summary["distinct_family_count"] == 91
    assert summary["distinct_defect_class_count"] == 33
    assert summary["distinct_binary_sha256_count"] == 111
    assert summary["binary_sha_verified_cases"] == 114
    assert summary["contract_sha_available_cases"] == 89
    assert summary["input_sha_available_cases"] == 89
    assert summary["license_present_cases"] == 44
    assert summary["provenance_present_cases"] == 154
    assert summary["oracle_version_present_cases"] == 0
    assert summary["static_only_cases"] == 62
    assert summary["decision_pending_cases"] == 60
    assert summary["a_line_decision_pending"] is True
    assert summary["sealed_final_test_cases"] == 0
    assert summary["sealed_custody_present"] is False
    aline_cases = [case for case in inventory["cases"] if case["source"] == "benchmark_aline"]
    assert len(aline_cases) == 60
    assert {case["binary_family_id"] for case in aline_cases} == {inv.A_LINE_FAMILY_ID}
    assert {case["family_basis"] for case in aline_cases} == {inv.A_LINE_FAMILY_BASIS}
    assert {case["static_only"] for case in aline_cases} == {True}
    assert {case["decision_pending"] for case in aline_cases} == {True}
    assert {case["family_decision_pending"] for case in aline_cases} == {True}
    assert {case["prepared"] for case in aline_cases} == {True}
    assert {case["supported"] for case in aline_cases} == {False}
    assert {case["license_present"] for case in aline_cases} == {False}
    assert {case["oracle_version"] for case in aline_cases} == {None}
    assert {case["binary_sha256_verified"] for case in aline_cases} == {True}
    for case in aline_cases:
        assert case["contract_sha256"]
        assert case["input_sha256"]
        assert "missing_license" in case["gaps"]
        assert "missing_oracle_version" in case["gaps"]
        assert "static_only" in case["gaps"]
        assert "a_line_decision_pending" in case["gaps"]
    a_line = inventory["a_line"]
    assert a_line["present"] is True
    assert a_line["case_count"] == 60
    assert a_line["hard_pool_case_count"] == 60
    assert a_line["homologous_family_id"] == inv.A_LINE_FAMILY_ID
    assert a_line["homologous_family_count"] == 1
    assert a_line["static_only_cases"] == 60
    assert a_line["prepared_cases"] == 60
    assert a_line["supported_cases"] == 0
    assert a_line["license_present_cases"] == 0
    assert a_line["oracle_version_present_cases"] == 0
    assert a_line["contract_sha_available_cases"] == 60
    assert a_line["input_sha_available_cases"] == 60
    assert a_line["binary_sha_verified_cases"] == 60
    assert a_line["distinct_binary_sha256_count"] == 59
    assert a_line["binary_reuse_cases"] == 2
    assert a_line["binary_reuse_case_ids"] == [
        "a-line-fmt-c15-v04",
        "a-line-fmt-c31-v00",
    ]
    assert a_line["binary_reuse_with"] == ["fixtures/format-string-01"]
    assert a_line["decision_pending"] is True
    assert a_line["decision"] == "pending_m1_owner_decision"
    assert a_line["decision_requires"] == ["M1", "Owner"]
    reused_cases = [case for case in aline_cases if "binary_reuse_with_non_aline" in case["gaps"]]
    assert sorted(case["case_id"] for case in reused_cases) == a_line["binary_reuse_case_ids"]
    for case in reused_cases:
        assert "fixtures/format-string-01" in case["binary_reuse_with"]
        assert "benchmark/a-line/" in " ".join(case["binary_reuse_with"])
    format_string = _case(inventory, "format-string-01")
    assert "binary_reuse_with_aline" in format_string["gaps"]
    assert format_string["binary_reuse_peer_case_ids"] == [
        "a-line-fmt-c15-v04",
        "a-line-fmt-c31-v00",
    ]
    cross_source_groups = [
        group for group in inventory["binary_reuse_groups"] if group["cross_source"]
    ]
    assert len(cross_source_groups) == 1
    assert cross_source_groups[0]["binary_sha256"] == format_string["binary_sha256_actual"]
    assert cross_source_groups[0]["cross_family"] is True
    assert set(cross_source_groups[0]["case_ids"]) == {
        "a-line-fmt-c15-v04",
        "a-line-fmt-c31-v00",
        "format-string-01",
    }
    assert inventory["counts_by_family"][inv.A_LINE_FAMILY_ID] == 60
    assert inventory["counts_by_defect_class"]["buffer-over-read"] == 18
    assert inventory["counts_by_defect_class"]["heap-buffer-overflow"] == 19
    assert inventory["counts_by_defect_class"]["null-pointer-dereference"] == 18
    assert inventory["counts_by_defect_class"]["stack-buffer-overflow"] == 18
    assert inventory["counts_by_defect_class"]["uncontrolled-format-string"] == 21
    assert inventory["counts_by_defect_class"]["use-after-free"] == 17
    decision = inventory["decision_pending"]
    assert decision["a_line_inclusion"]["pending"] is True
    assert decision["a_line_inclusion"]["requires"] == ["M1", "Owner"]
    assert decision["a_line_inclusion"]["cases"] == 60
    assert decision["a_line_inclusion"]["blocks_readiness"] is True
    assert decision["a_line_family_assignment"]["pending"] is True
    assert decision["a_line_family_assignment"]["family_id"] == inv.A_LINE_FAMILY_ID
    checks = readiness["se_00_minima"]
    bf = checks["binary_families"]
    assert bf["count"] == 0
    assert bf["minimum"] == 2
    assert bf["met"] is False
    assert bf["basis"] == "explicit_family_metadata_only"
    assert bf["explicit_family_count"] == 0
    assert bf["product_family_count"] == 38
    assert bf["fallback_family_count"] == 52
    assert bf["a_line_pending_family_count"] == 1
    assert bf["resolved_family_count"] == 91
    assert bf["fallback_family_case_count"] == 53
    assert bf["product_family_case_count"] == 41
    assert bf["a_line_pending_family_case_count"] == 60
    assert summary["explicit_family_count"] == 0
    assert summary["product_family_count"] == 38
    assert summary["fallback_family_count"] == 52
    assert summary["a_line_pending_family_count"] == 1
    assert summary["fallback_family_case_count"] == 53
    assert any(
        "explicit binary family minimum not met" in item for item in readiness["blocking_gaps"]
    )
    assert checks["defect_classes"] == {"count": 33, "minimum": 2, "met": True}
    assert checks["sealed_final_test_cases"] == {
        "count": 0,
        "minimum": 40,
        "shortfall": 40,
        "met": False,
    }
    assert checks["a_line_inclusion_decision_pending"] is True
    assert readiness["status"] == "NOT_READY"
    assert readiness["v2_ready"] is False
    assert readiness["a_line_inclusion_pending"] is True
    assert readiness["a_line_inclusion_requires"] == ["M1", "Owner"]
    assert any("a-line inclusion/decision pending" in item for item in readiness["blocking_gaps"])
    assert any("a-line binary reuse" in item for item in readiness["blocking_gaps"])
    assert any("sealed_final_test" in item for item in readiness["blocking_gaps"])
    gap_map = {gap["code"]: gap for gap in inventory["global_gaps"]}
    assert gap_map["sealed_target_shortfall"]["shortfall"] == 40
    assert gap_map["prepared_supported_candidate_shortfall"]["actual"] == 26
    assert gap_map["a_line_inclusion_pending_decision"]["decision_pending"] is True
    assert gap_map["a_line_inclusion_pending_decision"]["requires"] == ["M1", "Owner"]
    assert gap_map["a_line_static_only_cases"]["count"] == 60
    assert gap_map["a_line_binary_reuse_cases"]["count"] == 2
    assert gap_map["a_line_binary_reuse_cases"]["case_ids"] == a_line["binary_reuse_case_ids"]
    assert gap_map["a_line_decision_pending"]["count"] == 60
    assert gap_map["static_only"]["count"] == 62
    assert gap_map["binary_reuse_with_non_aline"]["count"] == 2
    assert gap_map["binary_reuse_with_aline"]["count"] == 1
    assert gap_map["missing_license"]["count"] == 110
    assert gap_map["missing_oracle_version"]["count"] == 154
    assert gap_map["family_not_explicit"]["count"] == 53
    assert inventory["metadata_errors"] == []
    markdown = inv.render_markdown(inventory)
    assert "## a-line follow-up (benchmark/a-line, SE-00/06C)" in markdown
    assert "| non-a-line prepared | 29 |" in markdown
    assert "| benchmark/a-line prepared | 60 |" in markdown
    assert "| hard pool total | 89 |" in markdown
    assert "a-line inclusion/decision pending" in markdown
