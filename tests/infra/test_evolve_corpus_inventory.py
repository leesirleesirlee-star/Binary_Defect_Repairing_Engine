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
    assert checks["binary_families"] == {"count": 5, "minimum": 2, "met": True}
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
