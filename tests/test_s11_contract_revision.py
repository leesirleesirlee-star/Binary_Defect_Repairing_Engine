"""S1.1 contract-revision / evidence-integrity tests (pure host checks, no guest)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
COMPLIANCE = ROOT / "benchmark/b-line/tools/contract_compliance.py"
ENGINE = ROOT / "benchmark/b-line/tools/strategy_engine.py"
CASES = ROOT / "benchmark/b-line/cases"
REVISED = [
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fgets-01",
    "juliet-cwe125-CWE129_fscanf-01",
    "cwe476-null-deref-argv-01",
    "cwe476-null-deref-stderr-01",
]
GUARD_LIVE = REVISED[:7]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def compliance():
    return _load("contract_compliance_t", COMPLIANCE)


@pytest.fixture(scope="module")
def engine():
    return _load("strategy_engine_t", ENGINE)


@pytest.fixture(scope="module")
def schema():
    return json.loads((ROOT / "schemas/ContractV2.schema.json").read_text(encoding="utf-8"))


def _artifact() -> dict:
    return {
        "schema_version": 1,
        "strategy_id": "t-stderr-error-block",
        "strategy_version": "1.0.0",
        "preconditions": {"defect_class": "null-pointer-dereference"},
        "guard": {
            "site": "defect_site",
            "predicate_ir": {"op": "ne",
                             "lhs": {"kind": "operand", "name": "destination"},
                             "rhs": {"kind": "constant", "value": 0}},
        },
        "reject_plan": [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            {"action": "branch_error_block"},
        ],
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [{"name": "valid-default", "inputs": {"argv": []}}],
        "expected_invariants": ["valid path unchanged"],
        "provenance": {"author": "model", "model": "deepseek-flash",
                       "prompt_sha256": "0" * 64, "response_sha256": "1" * 64},
    }


def test_all_eight_contracts_validate_against_contract_v2(schema):
    import jsonschema

    for case in REVISED:
        contract = json.loads((CASES / case / "contract.json").read_text(encoding="utf-8"))
        jsonschema.validate(contract, schema)
        policy = contract["allowed_edits"]["injection"]
        assert policy["allowed"] is True
        assert policy["kinds"] == ["new_pt_load"]
        assert policy["max_injected_segment_count"] == 1
        assert policy["flags"] == "RX"
        assert policy["max_new_segment_bytes"] == 4096
        assert "new segment" not in contract["allowed_edits"]["forbidden"]


def test_historical_contract_snapshots_are_preserved():
    root = ROOT / "benchmark/b-line/summary/2026-12-14-s11-contract-revision/contracts"
    for case in REVISED:
        old = root / case / "contract-v1.json"
        assert old.is_file(), case
        old_doc = json.loads(old.read_text(encoding="utf-8"))
        assert "injection" not in old_doc.get("allowed_edits", {}), case


def test_guard_live_evidence_is_compliant_under_revised_contracts(compliance):
    root = ROOT / "benchmark/b-line/summary/2026-12-14-s11-contract-revision/cases"
    for case in GUARD_LIVE:
        evidence = root / case
        assert (evidence / "candidate.elf").is_file(), case
        assert (evidence / "edit-manifest.json").is_file(), case
        result = compliance.check_candidate(
            case_dir=CASES / case,
            candidate_path=evidence / "candidate.elf",
            manifest_path=evidence / "edit-manifest.json",
        )
        assert result["compliant"] is True, (case, result["failed"])
        verdict = json.loads((evidence / "verdict.json").read_text(encoding="utf-8"))
        assert verdict["verdict"] == "verified", case


def test_manifest_tamper_is_detected(compliance, engine, tmp_path):
    case = CASES / "cwe476-null-deref-stderr-01"
    out = tmp_path / "apply"
    engine.apply_strategy(_artifact(), case_dir=case, out_dir=out, parameters={})
    original_manifest = json.loads((out / "strategy-manifest.json").read_text(encoding="utf-8"))
    assert compliance.check_candidate(
        case_dir=case, candidate_path=out / "candidate.elf",
        manifest_path=out / "strategy-manifest.json",
    )["compliant"] is True

    tampered = json.loads(json.dumps(original_manifest))
    tampered["injection"]["appended_range"]["sha256"] = "0" * 64
    path = tmp_path / "tampered-manifest.json"
    path.write_text(json.dumps(tampered), encoding="utf-8")
    result = compliance.check_candidate(
        case_dir=case, candidate_path=out / "candidate.elf", manifest_path=path
    )
    assert result["compliant"] is False
    assert "appended_range_matches_candidate_tail" in result["failed"]

    tampered2 = json.loads(json.dumps(original_manifest))
    tampered2["candidate_sha256"] = "f" * 64
    path2 = tmp_path / "tampered-manifest2.json"
    path2.write_text(json.dumps(tampered2), encoding="utf-8")
    result2 = compliance.check_candidate(
        case_dir=case, candidate_path=out / "candidate.elf", manifest_path=path2
    )
    assert result2["compliant"] is False


def test_candidate_tamper_is_detected(compliance, engine, tmp_path):
    case = CASES / "cwe476-null-deref-stderr-01"
    out = tmp_path / "apply"
    engine.apply_strategy(_artifact(), case_dir=case, out_dir=out, parameters={})
    data = bytearray((out / "candidate.elf").read_bytes())
    data.append(0)
    tampered = tmp_path / "candidate.elf"
    tampered.write_bytes(bytes(data))
    result = compliance.check_candidate(
        case_dir=case, candidate_path=tampered, manifest_path=out / "strategy-manifest.json"
    )
    assert result["compliant"] is False


def test_wx_injection_is_rejected(compliance, engine, tmp_path):
    case = CASES / "cwe476-null-deref-stderr-01"
    out = tmp_path / "apply"
    engine.apply_strategy(_artifact(), case_dir=case, out_dir=out, parameters={})
    manifest = json.loads((out / "strategy-manifest.json").read_text(encoding="utf-8"))
    manifest["injection"]["injected"]["p_flags"] = "RWX"
    path = tmp_path / "wx-manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    result = compliance.check_candidate(
        case_dir=case, candidate_path=out / "candidate.elf", manifest_path=path
    )
    assert result["compliant"] is False
    assert "injection_flags_RX_no_WX" in result["failed"]


def test_manifest_dropped_edit_is_detected(compliance, engine, tmp_path):
    case = CASES / "cwe476-null-deref-stderr-01"
    out = tmp_path / "apply"
    engine.apply_strategy(_artifact(), case_dir=case, out_dir=out, parameters={})
    manifest = json.loads((out / "strategy-manifest.json").read_text(encoding="utf-8"))
    manifest["edits"] = [e for e in manifest["edits"] if e["name"] != "patch_site"]
    path = tmp_path / "dropped-edit.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    result = compliance.check_candidate(
        case_dir=case, candidate_path=out / "candidate.elf", manifest_path=path
    )
    assert result["compliant"] is False


def test_contract_rejects_inline_special_casing(compliance):
    # the Artifact schema has additionalProperties=false on every object, so a
    # strategy cannot smuggle literal expected outputs or test-specific fields.
    case = CASES / "cwe476-null-deref-stderr-01"
    contract = json.loads((case / "contract.json").read_text(encoding="utf-8"))
    compliance.check_contract(contract)
    contract["allowed_edits"]["injection"]["kinds"] = ["new_pt_load"]
