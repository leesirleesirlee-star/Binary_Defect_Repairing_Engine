"""S1.1 contract-revision / evidence-integrity tests (pure host checks, no guest)."""

from __future__ import annotations

import importlib.util
import json
import shutil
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


def _base_artifact() -> dict:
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


def test_artifact_rejects_inline_special_casing(engine, compliance):
    # A malicious Artifact must be rejected by schema/semantic validation: no
    # special-case inputs, literal expected outputs, or override payloads.
    fixture = json.loads((CASES / "cwe476-null-deref-stderr-01" /
                          "fixture-manifest.json").read_text(encoding="utf-8"))
    bad_variants = [
        {"special_cases": [{"argv": ["null"], "expect": "NULL-GUARDED"}]},
        {"expected_output": {"stdout": "NULL-GUARDED\n"}},
        {"verdict": "verified"},
        {"oracle": {"override": True}},
    ]
    for extra in bad_variants:
        artifact = _base_artifact()
        artifact.update(extra)
        with pytest.raises(engine.StrategyError):
            engine.validate_artifact(artifact, fixture_manifest=fixture)
    artifact = _base_artifact()
    artifact["reject_plan"][0]["text"] = "NULL-GUARDED"
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture)
    artifact = _base_artifact()
    artifact["preconditions"]["expected_candidate"] = {"stdout": "x"}
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture)
    artifact = _base_artifact()
    artifact["validation_plan"] = [{"name": "x", "expected_override": "verified"}]
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture)


def test_compliance_rejects_unlisted_edit_region(compliance, engine, tmp_path):
    case = CASES / "cwe476-null-deref-stderr-01"
    out = tmp_path / "apply"
    engine.apply_strategy(_base_artifact(), case_dir=case, out_dir=out, parameters={})
    manifest = json.loads((out / "strategy-manifest.json").read_text(encoding="utf-8"))
    candidate = bytearray((out / "candidate.elf").read_bytes())
    original = (case / "vuln.elf").read_bytes()
    # attacker flips one byte inside the original file content (not a header,
    # not a declared edit) and adds a matching edit to the manifest
    target = 0x1000
    while candidate[target] != original[target]:
        target += 1
    pre_byte = original[target]
    candidate[target] = pre_byte ^ 0x5A
    tampered = tmp_path / "candidate.elf"
    tampered.write_bytes(bytes(candidate))
    bad = json.loads(json.dumps(manifest))
    bad["edits"].append({
        "name": "extra_patch", "offset": target, "length": 1,
        "preimage": bytes([pre_byte]).hex(), "postimage": bytes([pre_byte ^ 0x5A]).hex(),
    })
    original_len = len(original)
    bad["candidate_sha256"] = __import__("hashlib").sha256(bytes(candidate)).hexdigest()
    path = tmp_path / "bad-manifest.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    result = compliance.check_candidate(case_dir=case, candidate_path=tampered, manifest_path=path)
    assert result["compliant"] is False
    assert "edit_names_whitelisted" in result["failed"]
    assert original_len > target


def test_compliance_rejects_manifest_without_contract_or_fixture_hash(compliance, engine, tmp_path):
    case = CASES / "cwe476-null-deref-stderr-01"
    out = tmp_path / "apply"
    engine.apply_strategy(_base_artifact(), case_dir=case, out_dir=out, parameters={})
    manifest = json.loads((out / "strategy-manifest.json").read_text(encoding="utf-8"))
    manifest.pop("contract_sha256")
    manifest.pop("fixture_manifest_sha256")
    path = tmp_path / "no-bindings.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    result = compliance.check_candidate(
        case_dir=case, candidate_path=out / "candidate.elf", manifest_path=path
    )
    assert result["compliant"] is False
    assert "manifest_contract_sha256_matches_file" in result["failed"]
    assert "manifest_fixture_sha256_matches_file" in result["failed"]


def test_compliance_checks_contract_binary_sha(compliance, engine, tmp_path):
    src = CASES / "cwe476-null-deref-stderr-01"
    case = tmp_path / "case"
    shutil.copytree(src, case)
    out = tmp_path / "apply"
    engine.apply_strategy(_base_artifact(), case_dir=case, out_dir=out, parameters={})
    # now corrupt the contract binary identity after the artifacts were made
    contract = json.loads((case / "contract.json").read_text(encoding="utf-8"))
    contract["binary_sha256"] = "0" * 64
    (case / "contract.json").write_text(json.dumps(contract, indent=2), encoding="utf-8")
    result = compliance.check_candidate(
        case_dir=case, candidate_path=out / "candidate.elf",
        manifest_path=out / "strategy-manifest.json",
    )
    assert result["compliant"] is False
    assert "original_binary_sha256_matches_contract" in result["failed"]


def test_compliance_checks_p_align(compliance, engine, tmp_path):
    src = CASES / "cwe476-null-deref-stderr-01"
    case = tmp_path / "case"
    shutil.copytree(src, case)
    contract = json.loads((case / "contract.json").read_text(encoding="utf-8"))
    contract["allowed_edits"]["injection"]["alignment"] = 0x2000
    (case / "contract.json").write_text(json.dumps(contract, indent=2), encoding="utf-8")
    out = tmp_path / "apply"
    try:
        engine.apply_strategy(_base_artifact(), case_dir=case, out_dir=out, parameters={})
    except Exception:
        return
    result = compliance.check_candidate(
        case_dir=case, candidate_path=out / "candidate.elf",
        manifest_path=out / "strategy-manifest.json",
    )
    assert result["compliant"] is False
    assert "injection_segment_p_align_matches_contract" in result["failed"]


def test_zero_cave_path_uses_same_stub_limits(engine):
    contract = json.loads(
        (CASES / "cwe476-null-deref-stderr-01" / "contract.json").read_text(encoding="utf-8")
    )
    limits = engine.enforce_stub_bounds(contract, 90, 20)
    assert limits == {"max_stub_bytes": 90, "max_data_bytes": 20}
    with pytest.raises(engine.StrategyError):
        engine.enforce_stub_bounds(contract, 91, 20)
    with pytest.raises(engine.StrategyError):
        engine.enforce_stub_bounds(contract, 90, 21)
    # no injection policy: global structural limits still apply on the cave path
    bare = json.loads(json.dumps(contract))
    bare["allowed_edits"].pop("injection")
    assert engine.enforce_stub_bounds(bare, 10, 0)["max_stub_bytes"] > 0
    with pytest.raises(engine.StrategyError):
        engine.enforce_stub_bounds(bare, 100000, 0)
