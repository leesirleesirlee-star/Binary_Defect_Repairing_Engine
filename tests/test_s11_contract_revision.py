"""S1.1 contract-revision / evidence-integrity tests (pure host checks, no guest)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import struct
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
            "predicate_ir": {
                "op": "ne",
                "lhs": {"kind": "operand", "name": "destination"},
                "rhs": {"kind": "constant", "value": 0},
            },
        },
        "reject_plan": [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            {"action": "branch_error_block"},
        ],
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [{"name": "valid-default", "inputs": {"argv": []}}],
        "expected_invariants": ["valid path unchanged"],
        "provenance": {
            "author": "model",
            "model": "deepseek-flash",
            "prompt_sha256": "0" * 64,
            "response_sha256": "1" * 64,
        },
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
    assert (
        compliance.check_candidate(
            case_dir=case,
            candidate_path=out / "candidate.elf",
            manifest_path=out / "strategy-manifest.json",
        )["compliant"]
        is True
    )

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
            "predicate_ir": {
                "op": "ne",
                "lhs": {"kind": "operand", "name": "destination"},
                "rhs": {"kind": "constant", "value": 0},
            },
        },
        "reject_plan": [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            {"action": "branch_error_block"},
        ],
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [{"name": "valid-default", "inputs": {"argv": []}}],
        "expected_invariants": ["valid path unchanged"],
        "provenance": {
            "author": "model",
            "model": "deepseek-flash",
            "prompt_sha256": "0" * 64,
            "response_sha256": "1" * 64,
        },
    }


def test_artifact_rejects_inline_special_casing(engine, compliance):
    # A malicious Artifact must be rejected by schema/semantic validation: no
    # special-case inputs, literal expected outputs, or override payloads.
    fixture = json.loads(
        (CASES / "cwe476-null-deref-stderr-01" / "fixture-manifest.json").read_text(
            encoding="utf-8"
        )
    )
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
    bad["edits"].append(
        {
            "name": "extra_patch",
            "offset": target,
            "length": 1,
            "preimage": bytes([pre_byte]).hex(),
            "postimage": bytes([pre_byte ^ 0x5A]).hex(),
        }
    )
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
        case_dir=case,
        candidate_path=out / "candidate.elf",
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
        case_dir=case,
        candidate_path=out / "candidate.elf",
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


def _build_zero_cave_case(
    tmp_path, *, cave_kind: str, stub_len: int, data_len: int, contract_patch=None
):
    """Build a synthetic zero-cave candidate + manifest for compliance tests."""
    sys.path.insert(0, str(ROOT))
    from pipeline.repair.elf64 import ELF64, PF_W, PF_X, PT_LOAD

    src = CASES / "cwe476-null-deref-stderr-01"
    case = tmp_path / "case"
    shutil.copytree(src, case)
    fixture = json.loads((case / "fixture-manifest.json").read_text(encoding="utf-8"))
    contract = json.loads((case / "contract.json").read_text(encoding="utf-8"))
    original = bytearray((case / "vuln.elf").read_bytes())
    elf0 = ELF64(bytes(original))
    site = fixture["defect_site"]
    site_vaddr = int(str(site["address"]), 16)
    site_off = elf0.vaddr_to_offset(site_vaddr, 5)
    binary_changed = False
    if cave_kind == "rx":
        rx = next(s for s in elf0.segments if s.p_type == PT_LOAD and s.p_flags & PF_X)
        phdr_off = elf0.e_phoff + rx.index * 56
        struct.pack_into("<Q", original, phdr_off + 32, rx.p_filesz + 0x100)
        struct.pack_into("<Q", original, phdr_off + 40, rx.p_memsz + 0x100)
        cave_off = (rx.p_offset + rx.p_filesz + 15) // 16 * 16
        assert all(b == 0 for b in original[cave_off : cave_off + stub_len])
        cave_vaddr = rx.p_vaddr + (cave_off - rx.p_offset)
        binary_changed = True
    else:
        rw = next(
            s
            for s in elf0.segments
            if s.p_type == PT_LOAD and s.p_flags & PF_W and not s.p_flags & PF_X
        )
        seg = bytes(original[rw.p_offset : rw.p_offset + rw.p_filesz])
        run_start = None
        i = 0
        while i <= len(seg) - stub_len:
            if all(b == 0 for b in seg[i : i + stub_len]):
                run_start = i
                break
            i += 1
        assert run_start is not None
        cave_off = rw.p_offset + run_start
        cave_vaddr = rw.p_vaddr + run_start
    if binary_changed:
        (case / "vuln.elf").write_bytes(bytes(original))
        fixture["binary"]["sha256"] = hashlib.sha256(bytes(original)).hexdigest()
        (case / "fixture-manifest.json").write_text(json.dumps(fixture, indent=2), encoding="utf-8")
        contract["binary_sha256"] = hashlib.sha256(bytes(original)).hexdigest()
    if contract_patch:
        contract_patch(contract)
    (case / "contract.json").write_text(json.dumps(contract, indent=2), encoding="utf-8")
    fixture_bytes = (case / "fixture-manifest.json").read_bytes()
    contract_bytes = (case / "contract.json").read_bytes()
    candidate = bytearray(original)
    redirect = b"\xe9" + (cave_vaddr - (site_vaddr + 5)).to_bytes(4, "little", signed=True)
    candidate[site_off : site_off + 5] = redirect
    stub = bytes([0x90]) * stub_len
    candidate[cave_off : cave_off + stub_len] = stub
    cand_path = tmp_path / "candidate.elf"
    cand_path.write_bytes(bytes(candidate))
    instruction = bytes.fromhex(str(site["bytes"]))
    manifest = {
        "kind": "strategy-apply-record",
        "schema_version": 1,
        "strategy_id": "synthetic-zero-cave",
        "strategy_version": "1.0.0",
        "case_id": case.name,
        "site_vaddr": hex(site_vaddr),
        "site_instruction": instruction.hex(),
        "instruction_length": 8,
        "patch_size": 5,
        "cave_vaddr": hex(cave_vaddr),
        "cave_path": "zero_cave",
        "stub_code_len": stub_len - data_len,
        "stub_data_len": data_len,
        "edits": [
            {
                "name": "patch_site",
                "offset": site_off,
                "length": 5,
                "preimage": bytes(original[site_off : site_off + 5]).hex(),
                "postimage": redirect.hex(),
            },
            {
                "name": "stub_code",
                "offset": cave_off,
                "length": stub_len,
                "preimage": bytes(original[cave_off : cave_off + stub_len]).hex(),
                "postimage": stub.hex(),
            },
        ],
        "original_sha256": hashlib.sha256(bytes(original)).hexdigest(),
        "candidate_sha256": hashlib.sha256(bytes(candidate)).hexdigest(),
        "contract_sha256": hashlib.sha256(contract_bytes).hexdigest(),
        "fixture_manifest_sha256": hashlib.sha256(fixture_bytes).hexdigest(),
        "checks": {},
    }
    man_path = tmp_path / "manifest.json"
    man_path.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return case, cand_path, man_path


def test_compliance_zero_cave_positive(compliance, tmp_path):
    case, cand, man = _build_zero_cave_case(tmp_path, cave_kind="rx", stub_len=16, data_len=0)
    result = compliance.check_candidate(case_dir=case, candidate_path=cand, manifest_path=man)
    assert result["compliant"] is True, result["failed"]


def test_compliance_zero_cave_stub_over_cap_rejected(compliance, tmp_path):
    def patch(contract):
        contract["allowed_edits"]["injection"]["max_stub_bytes"] = 8

    case, cand, man = _build_zero_cave_case(
        tmp_path, cave_kind="rx", stub_len=16, data_len=0, contract_patch=patch
    )
    result = compliance.check_candidate(case_dir=case, candidate_path=cand, manifest_path=man)
    assert result["compliant"] is False
    assert "stub_within_contract_bounds" in result["failed"]
    assert "stub_data_within_contract_bounds" not in result["failed"]


def test_compliance_zero_cave_data_over_cap_rejected(compliance, tmp_path):
    def patch(contract):
        contract["allowed_edits"]["injection"]["max_data_bytes"] = 0

    case, cand, man = _build_zero_cave_case(
        tmp_path, cave_kind="rx", stub_len=25, data_len=5, contract_patch=patch
    )
    result = compliance.check_candidate(case_dir=case, candidate_path=cand, manifest_path=man)
    assert result["compliant"] is False
    assert "stub_data_within_contract_bounds" in result["failed"]
    assert "stub_within_contract_bounds" not in result["failed"]


def test_compliance_zero_cave_must_be_executable_nonwritable(compliance, tmp_path):
    case, cand, man = _build_zero_cave_case(tmp_path, cave_kind="rw", stub_len=16, data_len=0)
    result = compliance.check_candidate(case_dir=case, candidate_path=cand, manifest_path=man)
    assert result["compliant"] is False
    assert "zero_cave_inside_original_executable_nonwritable_pt_load" in result["failed"]
    assert "stub_within_contract_bounds" not in result["failed"]
