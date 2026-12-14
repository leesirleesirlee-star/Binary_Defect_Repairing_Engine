"""Unit tests for the S1.1 declarative open-strategy engine (contract-aware)."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "benchmark/b-line/tools/strategy_engine.py"
RUNNER = ROOT / "benchmark/b-line/tools/run_open_strategy.py"
COMPLIANCE = ROOT / "benchmark/b-line/tools/contract_compliance.py"
CASE_DIR = ROOT / "benchmark/b-line/cases/cwe476-null-deref-stderr-01"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def engine():
    return _load("strategy_engine_under_test", ENGINE)


@pytest.fixture(scope="module")
def compliance():
    return _load("contract_compliance_under_test", COMPLIANCE)


@pytest.fixture(scope="module")
def runner():
    return _load("run_open_strategy_under_test", RUNNER)


@pytest.fixture()
def fixture_manifest():
    return json.loads((CASE_DIR / "fixture-manifest.json").read_text(encoding="utf-8"))


def base_artifact() -> dict:
    return {
        "schema_version": 1,
        "strategy_id": "test-stderr-error-block",
        "strategy_version": "1.0.0",
        "preconditions": {"defect_class": "null-pointer-dereference", "site_kind": "load"},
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


def _copy_case(tmp_path: Path) -> Path:
    target = tmp_path / "case"
    shutil.copytree(CASE_DIR, target)
    return target


def test_validate_accepts_composed_artifact(engine, fixture_manifest):
    summary = engine.validate_artifact(base_artifact(), fixture_manifest=fixture_manifest)
    assert summary["valid"] is True
    assert summary["atoms"] == ["write_stream", "branch_error_block"]


def test_validate_rejects_non_terminal_plan(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["reject_plan"] = [
        {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"}
    ]
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_rejects_unknown_atom(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["reject_plan"] = [{"action": "patch_kernel"}, {"action": "skip_site"}]
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_rejects_bad_stream_descriptor(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["reject_plan"][0]["fd"] = 3
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_rejects_atom_after_terminal(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["reject_plan"] = [{"action": "skip_site"}, {"action": "exit", "code": 0}]
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_rejects_non_model_provenance(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["provenance"]["author"] = "human"
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_rejects_verdict_tampering(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["verdict"] = "verified"
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_rejects_expected_candidate_override(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["preconditions"]["expected_candidate"] = {"stdout": "anything"}
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_rejects_defect_class_mismatch(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["preconditions"]["defect_class"] = "stack-buffer-overflow"
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_requires_guard_on_defect_site(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["guard"]["site"] = "anywhere"
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_rejects_invalid_validation_plan(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["validation_plan"] = [{"inputs": {"argv": []}}]
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)
    artifact = base_artifact()
    artifact["validation_plan"] = []
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)
    artifact = base_artifact()
    artifact["validation_plan"] = [{"name": "x", "command": "rm -rf /"}]
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_validate_rejects_literal_payload_in_write_stream(engine, fixture_manifest):
    artifact = base_artifact()
    artifact["reject_plan"][0]["text"] = "expected output"
    with pytest.raises(engine.StrategyError):
        engine.validate_artifact(artifact, fixture_manifest=fixture_manifest)


def test_apply_strategy_writes_candidate(engine, tmp_path):
    artifact = base_artifact()
    result = engine.apply_strategy(
        artifact, case_dir=CASE_DIR, out_dir=tmp_path / "apply", parameters={}
    )
    assert result["status"] == "applied"
    assert result["atoms"] == ["write_stream", "branch_error_block"]
    assert result["cave_path"] == "authorized_injection"
    manifest = json.loads(
        (tmp_path / "apply" / "strategy-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["reject_atoms"] == ["write_stream", "branch_error_block"]
    assert manifest["candidate_sha256"] == result["candidate_sha256"]
    assert manifest["original_sha256"] != manifest["candidate_sha256"]
    assert manifest["checks"]["no_model_bytes_outside_declared_edits"] is True
    assert manifest["checks"]["message_data_present"] is True
    assert manifest["injection"]["kind"] == "new_pt_load"
    assert manifest["injection"]["injected"]["p_flags"] == "RX"
    assert manifest["contract_sha256"]
    assert manifest["fixture_manifest_sha256"]
    assert manifest["artifact_sha256"]


def test_apply_fails_closed_without_authorized_injection(engine, tmp_path):
    case = _copy_case(tmp_path)
    contract = json.loads((case / "contract.json").read_text(encoding="utf-8"))
    contract["allowed_edits"].pop("injection")
    (case / "contract.json").write_text(json.dumps(contract), encoding="utf-8")
    with pytest.raises(engine.StrategyError, match="does not authorize"):
        engine.apply_strategy(
            base_artifact(), case_dir=case, out_dir=tmp_path / "out", parameters={}
        )


def test_apply_rejects_unauthorized_injection_kind(engine, tmp_path):
    case = _copy_case(tmp_path)
    contract = json.loads((case / "contract.json").read_text(encoding="utf-8"))
    contract["allowed_edits"]["injection"]["kinds"] = ["extend_pt_load"]
    (case / "contract.json").write_text(json.dumps(contract), encoding="utf-8")
    with pytest.raises(engine.StrategyError, match="does not authorize"):
        engine.apply_strategy(
            base_artifact(), case_dir=case, out_dir=tmp_path / "out", parameters={}
        )


def test_apply_rejects_injected_size_over_cap(engine, tmp_path):
    case = _copy_case(tmp_path)
    contract = json.loads((case / "contract.json").read_text(encoding="utf-8"))
    contract["allowed_edits"]["injection"]["max_new_segment_bytes"] = 2048
    (case / "contract.json").write_text(json.dumps(contract), encoding="utf-8")
    with pytest.raises(engine.StrategyError, match="max_new_segment_bytes"):
        engine.apply_strategy(
            base_artifact(), case_dir=case, out_dir=tmp_path / "out", parameters={}
        )


def test_apply_rejects_binary_sha_mismatch(engine, tmp_path):
    case = _copy_case(tmp_path)
    path = case / "vuln.elf"
    path.write_bytes(path.read_bytes() + b"\x00")
    with pytest.raises(engine.StrategyError, match="SHA256"):
        engine.apply_strategy(
            base_artifact(), case_dir=case, out_dir=tmp_path / "out", parameters={}
        )


def test_apply_rejects_full_instruction_mismatch(engine, tmp_path):
    case = _copy_case(tmp_path)
    fixture = json.loads((case / "fixture-manifest.json").read_text(encoding="utf-8"))
    raw = bytearray(bytes.fromhex(fixture["defect_site"]["bytes"]))
    raw[-1] ^= 0xFF
    fixture["defect_site"]["bytes"] = raw.hex()
    (case / "fixture-manifest.json").write_text(json.dumps(fixture), encoding="utf-8")
    with pytest.raises(engine.StrategyError):
        engine.apply_strategy(
            base_artifact(), case_dir=case, out_dir=tmp_path / "out", parameters={}
        )


def test_apply_refuses_without_error_block(engine, tmp_path):
    artifact = base_artifact()
    artifact["reject_plan"] = [{"action": "branch_error_block"}]
    case = _copy_case(tmp_path)
    doc = json.loads((case / "fixture-manifest.json").read_text(encoding="utf-8"))
    doc["reject"].pop("skip_target", None)
    (case / "fixture-manifest.json").write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(engine.StrategyError):
        engine.apply_strategy(artifact, case_dir=case, out_dir=tmp_path / "out", parameters={})


def test_apply_and_rebuild_are_deterministic(engine, compliance, tmp_path):
    first = engine.apply_strategy(
        base_artifact(), case_dir=CASE_DIR, out_dir=tmp_path / "a", parameters={}
    )
    second = engine.apply_strategy(
        base_artifact(), case_dir=CASE_DIR, out_dir=tmp_path / "b", parameters={}
    )
    assert first["candidate_sha256"] == second["candidate_sha256"]
    m1 = json.loads((tmp_path / "a" / "strategy-manifest.json").read_text(encoding="utf-8"))
    m2 = json.loads((tmp_path / "b" / "strategy-manifest.json").read_text(encoding="utf-8"))
    assert m1 == m2
    result = compliance.check_candidate(
        case_dir=CASE_DIR,
        candidate_path=tmp_path / "a" / "candidate.elf",
        manifest_path=tmp_path / "a" / "strategy-manifest.json",
        artifact_path=tmp_path / "a" / "strategy-artifact.json",
        rebuild=True,
    )
    assert result["compliant"] is True, result["failed"]
    assert result["rebuilt"]["candidate_identical"] is True
    assert result["rebuilt"]["manifest_identical"] is True


def test_provenance_is_bound_by_runner_not_by_model(runner):
    artifact = base_artifact()
    artifact["provenance"] = {"author": "model", "model": "gpt-5"}
    bound = runner.bind_provenance(
        artifact,
        requested_model="deepseek-flash",
        provider_model="deepseek-flash",
        prompt_sha256="a" * 64,
        response_sha256="b" * 64,
    )
    assert bound["provenance"]["model"] == "deepseek-flash"
    assert bound["provenance"]["requested_model"] == "deepseek-flash"
    assert bound["provenance"]["provider_response_model"] == "deepseek-flash"
    assert bound["provenance"]["model_declared_by_model"] == "gpt-5"


def test_artifact_hash_is_deterministic():
    import hashlib

    artifact = base_artifact()
    digest = hashlib.sha256(
        json.dumps(artifact, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    assert len(digest) == 64
