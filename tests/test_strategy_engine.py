"""Unit tests for the S1 declarative open-strategy engine (benchmark tooling)."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "benchmark/b-line/tools/strategy_engine.py"
CASE_DIR = ROOT / "benchmark/b-line/cases/cwe476-null-deref-stderr-01"


def load_engine():
    spec = importlib.util.spec_from_file_location("strategy_engine_under_test", ENGINE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def engine():
    return load_engine()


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


def test_apply_strategy_writes_candidate(engine, tmp_path):
    artifact = base_artifact()
    result = engine.apply_strategy(
        artifact, case_dir=CASE_DIR, out_dir=tmp_path / "apply", parameters={}
    )
    assert result["status"] == "applied"
    assert result["atoms"] == ["write_stream", "branch_error_block"]
    manifest = json.loads(
        (tmp_path / "apply" / "strategy-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["reject_atoms"] == ["write_stream", "branch_error_block"]
    assert manifest["candidate_sha256"] == result["candidate_sha256"]
    assert manifest["original_sha256"] != manifest["candidate_sha256"]
    assert manifest["checks"]["message_data_present"] is True
    assert manifest["checks"]["return_target_is_after_instruction"] is True
    candidate = (tmp_path / "apply" / "candidate.elf").read_bytes()
    assert len(candidate) >= 1000
    assert candidate != (CASE_DIR / "vuln.elf").read_bytes()


def test_apply_strategy_refuses_without_error_block(engine, tmp_path):
    artifact = base_artifact()
    artifact["reject_plan"] = [{"action": "branch_error_block"}]
    fixture = json.loads((CASE_DIR / "fixture-manifest.json").read_text(encoding="utf-8"))
    assert fixture["reject"]["skip_target"]
    # remove the target from a copied case to force the fail-closed path
    import shutil

    case = tmp_path / "case"
    shutil.copytree(CASE_DIR, case)
    doc = json.loads((case / "fixture-manifest.json").read_text(encoding="utf-8"))
    doc["reject"].pop("skip_target", None)
    (case / "fixture-manifest.json").write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(engine.StrategyError):
        engine.apply_strategy(artifact, case_dir=case, out_dir=tmp_path / "out", parameters={})


def test_artifact_hash_is_deterministic(engine, tmp_path):
    import hashlib

    artifact = base_artifact()
    first = engine.apply_strategy(
        copy.deepcopy(artifact), case_dir=CASE_DIR, out_dir=tmp_path / "a", parameters={}
    )
    second = engine.apply_strategy(
        copy.deepcopy(artifact), case_dir=CASE_DIR, out_dir=tmp_path / "b", parameters={}
    )
    assert first["candidate_sha256"] == second["candidate_sha256"]
    digest = hashlib.sha256(
        json.dumps(artifact, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    assert len(digest) == 64
