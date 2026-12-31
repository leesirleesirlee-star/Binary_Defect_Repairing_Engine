"""Tests for P2-2 S5 bounded population archive validator."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "pipeline" / "evolve" / "population_archive.py"


def _load():
    spec = importlib.util.spec_from_file_location("population_archive_t", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load()


def _evidence(ref: str, seed: str) -> list[dict]:
    return [{"ref": ref, "sha256": seed * 64, "byte_length": 10}]


def _approval(approver: str = "human:reviewer-1") -> dict:
    return {"approver_type": "human", "approver": approver}


def _candidate(
    candidate_id: str,
    parent_id: str,
    hashes: tuple[str, str, str],
    verified: int,
    false_accept: int,
    regression: int,
) -> dict:
    return {
        "candidate_id": candidate_id,
        "parent_id": parent_id,
        "candidate_sha256": hashes[0] * 64,
        "config_sha256": hashes[1] * 64,
        "evaluation_sha256": hashes[2] * 64,
        "evaluation_split": "sealed_holdout",
        "metrics": {
            "case_count": 10,
            "verified_count": verified,
            "false_accept_count": false_accept,
            "regression_count": regression,
        },
        "evidence_refs": _evidence(f"ev-{candidate_id}", "9"),
        "approval": _approval(),
    }


def _archive() -> dict:
    baseline = {
        "candidate_id": "baseline",
        "candidate_sha256": "a" * 64,
        "config_sha256": "b" * 64,
        "evaluation_sha256": "c" * 64,
        "evaluation_split": "sealed_holdout",
        "metrics": {
            "case_count": 10,
            "verified_count": 5,
            "false_accept_count": 1,
            "regression_count": 1,
        },
        "evidence_refs": _evidence("ev-baseline", "1"),
        "approval": _approval(),
    }
    return {
        "schema_version": mod.ARCHIVE_SCHEMA_VERSION,
        "archive_id": "s5-archive-1",
        "policy": {
            "max_active_candidates": 2,
            "self_scoring_allowed": False,
            "train_eval_contamination_allowed": False,
        },
        "baseline": baseline,
        "active_candidates": [
            _candidate("cand-1", "baseline", ("d", "e", "f"), 6, 1, 1),
            _candidate("cand-2", "cand-1", ("1", "2", "3"), 7, 0, 0),
        ],
        "rollback": {
            "target_candidate_id": "baseline",
            "target_candidate_sha256": "a" * 64,
            "target_evaluation_sha256": "c" * 64,
            "approval": _approval(),
        },
    }


def _sealed() -> dict:
    return mod.seal_population_archive(_archive())


def _rehash(archive: dict) -> dict:
    archive["archive_sha256"] = mod._archive_hash(archive)
    return archive


def test_sealed_population_archive_is_bounded_and_validated() -> None:
    sealed = _sealed()
    assert sealed["schema_version"] == mod.ARCHIVE_SCHEMA_VERSION
    assert len(sealed["archive_sha256"]) == 64
    record = mod.validate_population_archive(sealed)
    assert record["schema_version"] == mod.RECORD_SCHEMA_VERSION
    assert record["backend_id"] == "s5-population-archive@1"
    assert record["archive_id"] == "s5-archive-1"
    assert record["archive_sha256"] == sealed["archive_sha256"]
    assert record["capacity"] == {
        "max_active_candidates": 2,
        "active_candidate_count": 2,
    }
    assert record["baseline"]["metrics"]["verified_count"] == 5
    assert [c["candidate_id"] for c in record["active_candidates"]] == ["cand-1", "cand-2"]
    assert record["lineage"] == {
        "root": "baseline",
        "candidate_ids": ["cand-1", "cand-2"],
        "max_depth": 2,
        "parent_links": {"cand-1": "baseline", "cand-2": "cand-1"},
    }
    assert record["rollback"]["target_candidate_id"] == "baseline"
    assert record["rollback"]["target_candidate_sha256"] == "a" * 64
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "archive_applied": False,
        "autonomous_evolution": False,
        "self_scoring": False,
        "model_generated_code_executed": False,
        "human_approval_declared": True,
        "human_approval_independently_attested": False,
        "general_capability_claimed": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/" not in dumped
    again = mod.seal_population_archive(copy.deepcopy(_archive()))
    assert again == sealed
    assert mod.validate_population_archive(again) == record


def test_population_capacity_lineage_and_non_regression_refusals() -> None:
    def expect(archive: dict, code: str) -> None:
        with pytest.raises(mod.PopulationArchiveError) as err:
            mod.seal_population_archive(archive)
        assert err.value.code == code

    too_many = _archive()
    too_many["active_candidates"].append(_candidate("cand-3", "cand-2", ("4", "5", "6"), 8, 0, 0))
    expect(too_many, "population_too_large")

    one_capacity = _archive()
    one_capacity["policy"]["max_active_candidates"] = 1
    expect(one_capacity, "population_too_large")

    bad_capacity = _archive()
    bad_capacity["policy"]["max_active_candidates"] = 3
    expect(bad_capacity, "invalid_archive")

    policy = _archive()
    policy["policy"]["self_scoring_allowed"] = True
    expect(policy, "policy_violation")
    policy = _archive()
    policy["policy"]["train_eval_contamination_allowed"] = True
    expect(policy, "policy_violation")

    missing_parent = _archive()
    missing_parent["active_candidates"][0]["parent_id"] = "ghost"
    expect(missing_parent, "missing_parent")

    cycle = _archive()
    cycle["active_candidates"][0]["parent_id"] = "cand-2"
    cycle["active_candidates"][1]["parent_id"] = "cand-1"
    expect(cycle, "lineage_cycle")

    baseline_active = _archive()
    baseline_active["active_candidates"][0]["candidate_id"] = "baseline"
    expect(baseline_active, "candidate_is_baseline")

    duplicate = _archive()
    duplicate["active_candidates"][1]["candidate_id"] = "cand-1"
    expect(duplicate, "duplicate_candidate_id")

    drop_verified = _archive()
    drop_verified["active_candidates"][0]["metrics"]["verified_count"] = 4
    expect(drop_verified, "holdout_verified_regressed")

    more_false = _archive()
    more_false["active_candidates"][0]["metrics"]["false_accept_count"] = 2
    expect(more_false, "false_accept_regressed")

    more_regression = _archive()
    more_regression["active_candidates"][0]["metrics"]["regression_count"] = 2
    expect(more_regression, "holdout_regressions_increased")

    train_split = _archive()
    train_split["active_candidates"][0]["evaluation_split"] = "train"
    expect(train_split, "invalid_evaluation_split")
    baseline_train = _archive()
    baseline_train["baseline"]["evaluation_split"] = "train"
    expect(baseline_train, "invalid_evaluation_split")

    empty_evidence = _archive()
    empty_evidence["active_candidates"][0]["evidence_refs"] = []
    expect(empty_evidence, "missing_evidence_refs")
    bad_evidence = _archive()
    bad_evidence["active_candidates"][0]["evidence_refs"][0]["sha256"] = "bad"
    expect(bad_evidence, "invalid_evidence_ref")
    dup_evidence = _archive()
    dup_evidence["active_candidates"][0]["evidence_refs"] *= 2
    expect(dup_evidence, "duplicate_evidence_ref")

    bad_metrics = _archive()
    bad_metrics["active_candidates"][0]["metrics"]["verified_count"] = 11
    expect(bad_metrics, "invalid_metrics")


def test_approval_rollback_and_tamper_refusals() -> None:
    def expect(archive: dict, code: str) -> None:
        with pytest.raises(mod.PopulationArchiveError) as err:
            mod.validate_population_archive(archive)
        assert err.value.code == code

    sealed = _sealed()
    tampered = copy.deepcopy(sealed)
    tampered["active_candidates"][0]["config_sha256"] = "0" * 64
    expect(tampered, "archive_hash_mismatch")

    # Rehashed non-regression regression still fails validation.
    tampered = copy.deepcopy(sealed)
    tampered["active_candidates"][1]["metrics"]["verified_count"] = 3
    _rehash(tampered)
    expect(tampered, "holdout_verified_regressed")

    # Rehashed forbidden approval still fails validation.
    tampered = copy.deepcopy(sealed)
    tampered["baseline"]["approval"] = {"approver_type": "system", "approver": "system"}
    _rehash(tampered)
    expect(tampered, "human_approval_required")

    tampered = copy.deepcopy(sealed)
    tampered["baseline"]["approval"] = {"approver_type": "human", "approver": "model"}
    _rehash(tampered)
    expect(tampered, "human_approval_required")

    tampered = copy.deepcopy(sealed)
    tampered["baseline"]["approval"]["extra"] = 1
    _rehash(tampered)
    expect(tampered, "invalid_approval")

    tampered = copy.deepcopy(sealed)
    tampered["rollback"]["target_candidate_id"] = "cand-1"
    _rehash(tampered)
    expect(tampered, "invalid_rollback")

    tampered = copy.deepcopy(sealed)
    tampered["rollback"]["target_candidate_sha256"] = "0" * 64
    _rehash(tampered)
    expect(tampered, "rollback_target_mismatch")

    tampered = copy.deepcopy(sealed)
    tampered["rollback"]["approval"]["approver"] = "agent"
    _rehash(tampered)
    expect(tampered, "human_approval_required")

    tampered = copy.deepcopy(sealed)
    tampered["baseline"]["candidate_id"] = "other"
    _rehash(tampered)
    expect(tampered, "invalid_baseline")

    tampered = copy.deepcopy(sealed)
    tampered["schema_version"] = "Other"
    _rehash(tampered)
    expect(tampered, "invalid_archive")

    tampered = copy.deepcopy(sealed)
    tampered["extra"] = 1
    expect(tampered, "invalid_archive")

    with pytest.raises(mod.PopulationArchiveError) as err:
        mod.seal_population_archive(
            {key: sealed[key] for key in mod._DESCRIPTOR_KEYS if key != "rollback"}
        )
    assert err.value.code == "invalid_archive"
