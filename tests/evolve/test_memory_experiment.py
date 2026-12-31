"""Tests for P1-7 cross-family S3 memory-strategy experiment pre-registration."""

from __future__ import annotations

import json

import pytest

from pipeline.evolve.memory_experiment import (
    EXPERIMENT_SCHEMA_VERSION,
    RECORD_SCHEMA_VERSION,
    MemoryExperimentError,
    validate_memory_experiment,
)


def _experiment() -> dict:
    return {
        "schema_version": EXPERIMENT_SCHEMA_VERSION,
        "experiment_id": "s3-mem-2026-12-17",
        "hypothesis": "family memory improves cross-family localisation",
        "strategies": {"baseline": "binary_only", "candidate": "binary_plus_family_memory"},
        "families": {
            "tuning": ["fam-a", "fam-b"],
            "holdout": ["fam-c", "fam-d"],
        },
        "memory": {
            "baseline_snapshot_sha256": "a" * 64,
            "candidate_snapshot_sha256": "b" * 64,
        },
        "evaluation": {
            "trials": 3,
            "evaluate_on": "frozen_benchmark",
            "primary_metric": "localisation_top1",
            "min_improvement": 0.05,
            "max_false_accept_rate": 0.0,
            "no_holdout_tuning": True,
        },
        "decision_policy": {
            "default_strategy": "binary_only",
            "human_approval_required": True,
            "no_go_allowed": True,
        },
    }


def test_valid_memory_experiment_keeps_binary_only_default_and_binds_hashes() -> None:
    experiment = _experiment()
    record = validate_memory_experiment(experiment)
    assert record["schema_version"] == RECORD_SCHEMA_VERSION
    assert record["backend_id"] == "s3-memory-experiment@1"
    assert record["experiment_id"] == "s3-mem-2026-12-17"
    assert len(record["experiment_sha256"]) == 64
    assert record["strategies"] == {
        "baseline": "binary_only",
        "candidate": "binary_plus_family_memory",
    }
    assert record["families"] == {
        "tuning": ["fam-a", "fam-b"],
        "holdout": ["fam-c", "fam-d"],
    }
    assert record["memory"] == experiment["memory"]
    assert record["evaluation"] == experiment["evaluation"]
    assert record["decision_policy"] == {
        "default_strategy": "binary_only",
        "human_approval_required": True,
        "no_go_allowed": True,
    }
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "experiment_executed": False,
        "memory_retrieved": False,
        "memory_modified": False,
        "s3_default_changed": False,
        "binary_only_default_retained": True,
        "general_capability_claimed": False,
        "human_approval_required": True,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/" not in dumped
    assert validate_memory_experiment(experiment) == record


def test_strategy_family_and_memory_refusals_fail_closed() -> None:
    def expect(exp: dict, code: str) -> None:
        with pytest.raises(MemoryExperimentError) as err:
            validate_memory_experiment(exp)
        assert err.value.code == code

    bad = _experiment()
    bad["extra"] = 1
    expect(bad, "invalid_experiment")
    bad = _experiment()
    bad["schema_version"] = "Other"
    expect(bad, "invalid_experiment")
    bad = _experiment()
    bad["experiment_id"] = "bad id"
    expect(bad, "invalid_experiment")
    bad = _experiment()
    bad["hypothesis"] = " "
    expect(bad, "invalid_hypothesis")
    bad = _experiment()
    bad["strategies"]["baseline"] = "binary_plus_family_memory"
    expect(bad, "invalid_strategies")
    bad = _experiment()
    bad["strategies"]["candidate"] = "binary_only"
    expect(bad, "invalid_strategies")
    bad = _experiment()
    bad["strategies"]["candidate"] = "magic_memory"
    expect(bad, "invalid_strategies")
    bad = _experiment()
    del bad["strategies"]["candidate"]
    expect(bad, "invalid_strategies")
    bad = _experiment()
    bad["families"]["tuning"] = []
    expect(bad, "invalid_families")
    bad = _experiment()
    bad["families"]["holdout"] = ["fam-c"]
    expect(bad, "invalid_families")
    bad = _experiment()
    bad["families"]["holdout"] = ["fam-c", "fam-c"]
    expect(bad, "invalid_families")
    bad = _experiment()
    bad["families"]["holdout"] = ["fam-b", "fam-c"]
    expect(bad, "family_leakage")
    bad = _experiment()
    bad["families"]["tuning"] = ["fam-a", "bad family"]
    expect(bad, "invalid_families")
    bad = _experiment()
    bad["memory"]["baseline_snapshot_sha256"] = "bad"
    expect(bad, "invalid_memory")
    bad = _experiment()
    bad["memory"]["candidate_snapshot_sha256"] = "bad"
    expect(bad, "invalid_memory")
    bad = _experiment()
    bad["memory"]["candidate_snapshot_sha256"] = "a" * 64
    expect(bad, "invalid_memory")
    bad = _experiment()
    del bad["memory"]
    expect(bad, "invalid_experiment")


def test_evaluation_and_decision_policy_refusals_fail_closed() -> None:
    def expect(exp: dict, code: str) -> None:
        with pytest.raises(MemoryExperimentError) as err:
            validate_memory_experiment(exp)
        assert err.value.code == code

    bad = _experiment()
    bad["evaluation"]["evaluate_on"] = "tuning_set"
    expect(bad, "invalid_evaluation")
    bad = _experiment()
    bad["evaluation"]["trials"] = 1
    expect(bad, "invalid_evaluation")
    bad = _experiment()
    bad["evaluation"]["primary_metric"] = "unknown"
    expect(bad, "invalid_evaluation")
    bad = _experiment()
    bad["evaluation"]["min_improvement"] = 0
    expect(bad, "invalid_evaluation")
    bad = _experiment()
    bad["evaluation"]["min_improvement"] = 1.1
    expect(bad, "invalid_evaluation")
    bad = _experiment()
    bad["evaluation"]["max_false_accept_rate"] = -0.1
    expect(bad, "invalid_evaluation")
    bad = _experiment()
    bad["evaluation"]["max_false_accept_rate"] = 1.1
    expect(bad, "invalid_evaluation")
    bad = _experiment()
    bad["evaluation"]["no_holdout_tuning"] = False
    expect(bad, "invalid_evaluation")
    bad = _experiment()
    del bad["evaluation"]["trials"]
    expect(bad, "invalid_evaluation")
    bad = _experiment()
    bad["decision_policy"]["default_strategy"] = "binary_plus_family_memory"
    expect(bad, "invalid_decision_policy")
    bad = _experiment()
    bad["decision_policy"]["human_approval_required"] = False
    expect(bad, "invalid_decision_policy")
    bad = _experiment()
    bad["decision_policy"]["no_go_allowed"] = False
    expect(bad, "invalid_decision_policy")
    bad = _experiment()
    bad["decision_policy"]["extra"] = True
    expect(bad, "invalid_decision_policy")
    bad = _experiment()
    del bad["decision_policy"]
    expect(bad, "invalid_experiment")

    other = _experiment()
    other["strategies"]["candidate"] = "binary_plus_similarity_memory"
    record = validate_memory_experiment(other)
    assert record["strategies"]["candidate"] == "binary_plus_similarity_memory"
    assert (
        record["experiment_sha256"]
        != validate_memory_experiment(_experiment())["experiment_sha256"]
    )
    assert record["claims"]["binary_only_default_retained"] is True
