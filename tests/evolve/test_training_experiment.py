"""Tests for P2-3 S6 training pre-registration/data-isolation validator."""

from __future__ import annotations

import copy
import json

import pytest

from pipeline.evolve.training_experiment import (
    PLAN_SCHEMA_VERSION,
    RECORD_SCHEMA_VERSION,
    TrainingPlanError,
    validate_training_plan,
)


def _plan() -> dict:
    return {
        "schema_version": PLAN_SCHEMA_VERSION,
        "experiment_id": "s6-2026-12-17-draft",
        "data_rights": {
            "license": "CC-BY-4.0",
            "provenance_sha256": "a" * 64,
            "deduplicated": True,
        },
        "base_model": {
            "name": "open-weight-base",
            "revision": "rev-1",
            "license": "Apache-2.0",
            "weights_sha256": "b" * 64,
        },
        "toolchain": {
            "name": "pytorch",
            "version": "2.5.0",
            "compute": "single-gpu-24gb",
            "seed": 42,
        },
        "splits": {
            "train": {
                "episode_ids": ["ep-train-1", "ep-train-2"],
                "binary_families": ["fam-a", "fam-b"],
            },
            "validation": {
                "episode_ids": ["ep-val-1"],
                "binary_families": ["fam-c"],
            },
            "sealed_holdout": {
                "episode_ids": ["ep-hold-1"],
                "binary_families": ["fam-d"],
            },
        },
        "holdout_policy": {
            "sealed": True,
            "training_uses_holdout": False,
            "enters_prompts_or_tuning": False,
        },
        "budget": {
            "compute_hours": 2.5,
            "max_tokens": 1000000,
            "cost_budget_usd": 100.0,
        },
        "comparison": {
            "baseline": "base_model",
            "primary_metric": "verified_rate",
            "min_improvement": 0.05,
            "max_false_accept_rate": 0.0,
            "evaluate_on": "sealed_holdout",
            "trials": 3,
        },
        "decision_policy": {
            "human_go_no_go_required": True,
            "no_go_allowed": True,
        },
    }


def test_valid_training_plan_records_isolation_and_claims() -> None:
    plan = _plan()
    record = validate_training_plan(plan)
    assert record["schema_version"] == RECORD_SCHEMA_VERSION
    assert record["backend_id"] == "s6-training-plan@1"
    assert record["experiment_id"] == "s6-2026-12-17-draft"
    assert len(record["plan_sha256"]) == 64
    assert record["data_rights"] == {
        "license": "CC-BY-4.0",
        "provenance_sha256": "a" * 64,
        "deduplicated": True,
    }
    assert record["base_model"]["weights_sha256"] == "b" * 64
    assert record["toolchain"] == plan["toolchain"]
    assert record["splits"]["train"] == {
        "episode_count": 2,
        "family_count": 2,
        "binary_families": ["fam-a", "fam-b"],
    }
    assert record["splits"]["sealed_holdout"]["binary_families"] == ["fam-d"]
    assert record["holdout_isolation"] == {
        "sealed": True,
        "training_uses_holdout": False,
        "enters_prompts_or_tuning": False,
        "holdout_families_disjoint_from_train_and_validation": True,
        "holdout_episode_ids_disjoint_from_train_and_validation": True,
    }
    assert record["budget"] == {
        "compute_hours": 2.5,
        "max_tokens": 1000000,
        "cost_budget_usd": 100.0,
    }
    assert record["comparison"] == {
        "baseline": "base_model",
        "primary_metric": "verified_rate",
        "min_improvement": 0.05,
        "max_false_accept_rate": 0.0,
        "evaluate_on": "sealed_holdout",
        "trials": 3,
    }
    assert record["decision_policy"] == {
        "human_go_no_go_required": True,
        "no_go_allowed": True,
    }
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "training_executed": False,
        "model_weights_modified": False,
        "holdout_training_used": False,
        "general_capability_claimed": False,
        "go_no_go_required": True,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/" not in dumped
    again = validate_training_plan(copy.deepcopy(plan))
    assert again == record
    changed = copy.deepcopy(plan)
    changed["comparison"]["trials"] = 4
    assert validate_training_plan(changed)["plan_sha256"] != record["plan_sha256"]


def test_split_and_holdout_isolation_refusals() -> None:
    def expect(plan: dict, code: str) -> None:
        with pytest.raises(TrainingPlanError) as err:
            validate_training_plan(plan)
        assert err.value.code == code

    bad = _plan()
    bad["splits"]["validation"]["episode_ids"] = ["ep-train-1"]
    expect(bad, "episode_in_multiple_splits")

    bad = _plan()
    bad["splits"]["sealed_holdout"]["episode_ids"] = ["ep-train-1"]
    expect(bad, "episode_in_multiple_splits")

    bad = _plan()
    bad["splits"]["sealed_holdout"]["binary_families"] = ["fam-a"]
    expect(bad, "holdout_family_leakage")

    bad = _plan()
    bad["splits"]["train"]["binary_families"] = ["fam-a", "fam-d"]
    expect(bad, "holdout_family_leakage")

    for policy, expected in (
        (
            {"sealed": False, "training_uses_holdout": False, "enters_prompts_or_tuning": False},
            "holdout_training_forbidden",
        ),
        (
            {"sealed": True, "training_uses_holdout": True, "enters_prompts_or_tuning": False},
            "holdout_training_forbidden",
        ),
        (
            {"sealed": True, "training_uses_holdout": False, "enters_prompts_or_tuning": True},
            "holdout_training_forbidden",
        ),
    ):
        bad = _plan()
        bad["holdout_policy"] = policy
        expect(bad, expected)

    bad = _plan()
    bad["splits"]["train"]["episode_ids"] = []
    expect(bad, "invalid_splits")

    bad = _plan()
    bad["splits"]["sealed_holdout"]["binary_families"] = []
    expect(bad, "invalid_splits")

    bad = _plan()
    bad["splits"]["train"]["episode_ids"] = ["ep-x", "ep-x"]
    expect(bad, "invalid_splits")

    bad = _plan()
    bad["splits"]["validation"]["episode_ids"] = []
    bad["splits"]["validation"]["binary_families"] = []
    record = validate_training_plan(bad)
    assert record["splits"]["validation"]["episode_count"] == 0


def test_manifest_refusals_fail_closed() -> None:
    def expect(plan: dict, code: str) -> None:
        with pytest.raises(TrainingPlanError) as err:
            validate_training_plan(plan)
        assert err.value.code == code

    bad = _plan()
    bad["schema_version"] = "Other"
    expect(bad, "invalid_plan")
    bad = _plan()
    bad["extra"] = 1
    expect(bad, "invalid_plan")

    bad = _plan()
    bad["data_rights"]["license"] = ""
    expect(bad, "invalid_data_rights")
    bad = _plan()
    bad["data_rights"]["provenance_sha256"] = "bad"
    expect(bad, "invalid_data_rights")
    bad = _plan()
    bad["data_rights"]["deduplicated"] = False
    expect(bad, "invalid_data_rights")

    bad = _plan()
    bad["base_model"]["license"] = ""
    expect(bad, "invalid_base_model")
    bad = _plan()
    bad["base_model"]["weights_sha256"] = "bad"
    expect(bad, "invalid_base_model")

    bad = _plan()
    bad["toolchain"]["seed"] = -1
    expect(bad, "invalid_toolchain")
    bad = _plan()
    bad["toolchain"]["compute"] = ""
    expect(bad, "invalid_toolchain")

    bad = _plan()
    bad["splits"] = {"train": {}, "validation": {}, "sealed_holdout": {}}
    expect(bad, "invalid_splits")

    bad = _plan()
    bad["budget"]["compute_hours"] = 0
    expect(bad, "invalid_budget")
    bad = _plan()
    bad["budget"]["max_tokens"] = 0
    expect(bad, "invalid_budget")
    bad = _plan()
    bad["budget"]["cost_budget_usd"] = -1
    expect(bad, "invalid_budget")

    bad = _plan()
    bad["comparison"]["baseline"] = "legacy"
    expect(bad, "missing_baseline")
    bad = _plan()
    bad["comparison"]["primary_metric"] = "vibes"
    expect(bad, "invalid_comparison")
    bad = _plan()
    bad["comparison"]["min_improvement"] = 0
    expect(bad, "invalid_comparison")
    bad = _plan()
    bad["comparison"]["min_improvement"] = 1.5
    expect(bad, "invalid_comparison")
    bad = _plan()
    bad["comparison"]["max_false_accept_rate"] = 1.1
    expect(bad, "invalid_comparison")
    bad = _plan()
    bad["comparison"]["evaluate_on"] = "train"
    expect(bad, "invalid_comparison")
    bad = _plan()
    bad["comparison"]["trials"] = 1
    expect(bad, "invalid_comparison")

    bad = _plan()
    bad["decision_policy"]["human_go_no_go_required"] = False
    expect(bad, "invalid_decision_policy")
    bad = _plan()
    bad["decision_policy"]["no_go_allowed"] = False
    expect(bad, "invalid_decision_policy")
