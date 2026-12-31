"""Tests for P2-3 S6 training run record validation."""

from __future__ import annotations

import json

import pytest

from pipeline.evolve.training_experiment import validate_training_plan
from pipeline.evolve.training_run_record import (
    RUN_SCHEMA_VERSION,
    VALIDATED_SCHEMA_VERSION,
    TrainingRunError,
    validate_training_run,
)


def _plan() -> dict:
    return {
        "schema_version": "TrainingExperimentPlanV1",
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
            "validation": {"episode_ids": ["ep-val-1"], "binary_families": ["fam-c"]},
            "sealed_holdout": {"episode_ids": ["ep-hold-1"], "binary_families": ["fam-d"]},
        },
        "holdout_policy": {
            "sealed": True,
            "training_uses_holdout": False,
            "enters_prompts_or_tuning": False,
        },
        "budget": {"compute_hours": 2.5, "max_tokens": 1000000, "cost_budget_usd": 100.0},
        "comparison": {
            "baseline": "base_model",
            "primary_metric": "verified_rate",
            "min_improvement": 0.05,
            "max_false_accept_rate": 0.0,
            "evaluate_on": "sealed_holdout",
            "trials": 3,
        },
        "decision_policy": {"human_go_no_go_required": True, "no_go_allowed": True},
    }


def _run() -> dict:
    return {
        "schema_version": RUN_SCHEMA_VERSION,
        "run_id": "s6-run-1",
        "run": {
            "base_model": {
                "name": "open-weight-base",
                "revision": "rev-1",
                "weights_sha256": "b" * 64,
            },
            "trained_weights_sha256": "c" * 64,
            "training_data_sha256": "d" * 64,
            "started_at": "2026-12-17T00:00:00+08:00",
            "completed_at": "2026-12-17T01:00:00+08:00",
            "compute_hours": 1.5,
            "tokens_used": 500000,
            "cost_usd": 20.0,
            "seed": 42,
            "holdout_training_used": False,
        },
        "evaluation": {
            "split": "sealed_holdout",
            "evaluated_at": "2026-12-17T01:10:00+08:00",
            "trials": 3,
            "primary_metric": "verified_rate",
            "trained": {"verified_rate": 0.85, "false_accept_rate": 0.0},
            "baseline": {"verified_rate": 0.75, "false_accept_rate": 0.1},
        },
        "decision": {
            "human_go_no_go": "go",
            "approver_type": "human",
            "approver": "human:reviewer-1",
            "decided_at": "2026-12-17T02:00:00+08:00",
            "rationale": "pre-registered criteria met on sealed holdout",
        },
    }


def _validated() -> dict:
    return validate_training_run(_plan(), _run())


def test_valid_run_binds_plan_budget_evaluation_and_go_decision() -> None:
    plan = _plan()
    run = _run()
    record = _validated()
    assert record["schema_version"] == VALIDATED_SCHEMA_VERSION
    assert record["backend_id"] == "s6-training-run-record@1"
    assert record["run_id"] == "s6-run-1"
    assert record["experiment_id"] == "s6-2026-12-17-draft"
    assert record["plan_sha256"] == validate_training_plan(plan)["plan_sha256"]
    assert len(record["run_sha256"]) == 64
    assert record["base_model"]["weights_sha256"] == "b" * 64
    assert record["trained_weights_sha256"] == "c" * 64
    assert record["evaluation"]["split"] == "sealed_holdout"
    assert record["evaluation"]["trials"] == 3
    assert record["budget_usage"]["compute_hours"] == 1.5
    assert record["decision"] == run["decision"]
    assert record["computed"] == {
        "improvement": 0.1,
        "min_improvement": 0.05,
        "meets_min_improvement": True,
        "false_accept_rate": 0.0,
        "max_false_accept_rate": 0.0,
        "false_accept_rate_within_cap": True,
        "trials_minimum": 3,
        "criteria_met": True,
    }
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "training_executed_by_validator": False,
        "training_run_declared": True,
        "model_weights_modified_by_validator": False,
        "training_execution_independently_attested": False,
        "holdout_isolation_independently_verified": False,
        "improvement_computed_from_declared_metrics": True,
        "human_go_no_go_declared": True,
        "general_capability_claimed": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/" not in dumped
    assert validate_training_run(_plan(), _run()) == record


def test_run_binding_budget_holdout_and_evaluation_refusals() -> None:
    plan = _plan()

    def expect(run: dict, code: str, p: dict | None = None) -> None:
        with pytest.raises(TrainingRunError) as err:
            validate_training_run(plan if p is None else p, run)
        assert err.value.code == code

    bad_plan = _plan()
    bad_plan["schema_version"] = "Other"
    expect(_run(), "invalid_plan", bad_plan)
    bad = _run()
    bad["extra"] = 1
    expect(bad, "invalid_run")
    bad = _run()
    bad["schema_version"] = "Other"
    expect(bad, "invalid_run")
    bad = _run()
    bad["run_id"] = "bad id"
    expect(bad, "invalid_run")
    bad = _run()
    del bad["run"]["seed"]
    expect(bad, "invalid_run")
    bad = _run()
    bad["run"]["base_model"]["name"] = "other-base"
    expect(bad, "invalid_run_binding")
    bad = _run()
    bad["run"]["base_model"]["revision"] = "rev-2"
    expect(bad, "invalid_run_binding")
    bad = _run()
    bad["run"]["base_model"]["weights_sha256"] = "bad"
    expect(bad, "invalid_run")
    bad = _run()
    bad["run"]["trained_weights_sha256"] = "b" * 64
    expect(bad, "invalid_run_binding")
    bad = _run()
    bad["run"]["training_data_sha256"] = "bad"
    expect(bad, "invalid_run")
    bad = _run()
    bad["run"]["holdout_training_used"] = True
    expect(bad, "holdout_training_forbidden")
    bad = _run()
    bad["run"]["compute_hours"] = 0
    expect(bad, "invalid_budget_usage")
    bad = _run()
    bad["run"]["compute_hours"] = 2.6
    expect(bad, "invalid_budget_usage")
    bad = _run()
    bad["run"]["tokens_used"] = 0
    expect(bad, "invalid_budget_usage")
    bad = _run()
    bad["run"]["tokens_used"] = 1000001
    expect(bad, "invalid_budget_usage")
    bad = _run()
    bad["run"]["cost_usd"] = 100.1
    expect(bad, "invalid_budget_usage")
    bad = _run()
    bad["run"]["seed"] = 43
    expect(bad, "invalid_budget_usage")

    bad = _run()
    bad["evaluation"]["split"] = "train"
    expect(bad, "invalid_evaluation")
    bad = _run()
    bad["evaluation"]["trials"] = 2
    expect(bad, "invalid_evaluation")
    bad = _run()
    bad["evaluation"]["primary_metric"] = "repair_rate"
    expect(bad, "invalid_evaluation")
    bad = _run()
    del bad["evaluation"]["trained"]["false_accept_rate"]
    expect(bad, "invalid_metrics")
    bad = _run()
    bad["evaluation"]["trained"]["unknown_metric"] = 0.1
    expect(bad, "invalid_metrics")
    bad = _run()
    bad["evaluation"]["trained"]["verified_rate"] = 1.2
    expect(bad, "invalid_metrics")
    bad = _run()
    bad["evaluation"]["trained"]["regression_rate"] = 0.0
    expect(bad, "invalid_metrics")

    bad = _run()
    del bad["decision"]["rationale"]
    expect(bad, "invalid_decision")
    bad = _run()
    bad["decision"]["approver_type"] = "system"
    expect(bad, "human_approval_required")
    bad = _run()
    bad["decision"]["approver"] = "model"
    expect(bad, "human_approval_required")
    bad = _run()
    bad["decision"]["human_go_no_go"] = "maybe"
    expect(bad, "invalid_decision")
    bad = _run()
    bad["decision"]["rationale"] = " "
    expect(bad, "invalid_decision")


def test_computed_criteria_and_human_decisions_fail_closed() -> None:
    plan = _plan()
    below = _run()
    below["evaluation"]["trained"]["verified_rate"] = 0.77
    below["decision"]["human_go_no_go"] = "go"
    with pytest.raises(TrainingRunError) as err:
        validate_training_run(plan, below)
    assert err.value.code == "decision_inconsistent"

    below["decision"]["human_go_no_go"] = "no_go"
    record = validate_training_run(plan, below)
    assert record["computed"]["improvement"] == 0.02
    assert record["computed"]["meets_min_improvement"] is False
    assert record["computed"]["criteria_met"] is False
    assert record["decision"]["human_go_no_go"] == "no_go"
    assert record["claims"]["training_executed_by_validator"] is False

    fa = _run()
    fa["evaluation"]["trained"]["false_accept_rate"] = 0.1
    fa["decision"]["human_go_no_go"] = "go"
    with pytest.raises(TrainingRunError) as err:
        validate_training_run(plan, fa)
    assert err.value.code == "decision_inconsistent"
    fa["decision"]["human_go_no_go"] = "no_go"
    record = validate_training_run(plan, fa)
    assert record["computed"]["false_accept_rate_within_cap"] is False
    assert record["computed"]["criteria_met"] is False

    human_no_go = _run()
    human_no_go["decision"]["human_go_no_go"] = "no_go"
    record = validate_training_run(plan, human_no_go)
    assert record["computed"]["criteria_met"] is True
    assert record["decision"]["human_go_no_go"] == "no_go"

    equal = _run()
    equal["evaluation"]["trained"]["verified_rate"] = 0.8
    equal["evaluation"]["baseline"]["verified_rate"] = 0.75
    record = validate_training_run(plan, equal)
    assert record["computed"]["improvement"] == 0.05
    assert record["computed"]["meets_min_improvement"] is True
    assert record["computed"]["criteria_met"] is True
    assert record["evaluation"]["trials"] == 3
