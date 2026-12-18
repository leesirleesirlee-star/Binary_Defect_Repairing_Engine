"""P2-3 follow-up: validate a declared S6 training run against its pre-registered plan.

Consumes a TrainingExperimentPlanV1 and a declared TrainingRunRecordV1, checks
base-model binding, trained/base weight separation, pre-registered budget,
sealed-holdout evaluation, pre-registered trials/primary metric, metric ranges
and the human go/no-go decision, then computes improvement and criteria
satisfaction. It never trains, downloads weights, reads data, runs evaluation
or claims a training benefit; all run facts are declared inputs.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

from pipeline.evolve.training_experiment import (
    ALLOWED_METRICS,
    TrainingPlanError,
    validate_training_plan,
)

RUN_SCHEMA_VERSION = "TrainingRunRecordV1"
VALIDATED_SCHEMA_VERSION = "TrainingRunRecordValidatedV1"
RUN_BACKEND_ID = "s6-training-run-record@1"
_RUN_KEYS = {"schema_version", "run_id", "run", "evaluation", "decision"}
_RUN_BODY_KEYS = {
    "base_model",
    "trained_weights_sha256",
    "training_data_sha256",
    "started_at",
    "completed_at",
    "compute_hours",
    "tokens_used",
    "cost_usd",
    "seed",
    "holdout_training_used",
}
_BASE_KEYS = {"name", "revision", "weights_sha256"}
_EVAL_KEYS = {"split", "evaluated_at", "trials", "primary_metric", "trained", "baseline"}
_DECISION_KEYS = {"human_go_no_go", "approver_type", "approver", "decided_at", "rationale"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_APPROVERS = {"system", "model", "agent", "automation", "self"}


class TrainingRunError(ValueError):
    """Training run record refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _run_hash(run: dict[str, Any]) -> str:
    return _sha256((RUN_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(run).encode("utf-8"))


def _text(value: Any, field: str, code: str = "invalid_run") -> str:
    if not isinstance(value, str) or not value.strip():
        raise TrainingRunError(code, f"{field} required")
    return value


def _hex64(value: Any, field: str, code: str = "invalid_run") -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise TrainingRunError(code, f"{field} must be 64 lowercase hex")
    return value


def _number(
    value: Any,
    field: str,
    code: str,
    *,
    positive: bool = False,
    lo: float | None = None,
    hi: float | None = None,
) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        raise TrainingRunError(code, f"{field} must be finite number")
    number = float(value)
    if positive and number <= 0:
        raise TrainingRunError(code, f"{field} must be positive")
    if lo is not None and number < lo:
        raise TrainingRunError(code, f"{field} below {lo}")
    if hi is not None and number > hi:
        raise TrainingRunError(code, f"{field} above {hi}")
    return number


def _metrics(value: Any, field: str, primary: str) -> dict[str, float]:
    if not isinstance(value, dict) or not value:
        raise TrainingRunError("invalid_metrics", f"{field} must be a non-empty object")
    if set(value) - ALLOWED_METRICS:
        raise TrainingRunError("invalid_metrics", f"{field} has unknown metric")
    for required in (primary, "false_accept_rate"):
        if required not in value:
            raise TrainingRunError("invalid_metrics", f"{field} missing {required}")
    out: dict[str, float] = {}
    for key, raw in value.items():
        out[key] = _number(raw, f"{field}.{key}", "invalid_metrics", lo=0.0, hi=1.0)
    return out


def validate_training_run(plan: Any, run: Any) -> dict[str, Any]:
    """Validate a declared training run against its pre-registered plan."""

    try:
        plan_record = validate_training_plan(plan)
    except TrainingPlanError as exc:
        raise TrainingRunError("invalid_plan", str(exc)) from exc
    if not isinstance(run, dict) or set(run) != _RUN_KEYS:
        raise TrainingRunError("invalid_run", "run record keys mismatch")
    if run.get("schema_version") != RUN_SCHEMA_VERSION:
        raise TrainingRunError("invalid_run", "schema_version mismatch")
    run_id = run.get("run_id")
    if not isinstance(run_id, str) or not _SLUG.match(run_id):
        raise TrainingRunError("invalid_run", "run_id invalid")

    body = run.get("run")
    if not isinstance(body, dict) or set(body) != _RUN_BODY_KEYS:
        raise TrainingRunError("invalid_run", "run body shape mismatch")
    base = body.get("base_model")
    if not isinstance(base, dict) or set(base) != _BASE_KEYS:
        raise TrainingRunError("invalid_run", "base_model shape mismatch")
    for key in ("name", "revision"):
        _text(base.get(key), f"base_model.{key}")
    _hex64(base.get("weights_sha256"), "base_model.weights_sha256")
    plan_base = plan_record["base_model"]
    if base != {
        "name": plan_base["name"],
        "revision": plan_base["revision"],
        "weights_sha256": plan_base["weights_sha256"],
    }:
        raise TrainingRunError(
            "invalid_run_binding", "run base_model does not match pre-registered plan"
        )
    trained_weights = _hex64(body.get("trained_weights_sha256"), "trained_weights_sha256")
    if trained_weights == base["weights_sha256"]:
        raise TrainingRunError("invalid_run_binding", "trained weights equal base weights")
    _hex64(body.get("training_data_sha256"), "training_data_sha256")
    started_at = _text(body.get("started_at"), "started_at")
    completed_at = _text(body.get("completed_at"), "completed_at")
    if body.get("holdout_training_used") is not False:
        raise TrainingRunError(
            "holdout_training_forbidden", "run must declare holdout_training_used=false"
        )

    budget = plan_record["budget"]
    compute_hours = _number(
        body.get("compute_hours"), "compute_hours", "invalid_budget_usage", positive=True
    )
    if compute_hours > budget["compute_hours"]:
        raise TrainingRunError(
            "invalid_budget_usage", "compute_hours exceeds pre-registered budget"
        )
    tokens_used = body.get("tokens_used")
    if not isinstance(tokens_used, int) or isinstance(tokens_used, bool) or tokens_used <= 0:
        raise TrainingRunError("invalid_budget_usage", "tokens_used must be positive integer")
    if tokens_used > budget["max_tokens"]:
        raise TrainingRunError("invalid_budget_usage", "tokens_used exceeds pre-registered budget")
    cost_usd = _number(body.get("cost_usd"), "cost_usd", "invalid_budget_usage", lo=0.0)
    if cost_usd > budget["cost_budget_usd"]:
        raise TrainingRunError("invalid_budget_usage", "cost_usd exceeds pre-registered budget")
    seed = body.get("seed")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise TrainingRunError("invalid_budget_usage", "seed must be integer")
    if seed != plan_record["toolchain"]["seed"]:
        raise TrainingRunError("invalid_budget_usage", "seed does not match pre-registered plan")

    evaluation = run.get("evaluation")
    if not isinstance(evaluation, dict) or set(evaluation) != _EVAL_KEYS:
        raise TrainingRunError("invalid_evaluation", "evaluation shape mismatch")
    if evaluation.get("split") != "sealed_holdout":
        raise TrainingRunError("invalid_evaluation", "evaluation must use sealed_holdout")
    evaluated_at = _text(
        evaluation.get("evaluated_at"), "evaluation.evaluated_at", "invalid_evaluation"
    )
    comparison = plan_record["comparison"]
    trials = evaluation.get("trials")
    if not isinstance(trials, int) or isinstance(trials, bool) or trials < comparison["trials"]:
        raise TrainingRunError("invalid_evaluation", "trials below pre-registered minimum")
    primary = comparison["primary_metric"]
    if evaluation.get("primary_metric") != primary:
        raise TrainingRunError(
            "invalid_evaluation", "primary_metric does not match pre-registered plan"
        )
    trained = _metrics(evaluation.get("trained"), "evaluation.trained", primary)
    baseline = _metrics(evaluation.get("baseline"), "evaluation.baseline", primary)
    if set(trained) != set(baseline):
        raise TrainingRunError("invalid_metrics", "trained and baseline metric keys must match")

    improvement = round(trained[primary] - baseline[primary], 10)
    meets_min_improvement = improvement >= comparison["min_improvement"]
    false_accept_within_cap = trained["false_accept_rate"] <= comparison["max_false_accept_rate"]
    criteria_met = meets_min_improvement and false_accept_within_cap

    decision = run.get("decision")
    if not isinstance(decision, dict) or set(decision) != _DECISION_KEYS:
        raise TrainingRunError("invalid_decision", "decision shape mismatch")
    if decision.get("approver_type") != "human":
        raise TrainingRunError("human_approval_required", "approver_type must be human")
    approver = decision.get("approver")
    if not isinstance(approver, str) or not _SLUG.match(approver):
        raise TrainingRunError("invalid_decision", "approver invalid")
    if approver.lower() in _FORBIDDEN_APPROVERS:
        raise TrainingRunError("human_approval_required", "system/model cannot approve")
    decided_at = _text(decision.get("decided_at"), "decision.decided_at", "invalid_decision")
    rationale = _text(decision.get("rationale"), "decision.rationale", "invalid_decision")
    verdict = decision.get("human_go_no_go")
    if verdict not in {"go", "no_go"}:
        raise TrainingRunError("invalid_decision", "human_go_no_go must be go or no_go")
    if verdict == "go" and not criteria_met:
        raise TrainingRunError(
            "decision_inconsistent", "go decision requires pre-registered criteria to be met"
        )

    clean_decision = {
        "human_go_no_go": verdict,
        "approver_type": "human",
        "approver": approver,
        "decided_at": decided_at,
        "rationale": rationale,
    }
    return {
        "schema_version": VALIDATED_SCHEMA_VERSION,
        "backend_id": RUN_BACKEND_ID,
        "run_id": run_id,
        "experiment_id": plan_record["experiment_id"],
        "plan_sha256": plan_record["plan_sha256"],
        "run_sha256": _run_hash(run),
        "base_model": plan_record["base_model"],
        "trained_weights_sha256": trained_weights,
        "training_data_sha256": body["training_data_sha256"],
        "timing": {
            "started_at": started_at,
            "completed_at": completed_at,
            "evaluated_at": evaluated_at,
        },
        "budget_usage": {
            "compute_hours": compute_hours,
            "tokens_used": tokens_used,
            "cost_usd": cost_usd,
            "pre_registered_compute_hours": budget["compute_hours"],
            "pre_registered_max_tokens": budget["max_tokens"],
            "pre_registered_cost_budget_usd": budget["cost_budget_usd"],
        },
        "evaluation": {
            "split": "sealed_holdout",
            "trials": trials,
            "primary_metric": primary,
            "trained": trained,
            "baseline": baseline,
        },
        "decision": clean_decision,
        "computed": {
            "improvement": improvement,
            "min_improvement": comparison["min_improvement"],
            "meets_min_improvement": meets_min_improvement,
            "false_accept_rate": trained["false_accept_rate"],
            "max_false_accept_rate": comparison["max_false_accept_rate"],
            "false_accept_rate_within_cap": false_accept_within_cap,
            "trials_minimum": comparison["trials"],
            "criteria_met": criteria_met,
        },
        "checks": {
            "plan_valid": True,
            "base_model_matches_plan": True,
            "trained_weights_distinct_from_base": True,
            "within_pre_registered_budget": True,
            "holdout_not_used_for_training": True,
            "evaluation_on_sealed_holdout": True,
            "trials_meet_minimum": True,
            "primary_metric_matches_plan": True,
            "metrics_valid_and_comparable": True,
            "human_go_no_go_declared": True,
            "go_decision_consistent_with_criteria": True,
        },
        "claims": {
            "training_executed_by_validator": False,
            "training_run_declared": True,
            "model_weights_modified_by_validator": False,
            "training_execution_independently_attested": False,
            "holdout_isolation_independently_verified": False,
            "improvement_computed_from_declared_metrics": True,
            "human_go_no_go_declared": True,
            "general_capability_claimed": False,
        },
        "limitations": [
            "Declared-record validation only: no training, weight download/modification, data "
            "processing, evaluation, model call or hidden-label access is performed.",
            "Trained/base weights, data hash, timing, budget usage, metrics and human approval "
            "are declared fields, not independently attested against artefacts.",
            "Computed improvement/criteria use declared metrics only; this record does not "
            "claim training benefit, verification, reproduction or general capability.",
            "A human go decision is only accepted when pre-registered criteria are met in the "
            "declared metrics; actual go/no-go, release and further verification remain "
            "human/CI work.",
        ],
    }
