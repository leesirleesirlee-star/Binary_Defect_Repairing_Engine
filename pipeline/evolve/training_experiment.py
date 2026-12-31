"""P2-3 S6 model-training pre-registration and data-isolation validator.

Conditional research slice: validates a training-experiment plan before any
training run. It checks data rights/provenance/deduplication, base model and
toolchain declarations, split disjointness and sealed-holdout isolation,
pre-registered base-vs-trained comparison/budget/success criteria and the human
go/no-go policy. It does not train, download weights, execute code, read hidden
labels or claim a training benefit.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

PLAN_SCHEMA_VERSION = "TrainingExperimentPlanV1"
RECORD_SCHEMA_VERSION = "TrainingExperimentPlanRecordV1"
TRAINING_PLAN_ID = "s6-training-plan@1"
ALLOWED_METRICS = frozenset(
    {"verified_rate", "repair_rate", "localisation_top1", "false_accept_rate", "regression_rate"}
)
_PLAN_KEYS = {
    "schema_version",
    "experiment_id",
    "data_rights",
    "base_model",
    "toolchain",
    "splits",
    "holdout_policy",
    "budget",
    "comparison",
    "decision_policy",
}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class TrainingPlanError(ValueError):
    """Training-experiment plan refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_str(value: Any, field: str, code: str = "invalid_plan") -> str:
    if not isinstance(value, str) or not value.strip():
        raise TrainingPlanError(code, f"{field} required")
    return value


def _require_hex64(value: Any, field: str, code: str = "invalid_plan") -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise TrainingPlanError(code, f"{field} must be 64 lowercase hex")
    return value


def _require_nonneg_number(value: Any, field: str, *, positive: bool = False) -> float:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(value)
        or (value <= 0 if positive else value < 0)
    ):
        raise TrainingPlanError("invalid_budget", f"{field} invalid")
    return float(value)


def _slug_list(value: Any, field: str, code: str, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(value, list) or (not value and not allow_empty):
        raise TrainingPlanError(
            code, f"{field} must be a {'list' if allow_empty else 'non-empty list'}"
        )
    if any(not isinstance(item, str) or not _SLUG.match(item) for item in value):
        raise TrainingPlanError(code, f"{field} contains an invalid id")
    if len(set(value)) != len(value):
        raise TrainingPlanError(code, f"{field} contains duplicates")
    return list(value)


def validate_training_plan(plan: Any) -> dict[str, Any]:
    """Validate a TrainingExperimentPlanV1 and return a hash-bound record."""

    if not isinstance(plan, dict) or set(plan) != _PLAN_KEYS:
        raise TrainingPlanError("invalid_plan", "plan keys mismatch")
    if plan.get("schema_version") != PLAN_SCHEMA_VERSION:
        raise TrainingPlanError("invalid_plan", "schema_version mismatch")
    experiment_id = _require_str(plan.get("experiment_id"), "experiment_id")
    if not _SLUG.match(experiment_id):
        raise TrainingPlanError("invalid_plan", "experiment_id invalid")

    rights = plan.get("data_rights")
    if not isinstance(rights, dict) or set(rights) != {
        "license",
        "provenance_sha256",
        "deduplicated",
    }:
        raise TrainingPlanError("invalid_data_rights", "data_rights shape mismatch")
    _require_str(rights.get("license"), "data_rights.license", "invalid_data_rights")
    _require_hex64(
        rights.get("provenance_sha256"), "data_rights.provenance_sha256", "invalid_data_rights"
    )
    if rights.get("deduplicated") is not True:
        raise TrainingPlanError("invalid_data_rights", "data must be deduplicated")

    base = plan.get("base_model")
    if not isinstance(base, dict) or set(base) != {
        "name",
        "revision",
        "license",
        "weights_sha256",
    }:
        raise TrainingPlanError("invalid_base_model", "base_model shape mismatch")
    for key in ("name", "revision", "license"):
        _require_str(base.get(key), f"base_model.{key}", "invalid_base_model")
    _require_hex64(base.get("weights_sha256"), "base_model.weights_sha256", "invalid_base_model")

    toolchain = plan.get("toolchain")
    if not isinstance(toolchain, dict) or set(toolchain) != {
        "name",
        "version",
        "compute",
        "seed",
    }:
        raise TrainingPlanError("invalid_toolchain", "toolchain shape mismatch")
    for key in ("name", "version", "compute"):
        _require_str(toolchain.get(key), f"toolchain.{key}", "invalid_toolchain")
    seed = toolchain.get("seed")
    if not isinstance(seed, int) or isinstance(seed, bool) or seed < 0:
        raise TrainingPlanError(
            "invalid_toolchain", "toolchain.seed must be a non-negative integer"
        )

    splits = plan.get("splits")
    if not isinstance(splits, dict) or set(splits) != {"train", "validation", "sealed_holdout"}:
        raise TrainingPlanError("invalid_splits", "splits keys mismatch")
    split_rows: dict[str, dict[str, Any]] = {}
    for name in ("train", "validation", "sealed_holdout"):
        row = splits.get(name)
        if not isinstance(row, dict) or set(row) != {"episode_ids", "binary_families"}:
            raise TrainingPlanError("invalid_splits", f"{name} shape mismatch")
        episodes = _slug_list(
            row.get("episode_ids"),
            f"splits.{name}.episode_ids",
            "invalid_splits",
            allow_empty=(name == "validation"),
        )
        families = _slug_list(
            row.get("binary_families"),
            f"splits.{name}.binary_families",
            "invalid_splits",
            allow_empty=(name == "validation"),
        )
        if name != "validation" and not episodes:
            raise TrainingPlanError("invalid_splits", f"{name} episodes must be non-empty")
        if name != "validation" and not families:
            raise TrainingPlanError("invalid_splits", f"{name} families must be non-empty")
        split_rows[name] = {"episode_ids": episodes, "binary_families": families}

    owners: dict[str, str] = {}
    for name in ("train", "validation", "sealed_holdout"):
        for episode in split_rows[name]["episode_ids"]:
            if episode in owners:
                raise TrainingPlanError(
                    "episode_in_multiple_splits", f"{episode} in {owners[episode]}/{name}"
                )
            owners[episode] = name

    holdout_families = set(split_rows["sealed_holdout"]["binary_families"])
    train_val_families = set(split_rows["train"]["binary_families"]) | set(
        split_rows["validation"]["binary_families"]
    )
    leak = sorted(holdout_families & train_val_families)
    if leak:
        raise TrainingPlanError("holdout_family_leakage", ",".join(leak[:5]))

    policy = plan.get("holdout_policy")
    if not isinstance(policy, dict) or set(policy) != {
        "sealed",
        "training_uses_holdout",
        "enters_prompts_or_tuning",
    }:
        raise TrainingPlanError("invalid_sealed_policy", "holdout_policy shape mismatch")
    if (
        policy.get("sealed") is not True
        or policy.get("training_uses_holdout") is not False
        or policy.get("enters_prompts_or_tuning") is not False
    ):
        raise TrainingPlanError(
            "holdout_training_forbidden",
            "sealed holdout must not be used for training, prompts or tuning",
        )

    budget = plan.get("budget")
    if not isinstance(budget, dict) or set(budget) != {
        "compute_hours",
        "max_tokens",
        "cost_budget_usd",
    }:
        raise TrainingPlanError("invalid_budget", "budget shape mismatch")
    compute_hours = _require_nonneg_number(
        budget.get("compute_hours"), "compute_hours", positive=True
    )
    max_tokens = budget.get("max_tokens")
    if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens <= 0:
        raise TrainingPlanError("invalid_budget", "max_tokens must be a positive integer")
    cost_budget = _require_nonneg_number(budget.get("cost_budget_usd"), "cost_budget_usd")

    comparison = plan.get("comparison")
    if not isinstance(comparison, dict) or set(comparison) != {
        "baseline",
        "primary_metric",
        "min_improvement",
        "max_false_accept_rate",
        "evaluate_on",
        "trials",
    }:
        raise TrainingPlanError("invalid_comparison", "comparison shape mismatch")
    if comparison.get("baseline") != "base_model":
        raise TrainingPlanError("missing_baseline", "comparison.baseline must be base_model")
    if comparison.get("primary_metric") not in ALLOWED_METRICS:
        raise TrainingPlanError("invalid_comparison", "primary_metric invalid")
    improvement = comparison.get("min_improvement")
    if (
        not isinstance(improvement, (int, float))
        or isinstance(improvement, bool)
        or not math.isfinite(improvement)
        or improvement <= 0
        or improvement > 1
    ):
        raise TrainingPlanError("invalid_comparison", "min_improvement must be in (0, 1]")
    max_fa = comparison.get("max_false_accept_rate")
    if (
        not isinstance(max_fa, (int, float))
        or isinstance(max_fa, bool)
        or not math.isfinite(max_fa)
        or max_fa < 0
        or max_fa > 1
    ):
        raise TrainingPlanError("invalid_comparison", "max_false_accept_rate must be in [0, 1]")
    if comparison.get("evaluate_on") != "sealed_holdout":
        raise TrainingPlanError("invalid_comparison", "evaluate_on must be sealed_holdout")
    trials = comparison.get("trials")
    if not isinstance(trials, int) or isinstance(trials, bool) or trials < 2:
        raise TrainingPlanError("invalid_comparison", "trials must be >= 2")

    decision = plan.get("decision_policy")
    if not isinstance(decision, dict) or set(decision) != {
        "human_go_no_go_required",
        "no_go_allowed",
    }:
        raise TrainingPlanError("invalid_decision_policy", "decision_policy shape mismatch")
    if (
        decision.get("human_go_no_go_required") is not True
        or decision.get("no_go_allowed") is not True
    ):
        raise TrainingPlanError("invalid_decision_policy", "human go/no-go and no-go are required")

    plan_sha = _sha256(
        (PLAN_SCHEMA_VERSION + "\n").encode("utf-8")
        + json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "backend_id": TRAINING_PLAN_ID,
        "experiment_id": experiment_id,
        "plan_sha256": plan_sha,
        "data_rights": {
            "license": rights["license"],
            "provenance_sha256": rights["provenance_sha256"],
            "deduplicated": True,
        },
        "base_model": {
            "name": base["name"],
            "revision": base["revision"],
            "license": base["license"],
            "weights_sha256": base["weights_sha256"],
        },
        "toolchain": dict(toolchain),
        "splits": {
            name: {
                "episode_count": len(row["episode_ids"]),
                "family_count": len(row["binary_families"]),
                "binary_families": sorted(row["binary_families"]),
            }
            for name, row in split_rows.items()
        },
        "holdout_isolation": {
            "sealed": True,
            "training_uses_holdout": False,
            "enters_prompts_or_tuning": False,
            "holdout_families_disjoint_from_train_and_validation": True,
            "holdout_episode_ids_disjoint_from_train_and_validation": True,
        },
        "budget": {
            "compute_hours": compute_hours,
            "max_tokens": max_tokens,
            "cost_budget_usd": cost_budget,
        },
        "comparison": {
            "baseline": "base_model",
            "primary_metric": comparison["primary_metric"],
            "min_improvement": float(improvement),
            "max_false_accept_rate": float(max_fa),
            "evaluate_on": "sealed_holdout",
            "trials": trials,
        },
        "decision_policy": {"human_go_no_go_required": True, "no_go_allowed": True},
        "checks": {
            "plan_schema_valid": True,
            "data_rights_documented_and_deduplicated": True,
            "base_model_and_toolchain_declared": True,
            "splits_disjoint": True,
            "holdout_disjoint_by_episode_and_family": True,
            "sealed_holdout_not_used_for_training_or_tuning": True,
            "budget_and_comparison_pre_registered": True,
            "multiple_trials_declared": True,
            "human_go_no_go_required": True,
        },
        "claims": {
            "training_executed": False,
            "model_weights_modified": False,
            "holdout_training_used": False,
            "general_capability_claimed": False,
            "go_no_go_required": True,
        },
        "limitations": [
            "Pre-registration validation only: no training, weight download/modification, "
            "data processing, evaluation, model call or hidden-label access is performed.",
            "Data rights/provenance, base-model licence and split identities are declared fields, "
            "not independently verified against an external corpus or licence registry.",
            "Success criteria compare a future trained model against the preserved base model; "
            "this record does not claim improvement or general capability.",
            "No fixture/source paths are embedded; any training result requires the pre-registered "
            "sealed evaluation and a documented human go/no-go.",
        ],
    }
