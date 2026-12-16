"""P1-7 follow-up: pre-register a cross-family S3 memory-strategy experiment.

Validates a MemoryStrategyExperimentV1 plan before any multi-run or
similarity experiment: binary-only remains the default strategy, the candidate
strategy is a non-default memory strategy with its own snapshot hash, holdout
families are disjoint from tuning families and include at least two families,
and evaluation/trials/decision policy are pre-registered. It does not retrieve
memory, run experiments, change defaults or claim general capability.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

EXPERIMENT_SCHEMA_VERSION = "MemoryStrategyExperimentV1"
RECORD_SCHEMA_VERSION = "MemoryStrategyExperimentRecordV1"
EXPERIMENT_BACKEND_ID = "s3-memory-experiment@1"
DEFAULT_STRATEGY = "binary_only"
CANDIDATE_STRATEGIES = (
    "binary_plus_family_memory",
    "binary_plus_similarity_memory",
)
ALLOWED_METRICS = frozenset(
    {"verified_rate", "repair_rate", "localisation_top1", "false_accept_rate", "regression_rate"}
)
_EXPERIMENT_KEYS = {
    "schema_version",
    "experiment_id",
    "hypothesis",
    "strategies",
    "families",
    "memory",
    "evaluation",
    "decision_policy",
}
_STRATEGY_KEYS = {"baseline", "candidate"}
_FAMILY_KEYS = {"tuning", "holdout"}
_MEMORY_KEYS = {"baseline_snapshot_sha256", "candidate_snapshot_sha256"}
_EVALUATION_KEYS = {
    "trials",
    "evaluate_on",
    "primary_metric",
    "min_improvement",
    "max_false_accept_rate",
    "no_holdout_tuning",
}
_DECISION_KEYS = {"default_strategy", "human_approval_required", "no_go_allowed"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class MemoryExperimentError(ValueError):
    """Memory-strategy experiment plan refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _slug(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise MemoryExperimentError(code, f"{field} invalid")
    return value


def _hex64(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise MemoryExperimentError(code, f"{field} must be 64 lowercase hex")
    return value


def _slug_list(value: Any, field: str, *, minimum: int) -> list[str]:
    if not isinstance(value, list) or len(value) < minimum:
        raise MemoryExperimentError(
            "invalid_families", f"{field} needs at least {minimum} families"
        )
    out: list[str] = []
    for item in value:
        out.append(_slug(item, field, "invalid_families"))
    if len(set(out)) != len(out):
        raise MemoryExperimentError("invalid_families", f"{field} contains duplicates")
    return out


def validate_memory_experiment(experiment: Any) -> dict[str, Any]:
    """Validate a pre-registered cross-family S3 memory strategy experiment."""

    if not isinstance(experiment, dict) or set(experiment) != _EXPERIMENT_KEYS:
        raise MemoryExperimentError("invalid_experiment", "experiment keys mismatch")
    if experiment.get("schema_version") != EXPERIMENT_SCHEMA_VERSION:
        raise MemoryExperimentError("invalid_experiment", "schema_version mismatch")
    experiment_id = _slug(experiment.get("experiment_id"), "experiment_id", "invalid_experiment")
    hypothesis = experiment.get("hypothesis")
    if not isinstance(hypothesis, str) or not hypothesis.strip():
        raise MemoryExperimentError("invalid_hypothesis", "hypothesis required")

    strategies = experiment.get("strategies")
    if not isinstance(strategies, dict) or set(strategies) != _STRATEGY_KEYS:
        raise MemoryExperimentError("invalid_strategies", "strategies shape mismatch")
    if strategies.get("baseline") != DEFAULT_STRATEGY:
        raise MemoryExperimentError("invalid_strategies", "baseline must remain binary_only")
    candidate = strategies.get("candidate")
    if candidate not in CANDIDATE_STRATEGIES:
        raise MemoryExperimentError(
            "invalid_strategies", "candidate must be a non-default memory strategy"
        )

    families = experiment.get("families")
    if not isinstance(families, dict) or set(families) != _FAMILY_KEYS:
        raise MemoryExperimentError("invalid_families", "families shape mismatch")
    tuning = _slug_list(families.get("tuning"), "families.tuning", minimum=1)
    holdout = _slug_list(families.get("holdout"), "families.holdout", minimum=2)
    overlap = sorted(set(tuning) & set(holdout))
    if overlap:
        raise MemoryExperimentError("family_leakage", ",".join(overlap[:5]))

    memory = experiment.get("memory")
    if not isinstance(memory, dict) or set(memory) != _MEMORY_KEYS:
        raise MemoryExperimentError("invalid_memory", "memory shape mismatch")
    baseline_sha = _hex64(
        memory.get("baseline_snapshot_sha256"), "baseline_snapshot_sha256", "invalid_memory"
    )
    candidate_sha = _hex64(
        memory.get("candidate_snapshot_sha256"), "candidate_snapshot_sha256", "invalid_memory"
    )
    if baseline_sha == candidate_sha:
        raise MemoryExperimentError(
            "invalid_memory", "candidate snapshot must differ from baseline snapshot"
        )

    evaluation = experiment.get("evaluation")
    if not isinstance(evaluation, dict) or set(evaluation) != _EVALUATION_KEYS:
        raise MemoryExperimentError("invalid_evaluation", "evaluation shape mismatch")
    if evaluation.get("evaluate_on") != "frozen_benchmark":
        raise MemoryExperimentError("invalid_evaluation", "evaluate_on must be frozen_benchmark")
    trials = evaluation.get("trials")
    if not isinstance(trials, int) or isinstance(trials, bool) or trials < 2:
        raise MemoryExperimentError("invalid_evaluation", "trials must be >= 2")
    primary = evaluation.get("primary_metric")
    if primary not in ALLOWED_METRICS:
        raise MemoryExperimentError("invalid_evaluation", "primary_metric invalid")
    improvement = evaluation.get("min_improvement")
    if (
        not isinstance(improvement, (int, float))
        or isinstance(improvement, bool)
        or not math.isfinite(improvement)
        or improvement <= 0
        or improvement > 1
    ):
        raise MemoryExperimentError("invalid_evaluation", "min_improvement must be in (0, 1]")
    max_fa = evaluation.get("max_false_accept_rate")
    if (
        not isinstance(max_fa, (int, float))
        or isinstance(max_fa, bool)
        or not math.isfinite(max_fa)
        or max_fa < 0
        or max_fa > 1
    ):
        raise MemoryExperimentError("invalid_evaluation", "max_false_accept_rate must be in [0, 1]")
    if evaluation.get("no_holdout_tuning") is not True:
        raise MemoryExperimentError("invalid_evaluation", "no_holdout_tuning must be true")

    decision = experiment.get("decision_policy")
    if not isinstance(decision, dict) or set(decision) != _DECISION_KEYS:
        raise MemoryExperimentError("invalid_decision_policy", "decision_policy shape mismatch")
    if decision.get("default_strategy") != DEFAULT_STRATEGY:
        raise MemoryExperimentError(
            "invalid_decision_policy", "default_strategy must remain binary_only"
        )
    if (
        decision.get("human_approval_required") is not True
        or decision.get("no_go_allowed") is not True
    ):
        raise MemoryExperimentError(
            "invalid_decision_policy", "human approval and no-go must be allowed"
        )

    clean = {
        "schema_version": EXPERIMENT_SCHEMA_VERSION,
        "experiment_id": experiment_id,
        "hypothesis": hypothesis,
        "strategies": {"baseline": DEFAULT_STRATEGY, "candidate": candidate},
        "families": {"tuning": sorted(tuning), "holdout": sorted(holdout)},
        "memory": {
            "baseline_snapshot_sha256": baseline_sha,
            "candidate_snapshot_sha256": candidate_sha,
        },
        "evaluation": {
            "trials": trials,
            "evaluate_on": "frozen_benchmark",
            "primary_metric": primary,
            "min_improvement": float(improvement),
            "max_false_accept_rate": float(max_fa),
            "no_holdout_tuning": True,
        },
        "decision_policy": {
            "default_strategy": DEFAULT_STRATEGY,
            "human_approval_required": True,
            "no_go_allowed": True,
        },
    }
    experiment_sha = _sha256(
        (EXPERIMENT_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(clean).encode("utf-8")
    )
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "backend_id": EXPERIMENT_BACKEND_ID,
        "experiment_id": experiment_id,
        "experiment_sha256": experiment_sha,
        "hypothesis": hypothesis,
        "strategies": clean["strategies"],
        "families": clean["families"],
        "memory": clean["memory"],
        "evaluation": clean["evaluation"],
        "decision_policy": clean["decision_policy"],
        "checks": {
            "experiment_schema_valid": True,
            "baseline_remains_binary_only": True,
            "candidate_is_non_default_memory_strategy": True,
            "holdout_families_disjoint_and_cross_family": True,
            "snapshot_hashes_distinct_and_valid": True,
            "evaluation_pre_registered": True,
            "default_unchanged_and_human_approval_required": True,
        },
        "claims": {
            "experiment_executed": False,
            "memory_retrieved": False,
            "memory_modified": False,
            "s3_default_changed": False,
            "binary_only_default_retained": True,
            "general_capability_claimed": False,
            "human_approval_required": True,
        },
        "limitations": [
            "Pre-registration validation only: no memory retrieval, experiment run, benchmark "
            "evaluation, snapshot loading or model call is performed.",
            "Snapshot hashes, family identities, trials and thresholds are declared inputs, not "
            "independently attested against artefacts or benchmark corpora.",
            "Binary-only remains the default; a non-default memory strategy may only be promoted "
            "after pre-registered cross-family results and human go/no-go, never by this plan.",
            "No generalisation or capability claim; no fixture/source paths are embedded.",
        ],
    }
