"""P2-1 S4 offline strategy-evolution candidate and human-promotion records.

Offline-only first slice: hash-bound immutable candidate descriptors for
prompt/skill/capability-config/strategy-template surfaces, offline evaluation
records against a frozen regression suite and sealed holdout, and an explicit
human promotion decision with non-regression comparison and rollback target.
Model-generated code is never a candidate surface and is never executed here;
no branch, main, verifier, oracle, contract, CI gate or approval policy is
modified or self-approved.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

CANDIDATE_SCHEMA_VERSION = "EvolutionCandidateV1"
EVALUATION_SCHEMA_VERSION = "OfflineEvolutionEvaluationV1"
DECISION_SCHEMA_VERSION = "EvolutionPromotionDecisionV1"
PROMOTION_SCHEMA_VERSION = "EvolutionPromotionRecordV1"
EVOLUTION_ID = "s4-offline-evolution@1"
ALLOWED_KINDS = frozenset({"prompt", "skill", "capability_config", "strategy_template", "baseline"})
FORBIDDEN_SURFACES = frozenset(
    {
        "code",
        "source",
        "python",
        "script",
        "verifier",
        "oracle",
        "contract",
        "ci_gate",
        "approval_policy",
    }
)
ALLOWED_PROPOSAL_SOURCES = frozenset({"system_proposal", "human_proposal"})
_CANDIDATE_DESCRIPTOR_KEYS = {
    "schema_version",
    "candidate_id",
    "kind",
    "parent_id",
    "content_sha256",
    "content_byte_length",
    "description",
    "proposal_source",
}
_CANDIDATE_KEYS = _CANDIDATE_DESCRIPTOR_KEYS | {"candidate_sha256"}
_EVALUATION_KEYS = {
    "schema_version",
    "evaluation_id",
    "candidate_id",
    "candidate_sha256",
    "offline_only",
    "model_generated_code_executed",
    "regression",
    "sealed_holdout",
}
_DECISION_KEYS = {"schema_version", "approver_type", "approver", "decision", "rationale"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class OfflineEvolutionError(ValueError):
    """S4 offline evolution record refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _candidate_hash(payload: dict[str, Any]) -> str:
    body = dict(payload)
    body.pop("candidate_sha256", None)
    return _sha256(
        (CANDIDATE_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(body).encode("utf-8")
    )


def _evaluation_hash(payload: dict[str, Any]) -> str:
    body = dict(payload)
    body.pop("evaluation_sha256", None)
    return _sha256(
        (EVALUATION_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(body).encode("utf-8")
    )


def _require_slug(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise OfflineEvolutionError(code, f"{field} invalid")
    return value


def _require_hex64(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise OfflineEvolutionError(code, f"{field} must be 64 lowercase hex")
    return value


def _require_positive_int(value: Any, field: str, code: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise OfflineEvolutionError(code, f"{field} must be a positive integer")
    return value


def _validate_sealed_candidate(candidate: Any) -> dict[str, Any]:
    if not isinstance(candidate, dict) or set(candidate) != _CANDIDATE_KEYS:
        raise OfflineEvolutionError("invalid_candidate", "candidate keys mismatch")
    if candidate.get("schema_version") != CANDIDATE_SCHEMA_VERSION:
        raise OfflineEvolutionError("invalid_candidate", "schema_version mismatch")
    if candidate.get("candidate_sha256") != _candidate_hash(candidate):
        raise OfflineEvolutionError("candidate_hash_mismatch", "candidate_sha256 mismatch")
    return candidate


def seal_candidate(
    descriptor: Any, *, lineage: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Seal an immutable candidate descriptor, validating lineage and surface."""

    if not isinstance(descriptor, dict) or set(descriptor) != _CANDIDATE_DESCRIPTOR_KEYS:
        raise OfflineEvolutionError("invalid_candidate", "descriptor keys mismatch")
    if descriptor.get("schema_version") != CANDIDATE_SCHEMA_VERSION:
        raise OfflineEvolutionError("invalid_candidate", "schema_version mismatch")
    candidate_id = _require_slug(
        descriptor.get("candidate_id"), "candidate_id", "invalid_candidate"
    )
    kind = descriptor.get("kind")
    if not isinstance(kind, str) or kind in FORBIDDEN_SURFACES or kind not in ALLOWED_KINDS:
        raise OfflineEvolutionError(
            "code_candidates_forbidden",
            f"surface {kind!r} is not an allowed prompt/skill/capability/strategy/baseline kind",
        )
    parent_id = _require_slug(descriptor.get("parent_id"), "parent_id", "invalid_candidate")
    _require_hex64(descriptor.get("content_sha256"), "content_sha256", "invalid_candidate")
    _require_positive_int(
        descriptor.get("content_byte_length"), "content_byte_length", "invalid_candidate"
    )
    description = descriptor.get("description")
    if not isinstance(description, str) or not description.strip():
        raise OfflineEvolutionError("invalid_candidate", "description required")
    if descriptor.get("proposal_source") not in ALLOWED_PROPOSAL_SOURCES:
        raise OfflineEvolutionError("invalid_candidate", "proposal_source invalid")

    lineage_list = lineage or []
    if not isinstance(lineage_list, list):
        raise OfflineEvolutionError("invalid_lineage", "lineage must be a list")
    by_id: dict[str, dict[str, Any]] = {}
    for entry in lineage_list:
        checked = _validate_sealed_candidate(entry)
        existing_id = checked["candidate_id"]
        if existing_id in by_id:
            raise OfflineEvolutionError("invalid_lineage", f"duplicate lineage id {existing_id}")
        by_id[existing_id] = checked
    if candidate_id in by_id:
        raise OfflineEvolutionError("candidate_already_exists", candidate_id)
    if kind == "baseline":
        if candidate_id != "baseline" or parent_id != "root":
            raise OfflineEvolutionError(
                "invalid_candidate",
                "baseline candidate must be candidate_id=baseline, parent_id=root",
            )
    elif parent_id == "baseline":
        if "baseline" not in by_id:
            raise OfflineEvolutionError("invalid_lineage", "baseline parent not present in lineage")
        if by_id["baseline"]["kind"] != "baseline":
            raise OfflineEvolutionError("invalid_lineage", "baseline parent kind mismatch")
    else:
        parent = by_id.get(parent_id)
        if parent is None:
            raise OfflineEvolutionError("invalid_lineage", f"unknown parent {parent_id}")
        if parent["kind"] != kind:
            raise OfflineEvolutionError(
                "kind_mismatch", f"{kind} cannot descend from {parent['kind']}"
            )
        # Walk ancestry to baseline; refuse cycles / detached chains.
        seen: set[str] = set()
        cursor = parent
        while cursor["candidate_id"] != "baseline":
            if cursor["candidate_id"] in seen:
                raise OfflineEvolutionError("invalid_lineage", "cycle in lineage")
            seen.add(cursor["candidate_id"])
            next_id = cursor["parent_id"]
            if next_id == "root":
                raise OfflineEvolutionError("invalid_lineage", "lineage does not reach baseline")
            cursor = by_id.get(next_id)
            if cursor is None:
                raise OfflineEvolutionError("invalid_lineage", f"missing ancestor {next_id}")
    payload = dict(descriptor)
    payload["candidate_sha256"] = _candidate_hash(payload)
    return payload


def record_offline_evaluation(candidate: dict[str, Any], evaluation: Any) -> dict[str, Any]:
    """Validate and hash an offline regression + sealed-holdout evaluation."""

    sealed = _validate_sealed_candidate(candidate)
    if not isinstance(evaluation, dict) or set(evaluation) != _EVALUATION_KEYS:
        raise OfflineEvolutionError("invalid_evaluation", "evaluation keys mismatch")
    if evaluation.get("schema_version") != EVALUATION_SCHEMA_VERSION:
        raise OfflineEvolutionError("invalid_evaluation", "schema_version mismatch")
    _require_slug(evaluation.get("evaluation_id"), "evaluation_id", "invalid_evaluation")
    if (
        evaluation.get("candidate_id") != sealed["candidate_id"]
        or evaluation.get("candidate_sha256") != sealed["candidate_sha256"]
    ):
        raise OfflineEvolutionError("candidate_mismatch", "evaluation does not bind candidate")
    if evaluation.get("offline_only") is not True:
        raise OfflineEvolutionError("invalid_evaluation", "offline_only must be true")
    if evaluation.get("model_generated_code_executed") is not False:
        raise OfflineEvolutionError(
            "model_generated_code_executed", "model-generated code execution is forbidden"
        )

    regression = evaluation.get("regression")
    if not isinstance(regression, dict) or set(regression) != {
        "suite_sha256",
        "case_count",
        "passed_count",
        "failed_count",
    }:
        raise OfflineEvolutionError("invalid_evaluation", "regression shape mismatch")
    _require_hex64(regression.get("suite_sha256"), "regression.suite_sha256", "invalid_evaluation")
    cases = _require_positive_int(
        regression.get("case_count"), "regression.case_count", "invalid_evaluation"
    )
    passed = regression.get("passed_count")
    failed = regression.get("failed_count")
    if (
        not isinstance(passed, int)
        or isinstance(passed, bool)
        or not isinstance(failed, int)
        or isinstance(failed, bool)
        or passed < 0
        or failed < 0
        or passed + failed != cases
    ):
        raise OfflineEvolutionError("invalid_evaluation", "regression counts invalid")

    holdout = evaluation.get("sealed_holdout")
    holdout_keys = {
        "suite_sha256",
        "case_count",
        "verified_count",
        "false_accept_count",
        "regression_count",
        "token_cost",
        "wall_time_seconds",
    }
    if not isinstance(holdout, dict) or set(holdout) != holdout_keys:
        raise OfflineEvolutionError("invalid_evaluation", "sealed_holdout shape mismatch")
    _require_hex64(holdout.get("suite_sha256"), "sealed_holdout.suite_sha256", "invalid_evaluation")
    h_cases = _require_positive_int(
        holdout.get("case_count"), "sealed_holdout.case_count", "invalid_evaluation"
    )
    for key in ("verified_count", "false_accept_count", "regression_count"):
        value = holdout.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value > h_cases:
            raise OfflineEvolutionError("invalid_evaluation", f"sealed_holdout.{key} invalid")
    for key in ("token_cost", "wall_time_seconds"):
        value = holdout.get(key)
        if (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not math.isfinite(value)
            or value < 0
        ):
            raise OfflineEvolutionError("invalid_evaluation", f"sealed_holdout.{key} invalid")
    payload = dict(evaluation)
    payload["evaluation_sha256"] = _evaluation_hash(payload)
    return payload


def _validate_evaluation_record(
    evaluation: Any, *, code: str = "invalid_evaluation"
) -> dict[str, Any]:
    if not isinstance(evaluation, dict) or "evaluation_sha256" not in evaluation:
        raise OfflineEvolutionError(code, "evaluation must be a hashed evaluation record")
    if evaluation.get("schema_version") != EVALUATION_SCHEMA_VERSION:
        raise OfflineEvolutionError(code, "evaluation schema_version mismatch")
    if evaluation.get("evaluation_sha256") != _evaluation_hash(evaluation):
        raise OfflineEvolutionError("evaluation_hash_mismatch", "evaluation_sha256 mismatch")
    return evaluation


def promote_candidate(
    candidate: dict[str, Any],
    evaluation: dict[str, Any],
    baseline_evaluation: dict[str, Any],
    decision: dict[str, Any],
) -> dict[str, Any]:
    """Authorize human promotion or rejection using non-regression comparisons."""

    sealed = _validate_sealed_candidate(candidate)
    current = _validate_evaluation_record(evaluation)
    baseline = _validate_evaluation_record(baseline_evaluation, code="invalid_baseline")
    if (
        current["candidate_id"] != sealed["candidate_id"]
        or current["candidate_sha256"] != sealed["candidate_sha256"]
    ):
        raise OfflineEvolutionError("candidate_mismatch", "evaluation does not bind candidate")
    if baseline["candidate_id"] != "baseline":
        raise OfflineEvolutionError(
            "invalid_baseline", "baseline evaluation candidate_id must be baseline"
        )
    if sealed["kind"] == "baseline":
        raise OfflineEvolutionError(
            "baseline_cannot_be_promoted", "baseline is the rollback reference"
        )
    if not isinstance(decision, dict) or set(decision) != _DECISION_KEYS:
        raise OfflineEvolutionError("invalid_decision", "decision keys mismatch")
    if decision.get("schema_version") != DECISION_SCHEMA_VERSION:
        raise OfflineEvolutionError("invalid_decision", "schema_version mismatch")
    if decision.get("approver_type") != "human":
        raise OfflineEvolutionError(
            "human_approval_required", "promotion requires a human approver"
        )
    approver = _require_slug(decision.get("approver"), "approver", "invalid_decision")
    if approver.lower() in {"system", "model", "agent", "automation", "self"}:
        raise OfflineEvolutionError("human_approval_required", "system/model cannot approve")
    if decision.get("decision") not in ("approve", "reject"):
        raise OfflineEvolutionError("invalid_decision", "decision must be approve or reject")
    if not isinstance(decision.get("rationale"), str) or not decision["rationale"].strip():
        raise OfflineEvolutionError("invalid_decision", "rationale required")

    checks = {
        "same_regression_suite": current["regression"]["suite_sha256"]
        == baseline["regression"]["suite_sha256"],
        "same_regression_case_count": current["regression"]["case_count"]
        == baseline["regression"]["case_count"],
        "same_holdout_suite": current["sealed_holdout"]["suite_sha256"]
        == baseline["sealed_holdout"]["suite_sha256"],
        "same_holdout_case_count": current["sealed_holdout"]["case_count"]
        == baseline["sealed_holdout"]["case_count"],
    }
    if not all(checks.values()):
        raise OfflineEvolutionError("suite_mismatch", "candidate and baseline suites differ")
    non_regression = {
        "regression_failed_count": current["regression"]["failed_count"],
        "regression_suite_passed": current["regression"]["failed_count"] == 0,
        "verified_count": {
            "candidate": current["sealed_holdout"]["verified_count"],
            "baseline": baseline["sealed_holdout"]["verified_count"],
        },
        "verified_not_regressed": current["sealed_holdout"]["verified_count"]
        >= baseline["sealed_holdout"]["verified_count"],
        "false_accept_count": {
            "candidate": current["sealed_holdout"]["false_accept_count"],
            "baseline": baseline["sealed_holdout"]["false_accept_count"],
        },
        "false_accept_not_increased": current["sealed_holdout"]["false_accept_count"]
        <= baseline["sealed_holdout"]["false_accept_count"],
        "regression_count": {
            "candidate": current["sealed_holdout"]["regression_count"],
            "baseline": baseline["sealed_holdout"]["regression_count"],
        },
        "regression_not_increased": current["sealed_holdout"]["regression_count"]
        <= baseline["sealed_holdout"]["regression_count"],
    }

    approved = decision["decision"] == "approve"
    if approved:
        if not non_regression["regression_suite_passed"]:
            raise OfflineEvolutionError(
                "regression_suite_failed", "frozen regression suite has failures"
            )
        if not non_regression["verified_not_regressed"]:
            raise OfflineEvolutionError(
                "holdout_verified_regressed", "sealed holdout verified count dropped"
            )
        if not non_regression["false_accept_not_increased"]:
            raise OfflineEvolutionError(
                "false_accept_regressed", "sealed holdout false accepts increased"
            )
        if not non_regression["regression_not_increased"]:
            raise OfflineEvolutionError(
                "holdout_regressions_increased", "sealed holdout regressions increased"
            )

    rollback = (
        {
            "target_candidate_id": "baseline",
            "target_candidate_sha256": baseline["candidate_sha256"],
            "target_evaluation_sha256": baseline["evaluation_sha256"],
        }
        if approved
        else None
    )
    return {
        "schema_version": PROMOTION_SCHEMA_VERSION,
        "backend_id": EVOLUTION_ID,
        "candidate_id": sealed["candidate_id"],
        "candidate_kind": sealed["kind"],
        "candidate_sha256": sealed["candidate_sha256"],
        "evaluation_id": current["evaluation_id"],
        "evaluation_sha256": current["evaluation_sha256"],
        "baseline_evaluation_sha256": baseline["evaluation_sha256"],
        "promotion_status": "approved_for_human_apply" if approved else "rejected",
        "human_approval": {
            "approver_type": "human",
            "approver": approver,
            "decision": decision["decision"],
            "rationale": decision["rationale"],
        },
        "non_regression": non_regression,
        "checks": {
            "candidate_hash_valid": True,
            "evaluation_hash_valid": True,
            "baseline_evaluation_hash_valid": True,
            "same_suites": True,
            "human_approver_declared": True,
            "rollback_target_recorded": approved,
        },
        "rollback": rollback,
        "claims": {
            "applied_to_main": False,
            "self_deployed": False,
            "model_generated_code_executed": False,
            "human_approval_declared": True,
            "human_approval_independently_attested": False,
        },
        "limitations": [
            "Offline promotion-authorization record only: no branch, main, verifier, oracle, "
            "contract, CI gate or approval-policy mutation is performed or authorized here.",
            "Human approval and approver identity are declared fields, not independently attested; "
            "actual application and rollback require the human/CI process and the recorded "
            "rollback target.",
            "No model is called and no model-generated code is a candidate surface or executed; "
            "candidate content is represented by hash/length only.",
            "Non-regression compares declared evaluation metrics on identical suites; it does not "
            "prove general capability, causality or future sealed-holdout performance.",
        ],
    }
