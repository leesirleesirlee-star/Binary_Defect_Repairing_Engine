"""P2-1 rollback authorization record for S4 offline strategy evolution.

Complements the offline promotion record by binding a human-authorized rollback
from a promoted non-baseline candidate to the frozen baseline: candidate/config/
promotion hashes, baseline candidate/evaluation hashes, reason and human
approver. It never applies the rollback, restores files, deploys or claims
service availability; execution remains a human/CI action.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

AUTH_SCHEMA_VERSION = "RollbackAuthorizationV1"
RECORD_SCHEMA_VERSION = "RollbackAuthorizationRecordV1"
ROLLBACK_ID = "s4-rollback-authorization@1"
_KEYS = {
    "schema_version",
    "rollback_id",
    "from_candidate",
    "to_baseline",
    "reason",
    "approval",
    "requested_at",
}
_FROM_KEYS = {
    "candidate_id",
    "candidate_sha256",
    "config_sha256",
    "promotion_record_sha256",
}
_TO_KEYS = {"candidate_id", "candidate_sha256", "evaluation_sha256"}
_APPROVAL_KEYS = {"approver_type", "approver"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_APPROVERS = {"system", "model", "agent", "automation", "self"}


class RollbackAuthorizationError(ValueError):
    """Rollback authorization refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _auth_hash(payload: dict[str, Any]) -> str:
    body = dict(payload)
    body.pop("authorization_sha256", None)
    return _sha256((AUTH_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(body).encode("utf-8"))


def _slug(value: Any, field: str, code: str = "invalid_authorization") -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise RollbackAuthorizationError(code, f"{field} invalid")
    return value


def _hex64(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise RollbackAuthorizationError(code, f"{field} must be 64 lowercase hex")
    return value


def _approval(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != _APPROVAL_KEYS:
        raise RollbackAuthorizationError("invalid_approval", "approval shape mismatch")
    if value.get("approver_type") != "human":
        raise RollbackAuthorizationError("human_approval_required", "approver must be human")
    approver = _slug(value.get("approver"), "approval.approver", "invalid_approval")
    if approver.lower() in _FORBIDDEN_APPROVERS:
        raise RollbackAuthorizationError("human_approval_required", "system/model cannot approve")
    return {"approver_type": "human", "approver": approver}


def _validate_descriptor(auth: Any) -> dict[str, Any]:
    if not isinstance(auth, dict) or set(auth) != _KEYS:
        raise RollbackAuthorizationError("invalid_authorization", "authorization keys mismatch")
    if auth.get("schema_version") != AUTH_SCHEMA_VERSION:
        raise RollbackAuthorizationError("invalid_authorization", "schema_version mismatch")
    rollback_id = _slug(auth.get("rollback_id"), "rollback_id")
    from_candidate = auth.get("from_candidate")
    if not isinstance(from_candidate, dict) or set(from_candidate) != _FROM_KEYS:
        raise RollbackAuthorizationError("invalid_from_candidate", "from_candidate shape mismatch")
    candidate_id = _slug(
        from_candidate.get("candidate_id"), "from_candidate.candidate_id", "invalid_from_candidate"
    )
    if candidate_id == "baseline":
        raise RollbackAuthorizationError("invalid_from_candidate", "cannot roll back from baseline")
    for key in ("candidate_sha256", "config_sha256", "promotion_record_sha256"):
        _hex64(from_candidate.get(key), f"from_candidate.{key}", "invalid_from_candidate")
    to_baseline = auth.get("to_baseline")
    if not isinstance(to_baseline, dict) or set(to_baseline) != _TO_KEYS:
        raise RollbackAuthorizationError("invalid_baseline_target", "to_baseline shape mismatch")
    if to_baseline.get("candidate_id") != "baseline":
        raise RollbackAuthorizationError("invalid_baseline_target", "target must be baseline")
    for key in ("candidate_sha256", "evaluation_sha256"):
        _hex64(to_baseline.get(key), f"to_baseline.{key}", "invalid_baseline_target")
    if from_candidate["candidate_sha256"] == to_baseline["candidate_sha256"]:
        raise RollbackAuthorizationError("same_candidate", "candidate and baseline hashes equal")
    reason = auth.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise RollbackAuthorizationError("invalid_reason", "reason required")
    requested_at = auth.get("requested_at")
    if not isinstance(requested_at, str) or not requested_at.strip():
        raise RollbackAuthorizationError("invalid_requested_at", "requested_at required")
    approval = _approval(auth.get("approval"))
    return {
        "schema_version": AUTH_SCHEMA_VERSION,
        "rollback_id": rollback_id,
        "from_candidate": {
            "candidate_id": candidate_id,
            "candidate_sha256": from_candidate["candidate_sha256"],
            "config_sha256": from_candidate["config_sha256"],
            "promotion_record_sha256": from_candidate["promotion_record_sha256"],
        },
        "to_baseline": {
            "candidate_id": "baseline",
            "candidate_sha256": to_baseline["candidate_sha256"],
            "evaluation_sha256": to_baseline["evaluation_sha256"],
        },
        "reason": reason,
        "approval": approval,
        "requested_at": requested_at,
    }


def seal_rollback_authorization(auth: Any) -> dict[str, Any]:
    clean = _validate_descriptor(auth)
    clean["authorization_sha256"] = _auth_hash(clean)
    return clean


def validate_rollback_authorization(auth: Any) -> dict[str, Any]:
    if not isinstance(auth, dict) or set(auth) != (_KEYS | {"authorization_sha256"}):
        raise RollbackAuthorizationError("invalid_authorization", "sealed auth keys mismatch")
    if auth.get("authorization_sha256") != _auth_hash(auth):
        raise RollbackAuthorizationError(
            "authorization_hash_mismatch", "authorization_sha256 mismatch"
        )
    clean = _validate_descriptor({key: auth[key] for key in _KEYS})
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "backend_id": ROLLBACK_ID,
        "rollback_id": clean["rollback_id"],
        "authorization_sha256": auth["authorization_sha256"],
        "from_candidate": clean["from_candidate"],
        "to_baseline": clean["to_baseline"],
        "reason": clean["reason"],
        "requested_at": clean["requested_at"],
        "approval": clean["approval"],
        "checks": {
            "authorization_hash_matches": True,
            "from_candidate_non_baseline_and_hashes_valid": True,
            "target_is_baseline_with_candidate_and_evaluation_hashes": True,
            "human_approver_declared": True,
            "reason_and_time_present": True,
        },
        "claims": {
            "rollback_applied": False,
            "autonomous_rollback": False,
            "service_availability_claimed": False,
            "human_authorization_declared": True,
            "human_authorization_independently_attested": False,
            "baseline_restoration_verified": False,
        },
        "limitations": [
            "Authorization record only: no branch/main mutation, file restoration, rollback "
            "application, deployment or availability check is performed here.",
            "Candidate/config/promotion/baseline hashes and the human approver are declared "
            "fields, not independently attested against artefacts or identity records.",
            "Actual rollback execution and post-rollback verification remain a human/CI action; "
            "this record does not claim baseline restoration, availability or commercial "
            "readiness.",
            "No fixture/source paths are embedded.",
        ],
    }
