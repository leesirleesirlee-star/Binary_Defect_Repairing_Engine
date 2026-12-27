"""Runner-2 recovery authorization revalidation gate + TOCTOU protocol (module:jobs).

NO durable outbox. NO DB atomicity over external Apply. Persisted APPROVED is
historical evidence only, never current authorization. On recovery before Apply
the gate ALWAYS revalidates the approval record with the approval source and
fails closed/quarantines on revoked/expired/superseded/binding-mismatch/unknown/
source-unavailable. TOCTOU: a pre-apply recheck reduces but cannot eliminate the
window between check and external Apply; the ApplyPort must own an atomic
check-and-apply (or the caller must use a content-bound idempotent key), and a
revocation observed after external apply has started cannot be claimed to have
been prevented or rolled back. No exactly-once claim.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, Protocol

APPROVAL_RECHECK_REQUIRED = "APPROVAL_RECHECK_REQUIRED"
APPROVAL_VALID = "APPROVAL_VALID"
APPROVAL_REVOKED = "APPROVAL_REVOKED"
APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
APPROVAL_SUPERSEDED = "APPROVAL_SUPERSEDED"
APPROVAL_BINDING_MISMATCH = "APPROVAL_BINDING_MISMATCH"
APPROVAL_SOURCE_UNAVAILABLE = "APPROVAL_SOURCE_UNAVAILABLE"
APPROVAL_UNKNOWN = "APPROVAL_UNKNOWN"

AUTH_STATES = (
    APPROVAL_RECHECK_REQUIRED,
    APPROVAL_VALID,
    APPROVAL_REVOKED,
    APPROVAL_EXPIRED,
    APPROVAL_SUPERSEDED,
    APPROVAL_BINDING_MISMATCH,
    APPROVAL_SOURCE_UNAVAILABLE,
    APPROVAL_UNKNOWN,
)
FAIL_CLOSED_STATES = frozenset(s for s in AUTH_STATES if s != APPROVAL_VALID)
DECISION_STATES = tuple(s for s in AUTH_STATES if s != APPROVAL_RECHECK_REQUIRED)
AUTH_TRANSITIONS = {
    APPROVAL_RECHECK_REQUIRED: frozenset(DECISION_STATES),
    **{s: frozenset({APPROVAL_RECHECK_REQUIRED}) for s in DECISION_STATES},
}
RECOVERY_RECHECK_STAGES = ("approved", "apply_intent_recorded")
VALID_APPROVAL_STATUSES = frozenset({"active", "approved"})
TOCTOU_PROTOCOL = {
    "pre_apply_recheck": (
        "always revalidate current approval immediately before Apply; "
        "persisted APPROVED/approval snapshot is historical only"
    ),
    "atomic_boundary": (
        "ApplyPort should expose atomic check_and_apply (approval re-read + apply "
        "under one authority lock) OR callers must use a content-bound idempotent "
        "key/idempotent ApplyPort"
    ),
    "revocation_after_apply_started": (
        "cannot be prevented or undone by this gate after external Apply starts; "
        "surface post-apply observed state, never claim prevention/rollback"
    ),
    "exactly_once": "not claimed; no durable outbox; no DB atomicity across external Apply",
}
REQUIRED_INTENT_FIELDS = (
    "job_id",
    "request_fingerprint",
    "approval_record_sha256",
    "binary_sha256",
    "contract_sha256",
    "defect_class",
    "policy_revision",
)


class ApplyPortLike(Protocol):
    def apply(self, intent: Mapping[str, Any], idempotency_key: str) -> dict[str, Any]: ...


class ApprovalSourceUnavailable(RuntimeError):
    pass


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def approval_record_sha256(record: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        _canonical_json(
            {k: v for k, v in record.items() if k not in ("record_sha256", "signature")}
        )
    ).hexdigest()


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        text = value.replace("Z", "+00:00") if value.endswith("Z") else value
        dt = datetime.fromisoformat(text)
    except Exception:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _now_dt(now: Any) -> datetime:
    if isinstance(now, datetime):
        return now.astimezone(UTC) if now.tzinfo else now.replace(tzinfo=UTC)
    dt = _parse_ts(now)
    if dt is None:
        raise ValueError("now must be ISO-8601 string or datetime")
    return dt


def _binding_value(doc: Mapping[str, Any], name: str) -> Any:
    if name in doc:
        return doc.get(name)
    for container in ("binding", "target", "scope"):
        sub = doc.get(container)
        if isinstance(sub, Mapping) and name in sub:
            return sub.get(name)
    return None


def _empty_decision(reason: str, *, record_sha: str | None = None) -> dict[str, Any]:
    return {
        "authorization_state": APPROVAL_RECHECK_REQUIRED,
        "allowed": False,
        "apply_allowed": False,
        "fail_closed": True,
        "quarantine": True,
        "reasons": [reason],
        "approval_record_sha256": record_sha,
        "approval_record": None,
        "persisted_approval_is_historical_only": True,
        "toctou_protocol": TOCTOU_PROTOCOL,
    }


def _finish(
    state: str,
    reasons: list[str],
    record_sha: str | None,
    apply_pending: bool,
    *,
    approval_record: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    valid = state == APPROVAL_VALID
    return {
        "authorization_state": state,
        "allowed": valid,
        "apply_allowed": bool(valid and apply_pending),
        "fail_closed": not valid,
        "quarantine": not valid,
        "reasons": reasons,
        "approval_record_sha256": record_sha,
        "approval_record": dict(approval_record) if isinstance(approval_record, Mapping) else None,
        "persisted_approval_is_historical_only": True,
        "toctou_protocol": TOCTOU_PROTOCOL,
    }


RECOVERY_AUDIT_FIELDS = (
    "job_id",
    "approval_binding",
    "approval_record",
    "approval_record_sha256",
    "authorization_state",
    "recheck_at",
    "apply_idempotency_key",
    "apply_result",
)

_AUDIT_BINDING_FIELDS = (
    "job_id",
    "request_fingerprint",
    "approval_id",
    "binary_sha256",
    "contract_sha256",
    "defect_class",
    "policy_revision",
)


def _audit_binding(intent: Mapping[str, Any], record: Any) -> dict[str, Any]:
    binding = {name: _binding_value(intent, name) for name in _AUDIT_BINDING_FIELDS}
    if isinstance(record, Mapping):
        for name in ("binding_sha256", "approval_binding_sha256", "approval_version"):
            if record.get(name) is not None:
                binding[name] = record.get(name)
    return binding


def build_recovery_audit(
    state: Mapping[str, Any],
    decision: Mapping[str, Any],
    *,
    now: Any,
    apply_key: str | None = None,
    apply_result: Any = None,
) -> dict[str, Any]:
    """Bind the eight required recovery-audit fields for one authorization/apply step."""
    if not isinstance(state, Mapping) or not isinstance(decision, Mapping):
        raise ValueError("state and decision must be mappings")
    intent = state.get("approval_intent") or state.get("recovery_intent") or {}
    if not isinstance(intent, Mapping):
        intent = {}
    record = decision.get("approval_record")
    key = apply_key if apply_key is not None else state.get("apply_idempotency_key")
    audit: dict[str, Any] = {
        "job_id": state.get("job_id"),
        "approval_binding": _audit_binding(intent, record),
        "approval_record": dict(record) if isinstance(record, Mapping) else None,
        "approval_record_sha256": decision.get("approval_record_sha256"),
        "authorization_state": decision.get("authorization_state"),
        "recheck_at": _now_dt(now).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "apply_idempotency_key": key,
        "apply_result": dict(apply_result) if isinstance(apply_result, Mapping) else apply_result,
    }
    return {name: audit[name] for name in RECOVERY_AUDIT_FIELDS}


def recheck_recovery_authorization(
    *,
    state: Mapping[str, Any],
    approval_provider: Callable[[Mapping[str, Any]], Any] | None,
    now: Any,
    expected_intent: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Always revalidate approval before recovery Apply; fail closed/quarantine."""
    if not isinstance(state, Mapping):
        return _finish(APPROVAL_UNKNOWN, ["state_not_mapping"], None, False)
    stage = state.get("stage")
    apply_pending = stage in RECOVERY_RECHECK_STAGES and state.get("applied_record") is None
    intent = dict(
        expected_intent
        if expected_intent is not None
        else (state.get("approval_intent") or state.get("recovery_intent") or {})
    )
    if not isinstance(intent, Mapping) or not intent:
        return _finish(APPROVAL_UNKNOWN, ["missing_persisted_approval_intent"], None, apply_pending)
    missing = [
        name for name in REQUIRED_INTENT_FIELDS if _binding_value(intent, name) in (None, "")
    ]
    if missing:
        return _finish(
            APPROVAL_UNKNOWN, ["intent_missing_" + ",".join(missing)], None, apply_pending
        )
    if intent.get("job_id") != state.get("job_id") or intent.get(
        "request_fingerprint"
    ) != state.get("request_fingerprint"):
        return _finish(
            APPROVAL_BINDING_MISMATCH,
            ["intent_job_or_request_not_current_state"],
            None,
            apply_pending,
        )
    query = {
        "job_id": state.get("job_id"),
        "request_fingerprint": state.get("request_fingerprint"),
        "approval_id": intent.get("approval_id") or state.get("approval_id"),
        "policy_revision": _binding_value(intent, "policy_revision"),
        "target": {
            k: _binding_value(intent, k)
            for k in ("binary_sha256", "contract_sha256", "defect_class")
        },
    }
    if approval_provider is None:
        return _finish(APPROVAL_SOURCE_UNAVAILABLE, ["no_approval_provider"], None, apply_pending)
    try:
        record = approval_provider(dict(query))
    except Exception as exc:
        return _finish(
            APPROVAL_SOURCE_UNAVAILABLE,
            ["approval_source_exception:" + type(exc).__name__],
            None,
            apply_pending,
        )
    if record is None or not isinstance(record, Mapping):
        return _finish(
            APPROVAL_UNKNOWN, ["approval_record_missing_or_not_object"], None, apply_pending
        )
    record_sha = approval_record_sha256(record)
    status = str(record.get("status", record.get("approval_status", "")) or "").strip().lower()
    if record.get("revoked") is True or status == "revoked":
        return _finish(
            APPROVAL_REVOKED,
            ["approval_revoked"],
            record_sha,
            apply_pending,
            approval_record=record,
        )
    if record.get("superseded") is True or status == "superseded":
        return _finish(
            APPROVAL_SUPERSEDED,
            ["approval_superseded"],
            record_sha,
            apply_pending,
            approval_record=record,
        )
    if record.get("expired") is True or status == "expired":
        return _finish(
            APPROVAL_EXPIRED,
            ["approval_expired"],
            record_sha,
            apply_pending,
            approval_record=record,
        )
    if record.get("valid") is False or status not in VALID_APPROVAL_STATUSES:
        return _finish(
            APPROVAL_UNKNOWN,
            ["approval_status_unknown_or_invalid:" + (status or "<missing>")],
            record_sha,
            apply_pending,
            approval_record=record,
        )
    now_dt = _now_dt(now)
    expires = _parse_ts(record.get("expires_at"))
    if expires is None:
        return _finish(
            APPROVAL_UNKNOWN,
            ["expires_at_missing_or_invalid"],
            record_sha,
            apply_pending,
            approval_record=record,
        )
    if now_dt >= expires:
        return _finish(
            APPROVAL_EXPIRED,
            ["approval_expired_at_now"],
            record_sha,
            apply_pending,
            approval_record=record,
        )
    if record.get("record_sha256") is not None and record.get("record_sha256") != record_sha:
        return _finish(
            APPROVAL_BINDING_MISMATCH,
            ["approval_record_self_hash_mismatch"],
            record_sha,
            apply_pending,
            approval_record=record,
        )
    if record_sha != intent.get("approval_record_sha256"):
        return _finish(
            APPROVAL_BINDING_MISMATCH,
            ["approval_record_sha256_vs_persisted_intent_mismatch"],
            record_sha,
            apply_pending,
            approval_record=record,
        )
    for name in (
        "job_id",
        "request_fingerprint",
        "binary_sha256",
        "contract_sha256",
        "defect_class",
        "policy_revision",
    ):
        rec_val = _binding_value(record, name)
        exp_val = _binding_value(intent, name)
        if rec_val != exp_val:
            return _finish(
                APPROVAL_BINDING_MISMATCH,
                ["binding_mismatch:" + name],
                record_sha,
                apply_pending,
                approval_record=record,
            )
    return _finish(
        APPROVAL_VALID,
        ["approval_current_and_binding_matches"],
        record_sha,
        apply_pending,
        approval_record=record,
    )


def apply_with_recovery_gate(
    *,
    state: Mapping[str, Any],
    approval_provider: Callable[[Mapping[str, Any]], Any] | None,
    now: Any,
    apply_port: Any,
    expected_intent: Mapping[str, Any] | None = None,
    post_apply_observe: bool = True,
) -> dict[str, Any]:
    """Pre-apply recheck, then invoke ApplyPort (atomic check_and_apply preferred)."""
    decision = recheck_recovery_authorization(
        state=state, approval_provider=approval_provider, now=now, expected_intent=expected_intent
    )
    out = {
        "pre_apply_decision": decision,
        "apply_invoked": False,
        "apply_result": None,
        "atomic_check_and_apply": False,
        "post_apply_authorization_state": None,
        "toctou_note": TOCTOU_PROTOCOL["revocation_after_apply_started"],
    }
    if not decision["apply_allowed"]:
        return out
    intent = dict(
        expected_intent
        if expected_intent is not None
        else (state.get("approval_intent") or state.get("recovery_intent") or {})
    )
    apply_intent = dict(state.get("apply_intent") or {"action": "apply"})
    key = state.get("apply_idempotency_key") or ""
    atomic = getattr(apply_port, "check_and_apply", None)
    try:
        if callable(atomic):
            out["atomic_check_and_apply"] = True
            result = atomic(
                apply_intent=apply_intent,
                idempotency_key=key,
                approval_provider=approval_provider,
                expected_intent=intent,
                now=now,
            )
        else:
            result = apply_port.apply(apply_intent, key)
    except Exception as exc:
        out["apply_error"] = type(exc).__name__ + ":" + str(exc)[:160]
        out["apply_invoked"] = False
        return out
    if not isinstance(result, Mapping):
        raise ValueError("ApplyPort must return an object")
    out["apply_invoked"] = True
    out["apply_result"] = dict(result)
    if post_apply_observe:
        try:
            post = recheck_recovery_authorization(
                state=state,
                approval_provider=approval_provider,
                now=now,
                expected_intent=expected_intent,
            )
            out["post_apply_authorization_state"] = post["authorization_state"]
        except Exception:
            out["post_apply_authorization_state"] = APPROVAL_SOURCE_UNAVAILABLE
    return out


def state_machine() -> dict[str, Any]:
    return {
        "kind": "RunnerRecoveryAuthorizationStateMachineV1",
        "states": list(AUTH_STATES),
        "initial_state": APPROVAL_RECHECK_REQUIRED,
        "transitions": {k: sorted(v) for k, v in AUTH_TRANSITIONS.items()},
        "fail_closed_states": sorted(FAIL_CLOSED_STATES),
        "apply_allowed_only_in": [APPROVAL_VALID],
        "recovery_recheck_stages": list(RECOVERY_RECHECK_STAGES),
        "persisted_approved_is_historical_only": True,
        "recheck_on_every_recovery": True,
        "toctou_protocol": TOCTOU_PROTOCOL,
    }
