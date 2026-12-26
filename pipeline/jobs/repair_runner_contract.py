"""M2-03A Jobs Runner contract (RunnerStateV1 / RunnerJobStateV1).

Pure, stdlib-only contract for the Jobs-side RepairJob runner. It defines the
strict stage machine, approval/evidence guards, crash/restart idempotency,
redaction rules, and plain-JSON Protocol ports. It performs no I/O, makes no
external calls, imports no other repository modules, and never executes a
repair/apply/guest/verifier operation itself. Default disabled: only states
created with enabled=True can advance when a caller invokes this contract.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol, TypedDict, runtime_checkable

RUNNER_JOB_STATE_KIND = "RunnerJobStateV1"
RUNNER_JOB_STATE_SCHEMA_VERSION = 1
RUNNER_TRANSITION_POLICY_KIND = "RunnerTransitionPolicyV1"
RUNNER_ENABLED_DEFAULT = False

STAGES: tuple[str, ...] = (
    "admitted",
    "preflight",
    "proposed",
    "critiqued",
    "merged",
    "gated",
    "approval_required",
    "approved",
    "apply_intent_recorded",
    "applied",
    "guest_evidence_recorded",
    "verifier_verified",
    "participation_recorded",
    "completed",
)
SPECIAL_STATES: tuple[str, ...] = ("blocked", "failed", "revoked")
ALL_STATES: tuple[str, ...] = STAGES + SPECIAL_STATES
TERMINAL_STATES: frozenset[str] = frozenset({"completed", "failed", "revoked"})
STAGE_INDEX: dict[str, int] = {stage: index for index, stage in enumerate(STAGES)}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_JOB_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_MAX_STR = 4096


class RunnerStateV1(StrEnum):
    """RunnerStateV1 stages (values are the canonical JSON stage strings)."""

    ADMITTED = "admitted"
    PREFLIGHT = "preflight"
    PROPOSED = "proposed"
    CRITIQUED = "critiqued"
    MERGED = "merged"
    GATED = "gated"
    APPROVAL_REQUIRED = "approval_required"
    APPROVED = "approved"
    APPLY_INTENT_RECORDED = "apply_intent_recorded"
    APPLIED = "applied"
    GUEST_EVIDENCE_RECORDED = "guest_evidence_recorded"
    VERIFIER_VERIFIED = "verifier_verified"
    PARTICIPATION_RECORDED = "participation_recorded"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    FAILED = "failed"
    REVOKED = "revoked"


class RunnerContractError(ValueError):
    """Fail-closed runner contract error with a stable machine code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class RunnerJobStateV1(TypedDict, total=False):
    """Plain-JSON RunnerJobStateV1 document."""

    kind: str
    schema_version: int
    job_id: str
    request_fingerprint: str
    stage: str
    artifact_digests: dict[str, str]
    approval_binding: dict[str, Any]
    verifier_ref: str
    participation_id: str
    failure_class: str | None
    retry_count: int
    enabled: bool
    gate_passed: bool
    apply_intent: dict[str, Any]
    apply_idempotency_key: str
    applied_record: dict[str, Any]
    guest_evidence: dict[str, Any]
    verifier_verified: bool
    participation_recorded: bool
    blocked_from: str | None
    blocked_reason: str | None
    revoked_reason: str | None
    failure_history: list[dict[str, Any]]
    attempt: int


_ALLOWED_STATE_KEYS = frozenset(RunnerJobStateV1.__annotations__)
_REQUIRED_STATE_KEYS = frozenset(
    {"kind", "schema_version", "job_id", "request_fingerprint", "stage"}
)
_STATE_DEFAULTS: dict[str, Any] = {
    "artifact_digests": {},
    "approval_binding": None,
    "verifier_ref": None,
    "participation_id": None,
    "failure_class": None,
    "retry_count": 0,
    "enabled": RUNNER_ENABLED_DEFAULT,
    "gate_passed": False,
    "apply_intent": None,
    "apply_idempotency_key": None,
    "applied_record": None,
    "guest_evidence": None,
    "verifier_verified": False,
    "participation_recorded": False,
    "blocked_from": None,
    "blocked_reason": None,
    "revoked_reason": None,
    "failure_history": [],
    "attempt": 1,
}
_EXPECTED_STATE_FIELDS: dict[str, type | tuple[type, ...]] = {
    "kind": str,
    "schema_version": int,
    "job_id": str,
    "request_fingerprint": str,
    "stage": str,
    "artifact_digests": dict,
    "approval_binding": (dict, type(None)),
    "verifier_ref": (str, type(None)),
    "participation_id": (str, type(None)),
    "failure_class": (str, type(None)),
    "retry_count": int,
    "enabled": bool,
    "gate_passed": bool,
    "apply_intent": (dict, type(None)),
    "apply_idempotency_key": (str, type(None)),
    "applied_record": (dict, type(None)),
    "guest_evidence": (dict, type(None)),
    "verifier_verified": bool,
    "participation_recorded": bool,
    "blocked_from": (str, type(None)),
    "blocked_reason": (str, type(None)),
    "revoked_reason": (str, type(None)),
    "failure_history": list,
    "attempt": int,
}
_SENSITIVE_KEY_TOKENS = (
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "authorization",
    "cookie",
    "sealed",
    "hidden",
    "truth",
    "oracle",
    "golden",
    "answer",
    "holdout",
    "expected",
)
_SECRET_VALUE_PATTERNS = (
    "-----begin ",
    "bearer ",
    "ghp_",
    "github_pat_",
    "sk-",
    "api_key=",
    "apikey=",
    "password=",
    "secret=",
    "token=",
)
_GATE_ONLY_AUTHORITIES = frozenset(
    {"gate_decision_record_not_critic", "gate_only", "gate_decision_record"}
)
_BAD_APPROVAL_STATUSES = frozenset(
    {"expired", "revoked", "superseded", "rejected", "invalid", "pending"}
)
_APPROVAL_ACTIVE_STATUSES = frozenset({"active", "approved", "valid", "verified"})
_ALLOWED_EVENT_KEYS = frozenset(
    {
        "event",
        "next",
        "to",
        "stage",
        "target",
        "resume_stage",
        "blocked_from",
        "reason",
        "failure_class",
        "gate_passed",
        "gate",
        "critic",
        "critic_record",
        "critic_approved",
        "approval",
        "approval_verified",
        "approval_binding",
        "expired",
        "approval_expired",
        "revoked",
        "approval_revoked",
        "superseded",
        "approval_superseded",
        "approval_status",
        "now",
        "guest_evidence",
        "guest_evidence_sha256",
        "guest_evidence_recorded",
        "applied",
        "applied_record",
        "verified",
        "caller_verified",
        "verifier_verified",
        "verifier_evidence",
        "verifier_record",
        "verifier_ref",
        "participation",
        "participation_id",
        "participation_recorded",
        "apply_intent",
        "idempotency_key",
        "rollback",
        "reset",
        "reapply",
        "restart",
        "retry_authorized",
        "clear_failure",
        "apply",
        "port_result",
    }
)


# ---------------------------------------------------------------------------
# Small canonical/redaction helpers
# ---------------------------------------------------------------------------


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise RunnerContractError("invalid_json", str(exc)) from exc


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _require_hex64(value: Any, name: str) -> str:
    if not _is_hex64(value):
        raise RunnerContractError("invalid_field", f"{name} must be 64 lowercase hex")
    return value


def _require_nonempty_str(value: Any, name: str, *, max_len: int = _MAX_STR) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RunnerContractError("invalid_field", f"{name} must be a non-empty string")
    if len(value) > max_len:
        raise RunnerContractError("invalid_field", f"{name} exceeds max length")
    return value


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", key.casefold()).strip("_")


def _sensitive_key_hit(key: str) -> str | None:
    normalized = _norm_key(key)
    for token in _SENSITIVE_KEY_TOKENS:
        if token in normalized:
            return token
    return None


def _secret_value_hit(value: str) -> bool:
    lowered = value.casefold()
    return any(pattern in lowered for pattern in _SECRET_VALUE_PATTERNS)


def _assert_no_secrets_or_sealed(value: Any, path: str = "state") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise RunnerContractError("invalid_state", f"{path} has a non-string key")
            normalized = _norm_key(key)
            if normalized in ("hidden_truth_included", "sealed_visible"):
                if child is not False:
                    raise RunnerContractError(
                        "secret_or_sealed_forbidden", f"{path}.{key} must be false"
                    )
                continue
            hit = _sensitive_key_hit(key)
            if hit:
                raise RunnerContractError(
                    "secret_or_sealed_forbidden", f"{path}.{key} forbidden token {hit}"
                )
            _assert_no_secrets_or_sealed(child, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _assert_no_secrets_or_sealed(child, f"{path}[{index}]")
    elif isinstance(value, str):
        if _secret_value_hit(value):
            raise RunnerContractError(
                "secret_or_sealed_forbidden", f"{path} contains a secret-like value"
            )
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise RunnerContractError(
            "invalid_state", f"{path} contains non-JSON value type {type(value).__name__}"
        )


def redact_runner_state(state: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deep-copied state safe for logs (sensitive fields redacted)."""

    def _redact(value: Any) -> Any:
        if isinstance(value, Mapping):
            out: dict[str, Any] = {}
            for key, child in value.items():
                key_text = str(key)
                if _sensitive_key_hit(key_text):
                    out[key_text] = "<redacted>"
                else:
                    out[key_text] = _redact(child)
            return out
        if isinstance(value, list):
            return [_redact(item) for item in value]
        if isinstance(value, str) and _secret_value_hit(value):
            return "<redacted>"
        return copy.deepcopy(value)

    return _redact(dict(state))


def runner_enabled(config: Mapping[str, Any] | None = None) -> bool:
    """Default-disabled runner gate; only explicit enabled=True enables it."""

    if not isinstance(config, Mapping):
        return RUNNER_ENABLED_DEFAULT
    return config.get("enabled") is True


# ---------------------------------------------------------------------------
# RunnerJobStateV1 schema
# ---------------------------------------------------------------------------


def new_runner_job_state(
    job_id: str,
    request_fingerprint: str,
    *,
    artifact_digests: Mapping[str, str] | None = None,
    enabled: bool = RUNNER_ENABLED_DEFAULT,
    retry_count: int = 0,
) -> dict[str, Any]:
    """Create a schema-valid RunnerJobStateV1 in the admitted stage."""

    state: dict[str, Any] = dict(_STATE_DEFAULTS)
    state.update(
        {
            "kind": RUNNER_JOB_STATE_KIND,
            "schema_version": RUNNER_JOB_STATE_SCHEMA_VERSION,
            "job_id": job_id,
            "request_fingerprint": request_fingerprint,
            "stage": "admitted",
            "artifact_digests": dict(artifact_digests or {}),
            "enabled": enabled,
            "retry_count": retry_count,
        }
    )
    state["failure_history"] = []
    return validate_runner_job_state(state)


def _stage_value(value: Any, name: str = "stage") -> str:
    if isinstance(value, RunnerStateV1):
        return value.value
    if isinstance(value, str) and value in ALL_STATES:
        return value
    raise RunnerContractError("unknown_state", f"{name} is not a RunnerStateV1 stage")


def _validate_stage_field(state: dict[str, Any]) -> str:
    if state["kind"] != RUNNER_JOB_STATE_KIND:
        raise RunnerContractError("invalid_schema", "state kind must be RunnerJobStateV1")
    if type(state["schema_version"]) is not int or state["schema_version"] != 1:
        raise RunnerContractError("unsupported_schema_version", "schema_version must be 1")
    if not isinstance(state["job_id"], str) or not _JOB_ID.fullmatch(state["job_id"]):
        raise RunnerContractError("invalid_field", "job_id is invalid")
    _require_hex64(state["request_fingerprint"], "request_fingerprint")
    stage = _stage_value(state["stage"])
    if stage != state["stage"]:
        raise RunnerContractError("invalid_state", "stage must be a string value")
    return stage


def validate_runner_job_state(state: Any) -> dict[str, Any]:
    """Validate and normalize RunnerJobStateV1; reject secrets/sealed data."""

    if not isinstance(state, dict):
        raise RunnerContractError("invalid_state", "runner state must be an object")
    _assert_no_secrets_or_sealed(state)
    unknown = sorted(set(state) - _ALLOWED_STATE_KEYS)
    if unknown:
        raise RunnerContractError("invalid_state", f"unknown state fields: {unknown}")
    missing = sorted(_REQUIRED_STATE_KEYS - set(state))
    if missing:
        raise RunnerContractError("invalid_state", f"missing state fields: {missing}")
    normalized = copy.deepcopy(state)
    for key, default in _STATE_DEFAULTS.items():
        if key not in normalized:
            normalized[key] = copy.deepcopy(default)
    for key, expected in _EXPECTED_STATE_FIELDS.items():
        value = normalized[key]
        if expected is int and (isinstance(value, bool) or not isinstance(value, int)):
            raise RunnerContractError("invalid_field", f"{key} must be an integer")
        if expected is bool and not isinstance(value, bool):
            raise RunnerContractError("invalid_field", f"{key} must be a boolean")
        if expected is not int and expected is not bool and not isinstance(value, expected):
            raise RunnerContractError("invalid_field", f"{key} has invalid type")
    stage = _validate_stage_field(normalized)
    if normalized["retry_count"] < 0:
        raise RunnerContractError("invalid_field", "retry_count must be >= 0")
    if normalized["attempt"] < 1:
        raise RunnerContractError("invalid_field", "attempt must be >= 1")
    if not isinstance(normalized["artifact_digests"], dict):
        raise RunnerContractError("invalid_field", "artifact_digests must be an object")
    for name, digest in normalized["artifact_digests"].items():
        if not isinstance(name, str) or not name:
            raise RunnerContractError("invalid_field", "artifact digest name invalid")
        _require_hex64(digest, f"artifact_digests.{name}")
    if normalized["approval_binding"] is not None and not isinstance(
        normalized["approval_binding"], dict
    ):
        raise RunnerContractError("invalid_field", "approval_binding must be an object")
    if normalized["apply_idempotency_key"] is not None:
        _require_hex64(normalized["apply_idempotency_key"], "apply_idempotency_key")
    if normalized["verifier_ref"] is not None:
        _require_nonempty_str(normalized["verifier_ref"], "verifier_ref")
    if normalized["participation_id"] is not None:
        _require_nonempty_str(normalized["participation_id"], "participation_id")
    if normalized["failure_class"] is not None:
        _require_nonempty_str(normalized["failure_class"], "failure_class")
    for history in normalized["failure_history"]:
        if not isinstance(history, dict):
            raise RunnerContractError("invalid_field", "failure_history entries must be objects")
    if normalized["blocked_from"] is not None:
        normalized["blocked_from"] = _stage_value(normalized["blocked_from"], "blocked_from")
    if normalized["stage"] != stage:
        normalized["stage"] = stage
    return normalized


# ---------------------------------------------------------------------------
# Transition guards
# ---------------------------------------------------------------------------


def _gate_only_critic(value: Any) -> bool:
    if not isinstance(value, Mapping):
        return False
    authority = value.get("authority")
    if isinstance(authority, str) and authority.casefold() in _GATE_ONLY_AUTHORITIES:
        return True
    mode = value.get("mode")
    if isinstance(mode, str) and mode.casefold() in {"gate_only", "gate", "gate_decision"}:
        return True
    if value.get("judge_called") is False:
        return True
    verdict = value.get("verdict")
    if isinstance(verdict, Mapping) and verdict.get("stage") == "gate":
        return True
    return False


def _critic_valid(context: Mapping[str, Any]) -> None:
    for key in ("critic", "critic_record"):
        record = context.get(key)
        if record is not None:
            if not isinstance(record, Mapping):
                raise RunnerContractError("critic_invalid", f"{key} must be an object")
            if _gate_only_critic(record):
                raise RunnerContractError(
                    "gate_only_critic_forbidden",
                    "gate-only/non-critic provenance cannot satisfy critic stage",
                )
            verdict = record.get("verdict")
            if isinstance(verdict, Mapping) and verdict.get("ok") is False:
                raise RunnerContractError("critic_not_approved", "critic verdict is not approved")
            if record.get("judge_called") is not True:
                raise RunnerContractError(
                    "critic_invalid", "critic record must have judge_called=true"
                )
            return
    if context.get("critic_approved") is True:
        return
    raise RunnerContractError(
        "critic_required", "critiqued requires a real approved critic (not gate-only)"
    )


def _gate_valid(context: Mapping[str, Any]) -> None:
    for key in ("critic", "critic_record"):
        record = context.get(key)
        if isinstance(record, Mapping) and _gate_only_critic(record):
            raise RunnerContractError(
                "gate_only_critic_forbidden",
                "gate-only critic provenance cannot advance the runner",
            )
    gate = context.get("gate")
    if gate is not None:
        if not isinstance(gate, Mapping):
            raise RunnerContractError("gate_invalid", "gate must be an object")
        accepted = gate.get("accepted")
        if accepted is not True:
            raise RunnerContractError("gate_not_passed", "gate.accepted must be true")
        if context.get("gate_passed") is False:
            raise RunnerContractError("gate_not_passed", "gate_passed conflicts with gate")
        return
    if context.get("gate_passed") is True:
        return
    raise RunnerContractError(
        "gate_required", "gated requires gate_passed=true (critic approval alone is not enough)"
    )


def _approval_valid(context: Mapping[str, Any], state: Mapping[str, Any] | None) -> None:
    _gate_valid(context)
    if context.get("expired") is True or context.get("approval_expired") is True:
        raise RunnerContractError("approval_expired", "approval is expired")
    if context.get("revoked") is True or context.get("approval_revoked") is True:
        raise RunnerContractError("approval_revoked", "approval is revoked")
    if context.get("superseded") is True or context.get("approval_superseded") is True:
        raise RunnerContractError("approval_superseded", "approval is superseded")
    status = context.get("approval_status")
    if isinstance(status, str) and status.casefold() in _BAD_APPROVAL_STATUSES:
        raise RunnerContractError("approval_invalid", f"approval status {status!r}")
    approval = context.get("approval")
    if isinstance(approval, Mapping):
        for flag in ("expired", "revoked", "superseded", "rejected"):
            if approval.get(flag) is True:
                raise RunnerContractError(f"approval_{flag}", f"approval {flag} flag set")
        for flag in ("valid", "verified", "approved"):
            if flag in approval and approval.get(flag) is not True:
                raise RunnerContractError("approval_invalid", f"approval {flag} is not true")
        if approval.get("status") is not None:
            status = approval.get("status")
            if not isinstance(status, str) or status.casefold() not in _APPROVAL_ACTIVE_STATUSES:
                if isinstance(status, str) and status.casefold() in _BAD_APPROVAL_STATUSES:
                    raise RunnerContractError(
                        f"approval_{status.casefold()}", "approval not active"
                    )
                raise RunnerContractError("approval_invalid", "approval status not active")
        for key in ("approval_id", "approval_binding_id", "id"):
            if key in approval:
                _require_nonempty_str(approval[key], f"approval.{key}")
    verified = context.get("approval_verified")
    binding = context.get("approval_binding")
    if binding is not None and not isinstance(binding, Mapping):
        raise RunnerContractError("approval_invalid", "approval_binding must be an object")
    if verified is True:
        return
    if isinstance(verified, Mapping):
        for flag in ("expired", "revoked", "superseded"):
            if verified.get(flag) is True:
                raise RunnerContractError(f"approval_{flag}", f"approval {flag}")
        if (
            verified.get("valid") is True
            or verified.get("verified") is True
            or verified.get("approved") is True
        ):
            return
        raise RunnerContractError("approval_invalid", "approval_verified object is not valid")
    if state is not None and state.get("approval_binding") is not None:
        binding_obj = state["approval_binding"]
        if isinstance(binding_obj, Mapping) and binding_obj.get("approval_verified") is True:
            if not any(
                binding_obj.get(flag) is True for flag in ("expired", "revoked", "superseded")
            ):
                return
            raise RunnerContractError("approval_invalid", "stored approval binding invalid")
    if isinstance(approval, Mapping) and (
        approval.get("valid") is True or approval.get("approved") is True
    ):
        return
    raise RunnerContractError(
        "approval_required", "approved/applied requires valid approval_verified"
    )


def _guest_valid(context: Mapping[str, Any], state: Mapping[str, Any] | None) -> None:
    if context.get("applied") is False:
        raise RunnerContractError("applied_required", "guest evidence requires applied state")
    evidence = context.get("guest_evidence")
    if evidence is not None and evidence != {}:
        if not isinstance(evidence, Mapping):
            raise RunnerContractError("guest_evidence_invalid", "guest_evidence must be object")
        if evidence.get("verified") is True or evidence.get("applied") is True:
            raise RunnerContractError(
                "guest_only_cannot_verify", "guest evidence cannot claim applied/verified"
            )
        return
    if context.get("guest_evidence_recorded") is True and state is not None:
        if state.get("guest_evidence"):
            return
    if _is_hex64(context.get("guest_evidence_sha256")):
        return
    raise RunnerContractError("guest_evidence_required", "guest evidence is required")


def _verifier_valid(context: Mapping[str, Any], state: Mapping[str, Any] | None) -> None:
    if context.get("applied") is False:
        raise RunnerContractError("applied_required", "verifier stage requires applied state")
    if (
        context.get("verified") is True
        and context.get("verifier_verified") is not True
        and not any(
            context.get(key) is not None
            for key in ("verifier_evidence", "verifier_record", "verifier_ref")
        )
    ):
        raise RunnerContractError(
            "caller_verified_forbidden", "caller verified=true cannot substitute verifier evidence"
        )
    if context.get("verifier_verified") is True:
        return
    for key in ("verifier_evidence", "verifier_record"):
        evidence = context.get(key)
        if isinstance(evidence, Mapping):
            if evidence.get("verified") is True or evidence.get("ok") is True:
                if evidence.get("caller") is True:
                    raise RunnerContractError(
                        "caller_verified_forbidden", "caller-supplied verifier claim is not allowed"
                    )
                return
            raise RunnerContractError("verifier_not_verified", f"{key} is not verified")
    ref = context.get("verifier_ref")
    if isinstance(ref, str) and ref.strip():
        return
    if state is not None and state.get("verifier_verified") is True:
        return
    raise RunnerContractError(
        "verifier_evidence_required", "verifier_verified requires real verifier evidence"
    )


def _participation_valid(context: Mapping[str, Any], state: Mapping[str, Any] | None) -> None:
    if context.get("applied") is not True:
        if state is None or state.get("applied_record") is None:
            raise RunnerContractError("applied_required", "participation_recorded requires applied")
    if context.get("verifier_verified") is not True:
        if state is None or state.get("verifier_verified") is not True:
            raise RunnerContractError(
                "verifier_required", "participation_recorded requires verifier_verified"
            )
    participation = context.get("participation")
    pid = context.get("participation_id")
    if isinstance(participation, Mapping):
        pid = pid or participation.get("participation_id")
    if pid is not None:
        _require_nonempty_str(pid, "participation_id")
        return
    if participation is not None:
        raise RunnerContractError("participation_invalid", "participation record is invalid")
    if state is not None and state.get("participation_recorded") is True:
        return
    raise RunnerContractError("participation_required", "participation record is required")


def _check_special_and_forward(
    current: str, next_stage: str, context: Mapping[str, Any], state: Mapping[str, Any] | None
) -> None:
    if current == "revoked":
        if next_stage == "revoked":
            return
        raise RunnerContractError("terminal_state", "revoked is terminal")
    if next_stage == "revoked":
        reason = context.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise RunnerContractError("revocation_reason_required", "revoked requires reason")
        return
    if next_stage == "blocked":
        reason = context.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise RunnerContractError("block_reason_required", "blocked requires reason")
        return
    if next_stage == "failed":
        if current == "failed":
            return
        failure_class = context.get("failure_class")
        if not isinstance(failure_class, str) or not failure_class.strip():
            raise RunnerContractError("failure_class_required", "failed requires failure_class")
        return
    if current == "blocked":
        if next_stage == "blocked":
            return
        if next_stage not in STAGES:
            raise RunnerContractError(
                "transition_not_allowed", "blocked can only resume to a stage"
            )
        resume = context.get("resume_stage")
        blocked_from = context.get("blocked_from")
        if state is not None or blocked_from is not None:
            if blocked_from != next_stage:
                raise RunnerContractError(
                    "no_skip_resume", "blocked can only resume at its blocked_from stage"
                )
        if resume is not None and resume != next_stage:
            raise RunnerContractError("no_skip_resume", "resume_stage does not match next")
        if resume is None and blocked_from is None:
            raise RunnerContractError(
                "resume_stage_required", "blocked resume requires resume_stage/blocked_from"
            )
        return
    if current == "failed":
        if next_stage == "failed":
            return
        raise RunnerContractError(
            "terminal_state", "failed is terminal; use explicit retry_runner_state"
        )
    if current == "completed":
        if next_stage == "completed":
            return
        raise RunnerContractError("terminal_state", "completed is terminal")
    if next_stage in SPECIAL_STATES:
        return
    # Normal forward path: exactly one stage at a time, no skip/backwards.
    if current not in STAGE_INDEX or next_stage not in STAGE_INDEX:
        raise RunnerContractError("transition_not_allowed", f"{current} -> {next_stage}")
    expected = STAGE_INDEX[current] + 1
    if STAGE_INDEX[next_stage] != expected:
        if STAGE_INDEX[next_stage] > expected:
            raise RunnerContractError(
                "no_skip", f"transition {current} -> {next_stage} skips required stages"
            )
        raise RunnerContractError(
            "no_rollback", f"transition {current} -> {next_stage} moves backwards"
        )
    # Guards by target stage.
    if next_stage == "critiqued":
        _critic_valid(context)
    elif next_stage == "gated":
        _gate_valid(context)
    elif next_stage == "approval_required":
        _gate_valid(context)
    elif next_stage == "approved":
        _approval_valid(context, state)
    elif next_stage == "apply_intent_recorded":
        _approval_valid(context, state)
    elif next_stage == "applied":
        _approval_valid(context, state)
        if context.get("applied") is True and (
            context.get("gate_passed") is not True and context.get("gate") is None
        ):
            raise RunnerContractError(
                "caller_applied_forbidden", "caller applied=true cannot substitute gate/approval"
            )
    elif next_stage == "guest_evidence_recorded":
        _guest_valid(context, state)
    elif next_stage == "verifier_verified":
        _verifier_valid(context, state)
    elif next_stage == "participation_recorded":
        _participation_valid(context, state)
    elif next_stage == "completed":
        if context.get("participation_recorded") is False:
            raise RunnerContractError(
                "participation_required", "completed requires participation_recorded"
            )
    # Gate-only critic provenance is forbidden on any transition.
    for key in ("critic", "critic_record"):
        record = context.get(key)
        if isinstance(record, Mapping) and _gate_only_critic(record):
            raise RunnerContractError(
                "gate_only_critic_forbidden", "gate-only critic provenance forbidden"
            )


def validate_runner_transition(
    current: str | RunnerStateV1,
    next_stage: str | RunnerStateV1,
    context: Mapping[str, Any] | None = None,
) -> bool:
    """Validate one strict RunnerStateV1 transition; raise on any violation."""

    if context is None:
        context = {}
    if not isinstance(context, Mapping):
        raise RunnerContractError("invalid_context", "context must be an object")
    if context.get("rollback") is True or context.get("reset") is True:
        raise RunnerContractError("fake_rollback_forbidden", "rollback/reset is not allowed")
    if context.get("reapply") is True:
        raise RunnerContractError(
            "destructive_reapply_forbidden", "reapply is not allowed; use idempotent intent"
        )
    _assert_no_secrets_or_sealed(dict(context), "context")
    current_stage = _stage_value(current, "current")
    next_stage_value = _stage_value(next_stage, "next")
    if current_stage == next_stage_value:
        if current_stage in {"blocked", "failed", "revoked", "completed", "apply_intent_recorded"}:
            return True
        raise RunnerContractError(
            "transition_not_allowed", f"self transition not allowed at {current_stage}"
        )
    _check_special_and_forward(current_stage, next_stage_value, context, None)
    return True


# ---------------------------------------------------------------------------
# Idempotency / crash recovery
# ---------------------------------------------------------------------------


def runner_idempotency_key(
    job_id: str,
    request_fingerprint: str,
    *,
    action: str = "apply",
    artifact_digests: Mapping[str, str] | None = None,
) -> str:
    """Stable idempotency key for one destructive/action step (sha256 hex)."""

    _require_nonempty_str(job_id, "job_id")
    _require_hex64(request_fingerprint, "request_fingerprint")
    _require_nonempty_str(action, "action", max_len=128)
    digests = dict(artifact_digests or {})
    for name, digest in digests.items():
        _require_nonempty_str(name, "artifact_digests name")
        _require_hex64(digest, f"artifact_digests.{name}")
    return _sha256_json(
        {
            "kind": "RunnerIdempotencyKeyV1",
            "job_id": job_id,
            "request_fingerprint": request_fingerprint,
            "action": action,
            "artifact_digests": digests,
        }
    )


def _target_from_event(event: Mapping[str, Any] | str) -> str:
    if isinstance(event, str):
        return _stage_value(event, "event")
    if isinstance(event, RunnerStateV1):
        return event.value
    for key in ("next", "to", "stage", "target", "event", "resume_stage"):
        if key in event and event[key] is not None:
            return _stage_value(event[key], key)
    raise RunnerContractError("invalid_event", "event must carry next/to/stage/target")


def _context_from_event(
    event: Mapping[str, Any] | str, state: dict[str, Any] | None
) -> dict[str, Any]:
    if isinstance(event, (str, RunnerStateV1)):
        ctx: dict[str, Any] = {}
    else:
        ctx = dict(event)
    if state is not None:
        stage = state["stage"]
        if STAGE_INDEX.get(stage, -1) >= STAGE_INDEX["gated"] or state.get("gate_passed"):
            ctx.setdefault("gate_passed", True)
        if STAGE_INDEX.get(stage, -1) >= STAGE_INDEX["applied"] or state.get("applied_record"):
            ctx.setdefault("applied", True)
        if STAGE_INDEX.get(stage, -1) >= STAGE_INDEX["verifier_verified"] or state.get(
            "verifier_verified"
        ):
            ctx.setdefault("verifier_verified", True)
        if state.get("blocked_from") is not None:
            ctx.setdefault("blocked_from", state["blocked_from"])
        if state.get("verifier_ref") is not None:
            ctx.setdefault("verifier_ref", state["verifier_ref"])
        if state.get("participation_id") is not None:
            ctx.setdefault("participation_id", state["participation_id"])
        if state.get("guest_evidence") is not None:
            ctx.setdefault("guest_evidence", state["guest_evidence"])
        if state.get("approval_binding") is not None:
            binding = state["approval_binding"]
            if isinstance(binding, Mapping):
                if binding.get("approval_verified") is True:
                    ctx.setdefault("approval_verified", True)
                ctx.setdefault("approval_binding", binding)
        ctx.setdefault("participation_recorded", bool(state.get("participation_recorded")))
    return ctx


def _rebind_state_for_target(
    state: dict[str, Any],
    current: str,
    target: str,
    context: Mapping[str, Any],
) -> dict[str, Any]:
    updated = copy.deepcopy(state)
    updated["stage"] = target
    if target == "blocked":
        updated["blocked_from"] = current if current in STAGES else state.get("blocked_from")
        updated["blocked_reason"] = str(context.get("reason", "")).strip() or None
    elif target == "failed":
        updated["failure_class"] = str(context.get("failure_class", "")).strip() or None
    elif target == "revoked":
        updated["revoked_reason"] = str(context.get("reason", "")).strip() or None
    elif target == "gated":
        updated["gate_passed"] = True
    elif target == "approved":
        updated["approval_binding"] = copy.deepcopy(
            context.get("approval_binding") or state.get("approval_binding") or {}
        )
        binding = updated["approval_binding"]
        if isinstance(binding, dict):
            binding["approval_verified"] = True
            for flag in ("expired", "revoked", "superseded"):
                binding.pop(flag, None)
            if not binding:
                binding["approval_verified"] = True
    elif target == "apply_intent_recorded":
        key = context.get("idempotency_key")
        expected = runner_idempotency_key(
            state["job_id"],
            state["request_fingerprint"],
            action="apply",
            artifact_digests=state.get("artifact_digests") or {},
        )
        if key is not None:
            _require_hex64(key, "idempotency_key")
            if key != expected:
                raise RunnerContractError(
                    "idempotency_key_mismatch", "provided idempotency key is not stable"
                )
        updated["apply_idempotency_key"] = expected
        updated["apply_intent"] = copy.deepcopy(
            context.get("apply_intent") or state.get("apply_intent") or {"action": "apply"}
        )
    elif target == "applied":
        updated["applied_record"] = copy.deepcopy(
            context.get("applied_record") or context.get("apply_result") or {"applied": True}
        )
        if not isinstance(updated["applied_record"], dict):
            raise RunnerContractError("invalid_field", "applied_record must be an object")
    elif target == "guest_evidence_recorded":
        evidence = context.get("guest_evidence")
        if isinstance(evidence, Mapping):
            updated["guest_evidence"] = copy.deepcopy(dict(evidence))
        elif _is_hex64(context.get("guest_evidence_sha256")):
            updated["guest_evidence"] = {"sha256": context["guest_evidence_sha256"]}
    elif target == "verifier_verified":
        updated["verifier_verified"] = True
        ref = context.get("verifier_ref")
        if isinstance(ref, str) and ref.strip():
            updated["verifier_ref"] = ref
        elif updated.get("verifier_ref") is None:
            updated["verifier_ref"] = "verifier_recorded"
    elif target == "participation_recorded":
        pid = context.get("participation_id")
        if isinstance(context.get("participation"), Mapping):
            pid = pid or context["participation"].get("participation_id")
        updated["participation_recorded"] = True
        updated["participation_id"] = (
            pid or state.get("participation_id") or "participation_recorded"
        )
    elif target == "completed":
        updated["participation_recorded"] = True
    if target in STAGES and current == "blocked":
        updated["blocked_from"] = None
        updated["blocked_reason"] = None
    updated["enabled"] = True
    return validate_runner_job_state(updated)


def advance_runner_state(
    state: RunnerJobStateV1 | Mapping[str, Any] | str | RunnerStateV1,
    event: Mapping[str, Any] | str | RunnerStateV1,
) -> dict[str, Any] | str:
    """Advance RunnerStateV1/RunnerJobStateV1 with strict guards.

    - If state is a stage string/enum, returns the next stage string.
    - If state is a RunnerJobStateV1 dict, returns a new validated state dict.
    Unknown/disabled/guard-failing transitions raise RunnerContractError.
    """

    if isinstance(state, (str, RunnerStateV1)):
        current = _stage_value(state, "state")
        target = _target_from_event(event)
        context = dict(event) if isinstance(event, Mapping) else {}
        validate_runner_transition(current, target, context)
        return target
    validated = validate_runner_job_state(state)
    if validated.get("enabled") is not True:
        raise RunnerContractError(
            "runner_disabled", "runner is disabled by default; set enabled=True explicitly"
        )
    current = validated["stage"]
    target = _target_from_event(event)
    context = _context_from_event(event, validated)
    if current == target and target in {"blocked", "failed", "revoked", "completed"}:
        return validated
    if current == target == "apply_intent_recorded":
        # Idempotent replay of intent recording: same stable key only, no duplicate intent.
        key = context.get("idempotency_key")
        if key is not None and key != validated.get("apply_idempotency_key"):
            raise RunnerContractError("idempotency_key_mismatch", "replayed intent key differs")
        return validated
    validate_runner_transition(current, target, context)
    return _rebind_state_for_target(validated, current, target, context)


def recover_runner_state(
    state: Mapping[str, Any],
    event: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Crash/restart recovery: idempotent, no rollback/reapply/duplicate apply."""

    validated = validate_runner_job_state(state)
    ctx = dict(event or {})
    for key in ("rollback", "reset", "reapply", "apply", "clear_failure"):
        if ctx.get(key) is True:
            raise RunnerContractError(
                "fake_rollback_forbidden" if key in ("rollback", "reset") else "recovery_invalid",
                f"recovery cannot {key}",
            )
    if (
        ctx.get("applied") is True
        and STAGE_INDEX.get(validated["stage"], -1) < STAGE_INDEX["applied"]
    ):
        raise RunnerContractError(
            "caller_applied_forbidden", "caller applied=true cannot advance recovery state"
        )
    if (
        ctx.get("verified") is True
        and STAGE_INDEX.get(validated["stage"], -1) < STAGE_INDEX["verifier_verified"]
    ):
        raise RunnerContractError(
            "caller_verified_forbidden", "caller verified=true cannot advance recovery state"
        )
    if "next" in ctx or "to" in ctx or "target" in ctx or "resume_stage" in ctx:
        target = _target_from_event(ctx)
        current = validated["stage"]
        if STAGE_INDEX.get(target, -1) < STAGE_INDEX.get(current, -1) and current not in {
            "blocked"
        }:
            raise RunnerContractError("no_rollback", "recovery cannot move backwards")
        if (
            target in {"apply_intent_recorded", "applied"}
            and validated.get("applied_record") is not None
        ):
            raise RunnerContractError(
                "destructive_replay_forbidden", "applied intent already recorded"
            )
        merged = _context_from_event(ctx, validated)
        merged.setdefault("resume_stage", target)
        validate_runner_transition(current, target, merged)
        return _rebind_state_for_target(validated, current, target, merged)
    # No forward command: return unchanged (idempotent restart; preserves failure/intent).
    return validated


def retry_runner_state(
    state: Mapping[str, Any],
    event: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Explicit new attempt after failed: preserves failure + apply intent (no fake rollback)."""

    validated = validate_runner_job_state(state)
    ctx = dict(event or {})
    if validated["stage"] != "failed":
        raise RunnerContractError("retry_not_allowed", "retry requires failed state")
    if ctx.get("retry_authorized") is not True:
        raise RunnerContractError("retry_not_authorized", "explicit retry_authorized=true required")
    for key in ("rollback", "reset", "clear_failure", "reapply"):
        if ctx.get(key) is True:
            raise RunnerContractError("fake_rollback_forbidden", f"retry cannot {key}")
    if validated["retry_count"] >= 10:
        raise RunnerContractError("retry_limit_exceeded", "retry_count limit reached")
    retried = copy.deepcopy(validated)
    retried["failure_history"] = list(validated["failure_history"]) + [
        {
            "failed_stage": validated["stage"],
            "failure_class": validated.get("failure_class"),
            "apply_idempotency_key": validated.get("apply_idempotency_key"),
            "apply_intent_preserved": validated.get("apply_intent") is not None,
            "applied_record_preserved": validated.get("applied_record") is not None,
        }
    ]
    retried["stage"] = "admitted"
    retried["retry_count"] = validated["retry_count"] + 1
    retried["attempt"] = validated["attempt"] + 1
    retried["failure_class"] = None
    retried["blocked_from"] = None
    retried["blocked_reason"] = None
    retried["gate_passed"] = False
    retried["applied_record"] = None
    retried["verifier_verified"] = False
    retried["participation_recorded"] = False
    # Keep apply_intent / apply_idempotency_key so destructive apply is never duplicated.
    return validate_runner_job_state(retried)


# ---------------------------------------------------------------------------
# Plain-JSON Protocol ports and fake-port runner helper
# ---------------------------------------------------------------------------


@runtime_checkable
class PromptBuilder(Protocol):
    def build_prompt(self, request: Mapping[str, Any]) -> dict[str, Any]: ...


@runtime_checkable
class GatedPromptService(Protocol):
    def gated_prompt(
        self, prompt: Mapping[str, Any], request: Mapping[str, Any]
    ) -> dict[str, Any]: ...


@runtime_checkable
class ApprovalPort(Protocol):
    def verify_approval(self, binding: Mapping[str, Any]) -> dict[str, Any]: ...


@runtime_checkable
class ApplyPort(Protocol):
    def apply(self, intent: Mapping[str, Any], idempotency_key: str) -> dict[str, Any]: ...


@runtime_checkable
class GuestEvidencePort(Protocol):
    def collect_guest_evidence(self, applied: Mapping[str, Any]) -> dict[str, Any]: ...


@runtime_checkable
class VerifierPort(Protocol):
    def verify(self, guest_evidence: Mapping[str, Any]) -> dict[str, Any]: ...


@runtime_checkable
class ParticipationPort(Protocol):
    def record_participation(self, verified: Mapping[str, Any]) -> dict[str, Any]: ...


@dataclass(frozen=True)
class RunnerPorts:
    """Fake/injected plain-JSON ports (no repository imports or external calls)."""

    prompt_builder: PromptBuilder
    gated_prompt_service: GatedPromptService
    approval: ApprovalPort
    apply: ApplyPort
    guest_evidence: GuestEvidencePort
    verifier: VerifierPort
    participation: ParticipationPort


def execute_runner_contract(
    state: Mapping[str, Any],
    ports: RunnerPorts,
    *,
    config: Mapping[str, Any] | None = None,
    request: Mapping[str, Any] | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Drive RunnerJobStateV1 through forward stages using plain-JSON ports.

    Default disabled: raises runner_disabled unless config/state enabled=True.
    Apply is invoked at most once per apply intent/idempotency key; if the state
    already records apply_intent/applied (crash/restart), apply is not re-called.
    Caller flags (applied/verified) are never trusted to skip stages.
    """

    validated = validate_runner_job_state(state)
    if not runner_enabled(config) and validated.get("enabled") is not True:
        raise RunnerContractError(
            "runner_disabled", "runner is disabled by default; enable explicitly"
        )
    validated["enabled"] = True
    req = dict(request or {"job_id": validated["job_id"]})
    req.setdefault("job_id", validated["job_id"])
    req.setdefault("request_fingerprint", validated["request_fingerprint"])
    context_extra = {"now": now} if now is not None else {}

    current = validated["stage"]
    if current == "admitted":
        validated = advance_runner_state(validated, {"next": "preflight"})  # type: ignore[assignment]
        current = "preflight"
    if current == "preflight":
        prompt = ports.prompt_builder.build_prompt(req)
        if not isinstance(prompt, dict):
            raise RunnerContractError("port_result_invalid", "PromptBuilder must return object")
        req["prompt"] = prompt
        validated = advance_runner_state(validated, {"next": "proposed", "prompt": prompt})  # type: ignore[assignment]
        current = "proposed"
    if current == "proposed":
        gated = ports.gated_prompt_service.gated_prompt(dict(req.get("prompt") or req), req)
        if not isinstance(gated, dict):
            raise RunnerContractError(
                "port_result_invalid", "GatedPromptService must return object"
            )
        critic_record = gated.get("critic_record")
        gate = gated.get("gate")
        validated = advance_runner_state(
            validated,
            {
                "next": "critiqued",
                "critic_record": critic_record,
                "critic_approved": gated.get("critic_approved") is True,
            },
        )  # type: ignore[assignment]
        validated = advance_runner_state(validated, {"next": "merged"})  # type: ignore[assignment]
        validated = advance_runner_state(validated, {"next": "gated", "gate": gate})  # type: ignore[assignment]
        current = "gated"
    if current == "gated":
        validated = advance_runner_state(validated, {"next": "approval_required"})  # type: ignore[assignment]
        current = "approval_required"
    if current == "approval_required":
        binding = dict(validated.get("approval_binding") or {"job_id": validated["job_id"]})
        binding.setdefault("job_id", validated["job_id"])
        binding.setdefault("request_fingerprint", validated["request_fingerprint"])
        approval_result = ports.approval.verify_approval(binding)
        if not isinstance(approval_result, dict):
            raise RunnerContractError("port_result_invalid", "Approval must return object")
        event = {
            "next": "approved",
            "approval_verified": True,
            "approval": approval_result,
            **context_extra,
        }
        if approval_result.get("approval_binding") is not None:
            event["approval_binding"] = approval_result["approval_binding"]
        elif approval_result.get("approval_id") is not None:
            event["approval_binding"] = approval_result
        validated = advance_runner_state(validated, event)  # type: ignore[assignment]
        current = "approved"
    if current == "approved":
        key = runner_idempotency_key(
            validated["job_id"],
            validated["request_fingerprint"],
            action="apply",
            artifact_digests=validated.get("artifact_digests") or {},
        )
        validated = advance_runner_state(
            validated,
            {
                "next": "apply_intent_recorded",
                "idempotency_key": key,
                "apply_intent": {"action": "apply"},
            },
        )  # type: ignore[assignment]
        current = "apply_intent_recorded"
    if current == "apply_intent_recorded":
        key = validated.get("apply_idempotency_key") or runner_idempotency_key(
            validated["job_id"],
            validated["request_fingerprint"],
            action="apply",
            artifact_digests=validated.get("artifact_digests") or {},
        )
        apply_result = ports.apply.apply(
            dict(validated.get("apply_intent") or {"action": "apply"}), key
        )
        if not isinstance(apply_result, dict):
            raise RunnerContractError("port_result_invalid", "Apply must return object")
        if apply_result.get("applied") is not True:
            raise RunnerContractError("apply_failed", "Apply port did not report applied=true")
        validated = advance_runner_state(
            validated, {"next": "applied", "applied_record": apply_result}
        )  # type: ignore[assignment]
        current = "applied"
    if current == "applied":
        evidence = ports.guest_evidence.collect_guest_evidence(
            dict(validated.get("applied_record") or {})
        )
        if not isinstance(evidence, dict):
            raise RunnerContractError("port_result_invalid", "GuestEvidence must return object")
        validated = advance_runner_state(
            validated, {"next": "guest_evidence_recorded", "guest_evidence": evidence}
        )  # type: ignore[assignment]
        current = "guest_evidence_recorded"
    if current == "guest_evidence_recorded":
        verdict = ports.verifier.verify(dict(validated.get("guest_evidence") or {}))
        if not isinstance(verdict, dict):
            raise RunnerContractError("port_result_invalid", "Verifier must return object")
        if verdict.get("verifier_verified") is not True and not (
            verdict.get("verified") is True and verdict.get("caller") is not True
        ):
            raise RunnerContractError("verifier_not_verified", "Verifier port did not verify")
        event = {"next": "verifier_verified", "verifier_verified": True, **context_extra}
        if verdict.get("verifier_ref") is not None:
            event["verifier_ref"] = verdict["verifier_ref"]
        validated = advance_runner_state(validated, event)  # type: ignore[assignment]
        current = "verifier_verified"
    if current == "verifier_verified":
        participation = ports.participation.record_participation(
            {"job_id": validated["job_id"], "verifier_ref": validated.get("verifier_ref")}
        )
        if not isinstance(participation, dict):
            raise RunnerContractError("port_result_invalid", "Participation must return object")
        pid = participation.get("participation_id")
        if pid is None:
            raise RunnerContractError("participation_required", "Participation port returned no id")
        validated = advance_runner_state(
            validated,
            {
                "next": "participation_recorded",
                "participation_id": pid,
                "participation": participation,
                "applied": True,
                "verifier_verified": True,
            },
        )  # type: ignore[assignment]
        current = "participation_recorded"
    if current == "participation_recorded":
        validated = advance_runner_state(validated, {"next": "completed"})  # type: ignore[assignment]
    return validated
