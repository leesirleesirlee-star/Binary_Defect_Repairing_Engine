"""Runner-1 local composition + Runner-2 recovery gate integration seam (test-only fixture).

Test-only fixture: no production trust/keys/provider/apply/guest/network; no
durable outbox; no production/Operational claim.
Call order: load persisted local state -> resolve enabled Runner1CompositionV1
(default off) -> recovery authorization recheck (8 states, only APPROVAL_VALID
proceeds) -> immediate pre-apply recheck -> ApplyPort.apply once / atomic
check_and_apply -> #505 execute_runner_contract from applied state -> completed.
Persisted local JSON file is a test store, not an outbox.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from pipeline.jobs import repair_runner_contract as rc
from pipeline.jobs import repair_runner_recovery as rg
from tests.jobs.fixtures.runner1_local_composition import (
    LocalAdapterBinding,
    compose_local_runner1,
)

LOCAL_INTEGRATION_TEST_ONLY = True
PENDING_STAGES = ("approved", "apply_intent_recorded")


class LocalRecoveryIntegrationError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def build_recovery_state(
    *,
    job_id: str,
    request_fingerprint: str,
    approval_intent: Mapping[str, Any],
    apply_idempotency_key: str,
    stage: str = "apply_intent_recorded",
    apply_intent: Mapping[str, Any] | None = None,
    artifact_digests: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    if stage not in PENDING_STAGES:
        raise LocalRecoveryIntegrationError(
            "invalid_stage", "initial stage must be approved or apply_intent_recorded"
        )
    return {
        "kind": "Runner1RecoveryLocalStateV1",
        "schema_version": 1,
        "local_test_only": True,
        "job_id": job_id,
        "request_fingerprint": request_fingerprint,
        "stage": stage,
        "approval_intent": dict(approval_intent),
        "apply_idempotency_key": apply_idempotency_key,
        "apply_intent": dict(apply_intent or {"action": "apply"}),
        "artifact_digests": dict(artifact_digests or {}),
        "applied_record": None,
        "authorization_history": [],
    }


def persist_state(path: str | Path, state: Mapping[str, Any]) -> str:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".recovery-state-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(dict(state), handle, sort_keys=True, indent=2)
            handle.write(chr(10))
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return str(target)


def load_state(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    if not target.exists():
        raise LocalRecoveryIntegrationError("state_missing", "persisted recovery state not found")
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise LocalRecoveryIntegrationError("state_invalid", "persisted state must be an object")
    return data


class LocalCompositionApprovalSource:
    """Bridge a resolved local-test ApprovalPort adapter into a recovery approval source.

    The returned record is a local test fixture bound to the persisted intent; it
    is not a production approval authority or trust root.
    """

    def __init__(
        self, adapter: Any, intent: Mapping[str, Any], *, expires_at: str = "2099-01-01T00:00:00Z"
    ):
        self.adapter = adapter
        self.intent = dict(intent)
        self.expires_at = expires_at
        self.calls = 0

    def _query(self) -> dict[str, Any]:
        return {
            "job_id": self.intent.get("job_id"),
            "request_fingerprint": self.intent.get("request_fingerprint"),
            "approval_id": self.intent.get("approval_id"),
        }

    def preview(self) -> dict[str, Any]:
        result = self.adapter.verify_approval(self._query())
        if not isinstance(result, Mapping):
            raise LocalRecoveryIntegrationError(
                "approval_adapter_invalid", "local approval adapter must return an object"
            )
        record = {
            "approval_id": result.get("approval_id", self.intent.get("approval_id")),
            "job_id": self.intent.get("job_id"),
            "request_fingerprint": self.intent.get("request_fingerprint"),
            "status": result.get("status"),
            "valid": result.get("valid"),
            "expires_at": self.expires_at,
            "binary_sha256": self.intent.get("binary_sha256"),
            "contract_sha256": self.intent.get("contract_sha256"),
            "defect_class": self.intent.get("defect_class"),
            "policy_revision": self.intent.get("policy_revision"),
        }
        record["record_sha256"] = rg.approval_record_sha256(record)
        return record

    def __call__(self, query: Mapping[str, Any] | None = None) -> dict[str, Any]:
        self.calls += 1
        return self.preview()


def _disabled_result() -> dict[str, Any]:
    return {
        "enabled": False,
        "executed": False,
        "status": "disabled",
        "local_test_only": LOCAL_INTEGRATION_TEST_ONLY,
        "production_claim": False,
        "apply_invoked": False,
        "authorization_state": None,
    }


def _state_applied_for_contract(
    state: Mapping[str, Any], applied_record: Mapping[str, Any]
) -> dict[str, Any]:
    digests = dict(state.get("artifact_digests") or {})
    if not digests:
        digests = {"binary": "d" * 64, "contract": "e" * 64}
    runner_state = rc.new_runner_job_state(
        str(state.get("job_id")),
        str(state.get("request_fingerprint")),
        artifact_digests=digests,
        enabled=True,
    )
    runner_state["stage"] = "applied"
    runner_state["applied_record"] = dict(applied_record)
    return rc.validate_runner_job_state(runner_state)


def run_local_recovery_apply(
    *,
    state_path: str | Path,
    now: str,
    composition_document: Mapping[str, Any] | None = None,
    registry: Mapping[str, LocalAdapterBinding] | None = None,
    enabled: bool = False,
    approval_provider: Callable[[Mapping[str, Any]], Any] | None = None,
    apply_port: Any = None,
    complete_with_runner_contract: bool = True,
    request: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one local recovery/apply cycle. Default off; no production behavior."""
    base_result = {
        "enabled": False,
        "executed": False,
        "status": "error",
        "local_test_only": LOCAL_INTEGRATION_TEST_ONLY,
        "production_claim": False,
        "apply_invoked": False,
        "authorization_state": None,
        "duplicate": False,
        "atomic_check_and_apply": False,
        "runner_stage": None,
        "state_path": str(state_path),
    }
    try:
        state = load_state(state_path)
    except LocalRecoveryIntegrationError as exc:
        return {**base_result, "status": "quarantined", "error_code": exc.code, "fail_closed": True}
    # Default-off: resolve composition only when a document/enable is supplied.
    composition = None
    if composition_document is not None:
        try:
            composition = compose_local_runner1(composition_document, registry=registry)
        except Exception as exc:
            return {
                **base_result,
                "status": "quarantined",
                "error_code": getattr(exc, "code", type(exc).__name__),
                "fail_closed": True,
            }
        if composition.bundle.enabled is not True:
            return _disabled_result()
    elif enabled is not True:
        return _disabled_result()
    if enabled is not True and composition is None:
        return _disabled_result()

    stage = state.get("stage")
    applied_record = state.get("applied_record")
    valid_stages = set(PENDING_STAGES) | {"applied", "completed"}
    if stage not in valid_stages or (
        stage in {"applied", "completed"} and applied_record is None
    ):
        return {
            **base_result,
            "status": "quarantined",
            "error_code": "invalid_state_stage",
            "fail_closed": True,
        }

    # Every recovery (including completion and duplicate paths) re-queries current authorization.
    approval_adapter = composition.adapters.get("approval") if composition is not None else None
    provider = approval_provider
    if provider is None:
        if approval_adapter is None:
            return {
                **base_result,
                "enabled": True,
                "status": "quarantined",
                "error_code": "approval_adapter_missing",
                "fail_closed": True,
            }
        provider = LocalCompositionApprovalSource(
            approval_adapter, state.get("approval_intent") or {}, expires_at="2099-01-01T00:00:00Z"
        )
    intent = state.get("approval_intent") or {}
    base_ports = composition.bundle.base_ports if composition is not None else None

    def _audit_entry(
        stage_name: str,
        decision: Mapping[str, Any],
        *,
        apply_invoked: bool = False,
        apply_key: str | None = None,
        apply_result: Any = None,
    ) -> dict[str, Any]:
        entry = rg.build_recovery_audit(
            state, decision, now=now, apply_key=apply_key, apply_result=apply_result
        )
        entry.update(
            {
                "stage": stage_name,
                "reasons": list(decision.get("reasons") or []),
                "apply_invoked": apply_invoked,
                "at": now,
            }
        )
        return entry

    def _append_history(entry: Mapping[str, Any]) -> None:
        history = list(state.get("authorization_history") or [])
        history.append(dict(entry))
        state["authorization_history"] = history

    # Completed state: duplicate recovery re-queries current authorization, never applies again.
    if stage == "completed":
        decision = rg.recheck_recovery_authorization(
            state=state, approval_provider=provider, now=now
        )
        _append_history(_audit_entry("completed_duplicate", decision))
        state["authorization_state"] = decision["authorization_state"]
        persist_state(state_path, state)
        result = {
            **base_result,
            "enabled": True,
            "executed": True,
            "status": "completed_duplicate",
            "duplicate": True,
            "authorization_state": decision["authorization_state"],
            "authorization_current": decision["allowed"],
            "applied_record": copy.deepcopy(applied_record),
            "runner_stage": state.get("runner_stage"),
        }
        if not decision["allowed"]:
            result["fail_closed"] = True
        return result

    # A crash after Apply but before completion: re-query current authorization; never re-apply.
    if stage == "applied":
        decision = rg.recheck_recovery_authorization(
            state=state, approval_provider=provider, now=now
        )
        _append_history(_audit_entry("applied_completion_authorization", decision))
        if not decision["allowed"]:
            state["authorization_state"] = decision["authorization_state"]
            state["last_completion_auth_error"] = decision["authorization_state"]
            persist_state(state_path, state)
            return {
                **base_result,
                "enabled": True,
                "status": "quarantined",
                "fail_closed": True,
                "quarantine": True,
                "authorization_state": decision["authorization_state"],
                "reasons": decision["reasons"],
                "error_code": "authorization_not_current_for_completion",
                "applied_record": copy.deepcopy(applied_record),
                "duplicate": True,
            }
        state["authorization_state"] = decision["authorization_state"]
        persist_state(state_path, state)
        result = {
            **base_result,
            "enabled": True,
            "status": "applied_completion_only",
            "authorization_state": decision["authorization_state"],
            "applied_record": copy.deepcopy(applied_record),
            "duplicate": True,
        }
        return _finish_with_runner_contract(
            result, state, state_path, base_ports, complete_with_runner_contract, request, now
        )

    # Pending recovery: apply adapter is required only once a new Apply is possible.
    apply_adapter = (
        apply_port
        if apply_port is not None
        else (composition.adapters.get("apply") if composition is not None else None)
    )
    if apply_adapter is None:
        return {
            **base_result,
            "enabled": True,
            "status": "quarantined",
            "error_code": "apply_adapter_missing",
            "fail_closed": True,
        }

    # 1) recovery authorization recheck (8 states; only APPROVAL_VALID proceeds).
    decision = rg.recheck_recovery_authorization(state=state, approval_provider=provider, now=now)
    recovery_audit = _audit_entry("recovery_authorization", decision)
    if not decision["apply_allowed"]:
        _append_history(recovery_audit)
        state["authorization_state"] = decision["authorization_state"]
        state["stage"] = "quarantined"
        persist_state(state_path, state)
        return {
            **base_result,
            "enabled": True,
            "status": "quarantined",
            "fail_closed": True,
            "quarantine": True,
            "authorization_state": decision["authorization_state"],
            "reasons": decision["reasons"],
            "runner_stage": "quarantined",
        }
    _append_history(recovery_audit)

    # 2) immediate pre-apply recheck (TOCTOU shrink; not elimination).
    pre = rg.recheck_recovery_authorization(state=state, approval_provider=provider, now=now)
    _append_history(_audit_entry("pre_apply", pre))
    if not pre["apply_allowed"]:
        state["authorization_state"] = pre["authorization_state"]
        state["stage"] = "quarantined"
        persist_state(state_path, state)
        return {
            **base_result,
            "enabled": True,
            "status": "quarantined",
            "fail_closed": True,
            "quarantine": True,
            "authorization_state": pre["authorization_state"],
            "reasons": pre["reasons"],
            "runner_stage": "quarantined",
        }

    # 3) apply once: atomic check_and_apply preferred; else idempotent key/content ApplyPort duty.
    apply_intent = dict(state.get("apply_intent") or {"action": "apply"})
    key = str(state.get("apply_idempotency_key") or "")
    atomic = getattr(apply_adapter, "check_and_apply", None)
    try:
        if callable(atomic):
            applied = atomic(
                apply_intent=apply_intent,
                idempotency_key=key,
                approval_provider=provider,
                expected_intent=intent,
                now=now,
            )
        else:
            applied = apply_adapter.apply(apply_intent, key)
    except Exception as exc:
        error_text = type(exc).__name__ + ":" + str(exc)[:160]
        state["authorization_state"] = (
            rg.APPROVAL_SOURCE_UNAVAILABLE
            if "revoked" in str(exc).lower()
            else pre["authorization_state"]
        )
        state["stage"] = "quarantined"
        state["last_apply_error"] = error_text
        failed = _audit_entry(
            "apply",
            pre,
            apply_invoked=True,
            apply_key=key,
            apply_result={"applied": False, "error": error_text},
        )
        failed["authorization_state"] = state["authorization_state"]
        _append_history(failed)
        persist_state(state_path, state)
        return {
            **base_result,
            "enabled": True,
            "status": "quarantined",
            "fail_closed": True,
            "authorization_state": state["authorization_state"],
            "error_code": "apply_boundary_rejected",
            "apply_error": error_text,
        }
    if not isinstance(applied, Mapping) or applied.get("applied") is not True:
        state["stage"] = "apply_failed"
        state["authorization_state"] = pre["authorization_state"]
        _append_history(
            _audit_entry(
                "apply",
                pre,
                apply_invoked=True,
                apply_key=key,
                apply_result=applied if isinstance(applied, Mapping) else {"value": applied},
            )
        )
        persist_state(state_path, state)
        return {
            **base_result,
            "enabled": True,
            "status": "apply_failed",
            "fail_closed": True,
            "authorization_state": pre["authorization_state"],
        }
    _append_history(
        _audit_entry(
            "apply",
            pre,
            apply_invoked=True,
            apply_key=key,
            apply_result=dict(applied),
        )
    )
    state["authorization_state"] = pre["authorization_state"]
    state["applied_record"] = dict(applied)
    state["stage"] = "applied"
    persist_state(state_path, state)
    result = {
        **base_result,
        "enabled": True,
        "status": "applied",
        "authorization_state": pre["authorization_state"],
        "apply_invoked": True,
        "atomic_check_and_apply": callable(atomic),
        "applied_record": dict(applied),
    }
    # 4) integrate #505 execute_runner_contract from applied state; no second apply.
    return _finish_with_runner_contract(
        result, state, state_path, base_ports, complete_with_runner_contract, request, now
    )


def _finish_with_runner_contract(
    result: dict[str, Any],
    state: dict[str, Any],
    state_path: str | Path,
    base_ports: Any,
    complete: bool,
    request: Mapping[str, Any] | None,
    now: str,
) -> dict[str, Any]:
    if not complete or base_ports is None:
        state["stage"] = "applied"
        persist_state(state_path, state)
        return {**result, "runner_stage": "applied", "status": "applied_no_runner_completion"}
    try:
        runner_state = _state_applied_for_contract(state, state["applied_record"])
        req = dict(
            request
            or {
                "job_id": state.get("job_id"),
                "request_fingerprint": state.get("request_fingerprint"),
            }
        )
        req.setdefault("job_id", state.get("job_id"))
        req.setdefault("request_fingerprint", state.get("request_fingerprint"))
        final = rc.execute_runner_contract(
            runner_state, base_ports, config={"enabled": True}, request=req, now=now
        )
    except Exception as exc:
        state["stage"] = "applied"
        state["runner_contract_error"] = (
            type(exc).__name__ + ":" + getattr(exc, "code", "") + ":" + str(exc)[:140]
        )
        persist_state(state_path, state)
        return {
            **result,
            "status": "applied_runner_contract_error",
            "fail_closed": True,
            "runner_stage": "applied",
            "error_code": getattr(exc, "code", type(exc).__name__),
            "apply_error": state["runner_contract_error"],
        }
    state["stage"] = "completed"
    state["runner_stage"] = final.get("stage")
    state["runner_contract_completed"] = True
    persist_state(state_path, state)
    return {
        **result,
        "executed": True,
        "status": "completed",
        "runner_stage": final.get("stage"),
        "stage": state["stage"],
    }
