"""Tests for the M2-03A Jobs Runner contract (pure, fake ports only)."""

from __future__ import annotations

import copy
import json

import pytest

from pipeline.jobs.repair_runner_contract import (
    ALL_STATES,
    RUNNER_ENABLED_DEFAULT,
    RUNNER_JOB_STATE_KIND,
    RUNNER_JOB_STATE_SCHEMA_VERSION,
    STAGES,
    ApplyPort,
    ApprovalPort,
    GatedPromptService,
    GuestEvidencePort,
    ParticipationPort,
    PromptBuilder,
    RunnerContractError,
    RunnerPorts,
    RunnerStateV1,
    VerifierPort,
    advance_runner_state,
    execute_runner_contract,
    new_runner_job_state,
    recover_runner_state,
    redact_runner_state,
    retry_runner_state,
    runner_enabled,
    runner_idempotency_key,
    validate_runner_job_state,
    validate_runner_transition,
)

JOB_ID = "tsk_0123456789abcdef"
FP = "b" * 64
HEX = "c" * 64
GATE_BINDING = {"approval_id": "ap-1", "status": "active", "valid": True}


def _critic_record() -> dict:
    return {
        "schema_version": 1,
        "authority": "critic_advisory_not_verifier",
        "mode": "production",
        "judge_called": True,
        "judge_id": "judge-1",
        "judge_version": "1",
        "verdict": {"ok": True, "reason": "critic approved", "stage": "judge"},
        "sealed_visible": False,
        "hidden_truth_included": False,
    }


def _gate() -> dict:
    return {"accepted": True, "reasons": ["gate accepted"]}


def _evidence() -> dict:
    return {"artifact": "guest-ev-1", "sha256": HEX}


def _approval_binding() -> dict:
    return {"approval_id": "ap-1", "status": "active", "valid": True}


def _state(enabled: bool = True) -> dict:
    return new_runner_job_state(
        JOB_ID, FP, artifact_digests={"binary": HEX, "contract": "d" * 64}, enabled=enabled
    )


def _advance_to(target: str) -> dict:
    state = _state()
    for stage in STAGES[1 : STAGES.index(target) + 1]:
        if stage == "critiqued":
            event = {"next": stage, "critic_record": _critic_record()}
        elif stage == "gated":
            event = {"next": stage, "gate": _gate()}
        elif stage == "approved":
            event = {
                "next": stage,
                "approval_verified": True,
                "approval": _approval_binding(),
                "approval_binding": _approval_binding(),
            }
        elif stage == "applied":
            event = {
                "next": stage,
                "applied_record": {
                    "applied": True,
                    "artifact_sha256": HEX,
                    "idempotency_key": state.get("apply_idempotency_key"),
                },
            }
        elif stage == "guest_evidence_recorded":
            event = {"next": stage, "guest_evidence": _evidence()}
        elif stage == "verifier_verified":
            event = {
                "next": stage,
                "verifier_verified": True,
                "verifier_ref": "verify-1",
                "verifier_evidence": {
                    "verifier_verified": True,
                    "verdict_sha256": HEX,
                    "verifier_id": "verifier-1",
                },
            }
        elif stage == "participation_recorded":
            event = {"next": stage, "participation_id": "part-1"}
        else:
            event = {"next": stage}
        state = advance_runner_state(state, event)
    return state


class _FakePorts:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.apply_keys: list[str] = []
        self.apply_effects: dict[str, dict] = {}
        self.verifier_result: dict = {
            "verifier_verified": True,
            "verified": True,
            "verifier_ref": "verify-1",
            "verdict_sha256": HEX,
            "verifier_id": "verifier-1",
        }
        self.fail_apply = False

    def build_prompt(self, request: dict) -> dict:
        self.calls.append("prompt")
        return {"prompt_sha256": HEX, "request_fingerprint": request["request_fingerprint"]}

    def gated_prompt(self, prompt: dict, request: dict) -> dict:
        self.calls.append("gated_prompt")
        return {
            "critic_record": _critic_record(),
            "gate": _gate(),
            "prompt_sha256": prompt["prompt_sha256"],
        }

    def verify_approval(self, binding: dict) -> dict:
        self.calls.append("approval")
        return {
            "approval_id": "ap-1",
            "status": "active",
            "valid": True,
            "approval_binding": {
                "approval_id": "ap-1",
                "job_id": binding.get("job_id"),
                "request_fingerprint": binding.get("request_fingerprint"),
            },
        }

    def apply(self, intent: dict, idempotency_key: str) -> dict:
        self.calls.append("apply")
        self.apply_keys.append(idempotency_key)
        if self.fail_apply:
            return {"applied": False, "error": "apply failed"}
        if idempotency_key not in self.apply_effects:
            self.apply_effects[idempotency_key] = {
                "applied": True,
                "artifact_sha256": HEX,
                "idempotency_key": idempotency_key,
            }
        return dict(self.apply_effects[idempotency_key])

    def collect_guest_evidence(self, applied: dict) -> dict:
        self.calls.append("guest")
        return dict(_evidence())

    def verify(self, guest_evidence: dict) -> dict:
        self.calls.append("verifier")
        return dict(self.verifier_result)

    def record_participation(self, verified: dict) -> dict:
        self.calls.append("participation")
        return {"participation_id": "part-1"}


def _ports(fake: _FakePorts) -> RunnerPorts:
    return RunnerPorts(
        prompt_builder=fake,  # type: ignore[arg-type]
        gated_prompt_service=fake,  # type: ignore[arg-type]
        approval=fake,  # type: ignore[arg-type]
        apply=fake,  # type: ignore[arg-type]
        guest_evidence=fake,  # type: ignore[arg-type]
        verifier=fake,  # type: ignore[arg-type]
        participation=fake,  # type: ignore[arg-type]
    )


# --- state schema / default disabled ---------------------------------------


def test_runner_state_enum_and_default_disabled() -> None:
    assert RunnerStateV1.ADMITTED.value == "admitted"
    assert RunnerStateV1.COMPLETED.value == "completed"
    assert set(ALL_STATES) == set(STAGES) | {"blocked", "failed", "revoked"}
    assert RUNNER_ENABLED_DEFAULT is False
    assert runner_enabled() is False
    assert runner_enabled({}) is False
    assert runner_enabled({"enabled": False}) is False
    assert runner_enabled({"enabled": "true"}) is False
    assert runner_enabled({"enabled": True}) is True
    state = new_runner_job_state(JOB_ID, FP)
    assert state["kind"] == RUNNER_JOB_STATE_KIND
    assert state["schema_version"] == RUNNER_JOB_STATE_SCHEMA_VERSION
    assert state["stage"] == "admitted"
    assert state["enabled"] is False
    assert validate_runner_job_state(state) == state
    with pytest.raises(RunnerContractError, match="runner_disabled"):
        advance_runner_state(state, {"next": "preflight"})
    with pytest.raises(RunnerContractError, match="runner_disabled"):
        execute_runner_contract(state, _ports(_FakePorts()))


def test_runner_state_schema_rejects_unknown_version_fields_and_stage() -> None:
    state = _state()
    with pytest.raises(RunnerContractError, match="unsupported_schema_version"):
        validate_runner_job_state({**state, "schema_version": 2})
    with pytest.raises(RunnerContractError, match="invalid_schema"):
        validate_runner_job_state({**state, "kind": "Other"})
    with pytest.raises(RunnerContractError, match="unknown state fields"):
        validate_runner_job_state({**state, "mystery": 1})
    with pytest.raises(RunnerContractError, match="unknown_state"):
        validate_runner_job_state({**state, "stage": "teleported"})
    with pytest.raises(RunnerContractError, match="invalid_state"):
        validate_runner_job_state([])
    with pytest.raises(RunnerContractError, match="unknown_state"):
        validate_runner_transition("bogus", "preflight")
    with pytest.raises(RunnerContractError, match="unknown_state"):
        validate_runner_transition("admitted", "nowhere")


# --- strict transition table / valid full sequence -------------------------


def test_valid_full_sequence_strict_and_state_advance() -> None:
    for index in range(len(STAGES) - 1):
        current, nxt = STAGES[index], STAGES[index + 1]
        context: dict = {}
        approval_ctx = {"approval_id": "ap-1", "status": "active", "valid": True}
        intent_key = runner_idempotency_key(
            JOB_ID, FP, action="apply", artifact_digests={"binary": HEX, "contract": "d" * 64}
        )
        if nxt == "critiqued":
            context = {"critic_record": _critic_record()}
        elif nxt in ("gated", "approval_required"):
            context = {"gate": _gate()}
        elif nxt in ("approved", "apply_intent_recorded"):
            context = {
                "gate": _gate(),
                "approval": approval_ctx,
                "approval_verified": True,
            }
        elif nxt == "applied":
            context = {
                "gate": _gate(),
                "approval": approval_ctx,
                "approval_verified": True,
                "applied_record": {
                    "applied": True,
                    "artifact_sha256": HEX,
                    "idempotency_key": intent_key,
                },
            }
        elif nxt == "guest_evidence_recorded":
            context = {"applied": True, "guest_evidence": _evidence()}
        elif nxt == "verifier_verified":
            context = {
                "applied": True,
                "verifier_verified": True,
                "verifier_ref": "verify-1",
                "verifier_evidence": {
                    "verifier_verified": True,
                    "verdict_sha256": HEX,
                    "verifier_id": "verifier-1",
                },
            }
        elif nxt == "participation_recorded":
            context = {"applied": True, "verifier_verified": True, "participation_id": "part-1"}
        elif nxt == "completed":
            context = {"participation_recorded": True}
        assert validate_runner_transition(current, nxt, context) is True
        assert advance_runner_state(current, {"next": nxt, **context}) == nxt
    state = _advance_to("completed")
    assert state["stage"] == "completed"
    assert state["verifier_verified"] is True
    assert state["participation_recorded"] is True
    assert state["applied_record"] is not None
    assert state["apply_idempotency_key"] == runner_idempotency_key(
        JOB_ID, FP, action="apply", artifact_digests={"binary": HEX, "contract": "d" * 64}
    )
    json.dumps(state)  # plain JSON


def test_every_skip_and_backward_path_rejected() -> None:
    for i, current in enumerate(STAGES):
        for j, nxt in enumerate(STAGES):
            if j == i + 1:
                continue
            if j == i:
                if current in {"apply_intent_recorded"}:
                    continue
                if current in {"completed"}:
                    continue
                with pytest.raises(RunnerContractError):
                    validate_runner_transition(current, nxt, {})
                continue
            with pytest.raises(RunnerContractError):
                validate_runner_transition(
                    current, nxt, {"gate_passed": True, "approval_verified": True}
                )
    with pytest.raises(RunnerContractError, match="no_skip"):
        validate_runner_transition("admitted", "proposed", {})
    with pytest.raises(RunnerContractError, match="no_rollback"):
        validate_runner_transition("applied", "approved", {})


# --- guards: critic/gate/approval/guest/verifier/participation -------------


def test_gate_only_critic_and_critic_required() -> None:
    gate_only = {
        "authority": "gate_decision_record_not_critic",
        "mode": "gate_only",
        "judge_called": False,
        "verdict": {"ok": True, "stage": "gate"},
    }
    with pytest.raises(RunnerContractError, match="gate_only_critic_forbidden"):
        validate_runner_transition("proposed", "critiqued", {"critic_record": gate_only})
    with pytest.raises(RunnerContractError, match="critic_record_required"):
        validate_runner_transition("proposed", "critiqued", {"gate_passed": True})
    with pytest.raises(RunnerContractError, match="critic_record_required"):
        validate_runner_transition("proposed", "critiqued", {})
    assert (
        validate_runner_transition("proposed", "critiqued", {"critic_record": _critic_record()})
        is True
    )
    with pytest.raises(RunnerContractError, match="critic_record_required"):
        validate_runner_transition("proposed", "critiqued", {"critic_approved": True})


def test_gate_required_critic_alone_cannot_gate() -> None:
    with pytest.raises(RunnerContractError, match="gate_record_required"):
        validate_runner_transition("merged", "gated", {"critic_approved": True})
    with pytest.raises(RunnerContractError, match="gate_not_passed"):
        validate_runner_transition("merged", "gated", {"gate": {"accepted": False}})
    with pytest.raises(RunnerContractError, match="gate_record_required"):
        validate_runner_transition("merged", "gated", {"gate_passed": True})
    assert validate_runner_transition("merged", "gated", {"gate": _gate()}) is True
    assert validate_runner_transition("gated", "approval_required", {"gate": _gate()}) is True


def _approval_ctx(**extra) -> dict:
    record = {"approval_id": "ap-1", "status": "active", "valid": True}
    record.update(extra)
    return record


def _applied_ctx() -> dict:
    return {
        "gate": _gate(),
        "approval_verified": True,
        "approval": _approval_ctx(),
        "applied_record": {
            "applied": True,
            "artifact_sha256": HEX,
            "idempotency_key": "e" * 64,
        },
    }


def test_applied_requires_gate_and_valid_approval_rejects_expired_revoked_superseded() -> None:
    base = _applied_ctx()
    assert validate_runner_transition("apply_intent_recorded", "applied", base) is True
    for bad in (
        {},
        {"gate": _gate()},
        {"gate": _gate(), "approval_verified": True},
        {**base, "gate_passed": True, "approval": None},
        {**base, "expired": True},
        {**base, "revoked": True},
        {**base, "superseded": True},
        {**base, "approval_status": "expired"},
        {**base, "approval": _approval_ctx(expired=True)},
        {**base, "approval": {"approval_id": "ap-1", "status": "revoked", "valid": True}},
        {**base, "approval": {"approval_id": "ap-1", "status": "superseded", "valid": True}},
        {**base, "approval": {"valid": True}},
        {**base, "approval": None, "approval_verified": True},
        {**base, "applied_record": None},
        {**base, "applied_record": {"applied": True}},
        {**base, "applied_record": {"applied": True, "apply_ref": "arbitrary"}},
        {**base, "applied_record": {"applied": True, "artifact_sha256": HEX}},
        {**base, "applied_record": {"applied": True, "idempotency_key": "e" * 64}},
        {
            "applied": True,
            "gate_passed": True,
            "approval_verified": True,
            "approval": {"valid": True},
        },
    ):
        with pytest.raises(RunnerContractError):
            validate_runner_transition("apply_intent_recorded", "applied", bad)
    # guest-only evidence / gate-only critic / caller applied=true cannot substitute.
    with pytest.raises(RunnerContractError):
        validate_runner_transition(
            "apply_intent_recorded",
            "applied",
            {"guest_evidence": _evidence(), "critic_approved": True, "applied": True},
        )
    with pytest.raises(RunnerContractError, match="gate_only_critic_forbidden"):
        validate_runner_transition(
            "apply_intent_recorded",
            "applied",
            {
                **base,
                "critic_record": {
                    "authority": "gate_decision_record_not_critic",
                    "mode": "gate_only",
                    "judge_called": False,
                },
            },
        )


def test_r13_1_approval_time_windows_require_explicit_now_and_fail_closed() -> None:
    now = "2026-12-26T12:00:00Z"

    def ctx(approval_extra: dict | None = None, **extra) -> dict:
        approval = _approval_ctx(**(approval_extra or {}))
        out = {"gate": _gate(), "approval": approval, "approval_verified": True, **extra}
        return out

    # Past expiry / valid_until, future not_before/issued_at rejected with explicit now.
    for approval_extra, code in (
        ({"expires_at": "2026-12-26T11:59:59Z"}, "approval_expired"),
        ({"valid_until": "2026-12-26T11:59:59Z"}, "approval_expired"),
        ({"not_before": "2026-12-26T12:00:01Z"}, "approval_not_yet_valid"),
        ({"issued_at": "2026-12-26T12:00:01Z"}, "approval_not_yet_valid"),
    ):
        with pytest.raises(RunnerContractError, match=code):
            validate_runner_transition(
                "approval_required", "approved", ctx(approval_extra, now=now)
            )
    # Time-bounded approval without explicit now fails closed.
    for approval_extra in (
        {"expires_at": "2020-01-01T00:00:00Z"},
        {"valid_until": "2020-01-01T00:00:00Z"},
        {"not_before": "2026-12-26T12:00:00Z"},
        {"issued_at": "2026-12-26T12:00:00Z"},
    ):
        with pytest.raises(RunnerContractError, match="now_required"):
            validate_runner_transition("approval_required", "approved", ctx(approval_extra))
    # Valid window with explicit now (context / approval / approval context / state).
    valid = ctx(
        {"expires_at": "2026-12-26T13:00:00Z", "issued_at": "2026-12-26T00:00:00Z"}, now=now
    )
    assert validate_runner_transition("approval_required", "approved", valid) is True
    assert (
        validate_runner_transition(
            "approval_required",
            "approved",
            ctx({"expires_at": "2026-12-26T13:00:00Z", "now": now}),
        )
        is True
    )
    assert (
        validate_runner_transition(
            "approval_required",
            "approved",
            ctx({"expires_at": "2026-12-26T13:00:00Z"}, approval_context={"now": now}),
        )
        is True
    )
    assert (
        validate_runner_transition(
            "approval_required",
            "approved",
            ctx({"expires_at": "2026-12-26T13:00:00Z", "context": {"now": now}}),
        )
        is True
    )
    # State-provided now + stored time-bounded approval binding.
    state = _advance_to("approved")
    bounded = {
        **state,
        "now": now,
        "approval_binding": {**state["approval_binding"], "expires_at": "2026-12-26T13:00:00Z"},
    }
    assert (
        validate_runner_transition(
            "approved",
            "apply_intent_recorded",
            {
                "gate": _gate(),
                "approval": bounded["approval_binding"],
                "approval_verified": True,
                "now": now,
            },
        )
        is True
    )
    # Invalid timestamp format fails closed.
    with pytest.raises(RunnerContractError, match="approval_invalid_time"):
        validate_runner_transition(
            "approval_required", "approved", ctx({"expires_at": "not-a-time"}, now=now)
        )


def test_r13_2_caller_flags_and_opaque_refs_cannot_substitute_for_records() -> None:
    # verified=true + arbitrary verifier_ref cannot advance.
    with pytest.raises(RunnerContractError):
        validate_runner_transition(
            "guest_evidence_recorded",
            "verifier_verified",
            {"applied": True, "verified": True, "verifier_ref": "arbitrary-ref"},
        )
    with pytest.raises(RunnerContractError):
        validate_runner_transition(
            "guest_evidence_recorded",
            "verifier_verified",
            {"applied": True, "verifier_verified": True, "verifier_ref": "arbitrary-ref"},
        )
    with pytest.raises(RunnerContractError):
        validate_runner_transition(
            "guest_evidence_recorded",
            "verifier_verified",
            {
                "applied": True,
                "verified": True,
                "verifier_evidence": {"verified": True, "ref": "x"},
            },
        )
    assert (
        validate_runner_transition(
            "guest_evidence_recorded",
            "verifier_verified",
            {
                "applied": True,
                "verified": True,
                "verifier_evidence": {
                    "verified": True,
                    "verdict_sha256": HEX,
                    "signature": "sig-1",
                    "verifier_id": "verifier-1",
                },
            },
        )
        is True
    )
    # applied=true + booleans/arbitrary apply ref cannot advance.
    gate_and_approval = {
        "gate": _gate(),
        "approval_verified": True,
        "approval": _approval_ctx(),
    }
    for bad in (
        {
            "applied": True,
            "gate_passed": True,
            "approval_verified": True,
            "approval": {"valid": True},
        },
        {"applied": True, **gate_and_approval},
        {"applied": True, **gate_and_approval, "applied_record": {"applied": True}},
        {
            "applied": True,
            **gate_and_approval,
            "applied_record": {"applied": True, "apply_ref": "r-1"},
        },
        {**gate_and_approval, "applied_record": {"applied": True, "artifact_sha256": HEX}},
        {**gate_and_approval, "applied_record": {"applied": True, "idempotency_key": "e" * 64}},
    ):
        with pytest.raises(RunnerContractError):
            validate_runner_transition("apply_intent_recorded", "applied", bad)
    assert (
        validate_runner_transition(
            "apply_intent_recorded",
            "applied",
            {
                **gate_and_approval,
                "applied_record": {
                    "applied": True,
                    "artifact_sha256": HEX,
                    "idempotency_key": "e" * 64,
                    "receipt_id": "receipt-1",
                },
            },
        )
        is True
    )
    # gate_passed/approval_verified bare booleans are not enough without approval record.
    with pytest.raises(RunnerContractError, match="approval_record_required"):
        validate_runner_transition(
            "approved",
            "apply_intent_recorded",
            {"gate": _gate(), "gate_passed": True, "approval_verified": True},
        )
    with pytest.raises(RunnerContractError, match="gate_record_required"):
        validate_runner_transition("merged", "gated", {"gate_passed": True})


def test_guest_verifier_and_participation_guards() -> None:
    with pytest.raises(RunnerContractError, match="guest_evidence_required"):
        validate_runner_transition("applied", "guest_evidence_recorded", {"guest_evidence": {}})
    with pytest.raises(RunnerContractError, match="guest_evidence_required"):
        validate_runner_transition(
            "applied", "guest_evidence_recorded", {"guest_evidence_sha256": HEX}
        )
    with pytest.raises(RunnerContractError, match="guest_evidence_invalid"):
        validate_runner_transition(
            "applied", "guest_evidence_recorded", {"guest_evidence": {"verified": False}}
        )
    with pytest.raises(RunnerContractError, match="guest_only_cannot_verify"):
        validate_runner_transition(
            "applied",
            "guest_evidence_recorded",
            {"guest_evidence": {"verified": True, "applied": True}},
        )
    assert (
        validate_runner_transition(
            "applied", "guest_evidence_recorded", {"guest_evidence": _evidence()}
        )
        is True
    )
    with pytest.raises(RunnerContractError, match="caller_verified_forbidden"):
        validate_runner_transition(
            "guest_evidence_recorded", "verifier_verified", {"applied": True, "verified": True}
        )
    with pytest.raises(
        RunnerContractError, match="verifier_evidence_required|caller_verified_forbidden"
    ):
        validate_runner_transition(
            "guest_evidence_recorded",
            "verifier_verified",
            {"verified": True, "verifier_ref": "arbitrary-ref"},
        )
    with pytest.raises(RunnerContractError, match="verifier_evidence_required"):
        validate_runner_transition("guest_evidence_recorded", "verifier_verified", {})
    with pytest.raises(RunnerContractError, match="verifier_evidence_required"):
        validate_runner_transition(
            "guest_evidence_recorded",
            "verifier_verified",
            {"applied": True, "verifier_verified": True},
        )
    with pytest.raises(RunnerContractError, match="verifier_evidence_invalid"):
        validate_runner_transition(
            "guest_evidence_recorded",
            "verifier_verified",
            {
                "applied": True,
                "verified": True,
                "verifier_evidence": {"verified": True, "verifier_ref": "arbitrary-ref"},
            },
        )
    structured_verifier = {
        "applied": True,
        "verifier_verified": True,
        "verifier_ref": "verify-1",
        "verifier_evidence": {
            "verifier_verified": True,
            "verdict_sha256": HEX,
            "verifier_id": "verifier-1",
        },
    }
    assert (
        validate_runner_transition(
            "guest_evidence_recorded", "verifier_verified", structured_verifier
        )
        is True
    )
    assert (
        validate_runner_transition(
            "guest_evidence_recorded",
            "verifier_verified",
            {
                "applied": True,
                "verified": True,
                "verifier_evidence": {"verdict_sha256": HEX, "verified": True},
            },
        )
        is True
    )
    # participation_recorded requires applied + verifier_verified + participation evidence.
    with pytest.raises(RunnerContractError, match="applied_required"):
        validate_runner_transition(
            "verifier_verified", "participation_recorded", {"participation_id": "part-1"}
        )
    with pytest.raises(RunnerContractError, match="verifier_required"):
        validate_runner_transition(
            "verifier_verified",
            "participation_recorded",
            {"applied": True, "participation_id": "part-1"},
        )
    with pytest.raises(RunnerContractError, match="participation_required"):
        validate_runner_transition(
            "verifier_verified",
            "participation_recorded",
            {"applied": True, "verifier_verified": True},
        )
    assert (
        validate_runner_transition(
            "verifier_verified",
            "participation_recorded",
            {"applied": True, "verifier_verified": True, "participation_id": "part-1"},
        )
        is True
    )
    with pytest.raises(RunnerContractError):
        validate_runner_transition(
            "guest_evidence_recorded",
            "verifier_verified",
            {"guest_evidence": _evidence(), "guest_evidence_recorded": True},
        )
    with pytest.raises(RunnerContractError, match="empty|invalid"):
        validate_runner_transition(
            "verifier_verified",
            "participation_recorded",
            {"applied": True, "verifier_verified": True, "participation_id": "  "},
        )


# --- blocked / failed / revoked / retry / recovery -------------------------


def test_blocked_resume_only_same_stage_and_failed_revoked_terminals() -> None:
    state = _advance_to("merged")
    blocked = advance_runner_state(state, {"next": "blocked", "reason": "operator pause"})
    assert blocked["stage"] == "blocked" and blocked["blocked_from"] == "merged"
    with pytest.raises(RunnerContractError, match="no_skip_resume|resume_stage"):
        advance_runner_state(blocked, {"next": "gated", "resume_stage": "gated"})
    with pytest.raises(RunnerContractError, match="no_skip_resume"):
        advance_runner_state(
            blocked, {"next": "gated", "resume_stage": "merged", "blocked_from": "merged"}
        )
    resumed = advance_runner_state(blocked, {"next": "merged", "resume_stage": "merged"})
    assert resumed["stage"] == "merged" and resumed["blocked_from"] is None
    failed = advance_runner_state(resumed, {"next": "failed", "failure_class": "runner_crash"})
    assert failed["stage"] == "failed" and failed["failure_class"] == "runner_crash"
    with pytest.raises(RunnerContractError, match="terminal_state"):
        advance_runner_state(failed, {"next": "admitted"})
    with pytest.raises(RunnerContractError, match="terminal_state"):
        advance_runner_state(failed, {"next": "gated"})
    revoked = advance_runner_state(failed, {"next": "revoked", "reason": "policy"})
    assert revoked["stage"] == "revoked" and revoked["revoked_reason"] == "policy"
    with pytest.raises(RunnerContractError, match="terminal_state"):
        advance_runner_state(revoked, {"next": "admitted"})
    with pytest.raises(RunnerContractError, match="revocation_reason_required"):
        advance_runner_state(resumed, {"next": "revoked"})
    with pytest.raises(RunnerContractError, match="failure_class_required"):
        advance_runner_state(resumed, {"next": "failed"})


def test_retry_preserves_failure_and_apply_intent_no_fake_rollback() -> None:
    state = _advance_to("apply_intent_recorded")
    key = state["apply_idempotency_key"]
    # reset/rollback is always forbidden.
    with pytest.raises(RunnerContractError, match="fake_rollback_forbidden"):
        advance_runner_state(
            state, {"next": "failed", "failure_class": "apply_timeout", "reset": True}
        )
    failed = advance_runner_state(state, {"next": "failed", "failure_class": "apply_timeout"})
    assert failed["stage"] == "failed"
    assert failed["apply_idempotency_key"] == key
    assert failed["apply_intent"] is not None
    with pytest.raises(RunnerContractError, match="retry_not_authorized"):
        retry_runner_state(failed, {})
    with pytest.raises(RunnerContractError, match="fake_rollback_forbidden"):
        retry_runner_state(failed, {"retry_authorized": True, "clear_failure": True})
    retried = retry_runner_state(failed, {"retry_authorized": True})
    assert retried["stage"] == "admitted"
    assert retried["retry_count"] == 1
    assert retried["attempt"] == 2
    assert retried["failure_history"][-1]["failure_class"] == "apply_timeout"
    assert retried["apply_idempotency_key"] == key
    assert retried["apply_intent"] is not None
    # Recovered state cannot rollback or re-apply recorded intent.
    applied = _advance_to("applied")
    with pytest.raises(RunnerContractError, match="no_rollback|destructive_replay"):
        recover_runner_state(applied, {"next": "apply_intent_recorded"})
    with pytest.raises(RunnerContractError, match="destructive_replay_forbidden"):
        recover_runner_state(applied, {"next": "applied"})
    with pytest.raises(RunnerContractError, match="fake_rollback_forbidden"):
        recover_runner_state(applied, {"rollback": True})
    with pytest.raises(RunnerContractError, match="recovery_invalid"):
        recover_runner_state(applied, {"apply": True})
    with pytest.raises(RunnerContractError, match="caller_applied_forbidden"):
        recover_runner_state(_advance_to("merged"), {"applied": True})
    with pytest.raises(RunnerContractError, match="caller_verified_forbidden"):
        recover_runner_state(_advance_to("applied"), {"verified": True})
    unchanged = recover_runner_state(applied)
    assert unchanged == applied


def test_idempotency_key_stable_and_apply_intent_replay() -> None:
    key1 = runner_idempotency_key(JOB_ID, FP, action="apply", artifact_digests={"binary": HEX})
    key2 = runner_idempotency_key(JOB_ID, FP, action="apply", artifact_digests={"binary": HEX})
    assert key1 == key2 and len(key1) == 64
    assert key1 != runner_idempotency_key(
        JOB_ID, FP, action="guest", artifact_digests={"binary": HEX}
    )
    assert key1 != runner_idempotency_key(
        JOB_ID, FP, action="apply", artifact_digests={"binary": "e" * 64}
    )
    state = _advance_to("approved")
    with pytest.raises(RunnerContractError, match="idempotency_key_mismatch"):
        advance_runner_state(state, {"next": "apply_intent_recorded", "idempotency_key": "f" * 64})
    recorded = advance_runner_state(state, {"next": "apply_intent_recorded"})
    assert recorded["apply_idempotency_key"] == runner_idempotency_key(
        JOB_ID, FP, action="apply", artifact_digests={"binary": HEX, "contract": "d" * 64}
    )
    replay = advance_runner_state(
        recorded,
        {"next": "apply_intent_recorded", "idempotency_key": recorded["apply_idempotency_key"]},
    )
    assert replay == recorded
    with pytest.raises(RunnerContractError, match="idempotency_key_mismatch"):
        advance_runner_state(
            recorded, {"next": "apply_intent_recorded", "idempotency_key": "e" * 64}
        )


# --- redaction / secrets ----------------------------------------------------


def test_secrets_and_sealed_data_rejected_and_redacted() -> None:
    for key in ("password", "api_key", "sealed_notes", "hidden_truth", "oracle_answer"):
        with pytest.raises(RunnerContractError, match="secret_or_sealed_forbidden"):
            validate_runner_job_state({**_state(), key: "x"})
    with pytest.raises(RunnerContractError, match="secret_or_sealed_forbidden"):
        validate_runner_job_state({**_state(), "failure_class": "Bearer abcdef"})
    with pytest.raises(RunnerContractError, match="secret_or_sealed_forbidden"):
        validate_runner_transition("admitted", "preflight", {"hidden_truth_included": True})
    assert (
        validate_runner_transition(
            "admitted", "preflight", {"hidden_truth_included": False, "sealed_visible": False}
        )
        is True
    )
    raw = {
        "job_id": JOB_ID,
        "password": "hunter2",
        "nested": {"api_key": "abc", "token": "Bearer xyz", "safe": "ok"},
    }
    redacted = redact_runner_state(raw)
    assert redacted["password"] == "<redacted>"
    assert redacted["nested"]["api_key"] == "<redacted>"
    assert redacted["nested"]["token"] == "<redacted>"
    assert redacted["nested"]["safe"] == "ok"
    assert "Bearer" not in json.dumps(redacted)
    # valid states/logs contain no secret values/sealed fields
    state = _advance_to("completed")
    assert "sealed" not in json.dumps(state).casefold()
    assert "password" not in json.dumps(state).casefold()


# --- fake ports / execute ---------------------------------------------------


def test_protocol_ports_and_fake_runner_full_sequence() -> None:
    fake = _FakePorts()
    ports = _ports(fake)
    assert isinstance(fake, PromptBuilder)
    assert isinstance(fake, GatedPromptService)
    assert isinstance(fake, ApprovalPort)
    assert isinstance(fake, ApplyPort)
    assert isinstance(fake, GuestEvidencePort)
    assert isinstance(fake, VerifierPort)
    assert isinstance(fake, ParticipationPort)
    result = execute_runner_contract(_state(), ports, request={"job_id": JOB_ID})
    assert result["stage"] == "completed"
    assert result["kind"] == RUNNER_JOB_STATE_KIND
    assert fake.calls == [
        "prompt",
        "gated_prompt",
        "approval",
        "apply",
        "guest",
        "verifier",
        "participation",
    ]
    assert fake.apply_keys == [result["apply_idempotency_key"]]
    assert len(fake.apply_effects) == 1
    json.dumps(result)


def test_execute_default_disabled_and_recovery_skips_duplicate_apply() -> None:
    fake = _FakePorts()
    with pytest.raises(RunnerContractError, match="runner_disabled"):
        execute_runner_contract(_state(enabled=False), _ports(fake))
    assert fake.calls == []
    # Enabled via explicit config may start from disabled state only if config enables.
    disabled = _state(enabled=False)
    result = execute_runner_contract(disabled, _ports(_FakePorts()), config={"enabled": True})
    assert result["stage"] == "completed"
    # Restart from applied state: apply port must not be called again.
    applied = _advance_to("applied")
    fake2 = _FakePorts()
    fake2.apply = lambda *a, **k: (_ for _ in ()).throw(AssertionError("apply re-called"))  # type: ignore[method-assign]
    resumed = execute_runner_contract(applied, _ports(fake2))
    assert resumed["stage"] == "completed"
    assert "apply" not in fake2.calls
    assert resumed["apply_idempotency_key"] == applied["apply_idempotency_key"]
    # Restart from apply_intent_recorded reuses the same stable idempotency key.
    intent = _advance_to("apply_intent_recorded")
    fake3 = _FakePorts()
    resumed3 = execute_runner_contract(intent, _ports(fake3))
    assert resumed3["stage"] == "completed"
    assert fake3.apply_keys == [intent["apply_idempotency_key"]]
    assert len(fake3.apply_effects) == 1


def test_execute_rejects_apply_failure_and_caller_verifier_claim() -> None:
    fake = _FakePorts()
    fake.fail_apply = True
    with pytest.raises(RunnerContractError, match="apply_failed"):
        execute_runner_contract(_state(), _ports(fake))
    fake2 = _FakePorts()
    fake2.verifier_result = {"verified": True, "caller": True}
    with pytest.raises(RunnerContractError, match="verifier_not_verified"):
        execute_runner_contract(_state(), _ports(fake2))


def test_recover_blocked_resume_and_state_immutability() -> None:
    state = _advance_to("merged")
    blocked = advance_runner_state(state, {"next": "blocked", "reason": "pause"})
    recovered = recover_runner_state(blocked, {"next": "merged", "resume_stage": "merged"})
    assert recovered["stage"] == "merged"
    assert recover_runner_state(recovered) == recovered
    snapshot = copy.deepcopy(recovered)
    advance_runner_state(recovered, {"next": "gated", "gate": _gate()})
    assert recovered == snapshot
