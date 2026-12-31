"""NON-PRODUCTION reference model for R-W2 durable claim / apply boundary.

This module is a design/reference model only:
- It is NOT wired into execute_s1_job, the Jobs CLI, the S1 engine, or any runner.
- It performs no filesystem, database, subprocess, network, or real Apply operations.
- Store, authorization, clock and executor behavior are injected protocols.
- It never claims exactly-once Apply. The reference semantics are at-most-once
  attempt plus ambiguous-outcome quarantine; APPLYING / OUTCOME_UNKNOWN are never
  automatically retried or replayed.

M1 D1-D7 are DECIDED for the minimum Jobs Service Guard (#455 comment
7999667354; snapshot decision reference #448 comment 7999704790). This module
remains a non-production reference aligned to that decision: the policy switches
below are pinned to the conservative D1-D7 defaults (authorize at claim and
before intent, reclaim only no-intent CLAIMED, intent recovery quarantine,
at-most-once + manual reconciliation only). REFERENCE_MODEL_ONLY stays True; no
production service/database/engine wiring or exactly-once claim is made.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any, Protocol

REFERENCE_MODEL_ONLY = True
RECORD_SCHEMA_VERSION = "rw2-claim-record-v1"
INTENT_SCHEMA_VERSION = "rw2-apply-intent-v1"
OUTCOME_SCHEMA_VERSION = "rw2-execution-outcome-v1"

# Crash-injection point names (called through an injected CrashHook).
BEFORE_CLAIM = "before_claim"
AFTER_CLAIM = "after_claim"
BEFORE_INTENT = "before_intent_write"
AFTER_INTENT = "after_intent_write"
BEFORE_APPLYING = "before_applying_write"
AFTER_APPLYING = "after_applying_write"
BEFORE_EXECUTOR = "before_executor"
AFTER_EXECUTOR = "after_executor"
BEFORE_OUTCOME_RECORDED = "before_outcome_recorded_write"
AFTER_OUTCOME_RECORDED = "after_outcome_recorded"
BEFORE_TERMINAL = "before_terminal_write"
AFTER_TERMINAL = "after_terminal_write"
BEFORE_UNKNOWN = "before_unknown_write"
AFTER_UNKNOWN = "after_unknown"
BEFORE_QUARANTINE = "before_quarantine_write"
AFTER_QUARANTINE = "after_quarantine_write"

CRASH_POINTS = (
    BEFORE_CLAIM,
    AFTER_CLAIM,
    BEFORE_INTENT,
    AFTER_INTENT,
    BEFORE_APPLYING,
    AFTER_APPLYING,
    BEFORE_EXECUTOR,
    AFTER_EXECUTOR,
    BEFORE_OUTCOME_RECORDED,
    AFTER_OUTCOME_RECORDED,
    BEFORE_TERMINAL,
    AFTER_TERMINAL,
    BEFORE_UNKNOWN,
    AFTER_UNKNOWN,
    BEFORE_QUARANTINE,
    AFTER_QUARANTINE,
)
UNKNOWN_OUTCOME_CRASH_POINTS = (
    BEFORE_UNKNOWN,
    AFTER_UNKNOWN,
    BEFORE_QUARANTINE,
    AFTER_QUARANTINE,
)


class ClaimState(StrEnum):
    READY = "READY"
    CLAIMED = "CLAIMED"
    APPLY_INTENT_DURABLE = "APPLY_INTENT_DURABLE"
    APPLYING = "APPLYING"
    OUTCOME_RECORDED = "OUTCOME_RECORDED"
    TERMINAL = "TERMINAL"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
    QUARANTINED = "QUARANTINED"


ALLOWED_TRANSITIONS: dict[ClaimState, frozenset[ClaimState]] = {
    ClaimState.READY: frozenset({ClaimState.CLAIMED}),
    ClaimState.CLAIMED: frozenset({ClaimState.READY, ClaimState.APPLY_INTENT_DURABLE}),
    ClaimState.APPLY_INTENT_DURABLE: frozenset({ClaimState.APPLYING, ClaimState.OUTCOME_UNKNOWN}),
    ClaimState.APPLYING: frozenset({ClaimState.OUTCOME_RECORDED, ClaimState.OUTCOME_UNKNOWN}),
    ClaimState.OUTCOME_RECORDED: frozenset({ClaimState.TERMINAL}),
    ClaimState.OUTCOME_UNKNOWN: frozenset({ClaimState.QUARANTINED, ClaimState.TERMINAL}),
    ClaimState.QUARANTINED: frozenset({ClaimState.TERMINAL}),
    ClaimState.TERMINAL: frozenset(),
}


class Rw2StoreError(RuntimeError):
    """Simulated CAS/disk/store unavailability. No automatic retry is attempted."""


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def domain_sha256(domain: str, value: Any) -> str:
    return sha256_hex(domain + "\n" + canonical_json(value))


@dataclass(frozen=True)
class JobExecutionBinding:
    job_id: str
    job_request_fingerprint: str
    contract_sha256: str
    case_set_sha256: str
    strategy_sha256: str
    approval_binding_sha256: str
    policy_sha256: str | None = None

    def lineage_sha256(self) -> str:
        return domain_sha256(
            "Rw2JobExecutionBindingV1",
            {
                "job_id": self.job_id,
                "job_request_fingerprint": self.job_request_fingerprint,
                "contract_sha256": self.contract_sha256,
                "case_set_sha256": self.case_set_sha256,
                "strategy_sha256": self.strategy_sha256,
                "approval_binding_sha256": self.approval_binding_sha256,
                "policy_sha256": self.policy_sha256,
            },
        )


@dataclass(frozen=True)
class AuthorizationDecision:
    authorized: bool
    binding_sha256: str
    approval_binding_sha256: str
    reason_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ApplyIntent:
    claim_id: str
    binding_sha256: str
    operation_id: str
    idempotency_key: str
    attempt_id: str
    fencing_token: int
    approval_binding_sha256: str
    authorization_binding_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "binding_sha256": self.binding_sha256,
            "operation_id": self.operation_id,
            "idempotency_key": self.idempotency_key,
            "attempt_id": self.attempt_id,
            "fencing_token": self.fencing_token,
            "approval_binding_sha256": self.approval_binding_sha256,
            "authorization_binding_sha256": self.authorization_binding_sha256,
        }

    def intent_sha256(self) -> str:
        return domain_sha256("Rw2ApplyIntentV1", self.to_dict())


@dataclass(frozen=True)
class ExecutionOutcome:
    status: str
    operation_id: str
    result_digest: str = ""
    reason_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ClaimRecord:
    claim_id: str
    job_id: str
    binding: JobExecutionBinding
    state: ClaimState
    owner_id: str
    fencing_token: int
    lease_ttl_s: int
    lease_expires_at: int
    version: int
    attempt_id: str | None = None
    idempotency_key: str | None = None
    intent_sha256: str | None = None
    operation_id: str | None = None
    outcome: dict[str, Any] | None = None
    reason_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Rw2Policy:
    authorize_at_claim: bool = True
    authorize_before_intent: bool = True
    allow_reclaim_claimed_without_intent: bool = True
    lease_ttl_s: int = 60
    intent_recovery: str = "quarantine"


@dataclass(frozen=True)
class Rw2Result:
    ok: bool
    state: str
    claim_id: str | None
    job_id: str
    executor_invoked: int
    reason_codes: tuple[str, ...] = ()
    outcome: dict[str, Any] | None = None
    operation_id: str | None = None
    idempotency_key: str | None = None
    intent_sha256: str | None = None
    version: int | None = None
    attempt_id: str | None = None
    fencing_token: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "state": self.state,
            "claim_id": self.claim_id,
            "job_id": self.job_id,
            "executor_invoked": self.executor_invoked,
            "reason_codes": list(self.reason_codes),
            "outcome": self.outcome,
            "operation_id": self.operation_id,
            "idempotency_key": self.idempotency_key,
            "intent_sha256": self.intent_sha256,
            "version": self.version,
            "attempt_id": self.attempt_id,
            "fencing_token": self.fencing_token,
        }


class ClaimStore(Protocol):
    def load(self, job_id: str) -> ClaimRecord | None: ...

    def compare_and_set(
        self, job_id: str, expected_version: int | None, new_record: ClaimRecord
    ) -> tuple[bool, ClaimRecord]: ...


class AuthorizationCheck(Protocol):
    def authorize(
        self, binding: JobExecutionBinding, approval_record: Any, now: int
    ) -> AuthorizationDecision: ...


class Executor(Protocol):
    def apply(self, intent: ApplyIntent, binding: JobExecutionBinding) -> ExecutionOutcome: ...


class Clock(Protocol):
    def now(self) -> int: ...


class CrashHook(Protocol):
    def hit(self, point: str) -> None: ...


class InvariantError(ValueError):
    """A claim record violates the reference state/field invariants."""


def validate_record(record: ClaimRecord) -> None:
    if not isinstance(record, ClaimRecord):
        raise InvariantError("record_type_invalid")
    if record.state not in ClaimState.__members__.values():
        raise InvariantError("record_state_invalid")
    required_text = (
        "claim_id",
        "job_id",
        "owner_id",
        "attempt_id",
    )
    if any(not isinstance(getattr(record, name), str) for name in required_text):
        raise InvariantError("record_text_field_invalid")
    if not record.claim_id or not record.job_id or not record.attempt_id:
        raise InvariantError("record_required_field_empty")
    if record.binding.job_id != record.job_id:
        raise InvariantError("record_binding_job_mismatch")
    expected_claim_id = (
        "clm_" + sha256_hex(record.job_id + chr(10) + record.binding.lineage_sha256())[:16]
    )
    if record.claim_id != expected_claim_id:
        raise InvariantError("record_claim_id_mismatch")
    if not isinstance(record.fencing_token, int) or record.fencing_token < 1:
        raise InvariantError("record_fencing_token_invalid")
    if not isinstance(record.version, int) or record.version < 1:
        raise InvariantError("record_version_invalid")
    expected_attempt = "att_" + sha256_hex(f"{record.claim_id}:{record.fencing_token}")[:16]
    if record.attempt_id != expected_attempt:
        raise InvariantError("record_attempt_id_mismatch")
    post_intent = record.state in (
        ClaimState.APPLY_INTENT_DURABLE,
        ClaimState.APPLYING,
        ClaimState.OUTCOME_RECORDED,
        ClaimState.OUTCOME_UNKNOWN,
        ClaimState.QUARANTINED,
        ClaimState.TERMINAL,
    )
    if post_intent:
        if not record.intent_sha256 or not record.operation_id or not record.idempotency_key:
            raise InvariantError("record_intent_fields_missing")
    if record.state in (ClaimState.OUTCOME_RECORDED, ClaimState.TERMINAL):
        if not isinstance(record.outcome, dict) or not record.outcome:
            raise InvariantError("record_outcome_missing")
    elif record.outcome is not None:
        raise InvariantError("record_unexpected_outcome")
    if record.state == ClaimState.READY:
        if record.owner_id != "":
            raise InvariantError("record_ready_owner_not_cleared")
        if record.intent_sha256 is not None:
            raise InvariantError("record_ready_has_intent")
    if record.state == ClaimState.CLAIMED and not record.owner_id:
        raise InvariantError("record_claimed_owner_missing")
    if record.state == ClaimState.TERMINAL and record.outcome is not None:
        pass


def _transition(record: ClaimRecord, new_state: ClaimState, **updates: Any) -> ClaimRecord:
    if new_state not in ALLOWED_TRANSITIONS[record.state]:
        raise ValueError(f"invalid_transition:{record.state.value}->{new_state.value}")
    validate_record(record)
    updated = replace(record, state=new_state, version=record.version + 1, **updates)
    validate_record(updated)
    return updated


class ClaimCoordinator:
    """Reference coordinator over injected store/authorization/executor/clock.

    State transitions are only persisted through ClaimStore.compare_and_set, so a
    single writer wins per version. The linearization point is the durable
    APPLY_INTENT_DURABLE record. After that point, crash recovery quarantines rather
    than replaying; no exactly-once guarantee is made.
    """

    def __init__(
        self,
        *,
        store: ClaimStore,
        authorization: AuthorizationCheck | None,
        executor: Executor | None,
        clock: Clock,
        policy: Rw2Policy | None = None,
        crash_hook: CrashHook | None = None,
    ) -> None:
        self.store = store
        self.authorization = authorization
        self.executor = executor
        self.clock = clock
        self.policy = policy or Rw2Policy()
        self.crash_hook = crash_hook

    def _hit(self, point: str) -> None:
        if self.crash_hook is not None:
            self.crash_hook.hit(point)

    def claim_id_for(self, binding: JobExecutionBinding) -> str:
        return "clm_" + sha256_hex(binding.job_id + "\n" + binding.lineage_sha256())[:16]

    def _attempt_id(self, claim_id: str, epoch: int) -> str:
        return "att_" + sha256_hex(f"{claim_id}:{epoch}")[:16]

    def _intent_for(self, record: ClaimRecord) -> ApplyIntent:
        attempt = record.attempt_id or self._attempt_id(record.claim_id, record.fencing_token)
        operation_id = (
            "op_"
            + sha256_hex(record.claim_id + ":" + record.binding.lineage_sha256() + ":" + attempt)[
                :16
            ]
        )
        idempotency_key = "idem_" + sha256_hex(record.claim_id + ":" + operation_id)[:24]
        return ApplyIntent(
            claim_id=record.claim_id,
            binding_sha256=record.binding.lineage_sha256(),
            operation_id=operation_id,
            idempotency_key=idempotency_key,
            attempt_id=attempt,
            fencing_token=record.fencing_token,
            approval_binding_sha256=record.binding.approval_binding_sha256,
            authorization_binding_sha256=record.binding.lineage_sha256(),
        )

    def _authorize(
        self, binding: JobExecutionBinding, approval_record: Any
    ) -> tuple[bool, list[str]]:
        if self.authorization is None:
            return False, ["authorization_unavailable"]
        try:
            decision = self.authorization.authorize(binding, approval_record, self.clock.now())
        except Exception:  # noqa: BLE001 - authorization failure is fail-closed
            return False, ["authorization_unavailable"]
        reasons: list[str] = []
        if not isinstance(decision, AuthorizationDecision):
            return False, ["authorization_decision_invalid"]
        if not decision.authorized:
            reasons.append("authorization_denied")
            reasons.extend(decision.reason_codes or ("authorization_denied",))
            return False, sorted(set(reasons))
        if decision.binding_sha256 != binding.lineage_sha256():
            reasons.append("authorization_binding_mismatch")
        if decision.approval_binding_sha256 != binding.approval_binding_sha256:
            reasons.append("authorization_approval_binding_mismatch")
        return not reasons, sorted(set(reasons))

    def _result(
        self,
        record: ClaimRecord | None,
        *,
        ok: bool,
        state: str | None = None,
        executor_invoked: int = 0,
        reason_codes: tuple[str, ...] | list[str] = (),
        job_id: str,
    ) -> Rw2Result:
        if record is not None:
            validate_record(record)
        return Rw2Result(
            ok=ok,
            state=state if state is not None else (record.state.value if record else "NO_CLAIM"),
            claim_id=record.claim_id if record else None,
            job_id=job_id,
            executor_invoked=executor_invoked,
            reason_codes=tuple(reason_codes),
            outcome=record.outcome if record else None,
            operation_id=record.operation_id if record else None,
            idempotency_key=record.idempotency_key if record else None,
            intent_sha256=record.intent_sha256 if record else None,
            version=record.version if record else None,
            attempt_id=record.attempt_id if record else None,
            fencing_token=record.fencing_token if record else None,
        )

    def _cas(
        self, job_id: str, expected_version: int | None, candidate: ClaimRecord
    ) -> tuple[bool, ClaimRecord]:
        validate_record(candidate)
        ok, stored = self.store.compare_and_set(job_id, expected_version, candidate)
        if not isinstance(stored, ClaimRecord):
            raise InvariantError("cas_returned_non_record")
        if stored.job_id != job_id:
            raise InvariantError("cas_returned_foreign_job")
        validate_record(stored)
        if ok:
            if (
                stored.version != candidate.version
                or stored.state != candidate.state
                or stored.binding.lineage_sha256() != candidate.binding.lineage_sha256()
            ):
                raise InvariantError("cas_returned_mismatched_winner")
        return ok, stored

    def _new_claim(self, binding: JobExecutionBinding, owner_id: str, now: int) -> ClaimRecord:
        claim_id = self.claim_id_for(binding)
        epoch = 1
        return ClaimRecord(
            claim_id=claim_id,
            job_id=binding.job_id,
            binding=binding,
            state=ClaimState.CLAIMED,
            owner_id=owner_id,
            fencing_token=epoch,
            lease_ttl_s=self.policy.lease_ttl_s,
            lease_expires_at=now + self.policy.lease_ttl_s,
            version=1,
            attempt_id=self._attempt_id(claim_id, epoch),
        )

    def _quarantine(self, record: ClaimRecord, reason: str) -> ClaimRecord:
        current = record
        if current.state in (ClaimState.APPLY_INTENT_DURABLE, ClaimState.APPLYING):
            self._hit(BEFORE_UNKNOWN)
            current = _transition(current, ClaimState.OUTCOME_UNKNOWN, reason_codes=(reason,))
            ok, stored = self._cas(current.job_id, current.version - 1, current)
            if not ok:
                current = stored
            self._hit(AFTER_UNKNOWN)
            record = current
        elif current.state == ClaimState.OUTCOME_UNKNOWN:
            record = current
        elif current.state != ClaimState.QUARANTINED:
            return current
        if record.state == ClaimState.OUTCOME_UNKNOWN:
            self._hit(BEFORE_QUARANTINE)
            target = _transition(record, ClaimState.QUARANTINED, reason_codes=(reason,))
            ok, stored = self._cas(record.job_id, record.version, target)
            self._hit(AFTER_QUARANTINE)
            return stored
        return record

    def submit(
        self, binding: JobExecutionBinding, approval_record: Any, owner_id: str
    ) -> Rw2Result:
        job_id = binding.job_id
        if not owner_id:
            return Rw2Result(False, "REJECTED", None, job_id, 0, ("owner_id_required",))
        self._hit(BEFORE_CLAIM)
        if self.policy.authorize_at_claim:
            ok, reasons = self._authorize(binding, approval_record)
            if not ok:
                return Rw2Result(False, "REJECTED", None, job_id, 0, tuple(reasons))
        existing = self.store.load(job_id)
        if (
            existing is not None
            and existing.state != ClaimState.READY
            and existing.binding.lineage_sha256() != binding.lineage_sha256()
        ):
            return self._result(
                existing,
                ok=False,
                executor_invoked=0,
                reason_codes=("binding_mismatch_existing_claim",),
                job_id=job_id,
            )
        now = self.clock.now()
        record: ClaimRecord
        if existing is None:
            candidate = self._new_claim(binding, owner_id, now)
            ok, stored = self._cas(job_id, None, candidate)
            if not ok:
                return self._result(
                    stored,
                    ok=False,
                    executor_invoked=0,
                    reason_codes=("claim_conflict",),
                    job_id=job_id,
                )
            record = stored
        elif existing.state == ClaimState.READY:
            candidate = self._new_claim(binding, owner_id, now)
            candidate = replace(
                candidate,
                fencing_token=existing.fencing_token + 1,
                version=existing.version + 1,
                attempt_id=self._attempt_id(candidate.claim_id, existing.fencing_token + 1),
            )
            ok, stored = self._cas(job_id, existing.version, candidate)
            if not ok:
                return self._result(
                    stored,
                    ok=False,
                    executor_invoked=0,
                    reason_codes=("claim_conflict",),
                    job_id=job_id,
                )
            record = stored
        elif existing.state == ClaimState.CLAIMED:
            if (
                existing.lease_expires_at > now
                or not self.policy.allow_reclaim_claimed_without_intent
            ):
                return self._result(
                    existing,
                    ok=False,
                    executor_invoked=0,
                    reason_codes=("claim_held",),
                    job_id=job_id,
                )
            candidate = replace(
                existing,
                owner_id=owner_id,
                fencing_token=existing.fencing_token + 1,
                lease_expires_at=now + self.policy.lease_ttl_s,
                version=existing.version + 1,
                attempt_id=self._attempt_id(existing.claim_id, existing.fencing_token + 1),
            )
            ok, stored = self._cas(job_id, existing.version, candidate)
            if not ok:
                return self._result(
                    stored,
                    ok=False,
                    executor_invoked=0,
                    reason_codes=("claim_conflict",),
                    job_id=job_id,
                )
            record = stored
        elif existing.state in (
            ClaimState.APPLY_INTENT_DURABLE,
            ClaimState.APPLYING,
            ClaimState.OUTCOME_UNKNOWN,
        ):
            reason = (
                "in_doubt_claim_quarantined"
                if existing.state != ClaimState.OUTCOME_UNKNOWN
                else "unknown_outcome_quarantined"
            )
            quarantined = self._quarantine(existing, reason)
            return self._result(
                quarantined,
                ok=False,
                executor_invoked=0,
                reason_codes=(reason, "no_auto_retry"),
                job_id=job_id,
            )
        elif existing.state == ClaimState.OUTCOME_RECORDED:
            target = _transition(existing, ClaimState.TERMINAL)
            ok, stored = self._cas(job_id, existing.version, target)
            record = stored if ok else stored
            return self._result(
                record,
                ok=True,
                executor_invoked=0,
                reason_codes=("duplicate_request_existing_outcome",),
                job_id=job_id,
            )
        else:  # TERMINAL or QUARANTINED: never re-execute
            return self._result(
                existing,
                ok=existing.state == ClaimState.TERMINAL,
                executor_invoked=0,
                reason_codes=("duplicate_request_no_reexecution",),
                job_id=job_id,
            )
        self._hit(AFTER_CLAIM)
        # CLJ1-RW2: optional second approval checkpoint immediately before durable intent.
        if self.policy.authorize_before_intent:
            now = self.clock.now()
            ok, reasons = self._authorize(binding, approval_record)
            if not ok or binding.lineage_sha256() != record.binding.lineage_sha256():
                current = record
                if current.state == ClaimState.CLAIMED:
                    released = _transition(
                        current,
                        ClaimState.READY,
                        owner_id="",
                        reason_codes=("authorization_revoked",),
                    )
                    self._cas(job_id, current.version, released)
                return self._result(
                    record,
                    ok=False,
                    executor_invoked=0,
                    reason_codes=tuple(reasons or ["binding_changed"]),
                    job_id=job_id,
                )
        if self.executor is None:
            return self._result(
                record,
                ok=False,
                executor_invoked=0,
                reason_codes=("executor_unavailable",),
                job_id=job_id,
            )
        intent = self._intent_for(record)
        intent_sha = intent.intent_sha256()
        self._hit(BEFORE_INTENT)
        durable = _transition(
            record,
            ClaimState.APPLY_INTENT_DURABLE,
            intent_sha256=intent_sha,
            operation_id=intent.operation_id,
            idempotency_key=intent.idempotency_key,
        )
        ok, stored = self._cas(job_id, record.version, durable)
        if not ok:
            return self._result(
                stored,
                ok=False,
                executor_invoked=0,
                reason_codes=("claim_lost_before_intent",),
                job_id=job_id,
            )
        record = stored
        self._hit(AFTER_INTENT)
        self._hit(BEFORE_APPLYING)
        applying = _transition(record, ClaimState.APPLYING)
        ok, stored = self._cas(job_id, record.version, applying)
        if not ok:
            return self._result(
                stored,
                ok=False,
                executor_invoked=0,
                reason_codes=("claim_lost_before_apply",),
                job_id=job_id,
            )
        record = stored
        self._hit(AFTER_APPLYING)
        self._hit(BEFORE_EXECUTOR)
        executor_invoked = 1
        outcome: ExecutionOutcome | None = None
        unknown_reason = "executor_unknown_outcome"
        try:
            outcome = self.executor.apply(intent, binding)
        except Exception:  # noqa: BLE001 - executor failure is an ambiguous outcome
            outcome = None
        self._hit(AFTER_EXECUTOR)
        if outcome is not None and outcome.status in ("applied", "failed"):
            self._hit(BEFORE_OUTCOME_RECORDED)
            recorded = _transition(
                record,
                ClaimState.OUTCOME_RECORDED,
                outcome={
                    "status": outcome.status,
                    "operation_id": outcome.operation_id,
                    "result_digest": outcome.result_digest,
                    "reason_codes": list(outcome.reason_codes),
                },
            )
            ok, stored = self._cas(job_id, record.version, recorded)
            if not ok:
                return self._result(
                    stored,
                    ok=False,
                    executor_invoked=executor_invoked,
                    reason_codes=("outcome_record_conflict",),
                    job_id=job_id,
                )
            record = stored
            self._hit(AFTER_OUTCOME_RECORDED)
            self._hit(BEFORE_TERMINAL)
            terminal = _transition(record, ClaimState.TERMINAL)
            ok, stored = self._cas(job_id, record.version, terminal)
            record = stored if ok else stored
            self._hit(AFTER_TERMINAL)
            return self._result(
                record,
                ok=bool(ok),
                executor_invoked=executor_invoked,
                reason_codes=() if ok else ("terminal_record_conflict",),
                job_id=job_id,
            )
        if outcome is not None and outcome.status != "unknown":
            unknown_reason = "executor_outcome_invalid"
        quarantined = self._quarantine(record, unknown_reason)
        return self._result(
            quarantined,
            ok=False,
            executor_invoked=executor_invoked,
            reason_codes=(unknown_reason, "no_auto_retry"),
            job_id=job_id,
        )

    def recover(self, job_id: str) -> Rw2Result:
        existing = self.store.load(job_id)
        if existing is None:
            return Rw2Result(True, "NO_CLAIM", None, job_id, 0, ("no_claim",))
        now = self.clock.now()
        record = existing
        if existing.state == ClaimState.CLAIMED:
            if (
                existing.lease_expires_at <= now
                and self.policy.allow_reclaim_claimed_without_intent
            ):
                ready = _transition(
                    existing, ClaimState.READY, owner_id="", reason_codes=("lease_expired",)
                )
                ok, stored = self._cas(job_id, existing.version, ready)
                record = stored if ok else stored
                return self._result(
                    record,
                    ok=bool(ok),
                    executor_invoked=0,
                    reason_codes=("lease_expired_released",),
                    job_id=job_id,
                )
            return self._result(
                existing, ok=True, executor_invoked=0, reason_codes=("claim_active",), job_id=job_id
            )
        if existing.state in (
            ClaimState.APPLY_INTENT_DURABLE,
            ClaimState.APPLYING,
            ClaimState.OUTCOME_UNKNOWN,
        ):
            quarantined = self._quarantine(existing, "crash_or_unknown_after_intent")
            return self._result(
                quarantined,
                ok=False,
                executor_invoked=0,
                reason_codes=("quarantined", "no_auto_retry"),
                job_id=job_id,
            )
        if existing.state == ClaimState.OUTCOME_RECORDED:
            terminal = _transition(existing, ClaimState.TERMINAL)
            ok, stored = self._cas(job_id, existing.version, terminal)
            record = stored if ok else stored
            return self._result(
                record,
                ok=bool(ok),
                executor_invoked=0,
                reason_codes=("outcome_recovered",),
                job_id=job_id,
            )
        return self._result(
            existing,
            ok=existing.state != ClaimState.QUARANTINED,
            executor_invoked=0,
            reason_codes=(),
            job_id=job_id,
        )

    def manual_reconcile(
        self, job_id: str, resolution: str, actor: str, evidence_digest: str
    ) -> Rw2Result:
        """Manual TERMINAL resolution from OUTCOME_UNKNOWN/QUARANTINED only.

        D7 reference alignment: a non-empty 64-hex SHA256 evidence_digest is
        required; missing/blank evidence fails closed with
        reconcile_evidence_required and malformed evidence fails closed with
        reconcile_evidence_invalid. The terminal outcome records actor,
        resolution and evidence_digest. No executor call or automatic unlock
        occurs here.
        """
        existing = self.store.load(job_id)
        if existing is None:
            return Rw2Result(False, "NO_CLAIM", None, job_id, 0, ("no_claim",))
        if existing.state not in (ClaimState.OUTCOME_UNKNOWN, ClaimState.QUARANTINED):
            return self._result(
                existing,
                ok=False,
                executor_invoked=0,
                reason_codes=("not_reconcilable",),
                job_id=job_id,
            )
        if not resolution or not actor:
            return self._result(
                existing,
                ok=False,
                executor_invoked=0,
                reason_codes=("reconcile_input_required",),
                job_id=job_id,
            )
        if evidence_digest is None or (
            isinstance(evidence_digest, str) and not evidence_digest.strip()
        ):
            return self._result(
                existing,
                ok=False,
                executor_invoked=0,
                reason_codes=("reconcile_evidence_required",),
                job_id=job_id,
            )
        if not isinstance(evidence_digest, str) or (
            len(evidence_digest) != 64
            or any(ch not in "0123456789abcdef" for ch in evidence_digest)
        ):
            return self._result(
                existing,
                ok=False,
                executor_invoked=0,
                reason_codes=("reconcile_evidence_invalid",),
                job_id=job_id,
            )
        target = _transition(
            existing,
            ClaimState.TERMINAL,
            outcome={
                "status": "manual_resolution",
                "resolution": resolution,
                "actor": actor,
                "evidence_digest": evidence_digest,
            },
            reason_codes=("manual_reconciled",),
        )
        ok, stored = self._cas(job_id, existing.version, target)
        record = stored if ok else stored
        return self._result(
            record,
            ok=bool(ok),
            executor_invoked=0,
            reason_codes=("manual_reconciled",) if ok else ("reconcile_conflict",),
            job_id=job_id,
        )

    def observe(self, job_id: str) -> Rw2Result:
        existing = self.store.load(job_id)
        if existing is None:
            return Rw2Result(True, "NO_CLAIM", None, job_id, 0, ("no_claim",))
        return self._result(
            existing, ok=existing.state == ClaimState.TERMINAL, executor_invoked=0, job_id=job_id
        )


# --- Versioned serialization for storage/restart conformance (reference only) ---

_BINDING_FIELDS = (
    "job_id",
    "job_request_fingerprint",
    "contract_sha256",
    "case_set_sha256",
    "strategy_sha256",
    "approval_binding_sha256",
    "policy_sha256",
)
_INTENT_FIELDS = (
    "claim_id",
    "binding_sha256",
    "operation_id",
    "idempotency_key",
    "attempt_id",
    "fencing_token",
    "approval_binding_sha256",
    "authorization_binding_sha256",
)
_RECORD_FIELDS = (
    "schema_version",
    "claim_id",
    "job_id",
    "binding",
    "state",
    "owner_id",
    "fencing_token",
    "lease_ttl_s",
    "lease_expires_at",
    "version",
    "attempt_id",
    "idempotency_key",
    "intent_sha256",
    "operation_id",
    "outcome",
    "reason_codes",
)
_OUTCOME_FIELDS = ("schema_version", "status", "operation_id", "result_digest", "reason_codes")


def _require_exact_keys(value: Any, fields: tuple[str, ...], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvariantError(label + "_not_object")
    if set(value) != set(fields):
        raise InvariantError(label + "_keys_invalid")
    return value


def _require_str(value: Any, label: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise InvariantError(label + "_invalid")
    return value


def _require_int(value: Any, label: str, *, minimum: int | None = None) -> int:
    if type(value) is not int:
        raise InvariantError(label + "_invalid")
    if minimum is not None and value < minimum:
        raise InvariantError(label + "_invalid")
    return value


def serialize_binding(binding: JobExecutionBinding) -> dict[str, Any]:
    if not isinstance(binding, JobExecutionBinding):
        raise InvariantError("binding_type_invalid")
    payload = {
        "job_id": binding.job_id,
        "job_request_fingerprint": binding.job_request_fingerprint,
        "contract_sha256": binding.contract_sha256,
        "case_set_sha256": binding.case_set_sha256,
        "strategy_sha256": binding.strategy_sha256,
        "approval_binding_sha256": binding.approval_binding_sha256,
        "policy_sha256": binding.policy_sha256,
    }
    return payload


def deserialize_binding(data: Any) -> JobExecutionBinding:
    obj = _require_exact_keys(data, _BINDING_FIELDS, "binding")
    for key in (
        "job_id",
        "job_request_fingerprint",
        "contract_sha256",
        "case_set_sha256",
        "strategy_sha256",
        "approval_binding_sha256",
    ):
        _require_str(obj[key], "binding_" + key)
    policy = obj["policy_sha256"]
    if policy is not None:
        _require_str(policy, "binding_policy_sha256")
    return JobExecutionBinding(
        job_id=obj["job_id"],
        job_request_fingerprint=obj["job_request_fingerprint"],
        contract_sha256=obj["contract_sha256"],
        case_set_sha256=obj["case_set_sha256"],
        strategy_sha256=obj["strategy_sha256"],
        approval_binding_sha256=obj["approval_binding_sha256"],
        policy_sha256=policy,
    )


def serialize_intent(intent: ApplyIntent) -> dict[str, Any]:
    if not isinstance(intent, ApplyIntent):
        raise InvariantError("intent_type_invalid")
    payload = {"schema_version": INTENT_SCHEMA_VERSION}
    payload.update(intent.to_dict())
    payload["intent_sha256"] = intent.intent_sha256()
    return payload


def deserialize_intent(data: Any) -> ApplyIntent:
    fields = ("schema_version",) + _INTENT_FIELDS + ("intent_sha256",)
    obj = _require_exact_keys(data, fields, "intent")
    if obj["schema_version"] != INTENT_SCHEMA_VERSION:
        raise InvariantError("intent_schema_version_invalid")
    for key in (
        "claim_id",
        "binding_sha256",
        "operation_id",
        "idempotency_key",
        "attempt_id",
        "approval_binding_sha256",
        "authorization_binding_sha256",
    ):
        _require_str(obj[key], "intent_" + key)
    token = _require_int(obj["fencing_token"], "intent_fencing_token", minimum=1)
    intent = ApplyIntent(
        claim_id=obj["claim_id"],
        binding_sha256=obj["binding_sha256"],
        operation_id=obj["operation_id"],
        idempotency_key=obj["idempotency_key"],
        attempt_id=obj["attempt_id"],
        fencing_token=token,
        approval_binding_sha256=obj["approval_binding_sha256"],
        authorization_binding_sha256=obj["authorization_binding_sha256"],
    )
    if obj["intent_sha256"] != intent.intent_sha256():
        raise InvariantError("intent_sha256_mismatch")
    return intent


def serialize_outcome(outcome: ExecutionOutcome) -> dict[str, Any]:
    if not isinstance(outcome, ExecutionOutcome):
        raise InvariantError("outcome_type_invalid")
    return {
        "schema_version": OUTCOME_SCHEMA_VERSION,
        "status": outcome.status,
        "operation_id": outcome.operation_id,
        "result_digest": outcome.result_digest,
        "reason_codes": list(outcome.reason_codes),
    }


def deserialize_outcome(data: Any) -> ExecutionOutcome:
    obj = _require_exact_keys(data, _OUTCOME_FIELDS, "outcome")
    if obj["schema_version"] != OUTCOME_SCHEMA_VERSION:
        raise InvariantError("outcome_schema_version_invalid")
    status = _require_str(obj["status"], "outcome_status")
    if status not in ("applied", "failed", "unknown"):
        raise InvariantError("outcome_status_invalid")
    operation_id = _require_str(obj["operation_id"], "outcome_operation_id")
    result_digest = _require_str(obj["result_digest"], "outcome_result_digest", allow_empty=True)
    reasons = obj["reason_codes"]
    if not isinstance(reasons, list) or any(not isinstance(r, str) for r in reasons):
        raise InvariantError("outcome_reason_codes_invalid")
    return ExecutionOutcome(
        status=status,
        operation_id=operation_id,
        result_digest=result_digest,
        reason_codes=tuple(reasons),
    )


def serialize_record(record: ClaimRecord) -> dict[str, Any]:
    validate_record(record)
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "claim_id": record.claim_id,
        "job_id": record.job_id,
        "binding": serialize_binding(record.binding),
        "state": record.state.value,
        "owner_id": record.owner_id,
        "fencing_token": record.fencing_token,
        "lease_ttl_s": record.lease_ttl_s,
        "lease_expires_at": record.lease_expires_at,
        "version": record.version,
        "attempt_id": record.attempt_id,
        "idempotency_key": record.idempotency_key,
        "intent_sha256": record.intent_sha256,
        "operation_id": record.operation_id,
        "outcome": record.outcome,
        "reason_codes": list(record.reason_codes),
    }


def deserialize_record(data: Any) -> ClaimRecord:
    obj = _require_exact_keys(data, _RECORD_FIELDS, "record")
    if obj["schema_version"] != RECORD_SCHEMA_VERSION:
        raise InvariantError("record_schema_version_invalid")
    state_raw = _require_str(obj["state"], "record_state")
    try:
        state = ClaimState(state_raw)
    except ValueError as exc:
        raise InvariantError("record_state_invalid") from exc
    claim_id = _require_str(obj["claim_id"], "record_claim_id")
    job_id = _require_str(obj["job_id"], "record_job_id")
    binding = deserialize_binding(obj["binding"])
    owner_id = _require_str(obj["owner_id"], "record_owner_id", allow_empty=True)
    token = _require_int(obj["fencing_token"], "record_fencing_token", minimum=1)
    ttl = _require_int(obj["lease_ttl_s"], "record_lease_ttl_s", minimum=0)
    expires = _require_int(obj["lease_expires_at"], "record_lease_expires_at")
    version = _require_int(obj["version"], "record_version", minimum=1)
    attempt_id = _require_str(obj["attempt_id"], "record_attempt_id")
    for key in ("idempotency_key", "intent_sha256", "operation_id"):
        if obj[key] is not None:
            _require_str(obj[key], "record_" + key)
    outcome = obj["outcome"]
    if outcome is not None and not isinstance(outcome, dict):
        raise InvariantError("record_outcome_invalid")
    reasons = obj["reason_codes"]
    if not isinstance(reasons, list) or any(not isinstance(r, str) for r in reasons):
        raise InvariantError("record_reason_codes_invalid")
    record = ClaimRecord(
        claim_id=claim_id,
        job_id=job_id,
        binding=binding,
        state=state,
        owner_id=owner_id,
        fencing_token=token,
        lease_ttl_s=ttl,
        lease_expires_at=expires,
        version=version,
        attempt_id=attempt_id,
        idempotency_key=obj["idempotency_key"],
        intent_sha256=obj["intent_sha256"],
        operation_id=obj["operation_id"],
        outcome=outcome,
        reason_codes=tuple(reasons),
    )
    validate_record(record)
    return record
