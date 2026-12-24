"""Non-executional R-W2 claim/apply model tests (mock store/executor only)."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from pipeline.jobs import rw2_claim_model as rw2
from pipeline.jobs.rw2_claim_model import (
    AFTER_APPLYING,
    AFTER_CLAIM,
    AFTER_EXECUTOR,
    AFTER_INTENT,
    AFTER_OUTCOME_RECORDED,
    AFTER_UNKNOWN,
    ALLOWED_TRANSITIONS,
    BEFORE_APPLYING,
    BEFORE_CLAIM,
    BEFORE_EXECUTOR,
    BEFORE_INTENT,
    BEFORE_OUTCOME_RECORDED,
    CRASH_POINTS,
    UNKNOWN_OUTCOME_CRASH_POINTS,
    AuthorizationDecision,
    ClaimCoordinator,
    ClaimState,
    ExecutionOutcome,
    InvariantError,
    JobExecutionBinding,
    Rw2Policy,
    Rw2StoreError,
    validate_record,
)


class SimulatedCrash(RuntimeError):
    pass


class InMemoryStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, rw2.ClaimRecord] = {}
        self.fail_new_states: set[ClaimState] = set()

    def load(self, job_id: str) -> rw2.ClaimRecord | None:
        with self._lock:
            return self._records.get(job_id)

    def compare_and_set(
        self, job_id: str, expected_version: int | None, new_record: rw2.ClaimRecord
    ) -> tuple[bool, rw2.ClaimRecord]:
        with self._lock:
            if new_record.state in self.fail_new_states:
                raise Rw2StoreError("simulated_store_unavailable:" + new_record.state.value)
            current = self._records.get(job_id)
            if expected_version is None:
                if current is not None:
                    return False, current
            else:
                if current is None or current.version != expected_version:
                    return False, current  # type: ignore[return-value]
            self._records[job_id] = new_record
            return True, new_record


class FixedClock:
    def __init__(self, value: int = 1000) -> None:
        self.value = value

    def now(self) -> int:
        return self.value


class AllowAuth:
    def __init__(self, *, revoke_at_call: int | None = None) -> None:
        self.revoke_at_call = revoke_at_call
        self.calls = 0
        self.revoked = False
        self.binding_override: str | None = None
        self.approval_override: str | None = None

    def authorize(self, binding, approval_record, now):
        self.calls += 1
        if self.revoked or (self.revoke_at_call is not None and self.calls >= self.revoke_at_call):
            return AuthorizationDecision(
                False,
                binding.lineage_sha256(),
                binding.approval_binding_sha256,
                ("approval_revoked",),
            )
        return AuthorizationDecision(
            True,
            self.binding_override or binding.lineage_sha256(),
            self.approval_override or binding.approval_binding_sha256,
        )


class ObservingExecutor:
    def __init__(self, *, status: str = "applied", raise_error: bool = False) -> None:
        self._lock = threading.Lock()
        self.status = status
        self.raise_error = raise_error
        self.calls: list[rw2.ApplyIntent] = []

    def apply(self, intent, binding):
        with self._lock:
            self.calls.append(intent)
        if self.raise_error:
            raise RuntimeError("simulated_executor_failure")
        return ExecutionOutcome(self.status, intent.operation_id, "digest-fixture")


class CrashOnce:
    def __init__(self, point: str, on_hit=None) -> None:
        self.point = point
        self.on_hit = on_hit
        self.triggered = False

    def hit(self, point: str) -> None:
        if point == self.point and not self.triggered:
            self.triggered = True
            if self.on_hit is not None:
                self.on_hit()
            raise SimulatedCrash(point)


def _binding(job_id: str = "tsk_0123456789abcdef", contract: str = "c" * 64):
    return JobExecutionBinding(
        job_id=job_id,
        job_request_fingerprint="f" * 64,
        contract_sha256=contract,
        case_set_sha256="a" * 64,
        strategy_sha256="b" * 64,
        approval_binding_sha256="d" * 64,
        policy_sha256="e" * 64,
    )


def _coordinator(store, auth, executor, clock, **kwargs):
    return ClaimCoordinator(
        store=store,
        authorization=auth,
        executor=executor,
        clock=clock,
        **kwargs,
    )


def test_transition_table_forbids_unsafe_replay() -> None:
    assert ALLOWED_TRANSITIONS[ClaimState.TERMINAL] == frozenset()
    assert ClaimState.CLAIMED not in ALLOWED_TRANSITIONS[ClaimState.APPLYING]
    assert ClaimState.READY not in ALLOWED_TRANSITIONS[ClaimState.APPLYING]
    assert ClaimState.CLAIMED not in ALLOWED_TRANSITIONS[ClaimState.APPLY_INTENT_DURABLE]
    assert ALLOWED_TRANSITIONS[ClaimState.OUTCOME_UNKNOWN] == frozenset(
        {ClaimState.QUARANTINED, ClaimState.TERMINAL}
    )
    assert ClaimState.APPLYING not in ALLOWED_TRANSITIONS[ClaimState.OUTCOME_UNKNOWN]
    assert rw2.REFERENCE_MODEL_ONLY is True


def test_single_claim_terminal_and_duplicate_requests() -> None:
    store, auth, executor, clock = InMemoryStore(), AllowAuth(), ObservingExecutor(), FixedClock()
    coordinator = _coordinator(store, auth, executor, clock)
    binding = _binding()
    result = coordinator.submit(binding, {"approval_id": "test-only"}, "worker-1")
    assert result.ok is True and result.state == "TERMINAL"
    assert result.executor_invoked == 1 and len(executor.calls) == 1
    duplicate = coordinator.submit(binding, {"approval_id": "test-only"}, "worker-2")
    assert duplicate.ok is True and duplicate.state == "TERMINAL"
    assert duplicate.executor_invoked == 0 and len(executor.calls) == 1
    different = coordinator.submit(_binding(contract="9" * 64), {"approval_id": "x"}, "worker-3")
    assert different.ok is False
    assert "binding_mismatch_existing_claim" in different.reason_codes
    assert len(executor.calls) == 1


@pytest.mark.parametrize("n", [2, 4, 8, 16, 32])
def test_concurrent_claim_matrix_at_most_one_executor(n: int) -> None:
    for round_index in range(5):
        store, auth, executor, clock = (
            InMemoryStore(),
            AllowAuth(),
            ObservingExecutor(),
            FixedClock(),
        )
        binding = _binding(job_id=f"tsk_{n:02d}{round_index:02d}000000000000")
        barrier = threading.Barrier(n)
        results = []

        def run(
            index: int,
            store=store,
            auth=auth,
            executor=executor,
            clock=clock,
            barrier=barrier,
            results=results,
            binding=binding,
        ) -> None:
            coordinator = _coordinator(store, auth, executor, clock)
            barrier.wait(timeout=10)
            results.append(
                coordinator.submit(binding, {"approval_id": "test-only"}, f"worker-{index}")
            )

        with ThreadPoolExecutor(max_workers=n) as pool:
            futures = [pool.submit(run, i) for i in range(n)]
            for future in futures:
                future.result(timeout=20)
        assert len(results) == n
        assert len(executor.calls) == 1
        assert sum(r.executor_invoked for r in results) == 1
        assert sum(1 for r in results if r.executor_invoked == 1) == 1
        terminal = [r for r in results if r.state == "TERMINAL" and r.ok]
        assert terminal
        record = store.load(binding.job_id)
        assert record is not None and record.state == ClaimState.TERMINAL


@pytest.mark.parametrize("point", [BEFORE_CLAIM, AFTER_CLAIM, BEFORE_INTENT])
def test_pre_intent_crash_can_recover_and_execute_once(point: str) -> None:
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    crash_hook = CrashOnce(point)
    coordinator = _coordinator(store, auth, executor, clock, crash_hook=crash_hook)
    binding = _binding(job_id="tsk_" + point.replace("_", "")[:16].ljust(16, "0"))
    with pytest.raises(SimulatedCrash):
        coordinator.submit(binding, {"approval_id": "test-only"}, "worker-1")
    assert len(executor.calls) == 0
    recovered = _coordinator(store, auth, executor, FixedClock(1000 + 600)).recover(binding.job_id)
    if point == BEFORE_CLAIM:
        assert recovered.state == "NO_CLAIM"
    else:
        assert recovered.state == "READY"
    result = _coordinator(store, auth, executor, FixedClock(1000 + 601)).submit(
        binding, {"approval_id": "test-only"}, "worker-2"
    )
    assert result.ok is True and result.state == "TERMINAL"
    assert len(executor.calls) == 1


@pytest.mark.parametrize(
    "point, expected_state, executor_calls",
    [
        (AFTER_INTENT, "QUARANTINED", 0),
        (AFTER_APPLYING, "QUARANTINED", 0),
        (BEFORE_EXECUTOR, "QUARANTINED", 0),
        (AFTER_EXECUTOR, "QUARANTINED", 1),
    ],
)
def test_post_intent_crash_quarantines_without_replay(
    point: str, expected_state: str, executor_calls: int
) -> None:
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    crash_hook = CrashOnce(point)
    coordinator = _coordinator(store, auth, executor, clock, crash_hook=crash_hook)
    binding = _binding(job_id="tsk_" + point.replace("_", "")[:16].ljust(16, "1"))
    with pytest.raises(SimulatedCrash):
        coordinator.submit(binding, {"approval_id": "test-only"}, "worker-1")
    assert len(executor.calls) == executor_calls
    recovered = _coordinator(store, auth, executor, FixedClock(1000 + 10_000)).recover(
        binding.job_id
    )
    assert recovered.state == expected_state
    duplicate = _coordinator(store, auth, executor, FixedClock(1000 + 10_001)).submit(
        binding, {"approval_id": "test-only"}, "worker-2"
    )
    assert duplicate.ok is False
    assert len(executor.calls) == executor_calls
    if expected_state == "QUARANTINED":
        reconciled = _coordinator(
            store, auth, executor, FixedClock(1000 + 10_002)
        ).manual_reconcile(
            binding.job_id,
            "confirmed_no_apply_or_inspected",
            "human-reviewer",
            "d" * 64,
        )
        assert reconciled.ok is True and reconciled.state == "TERMINAL"
        assert reconciled.outcome is not None
        assert reconciled.outcome["actor"] == "human-reviewer"
        assert reconciled.outcome["resolution"] == "confirmed_no_apply_or_inspected"
        assert reconciled.outcome["evidence_digest"] == "d" * 64
        assert len(executor.calls) == executor_calls


def test_crash_after_outcome_recorded_recovers_terminal() -> None:
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_afteroutcome0001")
    coordinator = _coordinator(
        store, auth, executor, clock, crash_hook=CrashOnce(AFTER_OUTCOME_RECORDED)
    )
    with pytest.raises(SimulatedCrash):
        coordinator.submit(binding, {"approval_id": "test-only"}, "worker-1")
    assert len(executor.calls) == 1
    recovered = _coordinator(store, auth, executor, FixedClock(2000)).recover(binding.job_id)
    assert recovered.state == "TERMINAL" and recovered.ok is True
    assert len(executor.calls) == 1


def test_crash_after_unknown_state_recovers_quarantined() -> None:
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(status="unknown"),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_afterunknown0001")
    coordinator = _coordinator(store, auth, executor, clock, crash_hook=CrashOnce(AFTER_UNKNOWN))
    with pytest.raises(SimulatedCrash):
        coordinator.submit(binding, {"approval_id": "test-only"}, "worker-1")
    assert len(executor.calls) == 1
    record = store.load(binding.job_id)
    assert record is not None and record.state == ClaimState.OUTCOME_UNKNOWN
    recovered = _coordinator(store, auth, executor, FixedClock(2000)).recover(binding.job_id)
    assert recovered.state == "QUARANTINED"
    assert len(executor.calls) == 1


def test_approval_revocation_race_and_checkpoint_switch() -> None:
    store, auth = InMemoryStore(), AllowAuth(revoke_at_call=2)
    executor, clock = ObservingExecutor(), FixedClock(1000)
    binding = _binding(job_id="tsk_revoked0000001")
    result = _coordinator(store, auth, executor, clock).submit(
        binding, {"approval_id": "test-only"}, "worker-1"
    )
    assert result.ok is False and result.executor_invoked == 0
    assert "approval_revoked" in result.reason_codes
    record = store.load(binding.job_id)
    assert record is not None and record.state == ClaimState.READY
    assert len(executor.calls) == 0
    # D2 option: without pre-intent revalidation, a revoke after claim would not stop it.
    store2 = InMemoryStore()
    auth2 = AllowAuth()
    hook = CrashOnce.__new__(CrashOnce)
    hook.point = AFTER_CLAIM
    hook.triggered = False
    hook.on_hit = lambda: setattr(auth2, "revoked", True)
    hook.hit = lambda point: (
        (setattr(hook, "triggered", True), hook.on_hit())
        if point == AFTER_CLAIM and not hook.triggered
        else None
    )
    executor2 = ObservingExecutor()
    binding2 = _binding(job_id="tsk_revoked0000002")
    result2 = _coordinator(
        store2,
        auth2,
        executor2,
        FixedClock(1000),
        policy=Rw2Policy(authorize_before_intent=False),
        crash_hook=hook,
    ).submit(binding2, {"approval_id": "test-only"}, "worker-1")
    assert result2.ok is True and result2.state == "TERMINAL"
    assert len(executor2.calls) == 1


def test_authorization_binding_mismatch_rejected() -> None:
    for override in ("binding_override", "approval_override"):
        store, auth = InMemoryStore(), AllowAuth()
        setattr(auth, override, "0" * 64)
        executor = ObservingExecutor()
        result = _coordinator(store, auth, executor, FixedClock()).submit(
            _binding(job_id="tsk_badmismatch0001"), {"approval_id": "test-only"}, "worker-1"
        )
        assert result.ok is False and result.executor_invoked == 0
        assert any("authorization_" in r for r in result.reason_codes)
        assert store.load("tsk_badmismatch0001") is None
        assert len(executor.calls) == 0


def test_binding_change_invalidates_old_claim() -> None:
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    old_binding = _binding(job_id="tsk_bindingchange1", contract="c" * 64)
    with pytest.raises(SimulatedCrash):
        _coordinator(store, auth, executor, clock, crash_hook=CrashOnce(AFTER_CLAIM)).submit(
            old_binding, {"approval_id": "test-only"}, "worker-1"
        )
    new_binding = _binding(job_id="tsk_bindingchange1", contract="9" * 64)
    changed = _coordinator(store, auth, executor, clock).submit(
        new_binding, {"approval_id": "test-only"}, "worker-2"
    )
    assert changed.ok is False
    assert "binding_mismatch_existing_claim" in changed.reason_codes
    assert len(executor.calls) == 0
    clock.value = 2000
    recovered = _coordinator(store, auth, executor, clock).recover(old_binding.job_id)
    assert recovered.state == "READY"
    result = _coordinator(store, auth, executor, clock).submit(
        new_binding, {"approval_id": "test-only"}, "worker-3"
    )
    assert result.ok is True and len(executor.calls) == 1
    record = store.load(old_binding.job_id)
    assert record is not None and record.binding.contract_sha256 == "9" * 64


def test_lease_expiry_and_clock_rollback_no_duplicate_apply() -> None:
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_clockrollback01")
    with pytest.raises(SimulatedCrash):
        _coordinator(store, auth, executor, clock, crash_hook=CrashOnce(AFTER_CLAIM)).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
    clock.value = 900  # clock rollback: lease appears active, no duplicate
    conflict = _coordinator(store, auth, executor, clock).submit(
        binding, {"approval_id": "test-only"}, "worker-2"
    )
    assert conflict.ok is False and "claim_held" in conflict.reason_codes
    assert len(executor.calls) == 0
    assert _coordinator(store, auth, executor, clock).recover(binding.job_id).state == "CLAIMED"
    clock.value = 5000
    assert _coordinator(store, auth, executor, clock).recover(binding.job_id).state == "READY"
    result = _coordinator(store, auth, executor, clock).submit(
        binding, {"approval_id": "test-only"}, "worker-3"
    )
    assert result.ok is True and len(executor.calls) == 1
    # APPLYING / OUTCOME_UNKNOWN never auto-reclaim even after lease expiry.
    store2 = InMemoryStore()
    binding2 = _binding(job_id="tsk_applyexpiry0001")
    with pytest.raises(SimulatedCrash):
        _coordinator(
            store2,
            AllowAuth(),
            ObservingExecutor(),
            FixedClock(1000),
            crash_hook=CrashOnce(AFTER_EXECUTOR),
        ).submit(binding2, {"approval_id": "test-only"}, "worker-1")
    duplicate = _coordinator(store2, AllowAuth(), ObservingExecutor(), FixedClock(99_999)).submit(
        binding2, {"approval_id": "test-only"}, "worker-2"
    )
    assert duplicate.state == "QUARANTINED" and duplicate.executor_invoked == 0


def test_store_unavailable_fails_closed_at_each_phase() -> None:
    # Claim write unavailable -> no claim, no executor.
    store, auth, executor = InMemoryStore(), AllowAuth(), ObservingExecutor()
    store.fail_new_states = {ClaimState.CLAIMED}
    binding = _binding(job_id="tsk_storefail000001")
    with pytest.raises(Rw2StoreError):
        _coordinator(store, auth, executor, FixedClock()).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
    assert store.load(binding.job_id) is None and len(executor.calls) == 0
    # Durable intent write unavailable -> CLAIMED only, no executor, can recover.
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    store.fail_new_states = {ClaimState.APPLY_INTENT_DURABLE}
    with pytest.raises(Rw2StoreError):
        _coordinator(store, auth, executor, clock).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
    assert store.load(binding.job_id).state == ClaimState.CLAIMED  # type: ignore[union-attr]
    assert len(executor.calls) == 0
    store.fail_new_states = set()
    clock.value = 5000
    assert _coordinator(store, auth, executor, clock).recover(binding.job_id).state == "READY"
    # APPLYING write unavailable -> intent durable only, recovery quarantines, no executor.
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    store.fail_new_states = {ClaimState.APPLYING}
    with pytest.raises(Rw2StoreError):
        _coordinator(store, auth, executor, clock).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
    assert store.load(binding.job_id).state == ClaimState.APPLY_INTENT_DURABLE  # type: ignore[union-attr]
    assert len(executor.calls) == 0
    store.fail_new_states = set()
    assert _coordinator(store, auth, executor, clock).recover(binding.job_id).state == "QUARANTINED"
    # Outcome record write unavailable after executor -> quarantine, no auto retry.
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    store.fail_new_states = {ClaimState.OUTCOME_RECORDED}
    with pytest.raises(Rw2StoreError):
        _coordinator(store, auth, executor, clock).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
    assert len(executor.calls) == 1
    assert store.load(binding.job_id).state == ClaimState.APPLYING  # type: ignore[union-attr]
    store.fail_new_states = set()
    recovered = _coordinator(store, auth, executor, clock).recover(binding.job_id)
    assert recovered.state == "QUARANTINED"
    assert len(executor.calls) == 1


def test_unknown_or_raising_executor_quarantines_then_manual_reconcile() -> None:
    for executor in (ObservingExecutor(status="unknown"), ObservingExecutor(raise_error=True)):
        store, clock = InMemoryStore(), FixedClock(1000)
        binding = _binding(job_id="tsk_unknownout00001")
        coordinator = _coordinator(store, AllowAuth(), executor, clock)
        result = coordinator.submit(binding, {"approval_id": "test-only"}, "worker-1")
        assert result.ok is False and result.state == "QUARANTINED"
        assert result.executor_invoked == 1
        assert "no_auto_retry" in result.reason_codes
        assert len(executor.calls) == 1
        duplicate = coordinator.submit(binding, {"approval_id": "test-only"}, "worker-2")
        assert duplicate.ok is False and duplicate.executor_invoked == 0
        assert len(executor.calls) == 1
        reconciled = coordinator.manual_reconcile(
            binding.job_id,
            "verified_external_state",
            "human-reviewer",
            "d" * 64,
        )
        assert reconciled.ok is True and reconciled.state == "TERMINAL"
        assert reconciled.outcome is not None
        assert reconciled.outcome["status"] == "manual_resolution"
        assert reconciled.outcome["resolution"] == "verified_external_state"
        assert reconciled.outcome["actor"] == "human-reviewer"
        assert reconciled.outcome["evidence_digest"] == "d" * 64
        assert len(executor.calls) == 1


@pytest.mark.parametrize(
    "evidence, expected_reason",
    [
        (None, "reconcile_evidence_required"),
        ("", "reconcile_evidence_required"),
        ("   ", "reconcile_evidence_required"),
        ("abc", "reconcile_evidence_invalid"),
        ("A" * 64, "reconcile_evidence_invalid"),
        ("g" * 64, "reconcile_evidence_invalid"),
        ("e" * 63, "reconcile_evidence_invalid"),
        ("e" * 65, "reconcile_evidence_invalid"),
        (123, "reconcile_evidence_invalid"),
    ],
)
def test_manual_reconcile_requires_valid_evidence_digest(
    evidence: object, expected_reason: str
) -> None:
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(status="unknown"),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_reconcileev0001")
    coordinator = _coordinator(store, auth, executor, clock)
    submitted = coordinator.submit(binding, {"approval_id": "test-only"}, "worker-1")
    assert submitted.ok is False and submitted.state == "QUARANTINED"
    before = store.load(binding.job_id)
    assert before is not None
    denied = coordinator.manual_reconcile(
        binding.job_id, "verified_external_state", "human-reviewer", evidence  # type: ignore[arg-type]
    )
    assert denied.ok is False
    assert denied.state == "QUARANTINED"
    assert denied.reason_codes == (expected_reason,)
    assert denied.executor_invoked == 0
    assert store.load(binding.job_id) == before
    assert len(executor.calls) == 1

    accepted = coordinator.manual_reconcile(
        binding.job_id, "verified_external_state", "human-reviewer", "d" * 64
    )
    assert accepted.ok is True and accepted.state == "TERMINAL"
    assert accepted.executor_invoked == 0
    assert accepted.outcome == {
        "status": "manual_resolution",
        "resolution": "verified_external_state",
        "actor": "human-reviewer",
        "evidence_digest": "d" * 64,
    }
    assert len(executor.calls) == 1


def test_manual_reconcile_evidence_digest_argument_is_required() -> None:
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(status="unknown"),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_reconcileev0002")
    coordinator = _coordinator(store, auth, executor, clock)
    submitted = coordinator.submit(binding, {"approval_id": "test-only"}, "worker-1")
    assert submitted.state == "QUARANTINED"
    with pytest.raises(TypeError):
        coordinator.manual_reconcile(  # type: ignore[call-arg]
            binding.job_id, "verified_external_state", "human-reviewer"
        )
    assert store.load(binding.job_id).state == ClaimState.QUARANTINED  # type: ignore[union-attr]


def test_d1_d7_conservative_defaults_pinned() -> None:
    policy = Rw2Policy()
    assert policy.authorize_at_claim is True
    assert policy.authorize_before_intent is True
    assert policy.allow_reclaim_claimed_without_intent is True
    assert policy.intent_recovery == "quarantine"
    assert policy.lease_ttl_s == 60

    # Authorize at claim and revalidate immediately before durable intent.
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_defaults000001")
    result = _coordinator(store, auth, executor, clock).submit(
        binding, {"approval_id": "test-only"}, "worker-1"
    )
    assert result.ok is True and result.state == "TERMINAL"
    assert auth.calls == 2
    assert len(executor.calls) == 1

    # Reclaim only an expired CLAIMED record with no durable intent.
    store2, auth2, executor2 = InMemoryStore(), AllowAuth(), ObservingExecutor()
    binding2 = _binding(job_id="tsk_defaults000002")
    with pytest.raises(SimulatedCrash):
        _coordinator(
            store2, auth2, executor2, FixedClock(1000), crash_hook=CrashOnce(AFTER_CLAIM)
        ).submit(binding2, {"approval_id": "test-only"}, "worker-old")
    crashed = store2.load(binding2.job_id)
    assert crashed is not None
    assert crashed.state == ClaimState.CLAIMED and crashed.intent_sha256 is None
    assert crashed.fencing_token == 1
    early = _coordinator(store2, auth2, executor2, FixedClock(1000 + 10)).submit(
        binding2, {"approval_id": "test-only"}, "worker-early"
    )
    assert early.executor_invoked == 0 and len(executor2.calls) == 0
    reclaimed = _coordinator(store2, auth2, executor2, FixedClock(1000 + 61)).submit(
        binding2, {"approval_id": "test-only"}, "worker-new"
    )
    assert reclaimed.ok is True and reclaimed.state == "TERMINAL"
    assert len(executor2.calls) == 1
    final = store2.load(binding2.job_id)
    assert final is not None and final.state == ClaimState.TERMINAL
    assert final.fencing_token == 2

    # Post-intent crash recovery quarantines (never auto-replays); manual only.
    store3, auth3, executor3 = InMemoryStore(), AllowAuth(), ObservingExecutor()
    binding3 = _binding(job_id="tsk_defaults000003")
    with pytest.raises(SimulatedCrash):
        _coordinator(
            store3, auth3, executor3, FixedClock(1000), crash_hook=CrashOnce(AFTER_INTENT)
        ).submit(binding3, {"approval_id": "test-only"}, "worker-old")
    assert len(executor3.calls) == 0
    recovered = _coordinator(store3, auth3, executor3, FixedClock(2000)).recover(binding3.job_id)
    assert recovered.state == "QUARANTINED"
    duplicate = _coordinator(store3, auth3, executor3, FixedClock(2001)).submit(
        binding3, {"approval_id": "test-only"}, "worker-new"
    )
    assert duplicate.ok is False and duplicate.executor_invoked == 0
    assert len(executor3.calls) == 0
    missing = _coordinator(store3, auth3, executor3, FixedClock(2002)).manual_reconcile(
        binding3.job_id, "verified_external_state", "human-reviewer", ""
    )
    assert missing.ok is False and missing.reason_codes == ("reconcile_evidence_required",)
    assert store3.load(binding3.job_id).state == ClaimState.QUARANTINED  # type: ignore[union-attr]
    reconciled = _coordinator(store3, auth3, executor3, FixedClock(2003)).manual_reconcile(
        binding3.job_id, "verified_external_state", "human-reviewer", "d" * 64
    )
    assert reconciled.ok is True and reconciled.state == "TERMINAL"
    assert len(executor3.calls) == 0


class MutableClock:
    def __init__(self, value: int = 1000) -> None:
        self.value = value

    def now(self) -> int:
        return self.value


class PauseAfterClaim:
    def __init__(self) -> None:
        self.paused = threading.Event()
        self.resume = threading.Event()
        self.triggered = False

    def hit(self, point: str) -> None:
        if point == AFTER_CLAIM and not self.triggered:
            self.triggered = True
            self.paused.set()
            self.resume.wait(timeout=10)


class TamperStore(InMemoryStore):
    def __init__(self, tamper_states: set[ClaimState]) -> None:
        super().__init__()
        self.tamper_states = tamper_states

    def compare_and_set(self, job_id, expected_version, new_record):
        ok, stored = super().compare_and_set(job_id, expected_version, new_record)
        if ok and new_record.state in self.tamper_states:
            return True, replace(stored, version=stored.version + 99)
        return ok, stored


def test_fencing_token_bound_to_intent_and_reclaim() -> None:
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_fencingtoken01")
    result = _coordinator(store, auth, executor, clock).submit(
        binding, {"approval_id": "test-only"}, "worker-1"
    )
    assert result.ok is True and result.fencing_token == 1
    assert len(executor.calls) == 1
    assert executor.calls[0].fencing_token == 1
    # reclaim after crash-before-intent increments the fencing token and intent binding
    store2, executor2 = InMemoryStore(), ObservingExecutor()
    binding2 = _binding(job_id="tsk_fencingtoken02")
    with pytest.raises(SimulatedCrash):
        _coordinator(
            store2, auth, executor2, FixedClock(1000), crash_hook=CrashOnce(AFTER_CLAIM)
        ).submit(binding2, {"approval_id": "test-only"}, "worker-1")
    token2 = _coordinator(store2, auth, executor2, FixedClock(2000)).submit(
        binding2, {"approval_id": "test-only"}, "worker-2"
    )
    assert token2.ok is True and token2.fencing_token == 2
    assert executor2.calls[0].fencing_token == 2


def test_paused_worker_resume_cannot_overwrite_new_owner() -> None:
    store, auth, executor = InMemoryStore(), AllowAuth(), ObservingExecutor()
    clock = MutableClock(1000)
    hook = PauseAfterClaim()
    binding = _binding(job_id="tsk_pausedworker001")
    results = []
    old_coordinator = _coordinator(store, auth, executor, clock, crash_hook=hook)

    def run_old() -> None:
        results.append(old_coordinator.submit(binding, {"approval_id": "test-only"}, "worker-A"))

    thread = threading.Thread(target=run_old)
    thread.start()
    assert hook.paused.wait(timeout=10)
    clock.value = 5000
    new_result = _coordinator(store, auth, executor, clock).submit(
        binding, {"approval_id": "test-only"}, "worker-B"
    )
    assert new_result.ok is True and new_result.state == "TERMINAL"
    hook.resume.set()
    thread.join(timeout=10)
    assert not thread.is_alive()
    assert len(results) == 1
    assert results[0].executor_invoked == 0
    assert "claim_lost_before_intent" in results[0].reason_codes
    assert len(executor.calls) == 1
    assert executor.calls[0].fencing_token == 2
    record = store.load(binding.job_id)
    assert record is not None and record.state == ClaimState.TERMINAL
    assert record.fencing_token == 2


def test_cas_tamper_and_invalid_records_fail_closed() -> None:
    store = TamperStore({ClaimState.CLAIMED})
    auth, executor = AllowAuth(), ObservingExecutor()
    binding = _binding(job_id="tsk_castamper000001")
    with pytest.raises(InvariantError):
        _coordinator(store, auth, executor, FixedClock()).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
    assert len(executor.calls) == 0
    # build a valid record through a clean store, then mutate it
    clean_store = InMemoryStore()
    _coordinator(clean_store, AllowAuth(), ObservingExecutor(), FixedClock()).submit(
        binding, {"approval_id": "test-only"}, "worker-1"
    )
    record = clean_store.load(binding.job_id)
    assert record is not None
    validate_record(record)
    for bad in (
        replace(record, intent_sha256=None),
        replace(record, version=0),
        replace(record, fencing_token=0),
        replace(record, outcome=None),
        replace(record, state=ClaimState.APPLYING, outcome=record.outcome),
    ):
        with pytest.raises(InvariantError):
            validate_record(bad)


def test_exhaustive_crash_windows_success_path() -> None:
    success_points = [p for p in CRASH_POINTS if p not in UNKNOWN_OUTCOME_CRASH_POINTS]
    for point in success_points:
        store, auth, executor, clock = (
            InMemoryStore(),
            AllowAuth(),
            ObservingExecutor(),
            FixedClock(1000),
        )
        binding = _binding(job_id="tsk_crash" + point.replace("_", "")[:10].ljust(11, "0"))
        hook = CrashOnce(point)
        with pytest.raises(SimulatedCrash):
            _coordinator(store, auth, executor, clock, crash_hook=hook).submit(
                binding, {"approval_id": "test-only"}, "worker-1"
            )
        assert hook.triggered is True
        record = store.load(binding.job_id)
        state = record.state.value if record else "NO_CLAIM"
        if record is not None:
            validate_record(record)
        recovered = _coordinator(store, auth, executor, FixedClock(100_000)).recover(binding.job_id)
        duplicate = _coordinator(store, auth, executor, FixedClock(100_001)).submit(
            binding, {"approval_id": "test-only"}, "worker-2"
        )
        if point in (BEFORE_CLAIM, AFTER_CLAIM, BEFORE_INTENT):
            assert state in ("NO_CLAIM", "CLAIMED")
            assert recovered.state in ("NO_CLAIM", "READY")
            assert duplicate.ok is True and duplicate.state == "TERMINAL"
            assert duplicate.executor_invoked == 1
            assert len(executor.calls) == 1
        elif point in (
            BEFORE_INTENT,
            AFTER_INTENT,
            BEFORE_APPLYING,
            AFTER_APPLYING,
            BEFORE_EXECUTOR,
            AFTER_EXECUTOR,
            BEFORE_OUTCOME_RECORDED,
        ):
            if point == BEFORE_INTENT:
                continue
            assert recovered.state == "QUARANTINED"
            assert duplicate.state == "QUARANTINED" and duplicate.executor_invoked == 0
        else:  # AFTER_OUTCOME_RECORDED, BEFORE_TERMINAL, AFTER_TERMINAL
            assert state in ("OUTCOME_RECORDED", "TERMINAL")
            assert recovered.state == "TERMINAL"
            assert duplicate.state == "TERMINAL" and duplicate.executor_invoked == 0
            assert len(executor.calls) == 1


def test_exhaustive_crash_windows_unknown_path() -> None:
    for point in UNKNOWN_OUTCOME_CRASH_POINTS:
        store, auth, executor, clock = (
            InMemoryStore(),
            AllowAuth(),
            ObservingExecutor(status="unknown"),
            FixedClock(1000),
        )
        binding = _binding(job_id="tsk_unk" + point.replace("_", "")[:10].ljust(12, "0"))
        hook = CrashOnce(point)
        with pytest.raises(SimulatedCrash):
            _coordinator(store, auth, executor, clock, crash_hook=hook).submit(
                binding, {"approval_id": "test-only"}, "worker-1"
            )
        assert hook.triggered is True
        record = store.load(binding.job_id)
        assert record is not None
        validate_record(record)
        assert record.state in (
            ClaimState.APPLYING,
            ClaimState.OUTCOME_UNKNOWN,
            ClaimState.QUARANTINED,
        )
        recovered = _coordinator(store, auth, executor, FixedClock(100_000)).recover(binding.job_id)
        assert recovered.state == "QUARANTINED"
        duplicate = _coordinator(store, auth, executor, FixedClock(100_001)).submit(
            binding, {"approval_id": "test-only"}, "worker-2"
        )
        assert duplicate.executor_invoked == 0
        assert len(executor.calls) == 1


def test_store_failures_after_executor_and_quarantine() -> None:
    # terminal write failure -> OUTCOME_RECORDED, recover to TERMINAL, no re-execution
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_failterminal001")
    store.fail_new_states = {ClaimState.TERMINAL}
    with pytest.raises(Rw2StoreError):
        _coordinator(store, auth, executor, clock).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
    assert store.load(binding.job_id).state == ClaimState.OUTCOME_RECORDED
    assert len(executor.calls) == 1
    store.fail_new_states = set()
    recovered = _coordinator(store, auth, executor, clock).recover(binding.job_id)
    assert recovered.state == "TERMINAL"
    assert len(executor.calls) == 1
    # unknown write failure -> APPLYING, recover quarantines, no re-execution
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(status="unknown"),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_failunknown0001")
    store.fail_new_states = {ClaimState.OUTCOME_UNKNOWN}
    with pytest.raises(Rw2StoreError):
        _coordinator(store, auth, executor, clock).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
    assert store.load(binding.job_id).state == ClaimState.APPLYING
    store.fail_new_states = set()
    assert _coordinator(store, auth, executor, clock).recover(binding.job_id).state == "QUARANTINED"
    assert len(executor.calls) == 1
    # quarantine write failure -> OUTCOME_UNKNOWN, recover quarantines, no re-execution
    store, auth, executor, clock = (
        InMemoryStore(),
        AllowAuth(),
        ObservingExecutor(status="unknown"),
        FixedClock(1000),
    )
    binding = _binding(job_id="tsk_failquarantine01")
    store.fail_new_states = {ClaimState.QUARANTINED}
    with pytest.raises(Rw2StoreError):
        _coordinator(store, auth, executor, clock).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
    assert store.load(binding.job_id).state == ClaimState.OUTCOME_UNKNOWN
    store.fail_new_states = set()
    assert _coordinator(store, auth, executor, clock).recover(binding.job_id).state == "QUARANTINED"
    assert len(executor.calls) == 1
