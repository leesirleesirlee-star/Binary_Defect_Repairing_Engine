"""Crash/failure-window matrix for the Jobs Service Guard (audit evidence).

Injection methods are labelled per test:

* **real process exit**: a forked child calls os._exit(137) at the window; the
  parent inspects the durable SQLite state and retries in a fresh process.
  Exits occur between committed store operations (not SIGKILL mid-transaction,
  not power loss/fsync failure).
* **SQLite trigger**: a real SQLite trigger aborts the write; the transaction
  rolls back through the store's normal error handling.
* **store wrapper**: a SQLiteClaimStore subclass injects a failure/exit around
  one store operation while the guard's real logic runs.
* **state-level**: a claim row is seeded directly at a state with real store
  transitions and recovery is observed without a process crash.
* **monkeypatch/spy**: executor-boundary exception or malformed result.

Post-fix regression matrix for the Service Guard at 0c69af42: the historical
5db5ab71 findings DEFECT-1..4 and OBS-1/OBS-2 are fixed and the strict-xfail
repros were converted to normal passing regression tests. Historical failure
evidence is preserved in docs/jobs/SERVICE_GUARD_INDEPENDENT_AUDIT.md. This test
file does not modify production code; all tests run as normal passing tests with
no strict xfail. No real engine Apply fault injection is performed (executor
spies replace s1_service._execute_prepared); see the audit doc for coverage
limits.
"""

from __future__ import annotations

import io
import json
import multiprocessing
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs import __main__ as jobs_cli
from pipeline.jobs import s1_service, service_guard
from pipeline.jobs.service_guard_store import (
    SQLiteClaimStore,
)
from tests.jobs.service_guard_adversarial_support import (
    add_trigger,
    drop_trigger,
    install_guard_spies,
    real_binding,
    seed_record,
)
from tests.jobs.service_guard_test_support import (
    FakeAuthorizationProvider,
    completed_result,
    make_world,
    operator_entry,
    register_persisted_approval,
    synthetic_binding,
    write_operator_file,
    write_persisted_task,
)

JOB_ID = "tsk_0123456789abcdef"


def _fork_context() -> Any:
    if "fork" not in multiprocessing.get_all_start_methods():
        pytest.skip("fork start method unavailable")
    return multiprocessing.get_context("fork")


def _binding(tag: str = "a") -> dict[str, Any]:
    return synthetic_binding(JOB_ID, tag=tag)


class _CrashStore(SQLiteClaimStore):
    """Store wrapper that exits the child process at a chosen window."""

    def __init__(self, root: str | Path, mode: str) -> None:
        super().__init__(root)
        self._mode = mode

    def record_intent(
        self, job_id, claim_id, owner_id, expected_version, fencing_token, intent, now=None
    ):
        if self._mode == "before_intent":
            os._exit(137)
        record = super().record_intent(
            job_id, claim_id, owner_id, expected_version, fencing_token, intent, now=now
        )
        if self._mode == "after_intent":
            os._exit(137)
        return record

    def mark_applying(self, job_id, claim_id, owner_id, expected_version, fencing_token, now=None):
        record = super().mark_applying(
            job_id, claim_id, owner_id, expected_version, fencing_token, now=now
        )
        if self._mode == "after_applying":
            os._exit(137)
        return record

    def record_commit(
        self,
        job_id,
        claim_id,
        owner_id,
        expected_version,
        fencing_token,
        candidate_sha256,
        outcome,
        now=None,
    ):
        if self._mode == "before_commit":
            os._exit(137)
        return super().record_commit(
            job_id,
            claim_id,
            owner_id,
            expected_version,
            fencing_token,
            candidate_sha256,
            outcome,
            now=now,
        )

    def finalize_terminal(
        self, job_id, claim_id, owner_id, expected_version, fencing_token, now=None
    ):
        if self._mode == "before_finalize":
            os._exit(137)
        record = super().finalize_terminal(
            job_id, claim_id, owner_id, expected_version, fencing_token, now=now
        )
        if self._mode == "after_finalize":
            os._exit(137)
        return record


def _crash_run_worker(
    root_text: str,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    mode: str,
    marker_text: str,
) -> None:
    from pipeline.jobs import s1_service as child_s1
    from pipeline.jobs import service_guard as child_guard

    def prepare_context(job_arg, strategy_artifact, *, root, strategy_bytes=None):
        if mode == "crash_in_prepare":
            os._exit(137)
        return {"job_id": job_arg["job_id"]}

    def verify_inputs(job_arg, context, root, strategy_bytes=None):
        return None

    def execute_prepared(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        with open(marker_text, "a", encoding="utf-8") as handle:
            handle.write("dispatch\n")
        if mode == "crash_in_executor":
            os._exit(137)
        if mode == "crash_in_executor_with_revoke":
            child_guard.revoke_approval(
                root_text,
                actor="m1",
                job_id=job_arg["job_id"],
                reason="post-intent revocation before crash",
                evidence_digest="d" * 64,
            )
            os._exit(137)
        return completed_result(job_arg["job_id"])

    child_s1.prepare_context = prepare_context
    child_s1._verify_inputs = verify_inputs
    child_s1._execute_prepared = execute_prepared
    store_modes = {
        "before_intent",
        "after_intent",
        "after_applying",
        "before_commit",
        "before_finalize",
        "after_finalize",
    }
    store = _CrashStore(root_text, mode) if mode in store_modes else None
    guard = child_guard.ServiceGuard(
        root_text,
        store=store,
        owner_id="crash-owner",
        clock=lambda: 1000,
        lease_ttl_s=10,
    )
    try:
        guard.execute(job, descriptor)
    except BaseException:
        os._exit(99)


def _run_child_crash(
    tmp_path: Path, job: dict[str, Any], descriptor: dict[str, Any], root: Path, mode: str
) -> Path:
    ctx = _fork_context()
    marker = tmp_path / f"executor-marker-{mode}.txt"
    child = ctx.Process(
        target=_crash_run_worker,
        args=(str(root), job, descriptor, mode, str(marker)),
    )
    child.start()
    child.join(30)
    assert child.exitcode == 137, (mode, child.exitcode)
    return marker


def _dispatch_count(marker: Path) -> int:
    if not marker.exists():
        return 0
    return marker.read_text(encoding="utf-8").count("dispatch")


# ---------------------------------------------------------------------------
# Windows before claim / after claim / prepare / intent
# ---------------------------------------------------------------------------
def test_crash_before_claim_state_level_then_single_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    calls = install_guard_spies(monkeypatch)
    store = SQLiteClaimStore(root)
    assert store.recover(job["job_id"], now=100) is None
    result = s1_service.execute_s1_job(job, descriptor, root=root)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1 and calls["apply_strategy"] == 0
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"
    assert [event["event_type"] for event in store.audit_events(job["job_id"])] == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_committed",
        "terminal",
    ]


def test_crash_after_claim_during_prepare_real_process_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    marker = _run_child_crash(tmp_path, job, descriptor, root, "crash_in_prepare")
    assert _dispatch_count(marker) == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "CLAIMED"
    assert record["owner_id"] == "crash-owner"
    assert record["intent_sha256"] is None
    assert record["lease_expires_at"] == 1010
    assert [event["event_type"] for event in store.audit_events(job["job_id"])] == [
        "approval_registered",
        "claim_acquired"
    ]
    calls = install_guard_spies(monkeypatch)
    # Before lease expiry the claim is not reclaimable.
    early = service_guard.ServiceGuard(
        root, owner_id="retry-early", clock=lambda: 1005, lease_ttl_s=10
    )
    with pytest.raises(service_guard.GuardConflictError) as conflict:
        early.execute(job, descriptor)
    assert conflict.value.code == "claim_conflict"
    assert calls["apply"] == 0
    # At/after lease expiry recovery releases the no-intent claim and the retry
    # dispatches once with a new fencing token.
    retry = service_guard.ServiceGuard(
        root, owner_id="retry-owner", clock=lambda: 1011, lease_ttl_s=10
    )
    result = retry.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1 and calls["apply_strategy"] == 0
    assert _dispatch_count(marker) == 0
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"
    assert final["fencing_token"] == 2
    assert final["owner_id"] == "retry-owner"
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "lease_expired",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_committed",
        "terminal",
    ]


def test_crash_after_prepare_before_intent_real_process_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    marker = _run_child_crash(tmp_path, job, descriptor, root, "before_intent")
    assert _dispatch_count(marker) == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "CLAIMED"
    assert record["intent_sha256"] is None
    assert [event["event_type"] for event in store.audit_events(job["job_id"])] == [
        "approval_registered",
        "claim_acquired"
    ]
    calls = install_guard_spies(monkeypatch)
    retry = service_guard.ServiceGuard(
        root, owner_id="retry-owner", clock=lambda: 1011, lease_ttl_s=10
    )
    result = retry.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"
    assert final["fencing_token"] == 2


def test_crash_intent_write_failure_sqlite_trigger_zero_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    add_trigger(
        root,
        "crash_fail_intent",
        "CREATE TRIGGER crash_fail_intent BEFORE UPDATE ON claims "
        "WHEN NEW.state = 'APPLY_INTENT_DURABLE' "
        "BEGIN SELECT RAISE(ABORT, 'intent write forced'); END",
    )
    calls = install_guard_spies(monkeypatch)
    guard = service_guard.ServiceGuard(root, owner_id="owner-a", clock=lambda: 1000, lease_ttl_s=10)
    with pytest.raises(service_guard.ServiceGuardError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "store_unavailable"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "CLAIMED"
    assert record["intent_sha256"] is None
    assert record["version"] == 1
    assert [event["event_type"] for event in store.audit_events(job["job_id"])] == [
        "approval_registered",
        "claim_acquired"
    ]
    drop_trigger(root, "crash_fail_intent")
    retry = service_guard.ServiceGuard(
        root, owner_id="retry-owner", clock=lambda: 1011, lease_ttl_s=10
    )
    result = retry.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"
    assert final["fencing_token"] == 2


def test_crash_after_intent_before_applying_real_process_exit_quarantines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    marker = _run_child_crash(tmp_path, job, descriptor, root, "after_intent")
    assert _dispatch_count(marker) == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "APPLY_INTENT_DURABLE"
    assert record["intent_sha256"] is not None
    assert [event["event_type"] for event in store.audit_events(job["job_id"])] == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
    ]
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(job["job_id"], now=2000)
    assert recovered is not None and recovered["state"] == "QUARANTINED"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    retry = service_guard.ServiceGuard(
        root, owner_id="retry-owner", clock=lambda: 2001, lease_ttl_s=10
    )
    with pytest.raises(service_guard.GuardConflictError) as exc:
        retry.execute(job, descriptor)
    assert exc.value.code == "claim_not_acquirable"
    assert calls["apply"] == 0
    final = store.get(job["job_id"])
    assert final is not None
    assert final["state"] == "QUARANTINED"
    assert final["intent_sha256"] == record["intent_sha256"]
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "outcome_unknown",
        "quarantined",
    ]
    assert "claim_released" not in events


# ---------------------------------------------------------------------------
# APPLYING / executor call windows
# ---------------------------------------------------------------------------
def test_crash_after_applying_before_executor_real_process_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    marker = _run_child_crash(tmp_path, job, descriptor, root, "after_applying")
    assert _dispatch_count(marker) == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "APPLYING"
    assert [event["event_type"] for event in store.audit_events(job["job_id"])] == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
    ]
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(job["job_id"], now=2000)
    assert recovered is not None and recovered["state"] == "QUARANTINED"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    retry = service_guard.ServiceGuard(
        root, owner_id="retry-owner", clock=lambda: 2001, lease_ttl_s=10
    )
    with pytest.raises(service_guard.GuardConflictError):
        retry.execute(job, descriptor)
    assert calls["apply"] == 0
    assert _dispatch_count(marker) == 0
    assert store.get(job["job_id"])["state"] == "QUARANTINED"


def test_crash_during_executor_real_process_exit_quarantines_no_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    marker = _run_child_crash(tmp_path, job, descriptor, root, "crash_in_executor")
    assert _dispatch_count(marker) == 1
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "APPLYING"
    assert [event["event_type"] for event in store.audit_events(job["job_id"])] == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
    ]
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(job["job_id"], now=2000)
    assert recovered is not None and recovered["state"] == "QUARANTINED"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    assert _dispatch_count(marker) == 1
    retry = service_guard.ServiceGuard(
        root, owner_id="retry-owner", clock=lambda: 2001, lease_ttl_s=10
    )
    with pytest.raises(service_guard.GuardConflictError):
        retry.execute(job, descriptor)
    assert calls["apply"] == 0
    assert _dispatch_count(marker) == 1
    final = store.get(job["job_id"])
    assert final is not None
    assert final["state"] == "QUARANTINED"
    assert final["intent_sha256"] == record["intent_sha256"]
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events[-2:] == ["outcome_unknown", "quarantined"]


def test_crash_after_executor_before_commit_real_process_exit_loses_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    marker = _run_child_crash(tmp_path, job, descriptor, root, "before_commit")
    assert _dispatch_count(marker) == 1
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "APPLYING"
    assert record["candidate_sha256"] is None
    assert record["outcome_json"] is None
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(job["job_id"], now=2000)
    assert recovered is not None and recovered["state"] == "QUARANTINED"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    retry = service_guard.ServiceGuard(
        root, owner_id="retry-owner", clock=lambda: 2001, lease_ttl_s=10
    )
    with pytest.raises(service_guard.GuardConflictError):
        retry.execute(job, descriptor)
    assert calls["apply"] == 0
    assert _dispatch_count(marker) == 1
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "QUARANTINED"
    assert final["candidate_sha256"] is None


def test_crash_executor_exception_inprocess_quarantines_no_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)

    def boom(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        raise RuntimeError("executor crashed after dispatch")

    calls = install_guard_spies(monkeypatch, on_execute=boom)
    with pytest.raises(service_guard.GuardQuarantinedError) as exc:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert exc.value.code == "apply_unknown"
    assert "executor_exception" in exc.value.reason_codes
    assert calls["apply"] == 1 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "QUARANTINED"
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_unknown",
        "quarantined",
    ]
    with pytest.raises(service_guard.GuardConflictError) as retry:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert retry.value.code == "claim_not_acquirable"
    assert calls["apply"] == 1
    assert store.get(job["job_id"])["state"] == "QUARANTINED"


def test_crash_executor_non_completed_result_quarantines_no_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)

    def failed_result(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        return {
            "schema_version": "S1ExecutionResultV1",
            "job_id": job_arg["job_id"],
            "execution": {"status": "failed"},
            "claim_status": "unverified",
            "verdict_reason_codes": ["strategy_failed"],
        }

    calls = install_guard_spies(monkeypatch, on_execute=failed_result)
    with pytest.raises(service_guard.GuardQuarantinedError) as exc:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert exc.value.code == "apply_unknown"
    assert "executor_failed_after_intent" in exc.value.reason_codes
    assert calls["apply"] == 1
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "QUARANTINED"
    with pytest.raises(service_guard.GuardConflictError):
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert calls["apply"] == 1
    assert store.get(job["job_id"])["state"] == "QUARANTINED"


def test_crash_malformed_executor_result_must_quarantine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)

    def malformed(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        return {
            "execution": ["completed"],
            "bindings": {"candidate_sha256": "c" * 64},
        }

    calls = install_guard_spies(monkeypatch, on_execute=malformed)
    with pytest.raises(service_guard.GuardQuarantinedError) as exc:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert exc.value.code == "apply_unknown"
    assert calls["apply"] == 1
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None and record["state"] == "QUARANTINED"


# ---------------------------------------------------------------------------
# Commit / terminal windows
# ---------------------------------------------------------------------------
def test_crash_commit_failure_sqlite_trigger_quarantines_no_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    add_trigger(
        root,
        "crash_fail_commit",
        "CREATE TRIGGER crash_fail_commit BEFORE UPDATE ON claims "
        "WHEN NEW.state = 'COMMITTED' "
        "BEGIN SELECT RAISE(ABORT, 'commit forced'); END",
    )
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.ServiceGuardError) as exc:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert exc.value.code == "store_unavailable"
    assert calls["apply"] == 1 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "QUARANTINED"
    assert record["outcome_json"] is None
    assert record["intent_sha256"] is not None
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_unknown",
        "quarantined",
    ]
    drop_trigger(root, "crash_fail_commit")
    with pytest.raises(service_guard.GuardConflictError):
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert calls["apply"] == 1
    assert store.get(job["job_id"])["state"] == "QUARANTINED"


def test_crash_after_commit_before_terminal_real_process_exit_recovers_terminal_no_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    marker = _run_child_crash(tmp_path, job, descriptor, root, "before_finalize")
    assert _dispatch_count(marker) == 1
    store = SQLiteClaimStore(root)
    committed = store.get(job["job_id"])
    assert committed is not None
    assert committed["state"] == "COMMITTED"
    assert committed["outcome_json"] is not None
    assert committed["outcome_sha256"] is not None
    events_before = store.audit_events(job["job_id"])
    assert [event["event_type"] for event in events_before] == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_committed",
    ]
    recovered = store.recover(job["job_id"], now=2000)
    assert recovered is not None
    assert recovered["state"] == "TERMINAL"
    assert recovered["outcome_sha256"] == committed["outcome_sha256"]
    assert json.loads(recovered["outcome_json"]) == completed_result(job["job_id"])
    events_after = store.audit_events(job["job_id"])
    assert events_after[-1]["event_type"] == "terminal"
    assert json.loads(events_after[-1]["payload_json"]).get("recovered") is True
    # A retry returns the stored outcome without dispatching the executor again.
    calls = install_guard_spies(monkeypatch)
    result = service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    assert _dispatch_count(marker) == 1
    assert store.get(job["job_id"])["state"] == "TERMINAL"
    assert len(store.audit_events(job["job_id"])) == len(events_after)


def test_crash_after_terminal_real_process_exit_duplicate_no_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    marker = _run_child_crash(tmp_path, job, descriptor, root, "after_finalize")
    assert _dispatch_count(marker) == 1
    store = SQLiteClaimStore(root)
    terminal = store.get(job["job_id"])
    assert terminal is not None and terminal["state"] == "TERMINAL"
    events = store.audit_events(job["job_id"])
    calls = install_guard_spies(monkeypatch)
    result = service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    assert _dispatch_count(marker) == 1
    assert store.get(job["job_id"])["state"] == "TERMINAL"
    assert store.audit_events(job["job_id"]) == events


def test_crash_committed_state_recovers_terminal_without_apply_state_level(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    binding = real_binding(root, job, descriptor)
    store = SQLiteClaimStore(root)
    committed = seed_record(store, binding, "COMMITTED", now=100)
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(job["job_id"], now=200)
    assert recovered is not None
    assert recovered["state"] == "TERMINAL"
    assert recovered["outcome_sha256"] == committed["outcome_sha256"]
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    result = service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 0
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_committed",
        "terminal",
    ]


def test_crash_committed_unauthorized_caller_does_not_recover_or_mutate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DEFECT-1 fixed: unauthorized execute() must not call recover().

    A COMMITTED row with a stored outcome stays COMMITTED; an unauthenticated
    caller is denied before any state mutation, zero Apply, no outcome change.
    """
    job, descriptor, root = make_world(tmp_path)
    binding = _binding(tag="a")
    store = SQLiteClaimStore(root)
    committed = seed_record(store, binding, "COMMITTED", now=100)
    events_before = store.audit_events(job["job_id"])
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == "authorization_required"
    assert calls["apply"] == 0
    final = store.get(job["job_id"])
    assert final is not None
    assert final["state"] == "COMMITTED"
    assert final["outcome_sha256"] == committed["outcome_sha256"]
    assert store.audit_events(job["job_id"]) == events_before


# ---------------------------------------------------------------------------
# Revocation / recovery intersection
# ---------------------------------------------------------------------------
def test_crash_revoked_before_intent_with_process_exit_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    write_operator_file(root, [operator_entry(actor="m1")])
    marker = _run_child_crash(tmp_path, job, descriptor, root, "crash_in_prepare")
    assert _dispatch_count(marker) == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "CLAIMED"
    revoked = service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job["job_id"],
        reason="revoke after crash before intent",
        evidence_digest="d" * 64,
    )
    assert revoked["revocation_epoch"] == 1
    # Unauthorized retry no longer triggers recovery; expired pre-intent
    # claim is released by explicit maintenance recovery after lease expiry.
    released = store.recover(job["job_id"], now=1011)
    assert released is not None and released["state"] == "PREPARED"
    calls = install_guard_spies(monkeypatch)
    retry = service_guard.ServiceGuard(
        root, owner_id="retry-owner", clock=lambda: 1011, lease_ttl_s=10
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        retry.execute(job, descriptor)
    assert exc.value.code == "approval_revoked"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    assert _dispatch_count(marker) == 0
    final = store.get(job["job_id"])
    assert final is not None
    assert final["state"] == "PREPARED"
    assert final["intent_sha256"] is None
    assert final["owner_id"] is None
    assert store.current_epoch(job["job_id"]) == 1
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == ["approval_registered", "claim_acquired", "approval_revoked", "lease_expired"]
    assert "apply_intent_durable" not in events and "apply_started" not in events


def test_crash_revoked_after_intent_with_process_exit_quarantines_no_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    write_operator_file(root, [operator_entry(actor="m1")])
    marker = _run_child_crash(tmp_path, job, descriptor, root, "crash_in_executor_with_revoke")
    assert _dispatch_count(marker) == 1
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "APPLYING"
    assert record["intent_sha256"] is not None
    assert record["revocation_epoch"] == 0
    assert store.current_epoch(job["job_id"]) == 1
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(job["job_id"], now=2000)
    assert recovered is not None and recovered["state"] == "QUARANTINED"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    assert _dispatch_count(marker) == 1
    retry = service_guard.ServiceGuard(
        root, owner_id="retry-owner", clock=lambda: 2001, lease_ttl_s=10
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        retry.execute(job, descriptor)
    assert exc.value.code == "approval_revoked"
    assert calls["apply"] == 0
    assert _dispatch_count(marker) == 1
    final = store.get(job["job_id"])
    assert final is not None
    assert final["state"] == "QUARANTINED"
    assert final["intent_sha256"] == record["intent_sha256"]
    assert "claim_released" not in [
        event["event_type"] for event in store.audit_events(job["job_id"])
    ]
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "approval_revoked",
        "outcome_unknown",
        "quarantined",
    ]


def test_crash_committed_with_revocation_recovers_terminal_without_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    write_operator_file(root, [operator_entry(actor="m1")])
    binding = real_binding(root, job, descriptor)
    store = SQLiteClaimStore(root)
    committed = seed_record(store, binding, "COMMITTED", now=100)
    service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job["job_id"],
        reason="revoke while committed",
        evidence_digest="e" * 64,
    )
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(job["job_id"], now=200)
    assert recovered is not None
    assert recovered["state"] == "TERMINAL"
    assert recovered["outcome_sha256"] == committed["outcome_sha256"]
    assert calls["apply"] == 0
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert exc.value.code == "approval_revoked"
    assert calls["apply"] == 0
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"
    assert final["outcome_sha256"] == committed["outcome_sha256"]


# ---------------------------------------------------------------------------
# Manual reconcile / unresolved quarantine / recovery executor isolation
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "state",
    ["APPLY_INTENT_DURABLE", "APPLYING", "OUTCOME_UNKNOWN", "QUARANTINED"],
)
def test_crash_recovery_never_calls_executor_post_intent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)
    store = SQLiteClaimStore(root)
    seed_record(store, provider.binding, state, now=100)
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(job["job_id"], now=1000)
    assert recovered is not None and recovered["state"] == "QUARANTINED"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    guard = service_guard.ServiceGuard(root, provider=provider, owner_id="retry-owner")
    with pytest.raises(service_guard.GuardConflictError):
        guard.execute(job, descriptor)
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0


def test_crash_manual_reconcile_only_operator_and_allowed_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = install_guard_spies(monkeypatch)
    # Missing operator authorization denies and leaves quarantine unresolved.
    missing_root = tmp_path / "missing_operator"
    missing_store = SQLiteClaimStore(missing_root)
    binding = _binding(tag="a")
    missing_record = seed_record(missing_store, binding, "QUARANTINED", now=100)
    with pytest.raises(service_guard.GuardAuthorizationError) as denied:
        service_guard.manual_reconcile(
            missing_root,
            actor="m1",
            job_id=JOB_ID,
            resolution="applied_observed",
            evidence_digest="d" * 64,
            expected_version=missing_record["version"],
            expected_token=missing_record["fencing_token"],
        )
    assert denied.value.code == "operator_unauthorized"
    assert missing_store.get(JOB_ID)["state"] == "QUARANTINED"
    write_operator_file(missing_root, [operator_entry(actor="m1")])
    closed = service_guard.manual_reconcile(
        missing_root,
        actor="m1",
        job_id=JOB_ID,
        resolution="applied_observed",
        evidence_digest="d" * 64,
        expected_version=missing_record["version"],
        expected_token=missing_record["fencing_token"],
    )
    assert closed["state"] == "TERMINAL"
    assert calls["apply"] == 0

    allowed = {"OUTCOME_UNKNOWN", "QUARANTINED"}
    states = [
        "PREPARED",
        "CLAIMED",
        "APPLY_INTENT_DURABLE",
        "APPLYING",
        "COMMITTED",
        "TERMINAL",
        "OUTCOME_UNKNOWN",
        "QUARANTINED",
    ]
    for state in states:
        root = tmp_path / state.lower()
        store = SQLiteClaimStore(root)
        binding = _binding(tag="a")
        record = seed_record(store, binding, state, now=100)
        write_operator_file(root, [operator_entry(actor="m1")])
        before_events = store.audit_events(JOB_ID)
        before_row = store.get(JOB_ID)
        if state in allowed:
            closed = service_guard.manual_reconcile(
                root,
                actor="m1",
                job_id=JOB_ID,
                resolution="unknown_accepted",
                evidence_digest="e" * 64,
                expected_version=record["version"],
                expected_token=record["fencing_token"],
            )
            assert closed["state"] == "TERMINAL", state
            assert closed["reconciled_by"] == "m1"
            assert closed["outcome_json"] is None
            events = store.audit_events(JOB_ID)
            assert events[-1]["event_type"] == "manual_reconcile"
            assert len(events) == len(before_events) + 1
        else:
            with pytest.raises(service_guard.GuardConflictError) as exc:
                service_guard.manual_reconcile(
                    root,
                    actor="m1",
                    job_id=JOB_ID,
                    resolution="applied_observed",
                    evidence_digest="e" * 64,
                    expected_version=record["version"],
                    expected_token=record["fencing_token"],
                )
            assert exc.value.code == "invalid_transition", state
            assert store.get(JOB_ID) == before_row, state
            assert store.audit_events(JOB_ID) == before_events, state
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0


def test_crash_unresolved_quarantine_blocks_success_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    binding = real_binding(root, job, descriptor)
    store = SQLiteClaimStore(root)
    quarantined = seed_record(store, binding, "QUARANTINED", now=100)
    calls = install_guard_spies(monkeypatch)
    payload = {"root": str(root), "job": job, "strategy_artifact": descriptor}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert jobs_cli.main(["execute-s1"]) == 2
    output = json.loads(capsys.readouterr().out)
    assert output["error"] == "service_guard"
    assert output["code"] == "claim_not_acquirable"
    assert "claim_status" not in output
    assert calls["apply"] == 0
    assert store.get(job["job_id"])["state"] == "QUARANTINED"

    write_operator_file(root, [operator_entry(actor="m1")])
    reconciled = service_guard.manual_reconcile(
        root,
        actor="m1",
        job_id=job["job_id"],
        resolution="unknown_accepted",
        evidence_digest="d" * 64,
        expected_version=quarantined["version"],
        expected_token=quarantined["fencing_token"],
    )
    assert reconciled["state"] == "TERMINAL"
    assert reconciled["outcome_json"] is None
    assert calls["apply"] == 0
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert jobs_cli.main(["execute-s1"]) == 2
    output = json.loads(capsys.readouterr().out)
    assert output["error"] == "service_guard"
    assert output["code"] == "claim_not_acquirable"
    assert "claim_status" not in output
    assert calls["apply"] == 0
    assert store.get(job["job_id"])["state"] == "TERMINAL"
