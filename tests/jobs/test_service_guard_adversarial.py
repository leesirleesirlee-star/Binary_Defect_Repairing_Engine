"""Post-fix adversarial verification (G01-G15) for the Jobs Service Guard.

Regression tests for the D1-D7 Service Guard at 0c69af42, which fixed the
independent 5db5ab71 audit findings DEFECT-1..4 and OBS-1/OBS-2. Those findings,
including the historical strict-xfail evidence, are preserved in
docs/jobs/SERVICE_GUARD_INDEPENDENT_AUDIT.md. Current tests run as normal
passing tests with no strict xfail; the historical 5db5ab71 failure evidence is
superseded by the post-fix re-verification. FakeAuthorizationProvider and
executor spies are test-only injections; the production persisted provider and
real SQLiteClaimStore/ServiceGuard are used wherever the requirement is about
production behavior.
"""

from __future__ import annotations

import copy
import io
import json
import multiprocessing
import sqlite3
import sys
import threading
import time
from pathlib import Path
from queue import Empty
from typing import Any

import pytest

from pipeline.jobs import __main__ as jobs_cli
from pipeline.jobs import s1_service, service_guard
from pipeline.jobs.service_guard_store import (
    ClaimConflict,
    ServiceGuardStoreError,
    SQLiteClaimStore,
)
from tests.jobs.service_guard_adversarial_support import (
    add_trigger,
    drop_trigger,
    install_guard_spies,
    intent_for,
    second_strategy_descriptor,
    seed_record,
    write_task_record,
)
from tests.jobs.service_guard_test_support import (
    FakeAuthorizationProvider,
    acquire_test,
    completed_result,
    make_world,
    operator_entry,
    register_persisted_approval,
    register_provider_approval,
    synthetic_binding,
    write_operator_file,
    write_persisted_task,
)

JOB_ID = "tsk_0123456789abcdef"


def _store_binding(job_id: str = JOB_ID, tag: str = "a") -> dict[str, Any]:
    return synthetic_binding(job_id, tag=tag)


def _fork_context() -> Any:
    if "fork" not in multiprocessing.get_all_start_methods():
        pytest.skip("fork start method unavailable")
    return multiprocessing.get_context("fork")


def _join_all(processes: list[Any], *, timeout: float = 20.0) -> None:
    for process in processes:
        process.join(timeout=timeout)
    for process in processes:
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
    for process in processes:
        if process.is_alive():
            process.kill()
            process.join(timeout=5)


# ---------------------------------------------------------------------------
# G01: multiprocess same Job, at most one executor, others reject
# ---------------------------------------------------------------------------
def _g01_race_worker(
    root_text: str,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    provider_mode: str,
    index: int,
    start: Any,
    applied: Any,
    release: Any,
    counter: Any,
    results: Any,
) -> None:
    try:
        from pipeline.jobs import s1_service as child_s1
        from pipeline.jobs import service_guard as child_guard

        def prepare_context(job_arg, strategy_artifact, *, root, strategy_bytes=None):
            return {"job_id": job_arg["job_id"]}

        def verify_inputs(job_arg, context, root, strategy_bytes=None):
            return None

        def execute_prepared(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
            with counter.get_lock():
                counter.value += 1
            applied.set()
            if not release.wait(30):
                raise RuntimeError("release wait timed out")
            return completed_result(job_arg["job_id"])

        def forbidden_engine(*args, **kwargs):
            raise AssertionError("s1_engine.apply_strategy must not be reached")

        child_s1.prepare_context = prepare_context
        child_s1._verify_inputs = verify_inputs
        child_s1._execute_prepared = execute_prepared
        child_s1.s1_engine.apply_strategy = forbidden_engine
        if not start.wait(30):
            results.put((index, "unexpected", "start timeout", None, None))
            return
        try:
            if provider_mode == "real":
                outcome = child_guard.execute_guarded_s1_job(job, descriptor, root=root_text)
            else:
                provider = FakeAuthorizationProvider(job, descriptor)
                guard = child_guard.ServiceGuard(
                    root_text, provider=provider, owner_id=f"owner-{index}"
                )
                outcome = guard.execute(job, descriptor)
            results.put((index, "ok", outcome.get("claim_status"), None, None))
        except child_guard.ServiceGuardError as exc:
            results.put(
                (index, "guard_error", exc.code, list(exc.reason_codes), type(exc).__name__)
            )
        except BaseException as exc:  # pragma: no cover - diagnostic path
            results.put((index, "unexpected", type(exc).__name__, str(exc)[:200], None))
    except BaseException as exc:  # pragma: no cover - diagnostic path
        results.put((index, "unexpected", type(exc).__name__, str(exc)[:200], None))


def _run_g01_race(
    tmp_path: Path, workers: int, provider_mode: str
) -> tuple[dict[str, Any], Path, list[tuple[Any, ...]], int, list[int | None]]:
    ctx = _fork_context()
    job, descriptor, root = make_world(tmp_path)
    if provider_mode == "real":
        write_persisted_task(root, job, descriptor)
    # Initialize the store in the parent so this test measures claim/guard
    # contention rather than concurrent first-open journal_mode switching
    # (see the G08 journal_mode contention observation).
    SQLiteClaimStore(root).initialize()
    if provider_mode == "real":
        register_persisted_approval(root, job, descriptor)
    else:
        seed = FakeAuthorizationProvider(job, descriptor)
        SQLiteClaimStore(root).register_approval(seed.binding, seed.approval, now=1000)
    start = ctx.Event()
    applied = ctx.Event()
    release = ctx.Event()
    counter = ctx.Value("i", 0)
    results = ctx.Queue()
    processes = [
        ctx.Process(
            target=_g01_race_worker,
            args=(
                str(root),
                job,
                descriptor,
                provider_mode,
                index,
                start,
                applied,
                release,
                counter,
                results,
            ),
        )
        for index in range(workers)
    ]
    for process in processes:
        process.start()
    collected: list[tuple[Any, ...]] = []
    released = False
    try:
        start.set()
        timeout = 45.0 if provider_mode == "real" else 20.0
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(collected) < workers:
            if applied.is_set() and len(collected) >= workers - 1:
                break
            if counter.value > 1 and not released:
                release.set()
                released = True
            try:
                collected.append(results.get(timeout=0.2))
            except Empty:
                continue
        if not released:
            release.set()
            released = True
        collect_deadline = time.monotonic() + (20.0 if provider_mode == "real" else 10.0)
        while len(collected) < workers and time.monotonic() < collect_deadline:
            try:
                collected.append(results.get(timeout=0.2))
            except Empty:
                continue
        _join_all(processes, timeout=15)
    finally:
        release.set()
        _join_all(processes, timeout=10)
        results.close()
    return job, root, collected, int(counter.value), [p.exitcode for p in processes]


@pytest.mark.parametrize("workers", [2, 4, 8, 16, 32])
def test_g01_multiprocess_same_job_at_most_one_executor(tmp_path: Path, workers: int) -> None:
    job, root, results, apply_calls, exitcodes = _run_g01_race(tmp_path, workers, "fake")
    assert exitcodes == [0] * workers, (exitcodes, results)
    assert len(results) == workers, results
    assert sorted(item[0] for item in results) == list(range(workers))
    # At-most-once dispatch is the G01 invariant. The historical 5db5ab71 audit
    # observed DEFECT-1 (concurrent requests quarantining the in-flight claim);
    # that is fixed in 0c69af42 and the dedicated regression tests below assert
    # the winner reaches TERMINAL. This race test keeps its historical
    # at-most-once assertions unchanged.
    assert apply_calls <= 1, results
    store = SQLiteClaimStore(root)
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events.count("claim_acquired") == 1
    assert events.count("apply_intent_durable") == 1
    assert events.count("apply_started") <= 1
    assert events.count("apply_started") == apply_calls
    assert events.count("outcome_committed") <= 1
    assert events.count("terminal") <= 1
    allowed = {"claim_conflict", "claim_not_acquirable", "stale_version", "apply_unknown"}
    ok = [item for item in results if item[1] == "ok"]
    assert len(ok) <= 1, results
    for item in results:
        if item[1] == "ok":
            continue
        assert item[1] == "guard_error", item
        assert item[2] in allowed, item
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] in {"TERMINAL", "QUARANTINED"}
    if ok:
        assert len(ok) == 1 and record["state"] == "TERMINAL" and apply_calls == 1
    else:
        assert record["state"] == "QUARANTINED"


@pytest.mark.parametrize("workers", [2, 4])
def test_g01_real_persisted_provider_multiprocess_at_most_one_executor(
    tmp_path: Path, workers: int
) -> None:
    job, root, results, apply_calls, exitcodes = _run_g01_race(tmp_path, workers, "real")
    assert exitcodes == [0] * workers, (exitcodes, results)
    assert len(results) == workers, results
    assert apply_calls <= 1, results
    store = SQLiteClaimStore(root)
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events.count("claim_acquired") == 1
    assert events.count("apply_intent_durable") == 1
    assert events.count("apply_started") == apply_calls
    assert all(
        item[1] == "ok" or (item[1] == "guard_error" and item[2] != "authorization_required")
        for item in results
    ), results
    record = store.get(job["job_id"])
    assert record is not None and record["state"] in {"TERMINAL", "QUARANTINED"}


def test_g01_concurrent_duplicate_must_not_quarantine_inflight_claim(tmp_path: Path) -> None:
    ctx = _fork_context()
    job, descriptor, root = make_world(tmp_path)
    seed = FakeAuthorizationProvider(job, descriptor)
    SQLiteClaimStore(root).register_approval(seed.binding, seed.approval, now=1000)
    start = ctx.Event()
    applied = ctx.Event()
    release = ctx.Event()
    counter = ctx.Value("i", 0)
    queue = ctx.Queue()
    winner = ctx.Process(
        target=_g01_race_worker,
        args=(str(root), job, descriptor, "fake", 0, start, applied, release, counter, queue),
    )
    winner.start()
    loser = None
    try:
        start.set()
        assert applied.wait(20), "winner never entered the executor"
        assert counter.value == 1
        loser_start = ctx.Event()
        loser = ctx.Process(
            target=_g01_race_worker,
            args=(
                str(root),
                job,
                descriptor,
                "fake",
                1,
                loser_start,
                applied,
                release,
                counter,
                queue,
            ),
        )
        loser.start()
        loser_start.set()
        loser.join(20)
        assert loser.exitcode == 0
        assert counter.value == 1, "second process must not enter the executor"
        release.set()
        winner.join(20)
        assert winner.exitcode == 0
        results: list[tuple[Any, ...]] = []
        while len(results) < 2:
            try:
                results.append(queue.get(timeout=5))
            except Empty:
                break
    finally:
        release.set()
        _join_all([process for process in (winner, loser) if process is not None])
        queue.close()
    record = SQLiteClaimStore(root).get(job["job_id"])
    # Desired invariant: the single dispatched execution survives a duplicate
    # concurrent request and reaches TERMINAL; the duplicate merely rejects.
    assert record is not None and record["state"] == "TERMINAL", (record, results)
    assert [item for item in results if item[1] == "ok"], results
    assert counter.value == 1


def test_g01_unauthorized_execute_must_not_quarantine_inflight_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)
    register_provider_approval(root, provider)
    entered = threading.Event()
    release = threading.Event()
    calls = {"apply": 0}

    def blocking_execute(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        calls["apply"] += 1
        entered.set()
        assert release.wait(10)
        return completed_result(job_arg["job_id"])

    def prepare_context(job_arg, strategy_artifact, *, root, strategy_bytes=None):
        return {"job_id": job_arg["job_id"]}

    monkeypatch.setattr(s1_service, "prepare_context", prepare_context)
    monkeypatch.setattr(
        s1_service,
        "_verify_inputs",
        lambda job, ctx, root, strategy_bytes=None: None,
    )
    monkeypatch.setattr(s1_service, "_execute_prepared", blocking_execute)
    winner: dict[str, Any] = {}

    def run_winner() -> None:
        try:
            winner["result"] = service_guard.ServiceGuard(
                root, provider=provider, owner_id="owner-winner"
            ).execute(job, descriptor)
        except BaseException as exc:  # pragma: no cover - diagnostic path
            winner["error"] = exc

    thread = threading.Thread(target=run_winner)
    thread.start()
    try:
        assert entered.wait(10), "winner never entered the executor"
        # No persisted Task approval exists: the direct public entry must be
        # authorized-denied and must not mutate the active claim.
        with pytest.raises(service_guard.GuardAuthorizationError) as denied:
            s1_service.execute_s1_job(job, descriptor, root=root)
        assert denied.value.code == "authorization_required"
        assert calls["apply"] == 1
    finally:
        release.set()
        thread.join(10)
    assert "error" not in winner, repr(winner.get("error"))
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL", record
    assert calls["apply"] == 1


def test_g01_concurrent_request_must_not_quarantine_between_intent_and_applying(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    entered = threading.Event()
    release = threading.Event()

    class BlockingMarkApplyingStore(SQLiteClaimStore):
        def mark_applying(
            self, job_id, claim_id, owner_id, expected_version, fencing_token, now=None
        ):
            entered.set()
            assert release.wait(10)
            return super().mark_applying(
                job_id, claim_id, owner_id, expected_version, fencing_token, now=now
            )

    calls = install_guard_spies(monkeypatch)
    provider = FakeAuthorizationProvider(job, descriptor)
    register_provider_approval(root, provider)
    guard = service_guard.ServiceGuard(
        root,
        store=BlockingMarkApplyingStore(root),
        provider=provider,
        owner_id="owner-winner",
    )
    winner: dict[str, Any] = {}

    def run_winner() -> None:
        try:
            winner["result"] = guard.execute(job, descriptor)
        except BaseException as exc:  # pragma: no cover - diagnostic path
            winner["error"] = exc

    thread = threading.Thread(target=run_winner)
    thread.start()
    try:
        assert entered.wait(10)
        pending = SQLiteClaimStore(root).get(job["job_id"])
        assert pending is not None and pending["state"] == "APPLY_INTENT_DURABLE"
        with pytest.raises(service_guard.GuardConflictError) as loser:
            service_guard.ServiceGuard(
                root,
                provider=FakeAuthorizationProvider(job, descriptor),
                owner_id="owner-loser",
            ).execute(job, descriptor)
        assert loser.value.code == "claim_not_acquirable"
        assert calls["apply"] == 0
    finally:
        release.set()
        thread.join(10)
    # Desired invariant: the in-flight owner continues to Apply once and finishes
    # TERMINAL; the duplicate only rejects.
    assert "error" not in winner, repr(winner.get("error"))
    assert winner.get("result") == completed_result(job["job_id"])
    assert calls["apply"] == 1
    final = SQLiteClaimStore(root).get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"


# ---------------------------------------------------------------------------
# G02: two-process claim/CAS
# ---------------------------------------------------------------------------
def _g02_race_worker(
    index: int,
    root_text: str,
    binding: dict[str, Any],
    start: Any,
    results: Any,
) -> None:
    try:
        start.wait(30)
        record = acquire_test(SQLiteClaimStore(root_text),
            binding, owner_id=f"proc-{index}", lease_ttl_s=60, now=100
        )
        results.put(
            (
                "ok",
                index,
                record["claim_id"],
                record["fencing_token"],
                record["owner_id"],
                record["version"],
            )
        )
    except ClaimConflict as exc:
        results.put(("conflict", index, exc.code, None, None, None))
    except BaseException as exc:  # pragma: no cover - diagnostic path
        results.put(("error", index, type(exc).__name__, str(exc)[:200], None, None))


def _g02_old_owner_worker(
    root_text: str,
    binding: dict[str, Any],
    acquired: Any,
    proceed: Any,
    results: Any,
) -> None:
    try:
        store = SQLiteClaimStore(root_text)
        record = acquire_test(store, binding, owner_id="proc-old", lease_ttl_s=10, now=100)
        results.put(("acquired", record["claim_id"], record["fencing_token"], record["version"]))
        acquired.set()
        if not proceed.wait(30):
            results.put(("error", "proceed timeout", None, None))
            return
        job_id = record["job_id"]
        claim_id = record["claim_id"]
        owner = record["owner_id"]
        version = record["version"]
        token = record["fencing_token"]
        attempts = {
            "record_intent": lambda: store.record_intent(
                job_id, claim_id, owner, version, token, intent_for(record), now=120
            ),
            "mark_applying": lambda: store.mark_applying(
                job_id, claim_id, owner, version, token, now=120
            ),
            "record_commit": lambda: store.record_commit(
                job_id,
                claim_id,
                owner,
                version,
                token,
                "c" * 64,
                completed_result(job_id, "c" * 64),
                now=120,
            ),
            "finalize_terminal": lambda: store.finalize_terminal(
                job_id, claim_id, owner, version, token, now=120
            ),
            "release": lambda: store.release(job_id, claim_id, owner, version, token, now=120),
            "renew": lambda: store.renew(job_id, claim_id, owner, version, token, 60, now=120),
            "mark_unknown": lambda: store.mark_unknown(
                job_id, claim_id, owner, version, token, "stale", now=120
            ),
            "quarantine": lambda: store.quarantine(job_id, version, token, reason="stale", now=120),
            "manual_reconcile": lambda: store.manual_reconcile(
                job_id,
                actor="m1",
                resolution="no_apply_observed",
                evidence_digest="d" * 64,
                expected_version=version,
                expected_token=token,
                authorization_ref="op_test",
                now=120,
            ),
        }
        codes: dict[str, str] = {}
        for name, attempt in attempts.items():
            try:
                attempt()
                codes[name] = "ACCEPTED"
            except ClaimConflict as exc:
                codes[name] = exc.code
            except ServiceGuardStoreError as exc:
                codes[name] = exc.code
            except BaseException as exc:  # pragma: no cover - diagnostic path
                codes[name] = type(exc).__name__
        results.put(("attempts", codes))
    except BaseException as exc:  # pragma: no cover - diagnostic path
        results.put(("error", type(exc).__name__, str(exc)[:200], None))


def _g02_new_owner_worker(
    root_text: str,
    binding: dict[str, Any],
    go: Any,
    results: Any,
) -> None:
    try:
        go.wait(30)
        store = SQLiteClaimStore(root_text)
        record = acquire_test(store, binding, owner_id="proc-new", lease_ttl_s=60, now=111)
        record = store.record_intent(
            record["job_id"],
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            intent_for(record),
            now=112,
        )
        record = store.mark_applying(
            record["job_id"],
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            now=113,
        )
        record = store.record_commit(
            record["job_id"],
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            "c" * 64,
            completed_result(record["job_id"], "c" * 64),
            now=114,
        )
        record = store.finalize_terminal(
            record["job_id"],
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            now=115,
        )
        results.put(
            (
                "ok",
                record["claim_id"],
                record["fencing_token"],
                record["version"],
                record["owner_id"],
                record["state"],
            )
        )
    except BaseException as exc:  # pragma: no cover - diagnostic path
        results.put(("error", type(exc).__name__, getattr(exc, "code", str(exc))))


def test_g02_two_process_claim_race_exactly_one_owner(tmp_path: Path) -> None:
    ctx = _fork_context()
    # Pre-initialize so the race measures claim acquisition, not concurrent
    # first-open journal_mode switching (OBS-3, covered in G08).
    SQLiteClaimStore(tmp_path).initialize()
    binding = _store_binding()
    start = ctx.Event()
    results = ctx.Queue()
    processes = [
        ctx.Process(target=_g02_race_worker, args=(index, str(tmp_path), binding, start, results))
        for index in range(2)
    ]
    for process in processes:
        process.start()
    collected: list[tuple[Any, ...]] = []
    try:
        start.set()
        while len(collected) < 2:
            try:
                collected.append(results.get(timeout=10))
            except Empty:
                break
        _join_all(processes)
    finally:
        _join_all(processes)
        results.close()
    assert [p.exitcode for p in processes] == [0, 0]
    assert len(collected) == 2, collected
    winners = [item for item in collected if item[0] == "ok"]
    conflicts = [item for item in collected if item[0] == "conflict"]
    assert len(winners) == 1, collected
    assert len(conflicts) == 1 and conflicts[0][2] == "claim_conflict", collected
    assert winners[0][3] == 1 and winners[0][5] == 1
    store = SQLiteClaimStore(tmp_path)
    record = store.get(binding["job_id"])
    assert record is not None
    assert record["owner_id"] == winners[0][4]
    assert record["fencing_token"] == 1
    assert [event["event_type"] for event in store.audit_events(binding["job_id"])] == [
        "approval_registered",
        "claim_acquired"
    ]


def test_g02_two_process_reclaim_then_stale_owner_cas_rejected(tmp_path: Path) -> None:
    ctx = _fork_context()
    SQLiteClaimStore(tmp_path).initialize()
    binding = _store_binding()
    acquired = ctx.Event()
    proceed = ctx.Event()
    go = ctx.Event()
    old_results = ctx.Queue()
    new_results = ctx.Queue()
    old = ctx.Process(
        target=_g02_old_owner_worker,
        args=(str(tmp_path), binding, acquired, proceed, old_results),
    )
    new = ctx.Process(
        target=_g02_new_owner_worker,
        args=(str(tmp_path), binding, go, new_results),
    )
    old.start()
    new.start()
    try:
        assert acquired.wait(20)
        acquired_a = old_results.get(timeout=10)
        assert acquired_a[0] == "acquired", acquired_a
        go.set()
        new_result = new_results.get(timeout=20)
        assert new_result[0] == "ok", new_result
        proceed.set()
        attempts = old_results.get(timeout=20)
        assert attempts[0] == "attempts", attempts
        _join_all([new, old])
    finally:
        proceed.set()
        go.set()
        _join_all([old, new])
        old_results.close()
        new_results.close()
    assert old.exitcode == 0 and new.exitcode == 0
    codes = attempts[1]
    assert codes and "ACCEPTED" not in codes.values(), codes
    assert set(codes.values()) <= {
        "stale_owner",
        "stale_version",
        "stale_fencing",
        "claim_mismatch",
        "invalid_transition",
    }, codes
    store = SQLiteClaimStore(tmp_path)
    record = store.get(binding["job_id"])
    assert record is not None
    assert record["state"] == "TERMINAL"
    assert record["owner_id"] == "proc-new"
    assert record["fencing_token"] == 2
    assert record["version"] == 6
    assert [event["event_type"] for event in store.audit_events(binding["job_id"])] == [
        "approval_registered",
        "claim_acquired",
        "claim_reclaimed",
        "apply_intent_durable",
        "apply_started",
        "outcome_committed",
        "terminal",
    ]


# ---------------------------------------------------------------------------
# G03: expired no-intent reclaim; clock rollback; post-intent cannot reclaim
# ---------------------------------------------------------------------------
def test_g03_expired_no_intent_claim_release_reclaim_and_clock_rollback(
    tmp_path: Path,
) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _store_binding()
    first = acquire_test(store, binding, owner_id="worker-old", lease_ttl_s=10, now=100)
    assert store.recover(JOB_ID, now=105)["state"] == "CLAIMED"
    with pytest.raises(ClaimConflict) as early:
        acquire_test(store, binding, owner_id="worker-early", lease_ttl_s=60, now=105)
    assert early.value.code == "claim_conflict"
    assert store.recover(JOB_ID, now=109)["state"] == "CLAIMED"
    released = store.recover(JOB_ID, now=110)
    assert released is not None
    assert released["state"] == "PREPARED"
    assert released["owner_id"] is None
    assert released["version"] == 2
    assert released["fencing_token"] == 1
    # Clock rollback must not make the old claim acquirable nor reset fencing.
    assert store.recover(JOB_ID, now=50)["state"] == "PREPARED"
    second = acquire_test(store, binding, owner_id="worker-new", lease_ttl_s=60, now=50)
    assert second["state"] == "CLAIMED"
    assert second["owner_id"] == "worker-new"
    assert second["fencing_token"] == first["fencing_token"] + 1 == 2
    assert second["version"] == 3
    with pytest.raises(ClaimConflict) as stale:
        store.record_intent(
            JOB_ID,
            first["claim_id"],
            first["owner_id"],
            first["version"],
            first["fencing_token"],
            intent_for(first),
            now=120,
        )
    assert stale.value.code in {"stale_owner", "stale_version", "stale_fencing"}
    events = [event["event_type"] for event in store.audit_events(JOB_ID)]
    assert events == ["approval_registered", "claim_acquired", "lease_expired", "claim_acquired"]


def test_g03_guard_reclaims_expired_no_intent_claim_and_applies_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)
    store = SQLiteClaimStore(root)
    seeded = acquire_test(
        store, provider.binding, owner_id="crashed-owner", lease_ttl_s=10, now=100
    )
    calls = install_guard_spies(monkeypatch)
    guard = service_guard.ServiceGuard(
        root, provider=provider, owner_id="owner-new", clock=lambda: 200
    )
    result = guard.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "TERMINAL"
    assert record["owner_id"] == "owner-new"
    assert record["fencing_token"] == seeded["fencing_token"] + 1 == 2
    assert record["version"] == 7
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
    with pytest.raises(ClaimConflict):
        store.record_intent(
            job["job_id"],
            seeded["claim_id"],
            seeded["owner_id"],
            seeded["version"],
            seeded["fencing_token"],
            intent_for(seeded),
            now=201,
        )


def test_g03_expired_post_intent_claim_is_quarantined_not_reclaimed(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _store_binding()
    seeded = seed_record(store, binding, "APPLYING", now=100, lease_ttl_s=10)
    recovered = store.recover(JOB_ID, now=1000)
    assert recovered is not None
    assert recovered["state"] == "QUARANTINED"
    assert recovered["owner_id"] == "worker-seed"
    assert recovered["intent_sha256"] == seeded["intent_sha256"]
    with pytest.raises(ClaimConflict) as exc:
        acquire_test(store, binding, owner_id="worker-new", lease_ttl_s=60, now=1001)
    assert exc.value.code == "claim_not_acquirable"
    events = [event["event_type"] for event in store.audit_events(JOB_ID)]
    assert "claim_reclaimed" not in events
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_unknown",
        "quarantined",
    ]


# ---------------------------------------------------------------------------
# G04: stale owner/token/version/claim CAS writes rejected
# ---------------------------------------------------------------------------
def test_g04_stale_owner_token_and_wrong_cas_fields_rejected_pre_intent(
    tmp_path: Path,
) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _store_binding()
    old = acquire_test(store, binding, owner_id="owner-old", lease_ttl_s=10, now=100)
    current = acquire_test(store, binding, owner_id="owner-new", lease_ttl_s=60, now=111)
    assert current["fencing_token"] == 2 and current["version"] == 2

    def snapshot() -> tuple[Any, ...]:
        record = store.get(JOB_ID)
        assert record is not None
        return (
            record["state"],
            record["version"],
            record["fencing_token"],
            record["owner_id"],
            record["intent_sha256"],
            len(store.audit_events(JOB_ID)),
        )

    def rejected(label: str, call: Any, expected: set[str]) -> None:
        before = snapshot()
        with pytest.raises(ClaimConflict) as exc:
            call()
        assert exc.value.code in expected, (label, exc.value.code)
        assert snapshot() == before, label

    def old_intent() -> Any:
        return store.record_intent(
            JOB_ID,
            old["claim_id"],
            old["owner_id"],
            old["version"],
            old["fencing_token"],
            intent_for(old),
            now=120,
        )

    rejected("old record_intent", old_intent, {"stale_owner"})
    rejected(
        "old release",
        lambda: store.release(
            JOB_ID,
            old["claim_id"],
            old["owner_id"],
            old["version"],
            old["fencing_token"],
            now=120,
        ),
        {"stale_owner"},
    )
    rejected(
        "old renew",
        lambda: store.renew(
            JOB_ID,
            old["claim_id"],
            old["owner_id"],
            old["version"],
            old["fencing_token"],
            60,
            now=120,
        ),
        {"stale_owner"},
    )
    rejected(
        "old mark_applying",
        lambda: store.mark_applying(
            JOB_ID,
            old["claim_id"],
            old["owner_id"],
            old["version"],
            old["fencing_token"],
            now=120,
        ),
        {"stale_owner", "invalid_transition"},
    )
    rejected(
        "old record_commit",
        lambda: store.record_commit(
            JOB_ID,
            old["claim_id"],
            old["owner_id"],
            old["version"],
            old["fencing_token"],
            "c" * 64,
            completed_result(JOB_ID, "c" * 64),
            now=120,
        ),
        {"stale_owner", "invalid_transition"},
    )
    rejected(
        "old finalize_terminal",
        lambda: store.finalize_terminal(
            JOB_ID,
            old["claim_id"],
            old["owner_id"],
            old["version"],
            old["fencing_token"],
            now=120,
        ),
        {"stale_owner", "invalid_transition"},
    )
    rejected(
        "old mark_unknown",
        lambda: store.mark_unknown(
            JOB_ID,
            old["claim_id"],
            old["owner_id"],
            old["version"],
            old["fencing_token"],
            "stale",
            now=120,
        ),
        {"stale_owner", "invalid_transition"},
    )
    rejected(
        "old quarantine",
        lambda: store.quarantine(JOB_ID, old["version"], old["fencing_token"], now=120),
        {"stale_version"},
    )
    rejected(
        "old manual_reconcile",
        lambda: store.manual_reconcile(
            JOB_ID,
            actor="m1",
            resolution="no_apply_observed",
            evidence_digest="d" * 64,
            expected_version=old["version"],
            expected_token=old["fencing_token"],
            authorization_ref="op_test",
            now=120,
        ),
        {"stale_version"},
    )
    # Wrong dimensions with the current owner/state.
    rejected(
        "wrong claim_id",
        lambda: store.record_intent(
            JOB_ID,
            "clm_" + "f" * 24,
            current["owner_id"],
            current["version"],
            current["fencing_token"],
            intent_for(current),
            now=120,
        ),
        {"claim_mismatch"},
    )
    rejected(
        "wrong owner",
        lambda: store.record_intent(
            JOB_ID,
            current["claim_id"],
            "intruder",
            current["version"],
            current["fencing_token"],
            intent_for(current),
            now=120,
        ),
        {"stale_owner"},
    )
    rejected(
        "wrong version",
        lambda: store.record_intent(
            JOB_ID,
            current["claim_id"],
            current["owner_id"],
            current["version"] + 1,
            current["fencing_token"],
            intent_for(current),
            now=120,
        ),
        {"stale_version"},
    )
    rejected(
        "wrong fencing token",
        lambda: store.record_intent(
            JOB_ID,
            current["claim_id"],
            current["owner_id"],
            current["version"],
            current["fencing_token"] + 1,
            intent_for(current),
            now=120,
        ),
        {"stale_fencing"},
    )
    # Advance the current owner to APPLY_INTENT_DURABLE and repeat key checks.
    durable = store.record_intent(
        JOB_ID,
        current["claim_id"],
        current["owner_id"],
        current["version"],
        current["fencing_token"],
        intent_for(current),
        now=121,
    )
    assert durable["state"] == "APPLY_INTENT_DURABLE"
    rejected(
        "old mark_applying after intent",
        lambda: store.mark_applying(
            JOB_ID,
            old["claim_id"],
            old["owner_id"],
            old["version"],
            old["fencing_token"],
            now=122,
        ),
        {"stale_owner"},
    )
    rejected(
        "wrong token mark_applying",
        lambda: store.mark_applying(
            JOB_ID,
            durable["claim_id"],
            durable["owner_id"],
            durable["version"],
            durable["fencing_token"] + 1,
            now=122,
        ),
        {"stale_fencing"},
    )
    rejected(
        "wrong version mark_applying",
        lambda: store.mark_applying(
            JOB_ID,
            durable["claim_id"],
            durable["owner_id"],
            durable["version"] + 1,
            durable["fencing_token"],
            now=122,
        ),
        {"stale_version"},
    )
    rejected(
        "wrong owner mark_applying",
        lambda: store.mark_applying(
            JOB_ID,
            durable["claim_id"],
            "intruder",
            durable["version"],
            durable["fencing_token"],
            now=122,
        ),
        {"stale_owner"},
    )
    rejected(
        "wrong claim mark_applying",
        lambda: store.mark_applying(
            JOB_ID,
            "clm_" + "f" * 24,
            durable["owner_id"],
            durable["version"],
            durable["fencing_token"],
            now=122,
        ),
        {"claim_mismatch"},
    )


def test_g04_stale_owner_token_rejected_at_commit_terminal_and_quarantine(
    tmp_path: Path,
) -> None:
    store = SQLiteClaimStore(tmp_path / "committed")
    binding = _store_binding(tag="d")
    old = acquire_test(store, binding, owner_id="owner-old", lease_ttl_s=10, now=100)
    current = acquire_test(store, binding, owner_id="owner-new", lease_ttl_s=60, now=111)
    current = store.record_intent(
        JOB_ID,
        current["claim_id"],
        current["owner_id"],
        current["version"],
        current["fencing_token"],
        intent_for(current),
        now=112,
    )
    current = store.mark_applying(
        JOB_ID,
        current["claim_id"],
        current["owner_id"],
        current["version"],
        current["fencing_token"],
        now=113,
    )
    committed = store.record_commit(
        JOB_ID,
        current["claim_id"],
        current["owner_id"],
        current["version"],
        current["fencing_token"],
        "c" * 64,
        completed_result(JOB_ID, "c" * 64),
        now=114,
    )
    for label, call, expected in (
        (
            "old finalize_terminal commit",
            lambda: store.finalize_terminal(
                JOB_ID,
                old["claim_id"],
                old["owner_id"],
                old["version"],
                old["fencing_token"],
                now=115,
            ),
            {"stale_owner"},
        ),
        (
            "old mark_unknown commit",
            lambda: store.mark_unknown(
                JOB_ID,
                old["claim_id"],
                old["owner_id"],
                old["version"],
                old["fencing_token"],
                "stale",
                now=115,
            ),
            {"stale_owner"},
        ),
        (
            "wrong token finalize",
            lambda: store.finalize_terminal(
                JOB_ID,
                committed["claim_id"],
                committed["owner_id"],
                committed["version"],
                committed["fencing_token"] + 1,
                now=115,
            ),
            {"stale_fencing"},
        ),
        (
            "wrong version finalize",
            lambda: store.finalize_terminal(
                JOB_ID,
                committed["claim_id"],
                committed["owner_id"],
                committed["version"] + 1,
                committed["fencing_token"],
                now=115,
            ),
            {"stale_version"},
        ),
        (
            "wrong claim finalize",
            lambda: store.finalize_terminal(
                JOB_ID,
                "clm_" + "f" * 24,
                committed["owner_id"],
                committed["version"],
                committed["fencing_token"],
                now=115,
            ),
            {"claim_mismatch"},
        ),
    ):
        before = (
            store.get(JOB_ID)["state"],
            store.get(JOB_ID)["version"],
            len(store.audit_events(JOB_ID)),
        )
        with pytest.raises(ClaimConflict) as exc:
            call()
        assert exc.value.code in expected, (label, exc.value.code)
        assert (
            store.get(JOB_ID)["state"],
            store.get(JOB_ID)["version"],
            len(store.audit_events(JOB_ID)),
        ) == before, label
    terminal = store.finalize_terminal(
        JOB_ID,
        committed["claim_id"],
        committed["owner_id"],
        committed["version"],
        committed["fencing_token"],
        now=116,
    )
    assert terminal["state"] == "TERMINAL"
    # Attempts on the terminal row must fail without mutating state or audit.
    terminal_attempts = {
        "record_intent": lambda: store.record_intent(
            JOB_ID,
            terminal["claim_id"],
            terminal["owner_id"],
            terminal["version"],
            terminal["fencing_token"],
            intent_for(terminal),
            now=120,
        ),
        "mark_applying": lambda: store.mark_applying(
            JOB_ID,
            terminal["claim_id"],
            terminal["owner_id"],
            terminal["version"],
            terminal["fencing_token"],
            now=120,
        ),
        "record_commit": lambda: store.record_commit(
            JOB_ID,
            terminal["claim_id"],
            terminal["owner_id"],
            terminal["version"],
            terminal["fencing_token"],
            "c" * 64,
            completed_result(JOB_ID, "c" * 64),
            now=120,
        ),
        "finalize_terminal": lambda: store.finalize_terminal(
            JOB_ID,
            terminal["claim_id"],
            terminal["owner_id"],
            terminal["version"],
            terminal["fencing_token"],
            now=120,
        ),
        "mark_unknown": lambda: store.mark_unknown(
            JOB_ID,
            terminal["claim_id"],
            terminal["owner_id"],
            terminal["version"],
            terminal["fencing_token"],
            "stale",
            now=120,
        ),
        "quarantine": lambda: store.quarantine(
            JOB_ID, terminal["version"], terminal["fencing_token"], now=120
        ),
        "release": lambda: store.release(
            JOB_ID,
            terminal["claim_id"],
            terminal["owner_id"],
            terminal["version"],
            terminal["fencing_token"],
            now=120,
        ),
        "renew": lambda: store.renew(
            JOB_ID,
            terminal["claim_id"],
            terminal["owner_id"],
            terminal["version"],
            terminal["fencing_token"],
            60,
            now=120,
        ),
        "manual_reconcile": lambda: store.manual_reconcile(
            JOB_ID,
            actor="m1",
            resolution="applied_observed",
            evidence_digest="d" * 64,
            expected_version=terminal["version"],
            expected_token=terminal["fencing_token"],
            authorization_ref="op_test",
            now=120,
        ),
        "old record_intent": lambda: store.record_intent(
            JOB_ID,
            old["claim_id"],
            old["owner_id"],
            old["version"],
            old["fencing_token"],
            intent_for(old),
            now=120,
        ),
        "old quarantine": lambda: store.quarantine(
            JOB_ID, old["version"], old["fencing_token"], now=120
        ),
        "old manual_reconcile": lambda: store.manual_reconcile(
            JOB_ID,
            actor="m1",
            resolution="applied_observed",
            evidence_digest="d" * 64,
            expected_version=old["version"],
            expected_token=old["fencing_token"],
            authorization_ref="op_test",
            now=120,
        ),
    }
    audit_before = len(store.audit_events(JOB_ID))
    for label, call in terminal_attempts.items():
        with pytest.raises(ClaimConflict) as exc:
            call()
        assert exc.value.code in {
            "invalid_transition",
            "stale_version",
            "stale_owner",
        }, (label, exc.value.code)
        assert store.get(JOB_ID)["state"] == "TERMINAL", label
        assert store.get(JOB_ID)["version"] == terminal["version"], label
        assert len(store.audit_events(JOB_ID)) == audit_before, label
    with pytest.raises(ClaimConflict) as same_binding:
        acquire_test(store, binding, owner_id="owner-third", lease_ttl_s=60, now=121)
    assert same_binding.value.code == "claim_not_acquirable"
    other = dict(binding, binding_sha256="9" * 64)
    with pytest.raises(ServiceGuardStoreError) as changed:
        store.acquire(other, owner_id="owner-third", lease_ttl_s=60, now=121)
    assert changed.value.code == "approval_binding_mismatch"
    assert len(store.audit_events(JOB_ID)) == audit_before


# ---------------------------------------------------------------------------
# G05: approval revoked before intent => Apply=0
# ---------------------------------------------------------------------------
def test_g05_revoked_before_execute_zero_apply_and_no_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    write_operator_file(root, [operator_entry(actor="m1")])
    revoked = service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job["job_id"],
        reason="operator evidence",
        evidence_digest="d" * 64,
    )
    assert revoked["revocation_epoch"] == 1
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == "approval_revoked"
    assert "approval_revoked" in exc.value.reason_codes
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    assert store.get(job["job_id"]) is None
    assert store.current_epoch(job["job_id"]) == 1
    assert [event["event_type"] for event in store.audit_events(job["job_id"])] == [
        "approval_revoked"
    ]


def test_g05_revoked_during_prepare_before_intent_releases_claim_zero_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    write_operator_file(root, [operator_entry(actor="m1")])
    seen: dict[str, int] = {"revoked": 0}

    def prepare_and_revoke(job_arg, strategy_artifact, root_arg):
        if seen["revoked"] == 0:
            seen["revoked"] += 1
            service_guard.revoke_approval(
                root_arg,
                actor="m1",
                job_id=job_arg["job_id"],
                reason="revoke during prepare",
                evidence_digest="e" * 64,
            )
        return {"job_id": job_arg["job_id"]}

    calls = install_guard_spies(monkeypatch, on_prepare=prepare_and_revoke)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == "authorization_denied"
    assert "authorization_binding_changed" in exc.value.reason_codes
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "PREPARED"
    assert record["owner_id"] is None
    assert record["intent_sha256"] is None
    assert record["revocation_epoch"] == 0
    assert store.current_epoch(job["job_id"]) == 1
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == ["approval_registered", "claim_acquired", "approval_revoked", "claim_released"]
    assert "apply_intent_durable" not in events
    assert "apply_started" not in events


def test_g05_revoked_after_revalidation_before_intent_blocks_at_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    write_operator_file(root, [operator_entry(actor="m1")])
    calls = install_guard_spies(monkeypatch)

    class RevokeAtIntentStore(SQLiteClaimStore):
        def __init__(self, root_arg: Path) -> None:
            super().__init__(root_arg)
            self.revoked = False

        def record_intent(
            self,
            job_id,
            claim_id,
            owner_id,
            expected_version,
            fencing_token,
            intent,
            now=None,
        ):
            if not self.revoked:
                self.revoked = True
                service_guard.revoke_approval(
                    self.root,
                    actor="m1",
                    job_id=job_id,
                    reason="revoke at intent",
                    evidence_digest="f" * 64,
                )
            return super().record_intent(
                job_id, claim_id, owner_id, expected_version, fencing_token, intent, now=now
            )

    guard = service_guard.ServiceGuard(root, store=RevokeAtIntentStore(root), owner_id="owner-a")
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "authorization_revoked"
    assert "authorization_revoked" in exc.value.reason_codes
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "PREPARED"
    assert record["intent_sha256"] is None
    assert store.current_epoch(job["job_id"]) == 1
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert "apply_intent_durable" not in events
    assert "apply_started" not in events
    assert "claim_released" in events and "approval_revoked" in events


def test_g05_fresh_approval_record_same_binding_is_a_new_authorization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OBS-4 fixed: revocation is keyed by exact approval record digest.

    A fresh persisted human approval record with the same job/strategy
    binding digest is a new authorization; the old revoked record remains
    revoked even if another approval is later revoked (history table).
    """
    job, descriptor, root = make_world(tmp_path)
    write_operator_file(root, [operator_entry(actor="m1")])
    write_persisted_task(root, job, descriptor)
    task_path = root / "var" / "tasks" / (job["job_id"] + ".json")
    old_task = json.loads(task_path.read_text(encoding="utf-8"))
    old_record_sha = service_guard.sha256_hex(service_guard.canonical_json(old_task["approval"]))
    binding_sha = old_task["review_binding_digest"]
    service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job["job_id"],
        reason="revoke",
        evidence_digest="d" * 64,
    )
    task = json.loads(task_path.read_text(encoding="utf-8"))
    task["approval"]["approved_by"] = "m1"
    task["approval"]["note"] = "fresh human approval record, same binding"
    task_path.write_text(json.dumps(task), encoding="utf-8")
    new_record_sha = service_guard.sha256_hex(service_guard.canonical_json(task["approval"]))
    assert new_record_sha != old_record_sha
    store = SQLiteClaimStore(root)
    assert store.approval_is_revoked(job["job_id"], binding_sha, old_record_sha) is True
    assert store.approval_is_revoked(job["job_id"], binding_sha, new_record_sha) is False
    register_persisted_approval(root, job, descriptor, epoch=1)
    calls = install_guard_spies(monkeypatch)
    result = s1_service.execute_s1_job(job, descriptor, root=root)
    assert result["execution"]["status"] == "completed"
    assert calls["apply"] == 1
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"


def test_g05_previously_revoked_approval_binding_must_not_be_resurrected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor_a, root = make_world(tmp_path)
    descriptor_b = second_strategy_descriptor(root, descriptor_a)
    write_operator_file(root, [operator_entry(actor="m1")])
    write_persisted_task(root, job, descriptor_a)
    revoked_a = service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job["job_id"],
        reason="revoke approval A",
        evidence_digest="a" * 64,
    )
    assert revoked_a["revocation_epoch"] == 1
    # A different approval binding (different strategy) is persisted and revoked,
    # overwriting the single revoked-approval target row.
    write_persisted_task(root, job, descriptor_b)
    revoked_b = service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job["job_id"],
        reason="revoke approval B",
        evidence_digest="b" * 64,
    )
    assert revoked_b["revocation_epoch"] == 2
    # Restore the exact approval A record that was revoked at epoch 1.
    write_persisted_task(root, job, descriptor_a)
    store = SQLiteClaimStore(root)
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor_a, root=root)
    assert exc.value.code == "approval_revoked"
    assert calls["apply"] == 0
    assert store.get(job["job_id"]) is None


# ---------------------------------------------------------------------------
# G06: approval revoked after intent => no auto rollback / no auto retry
# ---------------------------------------------------------------------------
def test_g06_revoked_after_intent_does_not_rollback_or_auto_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    write_operator_file(root, [operator_entry(actor="m1")])
    revoked_epochs: list[int] = []

    def execute_then_revoke(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        result = service_guard.revoke_approval(
            root_path,
            actor="m1",
            job_id=job_arg["job_id"],
            reason="post-intent revocation",
            evidence_digest="d" * 64,
        )
        revoked_epochs.append(result["revocation_epoch"])
        return completed_result(job_arg["job_id"])

    calls = install_guard_spies(monkeypatch, on_execute=execute_then_revoke)
    result = service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    assert revoked_epochs == [1]
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "TERMINAL"
    assert record["intent_sha256"] is not None
    assert record["revocation_epoch"] == 0
    assert store.current_epoch(job["job_id"]) == 1
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "approval_revoked",
        "outcome_committed",
        "terminal",
    ]
    assert "outcome_unknown" not in events and "quarantined" not in events
    # No automatic retry or rollback: duplicate execute is denied and adds no Apply.
    with pytest.raises(service_guard.GuardAuthorizationError) as denied:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert denied.value.code == "approval_revoked"
    assert calls["apply"] == 1
    after = store.get(job["job_id"])
    assert after is not None and after["state"] == "TERMINAL"
    assert after["intent_sha256"] == record["intent_sha256"]
    assert len(store.audit_events(job["job_id"])) == len(events)


def test_g06_revoked_after_intent_executor_failure_quarantines_no_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    write_operator_file(root, [operator_entry(actor="m1")])

    def revoke_and_fail(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        service_guard.revoke_approval(
            root_path,
            actor="m1",
            job_id=job_arg["job_id"],
            reason="post-intent revocation and failure",
            evidence_digest="e" * 64,
        )
        raise RuntimeError("executor failed after durable intent")

    calls = install_guard_spies(monkeypatch, on_execute=revoke_and_fail)
    with pytest.raises(service_guard.GuardQuarantinedError) as exc:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert exc.value.code == "apply_unknown"
    assert "executor_exception" in exc.value.reason_codes
    assert calls["apply"] == 1 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "QUARANTINED"
    assert record["intent_sha256"] is not None
    assert record["revocation_epoch"] == 0
    assert store.current_epoch(job["job_id"]) == 1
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
    # Retry is neither an auto rollback nor an auto re-execution.
    with pytest.raises(service_guard.GuardAuthorizationError) as retry:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert retry.value.code == "approval_revoked"
    assert calls["apply"] == 1
    after = store.get(job["job_id"])
    assert after is not None and after["state"] == "QUARANTINED"
    assert after["intent_sha256"] == record["intent_sha256"]


def test_g06_revoked_between_intent_and_applying_still_completes_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    write_operator_file(root, [operator_entry(actor="m1")])
    calls = install_guard_spies(monkeypatch)

    class RevokeBeforeApplyingStore(SQLiteClaimStore):
        def __init__(self, root_arg: Path) -> None:
            super().__init__(root_arg)
            self.revoked = False

        def mark_applying(
            self,
            job_id,
            claim_id,
            owner_id,
            expected_version,
            fencing_token,
            now=None,
        ):
            if not self.revoked:
                self.revoked = True
                service_guard.revoke_approval(
                    self.root,
                    actor="m1",
                    job_id=job_id,
                    reason="revoke between intent and applying",
                    evidence_digest="f" * 64,
                )
            return super().mark_applying(
                job_id, claim_id, owner_id, expected_version, fencing_token, now=now
            )

    guard = service_guard.ServiceGuard(
        root, store=RevokeBeforeApplyingStore(root), owner_id="owner-a"
    )
    result = guard.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "approval_revoked",
        "apply_started",
        "outcome_committed",
        "terminal",
    ]


# ---------------------------------------------------------------------------
# G07: intent write fails => Apply=0
# ---------------------------------------------------------------------------
def test_g07_claims_trigger_intent_write_failure_zero_apply_then_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)
    register_provider_approval(root, provider)
    add_trigger(
        root,
        "fail_intent_update",
        "CREATE TRIGGER fail_intent_update BEFORE UPDATE ON claims "
        "WHEN NEW.state = 'APPLY_INTENT_DURABLE' "
        "BEGIN SELECT RAISE(ABORT, 'intent write forced'); END",
    )
    calls = install_guard_spies(monkeypatch)
    guard = service_guard.ServiceGuard(
        root, provider=provider, owner_id="owner-a", clock=lambda: 100, lease_ttl_s=10
    )
    with pytest.raises(service_guard.ServiceGuardError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "store_unavailable"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "CLAIMED"
    assert record["version"] == 1
    assert record["intent_sha256"] is None
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == ["approval_registered", "claim_acquired"]
    drop_trigger(root, "fail_intent_update")
    retry = service_guard.ServiceGuard(
        root, provider=provider, owner_id="owner-b", clock=lambda: 111, lease_ttl_s=10
    )
    result = retry.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"
    assert final["fencing_token"] == 2
    assert final["owner_id"] == "owner-b"


def test_g07_audit_trigger_intent_failure_rolls_back_intent_zero_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)
    register_provider_approval(root, provider)
    add_trigger(
        root,
        "fail_intent_audit",
        "CREATE TRIGGER fail_intent_audit BEFORE INSERT ON audit_events "
        "WHEN NEW.event_type = 'apply_intent_durable' "
        "BEGIN SELECT RAISE(ABORT, 'intent audit forced'); END",
    )
    calls = install_guard_spies(monkeypatch)
    guard = service_guard.ServiceGuard(
        root, provider=provider, owner_id="owner-a", clock=lambda: 100, lease_ttl_s=10
    )
    with pytest.raises(service_guard.ServiceGuardError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "store_unavailable"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "CLAIMED"
    assert record["version"] == 1
    assert record["intent_sha256"] is None
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == ["approval_registered", "claim_acquired"]
    drop_trigger(root, "fail_intent_audit")
    retry = service_guard.ServiceGuard(
        root, provider=provider, owner_id="owner-b", clock=lambda: 111, lease_ttl_s=10
    )
    result = retry.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"
    assert final["fencing_token"] == 2


# ---------------------------------------------------------------------------
# G08: SQLite multi-connection contention, WAL, read-only, corrupt schema
# ---------------------------------------------------------------------------
def test_g08_store_connection_pragmas_and_wal(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    store.initialize()
    conn = store._open()
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
    finally:
        conn.close()
    # WAL mode and committed rows survive reopening a fresh connection.
    binding = _store_binding(job_id="tsk_00000000000000aa", tag="a")
    acquire_test(SQLiteClaimStore(tmp_path), binding, owner_id="seed", lease_ttl_s=60, now=100)
    reopened = SQLiteClaimStore(tmp_path)
    record = reopened.get(binding["job_id"])
    assert record is not None and record["state"] == "CLAIMED"
    conn = reopened._open()
    try:
        check = conn.execute("PRAGMA integrity_check").fetchone()[0]
        assert check == "ok"
    finally:
        conn.close()


def _g08_distinct_worker(index: int, root_text: str, start: Any, results: Any) -> None:
    try:
        start.wait(30)
        binding = _store_binding(job_id=f"tsk_{index:016x}", tag="a")
        record = acquire_test(SQLiteClaimStore(root_text),
            binding, owner_id=f"owner-{index}", lease_ttl_s=60, now=1000 + index
        )
        results.put(("ok", index, record["fencing_token"], record["state"]))
    except BaseException as exc:  # pragma: no cover - diagnostic path
        results.put(("error", index, type(exc).__name__, str(exc)[:200]))


def test_g08_multiprocess_distinct_jobs_contention(tmp_path: Path) -> None:
    ctx = _fork_context()
    # Pre-initialize so this test measures concurrent write transactions; the
    # separate journal_mode test covers concurrent first-open behavior.
    SQLiteClaimStore(tmp_path).initialize()
    start = ctx.Event()
    results = ctx.Queue()
    workers = 8
    processes = [
        ctx.Process(target=_g08_distinct_worker, args=(index, str(tmp_path), start, results))
        for index in range(workers)
    ]
    for process in processes:
        process.start()
    collected: list[tuple[Any, ...]] = []
    try:
        start.set()
        deadline = time.monotonic() + 30
        while len(collected) < workers and time.monotonic() < deadline:
            try:
                collected.append(results.get(timeout=0.2))
            except Empty:
                continue
        _join_all(processes)
    finally:
        _join_all(processes)
        results.close()
    assert [p.exitcode for p in processes] == [0] * workers
    assert len(collected) == workers, collected
    assert all(item[0] == "ok" and item[2] == 1 and item[3] == "CLAIMED" for item in collected)
    store = SQLiteClaimStore(tmp_path)
    for index in range(workers):
        job_id = f"tsk_{index:016x}"
        record = store.get(job_id)
        assert record is not None
        assert record["owner_id"] == f"owner-{index}"
        assert [
            event["event_type"] for event in store.audit_events(job_id)
        ] == ["approval_registered", "claim_acquired"]


def test_g08_wal_reader_snapshot_and_busy_timeout_under_write_lock(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    store.initialize()
    binding = _store_binding(job_id="tsk_0000000000000001", tag="a")
    seeded = acquire_test(store, binding, owner_id="seed", lease_ttl_s=60, now=100)
    assert seeded["updated_at"] == 100

    class ShortBusyStore(SQLiteClaimStore):
        def _open(self):
            conn = super()._open()
            conn.execute("PRAGMA busy_timeout = 100")
            return conn

    writer = sqlite3.connect(store.path, isolation_level=None)
    try:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("UPDATE claims SET updated_at = 999 WHERE job_id = ?", (binding["job_id"],))
        # WAL lets a reader observe the last committed snapshot during a write.
        visible = store.get(binding["job_id"])
        assert visible is not None and visible["updated_at"] == 100
        other = _store_binding(job_id="tsk_0000000000000002", tag="a")
        with pytest.raises(ServiceGuardStoreError) as busy:
            ShortBusyStore(tmp_path).acquire(other, owner_id="contender", lease_ttl_s=60, now=100)
        assert busy.value.code == "store_busy"
        assert store.get(other["job_id"]) is None
        writer.execute("ROLLBACK")
        assert store.get(binding["job_id"])["updated_at"] == 100
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("UPDATE claims SET updated_at = 555 WHERE job_id = ?", (binding["job_id"],))
        writer.execute("COMMIT")
        assert store.get(binding["job_id"])["updated_at"] == 555
    finally:
        if writer.in_transaction:
            writer.execute("ROLLBACK")
        writer.close()


def test_g08_journal_mode_switch_under_contention_fails_closed_store_busy(
    tmp_path: Path,
) -> None:
    """OBS-3: _open() sets PRAGMA journal_mode=WAL on every connection.

    While another connection holds a write lock on a not-yet-WAL database, that
    PRAGMA fails immediately with "database is locked" and is surfaced as
    store_busy (it does not wait the 5s busy_timeout). This is fail-closed (no
    claim row, zero Apply) but produces transient availability errors during
    concurrent first use; a retry after the lock is released succeeds.
    """
    db_path = tmp_path / "var" / "jobs" / "service_guard.sqlite3"
    db_path.parent.mkdir(parents=True)
    holder = sqlite3.connect(db_path, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    binding = _store_binding(job_id="tsk_0000000000000005", tag="a")
    started = time.monotonic()
    try:
        with pytest.raises(ServiceGuardStoreError) as exc:
            acquire_test(SQLiteClaimStore(tmp_path),
                binding, owner_id="contender", lease_ttl_s=60, now=100
            )
        elapsed = time.monotonic() - started
    finally:
        if holder.in_transaction:
            holder.execute("ROLLBACK")
        holder.close()
    assert exc.value.code == "store_busy"
    assert elapsed < 2.0, elapsed
    record = acquire_test(SQLiteClaimStore(tmp_path),
        binding, owner_id="contender", lease_ttl_s=60, now=100
    )
    assert record["state"] == "CLAIMED"
    assert [
        event["event_type"] for event in SQLiteClaimStore(tmp_path).audit_events(binding["job_id"])
    ] == ["approval_registered", "claim_acquired"]


class _ReadOnlyStore(SQLiteClaimStore):
    def _open(self):
        conn = super()._open()
        conn.execute("PRAGMA query_only = ON")
        return conn


def test_g08_read_only_connection_reads_but_writes_fail_closed_zero_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    SQLiteClaimStore(root).initialize()
    provider = FakeAuthorizationProvider(job, descriptor)
    SQLiteClaimStore(root).register_approval(provider.binding, provider.approval, now=100)
    calls = install_guard_spies(monkeypatch)
    read_only = _ReadOnlyStore(root)
    assert read_only.get(job["job_id"]) is None
    assert [e["event_type"] for e in read_only.audit_events(job["job_id"])] == [
        "approval_registered"
    ]
    guard = service_guard.ServiceGuard(root, store=read_only, provider=provider, owner_id="owner-a")
    with pytest.raises(service_guard.ServiceGuardError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "store_unavailable"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    assert SQLiteClaimStore(root).get(job["job_id"]) is None

    # Existing rows remain readable through the read-only connection; a write
    # attempt through the store fails closed and leaves the row unchanged.
    binding = _store_binding(job_id="tsk_0000000000000003", tag="a")
    acquire_test(SQLiteClaimStore(root), binding, owner_id="seed", lease_ttl_s=60, now=100)
    assert read_only.get(binding["job_id"])["state"] == "CLAIMED"
    with pytest.raises(ServiceGuardStoreError) as write_exc:
        read_only.acquire(
            _store_binding(job_id="tsk_0000000000000004", tag="a"),
            owner_id="contender",
            lease_ttl_s=60,
            now=100,
        )
    assert write_exc.value.code == "store_unavailable"
    assert SQLiteClaimStore(root).get(binding["job_id"])["state"] == "CLAIMED"
    assert SQLiteClaimStore(root).get("tsk_0000000000000004") is None


def test_g08_corrupt_database_row_and_schema_fail_closed_zero_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Non-SQLite database file.
    job, descriptor, root = make_world(tmp_path / "garbage")
    db_path = root / "var" / "jobs" / "service_guard.sqlite3"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db_path.write_bytes(b"not a sqlite database")
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.ServiceGuardError) as garbage:
        service_guard.ServiceGuard(
            root, provider=FakeAuthorizationProvider(job, descriptor), owner_id="owner-a"
        ).execute(job, descriptor)
    assert garbage.value.code == "store_corrupt"
    assert calls["apply"] == 0

    # 2. Corrupt claim row (invalid state / invalid JSON reason_codes).
    job2, descriptor2, root2 = make_world(tmp_path / "row")
    store2 = SQLiteClaimStore(root2)
    binding2 = _store_binding(job_id=job2["job_id"], tag="b")
    acquire_test(store2, binding2, owner_id="seed", lease_ttl_s=60, now=100)
    provider2 = FakeAuthorizationProvider(job2, descriptor2)
    store2.register_approval(provider2.binding, provider2.approval, now=101)
    conn = sqlite3.connect(store2.path)
    try:
        conn.execute("UPDATE claims SET state = 'BOGUS' WHERE job_id = ?", (job2["job_id"],))
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError) as row_exc:
        store2.get(job2["job_id"])
    assert row_exc.value.code == "store_corrupt"
    calls2 = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.ServiceGuardError) as row_guard:
        service_guard.ServiceGuard(
            root2,
            provider=provider2,
            owner_id="owner-a",
        ).execute(job2, descriptor2)
    assert row_guard.value.code == "store_corrupt"
    assert calls2["apply"] == 0

    # 3. Corrupt reason_codes JSON.
    job3, descriptor3, root3 = make_world(tmp_path / "json")
    store3 = SQLiteClaimStore(root3)
    binding3 = _store_binding(job_id=job3["job_id"], tag="c")
    acquire_test(store3, binding3, owner_id="seed", lease_ttl_s=60, now=100)
    conn = sqlite3.connect(store3.path)
    try:
        conn.execute(
            "UPDATE claims SET reason_codes = 'not-json' WHERE job_id = ?", (job3["job_id"],)
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError) as json_exc:
        store3.get(job3["job_id"])
    assert json_exc.value.code == "store_corrupt"

    # 4. Unknown schema version / missing column / missing table.
    root4 = tmp_path / "schema_version"
    SQLiteClaimStore(root4).initialize()
    conn = sqlite3.connect(SQLiteClaimStore(root4).path)
    try:
        conn.execute("UPDATE schema_migrations SET version = 3")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError) as version_exc:
        SQLiteClaimStore(root4).initialize()
    assert version_exc.value.code == "migration_failed"

    root5 = tmp_path / "schema_column"
    SQLiteClaimStore(root5).initialize()
    conn = sqlite3.connect(SQLiteClaimStore(root5).path)
    try:
        conn.execute("ALTER TABLE claims DROP COLUMN reconciled_by")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError) as column_exc:
        SQLiteClaimStore(root5).initialize()
    assert column_exc.value.code == "migration_failed"

    root6 = tmp_path / "schema_table"
    SQLiteClaimStore(root6).initialize()
    conn = sqlite3.connect(SQLiteClaimStore(root6).path)
    try:
        conn.execute("ALTER TABLE claims RENAME TO claims_archived")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError) as table_exc:
        SQLiteClaimStore(root6).initialize()
    assert table_exc.value.code == "migration_failed"


def test_g08_schema_reopen_must_detect_missing_immutability_triggers(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    store.initialize()
    conn = sqlite3.connect(store.path)
    try:
        for name in (
            "claims_terminal_no_update",
            "claims_no_delete",
            "audit_events_no_update",
            "audit_events_no_delete",
        ):
            conn.execute(f"DROP TRIGGER {name}")
        conn.commit()
    finally:
        conn.close()
    reopened = True
    try:
        SQLiteClaimStore(tmp_path).initialize()
    except ServiceGuardStoreError:
        reopened = False
    if reopened:
        binding = _store_binding(tag="e")
        terminal = seed_record(SQLiteClaimStore(tmp_path), binding, "TERMINAL", now=100)
        conn = sqlite3.connect(store.path)
        try:
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE claims SET state = 'PREPARED' WHERE job_id = ?",
                    (terminal["job_id"],),
                )
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# G09: wrong job / intent / binding
# ---------------------------------------------------------------------------
def test_g09_build_execution_binding_rejects_bad_job_strategy_approval(
    tmp_path: Path,
) -> None:
    job, descriptor, _root = make_world(tmp_path)
    approval = {
        "approved": True,
        "binding_digest": "a" * 64,
        "job_id": job["job_id"],
        "purpose": "execute_s1",
    }
    base = service_guard.build_execution_binding(
        job, descriptor, approval, "a" * 64, revocation_epoch=0
    )
    assert base["job_id"] == job["job_id"]
    assert base["strategy_sha256"] == descriptor["sha256"]
    assert base["purpose"] == "execute_s1"

    def expect(reason: str, call: Any) -> None:
        with pytest.raises(service_guard.GuardAuthorizationError) as exc:
            call()
        assert exc.value.code == "binding_invalid"
        assert reason in exc.value.reason_codes

    bad_job = copy.deepcopy(job)
    bad_job["job_id"] = "not-a-job"
    expect(
        "job_id_invalid",
        lambda: service_guard.build_execution_binding(
            bad_job, descriptor, approval, "a" * 64, revocation_epoch=0
        ),
    )
    expect(
        "strategy_descriptor_invalid",
        lambda: service_guard.build_execution_binding(
            job, dict(descriptor, extra="x"), approval, "a" * 64, revocation_epoch=0
        ),
    )
    bad_provenance = copy.deepcopy(job)
    bad_provenance["provenance"]["binary_sha256"] = "0" * 64
    expect(
        "provenance_binding_mismatch",
        lambda: service_guard.build_execution_binding(
            bad_provenance, descriptor, approval, "a" * 64, revocation_epoch=0
        ),
    )
    expect(
        "approval_invalid",
        lambda: service_guard.build_execution_binding(
            job, descriptor, approval, "not-a-sha", revocation_epoch=0
        ),
    )
    expect(
        "approval_expiry_invalid",
        lambda: service_guard.build_execution_binding(
            job,
            descriptor,
            dict(approval, expires_at_utc="not-a-timestamp"),
            "a" * 64,
            revocation_epoch=0,
        ),
    )
    bad_env = copy.deepcopy(job)
    bad_env["request"]["repair_backend"] = ""
    expect(
        "environment_backend_invalid",
        lambda: service_guard.build_execution_binding(
            bad_env, descriptor, approval, "a" * 64, revocation_epoch=0
        ),
    )
    expect(
        "revocation_epoch_invalid",
        lambda: service_guard.build_execution_binding(
            job, descriptor, approval, "a" * 64, revocation_epoch=-1
        ),
    )


def test_g09_store_record_intent_rejects_wrong_job_claim_owner_version_token_binding(
    tmp_path: Path,
) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _store_binding()
    record = acquire_test(store, binding, owner_id="worker-a", lease_ttl_s=60, now=100)
    other_binding = _store_binding(job_id="tsk_ffffffffffffffff", tag="e")
    other = acquire_test(store, other_binding, owner_id="worker-other", lease_ttl_s=60, now=100)

    def snapshot() -> tuple[Any, ...]:
        row = store.get(JOB_ID)
        assert row is not None
        return (
            row["state"],
            row["version"],
            row["intent_sha256"],
            len(store.audit_events(JOB_ID)),
        )

    def reject_claim(label: str, call: Any, code: str) -> None:
        before = snapshot()
        with pytest.raises(ClaimConflict) as exc:
            call()
        assert exc.value.code in {code, "claim_mismatch"}, (label, exc.value.code)
        assert snapshot() == before, label

    def intent_call(**kwargs: Any) -> Any:
        job_id = kwargs.pop("job_id", JOB_ID)
        claim_id = kwargs.pop("claim_id", record["claim_id"])
        owner_id = kwargs.pop("owner_id", record["owner_id"])
        version = kwargs.pop("version", record["version"])
        token = kwargs.pop("token", record["fencing_token"])
        intent = kwargs.pop("intent", None)
        if intent is None:
            intent = intent_for(record, **kwargs)
        return store.record_intent(job_id, claim_id, owner_id, version, token, intent, now=101)

    reject_claim("wrong claim", lambda: intent_call(claim_id="clm_" + "f" * 24), "claim_mismatch")
    reject_claim("wrong owner", lambda: intent_call(owner_id="intruder"), "stale_owner")
    reject_claim(
        "wrong version", lambda: intent_call(version=record["version"] + 1), "stale_version"
    )
    reject_claim(
        "wrong token",
        lambda: intent_call(token=record["fencing_token"] + 1),
        "stale_fencing",
    )
    reject_claim(
        "wrong binding sha", lambda: intent_call(binding_sha256="9" * 64), "binding_mismatch"
    )
    reject_claim(
        "wrong approval record",
        lambda: intent_call(approval_record_sha256="9" * 64),
        "binding_mismatch",
    )
    reject_claim(
        "wrong approval binding",
        lambda: intent_call(approval_binding_sha256="9" * 64),
        "binding_mismatch",
    )
    reject_claim(
        "wrong approval version",
        lambda: intent_call(approval_version="9" * 64),
        "binding_mismatch",
    )
    reject_claim(
        "wrong revocation epoch", lambda: intent_call(revocation_epoch=1), "authorization_revoked"
    )
    # Wrong job id / absent job row / other job's claim.
    with pytest.raises(ServiceGuardStoreError) as bad_job:
        intent_call(job_id="not-a-job")
    assert bad_job.value.code == "invalid_request"
    with pytest.raises(ClaimConflict) as missing_job:
        intent_call(job_id="tsk_aaaaaaaaaaaaaaaa")
    assert missing_job.value.code == "claim_missing"
    reject_claim(
        "other job claim id",
        lambda: store.record_intent(
            JOB_ID,
            other["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            intent_for(record),
            now=101,
        ),
        "claim_mismatch",
    )
    # Other job's credentials against this job.
    reject_claim(
        "other job credentials",
        lambda: store.record_intent(
            JOB_ID,
            other["claim_id"],
            other["owner_id"],
            other["version"],
            other["fencing_token"],
            intent_for(record),
            now=101,
        ),
        "claim_mismatch",
    )
    # Nothing was consumed on this job or the other job.
    assert snapshot() == ("CLAIMED", 1, None, 2)
    other_row = store.get(other["job_id"])
    assert other_row is not None
    assert other_row["state"] == "CLAIMED" and other_row["intent_sha256"] is None
    assert [event["event_type"] for event in store.audit_events(other["job_id"])] == [
        "approval_registered",
        "claim_acquired"
    ]


def test_g09_guard_rejects_provider_binding_for_wrong_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    job_b = copy.deepcopy(job)
    job_b["job_id"] = "tsk_ffffffffffffffff"
    provider = FakeAuthorizationProvider(job, descriptor)
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a").execute(
            job_b, descriptor
        )
    assert exc.value.code == "binding_invalid"
    assert "provider_binding_invalid" in exc.value.reason_codes
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    assert store.get(job_b["job_id"]) is None
    assert store.audit_events(job_b["job_id"]) == []


def test_g09_approval_for_other_job_rejected_zero_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_task_record(root, job, descriptor)
    job_b = copy.deepcopy(job)
    job_b["job_id"] = "tsk_ffffffffffffffff"
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as missing:
        s1_service.execute_s1_job(job_b, descriptor, root=root)
    assert missing.value.code == "authorization_required"
    assert "approval_task_missing" in missing.value.reason_codes
    # Copy the task under the other job id: the persisted id mismatch still denies.
    task_b = root / "var" / "tasks" / (job_b["job_id"] + ".json")
    task_b.write_text(
        (root / "var" / "tasks" / (job["job_id"] + ".json")).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as mismatch:
        s1_service.execute_s1_job(job_b, descriptor, root=root)
    assert mismatch.value.code == "authorization_denied"
    assert "approval_task_invalid" in mismatch.value.reason_codes
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    assert store.get(job_b["job_id"]) is None
    assert store.audit_events(job_b["job_id"]) == []


def test_g09_record_intent_must_reject_mismatched_embedded_intent_identity(
    tmp_path: Path,
) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _store_binding()
    record = acquire_test(store, binding, owner_id="worker-a", lease_ttl_s=60, now=100)
    bad = intent_for(
        record,
        job_id="tsk_ffffffffffffffff",
        claim_id="clm_" + "f" * 24,
        owner_id="other-owner",
        fencing_token=99,
    )
    with pytest.raises(ClaimConflict):
        store.record_intent(
            JOB_ID,
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            bad,
            now=101,
        )


# ---------------------------------------------------------------------------
# G10: terminal immutable; duplicate rejected (or stored outcome only)
# ---------------------------------------------------------------------------
def _make_terminal_via_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[dict[str, Any], dict[str, Any], Path, dict[str, int]]:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)
    register_provider_approval(root, provider)
    calls = install_guard_spies(monkeypatch)
    result = service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a").execute(
        job, descriptor
    )
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    return job, descriptor, root, calls


def test_g10_terminal_duplicate_same_binding_returns_outcome_changed_binding_rejects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root, calls = _make_terminal_via_guard(tmp_path, monkeypatch)
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"
    events = store.audit_events(job["job_id"])
    audit_before = len(events)

    result = service_guard.ServiceGuard(
        root, provider=FakeAuthorizationProvider(job, descriptor), owner_id="owner-b"
    ).execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    after = store.get(job["job_id"])
    assert after == record
    assert len(store.audit_events(job["job_id"])) == audit_before

    changed = FakeAuthorizationProvider(job, descriptor)
    changed.binding = dict(changed.binding, binding_sha256="9" * 64)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        service_guard.ServiceGuard(root, provider=changed, owner_id="owner-c").execute(
            job, descriptor
        )
    assert exc.value.code == "authorization_denied"
    assert calls["apply"] == 1
    assert store.get(job["job_id"]) == record
    assert len(store.audit_events(job["job_id"])) == audit_before


def test_g10_terminal_and_audit_are_immutable_through_store_api_and_triggers(
    tmp_path: Path,
) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _store_binding(tag="f")
    terminal = seed_record(store, binding, "TERMINAL", now=100)
    audit_before = store.audit_events(JOB_ID)
    conn = sqlite3.connect(store.path)
    try:
        for sql, params in (
            ("UPDATE claims SET state = 'PREPARED' WHERE job_id = ?", (JOB_ID,)),
            ("DELETE FROM claims WHERE job_id = ?", (JOB_ID,)),
            (
                "UPDATE audit_events SET event_type = 'tampered' WHERE id = ?",
                (audit_before[0]["id"],),
            ),
            ("DELETE FROM audit_events WHERE id = ?", (audit_before[0]["id"],)),
        ):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(sql, params)
            conn.rollback()
    finally:
        conn.close()
    assert store.audit_events(JOB_ID) == audit_before
    assert store.get(JOB_ID) == terminal

    write_operator_file(tmp_path, [operator_entry(actor="m1")])
    attempts = {
        "release": lambda: store.release(
            JOB_ID,
            terminal["claim_id"],
            terminal["owner_id"],
            terminal["version"],
            terminal["fencing_token"],
            now=200,
        ),
        "finalize_terminal": lambda: store.finalize_terminal(
            JOB_ID,
            terminal["claim_id"],
            terminal["owner_id"],
            terminal["version"],
            terminal["fencing_token"],
            now=200,
        ),
        "quarantine": lambda: store.quarantine(
            JOB_ID, terminal["version"], terminal["fencing_token"], now=200
        ),
        "store_manual_reconcile": lambda: store.manual_reconcile(
            JOB_ID,
            actor="m1",
            resolution="applied_observed",
            evidence_digest="d" * 64,
            expected_version=terminal["version"],
            expected_token=terminal["fencing_token"],
            authorization_ref="op_test",
            now=200,
        ),
        "acquire_same_binding": lambda: acquire_test(store,
            binding, owner_id="owner-b", lease_ttl_s=60, now=200
        ),

    }
    for label, attempt in attempts.items():
        with pytest.raises(ClaimConflict) as exc:
            attempt()
        assert exc.value.code in {
            "invalid_transition",
            "claim_not_acquirable",
            "binding_mismatch",
        }, (label, exc.value.code)
        assert store.get(JOB_ID) == terminal, label
        assert store.audit_events(JOB_ID) == audit_before, label
    with pytest.raises(service_guard.GuardConflictError) as public_reconcile:
        service_guard.manual_reconcile(
            tmp_path,
            actor="m1",
            job_id=JOB_ID,
            resolution="applied_observed",
            evidence_digest="d" * 64,
            expected_version=terminal["version"],
            expected_token=terminal["fencing_token"],
        )
    assert public_reconcile.value.code == "invalid_transition"
    assert store.get(JOB_ID) == terminal
    assert store.audit_events(JOB_ID) == audit_before
    with pytest.raises(ServiceGuardStoreError) as changed_binding:
        store.acquire(
            dict(binding, binding_sha256="9" * 64),
            owner_id="owner-b",
            lease_ttl_s=60,
            now=200,
        )
    assert changed_binding.value.code == "approval_binding_mismatch"
    assert store.get(JOB_ID) == terminal
    assert store.audit_events(JOB_ID) == audit_before


# ---------------------------------------------------------------------------
# G11: operator authorization missing/expired/wrong actor/malformed
# ---------------------------------------------------------------------------
def _quarantined_world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[dict[str, Any], dict[str, Any], Path, dict[str, Any], dict[str, int]]:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)
    register_provider_approval(root, provider)

    def boom(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        raise RuntimeError("executor failed")

    calls = install_guard_spies(monkeypatch, on_execute=boom)
    with pytest.raises(service_guard.GuardQuarantinedError):
        service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a").execute(
            job, descriptor
        )
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None and record["state"] == "QUARANTINED"
    return job, descriptor, root, record, calls


def test_g11_manual_reconcile_operator_authorization_matrix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, _descriptor, root, record, calls = _quarantined_world(tmp_path, monkeypatch)
    store = SQLiteClaimStore(root)
    operator_path = root / "var" / "jobs" / "operator-authorizations.json"

    def snapshot() -> tuple[Any, ...]:
        row = store.get(job["job_id"])
        assert row is not None
        return (row["state"], row["version"], len(store.audit_events(job["job_id"])))

    before = snapshot()
    apply_before = calls["apply"]

    def reconcile(
        *,
        actor: str = "m1",
        resolution: str = "applied_observed",
        evidence: str = "d" * 64,
        version: int | None = None,
        token: int | None = None,
    ) -> dict[str, Any]:
        return service_guard.manual_reconcile(
            root,
            actor=actor,
            job_id=job["job_id"],
            resolution=resolution,
            evidence_digest=evidence,
            expected_version=record["version"] if version is None else version,
            expected_token=record["fencing_token"] if token is None else token,
        )

    # Missing operator file denies all.
    with pytest.raises(service_guard.GuardAuthorizationError) as missing:
        reconcile()
    assert missing.value.code == "operator_unauthorized"
    assert "operator_authorization_missing" in missing.value.reason_codes
    assert snapshot() == before

    def denied(label: str, expected_code: str, expected_reason: str) -> None:
        with pytest.raises(service_guard.GuardAuthorizationError) as exc:
            reconcile()
        assert exc.value.code == expected_code, (label, exc.value.code)
        assert expected_reason in exc.value.reason_codes, (label, exc.value.reason_codes)
        assert snapshot() == before, label

    write_operator_file(root, [operator_entry(actor="m1")])
    with pytest.raises(service_guard.GuardAuthorizationError) as wrong_actor_exc:
        reconcile(actor="worker")
    assert wrong_actor_exc.value.code == "operator_unauthorized"
    assert "operator_not_authorized" in wrong_actor_exc.value.reason_codes
    assert snapshot() == before

    write_operator_file(root, [operator_entry(actor="m1", valid_until="2000-01-01T00:00:00Z")])
    denied("expired", "operator_unauthorized", "operator_authorization_expired")

    write_operator_file(
        root,
        [
            operator_entry(
                actor="m1",
                not_before="2099-01-01T00:00:00Z",
                valid_until="2099-02-01T00:00:00Z",
            )
        ],
    )
    denied("not-before", "operator_unauthorized", "operator_authorization_expired")

    write_operator_file(root, [operator_entry(actor="m1", actions=["revoke_approval"])])
    denied("wrong action", "operator_unauthorized", "operator_not_authorized")

    write_operator_file(root, [operator_entry(actor="m1", job_ids=["tsk_ffffffffffffffff"])])
    denied("wrong job scope", "operator_unauthorized", "operator_not_authorized")

    write_operator_file(root, [operator_entry(actor="m1", authorization_id="")])
    denied("missing authorization id", "operator_authorization_invalid", "operator_id_invalid")

    write_operator_file(root, [operator_entry(actor="m1", valid_until="2099-01-01T00:00:00")])
    denied("timezone-less expiry", "operator_authorization_invalid", "operator_time_invalid")

    operator_path.write_text('{"schema_version": "Other", "authorizations": []}', encoding="utf-8")
    denied("wrong schema", "operator_authorization_invalid", "operator_file_invalid")

    operator_path.write_text("not-json", encoding="utf-8")
    denied("malformed json", "operator_authorization_invalid", "operator_file_invalid")

    operator_path.write_text("[]", encoding="utf-8")
    denied("non-object", "operator_authorization_invalid", "operator_file_invalid")

    write_operator_file(
        root,
        [{"authorization_id": "x", "actor": "m1", "actions": "bad", "job_ids": ["*"]}],
    )
    denied("invalid entry", "operator_authorization_invalid", "operator_entry_invalid")

    # Symlink and oversized operator files are rejected.
    target = root / "var" / "jobs" / "operator-target.json"
    target.write_text(
        json.dumps(
            {
                "schema_version": "OperatorAuthorizationV1",
                "authorizations": [operator_entry(actor="m1")],
            }
        ),
        encoding="utf-8",
    )
    operator_path.unlink()
    operator_path.symlink_to(target)
    denied("symlink", "operator_authorization_invalid", "operator_file_invalid")
    operator_path.unlink()
    operator_path.write_bytes(b" " * (256 * 1024 + 1))
    denied("oversized", "operator_authorization_invalid", "operator_file_invalid")

    # Restore a valid operator entry and test input validation.
    write_operator_file(root, [operator_entry(actor="m1")])
    with pytest.raises(service_guard.GuardAuthorizationError) as empty_actor:
        reconcile(actor="")
    assert empty_actor.value.code == "operator_unauthorized"
    assert "operator_request_invalid" in empty_actor.value.reason_codes
    for label, kwargs, expected_exc, expected_code in (
        (
            "bad resolution",
            {"resolution": "bogus"},
            service_guard.ServiceGuardError,
            "invalid_request",
        ),
        (
            "bad evidence",
            {"evidence": "bad"},
            service_guard.ServiceGuardError,
            "invalid_request",
        ),
        (
            "stale version",
            {"version": record["version"] + 1},
            service_guard.GuardConflictError,
            "stale_version",
        ),
        (
            "stale token",
            {"token": record["fencing_token"] + 1},
            service_guard.GuardConflictError,
            "stale_fencing",
        ),
    ):
        with pytest.raises(expected_exc) as exc:
            reconcile(**kwargs)
        assert exc.value.code == expected_code, (label, exc.value.code)
        assert snapshot() == before, label

    reconciled = reconcile(resolution="applied_observed", evidence="e" * 64)
    assert reconciled["state"] == "TERMINAL"
    assert reconciled["reconciled_by"] == "m1"
    assert reconciled["outcome_json"] is None
    assert "manual_reconcile" in reconciled["reason_codes"]
    events = store.audit_events(job["job_id"])
    reconcile_events = [event for event in events if event["event_type"] == "manual_reconcile"]
    assert len(reconcile_events) == 1
    payload = json.loads(reconcile_events[0]["payload_json"])
    assert payload["resolution"] == "applied_observed"
    assert payload["evidence_digest"] == "e" * 64
    assert payload["authorization_ref"].startswith("op_")
    assert reconcile_events[0]["actor"] == "m1"
    assert calls["apply"] == apply_before
    with pytest.raises(service_guard.GuardConflictError):
        reconcile()


def test_g11_revoke_approval_requires_operator_and_current_approved_task(
    tmp_path: Path,
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    store = SQLiteClaimStore(root)

    def revoke() -> dict[str, Any]:
        return service_guard.revoke_approval(
            root,
            actor="m1",
            job_id=job["job_id"],
            reason="operator evidence",
            evidence_digest="d" * 64,
        )

    with pytest.raises(service_guard.GuardAuthorizationError) as missing:
        revoke()
    assert missing.value.code == "operator_unauthorized"
    assert "operator_authorization_missing" in missing.value.reason_codes
    assert store.current_epoch(job["job_id"]) == 0

    write_operator_file(root, [operator_entry(actor="m1", actions=["manual_reconcile"])])
    with pytest.raises(service_guard.GuardAuthorizationError) as wrong_action:
        revoke()
    assert wrong_action.value.code == "operator_unauthorized"
    assert store.current_epoch(job["job_id"]) == 0

    write_operator_file(root, [operator_entry(actor="m1", valid_until="2000-01-01T00:00:00Z")])
    with pytest.raises(service_guard.GuardAuthorizationError) as expired:
        revoke()
    assert expired.value.code == "operator_unauthorized"
    assert store.current_epoch(job["job_id"]) == 0

    write_operator_file(root, [operator_entry(actor="m1", job_ids=["tsk_ffffffffffffffff"])])
    with pytest.raises(service_guard.GuardAuthorizationError) as wrong_job:
        revoke()
    assert wrong_job.value.code == "operator_unauthorized"
    assert store.current_epoch(job["job_id"]) == 0

    write_operator_file(root, [operator_entry(actor="m1")])
    write_persisted_task(root, job, descriptor, approved=False)
    with pytest.raises(service_guard.GuardAuthorizationError) as unapproved:
        revoke()
    assert unapproved.value.code == "approval_task_invalid"
    assert store.current_epoch(job["job_id"]) == 0

    (root / "var" / "tasks" / (job["job_id"] + ".json")).unlink()
    with pytest.raises(service_guard.GuardAuthorizationError) as no_task:
        revoke()
    assert no_task.value.code == "approval_task_missing"
    assert store.current_epoch(job["job_id"]) == 0

    write_persisted_task(root, job, descriptor)
    result = revoke()
    assert result["revocation_epoch"] == 1
    assert store.current_epoch(job["job_id"]) == 1
    events = store.audit_events(job["job_id"])
    assert [event["event_type"] for event in events] == ["approval_revoked"]
    payload = json.loads(events[0]["payload_json"])
    assert payload["reason"] == "operator evidence"
    assert payload["evidence_digest"] == "d" * 64
    assert payload["revocation_epoch"] == 1
    assert payload["revoked_approval_binding_sha256"]
    assert payload["revoked_approval_record_sha256"]


# ---------------------------------------------------------------------------
# G12: replaced/stale approval file
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("case", "expected_code", "expected_reason"),
    [
        ("missing", "authorization_required", "approval_task_missing"),
        ("unapproved", "authorization_required", "approval_required"),
        ("expired", "approval_expired", "approval_expired"),
        ("wrong_job_in_approval", "authorization_denied", "approval_job_mismatch"),
        ("wrong_task_id", "authorization_denied", "approval_task_invalid"),
        ("task_symlink", "authorization_denied", "approval_task_invalid"),
    ],
)
def test_g12_stale_or_invalid_approval_rejected_before_claim_zero_apply(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    expected_code: str,
    expected_reason: str,
) -> None:
    job, descriptor, root = make_world(tmp_path)
    task_path = root / "var" / "tasks" / (job["job_id"] + ".json")
    if case == "unapproved":
        write_persisted_task(root, job, descriptor, approved=False)
    elif case == "expired":
        write_persisted_task(root, job, descriptor, expiry="2000-01-01T00:00:00Z")
    elif case == "wrong_job_in_approval":
        write_task_record(
            root, job, descriptor, approval_overrides={"job_id": "tsk_ffffffffffffffff"}
        )
    elif case == "wrong_task_id":
        write_persisted_task(root, job, descriptor)
        task = json.loads(task_path.read_text(encoding="utf-8"))
        task["id"] = "tsk_ffffffffffffffff"
        task_path.write_text(json.dumps(task), encoding="utf-8")
    elif case == "task_symlink":
        write_persisted_task(root, job, descriptor)
        target = root / "var" / "tasks" / "approval-target.json"
        task_path.rename(target)
        task_path.symlink_to(target)
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == expected_code, (case, exc.value.code, exc.value.reason_codes)
    assert expected_reason in exc.value.reason_codes, (case, exc.value.reason_codes)
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    assert store.get(job["job_id"]) is None
    assert store.audit_events(job["job_id"]) == []


@pytest.mark.parametrize("mutation", ["delete", "strategy_b", "unapproved", "new_record"])
def test_g12_replaced_approval_after_claim_blocks_before_intent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    job, descriptor, root = make_world(tmp_path)
    descriptor_b = second_strategy_descriptor(root, descriptor)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)

    def prepare_and_mutate(job_arg, strategy_arg, root_arg):
        task_path = root_arg / "var" / "tasks" / (job_arg["job_id"] + ".json")
        if mutation == "delete":
            task_path.unlink()
        elif mutation == "strategy_b":
            write_task_record(root_arg, job_arg, descriptor_b)
        elif mutation == "unapproved":
            write_task_record(root_arg, job_arg, descriptor, approval_overrides={"approved": False})
        elif mutation == "new_record":
            write_task_record(
                root_arg,
                job_arg,
                descriptor,
                approval_overrides={"approved_by": "m1", "note": "fresh record"},
            )
        return {"job_id": job_arg["job_id"]}

    calls = install_guard_spies(monkeypatch, on_prepare=prepare_and_mutate)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    if mutation == "delete":
        assert exc.value.code == "authorization_required"
        assert "approval_task_missing" in exc.value.reason_codes
    elif mutation == "unapproved":
        assert exc.value.code == "authorization_required"
        assert "approval_required" in exc.value.reason_codes
    elif mutation == "new_record":
        assert exc.value.code == "authorization_denied"
        assert "authorization_binding_changed" in exc.value.reason_codes
    else:
        assert exc.value.code == "authorization_denied"
        assert "approval_task_mismatch" in exc.value.reason_codes
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "PREPARED"
    assert record["owner_id"] is None
    assert record["intent_sha256"] is None
    assert record["revocation_epoch"] == 0
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    assert events == ["approval_registered", "claim_acquired", "claim_released"]


# Historical AUTH-04 raw-Task-JSON replacement reproduction (old Apply=1 evidence)
# is archived in tests/jobs/historical_service_guard_auth04_file_replacement.py and
# is intentionally not collected. Active AUTH-04 formal-revocation assertions live
# in tests/jobs/test_service_guard_auth04_atomic.py.


# ---------------------------------------------------------------------------
# G13: different strategy / binding mismatch
# ---------------------------------------------------------------------------
def test_g13_different_strategy_than_persisted_approval_rejected_zero_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    descriptor_b = second_strategy_descriptor(root, descriptor)
    write_persisted_task(root, job, descriptor)
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor_b, root=root)
    assert exc.value.code == "authorization_denied"
    assert "approval_task_mismatch" in exc.value.reason_codes
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    assert store.get(job["job_id"]) is None
    assert store.audit_events(job["job_id"]) == []
    register_persisted_approval(root, job, descriptor)

    # Positive control: the approved strategy still executes once.
    result = s1_service.execute_s1_job(job, descriptor, root=root)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"


def test_g13_store_binding_change_rules(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _store_binding(tag="a")
    other = synthetic_binding(JOB_ID, tag="9", approval_binding_tag="7")
    record = acquire_test(store, binding, owner_id="owner-a", lease_ttl_s=60, now=100)
    with pytest.raises(ClaimConflict) as active:
        acquire_test(store, other, owner_id="owner-b", lease_ttl_s=60, now=101)
    assert active.value.code == "binding_mismatch"
    assert store.get(JOB_ID)["owner_id"] == "owner-a"

    released = store.release(
        JOB_ID,
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        now=102,
    )
    assert released["state"] == "PREPARED"
    rebound = acquire_test(store, other, owner_id="owner-b", lease_ttl_s=60, now=103)
    assert rebound["state"] == "CLAIMED"
    assert rebound["binding_sha256"] == "9" * 64
    assert rebound["fencing_token"] == 2
    assert rebound["version"] == 3
    events = [event["event_type"] for event in store.audit_events(JOB_ID)]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "approval_superseded",
        "approval_registered",
        "claim_released",
        "claim_rebound",
    ]

    with pytest.raises(ServiceGuardStoreError) as old_binding:
        acquire_test(store, binding, owner_id="owner-c", lease_ttl_s=60, now=104)
    assert old_binding.value.code == "approval_superseded"

    durable = store.record_intent(
        JOB_ID,
        rebound["claim_id"],
        rebound["owner_id"],
        rebound["version"],
        rebound["fencing_token"],
        intent_for(rebound),
        now=105,
    )
    third = synthetic_binding(JOB_ID, tag="6", approval_binding_tag="4")
    with pytest.raises(ClaimConflict) as post_intent:
        acquire_test(store, third, owner_id="owner-d", lease_ttl_s=60, now=106)
    assert post_intent.value.code == "binding_mismatch"
    applying = store.mark_applying(
        JOB_ID,
        durable["claim_id"],
        durable["owner_id"],
        durable["version"],
        durable["fencing_token"],
        now=107,
    )
    commit = store.record_commit(
        JOB_ID,
        applying["claim_id"],
        applying["owner_id"],
        applying["version"],
        applying["fencing_token"],
        "c" * 64,
        completed_result(JOB_ID, "c" * 64),
        now=108,
    )
    terminal = store.finalize_terminal(
        JOB_ID,
        commit["claim_id"],
        commit["owner_id"],
        commit["version"],
        commit["fencing_token"],
        now=109,
    )
    assert terminal["state"] == "TERMINAL"
    with pytest.raises(ClaimConflict) as terminal_changed:
        acquire_test(store, third, owner_id="owner-e", lease_ttl_s=60, now=110)
    assert terminal_changed.value.code == "binding_mismatch"
    with pytest.raises(ServiceGuardStoreError) as terminal_same:
        acquire_test(store, other, owner_id="owner-e", lease_ttl_s=60, now=110)
    assert terminal_same.value.code == "approval_superseded"

    # Expired no-intent CLAIMED can be reclaimed with a changed binding.
    expired_root = tmp_path / "expired"
    expired_store = SQLiteClaimStore(expired_root)
    first = acquire_test(expired_store, binding, owner_id="owner-old", lease_ttl_s=10, now=100)
    reclaimed = acquire_test(expired_store, other, owner_id="owner-new", lease_ttl_s=60, now=111)
    assert reclaimed["state"] == "CLAIMED"
    assert reclaimed["binding_sha256"] == "9" * 64
    assert reclaimed["fencing_token"] == first["fencing_token"] + 1
    assert [event["event_type"] for event in expired_store.audit_events(JOB_ID)] == [
        "approval_registered",
        "claim_acquired",
        "approval_superseded",
        "approval_registered",
        "claim_reclaimed",
    ]


def test_g13_guard_rejects_provider_binding_mismatch_and_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def run_case(
        case: str,
        mutate: Any,
        expected_code: str,
        expected_reason: str,
        *,
        expect_claim: bool,
    ) -> None:
        job, descriptor, root = make_world(tmp_path / case)
        inner = FakeAuthorizationProvider(job, descriptor)
        if expect_claim:
            register_provider_approval(root, inner)
        calls = install_guard_spies(monkeypatch)

        class WrappingProvider:
            def __init__(self) -> None:
                self.calls = 0

            def authorize(self, job_arg, strategy_arg, *, revocation_epoch, now=None):
                self.calls += 1
                decision = inner.authorize(
                    job_arg, strategy_arg, revocation_epoch=revocation_epoch, now=now
                )
                return mutate(self.calls, decision)

        provider = WrappingProvider()
        with pytest.raises(service_guard.GuardAuthorizationError) as exc:
            service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a").execute(
                job, descriptor
            )
        assert exc.value.code == expected_code, (case, exc.value.code, exc.value.reason_codes)
        assert expected_reason in exc.value.reason_codes, (case, exc.value.reason_codes)
        assert calls["apply"] == 0 and calls["apply_strategy"] == 0
        store = SQLiteClaimStore(root)
        record = store.get(job["job_id"])
        if expect_claim:
            assert record is not None and record["state"] == "PREPARED"
            assert record["intent_sha256"] is None
            assert [event["event_type"] for event in store.audit_events(job["job_id"])] == [
                "approval_registered",
                "claim_acquired",
                "claim_released",
            ]
        else:
            assert record is None
            assert store.audit_events(job["job_id"]) == []

    def with_binding(update: Any) -> Any:
        def mutate(call: int, decision: dict[str, Any]) -> dict[str, Any]:
            out = dict(decision)
            out["binding"] = update(dict(decision["binding"]))
            return out

        return mutate

    run_case(
        "purpose",
        with_binding(lambda binding: dict(binding, purpose="other")),
        "binding_invalid",
        "provider_binding_mismatch",
        expect_claim=False,
    )
    run_case(
        "epoch",
        with_binding(lambda binding: dict(binding, revocation_epoch=1)),
        "binding_invalid",
        "provider_binding_mismatch",
        expect_claim=False,
    )
    run_case(
        "sha",
        with_binding(lambda binding: dict(binding, binding_sha256="not-a-sha")),
        "binding_invalid",
        "provider_binding_sha_invalid",
        expect_claim=False,
    )
    run_case(
        "missing",
        lambda call, decision: {key: value for key, value in decision.items() if key != "binding"},
        "binding_invalid",
        "provider_binding_invalid",
        expect_claim=False,
    )

    def change_second(call: int, decision: dict[str, Any]) -> dict[str, Any]:
        if call == 2:
            out = dict(decision)
            out["binding"] = dict(decision["binding"], binding_sha256="9" * 64)
            return out
        return decision

    run_case(
        "changed_second",
        change_second,
        "authorization_denied",
        "authorization_binding_changed",
        expect_claim=True,
    )


def test_g13_guard_should_reject_provider_binding_for_different_strategy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    descriptor_b = second_strategy_descriptor(root, descriptor)
    provider = FakeAuthorizationProvider(job, descriptor)
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a").execute(
            job, descriptor_b
        )
    assert exc.value.code == "binding_invalid"
    assert calls["apply"] == 0


# ---------------------------------------------------------------------------
# G14: direct execute_s1_job without persisted approval => authorization_required
# ---------------------------------------------------------------------------
def test_g14_direct_execute_without_persisted_approval_zero_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    job, descriptor, root = make_world(tmp_path)
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == "authorization_required"
    assert "approval_task_missing" in exc.value.reason_codes
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    assert store.get(job["job_id"]) is None
    assert store.audit_events(job["job_id"]) == []

    with pytest.raises(service_guard.GuardAuthorizationError) as wrapped:
        service_guard.execute_guarded_s1_job(job, descriptor, root=root)
    assert wrapped.value.code == "authorization_required"
    assert calls["apply"] == 0

    payload = {"root": str(root), "job": job, "strategy_artifact": descriptor}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert jobs_cli.main(["execute-s1"]) == 2
    output = json.loads(capsys.readouterr().out)
    assert output["error"] == "service_guard"
    assert output["code"] == "authorization_required"
    assert "claim_status" not in output
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    assert SQLiteClaimStore(root).get(job["job_id"]) is None


def test_g14_direct_execute_with_unapproved_task_zero_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor, approved=False)
    calls = install_guard_spies(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == "authorization_required"
    assert "approval_required" in exc.value.reason_codes
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    store = SQLiteClaimStore(root)
    assert store.get(job["job_id"]) is None
    assert store.audit_events(job["job_id"]) == []


def test_g14_public_entry_signature_and_cli_caller_authority_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import inspect

    allowed = {"job", "strategy_artifact", "root", "out_dir", "strategy_bytes"}
    for function in (s1_service.execute_s1_job, service_guard.execute_guarded_s1_job):
        assert set(inspect.signature(function).parameters) == allowed
    job, descriptor, root = make_world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("service must not be called with caller authority fields")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    for field, value in (
        ("approval", {"approved": True}),
        ("approved", True),
        ("trust_context", {"trusted": True}),
        ("purpose", "execute_s1"),
        ("revocation_epoch", 0),
        ("claim_id", "clm_0123456789abcdef"),
        ("fencing_token", 1),
        ("owner_id", "caller"),
        ("var_root", str(root / "var")),
    ):
        payload = {
            "root": str(root),
            "job": job,
            "strategy_artifact": descriptor,
            field: value,
        }
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
        assert jobs_cli.main(["execute-s1"]) == 2
        assert json.loads(capsys.readouterr().out) == {"error": "caller_authority_rejected"}


# ---------------------------------------------------------------------------
# G15: recovery quarantine cannot re-execute
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("state", ["APPLY_INTENT_DURABLE", "APPLYING", "OUTCOME_UNKNOWN"])
def test_g15_recovery_quarantine_cannot_reexecute(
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
    before = store.get(job["job_id"])
    assert before is not None
    events_before = store.audit_events(job["job_id"])
    guard = service_guard.ServiceGuard(root, provider=provider, owner_id="retry-owner")
    with pytest.raises(service_guard.GuardConflictError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "claim_not_acquirable"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    after = store.get(job["job_id"])
    assert after is not None
    assert after["state"] == "QUARANTINED"
    assert after["version"] == before["version"]
    assert after["intent_sha256"] == before["intent_sha256"]
    assert store.audit_events(job["job_id"]) == events_before


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ("PREPARED", "PREPARED"),
        ("CLAIMED", "PREPARED"),
        ("APPLY_INTENT_DURABLE", "QUARANTINED"),
        ("APPLYING", "QUARANTINED"),
        ("OUTCOME_UNKNOWN", "QUARANTINED"),
        ("QUARANTINED", "QUARANTINED"),
        ("COMMITTED", "TERMINAL"),
        ("TERMINAL", "TERMINAL"),
    ],
)
def test_g15_recovery_never_dispatches_executor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str, expected: str
) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _store_binding(tag="9")
    seeded = seed_record(store, binding, state, now=100)
    events_before = store.audit_events(JOB_ID)
    apply_started_before = sum(
        1 for event in events_before if event["event_type"] == "apply_started"
    )
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(JOB_ID, now=200)
    assert recovered is not None
    assert recovered["state"] == expected
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    events_after = store.audit_events(JOB_ID)
    assert (
        sum(1 for event in events_after if event["event_type"] == "apply_started")
        == apply_started_before
    )
    if state == "COMMITTED":
        assert recovered["outcome_sha256"] == seeded["outcome_sha256"]
        assert events_after[-1]["event_type"] == "terminal"
        payload = json.loads(events_after[-1]["payload_json"])
        assert payload.get("recovered") is True


def _g15_executor_crash_worker(
    root_text: str, job: dict[str, Any], descriptor: dict[str, Any], marker_text: str
) -> None:
    import os

    from pipeline.jobs import s1_service as child_s1
    from pipeline.jobs import service_guard as child_guard

    def prepare_context(job_arg, strategy_artifact, *, root, strategy_bytes=None):
        return {"job_id": job_arg["job_id"]}

    def verify_inputs(job_arg, context, root, strategy_bytes=None):
        return None

    def execute_prepared(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        with open(marker_text, "a", encoding="utf-8") as handle:
            handle.write("dispatch\n")
        os._exit(137)

    child_s1.prepare_context = prepare_context
    child_s1._verify_inputs = verify_inputs
    child_s1._execute_prepared = execute_prepared
    provider = FakeAuthorizationProvider(job, descriptor)
    child_guard.ServiceGuard(root_text, provider=provider, owner_id="crash-owner").execute(
        job, descriptor
    )


def test_g15_real_process_crash_after_dispatch_recovery_no_reexecute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _fork_context()
    job, descriptor, root = make_world(tmp_path)
    seed = FakeAuthorizationProvider(job, descriptor)
    SQLiteClaimStore(root).register_approval(seed.binding, seed.approval, now=100)
    marker = tmp_path / "dispatch-marker.txt"
    child = ctx.Process(
        target=_g15_executor_crash_worker,
        args=(str(root), job, descriptor, str(marker)),
    )
    child.start()
    child.join(20)
    assert child.exitcode == 137
    assert marker.read_text(encoding="utf-8").count("dispatch") == 1
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "APPLYING"
    calls = install_guard_spies(monkeypatch)
    recovered = store.recover(job["job_id"], now=10**12)
    assert recovered is not None and recovered["state"] == "QUARANTINED"
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    provider = FakeAuthorizationProvider(job, descriptor)
    with pytest.raises(service_guard.GuardConflictError):
        service_guard.ServiceGuard(root, provider=provider, owner_id="retry-owner").execute(
            job, descriptor
        )
    assert calls["apply"] == 0
    assert marker.read_text(encoding="utf-8").count("dispatch") == 1

    quarantined = store.get(job["job_id"])
    assert quarantined is not None and quarantined["state"] == "QUARANTINED"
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
    with pytest.raises(service_guard.GuardConflictError):
        service_guard.ServiceGuard(root, provider=provider, owner_id="retry-owner").execute(
            job, descriptor
        )
    assert calls["apply"] == 0 and calls["apply_strategy"] == 0
    assert marker.read_text(encoding="utf-8").count("dispatch") == 1
    assert store.get(job["job_id"])["state"] == "TERMINAL"
