"""D1-D7 Jobs Service Guard tests: authorization, claim, intent, fencing, audit."""

from __future__ import annotations

import io
import json
import multiprocessing
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs import __main__ as jobs_cli
from pipeline.jobs import s1_service, service_guard
from pipeline.jobs.service_guard_store import (
    ClaimConflict,
    ServiceGuardStoreError,
    SQLiteClaimStore,
)
from tests.jobs.service_guard_test_support import (
    FakeAuthorizationProvider,
    acquire_test,
    completed_result,
    make_world,
    operator_entry,
    patch_prepare_and_execute,
    register_persisted_approval,
    register_provider_approval,
    synthetic_binding,
    write_operator_file,
    write_persisted_task,
)


def _binding(
    *, epoch: int = 0, tag: str = "a", job_id: str = "tsk_0123456789abcdef"
) -> dict[str, Any]:
    binding = synthetic_binding(job_id, tag=tag, epoch=epoch)
    return binding


def _intent(record: dict[str, Any], *, epoch: int | None = None) -> dict[str, Any]:
    return {
        "schema_version": "Rw2ApplyIntentV1",
        "purpose": "execute_s1",
        "job_id": record["job_id"],
        "claim_id": record["claim_id"],
        "owner_id": record["owner_id"],
        "fencing_token": record["fencing_token"],
        "binding_sha256": record["binding_sha256"],
        "approval_record_sha256": record["approval_record_sha256"],
        "approval_binding_sha256": record["approval_binding_sha256"],
        "approval_version": record["approval_version"],
        "approval_revision": record["approval_revision"],
        "approval_expires_at": None,
        "revocation_epoch": record["revocation_epoch"] if epoch is None else epoch,
        "strategy_sha256": "d" * 64,
        "request_fingerprint": "e" * 64,
        "binary_sha256": "f" * 64,
        "contract_sha256": "1" * 64,
        "case_set_sha256": "2" * 64,
        "environment_sha256": "3" * 64,
        "oracle_binding_sha256": "4" * 64,
        "capability_binding_sha256": "5" * 64,
        "intent_scope_sha256": "6" * 64,
        "operation_id": "op_test",
        "idempotency_key": "idem_test",
        "attempt_id": "att_test",
        "at_most_once_dispatch": True,
        "auto_retry": False,
    }


def test_direct_service_call_requires_persisted_approval_zero_apply(
    tmp_path: Path, monkeypatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    calls = {"apply": 0}

    def forbidden_apply(*args: Any, **kwargs: Any) -> Any:
        calls["apply"] += 1
        raise AssertionError("Apply must not be called without persisted approval")

    monkeypatch.setattr(s1_service.s1_engine, "apply_strategy", forbidden_apply)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == "authorization_required"
    assert "approval_task_missing" in exc.value.reason_codes
    assert calls["apply"] == 0
    store = SQLiteClaimStore(root)
    assert store.get(job["job_id"]) is None
    assert store.audit_events(job["job_id"]) == []


def test_cli_rejects_caller_authority_fields_before_service(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, root = make_world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("service must not be called for caller authority fields")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    for field, value in (
        ("approval", {"approved": True}),
        ("approved", True),
        ("trust_context", {"trusted": True}),
        ("purpose", "execute_s1"),
        ("revocation_epoch", 0),
        ("claim_id", "clm_0123456789abcdef"),
        ("fencing_token", 1),
        ("var_root", str(root / "var")),
    ):
        payload = {"root": str(root), "job": job, "strategy_artifact": descriptor, field: value}
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
        assert jobs_cli.main(["execute-s1"]) == 2
        assert json.loads(capsys.readouterr().out) == {"error": "caller_authority_rejected"}


def test_guard_authorized_execution_exactly_once_and_terminal_audit(
    tmp_path: Path, monkeypatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)
    register_provider_approval(root, provider)
    calls = patch_prepare_and_execute(monkeypatch)
    guard = service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a")
    result = guard.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "TERMINAL"
    assert record["version"] == 5
    assert record["fencing_token"] == 1
    assert record["owner_id"] == "owner-a"
    assert record["candidate_sha256"] == "c" * 64
    events = [item["event_type"] for item in store.audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_committed",
        "terminal",
    ]
    # Duplicate execute returns the stored terminal outcome without a second Apply.
    assert guard.execute(job, descriptor) == completed_result(job["job_id"])
    assert calls["apply"] == 1
    assert store.get(job["job_id"])["state"] == "TERMINAL"


def test_authorization_loss_before_intent_releases_claim_without_apply(
    tmp_path: Path, monkeypatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor, fail_on_call=2)
    register_provider_approval(root, provider)
    calls = patch_prepare_and_execute(monkeypatch)
    guard = service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a")
    with pytest.raises(service_guard.GuardAuthorizationError):
        guard.execute(job, descriptor)
    assert calls["apply"] == 0
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None
    assert record["state"] == "PREPARED"
    assert record["owner_id"] is None
    assert record["intent_sha256"] is None
    events = [item["event_type"] for item in SQLiteClaimStore(root).audit_events(job["job_id"])]
    assert "claim_released" in events
    assert "apply_intent_durable" not in events


def test_intent_write_failure_does_not_call_executor(tmp_path: Path, monkeypatch) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)

    class FailingIntentStore(SQLiteClaimStore):
        def record_intent(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            raise ServiceGuardStoreError("store_unavailable", "intent write failed")

    calls = patch_prepare_and_execute(monkeypatch)
    SQLiteClaimStore(root).register_approval(provider.binding, provider.approval, now=100)
    guard = service_guard.ServiceGuard(
        root, provider=provider, store=FailingIntentStore(root), owner_id="owner-a"
    )
    with pytest.raises(service_guard.ServiceGuardError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "store_unavailable"
    assert calls["apply"] == 0
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None
    assert record["state"] == "CLAIMED"
    assert record["intent_sha256"] is None


def test_post_intent_exception_quarantines_and_manual_reconcile_requires_operator(
    tmp_path: Path, monkeypatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)
    register_provider_approval(root, provider)
    calls = patch_prepare_and_execute(monkeypatch)

    def boom(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        calls["apply"] += 1
        raise RuntimeError("executor crashed after dispatch")

    monkeypatch.setattr(s1_service, "_execute_prepared", boom)
    guard = service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a")
    with pytest.raises(service_guard.GuardQuarantinedError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.exit_code == 3
    assert calls["apply"] == 1
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "QUARANTINED"

    # A second execute cannot auto-retry or re-Apply.
    with pytest.raises(service_guard.GuardConflictError):
        guard.execute(job, descriptor)
    assert calls["apply"] == 1

    # No operator file: reconciliation is denied (worker/M2 cannot self-unlock).
    with pytest.raises(service_guard.GuardAuthorizationError) as denied:
        service_guard.manual_reconcile(
            root,
            actor="m1",
            job_id=job["job_id"],
            resolution="applied_observed",
            evidence_digest="d" * 64,
            expected_version=record["version"],
            expected_token=record["fencing_token"],
        )
    assert denied.value.code == "operator_unauthorized"

    write_operator_file(root, [operator_entry(actor="m1")])
    # Wrong actor is still denied.
    with pytest.raises(service_guard.GuardAuthorizationError):
        service_guard.manual_reconcile(
            root,
            actor="worker",
            job_id=job["job_id"],
            resolution="applied_observed",
            evidence_digest="d" * 64,
            expected_version=record["version"],
            expected_token=record["fencing_token"],
        )
    reconciled = service_guard.manual_reconcile(
        root,
        actor="m1",
        job_id=job["job_id"],
        resolution="applied_observed",
        evidence_digest="d" * 64,
        expected_version=record["version"],
        expected_token=record["fencing_token"],
    )
    assert reconciled["state"] == "TERMINAL"
    assert reconciled["reconciled_by"] == "m1"
    audit = store.audit_events(job["job_id"])
    reconcile_event = [item for item in audit if item["event_type"] == "manual_reconcile"][-1]
    assert reconcile_event["actor"] == "m1"
    payload = json.loads(reconcile_event["payload_json"])
    assert payload["resolution"] == "applied_observed"
    assert payload["evidence_digest"] == "d" * 64
    with pytest.raises(service_guard.GuardConflictError):
        service_guard.manual_reconcile(
            root,
            actor="m1",
            job_id=job["job_id"],
            resolution="applied_observed",
            evidence_digest="d" * 64,
            expected_version=reconciled["version"],
            expected_token=reconciled["fencing_token"],
        )


def test_stale_worker_cannot_intent_or_commit_after_reclaim(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _binding()
    first = acquire_test(store, binding, owner_id="worker-old", lease_ttl_s=10, now=100)
    with pytest.raises(ClaimConflict) as conflict:
        acquire_test(store, binding, owner_id="worker-b", lease_ttl_s=10, now=105)
    assert conflict.value.code == "claim_conflict"

    second = acquire_test(store, binding, owner_id="worker-new", lease_ttl_s=60, now=111)
    assert second["owner_id"] == "worker-new"
    assert second["fencing_token"] == 2
    assert second["version"] == 2
    with pytest.raises(ClaimConflict) as stale:
        store.record_intent(
            first["job_id"],
            first["claim_id"],
            first["owner_id"],
            first["version"],
            first["fencing_token"],
            _intent(first),
            now=112,
        )
    assert stale.value.code in {"stale_owner", "stale_fencing", "stale_version"}
    current = store.get(first["job_id"])
    assert (
        current is not None and current["state"] == "CLAIMED" and current["intent_sha256"] is None
    )

    applied = store.record_intent(
        second["job_id"],
        second["claim_id"],
        second["owner_id"],
        second["version"],
        second["fencing_token"],
        _intent(second),
        now=113,
    )
    assert applied["state"] == "APPLY_INTENT_DURABLE"
    # Post-intent lease cannot be reclaimed or auto rolled back.
    with pytest.raises(ClaimConflict):
        acquire_test(store, binding, owner_id="worker-third", lease_ttl_s=60, now=1000)
    # Stale old worker cannot mark applying either.
    with pytest.raises(ClaimConflict) as stale_apply:
        store.mark_applying(
            first["job_id"],
            first["claim_id"],
            first["owner_id"],
            first["version"],
            first["fencing_token"],
            now=114,
        )
    assert stale_apply.value.code in {"stale_owner", "stale_fencing", "stale_version"}


def test_revocation_race_before_intent_blocks_and_rolls_back(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _binding()
    record = acquire_test(store, binding, owner_id="worker-a", lease_ttl_s=60, now=100)
    epoch = store.revoke(
        record["job_id"],
        actor="m1",
        reason="operator evidence",
        evidence_digest="d" * 64,
        now=101,
    )
    assert epoch == 1
    with pytest.raises(ClaimConflict) as exc:
        store.record_intent(
            record["job_id"],
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            _intent(record),
            now=102,
        )
    assert exc.value.code == "authorization_revoked"
    current = store.get(record["job_id"])
    assert current is not None
    assert current["state"] == "CLAIMED"
    assert current["intent_sha256"] is None
    assert current["version"] == record["version"]


def test_operator_authorization_resolution_rejects_expired_and_missing(tmp_path: Path) -> None:
    with pytest.raises(service_guard.GuardAuthorizationError):
        service_guard.resolve_operator_authorization(
            tmp_path,
            actor="m1",
            action="manual_reconcile",
            job_id="tsk_0123456789abcdef",
            now=100,
        )
    write_operator_file(tmp_path, [operator_entry(actor="m1", valid_until="1970-01-01T00:00:01Z")])
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        service_guard.resolve_operator_authorization(
            tmp_path,
            actor="m1",
            action="manual_reconcile",
            job_id="tsk_0123456789abcdef",
            now=100,
        )
    assert "operator_authorization_expired" in exc.value.reason_codes
    write_operator_file(tmp_path, [operator_entry(actor="m1", actions=["revoke_approval"])])
    with pytest.raises(service_guard.GuardAuthorizationError):
        service_guard.resolve_operator_authorization(
            tmp_path,
            actor="m1",
            action="manual_reconcile",
            job_id="tsk_0123456789abcdef",
            now=100,
        )


def test_terminal_and_audit_are_immutable_and_store_tamper_fails_closed(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    binding = _binding()
    record = acquire_test(store, binding, owner_id="worker-a", lease_ttl_s=60, now=100)
    record = store.record_intent(
        record["job_id"],
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        _intent(record),
        now=101,
    )
    record = store.mark_applying(
        record["job_id"],
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        now=102,
    )
    record = store.record_commit(
        record["job_id"],
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        "a" * 64,
        completed_result(record["job_id"], "a" * 64),
        now=103,
    )
    record = store.finalize_terminal(
        record["job_id"],
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        now=104,
    )
    assert record["state"] == "TERMINAL"
    conn = sqlite3.connect(store.path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE claims SET state = 'PREPARED' WHERE job_id = ?", (record["job_id"],)
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE audit_events SET event_type = 'tampered' WHERE id = 1")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM audit_events WHERE id = 1")
    finally:
        conn.close()

    # Unknown schema version and corrupt database fail closed.
    conn = sqlite3.connect(store.path)
    try:
        conn.execute("UPDATE schema_migrations SET version = 3")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError) as exc:
        SQLiteClaimStore(tmp_path).initialize()
    assert exc.value.code == "migration_failed"

    bad_root = tmp_path / "corrupt"
    bad_path = bad_root / "var" / "jobs" / "service_guard.sqlite3"
    bad_path.parent.mkdir(parents=True, exist_ok=True)
    bad_path.write_bytes(b"not a sqlite database")
    with pytest.raises(ServiceGuardStoreError):
        SQLiteClaimStore(bad_root).initialize()


def test_store_symlink_database_rejected(tmp_path: Path) -> None:
    target = tmp_path / "target.sqlite3"
    target.write_bytes(b"")
    db = tmp_path / "var" / "jobs" / "service_guard.sqlite3"
    db.parent.mkdir(parents=True, exist_ok=True)
    db.symlink_to(target)
    with pytest.raises(ServiceGuardStoreError) as exc:
        SQLiteClaimStore(tmp_path).initialize()
    assert exc.value.code == "store_corrupt"


def test_persisted_canonical_provider_and_cli_guarded_execution(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    provider = service_guard.PersistedTaskAuthorizationProvider(root)
    decision = provider.authorize(job, descriptor, revocation_epoch=0)
    binding = decision["binding"]
    assert binding["job_id"] == job["job_id"]
    assert binding["purpose"] == "execute_s1"
    assert binding["revocation_epoch"] == 0
    assert binding["approval_binding_sha256"] == decision["approval_binding_sha256"]
    assert binding["oracle_binding_sha256"]
    assert binding["capability_binding_sha256"]
    assert decision["issuer"] == "unattributed-persisted-approval"

    calls = patch_prepare_and_execute(monkeypatch)
    payload = {"root": str(root), "job": job, "strategy_artifact": descriptor}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert jobs_cli.main(["execute-s1"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"
    assert record["approval_binding_sha256"] == decision["approval_binding_sha256"]


def test_provider_rejects_expired_and_missing_approval(tmp_path: Path) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor, expiry="2000-01-01T00:00:00Z")
    provider = service_guard.PersistedTaskAuthorizationProvider(root)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        provider.authorize(job, descriptor, revocation_epoch=0)
    assert exc.value.code == "approval_expired"

    (root / "var" / "tasks" / (job["job_id"] + ".json")).unlink()
    with pytest.raises(service_guard.GuardAuthorizationError) as missing:
        provider.authorize(job, descriptor, revocation_epoch=0)
    assert missing.value.code == "authorization_required"


def _acquire_worker(root_text: str, binding: dict[str, Any], index: int, queue: Any) -> None:
    try:
        record = acquire_test(SQLiteClaimStore(root_text),
            binding,
            owner_id=f"worker-{index}",
            lease_ttl_s=60,
            now=1000,
        )
        queue.put(("ok", index, record["claim_id"], record["fencing_token"], record["version"]))
    except ClaimConflict as exc:
        queue.put(("conflict", index, exc.code))
    except Exception as exc:  # pragma: no cover - diagnostic path
        queue.put(("error", index, type(exc).__name__, str(exc)))


def test_multiprocess_acquire_single_owner_and_unique_row(tmp_path: Path) -> None:
    if "fork" not in multiprocessing.get_all_start_methods():
        pytest.skip("fork unavailable")
    binding = _binding(tag="7")
    ctx = multiprocessing.get_context("fork")
    queue = ctx.Queue()
    processes = [
        ctx.Process(target=_acquire_worker, args=(str(tmp_path), binding, index, queue))
        for index in range(4)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=20)
        assert process.exitcode == 0
    results = [queue.get(timeout=5) for _ in processes]
    successes = [item for item in results if item[0] == "ok"]
    assert len(successes) == 1, results
    assert successes[0][3] == 1
    assert sum(1 for item in results if item[0] == "conflict") == 3
    store = SQLiteClaimStore(tmp_path)
    record = store.get(binding["job_id"])
    assert record is not None
    assert record["fencing_token"] == 1
    events = store.audit_events(binding["job_id"])
    assert [item["event_type"] for item in events] == ["approval_registered", "claim_acquired"]
