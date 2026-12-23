"""D5-D7 recovery, rollback, operator CLI and production call-site tests."""

from __future__ import annotations

import io
import json
import re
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
    completed_result,
    make_world,
    operator_entry,
    patch_prepare_and_execute,
    write_operator_file,
    write_persisted_task,
)

JOB_ID = "tsk_0123456789abcdef"


def _binding(tag: str = "a") -> dict[str, Any]:
    return {
        "job_id": JOB_ID,
        "binding_sha256": tag * 64,
        "approval_record_sha256": "b" * 64,
        "approval_binding_sha256": "c" * 64,
        "approval_version": "c" * 64,
        "revocation_epoch": 0,
    }


def _intent(record: dict[str, Any]) -> dict[str, Any]:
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
        "approval_expires_at": None,
        "revocation_epoch": record["revocation_epoch"],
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


def _record_at(store: SQLiteClaimStore, state: str, now: int = 100) -> dict[str, Any]:
    binding = _binding()
    record = store.acquire(binding, owner_id="worker-a", lease_ttl_s=60, now=now)
    if state == "CLAIMED":
        return record
    record = store.record_intent(
        record["job_id"],
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        _intent(record),
        now=now + 1,
    )
    if state == "APPLY_INTENT_DURABLE":
        return record
    record = store.mark_applying(
        record["job_id"],
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        now=now + 2,
    )
    if state == "APPLYING":
        return record
    record = store.record_commit(
        record["job_id"],
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        "a" * 64,
        completed_result(JOB_ID, "a" * 64),
        now=now + 3,
    )
    assert record["state"] == "COMMITTED"
    return record


@pytest.mark.parametrize("state", ["APPLY_INTENT_DURABLE", "APPLYING"])
def test_recovery_post_intent_quarantines_without_apply(tmp_path: Path, state: str) -> None:
    store = SQLiteClaimStore(tmp_path)
    _record_at(store, state)
    recovered = store.recover(JOB_ID, now=200)
    assert recovered is not None
    assert recovered["state"] == "QUARANTINED"
    events = [item["event_type"] for item in store.audit_events(JOB_ID)]
    assert "outcome_unknown" in events and "quarantined" in events
    with pytest.raises(ClaimConflict):
        store.acquire(_binding(), owner_id="worker-b", lease_ttl_s=60, now=300)
    with pytest.raises(ClaimConflict):
        store.record_commit(
            JOB_ID,
            recovered["claim_id"],
            recovered["owner_id"],
            recovered["version"],
            recovered["fencing_token"],
            "a" * 64,
            completed_result(JOB_ID, "a" * 64),
            now=301,
        )


def test_recovery_committed_outcome_finalizes_terminal_without_apply(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    committed = _record_at(store, "COMMITTED")
    recovered = store.recover(JOB_ID, now=200)
    assert recovered is not None
    assert recovered["state"] == "TERMINAL"
    assert recovered["outcome_sha256"] == committed["outcome_sha256"]
    assert json.loads(recovered["outcome_json"])["bindings"]["candidate_sha256"] == "a" * 64
    events = [item["event_type"] for item in store.audit_events(JOB_ID)]
    assert events[-1] == "terminal"


def test_recovery_expired_pre_intent_claim_releases_and_reclaims_monotonic(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    first = store.acquire(_binding(), owner_id="worker-a", lease_ttl_s=10, now=100)
    recovered = store.recover(JOB_ID, now=111)
    assert recovered is not None and recovered["state"] == "PREPARED"
    second = store.acquire(_binding(), owner_id="worker-b", lease_ttl_s=60, now=112)
    assert second["fencing_token"] == first["fencing_token"] + 1
    assert second["version"] > first["version"]
    with pytest.raises(ClaimConflict):
        store.record_intent(
            JOB_ID,
            first["claim_id"],
            first["owner_id"],
            first["version"],
            first["fencing_token"],
            _intent(first),
            now=113,
        )


def test_audit_write_failure_rolls_back_claim_creation(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    store.initialize()
    conn = sqlite3.connect(store.path)
    try:
        conn.execute(
            "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events "
            "BEGIN SELECT RAISE(ABORT, 'audit forced'); END"
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError):
        store.acquire(_binding(), owner_id="worker-a", lease_ttl_s=60, now=100)
    assert store.get(JOB_ID) is None
    conn = sqlite3.connect(store.path)
    try:
        conn.execute("DROP TRIGGER fail_audit")
        conn.commit()
    finally:
        conn.close()
    record = store.acquire(_binding(), owner_id="worker-a", lease_ttl_s=60, now=101)
    assert record["state"] == "CLAIMED"


def test_executor_non_completed_result_quarantines(tmp_path: Path, monkeypatch) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)

    def failed_result(job_id: str) -> dict[str, Any]:
        return {
            "schema_version": "S1ExecutionResultV1",
            "job_id": job_id,
            "execution": {"status": "failed"},
            "claim_status": "unverified",
            "verdict_reason_codes": ["strategy_failed"],
        }

    calls = patch_prepare_and_execute(monkeypatch, failed_result)
    guard = service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a")
    with pytest.raises(service_guard.GuardQuarantinedError):
        guard.execute(job, descriptor)
    assert calls["apply"] == 1
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None and record["state"] == "QUARANTINED"


def test_cli_manual_reconcile_and_revoke_approval(tmp_path: Path, monkeypatch, capsys) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor)

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("post-intent unknown")

    patch_prepare_and_execute(monkeypatch)
    monkeypatch.setattr(s1_service, "_execute_prepared", boom)
    guard = service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a")
    with pytest.raises(service_guard.GuardQuarantinedError):
        guard.execute(job, descriptor)
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None and record["state"] == "QUARANTINED"
    write_operator_file(root, [operator_entry(actor="m1")])

    payload = {
        "root": str(root),
        "job_id": job["job_id"],
        "actor": "m1",
        "resolution": "applied_observed",
        "evidence_digest": "d" * 64,
        "expected_version": record["version"],
        "expected_token": record["fencing_token"],
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert jobs_cli.main(["manual-reconcile"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "reconciled"
    assert result["state"] == "TERMINAL"
    assert SQLiteClaimStore(root).get(job["job_id"])["state"] == "TERMINAL"

    write_persisted_task(root, job, descriptor)
    revoke_payload = {
        "root": str(root),
        "job_id": job["job_id"],
        "actor": "m1",
        "reason": "operator evidence",
        "evidence_digest": "e" * 64,
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(revoke_payload)))
    assert jobs_cli.main(["revoke-approval"]) == 0
    revoked = json.loads(capsys.readouterr().out)
    assert revoked["status"] == "revoked"
    assert revoked["revocation_epoch"] == 1


def test_production_callers_do_not_bypass_guard_or_call_private_core() -> None:
    root = Path(__file__).resolve().parents[2]
    allowed_execute = {
        "pipeline/jobs/__main__.py",
        "pipeline/jobs/s1_service.py",
        "pipeline/jobs/service_guard.py",
    }
    allowed_core = {"pipeline/jobs/s1_service.py"}
    violations: list[str] = []
    for base in ("app", "scripts", "pipeline"):
        for path in (root / base).rglob("*.py"):
            rel = path.relative_to(root).as_posix()
            text = path.read_text(encoding="utf-8")
            if re.search(r"\bexecute_s1_job\s*\(", text) and rel not in allowed_execute:
                violations.append(f"execute_s1_job direct call in {rel}")
            if "_execute_s1_core" in text and rel not in allowed_core:
                violations.append(f"private core reference in {rel}")
            if "s1_engine.apply_strategy" in text and rel not in allowed_core:
                # Repair's own engine helper/CLI is the known E03 boundary.
                if not rel.startswith("pipeline/repair/"):
                    violations.append(f"engine Apply bypass in {rel}")
    assert violations == []


def test_revoked_approval_digest_denies_execution_zero_apply(tmp_path: Path, monkeypatch) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = FakeAuthorizationProvider(job, descriptor, epoch=1)
    store = SQLiteClaimStore(root)
    store.initialize()
    store.revoke(
        job["job_id"],
        actor="m1",
        reason="operator revocation",
        evidence_digest="d" * 64,
        revoked_approval_binding_sha256=provider.binding["approval_binding_sha256"],
        revoked_approval_record_sha256=provider.binding["approval_record_sha256"],
        now=100,
    )
    calls = patch_prepare_and_execute(monkeypatch)
    guard = service_guard.ServiceGuard(root, provider=provider, owner_id="owner-a")
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "approval_revoked"
    assert calls["apply"] == 0
    assert store.get(job["job_id"]) is None


def test_revoke_approval_requires_current_persisted_approval(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_operator_file(root, [operator_entry(actor="m1")])
    payload = {
        "root": str(root),
        "job_id": job["job_id"],
        "actor": "m1",
        "reason": "operator evidence",
        "evidence_digest": "e" * 64,
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    # No canonical task approval exists: revocation fails closed instead of
    # pre-authorizing a future approval.
    assert jobs_cli.main(["revoke-approval"]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "service_guard"
    assert out["code"] == "approval_task_missing"


def test_changed_authorization_rebinds_only_prepared_or_expired_no_intent(tmp_path: Path) -> None:
    store = SQLiteClaimStore(tmp_path)
    first_binding = _binding("a")
    first = store.acquire(first_binding, owner_id="worker-old", lease_ttl_s=10, now=100)
    released = store.release(
        first["job_id"],
        first["claim_id"],
        first["owner_id"],
        first["version"],
        first["fencing_token"],
        now=101,
    )
    assert released["state"] == "PREPARED"
    epoch = store.revoke(
        first["job_id"],
        actor="m1",
        reason="new approval",
        evidence_digest="d" * 64,
        revoked_approval_binding_sha256="c" * 64,
        revoked_approval_record_sha256="b" * 64,
        now=102,
    )
    assert epoch == 1
    new_binding = {
        "job_id": JOB_ID,
        "binding_sha256": "e" * 64,
        "approval_record_sha256": "d" * 64,
        "approval_binding_sha256": "f" * 64,
        "approval_version": "f" * 64,
        "revocation_epoch": 1,
    }
    rebound = store.acquire(new_binding, owner_id="worker-new", lease_ttl_s=60, now=103)
    assert rebound["state"] == "CLAIMED"
    assert rebound["binding_sha256"] == "e" * 64
    assert rebound["approval_binding_sha256"] == "f" * 64
    assert rebound["revocation_epoch"] == 1
    assert rebound["owner_id"] == "worker-new"
    assert rebound["fencing_token"] == first["fencing_token"] + 1
    # Active claim with a different binding cannot be superseded.
    other = dict(new_binding, binding_sha256="1" * 64, approval_binding_sha256="2" * 64)
    with pytest.raises(ClaimConflict) as conflict:
        store.acquire(other, owner_id="worker-third", lease_ttl_s=60, now=104)
    assert conflict.value.code == "binding_mismatch"
    # Old owner remains stale.
    with pytest.raises(ClaimConflict):
        store.record_intent(
            JOB_ID,
            first["claim_id"],
            first["owner_id"],
            first["version"],
            first["fencing_token"],
            _intent(first),
            now=105,
        )
