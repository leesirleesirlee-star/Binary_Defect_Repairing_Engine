"""AUTH-04 SQLite-authoritative approval tests (deterministic A-H + migration).

These tests exercise the #414 AUTH-04 model: approvals are authoritative in the
SQLite guard store once registered. The durable Apply intent is the
linearization point for dispatch: a formal revoke before intent blocks with
Apply=0, while a formal revoke after a committed intent does not cancel the
first authorized dispatch (Apply=1 once) and an uncertain outcome quarantines
without auto-retry. Raw Task JSON changes are not formal revocation once an
approval is registered.

Test-only helpers are defined in this module so the AUTH-04 suite is
self-contained; production code is never modified.
"""

from __future__ import annotations

import ast
import inspect
import json
import multiprocessing
import sqlite3
import textwrap
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs import s1_service, service_guard
from pipeline.jobs.canonical import canonical_json, sha256_hex
from pipeline.jobs.service_guard_store import ServiceGuardStoreError, SQLiteClaimStore
from tests.jobs.service_guard_test_support import (
    completed_result,
    make_world,
    operator_entry,
    patch_prepare_and_execute,
    register_persisted_approval,
    write_operator_file,
    write_persisted_task,
)

JOB_ID = "tsk_0123456789abcdef"
BINDING_DIGEST = "c" * 64
REVOKE_EVIDENCE = "d" * 64


# ---------------------------------------------------------------------------
# Local helpers
# ---------------------------------------------------------------------------
def approval_for(
    job_id: str = JOB_ID,
    *,
    binding_digest: str = BINDING_DIGEST,
    note: str | None = None,
    expires_at_utc: str | None = None,
) -> dict[str, Any]:
    approval: dict[str, Any] = {
        "approved": True,
        "binding_digest": binding_digest,
        "job_id": job_id,
        "purpose": "execute_s1",
    }
    if note is not None:
        approval["note"] = note
    if expires_at_utc is not None:
        approval["expires_at_utc"] = expires_at_utc
    return approval


def record_sha(approval: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(approval))


class Auth04Provider:
    """Test-only provider returning one explicit canonical approval/binding."""

    def __init__(
        self,
        job: dict[str, Any],
        strategy: dict[str, Any],
        *,
        approval: dict[str, Any] | None = None,
        binding_digest: str = BINDING_DIGEST,
        epoch: int = 0,
    ) -> None:
        self.approval = (
            dict(approval)
            if approval is not None
            else approval_for(job["job_id"], binding_digest=binding_digest)
        )
        self.binding = service_guard.build_execution_binding(
            job, strategy, self.approval, binding_digest, revocation_epoch=epoch
        )
        self.epoch = epoch
        self.calls = 0

    def authorize(
        self,
        job: dict[str, Any],
        strategy: dict[str, Any],
        *,
        revocation_epoch: int,
        now: int | None = None,
    ) -> dict[str, Any]:
        self.calls += 1
        if revocation_epoch != self.epoch:
            raise service_guard.GuardAuthorizationError(
                "authorization_revoked", reason_codes=["authorization_revoked"]
            )
        binding = dict(self.binding)
        if binding["revocation_epoch"] != revocation_epoch:
            raise service_guard.GuardAuthorizationError(
                "authorization_revoked", reason_codes=["authorization_revoked"]
            )
        return {
            "binding": binding,
            "approval": dict(self.approval),
            "approval_record_sha256": binding["approval_record_sha256"],
            "approval_binding_sha256": binding["approval_binding_sha256"],
            "approval_version": binding["approval_version"],
            "purpose": "execute_s1",
            "revocation_epoch": revocation_epoch,
            "issuer": "test-only-auth04-provider",
            "issuer_attributed": False,
            "expires_at": self.approval.get("expires_at_utc"),
            "expires_at_epoch": binding.get("approval_expires_at"),
        }


def intent_for(record: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    intent: dict[str, Any] = {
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
    intent.update(overrides)
    return intent


def event_types(store: SQLiteClaimStore, job_id: str = JOB_ID) -> list[str]:
    return [event["event_type"] for event in store.audit_events(job_id)]


def payloads_for(
    store: SQLiteClaimStore, event_type: str, job_id: str = JOB_ID
) -> list[dict[str, Any]]:
    return [
        json.loads(event["payload_json"])
        for event in store.audit_events(job_id)
        if event["event_type"] == event_type
    ]


def _write_operator(root: Path) -> None:
    write_operator_file(root, [operator_entry(actor="m1")])


def _make_task_json(root: Path, job: dict[str, Any], descriptor: dict[str, Any]) -> Path:
    write_persisted_task(root, job, descriptor)
    return root / "var" / "tasks" / (job["job_id"] + ".json")


# ---------------------------------------------------------------------------
# A: formal revoke after pre-intent revalidation, before record_intent
# ---------------------------------------------------------------------------
def test_auth04_a_formal_revoke_before_record_intent_applies_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    _make_task_json(root, job, descriptor)
    _write_operator(root)
    register_persisted_approval(root, job, descriptor)
    calls = patch_prepare_and_execute(monkeypatch)

    class RevokeBeforeIntentStore(SQLiteClaimStore):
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
            self.revoke(
                job_id,
                actor="m1",
                reason="formal revoke after pre-intent revalidation",
                evidence_digest=REVOKE_EVIDENCE,
                now=now if now is not None else 100,
            )
            return super().record_intent(
                job_id,
                claim_id,
                owner_id,
                expected_version,
                fencing_token,
                intent,
                now=now,
            )

    guard = service_guard.ServiceGuard(
        root,
        store=RevokeBeforeIntentStore(root),
        owner_id="owner-a",
        clock=lambda: 100,
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "authorization_revoked", exc.value.reason_codes
    assert calls["apply"] == 0

    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "PREPARED", record
    assert record["owner_id"] is None
    assert record["intent_sha256"] is None
    types = event_types(store)
    assert types == [
        "approval_registered",
        "claim_acquired",
        "approval_revoked",
        "claim_released",
    ], types
    assert "apply_intent_durable" not in types
    assert "apply_started" not in types
    revoked_payload = payloads_for(store, "approval_revoked")[-1]
    assert revoked_payload["target_source"] == "sqlite"
    assert revoked_payload["revoked_approval_record_sha256"] == (
        store.approvals_for_job(job["job_id"])[0]["approval_record_sha256"]
    )
    assert store.active_approval(job["job_id"]) is None
    assert store.approvals_for_job(job["job_id"])[0]["status"] == "REVOKED"
    assert store.current_epoch(job["job_id"]) == 1


# ---------------------------------------------------------------------------
# B: intent-first policy: durable intent is the linearization point
# ---------------------------------------------------------------------------
def test_auth04_b_post_intent_revoke_does_not_cancel_durable_intent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Policy: durable intent is the linearization point.

    A formal revoke committed after apply_intent_durable does not cancel the
    first authorized dispatch: Apply happens exactly once, execution reaches
    TERMINAL (or quarantines on uncertainty), and no retry may re-Apply.
    """
    job, descriptor, root = make_world(tmp_path)
    _make_task_json(root, job, descriptor)
    _write_operator(root)
    register_persisted_approval(root, job, descriptor)
    calls = patch_prepare_and_execute(monkeypatch)

    class RevokeAfterIntentStore(SQLiteClaimStore):
        def mark_applying(
            self,
            job_id,
            claim_id,
            owner_id,
            expected_version,
            fencing_token,
            now=None,
        ):
            self.revoke(
                job_id,
                actor="m1",
                reason="formal revoke after durable intent",
                evidence_digest=REVOKE_EVIDENCE,
                now=now if now is not None else 101,
            )
            return super().mark_applying(
                job_id,
                claim_id,
                owner_id,
                expected_version,
                fencing_token,
                now=now,
            )

    guard = service_guard.ServiceGuard(
        root,
        store=RevokeAfterIntentStore(root),
        owner_id="owner-b",
        clock=lambda: 100,
    )
    result = guard.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1

    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"
    types = event_types(store)
    assert types == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "approval_revoked",
        "apply_started",
        "outcome_committed",
        "terminal",
    ], types
    assert types.index("apply_intent_durable") < types.index("approval_revoked")
    assert types.count("apply_intent_durable") == 1
    assert types.count("apply_started") == 1
    revoked_payload = payloads_for(store, "approval_revoked")[-1]
    assert revoked_payload["target_source"] == "sqlite"
    assert store.active_approval(job["job_id"]) is None
    assert store.current_epoch(job["job_id"]) == 1
    before = len(store.audit_events(job["job_id"]))

    with pytest.raises(service_guard.GuardAuthorizationError) as denied:
        guard.execute(job, descriptor)
    assert denied.value.code in {"approval_revoked", "authorization_revoked"}
    assert calls["apply"] == 1
    assert len(store.audit_events(job["job_id"])) == before
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"


def test_auth04_b_post_intent_revoke_executor_failure_quarantines_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Policy: uncertain outcome after post-intent revoke quarantines, never retries."""
    job, descriptor, root = make_world(tmp_path)
    _make_task_json(root, job, descriptor)
    _write_operator(root)
    register_persisted_approval(root, job, descriptor)
    calls = {"apply": 0}

    def prepare_context(job_arg, strategy_artifact, *, root, strategy_bytes=None):
        return {"job_id": job_arg["job_id"]}

    def verify_inputs(job_arg, context, root, strategy_bytes=None):
        return None

    def execute_prepared(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        calls["apply"] += 1
        raise RuntimeError("executor failed after intent")

    monkeypatch.setattr(s1_service, "prepare_context", prepare_context)
    monkeypatch.setattr(s1_service, "_verify_inputs", verify_inputs)
    monkeypatch.setattr(s1_service, "_execute_prepared", execute_prepared)

    class RevokeAfterIntentStore(SQLiteClaimStore):
        def mark_applying(
            self,
            job_id,
            claim_id,
            owner_id,
            expected_version,
            fencing_token,
            now=None,
        ):
            self.revoke(
                job_id,
                actor="m1",
                reason="formal revoke after durable intent before executor failure",
                evidence_digest=REVOKE_EVIDENCE,
                now=now if now is not None else 101,
            )
            return super().mark_applying(
                job_id,
                claim_id,
                owner_id,
                expected_version,
                fencing_token,
                now=now,
            )

    guard = service_guard.ServiceGuard(
        root,
        store=RevokeAfterIntentStore(root),
        owner_id="owner-b2",
        clock=lambda: 100,
    )
    with pytest.raises(service_guard.GuardQuarantinedError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "apply_unknown", exc.value.reason_codes
    assert calls["apply"] == 1

    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "QUARANTINED"
    types = event_types(store)
    assert types == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "approval_revoked",
        "apply_started",
        "outcome_unknown",
        "quarantined",
    ], types
    assert types.index("apply_intent_durable") < types.index("approval_revoked")
    assert payloads_for(store, "approval_revoked")[-1]["target_source"] == "sqlite"

    before = len(store.audit_events(job["job_id"]))
    with pytest.raises(service_guard.ServiceGuardError) as denied:
        guard.execute(job, descriptor)
    assert denied.value.code in {
        "approval_revoked",
        "authorization_revoked",
        "claim_not_acquirable",
        "claim_conflict",
    }
    assert calls["apply"] == 1
    assert store.get(job["job_id"])["state"] == "QUARANTINED"
    assert len(store.audit_events(job["job_id"])) == before


# ---------------------------------------------------------------------------
# C: revoked exact record retry
# ---------------------------------------------------------------------------
def test_auth04_c_revoked_exact_record_retry_applies_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    _write_operator(root)
    provider = Auth04Provider(job, descriptor)
    store = SQLiteClaimStore(root)
    registered = store.register_approval(provider.binding, provider.approval, now=100)
    assert registered["status"] == "APPROVED"
    assert registered["revision"] == 1

    epoch = store.revoke(
        job["job_id"],
        actor="m1",
        reason="revoke exact record",
        evidence_digest=REVOKE_EVIDENCE,
        now=101,
    )
    assert epoch == 1
    assert store.active_approval(job["job_id"]) is None
    assert store.approval_is_revoked(
        job["job_id"],
        provider.binding["approval_binding_sha256"],
        provider.binding["approval_record_sha256"],
    ) is True

    with pytest.raises(ServiceGuardStoreError) as reg_exc:
        store.register_approval(provider.binding, provider.approval, now=102)
    assert reg_exc.value.code == "approval_revoked"
    with pytest.raises(ServiceGuardStoreError) as acq_exc:
        store.acquire(
            provider.binding, owner_id="worker-direct", lease_ttl_s=60, now=103
        )
    assert acq_exc.value.code in {"authorization_revoked", "approval_revoked"}

    calls = patch_prepare_and_execute(monkeypatch)
    retry_provider = Auth04Provider(job, descriptor, epoch=1)
    guard = service_guard.ServiceGuard(
        root, provider=retry_provider, owner_id="owner-retry", clock=lambda: 100
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code in {"approval_revoked", "authorization_revoked"}
    assert calls["apply"] == 0
    assert store.get(job["job_id"]) is None
    types = event_types(store)
    assert types == ["approval_registered", "approval_revoked"], types
    assert "apply_intent_durable" not in types
    assert "claim_acquired" not in types
    assert payloads_for(store, "approval_revoked")[-1]["target_source"] == "sqlite"


# ---------------------------------------------------------------------------
# D: same binding, new approval record supersedes old; old record rejected
# ---------------------------------------------------------------------------
def test_auth04_d_same_binding_new_record_supersedes_old_and_old_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    approval_old = approval_for(job["job_id"], note="record-one")
    approval_new = approval_for(job["job_id"], note="record-two")
    assert record_sha(approval_old) != record_sha(approval_new)
    provider_old = Auth04Provider(job, descriptor, approval=approval_old)
    provider_new = Auth04Provider(job, descriptor, approval=approval_new)
    assert (
        provider_old.binding["approval_binding_sha256"]
        == provider_new.binding["approval_binding_sha256"]
        == BINDING_DIGEST
    )
    assert (
        provider_old.binding["approval_record_sha256"]
        != provider_new.binding["approval_record_sha256"]
    )

    store = SQLiteClaimStore(root)
    first = store.register_approval(provider_old.binding, approval_old, now=100)
    second = store.register_approval(provider_new.binding, approval_new, now=101)
    assert first["revision"] == 1 and first["status"] == "APPROVED"
    assert second["revision"] == 2 and second["status"] == "APPROVED"
    approvals = store.approvals_for_job(job["job_id"])
    assert [row["status"] for row in approvals] == ["SUPERSEDED", "APPROVED"]
    assert [row["revision"] for row in approvals] == [1, 2]
    active = store.active_approval(job["job_id"])
    assert active is not None
    assert active["approval_record_sha256"] == provider_new.binding["approval_record_sha256"]

    types = event_types(store)
    assert types == [
        "approval_registered",
        "approval_superseded",
        "approval_registered",
    ], types
    superseded_payload = payloads_for(store, "approval_superseded")[-1]
    assert superseded_payload["approval_record_sha256"] == record_sha(approval_old)
    assert superseded_payload["revision"] == 1
    assert superseded_payload["superseded_by_record_sha256"] == record_sha(approval_new)
    assert superseded_payload["superseded_by_binding_sha256"] == BINDING_DIGEST
    registered_payloads = payloads_for(store, "approval_registered")
    assert [payload["revision"] for payload in registered_payloads] == [1, 2]
    assert registered_payloads[0]["approval_record_sha256"] == record_sha(approval_old)
    assert registered_payloads[1]["approval_record_sha256"] == record_sha(approval_new)

    calls = patch_prepare_and_execute(monkeypatch)
    guard = service_guard.ServiceGuard(
        root, provider=provider_new, owner_id="owner-new", clock=lambda: 100
    )
    result = guard.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"

    # Old record re-presentation: store-level and guard-level fail closed.
    with pytest.raises(ServiceGuardStoreError) as sup_exc:
        store.register_approval(provider_old.binding, approval_old, now=200)
    assert sup_exc.value.code == "approval_superseded"
    guard_old = service_guard.ServiceGuard(
        root, provider=provider_old, owner_id="owner-old", clock=lambda: 200
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as old_exc:
        guard_old.execute(job, descriptor)
    assert old_exc.value.code == "authorization_revoked"
    assert "approval_superseded" in old_exc.value.reason_codes
    assert calls["apply"] == 1
    assert [row["status"] for row in store.approvals_for_job(job["job_id"])] == [
        "SUPERSEDED",
        "APPROVED",
    ]


# ---------------------------------------------------------------------------
# E: revoked/superseded records cannot resurrect
# ---------------------------------------------------------------------------
def test_auth04_e_revoked_record_cannot_resurrect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider_a = Auth04Provider(job, descriptor, approval=approval_for(job["job_id"], note="A"))
    provider_b = Auth04Provider(job, descriptor, approval=approval_for(job["job_id"], note="B"))
    store = SQLiteClaimStore(root)
    store.register_approval(provider_a.binding, provider_a.approval, now=100)
    assert store.revoke(
        job["job_id"], actor="m1", reason="revoke A", evidence_digest=REVOKE_EVIDENCE, now=101
    ) == 1

    with pytest.raises(ServiceGuardStoreError) as reg_a:
        store.register_approval(provider_a.binding, provider_a.approval, now=102)
    assert reg_a.value.code == "approval_revoked"

    # A later approval B can be registered and revoked; revoking B must not
    # erase A's revocation history.
    registered_b = store.register_approval(
        provider_b.binding, provider_b.approval, now=103
    )
    assert registered_b["revision"] == 2
    with pytest.raises(ServiceGuardStoreError) as reg_a_again:
        store.register_approval(provider_a.binding, provider_a.approval, now=104)
    assert reg_a_again.value.code == "approval_revoked"
    assert store.revoke(
        job["job_id"], actor="m1", reason="revoke B", evidence_digest=REVOKE_EVIDENCE, now=105
    ) == 2
    with pytest.raises(ServiceGuardStoreError) as reg_a_final:
        store.register_approval(provider_a.binding, provider_a.approval, now=106)
    assert reg_a_final.value.code == "approval_revoked"
    with pytest.raises(ServiceGuardStoreError) as reg_b_final:
        store.register_approval(provider_b.binding, provider_b.approval, now=107)
    assert reg_b_final.value.code == "approval_revoked"

    calls = patch_prepare_and_execute(monkeypatch)
    guard_a = service_guard.ServiceGuard(
        root,
        provider=Auth04Provider(job, descriptor, approval=provider_a.approval, epoch=2),
        owner_id="owner-a",
        clock=lambda: 100,
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard_a.execute(job, descriptor)
    assert exc.value.code in {"approval_revoked", "authorization_revoked"}
    assert calls["apply"] == 0
    assert store.get(job["job_id"]) is None
    revoked_payloads = payloads_for(store, "approval_revoked")
    assert len(revoked_payloads) == 2
    assert all(payload["target_source"] == "sqlite" for payload in revoked_payloads)
    assert [payload["revoked_approval_record_sha256"] for payload in revoked_payloads] == [
        record_sha(provider_a.approval),
        record_sha(provider_b.approval),
    ]


def test_auth04_e_superseded_record_cannot_resurrect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider_a = Auth04Provider(job, descriptor, approval=approval_for(job["job_id"], note="A"))
    provider_b = Auth04Provider(job, descriptor, approval=approval_for(job["job_id"], note="B"))
    store = SQLiteClaimStore(root)
    store.register_approval(provider_a.binding, provider_a.approval, now=100)
    store.register_approval(provider_b.binding, provider_b.approval, now=101)

    with pytest.raises(ServiceGuardStoreError) as reg_a:
        store.register_approval(provider_a.binding, provider_a.approval, now=102)
    assert reg_a.value.code == "approval_superseded"

    calls = patch_prepare_and_execute(monkeypatch)
    guard_a = service_guard.ServiceGuard(
        root, provider=provider_a, owner_id="owner-a", clock=lambda: 100
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard_a.execute(job, descriptor)
    assert exc.value.code == "authorization_revoked"
    assert "approval_superseded" in exc.value.reason_codes
    assert calls["apply"] == 0
    assert store.get(job["job_id"]) is None
    assert [row["status"] for row in store.approvals_for_job(job["job_id"])] == [
        "SUPERSEDED",
        "APPROVED",
    ]
    assert "apply_intent_durable" not in event_types(store)


# ---------------------------------------------------------------------------
# F: schema / migration / corruption fail-closed
# ---------------------------------------------------------------------------
V1_SCHEMA_STATEMENTS = (
    """CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at INTEGER NOT NULL
    )""",
    """CREATE TABLE approval_epochs (
        job_id TEXT PRIMARY KEY,
        revocation_epoch INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL,
        actor TEXT,
        reason TEXT,
        evidence_digest TEXT,
        revoked_approval_binding_sha256 TEXT,
        revoked_approval_record_sha256 TEXT
    )""",
    """CREATE TABLE fencing_counters (
        job_id TEXT PRIMARY KEY,
        last_token INTEGER NOT NULL
    )""",
    """CREATE TABLE revoked_approvals (
        job_id TEXT NOT NULL,
        approval_binding_sha256 TEXT NOT NULL,
        approval_record_sha256 TEXT NOT NULL,
        revocation_epoch INTEGER NOT NULL,
        revoked_at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        reason TEXT NOT NULL,
        evidence_digest TEXT NOT NULL,
        PRIMARY KEY (job_id, approval_binding_sha256, approval_record_sha256)
    )""",
    """CREATE TABLE claims (
        job_id TEXT PRIMARY KEY,
        claim_id TEXT NOT NULL UNIQUE,
        state TEXT NOT NULL,
        version INTEGER NOT NULL,
        fencing_token INTEGER NOT NULL,
        owner_id TEXT,
        lease_ttl_s INTEGER,
        lease_expires_at INTEGER,
        binding_sha256 TEXT NOT NULL,
        approval_record_sha256 TEXT NOT NULL,
        approval_binding_sha256 TEXT NOT NULL,
        approval_version TEXT NOT NULL,
        revocation_epoch INTEGER NOT NULL,
        intent_sha256 TEXT,
        operation_id TEXT,
        idempotency_key TEXT,
        attempt_id TEXT,
        candidate_sha256 TEXT,
        outcome_sha256 TEXT,
        outcome_json TEXT,
        reason_codes TEXT NOT NULL DEFAULT '[]',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        terminal_at INTEGER,
        reconciled_by TEXT
    )""",
    """CREATE TABLE audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_id TEXT NOT NULL,
        claim_id TEXT,
        event_type TEXT NOT NULL,
        from_state TEXT,
        to_state TEXT,
        version INTEGER,
        fencing_token INTEGER,
        actor TEXT,
        owner_id TEXT,
        operation_id TEXT,
        payload_sha256 TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )""",
    "CREATE INDEX audit_events_job_idx ON audit_events(job_id, id)",
    """CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
    BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END""",
    """CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
    BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END""",
    """CREATE TRIGGER claims_terminal_no_update BEFORE UPDATE ON claims
    WHEN OLD.state = 'TERMINAL'
    BEGIN SELECT RAISE(ABORT, 'terminal claim is immutable'); END""",
    """CREATE TRIGGER claims_no_delete BEFORE DELETE ON claims
    BEGIN SELECT RAISE(ABORT, 'claims are durable; delete is forbidden'); END""",
)


def _create_v1_database(root: Path, job_id: str = JOB_ID) -> Path:
    path = root / "var" / "jobs" / "service_guard.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        for statement in V1_SCHEMA_STATEMENTS:
            conn.execute(statement)
        conn.execute("INSERT INTO schema_migrations(version, applied_at) VALUES (1, 100)")
        # Existing v1 authority state: revocation history, epoch, fencing, claim, audit.
        conn.execute(
            "INSERT INTO approval_epochs(job_id, revocation_epoch, updated_at, actor, reason, "
            "evidence_digest, revoked_approval_binding_sha256, revoked_approval_record_sha256) "
            "VALUES (?, 2, 90, 'm1', 'legacy revoke', ?, ?, ?)",
            (job_id, REVOKE_EVIDENCE, "c" * 64, "b" * 64),
        )
        conn.execute(
            "INSERT INTO revoked_approvals(job_id, approval_binding_sha256, "
            "approval_record_sha256, revocation_epoch, revoked_at, actor, reason, "
            "evidence_digest) VALUES (?, ?, ?, 2, 90, 'm1', 'legacy revoke', ?)",
            (job_id, "c" * 64, "b" * 64, REVOKE_EVIDENCE),
        )
        conn.execute(
            "INSERT INTO fencing_counters(job_id, last_token) VALUES (?, 1)", (job_id,)
        )
        conn.execute(
            "INSERT INTO claims(job_id, claim_id, state, version, fencing_token, owner_id, "
            "lease_ttl_s, lease_expires_at, binding_sha256, approval_record_sha256, "
            "approval_binding_sha256, approval_version, revocation_epoch, intent_sha256, "
            "operation_id, idempotency_key, attempt_id, candidate_sha256, outcome_sha256, "
            "outcome_json, reason_codes, created_at, updated_at, terminal_at, reconciled_by) "
            "VALUES (?, ?, 'PREPARED', 2, 1, NULL, NULL, NULL, ?, ?, ?, ?, 2, NULL, NULL, "
            "NULL, NULL, NULL, NULL, NULL, '[]', 80, 81, NULL, NULL)",
            (
                job_id,
                "clm_0123456789abcdef",
                "a" * 64,
                "b" * 64,
                "c" * 64,
                "c" * 64,
            ),
        )
        payload = canonical_json({"legacy": True})
        conn.execute(
            "INSERT INTO audit_events(job_id, claim_id, event_type, from_state, to_state, "
            "version, fencing_token, actor, owner_id, operation_id, payload_sha256, "
            "payload_json, created_at) VALUES (?, ?, 'legacy_audit', NULL, NULL, NULL, NULL, "
            "NULL, NULL, NULL, ?, ?, 80)",
            (job_id, "clm_0123456789abcdef", sha256_hex(payload), payload),
        )
        conn.commit()
    finally:
        conn.close()
    return path


def test_auth04_f_v1_to_v2_migration_preserves_rows_without_executescript(
    tmp_path: Path,
) -> None:
    root = tmp_path / "v1-migrate"
    path = _create_v1_database(root)
    tree = ast.parse(textwrap.dedent(inspect.getsource(SQLiteClaimStore._migrate_v1_to_v2)))
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Attribute) and node.func.attr == "executescript")
            or (isinstance(node.func, ast.Name) and node.func.id == "executescript")
        )
    ]
    assert calls == [], "v1->v2 migration must not use executescript()"

    initialized = SQLiteClaimStore(root).initialize()
    assert initialized["schema_version"] == 2
    store = SQLiteClaimStore(root)
    # Migration is idempotent on reopen.
    assert SQLiteClaimStore(root).initialize()["schema_version"] == 2

    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        versions = [
            int(row["version"])
            for row in conn.execute("SELECT version FROM schema_migrations ORDER BY version")
        ]
        objects = {
            str(row["name"])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','trigger','index')"
            )
        }
        approval_revision = [
            row
            for row in conn.execute("PRAGMA table_info(claims)")
            if row["name"] == "approval_revision"
        ]
    finally:
        conn.close()
    assert versions == [1, 2]
    assert approval_revision, "v2 migration must add claims.approval_revision"
    assert {
        "approvals",
        "one_active_approval_per_job",
        "approvals_job_revision_idx",
        "approvals_no_delete",
        "approvals_immutable_fields",
        "approvals_status_transition",
    }.issubset(objects)

    claim = store.get(JOB_ID)
    assert claim is not None
    assert claim["state"] == "PREPARED"
    assert claim["claim_id"] == "clm_0123456789abcdef"
    assert claim["version"] == 2
    assert claim["fencing_token"] == 1
    assert claim["approval_revision"] == 0
    assert claim["binding_sha256"] == "a" * 64
    assert claim["approval_record_sha256"] == "b" * 64
    assert claim["approval_binding_sha256"] == "c" * 64
    assert store.current_epoch(JOB_ID) == 2
    assert store.approval_is_revoked(JOB_ID, "c" * 64, "b" * 64) is True
    assert store.approvals_for_job(JOB_ID) == []
    assert [event["event_type"] for event in store.audit_events(JOB_ID)] == ["legacy_audit"]


@pytest.mark.parametrize(
    "mutation",
    [
        "missing_approvals_table",
        "missing_approvals_column",
        "missing_approvals_trigger",
        "missing_approvals_index",
    ],
)
def test_auth04_f_missing_approval_schema_objects_fail_closed(
    tmp_path: Path, mutation: str
) -> None:
    root = tmp_path / mutation
    store = SQLiteClaimStore(root)
    store.initialize()
    conn = sqlite3.connect(store.path)
    try:
        if mutation == "missing_approvals_table":
            conn.execute("DROP TABLE approvals")
        elif mutation == "missing_approvals_column":
            conn.execute("DROP TRIGGER approvals_immutable_fields")
            conn.execute("ALTER TABLE approvals DROP COLUMN approval_version")
            conn.execute(
                "CREATE TRIGGER approvals_immutable_fields BEFORE UPDATE ON schema_migrations "
                "BEGIN SELECT RAISE(ABORT, 'placeholder'); END"
            )
        elif mutation == "missing_approvals_trigger":
            conn.execute("DROP TRIGGER approvals_no_delete")
        elif mutation == "missing_approvals_index":
            conn.execute("DROP INDEX one_active_approval_per_job")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError) as exc:
        SQLiteClaimStore(root).initialize()
    assert exc.value.code == "migration_failed", exc.value.code


def test_auth04_f_future_schema_version_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "future"
    store = SQLiteClaimStore(root)
    store.initialize()
    conn = sqlite3.connect(store.path)
    try:
        conn.execute("UPDATE schema_migrations SET version = 3")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError) as exc:
        SQLiteClaimStore(root).initialize()
    assert exc.value.code == "migration_failed"


@pytest.mark.parametrize(
    "approval_json",
    [
        '{"approved":true}',  # canonical JSON but digest will not match
        '{"approved": true}',  # non-canonical JSON
        "not-json",  # invalid JSON
    ],
)
def test_auth04_f_corrupt_approval_json_or_digest_fails_closed(
    tmp_path: Path, approval_json: str
) -> None:
    root = tmp_path / "corrupt-approval"
    store = SQLiteClaimStore(root)
    store.initialize()
    # For the non-canonical case the digest matches canonical bytes, which still
    # must fail closed because stored approval_json must be canonical.
    digest = (
        sha256_hex(canonical_json({"approved": True}))
        if approval_json != '{"approved":true}'
        else "b" * 64
    )
    conn = sqlite3.connect(store.path)
    try:
        conn.execute(
            "INSERT INTO approvals(job_id, approval_binding_sha256, approval_record_sha256, "
            "binding_sha256, approval_json, approval_version, revision, status, issued_at, "
            "expires_at, updated_at, revoked_at, revocation_epoch) "
            "VALUES (?, ?, ?, ?, ?, ?, 1, 'APPROVED', 100, NULL, 100, NULL, 0)",
            (JOB_ID, "c" * 64, digest, "a" * 64, approval_json, "c" * 64),
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ServiceGuardStoreError) as exc:
        store.approvals_for_job(JOB_ID)
    assert exc.value.code == "store_corrupt", exc.value.code


# ---------------------------------------------------------------------------
# G: two-process concurrency (deterministic orders: revoke-first / intent-first)
# ---------------------------------------------------------------------------
def _g_guard_worker(
    root_text: str,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    order: str,
    entered: Any,
    proceed: Any,
    result_queue: Any,
) -> None:
    calls = {"apply": 0}

    def prepare_context(job_arg, strategy_artifact, *, root, strategy_bytes=None):
        return {"job_id": job_arg["job_id"]}

    def verify_inputs(job_arg, context, root, strategy_bytes=None):
        return None

    def execute_prepared(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        calls["apply"] += 1
        return completed_result(job_arg["job_id"])

    s1_service.prepare_context = prepare_context
    s1_service._verify_inputs = verify_inputs
    s1_service._execute_prepared = execute_prepared

    class CoordinatedStore(SQLiteClaimStore):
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
            if order == "revoke_first":
                entered.set()
                if not proceed.wait(15):
                    raise RuntimeError("revoke-first barrier timeout")
                return super().record_intent(
                    job_id,
                    claim_id,
                    owner_id,
                    expected_version,
                    fencing_token,
                    intent,
                    now=now,
                )
            result = super().record_intent(
                job_id,
                claim_id,
                owner_id,
                expected_version,
                fencing_token,
                intent,
                now=now,
            )
            entered.set()
            if not proceed.wait(15):
                raise RuntimeError("intent-first barrier timeout")
            return result

    guard = service_guard.ServiceGuard(
        root_text,
        store=CoordinatedStore(root_text),
        owner_id="worker-guard",
        clock=lambda: 100,
    )
    try:
        result = guard.execute(job, descriptor)
        result_queue.put(("ok", calls["apply"], result.get("job_id")))
    except service_guard.GuardAuthorizationError as exc:
        result_queue.put(
            ("authorization_error", exc.code, calls["apply"], list(exc.reason_codes))
        )
    except BaseException as exc:  # pragma: no cover - diagnostic path
        result_queue.put(("error", type(exc).__name__, str(exc), calls["apply"]))


def _g_revoke_worker(
    root_text: str,
    job_id: str,
    start_revoke: Any,
    revoke_done: Any,
    result_queue: Any,
) -> None:
    try:
        if not start_revoke.wait(15):
            raise RuntimeError("revoke start barrier timeout")
        result = service_guard.revoke_approval(
            root_text,
            actor="m1",
            job_id=job_id,
            reason="concurrent formal revoke",
            evidence_digest=REVOKE_EVIDENCE,
            now=100,
        )
        result_queue.put(("ok", result["revocation_epoch"]))
    except BaseException as exc:  # pragma: no cover - diagnostic path
        result_queue.put(("error", type(exc).__name__, getattr(exc, "code", str(exc))))
    finally:
        revoke_done.set()


@pytest.mark.parametrize("order", ["revoke_first", "intent_first"])
def test_auth04_g_two_process_revoke_vs_intent_deterministic_order(
    tmp_path: Path, order: str
) -> None:
    if "fork" not in multiprocessing.get_all_start_methods():
        pytest.skip("fork unavailable")
    job, descriptor, root = make_world(tmp_path / order)
    _make_task_json(root, job, descriptor)
    _write_operator(root)
    register_persisted_approval(root, job, descriptor)
    ctx = multiprocessing.get_context("fork")
    entered = ctx.Event()
    proceed = ctx.Event()
    start_revoke = ctx.Event()
    revoke_done = ctx.Event()
    guard_queue = ctx.Queue()
    revoke_queue = ctx.Queue()
    guard_proc = ctx.Process(
        target=_g_guard_worker,
        args=(str(root), job, descriptor, order, entered, proceed, guard_queue),
    )
    revoke_proc = ctx.Process(
        target=_g_revoke_worker,
        args=(str(root), job["job_id"], start_revoke, revoke_done, revoke_queue),
    )
    try:
        guard_proc.start()
        assert entered.wait(20), "guard worker never reached record_intent barrier"
        revoke_proc.start()
        start_revoke.set()
        assert revoke_done.wait(20), "revoke worker did not complete"
        proceed.set()
        guard_proc.join(30)
        revoke_proc.join(30)
        assert guard_proc.exitcode == 0, guard_proc.exitcode
        assert revoke_proc.exitcode == 0, revoke_proc.exitcode
        guard_result = guard_queue.get(timeout=10)
        revoke_result = revoke_queue.get(timeout=10)
    finally:
        for process in (guard_proc, revoke_proc):
            if process.is_alive():
                process.terminate()
            process.join(5)
        guard_queue.close()
        revoke_queue.close()

    assert revoke_result == ("ok", 1), revoke_result
    store = SQLiteClaimStore(root)
    assert store.current_epoch(job["job_id"]) == 1
    assert store.active_approval(job["job_id"]) is None
    record = store.get(job["job_id"])
    types = event_types(store, job["job_id"])
    revoked_payload = payloads_for(store, "approval_revoked", job["job_id"])[-1]
    assert revoked_payload["target_source"] == "sqlite"
    assert types.count("apply_intent_durable") <= 1
    assert types.count("apply_started") <= 1
    assert "approval_revoked" in types

    if order == "revoke_first":
        assert guard_result[0] == "authorization_error", guard_result
        assert guard_result[1] == "authorization_revoked", guard_result
        assert guard_result[2] == 0, guard_result
        assert record is not None
        assert record["state"] == "PREPARED", record
        assert record["intent_sha256"] is None
        assert "apply_intent_durable" not in types
        assert "apply_started" not in types
        assert types.index("approval_revoked") < types.index("claim_released")
    else:
        assert guard_result[0] == "ok", guard_result
        assert guard_result[1] == 1, guard_result
        assert guard_result[2] == job["job_id"], guard_result
        assert record is not None and record["state"] == "TERMINAL"
        assert types == [
            "approval_registered",
            "claim_acquired",
            "apply_intent_durable",
            "approval_revoked",
            "apply_started",
            "outcome_committed",
            "terminal",
        ], types
        assert types.index("apply_intent_durable") < types.index("approval_revoked")
        assert types.index("approval_revoked") < types.index("apply_started")


# ---------------------------------------------------------------------------
# H: expired approval, epoch mismatch, approval_revision mismatch => Apply=0
# ---------------------------------------------------------------------------
def test_auth04_h_expired_approval_applies_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Real persisted provider denies an expired Task approval before any claim.
    job, descriptor, root = make_world(tmp_path / "expired-task")
    write_persisted_task(root, job, descriptor, expiry="1970-01-01T00:00:00Z")
    calls = patch_prepare_and_execute(monkeypatch)
    guard = service_guard.ServiceGuard(root, owner_id="owner-exp", clock=lambda: 1000)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "approval_expired"
    assert calls["apply"] == 0
    store = SQLiteClaimStore(root)
    assert store.get(job["job_id"]) is None
    assert store.audit_events(job["job_id"]) == []

    # Store authority rejects expired approval at registration or acquire.
    job2, descriptor2, root2 = make_world(tmp_path / "expired-store")
    approval = approval_for(job2["job_id"], expires_at_utc="1970-01-01T00:00:10Z")
    provider = Auth04Provider(job2, descriptor2, approval=approval)
    store2 = SQLiteClaimStore(root2)
    with pytest.raises(ServiceGuardStoreError) as expired_reg:
        store2.register_approval(provider.binding, approval, now=100)
    assert expired_reg.value.code == "approval_expired"
    assert store2.register_approval(provider.binding, approval, now=5)["status"] == "APPROVED"
    with pytest.raises(ServiceGuardStoreError) as expired_acq:
        store2.acquire(provider.binding, owner_id="worker-exp", lease_ttl_s=60, now=10)
    assert expired_acq.value.code == "approval_expired"

    # Guard path with a provider that returns an already-expired approval: the
    # SQLite registration rejects it with Apply=0 and no claim.
    job3, descriptor3, root3 = make_world(tmp_path / "expired-guard")
    provider3 = Auth04Provider(
        job3,
        descriptor3,
        approval=approval_for(job3["job_id"], expires_at_utc="1970-01-01T00:00:10Z"),
    )
    SQLiteClaimStore(root3).register_approval(provider3.binding, provider3.approval, now=5)
    calls3 = patch_prepare_and_execute(monkeypatch)
    guard3 = service_guard.ServiceGuard(
        root3, provider=provider3, owner_id="owner-exp3", clock=lambda: 100
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc3:
        guard3.execute(job3, descriptor3)
    assert exc3.value.code == "approval_expired"
    assert calls3["apply"] == 0
    assert SQLiteClaimStore(root3).get(job3["job_id"]) is None


def test_auth04_h_epoch_mismatch_applies_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    provider = Auth04Provider(job, descriptor)
    store = SQLiteClaimStore(root)
    store.register_approval(provider.binding, provider.approval, now=100)
    assert store.revoke(
        job["job_id"], actor="m1", reason="epoch bump", evidence_digest=REVOKE_EVIDENCE, now=101
    ) == 1

    # Stale binding epoch (0) is rejected by the SQLite authority.
    with pytest.raises(ServiceGuardStoreError) as acq_exc:
        store.acquire(provider.binding, owner_id="worker-stale", lease_ttl_s=60, now=102)
    assert acq_exc.value.code in {"authorization_revoked", "approval_revoked"}

    # Provider still at epoch 0 cannot authorize against current epoch 1.
    calls = patch_prepare_and_execute(monkeypatch)
    guard = service_guard.ServiceGuard(
        root, provider=provider, owner_id="owner-stale", clock=lambda: 100
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code in {"authorization_revoked", "approval_revoked"}
    assert calls["apply"] == 0
    assert store.get(job["job_id"]) is None


def test_auth04_h_approval_revision_mismatch_applies_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Guard-level: intent carries a stale approval_revision -> conflict before
    # durable intent, claim released, Apply=0.
    job, descriptor, root = make_world(tmp_path / "guard-rev")
    _make_task_json(root, job, descriptor)
    _write_operator(root)
    register_persisted_approval(root, job, descriptor)
    calls = patch_prepare_and_execute(monkeypatch)

    class StaleRevisionStore(SQLiteClaimStore):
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
            stale = dict(intent)
            stale["approval_revision"] = int(intent["approval_revision"]) - 1
            return super().record_intent(
                job_id,
                claim_id,
                owner_id,
                expected_version,
                fencing_token,
                stale,
                now=now,
            )

    guard = service_guard.ServiceGuard(
        root,
        store=StaleRevisionStore(root),
        owner_id="owner-stale-rev",
        clock=lambda: 100,
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "authorization_revoked"
    assert "approval_revision_mismatch" in exc.value.reason_codes
    assert calls["apply"] == 0
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None
    assert record["state"] == "PREPARED"
    assert record["intent_sha256"] is None
    types = event_types(store)
    assert "apply_intent_durable" not in types
    assert "apply_started" not in types
    assert types == ["approval_registered", "claim_acquired", "claim_released"], types

    # Direct store-level: mismatched intent approval_revision is rejected;
    # claim remains CLAIMED with no intent.
    job2, descriptor2, root2 = make_world(tmp_path / "store-rev")
    provider = Auth04Provider(job2, descriptor2)
    store2 = SQLiteClaimStore(root2)
    store2.register_approval(provider.binding, provider.approval, now=100)
    claim = store2.acquire(
        provider.binding, owner_id="worker-rev", lease_ttl_s=60, now=101
    )
    assert claim["approval_revision"] == 1
    with pytest.raises(ServiceGuardStoreError) as intent_exc:
        store2.record_intent(
            claim["job_id"],
            claim["claim_id"],
            claim["owner_id"],
            claim["version"],
            claim["fencing_token"],
            intent_for(claim, approval_revision=0),
            now=102,
        )
    assert intent_exc.value.code == "approval_revision_mismatch"
    current = store2.get(job2["job_id"])
    assert current is not None
    assert current["state"] == "CLAIMED"
    assert current["intent_sha256"] is None


# ---------------------------------------------------------------------------
# No JSON dependency after registration + formal SQLite revoke blocks
# ---------------------------------------------------------------------------
def test_auth04_no_json_dependency_after_registration_and_formal_revoke(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    task_path = _make_task_json(root, job, descriptor)
    provider = Auth04Provider(job, descriptor)
    store = SQLiteClaimStore(root)
    registered = store.register_approval(provider.binding, provider.approval, now=100)

    # Modify the raw Task JSON: SQLite registered approval remains authoritative.
    task = json.loads(task_path.read_text(encoding="utf-8"))
    task["approval"]["approved"] = False
    task_path.write_text(json.dumps(task), encoding="utf-8")
    assert store.active_approval(job["job_id"])["approval_record_sha256"] == (
        registered["approval_record_sha256"]
    )
    # Delete Task JSON: SQLite authority is unchanged and direct acquire works.
    task_path.unlink()
    assert not task_path.exists()
    assert store.active_approval(job["job_id"]) is not None
    claim = store.acquire(
        provider.binding, owner_id="worker-json", lease_ttl_s=60, now=101
    )
    assert claim["approval_revision"] == 1
    store.release(
        claim["job_id"],
        claim["claim_id"],
        claim["owner_id"],
        claim["version"],
        claim["fencing_token"],
        reason="json_independence",
        now=102,
    )

    # Public formal revoke uses the active SQLite row, not the deleted JSON.
    _write_operator(root)
    revoked = service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job["job_id"],
        reason="formal SQLite revoke without task JSON",
        evidence_digest=REVOKE_EVIDENCE,
        now=103,
    )
    assert revoked["revocation_epoch"] == 1
    assert store.active_approval(job["job_id"]) is None
    revoked_payload = payloads_for(store, "approval_revoked")[-1]
    assert revoked_payload["target_source"] == "sqlite"
    assert revoked_payload["revoked_approval_record_sha256"] == (
        provider.binding["approval_record_sha256"]
    )

    # Guard retry with matching current epoch is blocked by SQLite authority,
    # Apply=0, no claim/intent/apply events.
    calls = patch_prepare_and_execute(monkeypatch)
    retry_provider = Auth04Provider(job, descriptor, epoch=1)
    guard = service_guard.ServiceGuard(
        root, provider=retry_provider, owner_id="owner-json", clock=lambda: 100
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code in {"approval_revoked", "authorization_revoked"}
    assert calls["apply"] == 0
    assert store.get(job["job_id"])["state"] == "PREPARED"
    types = event_types(store)
    assert "apply_intent_durable" not in types
    assert "apply_started" not in types
    assert types.count("claim_acquired") == 1  # only the direct acquire above


def test_auth04_formal_sqlite_revoke_blocks_intent_with_task_json_approved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    task_path = _make_task_json(root, job, descriptor)
    _write_operator(root)
    provider = service_guard.PersistedTaskAuthorizationProvider(root)
    decision = provider.authorize(job, descriptor, revocation_epoch=0)
    store = SQLiteClaimStore(root)
    store.register_approval(decision["binding"], decision["approval"], now=100)
    assert store.active_approval(job["job_id"]) is not None

    # Task JSON still says approved=true, but a formal SQLite revoke is authoritative.
    assert json.loads(task_path.read_text(encoding="utf-8"))["approval"]["approved"] is True
    revoked = service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job["job_id"],
        reason="formal SQLite revoke while task JSON approved",
        evidence_digest=REVOKE_EVIDENCE,
        now=101,
    )
    assert revoked["revocation_epoch"] == 1
    assert store.active_approval(job["job_id"]) is None
    assert payloads_for(store, "approval_revoked")[-1]["target_source"] == "sqlite"

    calls = patch_prepare_and_execute(monkeypatch)
    guard = service_guard.ServiceGuard(
        root,
        provider=service_guard.PersistedTaskAuthorizationProvider(root),
        owner_id="owner-real",
        clock=lambda: 100,
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code in {"approval_revoked", "authorization_revoked"}
    assert calls["apply"] == 0
    assert store.get(job["job_id"]) is None
    types = event_types(store)
    assert types == ["approval_registered", "approval_revoked"], types
    assert "apply_intent_durable" not in types
    assert json.loads(task_path.read_text(encoding="utf-8"))["approval"]["approved"] is True


# ---------------------------------------------------------------------------
# A2-2 scenario 6: quarantine + formal revoke + manual reconcile + restart
# ---------------------------------------------------------------------------
def test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A2-2 manual reconcile after revocation; restart/retry never dispatches again.

    Deterministic sequence: intent/dispatch -> ambiguous executor outcome ->
    QUARANTINED -> formal operator revoke -> retry denied Apply=0/no dispatch ->
    operator manual_reconcile TERMINAL -> fresh guard/restart retry denied with
    no second dispatch. This covers A2-2 scenario 6 without duplicating the
    real-process crash matrix cases 1-5.
    """
    job, descriptor, root = make_world(tmp_path)
    _make_task_json(root, job, descriptor)
    _write_operator(root)
    register_persisted_approval(root, job, descriptor)
    calls = {"apply": 0}

    def prepare_context(job_arg, strategy_artifact, *, root, strategy_bytes=None):
        return {"job_id": job_arg["job_id"]}

    def verify_inputs(job_arg, context, root, strategy_bytes=None):
        return None

    def execute_prepared(job_arg, context, root_path, *, out_dir=None, strategy_bytes=None):
        calls["apply"] += 1
        raise RuntimeError("ambiguous executor failure after dispatch")

    monkeypatch.setattr(s1_service, "prepare_context", prepare_context)
    monkeypatch.setattr(s1_service, "_verify_inputs", verify_inputs)
    monkeypatch.setattr(s1_service, "_execute_prepared", execute_prepared)

    guard = service_guard.ServiceGuard(
        root, owner_id="owner-quarantine", clock=lambda: 100
    )
    with pytest.raises(service_guard.GuardQuarantinedError) as exc:
        guard.execute(job, descriptor)
    assert exc.value.code == "apply_unknown"
    assert calls["apply"] == 1

    store = SQLiteClaimStore(root)
    quarantined = store.get(job["job_id"])
    assert quarantined is not None
    assert quarantined["state"] == "QUARANTINED"
    assert quarantined["intent_sha256"] is not None
    assert store.current_epoch(job["job_id"]) == 0
    approvals_before = store.approvals_for_job(job["job_id"])
    assert [row["status"] for row in approvals_before] == ["APPROVED"]
    events_after_quarantine = event_types(store)
    assert events_after_quarantine == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_unknown",
        "quarantined",
    ], events_after_quarantine

    # Formal SQLite revocation while the claim is QUARANTINED.
    revoked = service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job["job_id"],
        reason="formal revoke after quarantine",
        evidence_digest=REVOKE_EVIDENCE,
        now=101,
    )
    assert revoked["revocation_epoch"] == 1
    assert store.current_epoch(job["job_id"]) == 1
    assert store.active_approval(job["job_id"]) is None
    approvals_after = store.approvals_for_job(job["job_id"])
    assert [row["status"] for row in approvals_after] == ["REVOKED"]
    revoke_event = [
        event
        for event in store.audit_events(job["job_id"])
        if event["event_type"] == "approval_revoked"
    ][-1]
    assert revoke_event["from_state"] == "QUARANTINED"
    assert revoke_event["to_state"] == "QUARANTINED"
    revoked_payload = json.loads(revoke_event["payload_json"])
    assert revoked_payload["target_source"] == "sqlite"
    assert revoked_payload["revoked_approval_record_sha256"] == (
        approvals_before[0]["approval_record_sha256"]
    )
    events_after_revoke = event_types(store)
    assert events_after_revoke == events_after_quarantine + ["approval_revoked"]

    # Retry after revocation: denied, Apply=0, no second dispatch, state/events unchanged.
    with pytest.raises(service_guard.GuardAuthorizationError) as denied:
        guard.execute(job, descriptor)
    assert denied.value.code in {"approval_revoked", "authorization_revoked"}
    assert calls["apply"] == 1
    assert store.get(job["job_id"])["state"] == "QUARANTINED"
    assert event_types(store) == events_after_revoke

    # Operator manual reconcile after revocation -> TERMINAL, no executor dispatch.
    reconciled = service_guard.manual_reconcile(
        root,
        actor="m1",
        job_id=job["job_id"],
        resolution="applied_observed",
        evidence_digest="e" * 64,
        expected_version=quarantined["version"],
        expected_token=quarantined["fencing_token"],
        now=102,
    )
    assert reconciled["state"] == "TERMINAL"
    assert reconciled["reconciled_by"] == "m1"
    assert reconciled["outcome_json"] is None
    assert calls["apply"] == 1
    assert store.current_epoch(job["job_id"]) == 1
    assert store.active_approval(job["job_id"]) is None
    assert [row["status"] for row in store.approvals_for_job(job["job_id"])] == [
        "REVOKED"
    ]
    events_after_reconcile = event_types(store)
    assert events_after_reconcile == events_after_revoke + ["manual_reconcile"]

    # Fresh guard / restart after reconcile: still denied, no dispatch, no new events.
    restart_guard = service_guard.ServiceGuard(
        root,
        provider=service_guard.PersistedTaskAuthorizationProvider(root),
        owner_id="owner-restart",
        clock=lambda: 103,
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as restart_denied:
        restart_guard.execute(job, descriptor)
    assert restart_denied.value.code in {"approval_revoked", "authorization_revoked"}
    assert calls["apply"] == 1
    final = store.get(job["job_id"])
    assert final is not None and final["state"] == "TERMINAL"
    assert event_types(store) == events_after_reconcile
    assert events_after_reconcile.count("apply_intent_durable") == 1
    assert events_after_reconcile.count("apply_started") == 1
    assert events_after_reconcile.count("claim_acquired") == 1


# ---------------------------------------------------------------------------
# Migration rollback atomicity (v1 -> v2 failure leaves v1 intact)
# ---------------------------------------------------------------------------
def test_auth04_f_failed_v1_to_v2_migration_rolls_back_atomically(tmp_path: Path) -> None:
    root = tmp_path / "v1-rollback"
    path = _create_v1_database(root)
    conn = sqlite3.connect(path)
    try:
        # Collide late in the v2 DDL: earlier CREATE TABLE/INDEX/TRIGGER and
        # ALTER TABLE claims statements must all roll back with version 1 intact.
        conn.execute(
            "CREATE INDEX approvals_job_revision_idx ON schema_migrations(applied_at)"
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(ServiceGuardStoreError) as exc:
        SQLiteClaimStore(root).initialize()
    assert exc.value.code == "migration_failed"

    conn = sqlite3.connect(path)
    try:
        versions = [
            int(row[0])
            for row in conn.execute("SELECT version FROM schema_migrations ORDER BY version")
        ]
        objects = {
            str(row[0])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','trigger','index')"
            )
        }
        claim_columns = [row[1] for row in conn.execute("PRAGMA table_info(claims)")]
        claim_row = conn.execute(
            "SELECT state, version, approval_binding_sha256 FROM claims WHERE job_id = ?",
            (JOB_ID,),
        ).fetchone()
        revoked_count = conn.execute(
            "SELECT COUNT(*) FROM revoked_approvals WHERE job_id = ?", (JOB_ID,)
        ).fetchone()[0]
    finally:
        conn.close()
    assert versions == [1]
    assert "approval_revision" not in claim_columns
    assert "approvals" not in objects
    assert "one_active_approval_per_job" not in objects
    assert "approvals_no_delete" not in objects
    assert "approvals_job_revision_idx" in objects  # pre-existing index only
    assert claim_row == ("PREPARED", 2, "c" * 64)
    assert revoked_count == 1
    with pytest.raises(ServiceGuardStoreError) as again:
        SQLiteClaimStore(root).initialize()
    assert again.value.code == "migration_failed"
