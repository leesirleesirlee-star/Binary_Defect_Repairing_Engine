"""Shared helpers for the post-fix Service Guard adversarial regression tests.

Covers the 0c69af42 guard (DEFECT-1..4 and OBS-1/OBS-2 fixed); historical
5db5ab71 audit failure evidence is preserved in
docs/jobs/SERVICE_GUARD_INDEPENDENT_AUDIT.md. Test-only. Nothing here is
imported by production code or enables a production bypass. Tests use the real
SQLiteClaimStore and real ServiceGuard; a fake authorization provider or an
executor spy is injected only where a test explicitly documents it.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from pipeline.ai.strategy_authoring import APPROVAL_SCHEMA_VERSION, approval_digest
from pipeline.jobs import s1_service, service_guard
from pipeline.jobs.canonical import sha256_hex
from pipeline.jobs.service_guard_store import SQLiteClaimStore
from tests.jobs.service_guard_test_support import completed_result, register_test_approval


def intent_for(record: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    """Build a well-formed intent payload for a claim record (store-level tests)."""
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


def second_strategy_descriptor(root: Path, descriptor: dict[str, Any]) -> dict[str, Any]:
    """Create a distinct, schema-valid StrategyArtifactV1 CAS entry in the same root."""
    source = root / descriptor["artifact_ref"]
    doc = json.loads(source.read_text(encoding="utf-8"))
    provenance = doc.setdefault("provenance", {})
    original = provenance.get("prompt_sha256")
    provenance["prompt_sha256"] = "c" * 64 if original == "b" * 64 else "b" * 64
    raw = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    sha = sha256_hex(raw)
    target = root / "var" / "artifacts" / "sha256" / sha
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    return {
        "artifact_ref": f"var/artifacts/sha256/{sha}",
        "size": len(raw),
        "sha256": sha,
        "schema": "StrategyArtifactV1",
    }


def write_task_record(
    root: Path,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    *,
    approval_overrides: dict[str, Any] | None = None,
    task_overrides: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
    """Write a canonical persisted Task approval, optionally mutated for a test case."""
    digest = approval_digest(
        job["job_id"], job["provenance"]["request_fingerprint"], descriptor
    )
    approval: dict[str, Any] = {
        "approved": True,
        "binding_digest": digest,
        "strategy_sha256": descriptor["sha256"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "job_id": job["job_id"],
        "strategy_artifact": descriptor,
        "schema_version": APPROVAL_SCHEMA_VERSION,
    }
    if approval_overrides:
        approval.update(approval_overrides)
    task: dict[str, Any] = {
        "id": job["job_id"],
        "repair_job": job,
        "strategy_artifact": descriptor,
        "approval": approval,
        "review_binding_digest": digest,
    }
    if task_overrides:
        task.update(task_overrides)
    path = root / "var" / "tasks" / (job["job_id"] + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(task), encoding="utf-8")
    return approval, digest


def real_binding(
    root: Path, job: dict[str, Any], descriptor: dict[str, Any], *, epoch: int = 0
) -> dict[str, Any]:
    """Obtain the persisted-provider binding without executing anything."""
    provider = service_guard.PersistedTaskAuthorizationProvider(root)
    decision = provider.authorize(job, descriptor, revocation_epoch=epoch)
    return decision["binding"]


def seed_record(
    store: SQLiteClaimStore,
    binding: dict[str, Any],
    state: str,
    *,
    now: int = 100,
    owner_id: str = "worker-seed",
    lease_ttl_s: int = 60,
) -> dict[str, Any]:
    """Seed one claim row at a state using real store transitions (no executor)."""
    job_id = binding["job_id"]
    register_test_approval(store, binding, now=now)
    record = store.acquire(
        binding, owner_id=owner_id, lease_ttl_s=lease_ttl_s, now=now
    )
    if state == "CLAIMED":
        return record
    if state == "PREPARED":
        return store.release(
            job_id,
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            reason="seed_prepared",
            now=now + 1,
        )
    record = store.record_intent(
        job_id,
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        intent_for(record),
        now=now + 1,
    )
    if state == "APPLY_INTENT_DURABLE":
        return record
    record = store.mark_applying(
        job_id,
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        now=now + 2,
    )
    if state == "APPLYING":
        return record
    if state == "OUTCOME_UNKNOWN":
        return store.mark_unknown(
            job_id,
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            "seed_unknown",
            now=now + 3,
        )
    if state == "QUARANTINED":
        unknown = store.mark_unknown(
            job_id,
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            "seed_unknown",
            now=now + 3,
        )
        return store.quarantine(
            job_id,
            unknown["version"],
            unknown["fencing_token"],
            reason="seed_quarantined",
            now=now + 4,
        )
    record = store.record_commit(
        job_id,
        record["claim_id"],
        record["owner_id"],
        record["version"],
        record["fencing_token"],
        "c" * 64,
        completed_result(job_id, "c" * 64),
        now=now + 3,
    )
    if state == "COMMITTED":
        return record
    if state == "TERMINAL":
        return store.finalize_terminal(
            job_id,
            record["claim_id"],
            record["owner_id"],
            record["version"],
            record["fencing_token"],
            now=now + 4,
        )
    raise AssertionError(f"unsupported seed state: {state}")


def install_guard_spies(
    monkeypatch: Any,
    *,
    result_factory: Any | None = None,
    on_execute: Any | None = None,
    on_prepare: Any | None = None,
) -> dict[str, int]:
    """Patch only the input-preparation and executor boundaries of the guard.

    The real ServiceGuard, real SQLiteClaimStore, real binder and real
    authorization provider remain in the call path. s1_engine.apply_strategy is
    replaced with a spy that records and fails if the real engine is reached.
    """
    calls = {"prepare": 0, "verify": 0, "apply": 0, "apply_strategy": 0}

    def prepare_context(job, strategy_artifact, *, root, strategy_bytes=None):
        calls["prepare"] += 1
        if on_prepare is not None:
            return on_prepare(job, strategy_artifact, root)
        return {"job_id": job["job_id"]}

    def verify_inputs(job, context, root, strategy_bytes=None):
        calls["verify"] += 1
        return None

    def execute_prepared(job, context, root_path, *, out_dir=None, strategy_bytes=None):
        calls["apply"] += 1
        if on_execute is not None:
            return on_execute(
                job,
                context,
                root_path,
                out_dir=out_dir,
                strategy_bytes=strategy_bytes,
            )
        factory = result_factory or completed_result
        return factory(job["job_id"])

    def apply_strategy_spy(*args, **kwargs):
        calls["apply_strategy"] += 1
        raise AssertionError("s1_engine.apply_strategy must not be reached")

    monkeypatch.setattr(s1_service, "prepare_context", prepare_context)
    monkeypatch.setattr(s1_service, "_verify_inputs", verify_inputs)
    monkeypatch.setattr(s1_service, "_execute_prepared", execute_prepared)
    monkeypatch.setattr(s1_service.s1_engine, "apply_strategy", apply_strategy_spy)
    return calls


def add_trigger(root: Path, name: str, statement: str) -> Path:
    """Install one test-only SQLite trigger on the guard database."""
    db_path = SQLiteClaimStore(root).path
    SQLiteClaimStore(root).initialize()
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(statement)
        conn.commit()
    finally:
        conn.close()
    return db_path


def drop_trigger(root: Path, name: str) -> None:
    db_path = SQLiteClaimStore(root).path
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")
        conn.commit()
    finally:
        conn.close()
