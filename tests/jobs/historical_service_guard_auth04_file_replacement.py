"""Historical AUTH-04 evidence: raw Task JSON file replacement (non-collected).

This module preserves the old G12 raw-file reproduction from the
5db5ab71/0c69af42 audit evidence, archived when #414 AUTH-04 moved approval
authority to SQLite. It is deliberately NOT collected by pytest (filename does
not match test_*.py; the reproduction function is not named test_*).

Historical observation: after pre-intent provider revalidation, the persisted
Task JSON approval was changed to approved:false inside a record_intent
wrapper. The old reproduction observed Apply=1 and TERMINAL, because the intent
transaction did not reread the JSON file.

Under AUTH-04 SQLite authority, that raw JSON file mutation is NOT a formal
revocation: once an approval is registered in SQLite, only an explicit formal
revocation (SQLiteClaimStore.revoke / guard.revoke_approval) cancels it. The
historical Apply=1 reproduction is preserved here as evidence and is not flipped
into an active PASS/block assertion; active AUTH-04 assertions live in
tests/jobs/test_service_guard_auth04_atomic.py. The old event list below records
the 0c69af42 sequence (the current head adds approval_registered before
claim_acquired and records approval_revoked on formal revocation).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.ai.strategy_authoring import APPROVAL_SCHEMA_VERSION, approval_digest
from pipeline.jobs import s1_service, service_guard
from pipeline.jobs.service_guard_store import SQLiteClaimStore
from tests.jobs.service_guard_test_support import (
    completed_result,
    make_world,
    write_persisted_task,
)


def write_task_record(
    root: Path,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    *,
    approval_overrides: dict[str, Any] | None = None,
    task_overrides: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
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


def install_guard_spies(monkeypatch: Any) -> dict[str, int]:
    calls = {"prepare": 0, "verify": 0, "apply": 0, "apply_strategy": 0}

    def prepare_context(job, strategy_artifact, *, root, strategy_bytes=None):
        calls["prepare"] += 1
        return {"job_id": job["job_id"]}

    def verify_inputs(job, context, root, strategy_bytes=None):
        calls["verify"] += 1
        return None

    def execute_prepared(job, context, root_path, *, out_dir=None, strategy_bytes=None):
        calls["apply"] += 1
        return completed_result(job["job_id"])

    def apply_strategy_spy(*args, **kwargs):
        calls["apply_strategy"] += 1
        raise AssertionError("s1_engine.apply_strategy must not be reached")

    monkeypatch.setattr(s1_service, "prepare_context", prepare_context)
    monkeypatch.setattr(s1_service, "_verify_inputs", verify_inputs)
    monkeypatch.setattr(s1_service, "_execute_prepared", execute_prepared)
    monkeypatch.setattr(s1_service.s1_engine, "apply_strategy", apply_strategy_spy)
    return calls


def historical_g12_residual_approval_file_replaced_after_preintent_check_not_reread_before_intent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Historical raw-file reproduction (old test_g12_residual... body).

    Archival only; under SQLite authority a raw JSON change is not formal
    revocation. Preserved Apply=1 observation as historical evidence.
    """
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    calls = install_guard_spies(monkeypatch)

    class ReplaceApprovalAtIntentStore(SQLiteClaimStore):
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
            write_task_record(self.root, job, descriptor, approval_overrides={"approved": False})
            return super().record_intent(
                job_id, claim_id, owner_id, expected_version, fencing_token, intent, now=now
            )

    guard = service_guard.ServiceGuard(
        root, store=ReplaceApprovalAtIntentStore(root), owner_id="owner-a"
    )
    result = guard.execute(job, descriptor)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    task_path = root / "var" / "tasks" / (job["job_id"] + ".json")
    assert json.loads(task_path.read_text(encoding="utf-8"))["approval"]["approved"] is False
    store = SQLiteClaimStore(root)
    record = store.get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"
    events = [event["event_type"] for event in store.audit_events(job["job_id"])]
    # Historical 0c69af42 event sequence (current head adds approval_registered
    # before claim_acquired; this archival body is not collected or run in CI).
    assert events == [
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_committed",
        "terminal",
    ]
