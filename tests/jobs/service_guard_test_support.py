"""Test-only helpers for the Jobs Service Guard tests.

These helpers never enable a production bypass. They create temporary roots and
explicit test providers/operator files; production construction in
execute_guarded_s1_job always uses the persisted Task provider and SQLite store.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pipeline.ai.strategy_authoring import APPROVAL_SCHEMA_VERSION, approval_digest
from pipeline.jobs import s1_service, service_guard
from pipeline.jobs.canonical import canonical_json, sha256_hex
from tests.jobs.test_s1_service import _make_job


def make_world(tmp_path: Path) -> tuple[dict[str, Any], dict[str, Any], Path]:
    job, descriptor, root = _make_job(tmp_path / "e2e")
    return job, descriptor, root


def test_approval(
    job_id: str = "tsk_0123456789abcdef", binding_digest: str = "c" * 64
) -> dict[str, Any]:
    return {
        "approved": True,
        "binding_digest": binding_digest,
        "job_id": job_id,
        "purpose": "execute_s1",
    }


def synthetic_binding(
    job_id: str = "tsk_0123456789abcdef",
    *,
    tag: str = "a",
    epoch: int = 0,
    approval_binding_tag: str = "c",
    binding_sha256: str | None = None,
) -> dict[str, Any]:
    approval = test_approval(job_id, approval_binding_tag * 64)
    return {
        "job_id": job_id,
        "binding_sha256": (binding_sha256 or tag * 64),
        "approval_record_sha256": sha256_hex(canonical_json(approval)),
        "approval_binding_sha256": approval_binding_tag * 64,
        "approval_version": approval_binding_tag * 64,
        "revocation_epoch": epoch,
    }


def register_test_approval(
    store: Any,
    binding: dict[str, Any],
    *,
    approval: dict[str, Any] | None = None,
    now: int = 100,
) -> dict[str, Any]:
    """Explicitly register a test approval through the public Store API."""
    if approval is None:
        candidate = test_approval(binding["job_id"], binding["approval_binding_sha256"])
        if binding.get("approval_record_sha256") == sha256_hex(canonical_json(candidate)):
            approval = candidate
        else:
            path = store.root / "var" / "tasks" / (binding["job_id"] + ".json")
            task = json.loads(path.read_text(encoding="utf-8"))
            approval = task["approval"]
    return store.register_approval(binding, approval, now=now)


def acquire_test(
    store: Any,
    binding: dict[str, Any],
    *,
    owner_id: str,
    lease_ttl_s: int,
    now: int = 100,
    approval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    register_test_approval(store, binding, approval=approval, now=now)
    return store.acquire(binding, owner_id=owner_id, lease_ttl_s=lease_ttl_s, now=now)


def write_persisted_task(
    root: Path,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    *,
    expiry: str | None = None,
    approved: bool = True,
) -> tuple[dict[str, Any], str]:
    digest = approval_digest(job["job_id"], job["provenance"]["request_fingerprint"], descriptor)
    approval: dict[str, Any] = {
        "approved": approved,
        "binding_digest": digest,
        "strategy_sha256": descriptor["sha256"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "job_id": job["job_id"],
        "strategy_artifact": descriptor,
        "schema_version": APPROVAL_SCHEMA_VERSION,
    }
    if expiry is not None:
        approval["expires_at_utc"] = expiry
    path = root / "var" / "tasks" / (job["job_id"] + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "id": job["job_id"],
                "repair_job": job,
                "strategy_artifact": descriptor,
                "approval": approval,
                "review_binding_digest": digest,
            }
        ),
        encoding="utf-8",
    )
    return approval, digest


def write_operator_file(root: Path, entries: list[dict[str, Any]]) -> Path:
    path = root / "var" / "jobs" / "operator-authorizations.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"schema_version": "OperatorAuthorizationV1", "authorizations": entries}),
        encoding="utf-8",
    )
    return path


def operator_entry(
    actor: str = "m1",
    *,
    actions: list[str] | None = None,
    job_ids: list[str] | None = None,
    valid_until: str = "2099-01-01T00:00:00Z",
    not_before: str | None = None,
    authorization_id: str = "op_test_authorization",
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "authorization_id": authorization_id,
        "actor": actor,
        "actions": actions or ["manual_reconcile", "revoke_approval"],
        "job_ids": job_ids or ["*"],
        "valid_until_utc": valid_until,
    }
    if not_before is not None:
        entry["not_before_utc"] = not_before
    return entry


class FakeAuthorizationProvider:
    """Explicit test provider; never installed by production entry points."""

    def __init__(
        self,
        job: dict[str, Any],
        strategy: dict[str, Any],
        *,
        epoch: int = 0,
        fail_on_call: int | None = None,
        failure_code: str = "authorization_denied",
    ) -> None:
        approval = test_approval(job["job_id"], "a" * 64)
        self.approval = approval
        self.binding = service_guard.build_execution_binding(
            job, strategy, approval, "a" * 64, revocation_epoch=epoch
        )
        self.calls = 0
        self.fail_on_call = fail_on_call
        self.failure_code = failure_code
        self.epoch = epoch

    def authorize(
        self,
        job: dict[str, Any],
        strategy: dict[str, Any],
        *,
        revocation_epoch: int,
        now: int | None = None,
    ) -> dict[str, Any]:
        self.calls += 1
        if self.fail_on_call is not None and self.calls == self.fail_on_call:
            raise service_guard.GuardAuthorizationError(
                self.failure_code, reason_codes=[self.failure_code]
            )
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
            "issuer": "test-only-provider",
            "issuer_attributed": False,
            "expires_at": None,
            "expires_at_epoch": None,
        }


def completed_result(
    job_id: str = "tsk_0123456789abcdef", candidate: str = "c" * 64
) -> dict[str, Any]:
    return {
        "schema_version": "S1ExecutionResultV1",
        "job_id": job_id,
        "bindings": {"candidate_sha256": candidate},
        "execution": {"status": "completed"},
        "proofs": {"behaviour": {"status": "not_run"}, "compliance": {"status": "not_run"}},
        "claim_status": "unverified",
        "verdict_reason_codes": ["candidate_generated"],
    }


def patch_prepare_and_execute(monkeypatch: pytest.MonkeyPatch, result_factory=None):
    """Patch only orchestration boundaries for guard-state tests."""
    calls = {"apply": 0}

    def prepare_context(job, strategy_artifact, *, root, strategy_bytes=None):
        return {"job_id": job["job_id"]}

    def verify_inputs(job, context, root, strategy_bytes=None):
        return None

    def execute_prepared(job, context, root_path, *, out_dir=None, strategy_bytes=None):
        calls["apply"] += 1
        factory = result_factory or completed_result
        return factory(job["job_id"])

    monkeypatch.setattr(s1_service, "prepare_context", prepare_context)
    monkeypatch.setattr(s1_service, "_verify_inputs", verify_inputs)
    monkeypatch.setattr(s1_service, "_execute_prepared", execute_prepared)
    return calls


import pytest  # noqa: E402  (test-only module)


def register_provider_approval(root: Path, provider: Any, *, now: int = 100) -> dict[str, Any]:
    """Explicitly pre-register a test provider's approval (T1-CUTOVER fixture)."""
    from pipeline.jobs.service_guard_store import SQLiteClaimStore

    return SQLiteClaimStore(root).register_approval(
        provider.binding, provider.approval, now=now
    )


def register_persisted_approval(
    root: Path, job: dict[str, Any], descriptor: dict[str, Any], *, now: int = 100, epoch: int = 0
) -> dict[str, Any]:
    """Explicitly pre-register the canonical persisted Task approval."""
    from pipeline.jobs import execution_approval
    from pipeline.jobs.service_guard_store import SQLiteClaimStore

    approval, digest, errors = execution_approval.load_persisted_approval(
        root / "var", job, descriptor
    )
    assert not errors and isinstance(approval, dict) and isinstance(digest, str), errors
    binding = service_guard.build_execution_binding(
        job, descriptor, approval, digest, revocation_epoch=epoch
    )
    return SQLiteClaimStore(root).register_approval(binding, approval, now=now)
