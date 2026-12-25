"""T1-CUTOVER tests: Option A strict execution precondition (SC-01/02/03/11/12)."""

from __future__ import annotations

import ast
import inspect
import io
import json
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs import __main__ as jobs_cli
from pipeline.jobs import s1_service, service_guard
from pipeline.jobs.service_guard_store import SQLiteClaimStore
from tests.jobs.service_guard_test_support import (
    FakeAuthorizationProvider,
    completed_result,
    make_world,
    operator_entry,
    patch_prepare_and_execute,
    register_provider_approval,
    write_operator_file,
    write_persisted_task,
)

EVIDENCE = "d" * 64
REASON = "t1 cutover test"


def _assert_no_authority_writes(root: Path, job_id: str) -> None:
    store = SQLiteClaimStore(root)
    assert store.get(job_id) is None
    assert store.approvals_for_job(job_id) == []
    assert store.audit_events(job_id) == []
    assert store.current_epoch(job_id) == 0


def test_sc01_all_execution_entries_fail_closed_without_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for entry in ("direct_service", "guarded_service", "guard", "cli"):
        job, descriptor, root = make_world(tmp_path / entry)
        write_persisted_task(root, job, descriptor)
        calls = patch_prepare_and_execute(monkeypatch)
        if entry == "direct_service":
            with pytest.raises(service_guard.GuardAuthorizationError) as exc:
                s1_service.execute_s1_job(job, descriptor, root=root)
            assert exc.value.code == "authorization_required"
            assert "approval_not_registered" in exc.value.reason_codes
        elif entry == "guarded_service":
            with pytest.raises(service_guard.GuardAuthorizationError) as exc:
                service_guard.execute_guarded_s1_job(job, descriptor, root=root)
            assert exc.value.code == "authorization_required"
            assert "approval_not_registered" in exc.value.reason_codes
        elif entry == "guard":
            with pytest.raises(service_guard.GuardAuthorizationError) as exc:
                service_guard.ServiceGuard(root).execute(job, descriptor)
            assert exc.value.code == "authorization_required"
            assert "approval_not_registered" in exc.value.reason_codes
        else:
            payload = {"root": str(root), "job": job, "strategy_artifact": descriptor}
            monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
            assert jobs_cli.main(["execute-s1"]) == 2
            out = json.loads(capsys.readouterr().out)
            assert out["error"] == "service_guard"
            assert out["code"] == "authorization_required"
            assert "approval_not_registered" in out["reason_codes"]
        assert calls["apply"] == 0
        _assert_no_authority_writes(root, job["job_id"])


def test_sc02_json_only_never_registers_or_grants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    # The Task JSON itself is valid and would be accepted by the provider...
    decision = service_guard.PersistedTaskAuthorizationProvider(root).authorize(
        job, descriptor, revocation_epoch=0
    )
    assert decision["binding"]["job_id"] == job["job_id"]
    # ...but JSON-only authority must fail closed with no implicit row/audit.
    calls = patch_prepare_and_execute(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == "authorization_required"
    assert "approval_not_registered" in exc.value.reason_codes
    assert calls["apply"] == 0
    _assert_no_authority_writes(root, job["job_id"])
    store = SQLiteClaimStore(root)
    assert store.get(job["job_id"]) is None
    assert "approval_registered" not in [e["event_type"] for e in store.audit_events(job["job_id"])]
    assert "legacy_bootstrap" not in json.dumps(store.audit_events(job["job_id"]))


def test_sc03_json_tamper_cannot_change_authority_or_grant_new_authority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor, expiry="2099-01-01T00:00:00Z")
    write_operator_file(root, [operator_entry(actor="m1", actions=["register_approval"])])
    service_guard.register_approval(
        root, actor="m1", job_id=job["job_id"], reason=REASON, evidence_digest=EVIDENCE
    )
    store = SQLiteClaimStore(root)
    rows_before = store.approvals_for_job(job["job_id"])
    events_before = store.audit_events(job["job_id"])
    task_path = root / "var" / "tasks" / (job["job_id"] + ".json")
    saved_task = task_path.read_text(encoding="utf-8")

    # Tamper 1: approved false.
    tampered = json.loads(saved_task)
    tampered["approval"]["approved"] = False
    task_path.write_text(json.dumps(tampered), encoding="utf-8")
    calls = patch_prepare_and_execute(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError):
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert calls["apply"] == 0
    assert store.approvals_for_job(job["job_id"]) == rows_before
    assert store.audit_events(job["job_id"]) == events_before

    # Tamper 2: delete Task JSON.
    task_path.unlink()
    with pytest.raises(service_guard.GuardAuthorizationError):
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert calls["apply"] == 0
    assert store.approvals_for_job(job["job_id"]) == rows_before
    assert store.audit_events(job["job_id"]) == events_before

    # Tamper 3: change strategy/approval note (new JSON record, no SQLite change).
    changed = json.loads(saved_task)
    changed["approval"]["note"] = "tampered-after-registration"
    task_path.write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(service_guard.GuardAuthorizationError):
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert calls["apply"] == 0
    assert store.approvals_for_job(job["job_id"]) == rows_before
    assert store.audit_events(job["job_id"]) == events_before
    assert "approval_registered" not in [
        e["event_type"] for e in store.audit_events(job["job_id"])[1:]
    ]

    # Restore JSON: the original registered authority still executes once.
    task_path.write_text(saved_task, encoding="utf-8")
    result = s1_service.execute_s1_job(job, descriptor, root=root)
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    assert store.approvals_for_job(job["job_id"]) == rows_before


def test_sc11_no_legacy_bootstrap_grants_and_historical_rows_still_valid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Static: execute no longer calls store.register_approval; no legacy_bootstrap string.
    execute_source = inspect.getsource(service_guard.ServiceGuard.execute)
    assert "register_approval" not in execute_source
    tree = ast.parse(textwrap.dedent(execute_source))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr != "register_approval"
    module_source = inspect.getsource(service_guard)
    assert "legacy_bootstrap" not in module_source

    # Explicit T1 registration: audit source explicit_registration only; no new
    # approval_registered on execute; no legacy_bootstrap grant.
    job, descriptor, root = make_world(tmp_path / "explicit")
    write_persisted_task(root, job, descriptor, expiry="2099-01-01T00:00:00Z")
    write_operator_file(root, [operator_entry(actor="m1", actions=["register_approval"])])
    service_guard.register_approval(
        root, actor="m1", job_id=job["job_id"], reason=REASON, evidence_digest=EVIDENCE
    )
    store = SQLiteClaimStore(root)
    before_execute = store.audit_events(job["job_id"])
    assert [e["event_type"] for e in before_execute] == ["approval_registered"]
    assert json.loads(before_execute[0]["payload_json"])["source"] == "explicit_registration"
    calls = patch_prepare_and_execute(monkeypatch)
    result = s1_service.execute_s1_job(job, descriptor, root=root)
    assert result == completed_result(job["job_id"])
    after_execute = store.audit_events(job["job_id"])
    assert [e["event_type"] for e in after_execute].count("approval_registered") == 1
    assert "legacy_bootstrap" not in json.dumps(after_execute)
    assert calls["apply"] == 1
    assert store.approvals_for_job(job["job_id"])[0]["status"] == "APPROVED"

    # Historical pre-T1 Option B row (old six-field audit, actor NULL) remains
    # valid authority, executable without a new approval_registered event, and
    # formally revocable; historical audit is never backfilled.
    hist_job, hist_desc, hist_root = make_world(tmp_path / "historical")
    write_persisted_task(hist_root, hist_job, hist_desc)
    task = json.loads(
        (hist_root / "var" / "tasks" / (hist_job["job_id"] + ".json")).read_text(
            encoding="utf-8"
        )
    )
    binding = service_guard.build_execution_binding(
        task["repair_job"],
        task["strategy_artifact"],
        task["approval"],
        task["review_binding_digest"],
        revocation_epoch=0,
    )
    hist_store = SQLiteClaimStore(hist_root)
    hist_store.register_approval(binding, task["approval"], now=100)
    hist_before = hist_store.audit_events(hist_job["job_id"])
    assert len(hist_before) == 1
    old_payload = json.loads(hist_before[0]["payload_json"])
    assert set(old_payload) == {
        "approval_record_sha256",
        "approval_binding_sha256",
        "binding_sha256",
        "approval_version",
        "revision",
        "expires_at",
    }
    assert hist_before[0]["actor"] is None
    hist_calls = patch_prepare_and_execute(monkeypatch)
    hist_result = service_guard.execute_guarded_s1_job(hist_job, hist_desc, root=hist_root)
    assert hist_result == completed_result(hist_job["job_id"])
    assert hist_calls["apply"] == 1
    hist_after = hist_store.audit_events(hist_job["job_id"])
    assert [e["event_type"] for e in hist_after].count("approval_registered") == 1
    assert json.loads(hist_after[0]["payload_json"]) == old_payload
    assert hist_after[0]["actor"] is None
    assert "legacy_bootstrap" not in json.dumps(hist_after)
    write_operator_file(
        hist_root, [operator_entry(actor="m1", actions=["revoke_approval"])]
    )
    revoked = service_guard.revoke_approval(
        hist_root,
        actor="m1",
        job_id=hist_job["job_id"],
        reason="historical revoke",
        evidence_digest="c" * 64,
        now=120,
    )
    assert revoked["revocation_epoch"] == 1
    assert hist_store.active_approval(hist_job["job_id"]) is None
    assert json.loads(hist_store.audit_events(hist_job["job_id"])[0]["payload_json"]) == old_payload
    with pytest.raises(service_guard.GuardAuthorizationError):
        service_guard.execute_guarded_s1_job(hist_job, hist_desc, root=hist_root)
    assert hist_calls["apply"] == 1


class _StaticProvider:
    """Test-only provider returning one fixed binding/approval."""

    def __init__(
        self,
        job: dict[str, Any],
        strategy: dict[str, Any],
        *,
        approval: dict[str, Any],
        digest: str = "a" * 64,
        binding_sha256: str | None = None,
    ) -> None:
        self.approval = approval
        self.binding = service_guard.build_execution_binding(
            job, strategy, approval, digest, revocation_epoch=0
        )
        if binding_sha256 is not None:
            self.binding = dict(self.binding, binding_sha256=binding_sha256)

    def authorize(self, job, strategy, *, revocation_epoch, now=None):
        if revocation_epoch != 0:
            raise service_guard.GuardAuthorizationError(
                "authorization_revoked", reason_codes=["authorization_revoked"]
            )
        return {
            "binding": dict(self.binding),
            "approval": dict(self.approval),
            "approval_record_sha256": self.binding["approval_record_sha256"],
            "approval_binding_sha256": self.binding["approval_binding_sha256"],
            "approval_version": self.binding["approval_version"],
            "purpose": "execute_s1",
            "revocation_epoch": 0,
        }


def _no_claim_intent_apply(root: Path, job_id: str, store: SQLiteClaimStore) -> None:
    assert store.get(job_id) is None
    types = [e["event_type"] for e in store.audit_events(job_id)]
    assert "claim_acquired" not in types
    assert "apply_intent_durable" not in types
    assert "apply_started" not in types


def test_sc12_rejections_leave_no_claim_intent_or_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Expired pre-existing row.
    job, descriptor, root = make_world(tmp_path / "expired")
    expired_approval = {
        "approved": True,
        "binding_digest": "a" * 64,
        "job_id": job["job_id"],
        "purpose": "execute_s1",
        "expires_at_utc": "1970-01-01T00:00:10Z",
    }
    expired_provider = _StaticProvider(job, descriptor, approval=expired_approval)
    store = SQLiteClaimStore(root)
    store.register_approval(expired_provider.binding, expired_approval, now=5)
    calls = patch_prepare_and_execute(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        service_guard.ServiceGuard(
            root, provider=expired_provider, owner_id="owner-exp", clock=lambda: 100
        ).execute(job, descriptor)
    assert exc.value.code == "approval_expired"
    assert calls["apply"] == 0
    _no_claim_intent_apply(root, job["job_id"], store)

    # 2. Revoked pre-existing row.
    job2, desc2, root2 = make_world(tmp_path / "revoked")
    write_persisted_task(root2, job2, desc2, expiry="2099-01-01T00:00:00Z")
    write_operator_file(
        root2,
        [operator_entry(actor="m1", actions=["register_approval", "revoke_approval"])],
    )
    service_guard.register_approval(
        root2, actor="m1", job_id=job2["job_id"], reason=REASON, evidence_digest=EVIDENCE
    )
    service_guard.revoke_approval(
        root2,
        actor="m1",
        job_id=job2["job_id"],
        reason="revoke",
        evidence_digest="c" * 64,
        now=120,
    )
    store2 = SQLiteClaimStore(root2)
    calls2 = patch_prepare_and_execute(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as revoked_exc:
        service_guard.execute_guarded_s1_job(job2, desc2, root=root2)
    assert revoked_exc.value.code in {"approval_revoked", "authorization_revoked"}
    assert calls2["apply"] == 0
    _no_claim_intent_apply(root2, job2["job_id"], store2)

    # 3. Legacy unregistered revocation tombstone.
    job3, desc3, root3 = make_world(tmp_path / "legacy-tombstone")
    write_persisted_task(root3, job3, desc3)
    write_operator_file(root3, [operator_entry(actor="m1", actions=["revoke_approval"])])
    service_guard.revoke_approval(
        root3,
        actor="m1",
        job_id=job3["job_id"],
        reason="legacy revoke",
        evidence_digest="c" * 64,
        now=100,
    )
    store3 = SQLiteClaimStore(root3)
    calls3 = patch_prepare_and_execute(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as legacy_exc:
        service_guard.execute_guarded_s1_job(job3, desc3, root=root3)
    assert legacy_exc.value.code in {"approval_revoked", "authorization_revoked"}
    assert calls3["apply"] == 0
    _no_claim_intent_apply(root3, job3["job_id"], store3)
    assert store3.approvals_for_job(job3["job_id"]) == []

    # 4. Superseded/replaced active authority (old provider binding).
    job4, desc4, root4 = make_world(tmp_path / "superseded")
    provider_a = FakeAuthorizationProvider(job4, desc4)
    provider_b = FakeAuthorizationProvider(job4, desc4)
    provider_b.approval = {
        **provider_b.approval,
        "note": "replacement record",
    }
    provider_b.binding = service_guard.build_execution_binding(
        job4, desc4, provider_b.approval, "a" * 64, revocation_epoch=0
    )
    store4 = SQLiteClaimStore(root4)
    store4.register_approval(provider_a.binding, provider_a.approval, now=100)
    store4.register_approval(provider_b.binding, provider_b.approval, now=101)
    calls4 = patch_prepare_and_execute(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as sup_exc:
        service_guard.ServiceGuard(
            root4, provider=provider_a, owner_id="owner-old"
        ).execute(job4, desc4)
    assert sup_exc.value.code in {
        "authorization_denied",
        "authorization_revoked",
        "authorization_required",
    }
    assert calls4["apply"] == 0
    _no_claim_intent_apply(root4, job4["job_id"], store4)

    # 5. Binding/record mismatch (changed provider binding).
    job5, desc5, root5 = make_world(tmp_path / "binding-mismatch")
    provider5 = FakeAuthorizationProvider(job5, desc5)
    register_provider_approval(root5, provider5)
    store5 = SQLiteClaimStore(root5)
    changed5 = FakeAuthorizationProvider(job5, desc5)
    changed5.binding = dict(changed5.binding, binding_sha256="9" * 64)
    calls5 = patch_prepare_and_execute(monkeypatch)
    with pytest.raises(service_guard.GuardAuthorizationError) as mismatch_exc:
        service_guard.ServiceGuard(
            root5, provider=changed5, owner_id="owner-mismatch"
        ).execute(job5, desc5)
    assert mismatch_exc.value.code == "authorization_denied"
    assert "approval_binding_mismatch" in mismatch_exc.value.reason_codes
    assert calls5["apply"] == 0
    _no_claim_intent_apply(root5, job5["job_id"], store5)

    # 6. Same-binding historical/fresh record row still requires exact binding.
    job6, desc6, root6 = make_world(tmp_path / "revision-mismatch")
    provider6 = FakeAuthorizationProvider(job6, desc6)
    register_provider_approval(root6, provider6)
    store6 = SQLiteClaimStore(root6)
    with pytest.raises(service_guard.GuardAuthorizationError) as no_row_exc:
        service_guard.ServiceGuard(root6).execute(job6, desc6)
    assert no_row_exc.value.code == "authorization_required"
    assert store6.get(job6["job_id"]) is None
    assert store6.approvals_for_job(job6["job_id"])[0]["status"] == "APPROVED"
