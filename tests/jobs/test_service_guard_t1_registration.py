"""T1 API tests: strict resolver, explicit registration, migration, status, CLI, audit.

T1-2 interpretation under M1 #468 comment 8062688907: replacing a different
active approval requires both register_approval and supersede_approval operator
authorization actions; fresh registration after REVOKED/SUPERSEDED history is
allowed but old records never resurrect.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs import service_guard
from pipeline.jobs.service_guard_store import SQLiteClaimStore, read_store_snapshot_readonly
from tests.jobs.service_guard_test_support import (
    make_world,
    operator_entry,
    synthetic_binding,
    write_operator_file,
    write_persisted_task,
)
from tests.jobs.service_guard_test_support import (
    test_approval as make_test_approval,
)

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = "d" * 64
REASON = "operator t1 test"


def _cli(command: str, payload: dict[str, Any]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pipeline.jobs", command],
        cwd=ROOT,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _world(
    tmp_path: Path, *, actions: list[str] | None = None, expiry: str = "2099-01-01T00:00:00Z"
):
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor, expiry=expiry)
    write_operator_file(
        root,
        [
            operator_entry(
                actor="m1",
                actions=actions
                or [
                    "manual_reconcile",
                    "revoke_approval",
                    "register_approval",
                    "migrate_approval",
                    "supersede_approval",
                ],
            )
        ],
    )
    return job, descriptor, root


def _write_task(
    root: Path,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    *,
    expiry: str | None = "2098-01-01T00:00:00Z",
    approved: bool = True,
) -> dict[str, Any]:
    write_persisted_task(root, job, descriptor, expiry=expiry, approved=approved)
    path = root / "var" / "tasks" / (job["job_id"] + ".json")
    return json.loads(path.read_text(encoding="utf-8"))


def _snapshot(root: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        info = path.lstat()
        item: dict[str, Any] = {
            "dir": path.is_dir(),
            "ino": info.st_ino,
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
            "mode": info.st_mode,
        }
        if path.is_file():
            item["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        out[rel] = item
    return out


def _events(root: Path, job_id: str) -> list[dict[str, Any]]:
    return SQLiteClaimStore(root).audit_events(job_id)


def _payloads(events: list[dict[str, Any]], event_type: str) -> list[dict[str, Any]]:
    return [
        json.loads(event["payload_json"])
        for event in events
        if event["event_type"] == event_type
    ]


def _register(
    root: Path,
    job_id: str,
    *,
    now: int = 100,
    actor: str = "m1",
    reason: str = REASON,
    evidence: str = EVIDENCE,
) -> dict[str, Any]:
    return service_guard._register_approval_entry(
        root,
        actor=actor,
        job_id=job_id,
        reason=reason,
        evidence_digest=evidence,
        now=now,
        registration_channel="jobs_api_register_approval",
    )


def _migrate(
    root: Path,
    job_id: str,
    *,
    dry_run: bool,
    now: int = 100,
    actor: str = "m1",
    reason: str = "legacy migration",
    evidence_digest: str = "e" * 64,
) -> dict[str, Any]:
    return service_guard._migrate_approval_entry(
        root,
        actor=actor,
        job_id=job_id,
        reason=reason,
        evidence_digest=evidence_digest,
        dry_run=dry_run,
        now=now,
        registration_channel="jobs_api_migrate_approval",
    )


def _status(root: Path, job_id: str) -> dict[str, Any]:
    return service_guard.approval_status(root, job_id)


# ---------------------------------------------------------------------------
# D1 strict operator resolver
# ---------------------------------------------------------------------------
def test_resolver_strict_ambiguity_and_malformed_entries(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    valid_entry = operator_entry(actor="m1", actions=["register_approval"])
    (root / "var" / "jobs" / "operator-authorizations.json").unlink()
    with pytest.raises(service_guard.GuardAuthorizationError) as missing:
        service_guard.resolve_operator_authorization(
            root, actor="m1", action="register_approval", job_id=job_id, now=100
        )
    assert missing.value.code == "operator_unauthorized"

    write_operator_file(root, [valid_entry])
    resolved = service_guard.resolve_operator_authorization(
        root, actor="m1", action="register_approval", job_id=job_id, now=100
    )
    assert resolved["authorization_id"] == "op_test_authorization"
    assert resolved["authorization_ref"].startswith("op_")

    # Two valid matching entries: ambiguous, no first-valid fallback.
    write_operator_file(
        root,
        [
            operator_entry(actor="m1", actions=["register_approval"], authorization_id="op_a"),
            operator_entry(actor="m1", actions=["register_approval"], authorization_id="op_b"),
        ],
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as ambiguous:
        service_guard.resolve_operator_authorization(
            root, actor="m1", action="register_approval", job_id=job_id, now=100
        )
    assert ambiguous.value.code == "operator_authorization_ambiguous"
    assert "operator_multiple_matches" in ambiguous.value.reason_codes

    # One valid + one expired matching entry: still ambiguous/fail closed.
    write_operator_file(
        root,
        [
            valid_entry,
            operator_entry(
                actor="m1",
                actions=["register_approval"],
                authorization_id="op_expired",
                valid_until="1970-01-01T00:00:01Z",
            ),
        ],
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as mixed:
        service_guard.resolve_operator_authorization(
            root, actor="m1", action="register_approval", job_id=job_id, now=100
        )
    assert mixed.value.code == "operator_authorization_ambiguous"

    # Any malformed entry fails closed even if it belongs to another actor.
    write_operator_file(
        root,
        [
            valid_entry,
            {"authorization_id": "x", "actor": "other", "actions": "bad", "job_ids": ["*"]},
        ],
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as malformed:
        service_guard.resolve_operator_authorization(
            root, actor="m1", action="register_approval", job_id=job_id, now=100
        )
    assert malformed.value.code == "operator_authorization_invalid"
    assert malformed.value.reason_codes == ["operator_entry_invalid"]

    # Single expired matching entry keeps the historical expired reason.
    write_operator_file(
        root,
        [
            operator_entry(
                actor="m1",
                actions=["register_approval"],
                valid_until="1970-01-01T00:00:01Z",
            )
        ],
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as expired:
        service_guard.resolve_operator_authorization(
            root, actor="m1", action="register_approval", job_id=job_id, now=100
        )
    assert expired.value.code == "operator_unauthorized"
    assert "operator_authorization_expired" in expired.value.reason_codes

    # New T1 actions resolve.
    write_operator_file(
        root,
        [
            operator_entry(
                actor="m1",
                actions=["migrate_approval", "supersede_approval"],
            )
        ],
    )
    for action in ("migrate_approval", "supersede_approval"):
        got = service_guard.resolve_operator_authorization(
            root, actor="m1", action=action, job_id=job_id, now=100
        )
        assert got["action"] == action


# ---------------------------------------------------------------------------
# Explicit registration + audit + idempotency
# ---------------------------------------------------------------------------
def test_register_approval_audit_and_no_claim_or_intent(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    assert not (root / "var" / "jobs" / "service_guard.sqlite3").exists()
    result = _register(root, job_id)
    assert result["status"] == "registered"
    assert result["source"] == "explicit_registration"
    assert result["revision"] == 1
    assert result["actor"] == "m1"
    assert result["authorization_ref"].startswith("op_")
    assert result["authorization_id"] == "op_test_authorization"
    assert result["superseded_record_sha256"] is None
    assert result["approval_record_sha256"] == result["approval_record_sha256"]
    store = SQLiteClaimStore(root)
    assert store.get(job_id) is None
    assert [row["status"] for row in store.approvals_for_job(job_id)] == ["APPROVED"]
    events = store.audit_events(job_id)
    assert [event["event_type"] for event in events] == ["approval_registered"]
    event = events[0]
    assert event["actor"] == "m1"
    payload = json.loads(event["payload_json"])
    assert payload == {
        "approval_record_sha256": result["approval_record_sha256"],
        "approval_binding_sha256": result["approval_binding_sha256"],
        "binding_sha256": result["binding_sha256"],
        "approval_version": result["approval_version"],
        "revision": 1,
        "expires_at": result["expires_at"],
        "source": "explicit_registration",
        "actor": "m1",
        "authorization_ref": result["authorization_ref"],
        "authorization_id": "op_test_authorization",
        "evidence_digest": EVIDENCE,
        "reason": REASON,
        "registration_channel": "jobs_api_register_approval",
    }
    assert "legacy_bootstrap" not in json.dumps(payload)
    assert "apply_intent_durable" not in [e["event_type"] for e in events]
    assert "claim_acquired" not in [e["event_type"] for e in events]
    status = _status(root, job_id)
    assert status["effective_status"] == "ACTIVE"
    assert status["raw_status"] == "APPROVED"
    assert status["checks"]["job"]["ok"] is True
    assert status["checks"]["binding"]["ok"] is True
    assert status["checks"]["epoch"]["ok"] is True
    assert status["checks"]["expiry"]["ok"] is True
    assert status["checks"]["strategy_cas"]["ok"] is True
    assert status["checks"]["task_validation"]["ok"] is True
    assert "approved" not in status
    assert store.get(job_id) is None
    assert store.audit_events(job_id) == events


def test_register_idempotent_exact_active_no_revision_or_audit(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    first = _register(root, job_id, now=100)
    events_before = _events(root, job_id)
    second = _register(root, job_id, now=101)
    assert second["status"] == "already_active"
    assert second["revision"] == first["revision"] == 1
    assert second["approval_record_sha256"] == first["approval_record_sha256"]
    assert second["superseded_record_sha256"] is None
    assert _events(root, job_id) == events_before
    store = SQLiteClaimStore(root)
    assert len(store.approvals_for_job(job_id)) == 1
    assert store.active_approval(job_id)["revision"] == 1


def test_register_supersede_requires_supersede_action_and_is_atomic(tmp_path: Path) -> None:
    job, descriptor, root = _world(tmp_path, actions=["register_approval"])
    job_id = job["job_id"]
    first = _register(root, job_id)
    old_record = first["approval_record_sha256"]
    # Alternate canonical Task approval record (same binding digest, different expiry).
    alt_task = _write_task(root, job, descriptor, expiry="2098-01-01T00:00:00Z")
    alt_approval_sha = hashlib.sha256(
        json.dumps(
            alt_task["approval"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    assert alt_approval_sha != old_record
    events_before = _events(root, job_id)
    with pytest.raises(service_guard.GuardAuthorizationError) as denied:
        _register(root, job_id, now=110)
    assert denied.value.code == "operator_unauthorized"
    assert "supersede_approval_required" in denied.value.reason_codes
    store = SQLiteClaimStore(root)
    assert [row["status"] for row in store.approvals_for_job(job_id)] == ["APPROVED"]
    assert store.active_approval(job_id)["revision"] == 1
    assert _events(root, job_id) == events_before

    # Explicit register + supersede actions atomically replace one active row.
    write_operator_file(
        root,
        [
            operator_entry(
                actor="m1", actions=["register_approval", "supersede_approval"]
            )
        ],
    )
    second = _register(root, job_id, now=111)
    assert second["status"] == "registered"
    assert second["revision"] == 2
    assert second["superseded_record_sha256"] == old_record
    assert second["approval_record_sha256"] == alt_approval_sha
    rows = store.approvals_for_job(job_id)
    assert [row["status"] for row in rows] == ["SUPERSEDED", "APPROVED"]
    assert [row["revision"] for row in rows] == [1, 2]
    active = store.active_approval(job_id)
    assert active is not None and active["approval_record_sha256"] == alt_approval_sha
    events = store.audit_events(job_id)
    assert [e["event_type"] for e in events] == [
        "approval_registered",
        "approval_superseded",
        "approval_registered",
    ]
    assert all(e["actor"] == "m1" for e in events)
    superseded_payload = _payloads(events, "approval_superseded")[-1]
    assert superseded_payload["approval_record_sha256"] == old_record
    assert superseded_payload["superseded_by_record_sha256"] == alt_approval_sha
    assert superseded_payload["source"] == "explicit_registration"
    assert superseded_payload["actor"] == "m1"
    assert superseded_payload["authorization_ref"].startswith("op_")
    assert superseded_payload["authorization_id"] == "op_test_authorization"
    assert superseded_payload["evidence_digest"] == EVIDENCE
    assert superseded_payload["reason"] == REASON
    assert superseded_payload["registration_channel"] == "jobs_api_register_approval"
    new_payload = _payloads(events, "approval_registered")[-1]
    assert new_payload["revision"] == 2
    assert new_payload["source"] == "explicit_registration"
    assert _status(root, job_id)["effective_status"] == "ACTIVE"
    assert store.get(job_id) is None


def test_register_fresh_after_revoked_history_and_no_resurrection(tmp_path: Path) -> None:
    job, descriptor, root = _world(tmp_path, actions=["register_approval", "revoke_approval"])
    job_id = job["job_id"]
    first = _register(root, job_id)
    old_record = first["approval_record_sha256"]
    service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job_id,
        reason="revoke before new approval",
        evidence_digest="c" * 64,
        now=110,
    )
    # Fresh canonical Task approval record after REVOKED history.
    alt_task = _write_task(root, job, descriptor, expiry="2098-01-01T00:00:00Z")
    alt_record = hashlib.sha256(
        json.dumps(
            alt_task["approval"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    assert alt_record != old_record
    # Operator now has only register_approval (no supersede needed, no active row).
    write_operator_file(root, [operator_entry(actor="m1", actions=["register_approval"])])
    second = _register(root, job_id, now=120)
    assert second["status"] == "registered"
    assert second["revision"] == 2
    assert second["approval_record_sha256"] == alt_record
    store = SQLiteClaimStore(root)
    rows = store.approvals_for_job(job_id)
    assert [row["status"] for row in rows] == ["REVOKED", "APPROVED"]
    # The old record cannot be resurrected from Task JSON.
    _write_task(root, job, descriptor, expiry="2099-01-01T00:00:00Z")
    with pytest.raises(service_guard.GuardAuthorizationError) as revived:
        _register(root, job_id, now=130)
    assert revived.value.code == "approval_revoked"
    assert [row["status"] for row in store.approvals_for_job(job_id)] == [
        "REVOKED",
        "APPROVED",
    ]
    audit = store.audit_events(job_id)
    assert _payloads(audit, "approval_registered")[-1]["source"] == "explicit_registration"
    assert all(
        payload.get("source") in (None, "explicit_registration")
        for payload in _payloads(audit, "approval_registered")
    )
    # Superseded exact records also reject without supersede/resurrection.
    alt2 = _write_task(root, job, descriptor, expiry="2097-01-01T00:00:00Z")
    write_operator_file(
        root,
        [operator_entry(actor="m1", actions=["register_approval", "supersede_approval"])],
    )
    third = _register(root, job_id, now=140)
    assert third["status"] == "registered" and third["revision"] == 3
    assert alt2["approval"]["expires_at_utc"] == "2097-01-01T00:00:00Z"
    with pytest.raises(service_guard.GuardAuthorizationError) as old_superseded:
        # switch back to previous record (now SUPERSEDED)
        _write_task(root, job, descriptor, expiry="2098-01-01T00:00:00Z")
        _register(root, job_id, now=150)
    assert old_superseded.value.code == "approval_superseded"
    assert [row["status"] for row in store.approvals_for_job(job_id)] == [
        "REVOKED",
        "SUPERSEDED",
        "APPROVED",
    ]


def test_register_fail_closed_without_side_effects(tmp_path: Path) -> None:
    job, descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    db = root / "var" / "jobs" / "service_guard.sqlite3"
    # Missing Task JSON.
    task_path = root / "var" / "tasks" / (job_id + ".json")
    task_path.unlink()
    with pytest.raises(service_guard.GuardAuthorizationError) as missing:
        _register(root, job_id)
    assert missing.value.code == "approval_task_missing"
    assert not db.exists()
    # Unapproved Task.
    write_persisted_task(root, job, descriptor, expiry="2099-01-01T00:00:00Z", approved=False)
    with pytest.raises(service_guard.GuardAuthorizationError) as unapproved:
        _register(root, job_id)
    assert unapproved.value.code == "approval_required"
    assert not db.exists()
    # Missing expiry.
    write_persisted_task(root, job, descriptor)
    with pytest.raises(service_guard.GuardAuthorizationError) as no_expiry:
        _register(root, job_id)
    assert no_expiry.value.code == "approval_invalid"
    assert "approval_expiry_missing" in no_expiry.value.reason_codes
    assert not db.exists()
    # Expired Task approval at now.
    write_persisted_task(root, job, descriptor, expiry="2020-01-01T00:00:00Z")
    with pytest.raises(service_guard.GuardAuthorizationError) as expired:
        _register(root, job_id, now=1600000000)
    assert expired.value.code == "approval_expired"
    assert not db.exists()
    # Missing strategy CAS.
    write_persisted_task(root, job, descriptor, expiry="2099-01-01T00:00:00Z")
    strategy_path = root / descriptor["artifact_ref"]
    strategy_bytes = strategy_path.read_bytes()
    strategy_path.unlink()
    with pytest.raises(service_guard.GuardAuthorizationError) as cas_missing:
        _register(root, job_id)
    assert cas_missing.value.code == "strategy_cas_missing"
    assert not db.exists()
    strategy_path.write_bytes(strategy_bytes)
    # Missing operator file.
    (root / "var" / "jobs" / "operator-authorizations.json").unlink()
    with pytest.raises(service_guard.GuardAuthorizationError) as no_operator:
        _register(root, job_id)
    assert no_operator.value.code == "operator_unauthorized"
    assert "operator_authorization_missing" in no_operator.value.reason_codes
    assert not db.exists()
    # Bad audit evidence/reason shape.
    write_operator_file(root, [operator_entry(actor="m1", actions=["register_approval"])])
    for kwargs, reason_code in (
        ({"evidence": "not-hex"}, "evidence_digest_invalid"),
        ({"reason": "   "}, "reason_required"),
    ):
        with pytest.raises(service_guard.GuardAuthorizationError) as bad:
            _register(root, job_id, **kwargs)
        assert bad.value.code == "invalid_request"
        assert reason_code in bad.value.reason_codes
        assert not db.exists()


# ---------------------------------------------------------------------------
# CLI register/migrate contract
# ---------------------------------------------------------------------------
def test_register_cli_success_and_strict_payload(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    payload = {
        "root": str(root),
        "job_id": job_id,
        "actor": "m1",
        "reason": REASON,
        "evidence_digest": EVIDENCE,
    }
    proc = _cli("register-approval", payload)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    result = json.loads(proc.stdout)
    assert result["status"] == "registered"
    events = _events(root, job_id)
    assert [e["event_type"] for e in events] == ["approval_registered"]
    assert events[0]["actor"] == "m1"
    assert json.loads(events[0]["payload_json"])["registration_channel"] == (
        "cli_register_approval"
    )
    # Unknown/extra/authority/now fields are invalid_request before any side effect.
    for extra in (
        {"now": 100},
        {"approval": {"approved": True}},
        {"approved": True},
        {"dry_run": True},
        {"authorization_ref": "op_x"},
        {"authorization_id": "op_x"},
        {"source": "explicit_registration"},
        {"registration_channel": "cli_register_approval"},
        {"strategy": {}},
        {"trust_context": {}},
    ):
        fresh_job, _d, fresh_root = _world(tmp_path / ("x" + str(abs(hash(str(extra))))[:10]))
        p = {
            "root": str(fresh_root),
            "job_id": fresh_job["job_id"],
            "actor": "m1",
            "reason": REASON,
            "evidence_digest": EVIDENCE,
            **extra,
        }
        bad = _cli("register-approval", p)
        assert bad.returncode == 2, (extra, bad.stdout, bad.stderr)
        assert json.loads(bad.stdout) == {"error": "invalid_request"}
        assert not (fresh_root / "var" / "jobs" / "service_guard.sqlite3").exists()
    for missing_field in ("root", "job_id", "actor", "reason", "evidence_digest"):
        fresh_job, _d, fresh_root = _world(tmp_path / ("m" + missing_field))
        p = {
            "root": str(fresh_root),
            "job_id": fresh_job["job_id"],
            "actor": "m1",
            "reason": REASON,
            "evidence_digest": EVIDENCE,
        }
        p.pop(missing_field)
        bad = _cli("register-approval", p)
        assert bad.returncode == 2
        assert json.loads(bad.stdout) == {"error": "invalid_request"}
        assert not (fresh_root / "var" / "jobs" / "service_guard.sqlite3").exists()


def test_migrate_cli_strict_dry_run_and_write(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    base = {
        "root": str(root),
        "job_id": job_id,
        "actor": "m1",
        "reason": "legacy migration",
        "evidence_digest": "e" * 64,
    }
    db = root / "var" / "jobs" / "service_guard.sqlite3"
    before = _snapshot(root)
    dry = _cli("migrate-approval", {**base, "dry_run": True})
    assert dry.returncode == 0, dry.stdout + dry.stderr
    result = json.loads(dry.stdout)
    assert result["status"] == "dry_run"
    assert result["dry_run"] is True
    assert result["would_write"] is True
    assert result["source"] == "legacy_migration"
    assert not db.exists()
    assert not (root / "var" / "jobs" / "service_guard.sqlite3-wal").exists()
    assert not (root / "var" / "jobs" / "service_guard.sqlite3-shm").exists()
    assert _snapshot(root) == before
    # Strict dry_run: missing/non-bool/unknown/now/authority fields reject.
    for mutation in (
        lambda p: p.pop("dry_run"),
        lambda p: p.update(dry_run="true"),
        lambda p: p.update(dry_run="false"),
        lambda p: p.update(dry_run=1),
        lambda p: p.update(dry_run=0),
        lambda p: p.update(dry_run=None),
        lambda p: p.update(dry_run=[]),
        lambda p: p.update(dry_run={}),
        lambda p: p.update(now=100),
        lambda p: p.update(approval={}),
        lambda p: p.update(source="legacy_migration"),
        lambda p: p.update(Root=str(root)),
    ):
        p = {**base, "dry_run": True}
        mutation(p)
        bad = _cli("migrate-approval", p)
        assert bad.returncode == 2, (p, bad.stdout, bad.stderr)
        assert json.loads(bad.stdout) == {"error": "invalid_request"}
        assert not db.exists()
    # Write migration via CLI.
    proc = _cli("migrate-approval", {**base, "dry_run": False})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    written = json.loads(proc.stdout)
    assert written["status"] == "migrated"
    assert written["dry_run"] is False
    assert written["would_write"] is True
    assert written["revision"] == 1
    assert db.is_file()
    events = _events(root, job_id)
    assert [e["event_type"] for e in events] == ["approval_registered"]
    payload = json.loads(events[0]["payload_json"])
    assert payload["source"] == "legacy_migration"
    assert payload["registration_channel"] == "cli_migrate_approval"
    assert events[0]["actor"] == "m1"
    # Repeat is idempotent.
    again = _cli("migrate-approval", {**base, "dry_run": True})
    assert again.returncode == 0, again.stdout + again.stderr
    again_doc = json.loads(again.stdout)
    assert again_doc["status"] == "dry_run"
    assert again_doc["would_write"] is False
    assert again_doc["already_active"] is True
    rewrite = _cli("migrate-approval", {**base, "dry_run": False})
    assert rewrite.returncode == 0, rewrite.stdout + rewrite.stderr
    assert json.loads(rewrite.stdout)["status"] == "already_active"
    assert len(_events(root, job_id)) == 1


# ---------------------------------------------------------------------------
# Migration semantics + dry-run side effects
# ---------------------------------------------------------------------------
def test_migrate_dry_run_side_effect_free_missing_and_existing_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, _descriptor, root = _world(tmp_path, actions=["migrate_approval"])
    job_id = job["job_id"]
    # Spy: dry-run must not call store initialize/_tx/_open at all.
    def fail(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("dry-run must not initialize/open/write the store")

    monkeypatch.setattr(SQLiteClaimStore, "initialize", fail)
    monkeypatch.setattr(SQLiteClaimStore, "_tx", fail)
    monkeypatch.setattr(SQLiteClaimStore, "_open", fail)
    before = _snapshot(root)
    dry = _migrate(
        root,
        actor="m1",
        job_id=job_id,
        reason="legacy migration",
        evidence_digest="e" * 64,
        dry_run=True,
        now=100,
    )
    assert dry["status"] == "dry_run" and dry["would_write"] is True
    assert _snapshot(root) == before
    assert not (root / "var" / "jobs" / "service_guard.sqlite3").exists()
    monkeypatch.undo()
    # Existing DB with unrelated rows/audit remains byte-identical during dry-run.
    store = SQLiteClaimStore(root)
    store.initialize()
    other_job = "tsk_ffffffffffffffff"
    other_binding = synthetic_binding(other_job, tag="b", approval_binding_tag="d")
    other_approval = make_test_approval(other_job, "d" * 64)
    store.register_approval(other_binding, other_approval, now=100)
    before = _snapshot(root)
    dry2 = _migrate(
        root,
        actor="m1",
        job_id=job_id,
        reason="legacy migration",
        evidence_digest="e" * 64,
        dry_run=True,
        now=100,
    )
    assert dry2["status"] == "dry_run" and dry2["would_write"] is True
    assert _snapshot(root) == before
    rows = store.approvals_for_job(other_job)
    assert len(rows) == 1
    assert store.audit_events(other_job)


def test_migrate_eligible_existing_db_and_conflicts(tmp_path: Path) -> None:
    job, descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    store = SQLiteClaimStore(root)
    store.initialize()
    other_job = "tsk_ffffffffffffffff"
    store.register_approval(
        synthetic_binding(other_job, tag="b", approval_binding_tag="d"),
        make_test_approval(other_job, "d" * 64),
        now=100,
    )
    # Existing DB unrelated row: target has no approvals rows/tombstones -> eligible.
    dry = _migrate(
        root,
        actor="m1",
        job_id=job_id,
        reason="legacy migration",
        evidence_digest="e" * 64,
        dry_run=True,
        now=100,
    )
    assert dry["status"] == "dry_run" and dry["would_write"] is True
    migrated = _migrate(
        root,
        actor="m1",
        job_id=job_id,
        reason="legacy migration",
        evidence_digest="e" * 64,
        dry_run=False,
        now=100,
    )
    assert migrated["status"] == "migrated"
    assert migrated["source"] == "legacy_migration"
    assert migrated["revision"] == 1
    events = _events(root, job_id)
    assert [e["event_type"] for e in events] == ["approval_registered"]
    assert events[0]["actor"] == "m1"
    payload = json.loads(events[0]["payload_json"])
    assert payload["source"] == "legacy_migration"
    assert payload["registration_channel"] == "jobs_api_migrate_approval"
    assert payload["evidence_digest"] == "e" * 64
    assert _status(root, job_id)["effective_status"] == "ACTIVE"
    # Exact active idempotent.
    again = _migrate(
        root,
        actor="m1",
        job_id=job_id,
        reason="legacy migration",
        evidence_digest="e" * 64,
        dry_run=False,
        now=110,
    )
    assert again["status"] == "already_active"
    assert again["would_write"] is False
    assert len(_events(root, job_id)) == 1

    # Any other row/history is a migration conflict (no writes).
    conflict_job, conflict_desc, conflict_root = _world(tmp_path / "conflict")
    write_operator_file(
        conflict_root,
        [
            operator_entry(
                actor="m1",
                actions=["register_approval", "migrate_approval", "revoke_approval"],
            )
        ],
    )
    _register(conflict_root, conflict_job["job_id"])
    _write_task(conflict_root, conflict_job, conflict_desc, expiry="2098-01-01T00:00:00Z")
    before = _snapshot(conflict_root)
    with pytest.raises(service_guard.GuardAuthorizationError) as active_conflict:
        _migrate(
            conflict_root,
            actor="m1",
            job_id=conflict_job["job_id"],
            reason="legacy",
            evidence_digest="e" * 64,
            dry_run=True,
            now=100,
        )
    assert active_conflict.value.code == "migration_conflict"
    assert _snapshot(conflict_root) == before
    # Revoked/tombstone history is also a conflict.
    service_guard.revoke_approval(
        conflict_root,
        actor="m1",
        job_id=conflict_job["job_id"],
        reason="revoke",
        evidence_digest="c" * 64,
        now=100,
    )
    before = _snapshot(conflict_root)
    with pytest.raises(service_guard.GuardAuthorizationError) as revoked_conflict:
        _migrate(
            conflict_root,
            actor="m1",
            job_id=conflict_job["job_id"],
            reason="legacy",
            evidence_digest="e" * 64,
            dry_run=True,
            now=110,
        )
    assert revoked_conflict.value.code == "migration_conflict"
    assert _snapshot(conflict_root) == before
    # Legacy unregistered tombstone (no approvals rows) blocks migration.
    tomb_job, _tomb_desc, tomb_root = _world(
        tmp_path / "tomb", actions=["revoke_approval", "migrate_approval"]
    )
    service_guard.revoke_approval(
        tomb_root,
        actor="m1",
        job_id=tomb_job["job_id"],
        reason="legacy revoke",
        evidence_digest="c" * 64,
        now=100,
    )
    before = _snapshot(tomb_root)
    with pytest.raises(service_guard.GuardAuthorizationError) as tomb_conflict:
        _migrate(
            tomb_root,
            actor="m1",
            job_id=tomb_job["job_id"],
            reason="legacy",
            evidence_digest="e" * 64,
            dry_run=True,
            now=100,
        )
    assert tomb_conflict.value.code == "migration_conflict"
    assert _snapshot(tomb_root) == before


# ---------------------------------------------------------------------------
# approval_status read-only effective matrix
# ---------------------------------------------------------------------------
def test_approval_status_missing_active_expired_revoked_mismatch_unknown(
    tmp_path: Path,
) -> None:
    assert list(inspect.signature(service_guard.approval_status).parameters) == ["root", "job_id"]
    job, descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    db = root / "var" / "jobs" / "service_guard.sqlite3"
    before = _snapshot(root)
    missing = _status(root, job_id)
    assert missing["effective_status"] == "MISSING"
    assert missing["status"] == "MISSING"
    assert missing["raw_status"] == "NONE"
    assert missing["has_approval"] is False
    assert missing["schema_version"] is None
    assert missing["evaluated_at"].endswith("Z")
    assert set(missing["checks"]) >= {
        "job",
        "binding",
        "epoch",
        "expiry",
        "strategy_cas",
        "task_validation",
    }
    assert _snapshot(root) == before
    assert not db.exists()

    # ACTIVE, read-only (DB bytes/metadata unchanged by status).
    _register(root, job_id)
    before = _snapshot(root)
    active = _status(root, job_id)
    assert active["effective_status"] == "ACTIVE"
    assert active["status"] == "ACTIVE"
    assert active["raw_status"] == "APPROVED"
    assert active["has_approval"] is True
    assert active["schema_version"] == 2
    assert active["read_only"] is True
    assert "approved" not in active
    assert all(active["checks"][k]["ok"] for k in active["checks"])
    assert _snapshot(root) == before

    # EXPIRED: register with now=100 while approval expiry is in 2020.
    expired_job, expired_desc, expired_root = _world(tmp_path / "expired")
    write_persisted_task(expired_root, expired_job, expired_desc, expiry="2020-01-01T00:00:00Z")
    _register(expired_root, expired_job["job_id"], now=100)
    before = _snapshot(expired_root)
    expired = _status(expired_root, expired_job["job_id"])
    assert expired["effective_status"] == "EXPIRED"
    assert expired["raw_status"] == "APPROVED"
    assert expired["checks"]["expiry"]["ok"] is False
    assert "approval_expired" in expired["reason_codes"]
    assert _snapshot(expired_root) == before

    # REVOKED.
    service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job_id,
        reason="revoke",
        evidence_digest="c" * 64,
        now=120,
    )
    revoked = _status(root, job_id)
    assert revoked["effective_status"] == "REVOKED"
    assert revoked["raw_status"] == "REVOKED"
    assert revoked["active"] is None
    assert [row["status"] for row in revoked["approvals"]] == ["REVOKED"]
    assert revoked["has_approval"] is True

    # MISMATCH: JSON-only tamper of an otherwise active authority.
    mismatch_job, mismatch_desc, mismatch_root = _world(tmp_path / "mismatch")
    _register(mismatch_root, mismatch_job["job_id"])
    write_persisted_task(
        mismatch_root, mismatch_job, mismatch_desc, expiry="2099-01-01T00:00:00Z", approved=False
    )
    before = _snapshot(mismatch_root)
    mismatch = _status(mismatch_root, mismatch_job["job_id"])
    assert mismatch["effective_status"] == "MISMATCH"
    assert mismatch["raw_status"] == "APPROVED"
    assert mismatch["checks"]["task_validation"]["ok"] is False
    assert _snapshot(mismatch_root) == before

    # MISMATCH: strategy CAS missing.
    cas_job, cas_desc, cas_root = _world(tmp_path / "cas")
    _register(cas_root, cas_job["job_id"])
    (cas_root / cas_desc["artifact_ref"]).unlink()
    cas_status = _status(cas_root, cas_job["job_id"])
    assert cas_status["effective_status"] == "MISMATCH"
    assert cas_status["checks"]["strategy_cas"]["ok"] is False

    # UNKNOWN: clock anomaly (row issued in the future vs evaluated time).
    clock_job, _clock_desc, clock_root = _world(tmp_path / "clock")
    future = int(time.time()) + 10000
    _register(clock_root, clock_job["job_id"], now=future)
    before = _snapshot(clock_root)
    unknown = _status(clock_root, clock_job["job_id"])
    assert unknown["effective_status"] == "UNKNOWN"
    assert unknown["checks"]["clock"]["ok"] is False
    assert "clock_anomaly" in unknown["reason_codes"]
    assert _snapshot(clock_root) == before

    # SUPERSEDED-only history (no active row) is read-only effective SUPERSEDED.
    sup_job, _sup_desc, sup_root = _world(tmp_path / "superseded")
    _register(sup_root, sup_job["job_id"])
    db_path = sup_root / "var" / "jobs" / "service_guard.sqlite3"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE approvals SET status='SUPERSEDED' WHERE job_id=?",
            (sup_job["job_id"],),
        )
        conn.commit()
    finally:
        conn.close()
    sup = _status(sup_root, sup_job["job_id"])
    assert sup["effective_status"] == "SUPERSEDED"
    assert sup["raw_status"] == "SUPERSEDED"
    assert sup["active"] is None

    # Corrupt/unavailable store fails closed and leaves the corrupt file unchanged.
    corrupt_root = tmp_path / "corrupt"
    validate_dir = corrupt_root / "var" / "tasks"
    validate_dir.mkdir(parents=True, exist_ok=True)
    jobs_dir = corrupt_root / "var" / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    corrupt_db = jobs_dir / "service_guard.sqlite3"
    corrupt_db.write_bytes(b"not-a-sqlite-database")
    before_bytes = corrupt_db.read_bytes()
    with pytest.raises(service_guard.ServiceGuardError) as corrupt:
        _status(corrupt_root, job_id)
    assert corrupt.value.code == "store_corrupt"
    assert corrupt_db.read_bytes() == before_bytes


def test_no_schema_bump_no_legacy_bootstrap_and_action_set() -> None:
    from pipeline.jobs.service_guard_store import SCHEMA_VERSION

    assert SCHEMA_VERSION == 2
    assert service_guard._ALLOWED_OPERATOR_ACTIONS == {
        "manual_reconcile",
        "revoke_approval",
        "register_approval",
        "migrate_approval",
        "supersede_approval",
    }
    assert "register_approval" in service_guard._ALLOWED_OPERATOR_ACTIONS
    assert "migrate_approval" in service_guard._ALLOWED_OPERATOR_ACTIONS


# ---------------------------------------------------------------------------
# D4 public API now handling, SC-09/SC-10, historical rows, invalid raw status
# ---------------------------------------------------------------------------
def test_public_t1_apis_have_no_caller_now_and_work_with_host_clock(tmp_path: Path) -> None:
    for fn in (
        service_guard.register_approval,
        service_guard.migrate_approval,
        service_guard.approval_status,
    ):
        params = inspect.signature(fn).parameters
        assert "now" not in params, fn.__name__
    job, _descriptor, root = _world(tmp_path / "public")
    job_id = job["job_id"]
    with pytest.raises(TypeError):
        service_guard.register_approval(
            root,
            actor="m1",
            job_id=job_id,
            reason="x",
            evidence_digest=EVIDENCE,
            now=100,
        )
    result = service_guard.register_approval(
        root, actor="m1", job_id=job_id, reason=REASON, evidence_digest=EVIDENCE
    )
    assert result["status"] == "registered"
    assert _status(root, job_id)["effective_status"] == "ACTIVE"
    with pytest.raises(TypeError):
        service_guard.migrate_approval(
            root,
            actor="m1",
            job_id=job_id,
            reason="x",
            evidence_digest=EVIDENCE,
            dry_run=True,
            now=100,
        )
    again = service_guard.migrate_approval(
        root, actor="m1", job_id=job_id, reason="legacy", evidence_digest="e" * 64, dry_run=True
    )
    assert again["status"] == "dry_run" and again["would_write"] is False
    # Fresh world: public migrate without caller now is strictly read-only on dry-run.
    mig_job, _d, mig_root = _world(tmp_path / "public-mig")
    before = _snapshot(mig_root)
    dry = service_guard.migrate_approval(
        mig_root,
        actor="m1",
        job_id=mig_job["job_id"],
        reason="legacy",
        evidence_digest="e" * 64,
        dry_run=True,
    )
    assert dry["status"] == "dry_run" and dry["would_write"] is True
    assert _snapshot(mig_root) == before
    written = service_guard.migrate_approval(
        mig_root,
        actor="m1",
        job_id=mig_job["job_id"],
        reason="legacy",
        evidence_digest="e" * 64,
        dry_run=False,
    )
    assert written["status"] == "migrated"
    assert _status(mig_root, mig_job["job_id"])["effective_status"] == "ACTIVE"


def _install_block_audit_trigger(root: Path) -> None:
    path = root / "var" / "jobs" / "service_guard.sqlite3"
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            "CREATE TRIGGER t1_test_block_audit BEFORE INSERT ON audit_events "
            "WHEN NEW.event_type = 'approval_registered' "
            "BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END"
        )
        conn.commit()
    finally:
        conn.close()


def _drop_block_audit_trigger(root: Path) -> None:
    path = root / "var" / "jobs" / "service_guard.sqlite3"
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("DROP TRIGGER IF EXISTS t1_test_block_audit")
        conn.commit()
    finally:
        conn.close()


def test_sc09_mid_failure_rollback_registration_and_migration(tmp_path: Path) -> None:
    # Registration: approval insert happens before approval_registered audit; the
    # audit trigger fails mid-transaction and rolls back the inserted row.
    job, _descriptor, root = _world(tmp_path / "reg-rollback")
    job_id = job["job_id"]
    store = SQLiteClaimStore(root)
    store.initialize()
    _install_block_audit_trigger(root)
    with pytest.raises(service_guard.ServiceGuardError):
        _register(root, job_id)
    assert store.approvals_for_job(job_id) == []
    assert store.audit_events(job_id) == []
    assert store.get(job_id) is None
    assert read_store_snapshot_readonly(root, job_id)["approvals"] == []
    _drop_block_audit_trigger(root)
    registered = _register(root, job_id)
    assert registered["status"] == "registered" and registered["revision"] == 1
    assert len(store.approvals_for_job(job_id)) == 1
    assert [e["event_type"] for e in store.audit_events(job_id)] == ["approval_registered"]

    # Migration: same trigger injection rolls back the migrated approval row.
    mig_job, _mig_desc, mig_root = _world(tmp_path / "mig-rollback")
    mig_id = mig_job["job_id"]
    mig_store = SQLiteClaimStore(mig_root)
    mig_store.initialize()
    _install_block_audit_trigger(mig_root)
    with pytest.raises(service_guard.ServiceGuardError):
        _migrate(mig_root, mig_id, dry_run=False)
    assert mig_store.approvals_for_job(mig_id) == []
    assert mig_store.audit_events(mig_id) == []
    assert mig_store.get(mig_id) is None
    _drop_block_audit_trigger(mig_root)
    migrated = _migrate(mig_root, mig_id, dry_run=False)
    assert migrated["status"] == "migrated"
    assert len(mig_store.approvals_for_job(mig_id)) == 1
    assert [e["event_type"] for e in mig_store.audit_events(mig_id)] == [
        "approval_registered"
    ]


def test_sc10_fresh_process_restart_stability_and_no_auto_migration(tmp_path: Path) -> None:
    script = (
        "import json, sys\n"
        "from pipeline.jobs import service_guard\n"
        "print(json.dumps(service_guard.approval_status(sys.argv[1], sys.argv[2])))\n"
    )
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    before = _snapshot(root)
    proc = subprocess.run(
        [sys.executable, "-c", script, str(root), job_id],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["effective_status"] == "MISSING"
    # Fresh-process status read never auto-migrates or creates the guard DB.
    assert _snapshot(root) == before
    assert not (root / "var" / "jobs" / "service_guard.sqlite3").exists()
    migrated = _cli(
        "migrate-approval",
        {
            "root": str(root),
            "job_id": job_id,
            "actor": "m1",
            "reason": "legacy",
            "evidence_digest": "e" * 64,
            "dry_run": False,
        },
    )
    assert migrated.returncode == 0, migrated.stdout + migrated.stderr
    assert json.loads(migrated.stdout)["status"] == "migrated"
    proc2 = subprocess.run(
        [sys.executable, "-c", script, str(root), job_id],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stderr
    assert json.loads(proc2.stdout)["effective_status"] == "ACTIVE"
    # Fresh process idempotent rerun does not create a new revision/audit.
    rerun = _cli(
        "migrate-approval",
        {
            "root": str(root),
            "job_id": job_id,
            "actor": "m1",
            "reason": "legacy",
            "evidence_digest": "e" * 64,
            "dry_run": False,
        },
    )
    assert rerun.returncode == 0, rerun.stdout + rerun.stderr
    assert json.loads(rerun.stdout)["status"] == "already_active"
    events = _events(root, job_id)
    assert [e["event_type"] for e in events] == ["approval_registered"]
    assert len(SQLiteClaimStore(root).approvals_for_job(job_id)) == 1


def test_historical_pre_t1_audit_is_labelled_not_backfilled_and_revocable(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path / "historical")
    job_id = job["job_id"]
    task = json.loads((root / "var" / "tasks" / (job_id + ".json")).read_text(encoding="utf-8"))
    approval = task["approval"]
    digest = task["review_binding_digest"]
    binding = service_guard.build_execution_binding(
        task["repair_job"], task["strategy_artifact"], approval, digest, revocation_epoch=0
    )
    store = SQLiteClaimStore(root)
    # Simulate a pre-T1 Option B row: old six-field payload and actor=NULL.
    store.register_approval(binding, approval, now=100)
    events_before = store.audit_events(job_id)
    assert [e["event_type"] for e in events_before] == ["approval_registered"]
    old_event = events_before[0]
    assert old_event["actor"] is None
    old_payload = json.loads(old_event["payload_json"])
    assert set(old_payload) == {
        "approval_record_sha256",
        "approval_binding_sha256",
        "binding_sha256",
        "approval_version",
        "revision",
        "expires_at",
    }
    assert "source" not in old_payload
    # Historical row remains valid authority and is readable by effective status.
    status = _status(root, job_id)
    assert status["effective_status"] == "ACTIVE"
    assert status["raw_status"] == "APPROVED"
    # Exact-active T1 re-registration is idempotent and does not backfill the old row.
    again = _register(root, job_id, now=110)
    assert again["status"] == "already_active"
    events_after = store.audit_events(job_id)
    assert events_after == events_before
    assert json.loads(events_after[0]["payload_json"]) == old_payload
    assert events_after[0]["actor"] is None
    # Historical row remains formally revocable; revocation audit is appended,
    # old approval_registered payload is never rewritten.
    service_guard.revoke_approval(
        root,
        actor="m1",
        job_id=job_id,
        reason="historical row revoke",
        evidence_digest="c" * 64,
        now=120,
    )
    events_revoked = store.audit_events(job_id)
    assert [e["event_type"] for e in events_revoked] == [
        "approval_registered",
        "approval_revoked",
    ]
    assert json.loads(events_revoked[0]["payload_json"]) == old_payload
    assert events_revoked[0]["actor"] is None
    assert _status(root, job_id)["effective_status"] == "REVOKED"
    # Re-presenting/persisting the historical DTO cannot resurrect it.
    with pytest.raises(service_guard.GuardAuthorizationError) as revived:
        _register(root, job_id, now=130)
    assert revived.value.code == "approval_revoked"


def test_invalid_raw_sqlite_status_fails_closed_without_writes(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path / "raw-status")
    jobs_dir = root / "var" / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    db_path = jobs_dir / "service_guard.sqlite3"
    job_id = job["job_id"]
    approval_json = json.dumps(
        {"approved": True, "binding_digest": "c" * 64, "job_id": job_id},
        sort_keys=True,
        separators=(",", ":"),
    )
    record_sha = hashlib.sha256(approval_json.encode("utf-8")).hexdigest()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE schema_migrations ("
            "version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"
        )
        conn.execute("INSERT INTO schema_migrations(version, applied_at) VALUES (2, 100)")
        conn.execute(
            "CREATE TABLE approvals ("
            "job_id TEXT NOT NULL, approval_binding_sha256 TEXT NOT NULL, "
            "approval_record_sha256 TEXT NOT NULL, binding_sha256 TEXT NOT NULL, "
            "approval_json TEXT NOT NULL, approval_version TEXT NOT NULL, "
            "revision INTEGER NOT NULL, status TEXT NOT NULL, issued_at INTEGER NOT NULL, "
            "expires_at INTEGER, updated_at INTEGER NOT NULL, revoked_at INTEGER, "
            "revocation_epoch INTEGER NOT NULL DEFAULT 0)"
        )
        conn.execute(
            "INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                job_id,
                "c" * 64,
                record_sha,
                "b" * 64,
                approval_json,
                "c" * 64,
                1,
                "BOGUS",
                100,
                4070908800,
                100,
                None,
                0,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    before = db_path.read_bytes()
    with pytest.raises(service_guard.ServiceGuardError) as corrupt:
        _status(root, job_id)
    assert corrupt.value.code == "store_corrupt"
    assert db_path.read_bytes() == before
    with pytest.raises(service_guard.ServiceGuardError) as corrupt_migrate:
        _migrate(root, job_id, dry_run=True)
    assert corrupt_migrate.value.code == "store_corrupt"
    assert db_path.read_bytes() == before


def test_register_supersede_requires_register_action_as_well(tmp_path: Path) -> None:
    job, descriptor, root = _world(tmp_path, actions=["register_approval"])
    job_id = job["job_id"]
    _register(root, job_id)
    _write_task(root, job, descriptor, expiry="2098-01-01T00:00:00Z")
    store = SQLiteClaimStore(root)
    events_before = store.audit_events(job_id)
    # Only supersede_approval is present: register_approval itself is missing.
    write_operator_file(root, [operator_entry(actor="m1", actions=["supersede_approval"])])
    with pytest.raises(service_guard.GuardAuthorizationError) as denied:
        _register(root, job_id, now=110)
    assert denied.value.code == "operator_unauthorized"
    assert "operator_not_authorized" in denied.value.reason_codes
    assert [row["status"] for row in store.approvals_for_job(job_id)] == ["APPROVED"]
    assert store.audit_events(job_id) == events_before
