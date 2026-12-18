"""Tests for R1 atomic authorization prototype (standalone, not yet integrated)."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from app.atomic_authorization import (
    AuthorizationError,
    authorize_execution,
    load_authorization,
    revoke_approval,
)

BINDING = "a" * 64
STRATEGY = "b" * 64
FINGERPRINT = "c" * 64


def _write_task(store: Path, task_id: str = "tsk_test1", **extra: object) -> Path:
    task = {
        "id": task_id,
        "approval": {
            "approved": True,
            "binding_digest": BINDING,
            "strategy_sha256": STRATEGY,
            "job_request_fingerprint": FINGERPRINT,
        },
        "review_binding_digest": BINDING,
    }
    task.update(extra)
    path = store / f"{task_id}.json"
    path.write_text(json.dumps(task), encoding="utf-8")
    return path


def _auth(store: Path, **overrides: object) -> dict:
    kwargs = {
        "approval_binding_digest": BINDING,
        "strategy_sha256": STRATEGY,
        "request_fingerprint": FINGERPRINT,
        "execution_id": "exec-1",
    }
    kwargs.update(overrides)
    return authorize_execution(store, "tsk_test1", **kwargs)


def test_authorize_consumes_single_use_permit_atomically(tmp_path: Path) -> None:
    _write_task(tmp_path)
    out = _auth(tmp_path)
    assert out["state"] == "execution_authorized"
    assert out["single_use"] is True
    permit = out["permit"]
    assert permit["state"] == "consumed_execution_authorized"
    assert permit["permit_id"].startswith("permit_")
    assert permit["task_id"] == "tsk_test1"
    assert permit["consumed_by"] == "exec-1"
    assert permit["approval_binding_digest"] == BINDING
    assert permit["strategy_sha256"] == STRATEGY
    assert permit["request_fingerprint"] == FINGERPRINT
    assert permit["revocation_epoch"] == 0
    assert permit["issued_at"] <= permit["not_after"]
    state = load_authorization(tmp_path, "tsk_test1")
    assert state["execution_authorization"]["permit_id"] == permit["permit_id"]
    assert state["execution_authorization"]["state"] == "consumed_execution_authorized"


def test_replay_or_second_authorization_is_rejected(tmp_path: Path) -> None:
    _write_task(tmp_path)
    _auth(tmp_path)
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-2")
    assert exc.value.code == "permit_consumed"


def test_crash_recovery_does_not_reauth_or_default_approved(tmp_path: Path) -> None:
    _write_task(
        tmp_path,
        execution_authorization={
            "permit_id": "permit_prior",
            "state": "consumed_execution_authorized",
            "consumed_at": "2026-12-19T00:00:00Z",
        },
    )
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path)
    assert exc.value.code == "permit_consumed"
    out = revoke_approval(tmp_path, "tsk_test1", reason="test")
    assert out["state"] == "started_quarantined"
    assert out["quarantined"] is True
    state = load_authorization(tmp_path, "tsk_test1")
    assert state["quarantine"]["status"] == "quarantined"
    assert state["quarantine"]["forbid_verified"] is True


def test_revoke_before_authorize_fails_closed(tmp_path: Path) -> None:
    _write_task(tmp_path)
    out = revoke_approval(tmp_path, "tsk_test1", reason="user revoked")
    assert out["state"] == "revoked"
    assert out["quarantined"] is False
    assert out["revocation_epoch"] == 1
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path)
    assert exc.value.code in {"approval_required", "revoked"}


def test_revoke_after_start_quarantines_and_forbids_new_execution(tmp_path: Path) -> None:
    _write_task(tmp_path)
    permit = _auth(tmp_path)["permit"]
    out = revoke_approval(tmp_path, "tsk_test1", reason="late revoke")
    assert out["state"] == "started_quarantined"
    assert out["quarantined"] is True
    assert out["forbid_new_execution"] is True
    state = load_authorization(tmp_path, "tsk_test1")
    assert state["quarantine"]["status"] == "quarantined"
    assert state["quarantine"]["forbid_verified"] is True
    assert state["quarantine"]["forbid_release"] is True
    assert state["quarantine"]["permit_id"] == permit["permit_id"]
    assert state["execution_authorization"]["state"] == "revoked_after_start"
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-late")
    assert exc.value.code in {"approval_required", "revoked"}


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"approval_binding_digest": "d" * 64}, "approval_mismatch"),
        ({"strategy_sha256": "d" * 64}, "strategy_mismatch"),
        ({"request_fingerprint": "d" * 64}, "fingerprint_mismatch"),
        ({"execution_id": "bad id"}, "invalid_field"),
        ({"permit_ttl_seconds": 0}, "invalid_field"),
    ],
)
def test_binding_and_input_mismatches_fail_closed(
    tmp_path: Path, overrides: dict, code: str
) -> None:
    _write_task(tmp_path)
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, **overrides)
    assert exc.value.code == code


def test_missing_or_mismatched_task_approval_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path)
    assert exc.value.code == "task_unavailable"
    _write_task(tmp_path, approval={"approved": False})
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path)
    assert exc.value.code == "approval_required"
    _write_task(tmp_path, review_binding_digest="d" * 64)
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path)
    assert exc.value.code == "approval_mismatch"


def test_concurrent_authorize_has_at_most_one_winner(tmp_path: Path) -> None:
    _write_task(tmp_path)

    def run(index: int) -> str:
        try:
            _auth(tmp_path, execution_id=f"exec-{index}")
            return "ok"
        except AuthorizationError as exc:
            assert exc.code in {"permit_consumed", "lock_unavailable"}
            return exc.code

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(run, range(8)))
    assert results.count("ok") == 1
    state = load_authorization(tmp_path, "tsk_test1")
    assert state["execution_authorization"]["state"] == "consumed_execution_authorized"
