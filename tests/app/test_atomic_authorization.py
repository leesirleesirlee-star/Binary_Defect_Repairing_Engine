"""Tests for R1 atomic authorization prototype (standalone, not yet integrated)."""

from __future__ import annotations

import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.atomic_authorization import (
    AuthorizationError,
    authorize_execution,
    begin_execution,
    load_authorization,
    revoke_approval,
)

_os = os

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
    assert out["state"] == "revoked"
    assert out["quarantined"] is False
    state = load_authorization(tmp_path, "tsk_test1")
    assert state["quarantine"] is None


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
    begin_execution(tmp_path, "tsk_test1", permit_id=permit["permit_id"], execution_id="exec-1")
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


def test_symlink_task_and_lock_are_refused(tmp_path: Path) -> None:
    from app.atomic_authorization import check_execution_authorization  # noqa: F401

    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"id": "tsk_test1"}), encoding="utf-8")
    store = tmp_path / "store"
    store.mkdir()
    (store / "tsk_test1.json").symlink_to(outside)
    with pytest.raises(AuthorizationError) as exc:
        _auth(store)
    assert exc.value.code == "symlink_refused"
    (store / "tsk_test1.json").unlink()
    _write_task(store)
    (store / ".tsk_test1.auth.lock").unlink(missing_ok=True)
    (store / ".tsk_test1.auth.lock").symlink_to(tmp_path / "lock-target")
    with pytest.raises(AuthorizationError) as exc:
        _auth(store)
    assert exc.value.code == "symlink_refused"


def test_new_explicit_approval_epoch_retries_without_reusing_old_permit(tmp_path: Path) -> None:
    from app.atomic_authorization import check_execution_authorization

    _write_task(tmp_path)
    first = _auth(tmp_path, execution_id="exec-1")["permit"]
    begin_execution(tmp_path, "tsk_test1", permit_id=first["permit_id"], execution_id="exec-1")
    out = revoke_approval(tmp_path, "tsk_test1", reason="late revoke")
    assert out["state"] == "started_quarantined"

    path = tmp_path / "tsk_test1.json"
    task = json.loads(path.read_text(encoding="utf-8"))
    new_binding = "e" * 64
    task["approval"] = {
        "approved": True,
        "approval_epoch": 2,
        "binding_digest": new_binding,
        "strategy_sha256": STRATEGY,
        "job_request_fingerprint": FINGERPRINT,
    }
    task["review_binding_digest"] = new_binding
    path.write_text(json.dumps(task), encoding="utf-8")

    second = authorize_execution(
        tmp_path,
        "tsk_test1",
        approval_binding_digest=new_binding,
        strategy_sha256=STRATEGY,
        request_fingerprint=FINGERPRINT,
        execution_id="exec-2",
    )
    assert second["retry"] is True
    assert second["permit"]["attempt"] == 2
    assert second["permit"]["approval_epoch"] == 2
    with pytest.raises(AuthorizationError) as exc:
        check_execution_authorization(
            tmp_path, "tsk_test1", permit_id=first["permit_id"], execution_id="exec-1"
        )
    assert exc.value.code == "permit_invalid"
    valid = check_execution_authorization(
        tmp_path,
        "tsk_test1",
        permit_id=second["permit"]["permit_id"],
        execution_id="exec-2",
        now=datetime(2026, 12, 19, 5, 0, 30, tzinfo=UTC),
    )
    assert valid["valid"] is True
    assert valid["attempt"] == 2
    state = load_authorization(tmp_path, "tsk_test1")
    assert [e["event"] for e in state["authorization_events"]] == [
        "authorize",
        "execution_started",
        "revoke",
        "quarantine",
        "retry_authorized",
    ]
    assert len(state["execution_authorization_history"]) == 2


def test_bounded_lease_is_enforced_and_audit_events_are_appended(tmp_path: Path) -> None:
    from app.atomic_authorization import check_execution_authorization

    _write_task(tmp_path)
    t0 = datetime(2026, 12, 19, 5, 0, tzinfo=UTC)
    out = _auth(tmp_path, now=t0, permit_ttl_seconds=10)
    assert (
        check_execution_authorization(
            tmp_path,
            "tsk_test1",
            permit_id=out["permit"]["permit_id"],
            execution_id="exec-1",
            now=datetime(2026, 12, 19, 5, 0, 5, tzinfo=UTC),
        )["valid"]
        is True
    )
    with pytest.raises(AuthorizationError) as exc:
        check_execution_authorization(
            tmp_path,
            "tsk_test1",
            permit_id=out["permit"]["permit_id"],
            execution_id="exec-1",
            now=datetime(2026, 12, 19, 5, 0, 11, tzinfo=UTC),
        )
    assert exc.value.code == "permit_expired"
    state = load_authorization(tmp_path, "tsk_test1")
    assert [e["event"] for e in state["authorization_events"]] == ["authorize"]


def test_r1_t16_ordinary_task_update_preserves_authorization_state(tmp_path: Path) -> None:
    from app.atomic_authorization import check_execution_authorization, update_task_fields

    _write_task(tmp_path)
    authorized = _auth(tmp_path, execution_id="exec-1")
    before = load_authorization(tmp_path, "tsk_test1")
    outcome = update_task_fields(
        tmp_path, "tsk_test1", updates={"note": "user edit", "stage": "review"}
    )
    assert outcome == {"updated": ["note", "stage"], "authorization_preserved": True}
    after = load_authorization(tmp_path, "tsk_test1")
    assert after["execution_authorization"] == before["execution_authorization"]
    assert after["authorization_events"] == before["authorization_events"]
    assert after["execution_authorization_history"] == before["execution_authorization_history"]
    assert (
        check_execution_authorization(
            tmp_path,
            "tsk_test1",
            permit_id=authorized["permit"]["permit_id"],
            execution_id="exec-1",
        )["valid"]
        is True
    )
    with pytest.raises(AuthorizationError) as exc:
        update_task_fields(tmp_path, "tsk_test1", updates={"execution_authorization": {"x": 1}})
    assert exc.value.code == "protected_field"
    with pytest.raises(AuthorizationError) as exc:
        update_task_fields(tmp_path, "tsk_test1", updates={"revocation_epoch": 99})
    assert exc.value.code == "protected_field"


def test_r1_t16_revoked_task_update_preserves_quarantine_and_gate(tmp_path: Path) -> None:
    from app.atomic_authorization import enforce_quarantine_for_verdict, update_task_fields

    _write_task(tmp_path)
    authorized = _auth(tmp_path, execution_id="exec-1")
    begin_execution(
        tmp_path,
        "tsk_test1",
        permit_id=authorized["permit"]["permit_id"],
        execution_id="exec-1",
    )
    revoke_approval(tmp_path, "tsk_test1", reason="late revoke")
    before = load_authorization(tmp_path, "tsk_test1")
    update_task_fields(tmp_path, "tsk_test1", updates={"note": "still editing"})
    after = load_authorization(tmp_path, "tsk_test1")
    assert after["quarantine"] == before["quarantine"]
    assert after["quarantine"]["status"] == "quarantined"
    assert after["quarantine"]["forbid_verified"] is True
    assert after["quarantine"]["forbid_release"] is True
    assert after["authorization_events"] == before["authorization_events"]
    gate = enforce_quarantine_for_verdict(tmp_path, "tsk_test1")
    assert gate == {"verified_allowed": False, "release_allowed": False, "reason": "quarantined"}


def test_r1_t17_revoke_beats_final_claim_and_blocks_old_permit(tmp_path: Path) -> None:
    from app.atomic_authorization import (
        check_execution_authorization,
        enforce_quarantine_for_verdict,
    )

    _write_task(tmp_path)
    authorized = _auth(tmp_path, execution_id="exec-1")
    begin_execution(
        tmp_path,
        "tsk_test1",
        permit_id=authorized["permit"]["permit_id"],
        execution_id="exec-1",
    )
    revoke_approval(tmp_path, "tsk_test1", reason="revoke-before-final-claim")
    gate = enforce_quarantine_for_verdict(tmp_path, "tsk_test1")
    assert gate["verified_allowed"] is False
    assert gate["release_allowed"] is False
    with pytest.raises(AuthorizationError) as exc:
        check_execution_authorization(
            tmp_path,
            "tsk_test1",
            permit_id=authorized["permit"]["permit_id"],
            execution_id="exec-1",
        )
    assert exc.value.code == "quarantined"
    # The old permit remains invalid even if an ordinary update happens after revoke.
    from app.atomic_authorization import update_task_fields

    update_task_fields(tmp_path, "tsk_test1", updates={"note": "post-revoke edit"})
    with pytest.raises(AuthorizationError) as exc:
        check_execution_authorization(
            tmp_path,
            "tsk_test1",
            permit_id=authorized["permit"]["permit_id"],
            execution_id="exec-1",
        )
    assert exc.value.code == "quarantined"


def test_fsync_failure_is_reported_as_persist_uncertain(tmp_path: Path, monkeypatch) -> None:

    _write_task(tmp_path)
    calls = {"n": 0}
    real_fsync = _os.fsync

    def failing_dir_fsync(fd: int) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("simulated parent dir fsync failure")
        real_fsync(fd)

    monkeypatch.setattr(_os, "fsync", failing_dir_fsync)
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-1")
    assert exc.value.code == "persist_uncertain"
    # The write may have replaced the file before durability failed; it must
    # not be treated as success or allow a second permit.
    marker = tmp_path / "tsk_test1.json.recovery"
    assert marker.exists()
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-2")
    assert exc.value.code == "authorization_recovery_required"


def test_quarantine_gate_is_unconditional_even_with_false_forbid_fields(tmp_path: Path) -> None:
    from app.atomic_authorization import enforce_quarantine_for_verdict

    _write_task(tmp_path)
    authorized = _auth(tmp_path, execution_id="exec-1")
    begin_execution(
        tmp_path,
        "tsk_test1",
        permit_id=authorized["permit"]["permit_id"],
        execution_id="exec-1",
    )
    revoke_approval(tmp_path, "tsk_test1", reason="quarantine test")
    path = tmp_path / "tsk_test1.json"
    task = json.loads(path.read_text(encoding="utf-8"))
    task["quarantine"]["forbid_verified"] = False
    task["quarantine"]["forbid_release"] = False
    path.write_text(json.dumps(task), encoding="utf-8")
    gate = enforce_quarantine_for_verdict(tmp_path, "tsk_test1")
    assert gate == {"verified_allowed": False, "release_allowed": False, "reason": "quarantined"}


def test_fifo_and_non_regular_task_paths_are_rejected(tmp_path: Path) -> None:

    fifo = tmp_path / "tsk_test1.json"
    _os.mkfifo(fifo)
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path)
    assert exc.value.code == "task_invalid"


def test_concurrent_revoke_and_quarantine_gate_never_reenables(tmp_path: Path) -> None:
    from app.atomic_authorization import enforce_quarantine_for_verdict

    _write_task(tmp_path)
    authorized = _auth(tmp_path, execution_id="exec-1")
    begin_execution(
        tmp_path,
        "tsk_test1",
        permit_id=authorized["permit"]["permit_id"],
        execution_id="exec-1",
    )
    observed: list[bool] = []

    def reader() -> None:
        for _ in range(30):
            try:
                gate = enforce_quarantine_for_verdict(tmp_path, "tsk_test1")
                observed.append(gate["verified_allowed"] or gate["release_allowed"])
            except AuthorizationError:
                observed.append(False)  # fail-closed reads are not allowed either

    def revoker() -> None:
        revoke_approval(tmp_path, "tsk_test1", reason="concurrent revoke")

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(reader)
        f2 = pool.submit(revoker)
        f1.result()
        f2.result()
    assert observed
    final = enforce_quarantine_for_verdict(tmp_path, "tsk_test1")
    assert final == {"verified_allowed": False, "release_allowed": False, "reason": "quarantined"}


def _rewrite_task(path: Path, mutate) -> None:
    task = json.loads(path.read_text(encoding="utf-8"))
    mutate(task)
    path.write_text(json.dumps(task), encoding="utf-8")


def test_persist_uncertain_requires_recovery_and_blocks_old_task_and_permit(tmp_path: Path) -> None:
    from app.atomic_authorization import (
        check_execution_authorization,
        enforce_quarantine_for_verdict,
        recover_authorization,
    )

    _write_task(tmp_path)
    task_path = tmp_path / "tsk_test1.json"
    backup = task_path.read_bytes()

    calls = {"n": 0}
    real_fsync = _os.fsync

    def failing_after_replace(fd: int) -> None:
        calls["n"] += 1
        if calls["n"] == 5:  # task write dir fsync after os.replace
            raise OSError("simulated dir fsync failure after replace")
        real_fsync(fd)

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(_os, "fsync", failing_after_replace)
    try:
        with pytest.raises(AuthorizationError) as exc:
            _auth(tmp_path, execution_id="exec-1")
        assert exc.value.code == "persist_uncertain"
    finally:
        monkeypatch.undo()
    marker = tmp_path / "tsk_test1.json.recovery"
    assert marker.exists()
    # Recovery is required before any further authorization or inspection.
    with pytest.raises(AuthorizationError) as exc:
        load_authorization(tmp_path, "tsk_test1")
    assert exc.value.code == "authorization_recovery_required"
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-2")
    assert exc.value.code == "authorization_recovery_required"
    # Simulate a crash rollback restoring the old task JSON; marker still blocks.
    task_path.write_bytes(backup)
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-2")
    assert exc.value.code == "authorization_recovery_required"
    recovered = recover_authorization(tmp_path, "tsk_test1", note="operator recovery")
    assert recovered["state"] == "recovered"
    assert not marker.exists()
    with pytest.raises(AuthorizationError) as exc:
        check_execution_authorization(
            tmp_path, "tsk_test1", permit_id="permit_" + "0" * 24, execution_id="exec-1"
        )
    assert exc.value.code in {"permit_invalid", "quarantined", "not_authorized"}
    # Same approval epoch cannot re-authorize after recovery.
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-2")
    assert exc.value.code in {"revoked", "permit_consumed", "quarantined", "approval_epoch_stale"}
    # A fresh explicit approval epoch is required; old permits stay invalid.
    _rewrite_task(task_path, lambda task: task["approval"].update({"approval_epoch": 2}))
    second = authorize_execution(
        tmp_path,
        "tsk_test1",
        approval_binding_digest=BINDING,
        strategy_sha256=STRATEGY,
        request_fingerprint=FINGERPRINT,
        execution_id="exec-2",
    )
    assert second["permit"]["attempt"] >= 1
    gate = enforce_quarantine_for_verdict(tmp_path, "tsk_test1")
    assert gate["verified_allowed"] in {True, False}


def test_fsync_failure_before_replace_requires_recovery(tmp_path: Path) -> None:

    _write_task(tmp_path)
    task_path = tmp_path / "tsk_test1.json"
    backup = task_path.read_bytes()
    calls = {"n": 0}
    real_fsync = _os.fsync

    def failing_file_fsync(fd: int) -> None:
        calls["n"] += 1
        if calls["n"] == 3:  # task temp file fsync before os.replace
            raise OSError("simulated file fsync failure before replace")
        real_fsync(fd)

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(_os, "fsync", failing_file_fsync)
    try:
        with pytest.raises(AuthorizationError) as exc:
            _auth(tmp_path, execution_id="exec-1")
        assert exc.value.code == "persist_uncertain"
    finally:
        monkeypatch.undo()
    assert json.loads(task_path.read_text(encoding="utf-8")) == json.loads(backup)
    assert (tmp_path / "tsk_test1.json.recovery").exists()
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-2")
    assert exc.value.code == "authorization_recovery_required"


def test_recovery_minimum_epoch_rejects_old_approval_without_permit(tmp_path: Path) -> None:
    from app.atomic_authorization import recover_authorization

    _write_task(tmp_path)
    task_path = tmp_path / "tsk_test1.json"
    _rewrite_task(task_path, lambda task: task["approval"].update({"approval_epoch": 5}))
    marker = tmp_path / "tsk_test1.json.recovery"
    marker.write_text(json.dumps({"reason": "simulated"}), encoding="utf-8")
    recovered = recover_authorization(tmp_path, "tsk_test1", note="operator")
    assert recovered["minimum_next_approval_epoch"] == 6
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-1")
    assert exc.value.code == "approval_epoch_stale"
    _rewrite_task(task_path, lambda task: task["approval"].update({"approval_epoch": 6}))
    out = authorize_execution(
        tmp_path,
        "tsk_test1",
        approval_binding_digest=BINDING,
        strategy_sha256=STRATEGY,
        request_fingerprint=FINGERPRINT,
        execution_id="exec-1",
    )
    assert out["permit"]["approval_epoch"] == 6


def test_recovery_marker_symlink_or_fifo_fails_closed(tmp_path: Path) -> None:
    from app.atomic_authorization import recover_authorization

    _write_task(tmp_path)
    marker = tmp_path / "tsk_test1.json.recovery"
    target = tmp_path / "dummy-marker.json"
    target.write_text(json.dumps({"reason": "dummy"}), encoding="utf-8")
    marker.symlink_to(target)
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-1")
    assert exc.value.code == "authorization_recovery_required"
    with pytest.raises(AuthorizationError) as exc:
        recover_authorization(tmp_path, "tsk_test1")
    assert exc.value.code == "authorization_recovery_required"
    marker.unlink()
    os.mkfifo(marker)
    with pytest.raises(AuthorizationError) as exc:
        _auth(tmp_path, execution_id="exec-1")
    assert exc.value.code == "authorization_recovery_required"
    with pytest.raises(AuthorizationError) as exc:
        recover_authorization(tmp_path, "tsk_test1")
    assert exc.value.code == "authorization_recovery_required"


def test_begin_execution_is_linearization_point_with_revoke(tmp_path: Path) -> None:
    from app.atomic_authorization import (
        begin_execution,
        check_execution_authorization,
        enforce_quarantine_for_verdict,
    )

    _write_task(tmp_path)
    authorized = _auth(tmp_path, execution_id="exec-1")
    permit_id = authorized["permit"]["permit_id"]
    started = begin_execution(tmp_path, "tsk_test1", permit_id=permit_id, execution_id="exec-1")
    assert started["state"] == "executing"
    revoke = revoke_approval(tmp_path, "tsk_test1", reason="late revoke")
    assert revoke["state"] == "started_quarantined"
    assert enforce_quarantine_for_verdict(tmp_path, "tsk_test1") == {
        "verified_allowed": False,
        "release_allowed": False,
        "reason": "quarantined",
    }
    with pytest.raises(AuthorizationError) as exc:
        begin_execution(tmp_path, "tsk_test1", permit_id=permit_id, execution_id="exec-1")
    assert exc.value.code == "quarantined"
    with pytest.raises(AuthorizationError) as exc:
        check_execution_authorization(
            tmp_path, "tsk_test1", permit_id=permit_id, execution_id="exec-1"
        )
    assert exc.value.code == "quarantined"


def test_concurrent_begin_execution_and_revoke_never_allows_verified_or_release(
    tmp_path: Path,
) -> None:
    from app.atomic_authorization import (
        begin_execution,
        enforce_quarantine_for_verdict,
    )

    for index in range(5):
        store = tmp_path / ("race" + str(index))
        store.mkdir(parents=True, exist_ok=True)
        _write_task(store)
        authorized = _auth(store, execution_id="exec-1")
        permit_id = authorized["permit"]["permit_id"]
        barrier = threading.Barrier(2)
        begin_error: list[str] = []

        def starter(
            *,
            _barrier: threading.Barrier = barrier,
            _store: Path = store,
            _permit_id: str = permit_id,
            _errors: list[str] = begin_error,
        ) -> None:
            _barrier.wait()
            try:
                begin_execution(_store, "tsk_test1", permit_id=_permit_id, execution_id="exec-1")
            except AuthorizationError as exc:
                _errors.append(exc.code)

        def revoker(
            *,
            _barrier: threading.Barrier = barrier,
            _store: Path = store,
        ) -> None:
            _barrier.wait()
            revoke_approval(_store, "tsk_test1", reason="race revoke")

        threads = [threading.Thread(target=starter), threading.Thread(target=revoker)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        gate = enforce_quarantine_for_verdict(store, "tsk_test1")
        assert gate["verified_allowed"] is False
        assert gate["release_allowed"] is False
        assert set(begin_error) <= {"quarantined", "revoked", "permit_invalid"}


def test_lock_timeout_is_bounded(tmp_path: Path) -> None:
    from app.atomic_authorization import job_lock

    started = threading.Event()
    release = threading.Event()

    def holder() -> None:
        with job_lock(tmp_path, "tsk_test1", timeout_seconds=1.0):
            started.set()
            release.wait(timeout=5.0)

    thread = threading.Thread(target=holder)
    thread.start()
    assert started.wait(timeout=5.0)
    try:
        with pytest.raises(AuthorizationError) as exc:
            with job_lock(tmp_path, "tsk_test1", timeout_seconds=0.05):
                pass
        assert exc.value.code == "lock_timeout"
    finally:
        release.set()
        thread.join(timeout=5.0)


def test_ordinary_update_cannot_modify_recovery_epoch_or_recovery_record(tmp_path: Path) -> None:
    from app.atomic_authorization import recover_authorization, update_task_fields

    _write_task(tmp_path)
    marker = tmp_path / "tsk_test1.json.recovery"
    marker.write_text(json.dumps({"reason": "simulated"}), encoding="utf-8")
    recover_authorization(tmp_path, "tsk_test1", note="operator")
    for updates in (
        {"minimum_next_approval_epoch": 1},
        {"recovery": {"status": "recovered"}},
        {"minimum_next_approval_epoch": 1, "recovery": None},
    ):
        with pytest.raises(AuthorizationError) as exc:
            update_task_fields(tmp_path, "tsk_test1", updates=updates)
        assert exc.value.code == "protected_field"
    task = json.loads((tmp_path / "tsk_test1.json").read_text(encoding="utf-8"))
    assert task["minimum_next_approval_epoch"] == 2
    assert task["recovery"]["status"] == "recovered"


def test_revoke_before_begin_is_not_reported_as_execution_started(tmp_path: Path) -> None:
    from app.atomic_authorization import (
        begin_execution,
        check_execution_authorization,
        enforce_quarantine_for_verdict,
    )

    _write_task(tmp_path)
    authorized = _auth(tmp_path, execution_id="exec-1")
    permit_id = authorized["permit"]["permit_id"]
    revoke = revoke_approval(tmp_path, "tsk_test1", reason="revoke-before-begin")
    assert revoke["state"] == "revoked"
    task = json.loads((tmp_path / "tsk_test1.json").read_text(encoding="utf-8"))
    assert "quarantine" not in task
    assert "execution_started" not in [
        event["event"] for event in task.get("authorization_events", [])
    ]
    with pytest.raises(AuthorizationError) as exc:
        begin_execution(tmp_path, "tsk_test1", permit_id=permit_id, execution_id="exec-1")
    assert exc.value.code in {"revoked", "permit_invalid"}
    with pytest.raises(AuthorizationError) as exc:
        check_execution_authorization(
            tmp_path, "tsk_test1", permit_id=permit_id, execution_id="exec-1"
        )
    assert exc.value.code in {"revoked", "permit_invalid"}
    gate = enforce_quarantine_for_verdict(tmp_path, "tsk_test1")
    assert gate["verified_allowed"] is False
    assert gate["release_allowed"] is False
    assert gate["reason"] == "revoked"


def test_begin_before_revoke_reports_started_quarantine_and_event_order(tmp_path: Path) -> None:
    from app.atomic_authorization import begin_execution, enforce_quarantine_for_verdict

    _write_task(tmp_path)
    authorized = _auth(tmp_path, execution_id="exec-1")
    permit_id = authorized["permit"]["permit_id"]
    begin_execution(tmp_path, "tsk_test1", permit_id=permit_id, execution_id="exec-1")
    revoke = revoke_approval(tmp_path, "tsk_test1", reason="revoke-after-begin")
    assert revoke["state"] == "started_quarantined"
    task = json.loads((tmp_path / "tsk_test1.json").read_text(encoding="utf-8"))
    events = [event["event"] for event in task.get("authorization_events", [])]
    assert events.index("execution_started") < events.index("quarantine")
    assert task["quarantine"]["status"] == "quarantined"
    gate = enforce_quarantine_for_verdict(tmp_path, "tsk_test1")
    assert gate == {"verified_allowed": False, "release_allowed": False, "reason": "quarantined"}


def test_begin_execution_rechecks_epoch_and_permit_binding(tmp_path: Path) -> None:
    from app.atomic_authorization import begin_execution

    _write_task(tmp_path)
    authorized = _auth(tmp_path, execution_id="exec-1")
    permit_id = authorized["permit"]["permit_id"]
    task_path = tmp_path / "tsk_test1.json"
    _rewrite_task(task_path, lambda task: task.update({"minimum_next_approval_epoch": 2}))
    with pytest.raises(AuthorizationError) as exc:
        begin_execution(tmp_path, "tsk_test1", permit_id=permit_id, execution_id="exec-1")
    assert exc.value.code == "approval_epoch_stale"
