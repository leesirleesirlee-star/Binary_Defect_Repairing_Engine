"""T1 read-only snapshot consistency tests (#478 follow-up).

These tests cover the consistent DB+WAL snapshot used by approval_status and
migration dry-run: no WAL, WAL present, an in-flight writer, a checkpoint, a
second commit, identity verification, and explicit fail-closed lock timeout.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs import service_guard_store
from pipeline.jobs.service_guard_store import (
    ServiceGuardStoreError,
    read_store_snapshot_readonly,
    verify_store_snapshot_identity,
)
from tests.jobs.test_service_guard_t1_registration import (
    _register,
    _snapshot,
    _world,
)

fcntl = pytest.importorskip("fcntl")

CKPT_LOCK = service_guard_store._SQLITE_SHM_CKPT_LOCK_BYTE


def _db(root: Path) -> Path:
    return root / "var" / "jobs" / "service_guard.sqlite3"


def _wal(root: Path) -> Path:
    return Path(str(_db(root)) + "-wal")


def _shm(root: Path) -> Path:
    return Path(str(_db(root)) + "-shm")


def _wal_writer(root: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(_db(root), timeout=5.0)
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    return conn


def _mark_state(conn: sqlite3.Connection, job_id: str, epoch: int) -> None:
    """Write one paired approvals+epoch state (both tables, one transaction)."""
    conn.execute(
        "UPDATE approvals SET status='REVOKED', revoked_at=?, revocation_epoch=?, "
        "updated_at=? WHERE job_id=?",
        (200 + epoch, epoch, 200 + epoch, job_id),
    )
    conn.execute(
        "INSERT INTO approval_epochs(job_id, revocation_epoch, updated_at) "
        "VALUES(?,?,?) ON CONFLICT(job_id) DO UPDATE SET "
        "revocation_epoch=excluded.revocation_epoch, updated_at=excluded.updated_at",
        (job_id, epoch, 200 + epoch),
    )
    conn.commit()


def _lock_shm(
    root: Path, *, modes: tuple[tuple[int, int], ...] = ((CKPT_LOCK, fcntl.LOCK_SH),)
):
    """Hold WAL-index lock(s) from this process (default: snapshot checkpoint lock)."""
    handle = open(_shm(root), "r+b")
    for offset, mode in modes:
        fcntl.lockf(handle, mode, 1, offset)
    return handle


def _assert_complete_pair(snapshot: dict[str, Any]) -> None:
    assert verify_store_snapshot_identity(snapshot)
    assert snapshot["snapshot_consistency"] == "consistent"
    assert snapshot["exists"] is True
    approvals = snapshot["approvals"]
    assert len(approvals) == 1
    approval = approvals[0]
    epoch_row = snapshot["epoch_row"]
    expected = int(epoch_row["revocation_epoch"]) if epoch_row is not None else 0
    assert snapshot["epoch"] == expected
    assert int(approval["revocation_epoch"]) == expected
    assert snapshot["snapshot_wal_present"] is bool(snapshot["snapshot_wal_sha256"])
    assert snapshot["snapshot_lock_mode"] in {"wal-shm", "db"}
    assert snapshot["snapshot_db_sha256"] is not None


def test_snapshot_readonly_no_wal_identity_and_source_unchanged(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    _register(root, job_id)
    assert not _wal(root).exists()
    assert not _shm(root).exists()
    before = _snapshot(root)
    snap = read_store_snapshot_readonly(root, job_id)
    assert _snapshot(root) == before
    _assert_complete_pair(snap)
    assert snap["snapshot_lock_mode"] == "db"
    assert snap["snapshot_wal_present"] is False
    assert snap["snapshot_wal_sha256"] is None
    assert snap["snapshot_db_sha256"] == hashlib.sha256(_db(root).read_bytes()).hexdigest()
    assert [row["status"] for row in snap["approvals"]] == ["APPROVED"]
    assert snap["epoch"] == 0
    assert snap["schema_version"] == 2


def test_snapshot_readonly_wal_present_identity_and_source_unchanged(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    _register(root, job_id)
    writer = _wal_writer(root)
    try:
        _mark_state(writer, job_id, 1)
        assert _wal(root).exists()
        assert _shm(root).exists()
        before = _snapshot(root)
        snap = read_store_snapshot_readonly(root, job_id)
        assert _snapshot(root) == before
        _assert_complete_pair(snap)
        assert snap["snapshot_lock_mode"] == "wal-shm"
        assert snap["snapshot_wal_present"] is True
        assert snap["snapshot_db_sha256"] == hashlib.sha256(_db(root).read_bytes()).hexdigest()
        assert snap["snapshot_wal_sha256"] == hashlib.sha256(_wal(root).read_bytes()).hexdigest()
        assert [row["status"] for row in snap["approvals"]] == ["REVOKED"]
        assert snap["epoch"] == 1
        # The DB+WAL copy is internally consistent: one complete committed pair.
        assert snap["approvals"][0]["revocation_epoch"] == snap["epoch"]
        assert verify_store_snapshot_identity(snap)
        assert not verify_store_snapshot_identity({**snap, "snapshot_sha256": "0" * 64})
        assert not verify_store_snapshot_identity({**snap, "approvals": []})
    finally:
        writer.close()


def test_snapshot_readonly_consecutive_diffs_are_explainable(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    _register(root, job_id)
    writer = _wal_writer(root)
    try:
        _mark_state(writer, job_id, 1)
        first = read_store_snapshot_readonly(root, job_id)
        second = read_store_snapshot_readonly(root, job_id)
        _assert_complete_pair(first)
        _assert_complete_pair(second)
        assert first["epoch"] == second["epoch"] == 1
        assert first["snapshot_sha256"] == second["snapshot_sha256"]
        assert first["snapshot_db_sha256"] == second["snapshot_db_sha256"]
        assert first["snapshot_wal_sha256"] == second["snapshot_wal_sha256"]
        # A second commit changes only the committed state and its identity.
        _mark_state(writer, job_id, 2)
        third = read_store_snapshot_readonly(root, job_id)
        _assert_complete_pair(third)
        assert third["epoch"] == 2
        assert third["snapshot_sha256"] != first["snapshot_sha256"]
        assert third["snapshot_wal_sha256"] == hashlib.sha256(_wal(root).read_bytes()).hexdigest()
        assert third["approvals"][0]["revocation_epoch"] == 2
        assert third["epoch_row"] is not None
        assert third["epoch_row"]["revocation_epoch"] == 2
    finally:
        writer.close()


def test_snapshot_readonly_inflight_writer_returns_committed_prefix(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    _register(root, job_id)
    writer = _wal_writer(root)
    _mark_state(writer, job_id, 1)
    started = threading.Event()
    release = threading.Event()
    errors: list[BaseException] = []

    def in_flight_write() -> None:
        conn = _wal_writer(root)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE approvals SET revocation_epoch=2, updated_at=202 WHERE job_id=?",
                (job_id,),
            )
            conn.execute(
                "UPDATE approval_epochs SET revocation_epoch=2, updated_at=202 WHERE job_id=?",
                (job_id,),
            )
            started.set()
            # Hold the uncommitted transaction open until the snapshot has
            # returned: a WAL reader must see the complete pre-commit state.
            release.wait(timeout=5.0)
            conn.commit()
        except BaseException as exc:  # pragma: no cover - failure path
            errors.append(exc)
        finally:
            conn.close()

    thread = threading.Thread(target=in_flight_write)
    thread.start()
    try:
        assert started.wait(timeout=2.0)
        snap = read_store_snapshot_readonly(root, job_id)
        release.set()
        thread.join(timeout=5.0)
        assert not thread.is_alive()
        assert not errors
        _assert_complete_pair(snap)
        # Snapshot is non-blocking and returns the complete committed prefix
        # (epoch 1); the uncommitted epoch 2 is not visible.
        assert snap["epoch"] == 1
        assert snap["approvals"][0]["revocation_epoch"] == 1
        after = read_store_snapshot_readonly(root, job_id)
        _assert_complete_pair(after)
        assert after["epoch"] == 2
        assert after["approvals"][0]["revocation_epoch"] == 2
    finally:
        release.set()
        writer.close()
        thread.join(timeout=5.0)


def test_snapshot_readonly_concurrent_commits_and_checkpoints_never_mixed(
    tmp_path: Path,
) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    _register(root, job_id)
    initial = _wal_writer(root)
    _mark_state(initial, job_id, 1)
    stop = threading.Event()
    writer_errors: list[BaseException] = []
    commits = [0]

    def writer_loop() -> None:
        conn = _wal_writer(root)
        try:
            epoch = 2
            while not stop.is_set() and epoch <= 20:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE approvals SET revocation_epoch=?, updated_at=? WHERE job_id=?",
                    (epoch, 200 + epoch, job_id),
                )
                conn.execute(
                    "UPDATE approval_epochs SET revocation_epoch=?, updated_at=? WHERE job_id=?",
                    (epoch, 200 + epoch, job_id),
                )
                conn.commit()
                commits[0] += 1
                # Exercise PASSIVE (can write DB pages) and TRUNCATE (would
                # reset WAL if not checkpoint-locked) concurrently with reads.
                conn.execute(
                    "PRAGMA wal_checkpoint(PASSIVE)"
                    if epoch % 2 == 0
                    else "PRAGMA wal_checkpoint(TRUNCATE)"
                )
                epoch += 1
        except BaseException as exc:  # pragma: no cover - failure path
            writer_errors.append(exc)
        finally:
            conn.close()

    thread = threading.Thread(target=writer_loop)
    thread.start()
    snapshots: list[dict[str, Any]] = []
    try:
        for _ in range(40):
            snap = read_store_snapshot_readonly(root, job_id)
            _assert_complete_pair(snap)
            snapshots.append(snap)
        thread.join(timeout=15.0)
        assert not thread.is_alive()
        assert not writer_errors
        assert commits[0] >= 1
        # Every observed state was a complete committed pair; no mixed state.
        epochs = {snap["epoch"] for snap in snapshots}
        assert epochs <= set(range(1, 21))
        assert snapshots
        assert any(snap["snapshot_wal_present"] for snap in snapshots)
    finally:
        stop.set()
        thread.join(timeout=15.0)
        initial.close()


def test_snapshot_lock_timeout_fails_closed_without_source_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    _register(root, job_id)
    writer = _wal_writer(root)
    try:
        _mark_state(writer, job_id, 1)
        before = _snapshot(root)
        # An exclusive checkpoint lock (FULL/RESTART/TRUNCATE checkpoint in
        # progress) must make the reader fail closed, never read a mixed pair.
        handle = _lock_shm(root, modes=((CKPT_LOCK, fcntl.LOCK_EX),))
        try:
            monkeypatch.setattr(
                service_guard_store, "_SNAPSHOT_LOCK_TIMEOUT_SECONDS", 0.25
            )
            with pytest.raises(ServiceGuardStoreError) as excinfo:
                read_store_snapshot_readonly(root, job_id)
            assert excinfo.value.code == "store_unavailable"
            assert "lock timeout" in excinfo.value.detail
        finally:
            handle.close()
        assert _snapshot(root) == before
        # Once the lock is released the same snapshot succeeds and is complete.
        snap = read_store_snapshot_readonly(root, job_id)
        _assert_complete_pair(snap)
        assert snap["epoch"] == 1
    finally:
        writer.close()


def test_snapshot_checkpoint_protocol_keeps_second_commit_explainable(
    tmp_path: Path,
) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    _register(root, job_id)
    writer = _wal_writer(root)
    try:
        _mark_state(writer, job_id, 1)
        child = r'''
import json, sqlite3, sys

db, job_id = sys.argv[1], sys.argv[2]
result = {"commit": None, "checkpoint": None}
conn = sqlite3.connect(db, timeout=2.0)
conn.execute("PRAGMA busy_timeout=2000")
conn.execute("PRAGMA wal_autocheckpoint=0")
try:
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "UPDATE approvals SET revocation_epoch=2, updated_at=202 WHERE job_id=?",
        (job_id,),
    )
    conn.execute(
        "UPDATE approval_epochs SET revocation_epoch=2, updated_at=202 WHERE job_id=?",
        (job_id,),
    )
    conn.commit()
    result["commit"] = "ok"
    row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    result["checkpoint"] = list(row) if row is not None else None
except Exception as exc:
    result["checkpoint"] = type(exc).__name__ + ":" + str(exc)
finally:
    conn.close()
print(json.dumps(result))
'''

        # Snapshot readers hold a shared lock on SQLite's checkpoint slot.
        handle = _lock_shm(root)
        try:
            before_header = _wal(root).read_bytes()[:32]
            proc = subprocess.run(
                [sys.executable, "-c", child, str(_db(root)), job_id],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert proc.returncode == 0, proc.stdout + proc.stderr
            result = json.loads(proc.stdout)
            assert result["commit"] == "ok"
            # A truncating checkpoint cannot reset/truncate the WAL while the
            # shared checkpoint lock is held; it reports busy (or raises).
            cp = result["checkpoint"]
            assert isinstance(cp, str) or cp is None or cp[0] != 0
            assert _wal(root).read_bytes()[:32] == before_header
            # The snapshot (also taking the shared checkpoint lock) returns the
            # complete second-commit state, never an old-approval/new-epoch mix.
            snap = read_store_snapshot_readonly(root, job_id)
        finally:
            handle.close()
        _assert_complete_pair(snap)
        assert snap["epoch"] == 2
        assert snap["approvals"][0]["revocation_epoch"] == 2
        after = read_store_snapshot_readonly(root, job_id)
        _assert_complete_pair(after)
        assert after["epoch"] == 2
    finally:
        writer.close()


def test_snapshot_readonly_wal_without_shm_uses_db_lock(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    job_id = job["job_id"]
    _register(root, job_id)
    writer = _wal_writer(root)
    try:
        _mark_state(writer, job_id, 1)
        source_db = _db(root).read_bytes()
        source_wal = _wal(root).read_bytes()
    finally:
        writer.close()
    # Simulate a crash-left DB+WAL pair with no live WAL-index (no SHM).
    crash_root = tmp_path / "crash-wal-no-shm"
    crash_jobs = crash_root / "var" / "jobs"
    crash_jobs.mkdir(parents=True)
    (crash_jobs / "service_guard.sqlite3").write_bytes(source_db)
    (crash_jobs / "service_guard.sqlite3-wal").write_bytes(source_wal)
    assert not (crash_jobs / "service_guard.sqlite3-shm").exists()
    before = _snapshot(crash_root)
    snap = read_store_snapshot_readonly(crash_root, job_id)
    assert _snapshot(crash_root) == before
    _assert_complete_pair(snap)
    assert snap["snapshot_lock_mode"] == "db"
    assert snap["snapshot_wal_present"] is True
    assert snap["epoch"] == 1
    assert [row["status"] for row in snap["approvals"]] == ["REVOKED"]


def test_snapshot_readonly_absent_and_identity_verifier(tmp_path: Path) -> None:
    job, _descriptor, root = _world(tmp_path)
    absent = read_store_snapshot_readonly(root, job["job_id"])
    assert absent["exists"] is False
    assert absent["snapshot_consistency"] == "absent"
    assert absent["snapshot_lock_mode"] is None
    assert verify_store_snapshot_identity(absent)
    assert not verify_store_snapshot_identity({**absent, "snapshot_version": 1})
    assert not verify_store_snapshot_identity({"snapshot_version": 2})
