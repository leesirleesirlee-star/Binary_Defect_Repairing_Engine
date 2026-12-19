"""R1 atomic execution-authorization prototype (P0-09-1-R1, design-derived).

This is a standalone prototype of the D2 authorization boundary:
per-job file lock + fresh authoritative task read + approval/revocation/strategy
binding check + single-use permit consumption + atomic task write. It is not
yet wired into app/workspaces.py, scripts/run_task.py or pipeline/jobs; those
integrations remain required before R1 can close. No execution/provider/verifier
side effects occur here.
"""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
import tempfile
import time

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
_MAX_TASK_BYTES = 1_048_576
_STARTED_STATES = {"executing", "completed", "failed"}


class AuthorizationError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _now(value: datetime | None = None) -> datetime:
    return value if value is not None else datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _task_path(store: Path, task_id: str) -> Path:
    if not _TASK_ID.fullmatch(task_id):
        raise AuthorizationError("invalid_task_id", task_id)
    return store / f"{task_id}.json"


def _safe_store(store: Path | str) -> Path:
    root = Path(store)
    if root.is_symlink():
        raise AuthorizationError("symlink_refused", "store root must not be a symlink")
    root.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        raise AuthorizationError("invalid_store", "store root is not a directory")
    return root


def _open_nofollow(path: Path, flags: int, mode: int = 0o600) -> int:
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        return os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise AuthorizationError("symlink_refused", str(path)) from exc
        raise


@contextmanager
def job_lock(store: Path | str, task_id: str, *, timeout_seconds: float = 5.0) -> Iterator[None]:
    """Public per-job lock for the authoritative task store.

    All Task JSON writers must use this same lock/transaction binding; this
    prototype itself only uses it for authorize/revoke/check/load.
    """
    if not _TASK_ID.fullmatch(task_id):
        raise AuthorizationError("invalid_task_id", task_id)
    if fcntl is None:
        raise AuthorizationError("lock_unavailable", "fcntl unavailable (fail-closed)")
    root = _safe_store(store)
    lock_path = root / f".{task_id}.auth.lock"
    handle = None
    try:
        fd = _open_nofollow(
            lock_path,
            os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NONBLOCK", 0),
        )
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            os.close(fd)
            raise AuthorizationError("lock_unavailable", "lock is not a regular file")
        handle = os.fdopen(fd, "a+", encoding="utf-8")
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise AuthorizationError("lock_timeout", "lock wait timed out") from None
                time.sleep(0.005)
    except AuthorizationError:
        if handle is not None:
            handle.close()
        raise
    except OSError as exc:
        if handle is not None:
            handle.close()
        raise AuthorizationError("lock_unavailable", str(exc)) from exc
    try:
        yield
    finally:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()


_job_lock = job_lock


def _read_task(path: Path) -> dict[str, Any]:
    fd = None
    raw = b""
    try:
        fd = _open_nofollow(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise AuthorizationError("task_invalid", "task is not a regular file")
        if info.st_size > _MAX_TASK_BYTES:
            raise AuthorizationError("task_too_large", str(info.st_size))
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            raw += chunk
            if len(raw) > _MAX_TASK_BYTES:
                raise AuthorizationError("task_too_large", str(len(raw)))
    except AuthorizationError:
        raise
    except OSError as exc:
        raise AuthorizationError("task_unavailable", str(exc)) from exc
    finally:
        if fd is not None:
            os.close(fd)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthorizationError("task_invalid_json", str(exc)) from exc
    if not isinstance(value, dict):
        raise AuthorizationError("task_invalid", "task must be object")
    return value


def _recovery_marker_path(path: Path) -> Path:
    return path.parent / (path.name + ".recovery")


def _write_task(path: Path, task: dict[str, Any], *, track_recovery: bool = True) -> None:
    track = track_recovery and path.name.startswith("tsk_") and path.suffix == ".json"
    marker = _recovery_marker_path(path) if track else None
    if marker is not None:
        _write_task(
            marker,
            {
                "task_id": task.get("id") if isinstance(task.get("id"), str) else path.stem,
                "reason": "authorization_write_in_progress",
                "at": _iso(_now()),
            },
            track_recovery=False,
        )
    payload = (json.dumps(task, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    temporary = Path(name)
    try:
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.fsync(fd)
        except OSError as exc:
            raise AuthorizationError(
                "persist_uncertain", f"file write/fsync failed: {exc}"
            ) from exc
        finally:
            os.close(fd)
        os.replace(temporary, path)
        dirfd = None
        try:
            dirfd = os.open(str(path.parent), os.O_RDONLY)
            os.fsync(dirfd)
        except OSError as exc:
            raise AuthorizationError(
                "persist_uncertain", f"parent directory fsync failed: {exc}"
            ) from exc
        finally:
            if dirfd is not None:
                os.close(dirfd)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass
    if marker is not None:
        try:
            marker.unlink()
            dirfd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        except OSError as exc:
            # Keep fail-closed evidence visible after a failed cleanup fsync.
            try:
                _write_task(
                    marker,
                    {
                        "task_id": task.get("id") if isinstance(task.get("id"), str) else path.stem,
                        "reason": "recovery_marker_cleanup_uncertain",
                        "at": _iso(_now()),
                    },
                    track_recovery=False,
                )
            except AuthorizationError:
                pass
            raise AuthorizationError(
                "persist_uncertain", f"recovery marker cleanup failed: {exc}"
            ) from exc


def _ensure_no_recovery(store: Path, task_id: str) -> None:
    root = _safe_store(store)
    marker = _recovery_marker_path(_task_path(root, task_id))
    try:
        info = os.lstat(marker)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise AuthorizationError(
            "authorization_recovery_required", "recovery marker unreadable"
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise AuthorizationError(
            "authorization_recovery_required", "recovery marker is not a regular file"
        )
    raise AuthorizationError(
        "authorization_recovery_required", "persistence uncertain; recovery required"
    )


def _event(task: dict[str, Any], kind: str, at: datetime, **fields: Any) -> None:
    events = task.get("authorization_events")
    if not isinstance(events, list):
        events = []
        task["authorization_events"] = events
    events.append({"event": kind, "at": _iso(at), **fields})


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AuthorizationError("invalid_field", field)
    return value


def _check_hex(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise AuthorizationError("invalid_field", field)
    return value


def _check_slug(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _SLUG.fullmatch(value):
        raise AuthorizationError("invalid_field", field)
    return value


def authorize_execution(
    store: Path | str,
    task_id: str,
    *,
    approval_binding_digest: str,
    strategy_sha256: str,
    request_fingerprint: str,
    execution_id: str,
    permit_ttl_seconds: int = 60,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Atomically authorize one execution and consume a single-use permit.

    A permit is issued and consumed in the same critical section; expiry is
    bounded by permit_ttl_seconds for audit/audit contract, and no separate
    pending permit state is persisted.
    """
    digest = _check_hex(approval_binding_digest, "approval_binding_digest")
    strategy = _check_hex(strategy_sha256, "strategy_sha256")
    fingerprint = _check_hex(request_fingerprint, "request_fingerprint")
    execution = _check_slug(execution_id, "execution_id")
    if not isinstance(permit_ttl_seconds, int) or not (1 <= permit_ttl_seconds <= 3600):
        raise AuthorizationError("invalid_field", "permit_ttl_seconds")
    current = _now(now)
    path = _task_path(_safe_store(store), task_id)
    with job_lock(Path(store), task_id):
        _ensure_no_recovery(Path(store), task_id)
        task = _read_task(path)
        if "id" in task and task.get("id") != task_id:
            raise AuthorizationError("task_id_mismatch", "task.id")
        approval = task.get("approval")
        if not isinstance(approval, dict) or approval.get("approved") is not True:
            raise AuthorizationError("approval_required", "not approved")
        approval_epoch = approval.get("approval_epoch", 1)
        if (
            isinstance(approval_epoch, bool)
            or not isinstance(approval_epoch, int)
            or approval_epoch < 1
        ):
            raise AuthorizationError("invalid_field", "approval_epoch")
        existing = task.get("execution_authorization")
        prev_epoch = 1
        if isinstance(existing, dict):
            raw_prev = existing.get("approval_epoch", 1)
            prev_epoch = (
                raw_prev if isinstance(raw_prev, int) and not isinstance(raw_prev, bool) else 1
            )
        revocation_epoch = int(task.get("revocation_epoch", 0) or 0)
        minimum_epoch = task.get("minimum_next_approval_epoch", 1)
        if (
            isinstance(minimum_epoch, bool)
            or not isinstance(minimum_epoch, int)
            or minimum_epoch < 1
        ):
            raise AuthorizationError("invalid_field", "minimum_next_approval_epoch")
        if approval_epoch < minimum_epoch:
            raise AuthorizationError(
                "approval_epoch_stale", "approval epoch below recovery minimum"
            )
        newer_epoch = (
            approval_epoch > prev_epoch
            and approval_epoch >= revocation_epoch
            and approval_epoch >= minimum_epoch
        )
        if approval.get("revoked") is True:
            raise AuthorizationError("revoked", "approval revoked")
        if task.get("revocation", {}).get("revoked") is True and not newer_epoch:
            raise AuthorizationError("revoked", "task revoked")
        if approval.get("binding_digest") != digest:
            raise AuthorizationError("approval_mismatch", "binding_digest")
        if task.get("review_binding_digest") != digest:
            raise AuthorizationError("approval_mismatch", "review_binding_digest")
        if approval.get("strategy_sha256") != strategy:
            raise AuthorizationError("strategy_mismatch", "strategy_sha256")
        if approval.get("job_request_fingerprint") != fingerprint:
            raise AuthorizationError("fingerprint_mismatch", "job_request_fingerprint")
        retry = False
        if isinstance(existing, dict):
            state = existing.get("state")
            if state in _STARTED_STATES or existing.get("permit_id"):
                if approval_epoch > prev_epoch and approval_epoch >= int(
                    task.get("revocation_epoch", 0) or 0
                ):
                    retry = True
                else:
                    raise AuthorizationError("permit_consumed", str(state))
            if state == "revoked" and not retry:
                raise AuthorizationError("revoked", "execution authorization revoked")
        epoch = int(task.get("revocation_epoch", 0) or 0)
        history = task.get("execution_authorization_history")
        if not isinstance(history, list):
            history = []
            task["execution_authorization_history"] = history
        permit_id = "permit_" + secrets.token_hex(12)
        record = {
            "permit_id": permit_id,
            "state": "consumed_execution_authorized",
            "task_id": task_id,
            "execution_id": execution,
            "approval_binding_digest": digest,
            "strategy_sha256": strategy,
            "request_fingerprint": fingerprint,
            "approval_epoch": approval_epoch,
            "attempt": len(history) + 1,
            "revocation_epoch": epoch,
            "issued_at": _iso(current),
            "not_after": _iso(current + timedelta(seconds=permit_ttl_seconds)),
            "consumed_at": _iso(current),
            "consumed_by": execution,
        }
        history.append(dict(record))
        if retry and isinstance(task.get("quarantine"), dict):
            quarantine = task.get("quarantine")
            qhist = task.get("quarantine_history")
            if not isinstance(qhist, list):
                qhist = []
                task["quarantine_history"] = qhist
            qhist.append(quarantine)
            task["quarantine"] = {
                "status": "superseded_by_new_approval",
                "at": _iso(current),
                "previous_status": quarantine.get("status"),
            }
        _event(
            task,
            "retry_authorized" if retry else "authorize",
            current,
            permit_id=permit_id,
            execution_id=execution,
            approval_epoch=approval_epoch,
            attempt=record["attempt"],
            revocation_epoch=epoch,
        )
        task["execution_authorization"] = record
        task["updated_at"] = _iso(current)
        _write_task(path, task)
        return {
            "state": "execution_authorized",
            "permit": record,
            "single_use": True,
            "lock": "per-job",
            "retry": retry,
        }


def revoke_approval(
    store: Path | str,
    task_id: str,
    *,
    reason: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Revoke approval under the same per-job lock; quarantine if already started."""
    if not isinstance(reason, str) or not reason.strip():
        raise AuthorizationError("invalid_field", "reason")
    current = _now(now)
    path = _task_path(_safe_store(store), task_id)
    with job_lock(Path(store), task_id):
        _ensure_no_recovery(Path(store), task_id)
        task = _read_task(path)
        approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
        epoch = int(task.get("revocation_epoch", 0) or 0) + 1
        auth = task.get("execution_authorization")
        started = isinstance(auth, dict) and (
            auth.get("state") in _STARTED_STATES or bool(auth.get("execution_started_at"))
        )
        approval = dict(approval)
        approval.update(
            {
                "approved": False,
                "revoked": True,
                "revoked_at": _iso(current),
                "revoked_reason": reason[:200],
            }
        )
        task["approval"] = approval
        task["revocation_epoch"] = epoch
        task["revocation"] = {
            "revoked": True,
            "reason": reason[:200],
            "at": _iso(current),
            "epoch": epoch,
        }
        task["updated_at"] = _iso(current)
        _event(task, "revoke", current, reason=reason[:200], epoch=epoch)
        if started:
            auth = dict(auth)
            auth["state"] = "revoked_after_start"
            auth["revoked_at"] = _iso(current)
            task["execution_authorization"] = auth
            task["quarantine"] = {
                "status": "quarantined",
                "reason": "approval_revoked",
                "at": _iso(current),
                "permit_id": auth.get("permit_id"),
                "forbid_verified": True,
                "forbid_release": True,
            }
            state = "started_quarantined"
            _event(
                task,
                "quarantine",
                current,
                permit_id=auth.get("permit_id"),
                reason=reason[:200],
            )
        else:
            if isinstance(auth, dict):
                auth = dict(auth)
                auth["state"] = "revoked"
                task["execution_authorization"] = auth
            state = "revoked"
        _write_task(path, task)
        return {
            "state": state,
            "revocation_epoch": epoch,
            "approval_revoked": True,
            "quarantined": bool(started),
            "forbid_new_execution": True,
        }


def load_authorization(store: Path | str, task_id: str) -> dict[str, Any]:
    """Read current authorization/revocation state under the same per-job lock."""
    path = _task_path(_safe_store(store), task_id)
    with job_lock(Path(store), task_id):
        _ensure_no_recovery(Path(store), task_id)
        task = _read_task(path)
        return {
            "task_id": task_id,
            "approval": task.get("approval"),
            "execution_authorization": task.get("execution_authorization"),
            "revocation_epoch": task.get("revocation_epoch", 0),
            "revocation": task.get("revocation"),
            "quarantine": task.get("quarantine"),
            "authorization_events": list(task.get("authorization_events") or []),
            "execution_authorization_history": list(
                task.get("execution_authorization_history") or []
            ),
        }


def begin_execution(
    store: Path | str,
    task_id: str,
    *,
    permit_id: str,
    execution_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Linearization point: validate under lock and persist execution_started.

    Revoke and begin_execution serialize on the same per-job lock; either
    begin precedes revoke (then revoke marks revoked_after_start/quarantine)
    or revoke precedes begin (then begin fails closed as quarantined).
    """
    permit_id = _text(permit_id, "permit_id")
    execution_id = _text(execution_id, "execution_id")
    current = _now(now)
    path = _task_path(_safe_store(store), task_id)
    with job_lock(store, task_id):
        _ensure_no_recovery(Path(store), task_id)
        task = _read_task(path)
        if task.get("quarantine", {}).get("status") == "quarantined":
            raise AuthorizationError("quarantined", "task quarantined")
        approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
        if approval.get("revoked") is True:
            raise AuthorizationError("revoked", "approval revoked")
        auth = task.get("execution_authorization")
        if not isinstance(auth, dict):
            raise AuthorizationError("not_authorized", "no execution authorization")
        if auth.get("state") != "consumed_execution_authorized":
            raise AuthorizationError("permit_invalid", str(auth.get("state")))
        if auth.get("permit_id") != permit_id:
            raise AuthorizationError("permit_invalid", "permit mismatch")
        if auth.get("execution_id") != execution_id:
            raise AuthorizationError("execution_mismatch", "execution_id")
        if approval.get("binding_digest") != auth.get("approval_binding_digest"):
            raise AuthorizationError("approval_mismatch", "binding_digest")
        if task.get("review_binding_digest") != auth.get("approval_binding_digest"):
            raise AuthorizationError("approval_mismatch", "review_binding_digest")
        if approval.get("strategy_sha256") != auth.get("strategy_sha256"):
            raise AuthorizationError("strategy_mismatch", "strategy_sha256")
        approval_epoch = approval.get("approval_epoch", 1)
        minimum_epoch = task.get("minimum_next_approval_epoch", 1)
        if (
            isinstance(approval_epoch, bool)
            or not isinstance(approval_epoch, int)
            or approval_epoch < 1
        ):
            raise AuthorizationError("invalid_field", "approval_epoch")
        if (
            isinstance(minimum_epoch, bool)
            or not isinstance(minimum_epoch, int)
            or minimum_epoch < 1
        ):
            raise AuthorizationError("invalid_field", "minimum_next_approval_epoch")
        if approval_epoch < minimum_epoch:
            raise AuthorizationError(
                "approval_epoch_stale", "approval epoch below recovery minimum"
            )
        if auth.get("approval_epoch", 1) != approval_epoch:
            raise AuthorizationError("approval_mismatch", "approval_epoch")
        task_revocation_epoch = int(task.get("revocation_epoch", 0) or 0)
        if int(auth.get("revocation_epoch", 0) or 0) != task_revocation_epoch:
            raise AuthorizationError("revoked", "revocation epoch changed")
        not_after = auth.get("not_after")
        try:
            expiry = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
        except ValueError as exc:
            raise AuthorizationError("permit_invalid", "not_after") from exc
        if current > expiry:
            raise AuthorizationError("permit_expired", str(not_after))
        auth = dict(auth)
        auth["state"] = "executing"
        auth["execution_started_at"] = _iso(current)
        task["execution_authorization"] = auth
        _event(
            task,
            "execution_started",
            current,
            permit_id=permit_id,
            execution_id=execution_id,
            attempt=auth.get("attempt", 1),
        )
        task["updated_at"] = _iso(current)
        _write_task(path, task)
        return {
            "state": "executing",
            "permit_id": permit_id,
            "execution_id": execution_id,
            "execution_started_at": auth["execution_started_at"],
            "linearization": "per-job-lock",
        }


def check_execution_authorization(
    store: Path | str,
    task_id: str,
    *,
    permit_id: str,
    execution_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Re-check a consumed permit under the same lock before Apply/Engine.

    Enforces not_after (bounded lease), approval/revocation state, quarantine,
    permit/execution binding and strategy/approval bindings. Fails closed.
    """
    permit_id = _text(permit_id, "permit_id")
    execution_id = _text(execution_id, "execution_id")
    current = _now(now)
    path = _task_path(_safe_store(store), task_id)
    with job_lock(store, task_id):
        _ensure_no_recovery(Path(store), task_id)
        task = _read_task(path)
        auth = task.get("execution_authorization")
        if not isinstance(auth, dict):
            raise AuthorizationError("not_authorized", "no execution authorization")
        if task.get("quarantine", {}).get("status") == "quarantined":
            raise AuthorizationError("quarantined", "task quarantined")
        approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
        if approval.get("revoked") is True:
            raise AuthorizationError("revoked", "approval revoked")
        if auth.get("state") not in {"consumed_execution_authorized", "executing"}:
            raise AuthorizationError("permit_invalid", str(auth.get("state")))
        if auth.get("permit_id") != permit_id:
            raise AuthorizationError("permit_invalid", "permit mismatch")
        if auth.get("execution_id") != execution_id:
            raise AuthorizationError("execution_mismatch", "execution_id")
        if approval.get("binding_digest") != auth.get("approval_binding_digest"):
            raise AuthorizationError("approval_mismatch", "binding_digest")
        if task.get("review_binding_digest") != auth.get("approval_binding_digest"):
            raise AuthorizationError("approval_mismatch", "review_binding_digest")
        if approval.get("strategy_sha256") != auth.get("strategy_sha256"):
            raise AuthorizationError("strategy_mismatch", "strategy_sha256")
        not_after = auth.get("not_after")
        try:
            expiry = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
        except ValueError as exc:
            raise AuthorizationError("permit_invalid", "not_after") from exc
        if current > expiry:
            raise AuthorizationError("permit_expired", str(not_after))
        return {
            "valid": True,
            "permit_id": permit_id,
            "execution_id": execution_id,
            "not_after": not_after,
            "approval_epoch": auth.get("approval_epoch", 1),
            "attempt": auth.get("attempt", 1),
        }


_PROTECTED_TASK_KEYS = frozenset(
    {
        "id",
        "approval",
        "review_binding_digest",
        "execution_authorization",
        "execution_authorization_history",
        "authorization_events",
        "revocation",
        "revocation_epoch",
        "quarantine",
        "quarantine_history",
        "minimum_next_approval_epoch",
        "recovery",
    }
)


def update_task_fields(
    store: Path | str,
    task_id: str,
    *,
    updates: dict[str, Any],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Ordinary Task update under the same per-job transaction.

    Only non-authorization fields may be updated; authorization state,
    permits, epochs, revocation, quarantine and audit events are preserved and
    cannot be overwritten by ordinary writers (R1-T16 prototype helper).
    """
    if not isinstance(updates, dict) or not updates:
        raise AuthorizationError("invalid_field", "updates")
    protected = sorted(set(updates) & _PROTECTED_TASK_KEYS)
    if protected:
        raise AuthorizationError("protected_field", ",".join(protected))
    current = _now(now)
    path = _task_path(_safe_store(store), task_id)
    with job_lock(store, task_id):
        _ensure_no_recovery(Path(store), task_id)
        task = _read_task(path)
        task.update(updates)
        task["updated_at"] = _iso(current)
        _write_task(path, task)
        return {"updated": sorted(updates), "authorization_preserved": True}


def enforce_quarantine_for_verdict(store: Path | str, task_id: str) -> dict[str, Any]:
    """Downstream verdict/release gate for quarantine flags (R1-T17 prototype)."""
    path = _task_path(_safe_store(store), task_id)
    with job_lock(store, task_id):
        _ensure_no_recovery(Path(store), task_id)
        task = _read_task(path)
        quarantine = task.get("quarantine")
        if isinstance(quarantine, dict) and quarantine.get("status") == "quarantined":
            # Quarantined state is unconditional; malformed/false forbid flags
            # must never re-enable Verified or Release.
            return {
                "verified_allowed": False,
                "release_allowed": False,
                "reason": "quarantined",
            }
        approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
        auth = task.get("execution_authorization")
        revocation = task.get("revocation")
        if (
            approval.get("revoked") is True
            or (isinstance(revocation, dict) and revocation.get("revoked") is True)
            or (isinstance(auth, dict) and auth.get("state") == "revoked")
        ):
            return {"verified_allowed": False, "release_allowed": False, "reason": "revoked"}
        return {"verified_allowed": True, "release_allowed": True, "reason": None}


def recover_authorization(
    store: Path | str,
    task_id: str,
    *,
    note: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Explicit operator recovery after PERSISTENCE_UNCERTAIN.

    Clears the recovery marker only after writing a recovered task with a new
    revocation epoch and revoked/quarantined previous authorization, so an old
    rolled-back Task JSON or old Permit cannot be reused.
    """
    current = _now(now)
    root = _safe_store(store)
    path = _task_path(root, task_id)
    marker = _recovery_marker_path(path)
    with job_lock(store, task_id):
        try:
            marker_info = os.lstat(marker)
        except FileNotFoundError as exc:
            raise AuthorizationError("recovery_not_required", "no recovery marker") from exc
        except OSError as exc:
            raise AuthorizationError(
                "authorization_recovery_required", "recovery marker unreadable"
            ) from exc
        if stat.S_ISLNK(marker_info.st_mode) or not stat.S_ISREG(marker_info.st_mode):
            raise AuthorizationError(
                "authorization_recovery_required", "recovery marker is not a regular file"
            )
        task = _read_task(path)
        approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
        prior_approval_epoch = approval.get("approval_epoch", 1)
        if isinstance(prior_approval_epoch, bool) or not isinstance(prior_approval_epoch, int):
            prior_approval_epoch = 1
        auth = task.get("execution_authorization")
        prior_permit_epoch = 1
        if isinstance(auth, dict):
            raw_epoch = auth.get("approval_epoch", 1)
            prior_permit_epoch = (
                raw_epoch if isinstance(raw_epoch, int) and not isinstance(raw_epoch, bool) else 1
            )
        epoch = int(task.get("revocation_epoch", 0) or 0) + 1
        minimum_next = max(prior_approval_epoch, prior_permit_epoch, epoch) + 1
        task["revocation_epoch"] = epoch
        task["minimum_next_approval_epoch"] = minimum_next
        if isinstance(auth, dict):
            auth = dict(auth)
            if auth.get("permit_id") or auth.get("state") in _STARTED_STATES:
                auth["state"] = "revoked_after_start"
                auth["revoked_at"] = _iso(current)
                task["quarantine"] = {
                    "status": "quarantined",
                    "reason": "authorization_recovery",
                    "at": _iso(current),
                    "permit_id": auth.get("permit_id"),
                    "forbid_verified": True,
                    "forbid_release": True,
                }
            else:
                auth["state"] = "revoked"
            task["execution_authorization"] = auth
        task["recovery"] = {
            "status": "recovered",
            "at": _iso(current),
            "note": str(note)[:200],
            "revocation_epoch": epoch,
        }
        task["revocation"] = {
            "revoked": True,
            "reason": "authorization_recovery",
            "at": _iso(current),
        }
        _event(task, "recovery", current, note=str(note)[:200], revocation_epoch=epoch)
        task["updated_at"] = _iso(current)
        _write_task(path, task, track_recovery=False)
        try:
            marker.unlink()
            dirfd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        except OSError as exc:
            raise AuthorizationError(
                "persist_uncertain", f"recovery marker cleanup failed: {exc}"
            ) from exc
        return {
            "state": "recovered",
            "revocation_epoch": epoch,
            "minimum_next_approval_epoch": minimum_next,
            "old_permit_revoked": True,
        }
