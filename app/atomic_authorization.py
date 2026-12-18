"""R1 atomic execution-authorization prototype (P0-09-1-R1, design-derived).

This is a standalone prototype of the D2 authorization boundary:
per-job file lock + fresh authoritative task read + approval/revocation/strategy
binding check + single-use permit consumption + atomic task write. It is not
yet wired into app/workspaces.py, scripts/run_task.py or pipeline/jobs; those
integrations remain required before R1 can close. No execution/provider/verifier
side effects occur here.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
_MAX_TASK_BYTES = 1_048_576
_STARTED_STATES = {"consumed_execution_authorized", "executing", "completed", "failed"}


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


@contextmanager
def _job_lock(store: Path, task_id: str) -> Iterator[None]:
    """Per-job cross-process lock; fails closed on any lock error."""
    if not _TASK_ID.fullmatch(task_id):
        raise AuthorizationError("invalid_task_id", task_id)
    store.mkdir(parents=True, exist_ok=True)
    lock_path = store / f".{task_id}.auth.lock"
    handle = None
    try:
        handle = open(lock_path, "a+", encoding="utf-8")
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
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


def _read_task(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise AuthorizationError("task_unavailable", str(exc)) from exc
    if len(raw) > _MAX_TASK_BYTES:
        raise AuthorizationError("task_too_large", str(len(raw)))
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthorizationError("task_invalid_json", str(exc)) from exc
    if not isinstance(value, dict):
        raise AuthorizationError("task_invalid", "task must be object")
    return value


def _write_task(path: Path, task: dict[str, Any]) -> None:
    payload = (json.dumps(task, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    temporary = Path(name)
    try:
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass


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
    path = _task_path(Path(store), task_id)
    with _job_lock(Path(store), task_id):
        task = _read_task(path)
        if "id" in task and task.get("id") != task_id:
            raise AuthorizationError("task_id_mismatch", "task.id")
        approval = task.get("approval")
        if not isinstance(approval, dict) or approval.get("approved") is not True:
            raise AuthorizationError("approval_required", "not approved")
        if approval.get("revoked") is True or task.get("revocation_epoch"):
            if approval.get("revoked") is True:
                raise AuthorizationError("revoked", "approval revoked")
        if task.get("revocation", {}).get("revoked") is True:
            raise AuthorizationError("revoked", "task revoked")
        if approval.get("binding_digest") != digest:
            raise AuthorizationError("approval_mismatch", "binding_digest")
        if task.get("review_binding_digest") != digest:
            raise AuthorizationError("approval_mismatch", "review_binding_digest")
        if approval.get("strategy_sha256") != strategy:
            raise AuthorizationError("strategy_mismatch", "strategy_sha256")
        if approval.get("job_request_fingerprint") != fingerprint:
            raise AuthorizationError("fingerprint_mismatch", "job_request_fingerprint")
        existing = task.get("execution_authorization")
        if isinstance(existing, dict):
            state = existing.get("state")
            if state in _STARTED_STATES or existing.get("permit_id"):
                raise AuthorizationError("permit_consumed", str(state))
            if state == "revoked":
                raise AuthorizationError("revoked", "execution authorization revoked")
        epoch = int(task.get("revocation_epoch", 0) or 0)
        permit_id = "permit_" + secrets.token_hex(12)
        record = {
            "permit_id": permit_id,
            "state": "consumed_execution_authorized",
            "task_id": task_id,
            "execution_id": execution,
            "approval_binding_digest": digest,
            "strategy_sha256": strategy,
            "request_fingerprint": fingerprint,
            "revocation_epoch": epoch,
            "issued_at": _iso(current),
            "not_after": _iso(current + timedelta(seconds=permit_ttl_seconds)),
            "consumed_at": _iso(current),
            "consumed_by": execution,
        }
        task["execution_authorization"] = record
        task["updated_at"] = _iso(current)
        _write_task(path, task)
        return {
            "state": "execution_authorized",
            "permit": record,
            "single_use": True,
            "lock": "per-job",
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
    path = _task_path(Path(store), task_id)
    with _job_lock(Path(store), task_id):
        task = _read_task(path)
        approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
        epoch = int(task.get("revocation_epoch", 0) or 0) + 1
        auth = task.get("execution_authorization")
        started = isinstance(auth, dict) and (
            auth.get("state") in _STARTED_STATES or bool(auth.get("consumed_at"))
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
    path = _task_path(Path(store), task_id)
    with _job_lock(Path(store), task_id):
        task = _read_task(path)
        return {
            "task_id": task_id,
            "approval": task.get("approval"),
            "execution_authorization": task.get("execution_authorization"),
            "revocation_epoch": task.get("revocation_epoch", 0),
            "revocation": task.get("revocation"),
            "quarantine": task.get("quarantine"),
        }
