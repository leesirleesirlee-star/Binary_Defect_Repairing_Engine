"""Local task metadata for the S3 console API. No pipeline or verdict logic."""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import threading
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app import classes
from app.fixture import snapshot

try:  # Unix cross-process lock
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

try:  # Windows cross-process lock
    import msvcrt
except ImportError:  # pragma: no cover - Unix
    msvcrt = None

# WS2a RepairJobV1 ids are 16 hex chars; legacy draft tasks keep 24 hex ids.
TASK_ID = re.compile(r"^tsk_(?:[a-f0-9]{16}|[a-f0-9]{24})$")
_TASK_ROOT = Path(__file__).resolve().parent.parent / "var" / "tasks"
_IDEMPOTENCY_PATH = _TASK_ROOT / "_idempotency.json"
_IDEMPOTENCY_THREAD_LOCK = threading.RLock()


class TaskNotFound(KeyError):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _path(task_id: str) -> Path:
    if not TASK_ID.match(task_id):
        raise TaskNotFound(task_id)
    return _TASK_ROOT / f"{task_id}.json"


def _read(task_id: str) -> dict[str, Any]:
    path = _path(task_id)
    if not path.exists():
        raise TaskNotFound(task_id)
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TaskNotFound(task_id)
    return value


def _write(task: dict[str, Any]) -> dict[str, Any]:
    if "created_at" in task:
        task["updated_at"] = _now()
    path = _path(task["id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(task, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    temporary = Path(name)
    try:
        try:
            _write_all(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass
    return task


def _write_all(fd: int, payload: bytes) -> None:
    """Write every byte to fd (os.write may legally return short writes)."""
    view = memoryview(payload)
    written = 0
    while written < len(view):
        chunk = os.write(fd, view[written:])
        if chunk <= 0:
            raise OSError("short write: os.write returned 0 bytes")
        written += chunk


@contextmanager
def _lock_file(handle: Any):
    """Cross-process file lock: flock on Unix, msvcrt.locking on Windows."""
    if fcntl is not None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return
    if msvcrt is not None:
        # msvcrt.locking locks bytes from the current position; ensure one byte.
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        try:
            handle.seek(0)
            if handle.read(1) == "":
                handle.seek(0)
                handle.write("0")
                handle.flush()
            handle.seek(0)
            yield
        finally:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        return
    # Last-resort single-process fallback (should not happen on supported OSes).
    yield


def _read_idempotency() -> dict[str, Any]:
    try:
        data = json.loads(_IDEMPOTENCY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_idempotency(data: dict[str, Any]) -> None:
    _IDEMPOTENCY_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(data, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    fd, name = tempfile.mkstemp(
        prefix=_IDEMPOTENCY_PATH.name + ".", suffix=".tmp", dir=str(_IDEMPOTENCY_PATH.parent)
    )
    temporary = Path(name)
    try:
        try:
            _write_all(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, _IDEMPOTENCY_PATH)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass


@contextmanager
def idempotency_guard():
    """Cross-process + cross-thread exclusive lock for idempotency check/create.

    Held by app/g4.py across lookup -> task write -> index record, so two
    concurrent uploads with the same idempotency key cannot create two jobs.
    """
    with _IDEMPOTENCY_THREAD_LOCK:
        _IDEMPOTENCY_PATH.parent.mkdir(parents=True, exist_ok=True)
        lock_path = _IDEMPOTENCY_PATH.with_suffix(".lock")
        with open(lock_path, "a+", encoding="utf-8") as handle:
            with _lock_file(handle):
                yield


def _lookup_locked(key: str) -> dict[str, Any] | None:
    if not isinstance(key, str) or not key:
        return None
    index = _read_idempotency()
    entry = index.get(key)
    if not isinstance(entry, dict):
        return None
    task_id = entry.get("job_id")
    if not isinstance(task_id, str) or not TASK_ID.match(task_id):
        index.pop(key, None)
        _write_idempotency(index)
        return None
    try:
        return _read(task_id)
    except TaskNotFound:
        index.pop(key, None)
        _write_idempotency(index)
        return None


def idempotency_lookup(key: str, *, locked: bool = False) -> dict[str, Any] | None:
    """Return the existing task for an idempotency key, or None."""
    if locked:
        return _lookup_locked(key)
    with idempotency_guard():
        return _lookup_locked(key)


def _record_locked(key: str, task_id: str, request_fingerprint: str) -> None:
    if not isinstance(key, str) or not key:
        return
    index = _read_idempotency()
    index[key] = {"job_id": task_id, "request_fingerprint": request_fingerprint}
    _write_idempotency(index)


def idempotency_record(
    key: str,
    task_id: str,
    request_fingerprint: str,
    *,
    locked: bool = False,
) -> None:
    if locked:
        _record_locked(key, task_id, request_fingerprint)
        return
    with idempotency_guard():
        _record_locked(key, task_id, request_fingerprint)


def _forget_locked(task_id: str) -> None:
    index = _read_idempotency()
    changed = False
    for key in [k for k, v in index.items() if isinstance(v, dict) and v.get("job_id") == task_id]:
        index.pop(key, None)
        changed = True
    if changed:
        _write_idempotency(index)


def idempotency_forget(task_id: str) -> None:
    with idempotency_guard():
        _forget_locked(task_id)


def create(
    *, preview: bool = False, fixture_id: str = classes.DEFAULT_FIXTURE_ID
) -> dict[str, Any]:
    """Create a draft task bound to one registry fixture (legacy id by default)."""
    fixture = snapshot(fixture_id)
    task_id = "tsk_" + secrets.token_hex(12)
    task = {
        "id": task_id,
        "fixture_id": fixture["fixture_id"],
        "defect_class": classes.defect_class(fixture["fixture_id"]),
        "phase": "preview" if preview else "draft",
        "demo": bool(preview),
        "created_at": _now(),
        "updated_at": _now(),
        "contract": fixture["contract"],
        "contract_revision": fixture["contract_revision"],
        "contract_sha256": fixture["contract_sha256"],
        "corpus": fixture["corpus"],
        "binary": fixture["binary"],
        "review_binding_digest": fixture["review_binding_digest"],
        "approval": {"approved": False},
        "execution": {"run_id": None, "status": "idle", "terminal": False, "reason_code": None},
        "idempotency": {},
    }
    return _write(task)


def list_tasks(limit: int = 50) -> list[dict[str, Any]]:
    _TASK_ROOT.mkdir(parents=True, exist_ok=True)
    tasks = []
    for path in sorted(
        _TASK_ROOT.glob("tsk_*.json"), key=lambda p: p.stat().st_mtime, reverse=True
    ):
        try:
            task = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        fallback = (
            datetime.fromtimestamp(path.stat().st_mtime, UTC).isoformat().replace("+00:00", "Z")
        )
        live = task.get("live_audit") if isinstance(task.get("live_audit"), dict) else {}
        execution = task.get("execution") if isinstance(task.get("execution"), dict) else {}
        g4 = task.get("g4") if isinstance(task.get("g4"), dict) else {}
        tasks.append(
            {
                key: task.get(key)
                for key in ("id", "fixture_id", "defect_class", "phase", "created_at")
            }
            | {
                "updated_at": task.get("updated_at") or fallback,
                "verdict": task.get("verdict"),
                "demo": bool(task.get("demo")),
                "execution": {
                    key: execution.get(key) for key in ("run_id", "status", "terminal", "pid")
                },
                "live_audit": {
                    key: live.get(key) for key in ("status", "started_at", "finished_at", "error")
                },
                "g4": {"binary_name": g4.get("binary_name")},
            }
        )
        if len(tasks) >= min(max(1, limit), 200):
            break
    return tasks


def delete(task_id: str) -> None:
    path = _path(task_id)
    try:
        path.unlink()
    except FileNotFoundError as error:
        raise TaskNotFound(task_id) from error
    idempotency_forget(task_id)


def get(task_id: str) -> dict[str, Any]:
    return _read(task_id)


def update(task: dict[str, Any]) -> dict[str, Any]:
    return _write(task)


def approve(
    task_id: str,
    expected_binding_digest: str,
    reviewer_label: str = "M2",
    plan_sha256: str | None = None,
    approval_mode: str | None = None,
) -> dict[str, Any]:
    task = _read(task_id)
    if expected_binding_digest != task["review_binding_digest"]:
        raise ValueError("stale_approval")
    if task["approval"].get("approved"):
        return task["approval"]
    task["approval"] = {
        "approved": True,
        "approved_at": _now(),
        "reviewer_label": reviewer_label or "M2",
        "binding_digest": task["review_binding_digest"],
    }
    if plan_sha256:
        task["approval"]["plan_sha256"] = plan_sha256
    if approval_mode:
        task["approval"]["approval_mode"] = approval_mode
    _write(task)
    return task["approval"]


def begin_start(task_id: str, expected_binding_digest: str, idempotency_key: str) -> dict[str, Any]:
    task = _read(task_id)
    if expected_binding_digest != task["review_binding_digest"]:
        raise ValueError("stale_approval")
    if not task["approval"].get("approved"):
        raise PermissionError("approval_required")
    if idempotency_key in task["idempotency"]:
        return task["idempotency"][idempotency_key]
    run_id = "run_" + secrets.token_hex(12)
    acknowledgement = {"run_id": run_id, "phase": "queued"}
    task["idempotency"][idempotency_key] = acknowledgement
    task["execution"] = {
        "run_id": run_id,
        "status": "queued",
        "terminal": False,
        "reason_code": None,
    }
    task["phase"] = "queued"
    _write(task)
    return acknowledgement


def set_execution(task_id: str, execution: dict[str, Any]) -> dict[str, Any]:
    task = _read(task_id)
    task["execution"] = execution
    task["phase"] = execution.get("status") or task["phase"]
    _write(task)
    return task
