"""Test-only cross-process file store and workers for R-W2 storage conformance."""

from __future__ import annotations

import json
import os
from pathlib import Path

from pipeline.jobs import rw2_claim_model as rw2
from tests.jobs import rw2_test_support as support

try:
    import fcntl  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

HAVE_FCNTL = fcntl is not None


def make_record(job_id: str, owner: str, *, version: int = 1, token: int = 1):
    binding = support.make_binding(job_id=job_id)
    claim_id = "clm_" + rw2.sha256_hex(job_id + chr(10) + binding.lineage_sha256())[:16]
    attempt_id = "att_" + rw2.sha256_hex(f"{claim_id}:{token}")[:16]
    record = rw2.ClaimRecord(
        claim_id=claim_id,
        job_id=job_id,
        binding=binding,
        state=rw2.ClaimState.CLAIMED,
        owner_id=owner,
        fencing_token=token,
        lease_ttl_s=60,
        lease_expires_at=1060,
        version=version,
        attempt_id=attempt_id,
    )
    rw2.validate_record(record)
    return record


class CrossProcessJsonFileStore:
    """Test-only atomic JSON store with flock serialization (NOT production DB)."""

    def __init__(self, root: Path, *, failpoint: str | None = None) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.failpoint = failpoint
        self.events: list[str] = []

    def _path(self, job_id: str) -> Path:
        return self.root / (rw2.sha256_hex(job_id) + ".json")

    def _lock(self):
        if fcntl is None:
            raise rw2.Rw2StoreError("fcntl_unavailable")
        handle = open(self.root / "store.lock", "a+")
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        return handle

    def _read_unlocked(self, job_id: str):
        path = self._path(job_id)
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            return rw2.deserialize_record(payload)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError, rw2.InvariantError) as exc:
            raise rw2.Rw2StoreError("store_corrupt:" + job_id) from exc

    def load(self, job_id: str):
        handle = self._lock()
        try:
            return self._read_unlocked(job_id)
        finally:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()

    def compare_and_set(self, job_id, expected_version, new_record):
        handle = self._lock()
        try:
            current = self._read_unlocked(job_id)
            if expected_version is None:
                if current is not None:
                    return False, current
            elif current is None or current.version != expected_version:
                return False, current  # type: ignore[return-value]
            path = self._path(job_id)
            tmp = path.with_name(path.name + ".tmp." + str(os.getpid()))
            with tmp.open("w", encoding="utf-8") as fp:
                fp.write(rw2.canonical_json(rw2.serialize_record(new_record)))
                fp.write("\n")
                fp.flush()
                os.fsync(fp.fileno())
            self.events.append("temp_fsync")
            if self.failpoint == "before_rename":
                os._exit(17)
            os.replace(tmp, path)
            self.events.append("replace")
            if self.failpoint == "after_rename":
                os._exit(18)
            dir_fd = os.open(self.root, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            self.events.append("dir_fsync")
            return True, new_record
        finally:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()


def _write_out(out_path: str, payload: dict) -> None:
    Path(out_path).write_text(json.dumps(payload), encoding="utf-8")


def mp_create_worker(root: str, job_id: str, owner: str, out_path: str) -> None:
    store = CrossProcessJsonFileStore(Path(root))
    candidate = make_record(job_id, owner)
    ok, current = store.compare_and_set(job_id, None, candidate)
    _write_out(
        out_path,
        {
            "ok": ok,
            "owner": current.owner_id if current else None,
            "version": current.version if current else None,
        },
    )


def mp_cas_worker(root: str, job_id: str, owner: str, expected_version: int, out_path: str) -> None:
    store = CrossProcessJsonFileStore(Path(root))
    token = expected_version + 1
    candidate = make_record(job_id, owner, version=expected_version + 1, token=token)
    ok, current = store.compare_and_set(job_id, expected_version, candidate)
    _write_out(
        out_path,
        {
            "ok": ok,
            "owner": current.owner_id if current else None,
            "version": current.version if current else None,
            "token": current.fencing_token if current else None,
        },
    )


def mp_crash_worker(
    root: str, job_id: str, owner: str, expected_version: int, failpoint: str
) -> None:
    store = CrossProcessJsonFileStore(Path(root), failpoint=failpoint)
    candidate = make_record(job_id, owner, version=expected_version + 1, token=expected_version + 1)
    store.compare_and_set(job_id, expected_version, candidate)


def mp_submit_worker(root: str, job_id: str, owner: str, out_path: str) -> None:
    store = CrossProcessJsonFileStore(Path(root))
    binding = support.make_binding(job_id=job_id)
    result = support.coordinator(
        store, support.AllowAuth(), support.ObservingExecutor(), support.FixedClock(1000)
    ).submit(binding, {"approval_id": "test-only"}, owner)
    _write_out(
        out_path,
        {"ok": result.ok, "state": result.state, "executor_invoked": result.executor_invoked},
    )


class TransactionalMemoryStore:
    """Test-only transaction double: commit rolls back atomically; no partial write."""

    def __init__(self, *, fail_commit: bool = False) -> None:
        self.records: dict[str, rw2.ClaimRecord] = {}
        self.fail_commit = fail_commit
        self._staged: tuple[str, int | None, rw2.ClaimRecord] | None = None

    def load(self, job_id: str):
        return self.records.get(job_id)

    def begin(self, job_id: str, expected_version: int | None, new_record: rw2.ClaimRecord) -> None:
        self._staged = (job_id, expected_version, new_record)

    def commit(self) -> bool:
        assert self._staged is not None
        job_id, expected_version, new_record = self._staged
        current = self.records.get(job_id)
        if expected_version is None:
            if current is not None:
                self._staged = None
                return False
        elif current is None or current.version != expected_version:
            self._staged = None
            return False
        if self.fail_commit:
            self._staged = None
            raise rw2.Rw2StoreError("transaction_commit_failed")
        self.records[job_id] = new_record
        self._staged = None
        return True

    def rollback(self) -> None:
        self._staged = None
