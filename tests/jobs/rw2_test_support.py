"""Test-only stores/helpers for R-W2 reference model hardening (non-production)."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from pathlib import Path

from pipeline.jobs import rw2_claim_model as rw2


class SimulatedCrash(RuntimeError):
    pass


class FixedClock:
    def __init__(self, value: int = 1000) -> None:
        self.value = value

    def now(self) -> int:
        return self.value


class AllowAuth:
    def __init__(self, *, revoke_at_call: int | None = None) -> None:
        self.revoke_at_call = revoke_at_call
        self.calls = 0
        self.revoked = False

    def authorize(self, binding, approval_record, now):
        self.calls += 1
        if self.revoked or (self.revoke_at_call is not None and self.calls >= self.revoke_at_call):
            return rw2.AuthorizationDecision(
                False,
                binding.lineage_sha256(),
                binding.approval_binding_sha256,
                ("approval_revoked",),
            )
        return rw2.AuthorizationDecision(
            True, binding.lineage_sha256(), binding.approval_binding_sha256
        )


class ObservingExecutor:
    def __init__(self, *, status: str = "applied", raise_error: bool = False) -> None:
        self._lock = threading.Lock()
        self.status = status
        self.raise_error = raise_error
        self.calls: list[rw2.ApplyIntent] = []

    def apply(self, intent, binding):
        with self._lock:
            self.calls.append(intent)
        if self.raise_error:
            raise RuntimeError("simulated_executor_failure")
        return rw2.ExecutionOutcome(self.status, intent.operation_id, "digest-fixture")


class CrashOnce:
    def __init__(self, point: str) -> None:
        self.point = point
        self.triggered = False

    def hit(self, point: str) -> None:
        if point == self.point and not self.triggered:
            self.triggered = True
            raise SimulatedCrash(point)


def make_binding(job_id: str = "tsk_0123456789abcdef", contract: str = "c" * 64):
    return rw2.JobExecutionBinding(
        job_id=job_id,
        job_request_fingerprint="f" * 64,
        contract_sha256=contract,
        case_set_sha256="a" * 64,
        strategy_sha256="b" * 64,
        approval_binding_sha256="d" * 64,
        policy_sha256="e" * 64,
    )


class InMemoryClaimStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, rw2.ClaimRecord] = {}

    def load(self, job_id: str):
        with self._lock:
            return self._records.get(job_id)

    def compare_and_set(self, job_id, expected_version, new_record):
        with self._lock:
            current = self._records.get(job_id)
            if expected_version is None:
                if current is not None:
                    return False, current
            elif current is None or current.version != expected_version:
                return False, current  # type: ignore[return-value]
            self._records[job_id] = new_record
            return True, new_record


class JsonFileClaimStore:
    """Test-only atomic JSON-file store; NOT a production database adapter."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.fail_writes = False

    def _path(self, job_id: str) -> Path:
        digest = hashlib.sha256(job_id.encode("utf-8")).hexdigest()
        return self.root / (digest + ".json")

    def load(self, job_id: str):
        with self._lock:
            path = self._path(job_id)
            if not path.exists():
                return None
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise rw2.Rw2StoreError("store_corrupt:" + job_id) from exc
            try:
                return rw2.deserialize_record(payload)
            except rw2.InvariantError as exc:
                raise rw2.Rw2StoreError("store_record_invalid:" + job_id) from exc

    def compare_and_set(self, job_id, expected_version, new_record):
        with self._lock:
            if self.fail_writes:
                raise rw2.Rw2StoreError("simulated_disk_full")
            current = self.load(job_id)
            if expected_version is None:
                if current is not None:
                    return False, current
            elif current is None or current.version != expected_version:
                return False, current  # type: ignore[return-value]
            payload = rw2.serialize_record(new_record)
            path = self._path(job_id)
            tmp = path.with_name(path.name + ".tmp." + str(threading.get_ident()))
            try:
                with tmp.open("w", encoding="utf-8") as handle:
                    handle.write(rw2.canonical_json(payload))
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp, path)
            except OSError as exc:
                try:
                    if tmp.exists():
                        tmp.unlink()
                except OSError:
                    pass
                raise rw2.Rw2StoreError("simulated_write_failure:" + job_id) from exc
            return True, new_record


def coordinator(store, auth, executor, clock, **kwargs):
    return rw2.ClaimCoordinator(
        store=store,
        authorization=auth,
        executor=executor,
        clock=clock,
        **kwargs,
    )
