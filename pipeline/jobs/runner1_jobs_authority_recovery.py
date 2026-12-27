"""Jobs authoritative approval/Service Guard adapter for Runner-2 recovery gate.

module:jobs. Recovery re-queries CURRENT authorization from the Jobs canonical
SQLiteClaimStore / Service Guard approval authority on every recovery and
pre-apply recheck. Persisted APPROVED values and local-only fixtures are never
trusted as current authorization.

This module is an adapter, not a production trust root: no production keys, no
durable outbox and no exactly-once claim. The local composition/recovery bridge
lives in test-only fixtures under tests/jobs/fixtures.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pipeline.jobs import repair_runner_recovery as rg
from pipeline.jobs.service_guard_store import (
    ServiceGuardStoreError,
    SQLiteClaimStore,
)


def _iso(epoch: int | None) -> str:
    if epoch is None:
        return "2099-01-01T00:00:00Z"
    return datetime.fromtimestamp(int(epoch), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def binding_sha256_for_intent(intent: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(
            {
                k: intent.get(k)
                for k in (
                    "job_id",
                    "request_fingerprint",
                    "binary_sha256",
                    "contract_sha256",
                    "defect_class",
                    "policy_revision",
                )
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()


class JobsAuthorityUnavailable(RuntimeError):
    pass


class JobsAuthorityApprovalSource:
    """Re-query current canonical approval for one job from Jobs SQLite authority.

    expected_record_sha256 / expected_binding_sha256 are the persisted intent's
    bindings; mismatch is returned as a fail-closed record/state, never accepted.
    """

    def __init__(
        self,
        root: str | Path,
        *,
        intent: Mapping[str, Any],
        expected_record_sha256: str | None = None,
        expected_binding_sha256: str | None = None,
        now_epoch: int = 100,
        store: SQLiteClaimStore | None = None,
    ):
        self.root = Path(root)
        self.intent = dict(intent)
        self.job_id = str(intent.get("job_id") or "")
        self.expected_record_sha256 = expected_record_sha256 or intent.get(
            "canonical_approval_record_sha256"
        )
        self.expected_binding_sha256 = expected_binding_sha256 or binding_sha256_for_intent(intent)
        self.now_epoch = int(now_epoch)
        self.store = store or SQLiteClaimStore(self.root)
        self.calls = 0

    def _base_record(self, *, status: str, expires_at: int | None = None) -> dict[str, Any]:
        rec = {
            "approval_id": "jobs-canonical-" + self.job_id,
            "job_id": self.intent.get("job_id"),
            "request_fingerprint": self.intent.get("request_fingerprint"),
            "status": status,
            "valid": status in ("active", "approved"),
            "expires_at": _iso(expires_at),
            "binary_sha256": self.intent.get("binary_sha256"),
            "contract_sha256": self.intent.get("contract_sha256"),
            "defect_class": self.intent.get("defect_class"),
            "policy_revision": self.intent.get("policy_revision"),
            "authority": "jobs_sqlite_service_guard",
        }
        rec["record_sha256"] = rg.approval_record_sha256(rec)
        return rec

    def preview(self) -> dict[str, Any]:
        self.calls += 1
        try:
            active = self.store.active_approval(self.job_id)
            rows = self.store.approvals_for_job(self.job_id)
        except (sqlite3.Error, OSError) as exc:
            raise JobsAuthorityUnavailable(type(exc).__name__ + ":" + str(exc)[:100]) from exc
        except ServiceGuardStoreError as exc:
            code = exc.code
            if code in ("authorization_revoked", "approval_revoked"):
                return self._base_record(status="revoked")
            if code == "approval_superseded":
                return self._base_record(status="superseded")
            if code == "approval_expired":
                return self._base_record(status="expired")
            if code in ("approval_binding_mismatch", "approval_invalid", "store_corrupt"):
                return self._base_record(status="binding_mismatch")
            if code in ("approval_not_registered", "approval_not_active"):
                return self._base_record(status="missing")
            raise JobsAuthorityUnavailable(code + ":" + exc.detail) from exc
        if active is None:
            statuses = [str(r.get("status", "")) for r in rows]
            if "REVOKED" in statuses:
                return self._base_record(status="revoked")
            if "SUPERSEDED" in statuses:
                return self._base_record(status="superseded")
            return self._base_record(status="missing")
        # A specific persisted record that is now older/superseded is not current authorization.
        if self.expected_record_sha256 is not None:
            for row in rows:
                if (
                    row.get("approval_record_sha256") == self.expected_record_sha256
                    and row.get("status") != "APPROVED"
                ):
                    return self._base_record(
                        status="revoked" if row.get("status") == "REVOKED" else "superseded"
                    )
        if active.get("expires_at") is not None and self.now_epoch >= int(active["expires_at"]):
            return self._base_record(status="expired", expires_at=active.get("expires_at"))
        if active.get("binding_sha256") != self.expected_binding_sha256:
            rec = self._base_record(status="active", expires_at=active.get("expires_at"))
            rec["binary_sha256"] = "f" * 64  # explicit binding mismatch marker, fail closed
            rec["record_sha256"] = rg.approval_record_sha256(rec)
            return rec
        if (
            self.expected_record_sha256 is not None
            and active.get("approval_record_sha256") != self.expected_record_sha256
        ):
            rec = self._base_record(status="active", expires_at=active.get("expires_at"))
            rec["approval_id"] = (
                "record-mismatch-" + str(active.get("approval_record_sha256", ""))[:12]
            )
            rec["record_sha256"] = rg.approval_record_sha256(rec)
            return rec
        return self._base_record(status="active", expires_at=active.get("expires_at"))

    def __call__(self, query: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return self.preview()


class JobsAuthorityKeyConflictAuthority:
    """Key-conflict authority reminder: no separate key store in this seam.

    Canonical Service Guard claim/intent path is the authority; this adapter only
    records that the seam must not invent a local key->content authority.
    """

    def __init__(self, store: SQLiteClaimStore):
        self.store = store

    def approvals_for(self, job_id: str) -> list[dict[str, Any]]:
        return self.store.approvals_for_job(job_id)

