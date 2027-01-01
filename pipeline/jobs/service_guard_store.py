"""SQLite-backed durable authority store for the Jobs Service Guard.

Implements the D3-D7 host-side SQLite claim/intent/audit store authorized by
M1 on 2026-12-24. This module is intentionally narrow: one row per job, store
generated monotonic fencing tokens, CAS transitions, append-only audit, and
fail-closed corruption handling. It is not a production trust root or signing
authority, and it does not prove exactly-once external side effects.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from pipeline.jobs.canonical import canonical_json, sha256_hex

SCHEMA_VERSION = 2
APPROVAL_STATUSES = ("APPROVED", "REVOKED", "SUPERSEDED")
STATES = (
    "PREPARED",
    "CLAIMED",
    "APPLY_INTENT_DURABLE",
    "APPLYING",
    "COMMITTED",
    "TERMINAL",
    "OUTCOME_UNKNOWN",
    "QUARANTINED",
)
_POST_INTENT = {
    "APPLY_INTENT_DURABLE",
    "APPLYING",
    "COMMITTED",
    "TERMINAL",
    "OUTCOME_UNKNOWN",
    "QUARANTINED",
}
_RECONCILE_RESOLUTIONS = {
    "applied_observed",
    "no_apply_observed",
    "unknown_accepted",
}
_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_JOB_ID = re.compile(r"^tsk_[a-f0-9]{16,24}$")
_CLAIM_ID = re.compile(r"^clm_[a-f0-9]{16,32}$")
_MAX_OUTCOME_BYTES = 4 * 1024 * 1024


class ServiceGuardStoreError(RuntimeError):
    """A durable guard store operation failed closed."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code
        self.detail = detail or code


class ClaimConflict(ServiceGuardStoreError):
    """A claim could not be acquired because another owner/state exists."""

    def __init__(self, code: str, record: dict[str, Any] | None = None, detail: str = "") -> None:
        super().__init__(code, detail)
        self.record = record


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[a-f0-9]{64}", value))


def _now_int() -> int:
    return int(time.time())


def _parse_expiry(value: Any) -> int | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ServiceGuardStoreError("approval_invalid", "invalid approval expiry")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ServiceGuardStoreError("approval_invalid", "invalid approval expiry") from exc
    if parsed.tzinfo is None:
        raise ServiceGuardStoreError("approval_invalid", "approval expiry must include timezone")
    return int(parsed.timestamp())


def _approval_record(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    if not _JOB_ID.fullmatch(str(data.get("job_id") or "")):
        raise ServiceGuardStoreError("store_corrupt", "invalid approval job_id")
    for key in (
        "binding_sha256",
        "approval_binding_sha256",
        "approval_record_sha256",
    ):
        if not _is_sha(data.get(key)):
            raise ServiceGuardStoreError("store_corrupt", f"invalid approval {key}")
    if data.get("status") not in APPROVAL_STATUSES:
        raise ServiceGuardStoreError("store_corrupt", "invalid approval status")
    for key in ("revision", "issued_at", "updated_at", "revocation_epoch"):
        if not isinstance(data.get(key), int) or data[key] < 0:
            raise ServiceGuardStoreError("store_corrupt", f"invalid approval {key}")
    if data.get("expires_at") is not None and (
        not isinstance(data["expires_at"], int) or data["expires_at"] < 0
    ):
        raise ServiceGuardStoreError("store_corrupt", "invalid approval expires_at")
    if data.get("revoked_at") is not None and (
        not isinstance(data["revoked_at"], int) or data["revoked_at"] < 0
    ):
        raise ServiceGuardStoreError("store_corrupt", "invalid approval revoked_at")
    if not isinstance(data.get("approval_json"), str) or not isinstance(
        data.get("approval_version"), str
    ):
        raise ServiceGuardStoreError("store_corrupt", "invalid approval payload")
    try:
        parsed = json.loads(data["approval_json"])
    except json.JSONDecodeError as exc:
        raise ServiceGuardStoreError("store_corrupt", "invalid approval JSON") from exc
    parsed_json = canonical_json(parsed) if isinstance(parsed, dict) else None
    if parsed_json is None or sha256_hex(parsed_json) != data["approval_record_sha256"]:
        raise ServiceGuardStoreError("store_corrupt", "approval record digest mismatch")
    if parsed_json != data["approval_json"]:
        raise ServiceGuardStoreError("store_corrupt", "approval JSON is not canonical")
    return data


def _record(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    try:
        data["reason_codes"] = json.loads(data.get("reason_codes") or "[]")
    except (TypeError, json.JSONDecodeError) as exc:
        raise ServiceGuardStoreError("store_corrupt", "invalid reason_codes") from exc
    if not isinstance(data["reason_codes"], list):
        raise ServiceGuardStoreError("store_corrupt", "reason_codes is not a list")
    if data.get("state") not in STATES:
        raise ServiceGuardStoreError("store_corrupt", "unknown claim state")
    if not _JOB_ID.fullmatch(str(data.get("job_id") or "")):
        raise ServiceGuardStoreError("store_corrupt", "invalid job_id")
    if not _CLAIM_ID.fullmatch(str(data.get("claim_id") or "")):
        raise ServiceGuardStoreError("store_corrupt", "invalid claim_id")
    for key in ("version", "fencing_token", "revocation_epoch", "approval_revision"):
        if not isinstance(data.get(key), int) or data[key] < 0:
            raise ServiceGuardStoreError("store_corrupt", f"invalid {key}")
    for key in ("binding_sha256", "approval_record_sha256", "approval_binding_sha256"):
        if not _is_sha(data.get(key)):
            raise ServiceGuardStoreError("store_corrupt", f"invalid {key}")
    return data


def _sqlite_code(exc: sqlite3.Error) -> tuple[str, str]:
    text = str(exc).lower()
    if "unique constraint" in text or "constraint failed" in text:
        return "claim_conflict", str(exc)
    if "locked" in text or "busy" in text:
        return "store_busy", str(exc)
    if "malformed" in text or "corrupt" in text or "not a database" in text:
        return "store_corrupt", str(exc)
    return "store_unavailable", str(exc)


class SQLiteClaimStore:
    """One authoritative SQLite store at root/var/jobs/service_guard.sqlite3.

    No in-process lock or fcntl JSON lock is used as a safety proof. All state
    changes use BEGIN IMMEDIATE and SQLite UNIQUE/PRIMARY KEY constraints.
    """

    def __init__(self, root: str | Path, *, db_path: str | Path | None = None) -> None:
        self.root = Path(root).resolve()
        self.path = (
            Path(db_path).resolve()
            if db_path is not None
            else self.root / "var" / "jobs" / "service_guard.sqlite3"
        )
        self._initialized = False

    # -- connection / schema ------------------------------------------------
    def _ensure_dirs(self) -> None:
        jobs_dir = self.path.parent
        var_dir = jobs_dir.parent
        for candidate in (var_dir, jobs_dir):
            try:
                info = candidate.lstat()
            except FileNotFoundError:
                candidate.mkdir(mode=0o700, parents=True, exist_ok=True)
                info = candidate.lstat()
            except OSError as exc:
                raise ServiceGuardStoreError("store_unavailable", str(exc)) from exc
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise ServiceGuardStoreError(
                    "store_corrupt", "guard directory is not a real directory"
                )
            try:
                os.chmod(candidate, 0o700)
            except OSError:
                pass
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ServiceGuardStoreError("store_unavailable", str(exc)) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ServiceGuardStoreError("store_corrupt", "guard database is not a regular file")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _open(self) -> sqlite3.Connection:
        self._ensure_dirs()
        try:
            conn = sqlite3.connect(
                str(self.path),
                timeout=5.0,
                isolation_level=None,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA synchronous = FULL")
            conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.Error as exc:
            code, detail = _sqlite_code(exc)
            raise ServiceGuardStoreError(code, detail) from exc
        except OSError as exc:
            raise ServiceGuardStoreError("store_unavailable", str(exc)) from exc
        return conn

    def _schema_objects(self, conn: sqlite3.Connection) -> set[str]:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table','trigger','index') "
            "AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        return {str(row["name"]) for row in rows}

    @staticmethod
    def _v1_objects() -> set[str]:
        return {
            "schema_migrations",
            "claims",
            "fencing_counters",
            "approval_epochs",
            "revoked_approvals",
            "audit_events",
            "audit_events_job_idx",
            "audit_events_no_update",
            "audit_events_no_delete",
            "claims_terminal_no_update",
            "claims_no_delete",
        }

    @classmethod
    def _v2_objects(cls) -> set[str]:
        return cls._v1_objects() | {
            "approvals",
            "approvals_no_delete",
            "approvals_immutable_fields",
            "approvals_status_transition",
            "one_active_approval_per_job",
            "approvals_job_revision_idx",
        }

    def _create_schema(self, conn: sqlite3.Connection, now: int) -> None:
        statements = (
            """CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at INTEGER NOT NULL
            )""",
            """CREATE TABLE approval_epochs (
                job_id TEXT PRIMARY KEY,
                revocation_epoch INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                actor TEXT,
                reason TEXT,
                evidence_digest TEXT,
                revoked_approval_binding_sha256 TEXT,
                revoked_approval_record_sha256 TEXT
            )""",
            """CREATE TABLE fencing_counters (
                job_id TEXT PRIMARY KEY,
                last_token INTEGER NOT NULL
            )""",
            """CREATE TABLE revoked_approvals (
                job_id TEXT NOT NULL,
                approval_binding_sha256 TEXT NOT NULL,
                approval_record_sha256 TEXT NOT NULL,
                revocation_epoch INTEGER NOT NULL,
                revoked_at INTEGER NOT NULL,
                actor TEXT NOT NULL,
                reason TEXT NOT NULL,
                evidence_digest TEXT NOT NULL,
                PRIMARY KEY (job_id, approval_binding_sha256, approval_record_sha256)
            )""",
            """CREATE TABLE approvals (
                job_id TEXT NOT NULL,
                approval_binding_sha256 TEXT NOT NULL,
                approval_record_sha256 TEXT NOT NULL,
                binding_sha256 TEXT NOT NULL,
                approval_json TEXT NOT NULL,
                approval_version TEXT NOT NULL,
                revision INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('APPROVED','REVOKED','SUPERSEDED')),
                issued_at INTEGER NOT NULL,
                expires_at INTEGER,
                updated_at INTEGER NOT NULL,
                revoked_at INTEGER,
                revocation_epoch INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (job_id, approval_binding_sha256, approval_record_sha256)
            )""",
            """CREATE TABLE claims (
                job_id TEXT PRIMARY KEY,
                claim_id TEXT NOT NULL UNIQUE,
                state TEXT NOT NULL,
                version INTEGER NOT NULL,
                fencing_token INTEGER NOT NULL,
                owner_id TEXT,
                lease_ttl_s INTEGER,
                lease_expires_at INTEGER,
                binding_sha256 TEXT NOT NULL,
                approval_record_sha256 TEXT NOT NULL,
                approval_binding_sha256 TEXT NOT NULL,
                approval_version TEXT NOT NULL,
                approval_revision INTEGER NOT NULL DEFAULT 0,
                revocation_epoch INTEGER NOT NULL,
                intent_sha256 TEXT,
                operation_id TEXT,
                idempotency_key TEXT,
                attempt_id TEXT,
                candidate_sha256 TEXT,
                outcome_sha256 TEXT,
                outcome_json TEXT,
                reason_codes TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                terminal_at INTEGER,
                reconciled_by TEXT
            )""",
            """CREATE TABLE audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT NOT NULL,
                claim_id TEXT,
                event_type TEXT NOT NULL,
                from_state TEXT,
                to_state TEXT,
                version INTEGER,
                fencing_token INTEGER,
                actor TEXT,
                owner_id TEXT,
                operation_id TEXT,
                payload_sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )""",
            "CREATE INDEX audit_events_job_idx ON audit_events(job_id, id)",
            "CREATE UNIQUE INDEX one_active_approval_per_job ON approvals(job_id) "
            "WHERE status = 'APPROVED'",
            "CREATE INDEX approvals_job_revision_idx ON approvals(job_id, revision)",
            """CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
            BEGIN SELECT RAISE(ABORT, 'approvals are durable; delete is forbidden'); END""",
            """CREATE TRIGGER approvals_immutable_fields BEFORE UPDATE ON approvals
            WHEN NEW.job_id IS NOT OLD.job_id
              OR NEW.approval_binding_sha256 IS NOT OLD.approval_binding_sha256
              OR NEW.approval_record_sha256 IS NOT OLD.approval_record_sha256
              OR NEW.binding_sha256 IS NOT OLD.binding_sha256
              OR NEW.approval_json IS NOT OLD.approval_json
              OR NEW.approval_version IS NOT OLD.approval_version
              OR NEW.revision IS NOT OLD.revision
              OR NEW.issued_at IS NOT OLD.issued_at
              OR NEW.expires_at IS NOT OLD.expires_at
            BEGIN SELECT RAISE(ABORT, 'approval immutable fields cannot change'); END""",
            """CREATE TRIGGER approvals_status_transition BEFORE UPDATE OF status ON approvals
            WHEN NOT (
                (OLD.status = 'APPROVED' AND NEW.status IN ('REVOKED','SUPERSEDED'))
                OR OLD.status = NEW.status
            )
            BEGIN SELECT RAISE(ABORT, 'invalid approval status transition'); END""",
            """CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END""",
            """CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END""",
            """CREATE TRIGGER claims_terminal_no_update BEFORE UPDATE ON claims
            WHEN OLD.state = 'TERMINAL'
            BEGIN SELECT RAISE(ABORT, 'terminal claim is immutable'); END""",
            """CREATE TRIGGER claims_no_delete BEFORE DELETE ON claims
            BEGIN SELECT RAISE(ABORT, 'claims are durable; delete is forbidden'); END""",
        )
        for statement in statements:
            conn.execute(statement)
        conn.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
            (SCHEMA_VERSION, now),
        )

    def _verify_columns(self, conn: sqlite3.Connection) -> None:
        required_columns = {
            "claims": {
                "job_id",
                "claim_id",
                "state",
                "version",
                "fencing_token",
                "owner_id",
                "lease_ttl_s",
                "lease_expires_at",
                "binding_sha256",
                "approval_record_sha256",
                "approval_binding_sha256",
                "approval_version",
                "approval_revision",
                "revocation_epoch",
                "intent_sha256",
                "operation_id",
                "idempotency_key",
                "attempt_id",
                "candidate_sha256",
                "outcome_sha256",
                "outcome_json",
                "reason_codes",
                "created_at",
                "updated_at",
                "terminal_at",
                "reconciled_by",
            },
            "approval_epochs": {
                "job_id",
                "revocation_epoch",
                "updated_at",
                "actor",
                "reason",
                "evidence_digest",
                "revoked_approval_binding_sha256",
                "revoked_approval_record_sha256",
            },
            "audit_events": {
                "id",
                "job_id",
                "claim_id",
                "event_type",
                "from_state",
                "to_state",
                "version",
                "fencing_token",
                "actor",
                "owner_id",
                "operation_id",
                "payload_sha256",
                "payload_json",
                "created_at",
            },
            "revoked_approvals": {
                "job_id",
                "approval_binding_sha256",
                "approval_record_sha256",
                "revocation_epoch",
                "revoked_at",
                "actor",
                "reason",
                "evidence_digest",
            },
            "approvals": {
                "job_id",
                "approval_binding_sha256",
                "approval_record_sha256",
                "binding_sha256",
                "approval_json",
                "approval_version",
                "revision",
                "status",
                "issued_at",
                "expires_at",
                "updated_at",
                "revoked_at",
                "revocation_epoch",
            },
        }
        for table, columns in required_columns.items():
            existing = {
                str(row["name"])
                for row in conn.execute("PRAGMA table_info(" + table + ")").fetchall()
            }
            missing = columns - existing
            if missing:
                raise ServiceGuardStoreError(
                    "migration_failed",
                    f"guard table {table} is missing required columns: {sorted(missing)}",
                )

    def _versions(self, conn: sqlite3.Connection) -> list[int]:
        try:
            rows = conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
        except sqlite3.Error as exc:
            raise ServiceGuardStoreError(
                "migration_failed", f"schema_migrations unreadable: {exc}"
            ) from exc
        return [int(row["version"]) for row in rows]

    def _migrate_v1_to_v2(self, conn: sqlite3.Connection, now: int) -> None:
        # Each statement is executed directly under the caller's explicit
        # BEGIN IMMEDIATE transaction; executescript() is deliberately not used
        # because it may implicitly commit.
        statements = (
            """CREATE TABLE approvals (
                job_id TEXT NOT NULL,
                approval_binding_sha256 TEXT NOT NULL,
                approval_record_sha256 TEXT NOT NULL,
                binding_sha256 TEXT NOT NULL,
                approval_json TEXT NOT NULL,
                approval_version TEXT NOT NULL,
                revision INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('APPROVED','REVOKED','SUPERSEDED')),
                issued_at INTEGER NOT NULL,
                expires_at INTEGER,
                updated_at INTEGER NOT NULL,
                revoked_at INTEGER,
                revocation_epoch INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (job_id, approval_binding_sha256, approval_record_sha256)
            )""",
            "CREATE UNIQUE INDEX one_active_approval_per_job ON approvals(job_id) "
            "WHERE status = 'APPROVED'",
            "CREATE INDEX approvals_job_revision_idx ON approvals(job_id, revision)",
            """CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
            BEGIN SELECT RAISE(ABORT, 'approvals are durable; delete is forbidden'); END""",
            """CREATE TRIGGER approvals_immutable_fields BEFORE UPDATE ON approvals
            WHEN NEW.job_id IS NOT OLD.job_id
              OR NEW.approval_binding_sha256 IS NOT OLD.approval_binding_sha256
              OR NEW.approval_record_sha256 IS NOT OLD.approval_record_sha256
              OR NEW.binding_sha256 IS NOT OLD.binding_sha256
              OR NEW.approval_json IS NOT OLD.approval_json
              OR NEW.approval_version IS NOT OLD.approval_version
              OR NEW.revision IS NOT OLD.revision
              OR NEW.issued_at IS NOT OLD.issued_at
              OR NEW.expires_at IS NOT OLD.expires_at
            BEGIN SELECT RAISE(ABORT, 'approval immutable fields cannot change'); END""",
            """CREATE TRIGGER approvals_status_transition BEFORE UPDATE OF status ON approvals
            WHEN NOT (
                (OLD.status = 'APPROVED' AND NEW.status IN ('REVOKED','SUPERSEDED'))
                OR OLD.status = NEW.status
            )
            BEGIN SELECT RAISE(ABORT, 'invalid approval status transition'); END""",
        )
        for statement in statements:
            conn.execute(statement)
        conn.execute(
            "ALTER TABLE claims ADD COLUMN approval_revision INTEGER NOT NULL DEFAULT 0"
        )
        conn.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
            (SCHEMA_VERSION, now),
        )

    def _verify_current_schema(self, conn: sqlite3.Connection, objects: set[str]) -> None:
        if not self._v2_objects().issubset(objects):
            raise ServiceGuardStoreError(
                "migration_failed", "guard v2 schema is incomplete or unknown"
            )
        self._verify_columns(conn)

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        objects = self._schema_objects(conn)
        if not objects:
            try:
                conn.execute("BEGIN IMMEDIATE")
                if not self._schema_objects(conn):
                    self._create_schema(conn, _now_int())
                    conn.execute("COMMIT")
                    self._initialized = True
                    return
                conn.execute("ROLLBACK")
            except sqlite3.Error as exc:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                # Another process may have created or migrated the schema while
                # we waited. Re-read below; only a complete v2 schema is accepted.
                objects = self._schema_objects(conn)
                if not objects:
                    code, detail = _sqlite_code(exc)
                    raise ServiceGuardStoreError(
                        "migration_failed", f"{code}: {detail}"
                    ) from exc
            objects = self._schema_objects(conn)
        if not self._v1_objects().issubset(objects):
            raise ServiceGuardStoreError(
                "migration_failed", "guard schema is incomplete or unknown"
            )
        versions = self._versions(conn)
        if versions in ([SCHEMA_VERSION], [1, SCHEMA_VERSION]):
            self._verify_current_schema(conn, objects)
            self._initialized = True
            return
        if versions != [1]:
            raise ServiceGuardStoreError(
                "migration_failed", f"unsupported guard schema versions: {versions}"
            )
        # Explicit v1 -> v2 migration under one BEGIN IMMEDIATE transaction.
        try:
            conn.execute("BEGIN IMMEDIATE")
            objects = self._schema_objects(conn)
            versions = self._versions(conn)
            if versions == [1]:
                if not self._v1_objects().issubset(objects):
                    raise ServiceGuardStoreError(
                        "migration_failed", "guard v1 schema is incomplete or unknown"
                    )
                self._migrate_v1_to_v2(conn, _now_int())
                objects = self._schema_objects(conn)
                versions = self._versions(conn)
            if versions in ([SCHEMA_VERSION], [1, SCHEMA_VERSION]):
                self._verify_current_schema(conn, objects)
                conn.execute("COMMIT")
                self._initialized = True
                return
            raise ServiceGuardStoreError(
                "migration_failed", f"unsupported guard schema versions: {versions}"
            )
        except ServiceGuardStoreError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            code, detail = _sqlite_code(exc)
            raise ServiceGuardStoreError(
                "migration_failed", f"{code}: {detail}"
            ) from exc

    def initialize(self) -> dict[str, Any]:
        conn = self._open()
        try:
            self._ensure_schema(conn)
            return {"schema_version": SCHEMA_VERSION, "path": str(self.path)}
        finally:
            conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._open()
        try:
            self._ensure_schema(conn)
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            code, detail = _sqlite_code(exc)
            if code == "claim_conflict":
                raise ClaimConflict(code, detail=detail) from exc
            raise ServiceGuardStoreError(code, detail) from exc
        finally:
            conn.close()

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        conn = self._open()
        try:
            self._ensure_schema(conn)
            yield conn
        except sqlite3.Error as exc:
            code, detail = _sqlite_code(exc)
            raise ServiceGuardStoreError(code, detail) from exc
        finally:
            conn.close()

    # -- audit / helpers ----------------------------------------------------
    def _audit(
        self,
        conn: sqlite3.Connection,
        *,
        job_id: str,
        claim_id: str | None,
        event_type: str,
        from_state: str | None,
        to_state: str | None,
        version: int | None,
        fencing_token: int | None,
        actor: str | None,
        owner_id: str | None,
        operation_id: str | None,
        payload: dict[str, Any],
        now: int,
    ) -> None:
        payload_json = canonical_json(payload)
        conn.execute(
            """
            INSERT INTO audit_events(
                job_id, claim_id, event_type, from_state, to_state, version,
                fencing_token, actor, owner_id, operation_id, payload_sha256,
                payload_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job_id,
                claim_id,
                event_type,
                from_state,
                to_state,
                version,
                fencing_token,
                actor,
                owner_id,
                operation_id,
                sha256_hex(payload_json),
                payload_json,
                now,
            ),
        )

    def _get_row(self, conn: sqlite3.Connection, job_id: str) -> dict[str, Any] | None:
        if not _JOB_ID.fullmatch(str(job_id or "")):
            raise ServiceGuardStoreError("invalid_request", "invalid job_id")
        row = conn.execute("SELECT * FROM claims WHERE job_id = ?", (job_id,)).fetchone()
        return _record(row) if row is not None else None

    def _require_current(
        self,
        record: dict[str, Any],
        *,
        claim_id: Any,
        owner_id: Any,
        expected_version: Any,
        fencing_token: Any,
        state: str | tuple[str, ...] | None = None,
    ) -> None:
        if record["claim_id"] != claim_id:
            raise ClaimConflict("claim_mismatch", record)
        if record["owner_id"] != owner_id:
            raise ClaimConflict("stale_owner", record)
        if record["version"] != expected_version:
            raise ClaimConflict("stale_version", record)
        if record["fencing_token"] != fencing_token:
            raise ClaimConflict("stale_fencing", record)
        if state is not None:
            allowed = (state,) if isinstance(state, str) else state
            if record["state"] not in allowed:
                raise ClaimConflict("invalid_transition", record)

    def _epoch_in_tx(self, conn: sqlite3.Connection, job_id: str) -> int:
        row = conn.execute(
            "SELECT revocation_epoch FROM approval_epochs WHERE job_id = ?", (job_id,)
        ).fetchone()
        if row is None:
            return 0
        epoch = int(row["revocation_epoch"])
        if epoch < 0:
            raise ServiceGuardStoreError("store_corrupt", "negative revocation epoch")
        return epoch

    def _update_state(
        self,
        conn: sqlite3.Connection,
        record: dict[str, Any],
        *,
        state: str,
        version: int,
        token: int,
        owner_id: str | None,
        lease_ttl_s: int | None,
        lease_expires_at: int | None,
        extra: dict[str, Any] | None = None,
        now: int,
    ) -> dict[str, Any]:
        columns = {
            "state": state,
            "version": version,
            "fencing_token": token,
            "owner_id": owner_id,
            "lease_ttl_s": lease_ttl_s,
            "lease_expires_at": lease_expires_at,
            "updated_at": now,
        }
        if extra:
            columns.update(extra)
        assignments = ", ".join(f"{key} = ?" for key in columns)
        # CAS guard includes version/token/claim_id in addition to the row lock.
        cursor = conn.execute(
            f"UPDATE claims SET {assignments} WHERE job_id = ? AND claim_id = ? "
            "AND version = ? AND fencing_token = ? AND state = ?",
            (
                *columns.values(),
                record["job_id"],
                record["claim_id"],
                record["version"],
                record["fencing_token"],
                record["state"],
            ),
        )
        if cursor.rowcount != 1:
            raise ClaimConflict("stale_version", record)
        new = self._get_row(conn, record["job_id"])
        assert new is not None
        return new

    def _insert_claim(
        self,
        conn: sqlite3.Connection,
        binding: dict[str, Any],
        *,
        owner_id: str,
        token: int,
        lease_ttl_s: int,
        approval_revision: int,
        now: int,
    ) -> dict[str, Any]:
        claim_id = "clm_" + os.urandom(12).hex()
        lease_expires_at = now + lease_ttl_s
        conn.execute(
            """
            INSERT INTO claims(
                job_id, claim_id, state, version, fencing_token, owner_id,
                lease_ttl_s, lease_expires_at, binding_sha256,
                approval_record_sha256, approval_binding_sha256,
                approval_version, approval_revision, revocation_epoch, reason_codes,
                created_at, updated_at
            ) VALUES (?, ?, 'CLAIMED', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?)
            """,
            (
                binding["job_id"],
                claim_id,
                token,
                owner_id,
                lease_ttl_s,
                lease_expires_at,
                binding["binding_sha256"],
                binding["approval_record_sha256"],
                binding["approval_binding_sha256"],
                binding["approval_version"],
                approval_revision,
                binding["revocation_epoch"],
                now,
                now,
            ),
        )
        try:
            conn.execute(
                "INSERT INTO fencing_counters(job_id, last_token) VALUES (?, ?)",
                (binding["job_id"], token),
            )
        except sqlite3.IntegrityError:
            conn.execute(
                "UPDATE fencing_counters SET last_token = ? WHERE job_id = ?",
                (token, binding["job_id"]),
            )
        row = self._get_row(conn, binding["job_id"])
        assert row is not None
        self._audit(
            conn,
            job_id=row["job_id"],
            claim_id=claim_id,
            event_type="claim_acquired",
            from_state="PREPARED",
            to_state="CLAIMED",
            version=1,
            fencing_token=token,
            actor=None,
            owner_id=owner_id,
            operation_id=None,
            payload={"binding_sha256": binding["binding_sha256"]},
            now=now,
        )
        return row

    def _next_token(self, conn: sqlite3.Connection, job_id: str, previous: int) -> int:
        row = conn.execute(
            "SELECT last_token FROM fencing_counters WHERE job_id = ?", (job_id,)
        ).fetchone()
        last = int(row["last_token"]) if row is not None else previous
        token = max(last, previous) + 1
        if row is None:
            conn.execute(
                "INSERT INTO fencing_counters(job_id, last_token) VALUES (?, ?)",
                (job_id, token),
            )
        else:
            conn.execute(
                "UPDATE fencing_counters SET last_token = ? WHERE job_id = ?",
                (token, job_id),
            )
        return token

    # -- read / epoch / revoke ---------------------------------------------
    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            return self._get_row(conn, job_id)

    def audit_events(self, job_id: str) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events WHERE job_id = ? ORDER BY id", (job_id,)
            ).fetchall()
            return [dict(row) for row in rows]

    def current_epoch(self, job_id: str) -> int:
        with self._read() as conn:
            return self._epoch_in_tx(conn, job_id)

    # -- approval authority -------------------------------------------------
    def _validate_approval_binding(
        self, binding: dict[str, Any], approval: Any
    ) -> tuple[dict[str, Any], str, str, int | None]:
        if not isinstance(binding, dict):
            raise ServiceGuardStoreError("invalid_request", "binding must be an object")
        if not isinstance(approval, dict):
            raise ServiceGuardStoreError("approval_invalid", "approval must be an object")
        job_id = binding.get("job_id")
        if not _JOB_ID.fullmatch(str(job_id or "")):
            raise ServiceGuardStoreError("invalid_request", "invalid binding job_id")
        if binding.get("purpose", "execute_s1") != "execute_s1":
            raise ServiceGuardStoreError("approval_invalid", "binding purpose mismatch")
        for key in ("binding_sha256", "approval_record_sha256", "approval_binding_sha256"):
            if not _is_sha(binding.get(key)):
                raise ServiceGuardStoreError("invalid_request", f"invalid binding {key}")
        approval_version = binding.get("approval_version")
        if not isinstance(approval_version, str) or not approval_version:
            raise ServiceGuardStoreError("invalid_request", "invalid approval_version")
        if not isinstance(binding.get("revocation_epoch"), int) or binding["revocation_epoch"] < 0:
            raise ServiceGuardStoreError("invalid_request", "invalid revocation_epoch")
        try:
            approval_json = canonical_json(approval)
        except (TypeError, ValueError) as exc:
            raise ServiceGuardStoreError(
                "approval_invalid", "approval not canonicalizable"
            ) from exc
        if sha256_hex(approval_json) != binding["approval_record_sha256"]:
            raise ServiceGuardStoreError("approval_invalid", "approval record digest mismatch")
        if approval.get("approved") is not True:
            raise ServiceGuardStoreError("approval_invalid", "approval is not approved")
        if approval.get("job_id") != job_id:
            raise ServiceGuardStoreError("approval_invalid", "approval job mismatch")
        if "purpose" in approval and approval.get("purpose") != "execute_s1":
            raise ServiceGuardStoreError("approval_invalid", "approval purpose mismatch")
        if (
            "binding_digest" in approval
            and approval.get("binding_digest") != binding["approval_binding_sha256"]
        ):
            raise ServiceGuardStoreError("approval_invalid", "approval binding mismatch")
        for approval_key, binding_key in (
            ("strategy_sha256", "strategy_sha256"),
            ("request_fingerprint", "request_fingerprint"),
        ):
            if (
                approval_key in approval
                and binding_key in binding
                and approval.get(approval_key) != binding.get(binding_key)
            ):
                raise ServiceGuardStoreError(
                    "approval_invalid", f"approval {approval_key} mismatch"
                )
        raw_expiry = approval.get("expires_at_utc", approval.get("expires_at"))
        approval_expiry = _parse_expiry(raw_expiry)
        binding_expiry = _parse_expiry(binding.get("approval_expires_at"))
        if approval_expiry is not None and binding_expiry is not None:
            if approval_expiry != binding_expiry:
                raise ServiceGuardStoreError("approval_invalid", "approval expiry mismatch")
        expires_at = approval_expiry if approval_expiry is not None else binding_expiry
        return approval, approval_json, approval_version, expires_at

    def register_approval(
        self,
        binding: dict[str, Any],
        approval: dict[str, Any],
        *,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Register one canonical approved record in the authoritative store.

        Only the trusted provider validation path should call this in production.
        The store independently re-checks digests, job/purpose/binding identity,
        expiry, no-resurrection history, unique active approval, and monotonic
        revision inside BEGIN IMMEDIATE.
        """
        now = _now_int() if now is None else now
        approval, approval_json, approval_version, expires_at = (
            self._validate_approval_binding(binding, approval)
        )
        if expires_at is not None and now >= expires_at:
            raise ServiceGuardStoreError("approval_expired", "approval is expired")
        job_id = binding["job_id"]
        with self._tx() as conn:
            existing = conn.execute(
                "SELECT * FROM approvals WHERE job_id = ? "
                "AND approval_binding_sha256 = ? AND approval_record_sha256 = ?",
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                ),
            ).fetchone()
            if existing is not None:
                row = _approval_record(existing)
                if row["status"] == "APPROVED":
                    if (
                        row["binding_sha256"] != binding["binding_sha256"]
                        or row["approval_version"] != approval_version
                    ):
                        raise ServiceGuardStoreError(
                            "approval_invalid", "approval record already registered differently"
                        )
                    return row
                if row["status"] == "REVOKED":
                    raise ServiceGuardStoreError("approval_revoked", "approval was revoked")
                raise ServiceGuardStoreError(
                    "approval_superseded", "approval record was superseded"
                )
            revoked = conn.execute(
                "SELECT 1 FROM revoked_approvals WHERE job_id = ? "
                "AND approval_binding_sha256 = ? AND approval_record_sha256 = ?",
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                ),
            ).fetchone()
            if revoked is not None:
                raise ServiceGuardStoreError(
                    "approval_revoked", "revoked approval record cannot be resurrected"
                )
            active_rows = conn.execute(
                "SELECT * FROM approvals WHERE job_id = ? AND status = 'APPROVED'",
                (job_id,),
            ).fetchall()
            for old_row in active_rows:
                old = _approval_record(old_row)
                conn.execute(
                    "UPDATE approvals SET status = 'SUPERSEDED', updated_at = ? "
                    "WHERE job_id = ? AND approval_binding_sha256 = ? "
                    "AND approval_record_sha256 = ? AND status = 'APPROVED'",
                    (
                        now,
                        job_id,
                        old["approval_binding_sha256"],
                        old["approval_record_sha256"],
                    ),
                )
                self._audit(
                    conn,
                    job_id=job_id,
                    claim_id=None,
                    event_type="approval_superseded",
                    from_state=None,
                    to_state=None,
                    version=None,
                    fencing_token=None,
                    actor=None,
                    owner_id=None,
                    operation_id=None,
                    payload={
                        "approval_record_sha256": old["approval_record_sha256"],
                        "approval_binding_sha256": old["approval_binding_sha256"],
                        "revision": old["revision"],
                        "superseded_by_record_sha256": binding["approval_record_sha256"],
                        "superseded_by_binding_sha256": binding["approval_binding_sha256"],
                    },
                    now=now,
                )
            revision = int(
                conn.execute(
                    "SELECT COALESCE(MAX(revision), 0) AS r FROM approvals WHERE job_id = ?",
                    (job_id,),
                ).fetchone()["r"]
            ) + 1
            conn.execute(
                """
                INSERT INTO approvals(
                    job_id, approval_binding_sha256, approval_record_sha256,
                    binding_sha256, approval_json, approval_version, revision,
                    status, issued_at, expires_at, updated_at, revoked_at,
                    revocation_epoch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'APPROVED', ?, ?, ?, NULL, 0)
                """,
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                    binding["binding_sha256"],
                    approval_json,
                    approval_version,
                    revision,
                    now,
                    expires_at,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM approvals WHERE job_id = ? "
                "AND approval_binding_sha256 = ? AND approval_record_sha256 = ?",
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                ),
            ).fetchone()
            if row is None:
                raise ServiceGuardStoreError("store_unavailable", "approval registration failed")
            registered = _approval_record(row)
            self._audit(
                conn,
                job_id=job_id,
                claim_id=None,
                event_type="approval_registered",
                from_state=None,
                to_state=None,
                version=None,
                fencing_token=None,
                actor=None,
                owner_id=None,
                operation_id=None,
                payload={
                    "approval_record_sha256": registered["approval_record_sha256"],
                    "approval_binding_sha256": registered["approval_binding_sha256"],
                    "binding_sha256": registered["binding_sha256"],
                    "approval_version": registered["approval_version"],
                    "revision": registered["revision"],
                    "expires_at": registered["expires_at"],
                },
                now=now,
            )
            return registered

    def _active_approval_tx(
        self, conn: sqlite3.Connection, job_id: str, *, required: bool = False
    ) -> dict[str, Any] | None:
        rows = conn.execute(
            "SELECT * FROM approvals WHERE job_id = ? AND status = 'APPROVED'",
            (job_id,),
        ).fetchall()
        if len(rows) > 1:
            raise ServiceGuardStoreError("store_corrupt", "multiple active approvals")
        if not rows:
            if required:
                revoked = conn.execute(
                    "SELECT 1 FROM revoked_approvals WHERE job_id = ? LIMIT 1", (job_id,)
                ).fetchone()
                if revoked is not None:
                    raise ServiceGuardStoreError("authorization_revoked", "approval was revoked")
                statuses = [
                    str(row["status"])
                    for row in conn.execute(
                        "SELECT status FROM approvals WHERE job_id = ?", (job_id,)
                    ).fetchall()
                ]
                if "REVOKED" in statuses:
                    raise ServiceGuardStoreError("authorization_revoked", "approval was revoked")
                if "SUPERSEDED" in statuses:
                    raise ServiceGuardStoreError("approval_superseded", "approval was superseded")
                raise ServiceGuardStoreError(
                    "approval_not_registered", "no active approval is registered"
                )
            return None
        return _approval_record(rows[0])

    def active_approval(self, job_id: str) -> dict[str, Any] | None:
        if not _JOB_ID.fullmatch(str(job_id or "")):
            raise ServiceGuardStoreError("invalid_request", "invalid job_id")
        with self._read() as conn:
            return self._active_approval_tx(conn, job_id)

    def has_any_approval(self, job_id: str) -> bool:
        if not _JOB_ID.fullmatch(str(job_id or "")):
            raise ServiceGuardStoreError("invalid_request", "invalid job_id")
        with self._read() as conn:
            row = conn.execute(
                "SELECT 1 FROM approvals WHERE job_id = ? LIMIT 1", (job_id,)
            ).fetchone()
            return row is not None

    def approvals_for_job(self, job_id: str) -> list[dict[str, Any]]:
        if not _JOB_ID.fullmatch(str(job_id or "")):
            raise ServiceGuardStoreError("invalid_request", "invalid job_id")
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM approvals WHERE job_id = ? ORDER BY revision", (job_id,)
            ).fetchall()
            return [_approval_record(row) for row in rows]

    def _require_active_approval(
        self,
        conn: sqlite3.Connection,
        binding: dict[str, Any],
        *,
        now: int,
        claim: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        job_id = binding.get("job_id")
        if not _JOB_ID.fullmatch(str(job_id or "")):
            raise ServiceGuardStoreError("invalid_request", "invalid binding job_id")
        for key in ("binding_sha256", "approval_record_sha256", "approval_binding_sha256"):
            if not _is_sha(binding.get(key)):
                raise ServiceGuardStoreError("invalid_request", f"invalid binding {key}")
        active = self._active_approval_tx(conn, str(job_id), required=True)
        assert active is not None
        revoked = conn.execute(
            "SELECT 1 FROM revoked_approvals WHERE job_id = ? "
            "AND approval_record_sha256 = ?",
            (job_id, binding["approval_record_sha256"]),
        ).fetchone()
        if revoked is not None:
            raise ServiceGuardStoreError("authorization_revoked", "approval record was revoked")
        if (
            active["binding_sha256"] != binding["binding_sha256"]
            or active["approval_record_sha256"] != binding["approval_record_sha256"]
            or active["approval_binding_sha256"] != binding["approval_binding_sha256"]
            or active["approval_version"] != binding.get("approval_version")
        ):
            old = conn.execute(
                "SELECT status FROM approvals WHERE job_id = ? AND approval_record_sha256 = ?",
                (job_id, binding["approval_record_sha256"]),
            ).fetchone()
            if old is not None and old["status"] == "REVOKED":
                raise ServiceGuardStoreError("authorization_revoked", "approval was revoked")
            if old is not None and old["status"] == "SUPERSEDED":
                raise ServiceGuardStoreError("approval_superseded", "approval was superseded")
            raise ServiceGuardStoreError(
                "approval_binding_mismatch", "binding does not match active approval"
            )
        if active["expires_at"] is not None and now >= active["expires_at"]:
            raise ServiceGuardStoreError("approval_expired", "approval is expired")
        if claim is not None and claim.get("approval_revision") != active["revision"]:
            raise ServiceGuardStoreError(
                "approval_revision_mismatch",
                "claim approval revision does not match active approval",
            )
        return active

    def revoke(
        self,
        job_id: str,
        actor: str,
        reason: str,
        evidence_digest: str,
        now: int | None = None,
        *,
        revoked_approval_binding_sha256: str | None = None,
        revoked_approval_record_sha256: str | None = None,
    ) -> int:
        if not _JOB_ID.fullmatch(str(job_id or "")):
            raise ServiceGuardStoreError("invalid_request", "invalid job_id")
        if not isinstance(actor, str) or not actor.strip():
            raise ServiceGuardStoreError("invalid_request", "actor is required")
        if not isinstance(reason, str) or not reason.strip():
            raise ServiceGuardStoreError("invalid_request", "reason is required")
        if not _is_sha(evidence_digest):
            raise ServiceGuardStoreError("invalid_request", "evidence_digest must be sha256")
        for target in (revoked_approval_binding_sha256, revoked_approval_record_sha256):
            if target is not None and not _is_sha(target):
                raise ServiceGuardStoreError("invalid_request", "invalid revoked approval digest")
        if (revoked_approval_binding_sha256 is None) != (revoked_approval_record_sha256 is None):
            raise ServiceGuardStoreError("invalid_request", "revoked approval target is incomplete")
        now = _now_int() if now is None else now
        with self._tx() as conn:
            row = self._get_row(conn, job_id)
            active = self._active_approval_tx(conn, job_id)
            any_approval = (
                conn.execute(
                    "SELECT 1 FROM approvals WHERE job_id = ? LIMIT 1", (job_id,)
                ).fetchone()
                is not None
            )
            if revoked_approval_binding_sha256 is None:
                if active is None:
                    if any_approval:
                        raise ServiceGuardStoreError(
                            "approval_not_active", "no active approval record to revoke"
                        )
                    raise ServiceGuardStoreError(
                        "approval_not_registered", "no registered approval record to revoke"
                    )
                target_binding = active["approval_binding_sha256"]
                target_record = active["approval_record_sha256"]
            else:
                target_binding = str(revoked_approval_binding_sha256)
                target_record = str(revoked_approval_record_sha256)
                if any_approval:
                    target_row = conn.execute(
                        "SELECT * FROM approvals WHERE job_id = ? "
                        "AND approval_binding_sha256 = ? AND approval_record_sha256 = ?",
                        (job_id, target_binding, target_record),
                    ).fetchone()
                    if target_row is None:
                        raise ServiceGuardStoreError(
                            "approval_not_registered",
                            "revocation target is not the registered approval",
                        )
                    target = _approval_record(target_row)
                    if target["status"] == "REVOKED":
                        raise ServiceGuardStoreError(
                            "authorization_revoked", "approval is already revoked"
                        )
                    if target["status"] == "SUPERSEDED":
                        raise ServiceGuardStoreError(
                            "approval_superseded", "approval was superseded"
                        )
            previous = self._epoch_in_tx(conn, job_id)
            epoch = previous + 1
            conn.execute(
                """
                INSERT INTO approval_epochs(
                    job_id, revocation_epoch, updated_at, actor, reason,
                    evidence_digest, revoked_approval_binding_sha256,
                    revoked_approval_record_sha256
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    revocation_epoch = excluded.revocation_epoch,
                    updated_at = excluded.updated_at,
                    actor = excluded.actor,
                    reason = excluded.reason,
                    evidence_digest = excluded.evidence_digest,
                    revoked_approval_binding_sha256 = excluded.revoked_approval_binding_sha256,
                    revoked_approval_record_sha256 = excluded.revoked_approval_record_sha256
                """,
                (
                    job_id,
                    epoch,
                    now,
                    actor.strip(),
                    reason.strip(),
                    evidence_digest,
                    target_binding,
                    target_record,
                ),
            )
            if active is not None and (
                active["approval_binding_sha256"] == target_binding
                and active["approval_record_sha256"] == target_record
            ):
                cursor = conn.execute(
                    "UPDATE approvals SET status = 'REVOKED', "
                    "revoked_at = ?, updated_at = ?, revocation_epoch = ? "
                    "WHERE job_id = ? AND approval_binding_sha256 = ? "
                    "AND approval_record_sha256 = ? AND status = 'APPROVED'",
                    (
                        now,
                        now,
                        epoch,
                        job_id,
                        target_binding,
                        target_record,
                    ),
                )
                if cursor.rowcount != 1:
                    raise ServiceGuardStoreError(
                        "approval_not_active", "approval revoke CAS failed"
                    )
            conn.execute(
                """
                INSERT INTO revoked_approvals(
                    job_id, approval_binding_sha256, approval_record_sha256,
                    revocation_epoch, revoked_at, actor, reason, evidence_digest
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(job_id, approval_binding_sha256, approval_record_sha256)
                DO UPDATE SET
                    revocation_epoch = excluded.revocation_epoch,
                    revoked_at = excluded.revoked_at,
                    actor = excluded.actor,
                    reason = excluded.reason,
                    evidence_digest = excluded.evidence_digest
                """,
                (
                    job_id,
                    target_binding,
                    target_record,
                    epoch,
                    now,
                    actor.strip(),
                    reason.strip(),
                    evidence_digest,
                ),
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=row["claim_id"] if row else None,
                event_type="approval_revoked",
                from_state=row["state"] if row else None,
                to_state=row["state"] if row else None,
                version=row["version"] if row else None,
                fencing_token=row["fencing_token"] if row else None,
                actor=actor.strip(),
                owner_id=row["owner_id"] if row else None,
                operation_id=row["operation_id"] if row else None,
                payload={
                    "revocation_epoch": epoch,
                    "previous_epoch": previous,
                    "reason": reason.strip(),
                    "evidence_digest": evidence_digest,
                    "revoked_approval_binding_sha256": target_binding,
                    "revoked_approval_record_sha256": target_record,
                    "target_source": "sqlite" if active is not None else "legacy_unregistered",
                },
                now=now,
            )
            return epoch

    def approval_is_revoked(
        self,
        job_id: str,
        approval_binding_sha256: str,
        approval_record_sha256: str | None = None,
    ) -> bool:
        """Whether this exact approval record/binding was explicitly revoked.

        Revocations are retained as history rows so a later revocation of a
        different approval cannot erase an earlier revoked approval. When a
        record digest is supplied, a new approval record with the same job/
        strategy binding digest is a new authorization and is not considered
        revoked by an older record's revocation.
        """
        if not _JOB_ID.fullmatch(str(job_id or "")) or not _is_sha(approval_binding_sha256):
            raise ServiceGuardStoreError("invalid_request", "invalid revocation lookup")
        if approval_record_sha256 is not None and not _is_sha(approval_record_sha256):
            raise ServiceGuardStoreError("invalid_request", "invalid revocation lookup")
        with self._read() as conn:
            if approval_record_sha256 is not None:
                row = conn.execute(
                    "SELECT 1 FROM revoked_approvals "
                    "WHERE job_id = ? AND approval_record_sha256 = ?",
                    (job_id, approval_record_sha256),
                ).fetchone()
                return row is not None
            row = conn.execute(
                "SELECT 1 FROM revoked_approvals WHERE job_id = ? AND approval_binding_sha256 = ?",
                (job_id, approval_binding_sha256),
            ).fetchone()
            return row is not None

    # -- claim lifecycle ----------------------------------------------------
    def acquire(
        self,
        binding: dict[str, Any],
        *,
        owner_id: str,
        lease_ttl_s: int,
        now: int | None = None,
    ) -> dict[str, Any]:
        now = _now_int() if now is None else now
        if not isinstance(owner_id, str) or not owner_id.strip():
            raise ServiceGuardStoreError("invalid_request", "owner_id is required")
        if not isinstance(lease_ttl_s, int) or lease_ttl_s <= 0:
            raise ServiceGuardStoreError("invalid_request", "lease_ttl_s must be positive")
        if not _JOB_ID.fullmatch(str(binding.get("job_id") or "")):
            raise ServiceGuardStoreError("invalid_request", "invalid binding job_id")
        for key in ("binding_sha256", "approval_record_sha256", "approval_binding_sha256"):
            if not _is_sha(binding.get(key)):
                raise ServiceGuardStoreError("invalid_request", f"invalid binding {key}")
        if not isinstance(binding.get("approval_version"), str) or not binding["approval_version"]:
            raise ServiceGuardStoreError("invalid_request", "invalid approval_version")
        if not isinstance(binding.get("revocation_epoch"), int) or binding["revocation_epoch"] < 0:
            raise ServiceGuardStoreError("invalid_request", "invalid revocation_epoch")
        with self._tx() as conn:
            active = self._require_active_approval(conn, binding, now=now)
            epoch = self._epoch_in_tx(conn, binding["job_id"])
            if binding["revocation_epoch"] != epoch:
                raise ServiceGuardStoreError("authorization_revoked", "revocation epoch is stale")
            current = self._get_row(conn, binding["job_id"])
            if current is None:
                return self._insert_claim(
                    conn,
                    binding,
                    owner_id=owner_id,
                    token=1,
                    lease_ttl_s=lease_ttl_s,
                    approval_revision=active["revision"],
                    now=now,
                )
            rebind = {
                "binding_sha256": binding["binding_sha256"],
                "approval_record_sha256": binding["approval_record_sha256"],
                "approval_binding_sha256": binding["approval_binding_sha256"],
                "approval_version": binding["approval_version"],
                "approval_revision": active["revision"],
                "revocation_epoch": binding["revocation_epoch"],
            }
            binding_changed = current["binding_sha256"] != binding["binding_sha256"]
            # A changed authorization (new approval / new revocation epoch) may
            # supersede only a job with no active owner and no durable intent:
            # PREPARED or an expired no-intent CLAIMED row. Active claims and
            # every post-intent state reject binding changes.
            if binding_changed and current["state"] == "PREPARED":
                token = self._next_token(conn, current["job_id"], current["fencing_token"])
                new = self._update_state(
                    conn,
                    current,
                    state="CLAIMED",
                    version=current["version"] + 1,
                    token=token,
                    owner_id=owner_id,
                    lease_ttl_s=lease_ttl_s,
                    lease_expires_at=now + lease_ttl_s,
                    now=now,
                    extra=rebind,
                )
                self._audit(
                    conn,
                    job_id=current["job_id"],
                    claim_id=current["claim_id"],
                    event_type="claim_rebound",
                    from_state="PREPARED",
                    to_state="CLAIMED",
                    version=new["version"],
                    fencing_token=token,
                    actor=None,
                    owner_id=owner_id,
                    operation_id=None,
                    payload={
                        "previous_binding_sha256": current["binding_sha256"],
                        "binding_sha256": binding["binding_sha256"],
                    },
                    now=now,
                )
                return new
            if (
                binding_changed
                and current["state"] == "CLAIMED"
                and current["intent_sha256"] is None
                and current["lease_expires_at"] is not None
                and current["lease_expires_at"] <= now
            ):
                token = self._next_token(conn, current["job_id"], current["fencing_token"])
                new = self._update_state(
                    conn,
                    current,
                    state="CLAIMED",
                    version=current["version"] + 1,
                    token=token,
                    owner_id=owner_id,
                    lease_ttl_s=lease_ttl_s,
                    lease_expires_at=now + lease_ttl_s,
                    now=now,
                    extra=rebind,
                )
                self._audit(
                    conn,
                    job_id=current["job_id"],
                    claim_id=current["claim_id"],
                    event_type="claim_reclaimed",
                    from_state="CLAIMED",
                    to_state="CLAIMED",
                    version=new["version"],
                    fencing_token=token,
                    actor=None,
                    owner_id=owner_id,
                    operation_id=None,
                    payload={
                        "previous_owner": current["owner_id"],
                        "previous_fencing_token": current["fencing_token"],
                        "previous_binding_sha256": current["binding_sha256"],
                        "binding_sha256": binding["binding_sha256"],
                    },
                    now=now,
                )
                return new
            if binding_changed:
                raise ClaimConflict("binding_mismatch", current)
            if current["state"] == "PREPARED":
                token = self._next_token(conn, current["job_id"], current["fencing_token"])
                new = self._update_state(
                    conn,
                    current,
                    state="CLAIMED",
                    version=current["version"] + 1,
                    token=token,
                    owner_id=owner_id,
                    lease_ttl_s=lease_ttl_s,
                    lease_expires_at=now + lease_ttl_s,
                    now=now,
                )
                self._audit(
                    conn,
                    job_id=current["job_id"],
                    claim_id=current["claim_id"],
                    event_type="claim_acquired",
                    from_state="PREPARED",
                    to_state="CLAIMED",
                    version=new["version"],
                    fencing_token=token,
                    actor=None,
                    owner_id=owner_id,
                    operation_id=None,
                    payload={"binding_sha256": current["binding_sha256"]},
                    now=now,
                )
                return new
            if current["state"] == "CLAIMED" and current["intent_sha256"] is None:
                if current["lease_expires_at"] is not None and current["lease_expires_at"] <= now:
                    token = self._next_token(conn, current["job_id"], current["fencing_token"])
                    new = self._update_state(
                        conn,
                        current,
                        state="CLAIMED",
                        version=current["version"] + 1,
                        token=token,
                        owner_id=owner_id,
                        lease_ttl_s=lease_ttl_s,
                        lease_expires_at=now + lease_ttl_s,
                        now=now,
                    )
                    self._audit(
                        conn,
                        job_id=current["job_id"],
                        claim_id=current["claim_id"],
                        event_type="claim_reclaimed",
                        from_state="CLAIMED",
                        to_state="CLAIMED",
                        version=new["version"],
                        fencing_token=token,
                        actor=None,
                        owner_id=owner_id,
                        operation_id=None,
                        payload={
                            "previous_owner": current["owner_id"],
                            "previous_fencing_token": current["fencing_token"],
                        },
                        now=now,
                    )
                    return new
                raise ClaimConflict("claim_conflict", current)
            raise ClaimConflict("claim_not_acquirable", current)

    def renew(
        self,
        job_id: str,
        claim_id: str,
        owner_id: str,
        expected_version: int,
        fencing_token: int,
        lease_ttl_s: int,
        now: int | None = None,
    ) -> dict[str, Any]:
        now = _now_int() if now is None else now
        if not isinstance(lease_ttl_s, int) or lease_ttl_s <= 0:
            raise ServiceGuardStoreError("invalid_request", "lease_ttl_s must be positive")
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                raise ClaimConflict("claim_missing", None)
            self._require_current(
                current,
                claim_id=claim_id,
                owner_id=owner_id,
                expected_version=expected_version,
                fencing_token=fencing_token,
                state="CLAIMED",
            )
            if current["intent_sha256"] is not None:
                raise ClaimConflict("intent_already_durable", current)
            if current["lease_expires_at"] is not None and current["lease_expires_at"] <= now:
                raise ClaimConflict("claim_expired", current)
            new = self._update_state(
                conn,
                current,
                state="CLAIMED",
                version=current["version"] + 1,
                token=current["fencing_token"],
                owner_id=owner_id,
                lease_ttl_s=lease_ttl_s,
                lease_expires_at=now + lease_ttl_s,
                now=now,
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=claim_id,
                event_type="claim_renewed",
                from_state="CLAIMED",
                to_state="CLAIMED",
                version=new["version"],
                fencing_token=fencing_token,
                actor=None,
                owner_id=owner_id,
                operation_id=None,
                payload={"lease_expires_at": now + lease_ttl_s},
                now=now,
            )
            return new

    def release(
        self,
        job_id: str,
        claim_id: str,
        owner_id: str,
        expected_version: int,
        fencing_token: int,
        reason: str = "released_before_intent",
        now: int | None = None,
    ) -> dict[str, Any]:
        now = _now_int() if now is None else now
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                raise ClaimConflict("claim_missing", None)
            self._require_current(
                current,
                claim_id=claim_id,
                owner_id=owner_id,
                expected_version=expected_version,
                fencing_token=fencing_token,
                state="CLAIMED",
            )
            if current["intent_sha256"] is not None:
                raise ClaimConflict("intent_already_durable", current)
            new = self._update_state(
                conn,
                current,
                state="PREPARED",
                version=current["version"] + 1,
                token=current["fencing_token"],
                owner_id=None,
                lease_ttl_s=None,
                lease_expires_at=None,
                now=now,
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=claim_id,
                event_type="claim_released",
                from_state="CLAIMED",
                to_state="PREPARED",
                version=new["version"],
                fencing_token=fencing_token,
                actor=None,
                owner_id=owner_id,
                operation_id=None,
                payload={"reason": reason},
                now=now,
            )
            return new

    def record_intent(
        self,
        job_id: str,
        claim_id: str,
        owner_id: str,
        expected_version: int,
        fencing_token: int,
        intent: dict[str, Any],
        now: int | None = None,
    ) -> dict[str, Any]:
        """Durably linearize one Apply intent (D4/D5).

        The transaction verifies owner/token/version, the SQLite-authoritative
        active approval record/binding/revision/expiry, current revocation
        epoch, and no existing intent before setting APPLY_INTENT_DURABLE.
        Once committed, the intent is never auto-rolled back or auto-retried.
        """
        now = _now_int() if now is None else now
        if not isinstance(intent, dict):
            raise ServiceGuardStoreError("invalid_request", "intent must be an object")
        for key in ("binding_sha256", "approval_record_sha256", "approval_binding_sha256"):
            if not _is_sha(intent.get(key)):
                raise ServiceGuardStoreError("invalid_request", f"invalid intent {key}")
        for key in ("operation_id", "idempotency_key", "attempt_id"):
            if not isinstance(intent.get(key), str) or not intent[key].strip():
                raise ServiceGuardStoreError("invalid_request", f"intent {key} is required")
        if not isinstance(intent.get("revocation_epoch"), int) or intent["revocation_epoch"] < 0:
            raise ServiceGuardStoreError("invalid_request", "invalid intent revocation_epoch")
        if not isinstance(intent.get("approval_version"), str) or not intent["approval_version"]:
            raise ServiceGuardStoreError("invalid_request", "intent approval_version is required")
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                raise ClaimConflict("claim_missing", None)
            self._require_current(
                current,
                claim_id=claim_id,
                owner_id=owner_id,
                expected_version=expected_version,
                fencing_token=fencing_token,
                state="CLAIMED",
            )
            if current["intent_sha256"] is not None:
                raise ClaimConflict("intent_already_durable", current)
            if current["lease_expires_at"] is not None and current["lease_expires_at"] <= now:
                raise ClaimConflict("claim_expired", current)
            if (
                intent.get("job_id") != job_id
                or intent.get("claim_id") != claim_id
                or intent.get("owner_id") != owner_id
            ):
                raise ClaimConflict("binding_mismatch", current)
            if intent.get("fencing_token") != fencing_token:
                raise ClaimConflict("stale_fencing", current)
            epoch = self._epoch_in_tx(conn, job_id)
            if epoch != current["revocation_epoch"] or epoch != intent["revocation_epoch"]:
                raise ClaimConflict("authorization_revoked", current)
            for key in (
                "binding_sha256",
                "approval_record_sha256",
                "approval_binding_sha256",
                "approval_version",
            ):
                if intent[key] != current[key]:
                    raise ClaimConflict("binding_mismatch", current)
            if intent.get("approval_revision") != current["approval_revision"]:
                raise ClaimConflict("approval_revision_mismatch", current)
            active = self._require_active_approval(conn, current, now=now, claim=current)
            if intent.get("approval_revision") != active["revision"]:
                raise ClaimConflict("approval_revision_mismatch", current)
            intent_expiry = _parse_expiry(intent.get("approval_expires_at"))
            if intent_expiry is not None and active["expires_at"] != intent_expiry:
                raise ClaimConflict("binding_mismatch", current)
            intent_sha = sha256_hex("Rw2ApplyIntentV1\n" + canonical_json(intent))
            new = self._update_state(
                conn,
                current,
                state="APPLY_INTENT_DURABLE",
                version=current["version"] + 1,
                token=current["fencing_token"],
                owner_id=owner_id,
                lease_ttl_s=current["lease_ttl_s"],
                lease_expires_at=current["lease_expires_at"],
                now=now,
                extra={
                    "intent_sha256": intent_sha,
                    "operation_id": intent["operation_id"],
                    "idempotency_key": intent["idempotency_key"],
                    "attempt_id": intent["attempt_id"],
                },
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=claim_id,
                event_type="apply_intent_durable",
                from_state="CLAIMED",
                to_state="APPLY_INTENT_DURABLE",
                version=new["version"],
                fencing_token=fencing_token,
                actor=None,
                owner_id=owner_id,
                operation_id=intent["operation_id"],
                payload={
                    "intent_sha256": intent_sha,
                    "intent": intent,
                    "revocation_epoch": epoch,
                },
                now=now,
            )
            return new

    def mark_applying(
        self,
        job_id: str,
        claim_id: str,
        owner_id: str,
        expected_version: int,
        fencing_token: int,
        now: int | None = None,
    ) -> dict[str, Any]:
        now = _now_int() if now is None else now
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                raise ClaimConflict("claim_missing", None)
            self._require_current(
                current,
                claim_id=claim_id,
                owner_id=owner_id,
                expected_version=expected_version,
                fencing_token=fencing_token,
                state="APPLY_INTENT_DURABLE",
            )
            new = self._update_state(
                conn,
                current,
                state="APPLYING",
                version=current["version"] + 1,
                token=current["fencing_token"],
                owner_id=owner_id,
                lease_ttl_s=current["lease_ttl_s"],
                lease_expires_at=current["lease_expires_at"],
                now=now,
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=claim_id,
                event_type="apply_started",
                from_state="APPLY_INTENT_DURABLE",
                to_state="APPLYING",
                version=new["version"],
                fencing_token=fencing_token,
                actor=None,
                owner_id=owner_id,
                operation_id=current["operation_id"],
                payload={"intent_sha256": current["intent_sha256"]},
                now=now,
            )
            return new

    def record_commit(
        self,
        job_id: str,
        claim_id: str,
        owner_id: str,
        expected_version: int,
        fencing_token: int,
        candidate_sha256: str,
        outcome: dict[str, Any],
        now: int | None = None,
    ) -> dict[str, Any]:
        now = _now_int() if now is None else now
        if not _is_sha(candidate_sha256):
            raise ServiceGuardStoreError("invalid_request", "invalid candidate_sha256")
        if not isinstance(outcome, dict):
            raise ServiceGuardStoreError("invalid_request", "outcome must be an object")
        try:
            outcome_json = canonical_json(outcome)
        except (TypeError, ValueError) as exc:
            raise ServiceGuardStoreError(
                "invalid_request", "outcome is not canonicalizable"
            ) from exc
        if len(outcome_json.encode("utf-8")) > _MAX_OUTCOME_BYTES:
            raise ServiceGuardStoreError("invalid_request", "outcome exceeds size limit")
        outcome_sha = sha256_hex(outcome_json)
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                raise ClaimConflict("claim_missing", None)
            self._require_current(
                current,
                claim_id=claim_id,
                owner_id=owner_id,
                expected_version=expected_version,
                fencing_token=fencing_token,
                state="APPLYING",
            )
            new = self._update_state(
                conn,
                current,
                state="COMMITTED",
                version=current["version"] + 1,
                token=current["fencing_token"],
                owner_id=owner_id,
                lease_ttl_s=current["lease_ttl_s"],
                lease_expires_at=current["lease_expires_at"],
                now=now,
                extra={
                    "candidate_sha256": candidate_sha256,
                    "outcome_sha256": outcome_sha,
                    "outcome_json": outcome_json,
                },
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=claim_id,
                event_type="outcome_committed",
                from_state="APPLYING",
                to_state="COMMITTED",
                version=new["version"],
                fencing_token=fencing_token,
                actor=None,
                owner_id=owner_id,
                operation_id=current["operation_id"],
                payload={
                    "candidate_sha256": candidate_sha256,
                    "outcome_sha256": outcome_sha,
                },
                now=now,
            )
            return new

    def finalize_terminal(
        self,
        job_id: str,
        claim_id: str,
        owner_id: str,
        expected_version: int,
        fencing_token: int,
        now: int | None = None,
    ) -> dict[str, Any]:
        now = _now_int() if now is None else now
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                raise ClaimConflict("claim_missing", None)
            self._require_current(
                current,
                claim_id=claim_id,
                owner_id=owner_id,
                expected_version=expected_version,
                fencing_token=fencing_token,
                state="COMMITTED",
            )
            if not current.get("outcome_json"):
                raise ClaimConflict("outcome_missing", current)
            new = self._update_state(
                conn,
                current,
                state="TERMINAL",
                version=current["version"] + 1,
                token=current["fencing_token"],
                owner_id=owner_id,
                lease_ttl_s=None,
                lease_expires_at=None,
                now=now,
                extra={"terminal_at": now},
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=claim_id,
                event_type="terminal",
                from_state="COMMITTED",
                to_state="TERMINAL",
                version=new["version"],
                fencing_token=fencing_token,
                actor=None,
                owner_id=owner_id,
                operation_id=current["operation_id"],
                payload={"outcome_sha256": current["outcome_sha256"]},
                now=now,
            )
            return new

    def mark_unknown(
        self,
        job_id: str,
        claim_id: str,
        owner_id: str,
        expected_version: int,
        fencing_token: int,
        reason: str,
        now: int | None = None,
    ) -> dict[str, Any]:
        now = _now_int() if now is None else now
        if not isinstance(reason, str) or not reason:
            raise ServiceGuardStoreError("invalid_request", "reason is required")
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                raise ClaimConflict("claim_missing", None)
            self._require_current(
                current,
                claim_id=claim_id,
                owner_id=owner_id,
                expected_version=expected_version,
                fencing_token=fencing_token,
                state="APPLYING",
            )
            new = self._update_state(
                conn,
                current,
                state="OUTCOME_UNKNOWN",
                version=current["version"] + 1,
                token=current["fencing_token"],
                owner_id=owner_id,
                lease_ttl_s=current["lease_ttl_s"],
                lease_expires_at=current["lease_expires_at"],
                now=now,
                extra={
                    "reason_codes": canonical_json(
                        list(dict.fromkeys([*current["reason_codes"], reason]))
                    )
                },
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=claim_id,
                event_type="outcome_unknown",
                from_state="APPLYING",
                to_state="OUTCOME_UNKNOWN",
                version=new["version"],
                fencing_token=fencing_token,
                actor=None,
                owner_id=owner_id,
                operation_id=current["operation_id"],
                payload={"reason": reason},
                now=now,
            )
            return new

    def quarantine(
        self,
        job_id: str,
        expected_version: int,
        expected_token: int,
        reason: str = "unknown_outcome_requires_reconcile",
        now: int | None = None,
    ) -> dict[str, Any]:
        now = _now_int() if now is None else now
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                raise ClaimConflict("claim_missing", None)
            if current["version"] != expected_version:
                raise ClaimConflict("stale_version", current)
            if current["fencing_token"] != expected_token:
                raise ClaimConflict("stale_fencing", current)
            if current["state"] not in {"OUTCOME_UNKNOWN", "APPLYING", "APPLY_INTENT_DURABLE"}:
                raise ClaimConflict("invalid_transition", current)
            from_state = current["state"]
            extra: dict[str, Any] = {}
            if from_state != "OUTCOME_UNKNOWN":
                extra["reason_codes"] = canonical_json(
                    list(dict.fromkeys([*current["reason_codes"], reason]))
                )
            new = self._update_state(
                conn,
                current,
                state="QUARANTINED",
                version=current["version"] + 1,
                token=current["fencing_token"],
                owner_id=current["owner_id"],
                lease_ttl_s=current["lease_ttl_s"],
                lease_expires_at=current["lease_expires_at"],
                now=now,
                extra=extra,
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=current["claim_id"],
                event_type="quarantined",
                from_state=from_state,
                to_state="QUARANTINED",
                version=new["version"],
                fencing_token=current["fencing_token"],
                actor=None,
                owner_id=current["owner_id"],
                operation_id=current["operation_id"],
                payload={"reason": reason},
                now=now,
            )
            return new

    def recover(self, job_id: str, now: int | None = None) -> dict[str, Any] | None:
        """Recover crash residue without ever dispatching the executor again.

        APPLYING / APPLY_INTENT_DURABLE are moved to OUTCOME_UNKNOWN then
        QUARANTINED; OUTCOME_UNKNOWN moves to QUARANTINED; COMMITTED with a
        stored outcome finalizes TERMINAL; expired CLAIMED without intent is
        released to PREPARED. No path calls Apply or writes PASS/Verified.
        """
        now = _now_int() if now is None else now
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                return None
            state = current["state"]
            if state in {"APPLYING", "APPLY_INTENT_DURABLE"}:
                # Recovery must not quarantine a claim whose owner/lease may
                # still be active. Only expired or lease-less post-intent
                # residue is crash evidence; active duplicates wait/conflict.
                lease_expires = current["lease_expires_at"]
                if lease_expires is None or lease_expires > now:
                    return current
                reason = "recovered_post_intent_without_result"
                first = self._update_state(
                    conn,
                    current,
                    state="OUTCOME_UNKNOWN",
                    version=current["version"] + 1,
                    token=current["fencing_token"],
                    owner_id=current["owner_id"],
                    lease_ttl_s=current["lease_ttl_s"],
                    lease_expires_at=current["lease_expires_at"],
                    now=now,
                    extra={
                        "reason_codes": canonical_json(
                            list(dict.fromkeys([*current["reason_codes"], reason]))
                        )
                    },
                )
                self._audit(
                    conn,
                    job_id=job_id,
                    claim_id=current["claim_id"],
                    event_type="outcome_unknown",
                    from_state=state,
                    to_state="OUTCOME_UNKNOWN",
                    version=first["version"],
                    fencing_token=current["fencing_token"],
                    actor=None,
                    owner_id=current["owner_id"],
                    operation_id=current["operation_id"],
                    payload={"reason": reason, "recovered": True},
                    now=now,
                )
                second = self._update_state(
                    conn,
                    first,
                    state="QUARANTINED",
                    version=first["version"] + 1,
                    token=first["fencing_token"],
                    owner_id=first["owner_id"],
                    lease_ttl_s=first["lease_ttl_s"],
                    lease_expires_at=first["lease_expires_at"],
                    now=now,
                )
                self._audit(
                    conn,
                    job_id=job_id,
                    claim_id=current["claim_id"],
                    event_type="quarantined",
                    from_state="OUTCOME_UNKNOWN",
                    to_state="QUARANTINED",
                    version=second["version"],
                    fencing_token=first["fencing_token"],
                    actor=None,
                    owner_id=first["owner_id"],
                    operation_id=first["operation_id"],
                    payload={"reason": "recovered_post_intent", "recovered": True},
                    now=now,
                )
                return second
            if state == "OUTCOME_UNKNOWN":
                second = self._update_state(
                    conn,
                    current,
                    state="QUARANTINED",
                    version=current["version"] + 1,
                    token=current["fencing_token"],
                    owner_id=current["owner_id"],
                    lease_ttl_s=current["lease_ttl_s"],
                    lease_expires_at=current["lease_expires_at"],
                    now=now,
                )
                self._audit(
                    conn,
                    job_id=job_id,
                    claim_id=current["claim_id"],
                    event_type="quarantined",
                    from_state="OUTCOME_UNKNOWN",
                    to_state="QUARANTINED",
                    version=second["version"],
                    fencing_token=current["fencing_token"],
                    actor=None,
                    owner_id=current["owner_id"],
                    operation_id=current["operation_id"],
                    payload={"reason": "recovered_unknown", "recovered": True},
                    now=now,
                )
                return second
            if state == "COMMITTED" and current.get("outcome_json"):
                terminal = self._update_state(
                    conn,
                    current,
                    state="TERMINAL",
                    version=current["version"] + 1,
                    token=current["fencing_token"],
                    owner_id=current["owner_id"],
                    lease_ttl_s=None,
                    lease_expires_at=None,
                    now=now,
                    extra={"terminal_at": now},
                )
                self._audit(
                    conn,
                    job_id=job_id,
                    claim_id=current["claim_id"],
                    event_type="terminal",
                    from_state="COMMITTED",
                    to_state="TERMINAL",
                    version=terminal["version"],
                    fencing_token=current["fencing_token"],
                    actor=None,
                    owner_id=current["owner_id"],
                    operation_id=current["operation_id"],
                    payload={"outcome_sha256": current["outcome_sha256"], "recovered": True},
                    now=now,
                )
                return terminal
            if (
                state == "CLAIMED"
                and current["intent_sha256"] is None
                and current["lease_expires_at"] is not None
                and current["lease_expires_at"] <= now
            ):
                released = self._update_state(
                    conn,
                    current,
                    state="PREPARED",
                    version=current["version"] + 1,
                    token=current["fencing_token"],
                    owner_id=None,
                    lease_ttl_s=None,
                    lease_expires_at=None,
                    now=now,
                )
                self._audit(
                    conn,
                    job_id=job_id,
                    claim_id=current["claim_id"],
                    event_type="lease_expired",
                    from_state="CLAIMED",
                    to_state="PREPARED",
                    version=released["version"],
                    fencing_token=current["fencing_token"],
                    actor=None,
                    owner_id=current["owner_id"],
                    operation_id=None,
                    payload={"reason": "expired_pre_intent_claim"},
                    now=now,
                )
                return released
            return current

    def manual_reconcile(
        self,
        job_id: str,
        *,
        actor: str,
        resolution: str,
        evidence_digest: str,
        expected_version: int,
        expected_token: int,
        authorization_ref: str,
        now: int | None = None,
    ) -> dict[str, Any]:
        now = _now_int() if now is None else now
        if not isinstance(actor, str) or not actor.strip():
            raise ServiceGuardStoreError("invalid_request", "actor is required")
        if resolution not in _RECONCILE_RESOLUTIONS:
            raise ServiceGuardStoreError("invalid_request", "unsupported resolution")
        if not _is_sha(evidence_digest):
            raise ServiceGuardStoreError("invalid_request", "evidence_digest must be sha256")
        if not isinstance(authorization_ref, str) or not authorization_ref.strip():
            raise ServiceGuardStoreError("invalid_request", "authorization_ref is required")
        with self._tx() as conn:
            current = self._get_row(conn, job_id)
            if current is None:
                raise ClaimConflict("claim_missing", None)
            if current["version"] != expected_version:
                raise ClaimConflict("stale_version", current)
            if current["fencing_token"] != expected_token:
                raise ClaimConflict("stale_fencing", current)
            if current["state"] not in {"QUARANTINED", "OUTCOME_UNKNOWN"}:
                raise ClaimConflict("invalid_transition", current)
            from_state = current["state"]
            new = self._update_state(
                conn,
                current,
                state="TERMINAL",
                version=current["version"] + 1,
                token=current["fencing_token"],
                owner_id=current["owner_id"],
                lease_ttl_s=None,
                lease_expires_at=None,
                now=now,
                extra={
                    "reason_codes": canonical_json(
                        list(dict.fromkeys([*current["reason_codes"], "manual_reconcile"]))
                    ),
                    "terminal_at": now,
                    "reconciled_by": actor.strip(),
                },
            )
            self._audit(
                conn,
                job_id=job_id,
                claim_id=current["claim_id"],
                event_type="manual_reconcile",
                from_state=from_state,
                to_state="TERMINAL",
                version=new["version"],
                fencing_token=current["fencing_token"],
                actor=actor.strip(),
                owner_id=current["owner_id"],
                operation_id=current["operation_id"],
                payload={
                    "resolution": resolution,
                    "evidence_digest": evidence_digest,
                    "authorization_ref": authorization_ref.strip(),
                },
                now=now,
            )
            return new

    # -- T1 explicit registration / legacy migration (authority rows) -------
    def register_approval_t1(
        self,
        binding: dict[str, Any],
        approval: dict[str, Any],
        *,
        audit: dict[str, Any],
        now: int | None = None,
        supersede_audit: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """T1 explicit registration: one atomic approval/audit transaction.

        The service_guard public boundary resolves operator authorization and
        canonical Task/strategy bindings; this store method independently
        re-validates the binding/approval, current epoch, no-resurrection rules
        and explicit supersede authorization, then writes approval rows/audit.
        Legacy Option B callers keep using register_approval() unchanged.
        """
        now = _now_int() if now is None else now
        if not isinstance(now, int) or isinstance(now, bool):
            raise ServiceGuardStoreError("invalid_request", "invalid now")
        audit = _validate_t1_audit(audit, expected_source="explicit_registration")
        if supersede_audit is not None:
            supersede_audit = _validate_t1_audit(
                supersede_audit, expected_source="explicit_registration"
            )
        approval, approval_json, approval_version, expires_at = (
            self._validate_approval_binding(binding, approval)
        )
        if expires_at is None:
            raise ServiceGuardStoreError("approval_invalid", "approval expiry is required")
        if now >= expires_at:
            raise ServiceGuardStoreError("approval_expired", "approval is expired")
        job_id = binding["job_id"]
        with self._tx() as conn:
            epoch = self._epoch_in_tx(conn, job_id)
            if epoch != binding["revocation_epoch"]:
                raise ServiceGuardStoreError(
                    "approval_binding_mismatch", "revocation epoch changed before registration"
                )
            existing = conn.execute(
                "SELECT * FROM approvals WHERE job_id = ? "
                "AND approval_binding_sha256 = ? AND approval_record_sha256 = ?",
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                ),
            ).fetchone()
            if existing is not None:
                row = _approval_record(existing)
                if row["status"] == "APPROVED":
                    if (
                        row["binding_sha256"] != binding["binding_sha256"]
                        or row["approval_version"] != approval_version
                    ):
                        raise ServiceGuardStoreError(
                            "approval_invalid", "approval record already registered differently"
                        )
                    return {
                        "status": "already_active",
                        "row": row,
                        "superseded_record_sha256": None,
                    }
                if row["status"] == "REVOKED":
                    raise ServiceGuardStoreError("approval_revoked", "approval was revoked")
                raise ServiceGuardStoreError(
                    "approval_superseded", "approval record was superseded"
                )
            revoked = conn.execute(
                "SELECT 1 FROM revoked_approvals WHERE job_id = ? "
                "AND approval_binding_sha256 = ? AND approval_record_sha256 = ?",
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                ),
            ).fetchone()
            if revoked is not None:
                raise ServiceGuardStoreError(
                    "approval_revoked", "revoked approval record cannot be resurrected"
                )
            active_rows = conn.execute(
                "SELECT * FROM approvals WHERE job_id = ? AND status = 'APPROVED'",
                (job_id,),
            ).fetchall()
            if len(active_rows) > 1:
                raise ServiceGuardStoreError("store_corrupt", "multiple active approvals")
            superseded_record_sha256: str | None = None
            if active_rows:
                if supersede_audit is None:
                    raise ServiceGuardStoreError(
                        "approval_supersede_required",
                        "replacing an active approval requires explicit supersede_approval "
                        "authorization",
                    )
                old = _approval_record(active_rows[0])
                cursor = conn.execute(
                    "UPDATE approvals SET status = 'SUPERSEDED', updated_at = ? "
                    "WHERE job_id = ? AND approval_binding_sha256 = ? "
                    "AND approval_record_sha256 = ? AND status = 'APPROVED'",
                    (
                        now,
                        job_id,
                        old["approval_binding_sha256"],
                        old["approval_record_sha256"],
                    ),
                )
                if cursor.rowcount != 1:
                    raise ServiceGuardStoreError(
                        "approval_supersedes_conflict", "active approval supersede CAS failed"
                    )
                superseded_record_sha256 = old["approval_record_sha256"]
                self._audit(
                    conn,
                    job_id=job_id,
                    claim_id=None,
                    event_type="approval_superseded",
                    from_state=None,
                    to_state=None,
                    version=None,
                    fencing_token=None,
                    actor=supersede_audit["actor"],
                    owner_id=None,
                    operation_id=None,
                    payload={
                        "approval_record_sha256": old["approval_record_sha256"],
                        "approval_binding_sha256": old["approval_binding_sha256"],
                        "revision": old["revision"],
                        "superseded_by_record_sha256": binding["approval_record_sha256"],
                        "superseded_by_binding_sha256": binding["approval_binding_sha256"],
                        "source": "explicit_registration",
                        "actor": supersede_audit["actor"],
                        "authorization_ref": supersede_audit["authorization_ref"],
                        "authorization_id": supersede_audit["authorization_id"],
                        "evidence_digest": supersede_audit["evidence_digest"],
                        "reason": supersede_audit["reason"],
                        "registration_channel": supersede_audit["registration_channel"],
                    },
                    now=now,
                )
            revision = int(
                conn.execute(
                    "SELECT COALESCE(MAX(revision), 0) AS r FROM approvals WHERE job_id = ?",
                    (job_id,),
                ).fetchone()["r"]
            ) + 1
            conn.execute(
                """
                INSERT INTO approvals(
                    job_id, approval_binding_sha256, approval_record_sha256,
                    binding_sha256, approval_json, approval_version, revision,
                    status, issued_at, expires_at, updated_at, revoked_at,
                    revocation_epoch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'APPROVED', ?, ?, ?, NULL, 0)
                """,
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                    binding["binding_sha256"],
                    approval_json,
                    approval_version,
                    revision,
                    now,
                    expires_at,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM approvals WHERE job_id = ? "
                "AND approval_binding_sha256 = ? AND approval_record_sha256 = ?",
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                ),
            ).fetchone()
            if row is None:
                raise ServiceGuardStoreError("store_unavailable", "approval registration failed")
            registered = _approval_record(row)
            self._audit(
                conn,
                job_id=job_id,
                claim_id=None,
                event_type="approval_registered",
                from_state=None,
                to_state=None,
                version=None,
                fencing_token=None,
                actor=audit["actor"],
                owner_id=None,
                operation_id=None,
                payload=_t1_approval_registered_payload(registered, audit),
                now=now,
            )
            return {
                "status": "registered",
                "row": registered,
                "superseded_record_sha256": superseded_record_sha256,
            }

    def migrate_approval_t1(
        self,
        binding: dict[str, Any],
        approval: dict[str, Any],
        *,
        audit: dict[str, Any],
        now: int | None = None,
    ) -> dict[str, Any]:
        """T1 per-job legacy migration: only no-history jobs or exact active."""
        now = _now_int() if now is None else now
        if not isinstance(now, int) or isinstance(now, bool):
            raise ServiceGuardStoreError("invalid_request", "invalid now")
        audit = _validate_t1_audit(audit, expected_source="legacy_migration")
        approval, approval_json, approval_version, expires_at = (
            self._validate_approval_binding(binding, approval)
        )
        if expires_at is None:
            raise ServiceGuardStoreError("approval_invalid", "approval expiry is required")
        if now >= expires_at:
            raise ServiceGuardStoreError("approval_expired", "approval is expired")
        job_id = binding["job_id"]
        with self._tx() as conn:
            epoch = self._epoch_in_tx(conn, job_id)
            if epoch != binding["revocation_epoch"]:
                raise ServiceGuardStoreError(
                    "approval_binding_mismatch", "revocation epoch changed before migration"
                )
            existing = conn.execute(
                "SELECT * FROM approvals WHERE job_id = ? "
                "AND approval_binding_sha256 = ? AND approval_record_sha256 = ?",
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                ),
            ).fetchone()
            if existing is not None:
                row = _approval_record(existing)
                if (
                    row["status"] == "APPROVED"
                    and row["binding_sha256"] == binding["binding_sha256"]
                    and row["approval_version"] == approval_version
                ):
                    return {"status": "already_active", "row": row, "would_write": False}
                raise ServiceGuardStoreError(
                    "migration_conflict",
                    "existing approval row/history is not the exact active record",
                )
            any_row = conn.execute(
                "SELECT 1 FROM approvals WHERE job_id = ? LIMIT 1", (job_id,)
            ).fetchone()
            if any_row is not None:
                raise ServiceGuardStoreError(
                    "migration_conflict", "job already has approval history"
                )
            tombstone = conn.execute(
                "SELECT 1 FROM revoked_approvals WHERE job_id = ? LIMIT 1", (job_id,)
            ).fetchone()
            if tombstone is not None:
                raise ServiceGuardStoreError(
                    "migration_conflict", "job has a revocation tombstone"
                )
            epoch_row = conn.execute(
                "SELECT 1 FROM approval_epochs WHERE job_id = ? LIMIT 1", (job_id,)
            ).fetchone()
            if epoch_row is not None:
                raise ServiceGuardStoreError(
                    "migration_conflict", "job has approval epoch history"
                )
            conn.execute(
                """
                INSERT INTO approvals(
                    job_id, approval_binding_sha256, approval_record_sha256,
                    binding_sha256, approval_json, approval_version, revision,
                    status, issued_at, expires_at, updated_at, revoked_at,
                    revocation_epoch
                ) VALUES (?, ?, ?, ?, ?, ?, 1, 'APPROVED', ?, ?, ?, NULL, 0)
                """,
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                    binding["binding_sha256"],
                    approval_json,
                    approval_version,
                    now,
                    expires_at,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM approvals WHERE job_id = ? "
                "AND approval_binding_sha256 = ? AND approval_record_sha256 = ?",
                (
                    job_id,
                    binding["approval_binding_sha256"],
                    binding["approval_record_sha256"],
                ),
            ).fetchone()
            if row is None:
                raise ServiceGuardStoreError("store_unavailable", "approval migration failed")
            registered = _approval_record(row)
            self._audit(
                conn,
                job_id=job_id,
                claim_id=None,
                event_type="approval_registered",
                from_state=None,
                to_state=None,
                version=None,
                fencing_token=None,
                actor=audit["actor"],
                owner_id=None,
                operation_id=None,
                payload=_t1_approval_registered_payload(registered, audit),
                now=now,
            )
            return {"status": "migrated", "row": registered, "would_write": True}
T1_SOURCES = ("explicit_registration", "legacy_migration")
T1_CHANNELS = {
    "cli_register_approval",
    "cli_migrate_approval",
    "jobs_api_register_approval",
    "jobs_api_migrate_approval",
}


def _validate_t1_audit(audit: Any, *, expected_source: str) -> dict[str, str]:
    if not isinstance(audit, dict):
        raise ServiceGuardStoreError("invalid_request", "audit metadata must be an object")
    actor = audit.get("actor")
    auth_ref = audit.get("authorization_ref")
    auth_id = audit.get("authorization_id")
    evidence = audit.get("evidence_digest")
    reason = audit.get("reason")
    channel = audit.get("registration_channel")
    source = audit.get("source")
    if source not in T1_SOURCES or source != expected_source:
        raise ServiceGuardStoreError("invalid_request", "invalid audit source")
    if not isinstance(actor, str) or not actor.strip():
        raise ServiceGuardStoreError("invalid_request", "audit actor is required")
    if not isinstance(auth_ref, str) or not auth_ref.startswith("op_"):
        raise ServiceGuardStoreError("invalid_request", "audit authorization_ref is invalid")
    if not isinstance(auth_id, str) or not auth_id.strip():
        raise ServiceGuardStoreError("invalid_request", "audit authorization_id is invalid")
    if not _is_sha(evidence):
        raise ServiceGuardStoreError("invalid_request", "audit evidence_digest is invalid")
    if not isinstance(reason, str) or not reason.strip():
        raise ServiceGuardStoreError("invalid_request", "audit reason is required")
    if channel not in T1_CHANNELS:
        raise ServiceGuardStoreError("invalid_request", "audit registration_channel is invalid")
    return {
        "source": source,
        "actor": actor.strip(),
        "authorization_ref": auth_ref,
        "authorization_id": auth_id.strip(),
        "evidence_digest": evidence,
        "reason": reason.strip(),
        "registration_channel": channel,
    }


def _t1_approval_registered_payload(
    registered: dict[str, Any], audit: dict[str, str]
) -> dict[str, Any]:
    return {
        "approval_record_sha256": registered["approval_record_sha256"],
        "approval_binding_sha256": registered["approval_binding_sha256"],
        "binding_sha256": registered["binding_sha256"],
        "approval_version": registered["approval_version"],
        "revision": registered["revision"],
        "expires_at": registered["expires_at"],
        "source": audit["source"],
        "actor": audit["actor"],
        "authorization_ref": audit["authorization_ref"],
        "authorization_id": audit["authorization_id"],
        "evidence_digest": audit["evidence_digest"],
        "reason": audit["reason"],
        "registration_channel": audit["registration_channel"],
    }


_SNAPSHOT_VERSION = 2
_SNAPSHOT_LOCK_TIMEOUT_SECONDS = 5.0
_SQLITE_DB_PENDING_BYTE = 0x40000000
_SQLITE_DB_LOCK_BYTES = 512
# SQLite WAL-index shared-memory lock byte for the checkpoint slot (sqlite3
# wal.c lock slots). A shared lock blocks exclusive (FULL/RESTART/TRUNCATE)
# checkpoints and recovery from resetting/truncating the WAL, while WAL writers
# may append commits and PASSIVE/partial checkpoints may still copy WAL pages
# into the DB file. The DB file is copied first and the WAL later, so a WAL
# prefix read under this lock yields a complete committed state (old or new),
# never a mixed state. The helper process makes the POSIX lock visible to
# SQLite connections in this process too (fcntl locks are per-process).
_SQLITE_SHM_CKPT_LOCK_BYTE = 124

_SNAPSHOT_COPY_HELPER = r"""
import fcntl
import os
import stat
import sys
import time

PENDING_BYTE = 0x40000000
DB_LOCK_BYTES = 512
CKPT_LOCK_BYTE = 124

db_path = sys.argv[1]
out_dir = sys.argv[2]
timeout = float(sys.argv[3])
shm_path = db_path + "-shm"
wal_path = db_path + "-wal"


def read_copy(src_fd, dst_path):
    with open(dst_path, "wb") as out:
        while True:
            chunk = os.read(src_fd, 1 << 20)
            if not chunk:
                break
            out.write(chunk)


def copy_wal():
    if not os.path.lexists(wal_path):
        return
    try:
        info = os.lstat(wal_path)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        sys.exit(5)
    try:
        wal_fd = os.open(wal_path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    except OSError:
        sys.exit(7)
    try:
        if not stat.S_ISREG(os.fstat(wal_fd).st_mode):
            sys.exit(5)
        read_copy(wal_fd, os.path.join(out_dir, "snapshot.sqlite3-wal"))
    finally:
        os.close(wal_fd)


try:
    db_fd = os.open(db_path, os.O_RDONLY | os.O_NOFOLLOW)
except FileNotFoundError:
    sys.exit(2)
except OSError:
    sys.exit(7)

try:
    if not stat.S_ISREG(os.fstat(db_fd).st_mode):
        sys.exit(5)
    deadline = time.monotonic() + timeout
    mode = None
    while time.monotonic() < deadline:
        if os.path.lexists(shm_path):
            try:
                shm_info = os.lstat(shm_path)
                if not stat.S_ISREG(shm_info.st_mode):
                    sys.exit(5)
                shm_fd = os.open(shm_path, os.O_RDWR | os.O_NOFOLLOW)
            except FileNotFoundError:
                time.sleep(0.005)
                continue
            except OSError:
                sys.exit(7)
            try:
                # A shared lock on SQLite's checkpoint slot blocks exclusive
                # reset/truncate checkpoints and recovery while allowing WAL
                # writers to append. PASSIVE/partial DB writes are superseded by
                # the later WAL copy; the copied prefix is a complete committed
                # state (old or new), never a mix.
                try:
                    fcntl.lockf(shm_fd, fcntl.LOCK_SH | fcntl.LOCK_NB, 1, CKPT_LOCK_BYTE)
                except OSError:
                    time.sleep(0.005)
                    continue
                try:
                    os.lseek(db_fd, 0, os.SEEK_SET)
                    read_copy(db_fd, os.path.join(out_dir, "snapshot.sqlite3"))
                    copy_wal()
                    mode = "wal-shm"
                    break
                finally:
                    fcntl.lockf(shm_fd, fcntl.LOCK_UN, 1, CKPT_LOCK_BYTE)
            finally:
                os.close(shm_fd)
        else:
            try:
                lock_fd = os.open(db_path, os.O_RDWR | os.O_NOFOLLOW)
            except FileNotFoundError:
                sys.exit(2)
            except OSError:
                sys.exit(9)
            try:
                if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
                    sys.exit(5)
                try:
                    fcntl.lockf(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB, DB_LOCK_BYTES, PENDING_BYTE)
                except OSError:
                    time.sleep(0.005)
                    continue
                try:
                    if os.path.lexists(shm_path):
                        time.sleep(0.005)
                        continue
                    os.lseek(db_fd, 0, os.SEEK_SET)
                    read_copy(db_fd, os.path.join(out_dir, "snapshot.sqlite3"))
                    copy_wal()
                    mode = "db"
                    break
                finally:
                    fcntl.lockf(lock_fd, fcntl.LOCK_UN, DB_LOCK_BYTES, PENDING_BYTE)
            finally:
                os.close(lock_fd)
    if mode is None:
        sys.exit(4)
    print(mode)
finally:
    os.close(db_fd)
"""


def _snapshot_identity_payload(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "snapshot_version": snapshot.get("snapshot_version"),
        "snapshot_consistency": snapshot.get("snapshot_consistency"),
        "snapshot_lock_mode": snapshot.get("snapshot_lock_mode"),
        "exists": snapshot.get("exists"),
        "schema_version": snapshot.get("schema_version"),
        "approvals": snapshot.get("approvals"),
        "revocations": snapshot.get("revocations"),
        "epoch": snapshot.get("epoch"),
        "epoch_row": snapshot.get("epoch_row"),
        "snapshot_db_sha256": snapshot.get("snapshot_db_sha256"),
        "snapshot_wal_sha256": snapshot.get("snapshot_wal_sha256"),
        "snapshot_wal_present": snapshot.get("snapshot_wal_present"),
    }


def _seal_snapshot(
    base: dict[str, Any],
    *,
    consistency: str,
    lock_mode: str | None,
    db_sha256: str | None,
    wal_sha256: str | None,
    wal_present: bool,
) -> dict[str, Any]:
    snapshot = {
        **base,
        "snapshot_version": _SNAPSHOT_VERSION,
        "snapshot_consistency": consistency,
        "snapshot_lock_mode": lock_mode,
        "snapshot_db_sha256": db_sha256,
        "snapshot_wal_sha256": wal_sha256,
        "snapshot_wal_present": wal_present,
    }
    snapshot["snapshot_sha256"] = sha256_hex(
        canonical_json(_snapshot_identity_payload(snapshot))
    )
    return snapshot


def _absent_snapshot() -> dict[str, Any]:
    return _seal_snapshot(
        {
            "exists": False,
            "schema_version": None,
            "approvals": [],
            "revocations": [],
            "epoch": 0,
            "epoch_row": None,
        },
        consistency="absent",
        lock_mode=None,
        db_sha256=None,
        wal_sha256=None,
        wal_present=False,
    )


def verify_store_snapshot_identity(snapshot: Any) -> bool:
    """Return True iff a snapshot carries a self-consistent v2 identity."""
    if not isinstance(snapshot, dict):
        return False
    if snapshot.get("snapshot_version") != _SNAPSHOT_VERSION:
        return False
    consistency = snapshot.get("snapshot_consistency")
    lock_mode = snapshot.get("snapshot_lock_mode")
    db_sha = snapshot.get("snapshot_db_sha256")
    wal_sha = snapshot.get("snapshot_wal_sha256")
    wal_present = snapshot.get("snapshot_wal_present")
    if consistency == "absent":
        if (
            snapshot.get("exists") is not False
            or lock_mode is not None
            or db_sha is not None
            or wal_sha is not None
            or wal_present is not False
        ):
            return False
    elif consistency == "consistent":
        if (
            snapshot.get("exists") is not True
            or lock_mode not in {"wal-shm", "db"}
            or not _is_sha(db_sha)
            or not isinstance(wal_present, bool)
            or (wal_present and not _is_sha(wal_sha))
            or (not wal_present and wal_sha is not None)
        ):
            return False
    else:
        return False
    try:
        expected = sha256_hex(canonical_json(_snapshot_identity_payload(snapshot)))
    except (TypeError, ValueError):
        return False
    return snapshot.get("snapshot_sha256") == expected


def _copy_snapshot_locked(path: Path, temp_path: Path, timeout: float) -> str:
    """Copy DB+WAL under SQLite checkpoint/reset coordination via a helper.

    Returns the lock mode ("wal-shm" or "db"). Raises the explicit
    ServiceGuardStoreError classes used by the read-only snapshot API.
    """
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                _SNAPSHOT_COPY_HELPER,
                str(path),
                str(temp_path),
                str(timeout),
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 5.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ServiceGuardStoreError(
            "store_unavailable", "consistent snapshot unavailable: lock helper failed"
        ) from exc
    if proc.returncode == 2:
        raise FileNotFoundError(str(path))
    if proc.returncode == 4:
        raise ServiceGuardStoreError(
            "store_unavailable",
            "consistent snapshot unavailable: writer/checkpoint lock timeout; state withheld",
        )
    if proc.returncode == 5:
        raise ServiceGuardStoreError(
            "store_corrupt", "guard database/WAL/SHM is not a regular non-symlink file"
        )
    if proc.returncode != 0:
        raise ServiceGuardStoreError(
            "store_unavailable",
            f"consistent snapshot unavailable: copy helper rc={proc.returncode}",
        )
    mode = proc.stdout.strip()
    if mode not in {"wal-shm", "db"}:
        raise ServiceGuardStoreError(
            "store_unavailable", "consistent snapshot unavailable: unknown lock mode"
        )
    return mode


def read_store_snapshot_readonly(root: str | Path, job_id: str) -> dict[str, Any]:
    """Read a consistent SQLite snapshot of approval authority without writes.

    A helper process holds a shared SQLite WAL checkpoint lock while DB and WAL
    bytes are copied together into a private temp directory outside the guard
    root. Exclusive (FULL/RESTART/TRUNCATE) checkpoints and recovery cannot
    reset/truncate the WAL; WAL writers may append commits and PASSIVE/partial
    checkpoints may still write DB pages. DB is copied first and WAL second, so
    a later WAL prefix supersedes any such DB page and SQLite reads a complete
    committed state (old or new), never a mixed state. With no live WAL-index
    the helper takes SQLite's database pending/exclusive lock instead. The
    frozen DB+WAL pair is then queried inside one read transaction on the
    private copy.

    No initialize/_open/_tx call is made on the guard store, so absent
    DB/dirs stay absent and existing DB/WAL/SHM/dir bytes and metadata are
    unchanged. A direct SQLite read-only connection to the source is not used:
    opening a WAL database read-only creates/modifies -shm (or -wal), which
    would violate the no-side-effects contract including absent SHM. Instead
    the locked DB-first/WAL-second copy above is queried by SQLite in one read
    transaction on the private copy. The returned snapshot carries a versioned
    self-verifying identity (snapshot_sha256 over canonical content plus source
    DB/WAL hashes); if a consistent lock cannot be acquired, the call fails
    closed with store_unavailable rather than returning a mixed snapshot.
    """
    if not _JOB_ID.fullmatch(str(job_id or "")):
        raise ServiceGuardStoreError("invalid_request", "invalid job_id")
    root_path = Path(root).resolve()
    var_dir = root_path / "var"
    jobs_dir = var_dir / "jobs"
    path = jobs_dir / "service_guard.sqlite3"
    for directory in (var_dir, jobs_dir):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            return _absent_snapshot()
        except OSError as exc:
            raise ServiceGuardStoreError("store_unavailable", str(exc)) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ServiceGuardStoreError("store_corrupt", "guard directory is not a real directory")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return _absent_snapshot()
    except OSError as exc:
        raise ServiceGuardStoreError("store_unavailable", str(exc)) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ServiceGuardStoreError("store_corrupt", "guard database is not a regular file")
    for suffix, label in (("-wal", "guard WAL"), ("-shm", "guard SHM")):
        side_path = Path(str(path) + suffix)
        try:
            side_info = side_path.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ServiceGuardStoreError("store_unavailable", str(exc)) from exc
        if stat.S_ISLNK(side_info.st_mode) or not stat.S_ISREG(side_info.st_mode):
            raise ServiceGuardStoreError(
                "store_corrupt", f"{label} is not a regular file"
            )
    timeout = max(0.05, float(_SNAPSHOT_LOCK_TIMEOUT_SECONDS))
    try:
        with tempfile.TemporaryDirectory(prefix="jobs-t1-ro-") as temp_dir:
            temp_path = Path(temp_dir)
            temp_db = temp_path / "snapshot.sqlite3"
            temp_wal = temp_path / "snapshot.sqlite3-wal"
            try:
                lock_mode = _copy_snapshot_locked(path, temp_path, timeout)
            except FileNotFoundError:
                return _absent_snapshot()
            db_bytes = temp_db.read_bytes()
            dwal_bytes = temp_wal.read_bytes() if temp_wal.is_file() else None
            db_sha = sha256_hex(db_bytes)
            wal_sha = sha256_hex(dwal_bytes) if dwal_bytes is not None else None
            conn = sqlite3.connect(str(temp_db), timeout=5.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                # Query the frozen private pair through one read transaction.
                conn.execute("BEGIN")
                versions = [
                    int(row["version"])
                    for row in conn.execute(
                        "SELECT version FROM schema_migrations ORDER BY version"
                    ).fetchall()
                ]
                if versions not in ([1], [2], [1, 2]):
                    raise ServiceGuardStoreError(
                        "store_corrupt", "unsupported guard schema versions"
                    )
                tables = {
                    str(row["name"])
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                approvals: list[dict[str, Any]] = []
                if "approvals" in tables:
                    rows = conn.execute(
                        "SELECT * FROM approvals WHERE job_id = ? ORDER BY revision",
                        (job_id,),
                    ).fetchall()
                    approvals = [_approval_record(row) for row in rows]
                revocations: list[dict[str, Any]] = []
                if "revoked_approvals" in tables:
                    rows = conn.execute(
                        "SELECT * FROM revoked_approvals WHERE job_id = ? "
                        "ORDER BY revocation_epoch, revoked_at",
                        (job_id,),
                    ).fetchall()
                    revocations = [dict(row) for row in rows]
                epoch_row: dict[str, Any] | None = None
                if "approval_epochs" in tables:
                    row = conn.execute(
                        "SELECT * FROM approval_epochs WHERE job_id = ?", (job_id,)
                    ).fetchone()
                    epoch_row = dict(row) if row is not None else None
                epoch = int(epoch_row["revocation_epoch"]) if epoch_row is not None else 0
                conn.execute("COMMIT")
                return _seal_snapshot(
                    {
                        "exists": True,
                        "schema_version": max(versions),
                        "approvals": approvals,
                        "revocations": revocations,
                        "epoch": epoch,
                        "epoch_row": epoch_row,
                    },
                    consistency="consistent",
                    lock_mode=lock_mode,
                    db_sha256=db_sha,
                    wal_sha256=wal_sha,
                    wal_present=dwal_bytes is not None,
                )
            except sqlite3.Error as exc:
                raise ServiceGuardStoreError("store_corrupt", str(exc)) from exc
            finally:
                conn.close()
    except OSError as exc:
        if isinstance(exc, FileNotFoundError):
            return _absent_snapshot()
        raise ServiceGuardStoreError("store_unavailable", str(exc)) from exc
