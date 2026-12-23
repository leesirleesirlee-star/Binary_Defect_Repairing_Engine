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
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from pipeline.jobs.canonical import canonical_json, sha256_hex

SCHEMA_VERSION = 1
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
    for key in ("version", "fencing_token", "revocation_epoch"):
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
            "SELECT name FROM sqlite_master WHERE type IN ('table','trigger') "
            "AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        return {str(row["name"]) for row in rows}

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

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        objects = self._schema_objects(conn)
        if not objects:
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._create_schema(conn, _now_int())
                conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                # Another process may have completed the atomic initial
                # migration between our empty-schema read and BEGIN IMMEDIATE.
                # Re-check; only accept a complete current v1 schema.
                code, detail = _sqlite_code(exc)
                try:
                    objects_after = self._schema_objects(conn)
                    rows_after = (
                        conn.execute(
                            "SELECT version FROM schema_migrations ORDER BY version"
                        ).fetchall()
                        if "schema_migrations" in objects_after
                        else []
                    )
                    versions_after = [int(row["version"]) for row in rows_after]
                except sqlite3.Error:
                    versions_after = []
                    objects_after = set()
                if versions_after == [SCHEMA_VERSION] and {
                    "claims",
                    "fencing_counters",
                    "approval_epochs",
                    "revoked_approvals",
                    "audit_events",
                    "audit_events_no_update",
                    "audit_events_no_delete",
                    "claims_terminal_no_update",
                    "claims_no_delete",
                }.issubset(objects_after):
                    try:
                        self._verify_columns(conn)
                    except ServiceGuardStoreError:
                        raise ServiceGuardStoreError(
                            "migration_failed", f"{code}: {detail}"
                        ) from exc
                    self._initialized = True
                    return
                raise ServiceGuardStoreError("migration_failed", f"{code}: {detail}") from exc
            self._initialized = True
            return
        required = {
            "schema_migrations",
            "claims",
            "fencing_counters",
            "approval_epochs",
            "revoked_approvals",
            "audit_events",
            "audit_events_no_update",
            "audit_events_no_delete",
            "claims_terminal_no_update",
            "claims_no_delete",
        }
        if not required.issubset(objects):
            raise ServiceGuardStoreError(
                "migration_failed", "guard schema is incomplete or unknown"
            )
        try:
            rows = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
        except sqlite3.Error as exc:
            code, detail = _sqlite_code(exc)
            raise ServiceGuardStoreError(code, detail) from exc
        versions = [int(row["version"]) for row in rows]
        if versions != [SCHEMA_VERSION]:
            raise ServiceGuardStoreError(
                "migration_failed", f"unsupported guard schema versions: {versions}"
            )
        self._verify_columns(conn)
        self._initialized = True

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
                approval_version, revocation_epoch, reason_codes,
                created_at, updated_at
            ) VALUES (?, ?, 'CLAIMED', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?)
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
                    revoked_approval_binding_sha256,
                    revoked_approval_record_sha256,
                ),
            )
            if (
                revoked_approval_binding_sha256 is not None
                and revoked_approval_record_sha256 is not None
            ):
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
                        revoked_approval_binding_sha256,
                        revoked_approval_record_sha256,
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
                    "revoked_approval_binding_sha256": revoked_approval_binding_sha256,
                    "revoked_approval_record_sha256": revoked_approval_record_sha256,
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
                    now=now,
                )
            rebind = {
                "binding_sha256": binding["binding_sha256"],
                "approval_record_sha256": binding["approval_record_sha256"],
                "approval_binding_sha256": binding["approval_binding_sha256"],
                "approval_version": binding["approval_version"],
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

        The transaction verifies owner/token/version, approval record/binding,
        current revocation epoch, and no existing intent before setting
        APPLY_INTENT_DURABLE. Once committed, the intent is never auto-rolled
        back or auto-retried.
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
