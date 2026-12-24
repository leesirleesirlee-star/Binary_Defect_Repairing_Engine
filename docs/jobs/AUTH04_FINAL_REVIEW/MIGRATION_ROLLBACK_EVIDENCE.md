# AUTH-04 Final Review — Migration & Rollback Evidence

Status: **IMPLEMENTED — PENDING M1 RE-REVIEW**. Source: `pipeline/jobs/service_guard_store.py` (`SCHEMA_VERSION = 2`, `_migrate_v1_to_v2`, `_ensure_schema`, `_verify_current_schema`/`_verify_columns`). Schema context: [AUTHORITY_STATE_MACHINE.md](AUTHORITY_STATE_MACHINE.md).

## 1. Schema versions and required objects

`SCHEMA_VERSION = 2`. `schema_migrations` stores version rows; accepted states are: empty (fresh v2 creation), `[2]`, `[1, 2]` (completed migration/reopen), or `[1]` (migration path). Any other version set (e.g. future `[3]`) is rejected with `ServiceGuardStoreError("migration_failed")`.

**v1 required objects** (`_v1_objects`): `schema_migrations, claims, fencing_counters, approval_epochs, revoked_approvals, audit_events, audit_events_job_idx, audit_events_no_update, audit_events_no_delete, claims_terminal_no_update, claims_no_delete`.

**v2 additional required objects** (`_v2_objects`): `approvals, approvals_no_delete, approvals_immutable_fields, approvals_status_transition, one_active_approval_per_job, approvals_job_revision_idx`. `_verify_columns` additionally requires all columns of `claims` (including `approval_revision`), `approval_epochs`, `audit_events`, `revoked_approvals`, and `approvals` (13 columns listed below).

## 2. Explicit v1 → v2 DDL

Executed as individual `conn.execute(...)` statements inside the caller's explicit `BEGIN IMMEDIATE` transaction (never `executescript`):

```sql
CREATE TABLE approvals (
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
);

CREATE UNIQUE INDEX one_active_approval_per_job
    ON approvals(job_id) WHERE status = 'APPROVED';
CREATE INDEX approvals_job_revision_idx ON approvals(job_id, revision);

CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT, 'approvals are durable; delete is forbidden'); END;

CREATE TRIGGER approvals_immutable_fields BEFORE UPDATE ON approvals
WHEN NEW.job_id IS NOT OLD.job_id
  OR NEW.approval_binding_sha256 IS NOT OLD.approval_binding_sha256
  OR NEW.approval_record_sha256 IS NOT OLD.approval_record_sha256
  OR NEW.binding_sha256 IS NOT OLD.binding_sha256
  OR NEW.approval_json IS NOT OLD.approval_json
  OR NEW.approval_version IS NOT OLD.approval_version
  OR NEW.revision IS NOT OLD.revision
  OR NEW.issued_at IS NOT OLD.issued_at
  OR NEW.expires_at IS NOT OLD.expires_at
BEGIN SELECT RAISE(ABORT, 'approval immutable fields cannot change'); END;

CREATE TRIGGER approvals_status_transition BEFORE UPDATE OF status ON approvals
WHEN NOT (
    (OLD.status = 'APPROVED' AND NEW.status IN ('REVOKED','SUPERSEDED'))
    OR OLD.status = NEW.status
)
BEGIN SELECT RAISE(ABORT, 'invalid approval status transition'); END;

ALTER TABLE claims ADD COLUMN approval_revision INTEGER NOT NULL DEFAULT 0;

INSERT INTO schema_migrations(version, applied_at) VALUES (2, <now>);
```

No `executescript` call is used: each statement is executed directly under `BEGIN IMMEDIATE` so the transaction can roll back atomically; the store comment explicitly says `executescript() is deliberately not used because it may implicitly commit`. The test inspects the AST of `SQLiteClaimStore._migrate_v1_to_v2` and asserts there is no `executescript` call (name or attribute).

## 3. Migration algorithm and rollback

1. `_ensure_schema` reads `sqlite_master` objects:
   - no objects: create full v2 schema directly under `BEGIN IMMEDIATE`, insert `schema_migrations(2)`.
   - otherwise require `_v1_objects()` subset; read `schema_migrations` versions.
   - versions `[2]` or `[1, 2]`: verify all v2 objects + required columns; mark initialized.
   - versions `[1]`: `BEGIN IMMEDIATE`, re-read objects/versions; if still `[1]` and v1 objects complete, run `_migrate_v1_to_v2`; then re-read and verify v2 objects/columns; `COMMIT`.
   - other versions (e.g. `[3]` or mixed unknown): `migration_failed`.
2. On `ServiceGuardStoreError` or `sqlite3.Error` during migration, `ROLLBACK` is issued and `ServiceGuardStoreError("migration_failed")` is raised; no partial DDL/`ALTER TABLE`/`schema_migrations(2)` remains.
3. Late-DDL collision rollback test: pre-create `approvals_job_revision_idx` on `schema_migrations(applied_at)` so `CREATE TABLE approvals`, unique index and triggers run first, then `CREATE INDEX approvals_job_revision_idx` fails; transaction rolls back, proving earlier DDL + `ALTER TABLE claims` + version insert are undone.

## 4. Tests and results

All tests in `tests/jobs/test_service_guard_auth04_atomic.py` (25 passed) are part of the final-review `tests/jobs` run: **252 passed in 29.04s**.

| Test (exact name) | What it proves | Result |
|---|---|---|
| `test_auth04_f_v1_to_v2_migration_preserves_rows_without_executescript` | Manually built v1 fixture (`_create_v1_database` with v1 DDL + legacy claim/approval_epochs/revoked_approvals/audit rows) migrates to schema version 2; versions become `[1,2]`; `approval_revision` column added default 0; claim/epoch 2/revoked history/legacy audit preserved; v2 objects exist; migration idempotent on reopen; AST check confirms no `executescript` call. | Pass |
| `test_auth04_f_failed_v1_to_v2_migration_rolls_back_atomically` | Pre-existing `approvals_job_revision_idx` collision late in DDL → `migration_failed`; versions remain `[1]`, `approval_revision` absent, `approvals`/unique index/triggers absent, pre-existing index remains, v1 claim/revoked history intact, repeat initialization still fails closed. | Pass |
| `test_auth04_f_missing_approval_schema_objects_fail_closed[missing_approvals_table]` | Drop `approvals` table → reopen `migration_failed`. | Pass |
| `test_auth04_f_missing_approval_schema_objects_fail_closed[missing_approvals_column]` | Drop `approvals.approval_version` (replace trigger object to keep object set) → `migration_failed` from column verification. | Pass |
| `test_auth04_f_missing_approval_schema_objects_fail_closed[missing_approvals_trigger]` | Drop `approvals_no_delete` trigger → `migration_failed`. | Pass |
| `test_auth04_f_missing_approval_schema_objects_fail_closed[missing_approvals_index]` | Drop `one_active_approval_per_job` index → `migration_failed`. | Pass |
| `test_auth04_f_future_schema_version_fails_closed` | Set `schema_migrations` version 3 → `migration_failed`. | Pass |
| `test_auth04_f_corrupt_approval_json_or_digest_fails_closed[...]` (3 params: digest mismatch, non-canonical JSON, invalid JSON) | Raw corrupt `approvals` row → `approvals_for_job` raises `store_corrupt` (fail closed). | Pass |

Supporting existing tests (also passing): `tests/jobs/test_service_guard.py::test_terminal_and_audit_are_immutable_and_store_tamper_fails_closed` (schema version tamper/corrupt DB), `tests/jobs/test_service_guard_adversarial.py::test_g08_schema_reopen_must_detect_missing_immutability_triggers`, `test_g08_corrupt_database_row_and_schema_fail_closed_zero_apply`.

## 5. Rollback limitations / non-claims

- Rollback evidence covers SQLite DDL/transaction rollback on migration failure; it does not claim rollback of prior v1 data (v1 rows are preserved and migrated, not reverted), nor host-level DB backup/restore or multi-host schema coordination.
- Corrupt `approvals` row content is rejected at read/use (`store_corrupt`), not auto-repaired; missing/corrupt schema fails closed `migration_failed` and requires operator repair/restore.
- Schema triggers protect API invariants under the accepted trusted-host/OS-account boundary (A414-03); raw SQLite writer can drop triggers/REPLACE after schema check (R-6/A414-03 accepted non-production). See [RESIDUAL_RISK_MATRIX.md](RESIDUAL_RISK_MATRIX.md).
