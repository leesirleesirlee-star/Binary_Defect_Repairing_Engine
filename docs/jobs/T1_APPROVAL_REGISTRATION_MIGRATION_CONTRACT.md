# T1 Approval Registration & Migration Contract (design; pending M1 decision)

Status: **DESIGN — PENDING M1 DECISION** · **module:jobs** · **docs-only / non-production** · **no production or test code is changed by this contract**.

- **Current main:** `dd6bc071ea53e41655a2b101689dbd044362df0a` (2026-12-24; after #414 merged as `1cc21396` and #461 merged as `dd6bc071`).
- **#414 authority:** APPROVED at exact Head `3ff821bf947681d38a293ec75204ca68c63523ef` (M1 review `6497344569`, `D-03-EX-04` recorded under `#459`), merged as `1cc21396` at 2026-12-24T14:17:47Z; **AUTH-04 accepted**; M1 Bootstrap Option B is accepted only as temporary current non-production compatibility mode; before P0-09 acceptance/production remove implicit bootstrap (Option A strict) / require explicit audited registration or migration (M1 decision 1 of review `6497344569`).
- **D1–D7:** DECIDED for the minimum Jobs Service Guard (#455 comment `7999667354`; snapshot decision reference #448 comment `7999704790`). Post-intent policy is confirmed exactly as AUTH-04-B.
- **D-03 boundary:** `D-03` is the ACTIVE temporary #459 governance exception (M2+M1 P0 execution/Critical-review exception; expires earlier of M4 return or 2026-12-31 23:59:59 SGT; no CODEOWNERS/ruleset/approval-pool/owner-of-record change; each Critical P0 using it requires an M1-recorded `D-03-EX` — see [p0-09-1-pr-dag-2026-12-19.md](../acceptance/p0-09-1-pr-dag-2026-12-19.md) §101. This contract does not widen D-03; it records the next T1 implementation/decision request only.
- **Gates:** **T1 (this contract) is required before P0-09 acceptance/production.** **T2 (separate module:gui PR) is mandatory before P0-09 acceptance/closure.** #414/#461 merges do **not** close P0-09; #461 is already rebased/merged as dd6bc071 after #414.
- **Non-claims:** no P0-09 closure, no production Trust Root/signing/key custody/IAM, no production approval/issuer authentication, no Release/Verified claim, no exactly-once or automatic rollback claim, no M1 acceptance of T1 yet. This document is a design contract for M1 decision, not an implementation or approval.

## Implementation addendum (2026-12-25; M1 decisions #468 comment 8062688907)

- **M1 decisions:** all T1-1..T1-7 and T1-D1..T1-D7 decisions are recorded in #468 comment 8062688907. They authorize implementation to be proposed, not production IAM/Trust Root or P0-09 closure. The original design status/checklist above is retained as history; M1 decisions control where they refine it.
- **T1-API (this PR):** implements the strict D1 operator resolver (validate every entry, exactly one valid match, reject ambiguous/malformed/invalid matches with no first-valid fallback, allowed actions `register_approval`, `migrate_approval`, `supersede_approval` plus existing `manual_reconcile`/`revoke_approval`); public APIs `register_approval`, `migrate_approval` (required boolean `dry_run`), read-only `approval_status` (Jobs-derived effective status ACTIVE/EXPIRED/REVOKED/SUPERSEDED/MISMATCH/MISSING/UNKNOWN + raw status/evaluated_at/checks; no caller now; no DB/WAL/SHM/dir creation; corrupt/unavailable fail closed); CLI `register-approval` and `migrate-approval` (strict exact keys, unknown/extra/authority/now fields rejected, invalid_request exit 2, no batch); `approval_registered` audit payload/`audit_events.actor` extension (source, actor, authorization_ref, authorization_id, evidence_digest, reason, registration_channel + existing fields; schema v2 unchanged; no backfill; no legacy_bootstrap source); explicit registration/migration semantics with no auto migration.
- **T1-2 supersede interpretation (for M1 confirmation):** replacing a different active APPROVED record requires **two** explicit operator-authorized actions for the actor/job: `register_approval` (as in the API signature) **and** `supersede_approval`; the store atomically supersedes the old row and inserts the new row (revision MAX+1), with `approval_superseded` + `approval_registered` audits (actor/authorization/evidence/reason/channel recorded) and never two active rows. Exact active record re-registration is idempotent without `supersede_approval`. Fresh explicit registration after REVOKED/SUPERSEDED history is allowed with `register_approval` only (no active row); old records are never resurrected. Both explicit revoke-then-register and explicit supersede are allowed. M1 requested confirmation of this extra-action interpretation.
- **T1-CUTOVER (stacked PR, not in T1-API):** removes the implicit Option B `store.register_approval` call from `ServiceGuard.execute` and enforces the pre-existing SQLite APPROVED record/binding/version/expiry/current-epoch precondition before recover/acquire; no runtime Option B toggle; `legacy_bootstrap` historical only; existing tests updated to explicit registration fixtures; SC-01/02/03/11/12 added. Until T1-CUTOVER lands, the legacy Option B implicit bootstrap remains temporarily unchanged in PR1.
- **T1-D2 residual:** evidence_digest is an opaque operator-declared 64-hex audit reference; T1 does not resolve/prove evidence existence or recompute its hash.
- **T1-D4 public API now (M1 confirmation requested):** the production public APIs `register_approval`, `migrate_approval` and `approval_status` expose **no** caller `now` parameter; CLI commands expose no `now`. Production time comes from the Jobs runtime. The optional `now` from the approved T1-5 signature is retained only on private `_register_approval_entry` / `_migrate_approval_entry` internal/test seams (not production-reachable), which deterministic tests use. This intentionally refines the T1-5 signature in favor of T1-D4.
- **T1-2 extra-action note:** `supersede_approval` is an operator-authorization-file action only; there is no caller/CLI supersede parameter or boolean. Replacing a different active row requires both `register_approval` and `supersede_approval` actions for the actor/job, explicitly avoiding accidental implicit overwrite; M1 confirmation of this interpretation is requested.
- **Status:** T1 implementation requires M1 exact-head review; T2 module:gui remains a separate mandatory prerequisite before P0-09 acceptance/closure; no P0-09 closure/Trust Root/Release/Verified/exactly-once claim; no schema v3/backfill.

## 1. Authority and cutover (Option A strict)

### 1.1 Strict execution authority

- **Option A strict removes the implicit legacy bootstrap from `ServiceGuard.execute`.** On current main (pre-T1) `ServiceGuard.execute` (line 648) calls `self.store.register_approval(binding, decision.get("approval"), now=now)` at line 704 after provider authorization/binding/revoked checks and before recovery/claim. Under T1, execution **must not** call any registration/import path; that call is removed and execution requires a pre-existing SQLite approval.
- **Execution precondition:** before recovery/claim/intent/Apply, the guard must verify a **pre-existing SQLite `APPROVED` row** matching the exact:
  - `job_id`;
  - `approval_record_sha256` (canonical approval record bytes) and `approval_binding_sha256` / `approval_version`;
  - `binding_sha256` for the current provider/Task/strategy/request/epoch binding;
  - non-expired `expires_at` (`now < expires_at` when set);
  - current `revocation_epoch` and no exact-record revocation/tombstone; and
  - unique active `APPROVED` row with matching active revision.
- **Fail closed:** missing row, expired, revoked, superseded, tombstoned, wrong job/binding/strategy/request/record/version, multiple active/corrupt store, or any mismatch must raise `GuardAuthorizationError`/fail-closed before **Claim**, **Intent**, or **Apply**. No `claim_acquired`, `apply_intent_durable`, `apply_started`, or executor call may occur. Existing exact-record checks live in `_require_active_approval` (store line 1206) and `_deny_if_approval_revoked` (guard line 591); T1 requires the guard to use the active-approval precondition before `recover`/`acquire` (currently lines 733/738).
- **Task JSON remains input, not authority:** canonical Task JSON (`var/tasks/<job_id>.json`) is still validated by the trusted provider (`PersistedTaskAuthorizationProvider` class line 292; `authorize` line 313; `execution_approval.load_persisted_approval` line 230 / `validate_execute_approval` line 40) and may be revalidated at execution. T1 does not make Task JSON a registration channel: `approved:true` JSON without an existing SQLite `APPROVED` row must **not** authorize execution. Raw JSON edits/deletes never change existing SQLite status/history/epoch/audit (and cannot create a row).
- **No runtime Option B toggle:** no environment variable, config flag, CLI field, GUI option, or alternate entry may re-enable implicit bootstrap. There is no `legacy_bootstrap` registration path after cutover; `source=legacy_bootstrap` is historical-only. Historical rows created by Option B remain valid authority rows (`APPROVED`/`REVOKED`/`SUPERSEDED`) and are readable/usable/revocable under the same rules.
- **No auto migration:** deploy, startup, recovery, `approval_status`, execution, or a fresh process never converts Task JSON into a SQLite row. Migration is explicit, per-job, operator-authorized, and dry-run-first.
- **Schema:** `SCHEMA_VERSION = 2` (store line 26) is unchanged. T1 changes only the `approval_registered` audit payload and `audit_events.actor` value; `approvals`/`approval_epochs`/`revoked_approvals`/`claims`/`schema_migrations` DDL is not bumped. Schema v3 is allowed only if M1 explicitly requires structured audit columns/backfill; that would be a separate M1 decision, migration, and rollback evidence.
- **Cutover sequence:** deploy T1 build (Option A strict) → per-job read-only preflight (`approval_status` and `migrate-approval --dry-run`) → `migrate-approval` for eligible legacy rows or `register-approval` for explicit new approvals → `execute-s1` only after SQLite `APPROVED` exists. Legacy jobs that are not migrated/registered refuse with Apply=0 until registered.
- **Rollback:** rollback means reverting the T1 code/deployment to the pre-T1 build (current main `dd6bc071` behavior) while keeping the additive SQLite rows/audit unchanged; no schema downgrade and no automatic data rollback. Because pre-T1 behavior includes Option B implicit bootstrap, a rollback to a pre-T1 build re-enables that historical behavior by deployment choice; M1 must explicitly approve any rollback/cutover window. No production DB writes occur merely by deploying or rolling back.

## 2. Operator identity and authorization

- **Reuse `var/jobs/operator-authorizations.json` `OperatorAuthorizationV1`** exactly as implemented by `resolve_operator_authorization` (service_guard.py line 455; owner-provisioned file, absent denies all; schema `{"schema_version":"OperatorAuthorizationV1","authorizations":[{"authorization_id":"...","actor":"...","actions":[...],"job_ids":["*"] or ["tsk_..."],"not_before_utc":"...","valid_until_utc":"..."}]}`; see [service-guard.md](service-guard.md) and [execute-approval.md](execute-approval.md)).
- **New actions:** add `register_approval` and `migrate_approval` to the allowed action set (currently `_ALLOWED_OPERATOR_ACTIONS = {"manual_reconcile", "revoke_approval"}` at service_guard.py line 37), alongside the existing `manual_reconcile`/`revoke_approval`. Entries must explicitly include the action; existing entries without the new action remain unauthorized for T1 registration/migration.
- **Identity/time/job binding:** `actor` must match an owner-provisioned entry; `actions` must include the requested action; `job_ids` must contain the exact `job_id` or `"*"`; `valid_until_utc` must be in the future and `not_before_utc` (if present) must be reached. `authorization_id` is required (missing/empty rejects `operator_authorization_invalid`). Multiple matching entries require all to be valid; `resolve_operator_authorization` returns the first valid entry and computes `authorization_ref = "op_" + sha256_hex(canonical_json(entry))`. T1 must use this exact `authorization_ref` and `authorization_id` in the audit payload.
- **Mandatory request fields:** `actor`, `job_id`, `reason` (non-empty after strip), `evidence_digest` (non-empty lowercase 64-hex SHA256, `[0-9a-f]{64}`; mandatory for registration and migration, including dry-run; audit-evidence only, never an approval digest), and `now` (optional, existing operator-time override used by tests/CLI default host time).
- **Rejections:** reject `--actor-only`/actor-without-valid-entry, missing/expired/wrong-action/wrong-job operator authorization, empty `reason`, missing/empty/malformed `evidence_digest`, and any caller-supplied `approval`, `approved`, `digest`/`approval_digest`/`review_binding_digest`, `strategy_artifact`/`strategy`, `strategy_sha256`, `trust_context`, `purpose`, `claim`/`claim_id`, `fencing_token`, `owner_id`, `revocation_epoch`, `authorization_ref`, `authorization_id`, `source`, or `registration_channel`. The operator file and canonical Task record remain the only inputs; callers cannot supply authority material or override operator identity.
- **GUI actor (T2):** the authenticated GUI/API session actor must be mapped to an owner-provisioned `OperatorAuthorizationV1` entry (`app/api.py` `require_session` line 92); T2 passes the session actor, `reason` and `evidence_digest` to the Jobs public API. No anonymous/default actor; no fallback to `approved_by`/`actor` inside Task JSON. Production IAM, SSO, key custody, and production Trust Root remain **out of scope** (P0-10/production work).

## 3. Jobs public API (only public functions T2 may use)

Module: `pipeline/jobs/service_guard.py` (module:jobs public surface). Proposed signatures (names/signatures are an M1 decision item; T2 must not use private/store APIs):

| Public function | Exact signature | Kind |
|---|---|---|
| `register_approval` | `register_approval(root, *, actor, job_id, reason, evidence_digest, now=None) -> dict` | write; explicit registration |
| `migrate_approval` | `migrate_approval(root, *, actor, job_id, reason, evidence_digest, dry_run, now=None) -> dict` | write/dry-run; per-job legacy migration |
| `approval_status` | `approval_status(root, job_id) -> dict` | read-only |
| `revoke_approval` | `revoke_approval(root, *, actor, job_id, reason, evidence_digest, now=None) -> dict` | existing; unchanged |


```python
def register_approval(
    root: str | Path,
    *,
    actor: str,
    job_id: str,
    reason: str,
    evidence_digest: str,
    now: int | None = None,
) -> dict[str, Any]: ...

def migrate_approval(
    root: str | Path,
    *,
    actor: str,
    job_id: str,
    reason: str,
    evidence_digest: str,
    dry_run: bool,
    now: int | None = None,
) -> dict[str, Any]: ...

def approval_status(root: str | Path, job_id: str) -> dict[str, Any]: ...

# Existing, unchanged:
def revoke_approval(
    root: str | Path,
    *,
    actor: str,
    job_id: str,
    reason: str,
    evidence_digest: str,
    now: int | None = None,
) -> dict[str, Any]: ...
```

- **`register_approval` result (recommended):** `{"status": "registered" | "already_active", "job_id", "actor", "authorization_ref", "authorization_id", "source": "explicit_registration", "approval_record_sha256", "approval_binding_sha256", "binding_sha256", "approval_version", "revision", "expires_at", "superseded_record_sha256": <or null>}`. It registers only after trusted canonical validation; it creates no claim/intent/Apply.
- **`migrate_approval` result (recommended):** `{"status": "dry_run" | "migrated" | "already_active", "dry_run": bool, "would_write": bool, "job_id", "actor", "authorization_ref", "authorization_id", "source": "legacy_migration", "approval_record_sha256", "approval_binding_sha256", "binding_sha256", "approval_version", "revision", "expires_at"}`. `dry_run=True` performs read-only preflight and never writes; ineligible state fails closed (`migration_conflict`) with no writes. `dry_run=False` commits one per-job transaction when eligible or returns `already_active` for an exact active idempotent row.
- **`approval_status` result (recommended, read-only):** `{"job_id", "has_approval": bool, "status": "NONE" | "APPROVED" | "REVOKED" | "SUPERSEDED" | "MIXED", "active": <approval record or null>, "approvals": [<approval records>], "current_epoch": int, "schema_version": 2 | null, "read_only": true}`. Read-only: no operator file required for this status read (the caller/API layer still authenticates the GUI session), no DB/WAL/audit/DB-file creation, no writes; missing DB/rows returns `NONE`/`has_approval:false` deterministically; corrupt/unreadable store fails closed with `store_corrupt`/`store_unavailable`. No `approved` boolean shortcut; active record/binding/version/expiry/epoch remain the authority.
- **`revoke_approval` is unchanged** in signature and behavior: operator-authorized; active SQLite row revoked when present; exact legacy unregistered tombstone only when no `approvals` rows exist; returns `job_id`/`revocation_epoch`/`authorization_ref`.
- **T2/import boundary:** T2 (module:gui) may import/call **only** these public functions (or a trusted Jobs service wrapping exactly these); T2 must **not** import `pipeline.jobs.service_guard_store` (no `SQLiteClaimStore`, no store `register_approval`/`revoke`/`active_approval`), `_approval_revocation_targets`, `_deny_if_approval_revoked`, `ServiceGuard` internals, or any private helper. A static import test must enforce this.

## 4. CLI contract

Add two public CLI commands to `pipeline/jobs/__main__.py` (`main` line 285; command set currently lines ~289–302; existing dispatch for `execute-s1`/`revoke-approval`/`manual-reconcile` lines ~314–318; error handling lines ~344–357):

| Command | Strict allowed payload keys (stdin JSON) | Rules |
|---|---|---|
| `register-approval` | exactly `{"root", "job_id", "actor", "reason", "evidence_digest"}` | All required; unknown/missing/extra keys reject; no `dry_run`, no `approval`/`approved`/`strategy`/`trust_context`/`review_binding_digest`/`authorization_ref`/`authorization_id`/`source`/`registration_channel`; delegates to public `register_approval` with `now=None` (host time) unless a future approved test/CLI hook is separately specified. |
| `migrate-approval` | exactly `{"root", "job_id", "actor", "reason", "evidence_digest", "dry_run"}` | `dry_run` is **required and must be a JSON boolean** (missing/non-boolean/string/int rejects; never default false); unknown/missing/extra keys reject; delegates to public `migrate_approval`. |

- **Strict unknown-field rejection:** `set(payload) != allowed` → `{"error":"invalid_request"}` exit 2; strict type checks before any side effect; actor/reason/evidence/job validation is fail-closed; `--actor-only`/caller-supplied authority fields reject. No batch write command (`migrate-all`/`register-all` are not added); only one `job_id` per invocation.
- **Unchanged commands:** `execute-s1` (caller-authority field rejection `caller_authority_fields` line 148; routes guarded `s1_service.execute_s1_job` line 172), `revoke-approval` (allowed fields line 225; delegates `service_guard.revoke_approval`), and `manual-reconcile` (allowed fields line 177; existing behavior/errors) remain unchanged. Existing `execute-s1`/`revoke-approval`/`manual-reconcile` payloads do not gain new fields.
- **Success/error conventions:** one JSON object on stdin, one JSON object on stdout. Success exit **0** with result JSON; request shape/type/unknown-field errors → `{"error":"invalid_request"}` exit **2**; operator/authorization/approval/migration failures → ServiceGuard error JSON `{"error":"service_guard","code":"<code>","reason_codes":[...]}` (or existing store error mapping) exit **2**; store unavailable/corrupt/busy → `{"error":"service_guard","code":"store_unavailable|store_corrupt|store_busy"}` exit **2**. Exit **1** remains reserved for existing validate commands only; T1 commands never exit 0 on rejection. No partial side effects on any failure. Error codes include: `operator_unauthorized`/`operator_authorization_invalid`/`operator_not_authorized`/`operator_authorization_expired`, `approval_invalid`, `approval_expired`, `approval_revoked`, `approval_superseded`, `approval_not_registered`, `authorization_revoked`, `binding_mismatch`, `strategy_cas_missing`/`approval_task_invalid`/`approval_task_missing`/`approval_task_mismatch`, `migration_conflict`, `store_corrupt`/`store_unavailable`/`store_busy`. Exact error-code naming remains an M1/T1 implementation detail but must be stable and fail closed.

## 5. Registration and migration semantics

### 5.1 Explicit registration (`register_approval`, `register-approval`)

1. **Trusted canonical input:** resolve `root/var/tasks/<job_id>.json` using the existing trusted validation path (`execution_approval.load_persisted_approval` line 230 / `validate_persisted_binding` line 153 / `validate_execute_approval` line 40 and the public Strategy Authoring `validate-approval` CLI/CAS check used by `PersistedTaskAuthorizationProvider.authorize` line 313), with no caller-supplied approval/approval record/strategy/job fields (the public API takes only `root/job_id/actor/reason/evidence_digest/now`). Require `task.id == job_id`, canonical `GeneralS1ApprovalV1` `approved:true`, valid `review_binding_digest`, matching job/request fingerprint/strategy descriptor, verified Strategy CAS bytes, and `expires_at` in the future; missing/malformed/unapproved/expired/mismatched/CAS-missing material rejects with no writes.
2. **Binding at current epoch:** build the execution binding with the store’s current `revocation_epoch` (`current_epoch`; binding includes `approval_record_sha256`, `approval_binding_sha256`/`approval_version`, `binding_sha256`, `strategy_sha256`, `request_fingerprint`, expiry, epoch). A binding recorded at a stale epoch or missing required binding fields rejects.
3. **Operator authorization:** resolve `resolve_operator_authorization(root, actor=actor, action="register_approval", job_id=job_id, now=now)` (line 455); require actor match/job scope/time/`authorization_id`; validate `evidence_digest` 64-hex and `reason` non-empty. Fail closed before any store write if unauthorized/invalid.
4. **Store transaction:** single `BEGIN IMMEDIATE` transaction via the store (`_tx` line 661), reusing canonical checks in `_validate_approval_binding` (line 928) and `register_approval` (line 988) plus audit metadata. All state/audit changes commit atomically; any failure rolls back (no row/audit/revision partial write).
5. **Outcomes:**
   - **Exact active record idempotent:** if the exact `(job_id, approval_binding_sha256, approval_record_sha256)` row is `APPROVED` with identical `binding_sha256`/`approval_version` (and current epoch/active match), return `already_active` with **no revision bump and no new audit event**.
   - **Different active record — default explicit supersede:** if another `APPROVED` record exists for the same job, default T1 behavior explicitly supersedes it: `approval_superseded` audit (existing fields: old record/binding/revision + `superseded_by_record_sha256`/`superseded_by_binding_sha256`), old row `APPROVED→SUPERSEDED`, new row `APPROVED` revision `MAX+1`, and `approval_registered` audit with `source="explicit_registration"` (new full payload in §6. **M1 option revoke-first (not default):** if M1 selects revoke-first, registration rejects while another `APPROVED` row exists (operator must call `revoke_approval` first); exact active record idempotency still returns `already_active`.
   - **Reject:** exact record already `REVOKED`/`SUPERSEDED` or tombstoned in `revoked_approvals`; expired; wrong job/binding/record/strategy/request/epoch; canonical Task missing/invalid/unapproved; Strategy CAS missing; operator unauthorized/invalid; unknown/invalid payload fields. For a fresh Task record for a job whose prior history is `REVOKED`/`SUPERSEDED` with no active row, T1 default is reject (no implicit re-approval); if M1 wants explicit re-approval it must be a separate named M1 decision under the supersede/revoke-first item. No resurrection of any exact revoked/superseded record.
6. **No claim/intent/Apply:** registration only writes approval/audit (and supersede state) inside the store transaction; it never creates a claim, intent, APPLYING state, or executor dispatch. Execution later still requires provider JSON validation plus the active SQLite approval precondition.

### 5.2 Legacy migration (`migrate_approval`, `migrate-approval`)

1. **Per-job only:** exactly one `job_id` per call; no batch/wildcard write command; each job is independent and explicit-operator-authorized (`action="migrate_approval"`, same `OperatorAuthorizationV1` entry/actor/job/time/`authorization_id`/`authorization_ref` rules).
2. **Input validation:** same trusted canonical `var/tasks/<job_id>.json` validation/CAS/current-epoch binding as `5.1`; `evidence_digest` 64-hex and `reason` non-empty required (including dry-run); reject missing/invalid/unapproved/expired/wrong binding/CAS missing material.
3. **Eligibility (per job):**
   - **No approvals rows at all** (and no exact `revoked_approvals` tombstone/history row for the job): eligible to migrate the canonical Task approval once with `source="legacy_migration"`.
   - **Exact active record already exists** (`APPROVED` row matching exact record/binding/version/current epoch): idempotent; no new revision/audit; return `already_active` (dry-run returns `dry_run` with `would_write:false`/`already_active`).
   - **Any other row/history:** any different active `APPROVED` row, any `REVOKED`/`SUPERSEDED` row, any `revoked_approvals` tombstone, multiple rows, or a row that does not exactly match the Task binding/record → reject with `migration_conflict`, no writes. This prevents overwriting/superseding/reviving legacy or explicit authority.
4. **`dry_run=true` (required):** strictly read-only. Must **not** call `SQLiteClaimStore.initialize()`/`_tx()/`_open()` (which create dirs/DB/WAL and set journal mode), must not create/modify the guard DB, WAL/SHM files, directories, permissions, audit rows, approvals, claims, or intents, and must not create an empty DB when none exists. It may run canonical read-only Task/Strategy-CAS validation; if the DB file exists it may only use a read-only SQLite connection/query (`mode=ro`/read-only snapshot) without journal-mode writes; if the DB is absent treat as “no approvals rows”; if it cannot safely inspect existing state, fail closed (`store_unavailable`/`store_corrupt`) without writes. It returns the planned result (would migrate / already_active) or rejects (`migration_conflict`/validation error) with exit 2 and no side effects. Repeating dry-run is stable.
5. **`dry_run=false` execution:** one single `BEGIN IMMEDIATE` transaction covers eligibility re-check, approval insert (when migrating), and `approval_registered` audit with `source="legacy_migration"`; full rollback on any error (including mid-commit failure/trigger/wrapper); no partial approval/audit/revision/epoch write. No auto migration on startup/execute/status; no retry loop/hidden fallback.
6. **Restart stability:** after commit, a fresh process/store sees the same approval/audit and reports `already_active` on rerun; a failure/crash before commit leaves existing state unchanged (eligible job remains eligible for explicit retry); migration is idempotent and does not depend on in-memory state. No batch write command exists.
7. **Historical Option B rows:** rows created before T1 remain valid `APPROVED`/`REVOKED`/`SUPERSEDED` rows; migration of an existing exact active row returns `already_active` (no source rewrite); migration of a job with a legacy bootstrap row whose record differs rejects `migration_conflict` (no overwrite). No `legacy_bootstrap` audit/row is created after cutover.

## 6. Audit contract (approval_registered)

For every **new** T1 registration/migration, append one `approval_registered` audit event (existing append-only `audit_events` table/triggers; `audit_events.actor` set to the operator `actor`; payload JSON, **no schema bump**, `SCHEMA_VERSION=2` unchanged). Required `payload_json` fields:

| Field | Value / rule |
|---|---|
| `source` | `"explicit_registration"` for `register_approval`; `"legacy_migration"` for successful `migrate_approval`. Never `"legacy_bootstrap"` for new T1 writes. |
| `actor` | Operator actor from the validated `OperatorAuthorizationV1` entry (matches `audit_events.actor`). |
| `authorization_ref` | `"op_" + sha256_hex(canonical_json(entry))` returned by `resolve_operator_authorization`. |
| `authorization_id` | Required non-empty `authorization_id` from that operator entry. |
| `evidence_digest` | Validated 64-hex SHA256 operator evidence digest. |
| `reason` | Non-empty trimmed operator reason. |
| `registration_channel` | Trusted entrypoint channel, not caller-supplied: e.g. `"cli_register_approval"`, `"cli_migrate_approval"`, `"jobs_api_register_approval"`, `"jobs_api_migrate_approval"` (exact enum is an M1 decision item; CLI passes channel through internal implementation, public API uses API channel; CLI payload may not set it). |
| `approval_record_sha256` | Canonical approval record SHA256. |
| `approval_binding_sha256` | Canonical approval/binding digest (`approval_version`). |
| `binding_sha256` | Full execution binding hash at the current epoch. |
| `revision` | Generated approval revision (`MAX+1`) for the new row; existing exact-active idempotent writes no new event. |
| `approval_version` | Binding approval version. |
| `expires_at` | Stored expiry epoch integer or `null`. |

- Existing `approval_registered` payload fields (`approval_record_sha256`, `approval_binding_sha256`, `binding_sha256`, `approval_version`, `revision`, `expires_at`) remain; `source/actor/authorization_ref/authorization_id/evidence_digest/reason/registration_channel` are added. Current main writes this event at store lines 1128–1147 with `actor=None` and only the six existing payload fields; T1 extends that call site (design only; no code change here).
- `audit_events.actor` column must be the operator actor (current `_audit` line 696 supports `actor=`); `approval_superseded` audit retains its existing supersede fields (old record/binding/revision + superseded-by record/binding); M1 may request actor/source on supersede events too (decision checklist).
- **Historical pre-T1 events:** rows emitted by current main/Option B lack `source`, `actor`, `authorization_ref`, `authorization_id`, `evidence_digest`, `reason`, `registration_channel` and have `actor=NULL`. They are documented as historical/pre-T1 (implicitly legacy bootstrap where applicable); no retroactive rewrite/backfill is required by T1. Readers must not infer a source field that was not recorded; absence means pre-T1 historical row. Historical `approvals` rows remain valid and are not schema-migrated. Idempotent registration/migration and dry-run write no audit.

## 7. Test contract (12 scenarios + regressions; design only — tests not added by this docs PR)

Proposed implementation tests (T1 follow-up, module:jobs): new `tests/jobs/test_service_guard_t1_registration.py` plus additions to `test_service_guard_auth04_atomic.py` / `test_service_guard_entry_graph.py` / `test_service_guard.py`. Every rejection asserts Apply=0, no executor call, no `claim_acquired`/`apply_intent_durable`/`apply_started`, and unchanged approval/audit state unless a stated case expects a write. `now` is deterministic in tests.

| ID | Scenario (exactly as plan) | Required assertions |
|---|---|---|
| **SC-01** | **No row / all entries Apply=0** | With approved Task JSON but no SQLite approval row, all execution entries (`execute-s1` CLI, `s1_service.execute_s1_job`/`execute_guarded_s1_job`, guard, runner/GUI start path) fail closed `authorization_required`/`approval_not_registered` with Apply=0, no claim/intent/apply events, no implicit `approval_registered`/approval row. |
| **SC-02** | **JSON-only rejects** | `approved:true` Task JSON alone does not authorize; no implicit registration on first execute; no `legacy_bootstrap`/new row/audit created; execution fails Apply=0. |
| **SC-03** | **JSON tamper no authority change** | After explicit registration/migration, modify/delete Task JSON (`approved:false`, changed strategy/binding): SQLite approval row/status/revision/epoch/history/audit are unchanged; no new authority created; execution remains fail-closed if provider validation fails; no re-bootstrap. |
| **SC-04** | **Explicit register binds** | Operator-authorized `register_approval`/`register-approval` validates canonical Task/Strategy CAS/current epoch, writes APPROVED row + `approval_registered` source=explicit_registration + full audit payload; subsequent execution with unchanged Task JSON runs once (Apply=1); no claim/intent/Apply during registration. |
| **SC-05** | **Idempotent** | Repeating `register_approval` for exact active record returns `already_active` with no revision bump and no new audit/row; repeating `migrate_approval` for exact active row/dry-run returns stable `already_active`/`would_write:false`; no state drift. |
| **SC-06** | **Wrong job/binding/expired/revoked reject** | Wrong `job_id`/Task, wrong job strategy/request/binding, expired approval/expires_at, exact-revoked or exact-superseded/tombstoned record, missing Strategy CAS, malformed/unapproved Task, invalid operator authorization, empty reason/bad evidence all reject fail-closed (exit 2/typed error) with no row/audit/claim/intent/Apply. |
| **SC-07** | **No resurrection / migration conflict** | Revoked/superseded/tombstoned exact records cannot be registered/migrated; `migrate_approval` rejects `migration_conflict` when any approvals row/history/tombstone exists other than exact active idempotent; old records remain REVOKED/SUPERSEDED; no status resurrect/overwrite. |
| **SC-08** | **Dry-run no writes** | `migrate-approval` with `dry_run:true` on a root with no DB creates no DB/WAL/SHM/audit/approval/claim/intent; on an existing DB it makes no writes/row/audit/revision/epoch change; reports would-write/already-active; ineligible reports fail-closed without writes; repeated dry-run stable. |
| **SC-09** | **Mid-failure rollback** | Inject a failure (trigger/wrapper) during migration/registration transaction after approval insert/audit before commit: full rollback leaves no approval/audit/claim/revision/epoch partial state; rerun after clearing failure succeeds once; no partial schema changes. |
| **SC-10** | **Restart stable** | Fresh process/store/restart after commit reads same approval/audit/epoch/revision; rerun returns `already_active`; crash/failure before commit leaves prior state (eligible job still eligible); no startup/restart auto-migration; no runtime Option B path. |
| **SC-11** | **No legacy_bootstrap new grants** | After T1 build, no code path writes `source="legacy_bootstrap"` or creates an approval from JSON-only execution; no runtime/Option B toggle; historical Option B rows/audit remain readable/valid and revocable; new audit events never use legacy_bootstrap; grep/runtime search confirms only historical code path removed. |
| **SC-12** | **No claim/intent/Apply on failure** | Every rejection (registration/migration/execution) leaves no new `claim_acquired`/`apply_intent_durable`/`apply_started`/executor call and no APPLYING/QUARANTINED transition; `approval_status` unchanged for failed writes; no quarantine created by failed registration/migration. |

**Regression tests also required:**

- **Audit payload:** assert all `approval_registered` payload fields in §6 `audit_events.actor=actor`, source/channel values, idempotent/exact-active writes no audit, dry-run writes no audit, historical pre-T1 events without `source` readable/unchanged, append-only triggers intact; approval_superseded payload preserved on default explicit supersede.
- **Unknown fields / CLI shapes:** `register-approval` rejects unknown/extra/invalid fields (including `dry_run`, `approval`, `approved`, `strategy`, `trust_context`, `review_binding_digest`, `authorization_ref`, `source`, `registration_channel`) and `--actor-only`; `migrate-approval` requires boolean `dry_run` (missing/non-bool/string/int reject) and rejects unknown fields; malformed stdin/non-object/JSON errors exit 2 with `{"error":"invalid_request"}`; `execute-s1`/`revoke-approval`/`manual-reconcile` remain unchanged.
- **Schema version:** `SCHEMA_VERSION == 2`; `schema_migrations` remains `[2]`/`[1,2]` as before; `approvals` DDL/columns unchanged; no v3 table/columns; audit payload JSON only; `approval_status`/dry-run do not create/migrate DB; existing v1→v2 migration/rollback tests still pass.
- **Revoke regression:** existing `revoke_approval`/`revoke-approval` behavior unchanged (active APPROVED→REVOKED, epoch+1, history, audit `target_source="sqlite"`; exact legacy unregistered tombstone only when no `approvals` rows; no JSON authority); post-revoke execution denied Apply=0; T1 registration/migration of revoked/tombstoned record rejects; manual reconcile/quarantine/AUTH-04-B tests unchanged.

## 8. T2 contract (separate module:gui PR; mandatory before P0-09 acceptance/closure)

T2 is **not** part of this docs PR and no app change is made in #414/#461/T1 docs. T2 must use **only** the public Jobs API in `3` (or a trusted Jobs service exposing exactly those calls); it must not import `pipeline.jobs.service_guard_store`, `SQLiteClaimStore`, store `register_approval`/`active_approval`/`revoke`, or private `service_guard` helpers.

| App surface (current main line refs) | Required T2 behavior |
|---|---|
| `app/tasks.py`: `approve` (310), `_write` (60), `begin_start` (333) | Actor from authenticated session mapped to owner-provisioned `OperatorAuthorizationV1` entry; validate Task/Strategy as today; call Jobs `register_approval` first (SQLite authority), then write Task JSON as a compatibility projection; if JSON projection write fails after SQLite success, surface the failure/repair state (do not report unqualified success); `begin_start` must not treat JSON `approved` as authority and must be gated by `approval_status`/Jobs authority. |
| `app/workspaces.py`: `_revoke_approval` (743), `invalidate_for_integrity` (800), `approve` (3043), `_reconcile` (822), `start` (3216) | `approve` calls Jobs `register_approval` before updating JSON projection. `_revoke_approval`/`invalidate_for_integrity` call Jobs `revoke_approval` first; **revoke failure fails closed** (do not mark JSON revoked/cleared and report success when formal SQLite revoke failed; surface error and preserve/repair authoritative state). `start` checks `approval_status` (active APPROVED, exact job/binding/strategy/current epoch, not expired/revoked) before spawning the runner. Reconciliation/JSON updates never create authority. |
| `app/api.py`: `approve_task` (603), `decide_task` (631), `start_task` (671); session `require_session` (92) | Use authenticated session identity → operator entry mapping; `approve_task` surfaces Jobs registration errors (operator unauthorized/invalid, store unavailable, stale approval, CAS/binding) with HTTP fail-closed status; `start_task` checks `approval_status` and refuses revoked/expired/missing/mismatched approval before starting the runner (JSON approval alone not sufficient); propagate failures; no direct store/private imports. |
| `tests/app/test_auth04_gui_writer_integration.py` (new T2 test file) | Required coverage list: `test_gui_approve_registers_then_start_executes`; `test_gui_revoke_formally_revokes_and_blocks_start`; `test_gui_json_only_edit_is_not_authoritative`; `test_gui_start_checks_approval_status_revoked_expired_missing`; `test_gui_integrity_invalidation_formally_revokes`; `test_gui_approve_projection_failure_surfaces_after_sqlite_registration`; `test_gui_revoke_failure_fails_closed`; `test_gui_session_actor_maps_to_operator_entry_and_actor_only_rejected`; `test_gui_legacy_task_migration_via_public_api`; `test_gui_app_imports_only_public_jobs_api_no_store_private`. |

- **SQLite first, JSON projection second:** for T2 approve, call Jobs registration before persisting Task JSON; for revoke/integrity invalidation, call Jobs formal revoke before mutating JSON; Task JSON remains compatibility projection/input validation material, never authority.
- **JSON failure surfaces:** if the Task JSON write fails after SQLite commit, surface the error/repair path; do not roll back SQLite authority silently or claim success. If JSON write is unapproved/stale but SQLite active, start still consults SQLite authority/`approval_status` and fails closed on mismatch.
- **Revoke failure fail closed:** on operator/store error, do not clear/mark JSON revoked and return success; expose error; no start fallback to JSON.
- **Start checks `approval_status`:** start refuses when no active APPROVED row, revoked/superseded/expired, epoch/binding/strategy mismatch, or status read fails closed (`store_corrupt`/`store_unavailable`). GUI must use trusted Jobs service/API, not read SQLite directly.
- **Actor mapping:** GUI authenticated session actor must map to owner-provisioned operator entry with required action/job/time; no default/anonymous/actor-only path; missing entry denies. Production IAM/Trust Root out of scope; owner-provisioned file remains current non-production trust boundary (A414-02), and T2 must record this limit.
- **No second authority/store:** no second approval store, no direct SQLite access, no private imports, no JSON fallback authority; entry-graph/import tests enforce. T2 is a **separate module:gui PR**, mandatory before P0-09 acceptance/closure; T2 implementation must not change #414/#461 service_guard/store/s1_service authority.

## 9. M1 decision checklist (open choices; explicitly pending)

Decision-review companion: [T1_DECISION_REVIEW_2026-12-25.md](T1_DECISION_REVIEW_2026-12-25.md) contains D1–D7 facts/options, non-binding recommendations (each labeled as a recommendation), implications, test plans and appendices. All decisions remain **PENDING M1 DECISION**; the contract status remains **DESIGN — PENDING M1 DECISION** and nothing in this companion changes that status.

1. **Operator/GUI actor model:** confirm `OperatorAuthorizationV1` actions `register_approval`/`migrate_approval`, required `authorization_id`/actor/job/time/`evidence_digest`/`reason`, multiple-entry behavior, and authenticated-session → operator entry mapping for T2 (owner-provisioned entries; production IAM/Trust Root out of scope).
2. **Explicit supersede vs revoke-first (and re-approval policy):** default explicit supersede on a different active APPROVED record (approval_superseded + approval_registered source=explicit_registration) vs M1 revoke-first option (reject while active, require `revoke_approval` first); confirm whether a fresh explicit new record is allowed after prior REVOKED/SUPERSEDED history or rejected by default (recommended T1 default: reject/no implicit re-approval; exact records never resurrect).
3. **Audit payload / no schema bump:** approve the `approval_registered` payload field list (§6, `audit_events.actor` setting, `source`/`registration_channel` enum values, historical pre-T1 rows without `source`, and no schema bump (`SCHEMA_VERSION=2`; schema v3 only if M1 requires structured columns/backfill with separate migration/rollback evidence).
4. **Per-job migration / dry-run:** confirm single-job only/no batch write command, migration eligibility (no approvals rows or exact active idempotent; otherwise `migration_conflict`), `dry_run` required boolean with strictly read-only/no DB/WAL/audit/DB-file creation, one `BEGIN IMMEDIATE` transaction/full rollback, restart stability, audit source=legacy_migration.
5. **Public API names/signatures:** confirm `register_approval`, `migrate_approval`, `approval_status` and unchanged `revoke_approval` in `pipeline/jobs/service_guard.py` public surface, result shapes/read-only status semantics, and T2 public-API-only/no-store-import boundary.
6. **T2 API/contract:** confirm separate module:gui PR scope, `app/tasks.py`/`app/workspaces.py`/`app/api.py` function mapping, SQLite-first/JSON-projection order, JSON failure and formal-revoke failure policies, `start` `approval_status` gate, actor mapping and test file/coverage list (§8; T2 mandatory before P0-09 acceptance/closure.
7. **Cutover/rollback:** confirm deploy → dry-run → per-job migrate/explicit register → execute sequence, no auto migration, no runtime Option B toggle, schema unchanged, and rollback to pre-T1 build with additive rows/audit preserved and explicit M1 approval for any re-enabled Option B behavior. Confirm legacy_bootstrap is historical-only after cutover and no new JSON approval becomes authoritative.

## 10. References

- [APPROVAL_AUTHORITY_MODEL.md](APPROVAL_AUTHORITY_MODEL.md) — current SQLite authority model, API boundaries, bootstrap/post-intent decisions.
- [AUTH04_FINAL_REVIEW/BOOTSTRAP_POST_INTENT_GUI_WRITER_DECISIONS.md](AUTH04_FINAL_REVIEW/BOOTSTRAP_POST_INTENT_GUI_WRITER_DECISIONS.md) — Option A vs Option B, post-intent policy, GUI writer audit and T1/T2 rationale.
- [AUTH04_FINAL_REVIEW/IMPLEMENTATION_SUMMARY.md](AUTH04_FINAL_REVIEW/IMPLEMENTATION_SUMMARY.md) — #414 exact-head evidence and A1-01..12 mapping.
- [SERVICE_GUARD_RESIDUAL_MATRIX_2026-12-24.md](SERVICE_GUARD_RESIDUAL_MATRIX_2026-12-24.md) — A414-01..04, R-1..R-14, M1 review dispositions.
- [service-guard.md](service-guard.md), [execute-approval.md](execute-approval.md) — current guard/operator/CLI contract and OperatorAuthorizationV1 schema.
- [p0-09-1-pr-dag-2026-12-19.md](../acceptance/p0-09-1-pr-dag-2026-12-19.md) — D-03 temporary governance boundary and D-03-EX ledger requirement.
- [T1_DECISION_REVIEW_2026-12-25.md](T1_DECISION_REVIEW_2026-12-25.md) — D1–D7 pre-decision design review companion (recommendations non-binding; decisions pending M1).
- Current main code references: `pipeline/jobs/service_guard.py` lines 37, 292/313, 455–534, 591, 648, 704, 733/738, 888, 1045, 1064, 1101, 1191; `pipeline/jobs/service_guard_store.py` lines 26, 103, 661, 696, 928, 988, 1128–1147, 1182–1206, 1255, 1419, 1458, 1760; `pipeline/jobs/execution_approval.py` lines 40, 153, 230, 244; `pipeline/jobs/__main__.py` lines 139, 148, 177, 224, 285, 314–318, 344–357; `app/tasks.py` lines 60, 234, 310, 333; `app/workspaces.py` lines 743, 800, 822, 3043, 3216; `app/api.py` lines 92, 603, 631, 671.
- Current main `dd6bc071`; #414 approved exact `3ff821bf` (review `6497344569`, `D-03-EX-04` under `#459`), merged `1cc21396`; #461 merged `dd6bc071`. **No P0-09 closure, Trust Root/IAM, Release/Verified, or exactly-once claim.**
