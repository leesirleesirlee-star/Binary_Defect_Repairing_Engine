# Approval Authority Model (AUTH-04 / #414)

Status: **IMPLEMENTED — PENDING M1 RE-REVIEW** (not accepted, not P0-09 closure). Final review package: [AUTH04_FINAL_REVIEW](AUTH04_FINAL_REVIEW/IMPLEMENTATION_SUMMARY.md).
Base main: `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7`.
Historical failure evidence: head `ee74c2f6cec878990b22386cf0d5492c2c86ed0f`, M1 review `6492448066` (REQUEST_CHANGES, AUTH-04/A414-01).

## 1. Decision: SQLite authoritative approval state (Option A)

For the Jobs Service Guard execution path, SQLite `root/var/jobs/service_guard.sqlite3` is the sole authority for whether an approval record is active, revoked, superseded, expired, or eligible for durable intent. The Task file `var/tasks/<job_id>.json` is canonical input/validation material and a compatibility projection; it is **not** an independent authorization or revocation authority after an approval record has been registered in SQLite.

- Formal registration: trusted `PersistedTaskAuthorizationProvider` canonical validation -> `SQLiteClaimStore.register_approval()`. The store re-validates job/purpose/binding/record digests, `approved is True`, expiry, no-resurrection history, uniqueness, and monotonic revision inside `BEGIN IMMEDIATE`.
- Formal revocation: operator-authorized `revoke_approval()` targets the SQLite active approval row (or a legacy unregistered tombstone, below), updates status `APPROVED -> REVOKED`, writes `revoked_approvals` history, increments `approval_epochs`, and appends `approval_revoked` audit in one transaction.
- Durable intent: `record_intent()` re-checks the exact SQLite active approval record, binding, status, expiry, revision, revoked history, and epoch in the same `BEGIN IMMEDIATE` transaction as `CLAIMED -> APPLY_INTENT_DURABLE` and the `apply_intent_durable` audit event.
- Direct JSON mutation (`approved: true -> false`) is **not** a formal revocation operation. It can be observed by a later provider validation, but it no longer determines the SQLite durable-intent decision. A previously revoked or superseded exact record cannot be resurrected by editing JSON.

## 2. Current approval / revocation write-path inventory (read-only)

| Writer / path | Module | Storage | Validation | Identity | Revocation | Atomicity with durable intent | Migration |
|---|---|---|---|---|---|---|---|
| `pipeline/jobs/execution_approval.py` (`load_persisted_approval`, `validate_persisted_binding`, `validate_execute_approval`) | jobs | reads `var/tasks/<job_id>.json`; invokes `pipeline.ai.strategy_authoring validate-approval` via public CLI | no-follow/containment/size/TOCTOU checks; canonical GeneralS1ApprovalV1 validator | binds job, request fingerprint, strategy descriptor | read-only; no direct revocation | none; validates input for provider; now feeds registration | unchanged; remains canonical input validation |
| `pipeline/jobs/service_guard.py` `PersistedTaskAuthorizationProvider` / `build_execution_binding` | jobs | Task JSON read + execution binding | canonical CLI validation; binding includes approval record/binding/version/expiry/epoch | job/strategy/request/binary/contract/case/environment/oracle/capability/intent scope | provider is read-only; guard calls store | provider is not atomic; SQLite store is the linearization point | registers validated approval into SQLite before claim |
| `pipeline/jobs/service_guard.py` `ServiceGuard.execute` | jobs | SQLite store + Task provider | provider authorize, binding checks, register_approval, acquire, pre-intent revalidation, record_intent | full binding | formal revoke accepted only via SQLite active row; revoked history checked | register -> claim -> pre-intent revalidation -> SQLite intent transaction; revocation before intent Apply=0; post-intent no rollback | v2 schema; existing v1 claims default revision 0 |
| `pipeline/jobs/service_guard.py` `revoke_approval` | jobs | SQLite approvals/revoked_approvals/approval_epochs + operator authorization file | operator authorization; SQLite active row; legacy Task canonical validation only when no approvals row exists | exact job/binding/record | **formal revocation API** | revoke commits under BEGIN IMMEDIATE; intent before/after commit determines Apply | legacy unregistered bootstrap tombstone only when no approvals rows |
| `pipeline/jobs/service_guard_store.py` | jobs | SQLite `approvals`, `revoked_approvals`, `approval_epochs`, `claims`, `audit_events` | digest/status/revision/expiry/epoch checks | exact job/binding/record | `revoke()` targets active SQLite row; explicit legacy targets only with no approvals rows | acquire/record_intent/revoke in BEGIN IMMEDIATE | schema v1 -> v2 explicit transactional DDL migration |
| `pipeline/jobs/__main__.py` (`revoke-approval`) | jobs | CLI -> service_guard.revoke_approval | caller authority fields rejected; operator authorization required | job_id + operator actor/reason/evidence | formal CLI revocation path | delegates to store transaction | unchanged CLI contract |
| `app/tasks.py` (`approve`, `revoke_approval` around approval update/revoke) | gui | Task JSON persistence | GUI/API checks (canonical approval digest via strategy_authoring) | job/request/strategy | clears/revokes Task JSON approval; **does not call Jobs SQLite Store API** | not atomic with durable intent (outside #414 scope) | follow-up module:gui integration must register/revoke through Jobs API; not modified in #414 |
| `app/workspaces.py` (`_revoke_approval`, approval validation) | gui | Task JSON persistence | canonical CLI validation | job/request/strategy | clears Task JSON approval; not SQLite Store API | outside #414 scope | follow-up module:gui |
| `app/g4.py` (initial `approval: {approved: false}` task records) | gui | Task JSON | creation default | job | no approval until approve path | outside #414 scope | follow-up module:gui |
| `app/api.py` (`/approve`, approval-gated dispatch) | gui | Task JSON via tasks/workspaces | tasks.approve/approval checks | task/job | via tasks revocation path | outside #414 scope | follow-up module:gui |
| `scripts/ws2d_acceptance.py` (approval flow/tamper probes) | infra/scripts | Task JSON via API | acceptance checks | job/request/strategy | stale approval probes via API/JSON | evidence/script only, not production authority | no change in #414 |
| `pipeline/ai/strategy_authoring.py` (approval digest/binding/validate CLI) | ai | canonical digest algorithms/validation; no production Task write | pure canonical validation | job/request/strategy | not a revocation authority | validation only | unchanged; module:ai not modified in #414 |

## 3. Schema v2 and authority split

`SCHEMA_VERSION = 2`.

`approvals` columns: `job_id`, `approval_binding_sha256`, `approval_record_sha256`, `binding_sha256`, `approval_json` (canonical), `approval_version`, `revision`, `status` (`CHECK APPROVED/REVOKED/SUPERSEDED`), `issued_at`, `expires_at`, `updated_at`, `revoked_at`, `revocation_epoch`; PK `(job_id, approval_binding_sha256, approval_record_sha256)`.

Constraints:
- partial unique index `one_active_approval_per_job` on `approvals(job_id) WHERE status = 'APPROVED'` — at most one active approval per job; `active_approval()` never picks arbitrarily.
- `approvals_status_transition` trigger permits only `APPROVED -> REVOKED`, `APPROVED -> SUPERSEDED`, or same-status updates; `REVOKED`/`SUPERSEDED` can never return to `APPROVED`.
- `approvals_immutable_fields` trigger freezes job/digests/`approval_json`/`approval_version`/`revision`/`issued_at`/`expires_at`; `approvals_no_delete` forbids delete.
- `revision` is generated by the store transaction (`MAX(revision)+1` per job), never caller-supplied.
- Authority split: `approvals.status` is the exact record status authority; `approval_epochs` is the per-job monotonic revocation counter; `revoked_approvals` is compatibility/audit history and is never a second independent authorization source. All formal revocation writes commit in one transaction.
- SQLite triggers protect API invariants only under the accepted non-production trusted-host/OS-account boundary (A414-03); they are not a host/root tamper-proof guarantee.

Migration v1 -> v2: explicit version read, reject unknown/future versions, `BEGIN IMMEDIATE`, execute DDL statements directly (no `executescript()` inside a transaction), add `claims.approval_revision` with default 0, verify required tables/columns/indexes/triggers, write `schema_migrations(2)`, commit, rollback on error.

## 4. Store API boundary

| API | Authority behavior |
|---|---|
| `register_approval(binding, approval, now)` | called only after trusted provider canonical validation; store re-checks canonical digest == `approval_record_sha256`, approved True, job/purpose/binding, expiry; rejects revoked/superseded exact records and tombstoned history; supersedes old APPROVED rows and updates audit; idempotent for same active record |
| `active_approval(job_id)` | returns unique active row (or None) with canonical validation; corruption/multiple active rows fail closed |
| `_require_active_approval(conn, binding, now, claim)` | in current transaction checks unique active row, exact record/binding/version, status via active row, expiry, revocation history, claim approval_revision |
| `acquire()` | requires effective active approval in transaction; stores `approval_revision`; claim-time revalidation (D5) |
| `record_intent()` | same transaction as intent commit; requires active approval, exact binding/record/version/revision/expiry, epoch, no revocation history; mismatch -> Apply=0/no intent |
| `revoke()` | no explicit target: must find SQLite active row, mark REVOKED, increment epoch, write history, audit, commit; explicit target with any approvals rows must match registered row; only no-approvals-row legacy path writes a tombstone (no status row) |
| `revoke_approval()` | operator authorization then store; active row path never reads Task JSON; only no-approvals-row legacy path reads canonical Task |

No production test bypass exists. Test helpers register synthetic approval rows through the same public store validation; they are test-only modules.

## 5. Bootstrap decision (pending M1 confirmation)

Safe default implemented and documented:
1. A legacy Task approval with `approved: true` may be imported once on first execution only when the job has no SQLite approval rows; it must pass canonical validation.
2. After any SQLite approval row exists (including REVOKED/SUPERSEDED), Task JSON never re-activates or revokes it.
3. A legacy Task with `approved: false` is rejected at first registration.
4. Formal `revoke_approval` before first execution may write a legacy revocation tombstone only when no approvals row exists; exact-record history prevents later resurrection.
5. Once registered, JSON edits/deletes do not change formal authorization/revocation state. This design is submitted to M1 for explicit confirmation; if M1 requires registration at GUI/API write time instead, a separate module:gui follow-up PR is required.

## 6. Post-intent policy (AUTH-04-B)

Durable intent commit is the authorization linearization point:
- revocation committed before intent: intent fails, Apply=0, no `APPLY_INTENT_DURABLE`, no dispatch.
- revocation committed after intent: it is audited but does not retroactively cancel the already committed intent; the first authorized dispatch proceeds at most once (no second dispatch on retries); uncertain executor outcome enters `OUTCOME_UNKNOWN` -> `QUARANTINED` and manual reconcile. No exactly-once or automatic rollback is claimed.

## 7. Module scope

This change modifies only `module:jobs` paths (`pipeline/jobs/`, `tests/jobs/`, `docs/jobs/`). GUI/API/script/ai approval writers remain unchanged and are listed above for follow-up under G0 or a separate authorized PR. Approval authority inventory is complete for current repository paths; if a new writer appears it must be added here and routed through the SQLite registration/revocation APIs.
