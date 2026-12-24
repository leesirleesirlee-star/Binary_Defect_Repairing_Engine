# AUTH-04 Final Review — Transaction & Linearization Evidence

Status: **IMPLEMENTED — PENDING M1 RE-REVIEW**. Source: `pipeline/jobs/service_guard_store.py` (`_tx`/`BEGIN IMMEDIATE`, approval authority, claim/intent/revoke), `pipeline/jobs/service_guard.py` (`ServiceGuard.execute`, `revoke_approval`). Related: [AUTHORITY_STATE_MACHINE.md](AUTHORITY_STATE_MACHINE.md), [CONCURRENCY_TEST_MATRIX.md](CONCURRENCY_TEST_MATRIX.md).

## 1. Transaction discipline

- All authoritative writes use SQLite `BEGIN IMMEDIATE` via `SQLiteClaimStore._tx()`; no in-process lock or file lock is used as a safety proof.
- `acquire`, `record_intent`, `revoke` and `register_approval` each run their checks and writes inside one transaction; errors roll back the transaction and surface typed `ServiceGuardStoreError`/`ClaimConflict`/`GuardAuthorizationError`.
- SQLite serializes concurrent writers at COMMIT; WAL readers see committed snapshots. The ordering of the `record_intent` transaction versus the `revoke` transaction determines the linearization outcome; both cannot interleave their read/check/write phases.
- CAS guards: claims update `WHERE job_id = ? AND claim_id = ? AND version = ? AND fencing_token = ? AND state = ?` (`_update_state`); approval revoke CAS `WHERE job_id = ? AND approval_binding_sha256 = ? AND approval_record_sha256 = ? AND status = 'APPROVED'`; unique partial index `one_active_approval_per_job` enforces at most one APPROVED row.

## 2. Store operation ordering

### 2.1 `register_approval(binding, approval, now)`

1. Validate `binding`/`approval` shape, canonical JSON/digest (`sha256_hex(canonical_json(approval)) == binding.approval_record_sha256`), `approved is True`, job/purpose/binding/version/expiry; reject revoked/superseded/tombstoned exact records; verification before transaction for pure input errors.
2. `BEGIN IMMEDIATE` (`_tx`):
   - look up exact `(job_id, approval_binding_sha256, approval_record_sha256)`: APPROVED idempotent if same binding/version, REVOKED → `approval_revoked`, SUPERSEDED → `approval_superseded`;
   - check `revoked_approvals` exact record → `approval_revoked` (no resurrection);
   - fetch current APPROVED rows; UPDATE each to `SUPERSEDED` and append `approval_superseded` audit;
   - compute `revision = MAX(revision)+1` for job; INSERT `APPROVED` row;
   - append `approval_registered` audit; COMMIT.
3. Two concurrent registrations serialize on `BEGIN IMMEDIATE`; the second sees the first's row/status; unique partial index prevents two APPROVED rows.

### 2.2 `acquire(binding, owner_id, lease_ttl_s, now)`

1. Input validation (job id, SHA fields, approval_version, revocation_epoch, owner/lease).
2. `BEGIN IMMEDIATE`:
   - `_require_active_approval`: unique APPROVED row required, exact `approval_record_sha256`/`approval_binding_sha256`/`binding_sha256`/`approval_version`, revoked history check, expiry check, optional claim `approval_revision` match;
   - current epoch must equal binding `revocation_epoch` else `authorization_revoked`;
   - no row → INSERT `CLAIMED`, `approval_revision = active.revision`, token 1; existing PREPARED/expired no-intent CLAIMED → rebind/reclaim with new token/version and new approval snapshot; active/post-intent/terminal conflicts otherwise; audit `claim_acquired`/`claim_rebound`/`claim_reclaimed`; COMMIT.
3. `approval_revision` stored on the claim binds the claim to the exact active approval revision it was acquired under.

### 2.3 `record_intent(...)`

1. Input shape checks (intent dict, SHA fields, operation/idempotency/attempt, revocation_epoch, approval_version).
2. `BEGIN IMMEDIATE`:
   - load current claim row; `_require_current` owner/claim/version/token/state `CLAIMED`;
   - reject `intent_already_durable` and expired claim (`claim_expired`);
   - embedded intent identity matches job/claim/owner/fencing token; epoch matches current `approval_epochs` and claim `revocation_epoch`; binding/approval record/binding/version match claim;
   - `intent.approval_revision == claim.approval_revision`; `_require_active_approval(conn, current, now, claim=current)` checks unique APPROVED, exact record/binding/version, revocation history, expiry, claim revision; `intent.approval_revision == active.revision`; expiry field match;
   - UPDATE claim `APPLY_INTENT_DURABLE` via CAS, persist intent hash/operation/idempotency/attempt; append `apply_intent_durable` audit; COMMIT.
3. Any check failure raises before UPDATE and rolls back: no `APPLY_INTENT_DURABLE` row, no intent audit, no dispatch. This is the atomic authorization+intent boundary.

### 2.4 `revoke(job_id, actor, reason, evidence_digest, now, *, revoked_approval_binding_sha256=None, revoked_approval_record_sha256=None)`

1. Validate job/actor/reason/evidence/target digest shape.
2. `BEGIN IMMEDIATE`:
   - load claim row; `_active_approval_tx`; check whether any `approvals` row exists;
   - no explicit target: require active APPROVED row; if none and any approvals row → `approval_not_active`; if none and no approvals row → `approval_not_registered`;
   - explicit target: if any approvals row, target must match a registered row and be APPROVED (REVOKED → `authorization_revoked`, SUPERSEDED → `approval_superseded`, missing → `approval_not_registered`); legacy target allowed only when no approvals rows exist;
   - `epoch = previous+1`; upsert `approval_epochs`; if active target matches, UPDATE `approvals` `APPROVED→REVOKED` with CAS and `revoked_at/updated_at/revocation_epoch`; upsert `revoked_approvals` exact history row;
   - append `approval_revoked` audit with actor/reason/evidence/epoch/previous_epoch/revoked binding+record/`target_source: "sqlite"|"legacy_unregistered"`; COMMIT.
3. Public `revoke_approval()` first resolves operator authorization, then uses `store.active_approval(job_id)`: if active exists, calls `store.revoke` without Task JSON; if no active but any approvals row exists → `approval_not_active`; only no-approvals-row legacy path reads canonical Task JSON for a tombstone.

## 3. Guard `execute()` ordering and revalidation

```text
1  current_epoch(job_id) + provider.authorize(job, strategy, revocation_epoch=epoch)
2  binding shape/purpose/epoch/job/binding_sha/strategy_sha/request_fingerprint checks
3  _deny_if_approval_revoked(job_id, binding)                 [SQLite revoked history exact record]
4  store.register_approval(binding, decision["approval"])      [SQLite approval_registered/superseded; Apply=0 on reject]
5  store.recover(job_id, now)                                 [after auth; lease gating]
6  store.acquire(binding, owner, lease_ttl_s)                  [SQLite active approval + approval_revision + epoch; claim]
7  prepare_context / _verify_inputs                            [no-intent failure releases claim]
8  epoch2 = current_epoch; provider.authorize(epoch2)          [revalidate epoch]
9  binding2.binding_sha256 == binding.binding_sha256
10 _deny_if_approval_revoked(job_id, binding, record=record)   [SQLite check]
11 store.record_intent(..., approval_revision=record["approval_revision"])  [same tx as durable intent]
12 store.mark_applying(...)                                    [only now executor may be dispatched]
13 s1_service._execute_prepared(...)                           [Apply]
14 record_commit -> finalize_terminal                          [or OUTCOME_UNKNOWN -> QUARANTINED on uncertainty]
```

Failures:
- At steps 1–5: `GuardAuthorizationError` (or provider/store error) with Apply=0 and no claim or pre-claim reject.
- At step 6/11: pre-intent failure releases claim (e.g. revoke-before-intent → PREPARED, `claim_released`; revision/epoch conflict → `authorization_revoked` / `GuardConflictError`; no intent).
- At step 12/13/14: post-intent failure/exception/malformed/commit failure → `OUTCOME_UNKNOWN`→`QUARANTINED`; `GuardQuarantinedError(apply_unknown)`; never auto-retry or roll back.

## 4. Race linearization: revoke vs intent

Because both `record_intent` and `revoke` write under `BEGIN IMMEDIATE`:

- **Revoke commits first** (before `record_intent` reads/commits): intent transaction sees no APPROVED active row/revoked exact history/epoch mismatch → `ClaimConflict("authorization_revoked")`. Guard releases the claim to PREPARED, raises `GuardAuthorizationError("authorization_revoked")`, **Apply=0**, no `apply_intent_durable`, no `apply_started`. Claim state PREPARED, audit order `approval_registered, claim_acquired, approval_revoked, claim_released`.
- **Intent commits first**: `APPLY_INTENT_DURABLE` and its audit commit; a later revoke commits epoch+1/status REVOKED/history/audit `approval_revoked`, but does not roll back the durable intent. The already-authorized first dispatch proceeds **at most once** (Apply=1), and retries are denied with Apply=0 (no second dispatch). If the executor outcome is uncertain (exception/malformed/non-completed/crash), claim goes OUTCOME_UNKNOWN→QUARANTINED and is resolved only by operator reconcile.
- **Concurrent registration/acquire**: unique partial index and `BEGIN IMMEDIATE` ensure a single active APPROVED row and single owner/fencing token; losers get typed conflicts without dispatch.
- **Recovery gating**: `recover()` runs only after authorization/binding validation and only quarantines lease-expired/lease-less post-intent residue; an active/leased claim or unauthorized/duplicate caller cannot quarantine the winner (FIX-01 retained).

## 5. Evidence (exact tests, all pass in 252-test run)

### AUTH-04-A — formal revoke after pre-intent revalidation, before `record_intent`
`tests/jobs/test_service_guard_auth04_atomic.py::test_auth04_a_formal_revoke_before_record_intent_applies_zero`
- Store subclass `RevokeBeforeIntentStore` overrides `record_intent`: calls formal `self.revoke(job_id, actor="m1", reason=..., evidence_digest="d"*64, now=...)` then `super().record_intent(...)`.
- Asserts: `GuardAuthorizationError("authorization_revoked")`; Apply count 0; row state PREPARED; owner/intent NULL; exact events `approval_registered, claim_acquired, approval_revoked, claim_released`; no `apply_intent_durable`/`apply_started`; `approval_revoked` payload `target_source="sqlite"` and exact revoked record; active approval None; status REVOKED; epoch 1.

### AUTH-04-B — intent-first: post-intent revoke cannot cancel first authorized dispatch
`tests/jobs/test_service_guard_auth04_atomic.py::test_auth04_b_post_intent_revoke_does_not_cancel_durable_intent`
- Store subclass `RevokeAfterIntentStore` overrides `mark_applying`: calls formal `self.revoke(...)` before `super().mark_applying(...)`.
- Asserts: result `completed_result`; Apply count 1; state TERMINAL; exact events `approval_registered, claim_acquired, apply_intent_durable, approval_revoked, apply_started, outcome_committed, terminal`; `approval_revoked` after `apply_intent_durable`; one `apply_intent_durable` and one `apply_started`; `target_source="sqlite"`; active None; epoch 1; subsequent execute denied (`approval_revoked`/`authorization_revoked`), Apply stays 1, audit unchanged, state TERMINAL.

`tests/jobs/test_service_guard_auth04_atomic.py::test_auth04_b_post_intent_revoke_executor_failure_quarantines_once`
- Same post-intent revoke + executor raises; asserts `GuardQuarantinedError("apply_unknown")`, Apply=1, state QUARANTINED, events `approval_registered, claim_acquired, apply_intent_durable, approval_revoked, apply_started, outcome_unknown, quarantined`; retry denied, Apply stays 1, state QUARANTINED, audit unchanged.

### AUTH-04-G — two-process deterministic revoke vs intent orders
`tests/jobs/test_service_guard_auth04_atomic.py::test_auth04_g_two_process_revoke_vs_intent_deterministic_order[revoke_first]` and `[intent_first]`
- Two `fork` processes: guard worker with `CoordinatedStore` `record_intent` barrier, and revoke worker calling `service_guard.revoke_approval(now=100)`; parent coordinates `entered`/`start_revoke`/`revoke_done`/`proceed` Events.
- revoke-first: revoke result `("ok", 1)`; guard `("authorization_error", "authorization_revoked", 0)`; state PREPARED; events `approval_registered, claim_acquired, approval_revoked, claim_released`; no intent/apply_started; `approval_revoked` before `claim_released`.
- intent-first: guard `("ok", 1, job_id)`; revoke `("ok", 1)`; state TERMINAL; exact events `approval_registered, claim_acquired, apply_intent_durable, approval_revoked, apply_started, outcome_committed, terminal`; `apply_intent_durable < approval_revoked < apply_started`; one intent/one apply_started; epoch 1, active None, `target_source="sqlite"`.

### A2-2 scenario 6 — quarantine → formal revoke → retry → manual reconcile → restart
`tests/jobs/test_service_guard_auth04_atomic.py::test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch`
- Deterministic executor exception after dispatch → QUARANTINED (Apply=1, events through `outcome_unknown, quarantined`); formal `revoke_approval` while QUARANTINED → epoch 1, active None, status REVOKED, `approval_revoked` `from_state=QUARANTINED`/`target_source="sqlite"`; retry denied Apply=0/no dispatch/no new events; operator `manual_reconcile(... resolution="applied_observed")` → TERMINAL, `reconciled_by="m1"`, `outcome_json=None`, event `manual_reconcile` appended; fresh guard/restart retry denied, Apply stays 1, state TERMINAL, events unchanged; event counts claim_acquired/apply_intent_durable/apply_started each 1.

### Supporting evidence
- `tests/jobs/test_service_guard_recovery.py::test_audit_write_failure_rolls_back_claim_creation` (audit failure rolls back claim transaction).
- `tests/jobs/test_service_guard_adversarial.py::test_g07_claims_trigger_intent_write_failure_zero_apply_then_retry`, `test_g07_audit_trigger_intent_failure_rolls_back_intent_zero_apply`, `test_g05_revoked_after_revalidation_before_intent_blocks_at_sqlite`, `test_g06_revoked_between_intent_and_applying_still_completes_once`, `test_g06_revoked_after_intent_does_not_rollback_or_auto_retry`.
- `tests/jobs/test_service_guard_crash_matrix.py` real-process crash evidence for pre/post-intent windows, `test_crash_revoked_before_intent_with_process_exit_and_recovery`, `test_crash_revoked_after_intent_with_process_exit_quarantines_no_rollback`, `test_crash_manual_reconcile_only_operator_and_allowed_states`.

## 6. Limits

SQLite serializes writers on one database; host code/SQLite raw-writer access is outside the model (A414-03 accepted non-production). Durable intent is a linearization point for dispatch control, not an exactly-once/external-side-effect transaction; post-intent side effects cannot be rolled back (R-3/R-4). Crash coverage is `os._exit` between committed store operations, not SIGKILL mid-transaction/fsync/power-loss (R-12). See [RESIDUAL_RISK_MATRIX.md](RESIDUAL_RISK_MATRIX.md).
