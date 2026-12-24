# AUTH-04 Final Review — Authority State Machine

Status: **IMPLEMENTED — PENDING M1 RE-REVIEW**. Source of truth: `pipeline/jobs/service_guard_store.py` (schema v2 and store transitions), `pipeline/jobs/service_guard.py` (guard orchestration). Related: [APPROVAL_AUTHORITY_MODEL.md](../APPROVAL_AUTHORITY_MODEL.md), [TRANSACTION_LINEARIZATION.md](TRANSACTION_LINEARIZATION.md).

## 1. Authority split

| Surface | Role | Authoritative? | Notes |
|---|---|---|---|
| SQLite `approvals` (`status`, `revision`, `approval_json`, digests, `expires_at`) | Exact approval record status and active/revoked/superseded/expired state. | **Yes — sole execution approval/revocation authority.** | Unique partial index `one_active_approval_per_job` on `approvals(job_id) WHERE status='APPROVED'`; status trigger; immutable fields trigger; delete forbidden. |
| SQLite `claims` (`approval_record_sha256`, `approval_binding_sha256`, `approval_version`, `approval_revision`, `revocation_epoch`, binding hash, intent/outcome fields) | Claim/fencing/CAS state plus snapshot of the approval identity and revision used to acquire. | **Yes for claim state.** | `acquire` stores `approval_revision` from the active approval; `record_intent` requires intent revision == claim revision == active revision. |
| SQLite `approval_epochs` | Per-job monotonic revocation counter (`current_epoch(job_id)`). | **Yes for epoch ordering.** | Incremented by `revoke()` in the same transaction. Binding/claim/intent carry the epoch; stale epochs reject. |
| SQLite `revoked_approvals` | Exact `(job_id, approval_binding_sha256, approval_record_sha256)` revocation history/tombstones. | **Compatibility/audit history, not a second independent authorization source.** | Used for no-resurrection, exact-record revocation checks, and legacy unregistered tombstone records. Does not grant authorization. |
| SQLite `audit_events` | Append-only audit history of key state changes. | Audit only. | Update/delete triggers abort; every key transition appends an event with canonical payload hash. |
| Task JSON `var/tasks/<job_id>.json` | Canonical input/validation material and compatibility projection. | **No — not authorization/revocation authority after registration.** | Real provider may validate it before registration; raw JSON edits/deletes do not change registered SQLite status. Legacy bootstrap only while no `approvals` row exists (pending M1). |
| Operator authorization file `var/jobs/operator-authorizations.json` | Public wrapper gate for `revoke_approval` / `manual_reconcile`. | Wrapper gate only (trusted host input, non-production boundary A414-02). | Direct store API bypasses wrapper and is host-code trust boundary; documented residual. |

## 2. Approval record status machine (`approvals.status`)

```text
(no row)
   │ register_approval (trusted provider material; canonical digest/approved/job/purpose/binding/expiry checks)
   ▼
APPROVED (revision = MAX(revision)+1 for job)
   │
   ├── register_approval with a different record/binding for same job
   │      └─ old row: APPROVED → SUPERSEDED (approval_superseded audit)
   │         new row: APPROVED (revision+1, approval_registered audit)
   │
   ├── formal revoke() / revoke_approval()
   │      └─ APPROVED → REVOKED (same transaction: epoch+1, revoked_approvals history, approval_revoked audit)
   │
   └── never transitions back to APPROVED
```

| From | Event / operation | To | Conditions / effects |
|---|---|---|---|
| none | `register_approval(binding, approval, now)` | APPROVED | Provider-validated material only; store re-checks canonical `approval_json` digest == `approval_record_sha256`, `approved is True`, job/purpose/binding/version/expiry, no revoked/superseded/tombstoned exact record; revision generated inside `BEGIN IMMEDIATE`; audit `approval_registered` (record/binding/version/revision/expires_at). |
| APPROVED (same record) | `register_approval` again | APPROVED (idempotent) | Same `binding_sha256` and `approval_version` returns existing row; differing values raise `approval_invalid`. No new audit event. |
| APPROVED (same job, other record/binding) | `register_approval` | old: SUPERSEDED; new: APPROVED | Old row status set SUPERSEDED; audit `approval_superseded` with old record/revision and `superseded_by_record_sha256`/`superseded_by_binding_sha256`; new row inserted revision `MAX+1`; audit `approval_registered`. |
| REVOKED | `register_approval` same record or tombstoned exact record | — (rejected) | `approval_revoked`; Apply=0; revoked/superseded exact records cannot resurrect. |
| SUPERSEDED | `register_approval` same record | — (rejected) | `approval_superseded`; guard maps to `GuardAuthorizationError("authorization_revoked")` with reason `approval_superseded`. |
| APPROVED | `revoke()` (active target) / `revoke_approval()` | REVOKED | One transaction: `approval_epochs` upsert (`revocation_epoch = previous+1`), status UPDATE with CAS `WHERE status='APPROVED'`, `revoked_approvals` upsert, audit `approval_revoked` (`actor`, `reason`, `evidence_digest`, `revocation_epoch`, `previous_epoch`, revoked record/binding, `target_source: "sqlite"`). |
| REVOKED / SUPERSEDED / none | `revoke()` default target | — (rejected) | If rows exist but no APPROVED row: `approval_not_active`; if no `approvals` rows at all: `approval_not_registered` (store); `revoke_approval()` may use the legacy Task unregistered path only then (`target_source: "legacy_unregistered"`). |
| any | `DELETE` (raw or API) | — (rejected) | `approvals_no_delete` trigger aborts; `approvals_immutable_fields` freezes identity/digests/json/version/revision/issued/expires; `approvals_status_transition` allows only APPROVED→{REVOKED,SUPERSEDED} or same-status updates. |

## 3. Claim and dispatch state machine

```text
PREPARED ──acquire──▶ CLAIMED ──record_intent──▶ APPLY_INTENT_DURABLE ──mark_applying──▶ APPLYING
   ▲                      │                                                              │
   │ release              │                                                     ┌────────┴────────┐
   └──────────────────────┘                                                     ▼                 ▼
                                                                          record_commit     exception/non-completed/
                                                                                │             malformed/commit failure
                                                                                ▼                 │
                                                                           COMMITTED              ▼
                                                                                │          OUTCOME_UNKNOWN
                                                                                ▼                 │
                                                                             TERMINAL ◀──quarantine┘
                                                                                │                 ▲
                                                                                │                 │ recover (expired/lease-less
                                                                                └──manual_reconcile── post-intent) / quarantine
```

| State | Meaning / allowed forward transitions |
|---|---|
| `PREPARED` | No effective owner/intent. `acquire` → CLAIMED (new or rebind); release from pre-intent returns here. |
| `CLAIMED` | Owner/lease/fencing token active; `acquire` conflict while lease active; expired no-intent claim may be reclaimed/released; `record_intent` (checks active approval/binding/revision/epoch, claim CAS, expiry) → APPLY_INTENT_DURABLE. |
| `APPLY_INTENT_DURABLE` | Durable authorization linearization point; cannot roll back or auto-retry; `mark_applying` → APPLYING; expired/lease-less recovery → OUTCOME_UNKNOWN→QUARANTINED. |
| `APPLYING` | Executor may be dispatched (only after this transition commits); success → COMMITTED; exception/non-completed/malformed/commit failure → OUTCOME_UNKNOWN→QUARANTINED; crash/unknown recovery → OUTCOME_UNKNOWN→QUARANTINED. |
| `OUTCOME_UNKNOWN` | Outcome ambiguous; recovery → QUARANTINED; operator `manual_reconcile` may resolve to TERMINAL with evidence/authorization. |
| `QUARANTINED` | No automatic retry/re-dispatch; operator `manual_reconcile` only → TERMINAL. |
| `COMMITTED` | Outcome/candidate stored; recovery/finalize → TERMINAL without Apply; retry returns stored terminal outcome only for same exact binding (no second Apply). |
| `TERMINAL` | Immutable terminal claim (terminal/audit triggers); duplicate same binding may return stored outcome; no re-dispatch. |

Claim rules retained from D1–D7: `UNIQUE(job_id)`, store-generated monotonic fencing token, `BEGIN IMMEDIATE` CAS on job/claim/version/token/state, claim lease expiry and recovery gating after authorization/binding validation, and owner/lease gating for post-intent recovery (FIX-01).

## 4. Intent, dispatch, quarantine and revocation

1. Authorization/registration: trusted provider validates Task/canonical approval; guard checks binding strategy/request fingerprint and revoked status, then calls `register_approval` before any claim.
2. Claim: `acquire` requires effective active SQLite approval and stores `approval_revision`; epoch must match current `approval_epochs`.
3. Pre-intent revalidation: guard re-authorizes the provider against the current epoch, requires same binding hash, and checks SQLite revocation; then `record_intent` atomically re-checks approval/binding/revision/epoch/revoked history and commits APPLY_INTENT_DURABLE + intent + audit.
4. Dispatch: only after `mark_applying` commits APPLYING is the executor called. Durable intent is the linearization point: a formal revoke committed **after** intent does not cancel the first authorized dispatch; retries never dispatch a second time.
5. Uncertainty: executor exception, non-completed/malformed result, commit failure, or crash/lease-less post-intent recovery → OUTCOME_UNKNOWN→QUARANTINED; no automatic retry; operator reconciliation resolves to TERMINAL only with authorization/evidence, without calling the executor.
6. Revocation: a formal revoke committed before intent is observed inside the intent transaction (no active approval / revoked history / epoch mismatch) → Apply=0, no intent/APPLYING, claim released to PREPARED. A revoke committed after intent is audited and blocks later retries; it does not roll back or re-dispatch.

## 5. Evidence map

| Invariant | Exact tests |
|---|---|
| Registration / supersession / no resurrection / irreversible status | `tests/jobs/test_service_guard_auth04_atomic.py`: `test_auth04_d_same_binding_new_record_supersedes_old_and_old_rejected`, `test_auth04_e_revoked_record_cannot_resurrect`, `test_auth04_e_superseded_record_cannot_resurrect`, `test_auth04_f_missing_approval_schema_objects_fail_closed`; `tests/jobs/test_service_guard_adversarial.py`: `test_g05_fresh_approval_record_same_binding_is_a_new_authorization`, `test_g05_previously_revoked_approval_binding_must_not_be_resurrected` |
| Revoke-before-intent / intent-first | auth04 `test_auth04_a_formal_revoke_before_record_intent_applies_zero`, `test_auth04_b_post_intent_revoke_does_not_cancel_durable_intent`, `test_auth04_g_two_process_revoke_vs_intent_deterministic_order`; adversarial `test_g05_revoked_after_revalidation_before_intent_blocks_at_sqlite`, `test_g06_revoked_between_intent_and_applying_still_completes_once` |
| Quarantine/no auto retry/manual reconcile | auth04 `test_auth04_b_post_intent_revoke_executor_failure_quarantines_once`, `test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch`; `tests/jobs/test_service_guard_crash_matrix.py`: `test_crash_after_intent_before_applying_real_process_exit_quarantines`, `test_crash_after_applying_before_executor_real_process_exit`, `test_crash_during_executor_real_process_exit_quarantines_no_retry`, `test_crash_after_executor_before_commit_real_process_exit_loses_result`, `test_crash_executor_exception_inprocess_quarantines_no_retry`, `test_crash_executor_non_completed_result_quarantines_no_retry`, `test_crash_malformed_executor_result_must_quarantine`, `test_crash_commit_failure_sqlite_trigger_quarantines_no_retry`, `test_crash_revoked_after_intent_with_process_exit_quarantines_no_rollback`, `test_crash_manual_reconcile_only_operator_and_allowed_states`, `test_crash_unresolved_quarantine_blocks_success_and_cli` |
| Claim revision/binding/epoch and fail-closed | auth04 `test_auth04_h_expired_approval_applies_zero`, `test_auth04_h_epoch_mismatch_applies_zero`, `test_auth04_h_approval_revision_mismatch_applies_zero`, `test_auth04_f_corrupt_approval_json_or_digest_fails_closed`; `tests/jobs/test_service_guard.py`: `test_stale_worker_cannot_intent_or_commit_after_reclaim`; adversarial `test_g03_*`, `test_g04_*`, `test_g09_*`, `test_g13_*` |
| Audit coverage | auth04 A/B/D/E/G/new A2-2 test event sequences; adversarial `test_g10_terminal_and_audit_are_immutable_through_store_api_and_triggers`; recovery `test_audit_write_failure_rolls_back_claim_creation` |

## 6. Non-claims

The state machine is an in-process + SQLite API/trigger model under the accepted trusted-host/OS-account boundary (A414-03 accepted non-production; raw SQLite writer can still drop triggers/REPLACE). No exactly-once, post-intent rollback, production Trust Root, or P0-09/M1 acceptance is claimed. See [RESIDUAL_RISK_MATRIX.md](RESIDUAL_RISK_MATRIX.md).
