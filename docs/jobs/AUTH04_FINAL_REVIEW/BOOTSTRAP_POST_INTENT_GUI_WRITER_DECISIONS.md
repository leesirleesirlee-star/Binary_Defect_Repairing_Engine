# AUTH-04 Final Review — Bootstrap, Post-Intent & GUI Writer Decisions

Status: **decision materials for M1; IMPLEMENTED — PENDING M1 RE-REVIEW.** No production behavior change is made by this document; current behavior remains the implemented default pending M1 confirmation. Related: [APPROVAL_AUTHORITY_MODEL.md](../APPROVAL_AUTHORITY_MODEL.md), [RESIDUAL_RISK_MATRIX.md](RESIDUAL_RISK_MATRIX.md), [TRANSACTION_LINEARIZATION.md](TRANSACTION_LINEARIZATION.md).

## 1. Bootstrap decision: Option A (recommended) vs current Option B

### Option A — strict default (recommended)

- **Rule:** execution refuses unless an `approvals` row with status `APPROVED` and an exact matching record/binding already exists in SQLite. No implicit import of Task JSON on first execution.
- **Migration path:** existing legacy Task approvals must be explicitly registered/migrated through an auditable Job API/CLI (or equivalent trusted registration flow) before execution; no silent first-run bootstrap.
- **Audit:** explicit registration writes `approval_registered` with registration source/actor/authorization/evidence (requires extending the audit payload beyond the current fields; see below).
- **Impact:**
  - Guard: no legacy import branch; missing SQLite approval → `authorization_required`/`approval_not_registered` with Apply=0 regardless of JSON content.
  - GUI/CLI: approve/revoke/start flows must call Jobs registration/revocation APIs before starting execution; existing approved Task files require a migration step.
  - Tests: helper registration already uses explicit store API; legacy-bootstrap tests would be migrated to explicit registration; missing-row tests would assert refusal.
  - Operators: explicit migration command/kit with dry-run/report, canonical Task validation, record/binding digest check, and audit trail; rollback/restore plan.
- **Explicit registration API/audit needs:** trusted Jobs entry point (e.g. `register-approval` CLI/API) callable by GUI/Owner/operator migration; canonical Task/provider validation; reject `approved:false`/stale/mismatched records; idempotent for same record; audit `approval_registered` should carry `actor`/`authorization_ref`/`evidence_digest`/`source` (`"explicit_registration"` vs `"legacy_bootstrap"`) and current revision/record/binding; revoke path already carries actor/reason/evidence/`target_source`. No caller authority fields on public execute path.

### Option B — current one-time legacy bootstrap default (pending M1 confirmation)

- **Rule:** a canonical approved Task JSON (`approved: true`) may be imported once at first execution when the job has **no `approvals` rows at all**. Once any `approvals` row exists (including `REVOKED`/`SUPERSEDED`), JSON edits/deletes cannot re-activate or formally revoke SQLite state; `approved:false` rejects first registration; a legacy unregistered revocation tombstone is allowed only when no `approvals` row exists.
- **Current implementation:** `ServiceGuard.execute` obtains a provider decision and calls `register_approval` before `acquire`; `revoke_approval` uses the active SQLite row when present and only falls back to Task JSON canonical validation for a legacy unregistered target when no `approvals` rows exist. `APPROVAL_AUTHORITY_MODEL.md` documents this as safe defaults submitted for confirmation.
- **Risks of Option B:** a Task JSON writer/approver implicitly creates SQLite approval authority at first execution without an explicit registration audit identity; a newly generated JSON approval record after a JSON-only revoke can be registered as a new record on next execution (see section 3.2 Interaction risk under the new SQLite authority); audit of “who registered this approval” is weaker (currently `approval_registered` has no actor/source field).
- **Recommendation:** adopt **Option A** as the strict default for M1 acceptance; keep Option B only as an explicitly documented migration/compatibility mode if M1 chooses. Until M1 decides, current behavior remains Option B default.

### Required next steps if M1 selects Option A

1. Define/approve registration API/CLI contract and operator/GUI authorization model (registration vs revocation authority).
2. Extend audit payload for `approval_registered` with source/actor/authorization/evidence and keep `approval_revoked` `target_source`/actor/evidence.
3. Implement migration tooling for existing Task JSON approvals with dry-run/verification/report; define failure/rollback procedure.
4. Migrate tests: missing SQLite approval row → refusal; explicit registration helper for fixtures; add explicit registration/audit tests; remove/disable implicit bootstrap tests (keep as migration tests).
5. Update GUI/API to call Jobs registration/revocation APIs in a separate authorized `module:gui` PR (see section 3.3; no app changes in #414).
6. No P0-09/Trust Root/Release acceptance is implied by either option.

## 2. Post-intent policy (AUTH-04-B) and A2-2 six scenarios

**Policy submitted for M1 confirmation:** durable intent commit is the authorization linearization point. A formal revoke committed **before** intent → Apply=0, no intent/APPLYING, claim released/PREPARED. A formal revoke committed **after** durable intent is audited but does not retroactively cancel the already committed intent; the first authorized dispatch proceeds **at most once** (no second dispatch on retries; no auto rollback); an uncertain executor outcome enters OUTCOME_UNKNOWN → QUARANTINED and requires operator reconciliation. No exactly-once/automatic rollback claim.

**A2-2 acceptance focus:** a process restart must never automatically execute again.

| # | A2-2 scenario (canonical) | Exact tests | Restart/retry behavior asserted |
|---|---|---|---|
| 1 | intent 提交后、dispatch 前崩溃 | `crash::test_crash_after_intent_before_applying_real_process_exit_quarantines`; `crash::test_crash_after_applying_before_executor_real_process_exit` | Child crashes at APPLY_INTENT_DURABLE or APPLYING before executor; recover → QUARANTINED; fresh retry conflict Apply=0; no executor call; no auto dispatch. |
| 2 | dispatch 开始后、结果写回前崩溃 | `crash::test_crash_after_applying_before_executor_real_process_exit`; `crash::test_crash_during_executor_real_process_exit_quarantines_no_retry`; `crash::test_crash_after_executor_before_commit_real_process_exit_loses_result` | Marker/Apply stays 1; crash during executor or after success before commit; recover → QUARANTINED; retry conflict Apply=0; no second dispatch. |
| 3 | 外部效果已经发生，但本地状态未记录 | `crash::test_crash_after_executor_before_commit_real_process_exit_loses_result` (marker=1, candidate/outcome NULL); `crash::test_crash_executor_exception_inprocess_quarantines_no_retry`; `auth04::test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch` | External effect/marker counted once; local state lost/QUARANTINED; retry conflict/denied Apply=0; operator reconcile only; fresh guard retry no dispatch. |
| 4 | quarantine 后再次调用执行入口 | `crash::test_crash_after_intent_before_applying...`, `crash::test_crash_after_applying...`, `crash::test_crash_during_executor...`, `crash::test_crash_after_executor_before_commit...`; `crash::test_crash_unresolved_quarantine_blocks_success_and_cli`; `crash::test_crash_recovery_never_calls_executor_post_intent[APPLY_INTENT_DURABLE|APPLYING|OUTCOME_UNKNOWN|QUARANTINED]`; `adv::test_g15_recovery_quarantine_cannot_reexecute[...]` | Execution entry retry after quarantine conflicts/denies (Apply=0, no new apply_started; CLI exit 2/`claim_not_acquirable`); never auto-retries. |
| 5 | quarantine 状态下审批被撤销 | `crash::test_crash_revoked_after_intent_with_process_exit_quarantines_no_rollback`; `auth04::test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch` | Formal revoke writes epoch/status/history/audit; retry denied `approval_revoked`/`authorization_revoked` Apply=0; state remains QUARANTINED; no rollback/release. |
| 6 | quarantine 后授权人工 reconcile | `auth04::test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch`; `crash::test_crash_manual_reconcile_only_operator_and_allowed_states` | Missing/wrong operator denied; operator reconcile after revoke → TERMINAL, `outcome_json=None`, event `manual_reconcile`; fresh guard/restart retry denied, Apply stays 1, events unchanged, no further dispatch. |

**Coverage note:** scenarios 1–5 already had restart/retry assertions in the crash matrix/G-series, so no duplicate crash-matrix test was added. The only missing scenario was 6 with revocation + restart; the new `test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch` covers it deterministically (executor exception counted once, formal revoke, retry denial, operator reconcile, fresh guard restart).

## 3. GUI writer audit (read-only; no app change in #414)

### 3.1 Direct Task JSON writers observed

| Path | Functions / writes | What it does | SQLite approval API call? |
|---|---|---|---|
| `app/tasks.py` | `_write` (temp file + fsync + `os.replace`); `create` (initializes `approval: {"approved": false}`); `approve` (sets `approval = {approved: True, approved_at, reviewer_label, binding_digest, ...}` then `_write`); `update`; `begin_start` reads `approval.approved`; `set_execution`/`delete` write Task JSON. | Atomic Task JSON persistence and GUI local state; `approve` validates expected review binding digest but does not call SQLite store. | **No.** |
| `app/workspaces.py` | `_revoke_approval` (writes `approval = {approved: false, revoked: true, revoked_at, revoked_reason, previous_binding_digest}`, `strategy_review.status="stale_approval"`, `phase="strategy_pending_review"` via `tasks.update`); `invalidate_for_integrity` → `_revoke_approval`; `approve` (constructs GeneralS1ApprovalV1 + `validate_approval_cli` then `tasks.update`); `_reconcile`/pending changes also update Task JSON. | GUI approval/reconciliation/integrity invalidation mutate Task JSON only; canonical approval validation via public AI CLI. | **No** registration/revocation call to Jobs SQLite Store. |
| `app/api.py` | `POST /tasks/{task_id}/approve` → `tasks.approve`; `POST /tasks/{task_id}/decision` → `tasks.update`; `POST /tasks/{task_id}/start` → `tasks.begin_start` + runner spawn; workspace approve route → `workspaces.approve`; `workspace start/dispatch` checks `approval.approved` before dispatch. | HTTP layer persists via `tasks.approve`/`tasks.update` (Task JSON); start gates on JSON approval and spawns `scripts/run_task.py` (which calls Jobs CLI execute-s1). | **No.** |
| `app/g4.py` (reference in [APPROVAL_AUTHORITY_MODEL.md](../APPROVAL_AUTHORITY_MODEL.md)) | Initial `approval: {approved: false}` task records. | Task creation default; no approval authority. | No. |
| `scripts/ws2d_acceptance.py` (evidence/script only) | Approval flow/tamper probes via API/JSON. | Acceptance evidence script, not production authority. | No. |

### 3.2 Interaction risk under the new SQLite authority

- **JSON cannot alter already-registered SQLite status.** Editing/deleting Task JSON does not update `approvals.status`, `revoked_approvals` history, `approval_epochs`, or audit. A guard with the real persisted provider may reject a later JSON validation, but a registered APPROVED SQLite row remains active until formal `revoke_approval()`/`Store.revoke()`; a raw JSON change in the pre-intent window is not a formal revocation (the old Apply=1 reproduction is archived non-collected in `tests/jobs/historical_service_guard_auth04_file_replacement.py`).
- **GUI revocation is not a formal SQLite revocation.** `app/tasks.py` has no revoke API; `app/workspaces.py::_revoke_approval` writes JSON `revoked:true`/`approved:false` only. With an existing SQLite active approval row, that JSON write does not increment epoch or mark `REVOKED`/history; at the durable-intent SQLite authority the old row remains active unless formal revoke occurs (provider JSON revalidation may independently deny a new execution attempt, but it is not the atomic guarantee).
- **New-record replacement interaction risk.** Under current Option B bootstrap and `register_approval`, a *new* Task JSON approval record (new record digest, e.g. GUI `approve` with new `approved_at`/`approver`/`reviewer_label` values or a re-approval) can be registered as a new APPROVED revision on a later execute even when an older record was revoked/superseded (old exact record cannot resurrect; new record is a new authorization). Conversely, JSON re-approval alone does not change SQLite until a guard/provider registration occurs. If M1 requires GUI approve/revoke to be authoritative at write time, GUI/API must call Jobs registration/revocation APIs synchronously and handle errors/stale state.
- **Bootstrap risk.** With Option B, a GUI-created `approved:true` Task JSON for a job with no SQLite `approvals` row is implicitly imported at first execution (no separate registration audit/actor identity); a new JSON approval after a JSON-only revoke is a fresh record. Strict Option A removes implicit import and requires explicit auditable registration/migration.
- **Stale/integrity invalidation risk.** `workspaces.invalidate_for_integrity` and `_revoke_approval` only clear Task JSON; they do not revoke SQLite approval. A subsequent execution attempt with the real provider would fail JSON validation if JSON remains unapproved, but an already-registered SQLite active row/epoch is not changed; if JSON is later re-approved with a new record, Option B can register the new record. Separately, `app/api.py::start_task` gates on JSON approval and spawns the runner; final execution authority is the Jobs guard/SQLite, so a stale JSON-approved Task with revoked SQLite approval is denied by the guard (verified by `auth04::test_auth04_formal_sqlite_revoke_blocks_intent_with_task_json_approved`).

### 3.3 Recommendation (separate module:gui change; no app change in #414)

1. Add trusted Jobs registration/revocation API calls (or a Jobs-owned service endpoint) invoked by GUI/API `approve`, `_revoke_approval`/`invalidate_for_integrity` and any operator flow; ensure formal revocation is atomic/audited in SQLite and error propagation to GUI/API on failure/stale state.
2. Decide bootstrap Option A/B; if Option A, GUI/API approve must register before start and GUI revocation must formally revoke; add explicit migration tooling/audit.
3. Extend `approval_registered` audit payload with source/actor/authorization/evidence and registration channel; keep `approval_revoked` actor/reason/evidence/`target_source`.
4. Add GUI/API integration tests covering: GUI approve then start (registration succeeds), GUI revoke then start (formal revocation blocks Apply=0), JSON-only edit/delete does not alter SQLite status, revocation/approval failure surface errors, integrity invalidation formally revokes, and migration of legacy Task JSON approvals.
5. Scope: all app changes require a separate authorized `module:gui` PR; #414 intentionally leaves `app/tasks.py`, `app/workspaces.py`, `app/api.py` unchanged.

## 4. Non-claims

These are M1 decision materials, not decisions or approval. No P0-09 closure, no exactly-once, no production Trust Root/signing/key custody, no production approval/issuer authentication, no Release/Verified claim, and no M1 acceptance of A414-01/AUTH-04 or FIX-01..06 is asserted. A414-02/03/04, R-3/R-4, R-8/R-12/R-13/R-14 dispositions remain current non-production acceptances per review `6492448066`; see [RESIDUAL_RISK_MATRIX.md](RESIDUAL_RISK_MATRIX.md) and [SERVICE_GUARD_RESIDUAL_MATRIX_2026-12-24.md](../SERVICE_GUARD_RESIDUAL_MATRIX_2026-12-24.md).
