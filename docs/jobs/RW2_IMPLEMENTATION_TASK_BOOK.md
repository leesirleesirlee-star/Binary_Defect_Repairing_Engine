# R-W2 Implementation Task Book (Wave 2A; conditional follow-ups)

Status: **Pre-merge snapshot (historical; current truth in Post-merge addendum below).** DECISION INPUT / NOT IMPLEMENTED NOW.** Only T0 (this audit + reference alignment) is executed in this #455 branch. T1–T5 are conditional, require explicit M1 decisions/authorizations, and must not be treated as approved work. Own write scope for T0: `docs/jobs/*`, `tests/jobs/*`, `pipeline/jobs/rw2_claim_model.py`; no production service_guard/store/s1_service/app edits.

## Post-merge addendum (2026-12-24): #414 APPROVED and MERGED; current truth

**Current truth supersedes pre-merge statements above; the pre-merge audit is retained below as history.**

- **#414 APPROVED** by M1 at exact Head 3ff821bf947681d38a293ec75204ca68c63523ef (review 6497344569, D-03-EX-04 recorded under #459) and **MERGED as live main 1cc213962aca476d564005610f1220860f630579** at 2026-12-24T14:17:47Z (pre-merge base 3e85fa1c). PR #414 closed/merged; AUTH-04 accepted at that exact Head.
- **Main 1cc21396 now contains #414 guard:** pipeline/jobs/service_guard.py, service_guard_store.py, execution_approval.py; s1_service.execute_s1_job (1053) delegates execute_guarded_s1_job (1071-1073); CLI _execute_s1 (172) routes execute_s1_job; _execute_s1_core (1020) is private/test-only; entry graph 12 tests valid on main. **R-W2-01/R-W2-02 are merged/implemented on main** (no longer open on main/pending M1); pre-merge main-unguarded/open statements above describe main 3e85fa1c before merge only and are retained as historical audit context.
- **M1 decisions (review 6497344569):**
  1. **Bootstrap:** Option B is accepted **only as a temporary current non-production compatibility mode**, not the final production model. One-time import of canonical approved Task JSON only when no SQLite approvals row exists; strict validation/digest/job/purpose/expiry/approved:false rejection; once any row exists no re-bootstrap/resurrection. Audit must identify source=legacy_bootstrap, record/binding/revision and follow-up actor/evidence. **Before P0-09 acceptance and production**, remove implicit bootstrap (**Option A strict**) and require **explicit audited registration or migration**; no new JSON approval may become authoritative after cutover.
  2. **Post-intent policy:** confirmed exactly as AUTH-04-B: durable intent commit is the authorization linearization point; formal revoke before intent gives Apply=0/no intent; revoke after durable intent audited and does not retroactively cancel the first authorized dispatch; at-most-once dispatch, no auto retry, uncertain outcome -> OUTCOME_UNKNOWN -> QUARANTINED, operator manual_reconcile only; no exactly-once/auto-rollback claim.
  3. **GUI writer:** #414 remains module:jobs only; a separate **module:gui PR is MANDATORY before P0-09 acceptance/closure**. app/tasks.py, app/workspaces.py, app/api.py approval/revocation/integrity-invalidation writers must call Jobs registration/revocation APIs (or trusted Jobs service), surface errors, and cover approve->start, revoke->block, JSON-only edit not authoritative, integrity invalidation, and migration. Until then GUI JSON writes are not formal SQLite approvals/revocations; operators must use Jobs revoke-approval; residual stays in matrix; production Release/Verified remains blocked.
  4. **AUTH-04 acceptance:** SQLite approvals authority/schema v2 migration/atomic intent approval checks/revoke-vs-intent ordering/AUTH-04 25 tests/review package accepted at exact Head; old raw-JSON Apply=1 reproduction is historical evidence, not accepted behavior. A414-02/03/04 and R-3/R-4/R-8/R-12/R-13/R-14 remain limited current non-production; FIX-01..06 re-verified. **D-03-EX-04 recorded under #459** (M4 second-review absence; M1 independent technical review + sole non-author Code Owner APPROVED; not 100% dual coverage). **#414 merge does NOT close P0-09**: bootstrap residual + GUI writer PR + production Trust Root/IAM remain open; **#461 must rebase**.
- **R-W2-03:** the ID/label remains **audit-proposed candidate** (M1 review did not use the ID); its scope - GUI/API Task JSON writers + bootstrap authority consistency - is now an **M1-required residual**: separate module:gui PR mandatory before P0-09 acceptance/closure, and Option A explicit registration/migration required before P0-09 acceptance/production. T1 and T2 are no longer merely optional-on-request; T3/T5 remain conditional.
- **#455 branch:** rebased onto main 1cc21396; prior heads f9116c3 (CI run 51601152266 green) and a168c6f6 preserved via local backup branches; Wave 2A audit pre-merge snapshot retained. **#354** was ACCEPTED and closed by M1 at 2026-12-24T14:15:13Z (comment 8035812683); open issues 27. New head CI must run after push; no P0-09 closure/exactly-once/Trust Root/Release claim.

**Gate update (post-merge, supersedes conditional wording above):** **T1 is REQUIRED before P0-09 acceptance/production** (Option B temporary non-production only; Option A strict + explicit audited registration/migration; audit source=legacy_bootstrap + record/binding/revision + follow-up actor/evidence; no new JSON approval authoritative after cutover). **T2 is MANDATORY before P0-09 acceptance/closure** (separate module:gui PR; existing #414 branch does not include app changes). **T3/T5 remain conditional** on M1 product-exposure/protected-token requests. **T4 post-merge revalidation is executed in this #455 update** for merged main 1cc21396 (#414 approved review 6497344569, D-03-EX-04 under #459); #461 must rebase. T0 remains executed pre-merge audit + reference alignment, with this post-merge addendum. The pre-merge task text and gates below are retained as history; post-merge status per task: T1 REQUIRED before P0-09 acceptance/production, T2 MANDATORY before P0-09 acceptance/closure, T3/T5 conditional, T4 executed for main 1cc21396 (re-run after future main changes).



Common assumptions: D1–D7 are decided for the minimum Jobs Service Guard (#455 comment 7999667354); #414 head `3ff821bf` (base `3e85fa1c`, CI `51591004747`) is pending M1 review/merge; main `3e85fa1c` has no #414 guard. **No task below claims exactly-once, production Trust Root, Release, or P0-09 closure.** Tasks that touch outside `module:jobs` require separate authorization and must stop at scope boundary.

## T0 — Wave 2A R-W2 audit and reference alignment (this branch)

- **Trigger/status:** Executed pre-merge on #455 branch (main `3e85fa1c`); old head `a168c6f6` preserved via backup branch. **Post-merge status (2026-12-24):** #414 APPROVED review `6497344569` and merged as main `1cc21396`; this update rebases #455 onto `1cc21396`, refreshes audit truth and executes T4 revalidation for merged main.
- **Files/functions:**
  - New: `docs/jobs/RW2_REQUIREMENTS_TRACEABILITY.md`, `RW2_RACE_TIMELINE_MATRIX.md`, `RW2_IMPLEMENTATION_TASK_BOOK.md`, `RW2_AUTH04_ADVERSARIAL_AUDIT.md`, `RW2_M1_REVIEW_PACK_2026-12-24.md`.
  - Updated with dated addenda: `RW2_DECISION_STATUS_2026-12-24.md`, `RW2_M1_D1_D7_DECISION_PACK.md`, `RW2_DURABLE_CLAIM_APPLY_BOUNDARY.md`, `RW2_EXECUTION_ENTRY_INVENTORY.md`, `RW2_BYPASS_TEST_PLAN.md`, `RW2_STATE_INVARIANTS.md`, `docs/jobs/README.md`.
  - Reference: `pipeline/jobs/rw2_claim_model.py` `ClaimCoordinator.manual_reconcile` (required `evidence_digest`, outcome records actor/resolution/evidence_digest), module docstring D1–D7 decided/reference; `tests/jobs/test_rw2_claim_model.py` updated call sites + negative evidence tests + conservative defaults pin; new `tests/jobs/test_rw2_traceability.py` doc/static audit.
- **Tests:** `tests/jobs/test_rw2_*.py`, `tests/jobs/test_rw2_traceability.py`, full `tests/jobs`; static authority checks against current worktree (main-based) and docs.
- **Commit:** `docs(jobs): add R-W2 audit matrices, task book and M1 review pack` + `test(jobs): align R-W2 reference evidence and add traceability audit` (or one/two local commits).
- **Acceptance:** docs contain R-W2-01/02/03(candidate), 10 questions, branch/main distinction, #414 head/base, state mapping, 12+ timelines, T0–T5, pending M1 gates; traceability tests pass; full tests/jobs green; ruff/check_modules/import-boundaries/diff-check clean; relative links valid.
- **Rollback:** docs/tests/reference-only commit revert; no production/schema/state impact.
- **Blocked by:** none (does not implement T1–T5).

## T1 — Conditional: Bootstrap Option A strict default + explicit registration/migration API

- **Condition / blocked by:** **Post-merge gate (2026-12-24): REQUIRED before P0-09 acceptance/production** — M1 review `6497344569` accepted Option B **only as temporary current non-production compatibility mode**; remove implicit bootstrap (Option A strict) and require explicit audited registration/migration before P0-09 acceptance/production; bootstrap audit must identify `source=legacy_bootstrap`, record/binding/revision and follow-up actor/evidence; no new JSON approval authoritative after cutover. Implementation/API approval still required before coding; pre-merge condition text retained as history.
- **Files/functions (module:jobs):**
  - `pipeline/jobs/service_guard.py`: `ServiceGuard.execute` (currently 648; provider authorize → `_deny_if_approval_revoked` 591/699 → `register_approval` call 704): remove implicit legacy Task bootstrap path/guard on registration; require pre-existing SQLite APPROVED row (fail closed `authorization_required`/`approval_not_registered` Apply=0, no claim); preserve explicit registration-only path via trusted API.
  - `pipeline/jobs/service_guard_store.py`: `register_approval` (988), `revoke` (1255), `active_approval`/`has_any_approval`/`_require_active_approval`; keep schema v2 or add migration only if audit fields need columns (prefer audit payload extension; if schema change, new version/migration/rollback evidence); reject legacy implicit import; explicit registration validation/revision/no-resurrection unchanged.
  - `pipeline/jobs/__main__.py`: add explicit auditable `register-approval` (and migration/report/dry-run if approved) CLI; keep caller-authority rejection on execute-s1; CLI registration must require trusted operator/owner authorization or migration mode, canonical Task validation, evidence/reason, idempotency; `revoke-approval` stays formal.
  - Audit: extend `approval_registered` payload with `source` (e.g. explicit_registration|legacy_migration), `actor`/`authorization_ref`/`evidence_digest` as M1 approves (current payload lacks actor/source; `approval_revoked` has actor/evidence/`target_source`); no schema change unless approved.
  - Docs: `docs/jobs/APPROVAL_AUTHORITY_MODEL.md` (status/bootstrap section), `AUTH04_FINAL_REVIEW/BOOTSTRAP_POST_INTENT_GUI_WRITER_DECISIONS.md` outcome, `service-guard.md`, residual matrix; update RW2 docs addendum.
  - Tests: `tests/jobs/test_service_guard_auth04_atomic.py` (strict no-row refusal; explicit registration/migration; JSON cannot authorize without row; audit payload/source; rollback), `test_service_guard.py`, `test_service_guard_adversarial.py` (`test_g12_*`/G05/G14 migrated), `test_service_guard_crash_matrix.py`, entry graph; new `tests/jobs/test_service_guard_bootstrap_registration.py` if helpful.
- **Commit message:** `fix(jobs): require explicit auditable approval registration (AUTH-04 bootstrap Option A)`.
- **Acceptance:** no SQLite row → every execution entry refuses Apply=0; explicit register/migrate CLI/API records canonical record/binding and audit actor/source/evidence; legacy unregistered Task JSON cannot silently authorize; restart/retry/migration/rollback tests pass; M1-approved audit contract; full tests/jobs + ruff + module/import checks.
- **Rollback:** single module:jobs revert restores Option B default; audit/registration records remain additive; no app/GUI changes in this task.
- **Blocker:** M1 Option A + registration/migration/audit contract; Owner decision on operator/GUI registration authority. If M1 keeps Option B, do not execute T1; document risk acceptance.

## T2 — Conditional: GUI/API writer integration via Jobs registration/revocation API (separate module:gui PR)

- **Condition / blocked by:** **Post-merge gate (2026-12-24): MANDATORY before P0-09 acceptance/closure** — M1 review `6497344569` requires a separate `module:gui` PR; app writers must call Jobs registration/revocation APIs or trusted Jobs service, surface errors, cover approve->start, revoke->block, JSON-only edit not authoritative, integrity invalidation and migration; until then GUI JSON writes are not formal SQLite approvals/revocations and residual stays matrix. R-W2-03 label remains audit-proposed candidate (M1 did not use the ID); scope is M1-required residual; no app changes in #414/#455; T1 API contract prerequisite. Pre-merge condition text retained as history.
- **Files/functions (module:gui + jobs interface; exact paths pending Lead/Owner authorization):**
  - `app/tasks.py`: `_write` (60), `approve` (310; `task["approval"] = ...` 319), `begin_start` (333), any revoke/update path (note: `app/tasks.py` has no revoke function today; GUI revocation currently goes through `app/workspaces.py::_revoke_approval` / `tasks.update`); call Jobs registration API on approve and formal revocation API on revoke/clear; surface errors/stale state; keep JSON compatibility projection.
  - `app/workspaces.py`: `_revoke_approval` (743), `invalidate_for_integrity` (800), `approve` (3043; `fresh["approval"] = approval` 3180; also 2802), `_reconcile`/task updates; call Jobs formal revoke on stale/integrity invalidation; call Jobs register on approve.
  - `app/api.py`: `approve_task` (603), `start_task` (671), `decide_task`/workspace routes; propagate formal registration/revocation errors; start gate remains fail-closed if Jobs registration/revocation unavailable; no direct store imports in app; use Jobs-owned service/API boundary.
  - Jobs API/CLI surface (from T1): registration/revocation functions/endpoints; reject caller authority on execute; operator authorization for revoke.
  - Tests (module:gui + integration): proposed `tests/app/test_auth04_gui_writer_integration.py` (GUI approve → registration → execute; GUI revoke/invalidate → formal revoke → Apply=0; JSON-only edit/delete does not alter SQLite; registration failure surfaces; stale approval; integrity invalidation; legacy Task migration; entry graph remains single guard entry; no app import of service_guard_store internals if contract prohibits) plus existing `tests/app/*` and `tests/jobs/test_service_guard_entry_graph.py` updates.
- **Commit message:** `feat(gui): register and revoke service approvals through Jobs API` (separate PR; not in #414/#455).
- **Acceptance:** app writers call Jobs registration/revocation APIs; JSON cannot bypass/alter SQLite authority; error handling fail closed; tests cover six GUI operations; full tests + module checks; M1/Owner approve module:gui scope.
- **Rollback:** revert module:gui PR; Job SQLite approvals persist; UI may fall back to JSON-only with documented Option B risk; no schema change beyond T1.
- **Blocker:** M1 R-W2-03 naming/decision + module:gui authorization + T1 API; if M1 does not require write-time registration, keep T2 unstarted and document Option B risk.

## T3 — Conditional: Direct engine primitive / unforgeable permit (module:repair)

- **Condition / blocked by:** M1 decides E03/`pipeline.repair.s1_engine.apply_strategy` exposure requires a permit/unforgeable service credential; separate module:repair authorization. Accepted internal residual A414-04 currently does not require this for current non-production P0 scope.
- **Files/functions:** `pipeline/repair/s1_engine.py` `apply_strategy` and module CLI `main`; `pipeline/jobs/s1_service.py` `_execute_s1_core`/`_execute_prepared`; Jobs guard `ServiceGuard.execute` (pass service-constructed permit/token to engine instead of importable call); define permit format/verification/revocation/audit (operation_id/idempotency_key/binding/claim/token); callers/tests/entry graph; `docs/jobs/RW2_EXECUTION_ENTRY_INVENTORY.md` and `AUTH04_FINAL_REVIEW` residual update.
- **Tests:** proposed `tests/repair/test_s1_engine_permit.py` (direct engine import/CLI denied without permit; public CLI→guard→engine passes; private core unavailable production; permit tamper/expiry/replay/cross-job); `tests/jobs/test_service_guard_entry_graph.py` static/runtime updates; engine unit tests; no production bypass env flags.
- **Commit message:** `feat(repair): require Jobs service permit for S1 engine apply` (separate module:repair PR; not in #414/#455).
- **Acceptance:** only guard-constructed permit can reach `apply_strategy`; direct E03 CLI/primitive rejected fail-closed; entry graph updated; no hidden fallback; M1/Owner approve module:repair design.
- **Rollback:** revert module:repair PR restores internal primitive behavior; Jobs path unchanged; document accepted A414-04 boundary again.
- **Blocker:** M1 A414-04/product-exposure decision + module:repair authorization + permit design/trust root decisions.

## T4 — Conditional: Post-#414 merge main revalidation / inventory update

- **Trigger / blocked by:** **Post-merge status (2026-12-24): EXECUTED for merged main `1cc21396`** — #414 was APPROVED at exact Head `3ff821bf` (review `6497344569`, D-03-EX-04 under #459) and MERGED as main `1cc213962aca476d564005610f1220860f630579` at 2026-12-24T14:17:47Z. This #455 update rebases onto `1cc21396`, refreshes entry inventory/traceability/audit/M1 pack and revalidates tests; re-run after future main changes; #414 merge does not close P0-09; #461 must rebase. Original trigger text retained as history.
- **Files/functions:** `docs/jobs/RW2_REQUIREMENTS_TRACEABILITY.md`, `RW2_RACE_TIMELINE_MATRIX.md`, `RW2_EXECUTION_ENTRY_INVENTORY.md`, `RW2_BYPASS_TEST_PLAN.md`, `RW2_M1_REVIEW_PACK_2026-12-24.md`, `RW2_AUTH04_ADVERSARIAL_AUDIT.md`, `docs/jobs/README.md`; update #414 head/base/CI, merged main SHA, R-W2-01/02 status (implemented on main vs branch), entry inventory columns, test counts, residual status; `tests/jobs/test_rw2_traceability.py` expectations; optional refresh of `pipeline/jobs/rw2_claim_model.py` mapping notes (no production change).
- **Tests:** `test_rw2_traceability.py`, `test_rw2_*.py`, full `tests/jobs`, entry graph, ruff/check_modules/import boundaries; relative links.
- **Commit message:** `docs(jobs): revalidate R-W2 traceability after #414 merge`.
- **Acceptance:** docs reflect merged main truthfully; no stale "main unguarded" claim once merged; any new #414 head/base/CI recorded; no production code change; tests green.
- **Rollback:** docs-only revert; no runtime impact.
- **Blocker:** #414 merge + new exact-head CI/M1 approval; if #414 changes before merge, re-audit exact head.

## T5 — Conditional only if M1 requests protected execution token / service credential

- **Condition / blocked by:** **Post-merge status (2026-12-24): remains CONDITIONAL** — M1 review `6497344569` confirmed #414 module:jobs/AUTH-04 minimum guard and did not request a protected execution token/credential; T5 stays conditional on an explicit future M1 request beyond D1–D7 minimum. **Do not start preemptively.**
- **Files/functions (design-first):** `pipeline/jobs/service_guard.py` `ServiceGuard.execute`/`execute_guarded_s1_job`; `pipeline/jobs/s1_service.py` `execute_s1_job`/`_execute_prepared`; `pipeline/jobs/service_guard_store.py` if token durability required; `pipeline/jobs/__main__.py` interface; engine boundary (T3 coordination); threat model/credential lifecycle/rotation/revocation docs; tests new token/credential suite + entry graph.
- **Tests:** proposed `tests/jobs/test_service_guard_execution_credential.py` (unforgeable token/credential required; tamper/expiry/replay/cross-job/revocation/rotation; direct primitive denied; no env fallback) plus `tests/jobs/test_service_guard_entry_graph.py` static/runtime updates and engine-permit tests from T3.
- **Commit message:** `feat(jobs): add protected execution credential for guarded S1 dispatch` (only after approved design; likely multi-module).
- **Acceptance:** unforgeable token/credential required by executor/engine; direct primitive bypass fails closed; rotation/revocation/expiry/audit defined; no production Trust Root claim unless separately authorized; full security/entry tests.
- **Rollback:** feature flag/revert design must preserve D1–D7 guard; no silent fallback to bypass; coordinate engine/trust-root changes.
- **Blocker:** explicit M1 request + design/Owner/security review + module scope (jobs/repair/trust root) + credential/trust-root decisions; not implemented now.

## Task dependencies summary

```text
T0 (this audit; reference alignment) ──► T4 (after #414 merge; docs revalidation)
T0 ──► T1 (only if M1 chooses Option A / explicit registration) ──► T2 (module:gui writers)
M1 decision A414-04/product exposure ──► T3 (module:repair engine permit)
M1 explicit credential request ──► T5 (protected execution token; design-first)
```

No T1–T5 task is implemented or authorized by this document. See [RW2_M1_REVIEW_PACK_2026-12-24.md](RW2_M1_REVIEW_PACK_2026-12-24.md) for decisions requested.
