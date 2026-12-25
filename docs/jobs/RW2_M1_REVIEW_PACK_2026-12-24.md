# R-W2 M1 Review Pack — 2026-12-24 (Wave 2A, #455) + Wave 2B T1/T2 addendum

## Wave 2B addendum (2026-12-25): T1/T2 formal tasks and T1 contract design

**T1 (Bootstrap Option A strict + explicit registration/migration) and T2 (GUI writer integration via Jobs public API) are formal required/mandatory work per M1 review 6497344569.** T1 contract design is a separate docs-only module:jobs PR (T1_APPROVAL_REGISTRATION_MIGRATION_CONTRACT.md; [PR #468](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/468)); **no T1/T2 production code is implemented now**; T1 implementation starts only after M1 confirms the contract; T2 is blocked on T1 public API and remains a separate module:gui PR. T3/T5 remain conditional. R-W2-03 remains an audit-proposed candidate label, pending M1 naming; its GUI/bootstrap scope is the M1-required residual. Current main dd6bc071; #416 execute-s1 docs refresh in progress; #420 remains open/superseded awaiting M1 disposition. Verified main dd6bc071 locations: ServiceGuard.execute 648, implicit store.register_approval call 704, _deny_if_approval_revoked 591, operator resolver 455; SQLiteClaimStore.register_approval 988, revoke 1255, active_approval 1182; CLI main 285, _manual_reconcile 177, _revoke_approval 224; s1_service._execute_s1_core 1020/execute_s1_job 1053; app/tasks.py approve 310/begin_start 333; app/workspaces.py _revoke_approval 743/invalidate_for_integrity 800/approve 3043; app/api.py approve_task 603/start_task 671. No P0-09 closure/Trust Root/Release/exactly-once claim; T1/T2 implementation pending M1 contract review.

Status: **Pre-merge snapshot (historical; current truth in Post-merge addendum below).** M1 review/decision request only; not approval, acceptance, or P0-09 closure.** This pack is the Wave 2A R-W2 audit on #455, rebased onto live main `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7`. Old #455 head `a168c6f697062de0f8ca6e2126b96e9928996695` is preserved by local backup branch `backup/rw2-pre-rebase-a168c6f6`; pre-rebase commit history remains in git history/reflog, current branch commits are rebased copies. No push/PR body/comment updates by the audit author (Lead handles PR body/comments).

## Wave 2A follow-up addendum (2026-12-24): main advanced to dd6bc071 (#461 merged after #414)

**Current truth: live main is now dd6bc071ea53e41655a2b101689dbd044362df0a at 2026-12-24T14:24:20Z.** #461 (head d409f76c792dbb0a63b56799d1c155840cfde35d) was rebased onto 1cc21396 and merged after #414 as dd6bc071; it adds the Jobs auto-contract successor (pipeline/jobs/auto_contract.py, admission/CLI changes, docs/jobs/JOBS_SUCCESSOR_PARITY_MATRIX.md, tests) without changing the #414 Service Guard/AUTH-04 facts. Prior statements that "#461 must rebase" are historical (retained above); #461 is now rebased/merged. Main still contains the #414 guard; R-W2-01/R-W2-02 remain merged/implemented on main; #414 approval (review 6497344569, D-03-EX-04 under #459, AUTH-04 accepted), R-W2-03 label candidate / scope M1-required residual, Bootstrap Option B temporary non-production only / Option A required before P0-09 acceptance/production, module:gui mandatory before P0-09 acceptance/closure, T1 required/T2 mandatory/T3,T5 conditional, and T4 post-merge revalidation refreshed for dd6bc071 are unchanged. #414 and #461 merges do not close P0-09. Program context: open PRs 72, P0 36, open issues 27. #455 is rebased onto dd6bc071; prior heads 37fbe7a (CI run 51604018729), f9116c3 (CI run 51601152266 green), and a168c6f6 are preserved in backup branches. New head CI must run; no exactly-once/P0-09/Trust Root/Release claim.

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

**Current status: #414 APPROVED (review 6497344569, D-03-EX-04 under #459) and MERGED as main 1cc213962aca476d564005610f1220860f630579 at 2026-12-24T14:17:47Z; AUTH-04 accepted; R-W2-01/R-W2-02 merged/implemented on main; R-W2-03 label remains audit-proposed candidate but its scope is now M1-required residual; T1 bootstrap Option A explicit registration/migration required before P0-09 acceptance/production; T2 module:gui PR mandatory before P0-09 acceptance/closure; T3/T5 conditional; T4 post-merge revalidation executed for main 1cc21396; #414 merge does NOT close P0-09; #461 must rebase; #354 accepted/closed 2026-12-24T14:15:13Z comment 8035812683, open issues 27; #455 prior heads f9116c3 (CI 51601152266 green) and a168c6f6 preserved in backup branches; new #455 head CI must run after push.** The pre-merge review-pack sections below are retained as historical snapshot; the pending decision requests below are superseded by the M1 decisions recorded here and in the post-merge addendum.



## 1. Exact refs and CI

| Item | Value |
|---|---|
| Live main | `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` (`3e85fa1c`) — does NOT contain #414 |
| #414 head | `3ff821bf947681d38a293ec75204ca68c63523ef` (`3ff821bf`), base `3e85fa1c`; CI run `51591004747` success (test job `159456065258`, modules job `159456065924`); `tests/jobs` 252 passed; AUTH-04 25; audit 109; `docs/jobs/AUTH04_FINAL_REVIEW/` (on #414 branch) |
| #455 branch | `design/jobs-rw2-durable-claim-boundary` rebased onto `3e85fa1c`; pre-rebase head `a168c6f6` preserved via backup branch; this Wave 2A audit + reference alignment + traceability tests |
| D1–D7 decision | #455 comment `7999667354` (minimum Jobs Service Guard); snapshot decision reference #448 comment `7999704790`; not production Trust Root/Release/P0-09 acceptance |
| #420 | Historical decision input; superseded by #455 decision + M1 decision; not current authority |
| #455 role | Reference/decision pack + non-production `pipeline/jobs/rw2_claim_model.py`; not production wiring |

## 2. Deliverables in this review pack

| Document | Purpose |
|---|---|
| [RW2_REQUIREMENTS_TRACEABILITY.md](RW2_REQUIREMENTS_TRACEABILITY.md) | R-W2-01 / R-W2-02 / **R-W2-03 candidate** traceability to #414 `3ff821bf` exact files/functions/tests, main vs branch status, reference mapping, 10 user questions, reference→production state/field evidence differences, real findings. |
| [RW2_RACE_TIMELINE_MATRIX.md](RW2_RACE_TIMELINE_MATRIX.md) | 14 race/crash timelines (T-01..T-14) with initial state/order, LP, reference behavior, #414 production test names, allowed/forbidden results; no exactly-once. |
| [RW2_IMPLEMENTATION_TASK_BOOK.md](RW2_IMPLEMENTATION_TASK_BOOK.md) | T0 executed audit; conditional T1 (bootstrap Option A/explicit registration), T2 (module:gui writer integration), T3 (module:repair engine permit), T4 (post-merge revalidation), T5 (only if M1 asks protected execution token) with exact files/functions/tests/commit messages/acceptance/rollback/M1 gates; none of T1–T5 implemented now. |
| [RW2_AUTH04_ADVERSARIAL_AUDIT.md](RW2_AUTH04_ADVERSARIAL_AUDIT.md) | Independent read-only audit of #414 head `3ff821bf` (A1-01..12, 10 questions, entry graph, crash matrix, bootstrap/GUI six-operation matrix, findings). **No confirmed production defect requiring #414 change.** |
| [RW2_DECISION_STATUS_2026-12-24.md](RW2_DECISION_STATUS_2026-12-24.md) | Dated addendum: new #414 head/base/CI/tests, branch/main state, R-W2-01/02/03 candidate, reference alignment, #420 history. |
| [RW2_M1_D1_D7_DECISION_PACK.md](RW2_M1_D1_D7_DECISION_PACK.md) | Dated addendum appended; historical decision text preserved. |
| [RW2_DURABLE_CLAIM_APPLY_BOUNDARY.md](RW2_DURABLE_CLAIM_APPLY_BOUNDARY.md) | Dated addendum: D1–D7 decided/reference aligned, production mapping, manual_reconcile evidence_digest. |
| [RW2_EXECUTION_ENTRY_INVENTORY.md](RW2_EXECUTION_ENTRY_INVENTORY.md) | Refreshed current-main vs #414-branch entry table; corrects stale "execute_s1_job unguarded"/R-W2-01/02 claims for #414 branch while marking main unguarded. |
| [RW2_BYPASS_TEST_PLAN.md](RW2_BYPASS_TEST_PLAN.md) | Dated addendum: traceability to production/reference tests and remaining gaps. |
| [RW2_STATE_INVARIANTS.md](RW2_STATE_INVARIANTS.md) | Dated addendum: production mapping/test refs + manual reconcile evidence. |
| [docs/jobs/README.md](README.md) | Updated R-W2 status banner/entry links; pre-decision history retained. |

## 3. Requirement status summary

| Requirement | #414 branch `3ff821bf` | Live main `3e85fa1c` | M1 action |
|---|---|---|---|
| **R-W2-01** duplicate Apply / durable claim | Implemented (SQLite claims/intent/fencing/quarantine; G01/G02/G03/G04/AUTH-04-A/B/G + crash matrix); pending M1 review. | Open/unimplemented (no guard/store on main). | Review/accept #414 branch; merge (#414) then T4 revalidation. |
| **R-W2-02** direct service bypass | Implemented on public `execute_s1_job` via `execute_guarded_s1_job`; CLI routes `execute_s1_job`; `_execute_s1_core` private/test-only; E03/private core accepted internal residual A414-04; entry graph 12 tests; pending M1. | Open/unimplemented (`execute_s1_job` line 755 unguarded; CLI line 144 direct). | Review/accept #414 branch; merge; T3 only if M1 requires product engine permit. |
| **R-W2-03** (candidate only) GUI/API writers + bootstrap authority consistency | Audit-proposed candidate, **pending M1 naming/definition**; not part of D1–D7 minimum. App writers direct Task JSON only; Option B bootstrap current default; no #414 production defect confirmed. | Same app gap (no app changes in #414). | Decide whether to name/define R-W2-03; decide bootstrap Option A vs B (T1) and module:gui integration (T2). |
| **D1–D7 / AUTH-04** | D1–D7 decided; AUTH-04 implementation pending M1 re-review at new Head; A1-01..A1-12 pass pending M1; FIX-01..06 re-verified pending acceptance. | Not present on main. | Re-review #414 head `3ff821bf`, AUTH-04 final package, residual matrix; approve/reject/merge; note A414-01 is PENDING M1 RE-REVIEW. |
| Reference model / #455 | Non-production only; `manual_reconcile` now requires 64-hex `evidence_digest`; conservative D1–D7 defaults pinned; traceability tests added. | Not production wiring. | Accept reference alignment as decision support; no production effect. |

## 4. Test/validation summary

- #414 head `3ff821bf`: exact-head CI `51591004747` test+modules success; reported `tests/jobs` 252 passed (AUTH-04 25, audit 109, no strict xfail); read-only audit of commit objects/docs only (no #414 modification).
- #455 branch (this audit): `tests/jobs/test_rw2_*.py` (reference model/storage/multiprocess/restart/schedule + new traceability test) + full `tests/jobs`; ruff; `check_modules --base origin/main --labels module:jobs`; `check_import_boundaries --base origin/main`; `git diff --check`; relative links check. Exact final results are reported with the commit/push summary.
- No production #414 defect confirmed; open items are pending M1 bootstrap/GUI/new-record/audit decisions and non-blocking coverage note (applying-write failure test).

## 5. M1 decisions requested

1. **Re-review and decide #414 head `3ff821bf`** (base `3e85fa1c`): AUTH-04/A414-01 status, A1-01..12, FIX-01..06, residual dispositions; #414 remains not approved/not merged.
2. **Confirm bootstrap policy:** current Option B one-time legacy Task bootstrap default vs recommended Option A strict default (no SQLite APPROVED row → execute refuses; explicit auditable register/migrate CLI/API). If Option A: approve T1 registration/migration/audit contract and actor/source/evidence audit fields.
3. **Name/define R-W2-03 candidate** (GUI/API Task JSON approval writers + bootstrap authority consistency) and decide whether write-time Jobs registration/revocation is required. If yes: authorize separate module:gui PR (T2); no app changes in #414/#455.
4. **Confirm post-intent policy** (durable intent linearization; revoke after intent audited, does not cancel first authorized dispatch, no second dispatch; uncertain outcome quarantine + authorized manual reconcile; no exactly-once/auto rollback) and the new-record replacement policy (fresh Task record after revoke vs old exact-record no-resurrection).
5. **T3 (module:repair engine permit)**: confirm whether E03/private-core internal residual A414-04 remains acceptable for current non-production P0 scope or requires separate module:repair permit work.
6. **T4**: after any #414 merge, revalidate traceability/inventory on merged main exact head/base/CI.
7. **T5**: only if M1 explicitly requires a protected execution token/service credential; not requested by D1–D7.

## 6. Non-claims

No P0-09 closure, no R-W2 closure/acceptance, no exactly-once, no production Trust Root/signing/key custody, no production approval/issuer authentication, no Release/Verified claim, no M1 acceptance of #414/FIX-01..06, no merge authorization. #414 review remains pending; #420 remains historical input. D1–D7 decisions limited to minimum Jobs Service Guard.
