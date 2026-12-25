# R-W2 decision and implementation status (2026-12-24; Wave 2B addendum 2026-12-25)

## Current status (2026-12-25; current truth — supersedes all earlier current-status banners and tables below)

**This dated 2026-12-25 update is the current status for #455.** All earlier banners, "current" tables, and pre-merge/post-merge snapshots below are retained as **historical snapshots** and are superseded by this section. Where earlier tables describe #414 as pending/absent on main, #461 as unmerged, #468/T1 design as pending or undecided, #469–#471/#473/#476 or #442–#444 as open, #420 as awaiting disposition, Replay as active, or G0 as pending, they are historical records only and not current status.

- **Current main:** `febc6936746b6b856f29bef5a063d802f11c35a1` (`febc6936`, 2026-12-25); #455 is rebased onto this main. Current project-state context: `docs/plan/45-current-project-state-2026-12-25.md` (merged via #475).
- **#414 Service Guard:** formally APPROVED at exact Head `3ff821bf947681d38a293ec75204ca68c63523ef` (M1 review `6497344569`, D-03-EX-04 under #459) and **MERGED** as `1cc213962aca476d564005610f1220860f630579` at 2026-12-24T14:17:47Z. **A414-01 is accepted within the current non-production boundary — NOT pending re-review.** A414-02, A414-03 and A414-04 remain accepted only as **non-production residuals**. **P0-09 is NOT closed** (bootstrap Option A strict cutover, T2 module:gui writer integration and production Trust Root/IAM remain open).
- **#461:** merged `dd6bc071ea53e41655a2b101689dbd044362df0a` at 2026-12-24T14:24:20Z. **R-W2-01/R-W2-02 are merged/implemented on main.** The guard is on main (CLI `execute-s1` delegates guarded `execute_s1_job`; `_execute_s1_core` is private/test-only); E03/private-core remains A414-04 non-production residual.
- **#468 T1 design and implementation:** T1 design decisions were made; the T1 contract is **merged** as `39f4da49410037e2a7f4c660fff8ea7ba74bcb0b` at 2026-12-25T09:48:07Z. **T1 implementation is pending / not implemented; no T1 or T2 production code is implemented on main.** T1 Option A strict plus explicit audited registration/migration remains REQUIRED before P0-09 acceptance/production; T2 remains a MANDATORY separate module:gui writer PR before P0-09 acceptance/closure. R-W2-03 remains an audit-proposed candidate; T2/R-W2-03 scope remains open. T3/T5 remain conditional.
- **Docs/evidence PRs:** #469 (`95d63e94`), #470 (`b216fa54`), #471 (`21f26eef`), #473 (`a11891b9`), #476 (`1124caac`) merged; originals **#442/#443/#444 are closed** (successors merged). #416 (`14c5f892`) and #417 (`48742d71`) are also merged.
- **#420:** **closed, superseded** by the D1–D7 decision and #455 reference pack; it is not open and not current authority.
- **G0 (#466):** **NOT ADOPTED / NOT EFFECTIVE**; no governance or authorization change results from G0.
- **Replay:** #429/#430 and #431–#437 remain **DEFERRED / NOT ACTIVATED** per M1 (no replay activation claim; #437 is closed/not merged; #429–#436 remain open with `status:deferred`). No Replay activation is claimed.
- **Reference/decision-pack scope retained:** #455 remains a reference/decision pack; the R-W2 D1–D7 reference decisions and the `pipeline/jobs/rw2_claim_model.py` reference model scope are unchanged (**NON-PRODUCTION / not production wiring**; `REFERENCE_MODEL_ONLY = True`). R-W2-03/T2 and the Option A strict cutover remain open. **No P0-09 closure, Gate pass, Release, production Trust Root/key, production Verified/SUPPORTED, or exactly-once claim.**

## Wave 2B addendum (2026-12-25): T1/T2 formal tasks and T1 contract design

**T1 (Bootstrap Option A strict + explicit registration/migration) and T2 (GUI writer integration via Jobs public API) are formal required/mandatory work per M1 review 6497344569.** T1 contract design is a separate docs-only module:jobs PR (T1_APPROVAL_REGISTRATION_MIGRATION_CONTRACT.md; [PR #468](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/468)); **no T1/T2 production code is implemented now**; T1 implementation starts only after M1 confirms the contract; T2 is blocked on T1 public API and remains a separate module:gui PR. T3/T5 remain conditional. R-W2-03 remains an audit-proposed candidate label, pending M1 naming; its GUI/bootstrap scope is the M1-required residual. Current main dd6bc071; #416 execute-s1 docs refresh in progress; #420 remains open/superseded awaiting M1 disposition. Verified main dd6bc071 locations: ServiceGuard.execute 648, implicit store.register_approval call 704, _deny_if_approval_revoked 591, operator resolver 455; SQLiteClaimStore.register_approval 988, revoke 1255, active_approval 1182; CLI main 285, _manual_reconcile 177, _revoke_approval 224; s1_service._execute_s1_core 1020/execute_s1_job 1053; app/tasks.py approve 310/begin_start 333; app/workspaces.py _revoke_approval 743/invalidate_for_integrity 800/approve 3043; app/api.py approve_task 603/start_task 671. No P0-09 closure/Trust Root/Release/exactly-once claim; T1/T2 implementation pending M1 contract review.

Status: **D1–D7 DECIDED (minimum Jobs Service Guard); implementation submitted, pending review.** This dated addendum records the post-decision state. It does not rewrite the historical decision/reference documents, which retain their pre-decision wording (`WAIT_M1_DECISION`) as history.

## M1 decision

- **D1–D7: DECIDED** — reference **#455 comment 7999667354** (2026-12-24). The decision covers the **minimum Jobs Service Guard** only.
- Snapshot decision reference: **#448 comment 7999704790**; the #448 snapshot path is implemented and pending review.
- The decision is **not** a production Trust Root, production key, Release approval, exactly-once guarantee, or P0-09 acceptance.

## Current implementation status

- **#414 Service Guard implementation**: Head `5db5ab71016564a56c2bea99f5ec5724c959d808`, base main `4263e242be7c7a8a7ded3658debcb56c81701d6f`; exact-head CI run **51387405213** success; **0 formal reviews**; **M1 review pending**.
- The submitted D1–D7 implementation does **not** equal acceptance. No merge, approval, or P0-09 closure is implied.
- **#448 snapshot** is implemented and pending review (decision reference #448 comment 7999704790); it is not accepted or merged.
- The R-W2 reference model and tests in this repository remain non-production; this docs-only status sync changes no runtime behavior.

## Authority and supersession

- **#455 remains the reference/decision pack.**
- **#420 is historical decision input**, marked superseded by the #455 decision (+ M1 decision); it is not current authority.
- **No claim of R1/#395 D4 completion** is made.

## Related documents

- `docs/jobs/RW2_M1_D1_D7_DECISION_PACK.md` — decision pack with the 2026-12-24 post-decision addendum (pre-decision text preserved).
- `docs/jobs/README.md` — R-W2 entry section with the 2026-12-24 status banner.


## Wave 2A addendum (2026-12-24, later snapshot)

Status: **D1–D7 DECIDED; #414 new Head pending M1 re-review; #455 rebased audit/reference alignment.** The earlier status text above is the pre-Wave-2A snapshot and is retained as history; this addendum updates the current facts.

- **#414 current Head:** `3ff821bf947681d38a293ec75204ca68c63523ef` (`3ff821bf`), base live main `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` (`3e85fa1c`); exact-head CI run **51591004747** test+modules success; `tests/jobs` **252 passed** (AUTH-04 **25**, existing audit **109**: adversarial 72, crash matrix 25, entry graph 12; no strict xfail); includes `docs/jobs/AUTH04_FINAL_REVIEW/`. M1 review pending; **not merged**. The earlier `5db5ab71`/`4263e242`/`51387405213` snapshot above is historical and superseded for current Head.
- **#455 branch:** rebased onto main `3e85fa1c`; pre-rebase head `a168c6f697062de0f8ca6e2126b96e9928996695` preserved via local backup branch `backup/rw2-pre-rebase-a168c6f6` and git history/reflog. #455 remains the reference/decision pack (non-production); #420 remains historical decision input, superseded by #455 decision + M1 D1–D7.
- **Main vs branch:** live main `3e85fa1c` does **not** contain #414 (`service_guard.py`/`service_guard_store.py`/`execution_approval.py` absent; `s1_service.execute_s1_job` line 755 unguarded; CLI `_execute_s1` line 144 direct). **R-W2-01/R-W2-02 are open on main and implemented on #414 branch `3ff821bf` pending M1 review/merge.** On the branch, `s1_service.execute_s1_job` delegates `execute_guarded_s1_job`; `_execute_s1_core` is private/test-only; CLI routes `execute_s1_job`; E03/private core is internal residual accepted under M1 A414-04.
- **R-W2-03 (audit-proposed candidate only):** GUI/API Task JSON approval writers + bootstrap authority consistency (`app/tasks.py`, `app/workspaces.py`, `app/api.py` write Task JSON only; no SQLite registration/revocation calls; Option B bootstrap current default pending M1). **Pending M1 naming/definition**; not part of D1–D7 minimum and not an accepted requirement.
- **Reference alignment:** `pipeline/jobs/rw2_claim_model.py` is D1–D7 decided/reference aligned and remains `REFERENCE_MODEL_ONLY = True` non-production. `manual_reconcile(job_id, resolution, actor, evidence_digest)` now requires a non-empty 64-hex SHA256 (`reconcile_evidence_required`/`reconcile_evidence_invalid`) and records actor/resolution/evidence_digest in the terminal outcome; conservative D1–D7 defaults are pinned by tests.
- **New Wave 2A docs:** `RW2_REQUIREMENTS_TRACEABILITY.md`, `RW2_RACE_TIMELINE_MATRIX.md`, `RW2_IMPLEMENTATION_TASK_BOOK.md`, `RW2_AUTH04_ADVERSARIAL_AUDIT.md`, `RW2_M1_REVIEW_PACK_2026-12-24.md`. **No confirmed production defect requiring #414 change was found**; AUTH-04/A414-01 remains pending new-Head M1 review. No P0-09/Trust Root/Release/exactly-once claim.


## Wave 2A post-merge addendum (2026-12-24, later snapshot)

**Current truth supersedes pre-merge status; prior banners above retained as history.** #414 APPROVED exact Head 3ff821bf (review 6497344569, D-03-EX-04 under #459) and MERGED as main 1cc21396 at 2026-12-24T14:17:47Z; AUTH-04 accepted; #414 merge does not close P0-09 (#461 must rebase). Main now contains guard (execute_s1_job 1053 delegates execute_guarded_s1_job 1071-1073; CLI 172 routes execute_s1_job; _execute_s1_core 1020 private/test-only). R-W2-01/R-W2-02 merged/implemented on main (pre-merge open-on-main text above describes main 3e85fa1c history only). M1 decisions: Bootstrap Option B accepted only as temporary current non-production compatibility mode; before P0-09 acceptance/production remove implicit bootstrap (Option A strict) and require explicit audited registration/migration (source=legacy_bootstrap, record/binding/revision, follow-up actor/evidence; no new JSON approval authoritative after cutover). Post-intent policy confirmed exactly AUTH-04-B. Separate module:gui PR is MANDATORY before P0-09 acceptance/closure; app writers must call Jobs registration/revocation APIs, surface errors, cover approve->start, revoke->block, JSON-only not authoritative, integrity invalidation, migration; until then GUI JSON writes are not formal SQLite approvals/revocations and residual stays matrix. R-W2-03 label remains audit-proposed candidate (M1 did not use ID); scope is now M1-required residual. T1 required before P0-09 acceptance/production; T2 mandatory before P0-09 acceptance/closure; T3/T5 conditional; T4 post-merge revalidation executed for main 1cc21396. #455 rebased onto 1cc21396; prior heads f9116c3 (CI 51601152266 green) and a168c6f6 preserved; new head CI must run. #354 accepted/closed 2026-12-24T14:15:13Z (comment 8035812683); open issues 27. No P0-09/exactly-once/Trust Root/Release claim.

## Wave 2A follow-up addendum (2026-12-24): main advanced to dd6bc071 (#461 merged after #414)

**Current truth: live main is now dd6bc071ea53e41655a2b101689dbd044362df0a at 2026-12-24T14:24:20Z.** #461 (head d409f76c792dbb0a63b56799d1c155840cfde35d) was rebased onto 1cc21396 and merged after #414 as dd6bc071; it adds the Jobs auto-contract successor (pipeline/jobs/auto_contract.py, admission/CLI changes, docs/jobs/JOBS_SUCCESSOR_PARITY_MATRIX.md, tests) without changing the #414 Service Guard/AUTH-04 facts. Prior statements that "#461 must rebase" are historical (retained above); #461 is now rebased/merged. Main still contains the #414 guard; R-W2-01/R-W2-02 remain merged/implemented on main; #414 approval (review 6497344569, D-03-EX-04 under #459, AUTH-04 accepted), R-W2-03 label candidate / scope M1-required residual, Bootstrap Option B temporary non-production only / Option A required before P0-09 acceptance/production, module:gui mandatory before P0-09 acceptance/closure, T1 required/T2 mandatory/T3,T5 conditional, and T4 post-merge revalidation refreshed for dd6bc071 are unchanged. #414 and #461 merges do not close P0-09. Program context: open PRs 72, P0 36, open issues 27. #455 is rebased onto dd6bc071; prior heads 37fbe7a (CI run 51604018729), f9116c3 (CI run 51601152266 green), and a168c6f6 are preserved in backup branches. New head CI must run; no exactly-once/P0-09/Trust Root/Release claim.
