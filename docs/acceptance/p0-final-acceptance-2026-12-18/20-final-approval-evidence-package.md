# Final Approval Evidence Package - P0-09-1 Stack + P0-09-3/P0-09-4

**Status: APPROVAL EVIDENCE PACKAGE PREPARED FOR AUTHORIZED APPROVERS. NOT AN APPROVAL, NOT A MERGE, NOT A CLOSURE OF P0-09. M2 does not set APPROVED and does not merge. All heads/CI are point-in-time snapshots; approvers must verify the exact final head and rerun CI/review after every merge.**

- Prepared: 2026-12-18 22:10 Asia/Singapore.
- Source: GitHub REST API /pulls and /commits/<sha>/check-runs at capture; local targeted tests on the exact branch worktrees; prior #381 freeze checklist and 19 matrix.
- Approval requests: NOT_REQUESTED / PENDING_REVIEW by authorized approvers (M1/M3/M4/M5 pools per governance). M2 cannot approve or merge. Any push/merge invalidates prior head CI/approval.

## 1. P0-09-1 approval/TOCTOU stack (#392 -> #384)

Merge order (must be respected): **#393 -> #392 -> #391 -> #390 -> #386 -> #385 -> #384**.

| Order | PR | Module | Current head | Base branch | Role | Local evidence | CI at capture (head) |
|---|---|---|---|---|---|---|---|
| 1 | #392 | module:jobs | 181e5e6b968ca2281d99e20c391d6db21c489949 | p0/p0-09-engine-strategy-bytes (#391) | service pass-through of verified strategy_bytes across prepare_context/_verify_inputs/engine | 45 passed (test_execute_approval.py + test_s1_cli.py + test_s1_service.py + tests/runner/test_run_task.py); end-to-end TOCTOU test replaces CAS with {} after Jobs boundary read and still completes using original bytes; ruff pass; module:jobs check pass | modules success https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50297399454/job/155142513214 ; test in_progress at capture https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50297399454/job/155142513851 |
| 2 | #391 | module:repair | 084fcac656fa48e8cf4b22de5b983a355c095e6f | p0/p0-09-execute-hardening (#390) | engine consumes verified strategy_bytes, no Strategy CAS reread | test_s1_engine.py 13 passed (CAS replaced with invalid JSON still applies passed bytes; wrong length/SHA rejected; invalid JSON/schema fail-closed); ruff pass; module:repair check pass | modules success https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50296661150/job/155140004868 ; test failure expected until #392 merges (stack) https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50296661150/job/155140004377 |
| 3 | #390 | module:jobs | f57477c27cab7366044073828aff79d9d9eeb9f8 | p0/p0-09-execute-approval (#386) | persisted task approval validation + task path hardening + boundary CAS bytes | 38 jobs+runner+cli tests passed; task symlink/size/root hardening; negative tests; ruff pass | modules success https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50295855642/job/155137283925 ; test failure expected until #391/#392 merge into stack |
| 4 | #386 | module:jobs | 522119db3f3a7ac84f70278514d5141f66f11cc9 | p0/p0-09-gui-exec-approval (#385) | execute-s1 approval enforcement via canonical authoring CLI validate-approval (no digest copy); no approved=true shortcut | 31 jobs+runner tests passed on combined branch before hardening; CI test red expected until #390/#392 merge | modules success https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50294759564/job/155133715151 ; test failure expected stack |
| 5 | #385 | module:gui | 568379491544143033fc2806a874f8387de4fb5f | p0/p0-09-runner-approval (#384) | GUI CLI parity test binds execute-s1 to persisted approval/digest | combined stack tests pass; CI test red expected until #386/#390/#392 merge | modules success https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50294661013/job/155133227056 ; test failure expected stack |
| 6 | #384 | module:infra | 46779f984fb2e6a25b6f012bf60d00a9e02bf0a2 | main | runner forwards approval + review_binding_digest + var_root | 4+2 line runner diff; combined stack tests pass; CI test red expected until stack merged | modules success https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50294572110/job/155132921391 ; test failure expected stack |

### Key evidence references

- **#390**: authoritative persisted task read from root/var/tasks/<job_id>.json (or runner var_root); task id/repair_job/strategy_artifact/approval/review_binding_digest binding; caller approval/digest only consistency; missing/corrupt/mismatch fail closed (approval_task_missing/invalid/mismatch); task symlink/escape/size/stat-change rejected; strategy bytes sha/size verified; 38 tests.
- **#391/#392**: execute-s1 validates approval via canonical public Strategy Authoring CLI (no digest copy); Jobs reads verified strategy CAS bytes at boundary; engine/prepare_context/_verify_inputs/execute_s1_job use the same immutable bytes (no Strategy CAS reread); other binary/contract/case CAS checks remain; end-to-end TOCTOU test passes; 13 + 45 tests.
- **P0-09-1 status**: OPEN until #392->...->#384 are merged in order, each merge re-tested, and P0-09-1 re-reviewed on the unified main tree. Do not mark closed from branch evidence.
- **Residual P0-09-1-R1 (approval revocation / execution race)**: task is read with lstat stability check, but a revocation after read and before Apply is not protected by a lock/atomic state transition/lease; no strong real-time revocation claim; governance decision required. Tracked in #362/#381.

## 2. Independent P0-09-3 and P0-09-4 (no dependency on #392 stack)

| PR | Module | Current head | Base | Scope/evidence | CI at capture |
|---|---|---|---|---|---|
| #388 | module:infra | 37a0a9e563d4657d84b2f562c06145e5e67201b9 | p0/infra-live-deps (#372 @ 0a9363f4) | research script boundary guards: run_auto/live_evidence/evolve reject formal roots var/artifacts|tasks|events|outcomes incl symlink; research-only markers; tests/scripts/test_research_boundary.py 7 passed locally; formal consumers/schemas exclude research markers; module/import checks pass | modules success (rerun on 37a0a9e5) https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50297969660/job/155144464970 ; test in_progress at capture https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50297969660/job/155144464399 |
| #389 | module:gui | e7d86d88f5746065927dc87d9cf4d1b3f372621f | main | actual replay entry app/pipeline_replay.py::run_replay: frozen candidate/manifest guest replay; transport sentinels on provider.call_chat/run_plan/author_strategy; 5 tests (0 calls normal/configured/failing sentinel; missing/invalid frozen artifact fail-closed; static no AI imports); 5 passed | modules success https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50294239363/job/155131789873 ; test success https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50294239363/job/155131790398 |

- #388 governance dependency: PR #372 head 0a9363f4 (module:infra; may_depend_on += analysis, ai, evolve; docs updated) CI modules+test success (run 50297897835); #388 head 37a0a9e5 rebased on 0a9363f4, base p0/infra-live-deps, CI modules+test success (run 50297969660); merge order #372 -> #388. #388 must be re-approved on the exact head rebased on #372; #372 itself requires current-head approval.
- #393 CI modules: initially failed due pre-existing app/jobs/ai/guest imports in scripts/ws2d_acceptance.py; relabeled module:integration + type:test (scoped integration allowlist) and new head ea5c252d; CI rerunning.
- #389 scope limit: legacy frozen candidate/manifest replay does not prove future StrategyArtifact replay isolation; future replay entries must reuse the same transport sentinel.
- Both remain OPEN until exact final-head CI/approval and post-merge main regression.

## 3. Other statuses at capture

- #387 P0-09-2 threat model: OPEN; PENDING_M1_DECISION; no production signature implemented; do not mark PASS.
- #383 P0-09 audit: OPEN/PRE-MERGE; must be re-executed on unified main after stack merges; P0-09 overall OPEN.
- #381 freeze checklist: updated with this package link and P0-09-1-R1; #362 index (19 matrix) refreshed with heads/CI links.
- #370/#372: #370 modules expected fail pending #372 merged/rebase; #372 head 0a9363f4.
- #275/Provider Capture: deferred; P2/Plan 37/Partner Pilot not started; Release Approval NOT_REQUESTED; no production SUPPORTED claim.

## 4. Approval request checklist for authorized approvers

1. Confirm exact head SHA/base/dependency order for each PR; do not reuse old-head CI/approval.
2. Review/approve in merge order: #392 -> #391 -> #390 -> #386 -> #385 -> #384; after each merge rebase/re-run CI for remaining PRs; no merges by M2.
3. Independent approvals: #372 (governance, must precede #388), #388, #389; #387 only after M1 policy decision; #383 final audit after unified main.
4. P0-09-1-R1 policy decision (revocation/concurrency semantics) remains with governance; no strong revocation claim before decision.
5. Final release/acceptance decision belongs to M1 after all gates; this package is not a release approval.


### Pre-approval CI gate update (2026-12-18 22:25 SGT)
- #393 ea5c252dc36d5250c5019fdea59165a4f669b119 modules+test success: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50298826492 (modules job 155147360618; test job 155147360955).
- #362 f3c91bc0698ae5e06f2370f95bd8ec07cc0c179d modules+test success: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/50298916712 (modules job 155147655183; test job 155147654806).
- #372 0a9363f4 green (run 50297897835); #388 37a0a9e5 green (run 50297969660); #389 e7d86d88 green (run 50294239363); #387 a5f32e99 green (run 50292672136); #381 bcba73ec green (run 50298126416); #383 1baf5ed8 green (run 50290765107).
- Remaining pre-merge CI items are stack-order items only: after #393 merges into #392, re-run #392 (WS2D test fix expected green); then #391/#390/#386/#385/#384 as each base updates. No new feature PRs; authorized approval/merge next; #387 still PENDING_M1_DECISION; P0-09 OPEN.

### Final approval PR list
- See 21-final-approval-pr-list.md for all current open PRs (snapshot) and merge-order chains.


### Baseline reconciliation (2026-12-18 22:35 SGT; main advanced)
- main is now 0d0ce564867de524786e58a65a846864cbe2137b (merged #358/#359/#363/#365/#374/#375). Earlier CI/approval heads are stale for current-main integration; old-base CI/approval is not inherited.
- #372 rebased onto current main: new head 509775cd (CI rerun); #388 waits for #372 merge, then rebase to merged main and rerun modules+test.
- Open PR count refreshed to 57 (21 list); P0 key chain still 0 current-head approvals/0 merged at last full check; 19 PRs in P1/P2 stacks had an APPROVED review on older bases, requiring exact-head refresh.
- P0-09-1 stack heads unchanged (#393 ea5c252d -> #392 181e5e6b -> #391 084fcac6 -> #390 f57477c2 -> #386 522119db -> #385 56837949 -> #384 46779f98); do not bulk-rebase; update in merge order. P0-09-1-R1 residual; #387 PENDING_M1_DECISION; #383 must be rerun on unified main.
- Added 22-m1-governance-decision-request.md (D1-D4) and 23-p0-full-clearance-reconciliation.md (P0 issue/PR/theme reconciliation and M2 backlog). #275 publication/reference/provenance marked DEFERRED pending M1 confirmation; #268 issue closed but real-guest acceptance confirmation requested.


### G-1 test addendum (2026-12-18 22:45 SGT)
- #368 head 00f82c0147b588f8c61f85c48b596e22b1bdc3b6 adds test_evidence_bundle_bound_to_another_job_downgrades_gui (full GUI path; bundle bound to other job + rebound outcome hash -> unverified, evidence_bundle_job_mismatch, no VERIFIED label; 13 tests in test_verified_outcome_cas_revalidation.py passed; CI rerun). G-1 coverage gap addressed; G-2 Oracle expiry, G-3 final merged-head parity, G-4 legacy policy remain open; #368 not merged/approved.


### Synced baseline + guest evidence audit (2026-12-18 22:50 SGT)
- main 0d0ce564867d; 57 open; 6 merged. Current key heads: #372 509775cd (green), #381 31ca9bc5 (green), #389 998b792a (green), #387 3a891689 (green; PENDING_M1), #383 80c5ad72 (green; PRE-MERGE), #393 ea5c252d (green), #368 d5e79553 (G-1 test with claim_preserved/verifier_executed/outcome_mutated assertions; 13 GUI tests passed; CI rerun), #362 advances with this update. #388 waits for #372 merge; #383 base refresh pending. All listed P0 PRs still 0 approvals at last check; old-head approvals not inherited.
- 24-guest-sandbox-evidence-audit.md: GUEST_CLOUD_ACCEPTANCE_CONFIRMED (#360 cloud run 50264568670, 7/7; open PR, provider/ContractV1 limits), GENERIC_GUEST_ACCEPTANCE_CONFIRMED (#268 real root-guest/cgroup/Lima-VZ evidence; aarch64+qemu-user, harness-orchestrated ephemeral keys), PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED NOT CONFIRMED (M1 D1/D3/D4). #275 publication acceptance DEFERRED; P0 OPEN; R1 residual.
