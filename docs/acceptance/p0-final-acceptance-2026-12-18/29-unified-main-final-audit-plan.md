# Unified-Main Final Audit Plan and Closure Checklist (P0 clearing)

**Status: execution plan/template only; PENDING until relevant PRs are authorized and merged and unified main exists. Not a final audit result, not a P0 closure, not an approval. M2 executes after merges; M1 owns D1-D4; authorized approvers approve/merge current heads.**

- Date: 2026-12-18 23:25 Asia/Singapore.
- Trigger: after authorized merges of relevant PRs (P0-09-1 stack #393->#392->#391->#390->#386->#385->#384; #372->#388; #389; #355 stack #367/#368/#369 and docs/evidence; #394; any other PRs in final approval scope). #383 remains PRE-MERGE until then; #387 waits M1 D1.

## 1. Entry / freeze steps

1. Record **unified main SHA** and every merged PR Head SHA + merge/squash SHA. Old-head CI/approvals must not be reused.
2. Fetch main; verify no pending required PR is open/unmerged for the chosen P0 boundary (D4 candidate scope; M1 decision).
3. Refresh #362 19/20/21/23 with live API (true capture time; capture_parent_head/current_pr_head/approval_target_head semantics; merged PRs removed + merge SHA; exact approval counts). Sync #381. Rebase #383 on refreshed #362 head; rerun CI.
4. Run audit on the unified main working tree; do not use PRE-MERGE results as final. Record commands, outputs, CI run URLs, and exact SHAs.

## 2. Unified-main verification matrix (nine P0 gates)

| Gate | Required evidence on unified main | Commands / checks (candidate) | Expected / blocker |
|---|---|---|---|
| Jobs/Apply approval | Public product execution requires valid persisted approval; direct execute-s1 without approval fails; runner/GUI/ws2d callers pass persisted approval; no product bypass; research scripts guard | pytest tests/jobs/test_execute_approval.py tests/jobs/test_s1_cli.py tests/runner/test_run_task.py; pytest tests/app/test_unified_workspaces.py -k "real_gui_start or approval"; pytest tests/ws2d (host suite); grep product callers | PASS requires merged #393/#392/#391/#390/#386/#385/#384; research direct callers guarded by #388; residual R1 D2 stays OPEN |
| Strategy CAS/TOCTOU | execute-s1 reads verified immutable strategy bytes; prepare_context/_verify_inputs/engine use same bytes; no Strategy CAS reread; CAS replacement fail-closed | pytest tests/jobs/test_execute_approval.py tests/jobs/test_s1_service.py tests/repair/test_s1_engine.py; inspect engine/service; end-to-end TOCTOU test | PASS only if #391/#392 merged; R1 revocation race remains residual |
| Independent Verifier | Verifier derives edits from original binary + frozen Contract; ignores engine/AI self-report; two-proof gate fail-closed; signature authenticity D1 decision | pytest tests/verify/test_two_proof_gate.py tests/contract/test_outcome_v2_mapping.py; import boundary; P1-3 G1/G2/G3/P1-4 G-D3/G-D5/G-D6 review | PASS structural; signature authenticity OPEN pending M1 D1 (#387); no production cryptographic claim |
| Research boundary | Research scripts cannot write formal var/artifacts/tasks/events/outcomes; formal consumers/schemas reject research markers; external formal store limitation recorded | pytest tests/scripts/test_research_boundary.py; inspect #388/#372 merged; run guard negatives | PASS if #372/#388 merged; external stores not detectable by repo guard (deployment policy) |
| Replay isolation | Replay uses frozen artifacts; zero model/provider transport calls; missing/invalid history fail closed | pytest tests/app/test_pipeline_replay_transport_isolation.py; code audit app/pipeline_replay; future strategy replay sentinel | PASS for legacy frozen candidate/manifest replay; future strategy replay still needs same sentinel |
| Oracle/Outcome | OutcomeV2/EvidenceBundle/CAS bindings; valid != verified; failure states monotonic; Oracle authority/expiry per M1 D3 (25) | pytest tests/jobs/test_outcome_integrity.py tests/jobs/test_outcome_evidence_cli.py tests/app/test_verified_outcome_cas_revalidation.py tests/app/test_p0_four_surface_audit.py; probe bundle other-job; G-2/G-4 policy | PASS for current binding/failure tests; Oracle expiry/Oracle authority semantics PENDING M1 D3; no invented expiry |
| Guest/Sandbox | Real guest execution evidence: cloud #360 open, generic #268 confirmed; production sandbox NOT confirmed; no FakeBackend as production attestation | inspect 24; tests/guest test_s1_production_real/test_s1_cgroup_real/test_lima_backend_real (real guest/cloud only, not host CI); #360 cloud run evidence | Cloud+generic evidence documented; PRODUCTION_SANDBOX_ACCEPTANCE NOT CONFIRMED pending M1 D1/D3/D4; no fake backend substitution |
| GUI/CLI parity | GUI/CLI use same Jobs integrity authority; read-only; no verifier rerun; downgrade on CAS/bundle/binding failures; G-1/G-2/G-3/G-4 status | pytest tests/app/test_read_only_boundary.py tests/app/test_verified_outcome_cas_revalidation.py tests/app/test_p0_four_surface_audit.py tests/jobs/test_outcome_evidence_cli.py; #382 G-1/G-2/G-3/G-4 | PASS on unified merged heads after #367/#368/#369; G-2/G-4 pending M1; G-3 requires unified main |
| Evidence/Release | Evidence integrity vs verifier authenticity vs human Release authorization separated; no auto Release; no production SUPPORTED | inspect #387 D1/#382/#383; ReleaseEnvelope tests; release status NOT_REQUESTED | Evidence authenticity OPEN D1; Release NOT_REQUESTED; no production SUPPORTED claim |

Additional checks: ruff; check_modules/import_boundaries per changed files; docs links; full host test suite (pytest -q -m "not guest", plus cloud/guest evidence runs where authorized); no skipped tests hidden; record CI URLs for final main.

## 3. #383 final audit on unified main

- Rebase #383 on final #362 docs; update 16-p0-09-cross-module-audit.md with unified-main results (replace PRE-MERGE evidence).
- Re-check boundaries: Jobs->Apply; Apply->Verifier; Verifier->Outcome; Outcome->Evidence; Evidence->Release; GUI/CLI->Jobs; research->formal; replay->provider.
- Re-check cross-module risks: single-point forgery D1; approval enforcement; identity/version; state escalation; failure semantics; replay isolation; legacy paths; independence; production sandbox.
- Output: per-boundary PASS/PARTIAL/OPEN/BLOCKED with code locations, tests/commands, CI/SHA evidence; no PASS without unified-main evidence; new findings become fix PRs, not suppressed.
- Overall P0-09 remains OPEN until D1-D4 decisions + unified evidence; P0-09-1-R1 residual remains.

## 4. P0 issue closure table template

| Issue | Required closure evidence | M2 status | M1/approver gate | Final decision |
|---|---|---|---|---|
| #287 P0 tracker | Unified-main audit + all P0 issues evidenced; M1 decisions; approvals | PENDING unified main | M1/approvers | OPEN until then |
| #353/#356 live AI authoring | Scope D4; product live path decision; no implementation claim from design docs | PENDING_M1_D4 | M1 | candidate DEFERRED or P0_BLOCKING per D4 |
| #355 GUI capability/evidence | #359 merged; #367/#368/#369 + #382 G-1/G-2/G-3/G-4; unified parity | PARTIAL/OPEN | M1 D3/D4 + approvers | blocking per candidate 28 |
| #357 provider/cloud/GUI evidence | #360 cloud 7/7 (open); #366/#370/#371 capture; provider gaps; re-capture | PARTIAL/OPEN | M1 D1/D3/D4 + approvers | candidate deferred-with-acceptance |
| #268 generic guest | 24: cloud+generic confirmed; production sandbox not | EVIDENCE AUDITED | M1 D1/D3/D4 | candidate P0_NON_BLOCKING; production sandbox deferred |
| #275 publication | 26: delivery merged; evidence audit completed with notes; #394 checker cleanup | AUDITED | M1 D4 publication acceptance | candidate P0_NON_BLOCKING / deferred |
| Historical #283/#354 etc | Merged/closed evidence; unified-main regression | VERIFY ON MAIN | approvers | close only with unified evidence |
| P1/P2 tracks | Independent P1/P2 approvals and tests | TRACKED SEPARATELY | approvers/M1 scope | OUT_OF_SCOPE for P0 closure; still approval-tracked |

## 5. Post-merge final closure procedure

1. Record unified main + merge SHAs; refresh #362 19/20/21/23 with live API; sync #381.
2. Re-run all nine-gate checks + #383 final audit on unified main; attach CI run links and SHA evidence.
3. Obtain M1 D1-D4 recorded decisions (DECISION/DECIDED_BY/DATE/BOUNDARIES/REQUIRED_PR/RESIDUALS/ACCEPTED_BY/ACCEPTED_AT/RESIDUAL_RISK/REOPEN_TRIGGER for deferrals).
4. Obtain authorized current-head approvals and merges per CODEOWNERS; no M2 self-approval.
5. Only when all P0 issues have implementation/testing/independent verification/evidence/authorization and M1 decisions are recorded: submit P0 closure request. Release Approval remains a separate NOT_REQUESTED decision; no production SUPPORTED until then.

## 6. Current blockers (at plan creation)

- No P0 chain approvals; unified main does not yet contain P0-09-1 stack/#355 stack/#388/#389/#387 decisions.
- #372 open/green; #388 waits merge; #362/#381/#383 CI refresh; #394 open/green.
- M1 D1-D4 PENDING; R1 RESIDUAL_OPEN; PRODUCTION_SANDBOX NOT_CONFIRMED; #275 P0_SCOPE_ACCEPTANCE PENDING_M1_D4; Release NOT_REQUESTED.


## Status update 2026-12-19 02:05 SGT
- Merged: #372 (dfb859be0f2e), #394 (8b02c8cf4b), #389 (1137ddc1e101), #362 (16bdb41a7c6a), #387 (7fce867309f4); main 7fce867309f4. #367 updated to main (308de643) green; #393/#388/#381/#383 green 0 approvals. D1-D3 formally DECIDED; D4 PENDING_FORMAL_M1_D4; R1 OPEN with design/test matrix 31. Entry conditions still require P0-09-1 stack, #367-#369, R1 atomic authorization, D4 formal decision and unified-main nine-gate run. Plan remains pending; not an audit result.


## Baseline host suite 2026-12-19 (main 7fce8673; pre-final baseline, not final acceptance)
- Command: /tmp/bdre-venv/bin/python -m pytest -q -o addopts='' -m "not guest" on main 7fce8673 (worktree /tmp/bdre-p0-r1-d4): 2389 passed, 6 skipped, 23 deselected, 123 subtests passed, 1 warning in 172.09s, exit 0.
- 6 skipped and 23 deselected (guest marker) are NOT counted as PASS; final unified-main audit must rerun and report skip/deselect reasons; guest evidence separate.
- Baseline lint/docs/evidence: ruff check . All checks passed; docs link check OK (191 docs, 264 relative links, 4 authority plan links); evidence index checksums 15 files/9 active dirs OK. This baseline is not final acceptance because P0-09-1 stack/#367-#369/R1/D4 remain open.
