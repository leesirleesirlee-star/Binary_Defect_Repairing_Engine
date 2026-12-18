# Final Approval Evidence Package (live snapshot)

**APPROVAL EVIDENCE PACKAGE; NOT an approval, merge, P0 closure, or release approval. M2 does not approve/merge. Approval_target_head must be re-read at approval time; old-head CI/approval not inherited.**

- capture_time: 2026-12-18 23:02 Asia/Singapore; main 0d0ce564867d; open 57; merged this cycle: #358, #359, #363, #365, #374, #375.
- capture_parent_head = API head before this docs commit; current_pr_head = PR metadata after this commit; approval_target_head = read at approval. #362/#381/#383 advance with this commit. Previous snapshots in 20 are historical/superseded.

## Merged this cycle

| PR | Head | Merge SHA | Merged at |
|---|---|---|---|
| #358 | 8b932188 | c2aa8a4539f34104f6232d3c9a2e679988e109ff | 2026-12-18T13:32:22Z |
| #359 | 2f1ca983 | 02f761394234858f80c859fb5492daf279ce009d | 2026-12-18T13:42:08Z |
| #363 | cbf3a422 | 2a2f54c6d4e4f434a6f1e41f194bec2e15099c96 | 2026-12-18T13:36:21Z |
| #365 | e7ab2939 | 81592b3a598eab8dd48543e2d6e076d0e6f9b688 | 2026-12-18T13:28:00Z |
| #374 | b37c5c8d | 0d0ce564867de524786e58a65a846864cbe2137b | 2026-12-18T13:50:41Z |
| #375 | 394e1fb6 | 8ffe3d75026a877412005a749cb0e3659edd0331 | 2026-12-18T13:46:47Z |

## P0 chains current capture

| PR | capture_parent_head | Base@base_sha | CI at capture | Approvals |
|---|---|---|---|---|
| #372 | 509775cd | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #388 | 37a0a9e5 | p0/infra-live-deps@509775cd | modules:completed/success, test:completed/success | 0 |
| #393 | ea5c252d | p0/p0-09-service-strategy-bytes@181e5e6b | modules:completed/success, test:completed/success | 0 |
| #392 | 181e5e6b | p0/p0-09-engine-strategy-bytes@084fcac6 | modules:completed/success, test:completed/failure | 0 |
| #391 | 084fcac6 | p0/p0-09-execute-hardening@f57477c2 | modules:completed/success, test:completed/failure | 0 |
| #390 | f57477c2 | p0/p0-09-execute-approval@522119db | modules:completed/success, test:completed/failure | 0 |
| #386 | 522119db | p0/p0-09-gui-exec-approval@56837949 | modules:completed/success, test:completed/failure | 0 |
| #385 | 56837949 | p0/p0-09-runner-approval@46779f98 | modules:completed/success, test:completed/failure | 0 |
| #384 | 46779f98 | main@db8c259d | modules:completed/success, test:completed/failure | 0 |
| #389 | 998b792a | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #387 | 3a891689 | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #362 | 06f5166b (capture_parent_head; current_pr_head after this commit; approval_target_head at approval) | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #381 | 888f0360 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval) | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #383 | effc78b9 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval) | p0/acceptance-package@06f5166b | modules:completed/success, test:completed/success | 0 |
| #368 | d5e79553 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | 0 |
| #367 | e08542c0 | main@02f76139 | modules:completed/success, test:completed/success | 0 |
| #369 | 9cba3849 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | 0 |
| #370 | 81801c98 | p0/357-provider-metadata@25810f45 | modules:completed/failure, test:completed/success | 0 |

- Merge order: #372 -> #388; #393 -> #392 -> #391 -> #390 -> #386 -> #385 -> #384; #389 independent; #387 waits M1 D1; #383 PRE-MERGE only.
- Expected red: #390/#391/#392/#385/#386/#384 test red on stack bases (modules green); #370 modules red pending #372; #393/#372/#388/#368/#367/#369 green at capture. #362/#381/#383 CI was in_progress at capture (refresh).
- Local evidence: #393 ws2d caller; #392 45 jobs+runner tests + end-to-end TOCTOU; #391 13 engine tests; #390 38 tests; #386/#385/#384 stack; #389 5 replay tests; #387 D1 decision paper; #388 7 research tests; #368 13 GUI CAS tests (G-1 assertions). Branch evidence only, not current-head CI/approval/unified-main acceptance.
- Policy gates separate: D1 signature (#387), D2 R1 revocation, D3 Oracle/Verifier semantics (25 impact analysis), D4 scope/#268/#275/#355/#356/#357 — all PENDING_M1_DECISION; no production signing/revocation lock/Oracle expiry implementation by M2 before M1.
- G-1 test gap addressed in #368 d5e79553 (claim_preserved/verifier_executed/outcome_mutated false; 13 GUI tests pass); G-1 open until current-head CI/approval/merge/unified tree; G-2/G-3/G-4 pending M1/unified main.
- Guest audit 24: GUEST_CLOUD_ACCEPTANCE_CONFIRMED (#360 cloud run 50264568670, head 44bd6c7f, 7/7; open PR; provider/ContractV1 limits); GENERIC_GUEST_ACCEPTANCE_CONFIRMED (#268 real root-guest/cgroup/Lima-VZ; aarch64+qemu-user/ephemeral harness keys); PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED NOT CONFIRMED (M1 D1/D3/D4). #275 PUBLICATION_DELIVERY MERGED / PUBLICATION_EVIDENCE_AUDIT PENDING / P0_SCOPE_ACCEPTANCE PENDING_M1_D4. P0 OPEN; R1 residual; Release NOT_REQUESTED.
- Approval PR names: 21 list (57 open at capture) and 19 Appendix A; refresh approval_target_head before approval. Post-merge: record main/merge SHA, refresh 19/20/21/23, sync 381, unified-main #383 audit, close P0 only with evidence/M1 decisions.

- Audit addenda: 26 publication evidence audit (PUBLICATION_DELIVERY MERGED; PUBLICATION_EVIDENCE_AUDIT COMPLETED_WITH_NOTES; P0_SCOPE_ACCEPTANCE PENDING_M1_D4); 27 provider capture boundary (provider_request_id not_captured all 7; over-read response_sha256 not_captured; capture PRs open); 28 D4 scope impact candidate classifications (PENDING_M1_DECISION).
