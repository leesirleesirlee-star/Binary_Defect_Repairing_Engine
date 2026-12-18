# Final Approval Evidence Package (current live baseline)

**APPROVAL EVIDENCE PACKAGE FOR AUTHORIZED APPROVERS. NOT AN APPROVAL, NOT A MERGE, NOT A CLOSURE OF P0-09. M2 does not set APPROVED and does not merge. All heads/CI are a point-in-time capture; approval must bind the actual current Head SHA; old-head CI/approval is not inherited.**

- Self-reference note: values captured from GitHub API before this docs commit; the doc-carrier heads #362/#381/#383 advance with the commit that updates this file; exact current heads are in PR metadata and must be refreshed before any approval/merge.
- Captured: 2026-12-18 23:00 Asia/Singapore; main 0d0ce564867d; open PRs 57; merged this cycle: #358, #359, #363, #365, #374, #375.
- Previous snapshots in earlier revisions are historical; this revision supersedes them. Refresh after every push/merge/rebase.

## 0. Merged this cycle

| PR | Head | Merge SHA | Merged at |
|---|---|---|---|
| #358 | 8b932188 | c2aa8a4539f34104f6232d3c9a2e679988e109ff | 2026-12-18T13:32:22Z |
| #359 | 2f1ca983 | 02f761394234858f80c859fb5492daf279ce009d | 2026-12-18T13:42:08Z |
| #363 | cbf3a422 | 2a2f54c6d4e4f434a6f1e41f194bec2e15099c96 | 2026-12-18T13:36:21Z |
| #365 | e7ab2939 | 81592b3a598eab8dd48543e2d6e076d0e6f9b688 | 2026-12-18T13:28:00Z |
| #374 | b37c5c8d | 0d0ce564867de524786e58a65a846864cbe2137b | 2026-12-18T13:50:41Z |
| #375 | 394e1fb6 | 8ffe3d75026a877412005a749cb0e3659edd0331 | 2026-12-18T13:46:47Z |

## 1. P0 merge chains and current head state

| PR | Head | Base | CI at capture | Approvals at capture |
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
| #362 | 06526926 | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #381 | 7894240d | main@0d0ce564 | modules:completed/success, test:in_progress/None | 0 |
| #383 | ec9fc18d | p0/acceptance-package@06526926 | modules:completed/success, test:in_progress/None | 0 |
| #368 | d5e79553 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | 0 |
| #367 | e08542c0 | main@02f76139 | modules:completed/success, test:completed/success | 0 |
| #369 | 9cba3849 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | 0 |
| #370 | 81801c98 | p0/357-provider-metadata@25810f45 | modules:completed/failure, test:completed/success | 0 |

- Merge order: **#372 -> #388**; **#393 -> #392 -> #391 -> #390 -> #386 -> #385 -> #384**; **#389** independent; **#387** waits M1 D1; **#383** final audit only on unified main.
- Expected R/J: #390/#391/#392/#385/#386/#384 test red on their stack bases (modules green) until upstream merges; #393/#372/#388 green; #370 modules red pending #372 merged/rebase; #368/#367/#369 green.
- Local evidence (from prior runs on exact sources): #393 ws2d caller; #392 45 jobs+runner+cli tests + end-to-end TOCTOU; #391 13 repair engine tests; #390 38 jobs+runner+cli tests; #386/#385/#384 stack tests; #389 5 replay tests; #387 threat model docs; #388 7 research-boundary tests; #368 13 GUI CAS tests (G-1 assertions included). These are branch evidence, not a substitute for current-head CI/approval/post-merge unified-main verification.
- Policy gates separate from merge gates: D1 signature authenticity (#387), D2 R1 revocation race, D3 Verifier/Oracle semantics, D4 scope/#268/#275/#355/#356/#357; all PENDING_M1_DECISION in 22. No production signing/key management/revocation lock implemented by M2 before M1 decision.
- G-1 test gap addressed in #368 head d5e79553 (other-job EvidenceBundle downgrade; claim_preserved/verifier_executed/outcome_mutated false; 13 GUI tests pass); G-1 remains OPEN until current-head CI/approval/merge/unified tree; G-2 Oracle expiry (M1 D3), G-3 merged-head parity, G-4 legacy policy (M1) remain.
- Guest evidence audit 24: GUEST_CLOUD_ACCEPTANCE_CONFIRMED (#360 cloud run 50264568670, head 44bd6c7f, 7/7; open PR; provider/ContractV1 limits); GENERIC_GUEST_ACCEPTANCE_CONFIRMED (#268 real root-guest/cgroup/Lima-VZ; aarch64+qemu-user, ephemeral harness keys); PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED NOT CONFIRMED (M1 D1/D3/D4). #275 publication acceptance DEFERRED pending M1 D4; P0 remains OPEN; R1 residual; Release Approval NOT_REQUESTED.
- Final approval PR names: 21-final-approval-pr-list.md (57 open at capture + merge chains); 19 matrix appendix A. Merge each authorized current Head, record actual merge/squash SHA, rerun downstream CI/approval; no self-approval/merge.

- D3 Oracle decision support: 25-d3-oracle-authority-impact-analysis.md (PENDING_M1_DECISION; options A/B/C/D; issuer/trust root/clock skew/bindings/failure states/N01-N18 + lease tests; no schema/expiry/verified semantics change). 24 guest audit: cloud confirmed (#360 open), generic confirmed (#268), production sandbox NOT CONFIRMED; #275 publication acceptance DEFERRED.
