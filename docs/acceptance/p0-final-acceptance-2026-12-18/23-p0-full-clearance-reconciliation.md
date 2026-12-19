# P0 Full-Clearance Reconciliation and Backlog (M2 Working Baseline)

**Status: reconciliation snapshot; not closure/approval. Baseline captured at 2026-12-18 23:02 Asia/Singapore; main 0d0ce564867d; open 57; P0 critical chain 0 approvals/0 merged at capture. Old snapshots are superseded by this revision; refresh approval_target_head before approval.**

- Sources: live GitHub API; 19/20/21 current snapshot; 22 D1-D4; 24 guest audit; 25 D3 analysis; #383 PRE-MERGE. Rule: old-base CI/approval not inherited; every approval binds approval_target_head.
- capture_parent_head = head before this docs commit; #362/#381/#383 are doc carriers and advance with this commit; exact current_pr_head = PR metadata after commit; approval_target_head = re-read at approval.

## 1. Baseline recovery state

| Item | State at capture | Next action |
|---|---|---|
| main | 0d0ce564867d | Rebase/update only in dependency order; no bulk stack rebase |
| Merged this cycle | #358 c2aa8a4539; #359 02f7613942; #363 2a2f54c6d4; #365 81592b3a59; #374 0d0ce56486; #375 8ffe3d7502 | Removed from pending list; old-head CI/approval not reused |
| #372 governance | 509775cd; base main@0d0ce564; CI modules:completed/success, test:completed/success; approvals 0 | Authorized approval/merge first; then #388 rebase+rereun |
| #388 research boundary | 37a0a9e5; base p0/infra-live-deps@509775cd; CI modules:completed/success, test:completed/success; approvals 0 | Wait #372 merge; rebase to merged main; rerun modules+test; approval |
| #393 | ea5c252d; base p0/p0-09-service-strategy-bytes@181e5e6b; CI modules:completed/success, test:completed/success; approvals 0 | Stack top; merge first; then update #392 etc |
| P0-09-1 stack | #392 181e5e6b (base #393), #391 084fcac6 (base #392), #390 f57477c2 (base #391), #386 522119db (base #390), #385 56837949 (base #386), #384 46779f98 (base main); modules green/test red expected at capture | Merge in order #393->#392->#391->#390->#386->#385->#384; update only next downstream; rerun CI/review |
| #389 replay isolation | merged 1137ddc1e1 (head 02e24943; approved 2026-12-18T17:17:29Z; merged 17:21:24Z); base main@0d0ce564; CI modules:completed/success, test:completed/success; approvals 0 | Independent approval/merge; keep 5 transport tests |
| #387 threat model | 3a891689; base main@0d0ce564; CI modules:completed/success, test:completed/success; approvals 0; PENDING_M1_DECISION | M1 D1; no production signing implementation |
| #362 evidence | 06f5166b (capture_parent_head; current_pr_head after this commit; approval_target_head at approval); base main@0d0ce564; CI modules:completed/success, test:completed/success; approvals 0 | Doc carrier advances with this revision; refresh before approval |
| #381 checklist | 888f0360 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval); base main@0d0ce564; CI modules:completed/success, test:completed/success; approvals 0 | Sync checklist after this revision; refresh before approval |
| #383 audit | effc78b9 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval); base p0/acceptance-package@06f5166b; CI modules:completed/success, test:completed/success; approvals 0; PRE-MERGE | Rebase on #362 revision; final audit only on unified main |
| #368 G-1 | d5e79553; base p0/355-outcome-integrity@e08542c0; CI modules:completed/success, test:completed/success; approvals 0 | G-1 test with claim_preserved/verifier_executed/outcome_mutated false; 13 GUI tests pass; not merged; G-2/G-3/G-4 open |
| #367/#369 | #367 e08542c0; #369 9cba3849; both base p0/355-*; CI modules:completed/success, test:completed/success / modules:completed/success, test:completed/success; approvals 0 | Await unified #355 stack; final merged-head parity G-3 |
| #370 capture | 81801c98; base p0/357-provider-metadata@25810f45; CI modules:completed/failure, test:completed/success; approvals 0 | Modules failure pending #372 merged/rebase |

## 2. P0 issue ↔ PR reconciliation

Open P0 issues at capture: #287 (tracker), #353, #355, #356, #357. Closed checked: #268 (generic guest runner), #275 (Charter publication), #283 (four-workspace GUI). #354 not in open P0 list; #358 merged.

| Issue/topic | Issue state | Related PRs | Reconciliation |
|---|---|---|---|
| #287 P0 tracker | OPEN | #362/#381/#383; all P0 PRs | OPEN; closes only after unified-main audit + M1 decisions |
| #353/#356 live AI authoring | OPEN | #361, #371, #373 (design) | OPEN/BLOCKED; product live orchestration not implemented; scope D4 |
| #354/#358 legacy live retirement | #358 merged | #359 merged | Merged at PR level; final P0 verification in unified-main audit |
| #355 GUI capability/evidence | OPEN | #359 merged; #367/#368/#369/#382 open; #383 PRE-MERGE | PARTIAL/OPEN; G-1 test added (#368); G-2/G-3/G-4 open |
| #357 provider/cloud/GUI evidence | OPEN | #360, #366, #370, #371 | OPEN/EVIDENCE_PENDING; provider capture deferred; real over-read re-call deferred |
| #268 generic guest / real Linux guest | CLOSED | #281/#282/#284/#296 real guest/attestation evidence; #360 cloud run 50264568670 (7/7; open PR) | See 24: GUEST_CLOUD_ACCEPTANCE_CONFIRMED; GENERIC_GUEST_ACCEPTANCE_CONFIRMED; PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED NOT CONFIRMED; D4 confirm P0 sufficiency |
| #275 Charter publication | CLOSED; #365 merged 81592b3a59 | #365; #394 merged 8b02c8cf4b | PUBLICATION_DELIVERY: MERGED; PUBLICATION_EVIDENCE_AUDIT: COMPLETED (checker note resolved via #394); P0_SCOPE_ACCEPTANCE: PENDING_FORMAL_M1_D4; not auto-CLOSED |
| #283 four-workspace GUI | CLOSED | #359 merged; #367/#368/#369 open | Historical issue closed; final P0 evidence still needs open stack + unified audit |
| P1/P2 tracks | OPEN | #311-#318, #320/#322, #327-#330, #336-#345, #349-#351, #374-#380 | Tracked separately; do not silently drop (D4) |

## 3. P0 acceptance gates

| Gate | Current evidence | Status/gap | Owner/next |
|---|---|---|---|
| Jobs/Apply approval | P0-09-1 stack; #393 green; modules green/test red expected; 38+ tests per layer | Stack unmerged; merge in order; current-head tests after each merge; #388 guards research callers | M2/approvers; D2 R1 |
| Strategy CAS/TOCTOU | #391/#392 immutable bytes; TOCTOU tests | Unmerged; rerun on unified main | M2/approvers |
| Independent Verifier | baseline two-proof gate; P1-3 G1/G2/G3; P1-4 G-D3/G-D5/G-D6 | Signature authenticity OPEN (D1 #387); contract-bound edits/independent behavior proof gaps remain research | M1 D1/D3; M2 follow-up after decision |
| Research boundary | #388 + #372; 7 tests | #372 509775cd green; approval/merge pending; #388 waits #372; external formal stores not detectable | Approvers; M2 rebase/rerun |
| Replay isolation | #389 5 tests; real app/pipeline_replay; missing/invalid fail closed | Unmerged; legacy candidate/manifest only; future strategy replay needs sentinel | Approvers; M2 final head |
| Oracle/Outcome | #367/#368/#369 open; #382 parity; #368 G-1 test; 25 D3 analysis | G-2 expiry pending M1 D3; no OracleProfileV1 expiry change; valid != verified | M1 D3; approvers |
| Guest/Sandbox | 24 audit: cloud confirmed (#360 open), generic confirmed (#268 real evidence), production sandbox NOT CONFIRMED | Production trust root/deployment equivalence/hardware attestation/M1 decisions pending | M1 D1/D3/D4; M2 evidence plan |
| GUI/CLI parity | #382 PRE-MERGE; #368 G-1 with invariants; 13 tests | G-3 final merged-head after #367/#368/#369; G-4 legacy policy M1; #355 OPEN | M2 final merged-head; M1 policy |
| Evidence/Release | EvidenceBundle/CAS integrity open stack; 25 D3; 24 guest | Authenticity OPEN D1; ReleaseEnvelope/human approval NOT_REQUESTED; no production SUPPORTED | M1 D1/D3; authorized release later |

## 4. M1 decision gates (PENDING_M1_DECISION)

- D1 verifier signature authenticity (#387); D2 P0-09-1-R1 revocation race; D3 Oracle/Verifier authority (25 impact analysis; options A/B/C/D; failure states D3-N01..N18 + lease tests); D4 scope/#268/#275/#355/#356/#357/P1-P2. See 22. M2 prepares; M1 decides; no production signing/revocation lock/Oracle expiry before decision.
- #275: PUBLICATION_DELIVERY MERGED; PUBLICATION_EVIDENCE_AUDIT COMPLETED (#394 merged 8b02c8cf4b; checker limitations note resolved); P0_SCOPE_ACCEPTANCE PENDING_FORMAL_M1_D4. Provider boundary PARTIAL/OPEN (27); D4 PENDING_FORMAL_M1_D4 (28). Production Sandbox NOT CONFIRMED. P0 OPEN; R1 RESIDUAL_OPEN; Release NOT_REQUESTED.

## 5. M2 next queue

1. Monitor #362/#381/#383 CI; refresh 19/20/21 and approval_target_head before approval; never claim in-progress CI green.
2. #372 authorized merge -> rebase #388 to new main; rerun modules/test/import boundaries/write-negative tests; request approval.
3. P0-09-1 stack in order; #389 independent; #387 waits D1. No bulk rebase.
4. 26/27/28 audits completed (docs-only): #275 delivery MERGED/evidence audit COMPLETED_WITH_NOTES/P0 scope PENDING_M1_D4; provider boundary PARTIAL/OPEN (request id not_captured all 7, over-read response_sha256 not_captured; capture PRs open); D4 candidate classifications PENDING_M1_DECISION (accepted/deferred items require ACCEPTED_BY/ACCEPTED_AT/RESIDUAL_RISK/REOPEN_TRIGGER). Follow-ups: checker limitations wording cleanup (small module:infra PR); provider re-capture after #366/#370/#371 effective; no provider fabrication.
5. After relevant merges: record unified main/merge SHA; refresh 19/20/21/23; sync 381; rerun #383 on unified main; close P0 only with evidence + M1 decisions.


## 6. Audit addenda (docs-only; M2)
- 26-publication-evidence-audit.md: #365 merged 81592b3a59; source bd1168a9.../PDF b358d38a.../2,048,168 bytes/61 pages verified; provenance JSON, QA record, checker exit 0 status pass anomaly_count 0, links/index/crosswalk; PUBLICATION_DELIVERY MERGED / PUBLICATION_EVIDENCE_AUDIT COMPLETED_WITH_NOTES (checker limitations stale wording note) / P0_SCOPE_ACCEPTANCE PENDING_M1_D4.
- 27-provider-capture-evidence-boundary-audit.md: #360 real 7/7 cloud evidence (open); provider_request_id not_captured all 7; over-read-01 response_sha256 not_captured; #366/#370/#371 capture code open/unmerged; not_provided_by_provider only after effective capture; no fabricated backfill; #389 replay not new provider call.
- 28-d4-scope-impact-analysis.md: candidate classifications only (#268/#275 P0_NON_BLOCKING or deferred acceptance; #355 P0_BLOCKING; #356/#357/#353 DEFERRED_WITH_ACCEPTANCE; production sandbox deferred; P1/P2 OUT_OF_SCOPE for P0); PENDING_M1_DECISION.
- Status unchanged: P0 OPEN; D1-D4 PENDING_M1_DECISION; R1 RESIDUAL_OPEN; PRODUCTION_SANDBOX NOT_CONFIRMED; Release NOT_REQUESTED; #275 not P0-closed.


## 7. Unified-main audit plan
- Added 29-unified-main-final-audit-plan.md (plan/template only): freeze steps, nine-gate unified-main verification matrix with commands, #383 final audit requirements, P0 issue closure table, post-merge closure procedure; PENDING until authorized merges; #383 remains PRE-MERGE; P0 OPEN.


## 8. Decision records (2026-12-18 23:58 SGT direction)
- 30-m1-decision-records-2026-12-18.md now records M1 formal decisions verbatim: D1 Option B + D-E phased gating, Ed25519/domain-separated canonical payload, roles M1 trust policy/M3 key custody & signing/M2 integration; D2 linearizable revocation at authorization boundaries, atomic critical section + single-use lease/permit before Apply; R1 remains OPEN; D3 Oracle only declared criterion, M3 verifier sole final claim writer, state semantics, production Verified/Release conditions, no production capability approved; D4 NOT decided by M1 (PENDING_FORMAL_M1_D4). P0 OPEN; Release NOT_REQUESTED; no production Verified/SUPPORTED.


## 9. R1 design and D4 input (2026-12-19)
- Added 31-r1-linearizable-revocation-design.md: current call-chain gaps, state model, single-use permit, atomic critical-section ordering, R1-T01..T15 test matrix and closure evidence; R1 remains OPEN; implementation after #384.
- 28 updated with D4 formal decision input matrix (P0-09-1/R1/#355/#388/#268/sandbox/#275/#353/#356/#357/P1-P2/Release); D4 remains PENDING_FORMAL_M1_D4; not a decision.


## 10. Snapshot refresh 2026-12-19
- Live snapshot refreshed: main 7fce867309f4; open 53 PRs; merged #372/#394/#389/#362/#387; #367 updated to main and CI green; #393/#388/#381/#383 green 0 approvals; D1-D3 DECIDED; D4 PENDING_FORMAL_M1_D4; R1 OPEN; release NOT_REQUESTED. 19/20/21 updated.


## 11. Baseline verification on main 7fce8673 (2026-12-19)
- ruff check .: passed; docs links OK (191 docs/264 links); evidence index OK (15 files/9 dirs).
- Full host suite (-m 'not guest'): 2389 passed, 6 skipped, 23 deselected, 123 subtests, exit 0 (172.09s). Skipped/deselected not counted as PASS; final rerun on unified main required; P0 OPEN.
