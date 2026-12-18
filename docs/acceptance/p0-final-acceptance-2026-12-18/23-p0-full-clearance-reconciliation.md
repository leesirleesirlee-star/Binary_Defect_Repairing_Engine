# P0 Full-Clearance Reconciliation and Backlog (M2 Working Baseline)

**Status: reconciliation snapshot for M2 execution; not a closure or approval. Baseline main 0d0ce564867de524786e58a65a846864cbe2137b; open PRs 57; P0 critical chain 0 approvals / 0 merged. Items marked DEFERRED/BLOCKED require M1/governance confirmation or authorized approval/merge.**

- Date: 2026-12-18 23:00 Asia/Singapore (live snapshot; #362/#381/#383 document heads advance with this refresh; see PR metadata for exact post-refresh head).
- Sources: GitHub REST API snapshot (PRs/issues/reviews/CI), #362 19/20/21, #381, #383 PRE-MERGE audit, #387 PENDING_M1 decision paper, M1 decision request 22.
- Rule: old-base CI/approvals are not inherited; every approval binds the actual current Head SHA after rebase/merge. Current live snapshot in 19/20/21 (captured 23:00 SGT); 22 = M1 decisions; 23 = P0 reconciliation; 24 = guest evidence audit. Current live snapshot in 19/20/21 (captured 23:00 SGT); 22 = M1 decisions; 23 = P0 reconciliation; 24 = guest evidence audit. M2 implements/tests/docs/evidence; M1 owns D1-D4 decisions; authorized approvers approve/merge per CODEOWNERS.

## 1. Baseline recovery state

| Item | Current | Next M2/M1 action |
|---|---|---|
| main | 0d0ce564867de524786e58a65a846864cbe2137b | Rebase dependent PRs only in dependency order; never bulk-rebase stack |
| Merged since prior snapshot | #358 (c2aa8a4539), #359 (02f7613942), #363 (2a2f54c6d4), #365 (81592b3a59), #374 (0d0ce56486), #375 (8ffe3d7502) | Recorded; old-head CI/approvals not reused |
| Open PRs | 57 (see 19 matrix / 21 list) | Refresh before each approval; 63 earlier snapshot is obsolete |
| #372 governance | Rebased onto current main 0d0ce564; head 509775cd; modules+test success; 0 approvals | Authorized approval/merge first; then #388 rebase+rereun |
| #388 research boundary | head 37a0a9e5, base p0/infra-live-deps; prior head modules+test green; 0 approvals | #372 branch head is now 509775cd; wait #372 merge, rebase #388 to merged main, rerun modules+test; then approval/merge |
| P0-09-1 stack | #393 ea5c252d -> #392 181e5e6b -> #391 084fcac6 -> #390 f57477c2 -> #386 522119db -> #385 56837949 -> #384 46779f98; #393 green; others test red expected on stack bases | Merge/approve in order as authorized; after each merge update downstream base/CI/review; do not bulk-rebase |
| #389 replay isolation | 998b792a, base main 0d0ce564, modules+test success; 5 tests passed; 0 approvals | Independent approval/merge; rerun on final head |
| #387 threat model | 3a891689, base main 0d0ce564, modules+test success; PENDING_M1_DECISION; 0 approvals | M1 decision D1; no production signing implementation |
| #362/#381 evidence | live capture: #362 06526926 (base main; CI modules+test success; 0 approvals), #381 7894240d (base main; modules success/test in_progress; 0 approvals), #383 ec9fc18d (base p0/acceptance-package @ #362 06526926; modules success/test in_progress; 0 approvals); this revision advances doc-carrier heads; see 19/20/21/PR metadata |
| #383 audit | live capture ec9fc18d PRE-MERGE, base p0/acceptance-package (#362 06526926); modules success; test in_progress; 0 approvals; final audit only after unified main |

## 2. P0 issue ↔ PR reconciliation

Open P0 issues at capture: #287 (execution tracker), #353 (live AI generalisation), #355 (GUI capability/evidence integration + legacy route removal), #356 (Live AI authoring 7 fixtures), #357 (real provider/cloud/verifier/GUI plan_origin evidence). #354 not in open P0 issue list; #358 merged (legacy default retirement). Closed issues checked: #268 (generic guest runner) closed; #275 (Charter publication) closed; #283 (four-workspace GUI) closed.

| Issue/topic | Issue state | Related open/merged PRs | Reconciliation status |
|---|---|---|---|
| #287 P0 tracker | OPEN | #362/#381/#383 docs; all P0 PRs | OPEN; tracker closes only after unified-main audit + authorized decisions |
| #353/#356 live AI authoring | OPEN | #361 (open), #371 (open), #373 (open design) | OPEN/BLOCKED; product live orchestration not implemented; scope decision D4 |
| #354/#358 legacy live route retirement | #358 merged to main | #359 merged | Merged at PR level; final P0 verification still depends on unified-main audit |
| #368 (P0 #355) | PR OPEN | head d5e79553, base p0/355-outcome-integrity; adds G-1 GUI EvidenceBundle other-job downgrade test (13 GUI CAS tests passed); CI rerun; 0 approvals | G-1 test gap addressed with extra invariants (claim_preserved/verifier_executed/outcome_mutated false); G-2/G-3/G-4 remain; not merged |
| #355 GUI capability/evidence integration | OPEN | #359 merged; #367/#368/#369/#382 open; #383 PRE-MERGE | PARTIAL/OPEN; #382 G-1/G-2/G-3/G-4; final merged-head parity EVIDENCE_PENDING |
| #357 real provider/cloud/GUI evidence | OPEN | #360 (open, cloud green), #366 (open), #370 (open, modules red pending #372), #371 (open) | OPEN/EVIDENCE_PENDING; provider capture deferred; real over-read re-call deferred; no formal acceptance |
| #268 generic guest runner / real Linux guest evidence | CLOSED issue | existing guest runner baseline; #360 cloud acceptance | Issue closed; M1/owner confirm whether additional real Linux guest acceptance evidence is required for P0 closure (D4) |
| #275 Charter publication/reference/provenance | CLOSED issue; #365 merged | #365 merge 81592b3a59 | DELIVERED at PR level; publication acceptance/reference/provenance marked **DEFERRED** pending M1 confirmation (D4), not auto-CLOSED |
| #283 four-workspace GUI | CLOSED issue | #359 merged; #367/#368/#369 open | Issue closed historically; final P0 evidence still depends on open stack + unified audit |
| P1 tracks #300/#310/#319/#321 | OPEN | P1 PRs/audits #311-#318, #320, #322, #374-#380 | Tracked separately; do not silently drop from P0 scope (D4) |
| P1/P2 stacks #323-#335 | OPEN (several) | #327-#330, #336-#345, #349-#351 | Tracked separately; approvals on old bases require refresh; not P0 closure evidence |

## 3. P0 technical acceptance gates (M2 execution backlog)

| Gate | Current evidence | Gap/status | Owner/next |
|---|---|---|---|
| Jobs/Apply approval | P0-09-1 stack #393->#384; tests 36-45 per layer; modules green; #393 green | Stack unmerged; #393->#392->#391->#390->#386->#385->#384 order; current-head tests after each merge; research scripts still direct research callers (guarded #388) | M2 stack evidence; approvers; R1 D2 |
| Strategy CAS/TOCTOU | #391/#392 immutable bytes; TOCTOU tests; engine consumes bytes | Not merged; needs unified-main rerun after stack merges | M2/approvers |
| Independent Verifier | baseline verifier/two-proof gate; P1-3 G1/G2/G3; P1-4 G-D3/G-D5/G-D6 | Signature authenticity OPEN (D1 #387); contract-bound edits/independent behavior proof gaps remain research-only | M1 D1/D3; M2 follow-up PRs only after decision |
| Research boundary | #388 + #372; 7 negative tests; formal consumers/schemas exclusion | #372 head 509775cd needs approval/merge; #388 rebase after; external formal stores not detectable | Approvers; M2 rebase/rerun |
| Replay isolation | #389 5 tests; real entry app/pipeline_replay.py; zero transport calls; missing/invalid fail closed | Open/unmerged; legacy candidate/manifest replay only; future strategy-artifact replay needs same sentinel | Approvers; M2 on final head |
| Oracle/Outcome | #367/#368/#369 open; #382 parity audit; Oracle expiry G-2 | Open/unmerged; Oracle expiry policy/semantics D3; valid != verified; no production SUPPORTED | M1 D3; approvers; M2 final parity |
| Guest/Sandbox | 24-guest-sandbox-evidence-audit.md: GUEST_CLOUD_ACCEPTANCE_CONFIRMED (#360 cloud run 50264568670, 7/7; open PR), GENERIC_GUEST_ACCEPTANCE_CONFIRMED (#268 real root-guest/cgroup + Lima/VZ backend evidence), PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED NOT CONFIRMED | Production sandbox/trust root, production deployment/config equivalence, key lifecycle, hardware/remote attestation policy OPEN; #360 open; #389 replay sentinel; #357 provider/guest scope OPEN; M1 D1/D3/D4 | M1 D1/D3/D4 + M2 evidence plan; re-run cloud evidence after #360 final head/merge |
| GUI/CLI parity | #382 PRE-MERGE; 33+27 tests; G-1/G-2/G-3/G-4; #368 head d5e79553 G-1 test with claim_preserved/verifier_executed/outcome_mutated assertions (13 tests passed) | G-2 Oracle expiry policy (M1 D3); G-3 final merged-head after #367/#368/#369 merge; G-4 legacy policy (M1); #355 OPEN; #368 not merged | M2 final merged-head audit; M1 policy |
| Evidence/Release | EvidenceBundle/CAS integrity #367/#368/#369 open; #387 D1 | Evidence authenticity OPEN; ReleaseEnvelope/human release approval NOT_REQUESTED; no production SUPPORTED | M1 D1/D3; authorized release approval later |

## 4. M2 immediate execution queue (no self-approval/merge)

1. Keep #372 rebased on current main (head 509775cd), run check_modules/import boundaries/docs links; hand to authorized approver; after merge rebase #388 and rerun full modules+test.
2. Update #362/#381 baseline snapshots (this reconciliation + 22 decision request); refresh 19/20/21; keep PT approvals NOT_REQUESTED; no P0 closure.
3. After authorized merges, update each downstream PR base in order (#393->#392->#391->#390->#386->#385->#384; #372->#388; #389 independent), rerun CI, re-request approval; never reuse old-head approvals.
4. Prepare M1 sign-off sheet for D1-D4; do not implement production signing/revocation lock until decisions.
5. After all relevant merges: record unified main SHA + merge/squash SHAs; refresh #362/#381; rerun #383 on unified main; produce per-P0-item closure table with evidence; only then request P0 closure/M1 final acceptance.
6. No new feature PRs outside M1-approved scope; #275/Provider Capture feature work remains deferred; P2/Partner Pilot/Release Approval not started.


### D3 Oracle analysis and final 23:00 sync
- Added 25-d3-oracle-authority-impact-analysis.md (docs-only; PENDING_M1_DECISION): Option A strict point-in-time / B bounded lease / C start-only (not recommended) / D external trusted authority; issuer/trust-chain, clock/skew, binding matrix, failure-state matrix, D3-N01..N18 + lease negative tests, M1 decision fields; no OracleProfileV1 schema/expiry/Verified semantic change by M2.
- Snapshot before this revision: #362 65c23dab, #381 7f2cf93d, #383 40ed0c2a; this revision advances #362/#381/#383; live PR metadata and 19/20/21 at capture authoritative. #368 d5e79553 (G-1 assertions; 13 GUI tests); #372 509775cd green; #388 37a0a9e5 waits #372; #389 998b792a; #387 3a891689; #393 ea5c252d; stack unchanged; P0 OPEN; R1; Release NOT_REQUESTED.
