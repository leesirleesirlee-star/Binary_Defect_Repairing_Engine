# D4 Scope Impact Analysis (M1 decision support; candidate classifications only)

**Status: docs-only M1 decision support; D4 decision record now in 30-m1-decision-records-2026-12-18.md (project-owner directed 2026-12-18 23:58 SGT; formal M1/authorized countersignature pending). Candidate classifications below are adopted in 30 for current P0 scope with deferred items ACCEPTED_BY/ACCEPTED_AT/RESIDUAL_RISK/REOPEN_TRIGGER; no production sandbox/live-AI/Release claim; P1/P2 tracked separately.**

- Date: 2026-12-18 23:15 Asia/Singapore; baseline main 0d0ce564867d.
- Sources: 22 D4, 23 P0 reconciliation, 24 guest audit, 25 D3 analysis, 26 publication audit, 27 provider capture audit, #353/#355/#356/#357 issues, #360-#383 PRs, P1/P2 stacks.

## 1. Candidate classification matrix (M1 decides)

Legend: P0_BLOCKING = required before P0 closure; P0_NON_BLOCKING = evidence/acceptance item, not blocking code closure if M1 accepts scope; DEFERRED_WITH_ACCEPTANCE = explicitly deferred with M1 risk acceptance; OUT_OF_SCOPE = tracked outside P0 (P1/P2/other).

| Item | Current technical state / evidence | Unmet conditions | Candidate classification | Impact/risk if deferred/accepted |
|---|---|---|---|---|
| #268 generic guest / real Linux guest | Issue closed; 24 audit: GUEST_CLOUD_ACCEPTANCE_CONFIRMED (#360 open; 7/7 cloud), GENERIC_GUEST_ACCEPTANCE_CONFIRMED (#268 real root-guest/cgroup + Lima/VZ + WS2d evidence) | PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED NOT CONFIRMED (trust root, deployment equivalence, hardware attestation, M1 D1/D3) | #268 generic guest: **P0_NON_BLOCKING** (evidence sufficient for #268 scope); production sandbox: **DEFERRED_WITH_ACCEPTANCE** (M1 D1/D3/D4) | Accepting generic guest does not certify production sandbox; deferring production sandbox limits production Verified/Release claims |
| #275 Charter publication | #365 merged; 26 audit: PUBLICATION_EVIDENCE_AUDIT COMPLETED_WITH_NOTES; delivery/source/PDF hash/link integrity verified; minor checker limitations note | P0_SCOPE_ACCEPTANCE PENDING_M1_D4; M1 publication acceptance; checker-limitations cleanup | **P0_NON_BLOCKING** for implementation; **DEFERRED_WITH_ACCEPTANCE** for publication acceptance/P0 definition pending M1 | Not blocking code/P0-09; auto-closing would overstate governance acceptance |
| #355 GUI capability/evidence + legacy route | #359 merged; #367/#368/#369/#382 open; #383 PRE-MERGE; G-1 test added (#368 d5e79553); G-2/G-3/G-4 open | #367/#368/#369 merge + unified-main parity G-3; G-2/G-4 M1; #355 issue still open | **P0_BLOCKING** | Cannot close P0 while final GUI/CLI/Outcome/Evidence parity unverified; G-1 is only test coverage (not merged/approved) |
| #356 live-AI authoring 7 fixtures | #361 open; #360 cloud evidence 7/7; #353 live orchestration not implemented; #373 design docs open | #361/#360 merge/acceptance; #356 scope; real provider re-capture; D4 | **DEFERRED_WITH_ACCEPTANCE** (candidate) or P0_BLOCKING if M1 requires live authoring in P0 | Deferring keeps product live authoring not complete; must label not implemented, no production live claim |
| #357 provider capture/cloud/verifier evidence | #360 open; #366/#370/#371 open; #372 pending; 27 audit: provider_request_id not_captured, over-read response_sha256 not_captured | #366/#370/#371 merge + #372; new real cloud re-capture; over-read metadata; production guest evidence | **DEFERRED_WITH_ACCEPTANCE** (candidate; provider capture feature/code deferred) or P0_BLOCKING if M1 requires complete provider metadata | Old evidence cannot be backfilled; production Verified trust chain depends on D1/D3; #275 publication independent |
| #353 live AI generalisation | Open issue; #373 docs-only design; no product orchestration implemented | Implementation/scope decision; M1 D4 | **DEFERRED_WITH_ACCEPTANCE** (candidate) | Treat design docs as not implementation; no product live claim |
| Production Sandbox / guest trust root | 24: NOT CONFIRMED | M1 D1/D3/D4; deployment equivalence; hardware/remote attestation; trust-root/key lifecycle | **DEFERRED_WITH_ACCEPTANCE** (candidate; separate production gate) | Must not merge with generic/cloud confirmations; governs production Verified/Release |
| P1 tracks #300/#310/#319/#321 (PRs #311-#318, #320/#322, #374-#380, #351) | Open P1 PRs/audits; #374/#375 merged | Independent P1 approval/merge; not P0 blockers per current #362 scope unless M1 says otherwise | **OUT_OF_SCOPE** for P0 closure (tracked P1/P2) | Do not silently drop; do not count P1 PRs as P0 closure; final approval list still includes open PRs if in delivery scope |
| P2 tracks #323-#335 (PRs #327-#330, #336-#345, #349-#351) | Open P2/P1 PRs; some approvals old base | Independent P2/P1 scope/approval; not P0 blockers | **OUT_OF_SCOPE** for P0 closure (tracked P1/P2) | Same as above; final approval list excludes from P0 claim but includes if user seeks all PR approvals |

## 2. Recommended minimal P0 scope for M1 review (candidate; not decision)

Candidate P0 closure boundary:
- **Blocking**: P0-09-1 approval/TOCTOU stack (#393->#392->#391->#390->#386->#385->#384), #355 GUI/CLI/evidence stack (#367/#368/#369 + #382 G-1/G-2/G-3/G-4), research boundary #372->#388, replay isolation #389, D1 authenticity decision (#387), D2 R1 residual acceptance, D3 Oracle/Verifier authority decision (25), unified-main #383 audit + #362/#381 refresh.
- **Non-blocking/evidence**: #268 generic guest (existing evidence confirmed); #275 publication delivery (audit complete; M1 acceptance).
- **Deferred with acceptance**: #356/#357/#353 live-AI/provider feature scope and production sandbox; provider re-capture after #366/#370/#371 effective; #275 publication acceptance if M1 places outside P0 closure.
- **Out of scope (P0)**: P1/P2 stacks, Plan 37/Partner Pilot, #275 feature work beyond deferred, production Release approval.

M1 should decide each item with P0_BLOCKING / P0_NON_BLOCKING / DEFERRED_WITH_ACCEPTANCE / OUT_OF_SCOPE, boundary/risk acceptance, and whether P0 closure requires #356/#357 live-AI or #275 publication acceptance. M2 does not decide; no P0 closure is claimed.

## 3. Decision output fields for D4

SCOPE_ITEM, CANDIDATE_CLASSIFICATION, M1_DECISION, DECIDED_BY, DATE, RISK_ACCEPTANCE, REQUIRED_EVIDENCE, EFFECT_ON_P0_CLOSURE, RESIDUALS. For every DEFERRED_WITH_ACCEPTANCE item also require: ACCEPTED_BY, ACCEPTED_AT, RESIDUAL_RISK, REOPEN_TRIGGER (what new evidence, deployment change, or security event reopens P0). Until recorded: PENDING_M1_DECISION; M2 cannot self-accept deferral.


## Decision record link
- See 30-m1-decision-records-2026-12-18.md D4; this analysis remains the M1 support material; P0 remains OPEN pending implementation/merges/unified-main audit; Release NOT_REQUESTED.
