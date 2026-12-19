# D4 Scope Impact Analysis (M1 decision support; candidate classifications only)

**Status: M1 decision support; D4 is now COUNTERSIGNED by M1 for the current non-production P0 scope (#387 issue comment 7848007416, 2026-12-19 01:25 SGT). The candidate classifications below were accepted by that D4 countersign for the current non-production P0 scope, with the mandatory #275 correction. #355 remains P0-blocking until merged-head parity/G-1..G-4; R1 remains a production residual; no production sandbox/live-AI/Verified/Release claim; P1/P2 tracked separately. See 30 and 32.**

- Date: 2026-12-18 23:15 Asia/Singapore; baseline main 0d0ce564867d.
- Sources: 22 D4, 23 P0 reconciliation, 24 guest audit, 25 D3 analysis, 26 publication audit, 27 provider capture audit, #353/#355/#356/#357 issues, #360-#383 PRs, P1/P2 stacks.

## 1. Candidate classification matrix (M1 decides)

Legend: P0_BLOCKING = required before P0 closure; P0_NON_BLOCKING = evidence/acceptance item, not blocking code closure if M1 accepts scope; DEFERRED_WITH_ACCEPTANCE = explicitly deferred with M1 risk acceptance; OUT_OF_SCOPE = tracked outside P0 (P1/P2/other).

| Item | Current technical state / evidence | Unmet conditions | Candidate classification | Impact/risk if deferred/accepted |
|---|---|---|---|---|
| #268 generic guest / real Linux guest | Issue closed; 24 audit: GUEST_CLOUD_ACCEPTANCE_CONFIRMED (#360 open; 7/7 cloud), GENERIC_GUEST_ACCEPTANCE_CONFIRMED (#268 real root-guest/cgroup + Lima/VZ + WS2d evidence) | PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED NOT CONFIRMED (trust root, deployment equivalence, hardware attestation, M1 D1/D3) | #268 generic guest: **P0_NON_BLOCKING** (evidence sufficient for #268 scope); production sandbox: **DEFERRED_WITH_ACCEPTANCE** (M1 D1/D3/D4) | Accepting generic guest does not certify production sandbox; deferring production sandbox limits production Verified/Release claims |
| #275 Charter publication | #365 merged; 26 audit: PUBLICATION_EVIDENCE_AUDIT COMPLETED_WITH_NOTES; delivery/source/PDF hash/link integrity verified; M1 independently verified PDF and closed #275 on 2026-12-18 | PUBLICATION_DELIVERY MERGED; PUBLICATION_EVIDENCE_AUDIT COMPLETED_WITH_NOTES; M1 ACCEPTANCE RECORDED; #275 CLOSED; #394 checker-limitations follow-up | **P0_NON_BLOCKING / ACCEPTED** per M1 D4 countersign (comment 7848007416) | Do not reopen/auto-close P0 scope; #394 checker cleanup remains follow-up |
| #355 GUI capability/evidence + legacy route | #359 merged; #367/#368/#369/#382 open; #383 audit file merged via dff3cf90 (main 536f6736 after #388); findings OPEN; G-1 test added (#368 d5e79553); G-2/G-3/G-4 open | #367/#368/#369 merge + unified-main parity G-3; G-2/G-4 M1; #355 issue still open | **P0_BLOCKING** | M1 D4 countersign explicitly keeps #355 P0-blocking until required merged-head parity/G-1..G-4 evidence is complete; #383 file merge is not final acceptance |
| #356 live-AI authoring 7 fixtures | #361 open; #360 cloud evidence 7/7; #353 live orchestration not implemented; #373 design docs open | #361/#360 merge/acceptance; #356 scope; real provider re-capture; D4 | **DEFERRED_WITH_ACCEPTANCE** (candidate) or P0_BLOCKING if M1 requires live authoring in P0 | Deferring keeps product live authoring not complete; must label not implemented, no production live claim |
| #357 provider capture/cloud/verifier evidence | #360 open; #366/#370/#371 open; #372 pending; 27 audit: provider_request_id not_captured, over-read response_sha256 not_captured | #366/#370/#371 merge + #372; new real cloud re-capture; over-read metadata; production guest evidence | **DEFERRED_WITH_ACCEPTANCE** (candidate; provider capture feature/code deferred) or P0_BLOCKING if M1 requires complete provider metadata | Old evidence cannot be backfilled; production Verified trust chain depends on D1/D3; #275 publication independent |
| #353 live AI generalisation | Open issue; #373 docs-only design; no product orchestration implemented | Implementation/scope decision; M1 D4 | **DEFERRED_WITH_ACCEPTANCE** (candidate) | Treat design docs as not implementation; no product live claim |
| Production Sandbox / guest trust root | 24: NOT CONFIRMED | M1 D1/D3/D4; deployment equivalence; hardware/remote attestation; trust-root/key lifecycle | **DEFERRED_WITH_ACCEPTANCE** (candidate; separate production gate) | Must not merge with generic/cloud confirmations; governs production Verified/Release |
| P1 tracks #300/#310/#319/#321 (PRs #311-#318, #320/#322, #374-#380, #351) | Open P1 PRs/audits; #374/#375 merged | Independent P1 approval/merge; not P0 blockers per current #362 scope unless M1 says otherwise | **OUT_OF_SCOPE** for P0 closure (tracked P1/P2) | Do not silently drop; do not count P1 PRs as P0 closure; final approval list still includes open PRs if in delivery scope |
| P2 tracks #323-#335 (PRs #327-#330, #336-#345, #349-#351) | Open P2/P1 PRs; some approvals old base | Independent P2/P1 scope/approval; not P0 blockers | **OUT_OF_SCOPE** for P0 closure (tracked P1/P2) | Same as above; final approval list excludes from P0 claim but includes if user seeks all PR approvals |

## 2. Recommended minimal P0 scope for M1 review (candidate; not decision)

Candidate P0 closure boundary:
- **Blocking (remaining)**: P0-09-1 approval/TOCTOU stack (#392->#391->#390->#386->#385->#384; #393 merged into #392 branch), #355 GUI/CLI/evidence stack (#367/#368/#369 + #382 G-1..G-4), unified-main #383 audit findings; #388 research boundary merged (536f6736), #389 replay isolation merged, #387 D1 authenticity decision, D2 R1 production residual, D3 authority, #275 publication CLOSED completed, #381/#383 audit files merged. D4 countersigned for current non-production P0 scope; #355 remains P0-blocking.
- **Non-blocking/evidence**: #268 generic guest (existing evidence confirmed); #275 publication delivery (audit complete; M1 acceptance).
- **Deferred with acceptance**: #356/#357/#353 live-AI/provider feature scope and production sandbox; provider re-capture after #366/#370/#371 effective; #275 publication acceptance if M1 places outside P0 closure.
- **Out of scope (P0)**: P1/P2 stacks, Plan 37/Partner Pilot, #275 feature work beyond deferred, production Release approval.

M1 should decide each item with P0_BLOCKING / P0_NON_BLOCKING / DEFERRED_WITH_ACCEPTANCE / OUT_OF_SCOPE, boundary/risk acceptance, and whether P0 closure requires #356/#357 live-AI or #275 publication acceptance. M2 does not decide; no P0 closure is claimed.

## 3. Decision output fields for D4

SCOPE_ITEM, CANDIDATE_CLASSIFICATION, M1_DECISION, DECIDED_BY, DATE, RISK_ACCEPTANCE, REQUIRED_EVIDENCE, EFFECT_ON_P0_CLOSURE, RESIDUALS. For every DEFERRED_WITH_ACCEPTANCE item also require: ACCEPTED_BY, ACCEPTED_AT, RESIDUAL_RISK, REOPEN_TRIGGER (what new evidence, deployment change, or security event reopens P0). Until recorded: PENDING_M1_DECISION; M2 cannot self-accept deferral.


## Decision record link
- See 30-m1-decision-records-2026-12-18.md D4 (countersigned, comment 7848007416); this analysis remains M1 support material; #275 CLOSED completed; #355 remains P0-blocking; R1 production residual; P0 remains OPEN pending implementation/merges/unified-main audit; production Verified/Release blocked; Release NOT_REQUESTED.

## D4 formal decision input (prepared 2026-12-19; DECIDED by M1 countersign comment 7848007416)

This section is retained as the M1 decision input. M1 has now countersigned D4 for the current non-production P0 scope in #387 issue comment 7848007416 (2026-12-19 01:25 SGT), accepting the candidate classifications for #268, Production Sandbox, #355, Live-AI/provider and P1/P2, with the mandatory #275 correction and with #355 remaining P0-blocking. Deferred-with-acceptance items remain residual/open, not silently closed; production Verified/Supported/Release remain blocked. Exact-head approvals and unified-main acceptance remain separate.

| SCOPE_ITEM | Candidate classification | Evidence/status at input | Key boundary / required M1 decision |
|---|---|---|---|
| P0-09-1 Approval/Strategy stack (#384-#393) | P0_BLOCKING | #393 merged into #392 branch; remaining stack #392->#391->#390->#386->#385->#384 open | must merge remaining stack in order #392->#391->#390->#386->#385->#384 after #393; current-head approvals; strategy_bytes not R1 |
| R1 linearizable revocation (D2) | P0_BLOCKING candidate | R1 OPEN; design 31; no atomic boundary/permit implementation yet | M1 D2 requires implementation/tests/approvals; separate PR after #384; cannot close R1 via stack |
| #355 GUI/CLI/Evidence (#367/#368/#369) | P0_BLOCKING | #367 updated to main; #368/#369 base old #367; #382 G-1..G-4 pending | merge/order, unified-main four-surface parity, G-2/G-4 governance limits |
| #388 Research Boundary | MERGED | merged to main 536f6736 (after dff3cf90); external formal stores limitation remains | merged; final validation only |
| #389 Replay Isolation | COMPLETED | merged 1137ddc1e1 | legacy replay sentinel; future strategy replay still needs sentinel |
| D1 Verifier signature (#387) | governance decided; implementation separate | #387 merged 7fce8673; Option B + D-E gating; Ed25519; M1/M3/M2 roles | production Verified/Release blocked until D1 implementation/approval; no production capability admitted |
| #268 Generic Guest | P0_NON_BLOCKING candidate | real root-guest/cgroup/Lima-VZ evidence; issue closed | accept limited guest evidence; does not prove production sandbox |
| Production Sandbox | DEFERRED_WITH_ACCEPTANCE candidate | NOT_CONFIRMED; trust root/hardware attestation absent | if deferred record accepted_by/at/risk/reopen; if blocking, implementation plan required |
| #275 Charter Publication | P0_NON_BLOCKING / DEFERRED candidate | delivery #365 merged; audit COMPLETED; checker #394 merged | separate delivery/audit/P0 scope acceptance; do not auto-close P0 scope |
| #353 Live-AI | DEFERRED_WITH_ACCEPTANCE or P0_BLOCKING | product default Live-AI not implemented; design #373 docs | decide whether product default Live-AI is in this P0; 7/7 cloud not enough for full scope |
| #356 Guard Class | synchronized with #353 | partial capability/integration; #361 open | decide P0 scope with #353 |
| #357 Provider Provenance | DEFERRED_WITH_ACCEPTANCE candidate | response_sha256 6/7; over-read-01 not_captured; provider_request_id 7/7 not_captured; #366/#370/#371 open | if deferred record risk/reopen; if P0, new real provider re-capture required (no backfill) |
| #382 G-1..G-4 | part of #355; G-3 requires unified main | G-1 test added #368; G-2 Oracle expiry policy D3 decision but mechanism pending; G-4 legacy policy D4 | G-2/G-4 must be explicitly accepted or implemented; G-3 run on unified main |
| P1/P2 tracks | OUT_OF_SCOPE candidate for P0 | open/separate approval track | keep tracked; not silently closed; M1 confirms P0 scope boundary |
| Release | NOT_REQUESTED | independent human authorization | not part of P0 closure; no release approval granted |
