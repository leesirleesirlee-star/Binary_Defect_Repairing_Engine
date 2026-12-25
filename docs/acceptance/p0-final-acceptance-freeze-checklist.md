# P0 Final Acceptance Freeze Checklist (Readiness Structure)

> **CURRENT-STATE SYNC (2026-12-19, post-M1 countersign; authoritative over stale D4-pending lines below):** Current main is 536f67364162817ea2da47d3dcf5670951a5337c (merged #372/#394/#389/#362/#387/#381/#383/#388; #393 merged into the #392 branch, not main; remaining P0-09-1 stack #392->#391->#390->#386->#385->#384). M1 has countersigned D1-D4 for the current non-production P0 scope (#387 comments 7843857469 and 7848007416); **D4 is no longer PENDING** and the older "D4 NOT decided / PENDING_FORMAL_M1_D4" lines below are historical and superseded. D4 accepts the candidate scope classifications with the mandatory correction that #275 is already CLOSED completed (PUBLICATION_DELIVERY MERGED; PUBLICATION_EVIDENCE_AUDIT COMPLETED_WITH_NOTES; M1 ACCEPTANCE RECORDED; #275 CLOSED), and #355 remains P0-blocking until merged-head GUI/CLI parity and G-1..G-4 evidence are complete. #383 audit file is merged via dff3cf90 but findings remain OPEN; #381 is merged. R1 is a production residual accepted only for current non-production P0 (D2; no strong real-time revocation claim) and remains OPEN; production Verified/Support/Release are blocked until R1 and D1 signing/trust-root are implemented. The #387 merge commit message wording is superseded by M1's countersign comment 7848007416. M2 cannot self-approve/merge; current-head approvals remain required. See Plan 44, 30, 32 and #395/#396/#397 for the current review baseline.
>


**Status: DRAFT pre-freeze readiness structure. NOT FROZEN, NOT ACCEPTED, NOT A RELEASE APPROVAL REQUEST. No item below may be marked APPROVED by M2. READY_FOR_REVIEW does not equal APPROVED. Current baseline (2026-12-19 01:45 SGT): main 7fce867309f47ba4b1079fe484271110d1422ff2; #372/#394/#389/#362/#387 merged (merges dfb859be0f2e/8b02c8cf4b/1137ddc1e1/16bdb41a7c6a/7fce867309f4); D1-D3 formally DECIDED by M1 2026-12-18 (#387 comment 7843857469; 30 record); D4 PROJECT_OWNER_DIRECTION_RECORDED / PENDING_FORMAL_M1_D4; R1 OPEN (linearizable authorization boundary implementation required); P0 OPEN; Release NOT_REQUESTED. Historical snapshots retained with their own timestamps (23:00 SGT snapshot main 0d0ce564; 19/20/21 captures); refresh before approval. IMPORTANT: the #387 merge commit message line "D1-D4 countersigned for current non-production P0 scope" is inaccurate for D4; M1 original decision comment and main 30-m1-decision-records-2026-12-18.md are authoritative: D4 is NOT decided and remains PENDING_FORMAL_M1_D4.**

- Date: 2026-12-18 (Asia/Singapore).
- Scope: structure, required evidence fields, current status placeholders, unresolved risks and approval-request draft for final P0 acceptance freeze. No implementation, no approval, no merge, no release.
- Single source for current PR heads/dependencies/CI/status: docs/acceptance/p0-final-acceptance-2026-12-18/19-current-pr-dependency-and-approval-matrix.md (timestamped snapshot; refresh before freeze). Evidence package: #362. P0 package: P0-M1-Review-Package.md. External review: 17/18. P1 audits: p1-capability-lifecycle-regression-audit.md, p1-binary-facts-regression-audit.md, p1-e9-trampoline-research-audit.md, p1-scribe-research-audit.md (#374-#380); P0-09 trust-boundary audit: 16-p0-09-cross-module-audit.md (#383); threat model #387; approval package 20; M1 decision request 22; P0 reconciliation 23; guest evidence audit 24; D3 Oracle analysis 25; audits 26/27/28; unified-main plan 29; M1 decision records 30 (D1-D3 decided, D4 pending); PR list 21; parity audit #382.

## 0. Status vocabulary (only these values)

- NOT_STARTED: work/evidence not yet begun.
- IN_PROGRESS: work underway, no complete current-head evidence.
- BLOCKED: cannot proceed until a dependency/decision/approval is resolved.
- EVIDENCE_PENDING: work exists but current-head CI/review/artifacts/acceptance evidence is missing or stale.
- READY_FOR_REVIEW: current-head evidence is complete for review; **not approved**.
- APPROVED: only an authorized approver may set this for the exact current head after current-head review/approval. M2 never sets APPROVED.

Any head/rebase/merge invalidates prior CI/evidence/approval for that PR; re-capture and re-review before APPROVED. No old-head CI/approval is reused.

## 1. Governance and approval gate

Columns: Item | PR | Current head (refresh) | Base | Current-head CI | Current-head review/approval | Authorized approver/pool | Merge dependency | Status | Evidence link.

| Item | PR | Current head (refresh from #362 19) | Base | Current-head CI | Review/approval | Approver/pool | Merge dependency | Status | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| Legacy GUI live retirement | #358 | 70d72272 | main | green at capture | none current-head | module:infra approval pool M1/M3/M4/M5 | none | READY_FOR_REVIEW (CI/evidence snapshot only; not approved) | 19 matrix |
| Route retirement + capability fail-closed + UI | #359 | c97884d7 | #358 | green at capture | none | module:gui pool | #358 | BLOCKED (depends #358) | 19 matrix; 13 four-surface |
| Four-surface audit | #359 | c97884d7 | #358 | green at capture | none | module:gui pool | #358 | EVIDENCE_PENDING / BLOCKED | 13 |
| P0 live-AI evidence 7/7 | #360 | 44bd6c7f | main | green incl cloud at capture | none | module:infra pool | none | READY_FOR_REVIEW; cloud run 50264568670 binds head; #355/#366 related gaps open | 14; 18 |
| Guard authoring stack | #361 | f2696d29 | main | green at capture | none | module:ai pool | none | READY_FOR_REVIEW; #371 depends on it | 19 |
| Acceptance package/index | #362 | refresh (advances with docs) | main | modules green/test refresh | none | module:infra pool | none | IN_PROGRESS (this checklist and index updates) | 12/17/18/19 |
| ADR docs | #363 | ffb007e1 | main | green at capture | none | module:contract pool | none | READY_FOR_REVIEW | 19 |
| Legacy stack adapter | #364 | 3d47d74b | main | green at capture | none | module:repair pool | none | READY_FOR_REVIEW | 14/19 |
| Charter fixed publication | #365 | e7ab2939 | main | green at capture | none | module:infra pool | none | READY_FOR_REVIEW; M1 publication acceptance pending | 15 |
| Provider metadata capture | #366 | 25810f45 | main | green at capture | none | module:ai pool | none | READY_FOR_REVIEW | 18/19 |
| Outcome integrity inspection | #367 | e08542c0 | #359 | green at capture | none | module:jobs pool | #359 | BLOCKED (depends #359) | 19; PR body |
| GUI CAS revalidation | #368 | 20093c63 | #367 | green at capture | none | module:gui pool | #367 | BLOCKED (depends #367) | 19 |
| Outcome/Evidence CLI | #369 | 9cba3849 | #367 | green at capture | none | module:jobs pool | #367 | BLOCKED (depends #367) | 19 |
| Infra capture integration | #370 | 81801c98 | #366 | modules expected FAIL pending #372; test green | none | module:infra pool | #366 + #372 | BLOCKED | 19; PR body |
| AI capture integration | #371 | 61f0b7f1 | #361 | green at capture | none | module:ai pool | #366 + #361 | BLOCKED (rebase after deps) | 19 |
| Infra dependency governance | #372 | 30a191e9 | main | green at capture | none | module:infra pool | none | READY_FOR_REVIEW (must precede #370 final head) | 19; docs/architecture/infra-live-orchestration-dependencies.md |
| Live-AI design docs | #373 | 92bdf505 | main | green at capture | none | module:infra pool | none | READY_FOR_REVIEW; design only, no orchestration | 19; architecture/live-ai-orchestration-v1.md |
| P1-1 capability audit | #374 | 83104d2d | main | green at capture | none | module:infra pool | none | READY_FOR_REVIEW; P1-1 defect fixed by #375; R1 open | 19; p1-capability audit |
| P1-1 dependency fix | #375 | 127206f1 | main | green at capture | none | module:contract pool | none | READY_FOR_REVIEW | 19 |
| P1-2 binary facts audit | #376 | e24ccf07 | main | modules green/test refresh | none | module:infra pool | none | READY_FOR_REVIEW / EVIDENCE_PENDING (refresh test) | 19; p1-binary-facts audit |
| P1-2 tool-version fix | #377 | 59edadc8 | p1/unified-facts-all | modules green/test refresh | none | module:analysis pool | P1-2 #311-#318 | BLOCKED (stack) | 19 |
| P1-3 E9 audit | #378 | 9c439916 | main | green at capture | none | module:infra pool | none | READY_FOR_REVIEW; G1/G2/G3 open | 19; p1-e9 audit |
| P1-3 call-target fix | #379 | 8c0c3209 | p1/rewriter-backend-poc | green at capture | none | module:repair pool | #320 | BLOCKED (depends #320) | 19 |
| P1-4 Scribe audit | #380 | ec77b0bb | main | modules green/test refresh | none | module:infra pool | none | READY_FOR_REVIEW; G-D3/G-D5/G-D6 open | 19; p1-scribe audit |
| P1/P2 open PRs | #311-#318, #320, #322, #327-#330, #336-#345, #349-#351, #342, #344 etc | see 19 appendix (50 open at capture) | various | captured in 19 | none current-head | per labels | per stack | BLOCKED/NOT_STARTED for acceptance; not in final P0 approval without scope decision | 19 appendix |
| Governance bootstrap | #350 | e93b27ed | contract branch | modules expected M3 bootstrap gate; test green | none | M3 bootstrap | #349 | BLOCKED expected M3 gate | 19 |
| Governance dependency | #372 | 509775cd | main | merged 17:00:23Z (merge dfb859be0f2e) | M1 approved | module:infra pool | none | MERGED; #388/#370 dependency resolved | 22/23; #372 body |

Freeze rule: no APPROVED until an authorized approver reviews the exact final head and CI. #362/#373/#374-#380 docs do not substitute for code approvals.

## 2. Independent verification gate

| Requirement | Required evidence (current final head) | Current state | Status |
|---|---|---|---|
| Contract-derived allowed edits | Frozen Contract/CaseSet, EditManifest/candidate SHA, allowed edit scope, independent edit-boundary check (P1-3 G1; P1-4 G-D5) | #320/#322 research-only; contract-bound derivation not closed; #364 adapter exists; #367 integrity CLI exists pending approval | BLOCKED / EVIDENCE_PENDING |
| Two-Proof Gate | Independent verifier run, behaviour + compliance proofs, Oracle/profile validity, verdict record signature; no candidate self-certification | Verifier baseline merged; P0 closeout current merged-head evidence pending; research PoCs not wired | BLOCKED |
| Independent behaviour proof | Independent proof/verifier, not generator/model self-report; return-address/stack equivalence review for E9 trampoline; Scribe behaviour proof (G-D5) | G2/G-D5 open; docs record no independent proof for research PoCs | BLOCKED / EVIDENCE_PENDING |
| Verifier signature and final Claim | Signed verify claim, verdict_record_sha256, verified_scope, OutcomeV2 claim verified only after persistence/integrity checks | #367/#368/#369 pending approval; GUI/CLI read-only revalidation pending; final merged-head rerun needed | BLOCKED / EVIDENCE_PENDING |

## 3. Outcome and evidence gate

| Requirement | Required evidence | Current state | Status |
|---|---|---|---|
| OutcomeV2 | Schema/semantics valid persisted OutcomeV2, claim/scope/proofs; no rewrites by display | #367/#368/#369 pending approval; tests passed pre-merge; final merged-head evidence pending | EVIDENCE_PENDING / BLOCKED |
| EvidenceBundle | Required for verified claim; schema/immutable/policy/internal bindings checked; #367 integrity; #368 GUI | Implemented in PRs, not merged; old fixtures use real CAS/S1 via helpers | EVIDENCE_PENDING / BLOCKED |
| CAS/hash bindings | Candidate/manifest CAS, S1 legacy source authenticity (where legacy), contract/case-set/capability binding, EvidenceBundle hash | Implemented #367/#368; legacy null policy R1; old provider request IDs not captured retained | EVIDENCE_PENDING |
| ReleaseEnvelope | Only via approved release flow; staged envelope + signature/approval/human release approval; no release requested | No ReleaseEnvelope emitter/approval in this work; release.status not_requested; no release approval requested | NOT_STARTED / BLOCKED (release safety gate) |

## 4. Product path gate

| Requirement | Required evidence | Current state | Status |
|---|---|---|---|
| RepairJobV1 single entry | Admission/job artifacts valid; no second job system; legacy live routes retired | #358/#359 pending approval; #353 design #373; product default live path not implemented | BLOCKED / IN_PROGRESS |
| Jobs Service | Public Jobs CLI (build/verify/execute/inspect/validate) current-head tested | #367/#369 pending approval; local tests pass | BLOCKED |
| GUI/CLI parity | Four-surface audit + negative tests on final merged heads; #355 GUI/CLI parity and four-surface negative audit still to run (next priority) | #359 audit pre-merge; #368/#369 pending; final evidence pending | EVIDENCE_PENDING / IN_PROGRESS |
| Live-AI orchestration | Real provider authoring through Jobs/GUI default path; provider metadata capture/evidence chain effective | Product path NOT IMPLEMENTED (#353 deferred; M1 scope decision pending); capture #366/#370/#371 pending; real over-read deferred | BLOCKED |
| Replay does not call model | Replay/verification uses persisted artifacts; no model call in replay path; tests/audit evidence | Verifier/Jobs baseline replay independent; final orchestration evidence pending | EVIDENCE_PENDING |

## 5. Release safety gate

| Requirement | Required evidence | Current state | Status |
|---|---|---|---|
| Human Release Approval | Explicit authorized human release approval bound to exact release artifacts/digests | NOT REQUESTED; M2 must not request/emit release approval prematurely | NOT_STARTED |
| Signature / deployment record / rollback evidence | Signed release, deployment record, rollback plan/evidence, guest evidence as applicable | NOT STARTED; no release/deployment performed | NOT_STARTED |
| Production SUPPORTED claim | Only after all gates + M1 acceptance; no production SUPPORTED claim otherwise | No production SUPPORTED claim; 7/7 evidence is scoped fixture evidence only | BLOCKED |

## 6. Unresolved risks and promotion gates (must remain open until closed)

| Risk/gate | Source | Required closure | Status |
|---|---|---|---|
| P1-1 R1: capability_attestation.py not wired into production derivation; SUPPORTED unreachable | #374 audit | M1/contract decision + future approved integration; fail-closed now | BLOCKED (residual, by design) |
| P1-2 R1 (same attestation residual) + O1 no explicit tri-state enum | #376 audit | Future schema version/policy; no blocking defect now | BLOCKED (residual) |
| P1-3 G1 caller-supplied site, no frozen Contract binding | #378 audit | Contract-bound site/scope derivation before promotion | BLOCKED |
| P1-3 G2 no independent verifier/behaviour proof; return-address/stack semantics review | #378 audit | Independent two-proof/verifier + semantic equivalence proof before any claim | BLOCKED |
| P1-3 G3 no explicit Go/No-go promotion checklist | #378 audit | Add promotion gate before production | BLOCKED |
| P1-4 G-D3 missing model/prompt/error/compiler provenance + contract/fixture identity | #380 audit | Provenance chain before promotion | BLOCKED |
| P1-4 G-D5 plan-declared ranges + structural validity argument only | #380 audit | Contract-bound ranges + independent behaviour/two-proof verification | BLOCKED |
| P1-4 G-D6 no explicit promotion Go/No-go | #380 audit | Explicit gate before production | BLOCKED |
| Legacy null-capability policy | #359/#367/#368 | M1 owner policy decision (S1 mapped evidence currently required) | BLOCKED pending M1 |
| Oracle expiry/revocation policy | cross-cutting | M1 D3 decided 2026-12-18: Oracle only declared criterion; M3 verifier sole final claim writer; expired/invalid Oracle/ValidationRecord -> ORACLE_INVALID/NEEDS_REQUIREMENTS, never Verified; current OracleProfileV1 has no expiry field; ADR/interface policy and expiry/revocation implementation remain follow-up PRs; no production expiry/revocation claim | DECIDED (D3 policy); IMPLEMENTATION PENDING |
| #353 default live_model objective vs scope | #353/#373 | D4 scope decision pending (M1); candidate deferral only | PENDING_FORMAL_M1_D4 |
| Old provider request IDs/response_sha256 limitations | #360/#362 18 | Real over-read re-call after #366+#370+#371 effective; no backfill | EVIDENCE_PENDING |
| Real over-read re-call (7 fixtures) | 18 readiness | Execute only after capture integration effective/merged; new cloud run/provenance; no old data reused | NOT_STARTED / BLOCKED |
| #275 publication acceptance | #365/#394 | #365 delivery merged; #394 checker cleanup merged 8b02c8cf4b; evidence audit COMPLETED; P0 scope acceptance D4 pending | PENDING_FORMAL_M1_D4 |
| #350 M3 bootstrap gate | #350 | M3 governance approval | BLOCKED expected |
| P0-09-2 verifier signature implementation | #387 merged 7fce867309f4; D1 decision in 30 | D1 DECIDED by M1 2026-12-18: Option B + D-E phased gating; Ed25519 + domain-separated canonical payload; M1 trust policy/signer/trust-root, M3 signing-key custody + signing/verification implementation, M2 contract/Jobs/GUI/CLI integration; implementation, key lifecycle, schema/migration, tests and approvals remain required; no production Verified/Release | DECIDED (D1); IMPLEMENTATION PENDING |
| M1 decision records (D1-D4) | 30-m1-decision-records-2026-12-18.md (main 16bdb41a/7fce8673) + #387 D1 record (merged 7fce867309f4) | D1-D3 formally DECIDED by M1 (@leesirleesirlee-star) 2026-12-18 (#387 comment 7843857469; 30 record); D4 PROJECT_OWNER_DIRECTION_RECORDED / PENDING_FORMAL_M1_D4; R1 OPEN (linearizable revocation implementation required); no PR approval/production Verified/Release; P0 OPEN | D1-D3 DECIDED; D4 PENDING; NOT APPROVED |
| Unified-main audit plan | 29-unified-main-final-audit-plan.md (main) | PENDING after authorized merges; nine P0 gates + #383 final audit + P0 closure table; not an audit result | PENDING; NOT APPROVED |
| M2 audits 26/27/28 | 26 publication evidence audit / 27 provider capture boundary / 28 D4 scope impact candidate classification (#362 merged 16bdb41a) | #275 delivery MERGED; evidence audit COMPLETED (checker note resolved by #394 merged 8b02c8cf4b); P0 scope acceptance D4 pending; provider_request_id not_captured all 7/over-read response_sha256 not_captured/capture PRs open; D4 candidates only; P0 OPEN; production sandbox NOT CONFIRMED; Release NOT_REQUESTED | D4 PENDING_FORMAL_M1_D4 / READY_FOR_REVIEW; NOT APPROVED |
| D3 Oracle decision support | 25-d3-oracle-authority-impact-analysis.md + 24 guest audit (main) | D3 DECIDED by M1 2026-12-18: Oracle authority limited to declared behavioural criterion/profile on frozen CaseSet; M3 Independent Verify sole final claim writer; failure/expired Oracle semantics fail closed; Oracle expiry/revocation implementation and ADR/interface policy remain follow-up; no production SUPPORTED capability; production sandbox NOT CONFIRMED | D3 DECIDED; IMPLEMENTATION PENDING |
| Guest/sandbox evidence audit | 24-guest-sandbox-evidence-audit.md (#362 @ 8713d270) | GUEST_CLOUD_ACCEPTANCE_CONFIRMED (#360 cloud run 50264568670 7/7; open); GENERIC_GUEST_ACCEPTANCE_CONFIRMED (#268 real root-guest/cgroup/Lima-VZ); PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED NOT CONFIRMED (M1 D1/D3/D4) | OPEN / EVIDENCE_PENDING; NOT APPROVED |
| P0 baseline reconciliation | 23/22/24/25 + 19/20/21 live snapshot (main 16bdb41a/7fce8673) | D1-D3 DECIDED; D4 PENDING_FORMAL_M1_D4; R1 OPEN; #275 delivery merged/#394 merged, publication P0 scope D4 pending; #268 evidence confirmation; remaining P0-09-1 stack/#355/#388/#383 per dependency; P0 OPEN | READY_FOR_REVIEW; NOT APPROVED |
| Final approval evidence package (#392->#384 stack + #388/#389) | 20-final-approval-evidence-package.md (#362 @ 4de2f1c1) | Review exact current heads; #392->#391->#390->#386->#385->#384; #372->#388; #389 independent; P0-09-1-R1 revocation race residual | READY_FOR_REVIEW (evidence only; NOT APPROVED) |
| P0-09-1 approval enforcement only at GUI /start; public Jobs execute-s1 / low-level apply helpers have no approval check | #383 P0-09 audit | Enforce approval at Jobs execution boundary or restrict execute-s1; add tests; separate PR/decision | OPEN / BLOCKED |
| P0-09-2 verifier signature / authenticity | #387 merged; D1 decision in 30 | D1 DECIDED (Option B + D-E phased gating/Ed25519; M1/M3/M2 roles); implementation/trust-root/key lifecycle/verification/migration PRs and tests pending; current evidence unsigned/non-production; single-point local artifact forgery risk remains until implementation | D1 DECIDED; IMPLEMENTATION OPEN |
| P0-09-4 replay-no-model dedicated transport assertion gap | #383 P0-09 audit | Add transport-not-invoked replay test | OPEN / audit gap |
| #382 parity G-1 GUI job-mismatch dedicated test; G-2 Oracle expiry; G-3 final merged-head; G-4 legacy policy | #382 parity audit | Final merged-head audit + GUI regression + M1 policies | EVIDENCE_PENDING / BLOCKED |
| P2/Plan 37/Partner Pilot | Plan 37 | Explicit M1 scope/sequence; not started | NOT_STARTED |
| #355 GUI/CLI parity/four-surface negative audit | next priority | Run final audit; evidence current-head | NOT_STARTED |

## 7. Approval request package draft (NOT A REQUEST; M2 does not self-approve)

Request status for all items: NOT_REQUESTED / PENDING_REVIEW (no formal approval requested; reviewers may be assigned). Final approval list at freeze = all still-unmerged PRs in the delivery scope, using exact final heads from a refreshed 19 matrix. Current groups:

| Group | PRs (current heads in 19) | Required approval pool/roles | Prerequisites | Evidence links | Request status |
|---|---|---|---|---|---|
| Base dependency stack | #358, #359 | module:infra/gui pools; authorized approvers | #358 -> #359 | 19; 13 | NOT_REQUESTED |
| Outcome/GUI/CLI | #367, #368, #369 | module:jobs/gui pools | #358 -> #359 -> #367 -> (#368,#369) | 19; PR bodies | NOT_REQUESTED |
| Provider metadata/capture | #366, #370, #371 | module:ai/infra pools | #366 -> #370; #366 -> #361 -> #371; #372 -> #370 | 18/19 | NOT_REQUESTED; #370 blocked by #372 |
| AI authoring stack | #361 | module:ai pool | #366 relation for #371 | 19 | NOT_REQUESTED |
| Acceptance/design/evidence docs | #362, #363, #365, #373 | module:infra/contract pools | independent after review | 12/15/17/18/19 | NOT_REQUESTED |
| Evidence/adapter | #360, #364 | module:infra/repair pools | independent | 14/19 | NOT_REQUESTED |
| Governance | #372, #349, #350 | module:infra/contract pools; M3 for #350 | #372 -> #370; #350 M3 bootstrap | 19 | NOT_REQUESTED |
| P1 audits/fixes | #374, #375, #376, #377, #378, #379, #380 | module:infra/contract/analysis/repair pools | P1-2 #377 after #311-#318; #379 after #320 | 19; P1 audit docs | NOT_REQUESTED |
| P1/P2 open stacks | #311-#318, #320, #322, #327-#330, #336-#345, #349-#351, #342, #344 | per-module pools | per stack/dependency chain | 19 appendix | NOT_REQUESTED |

Release Approval: NOT REQUESTED and must not be requested until all P0 gates + M1 acceptance are complete. Product policy decisions (M1) are separate from code PR approvals; a code approval does not approve product scope/policy.

## 8. Freeze procedure (future; not executed here)

1. Refresh 19-current-pr-dependency-and-approval-matrix.md and 12-governance-baseline.json at the exact candidate freeze time; capture all open PRs, final heads, bases, CI and review state.
2. Rebase/merge stacked PRs in dependency order; rerun full CI and required cloud/evidence runs on final heads; obtain current-head approvals; remove merged PRs from pending list.
3. Close or explicitly accept each unresolved risk/gate in section 6 by authorized decision; update statuses; no PASS without evidence.
4. Only then mark READY_FOR_REVIEW/APPROVED as authorized, freeze the package, and request M1 final acceptance/release decision. M2 never self-approves/merges and never issues release approval.
