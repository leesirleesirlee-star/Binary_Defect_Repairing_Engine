# 37 — Project closeout execution backlog and release gates

> **Current-state pointer (2026-12-25):** see [plan/45 — Current project state 2026-12-25](45-current-project-state-2026-12-25.md); this dated Plan 37 snapshot/backlog is preserved as history and is not rewritten here.
> **Historical 2026-12-25 refresh (superseded by Plan 45):** an earlier #342 refresh drafted a 2026-12-25 16:25 SGT snapshot before Plan 45 merged; it is **not** current state and is not duplicated here. For current state use Plan 45; for dated 2026-12-24 history see [plan/44](44-current-state-snapshot-2026-12-24.md) and [plan/44b](44-current-state-snapshot-2026-12-24b.md). The historical snapshots below are preserved with their stated cutoffs.

## Historical snapshot (2026-12-24, 02:10 SGT; superseded by Plan 45; preserved)

**Live facts (GitHub, 2026-12-24 02:10 SGT):** main 4263e242be7c7a8a7ded3658debcb56c81701d6f; 70 open PRs; 28 open non-PR issues. **Merged:** #415 be5dca2 (P0-09-1 DAG), #419 2fd475d4 (P0-8 residual register + validator; D-03-EX-02), #423 4263e242 (GUI job-bound Outcome binary + P0 residual four-surface; D-03-EX-03; GUI-only 6 files). **Pending M1 exact-head review (0 formal reviews):** #414 Service Guard Head 5db5ab71 / Base main 4263e242 / CI 51387405213 success; #448 CompilerRuntimeSnapshotV1 Head 1943914c / Base stack parent #447 1566840d / CI 51388319429 success; #461 #438 Jobs successor Head f9c4f7a7 / Base main 4263e242 / CI 51389586775 success. **Docs/evidence synced:** #455 Head a168c6f6 / CI 51402587557 success, status DECIDED (D1–D7 comment 7999667354; scope only minimum Jobs Service Guard); #420 Head d4e2a55d / CI 51399609269 success, marked historical/superseded by #455; #417 Head b821068e (Wave 5A archive current-state mapping rev4; CI pending at snapshot); #454 Head ff2980d3 / CI 51399631884 success (workflow proposal for Owner/M1; real main capture still BLOCKED); #460 Head 9ea835d3 (legacy isolation matrix; CI pending at snapshot); #462 Head be46f552 / CI 51403024288 success (strict fail-closed routing; preview=1 semantics decision requested from M1); #429 Head e882d284 (read-only replay redesign, D6; CI pending at snapshot). **M1 decisions:** D1–D7 (#455 7999667354) and snapshot (#448 7999704790) are decided; implementation submitted does not equal acceptance. **CLJ1:** conflict audit written (clj-reconciliation-2026-12-24/P0-5_CLJ1_CONFLICT_AUDIT.md); #449–#453 still base on old #448 36410187; #451 duplicate CompilerManifestV1 and V1/V2 mutations must be replayed onto V2/V3; #450/#452 bypass #414 guard and need guard integration; #414 must land before #450/#452; #448 gate NOT cleared. **GUI:** #424–#428 still on old stack; #438 GUI successor not created; #461 carries Jobs; #442–#444 M1-owned P1 docs parked pending M1 written P1 write authorization; #418 untouched. **Replay:** #429 read-only redesign local/pushed; #430–#437 not yet adapted; D6 read-only is binding. **P0-10:** production Trust Root/key/Release still Owner/M1 BLOCKED. **D-03:** ACTIVE, temporary, P0-only; D-03-EX numbering/ledger by M1. **P0-8:** register 18/9/4/5, 36-case denominator and R001–R010 m1_acceptance PENDING unchanged; #423 merge is not P0-8 acceptance; P0 Gate A–E not passed. **#354** still OPEN; #355 CLOSED is not completion. **#300** capability registry: design/consumer gap remains; no new SUPPORTED claim; ET_EXEC S1 EXPERIMENTAL, PIE stripped UNSUPPORTED. **ADR-0019** not effective; **R1 #395 D4** separate from R-W2 D1–D7 and not complete. **P1/P2** tools/validators/evidence remain gated by M1/M4/Owner approvals; no production SUPPORTED, real benchmark holdout, self-evolution, training or partner-pilot claim.

**Status taxonomy:** IMPLEMENTED / PR_OPEN / CI_GREEN / COMMENTED / APPROVED / MERGED / M1_ACCEPTED / PRODUCTION_VERIFIED / SUPPORTED remain separate. CI green, local tests, D-03-EX candidates and posted reports are not M1 approval/acceptance or production claims. No open item below is claimed accepted; M1 exact-head review and Owner decisions remain authoritative. Evidence for this snapshot: round-2026-12-24a plus teammate outputs (pr417/docs-sync/legacy-gui/replay/clj-reconciliation-2026-12-24).

---

## Historical snapshot (2026-12-23d; preserved)

**Live facts (from GitHub):** main 505f19150bdd4e3be09a1f439fe643ffe2d06170; 70 open PRs (M2 65 / M1 5); 28 open non-PR issues. **#355 is CLOSED** (GUI acceptance/four-surface is not thereby complete; historical "355 remains OPEN" text is superseded). #409/#421/#422 are MERGED; #412/#413 are closed superseded; #457/#458 merged. **#459 D-03 is ACTIVE** (temporary M1+M2 P0 execution/Critical review exception; expires earlier of M4 return or 2026-12-31 23:59:59 SGT; no CODEOWNERS/ruleset/approval-pool change). #414 OPEN/incomplete (CLI approval only; direct service bypass remains; base behind); #423 OPEN/mergeable dirty (rebase/single-module pending; #422 dependency merged); #454 OPEN (base behind; provenance v2 implemented, real API capture pending; api_capture_verified is not trusted attestation); #455 OPEN/status:deferred (D1-D7 WAIT_M1_DECISION; reference only); #415 OPEN (DAG refresh pending; base 505f191); #342 is this unmerged PR (base updated; M4 old review dismissed, not reusable); #418 M1-authored, COMMENTED only; #438 M1-authored, cross-module, CI failed, split/takeover pending; #445-#453 OPEN with 0 formal reviews; #300 OPEN (design done, contract slice pending); #348's M3-exclusive wording is historical/superseded by D-01A/D-03; #439-#441/#442-#444 M1-authored docs pending D-03/M1 handling (#442 head changed, old review not reusable).

**Operational approval:** all PRs seek formal approval only from M1; M1 must review the exact final Head; M2/M1 never self-approve; old-head approvals not reused. Formal CODEOWNERS pool (M1/M3/M4/M5), protect-main, required checks and branch protection unchanged; D-03 does not change governance configuration. Every Critical P0 PR using D-03 requires M1-recorded D-03-EX (id, exact Head/Base, CI, M1 evidence, Critical gap, accepted residual); none claimed until M1 records it.

**Status taxonomy:** IMPLEMENTED / PR_OPEN / CI_GREEN / COMMENTED / APPROVED / MERGED / M1_ACCEPTED / PRODUCTION_VERIFIED / SUPPORTED are separate; no open item is claimed merged/approved/M1-accepted/production-verified/SUPPORTED by this snapshot. Plan 37 remains an execution backlog, not acceptance evidence.

---

## Historical snapshot (2026-12-23b; preserved)

**Main:** cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0. **Open PRs:** 75 (M2 68 / M1 7). **Open non-PR issues:** 28. **Queue triage (2026-12-22):** 5 queue units / 25 PRs, 14 deferred, 29 parked, 16 closed-not-merged. This snapshot is a dated tracker input, not approval, merge, P0 acceptance or production support.

**Status taxonomy (do not collapse):** each item is tracked separately as implementation / PR open / exact-head CI green / review COMMENTED / review APPROVED / merged / M1 accepted / production verified. Only GitHub/live records establish the first seven; only M1 acceptance and Owner/security authorization establish acceptance/trust-root claims; none of the open P0/P1/P2 items below is claimed as merged, M1-accepted, production-verified or production SUPPORTED.

| Area | Current state (2026-12-23b) | Not claimed / next gate |
|---|---|---|
| CLJ1 #445–#453 | 9 PRs open; ADR-0020 fixed; exact-head test/modules green; 0 formal reviews; 2026-12-23b packet frozen | Not approved/merge-ready; needs final-head non-author Code Owner review and sequential merge |
| P0-8 #409/#417/#419/#421/#422/#423/#454 | Open; #454 provenance V1 implemented (new head); #419 register not merged; #422 M1 COMMENTED Critical dual-review clarification WAIT_M1 | Not accepted; clean-main rerun and M1 residual acceptance pending; #423 depends #422 |
| R-W2 #414/#420/#455 | #414 CLI-only; #420 one-page proposal; #455 reference hardening (new head) still WAIT_M1_DECISION/status:deferred; #415/#416 deferred | R-W2-01/R-W2-02 not fixed; no production service guard/durable claim/exactly-once claim |
| GUI #418/#424–#428/#438 | #418 COMMENTED review + fail-closed prep; #424–#428 stack open; #438 cross-module CI failing and real-machine partial | #355 not closed; #438 split waits M1 written confirmation; real-machine interactive file picker/upload/screen reader not run; no self-approval |
| Replay 6D #429–#437 | #429/#430 core open; #431–#437 deferred; 2026-12-23b dependency review | Fixture replay is not real Job/Outcome/Release acceptance; 6D-4..6D-7 not implemented |
| P0-10 Trust Root | Existing Ed25519 KeyRegistry/EvidenceBundle/ReleaseEnvelope/CapabilityTrustRootV1; 2026-12-23b operational design + negative-test prototype | PolicyApproval TrustContext/root/Owner key custody/authoritative revocation not provisioned; production BLOCKED |
| P1 #197 | Preregistration V2 frozen (2026-12-23b); original positive 8/10, negative 0/10 audited | Not approved; no experiment run; 8/10 not cross-binary/class generality; sealed holdout/4 arms pending |
| P1/P2 other | #300/#326/#325/#310/#324/#323/#243/#319/#321/#331–#335 etc. remain open; parked/deferred as triaged | No production SUPPORTED, real evolution, training or partner pilot claim; M4 analysis/ai/audit ownership respected |
| Governance | #422 WAIT_M1_CLARIFICATION; #442–#444 COMMENTED only with body/BOM fixes pending M1; #412/#413 awaiting M1; #405 PROPOSED/BLOCKED/NOT EFFECTIVE; #287/plan/37 refreshed | M2 no self-approval/merge; no ruleset/CODEOWNERS/module change; #405 not authority |

**Snapshot evidence:** local evidence directories round-2026-12-23b, clj1-final-review-2026-12-23b, p0-8-provenance-v1-2026-12-23b, rw2-formal-conformance-2026-12-23b, pr418-fail-closed-2026-12-23b, pr355-parity-matrix-2026-12-23b, replay-6d-dependency-2026-12-23b, p0-10-trust-root-design-2026-12-23b, prereg-v2-197-freeze-2026-12-23b.

---

**Status:** execution plan, 2026-12-16. This document decomposes the approved direction in [plan/34](34-generality-delivery-plan.md) and records the P0 backlog and release gates. **Its 2026-12-16 18:39 SGT state snapshot is retained as a historical snapshot and is superseded by the 2026-12-18 status note below.** Plan 37 remains the execution backlog and release-gate plan, not current PR/approval status; plan/43-p1-p2-acceptance-matrix.md (added by PR #344, merged separately) is the current dated P1/P2 batch-review snapshot, [plan/35](35-evidence-ledger.md) is canonical for evidence denominators, and live GitHub heads/CI/reviews/approvals are authoritative. This document is not evidence that open work, production isolation, generality or a pilot exists, and it is **not** an acceptance claim.
**Execution lead:** M2 under the 2026-12-15 project-owner direction.
**Module ownership:** each implementation PR is owned by exactly one module/seat; cross-module integration is coordinated through public interfaces and M1 review.
**Historical state snapshot (2026-12-16 18:39 SGT — superseded, retained for audit):** main was `63264f1e50c6a5a05835848edde3289eaa5063d4`; the former WS2b-3/4 and WS2c-preparation stack #268–#273 was merged (main commits `6c6e2d0`, `7594460`, `5ed2336`, `1bd37b6`, `2c5141b`, `63264f1`); the P0 implementation PRs #288–#298 were open and the WS2d E2E work (#284) was in progress. Re-check GitHub for live PR heads, CI and approval records; this snapshot asserts neither approval nor acceptance.
**Parent design:** [plan/36](36-legacy-api-compatibility-boundary.md).
**Current status (2026-12-18 SGT):** P0 implementation is complete on main `6e0f8e3b`: #268–#274 and P0 PRs #288–#299 are merged; P0 issues #275–#287 remain open administratively for owner acceptance. P1-1 core is complete on main `db8c259`: #301 `c52e422`, #302 `c746ba3`, #308 `9502e7d`, #303 `15cf573`, #304 `aed7cb0`, #305 `4d9aa0b`, #306 `0e61d07`, #307 `c180e2a`, #309 `c77ee49`, #346 attestation follow-up `f225c34`, and #347 #198 correction `db8c259` are merged; no P1-1 PRs remain open. #346 remains issuer-signed verification primitives only (no production trust root, sealed evaluation or admission wiring; no production SUPPORTED claim). At the 2026-12-18 snapshot 27 P1/P2 PRs are open: P1-2 stack #311–#318 plus acceptance follow-up #351; standalone P1/P2 PRs; governance #349/#350. #349 (`bf837e8`) was rebased onto main `db8c259` ; #350 (`e93b27ed`) is based on #349, with test job green and modules expected to fail until M3 approves its current head (self-protection bootstrap); #351 (`a4e67d0f`, based on #318) includes spec-threshold extended section numbering (SHN_LORESERVE 0xff00, cap 65536), section0 SHT_NULL validation and SHN_UNDEF handling. P1-2 stack #311–#318 and #351 were restacked onto main db8c259 (new heads: #311 987f1a02, #312 c7f21730, #314 41614a3d, #315 22908d4b, #316 88eb019f, #317 7e3a43ce, #313 ad6bc080, #318 c7dd9ffa, #351 2405a40a; tests/analysis 201 passed 1 skipped; full host suite 2400 passed, 7 skipped, 23 deselected, 123 subtests passed; current-head approvals pending). P0 implementation PRs are merged, but P0 acceptance/closeout is NOT complete: #360 (head 6e3abcba; cloud-acceptance run 50246974972 success, 7/7 verified by independent verifier on GitHub x86_64; provenance-binding; earlier run 50245428823 superseded), #361 (head f2696d29), #364 (head 3d47d74b) and #366 (head 25810f45; provider response metadata capture; existing request IDs remain not_captured) are open; #358 (head 70d72272), #359 (head c97884d7; B6/B7 four-surface audit 20 tests + app 294 passed + 123 subtests; two real GUI defects fixed; explicit OutcomeV2 CLI/Oracle-expiry/legacy-null/residual-risk gaps documented), #363 (head ffb007e1), #365 (head e7ab2939; fixed reviewed PDF 61 pages b358d38a..., source bd1168a9..., checker scripts/check_charter_pdf.py exit 0 pass anomaly_count 0; initial 64-page export b0f7cfb8... defects found and fixed; M1 publication acceptance pending), #362 (head b87bec47; acceptance package 12 baseline, 13 four-surface results, 14 provenance limits, 15 PDF QA, 16 P0-09, draft M1 review package), #342 and #344 are open; current-head formal reviews are absent; no production SUPPORTED claim; no self-approval. P0 remaining: #353 product default live-AI/GUI plan_origin=live_model integration and #356 full guard-class schema/compiler/validator/negative suite; provider request-ID/over-read response-hash closure or formal M1 limitation acceptance; #275 M1 publication acceptance; #355/#359 final merged-head rerun; #350 M3 current-head bootstrap approval; final P0-09 merged-main audit; approvals/merge/post-merge validation and issue closure. Live heads/CI/reviews are on GitHub; the current batch-review snapshot and dependency map are in plan/43-p1-p2-acceptance-matrix.md (PR #344, head updated); the #287 tracker body is the authoritative live status and run history. Older comments or snapshots in this file are not current approval or capability status. This status note asserts neither approval/acceptance nor production capability.

---

## 1. Definition of the actual finish line

The project has two separate goals. Do not collapse them into one milestone.

### 1.1 General-repair v1 (the product-path finish line)

A repair task is complete only when this exact chain works for an unregistered ELF within a declared support envelope:

1. A user submits an ELF, a frozen `RepairContractV1` (or an explicitly static-only binding), a frozen valid/invalid case set with declared expectations, and supporting evidence/hints.
2. The API creates an immutable `RepairJobV1`; binary, contract, cases, stdin and evidence are content-addressed and the request fingerprint is recorded.
3. Deterministic analysis returns bounded facts and a declared support/refusal decision. It does not invent the oracle or silently infer expected behaviour.
4. M4's authoring interface proposes a `StrategyArtifactV1` from the frozen job/context. The artifact is schema/semantic checked and stored in CAS.
5. A human reviews the exact strategy and its bindings. Approval binds the Job ID, request fingerprint and complete StrategyArtifact descriptor. Any changed input or artifact invalidates approval.
6. The public Jobs CLI invokes the fixed S1 service. Infra does not import repair or verifier implementations.
7. M5's engine generates a candidate and manifest; M3's independent compliance checker independently derives allowed edits from the frozen contract and original binary.
8. M3's behaviour verifier runs the original and candidate in independent disposable guest snapshots and applies the frozen oracle.
9. Both proofs pass on the same frozen hashes and the result is persisted as `S1ExecutionResultV1`. The GUI only renders this result.
10. The evidence package contains the candidate, manifest, both proofs, hashes, attestation, scope, support-matrix version, human approval record and reproducibility command.

**No shortcut:** candidate generation, a green CI run, a legacy replay, a test-double backend, an engine self-report, or one proof alone is not a verified repair.

### 1.2 Generality/research finish line

A working v1 path does not prove arbitrary-binary capability. Broader claims require the separate WS3–WS6 work: an explicit tested support matrix, both-proof coverage on the claimed cases, a pre-registered real-CVE benchmark, a sealed holdout, a blind-localisation track, failure/cost accounting, and a reviewed decision on the second backend. Scribe, memory evolution and model training remain gated research work, not prerequisites for demonstrating a narrow honest v1.

---

## 2. Dated state snapshot (2026-12-16 18:39 SGT)

This section records the repository/PR state at the snapshot time. It is a plan input, not release evidence or an acceptance claim; live PR heads, CI, review and approval records must be read from GitHub. Section 2.3's evidence denominators are unchanged.

### 2.1 Main and merged stack

Main is `63264f1e50c6a5a05835848edde3289eaa5063d4` (WS2c preparation / plan 36). The previously stacked PRs #268–#273 are merged into main through these merged main commits:

| PR | Module | Scope | Merged main commit | State on main |
|---|---|---|---|---|
| #268 | `module:guest` | Generic S1 guest observation runner with attested disposable snapshots | `6c6e2d0619005b5f1ebd9317b94f7f00aa91de9f` | Merged |
| #269 | `module:verify` | WS2b verify-side behaviour proof (exit-code oracle) | `7594460a311096cac5f768540f85168e75860e7b` | Merged |
| #270 | `module:jobs` | WS2b-3 wire S1 execution through Jobs service | `5ed2336491ba6493074da243fee2e04bcac54fcb` | Merged |
| #271 | `module:jobs` | Expose S1 execution through Jobs CLI | `1bd37b62031b7fb9c0c3c951bdbfbe40807b2d4e` | Merged |
| #272 | `module:infra` | WS2b-4 phase A general S1 runner dispatch | `2c5141b7ac2a8b5af5b3fb4737d81d2c6cd4bfd0` | Merged |
| #273 | `module:infra` | WS2c prep: plan 36 legacy S1.1 API compatibility boundary and GUI handoff docs | `63264f1e50c6a5a05835848edde3289eaa5063d4` | Merged (main head at snapshot) |

The earlier stacked PR head hashes and CI run IDs recorded in the previous revision of this plan are superseded by these merged main commits. Approval and CI records remain in GitHub PR history; this plan does not re-assert them. Merging the stack is a prerequisite for the P0 work below, not an end-to-end general-repair claim.

### 2.2 Open P0 implementation PRs and remaining state

The following P0 implementation and alignment PRs are open (not merged) as of the snapshot. Status, head SHA, CI and approvals must be re-checked on GitHub; no green-CI, approval or acceptance claim is made here.

| PR | Issue/work | Plan 37 task | Module | Scope |
|---|---|---|---|---|
| #288 | #276 Legacy S1.1 engine adapter | P0-1 | `module:repair` | Package-owned legacy engine adapter |
| #289 | #277 independent legacy compliance adapter | P0-2 | `module:verify` | Independent ContractV2 compliance checker |
| #292 | #280 legacy compatibility facade and wrappers | P0-3 | `module:infra` | Thin benchmark shims/facades; subprocess rebuild diagnostics |
| #293 | #278 generic Strategy Authoring interface | P0-4 | `module:ai` | Frozen-context StrategyArtifact authoring and validation |
| #291 | #279 Contract/CaseSet/Oracle lifecycle + OutcomeV2 | P0-5 | `module:contract` | Lifecycle semantics, OutcomeV2, V1 mapping |
| #297 | #283 unified four-workspace GUI | P0-6 | `module:gui` | Public Jobs Service GUI over persisted results |
| #296 | #281 production GuestBackend and attestation | P0-7 | `module:guest` | Disposable production GuestBackend and execution attestation |
| #298 | #282 verify-side attestation/behaviour binding | P0-7/P0-9 | `module:verify` | Verify independently validates attestation and proof scope |
| #295 | #285 two-proof gate and compliance coverage | P0-9 | `module:verify` | Executable two-proof invariant and per-case coverage matrix |
| #294 | #286 immutable verification evidence bundle and signed release envelope | Charter P0-10 / Gate D-E support | `module:infra` | Evidence bundle, release envelope, verifier/release key separation |
| #290 | #275 Charter V2.0.1 source, change log and crosswalk | Charter/documentation alignment | `module:infra` | Approved charter source and English crosswalk; docs/README link |

- **WS2d E2E and attack suite (#284) is in progress** and is not merged. It remains an integration deliverable; each implementation PR keeps its own module label.
- **Production GuestBackend remains unconfigured on main.** The generic behaviour proof on main is exit-code/signal/timeout only (the current `OracleExitV1` scope); stdout/stderr are recorded but not judged. A production service invocation must stay behaviour `not_run` and claim `unverified` until the production guest work (#296), verify-side attestation/scope validation (#298) and the two-proof gate (#295) land and are accepted.
- **`app/g4.py` general upload on main** still creates a `RepairJobV1` with `approval.approved=false`, no `strategy_artifact` descriptor and empty general options; `select_option()` refuses this path. This is the correct fail-closed state until the GUI authoring/review/approval handoff in #297 exists.
- **`scripts/gui_live_repair.py` on main** still contains its separate legacy/history/strategy-discovery, engine, compliance, guest and evidence flow and dynamically loads benchmark tools. Making it a thin public Jobs caller is part of #297; until then the legacy/demo path stays separate.
- **Legacy adapters and facade** are open (#288, #289, #292); plan 36 in main already records that M3 must not import M5 and that `rebuild=True` is a diagnostic handled by the M2 facade via M5's public CLI subprocess. No adapter or facade is merged on main yet.
- **Contract/OutcomeV2, Strategy Authoring, release envelope, two-proof gate and Charter source** (#290, #291, #293, #294, #295) are open; none is merged on main at this snapshot.
- **No open PR changes the evidence denominators** in §2.3 until merged and reconciled with plan/35; plan/35 remains the evidence authority.

### 2.3 Evidence baseline — do not silently change the denominator

The current evidence ledger remains the authority:

- B-line manifest: 44 records; 19 supported and 25 unsupported; 18 distinct supported binaries.
- Closed-mechanism gate: 17/17 on its 17-case runnable set; behaviour-only, not a 19-case or general claim.
- S1.1 independent compliance: 8 of 19 supported cases; 11 remaining supported cases are behaviour-only under earlier contracts.
- S1 open-strategy evidence: one composed strategy on one CWE-476 stderr case.
- S2: top-1 5/8, top-3 8/8, blind repair accepted 3/8 on eight frozen cases/seven binaries; not a sealed holdout.
- S3.1–S3.3: four held-out cases in small-n experiments; the observed improvement is concentrated in same-binary transfer, and similarity@0.85 did not show an independent behavioural gain over binary-only.

Keep these as separate evidence layers. Never write `19/19 verified`, `all supported compliant`, `17/17 general`, or `sealed holdout` for these records.

---

## 3. Critical architecture decisions before implementation

### A. Preserve separate generic and legacy APIs

The generic path uses `RepairContractV1`, `S1InputContextV1`, `StrategyArtifactV1` and the zero-cave engine/checker. The legacy S1.1 path uses `ContractV2`, fixture manifests and its current injection/site-override semantics. The latter cannot be replaced by direct aliases to the generic zero-cave API.

### B. Keep verifier independent of repair

**Important correction to the initial plan/36 proposal:** `modules.json` declares `pipeline/repair/` forbidden to `module:verify`. M3's legacy compliance adapter must not import M5's engine, directly or indirectly, including for the optional `rebuild=True` diagnostic.

Required design:
- M3's package-owned legacy checker independently reads the original ELF, ContractV2, fixture manifest, candidate and manifest; it derives allowed edits and writes the legacy `compliant/checks/failed` result.
- The old public API's optional `rebuild=True` behaviour is a diagnostic compatibility concern, not a source of compliance authority. The M2-owned legacy compatibility facade may invoke M5's package-owned public CLI as a separate subprocess, compare the rebuilt candidate/manifest and append the `rebuilt` diagnostic fields.
- The facade must never modify M3's `compliant` result based on the engine's self-report or rebuild equality. The independent checker must still pass/fail solely on its own derivation.
- M3 code must not import `pipeline/repair`; M5 code must not import `pipeline/verify`; the facade is the orchestration boundary.

Plan 36 in main (`63264f1`, #273) now records this corrected boundary: M3's legacy checker must not import or call `pipeline/repair`; `rebuild=True` is a diagnostic handled by the M2 facade invoking M5's public CLI as a separate subprocess, and rebuild equality never changes `compliant`. The adapter PRs (#288, #289) and facade (#292) are open; keep this correction intact during review and do not reintroduce import-based rebuild into M3.

### C. Freeze expected behaviour before AI authoring

A model may propose a strategy; it must not invent or change the contract, case set, expected outputs, oracle, support status or verdict. For the first general-repair v1 scope, require a validated frozen `RepairContractV1` and a non-empty valid/invalid case set with explicit supported expectations. If these are absent, retain static admission or refuse execution as `not_run/unsupported`; do not fabricate expected behaviour. Any later contract-authoring workflow requires its own owner-approved human freeze step and audit trail.

### D. Be honest about the current behaviour-proof scope

Current `BehaviourProofV1` is explicitly exit-code-only: it rejects unexpected candidate exit codes, signals and timeouts, while stdout/stderr are recorded but not judged. A UI label or claim must say exactly that scope. Before claiming diagnostic-output correctness, define a versioned oracle extension for stdout/stderr bytes, truncation, encoding, exit/signal/timeout semantics and compare rules, then add independent recomputation and negative tests. Do not silently broaden the meaning of the current proof.

### E. Distinguish engine execution from guest behaviour

Do not expose a hard-coded backend label as though it selected a real runtime backend. The result must distinguish where candidate generation ran from the guest backend that executed original/candidate, and show `not_configured/not_run` where appropriate. Backend metadata must be derived from the selected implementation and attestation, not decorative UI text.

---

## 4. P0 execution sequence — finish the one-path S1 v1

### P0-0 — Close and merge the current stack — COMPLETE

**Status (2026-12-16 18:39 SGT):** COMPLETE — #268–#273 are merged on main through commits `6c6e2d0`, `7594460`, `5ed2336`, `1bd37b6`, `2c5141b`, `63264f1`. The task list below is retained as the completion record; approval/CI records live in GitHub PR history and are not re-asserted here.
**Owner:** M2 coordination; each PR owner/module remains responsible for its own code.
**PRs (merged):** #268–#273.

Tasks:
1. #268: finish current-head security review, including the two latest cgroup teardown comments in the PR. In particular, `cgroup.procs` read failure must never be treated as confirmed emptiness, even if `rmdir()` could succeed. Add a per-case limit-write failure test proving both child and run cgroups are removed. Add real guest checks for aggregate quota enforcement, not only assertions that limit files were written.
2. #269: M3 reviews current Verify head, including input-path containment, record/observation integrity, guest attestation and the precise exit-code-only oracle scope.
3. #270: M1/M3/M4/M5 review Jobs admission, two-stage context bootstrap, CAS reopening, result binding and all failure-state mappings.
4. #271: review CLI request-shape strictness, subprocess contract, error codes and no caller-controlled backend/provider.
5. #272: review approval digest, stale/missing strategy refusal, CAS result persistence, H11 compatibility and subprocess-only module boundary.
6. #273: M3/M5 confirm the corrected legacy adapter boundary and M1/M4 review sequencing/governance.
7. Any new code change invalidates prior head approvals and requires CI on the new final head. Reviewers must approve the exact final head; no approval is inherited from a parent commit.
8. Merge in dependency order only after at least one formal `APPROVED` from M1/M3/M4/M5 for each final head. M2 never self-approves.

**Stack merge/rebase discipline:** after a parent PR merges, retarget the next child PR to the new main and rebase/cherry-pick only its own module commits onto that main. Confirm the child diff contains only its declared module files, rerun ruff/host suite/module check and relevant guest acceptance, and obtain approval on its new head. Do not rely on a deleted parent branch or reuse a stale approval. Repeat #268 → #269 → #270 → #271 → #272 → #273.

**Exit:** the six changes are in main in order; main CI and module checks pass; no unresolved blocking review thread; current docs reflect the merged main SHA. **Stack-integration exit met on main `63264f1`** (later gates below remain open; this is not an acceptance claim).

### P0-1 — M5 package-owned legacy S1.1 engine adapter

**Status:** open PR #288 (not merged on main at the 2026-12-16 18:39 SGT snapshot).
**Owner/module:** M5, `module:repair`.
**Suggested package:** `pipeline/repair/legacy_s1_engine.py`.

Tasks:
1. Move or behaviour-preservingly extract the legacy S1.1 engine into `pipeline/repair`; no `pipeline/*` module may import from `benchmark/*`.
2. Preserve the public legacy API: `StrategyError`, `validate_contract(contract)`, `validate_artifact(artifact, *, fixture_manifest, case_id=None)`, and `apply_strategy(artifact, *, case_dir, out_dir, parameters=None, site_override=None)`.
3. Preserve ContractV2 schema and semantic validation, fixture-manifest and binary identity checks, zero-cave behaviour, every currently supported contract-authorised injection kind, injection bounds/permissions/alignment/program-header rules, and manifest structure.
4. Preserve `site_override` semantics, including address/instruction-byte equality against the original binary and operand map behaviour. Never silently discard the override.
5. Preserve deterministic output files, result keys, candidate bytes, manifest JSON, error codes and legacy CLI flags. Add a package-owned CLI entry point for subprocess use.
6. Do not merge the legacy API into the generic `s1_engine` signature or widen generic RepairContractV1 support implicitly.
7. Provide package-owned docs and a support/unsupported matrix for every legacy operation.

Required tests:
- Exact signature/default/return-key/exception compatibility.
- Golden differential comparison against the pre-extraction implementation for candidate bytes/SHA, manifest JSON/SHA and edit ranges.
- Zero-cave plus every supported injection kind and negative authorization/bounds/W+X/alignment cases.
- `site_override` valid, mismatched bytes, invalid operand map and moved-site cases.
- Existing `tests/test_strategy_engine.py`, `tests/test_s11_contract_revision.py`, `benchmark/b-line/tools/run_open_strategy.py` callers and `scripts/gui_live_repair.py` caller regressions.
- No candidate ELF executes on the host; guest execution remains in the guest.

**Exit:** M5 package API is complete and regression-equivalent; a separate `module:repair` PR has clean module scope, ruff, full host tests and formal approval.

### P0-2 — M3 package-owned legacy ContractV2 compliance adapter

**Status:** open PR #289 (not merged on main at the 2026-12-16 18:39 SGT snapshot).
**Owner/module:** M3, `module:verify`.
**Suggested package:** `pipeline/verify/legacy_contract_compliance.py`.

Tasks:
1. Extract the legacy checker to `pipeline/verify`; no import from `benchmark/*` and no import/dependency on `pipeline/repair/*`.
2. Preserve the callable validation surface for case directory, candidate, manifest, artifact, site override and parameters; preserve legacy `compliant`, `checks`, `failed`, reconstruction detail and rebuild-diagnostic result fields at the compatibility boundary.
3. Independently read and validate the original ELF, ContractV2, fixture manifest, candidate and manifest. Derive allowed changes from the contract and original bytes; do not trust engine/model manifest declarations.
4. Independently reconstruct candidate changes, verify byte-exact edits and every zero-cave/injection structural condition, bounds, PHDR changes, RX/no-W+X, hashes, site bytes and file-size rules.
5. Keep the legacy result vocabulary distinct from `ContractComplianceRecordV1`. Never translate a legacy boolean into a generic S1 passed record.
6. Preserve `rebuild=True` only as a diagnostic via the M2 compatibility facade described in §3B. M3's checker must not call/import M5 to decide compliance; rebuilt equality must never change its verdict.
7. Add a test proving a forged engine result, a forged rebuild result or a manifest that reproduces the candidate but violates the contract cannot pass.

Required tests:
- Existing S1.1 compliance and contract-revision regressions.
- Tampered original/contract/fixture/candidate/manifest/artifact, moved site, undeclared edit, overlapping/out-of-bounds region, over-cap stub/data on zero-cave and injection, invalid PHDR/permissions/alignment, forged rebuild record.
- Import-boundary assertion that `pipeline/verify` does not import `pipeline/repair`, benchmark tools, AI or audit code.
- Legacy result fields and failure semantics remain stable.

**Exit:** M3's independent package checker owns the compliance verdict; its PR is module:verify only, with complete negative tests and formal approval.

### P0-3 — M2 legacy compatibility facade and benchmark wrapper migration

**Status:** open PR #292 (not merged on main at the 2026-12-16 18:39 SGT snapshot).
**Owner/module:** M2, `module:infra`.

Tasks:
1. Only after P0-1 and P0-2 land, convert `benchmark/b-line/tools/strategy_engine.py` into a compatibility shim for the M5 legacy API. Preserve `__all__`, exception types, importlib-by-file-path callers and CLI arguments.
2. Convert `benchmark/b-line/tools/contract_compliance.py` into a compatibility facade for M3's independent result. If `rebuild=True`, invoke M5's public CLI as a separate subprocess for diagnostic reproduction; do not import M5 from M3, and do not let the rebuild result affect `compliant`.
3. Preserve existing callers in `run_open_strategy.py`, `scripts/gui_live_repair.py`, tests and documented shell commands.
4. Keep frozen fixture/demo replay separately labelled. Do not rewrite historical evidence, manifests or hashes.
5. Add deprecation/version policy only after the wrappers are proven compatible; do not delete a public legacy path in the same PR as its extraction.

**Exit:** benchmark files are thin compatibility shims/facades, package ownership is clear, all replay tests pass and no pipeline package imports from benchmark.

### P0-4 — M4 generic Strategy Authoring interface

**Status:** open PR #293 (not merged on main at the 2026-12-16 18:39 SGT snapshot).
**Owner/module:** M4, `module:ai` (coordinate public schema/contract with M1 and M5).

The existing S1.2 prompt/runner is a one-case, fixture-oriented workflow. It is not yet a generic authoring interface for arbitrary admitted RepairJobV1 inputs.

Tasks:
1. Define a versioned authoring request/result interface. Inputs are frozen Job/context, RepairContractV1, case-set, deterministic analysis/finding facts, capability matrix and explicit budgets. Outputs are a proposed StrategyArtifactV1 plus model/provider/prompt/response provenance and validation errors; no candidate, proof or verdict.
2. Provide a public CLI/API boundary usable by GUI/Jobs through subprocess; app code must not import `pipeline/ai` internals.
3. Keep the model away from source/build-only files, guest credentials, host secrets, expected verdicts and mutable case oracles. Include only necessary disassembly/evidence facts.
4. Remove hard-coded single-case registers, paths, parameters, defect labels and expected strings from the generic prompt. All operands/limits must be contract-bound and capability-checked.
5. Treat response JSON as untrusted: strict schema, forbidden-key scanning, semantic validation, provenance binding and bounded retry policy. Store raw prompt/response hashes; do not use a model-provided model name as authoritative.
6. Authoring must not execute candidate code. It only proposes a frozen artifact for human review and later deterministic application.
7. Missing contract, unsupported architecture/site, insufficient evidence or unsupported oracle expectations yield a structured refusal/needs-input result, not a guessed strategy.

Required tests: schema/semantic rejection, prompt excludes source/secret/oracle facts, provenance forgery, provider timeout, malformed/non-JSON output, token/budget enforcement, no candidate execution, deterministic replay from a frozen artifact.

**Exit:** M4 ships a package-owned authoring interface with documented limits; no M2 code depends on private M4 imports.

### P0-5 — Freeze contract and test-case lifecycle for general uploads

**Status:** open PR #291 (not merged on main at the 2026-12-16 18:39 SGT snapshot).
**Owners:** M1 contract policy; M3 case/oracle policy; M2 orchestration; M4 analysis supplies evidence only.

Tasks:
1. Define exactly what makes a general RepairJob executable: valid ELF scope, frozen RepairContractV1, non-empty case set, raw stdin/artifact bindings and supported oracle expectations.
2. A RepairJob admitted with `ContractBindingV1` remains static-only. It must not be silently promoted to RepairContractV1.
3. For v1, require explicit user-supplied or human-reviewed contract and valid/invalid cases with declared expected outcomes. No LLM may invent or modify the oracle.
4. Freeze and hash binary, contract, case-set, stdin, evidence and request before M4 is called.
5. Add lifecycle states for `admitted_static`, `needs_contract`, `needs_cases`, `unsupported`, `ready_for_authoring`, `strategy_pending_review`, `approved`, `executing`, `completed`, `failed`, `cancelled`. State names may be mapped to the existing API vocabulary, but transitions must be explicit and validated.
6. Any change to binary/contract/cases/evidence creates a new immutable job fingerprint or invalidates downstream strategy/approval. Never mutate a frozen job in place.
7. Publish a support/refusal reason with each boundary decision; static admission is not repair support.

**Exit:** no general task can reach authoring without a frozen contract/case set and exact hash bindings.

### P0-6 — M2 GUI and one-front-door WS2c

**Status:** open PR #297 (not merged on main at the 2026-12-16 18:39 SGT snapshot); the legacy adapter/facade work it depends on is in open PRs #288/#289/#292, and contract/Outcome lifecycle in #291.
**Owner/module:** M2, `module:gui` for `app/**`; `module:infra` for `scripts/**` wrappers/runner changes. Split into separate PRs where module paths differ.

Tasks:
1. Extend the general task snapshot with `strategy_artifact` descriptor, authoring provenance, strategy review state, binding digest and approval audit record. Initial state remains no strategy / unapproved.
2. Add a user-triggered authoring operation that calls M4's public interface with the frozen Job. Persist the exact StrategyArtifact JSON into CAS and record `{artifact_ref, size, sha256, schema}`.
3. Render the frozen contract, case expectations, analysis facts, strategy intent, allowed edit scope, resource bounds, provenance and all unsupported/uncertain aspects before approval.
4. Add a human approval endpoint/state transition. Approval must bind Job ID + request fingerprint + full strategy descriptor (including schema/ref/size/SHA); record approver identity, timestamp and policy/version. A re-upload, new contract, changed case set or modified strategy clears approval.
5. Put the canonical GeneralS1ApprovalV1 digest implementation in one reusable public location/CLI so GUI and `scripts/run_task.py` cannot drift. Do not copy the hashing algorithm into multiple unsynchronised places.
6. After approval only, invoke the existing runner/Jobs CLI path. Validate result schema/bindings and persist the result and evidence references. UI must not infer or upgrade a verdict.
7. Display execution state separately from claim status. A candidate-generated task with missing behaviour proof is `unverified`; missing production backend is visibly `not_run`.
8. Keep Start disabled until approval is current. Duplicate requests are idempotent; two concurrent clicks cannot dispatch two jobs; cancellation/timeout is visible and cannot leave a success state.
9. Make `scripts/gui_live_repair.py` a thin public Jobs caller for the general path. Retain its old fixture path only as an explicit legacy/demo mode while the adapters are integrated; remove its independent repair/compliance/evidence flow only after replacement regression passes.
10. Remove backend labels, strategy labels and class mappings that do not correspond to a real dispatch/capability. Do not show a decorative `github-linux` or backend name as proof of where the candidate was executed.
11. Preserve the legacy G4 fixture/demo workflow with explicit labels and tests; do not delete or rewrite its historical evidence.

Required tests: no strategy descriptor, wrong schema/ref/size/SHA, stale approval, changed job, changed contract/case, tampered CAS blob, wrong user/approval state, replayed approval, duplicate start, cancel during each stage, UI rendering of all `not_run/unverified/unsupported/rejected` cases, H11 event ordering and legacy regression.

**Exit:** upload → frozen job → authoring → human approval → runner → Jobs service → persisted result is one general path; legacy fixture replay remains separately labelled and the GUI does not call repair/verify/AI internals.

### P0-7 — M3 production GuestBackend and attestation

**Status:** open PRs #296 (guest backend) and #298 (verify-side attestation/scope validation), not merged on main at the 2026-12-16 18:39 SGT snapshot.
**Owner/module:** M3, `module:guest` and/or `module:verify` (split PRs by actual path).

Tasks:
1. Select and document the production isolation substrate (ephemeral VM/snapshot or an equally strong reviewed boundary). Do not treat the host CI test runner or an ordinary shared process as production isolation.
2. Implement a real `GuestBackend` adapter consumed by `pipeline.verify.behaviour._resolve_backend()`; absent configuration must continue to return `None`.
3. Provision independent fresh snapshots for original and candidate, with same pinned image/kernel/runtime/runner versions and different snapshot IDs.
4. Attestation is created by the trusted orchestrator, not self-reported by the candidate or untrusted guest process. Bind image digest, kernel/runtime, network-disabled state, credentials isolation, no-host-mount state, process isolation and per-case resource quotas.
5. Ensure no host credentials, provider keys, writable host mounts or outbound network are exposed. Inputs are immutable/read-only; only explicitly bounded observation outputs leave the guest.
6. Enforce timeouts, output caps, memory/pids/cpu quotas, per-case teardown, whole-snapshot teardown and cleanup confirmation. Cleanup uncertainty is a failed/not_run proof, never success.
7. Return only raw observation records and backend attestation. The backend must not issue a repair verdict.
8. Add operational config, health/preflight diagnostics, failure codes, resource telemetry and safe cleanup/retry behaviour. Never log secrets or raw private binary data unnecessarily.

Required tests:
- Fresh-snapshot uniqueness and identical environment binding.
- Network/credential/host-mount/process-isolation attestation missing or false.
- cgroup controller/limit setup and actual aggregate quota enforcement.
- cgroup.kill/procs read/write/rmdir failures, nested cleanup and no observation after failed teardown.
- Candidate timeout, signal, stdout/stderr flood, fork/setsid escape, pids exhaustion and memory exhaustion.
- Backend unavailable/incomplete attestation -> `not_run`; no fake passed record.
- Cloud acceptance on the real disposable substrate, with machine-readable evidence.

**Exit:** a production-attested backend is configured and tested; the real behaviour proof runs original and candidate in independent snapshots. Until this exit, all real general jobs remain behaviour `not_run` / claim `unverified`.

### P0-8 — WS2d general end-to-end and attack suite

**Status:** in progress (#284); not merged at the 2026-12-16 18:39 SGT snapshot.
**Owners:** M2 integration/Jobs; M3 guest/verify; M5 repair; M4 authoring; M1 gate. Each implementation remains in its owned module; cross-module wiring is split or explicitly authorised.

End-to-end acceptance scenario:
1. Use an unregistered ELF inside the declared support envelope, not a frozen fixture or registry SHA.
2. Upload binary, valid/invalid cases and frozen contract through the actual public upload API.
3. Verify Job fingerprint, CAS descriptors and static support/refusal result.
4. Run deterministic analysis and M4 strategy authoring; persist the exact StrategyArtifact.
5. Human reviews/approves it; verify digest binding.
6. Invoke the same Jobs service/CLI used by production GUI.
7. Generate candidate; independently run compliance and the production guest/oracle.
8. Persist `S1ExecutionResultV1`, candidate, manifest, both proofs and evidence bundle; UI renders the persisted result.
9. Re-run the legacy fixture demo through the explicit adapter and compare it with the frozen historical result.

Attack matrix (each attack must produce an explicit failed/refused/not_run result and must never claim `verified`):
- Missing/malformed contract, missing valid/invalid cases, unsupported ELF/architecture/site.
- Modified binary, contract, case set, stdin, evidence or strategy after approval.
- Cross-job strategy descriptor, CAS path traversal, symlink, hardlink, TOCTOU and hash/size mismatch.
- Stale approval, forged approval digest, approval for a different Job/strategy, duplicate/replayed request.
- Caller-selected backend/provider, extra CLI fields, alternate engine path or direct implementation import.
- Forged candidate manifest, omitted/extra edit, moved patch site, over-cap stub/data, W+X, invalid injection/PHDR.
- Missing, malformed, forged, mismatched or cross-candidate compliance/behaviour proof.
- Test-double backend or untrusted guest-supplied attestation presented as production.
- Incomplete case coverage, duplicate cases, reordered inputs, changed oracle, timeout/signal/output flood.
- cgroup setup/cleanup failure, setsid escape, resource exhaustion and snapshot reuse.
- Runner/GUI event tampering, duplicate execution, cancellation race, timeout retry and stale result replay.
- Legacy result or replay record submitted as a generic `verified` proof.

**Exit:** one reproducible command/evidence bundle demonstrates the entire path and all attack tests fail closed; the legacy baseline remains green.

### P0-9 — WS3 two-proof gate and compliance coverage

**Status:** open PR #295 (not merged on main at the 2026-12-16 18:39 SGT snapshot).
**Owners:** M3 (verify) + M1 (contract), with M5 and M4 review.

Tasks:
1. Define a versioned unified result schema with explicit `kind`, `backend`, `scope`, Job/context/contract/case-set/strategy/candidate hashes, proof references, attestation, support-matrix version and provenance.
2. Make the verifier the only writer of verdict/claim status. GUI, Jobs orchestration and model may not infer or upgrade status.
3. Require behaviour and independent compliance to pass on the same exact frozen inputs and candidate SHA before a new general claim can be `verified`.
4. Missing proof/backend/unsupported expectation is `not_run` / `unverified`; either executed proof failure is `rejected`. Legacy `verified` stays legacy-labelled and is not imported into the new gate.
5. Keep behaviour proof scope explicit. Current v1 checks candidate exit code, signal and timeout only. Either accept that narrow scope and label it precisely, or design/version a richer stdout/stderr/content oracle with independent recomputation and tamper tests before broadening claims.
6. Generalise compliance from the current two-edit/5-byte/zero-cave assumptions only through explicit contract capabilities and versioned policy. Derive edit names, regions, limits, instruction lengths, relocations and segment changes from frozen contract + original ELF; never hard-code one defect's `bound/array/element` parameters.
7. Make every claimed supported case compliance-covered under its declared contract version, or narrow the published support envelope. The present 8/19 coverage is the starting point, not a pass for the remaining 11.
8. Keep S1 zero-cave, legacy injection and any future backend policies explicit and separately attacked; no path may skip the same cap/permission/identity rules.
9. Add false-accept accounting and an independent audit of stored proof records. A stored status string alone is not evidence.

Required attacks: unlisted edit, moved site, overlapping/out-of-bounds edit, over-cap code/data, W+X, unexpected PHDR/segment, missing/mismatched hashes, modified contract, forged manifest, forged compliance record, forged guest record, mismatched behaviour proof and candidate substitution.

**Exit:** tests prove that no new general claim can become verified with only one proof or mismatched bindings; per-case compliance coverage is published exactly.

---

## 5. P1 work — turn the narrow path into a defensible general system

### P1-1 — WS4 capability registry and support matrix

**Owners:** M4 analysis + M5 repair; M1 contract and M3 verify review.

Tasks:
1. Create one versioned capability source for architectures, ELF types, OS/ABI, site kinds, instruction patterns, strategy atoms, allowed edit mechanisms, backends, certificates/validation rules, quotas and explicit unsupported reasons.
2. Remove duplicated hard-coded defect-class/CWE alias/parameter/site/backend mappings from GUI, analysis, prompt, engine and benchmark. Consumers read the same versioned capability record.
3. Define a narrow initial envelope: Linux x86-64 ELF, ET_EXEC first, then declared PIE/ET_DYN and stripped variants; list supported call/store/load/branch/format site kinds only when a tested lowering and independent compliance rule exists.
4. Build analysis from ELF bytes and disassembly only; no build/source paths, no source leakage. Derive roles from instruction/ABI semantics, not fixed register names or symbol names.
5. Wire crash/sanitizer/static/taint/pattern evidence to deterministic localisation and record provenance/confidence. Distinguish `no_supported_finding`, `unsupported`, `ambiguous` and analysis failure.
6. For every capability add positive and negative fixtures, strategy/contract schema examples, engine tests, independent compliance tests and guest oracle tests.
7. Evaluate mature rewriting options (E9Patch, RetroWrite/reassembly or other suitable tools) against the same support matrix before extending a custom 5-byte/cave writer indefinitely.
8. Keep support claims per capability and per binary variant; an ELF file extension or successful parse is not evidence of repair support.

**Exit:** capability registry, support matrix and tested ET_EXEC/PIE/stripped rows agree; unknown rows refuse with a reason.

### P1-2 — WS5 Scribe-style second backend (time-boxed research)

**Owners:** M5 + M4; M1/M3 review independent validity.

Tasks:
1. Predeclare a small real-CVE subset with upstream source patches/reproduction material and the exact binary variants.
2. Build a reproducible PoC: target function identification/decompilation → source-level patch proposal → binary-aware compile/retrofit → candidate + rewrite manifest.
3. Record toolchain versions, licenses, source patch hash, decompiler output hash, function boundaries, rewritten segments/sections, relocations and binary invariants.
4. Define a separate independent validity argument. Do not reuse the S1 guard-edit whitelist for a legitimately larger function rewrite.
5. Test differential behaviour over frozen valid/invalid cases plus additional property/mutation inputs; verify ABI, stack layout, relocations/imports, segment permissions, symbols and declared rewrite footprint. Add equivalence/translation validation only where the method is sound and scoped.
6. Compare Scribe and S1 on identical jobs: verified rate, unsupported rate, false accepts/regressions, time, tokens, toolchain cost and human intervention.
7. Record explicit go/no-go based on capability gain, independent proof quality, licensing, operations and cost. Keep it research-only unless approved.

**Exit:** reviewed written evaluation and go/no-go. No Scribe production/verified claim before its independent validity design is approved.

### P1-3 — WS6 pre-registered effectiveness benchmark

**Owners:** M1/Lead with M3, M4 and M5.

Tasks:
1. Pre-register program/family splits, binary identities, frozen-site and blind-localisation tracks, metrics, exclusions, attempt/time budgets and statistical comparisons before running.
2. Seal a holdout by program/family. Never place holdout binaries, sites, labels, traces, expected outputs or derived hints in prompts, memory, feedback or tuning.
3. Use a real-CVE subset and multi-variant binaries; do not rely only on Juliet fixed-site cases or the selected 17-case gate.
4. Compare legacy closed/template, S1 direct patch, Scribe when ready, raw-LLM/random and manual baseline where feasible on the same tasks.
5. Report per-class and macro verified rate, case and distinct-binary denominators, supported/unsupported/not_run, false-accept, regression, localization rank, strategy novelty/transfer, token cost, wall time, guest cost and human review minutes.
6. Run multiple independent trials where model variance matters; publish all failed/unsupported cases and exact failure buckets.
7. Bind every table to commit, manifest, run config, prompt, model, toolchain and evidence hashes. Update plan/35 and the machine evidence index atomically when the corpus/gate changes.

**Exit:** an external reviewer can reproduce the benchmark and understand its denominator, class mix, uncertainty, failures, cost and limits.

### P1-4 — S2 blind-localisation completion

**Owners:** M4 analysis + M5 repair; M3 verifier.

Tasks:
1. Extend the candidate universe beyond memory-access instructions to call/branch/format sites with independently verified instruction and ABI facts; do not fall back to all executable code without an explicit tested policy.
2. Keep hidden truth isolated until after localisation output is frozen. Verify imported localisation against current candidate table, prompt bundle, raw response and hashes; imported evaluation is never trusted.
3. Expand to multiple binaries and defect classes; include deliberately ambiguous and unsupported cases.
4. Use frozen-site and blind-localisation results in separate tables. Keep the current 8-case result as historical evidence.
5. Only claim localisation progress after repeated runs and a pre-registered split; no hidden-site result enters memory before evaluation.

**Exit:** a broader, pre-registered blind track with honest top-k/localisation/repair denominators and no truth leakage.

### P1-5 — S3 experience-memory continuation

**Owner:** M2 `module:evolve`, with M3/M4/M5 review.

Current evidence supports binary-only as the conservative default: S3.3 similarity@0.85 admitted cross-binary hints without a separate observed behavioural benefit in the four-case sample.

Tasks:
1. Preserve memory snapshots as immutable, hash-bound, train/eval-disjoint artefacts. Validate kind/schema, episode IDs, train/eval separation, provenance and every referenced evidence file before retrieval.
2. Keep binary-only retrieval as the default until larger data supports an alternative.
3. Design S3.4 only after the call-site candidate universe exists; evaluate high-similarity different-binary pairs across more than one defect class.
4. Design S3.5 multi-run variance and budget experiments on a larger pre-registered set; compare baseline, always-hints, binary-only and similarity-gated arms under identical budgets.
5. Measure behavioural outcomes, guest count, attempts, token cost and wall time separately. Do not call fewer tokens a win if verification/repair rate drops.
6. A memory promotion requires positive evidence on unseen binaries/classes or lower cost with no loss of verified rate, no negative transfer and a sealed holdout.
7. Keep current n=4 experiments as exploratory; do not count them as a sealed holdout or general capability.

**Exit:** a reproducible memory promotion decision with no train/eval contamination and a measured benefit under the predeclared objective.

---

## 6. P2 work — controlled evolution, pilot and repository closure

### P2-1 — S4 agent self-modification v0 (offline only)

Tasks:
1. Allow the system to propose prompt, skill, capability-config and strategy-template candidates as immutable versions.
2. Evaluate every candidate offline against the same frozen regression and sealed held-out suite; record lineage, hashes, costs and regressions.
3. Human approval is required to promote any candidate. The system cannot modify main, its own verifier, oracle, contract, CI gate or approval policy.
4. Do not execute model-generated code on the host. Any future code-level mutation requires a separately reviewed sandbox/threat model.

**Exit:** offline candidate generation/evaluation with human promotion and rollback; no autonomous self-deployment.

### P2-2 — S5 population evolution (only after S4 is reliable)

Tasks:
1. Keep an archive of one baseline and at most one or two active candidates initially.
2. Bind every candidate to parent lineage, config/prompt/skill hash, evaluation split, metrics and evidence.
3. Require non-regression on sealed holdout; provide rollback to the last approved baseline.
4. Avoid unbounded populations, self-scoring or training/evaluation contamination.

**Exit:** reviewed population governance and reproducible promotion/rollback. Otherwise defer S5.

### P2-3 — S6 model training (conditional, not a default deliverable)

Only start after enough diverse, high-quality trajectories exist across programs/classes and the sealed evaluation is mature.

Tasks:
1. Define data rights/licensing, provenance, deduplication and train/eval separation.
2. Choose an open-weight base model and reproducible compute/toolchain.
3. Pre-register base-vs-trained comparisons, held-out programs/classes, budget and success criteria.
4. Compare verified rate, false accepts, cost and robustness; preserve the non-trained baseline.
5. Do not train on the sealed holdout or claim training benefit from the current four-case memory experiment.

**Exit:** reproducible improvement over the base model on sealed unseen binaries, or a documented no-go.

### P2-4 — WS7 product/pilot package

**Owners:** Lead + M2, with every module contributing its owned artefacts.

Tasks:
1. Narrow the first pilot wedge to source-unavailable Linux x86-64 ELF/bundled libraries with a known defect where upgrade/reboot is not immediately feasible.
2. Deliver candidate, frozen contract/cases, both proofs, guest attestation, support-matrix row, human-review summary, hashes, signed artefact, rollback/uninstall and reproducibility instructions.
3. Require human sign-off before any production change. No autonomous deployment or whole-program-correctness claim.
4. Run 1–3 design-partner scenarios; define acceptance, audit, retention, security and legal/liability requirements.
5. Measure time-to-mitigation, verified rate, false-positive/regression rate, review minutes, cost per verified fix and rollback success.
6. Price/SLA claims wait until pilot evidence supports them.

**Exit:** written partner go/no-go; if no pilot validates, state that commercial readiness remains unproven.

### P2-5 — WS8 repository/doc/evidence hygiene

Tasks:
1. Keep `AGENTS.md`, `docs/plan/34`, `docs/plan/37`, `docs/README.md`, `START-HERE.md` and plan/35 pointers in sync with current main and exact evidence now that #268–#273 are merged on main (`63264f1`). Remove stale Draft/head/CI claims; refresh the plan/37 snapshot as P0 PRs land (this docs PR #274 performs the first refresh).
2. Keep one current authority map. Historical plans and old summaries remain marked historical, not deleted to hide old results.
3. Run the evidence-index validator after every corpus/evidence change. Add only summary, manifest and hashes to git; keep large run outputs in Actions artifacts/releases.
4. Audit open issues and branches individually; archive/delete only after confirming content is merged or safely preserved. Do not delete unmerged/demo evidence by glob.
5. Keep CI tiers explicit: host unit/contract tests, legacy frozen guest regressions, production general S1 guest acceptance, and benchmark/evidence reconciliation.
6. Keep module labels, CODEOWNERS, ADRs, PR size and branch rules aligned. Every PR has one module label; integration changes are split unless M1 explicitly authorises an integration PR.

**Exit:** no stale current-state copy, no orphaned evidence, no unreviewed destructive cleanup and all canonical validators pass.

---

## 7. Dependency graph and parallel work

Use this order; do not start downstream GUI integration against an undocumented adapter.

State at the 2026-12-16 18:39 SGT snapshot: order 0 is merged on main `63264f1`; orders 1A–3B, 4 and 6 correspond to open PRs #288–#298 (see §2.2); order 5 (#284) is in progress.

| Order | Work (open PR at snapshot) | Owner/module | Depends on | Can run in parallel with |
|---|---|---|---|---|
| 0 | **Merged on main `63264f1`:** review/merge #268–#273 | Existing owners, M2 coordinates | — | — |
| 1A | Legacy engine adapter (**open PR #288**) | M5 / repair | Stack merged; plan/36 boundary in main | 1B, 1C |
| 1B | Legacy compliance adapter (**open PR #289**) | M3 / verify | Stack merged; independent boundary in main | 1A, 1C |
| 1C | Generic Strategy Authoring interface (**open PR #293**) | M4 / ai | Frozen request/schema agreement with M1/M5 | 1A, 1B |
| 2 | Benchmark wrappers/facade (**open PR #292**) | M2 / infra | 1A + 1B | Support-matrix design |
| 3A | Contract/case lifecycle + OutcomeV2 + GUI task state (**open PR #291** contract; GUI state in #297) | M1/M3 policy; M2 jobs/gui | WS2a/WS2b API, frozen-input rules | 1C |
| 3B | Production GuestBackend + verify-side attestation (**open PRs #296, #298**) | M3 / guest+verify | Stack merged; threat model and substrate decision | 2, 3A |
| 4 | GUI author/approve/dispatch flow (**open PR #297**) | M2 / gui+infra | 1C + 2 + 3A; #272/#273 merged on main | 3B can progress independently |
| 5 | WS2d E2E + attacks (**in progress, #284**) | M2/M3/M4/M5, split by module | 1A–4 | WS3 design |
| 6 | Two-proof gate + compliance coverage (**open PR #295**) | M3 / verify, M1 contract | WS2d evidence and result schema | WS4 capability design |
| 7 | Capability matrix and analysis/generalisation | M4/M5/M1 | Stable job/contract/proof interfaces | Scribe PoC preparation |
| 8 | Scribe evaluation + real-CVE benchmark | M5/M4/M1/M3 | WS3 + WS4 support matrix | S2/S3 experiment design |
| 9 | Pilot and hygiene | Lead/M2/all seats | General-repair v1 + benchmark evidence | Docs/branch audit |

Charter source/docs alignment (open PR #290) and the immutable evidence bundle/signed release envelope (open PR #294) run alongside the table; #294 depends on the contract/OutcomeV2 model (#291) and supports Gate D/E evidence and release separation. Any cross-module dependency is expressed through a documented public schema/CLI or separately owned PR. A PR that touches M3 and M5 paths must be split. The verify module must not import repair; GUI must not import AI/repair/verify internals.

---

## 8. Standard acceptance and review checklist for every PR

Every implementation PR must include:
- One module label and only that module's files.
- Exact current head/base SHA and parent PR dependency.
- Public API/schema changes, failure semantics and migration impact.
- Positive, negative, tamper and boundary tests appropriate to the new behaviour.
- `ruff check .`, full host suite `python -m pytest -q -m "not guest"`, `scripts/check_modules.py` with the PR's base/label, and relevant disposable-guest/cloud acceptance.
- No candidate/uploaded ELF executed on the host.
- No weakened oracle, skipped test relabelled pass, fake attestation, or self-written verdict.
- Evidence command/output/hash for any new empirical claim.
- At least one formal `APPROVED` review by M1/M3/M4/M5 on the exact final head. A COMMENTED review is not approval; M2 cannot approve.
- Updated owner-module docs and current plan/status links.

### Failure-state contract

| Condition | Required state |
|---|---|
| Missing contract/case/oracle support | static-only / needs-input / unsupported; no execution claim |
| Missing or invalid StrategyArtifact | authoring rejected or approval blocked |
| Missing/stale approval | runner refuses before Jobs CLI |
| Candidate generation only | execution completed, claim unverified |
| Compliance missing | compliance not_run, claim unverified |
| Behaviour backend missing | behaviour not_run, claim unverified |
| Either proof fails | rejected |
| Both proofs pass but bindings differ | failed/unverified; never verified |
| Guest cleanup/attestation uncertain | guest proof failed/not_run; never passed |
| Legacy replay | legacy/demo kind; never a generic S1 verified claim |

---

## 9. Release gates — do not skip

### Gate A: Stack integrated
- #268–#273 merged in order with final-head approvals.
- Exact main SHA and all tests recorded.
- PR/docs status reconciled.
- **Snapshot status (2026-12-16 18:39 SGT):** the six PRs are merged on main through `6c6e2d0`, `7594460`, `5ed2336`, `1bd37b6`, `2c5141b`, `63264f1`. Approval and CI records remain in GitHub PR history and are not re-asserted here; docs are refreshed by #274 and plan/37's dated snapshot.

### Gate B: Legacy compatibility preserved
- M5 and M3 adapters landed in their modules.
- Benchmark wrappers/facades are compatible.
- Historical S1.1 replay candidate/manifest/compliance outputs are differential-tested.
- No module import boundary violation.
- **Snapshot status:** open — requires #288, #289 and #292; none is merged on main yet.

### Gate C: One general upload/task path
- An unregistered ELF enters through the public upload path.
- Contract/cases are frozen and hash-bound.
- M4 StrategyArtifact is authored, validated, stored and human-approved.
- Runner uses Jobs CLI only; GUI renders persisted state only.
- Legacy G4 replay still works as a separate demo path.
- **Snapshot status:** open — requires #291, #293, #297 and WS2d #284 (plus the relevant merged stack); not yet demonstrated on main.

### Gate D: Production two-proof execution
- Real GuestBackend is configured and independently attested.
- Original and candidate execute in fresh isolated snapshots.
- Both proofs bind the same Job/context/contract/case-set/strategy/candidate hashes.
- All P0 attack cases fail closed.
- UI and evidence show exact oracle/backend/scope.
- **Snapshot status:** open — production GuestBackend is not configured on main; requires #296/#298, two-proof gate #295, release-envelope binding #294 and WS2d #284 acceptance.

### Gate E: General-repair v1 evidence
- Published support matrix matches actual code/tests.
- Every claimed repair has both proofs; unsupported/not_run counts remain visible.
- No denominator drift; evidence index passes.
- Behaviour proof scope is stated precisely (current v1 is exit-code-only unless a reviewed oracle extension lands).
- **Snapshot status:** open — requires #295/#294 and WS2d #284 evidence; plan/35 denominators remain unchanged (44/19/25 manifest, 17-case gate, 8/19 compliance coverage).

### Gate F: Generality/product claims
- Pre-registered real-CVE multi-variant evaluation with sealed holdout and blind track.
- Scribe go/no-go and independent validity argument.
- Reproducible per-class/macro/false-accept/cost report.
- Human-reviewed pilot evidence before commercial/production promises.
- **Snapshot status:** open — research/pilot work has not started or been accepted; no generality or commercial claim is made.

**A–E define a narrow, honest general-repair v1. F is required before broad generality/effectiveness/commercial claims.** There is no defensible finish line for “arbitrary ELF / arbitrary defect”; capability grows only by reviewed support-matrix entries and reproduced evidence.
