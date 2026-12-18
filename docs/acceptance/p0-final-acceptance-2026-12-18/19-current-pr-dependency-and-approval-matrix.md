# Current PR Dependency and Approval Matrix (single acceptance index)

**Status: DRAFT pre-approval index. Captured 2026-12-18 from GitHub current heads; refresh and freeze again before any approval/merge. Not a request for approval. M2 does not self-approve or merge.**

**Capture record:** 2026-12-18 22:00 Asia/Singapore (14:00 UTC), source: GitHub REST API /pulls?state=open&per_page=100. Point-in-time snapshot; open PR count refreshed in Appendix A. P0-09-1 stack #393 ea5c252d -> #392 181e5e6b -> #391 084fcac6 -> #390 f57477c2 -> #386 522119db -> #385 56837949 -> #384 46779f98 -> #385 56837949 -> #386 522119db -> #390 f57477c2 -> #391 084fcac6 (repair engine bytes) -> #392 181e5e6b (jobs pass-through); merge #392->#391->#390->#386->#385->#384. P0-09-2 #387, P0-09-3 #388, P0-09-4 #389 open; P0-09-1-R1 revocation race residual.



## 1. Purpose and two separate gates

This file is the single index for the current open PR stack, dependency order, CI/review/approval state, M1 policy decisions, post-merge follow-up, historical evidence validity and the final approval list. It separates:

- **Code merge gate:** current-head CI green, current-head review/approval by an authorized approver, no unresolved blocking review threads, dependencies merged/rebased, no old-head approval reused.
- **Product/policy gate (M1/authorized):** #353 live_model objective vs scope, Oracle expiry policy, historical evidence/legacy exceptions/residual risks, final P0 acceptance/release, publication acceptance (#365), and any production SUPPORTED claim. A code PR approval does NOT approve product policy.

M2 may implement, test, push and open PRs; M2 must not self-approve or merge. Approval pools are per PR labels/module gates (M1/M3/M4/M5 as applicable).

## 2. P0 closeout and current stack (exact current heads)

| PR | Title | Labels | Head | Base | CI latest (head) | Status | Gate/notes |
|---|---|---|---|---|---|---|---|
| #358 | refactor(infra): retire legacy gui_live_repair execution by default (#354) | module:infra,priority:P0,type:refactor | 70d72272 | main@db8c259d | modules:completed/success, test:completed/success | open | P0 base; module:infra; CI green; no current-head formal approval; merge first. |
| #359 | feat(gui): retire legacy live route and integrate capability binding view (#355) | module:gui,type:feat,priority:P0 | c97884d7 | p0/283-legacy-gui-retirement@70d72272 | modules:completed/success, test:completed/success | open | Depends #358; module:gui; CI green; rebase/re-run/re-review after #358 merges. |
| #360 | test(infra): P0 live-AI candidates and GitHub-cloud verifier acceptance (#356/#357) | module:infra,type:test,priority:P0 | 44bd6c7f | main@db8c259d | cloud native acceptance:completed/success, modules:completed/success, test:completed/success | open | P0 evidence; CI green incl cloud native acceptance; cloud run 50264568670 success on this head; merge independent. |
| #361 | feat(ai): add bounded-scan asm guard authoring helper (#356) | module:ai,type:feat,priority:P0 | f2696d29 | main@db8c259d | modules:completed/success, test:completed/success | open | AI authoring stack base; module:ai; CI green; dependency of #371. |
| #362 | docs(infra): add P0 final acceptance package with honest pending statuses (#287) | module:infra,type:docs,priority:P0 | f7aa048e | main@db8c259d | modules:completed/success, test:completed/success | open | This acceptance package; docs updates advance head; CI green at capture (refresh after this doc commit). |
| #363 | docs(contract): record legacy GUI live driver retirement in ADR-0012/0013 (#355) | module:contract,type:docs,priority:P0 | ffb007e1 | main@db8c259d | modules:completed/success, test:completed/success | open | ADR/docs; module:contract; CI green; independent docs merge. |
| #364 | feat(repair): explicit audited V3-guard to legacy EditManifestV1 adapter (#356) | module:repair,type:feat,priority:P0 | 3d47d74b | main@db8c259d | modules:completed/success, test:completed/success | open | Stack legacy adapter; module:repair; CI green; evidence bound in #360 provenance. |
| #365 | docs(infra): publish reviewed Charter V2.0.1 PDF with cleaned citations and provenance (#275) | module:infra,type:docs,priority:P0 | e7ab2939 | main@db8c259d | modules:completed/success, test:completed/success | open | Charter fixed 61-page PDF; module:infra docs; CI green; M1 publication acceptance pending. |
| #366 | feat(ai): capture safe provider response metadata in run_plan (#357) | module:ai,type:feat,priority:P0 | 25810f45 | main@db8c259d | modules:completed/success, test:completed/success | open | Provider metadata; module:ai; CI green; precedes #370/#371. |
| #367 | feat(jobs): add read-only Candidate CAS integrity inspection for verified OutcomeV2 (#355) | type:feat,priority:P0,module:jobs | e08542c0 | p0/355-gui-route-capability@c97884d7 | modules:completed/success, test:completed/success | open | Outcome integrity; module:jobs; CI green; precedes #368/#369. |
| #368 | feat(gui): revalidate Candidate CAS integrity before rendering verified claims (#355) | module:gui,type:feat,priority:P0 | d5e79553 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | open | GUI CAS revalidation; module:gui; base #367; CI green; rebase/re-run after #367 merges. |
| #369 | feat(jobs): add read-only OutcomeV2/EvidenceBundle inspect and validate CLI (#355) | type:feat,priority:P0,module:jobs | 9cba3849 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | open | Outcome/Evidence CLI; module:jobs; base #367; CI green; TOCTOU-hardened head 9cba3849; rebase/re-run after #367 merges. |
| #370 | feat(infra): persist provider request id, metadata and response hash in live entrypoints (#357) | module:infra,type:feat,priority:P0 | 81801c98 | p0/357-provider-metadata@25810f45 | modules:completed/failure, test:completed/success | open | Infra capture; CI modules FAILURE expected until governance PR #372 is approved/merged and #370 is rebased (pre-existing pipeline.ai/analyze imports); test green; no old-head approval reuse. |
| #371 | feat(ai): persist safe provider metadata in scan guard authoring (#357) | module:ai,type:feat,priority:P0 | 61f0b7f1 | p0/356-guard-authoring@f2696d29 | modules:completed/success, test:completed/success | open | AI capture; base #361; branch includes #366 cherry-pick 60c876b; CI green; re-stack/rebase after #366/#361 merge; merge order #366 -> #361 -> #371. |
| #372 | chore(infra): declare analysis/ai dependencies for live orchestration entrypoints (governance) | module:infra,priority:P0,type:chore | 0a9363f4 | main@db8c259d | modules:completed/success, test:completed/success | open | Governance: infra may_depend_on += analysis, ai; CI green; must be approved/merged before #370 rebase/CI; not a runtime feature. |
| #373 | docs(infra): freeze read-only Live-AI orchestration boundaries and acceptance matrix (#353) | module:infra,type:docs,priority:P0 | 8fd59a14 | main@db8c259d | modules:completed/success, test:completed/success | open | Docs-only #353 design + acceptance matrix; CI at capture (refresh); no runtime change; no Oracle/fixture scope decision. |

## 2b. P1 audit/fix stack (current heads; all open at capture)

| PR | Title | Labels | Head | Base | Status | CI latest (head) | Gate/notes |
|---|---|---|---|---|---|---|---|
| #374 | docs(infra): add independent P1 capability lifecycle regression audit (#300) | module:infra,type:docs,priority:P1 | 83104d2d | main@db8c259d | open | modules:completed/success, test:completed/success | P1 capability lifecycle audit; docs-only; CI modules/test green at prior capture; refresh. |
| #375 | fix(contract): fail closed on partial declared capability dependency snapshots (#300) | module:contract,type:fix,priority:P1 | 127206f1 | main@db8c259d | open | modules:completed/success, test:completed/success | P1-1 fix: partial declared dependency snapshots fail closed + bidirectional key-set drift; CI green at prior capture; refresh. |
| #376 | docs(infra): add independent P1-2 binary fact stack regression audit (#310) | module:infra,type:docs,priority:P1 | e24ccf07 | main@db8c259d | open | modules:completed/success, test:completed/success | P1-2 binary fact audit; docs-only; CI modules green/test refresh. |
| #377 | fix(analysis): record capstone tool_versions in candidate and CFG facts (#310) | module:analysis,type:fix,priority:P1 | 59edadc8 | p1/unified-facts-all@c7dd9ffa | open | modules:completed/success, test:completed/success | P1-2-1 fix: capstone tool_versions in candidate/CFG facts; base #318 stack; CI modules green/test refresh. |
| #378 | docs(infra): add independent P1-3 E9 trampoline research PoC audit (#319) | module:infra,type:docs,priority:P1 | 9c439916 | main@db8c259d | open | modules:completed/success, test:completed/success | P1-3 E9 trampoline audit; docs-only; P1-3-1 critical call-target defect; CI modules green/test refresh. |
| #379 | fix(repair): re-encode displaced E8 call target in E9 trampoline PoC (#319) | module:repair,type:fix,priority:P1 | 8c0c3209 | p1/rewriter-backend-poc@23cb5e3d | open | modules:completed/success, test:completed/success | P1-3-1 fix: re-encode displaced E8 call target; base #320; CI modules green/test refresh. |
| #380 | docs(infra): add independent P1-4 Scribe-style research PoC audit (#321) | module:infra,type:docs,priority:P1 | ec77b0bb | main@db8c259d | open | modules:completed/success, test:in_progress/None | P1-4 Scribe audit; docs-only; D3/D5/D6 promotion gates; CI pending at capture. |

| #381 | P0 final acceptance freeze checklist (readiness structure) | module:infra,type:docs,priority:P0 | 6cd916f3 | main@db8c259d | open | modules/test refresh | READY_FOR_REVIEW; not accepted/frozen; no release approval requested |
| #382 | P0 GUI/CLI four-surface parity PRE-MERGE audit | module:infra,type:docs,priority:P0 | 1a8e9766 | main@db8c259d | open | modules/test refresh | READY_FOR_REVIEW; G-1/G-2/G-3/G-4 open; final merged-head parity EVIDENCE_PENDING |

| #383 | P0-09 cross-module trust-boundary audit PRE-MERGE (16 canonical) | module:infra,type:docs,priority:P0 | 51cbc32b | p0/acceptance-package@1fc0a8ff | open | modules/test refresh | READY_FOR_REVIEW; P0-09-1/P0-09-2 OPEN, P0-09-3/4 open; findings not PASS |

| #384 | P0-09-1 runner forwards persisted approval to execute-s1 | module:infra,type:fix,priority:P0 | 46779f98 | main@db8c259d | open | modules green/test red until #385/#386 merged | BLOCKED stack base; 4-line runner diff; merge last |
| #385 | P0-09-1 gui CLI parity test binds persisted approval | module:gui,type:test,priority:P0 | 56837949 | p0/p0-09-runner-approval@13a40e17 | open | modules green/test red until #386 merged | BLOCKED stack middle; merge after #386 |
| #386 | P0-09-1 jobs execute-s1 approval enforcement | module:jobs,type:fix,priority:P0 | 522119db | p0/p0-09-gui-exec-approval@2bdf1fc8 | open | combined target: 32 targeted/64 jobs+runner pass; CI running | BLOCKED stack top; merge first (into #385, then #384) |

| #387 | P0-09-2 verifier attestation threat model (PENDING_M1_DECISION) | module:infra,type:docs,priority:P0 | a5f32e99 | main@db8c259d | open | modules/test refresh | READY_FOR_REVIEW; decision PENDING_M1_DECISION; P0-09-2 OPEN; no signature impl |

| #388 | P0-09-3 research/evidence script execution boundary guards | module:infra,type:fix,priority:P0 | 37a0a9e5 | main@db8c259d | open | modules/test refresh | READY_FOR_REVIEW; P0-09-3 OPEN residual; no product code |

| #389 | P0-09-4 legacy replay transport-not-invoked isolation tests | module:gui,type:test,priority:P0 | e7d86d88 | main@db8c259d | open | modules/test refresh | READY_FOR_REVIEW; actual entry app/pipeline_replay (gui), not ai; 5 passed |

| #390 | P0-09-1 hardening: persisted task approval + strategy CAS re-verify/immutable bytes | module:jobs,type:fix,priority:P0 | f57477c2 | p0/p0-09-execute-approval@522119db | open | targeted 36 passed; CI running | READY_FOR_REVIEW; stack top; merge first (#390->#386->#385->#384) |

| #391 | P0-09-1 engine consumes verified strategy_bytes (no CAS reread) | module:repair,type:fix,priority:P0 | 084fcac6 | p0/p0-09-execute-hardening@f57477c2 | open | 13 repair tests pass; CI running | BLOCKED stack; merge after #392, before #390 |
| #392 | P0-09-1 service pass-through of strategy_bytes across prepare/verify/engine | module:jobs,type:fix,priority:P0 | 181e5e6b | p0/p0-09-engine-strategy-bytes@084fcac6 | open | 45 jobs+runner+cli tests pass; CI running | BLOCKED stack top; merge first |

| #393 | P0-09-1 infra ws2d direct Jobs CLI parity caller approval binding | module:integration,type:test,priority:P0 | ea5c252d | p0/p0-09-service-strategy-bytes@181e5e6b | open | CI running | READY_FOR_REVIEW; stack top; merge first (#393->#392->#391->#390->#386->#385->#384) |

## 3. Strict dependency / merge order

1. **#358 -> #359 -> #367 -> (#368, #369).** #359 bases on #358; #367 bases on #359; #368 and #369 both base on #367 branch. Merge #367 first, then #368/#369 (retarget/rebase to main as needed; rerun CI and re-review each final head).
2. **#366 -> #370; #366 -> #361 -> #371.** #370 bases on #366 branch. #371 bases on #361 and contains #366 cherry-pick 60c876b; after #366/#361 merge, rebase #371, verify duplicate commit/diff, rerun CI and re-review. No capture PR merges before its base.
3. **#372 (governance) -> #370 (infra capture).** #370 CI modules is blocked on the infra dependency declaration. Do not merge #370 with an expected-failing modules job; merge #372 first, rebase #370 on merged main, rerun modules/test, re-review final head.
4. **Independent P0 evidence/docs:** #360 (evidence+cloud run; do not advance its head without new cloud verification/provenance), #363 (ADRs), #364 (repair adapter), #365 (charter publication PDF), #362 (this index), #373 (#353 design). #373 does not start #353 implementation.
5. **P1/P2 groups** (appendix) are separate open stacks pending approvals; do not merge them through P0 PRs or reuse P0 approvals.
6. **After capture integration (#370/#371) is effective and merged:** execute the seven-fixture real over-read re-call per #362 doc 18 with new cloud run, request ID/metadata/response hash capture and not_returned/not_provided_by_provider rules; no old evidence backfill; update provenance-binding with new head run.

## 4. Review / approval / unresolved-thread state

- At capture, no current-head formal APPROVED review exists for any P0/current PR listed above; all approvals remain pending. M2 cannot self-approve.
- Do not treat earlier-head CI, earlier reviews, or previous evidence as valid for a new head. Every push/rebase requires current-head CI and fresh review/approval.
- Unresolved review threads: verify on GitHub at final approval capture; none are claimed resolved here. Any requested change requires new commit + CI + re-review.
- Expected CI exceptions: #370 modules pending #372 governance; #350 modules expected M3 bootstrap gate (see appendix); all other listed P0 heads at capture are green or test-in-progress for #373 (refresh).

## 5. M1 policy / scope decisions required (not code approvals)

| Decision | Needed for | Current state |
|---|---|---|
| #353 default live_model objective vs scope adjustment | Product live-AI path/P0-07 completion | Pending M1; design #373 is read-only and does not decide it. |
| Oracle expiry policy | Oracle/profile policy | Pending M1; not decided by M2; not changed by #373/#369. |
| Historical evidence / legacy exceptions / residual risks | P0 acceptance and evidence claims | Pending M1; old request_id not captured/over-read limitations retained, not backfilled. |
| #275 publication acceptance | P0-02/03 closeout | Pending M1; fixed 61-page PDF in #365 ready for acceptance. |
| Final P0 acceptance/release approval and any SUPPORTED claim | P0 completion | Pending; production SUPPORTED must not be claimed. |
| #350 M3 bootstrap/gate | Governance bootstrap | Expected modules failure requires M3 approval; not a script defect. |

## 6. Post-merge mandatory actions / evidence reruns

- Each stacked PR rebase: #359 after #358; #367 after #359; #368/#369 after #367; #370 after #372; #371 after #366/#361. Rerun full CI (test/modules/import boundaries/docs links) and obtain fresh final-head review/approval.
- Recapture 12-governance-baseline.json and this matrix at final freeze; update PR bodies/bases/heads; do not reuse old approvals.
- Cloud evidence: #360 cloud run 50264568670 on head 44bd6c7f (artifact/verification bound); if any evidence-affecting head changes, new cloud-acceptance run + provenance binding required.
- Real over-read re-call: only after #366 + #370 + #371 effective/merged; new evidence files/cloud run; old limitations and historical runs retained as prior; no backfill.

## 7. Historical evidence validity (as of this capture)

| Evidence | Status | Notes |
|---|---|---|
| #360 7-fixture live candidates + cloud verification | VALID for current #360 head 44bd6c7f (cloud run 50264568670 success; prior 50246974972/50245428823 retained) | Bound to head/candidates; do not reuse as evidence for a different head or for new over-read metadata. |
| provider request IDs / response metadata in old evidence | NOT CAPTURED (historical limitation) | Retained honestly; #366/#370/#371 apply to future calls only; no backfill. |
| over-read-01 response_sha256 | NOT STORED by old run_auto (not_returned) | Replacement requires real re-call after capture integration; do not reconstruct from plan. |
| #365 fixed 61-page PDF b358d38a... | CURRENT; supersedes old 64-page b0f7cfb8... | Source unchanged bd1168a9...; checker 0 anomalies; M1 publication acceptance pending. |
| #359 four-surface audit on c97884d7 | VALID for #359 head; #367/#368/#369 add integrity/CLI and supersede gap 4 | Final merged-head rerun still required. |
| #370/#371 capture integration | NOT YET EFFECTIVE (open PRs) | Do not treat any capture path as available until merged/approved; no real re-call executed. |
| earlier failed/cloud dev runs | RETAINED history, not pass evidence | 50240827594/50241800825 failures, 50245145614 criterion-name failure, etc. remain honest history. |

### P1 audit/fix results (2026-12-18)
- P1-1 capability lifecycle audit #374: A1/A2/A4/A5/A6 PASS; A3 defect P1-1 fixed by #375 (partial non-empty declared dependency_versions fail closed; bidirectional key-set drift; explicit empty {} no-constraints retained; never SUPPORTED). Residual R1: capability_attestation.py not wired into production derivation; SUPPORTED unreachable; fail-closed.
- P1-2 binary facts audit #376: B1/B2/B5/B6 PASS; B3 PASS with O1 (no explicit tri-state enum; confidence/null/empty/error semantics documented); B4 defect P1-2-1 fixed by #377 (capstone tool_versions in function_candidates/function_cfgs; site_facts already had capstone 5.0.7); P1-2 stack #311-#318/#351 remains unmerged; final merge/CI/review required.
- P1-3 E9 trampoline audit #378: C1/C5 PASS; C2 G1 (caller-supplied site, no frozen Contract binding); C3 G2 (internal self-checks only, no independent verifier/behaviour proof); C4 P1-3-1 critical defect fixed by #379 (displaced E8 call target shifted by trampoline delta 0x3e6c; re-encode to original target + rel32 check; single/batch tests decode target); C6 G3 (explicit Go/No-go checklist missing). Research-only; no production wiring.
- P1-4 Scribe audit #380: D1/D2 PASS; D3 PARTIAL/G-D3 (declared plan inputs only; no model/prompt/error/compiler invocation provenance/contract identity); D4 PASS for footprint/argument validation; D5 GAP/G-D5 (plan-declared ranges; structural slug/proof validation only; proofs_independently_verified=false/candidate_bytes_revalidated=false; no independent behaviour/two-proof verification); D6 PARTIAL/G-D6 (fail-closed codes pass; no explicit promotion Go/No-go). No critical code defect comparable to P1-3-1; no code-fix PR from this audit.
- P2/Plan 37/Partner Pilot not started; no final release approval requested; research-only PoCs not wired into production.

### P0 freeze readiness and parity audit (2026-12-18)
- #381 added freeze checklist readiness structure (status vocabulary; all approvals NOT_REQUESTED; release approval NOT_REQUESTED; no item marked APPROVED/PASS).
- #382 PRE-MERGE GUI/CLI four-surface parity audit: 33 app tests + 27 jobs tests passed; CLI job-mismatch probe invalid; S1/S2 PASS, S3 PASS with G-1 (no dedicated GUI job-id-mismatch test), S4 PASS with G-2 Oracle expiry policy/G-3 final merged-head/G-4 legacy policy; no demonstrated bypass; final merged-head parity EVIDENCE_PENDING.

### P0-09-4 replay transport isolation (2026-12-18)
- #389 module:gui test-only: actual replay entry app/pipeline_replay.py::run_replay (POST /api/pipeline/replay) replays frozen candidate/manifest; no pipeline.ai/provider imports. Tests: 5 passed; normal replay verified with transport sentinel 0 calls; DEEPSEEK_API_KEY/MODEL configured still 0; failing sentinel still completes; missing frozen candidate -> ReplayError fail-closed 0 calls; malformed cases JSON -> ValueError fail-closed 0 calls; static no transport tokens. No production behavior change; no model/Prompt/Memory/StrategyArtifact schema/Replay semantics change. Residual: legacy replay uses frozen candidate/manifest not Strategy Artifact; future frozen-strategy replay must use same sentinel; P0-09-4 OPEN until CI/approval.

### P0-09-3 research scripts boundary (2026-12-18)
- #388 guards scripts/run_auto.py, live_evidence.py, evolve_corpus_run.py: reject formal roots var/artifacts|var/tasks|var/events|var/outcomes incl symlink; marker artifact_use=research_only/formal_verified=false/release_authorized=false; live_evidence/run_auto/evolve refuse formal --out and write nothing. Classification: run_auto=offline research/evidence orchestrator, live_evidence=offline evidence helper, mechanisms=research/evolve adapter only used by evolve+tests (no product imports, unchanged), evolve=offline corpus tool. Formal consumers/schemas exclude research outputs; tests 7 passed, tests/scripts+evolve 247 passed. Residual: markers advisory (P0-09-2 M1 pending), external formal stores outside repo root undetectable, mechanisms must not be imported by product.

### P0-09-2 threat model (2026-12-18)
- #387 docs-only docs/security/verifier-attestation-threat-model.md: seven M1 questions, scenarios S1-S5 (normal caller/local artifact modifier/Engine-AI compromised/GUI-CLI tampered/key compromise), options D-A trusted store/D-B signed verifier evidence (recommended target)/D-C release-only (insufficient)/D-D remote attested verifier/D-E phased gating; decision state PENDING_M1_DECISION; no production signature algorithm/key storage/schema/implementation chosen; current facts: require_signature default false, Outcome/Evidence no verifier signature, local artifact forgery risk OPEN.

### P0-09-1 approval-enforcement fix stack (2026-12-18)
- #384 (module:infra runner payload) -> #385 (module:gui CLI parity test passes persisted approval) -> #386 (module:jobs execute-s1 requires canonical approval validation through public authoring CLI; missing -> approval_required; invalid/stale/mismatch/CAS tamper -> approval_invalid; service never invoked without approval). Merge order #386 -> #385 -> #384; each merge changes final head -> rerun CI/review. Combined branch tests: 32 targeted app/jobs/runner + 64 jobs/runner passed; ruff pass. Research scripts run_auto/live_evidence/mechanisms still call low-level apply directly (non-product residual under P0-09); no approved=true shortcut.

### P0-09 trust-boundary audit (2026-12-18, PRE-MERGE)
- #383 updated canonical 16-p0-09-cross-module-audit.md on open heads; 33 app tests + 27 jobs tests + 66 verify/contract tests + 21 Jobs S1/admission tests passed; no single tree with both sibling #368/#369; final merged-head EVIDENCE_PENDING.
- Boundaries: Jobs->Apply PARTIAL (P0-09-1: approval enforced at GUI /start only; public Jobs execute-s1 and low-level apply_plan/apply_guard_plan no approval check; test_s1_cli invokes execute-s1 directly; scripts call apply directly); Apply->Verifier PASS; Verifier->Outcome PARTIAL (P0-09-2: verifier signature optional/default off, OutcomeV2/EvidenceBundle carry no verifier signature, integrity checks consistency not authenticity -> single-point local artifact forgery risk); Outcome->Evidence PASS pre-merge; Evidence->Release PASS boundary (release NOT_REQUESTED); GUI/CLI->Jobs PASS pre-merge.
- P0-09-3: G-1/G-2/G-3/G-4/P1 gates; P0-09-4 replay transport assertion gap. Findings OPEN/BLOCKED; separate fix/decision required; no production change in audit.

### Final approval evidence package (2026-12-18)
- Added 20-final-approval-evidence-package.md: #392->#384 stack heads/CI links/evidence, #390 hardening, #391/#392 immutable bytes/TOCTOU, P0-09-1-R1 residual; #388 (head 37a0a9e5, base p0/infra-live-deps #372@0a9363f4) and #389 (head e7d86d88) independent evidence; approval statuses NOT_REQUESTED; P0-09 remains OPEN; #383 re-audit only after merged unified main.

## 8. Final approval PR list scope (grouped; all unmerged PRs at capture)

The final approval list at freeze must include every still-unmerged PR in the P0 dependency chain and any P1/P2 PR included in the delivery scope. Current categories:

- **Base dependency stack:** #358, #359.
- **Outcome / GUI / CLI:** #367, #368, #369.
- **Provider metadata + capture integration:** #366, #370, #371.
- **Original AI authoring stack:** #361.
- **Acceptance docs / design:** #362, #363, #373 (and #365 publication).
- **Evidence / adapters:** #360, #364.
- **Governance / module dependency:** #372, #349, #350.
- **P1 audit/fix + P0 readiness/audits:** #374, #375, #376, #377, #378, #379, #380, #381, #382, #383.
- **P1 stacks open (appendix; include if still unmerged and in scope):** P1-2 #311-#318 + #351; P1-3 #320 + #379; P1-4 #322; other P1/P2 #327-#330, #336-#345, #342, #344.
- **P1 audit residual/promotion gates:** P1-1 R1 (attestation not wired); P1-2 R1 (same); P1-3 G1/G2/G3; P1-4 G-D3/G-D5/G-D6.

If any of #358/#359 are merged before freeze, remove them from the pending list and keep them only as baseline. #362/#373 docs do not substitute for code approvals. #372 must be approved/merged before #370 final head. M2 does not self-approve/merge.

## Appendix A. All open PRs at capture (exact current heads; refresh at freeze)

| PR | Title | Labels | Head | Base | CI latest (head) | Status |
|---|---|---|---|---|---|---|
| #311 | feat(analysis): extract deterministic ELF64 facts for ET_EXEC/PIE/stripped analysis (#310) | module:analysis,type:feat,priority:P1 | 987f1a02 | main@db8c259d | captured in #362 CI snapshot | open |
| #312 | feat(analysis): extract deterministic ELF64 symbol facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | c7f21730 | p1/binary-facts@987f1a02 | captured in #362 CI snapshot | open |
| #313 | feat(analysis): extract deterministic ELF64 relocation facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | ad6bc080 | p1/site-facts@7e3a43ce | captured in #362 CI snapshot | open |
| #314 | feat(analysis): aggregate unified ELF64 binary fact set for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 41614a3d | p1/elf-symbols@c7f21730 | captured in #362 CI snapshot | open |
| #315 | feat(analysis): infer x86-64 ABI facts and attach to unified facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 22908d4b | p1/unified-binary-facts@41614a3d | captured in #362 CI snapshot | open |
| #316 | feat(analysis): add symbol-derived function boundary facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 88eb019f | p1/abi-facts@22908d4b | captured in #362 CI snapshot | open |
| #317 | feat(analysis): extract x86-64 call/branch/load/store instruction site facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 7e3a43ce | p1/function-boundaries@88eb019f | captured in #362 CI snapshot | open |
| #318 | feat(analysis): aggregate relocations, boundaries and site facts into BinaryFactSetV1 (#310) | module:analysis,type:feat,priority:P1 | c7dd9ffa | p1/elf-relocations@ad6bc080 | captured in #362 CI snapshot | open |
| #320 | feat(repair): add E9 trampoline binary rewriter backend PoC (#319) | module:repair,type:feat,priority:P1 | 23cb5e3d | main@aed7cb08 | captured in #362 CI snapshot | open |
| #322 | feat(repair): add Scribe-style backend rewrite footprint PoC (#321) | module:repair,type:feat,priority:P1 | f9dab610 | main@aed7cb08 | captured in #362 CI snapshot | open |
| #327 | feat(infra): add WS6 benchmark pre-registration validator (#326) | module:infra,type:feat,priority:P1 | 3de4b2d8 | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #328 | feat(evolve): add hash-bound S3 memory snapshot validation (#325) | type:feat,priority:P1,module:evolve | 6ca4dffa | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #329 | feat(analysis): extend S2 site candidate universe to call/branch/format sites (#324) | module:analysis,type:feat,priority:P1 | daf98ed0 | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #330 | feat(analysis): add evidence-bound root-cause hypothesis review (#323) | module:analysis,type:feat,priority:P1 | 6483877c | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #336 | feat(evolve): add offline evolution candidate and human promotion records (#331) | type:feat,priority:P2,module:evolve | a7a0d583 | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #337 | chore(infra): add docs link/index hygiene checker and refresh plan index (#335) | module:infra,type:feat,priority:P2 | f56a4bae | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #338 | feat(evolve): add training pre-registration and data-isolation validator (#333) | type:feat,priority:P2,module:evolve | cbae5e1f | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #339 | feat(infra): add WS7 partner-pilot package manifest validator (#334) | module:infra,type:feat,priority:P2 | 3826b2c6 | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #340 | feat(evolve): add bounded S5 population archive validation (#332) | type:feat,priority:P2,module:evolve | 364c8132 | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #341 | feat(infra): validate WS6 benchmark run records against pre-registration (#326) | module:infra,type:feat,priority:P1 | 445ca469 | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #342 | docs(infra): refresh plan/37 current status and plan/39 merge state (#335) | module:infra,type:docs,priority:P2 | 254bc8ac | main@db8c259d | captured in #362 CI snapshot | open |
| #343 | feat(evolve): add human-authorized rollback record for S4 promotion (#331) | type:feat,priority:P2,module:evolve | fd94ce18 | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #344 | docs(infra): add P1/P2 acceptance matrix and batch-review guide (#287) | module:infra,type:docs,priority:P1 | 9a1fc1eb | main@db8c259d | captured in #362 CI snapshot | open |
| #345 | feat(analysis): add frozen blind-localisation bundle and post-freeze scoring (#324) | module:analysis,type:feat,priority:P1 | b6905e9b | main@6e0f8e3b | captured in #362 CI snapshot | open |
| #349 | Governance alignment 1/2: contract test compatibility for M3-exclusive CODEOWNERS paths (#348) | module:contract,type:test,priority:P1 | bf837e86 | main@db8c259d | captured in #362 CI snapshot | open |
| #350 | Governance alignment 2/2: M3 exclusive code owner for verification/guest paths (#348) | module:infra,type:docs,priority:P1 | e93b27ed | contract/m3-codeowners-test-compat@bf837e86 | captured in #362 CI snapshot | open |
| #351 | test(analysis): add P1-2 BinaryFactSet acceptance matrix and invariants (#310) | module:analysis,type:test,priority:P1 | 2405a40a | p1/unified-facts-all@c7dd9ffa | captured in #362 CI snapshot | open |
| #358 | refactor(infra): retire legacy gui_live_repair execution by default (#354) | module:infra,priority:P0,type:refactor | 70d72272 | main@db8c259d | captured in #362 CI snapshot | open |
| #359 | feat(gui): retire legacy live route and integrate capability binding view (#355) | module:gui,type:feat,priority:P0 | c97884d7 | p0/283-legacy-gui-retirement@70d72272 | captured in #362 CI snapshot | open |
| #360 | test(infra): P0 live-AI candidates and GitHub-cloud verifier acceptance (#356/#357) | module:infra,type:test,priority:P0 | 44bd6c7f | main@db8c259d | captured in #362 CI snapshot | open |
| #361 | feat(ai): add bounded-scan asm guard authoring helper (#356) | module:ai,type:feat,priority:P0 | f2696d29 | main@db8c259d | captured in #362 CI snapshot | open |
| #362 | docs(infra): add P0 final acceptance package with honest pending statuses (#287) | module:infra,type:docs,priority:P0 | 4de2f1c1 | main@db8c259d | captured in #362 CI snapshot | open |
| #363 | docs(contract): record legacy GUI live driver retirement in ADR-0012/0013 (#355) | module:contract,type:docs,priority:P0 | ffb007e1 | main@db8c259d | captured in #362 CI snapshot | open |
| #364 | feat(repair): explicit audited V3-guard to legacy EditManifestV1 adapter (#356) | module:repair,type:feat,priority:P0 | 3d47d74b | main@db8c259d | captured in #362 CI snapshot | open |
| #365 | docs(infra): publish reviewed Charter V2.0.1 PDF with cleaned citations and provenance (#275) | module:infra,type:docs,priority:P0 | e7ab2939 | main@db8c259d | captured in #362 CI snapshot | open |
| #366 | feat(ai): capture safe provider response metadata in run_plan (#357) | module:ai,type:feat,priority:P0 | 25810f45 | main@db8c259d | captured in #362 CI snapshot | open |
| #367 | feat(jobs): add read-only Candidate CAS integrity inspection for verified OutcomeV2 (#355) | type:feat,priority:P0,module:jobs | e08542c0 | p0/355-gui-route-capability@c97884d7 | captured in #362 CI snapshot | open |
| #368 | feat(gui): revalidate Candidate CAS integrity before rendering verified claims (#355) | module:gui,type:feat,priority:P0 | d5e79553 | p0/355-outcome-integrity@e08542c0 | captured in #362 CI snapshot | open |
| #369 | feat(jobs): add read-only OutcomeV2/EvidenceBundle inspect and validate CLI (#355) | type:feat,priority:P0,module:jobs | 9cba3849 | p0/355-outcome-integrity@e08542c0 | captured in #362 CI snapshot | open |
| #370 | feat(infra): persist provider request id, metadata and response hash in live entrypoints (#357) | module:infra,type:feat,priority:P0 | 81801c98 | p0/357-provider-metadata@25810f45 | captured in #362 CI snapshot | open |
| #371 | feat(ai): persist safe provider metadata in scan guard authoring (#357) | module:ai,type:feat,priority:P0 | 61f0b7f1 | p0/356-guard-authoring@f2696d29 | captured in #362 CI snapshot | open |
| #372 | chore(infra): declare analysis/ai dependencies for live orchestration entrypoints (governance) | module:infra,priority:P0,type:chore | 0a9363f4 | main@db8c259d | captured in #362 CI snapshot | open |
| #373 | docs(infra): freeze read-only Live-AI orchestration boundaries and acceptance matrix (#353) | module:infra,type:docs,priority:P0 | 92bdf505 | main@db8c259d | captured in #362 CI snapshot | open |
| #374 | docs(infra): add independent P1 capability lifecycle regression audit (#300) | module:infra,type:docs,priority:P1 | 83104d2d | main@db8c259d | captured in #362 CI snapshot | open |
| #375 | fix(contract): fail closed on partial declared capability dependency snapshots (#300) | module:contract,type:fix,priority:P1 | 127206f1 | main@db8c259d | captured in #362 CI snapshot | open |
| #376 | docs(infra): add independent P1-2 binary fact stack regression audit (#310) | module:infra,type:docs,priority:P1 | e24ccf07 | main@db8c259d | captured in #362 CI snapshot | open |
| #377 | fix(analysis): record capstone tool_versions in candidate and CFG facts (#310) | module:analysis,type:fix,priority:P1 | 59edadc8 | p1/unified-facts-all@c7dd9ffa | captured in #362 CI snapshot | open |
| #378 | docs(infra): add independent P1-3 E9 trampoline research PoC audit (#319) | module:infra,type:docs,priority:P1 | 9c439916 | main@db8c259d | captured in #362 CI snapshot | open |
| #379 | fix(repair): re-encode displaced E8 call target in E9 trampoline PoC (#319) | module:repair,type:fix,priority:P1 | 8c0c3209 | p1/rewriter-backend-poc@23cb5e3d | captured in #362 CI snapshot | open |
| #380 | docs(infra): add independent P1-4 Scribe-style research PoC audit (#321) | module:infra,type:docs,priority:P1 | ec77b0bb | main@db8c259d | captured in #362 CI snapshot | open |
| #381 | docs(infra): add P0 final acceptance freeze readiness checklist (#362) | module:infra,type:docs,priority:P0 | bcba73ec | main@db8c259d | captured in #362 CI snapshot | open |
| #382 | docs(infra): add PRE-MERGE P0 GUI/CLI four-surface parity and negative audit (#355) | module:infra,type:docs,priority:P0 | 1a8e9766 | main@db8c259d | captured in #362 CI snapshot | open |
| #383 | docs(infra): add PRE-MERGE P0-09 cross-module trust-boundary audit | module:infra,type:docs,priority:P0 | 1baf5ed8 | p0/acceptance-package@0f21624b | captured in #362 CI snapshot | open |
| #384 | fix(infra): forward persisted approval binding from task runner to Jobs execute-s1 (P0-09-1) | module:infra,type:fix,priority:P0 | 46779f98 | main@db8c259d | captured in #362 CI snapshot | open |
| #385 | test(gui): bind CLI parity execute-s1 call to persisted approval (P0-09-1) | module:gui,type:test,priority:P0 | 56837949 | p0/p0-09-runner-approval@46779f98 | captured in #362 CI snapshot | open |
| #386 | fix(jobs): require validated approval at public execute-s1 boundary (P0-09-1) | type:fix,priority:P0,module:jobs | 522119db | p0/p0-09-gui-exec-approval@56837949 | captured in #362 CI snapshot | open |
| #387 | docs(infra): add P0-09-2 verifier attestation threat model and M1 decision options | module:infra,type:docs,priority:P0 | a5f32e99 | main@db8c259d | captured in #362 CI snapshot | open |
| #388 | fix(infra): isolate research/evidence scripts from formal artifact roots (P0-09-3) | module:infra,type:fix,priority:P0 | 37a0a9e5 | main@db8c259d | captured in #362 CI snapshot | open |
| #389 | test(gui): verify legacy replay never invokes model/provider transport (P0-09-4) | module:gui,type:test,priority:P0 | e7d86d88 | main@db8c259d | captured in #362 CI snapshot | open |
| #390 | fix(jobs): validate persisted task approval and re-verify strategy CAS before apply (P0-09-1) | type:fix,priority:P0,module:jobs | f57477c2 | p0/p0-09-execute-approval@522119db | captured in #362 CI snapshot | open |
| #391 | fix(repair): consume verified strategy_bytes instead of rereading Strategy CAS (P0-09-1) | module:repair,type:fix,priority:P0 | 084fcac6 | p0/p0-09-execute-hardening@f57477c2 | captured in #362 CI snapshot | open |
| #392 | fix(jobs): pass verified strategy_bytes through prepare_context, verify pass and engine (P0-09-1) | type:fix,priority:P0,module:jobs | 181e5e6b | p0/p0-09-engine-strategy-bytes@084fcac6 | captured in #362 CI snapshot | open |
| #393 | test(infra): bind ws2d direct Jobs execute-s1 call to persisted approval (P0-09-1) | module:integration,type:test,priority:P0 | ea5c252d | p0/p0-09-service-strategy-bytes@181e5e6b | captured in #362 CI snapshot | open |

Captured open PR count: 63. Expected exceptions: #350 modules = M3 bootstrap gate; #370 modules = pending governance #372; #384-#386/#390-#392 test expected red until stack merged; #388 test refresh; #362 CI refresh.


### Final pre-approval CI snapshot (2026-12-18 22:20 SGT)
- #372 0a9363f4 modules+test success (run 50297897835); #388 37a0a9e5 base p0/infra-live-deps modules+test success (run 50297969660); #389 e7d86d88 modules+test success (run 50294239363); #387 a5f32e99 modules+test success (run 50292672136); #381 bcba73ec modules+test success (run 50298126416); #383 1baf5ed8 modules+test success (run 50290765107); #393 ea5c252d module:integration+type:test CI rerunning; #392 181e5e6b modules success/test failure fixed by #393; #384-#386/#390/#391 test red until stack merged; #362 test in_progress.


### Pre-approval gate / final PR list (2026-12-18 22:25 SGT)
- #393 ea5c252d modules+test success (run 50298826492); #362 f3c91bc0 modules+test success before adding 21 list/package update; #372/#388/#389/#387/#381/#383 green links in 20 package.
- 21-final-approval-pr-list.md lists all current open PRs (snapshot ' + str(len(prs)) + ') and merge-order chains; refresh heads before approval. P0-09 OPEN; #387 PENDING_M1_DECISION; P0-09-1-R1 residual; #275/Provider Capture deferred.


### Baseline refresh (2026-12-18 22:35 SGT; main 0d0ce564867d)
- Merged since prior snapshot: #358 (c2aa8a4539), #359 (02f7613942), #363 (2a2f54c6d4), #365 (81592b3a59), #374 (0d0ce56486), #375 (8ffe3d7502). Open PR count now 57 (Appendix A/21 list refreshed).
- #372 rebased onto current main, new head 509775cd; #388 still based on prior #372 head and must wait for #372 merge then rebase; #388 CI green at prior head 37a0a9e5.
- P0-09-1 stack unchanged: #393 ea5c252d -> #392 181e5e6b -> #391 084fcac6 -> #390 f57477c2 -> #386 522119db -> #385 56837949 -> #384 46779f98; merge order preserved; current-head approval required after rebase/merge.
- P0 reconciliation: 22-m1-governance-decision-request.md and 23-p0-full-clearance-reconciliation.md; #275 publication acceptance DEFERRED; #268 issue closed but guest evidence confirmation requested; P0-09 OPEN; R1 residual; Release Approval NOT_REQUESTED.

- #368 G-1 test added at head 00f82c01 (13 GUI CAS tests passed; CI rerun); remaining G-2/G-3/G-4; not merged.

- 22:50 SGT: #368 head d5e79553 (G-1 with extra invariants; 13 GUI tests passed); #381 31ca9bc5; #389 998b792a; #387 3a891689; #383 80c5ad72; #372 509775cd; guest audit 24 added (cloud confirmed; generic confirmed; production sandbox NOT confirmed); P0 open.
