# Final Approval PR List (current open PRs; snapshot)

**Status: approval candidate list for authorized approvers. M2 does not approve or merge. Not a release approval. All 63 open PRs require exact current-head review/approval by authorized approvers (M1/M3/M4/M5 pools); heads/bases must be refreshed at approval time; old-head CI/approval is not reused.**

- Snapshot: 2026-12-18 22:25 Asia/Singapore; open PR count = 63.
- Source: GitHub REST API /pulls?state=open&per_page=100 against leesirleesirlee-star/Binary_Defect_Repairing_Engine.
- Pre-approval gate: #393 ea5c252d modules+test success; #362 f3c91bc0 modules+test success; #372 0a9363f4 green; #388 37a0a9e5 green; #389 e7d86d88 green; #387 a5f32e99 green; #381 bcba73ec green; #383 1baf5ed8 green.

## Merge-order chains (must be respected; re-check after each merge)

- Governance/research boundary: #372 -> #388
- P0-09-1 Jobs/Apply approval stack: #393 -> #392 -> #391 -> #390 -> #386 -> #385 -> #384
- Independent: #389; #387 waits for M1 signature-policy decision; #383 final audit only after unified main
- Evidence/checklists: #362, #381 (update after merges with real main SHA)

## All open PRs at snapshot (each requires authorized current-head approval if still open/in scope)

| PR | Title | Labels | Head | Base |
|---|---|---|---|---|
| #311 | feat(analysis): extract deterministic ELF64 facts for ET_EXEC/PIE/stripped analysis (#310) | module:analysis,type:feat,priority:P1 | 987f1a02 | main@db8c259d |
| #312 | feat(analysis): extract deterministic ELF64 symbol facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | c7f21730 | p1/binary-facts@987f1a02 |
| #313 | feat(analysis): extract deterministic ELF64 relocation facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | ad6bc080 | p1/site-facts@7e3a43ce |
| #314 | feat(analysis): aggregate unified ELF64 binary fact set for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 41614a3d | p1/elf-symbols@c7f21730 |
| #315 | feat(analysis): infer x86-64 ABI facts and attach to unified facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 22908d4b | p1/unified-binary-facts@41614a3d |
| #316 | feat(analysis): add symbol-derived function boundary facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 88eb019f | p1/abi-facts@22908d4b |
| #317 | feat(analysis): extract x86-64 call/branch/load/store instruction site facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 7e3a43ce | p1/function-boundaries@88eb019f |
| #318 | feat(analysis): aggregate relocations, boundaries and site facts into BinaryFactSetV1 (#310) | module:analysis,type:feat,priority:P1 | c7dd9ffa | p1/elf-relocations@ad6bc080 |
| #320 | feat(repair): add E9 trampoline binary rewriter backend PoC (#319) | module:repair,type:feat,priority:P1 | 23cb5e3d | main@aed7cb08 |
| #322 | feat(repair): add Scribe-style backend rewrite footprint PoC (#321) | module:repair,type:feat,priority:P1 | f9dab610 | main@aed7cb08 |
| #327 | feat(infra): add WS6 benchmark pre-registration validator (#326) | module:infra,type:feat,priority:P1 | 3de4b2d8 | main@6e0f8e3b |
| #328 | feat(evolve): add hash-bound S3 memory snapshot validation (#325) | type:feat,priority:P1,module:evolve | 6ca4dffa | main@6e0f8e3b |
| #329 | feat(analysis): extend S2 site candidate universe to call/branch/format sites (#324) | module:analysis,type:feat,priority:P1 | daf98ed0 | main@6e0f8e3b |
| #330 | feat(analysis): add evidence-bound root-cause hypothesis review (#323) | module:analysis,type:feat,priority:P1 | 6483877c | main@6e0f8e3b |
| #336 | feat(evolve): add offline evolution candidate and human promotion records (#331) | type:feat,priority:P2,module:evolve | a7a0d583 | main@6e0f8e3b |
| #337 | chore(infra): add docs link/index hygiene checker and refresh plan index (#335) | module:infra,type:feat,priority:P2 | f56a4bae | main@6e0f8e3b |
| #338 | feat(evolve): add training pre-registration and data-isolation validator (#333) | type:feat,priority:P2,module:evolve | cbae5e1f | main@6e0f8e3b |
| #339 | feat(infra): add WS7 partner-pilot package manifest validator (#334) | module:infra,type:feat,priority:P2 | 3826b2c6 | main@6e0f8e3b |
| #340 | feat(evolve): add bounded S5 population archive validation (#332) | type:feat,priority:P2,module:evolve | 364c8132 | main@6e0f8e3b |
| #341 | feat(infra): validate WS6 benchmark run records against pre-registration (#326) | module:infra,type:feat,priority:P1 | 445ca469 | main@6e0f8e3b |
| #342 | docs(infra): refresh plan/37 current status and plan/39 merge state (#335) | module:infra,type:docs,priority:P2 | 254bc8ac | main@db8c259d |
| #343 | feat(evolve): add human-authorized rollback record for S4 promotion (#331) | type:feat,priority:P2,module:evolve | fd94ce18 | main@6e0f8e3b |
| #344 | docs(infra): add P1/P2 acceptance matrix and batch-review guide (#287) | module:infra,type:docs,priority:P1 | 9a1fc1eb | main@db8c259d |
| #345 | feat(analysis): add frozen blind-localisation bundle and post-freeze scoring (#324) | module:analysis,type:feat,priority:P1 | b6905e9b | main@6e0f8e3b |
| #349 | Governance alignment 1/2: contract test compatibility for M3-exclusive CODEOWNERS paths (#348) | module:contract,type:test,priority:P1 | bf837e86 | main@db8c259d |
| #350 | Governance alignment 2/2: M3 exclusive code owner for verification/guest paths (#348) | module:infra,type:docs,priority:P1 | e93b27ed | contract/m3-codeowners-test-compat@bf837e86 |
| #351 | test(analysis): add P1-2 BinaryFactSet acceptance matrix and invariants (#310) | module:analysis,type:test,priority:P1 | 2405a40a | p1/unified-facts-all@c7dd9ffa |
| #358 | refactor(infra): retire legacy gui_live_repair execution by default (#354) | module:infra,priority:P0,type:refactor | 70d72272 | main@db8c259d |
| #359 | feat(gui): retire legacy live route and integrate capability binding view (#355) | module:gui,type:feat,priority:P0 | c97884d7 | p0/283-legacy-gui-retirement@70d72272 |
| #360 | test(infra): P0 live-AI candidates and GitHub-cloud verifier acceptance (#356/#357) | module:infra,type:test,priority:P0 | 44bd6c7f | main@db8c259d |
| #361 | feat(ai): add bounded-scan asm guard authoring helper (#356) | module:ai,type:feat,priority:P0 | f2696d29 | main@db8c259d |
| #362 | docs(infra): add P0 final acceptance package with honest pending statuses (#287) | module:infra,type:docs,priority:P0 | f3c91bc0 | main@db8c259d |
| #363 | docs(contract): record legacy GUI live driver retirement in ADR-0012/0013 (#355) | module:contract,type:docs,priority:P0 | ffb007e1 | main@db8c259d |
| #364 | feat(repair): explicit audited V3-guard to legacy EditManifestV1 adapter (#356) | module:repair,type:feat,priority:P0 | 3d47d74b | main@db8c259d |
| #365 | docs(infra): publish reviewed Charter V2.0.1 PDF with cleaned citations and provenance (#275) | module:infra,type:docs,priority:P0 | e7ab2939 | main@db8c259d |
| #366 | feat(ai): capture safe provider response metadata in run_plan (#357) | module:ai,type:feat,priority:P0 | 25810f45 | main@db8c259d |
| #367 | feat(jobs): add read-only Candidate CAS integrity inspection for verified OutcomeV2 (#355) | type:feat,priority:P0,module:jobs | e08542c0 | p0/355-gui-route-capability@c97884d7 |
| #368 | feat(gui): revalidate Candidate CAS integrity before rendering verified claims (#355) | module:gui,type:feat,priority:P0 | 20093c63 | p0/355-outcome-integrity@e08542c0 |
| #369 | feat(jobs): add read-only OutcomeV2/EvidenceBundle inspect and validate CLI (#355) | type:feat,priority:P0,module:jobs | 9cba3849 | p0/355-outcome-integrity@e08542c0 |
| #370 | feat(infra): persist provider request id, metadata and response hash in live entrypoints (#357) | module:infra,type:feat,priority:P0 | 81801c98 | p0/357-provider-metadata@25810f45 |
| #371 | feat(ai): persist safe provider metadata in scan guard authoring (#357) | module:ai,type:feat,priority:P0 | 61f0b7f1 | p0/356-guard-authoring@f2696d29 |
| #372 | chore(infra): declare analysis/ai dependencies for live orchestration entrypoints (governance) | module:infra,priority:P0,type:chore | 0a9363f4 | main@db8c259d |
| #373 | docs(infra): freeze read-only Live-AI orchestration boundaries and acceptance matrix (#353) | module:infra,type:docs,priority:P0 | 92bdf505 | main@db8c259d |
| #374 | docs(infra): add independent P1 capability lifecycle regression audit (#300) | module:infra,type:docs,priority:P1 | 83104d2d | main@db8c259d |
| #375 | fix(contract): fail closed on partial declared capability dependency snapshots (#300) | module:contract,type:fix,priority:P1 | 127206f1 | main@db8c259d |
| #376 | docs(infra): add independent P1-2 binary fact stack regression audit (#310) | module:infra,type:docs,priority:P1 | e24ccf07 | main@db8c259d |
| #377 | fix(analysis): record capstone tool_versions in candidate and CFG facts (#310) | module:analysis,type:fix,priority:P1 | 59edadc8 | p1/unified-facts-all@c7dd9ffa |
| #378 | docs(infra): add independent P1-3 E9 trampoline research PoC audit (#319) | module:infra,type:docs,priority:P1 | 9c439916 | main@db8c259d |
| #379 | fix(repair): re-encode displaced E8 call target in E9 trampoline PoC (#319) | module:repair,type:fix,priority:P1 | 8c0c3209 | p1/rewriter-backend-poc@23cb5e3d |
| #380 | docs(infra): add independent P1-4 Scribe-style research PoC audit (#321) | module:infra,type:docs,priority:P1 | ec77b0bb | main@db8c259d |
| #381 | docs(infra): add P0 final acceptance freeze readiness checklist (#362) | module:infra,type:docs,priority:P0 | bcba73ec | main@db8c259d |
| #382 | docs(infra): add PRE-MERGE P0 GUI/CLI four-surface parity and negative audit (#355) | module:infra,type:docs,priority:P0 | 1a8e9766 | main@db8c259d |
| #383 | docs(infra): add PRE-MERGE P0-09 cross-module trust-boundary audit | module:infra,type:docs,priority:P0 | 1baf5ed8 | p0/acceptance-package@0f21624b |
| #384 | fix(infra): forward persisted approval binding from task runner to Jobs execute-s1 (P0-09-1) | module:infra,type:fix,priority:P0 | 46779f98 | main@db8c259d |
| #385 | test(gui): bind CLI parity execute-s1 call to persisted approval (P0-09-1) | module:gui,type:test,priority:P0 | 56837949 | p0/p0-09-runner-approval@46779f98 |
| #386 | fix(jobs): require validated approval at public execute-s1 boundary (P0-09-1) | type:fix,priority:P0,module:jobs | 522119db | p0/p0-09-gui-exec-approval@56837949 |
| #387 | docs(infra): add P0-09-2 verifier attestation threat model and M1 decision options | module:infra,type:docs,priority:P0 | a5f32e99 | main@db8c259d |
| #388 | fix(infra): isolate research/evidence scripts from formal artifact roots (P0-09-3) | module:infra,type:fix,priority:P0 | 37a0a9e5 | p0/infra-live-deps@0a9363f4 |
| #389 | test(gui): verify legacy replay never invokes model/provider transport (P0-09-4) | module:gui,type:test,priority:P0 | e7d86d88 | main@db8c259d |
| #390 | fix(jobs): validate persisted task approval and re-verify strategy CAS before apply (P0-09-1) | type:fix,priority:P0,module:jobs | f57477c2 | p0/p0-09-execute-approval@522119db |
| #391 | fix(repair): consume verified strategy_bytes instead of rereading Strategy CAS (P0-09-1) | module:repair,type:fix,priority:P0 | 084fcac6 | p0/p0-09-execute-hardening@f57477c2 |
| #392 | fix(jobs): pass verified strategy_bytes through prepare_context, verify pass and engine (P0-09-1) | type:fix,priority:P0,module:jobs | 181e5e6b | p0/p0-09-engine-strategy-bytes@084fcac6 |
| #393 | test(infra): bind ws2d direct Jobs execute-s1 call to persisted approval (P0-09-1) | module:integration,type:test,priority:P0 | ea5c252d | p0/p0-09-service-strategy-bytes@181e5e6b |

Note: snapshot count/heads are not permanent; the acceptance index 19-current-pr-dependency-and-approval-matrix.md Appendix A must be refreshed before final approval/merge. #387 remains blocked on M1 decision; P0-09 remains OPEN; P0-09-1-R1 revocation race residual remains; #275/Provider Capture deferred.
