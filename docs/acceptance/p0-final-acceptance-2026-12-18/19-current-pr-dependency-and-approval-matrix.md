# Current PR Dependency and Approval Matrix (live snapshot, regenerated)

**Point-in-time; not permanent; M2 does not approve/merge; approval binds approval_target_head; old-base CI/approval not inherited.**

- capture_time: 2026-12-18 23:19 Asia/Singapore; main 0d0ce564867d; open PRs 58; merged: #358, #359, #363, #365, #374, #375.
- capture_parent_head = API head before this docs commit; current_pr_head = PR metadata after commit; approval_target_head = read immediately before approval; #362/#381/#383 are doc carriers and advance with this commit.
- Merge gates and M1 policy gates (D1-D4 in 22) are separate; P0 OPEN; R1 residual; D4 candidates in 28; Release NOT_REQUESTED.

## Merged in this cycle

| PR | Title | Head | Merge SHA | Merged at |
|---|---|---|---|---|
| #358 | refactor(infra): retire legacy gui_live_repair execution by default (#354) | 8b932188 | c2aa8a4539f34104f6232d3c9a2e679988e109ff | 2026-12-18T13:32:22Z |
| #359 | feat(gui): retire legacy live route and integrate capability binding view (#355) | 2f1ca983 | 02f761394234858f80c859fb5492daf279ce009d | 2026-12-18T13:42:08Z |
| #363 | docs(contract): record legacy GUI live driver retirement in ADR-0012/0013 (#355) | cbf3a422 | 2a2f54c6d4e4f434a6f1e41f194bec2e15099c96 | 2026-12-18T13:36:21Z |
| #365 | docs(infra): publish reviewed Charter V2.0.1 PDF with cleaned citations and provenance (#275) | e7ab2939 | 81592b3a598eab8dd48543e2d6e076d0e6f9b688 | 2026-12-18T13:28:00Z |
| #374 | docs(infra): add independent P1 capability lifecycle regression audit (#300) | b37c5c8d | 0d0ce564867de524786e58a65a846864cbe2137b | 2026-12-18T13:50:41Z |
| #375 | fix(contract): fail closed on partial declared capability dependency snapshots (#300) | 394e1fb6 | 8ffe3d75026a877412005a749cb0e3659edd0331 | 2026-12-18T13:46:47Z |

## Key chains

| Group | PR | capture_parent_head | Base@base_sha | CI | Approvals |
|---|---|---|---|---|---|
| governance | #372 | 509775cd | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| governance | #388 | 37a0a9e5 | p0/infra-live-deps@509775cd | modules:completed/success, test:completed/success | 0 |
| P0-09-1 | #393 | ea5c252d | p0/p0-09-service-strategy-bytes@181e5e6b | modules:completed/success, test:completed/success | 0 |
| P0-09-1 | #392 | 181e5e6b | p0/p0-09-engine-strategy-bytes@084fcac6 | modules:completed/success, test:completed/failure | 0 |
| P0-09-1 | #391 | 084fcac6 | p0/p0-09-execute-hardening@f57477c2 | modules:completed/success, test:completed/failure | 0 |
| P0-09-1 | #390 | f57477c2 | p0/p0-09-execute-approval@522119db | modules:completed/success, test:completed/failure | 0 |
| P0-09-1 | #386 | 522119db | p0/p0-09-gui-exec-approval@56837949 | modules:completed/success, test:completed/failure | 0 |
| P0-09-1 | #385 | 56837949 | p0/p0-09-runner-approval@46779f98 | modules:completed/success, test:completed/failure | 0 |
| P0-09-1 | #384 | 46779f98 | main@db8c259d | modules:completed/success, test:completed/failure | 0 |
| independent | #389 | 998b792a | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| M1 D1 | #387 | 3a891689 | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| docs | #362 | 401d0c83 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval) | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| docs | #381 | 8792eb14 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval) | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| docs | #383 | 5397e804 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval) | p0/acceptance-package@401d0c83 | modules:completed/success, test:in_progress/None | 0 |
| P0 #355 | #368 | d5e79553 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | 0 |
| P0 #355 | #367 | e08542c0 | main@02f76139 | modules:completed/success, test:completed/success | 0 |
| P0 #355 | #369 | 9cba3849 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | 0 |
| P0 capture | #370 | 81801c98 | p0/357-provider-metadata@25810f45 | modules:completed/failure, test:completed/success | 0 |

- Merge order: #372->#388; #393->#392->#391->#390->#386->#385->#384; #389 independent; #387 waits M1 D1; #383 final audit only after unified main.
- Expected red: #390/#391/#392/#385/#386/#384 test red on stack bases (modules green); #370 modules red pending #372; #393/#372/#388/#368/#367/#369 green at capture. #362/#381/#383 snapshot/CI refresh at approval.
- Audits: 22 D1-D4; 23 reconciliation; 24 guest; 25 D3; 26 publication (COMPLETED_WITH_NOTES); 27 provider boundary (PARTIAL/OPEN); 28 D4 candidates. #275 delivery MERGED/audit COMPLETED_WITH_NOTES/P0 scope PENDING_M1_D4.

## Appendix A. All open PRs at capture

| PR | Title | Labels | capture_parent_head | Base@base_sha | CI | Approvals |
|---|---|---|---|---|---|---|
| #311 | feat(analysis): extract deterministic ELF64 facts for ET_EXEC/PIE/stripped analysis (#310) | module:analysis,type:feat,priority:P1 | 987f1a02 | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #312 | feat(analysis): extract deterministic ELF64 symbol facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | c7f21730 | p1/binary-facts@987f1a02 | modules:completed/success, test:completed/success | 1 |
| #313 | feat(analysis): extract deterministic ELF64 relocation facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | ad6bc080 | p1/site-facts@7e3a43ce | modules:completed/success, test:completed/success | 1 |
| #314 | feat(analysis): aggregate unified ELF64 binary fact set for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 41614a3d | p1/elf-symbols@c7f21730 | modules:completed/success, test:completed/success | 1 |
| #315 | feat(analysis): infer x86-64 ABI facts and attach to unified facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 22908d4b | p1/unified-binary-facts@41614a3d | modules:completed/success, test:completed/success | 1 |
| #316 | feat(analysis): add symbol-derived function boundary facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 88eb019f | p1/abi-facts@22908d4b | modules:completed/success, test:completed/success | 1 |
| #317 | feat(analysis): extract x86-64 call/branch/load/store instruction site facts for P1-2 (#310) | module:analysis,type:feat,priority:P1 | 7e3a43ce | p1/function-boundaries@88eb019f | modules:completed/success, test:completed/success | 1 |
| #318 | feat(analysis): aggregate relocations, boundaries and site facts into BinaryFactSetV1 (#310) | module:analysis,type:feat,priority:P1 | c7dd9ffa | p1/elf-relocations@ad6bc080 | modules:completed/success, test:completed/success | 1 |
| #320 | feat(repair): add E9 trampoline binary rewriter backend PoC (#319) | module:repair,type:feat,priority:P1 | 23cb5e3d | main@aed7cb08 | modules:completed/success, test:completed/success | 0 |
| #322 | feat(repair): add Scribe-style backend rewrite footprint PoC (#321) | module:repair,type:feat,priority:P1 | f9dab610 | main@aed7cb08 | modules:completed/success, test:completed/success | 0 |
| #327 | feat(infra): add WS6 benchmark pre-registration validator (#326) | module:infra,type:feat,priority:P1 | 3de4b2d8 | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #328 | feat(evolve): add hash-bound S3 memory snapshot validation (#325) | type:feat,priority:P1,module:evolve | 6ca4dffa | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #329 | feat(analysis): extend S2 site candidate universe to call/branch/format sites (#324) | module:analysis,type:feat,priority:P1 | daf98ed0 | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #330 | feat(analysis): add evidence-bound root-cause hypothesis review (#323) | module:analysis,type:feat,priority:P1 | 6483877c | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #336 | feat(evolve): add offline evolution candidate and human promotion records (#331) | type:feat,priority:P2,module:evolve | a7a0d583 | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #337 | chore(infra): add docs link/index hygiene checker and refresh plan index (#335) | module:infra,type:feat,priority:P2 | f56a4bae | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #338 | feat(evolve): add training pre-registration and data-isolation validator (#333) | type:feat,priority:P2,module:evolve | cbae5e1f | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #339 | feat(infra): add WS7 partner-pilot package manifest validator (#334) | module:infra,type:feat,priority:P2 | 3826b2c6 | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #340 | feat(evolve): add bounded S5 population archive validation (#332) | type:feat,priority:P2,module:evolve | 364c8132 | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #341 | feat(infra): validate WS6 benchmark run records against pre-registration (#326) | module:infra,type:feat,priority:P1 | 445ca469 | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #342 | docs(infra): refresh plan/37 current status and plan/39 merge state (#335) | module:infra,type:docs,priority:P2 | 254bc8ac | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #343 | feat(evolve): add human-authorized rollback record for S4 promotion (#331) | type:feat,priority:P2,module:evolve | fd94ce18 | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #344 | docs(infra): add P1/P2 acceptance matrix and batch-review guide (#287) | module:infra,type:docs,priority:P1 | 9a1fc1eb | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #345 | feat(analysis): add frozen blind-localisation bundle and post-freeze scoring (#324) | module:analysis,type:feat,priority:P1 | b6905e9b | main@6e0f8e3b | modules:completed/success, test:completed/success | 1 |
| #349 | Governance alignment 1/2: contract test compatibility for M3-exclusive CODEOWNERS paths (#348) | module:contract,type:test,priority:P1 | bf837e86 | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #350 | Governance alignment 2/2: M3 exclusive code owner for verification/guest paths (#348) | module:infra,type:docs,priority:P1 | e93b27ed | contract/m3-codeowners-test-compat@bf837e86 | modules:completed/failure, test:completed/success | 0 |
| #351 | test(analysis): add P1-2 BinaryFactSet acceptance matrix and invariants (#310) | module:analysis,type:test,priority:P1 | 2405a40a | p1/unified-facts-all@c7dd9ffa | modules:completed/success, test:completed/success | 0 |
| #360 | test(infra): P0 live-AI candidates and GitHub-cloud verifier acceptance (#356/#357) | module:infra,type:test,priority:P0 | 44bd6c7f | main@db8c259d | cloud native acceptance:completed/success, modules:completed/success, test:completed/success | 0 |
| #361 | feat(ai): add bounded-scan asm guard authoring helper (#356) | module:ai,type:feat,priority:P0 | f2696d29 | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #362 | docs(infra): add P0 final acceptance package with honest pending statuses (#287) | module:infra,type:docs,priority:P0 | 401d0c83 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval) | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #364 | feat(repair): explicit audited V3-guard to legacy EditManifestV1 adapter (#356) | module:repair,type:feat,priority:P0 | 3d47d74b | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #366 | feat(ai): capture safe provider response metadata in run_plan (#357) | module:ai,type:feat,priority:P0 | 25810f45 | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #367 | feat(jobs): add read-only Candidate CAS integrity inspection for verified OutcomeV2 (#355) | type:feat,priority:P0,module:jobs | e08542c0 | main@02f76139 | modules:completed/success, test:completed/success | 0 |
| #368 | feat(gui): revalidate Candidate CAS integrity before rendering verified claims (#355) | module:gui,type:feat,priority:P0 | d5e79553 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | 0 |
| #369 | feat(jobs): add read-only OutcomeV2/EvidenceBundle inspect and validate CLI (#355) | type:feat,priority:P0,module:jobs | 9cba3849 | p0/355-outcome-integrity@e08542c0 | modules:completed/success, test:completed/success | 0 |
| #370 | feat(infra): persist provider request id, metadata and response hash in live entrypoints (#357) | module:infra,type:feat,priority:P0 | 81801c98 | p0/357-provider-metadata@25810f45 | modules:completed/failure, test:completed/success | 0 |
| #371 | feat(ai): persist safe provider metadata in scan guard authoring (#357) | module:ai,type:feat,priority:P0 | 61f0b7f1 | p0/356-guard-authoring@f2696d29 | modules:completed/success, test:completed/success | 0 |
| #372 | chore(infra): declare analysis/ai dependencies for live orchestration entrypoints (governance) | module:infra,priority:P0,type:chore | 509775cd | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #373 | docs(infra): freeze read-only Live-AI orchestration boundaries and acceptance matrix (#353) | module:infra,type:docs,priority:P0 | 92bdf505 | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #376 | docs(infra): add independent P1-2 binary fact stack regression audit (#310) | module:infra,type:docs,priority:P1 | e24ccf07 | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #377 | fix(analysis): record capstone tool_versions in candidate and CFG facts (#310) | module:analysis,type:fix,priority:P1 | 59edadc8 | p1/unified-facts-all@c7dd9ffa | modules:completed/success, test:completed/success | 0 |
| #378 | docs(infra): add independent P1-3 E9 trampoline research PoC audit (#319) | module:infra,type:docs,priority:P1 | 9c439916 | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #379 | fix(repair): re-encode displaced E8 call target in E9 trampoline PoC (#319) | module:repair,type:fix,priority:P1 | 8c0c3209 | p1/rewriter-backend-poc@23cb5e3d | modules:completed/success, test:completed/success | 0 |
| #380 | docs(infra): add independent P1-4 Scribe-style research PoC audit (#321) | module:infra,type:docs,priority:P1 | ec77b0bb | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #381 | docs(infra): add P0 final acceptance freeze readiness checklist (#362) | module:infra,type:docs,priority:P0 | 8792eb14 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval) | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #382 | docs(infra): add PRE-MERGE P0 GUI/CLI four-surface parity and negative audit (#355) | module:infra,type:docs,priority:P0 | 1a8e9766 | main@db8c259d | modules:completed/success, test:completed/success | 0 |
| #383 | docs(infra): add PRE-MERGE P0-09 cross-module trust-boundary audit | module:infra,type:docs,priority:P0 | 5397e804 (capture_parent_head; current_pr_head after this commit; approval_target_head at approval) | p0/acceptance-package@401d0c83 | modules:completed/success, test:in_progress/None | 0 |
| #384 | fix(infra): forward persisted approval binding from task runner to Jobs execute-s1 (P0-09-1) | module:infra,type:fix,priority:P0 | 46779f98 | main@db8c259d | modules:completed/success, test:completed/failure | 0 |
| #385 | test(gui): bind CLI parity execute-s1 call to persisted approval (P0-09-1) | module:gui,type:test,priority:P0 | 56837949 | p0/p0-09-runner-approval@46779f98 | modules:completed/success, test:completed/failure | 0 |
| #386 | fix(jobs): require validated approval at public execute-s1 boundary (P0-09-1) | type:fix,priority:P0,module:jobs | 522119db | p0/p0-09-gui-exec-approval@56837949 | modules:completed/success, test:completed/failure | 0 |
| #387 | docs(infra): add P0-09-2 verifier attestation threat model and M1 decision options | module:infra,type:docs,priority:P0 | 3a891689 | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #388 | fix(infra): isolate research/evidence scripts from formal artifact roots (P0-09-3) | module:infra,type:fix,priority:P0 | 37a0a9e5 | p0/infra-live-deps@509775cd | modules:completed/success, test:completed/success | 0 |
| #389 | test(gui): verify legacy replay never invokes model/provider transport (P0-09-4) | module:gui,type:test,priority:P0 | 998b792a | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |
| #390 | fix(jobs): validate persisted task approval and re-verify strategy CAS before apply (P0-09-1) | type:fix,priority:P0,module:jobs | f57477c2 | p0/p0-09-execute-approval@522119db | modules:completed/success, test:completed/failure | 0 |
| #391 | fix(repair): consume verified strategy_bytes instead of rereading Strategy CAS (P0-09-1) | module:repair,type:fix,priority:P0 | 084fcac6 | p0/p0-09-execute-hardening@f57477c2 | modules:completed/success, test:completed/failure | 0 |
| #392 | fix(jobs): pass verified strategy_bytes through prepare_context, verify pass and engine (P0-09-1) | type:fix,priority:P0,module:jobs | 181e5e6b | p0/p0-09-engine-strategy-bytes@084fcac6 | modules:completed/success, test:completed/failure | 0 |
| #393 | test(infra): bind ws2d direct Jobs execute-s1 call to persisted approval (P0-09-1) | module:integration,type:test,priority:P0 | ea5c252d | p0/p0-09-service-strategy-bytes@181e5e6b | modules:completed/success, test:completed/success | 0 |
| #394 | fix(infra): align charter PDF checker limitations with final reviewed QA (#275 follow-up) | module:infra,type:fix,priority:P0 | 9e810da8 | main@0d0ce564 | modules:completed/success, test:completed/success | 0 |

Open at capture: 58; merged: 6. Refresh 19/20/21 before approval; approval_target_head authoritative.
