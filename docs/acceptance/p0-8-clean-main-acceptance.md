# P0-8 clean-main acceptance preparation (read-only aggregator)

Status: preparation only (2026-12-22). **No clean-main acceptance is granted by this document or its script.**

- Frozen register: PR #419 head 80254fd23fdc1c1da6f5367c00dacc43b4a52500, docs/acceptance/p0-8-residual-register.json (source of truth after #419 merges; snapshot mapping in p0-8-clean-main-mapping.json).
- Base main: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0 (current main, protected).
- Frozen denominator: **36**. Frozen counts: **PASS 18 / PARTIAL 9 / REPRODUCED 4 / NOT_RUN 5** — unchanged by this PR.
- Related open PRs (unmerged as of 2026-12-22): #409 8d4d3244bbbb (legacy scope label), #419 80254fd23fdc (residual register), #421 66ee0ec953e6 (GUI-02 route matrix), #422 cabcec254488 (Outcome binary SHA binding), #423 aa04aa67b07e (P0-8 four-surface residual tests; stacked on #422), plus evidence package #417 head 88f9a2845d38.

## 1. Non-promotion rules

- PASS only from an official clean-main public-entry run after the relevant PRs are merged; PR-head CI or branch tests are not main PASS.
- PARTIAL and REPRODUCED are not PASS; NOT_RUN stays in the denominator. This aggregator copies frozen status verbatim and never upgrades it.
- Observed JUnit results are reported separately. A non-PASS case whose candidate test passes is only candidate_for_m1_review, never PASS.
- A frozen PASS whose candidate JUnit fails/errors is a regression and exits 1; a missing node or missing/skipped result is not_run, never assumed PASS.
- M1 acceptance is required; the output decision is always NOT_ACCEPTED_M1_PENDING. No 19/19 verified, all P0 pass, or equivalent claims are allowed.
- #409/#419/#421/#422/#423 are open/unmerged and #423 depends on #422. Tests added only in those PRs do not exist in current main; the baseline report records them as missing/not_run_in_candidate.

## 2. 36-case residual table (frozen snapshot from #419)

| Case | Category | Frozen | Source PRs | Primary test node(s) | Supplemental node(s) | Environment | Non-promotion / blocker |
|---|---|---|---|---|---|---|---|
| ADM-01 | Admission | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b6_registered_supported_elf_legacy_route_separation | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| ADM-02 | Admission | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b6_unsupported_elf_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| ADM-03 | Admission | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_admission_contract_binding_mismatch_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| ART-01 | Artifact | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_candidate_sha_mismatch_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| ART-02 | Artifact | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_manifest_candidate_mismatch_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| ART-03 | Artifact | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_contract_binding_error_verifier_outcome_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| ART-04 | Artifact | PARTIAL | #422, #423 | tests/jobs/test_outcome_integrity.py::test_missing_candidate_cas_downgrades | tests/app/test_p0_8_residual_four_surface.py::test_art04_missing_candidate_cas_four_surfaces | pytest host (non-guest); Jobs public CLI/service boundary | coverage gap only: main has component-level integrity test; public-entry four-surface test not present; no architecture decision pending |
| ART-05 | Artifact | PARTIAL | #422, #423 | tests/jobs/test_outcome_integrity.py::test_replaced_candidate_downgrades | tests/app/test_p0_8_residual_four_surface.py::test_art05_replaced_candidate_cas_four_surfaces | pytest host (non-guest); Jobs public CLI/service boundary | coverage gap only: main has component-level integrity test; public-entry four-surface test not present; no architecture decision pending |
| ART-06 | Artifact | PARTIAL | #422, #423 | tests/jobs/test_outcome_integrity.py::test_manifest_candidate_mismatch_downgrades | tests/app/test_p0_8_residual_four_surface.py::test_art06_manifest_candidate_conflicts_four_surfaces | pytest host (non-guest); Jobs public CLI/service boundary | coverage gap only: main has component-level integrity test; public-entry four-surface test not present; no architecture decision pending |
| APR-01 | Approval | PARTIAL | #414 | tests/jobs/test_execute_approval.py::test_execute_s1_rejects_missing_or_invalid_approval_before_service | (none) | pytest host (non-guest); Jobs public CLI/service boundary | M1 D1/D2；main 合并 #414 后 |
| APR-02 | Approval | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_stale_approval_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| APR-03 | Approval | REPRODUCED | #414 | (none) | (none) | pytest host (non-guest); CLI/Jobs service boundary | M1 D1(A+C)；service boundary |
| APR-04 | Approval | REPRODUCED | #414 | (none) | (none) | pytest host (non-guest); CLI/Jobs service boundary | M1 D2-D7；状态机 |
| CON-01 | Concurrency | REPRODUCED | #414 | (none) | (none) | pytest host (non-guest); CLI/Jobs service boundary | M1 D2-D7 |
| CON-02 | Concurrency | REPRODUCED | #414 | (none) | (none) | pytest host (non-guest); CLI/Jobs service boundary | M1 D2-D7 |
| CON-03 | Concurrency | NOT_RUN | #414 | (none) | (none) | pytest host (non-guest); CLI/Jobs service boundary | M1 D2-D7；完成态 replay 语义 |
| CON-04 | Concurrency | NOT_RUN | #414 | (none) | (none) | pytest host (non-guest); CLI/Jobs service boundary | M1 D3/D4/D7；崩溃/恢复 |
| STR-01 | Strategy | PARTIAL | #414 | tests/jobs/test_execute_approval.py::test_strategy_cas_replaced_after_approval_fails_closed | (none) | pytest host (non-guest); Jobs public CLI/service boundary | M1 D1/D2；#414 合并 |
| STR-02 | Strategy | NOT_RUN | #414 | (none) | (none) | pytest host (non-guest); CLI/Jobs service boundary | M1 D1/D2；#414 合并 |
| ENG-01 | Engine | NOT_RUN | #419 | (none) | (none) | pytest host (non-guest); CLI/Jobs service boundary | 边界政策（M1） |
| EVI-01 | Evidence | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_missing_oracle_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| EVI-02 | Evidence | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_invalid_or_inconsistent_oracle_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| EVI-03 | Evidence | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_missing_proof_outcome_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| EVI-04 | Evidence | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| EVI-05 | Evidence | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_tampered_verdict_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| EVI-06 | Evidence | PARTIAL | #422, #423 | tests/jobs/test_outcome_integrity.py::test_evidence_bundle_binding_mismatch_downgrades | tests/app/test_p0_8_residual_four_surface.py::test_evi06_bundle_internal_binding_mismatch_four_surfaces | pytest host (non-guest); Jobs public CLI/service boundary | coverage gap only: main has component-level integrity test; public-entry four-surface test not present; no architecture decision pending |
| EVI-07 | Evidence | PARTIAL | #409, #422, #423 | tests/jobs/test_outcome_integrity.py::test_legacy_null_capability_requires_s1_mapped_marker | (none) | pytest host (non-guest); Jobs public CLI/service boundary | M1 legacy null-capability policy; #409 review/merge for display; coverage gap: component-level only |
| GUI-01 | GUI_API_CLI | PASS | #419 | tests/app/test_legacy_live_route_retired.py::test_legacy_live_route_is_retired_with_410 | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| GUI-02 | GUI_API_CLI | PARTIAL | #421 | (none) | tests/app/test_gui02_pipeline_live_route.py::test_apply_spy_positive_control<br>tests/app/test_gui02_pipeline_live_route.py::test_pipeline_live_get_is_method_not_allowed_without_or_with_session<br>tests/app/test_gui02_pipeline_live_route.py::test_pipeline_live_post_requires_session_and_csrf<br>tests/app/test_gui02_pipeline_live_route.py::test_pipeline_live_post_body_variants_are_retired_and_side_effect_free<br>tests/app/test_gui02_pipeline_live_route.py::test_pipeline_live_other_methods_are_method_not_allowed<br>tests/app/test_gui02_pipeline_live_route.py::test_unknown_scope_claim_is_downgraded_without_verified_label<br>tests/app/test_gui02_pipeline_live_route.py::test_cross_binary_evidence_bundle_binding_is_downgraded | pytest host (non-guest); public-entry/four-surface audit | 无架构决策；可本地/测试补 |
| GUI-03 | GUI_API_CLI | PASS | #419 | tests/test_p0_gui_legacy_retirement.py::test_legacy_shim_is_retired_without_repair_implementation | (none) | pytest host (non-guest); CLI/Jobs service boundary | none (PASS on main RUN_MAIN_20261220) |
| GUI-04 | GUI_API_CLI | PASS | #419 | tests/app/test_legacy_live_route_retired.py::test_legacy_live_action_removed_from_chat_ui_and_probe | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| GUI-05 | GUI_API_CLI | PASS | #419 | tests/test_p0_gui_legacy_retirement.py::test_default_gui_path_is_jobs_service_not_legacy_driver | (none) | pytest host (non-guest); CLI/Jobs service boundary | none (PASS on main RUN_MAIN_20261220) |
| GUI-06 | GUI_API_CLI | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_gui_renders_verified_label_only_for_verified_claim | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| GUI-07 | GUI_API_CLI | PARTIAL | #409 | tests/app/test_legacy_scope_display.py::test_eligible_legacy_scope_gets_bounded_label | (none) | pytest host (non-guest); public-entry/four-surface audit | #409 当前 head 审查/合并 |
| REL-01 | Release_boundary | PASS | #409, #421, #423 | tests/app/test_p0_four_surface_audit.py::test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces | (none) | pytest host (non-guest); public-entry/four-surface audit | none (PASS on main RUN_MAIN_20261220) |
| REL-02 | Release_boundary | NOT_RUN | #419 | (none) | (none) | pytest host (non-guest); CLI/Jobs service boundary | M1/Owner acceptance policy |

Notes: GUI-07 register_test_node in #419 has a duplicated path prefix; the canonical node is tests/app/test_legacy_scope_display.py::test_eligible_legacy_scope_gets_bounded_label. This mapping keeps raw register_test_node and canonical primary_test_nodes.

## 3. Four-surface test map (source PRs)

- **#421**: tests/app/test_gui02_pipeline_live_route.py (7 tests: retired live route GET/POST, CSRF/session, side-effect spy, unknown-scope downgrade, cross-binary bundle binding); docs/gui/p0-four-surface-audit.md; GUI-02 supplemental mapping.
- **#423** (stacked on #422): tests/app/test_p0_8_residual_four_surface.py (ART-04/05/06 and EVI-06 four-surface residual tests), tests/app/p0_four_surface_support.py, tests/app/test_unified_workspaces.py, tests/app/test_verified_outcome_cas_revalidation.py, app/workspaces.py, docs/gui/p0-four-surface-audit.md.
- **#422**: pipeline/jobs/outcome_integrity.py, pipeline/jobs/__main__.py, tests/jobs/test_outcome_integrity.py (job-bound candidate SHA and related outcome integrity negatives); docs/jobs/outcome-integrity.md.
- **#409**: app/workspaces.py, tests/app/test_legacy_scope_display.py, tests/app/test_p0_four_surface_audit.py, tests/app/test_unified_workspaces.py, tests/app/test_verified_outcome_cas_revalidation.py (bounded legacy S1 scope label / GUI-07).
- **#419**: frozen residual register, validator, fixture (scripts/validate_p0_8_residual_register.py, tests/fixtures/p0_8_execution_records_v1.json, tests/test_p0_8_residual_register.py).
- Four surfaces per case: API, persisted task/CAS/job/outcome artifacts, GUI DOM, public CLI (python -m pipeline.jobs verify/build-general/execute-s1 and authoring validate-approval where applicable). No fake PASS when a surface lacks a public emitter/validator (existing per-case gap notes remain authoritative).

## 4. Read-only aggregator: scripts/p0_8_clean_main_acceptance.py

Usage after relevant PRs are merged into a clean candidate main worktree:

    python scripts/p0_8_clean_main_acceptance.py \
      --source-root /path/to/clean-worktree \
      --candidate-head <40-hex-HEAD> \
      --base-main-sha cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0 \
      --register docs/acceptance/p0-8-residual-register.json \
      --mapping docs/acceptance/p0-8-clean-main-mapping.json \
      --run-id <run-id> --junit-dir <dir-with-junit-xml> \
      [--evidence-root /path/to/pr417-evidence] \
      --json-out <path> --markdown-out <path>

Behavior:
- Read-only: no network, no pytest execution, no git checkout/write, no register mutation. Only explicit --json-out/--markdown-out files are written.
- Verifies git -C source-root rev-parse HEAD == --candidate-head, git status --porcelain empty, and --base-main-sha is an ancestor of candidate (git read-only commands).
- Validates frozen register (schema, denominator 36, IDs, counts 18/9/4/5, hex hashes) and mapping (36 IDs, frozen status equality, required_test_nodes/evidence_refs/local_evidence_refs equality with register, safe test-node syntax). Does not modify either file.
- Rejects caller-injected acceptance_decision/accepted/frozen override keys (exit 2); output always recomputes NOT_ACCEPTED_M1_PENDING.
- Optional --matrix-file/--records-file must match register matrix_sha256/records_sha256; missing/mismatch -> exit 2.
- Optional --main-ref REF must resolve via read-only git rev-parse and equal --candidate-head; mismatch -> exit 2 (baseline mismatch).
- Parses JUnit XML (files/size limits, rejects DTD/ENTITY, malformed XML, duplicate testcases); maps classname/name or file/name to path::test nodes; missing results stay missing.
- Static AST check for each mapped test node in source-root; missing/unparseable source marks node not present; never fabricates a result.
- Optional evidence-root checks safe relative paths/no symlinks/no traversal and sha256= matches from register evidence_refs; issues are reported separately.
- Outputs frozen status + observed result + delta (unchanged, candidate_for_m1_review, regression, not_run) plus required_pass_incomplete, evidence_issues and deterministic report_sha256.
- Exit codes: 0 = structurally valid, every frozen PASS observed passed with all mapped nodes present, and no evidence-root issues (still NOT acceptance); 1 = any frozen PASS regression/incomplete or evidence-root missing/sha_mismatch/unsafe path; 2 = input/schema/clean-worktree/HEAD/main-ref/matrix/records/JUnit error. acceptance_decision is always NOT_ACCEPTED_M1_PENDING.
- Known limitation: supplied JUnit is caller-provided machine-readable evidence; the script does not verify its provenance/signature. Official clean-main acceptance uses raw workflow logs and M1 review.

## 5. Clean-main acceptance procedure (after merges)

1. Rebase/retarget #419/#421/#422/#423/#409 as required; merge into main through Code Owner review; #423 follows #422.
2. Create a fresh clean worktree at the resulting main SHA; run full host tests (python -m pytest -q -m "not guest"), module check (python scripts/check_modules.py --base origin/main), evidence index checks, and the exact P0-8 mapped test nodes with JUnit output.
3. Run scripts/p0_8_clean_main_acceptance.py against the clean worktree, JUnit directory, register, mapping, and evidence root; store JSON/Markdown outputs and raw logs.
4. Review every case: non-PASS cases with observed passed may be proposed as candidate_for_m1_review; M1/Owner must independently accept each residual and update the authoritative register in a separate change; frozen statuses are never rewritten by this tool.
5. Guest-dependent tests remain separate in a real Linux VM (NOT_RUN until environment is provided); test doubles cannot promote them.

## 6. Current preparation baseline

- This PR does not merge or modify #409/#419/#421/#422/#423 and does not claim clean-main acceptance. A local baseline report against the #419 register snapshot and current main cd8c2cd is stored under BDRE_执行基线_2026-12-20/p0-8-acceptance-prep-v2/ with raw snapshots and SHA256SUMS; the earlier v1 evidence is preserved.
- Self-review checklist: docs/acceptance/p0-8-clean-main-review-checklist.md (M2 self-review only; not a formal review/approval; M2 does not approve its own PR).
- Expected baseline facts: frozen 18/9/4/5 unchanged; current main contains only already-merged tests, so nodes added by open PRs (#421/#423/#409/#422) are absent and reported not_run; all non-PASS statuses remain non-PASS; acceptance stays NOT_ACCEPTED_M1_PENDING.

## 7. Evidence provenance V1 (2026-12-23b; implementation in this PR, module:infra)

- scripts/p0_8_evidence_capture.py: offline builder/validator for P0_8_EvidenceCaptureV1; consumes a read-only GitHub API snapshot directory (workflow_run.json, jobs.json, artifacts.json, files.json, files/) and writes capture-manifest.json + SHA256SUMS. No network calls, no test execution, no repo mutation.
- scripts/p0_8_clean_main_acceptance.py: added --capture-manifest / --capture-root; output schema p0-8-clean-main-acceptance-v2 with provenance (verified_capture_manifest / untrusted_observed_input, official_observed, errors, manifest/run binding). Without a manifest, JUnit remains untrusted; with an invalid manifest, exit code is 3 and state untrusted. Only a validated capture (repository identity, main push and refs/heads/main, workflow.head_sha == candidate-head, required test/modules success, single run, artifact/file SHA256 binding, SHA256SUMS, no extra/traversal/symlink files) yields official_observed=true.
- Non-promotion unchanged: acceptance_decision remains NOT_ACCEPTED_M1_PENDING; frozen PASS/PARTIAL/REPRODUCED/NOT_RUN never auto-upgrade; observed evidence alone is never M1 acceptance or clean-main PASS.
- External capture procedure: read-only GitHub API snapshot (workflow run, jobs, artifacts, downloaded artifact files/JUnit) -> python scripts/p0_8_evidence_capture.py build --snapshot-dir <snapshot> -> pass manifest/root to aggregator. Capture does not replace M1 acceptance; #419 register pin remains unchanged.

## 8. Evidence provenance V2 and fixture hygiene (2026-12-23c)

- Capture modules: p0_8_capture_models.py (schemas/zip safety), p0_8_capture_validation.py (v2 provenance validation), p0_8_github_capture.py (real read-only GitHub API capture), p0_8_evidence_capture.py (build/validate/capture CLI). Aggregator remains offline/read-only and imports validation only.
- Provenance states: offline local build is only locally_consistent (official_observed=false, never official); real API capture is api_capture_verified only when repository id/full_name, workflow run id/attempt/workflow_id/event=push/head_branch=main/head_sha, same-run job/artifact pagination, required test/modules success, artifact digest/size/raw API response hashes, safe zip extraction and post-download main ref recheck all pass; trusted_capture_attested is reserved pending P0-10 Owner trust root and is never claimed.
- GitHub API capture command: python scripts/p0_8_github_capture.py capture --run-id <id> --expected-head <sha> --out-dir <dir> [--repository ...] (or p0_8_evidence_capture.py capture). Fixed API base https://api.github.com; token only from GITHUB_TOKEN/GH_TOKEN, never written/logged; raw API responses saved under raw/api/ with SHA256 and covered by SHA256SUMS; artifact zip verified against GitHub digest and safely extracted (path traversal/symlink/bomb/entry-count checks).
- Aggregator output schema p0-8-clean-main-acceptance-v3; provenance includes state, official_observed, attestation=not_available_pending_P0-10, capture_method, api_base, repository_id, workflow_id, manifest SHA, workflow/jobs/errors. Supplied non-API/local/invalid manifests return exit 3 and are untrusted; no manifest remains untrusted; only api_capture_verified can count as official observed. Frozen statuses never upgrade; acceptance_decision remains NOT_ACCEPTED_M1_PENDING.
- Fixture hygiene: tests/fixtures/p0_8_clean_main_acceptance/p0_8_fixture_source.py is not pytest-collectable; _make_repo copies it to tests/sample/test_p0_8_fixture.py in the temp repo so mapping nodes stay unchanged. tests/test_pytest_collection_hygiene.py guards tests/fixtures/**; root collection no longer includes the 36 placeholder assert-True tests.
- Limits: api_capture_verified is a capture-tool provenance record, not a signed/attested GitHub proof; M1 must verify via GitHub and accept. No clean-main/P0-8 acceptance claim; #419 register pin unchanged.


## 9. Main evidence workflow and real capture status (2026-12-23d)

Current main ci push runs execute only test; modules is skipped on push and no artifacts are uploaded, so a real main push run cannot satisfy the P0-8 capture contract (unique test+modules success, artifact digest/size). Live 2026-12-25 verification: main `dd6bc071ea53e41655a2b101689dbd044362df0a` has build-fixture.yml, ci.yml, cloud-acceptance.yml and guest-evidence.yml only; there is no p0-8-evidence.yml; ci.yml modules is gated to pull_request; current main push run `51604096640` at `dd6bc071` had test success and modules skipped (not a double-green run; no P0-8 artifacts). A proposed .github/workflows/p0-8-evidence.yml (push main; jobs test with JUnit XML artifact and modules with module-scope/import-boundary report artifact) is preserved at historical commit `30dc41c` on this PR branch and documented in docs/acceptance/p0-8-evidence-workflow-proposal.md (Owner/M1 application and verification checklist); no workflow file is added by this PR. M2 token lacks GitHub workflow scope, so M2 cannot push a workflow-file change; an M1/Owner workflow-scope push or separate authorized CI change is required. Required PR checks, ci.yml, CODEOWNERS/ruleset and approval pool are unchanged. Until that workflow is merged and a new main push run completes, a real main capture is **BLOCKED / NOT_RUN** and must not be replaced by a PR run or local fake. Preflight is pinned to current main `dd6bc071`; if main advances after the workflow lands, regenerate the preflight for the new expected main SHA. P0-8 frozen denominator remains 36 cases (18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN) and the #419 frozen register is unchanged. api_capture_verified remains distinct from trusted_capture_attested (P0-10); no acceptance, Verified or Trust Root claim is made. Historical note (superseded, not current): the previous refresh pinned main `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` and recorded main push run `51532584384` (test success, modules skipped); do not use it as the current expected SHA.

## 10. Main capture validator (PA-6, 2026-12-24)

- Read-only/offline validator: [scripts/verify_p0_8_main_capture.py](../../scripts/verify_p0_8_main_capture.py); synthetic-fixture unit tests: [tests/acceptance/test_p0_8_main_capture.py](../../tests/acceptance/test_p0_8_main_capture.py). Module owner: module:infra.
- Usage: python scripts/verify_p0_8_main_capture.py --capture-dir <capture-bundle> --expected-main-sha <40-hex-main-sha> [--expected-run-id <run-id>] [--mode acceptance|synthetic] [--now <ISO-8601-UTC>]. The bundle is an existing P0-8 API capture directory (capture-manifest.json, SHA256SUMS, raw/api/*, files/*). Output is one JSON report on stdout; exit 0 = structurally valid only, 1 = capture rejected, 2 = input/usage error.
- Mode (PA6-F03): --mode acceptance is the default and fixes the required workflow name/path to p0-8-evidence / .github/workflows/p0-8-evidence.yml; any explicit --expected-workflow or --expected-workflow-path flag (even with the required value) is rejected with exit 2 (workflow_override_not_allowed_in_acceptance). --mode synthetic is test-only and allows explicit workflow overrides for synthetic fixtures. The report carries validation_mode, strict_acceptance and workflow_expected_source (acceptance_fixed / synthetic_default / synthetic_override) in both modes.
- Validates: GitHub API capture provenance and manifest/SHA256SUMS integrity; main push event (event=push, head_branch=main) at the exact expected main SHA; required p0-8-evidence workflow name/path; unique successful test and modules jobs in both manifest and raw API; p0-8-evidence-test JUnit artifact; p0-8-evidence-modules artifact; artifact digest/size binding to raw artifact zip bytes and extracted files; run ID/attempt/workflow bindings; artifact expiry/expires_at; unique run mapping across manifest/raw run/jobs/artifacts.
- JUnit (PA6-F01): namespace-aware localname matching (prefixed and default namespaces supported); root must be testsuites or testsuite; every testsuite must declare non-negative int tests/failures/errors/skipped (missing attr is rejected, never defaulted to 0); actual testcase count must equal tests; failure/error/skipped node counts must equal declared failures/errors/skipped and all must be 0 (any failure/error/skipped rejected); multiple suites aggregate and testsuites root total attrs, if present, must equal the suite sums; no-testcase, non-JUnit root, DTD/ENTITY and unknown/unexpected tags fail closed; unknown tags outside the strict JUnit tag set are rejected.
- Module scope (PA6-F02): imports scripts/module_registry.py (load_registry, validate_registry, match_path, normalize_path) as the single registry truth (modules.json unchanged). Requires non-empty files with unique safe relative paths; each row module/owner must equal registry match for that path; touched_modules set must equal distinct file modules with no duplicates/unknowns; declared_module (if non-null) must equal the unique touched module; errors must be empty; unknown module, unowned path, invalid/ambiguous registry or registry load failure rejects; P0-8 requires exactly one touched module (multi-module scope rejected).
- Rejects 10 classes with tests: PR run impersonating a main run, wrong main SHA, missing test job, missing modules job, missing required artifact, expired artifact, tampered artifact (digest or extracted content), wrong workflow event, duplicate run mapping, missing manifest. Also rejects required-workflow mismatch, offline/local provenance, invalid/unknown JUnit and module-scope content, multi-module scope, invalid registry, mode/override misuse, and missing/tampered manifest provenance.
- Strict non-claims: read-only and offline (no network, GitHub writes, subprocesses or file writes); success is structural only and never claims a real P0-8 main capture, api_capture_verified, official capture, trusted attestation, P0-8/clean-main acceptance, Release or M1 approval. Tests use synthetic fixtures only. #454 workflow scope remains BLOCKED: .github/workflows/p0-8-evidence.yml is not on main `dd6bc071`, M2 cannot push workflow files, and no real main push run with the required artifacts exists; the current main push run `51604096640` had `test` success and `modules` skipped (not a double-green run); this validator does not unblock or substitute for that.

## 11. Capture trust boundary, runbook, preflight and result template (Wave B-2, 2026-12-24)

- Trust-boundary matrix: [p0-8-capture-trust-boundary-matrix.md](p0-8-capture-trust-boundary-matrix.md) — five layers (local structural consistency; GitHub API capture authenticity; workflow run identity; artifact integrity + provenance; Owner trust root + production attestation) with inputs, checks, proves, does_not_prove and current_status. Explicit state separation: **`structural_only` != `api_capture_verified` != `trusted_capture_attested`**; hash consistency does not prove source authenticity; no production attestation is claimed. Real capture status is **NOT_RUN** in all layers.
- Single-module boundary: P0-8 accepts exactly one touched module only when the workflow collects one single-module squash merge/run; a multi-module main push is **rejected / NOT_APPLICABLE**, never inferred. The proposed workflow computes module scope from `github.event.before` (fallback `HEAD^`); the PA-6 validator rejects multi-module scope (`touched_modules_not_single`) against `scripts/module_registry.py`.
- Owner/M1 runbook: [p0-8-owner-runbook.md](p0-8-owner-runbook.md) — proposed workflow content/permissions (Owner/M1 only; M2 token lacks workflow scope; no workflow file added), triggers, inputs/outputs, failure/rollback, log redaction, artifact retention, Owner/M1 step-by-step and M2 read-only verification.
- Preflight: [p0-8-main-capture-preflight.json](p0-8-main-capture-preflight.json) — all runtime fields `NOT_RUN`/`null`; `main_sha_expected` = `dd6bc071ea53e41655a2b101689dbd044362df0a` (pinned to current main `dd6bc071`; regenerate if main advances); workflow `p0-8-evidence` / `.github/workflows/p0-8-evidence.yml`; required checks `test`, `modules`; `run_id`/artifact IDs/digests null; `status: NOT_RUN`; `accepted: false`.
- Result template: [p0-8-main-capture-result-template.json](p0-8-main-capture-result-template.json) — every result field `NOT_RUN`; no positive result; `accepted: false`; `m1_acceptance: PENDING`; `acceptance_decision: NOT_ACCEPTED_M1_PENDING`.
- Status remains NOT_RUN/BLOCKED: no real main capture, no workflow file added and no acceptance/register changes by this PR.
