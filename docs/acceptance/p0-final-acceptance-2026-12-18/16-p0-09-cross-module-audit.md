# P0-09 cross-module pre-merge audit framework

> **MERGE STATUS (2026-12-19):** #383 audit file was merged via dff3cf90 (main now 536f6736 after #388) after M1 approval. This document remains the PRE-MERGE audit snapshot; its findings remain OPEN. Merging the audit file is not final acceptance, does not close #383 findings, and does not close #355/P0-09; the final unified-main audit/rerun remains required.

**Status: IN PROGRESS; framework established, pre-merge results to be filled with exact commands/evidence. Final audit must be re-run on merged main. Do NOT mark unexecuted checks PASS.**

## Audit dimensions and required evidence

| Dimension | Core checks | Evidence to retain |
|---|---|---|
| State machine | rejected, unsupported, uncertain, not_run, unverified are not conflated; denominators retain failures | state transition tests / outcome semantics tests |
| Contract | original binary + frozen contract define allowed scope; binding verified | contract binding/negative tests |
| Verifier | independently derives allowed edits; does not trust engine self-report; never reads AI plan for verdict | verifier adversarial/negative tests; import boundary |
| Evidence | Candidate, Manifest, Proof, Oracle, Capability, CaseSet fully bound | EvidenceBundle / release envelope tests |
| AI boundary | AI does not apply, does not write verdict, does not self-certify compliance | architecture boundary tests / imports |
| Jobs/GUI | GUI is a thin layer over Jobs Service; no second task system | API/GUI/CLI parity tests |
| Cloud | host does not execute candidate; Cloud execution evidence real; original/candidate runs recorded | cloud acceptance run artifacts |
| Governance | CODEOWNERS, current-head review, required checks, stale approval invalidated | 12-governance-baseline.json + audit |

## Required invariants

1. Replay does not call the model.
2. Model cannot directly write Candidate.
3. Candidate never executes on Host.
4. Manifest match does not equal verifier pass.
5. Engine self-report does not equal independent verifier proof.
6. accepted does not equal verified.
7. unsupported does not equal failed repair.
8. not_run does not equal passed.
9. GUI does not compute verdict.
10. Old approval is not reusable after Head changes.

## Planned command/evidence set (pre-merge and post-merge)

- ruff check .; full host suite python -m pytest -q -m "not guest"; module ownership check on each PR; import boundaries; docs links; evidence index; schema/contract tests; GUI/Jobs E2E; cloud acceptance run 50246974972; generated artifact integrity checks.
- Each conclusion must cite commit SHA, workflow run/job id, artifact path, or test name.

## Pre-merge audit results (main db8c259 baseline)

- Running on main db8c259: ruff, full host suite, docs links, evidence index (see final section added after completion).
- PR-specific checks: recorded in governance baseline and PR bodies; re-run after any push/rebase.
- Pending pre-merge items: consolidated B6/B7 four-surface results (13); provider request-ID/over-read provenance closure (14); #275 detailed PDF content QA (15); final merged-head rerun after approvals.

## Exit criteria

Each invariant has a test or audit citation; failure states are not hidden; all conclusions cite commit/run/artifact; post-merge main rerun completed before closing #287/#283/#353/#275.



## Pre-merge audit results (clean origin/main db8c259dc290b633748c03aa71d0be6d4df63836)

Executed on a clean detached worktree of origin/main (not the stale local main checkout):
- ruff check .: All checks passed.
- Host suite: cd worktree && /tmp/bdre-venv/bin/python -m pytest -q -m "not guest" --disable-warnings. Progress log shows 2353 passed, 6 skipped, 0 failed, 0 errors (pytest config+CLI double-quiet suppresses the normal summary line; counts derived from the complete 100% progress markers in /tmp/audit-pytest.log for that run). Guest-marked tests are deselected by -m "not guest"; guest tests remain part of CI/guest workflow and were not relabelled as run here.
- docs link/index check: OK: 157 docs, 256 relative links, 4 authority plan links.
- evidence index: checksums {"files": 15, "active_dirs": 9}; final_11_5 superseded+banner; historical_markers 2; claim_line derived_from_index.
- Per-PR CI (from 12-governance-baseline.json): all closeout PR test+modules success except #350 modules expected failure (M3 bootstrap approval gate). module ownership and import boundaries passed in each PR's modules workflow; #350 bootstrap check fails closed on exclusive_paths_changed as designed.

### Invariant evidence mapping (current main + open PRs)

| Invariant | Evidence | Status |
|---|---|---|
| Replay does not call the model | Static import audit of app/pipeline_replay.py: imports only base64, binascii, hashlib, json, subprocess, uuid, pathlib, typing; no provider/AI module. pipeline.ai.strategy_authoring is only a public CLI token in app/workspaces.py; tests/app/test_read_only_boundary.py::test_gui_data_layer_has_no_pipeline_or_network_imports enforces no pipeline.ai/repair/verify imports/references in app/*.py; app/pipeline_replay.py replays recorded candidate/guest observation via limactl | source/architecture support; no dedicated mock-transport replay assertion found in this audit; recorded as audit gap to strengthen |
| Model cannot directly write Candidate | deterministic apply_plan/apply_bypass_call; AI returns plan only; tests/ai/test_primitive_enforcement.py; import boundaries | supported by architecture/tests; #356 hardening open |
| Candidate never executes on Host | tests/guest/test_s1_guest.py::test_... asserts host_executed false (tests/guest/test_s1_guest.py:280); tests/guest/test_attestation.py asserts isolation.candidate_executed_on_host false (lines ~162,297) and tests/guest/test_lima_backend.py lines ~384-406; guest workflow | supported (guest suite run in CI guest job; not in host -m not guest run) |
| Manifest match != verifier pass | verifier adversarial tests; V0-V4 independent checks | supported; #360 cloud runs only pass on verdict |
| Engine self-report != independent proof | pipeline.verify.verdict independent checks; tests/verify | supported; final verifier audit in 07/16 |
| accepted != verified | tests/contract/test_repair_job_schema.py::test_accepted_example_is_traceable_and_never_verified; tests/jobs/test_ws2a_admission.py::test_general_accepted_job_is_traceable_and_never_verified | supported |
| unsupported != failed repair | tests/contract/test_repair_job_schema.py states; tests/contract/test_ws2b0_contracts.py compliance unsupported unverified | supported |
| not_run != passed | tests/app/test_honesty.py::test_not_run_is_rendered_verbatim; tests/app/test_console.py; outcome tests | supported; four-surface check pending |
| GUI does not compute verdict | tests/app/test_read_only_boundary.py::test_gui_data_layer_has_no_pipeline_or_network_imports forbids app/*.py pipeline.repair/verify/ai imports and network; #359 four-surface audit test_architecture_gui_boundaries_and_no_verdict_write + workspaces.mjs audit (no /verdict endpoint, no verdict assignment/imports); GUI consumes persisted verifier result | supported by architecture tests + #359 four-surface audit; final merged-head rerun pending |
| Old approval invalid after Head change | tests/app/test_unified_workspaces.py stale_approval tests; tests/app/test_fixture_snapshot.py::test_stale_approval_is_rejected | supported |

### Remaining pre-merge audit gaps

- Consolidated B6/B7 four-surface audit (API + persisted + GUI + CLI) in progress (13).
- Dedicated replay-no-model assertion (transport not invoked during replay) to strengthen invariant 1.
- Provider request ID/over-read response hash closure (14); detailed PDF content consistency QA (15).
- Final audit must be re-run on merged main with merge SHAs and post-merge CI/cloud evidence before closing #287/#283/#353/#275.


## PRE-MERGE cross-module trust-boundary audit (2026-12-18; open PR heads)

**Status: PRE-MERGE audit (docs-only). Evidence comes from distinct open PR heads; sibling PRs (#368, #369) are not merged into one tree. Final merged-head evidence remains EVIDENCE_PENDING. No production code changed in this update.**

### Baseline and verification run

- Open stack heads at capture: #358 70d72272, #359 c97884d7, #367 e08542c0, #368 20093c63, #369 9cba3849; #370 81801c98 (modules expected fail pending #372), #371 61f0b7f1, #372 30a191e9; P1 audits/fixes #374-#380; #382 PRE-MERGE parity audit.
- Verification runs: #368 stack 33 passed (read_only_boundary + verified_outcome_cas_revalidation + p0_four_surface_audit); #369 stack 27 passed (outcome_evidence_cli + outcome_integrity); main baseline verify/contract tests 66 passed (test_two_proof_gate.py + test_outcome_v2_mapping.py); Jobs S1/admission tests 21 passed (test_s1_cli.py + test_ws2a_admission.py). Evidence source: #369 integration tests confirm CLI valid != verified and read-only byte identity; #382 parity audit; #367/#368/#369 negative tests.
- No merge/rebase integration test of #368 + #369 exists yet; do not combine their results into an integration PASS.

### Boundary matrix

| Boundary | Required proof | Evidence (code/tests) | Status |
|---|---|---|---|
| Jobs -> Apply | Admission/Contract/Strategy/approval binding complete; Apply refuses unauthorized edits | Admission via public Jobs CLI build-general/build-legacy; approval digest and /start validation in app/workspaces.py (validate_approval_cli, stale approval invalidation); tests test_b7_stale_approval_four_surfaces, test_unified_workspaces stale approval; test_architecture_gui_boundaries_and_no_verdict_write | PARTIAL: product GUI /start enforces approval; see P0-09-1 |
| Apply -> Verifier | Candidate cannot self-certify; verifier derives allowed edits from original binary + frozen Contract | pipeline.verify has no pipeline.ai/analyze/jobs/app/repair imports (import audit empty); tests test_candidate_substitution_and_forged_manifest_never_verify, test_self_reporting_proof_and_check_weakening_are_rejected, test_modified_contract_cases_strategy_and_original_never_verify, test_gate_import_boundary_no_repair_ai_audit_or_benchmark_engine; 66 verify/contract tests pass | PASS (pre-merge) |
| Verifier -> Outcome | Only independent verification can support Verified; failure/not_run cannot upgrade; writer/signature/verdict record binding | two_proof_gate checks writer=verify, signed_by_verify, verdict_record_sha256, signature metadata/hook; tests test_missing_proof_never_verifies_and_reports_not_run, test_single_proof_or_forged_verified_flag_cannot_become_verified, test_signing_hook_and_signature_validation, test_outcome_and_verdict_record_mutations_are_detected, test_legacy_verdict_cannot_be_generic_verified | PARTIAL: structural claim binding PASS; cryptographic verifier signature not required/verified in persisted Outcome/GUI path; see P0-09-2 |
| Outcome -> Evidence | OutcomeV2/EvidenceBundle hashes, job, candidate, contract, caseSet bindings consistent | #367 inspect_verified_outcome_integrity requires EvidenceBundle schema/immutable/policy/internal bindings, CAS candidate/manifest, S1 legacy source authenticity, capability binding; #368 GUI invokes inspect-outcome; #369 CLI inspect/validate reuses same logic; tests #367 16, #368 33 app tests, #369 27 tests; CLI job-mismatch probe invalid evidence_bundle_job_mismatch | PASS (pre-merge); G-1 (GUI dedicated job-mismatch test), G-3 (merged-head) open |
| Evidence -> Release | Valid evidence does not auto-authorize release; ReleaseEnvelope requires separate human approval/signature | RepairReleaseEnvelopeV1 separate schema with release_signature/human_approval/deployment/rollback; GUI release.status not_requested; staged envelope shown separately; tests test_verified_outcome_shows_bindings_capability_and_separate_release; no release emitter/approval in this work | PASS boundary; release safety NOT_STARTED / NOT_REQUESTED |
| GUI/CLI -> Jobs | All entry points go through public Jobs/authoring CLI; no direct pipeline imports or authoritative state generation | app/*.py has no pipeline imports except public CLI tokens; app only subprocesses pipeline.jobs/strategy authoring; test_gui_data_layer_has_no_pipeline_or_network_imports; #368 calls inspect-outcome; #369 CLI read-only statuses valid|invalid|incomplete|missing; tests #368/#369; no verified generation by GUI/CLI | PASS (pre-merge); G-3 final |

### Cross-module risks

- Single-point forgery: **P0-09-2** — a local actor able to write consistent task artifacts can craft OutcomeV2 + EvidenceBundle + CAS/S1 source and set signed_by_verify=true/writer=verify; #367/#368/#369 validate internal consistency (and downgrade breaks) but do not verify a cryptographic verifier signature. two_proof_gate supports signature metadata/signature_verifier/require_signature, but default is require_signature=False and product Jobs/GUI persistence/projection does not require it; OutcomeV2/EvidenceBundle schemas carry no verifier signature (release signing is separate). Trust assumes protected artifact/verifier authority; before a production threat-model claim, require verifier signature binding in persisted evidence or formally accept the threat model (M1 decision).
- Approval bypass: **P0-09-1** — approval is enforced in app/workspaces /start via approval digest/validate-approval, but public Jobs execute-s1 (pipeline/jobs/__main__.py) and low-level apply_plan/apply_guard_plan do not check approval; tests/jobs/test_s1_cli.py invokes execute-s1 directly without approval; scripts/run_auto.py, scripts/live_evidence.py, pipeline/repair/mechanisms.py call apply_guard_plan/apply_plan directly. Product GUI path enforces approval; direct public CLI/library callers can execute/apply without approval. Close by enforcing approval at the Jobs execution boundary and/or restricting execute-s1 to approved jobs, or explicitly document/approve the trust model.
- Identity/version confusion: PASS pre-merge — job/candidate/manifest/contract/case-set/capability/evidence bindings checked; bundle/hash job mismatch probe invalid; legacy null capability requires authentic S1 source; P1-2 tool_versions fix pending #377; G-1/G-3/G-4 remain.
- State escalation: PASS pre-merge — accepted != verified, CLI valid != verified, GUI verified only when persisted claim verified and integrity passes; SUPPORTED unreachable (P1-1 R1); G-2 Oracle expiry not representable (M1 policy), G-4 legacy policy pending.
- Failure semantics: PASS pre-merge — missing/invalid/incomplete/unsupported/failed/not_run distinct in CLI/GUI/outcomes/research PoCs (P1 audits); no upgrade of not_run/failed to verified.
- Replay isolation: verifier does not import AI/repair/Jobs/facts; #367/#369 CLI/audits don't call provider; #353 product orchestration not implemented; dedicated replay-no-model transport assertion remains an audit gap to strengthen (existing 16 note).
- Legacy paths/exceptions: legacy live routes retired in #358/#359 (pending merge); legacy null capability restricted to authentic S1 mapped records; Oracle expiry policy G-2 open; research-only PoCs #320/#322 not wired to product; old provider evidence limitations retained, real over-read deferred.
- Independence: verify import boundary test passes; verifier does not consume AI output/engine self-report/fact extractors as compliance conclusions; attestation primitives not wired (P1-1 R1); P1-3 G1/G2/G3 and P1-4 G-D3/G-D5/G-D6 remain promotion gates.

### Findings and closure conditions

| ID | Finding | Impact | Closure | Status |
|---|---|---|---|---|
| P0-09-1 | Approval enforced only in GUI/start, not in public Jobs execute-s1 or low-level apply helpers | Direct CLI/library callers can execute/apply without approval; product GUI path protected | Enforce approval at Jobs execution boundary or restrict execute-s1 to approved jobs; add tests; architecture/decision by authorized owner; separate PR | OPEN / BLOCKED pending design/approval |
| P0-09-2 | Verifier cryptographic signature optional/not verified in persisted Outcome/GUI/CLI integrity path; signed_by_verify is a claim field | Single-point local artifact forgery could display verified; threat model must be explicit or signature bound into evidence | Require/verify verifier signature binding in Outcome/Evidence persistence + GUI/CLI integrity, or M1 threat-model decision; separate PR/decision | OPEN / BLOCKED pending M1/security decision |
| P0-09-3 | G-1 GUI other-job bundle test; G-2 Oracle expiry; G-3 final merged-head; G-4 legacy policy; G-D3/G-D5/G-D6; R1 attestation | Coverage/policy gaps; not demonstrated bypasses | Final merged-head audit; add GUI regression; M1 policies; P1 promotion gates | EVIDENCE_PENDING / BLOCKED |
| P0-09-4 | Replay-no-model dedicated transport assertion gap | Static import audit supports replay isolation; no direct invocation assertion | Add replay transport-not-invoked test in final audit | OPEN / audit gap |

No production code change is made in this audit. Findings P0-09-1/P0-09-2 require separate minimal fix PRs or explicit M1/security decisions; they are not marked PASS. Final merged-head evidence remains EVIDENCE_PENDING until stack merge/rebase/CI/review.


## PRE-MERGE historical audit notice (updated 2026-12-19)
- This document remains the PRE-MERGE cross-module audit based on open PR heads at its capture time; it is NOT the unified-main final audit. It still contains older main/PR snapshots and must not be cited as final audit evidence. Final #383 audit must be re-executed on the unified main after required PRs merge, with current SHAs/CI/tests. D1-D4 M1 decisions are now recorded/countersigned for current non-production P0 scope (30/28/32): D1 Option B + D-E phased gating/Ed25519; D2 linearizable revocation required before production, R1 remains OPEN as a production residual accepted only for current non-production P0; D3 Oracle/verifier authority decided; D4 countersigned (#387 comment 7848007416; #275 CLOSED completed; #355 remains P0-blocking). P0 remains OPEN; production Verified/Release blocked.
