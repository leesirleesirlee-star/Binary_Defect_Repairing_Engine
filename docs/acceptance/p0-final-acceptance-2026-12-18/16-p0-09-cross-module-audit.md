# P0-09 cross-module pre-merge audit framework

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
