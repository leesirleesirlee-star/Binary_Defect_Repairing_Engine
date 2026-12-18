# B6/B7 four-surface audit (pre-merge)

**Status: CONSOLIDATED FOUR-SURFACE TESTS EXECUTED AND PASSING ON #359 HEAD (c97884d7); remaining explicit gaps documented below; final merged-head rerun still required before closure. This is not a claim that every original product CLI/OutcomeV2 gap is closed.**

## Required surfaces per scenario

For every scenario the audit must check: (1) API response; (2) persisted Job/Result/Evidence state; (3) GUI rendered view; (4) CLI output. GUI must consume persisted verifier results and must never compute or overwrite a verdict.

## B6 positive / support matrix

| Scenario | API | Persisted | GUI | CLI | Current evidence / gap |
|---|---|---|---|---|---|
| Registered + supported ELF | pending consolidated check | pending | pending | pending | existing app tests cover some registered/supported flows; consolidated four-surface check pending |
| Unregistered but supported ELF | existing test | existing test | existing test | existing test | tests/app/test_unified_workspaces.py::test_real_gui_start_persists_unverified_result_and_matches_cli_parity (single supported unregistered case) |
| Unsupported ELF | existing test | existing test | existing test | pending explicit CLI assertion | tests/app/test_unsupported_and_invalid_elf_refusals_have_no_candidate; test_legacy_g4_demo_route_stays_separate |
| Missing capability | #359 test | #359 test | #359 test | pending explicit CLI assertion | tests/app/test_unified_workspaces.py::test_capability_binding_projection_and_fail_closed; persisted note/errors |
| Missing proof | existing test | existing test | existing test | pending explicit CLI assertion | behaviour not_run -> claim unverified; test_real_gui_start...; test_persisted_outcome_states_render_honestly |

## B7 negative matrix

| Scenario | Expected | Existing evidence | Four-surface status |
|---|---|---|---|
| Oracle missing | NEEDS_REQUIREMENTS / UNVERIFIED | app/contract tests (partial mapping) | pending consolidated check |
| Oracle invalid/inconsistent | ORACLE_INVALID | test_persisted_outcome_states_render_honestly oracle_invalid assertions; verifier/contract tests | pending consolidated check |
| Oracle expired | fail closed | expiry rules in contract/lifecycle code/tests; GUI/CLI four-surface check pending | gap to verify explicitly |
| Capability missing | not verified | #359 capability test; outcome tests | pending consolidated check |
| Capability canonical hash mismatch | fail closed | #359 capability_profile_binding_mismatch test; canonical hash test pending if not covered | gap to verify explicitly |
| Proof missing | UNVERIFIED | app outcome tests; verifier tests | pending consolidated check |
| Approval stale | reject reuse | tests/app/test_unified_workspaces.py stale_approval tests; test_fixture_snapshot.py | pending consolidated check |
| Candidate SHA mismatch | REJECTED / integrity failure | verifier adversarial tests | pending unified GUI/CLI check |
| Manifest/candidate mismatch | REJECTED | verifier adversarial tests | pending unified GUI/CLI check |
| Contract binding error | REJECTED | contract/verifier tests | pending unified GUI/CLI check |
| Unsupported ELF | explicit unsupported | app API/outcome tests | pending CLI assertion |
| Verdict tampered | integrity failure | verifier tamper tests | pending unified GUI/CLI check |
| EvidenceBundle missing | no complete release claim | app tests (unavailable with reasons) | pending unified CLI/read path check |

## Architecture boundary checks

- app/static UI must not import pipeline.repair, pipeline.verify or AI internals.
- GUI must not compute or mutate final verdict; only display persisted verifier result.
- API/GUI/CLI must consume the same Jobs Service / persisted RepairJobV1 objects.
- Missing UI fields must not default to PASS.

Existing architecture checks: tests/app/test_legacy_live_route_retired.py and import-boundary/architecture tests; final audit to re-run on merged head.

## Exit criteria

- Consolidated B6/B7 tests executing and passing on final head, or explicit documented gaps/skips with M1 acceptance (no fake PASS).
- Same persisted Job/Result/Evidence reproduced from GUI and CLI for each scenario.
- Results recorded here with exact command, test counts, commit SHA. Until then status remains IN PROGRESS.


## Executed consolidated audit results (PR #359 head c97884d7; tests authored at 8885d96 + claim-downgrade fix)

Files: tests/app/test_p0_four_surface_audit.py (20 tests), tests/app/p0_four_surface_support.py, tests/app/workspaces_dom_harness.mjs (Node DOM harness loading real app/static/ui/workspaces/workspaces.mjs), docs/gui/p0-four-surface-audit.md.

Real GUI rendering: Node DOM harness loads the real workspaces.mjs (only replaces final boot() to expose state/render), renders four pages from API projections, asserts text/disabled/notice/no verified label leakage.

Executed results:
- tests/app/test_p0_four_surface_audit.py: 20 passed, 1 warning (previously 19 passed + 1 xfail; capability xfail removed after fix).
- Full tests/app: 294 passed, 123 subtests passed, 1 warning.
- tests/app/test_unified_workspaces.py after fix: 27 passed.
- ruff check changed files: All checks passed.
- module ownership: gui only relative to #358/#359 bases; base main check includes #358 stacked infra files (expected until #358 merges).

Defects found and fixed:
1. app/static/ui/workspaces/workspaces.mjs renderEvidenceRelease used claim.verification_label || VERIFICATION_LABELS[artifact_kind], so non-verified claims (unverified/not_run/rejected/unsupported) could render BINARY_REPAIR_VERIFIED/MITIGATION_VERIFIED in DOM. Fixed: label only when claim.status === verified; verified positive control still renders label + VERIFIED within declared scope. Regression test_gui_renders_verified_label_only_for_verified_claim.
2. app/workspaces.py: verified OutcomeV2 with capability profile/binding SHA but capability projection errors kept verified claim label. Fixed: downgrade to unverified (state UNVERIFIED, label/scope null, reason capability_binding_invalid, integrity issue appended); legacy outcome with null profile and null binding remains schema-allowed verified policy note. Test test_b7_capability_binding_mismatch_should_not_keep_verified_claim now passes (no xfail).

B6 scenarios covered: unregistered supported ELF (real GUI/API/persisted/journal/CAS/CLI execute-s1+verify+build-general); unsupported ELF; missing capability; missing proof; registered+supported ELF documented as legacy_fixture_demo route separation (API 409 legacy_demo_route_separate, legacy task, GUI list hidden, CLI verify/execute-s1 reject) rather than unified workspace path.

B7 scenarios covered: missing Oracle; invalid/inconsistent Oracle (forged verified/rejected + invalid oracle); expired Oracle model gap (no OracleProfileV1 expiry field; schema asserted; capability valid_until STALE and attestation expires_at analogues); missing capability; capability profile/canonical binding mismatch (missing/mismatch/profile sha invalid/binding sha invalid); missing proof; stale approval; candidate SHA mismatch; manifest/candidate mismatch; contract binding error (verifier gate + admission 409 artifact_integrity_mismatch); unsupported ELF; tampered verdict (4 classes + genuine verified positive control); missing EvidenceBundle/ReleaseEnvelope (S1-only, verified without records, staged without envelope warning).

Architecture boundaries: app/*.py contains no pipeline.repair/pipeline.verify/pipeline.ai imports/references (only public CLI token pipeline.ai.strategy_authoring as subprocess string); clean subprocess import app.workspaces loads no pipeline.*; workspaces.mjs has no pipeline imports, no /verdict endpoint, no verdict assignment; rendering does not mutate API view or artifact bytes; /api/pipeline/live remains 410 legacy_live_repair_retired.

Remaining explicit gaps / policy notes (not hidden):
1. No public CLI emits/validates RepairJobOutcomeV2, RepairVerificationEvidenceBundleV1 or RepairReleaseEnvelopeV1 in this base. OutcomeV2-only negatives check API/persisted/GUI fail-closed and CLI verify/build-general/execute-s1 fail-closed status; exact OutcomeV2 claim/reason parity from CLI is pending upstream OutcomeV2 wiring.
2. OracleProfileV1 has no expiry field; no persisted expired-oracle record can reach GUI/CLI; capability valid_until/attestation expiry analogues tested.
3. Legacy verified outcome with capability_profile=null and no binding SHA remains allowed by schema and renders as persisted verified; owners may decide stricter policy. Invalid/partial capability binding is now downgraded.
4. GUI trusts persisted verified claim fields and does not re-validate candidate/manifest CAS for an already-verified outcome; candidate/manifest mismatch is covered via verifier-gate unverified outcomes. Archived verified example lacks candidate CAS and is expected verified; residual risk documented.
5. Registered+supported ELF goes through legacy_fixture_demo separation, not unified workspace support path.

Final merged-head rerun required after #358/#359 merge/rebase and before closing #283/#355/#287.
