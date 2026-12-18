# B6/B7 four-surface audit (pre-merge)

**Status: IN PROGRESS / NOT PASSED.** This document is the audit framework and current mapping; the consolidated four-surface test execution is being completed in the #359 worktree and must be re-run on the final merged head. Do NOT treat existing scattered tests as proof of all four surfaces.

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
