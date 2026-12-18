# GUI / Jobs / Evidence status (#283/#355)

## Implemented in PR #359 (head 3de6c2ac, CI green; stacked on #358)
- POST /api/pipeline/live returns 410 legacy_live_repair_retired; independent subprocess/legacy live execution removed from app/api.py.
- app/g4.py no longer advertises pipeline_live_supported; chat-task.mjs live/evolve action and /api/pipeline/live call removed; replay remains.
- Capability projection reads persisted verified_scope.capability_profile + bindings.capability_profile_sha256 and exposes id/version/profile sha/binding sha/errors/note; missing/incomplete/mismatched bindings fail closed; old optional/nullable placeholder removed.
- Workspace UI renders capability fields in Binary & Finding and Evidence & Release.
- tests/app: 274 passed, 123 subtests passed locally; CI modules+test success.

## Still pending for #355 closure
- Update docs/adr/ADR-0012-repair-job-v1.md and ADR-0013-repair-contract-v1-and-s1-job-context.md (module:contract) and docs/gui/unified-workspaces.md wording that still describes the legacy live caller; tracked in #355.
- Full GUI/CLI parity audit over a real persisted RepairJobV1 for all fields (job id, binary/contract/case-set/oracle/capability bindings, strategy/candidate/manifest, proofs/evidence bundle/release/verdict) and the full negative matrix; existing tests cover parts (unsupported, stale approval, cross-job replay, tampered case artifact, capability fail-closed) but a consolidated parity/negative audit remains.
- No GUI verdict computation; no production SUPPORTED claim.


## Test-to-acceptance mapping (audit snapshot)

| Requirement | Existing automated evidence |
|---|---|
| GUI/CLI parity on same persisted job | tests/app/test_unified_workspaces.py::test_real_gui_start_persists_unverified_result_and_matches_cli_parity (GUI run -> persisted S1ExecutionResultV1 -> same public Jobs CLI emits identical schema/job/bindings/proofs/claim_status) |
| Unsupported ELF refused without candidate | tests/app/test_unified_workspaces.py::test_unsupported_and_invalid_elf_refusals_have_no_candidate; test_legacy_g4_demo_route_stays_separate |
| Missing capability fail-closed | #359 test_capability_binding_projection_and_fail_closed; test_verified_outcome_shows_bindings_capability_and_separate_release |
| Proof missing / unverified | test_real_gui_start... (behaviour not_run -> claim unverified, behaviour_missing); test_persisted_outcome_states_render_honestly |
| Oracle invalid / not_run states | test_persisted_outcome_states_render_honestly (oracle_invalid assertions); test_verified_outcome...; verifier/contract tests in tests/verify and tests/contract |
| Stale/expired approval rejected | test_cross_job_approval_replay_is_rejected; test_changed_case_artifact_clears_approval_fail_closed; approval/start stale_approval tests around start lifecycle |
| Candidate/manifest/contract-binding mismatch | independent verifier adversarial tests in tests/verify (candidate substitution, forged manifest, modified contract/cases/original, recomputation) and #359 capability binding mismatch test |
| Verifier verdict tamper | tests/verify adversarial/negative tests; GUI only renders persisted verdict and never computes verified |
| EvidenceBundle/ReleaseEnvelope missing | test_upload_unregistered_elf_projects_four_workspaces (both unavailable with explicit reasons); test_verified_outcome... (persisted records rendered) |
| GUI route retirement | #359 tests/app/test_legacy_live_route_retired.py (410, chat action absent, Jobs route present) |

Remaining #355 closure item: final merged-head re-run of this mapping plus review of the exact Head; no GUI verdict computation; no production SUPPORTED claim.
