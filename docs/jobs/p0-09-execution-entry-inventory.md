# P0-09 execution-entry inventory (T04, 2026-12-23d)

Machine-readable source: `docs/jobs/p0-09-execution-entry-inventory.json`. This is an audit artifact for #414; it does not implement or claim a production service guard, claim store, fencing, or exactly-once semantics. Those remain open until M1 decides D1-D7 (#455).

| ID | Owner | Caller -> callee | Approval | Job | Intent | Claim | Fencing | Side effect |
|---|---|---|---|---|---|---|---|---|
| E01 | jobs | pipeline/jobs/__main__.py:_execute_s1 -> pipeline/jobs/s1_service.execute_s1_job | persisted_approval_checked | yes | yes | none | none | true |
| E02 | jobs | pipeline/jobs/s1_service.execute_s1_job (direct public function) -> pipeline/repair/s1_engine.apply_strategy | none_direct_service_bypass_open | artifact_integrity_only | none | none | none | true |
| E03 | repair | pipeline/jobs/s1_service.execute_s1_job -> pipeline/repair/s1_engine.apply_strategy | none_engine_layer | context_integrity | context_bound | none | none | true |
| E04 | repair | pipeline/repair/legacy_s1_cli.py -> pipeline/repair/legacy_s1_engine.apply_strategy | none_legacy_historical_only | legacy_input | legacy_input | none | none | true |
| E05 | repair | scripts/gui_live_repair.py -> legacy reference (retired) | retired_refusal | not_applicable | not_applicable | none | none | false |
| E06 | gui | app/api.py POST /api/pipeline/live -> retired route | retired_410 | not_applicable | not_applicable | none | none | false |
| E07 | gui | app/api.py /api/workspaces upload/execute routes -> pipeline/jobs or pipeline execution | depends_on_route | persisted_repair_job | partial | none | none | true |
| E08 | jobs | scripts/ws2d_acceptance.py / runner helper -> pipeline/jobs execute-s1 CLI | persisted_approval_checked_via_cli | yes | yes | none | none | true |
| E09 | jobs | pipeline/jobs/replay.py -> reference model / replay | none_replay_must_not_apply | fixture_bound | fixture_bound | none_reference | none_reference | false_in_production |
| E10 | jobs | pipeline/jobs/execution_approval.py (validator) -> caller-supplied approval facts | validates_exact_binding | yes | yes | none | none | false |
| E11 | infra | tests / research benchmark callers -> pipeline execute paths | test_only_or_blocked | test_fixture | test_fixture | none | none | true |

## Residual

- E02: `pipeline/jobs/s1_service.execute_s1_job` remains directly callable without an approval/claim/fencing gate. #414 only enforces the CLI persisted-approval boundary and strategy byte verification. The strict-xfail probe in `tests/jobs/test_p0_09_entry_inventory.py` records this open bypass; it is not counted as a pass and must be flipped to pass only after M1 approves D1-D7 and a production guard is implemented.
- No claim_store/fencing/transaction-failure path exists in production; reference-model coverage lives in #455 tests and is not production evidence.
- #420 is decision input only; #455 is reference model only; #416 is interface documentation only.