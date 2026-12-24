# P0-09 execution-entry inventory (T04; updated for D1-D7 Service Guard, 2026-12-24)

Machine-readable source: docs/jobs/p0-09-execution-entry-inventory.json. This is an audit artifact for #414. It records the D1-D7 minimal Service Guard implementation: persisted canonical Task approval provider, host-side SQLite unique claim/CAS, durable Apply intent, monotonic store-generated fencing token, terminal immutability and append-only audit. It is NOT P0-09 closure, exactly-once proof, a production trust root, a production signing key, or a production Verified/Release claim. M1 review of the final exact head is still required.

| ID | Owner | Caller -> callee | Approval | Job | Intent | Claim | Fencing | Side effect |
|---|---|---|---|---|---|---|---|---|
| E01 | jobs | pipeline/jobs/__main__.py:_execute_s1 -> pipeline/jobs/s1_service.execute_s1_job | service_guard_persisted_approval_required | service_guard_full_binding | apply_intent_durable | sqlite_unique_claim_cas | monotonic_store_token | true |
| E02 | jobs | pipeline/jobs/s1_service.execute_s1_job (direct public function) -> pipeline/repair/s1_engine.apply_strategy | service_guard_persisted_approval_required | service_guard_full_binding | apply_intent_durable | sqlite_unique_claim_cas | monotonic_store_token | true_gated_zero_on_reject |
| E03 | repair | pipeline/jobs/s1_service.execute_s1_job -> pipeline/repair/s1_engine.apply_strategy | none_engine_layer | context_integrity | context_bound | none | none | true |
| E04 | repair | pipeline/repair/legacy_s1_cli.py -> pipeline/repair/legacy_s1_engine.apply_strategy | none_legacy_historical_only | legacy_input | legacy_input | none | none | true |
| E05 | repair | scripts/gui_live_repair.py -> legacy reference (retired) | retired_refusal | not_applicable | not_applicable | none | none | false |
| E06 | gui | app/api.py POST /api/pipeline/live -> retired route | retired_410 | not_applicable | not_applicable | none | none | false |
| E07 | gui | app/api.py /api/workspaces upload/execute routes -> pipeline/jobs or pipeline execution | via_service_guard | persisted_repair_job | apply_intent_durable | sqlite_unique_claim_cas | monotonic_store_token | true |
| E08 | jobs | scripts/ws2d_acceptance.py / runner helper -> pipeline/jobs execute-s1 CLI | via_service_guard_persisted_approval | yes | apply_intent_durable | sqlite_unique_claim_cas | monotonic_store_token | true |
| E09 | jobs | pipeline/jobs/replay.py -> reference model / replay | none_replay_must_not_apply | fixture_bound | fixture_bound | none_reference | none_reference | false_in_production |
| E10 | jobs | pipeline/jobs/execution_approval.py (validator) -> persisted Task approval facts | validates_exact_binding | yes | yes | none | none | false |
| E11 | infra | tests / research benchmark callers -> pipeline execute paths | test_only_or_blocked | test_fixture | test_fixture | none | none | true |

## Residual and non-claims

- E02 previously recorded an open direct-service bypass; the strict-xfail probe has been replaced by real rejection tests (tests/jobs/test_service_guard.py#test_direct_service_call_requires_persisted_approval_zero_apply and tests/jobs/test_p0_09_entry_inventory.py). Direct execute_s1_job without a canonical persisted approval and valid claim/intent is rejected before Apply with zero side effects. This closes R-W2-02 at the service entry only if M1 agrees after exact-head review; it is not a self-declaration.
- Caller-supplied approval records, approved booleans, TrustContext, purpose, claim/token/owner fields, and alternate var_root are rejected at the CLI boundary (caller_authority_rejected); the provider never accepts caller authorization facts.
- Current non-production authority is the canonical persisted Task approval; production Trust Root/signing keys/Release remain undecided and blocked. No exactly-once claim: at-most-once dispatch; post-intent uncertain outcomes are quarantined and only operator-authorized manual_reconcile can reach TERMINAL.
- E03 engine primitive remains a repair-module internal surface; no production caller calls it directly (call-site audit/static tests). A separate module:repair PR is required if M1 wants an engine-issued permit or unforgeability at that layer.
- E04 legacy CLI and E09 replay remain separate/historical; neither is a production S1 execution path. Replay is read-only and acquires no new execution right.
- Operator authorization is an owner/M1-provisioned var/jobs/operator-authorizations.json file; absent denies all manual_reconcile/revoke_approval. M2/worker cannot self-authorize. Store is root/var/jobs/service_guard.sqlite3 (WAL, synchronous=FULL, BEGIN IMMEDIATE).
- #420 is decision input only; #455 is reference model only; #416 is interface documentation only.
