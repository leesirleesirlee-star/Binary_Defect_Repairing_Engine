# R-W2 state invariants (reference model; non-production)

Status: **WAIT_M1_DECISION / reference only**. These invariants are enforced and tested in the non-production reference model; no production service, database or real Apply is wired. They are decision input for M1 D1–D7, not approved production policy.

| ID | Invariant | Reference enforcement / test |
|---|---|---|
| I1 | At most one active claim per Job; a second submit returns current/conflict without a second executor call. | ClaimState machine, UNIQUE/job CAS contract; concurrent in-memory N=2..32, two-process create/submit tests; test_rw2_claim_model.py, test_rw2_multiprocess_conformance.py |
| I2 | fencing_token starts at 1 and strictly increases on reclaim; stale owner cannot advance with old token/version. | ClaimRecord/ApplyIntent/Result token binding + version CAS; fencing tests; test_rw2_claim_model.py, test_rw2_storage_conformance.py, multiprocess stale-version test |
| I3 | A stale worker's write (old version/fencing token) is rejected; it cannot advance intent/outcome/terminal. | CAS expected_version + fencing validation; stale-process tests; test_rw2_storage_conformance.py, test_rw2_multiprocess_conformance.py |
| I4 | No executor call before durable APPLY_INTENT_DURABLE; intent write failure never calls executor. | submit sequence + store failure injection; crash points BEFORE_INTENT/AFTER_INTENT; test_rw2_claim_model.py, test_rw2_serialization_restart.py |
| I5 | After durable intent, lease expiry or restart never auto-replays APPLYING/OUTCOME_UNKNOWN/QUARANTINED. | D6 conservative default; recover() quarantines; crash-point restart tests; test_rw2_claim_model.py, test_rw2_serialization_restart.py |
| I6 | Ambiguous outcome (APPLYING/unknown/raising executor) is isolated in OUTCOME_UNKNOWN/QUARANTINED; only explicit manual reconcile reaches TERMINAL. | state machine + manual_reconcile guard; unknown/raising executor tests, crash windows, schedule fuzz |
| I7 | Terminal outcome is immutable; duplicate requests return stored outcome without re-execution. | TERMINAL transition guard; exhaustive crash tests, schedule fuzz, two-process submit test |
| I8 | Approval is revalidated at claim and immediately before durable intent; revocation before linearization blocks Apply; revocation after linearization does not auto-rollback. | policy switches/authorization protocol; approval revoke races; D1/D5 decision pack; test_rw2_claim_model.py |
| I9 | Store corruption/read error/write failure/invalid record fails closed; no silent overwrite or partial record. | strict serialization + atomic temp/fsync/rename/dir fsync + lock; corruption/failure/rollback/crash tests; test_rw2_serialization_restart.py, test_rw2_storage_conformance.py, test_rw2_multiprocess_conformance.py |
| I10 | A record passes versioned schema/invariant validation after every state transition and round-trip; unknown/missing/tampered fields are rejected. | serialize/deserialize strict exact keys + validate_record; round-trip/tamper tests; test_rw2_serialization_restart.py |

**Scope limitations:** in-memory, test-only fcntl JSON-file store and transactional test double only; no production DB, migration, fsync/crash guarantee for a real engine, real Apply fault injection, or exactly-once claim. The test-only file store does not prove a production database satisfies this table; any future adapter must pass an equivalent conformance suite. M1 D1–D7 remain open; default fail-closed behavior for undecided items is at-most-once attempt + quarantine + manual reconciliation only.
