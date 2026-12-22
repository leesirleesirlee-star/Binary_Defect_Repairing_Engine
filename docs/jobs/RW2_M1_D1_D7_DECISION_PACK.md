# R-W2 M1 D1–D7 decision pack (M2 preparation; WAIT_M1_DECISION)

Status: **WAIT_M1_DECISION**. M2 does not answer these decisions. The reference model parameterizes the choices below for non-execution simulation; defaults are conservative reference behavior, not approved policy. No production service authorization, durable claim, or real Apply fault injection is enabled.

## Primary decision table — latest task-book definitions (2026-12-22)

| ID | Decision needed | Options (non-exhaustive) | M2 reference recommendation | If deferred / not chosen | Related evidence/tests |
|---|---|---|---|---|---|
| D1 | Authoritative approval source and verification interface | (a) signed approval from a trusted Provider/TrustContext bound to job/request/binary/contract/case/strategy/approval version/revocation epoch; (b) caller-supplied JSON/CLI approval only; (c) approval boolean | Use a trusted authorization provider (TrustContext) whose decision binds all lineage digests and approval version/revocation epoch; never accept caller-supplied approved=true or TrustContext from JSON. Production trust root/P0-10 remains Owner/M1 work. | Caller-controlled or stale approval can authorize Apply; CLI approval cannot protect direct service calls. | authorization_binding_mismatch, approval revoke races, boundary tests; OLD refs #414/#455 |
| D2 | Claim uniqueness / single-writer boundary | (a) durable database UNIQUE(job_id) + transactional CAS; (b) filesystem lock; (c) in-process lock only | Durable unique constraint per Job + atomic CAS version; in-process locks are not cross-process safety. Only one claim/attempt can own a Job; duplicate requests return current state/conflict or existing outcome; no second executor call. | Concurrent direct service calls can duplicate Apply; no service-level guarantee. | concurrent N=2..32 x5; claim_conflict/claim_held; CAS tamper; paused worker |
| D3 | Apply intent durability and fencing token | (a) persist intent + monotonic fencing token before any executor call; (b) linearize only at executor invocation; (c) no durable intent | Persist APPLY_INTENT_DURABLE with binding digest, operation/idempotency key and fencing_token before executor invocation. Failed intent write never executes. Every later write/recovery checks fencing token and version; old worker cannot advance. | Without durable intent, crash-after-Apply cannot be distinguished from no Apply; no exactly-once argument possible. | fencing_token in intent; store failure at intent/applying; paused worker resume; CAS checks |
| D4 | Executor idempotency strategy | (a) executor accepts idempotency_key and supports safe lookup/retry; (b) executor is not idempotent, treat as at-most-once attempt; (c) auto retry | Do not assume idempotency until the chosen engine provides an operation-id lookup/dedup proof. Persist operation_id/idempotency_key in intent; default at-most-once dispatch + ambiguous-outcome quarantine; no auto retry. | Retry can duplicate side effects; claiming exactly-once without engine proof is invalid. | executor unknown/raising; no_auto_retry; manual reconcile only; duplicate requests no re-execution |
| D5 | Approval revoke/change race and revalidation point | (a) validate at claim only; (b) validate at claim + immediately before durable intent; (c) additional pre-apply checkpoint | Validate at claim and revalidate before the durable intent write (linearization); revocation before intent blocks Apply; revocation after linearization does not auto-rollback; define quarantine/manual handling. Binding digest changes invalidate old claims. | Revocation window depends on chosen point; policy switch demonstrates claim-only vs pre-intent behavior without claiming production choice. | approval revoke at pre-intent; policy switch test; binding change invalidation |
| D6 | Crash recovery semantics | (a) release only expired CLAIMED without intent; quarantine post-intent; (b) auto-retry APPLYING; (c) infer success from temp files | Conservative default: lease expiry releases only CLAIMED with no durable intent; APPLYING/OUTCOME_UNKNOWN/QUARANTINED never auto-replayed; clock rollback never enables duplicate claim; crash after intent quarantines. | Auto replay risks duplicate side effects; lease expiry only proves ownership loss, not absence of side effects. | exhaustive crash-window tests (all CRASH_POINTS); clock rollback; store failures |
| D7 | Manual recovery, audit and unlock conditions | (a) explicit authorized manual_reconcile with actor/resolution/evidence to TERMINAL; (b) automatic compensation; (c) manual edit of state files | Only explicit manual reconciliation from OUTCOME_UNKNOWN/QUARANTINED to TERMINAL, recording actor, resolution and audit fields; define required evidence, approver role and unlock conditions. No automatic resolution; no state-file editing. | Unknown side effects never close; unresolved quarantine blocks Job finalization. | manual_reconcile tests; rejected reconcile for non-quarantine; audit fields |

## Crosswalk to the earlier #455 dimension labels (2026-12-22)

The previous version of this pack used a different seven-dimension split. To avoid ambiguity, the task-book D1–D7 above is primary; mapping:

| Earlier dimension | Maps to |
|---|---|
| Earlier D1 execution lock / single-writer boundary | D2 (and D1 for approval authority) |
| Earlier D2 approval revalidation point | D5 |
| Earlier D3 claim ownership / duplicate request semantics | D2 |
| Earlier D4 durable intent and linearization point | D3 |
| Earlier D5 crash-after-apply unknown / quarantine / human reconciliation | D6 and D7 |
| Earlier D6 expiry / lease / worker recovery and no auto replay | D6 |
| Earlier D7 persistent record schema / migration / compatibility | D2/D3 storage choices; schema adapter remains open |

## Open questions to M1

1. Which trusted approval source/verification interface is authoritative (D1), and which TrustContext/Provider/key provenance is required? P0-10 production trust root remains Owner/M1 work.
2. Which durable store/unique constraint/transaction mechanism is authoritative (D2), and what is the migration/backward compatibility rule for existing persisted Jobs?
3. Must intent + fencing token be persisted in the same transaction as the claim transition (D3), and what exact fencing token/operation id does the engine accept?
4. Does the chosen engine support idempotency-key lookup/dedup (D4), or must the system stay at-most-once dispatch + quarantine?
5. Which approval checkpoint(s) are mandatory (D5), and what happens when revocation/change lands after durable intent?
6. Which crash states are auto-recoverable vs quarantine-only (D6), and who/what is authorized to perform manual reconciliation with which audit evidence (D7)?

## Not claimed

- The model now includes versioned serialization/restart/storage-conformance tests (mock JSON-file store only); this does not implement production persistence, migration, or process-kill fault injection. D2/D3/D7 remain open and must define the production conformance suite/transaction boundaries.
- No M1 decision is made or implied by this pack.
- No production service authorization, durable claim, or Apply recovery is implemented.
- No real Apply fault injection, no exactly-once guarantee, no P0-09 completion or release/VERIFIED claim.
- #414 remains the CLI-layer approval PR; direct execute_s1_job still bypasses CLI and is unchanged by this design PR.
