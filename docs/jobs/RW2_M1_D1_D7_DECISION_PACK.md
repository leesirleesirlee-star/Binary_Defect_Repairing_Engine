# R-W2 M1 D1–D7 decision pack (M2 preparation; WAIT_M1_DECISION)

Status: **WAIT_M1_DECISION**. M2 does not answer these decisions. The reference model in pipeline/jobs/rw2_claim_model.py parameterizes only the choices listed below for non-execution simulation; defaults are conservative reference behavior, not approved policy. No production service authorization, durable claim, or real Apply fault injection is enabled.

| ID | Decision needed | Options (non-exhaustive) | M2 reference recommendation | If deferred / not chosen | Related evidence |
|---|---|---|---|---|---|
| D1 | Execution lock / single-writer boundary | (a) DB/transaction CAS claim per Job; (b) durable filesystem lock; (c) no service lock, CLI-only guard (current #414) | Single-writer durable claim at the Jobs service boundary; all callers go through one public JobsService method. CLI check alone is not a service lock. | Keep #414 as CLI-only; no service-level guarantee; concurrent direct service calls can duplicate Apply. | test_concurrent_claim_matrix, boundary tests |
| D2 | Approval revalidation point | (a) at claim only; (b) pre-intent only; (c) claim + pre-intent; (d) additional pre-apply point | Validate at claim and revalidate immediately before durable intent (linearization); revocation after linearization does not auto-rollback; define manual reconciliation. | Revocation race window depends on chosen point; reference tests show both claim-only and pre-intent behavior via policy switch. | test_approval_revocation_race_and_checkpoint_switch |
| D3 | Claim ownership / duplicate request semantics | (a) first claimant owns; duplicates return current state; (b) same idempotency key reuses outcome; (c) queue duplicate requests | Stable claim id from Job + binding lineage; duplicate/different-owner requests never invoke executor; return current state/outcome or conflict; binding change rejected while claim active. | Ambiguous duplicate behavior; reference model returns claim_held/terminal existing outcome with zero executor calls. | test_single_claim_terminal_and_duplicate_requests, test_binding_change_invalidates_old_claim |
| D4 | Durable intent and linearization point | (a) durable APPLY_INTENT_DURABLE before any executor call; (b) linearize at executor invocation with external idempotency key; (c) transactional outbox | Durable intent write is the linearization point; intent persists binding digest, operation_id and idempotency_key before executor invocation. External side effects are not assumed transactional. | Without a durable intent, crash after Apply cannot be distinguished from no Apply; no exactly-once claim possible. | test_post_intent_crash_quarantines_without_replay |
| D5 | Crash-after-apply unknown state, quarantine and human reconciliation | (a) quarantine OUTCOME_UNKNOWN -> QUARANTINED, manual reconcile only; (b) automatic compensation (only if reversible); (c) auto retry (not recommended) | Conservative default: unknown outcome -> OUTCOME_UNKNOWN -> QUARANTINED; no auto retry; explicit manual_reconcile(resolution, actor) to TERMINAL; no exactly-once claim. | Auto retry risks duplicate external effects; no outcome inference without M1 proof. | test_unknown_or_raising_executor_quarantines_then_manual_reconcile, test_store_unavailable_fails_closed_at_each_phase |
| D6 | Expiry / lease / worker recovery and no auto replay | (a) release expired CLAIMED without intent -> READY; (b) keep CLAIMED until manual; (c) reclaim owner in-place | Allow lease-expiry release/reclaim only for CLAIMED with no durable intent and only if M1 approves; never auto-recover APPLYING/OUTCOME_UNKNOWN; clock rollback never enables duplicate claim. | If lease recovery is disabled, CLAIMED requires manual release; no unsafe replay. | test_lease_expiry_and_clock_rollback_no_duplicate_apply, test_pre_intent_crash_can_recover_and_execute_once |
| D7 | Persistent record schema / migration / backward compatibility | (a) new durable claim/intent/outcome tables + job linkage; (b) append-only log; (c) filesystem JSON records | Versioned persistent records bound to Job/Contract/CaseSet/Strategy/Approval lineage; explicit migration and legacy human path compatibility; no second Job model. | Reference model has no production persistence; D7 blocks implementation of ClaimStore adapter and schema. | reference model ClaimStore protocol; docs/jobs/RW2_DURABLE_CLAIM_APPLY_BOUNDARY.md |

## Open questions to M1

1. Which durable store/transaction mechanism is authoritative (D1/D7), and what is the migration/compatibility rule for existing persisted Jobs?
2. Is approval required at claim, pre-intent, both, or another point (D2), and what should happen if revocation lands after durable intent?
3. What exactly may be retried automatically, if anything? M2 recommends no automatic retry of APPLYING/OUTCOME_UNKNOWN; confirm D5/D6.
4. Is a durable intent + external idempotency key sufficient for the chosen engine, or must the engine expose a transactional/idempotent operation id (D4)?
5. What manual reconciliation authority/audit record is required to move QUARANTINED -> TERMINAL (D5)?
6. What are the legacy #384–#399 disposition rules relative to this boundary (not part of this PR)?

## Not claimed

- No M1 decision is made or implied by this pack.
- No production service authorization, durable claim, or Apply recovery is implemented.
- No real Apply fault injection, no exactly-once guarantee, no P0-09 completion or release/VERIFIED claim.
- #414 remains the CLI-layer approval PR; direct execute_s1_job still bypasses CLI and is unchanged by this design PR.
