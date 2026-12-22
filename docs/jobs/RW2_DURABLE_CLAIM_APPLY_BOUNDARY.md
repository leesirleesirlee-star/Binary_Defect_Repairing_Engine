# R-W2 durable claim / apply boundary — non-execution design (module:jobs)

Status: **DESIGN / NON-PRODUCTION REFERENCE MODEL ONLY (2026-12-22)**. M1 D1–D7 decisions are pending. No real Apply, no real binary fault injection, and no production wiring is included. This document does not claim that #414 or P0-09 is complete.

## 1. Current risk (verified context, not a fix claim)

- #414 (head 0028c38d52da) adds persisted approval validation to the public execute-s1 CLI boundary. It does not make the underlying Jobs service method safe by itself.
- Direct calls to pipeline.jobs.s1_service.execute_s1_job() can bypass the CLI approval entry point; this remains a service-layer authorization gap.
- Concurrent requests for the same Job can duplicate Apply; there is no durable service-level claim, no durable apply intent, and no unknown-outcome quarantine in the current execution API.
- execute_s1_job() is unchanged by this PR. This PR adds only a pure reference model and pure simulation tests; production behavior is unchanged.
- No real Apply fault injection is performed; all tests use mock/no-op executors and in-memory stores.

## 2. Target service authorization boundary (design; not implemented)

1. **Single public entry.** Future JobsService exposes one authorized execution method (working name: submit_authorized_s1). It accepts immutable references (Job, StrategyArtifact, Approval record, authorization provider reference) and returns a claim/execution result. It never accepts caller-supplied approved=true, TrustContext, Oracle provider, backend override, or engine payload.
2. **Protected claim credential.** The service constructs an unforgeable execution token (claim id + attempt id + binding digest + durability proof) after successful single-writer claim + durable intent. The internal executor (current execute_s1_job role) accepts only this service-constructed token and an immutable validated context; direct callers cannot construct it. execute_s1_job becomes internal _execute_claimed_s1.
3. **Callers.** CLI, GUI, runner, WS2d and research harnesses call only the public JobsService method. GUI/infra must not import engine apply functions or construct authority objects. A non-production test API is explicitly named and forbidden from production imports; import-graph checks must enforce this.
4. **Approval.** #414 approval validation remains an input check, not the service security boundary. Service authorization requires a trusted AuthorizationCheck/Provider decision bound to Job/Request/Contract/CaseSet/Strategy/Approval lineage; approval revocation is rechecked per D2. No approved boolean shortcut.
5. **One Job model.** No second task/Job/admission system is introduced; claim records reference the existing RepairJobV1, contract, case set, strategy and approval bindings.

**Current state:** the public service credential and single entry are target design only. execute_s1_job remains directly callable and must not be described as a service-layer authorization boundary. Migration requires M1 D1–D7.

## 3. Durable claim / apply state machine (reference)

States:

    READY -> CLAIMED -> APPLY_INTENT_DURABLE -> APPLYING -> OUTCOME_RECORDED -> TERMINAL
                              \-> OUTCOME_UNKNOWN -> QUARANTINED
    APPLYING -> OUTCOME_UNKNOWN -> QUARANTINED
    QUARANTINED / OUTCOME_UNKNOWN -> TERMINAL only by explicit manual reconciliation

Allowed transitions (reference model table): READY->CLAIMED; CLAIMED->READY (release/expiry) or CLAIMED->APPLY_INTENT_DURABLE; APPLY_INTENT_DURABLE->APPLYING or OUTCOME_UNKNOWN; APPLYING->OUTCOME_RECORDED or OUTCOME_UNKNOWN; OUTCOME_RECORDED->TERMINAL; OUTCOME_UNKNOWN->QUARANTINED or TERMINAL (manual); QUARANTINED->TERMINAL (manual); TERMINAL has no outgoing transitions. There is no transition from APPLYING / OUTCOME_UNKNOWN back to CLAIMED/READY, and no automatic retry path.

### Durable record and store interface

- ClaimRecord fields (reference): claim_id, job_id, immutable JobExecutionBinding, state, owner_id, lease_epoch, lease_ttl_s, lease_expires_at, version, attempt_id, idempotency_key, intent_sha256, operation_id, outcome, reason_codes.
- JobExecutionBinding fields: job_id, job_request_fingerprint, contract_sha256, case_set_sha256, strategy_sha256, approval_binding_sha256, policy_sha256 (optional); lineage_sha256 binds all fields.
- ClaimStore protocol: load(job_id); compare_and_set(job_id, expected_version, new_record) -> (ok, stored). compare_and_set is the atomic single-writer primitive (database transaction or durable CAS). expected_version=None means create-if-absent. No read-modify-write outside CAS is authoritative.
- Claim id is deterministic from job_id + binding lineage. Attempt/idempotency keys are derived from claim id + lease epoch and are persisted before any executor call (operation_id/idempotency_key in ApplyIntent and ClaimRecord).
- Linearization point: durable write of APPLY_INTENT_DURABLE (which persists intent_sha256, operation_id, idempotency_key, binding digest, approval binding). Before this point, no external Apply side effect is invoked. After this point, no second attempt is automatically started.
- Approval checkpoints: reference policy supports authorize at claim and revalidate immediately before durable intent; both default true. D2 decides whether pre-intent and/or further points are mandatory. Revocation before intent prevents intent/Apply; revocation after the linearization point is governed by D2/D5 (no auto retry).
- Lease/worker recovery: only a CLAIMED record with no durable intent may be released/reclaimed after lease expiry (configurable; D6 decides). APPLY_INTENT_DURABLE, APPLYING, OUTCOME_UNKNOWN and QUARANTINED are never auto-reclaimed or auto-replayed. Clock rollback makes leases appear active (no duplicate claim); clock forward expiry never unlocks in-doubt states.
- Binding changes: an existing non-READY claim whose binding lineage differs from the current Job/Contract/CaseSet/Strategy/Approval is rejected (binding_mismatch_existing_claim). After an expired CLAIMED release, a new binding may claim; old claim cannot execute.
- Store/disk/CAS failures: no automatic retry. Failures before intent leave no executor invocation (claim may remain CLAIMED/READY for later recovery). Failure after durable intent leaves in-doubt state; recovery quarantines. Failure to persist outcome after executor invocation leaves APPLYING; recovery quarantines without re-invoking.
- Exactly-once: NOT claimed. Reference semantics = at-most-once attempt, ambiguous outcome quarantine, manual reconciliation. Unless external side effects are provably transactional/idempotent (not established), no stronger claim is allowed.

### Crash windows (reference defaults)

| Crash point | Durable state after crash | Executor called? | Recovery (reference default) | Auto retry? |
|---|---|---|---|---|
| before claim CAS | no claim / prior state | no | next request may claim | n/a |
| after claim CAS, before intent | CLAIMED (no intent) | no | lease expiry -> READY (D6 option), then new claim may execute once | no immediate retry |
| before/after durable intent write | APPLY_INTENT_DURABLE | no | OUTCOME_UNKNOWN -> QUARANTINED | no |
| after APPLYING write, before executor | APPLYING | no | OUTCOME_UNKNOWN -> QUARANTINED | no |
| during executor | APPLYING | possibly yes (unknown) | OUTCOME_UNKNOWN -> QUARANTINED | no |
| executor returned, before outcome record | APPLYING | yes | OUTCOME_UNKNOWN -> QUARANTINED | no |
| outcome recorded, before TERMINAL | OUTCOME_RECORDED | yes | recover to TERMINAL without re-execution | no |
| outcome unknown / quarantine | OUTCOME_UNKNOWN / QUARANTINED | yes/maybe | manual reconciliation only | no |

## 4. Reference model (pipeline/jobs/rw2_claim_model.py)

- Marker: REFERENCE_MODEL_ONLY = True; not imported by pipeline jobs, CLI, app, scripts or any production module (tests/jobs boundary checks enforce this).
- Pure logic only: dataclasses, enums, hashing; injected protocols ClaimStore, AuthorizationCheck, Executor, Clock, CrashHook. No filesystem/DB/network/subprocess/engine calls.
- Rw2Policy switches parameterize open decisions without claiming them: authorize_at_claim, authorize_before_intent, allow_reclaim_claimed_without_intent, lease_ttl_s, intent_recovery="quarantine". Defaults are conservative reference choices, not M1 policy.
- ClaimCoordinator methods: submit(binding, approval_record, owner_id), recover(job_id), manual_reconcile(job_id, resolution, actor), observe(job_id). Results expose state, executor_invoked count, reason codes, outcome, intent/idempotency ids.
- Non-goals: no production storage adapter selected (D7), no service API implementation, no real executor integration, no exactly-once guarantee, no replacement of #414/#416/#420.

## 5. Simulation tests

tests/jobs/test_rw2_claim_model.py and test_rw2_boundary.py cover:
- N=2/4/8/16/32 concurrent submitters x 5 rounds, shared in-memory CAS store + barrier: at most one executor invocation per Job, one terminal result, no duplicate Apply.
- Crash injection at before_claim, after_claim, before_intent, after_intent, after_applying, before_executor, after_executor, after_outcome_recorded, after_unknown; recovery/quarantine/no-auto-retry assertions; manual reconciliation only for in-doubt states.
- Approval revoke race at claim/pre-intent boundaries and D2 checkpoint switch behavior; authorization binding mismatch rejection.
- Binding hash change invalidates old claim; terminal duplicate/different-binding requests never re-execute.
- Lease expiry, clock rollback, store unavailability at claim/intent/applying/outcome writes; unknown/raising executor -> quarantine.
- Boundary: reference model imports only allowed stdlib modules; no production module imports/references it; execute_s1_job/CLI unchanged.

## 6. Files and boundaries

- docs/jobs/RW2_DURABLE_CLAIM_APPLY_BOUNDARY.md (this file)
- docs/jobs/RW2_M1_D1_D7_DECISION_PACK.md
- pipeline/jobs/rw2_claim_model.py (reference only)
- tests/jobs/test_rw2_claim_model.py, tests/jobs/test_rw2_boundary.py
- docs/jobs/README.md updated to state service boundary is not yet enforced.
- No changes to #414/#416/#420, #384–#399, execute_s1_job, CLI, s1_engine, schemas, or any verification/guest module. M1 D1–D7 and real Apply fault injection remain blocked.
