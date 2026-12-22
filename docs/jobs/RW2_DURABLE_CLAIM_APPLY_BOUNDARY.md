# R-W2 durable claim / apply boundary — non-execution design (module:jobs)

Status: **DESIGN / NON-PRODUCTION REFERENCE MODEL ONLY (updated 2026-12-22)**. M1 D1–D7 decisions are pending. No real Apply, no real binary fault injection, and no production wiring is included. This document does not claim that #414 or P0-09 is complete.

## 1. Current risk (verified context, not a fix claim)

- #414 (head 0028c38d52da) adds persisted approval validation to the public execute-s1 CLI boundary. It does not make the underlying Jobs service method safe by itself.
- Direct calls to pipeline.jobs.s1_service.execute_s1_job() can bypass the CLI approval entry point; this remains a service-layer authorization gap.
- Concurrent requests for the same Job can duplicate Apply; there is no durable service-level claim, no durable apply intent, and no unknown-outcome quarantine in the current execution API.
- execute_s1_job() and the CLI are unchanged by this PR. This PR adds only a pure reference model and pure simulation tests; production behavior is unchanged.
- No real Apply fault injection is performed; all tests use mock/no-op executors and in-memory stores.

## 2. Target service authorization boundary (design; not implemented)

1. **Single public entry.** Future JobsService exposes one authorized execution method (working name: submit_authorized_s1). It accepts immutable references (Job, StrategyArtifact, Approval record, authorization provider reference) and returns a claim/execution result. It never accepts caller-supplied approved=true, TrustContext, Oracle provider, backend override, or engine payload.
2. **Protected claim credential.** The service constructs an unforgeable execution token (claim id + attempt id + fencing token + binding digest + durability proof) after successful single-writer claim + durable intent. The internal executor (current execute_s1_job role) accepts only this service-constructed token and an immutable validated context; direct callers cannot construct it.
3. **Callers.** CLI, GUI, runner, WS2d and research harnesses call only the public JobsService method. GUI/infra must not import engine apply functions or construct authority objects. A non-production test API is explicitly named and forbidden from production imports; import-graph checks must enforce this.
4. **Approval.** #414 approval validation remains an input check, not the service security boundary. Service authorization requires a trusted AuthorizationCheck/Provider decision bound to Job/Request/Contract/CaseSet/Strategy/Approval lineage; approval revocation is rechecked per D5. No approved boolean shortcut.
5. **One Job model.** No second task/Job/admission system is introduced; claim records reference the existing RepairJobV1, contract, case set, strategy and approval bindings.

**Current state:** the public service credential and single entry are target design only. execute_s1_job remains directly callable and must not be described as a service-layer authorization boundary. Migration requires M1 D1–D7.

## 3. Durable claim / apply state machine (reference)

States:

    READY -> CLAIMED -> APPLY_INTENT_DURABLE -> APPLYING -> OUTCOME_RECORDED -> TERMINAL
                              \-> OUTCOME_UNKNOWN -> QUARANTINED
    APPLYING -> OUTCOME_UNKNOWN -> QUARANTINED
    OUTCOME_UNKNOWN / QUARANTINED -> TERMINAL only by explicit manual reconciliation

Allowed transitions: READY->CLAIMED; CLAIMED->READY (release/expiry) or CLAIMED->APPLY_INTENT_DURABLE; APPLY_INTENT_DURABLE->APPLYING or OUTCOME_UNKNOWN; APPLYING->OUTCOME_RECORDED or OUTCOME_UNKNOWN; OUTCOME_RECORDED->TERMINAL; OUTCOME_UNKNOWN->QUARANTINED or TERMINAL (manual); QUARANTINED->TERMINAL (manual); TERMINAL has no outgoing transitions. There is no transition from APPLYING / OUTCOME_UNKNOWN back to CLAIMED/READY, and no automatic retry path.

### Durable record and store interface

- **fencing_token:** monotonic attempt generation (initial claim=1, each reclaim increments by 1), bound into ClaimRecord, ApplyIntent and Rw2Result; lease_ttl/lease_expires_at separately represent the lease. Every write/recovery validates the token and version CAS; an expired worker with an old token cannot advance intent/outcome/terminal. The current model name is fencing_token (replacing the earlier lease_epoch field).
- ClaimRecord fields (reference): claim_id, job_id, immutable JobExecutionBinding, state, owner_id, fencing_token, lease_ttl_s, lease_expires_at, version, attempt_id, idempotency_key, intent_sha256, operation_id, outcome, reason_codes.
- JobExecutionBinding fields: job_id, job_request_fingerprint, contract_sha256, case_set_sha256, strategy_sha256, approval_binding_sha256, policy_sha256 (optional); lineage_sha256 binds all fields.
- ClaimStore protocol: load(job_id); compare_and_set(job_id, expected_version, new_record) -> (ok, stored). compare_and_set is the atomic single-writer primitive (database transaction or durable CAS). expected_version=None means create-if-absent. The reference coordinator validates returned records (same job, valid invariants, matching winner on success).
- Claim id is deterministic from job_id + binding lineage. Attempt/idempotency keys are derived from claim id + fencing token and are persisted before any executor call (operation_id/idempotency_key in ApplyIntent and ClaimRecord).
- **Linearization point:** durable write of APPLY_INTENT_DURABLE (which persists intent_sha256, operation_id, idempotency_key, binding digest, approval binding, fencing token). Before this point, no external Apply side effect is invoked. After this point, no second attempt is automatically started.
- **Approval checkpoints:** reference policy supports authorize at claim and revalidate immediately before durable intent; both default true. D1/D5 decide the authoritative source and checkpoint; revocation before intent prevents intent/Apply; revocation after the linearization point is governed by D5/D6 (no auto retry).
- **Lease/worker recovery:** only a CLAIMED record with no durable intent may be released/reclaimed after lease expiry (configurable; D6 decides). APPLY_INTENT_DURABLE, APPLYING, OUTCOME_UNKNOWN and QUARANTINED are never auto-reclaimed or auto-replayed. Clock rollback makes leases appear active (no duplicate claim); clock forward expiry never unlocks in-doubt states.
- **Binding changes:** an existing non-READY claim whose binding lineage differs from the current Job/Contract/CaseSet/Strategy/Approval is rejected (binding_mismatch_existing_claim). After an expired CLAIMED release, a new binding may claim; old claim cannot execute.
- **Store/disk/CAS failures:** no automatic retry. Failures before intent leave no executor invocation (claim may remain CLAIMED/READY for later recovery). Failure after durable intent leaves in-doubt state; recovery quarantines. Failure to persist outcome/terminal after executor invocation leaves APPLYING/OUTCOME_RECORDED; recovery quarantines or completes terminal without re-invoking.
- **Exactly-once:** NOT claimed. Reference semantics = at-most-once attempt, ambiguous outcome quarantine, manual reconciliation. Unless external side effects are provably transactional/idempotent (not established), no stronger claim is allowed.

### Crash windows (reference defaults; all boundaries are enumerated by the model tests)

| Crash boundary | Durable state after crash | Executor called? | Recovery (reference default) | Auto retry? |
|---|---|---|---|---|
| before claim CAS | no claim / prior state | no | next request may claim | n/a |
| after claim CAS, before intent | CLAIMED (no intent) | no | lease expiry -> READY (D6 option), then new claim may execute once | no immediate retry |
| before/after durable intent write | APPLY_INTENT_DURABLE or CLAIMED | no | intent state -> OUTCOME_UNKNOWN -> QUARANTINED; pre-intent release may allow one new attempt | no auto retry |
| before/after APPLYING write | APPLY_INTENT_DURABLE or APPLYING | no | OUTCOME_UNKNOWN -> QUARANTINED | no |
| before executor / after executor | APPLYING | no/possibly yes | OUTCOME_UNKNOWN -> QUARANTINED | no |
| before/after outcome record | APPLYING or OUTCOME_RECORDED | yes | APPLYING -> QUARANTINED; OUTCOME_RECORDED -> TERMINAL without re-execution | no |
| before/after terminal write | OUTCOME_RECORDED or TERMINAL | yes | recover to TERMINAL without re-execution | no |
| unknown/quarantine boundaries | APPLYING / OUTCOME_UNKNOWN / QUARANTINED | yes/maybe | manual reconciliation only | no |

## 4. Reference model (pipeline/jobs/rw2_claim_model.py)

- Marker: REFERENCE_MODEL_ONLY = True; not imported by pipeline jobs, CLI, app, scripts or any production module (tests/jobs boundary checks enforce this).
- Pure logic only: dataclasses, enums, hashing; injected protocols ClaimStore, AuthorizationCheck, Executor, Clock, CrashHook. No filesystem/DB/network/subprocess/engine calls.
- `validate_record` checks state/field invariants (claim/binding/job identity, attempt id, fencing token, required intent/outcome fields, no unexpected outcome, READY release semantics). `_cas` rejects non-record/foreign/mismatched CAS results. Stale fencing/version writes are rejected.
- `CRASH_POINTS` includes both sides of claim, intent, applying, executor, outcome record, terminal, unknown and quarantine boundaries; tests enumerate every point.
- Rw2Policy switches parameterize open decisions without claiming them: authorize_at_claim, authorize_before_intent, allow_reclaim_claimed_without_intent, lease_ttl_s, intent_recovery="quarantine". Defaults are conservative reference choices, not M1 policy.
- ClaimCoordinator methods: submit(binding, approval_record, owner_id), recover(job_id), manual_reconcile(job_id, resolution, actor), observe(job_id). Results expose state, executor_invoked count, reason codes, outcome, intent/idempotency ids and fencing_token.

## 5. Production persistence interface draft (documentation only; not wired)

After M1 D1–D7 decisions, a durable adapter should implement transactions equivalent to:

- `claim_job(job_id, expected_version, owner_id, lease_ttl_s, binding, approval_digest) -> ClaimRecord`: insert/CAS on a unique job_id constraint; increments fencing_token on reclaim; rejects non-expired/in-doubt claims.
- `persist_apply_intent(claim_id, expected_version, fencing_token, intent) -> ClaimRecord`: atomic CAS that writes APPLY_INTENT_DURABLE and intent/operation/idempotency/fencing binding; failure before this point must not invoke executor.
- `begin_apply(claim_id, expected_version, fencing_token) -> ClaimRecord`: CAS APPLY_INTENT_DURABLE -> APPLYING immediately before engine invocation.
- `record_outcome(claim_id, expected_version, fencing_token, receipt) -> ClaimRecord`: persist raw execution receipt before Outcome/TERMINAL; intermediate failure must yield OUTCOME_UNKNOWN/QUARANTINED, not retry.
- `quarantine(claim_id, expected_version, fencing_token, reason) -> ClaimRecord`: OUTCOME_UNKNOWN -> QUARANTINED; manual reconciliation records actor, resolution, evidence digest and audit timestamp and is the only path from QUARANTINED/OUTCOME_UNKNOWN to TERMINAL.
- Recovery scans only durable states (never temp directories) and follows D6/D7; no automatic replay of APPLYING; lease expiry means ownership loss, not proof that side effects did not occur.
- Storage: atomic database transaction or a persistence layer with verified compare-and-swap; in-process locks are not cross-process safety. Receipt/outcome persistence happens before terminal response.

## 6. Simulation tests and evidence

tests/jobs/test_rw2_claim_model.py and test_rw2_boundary.py cover:
- N=2/4/8/16/32 concurrent submitters x 5 rounds, shared in-memory CAS store + barrier: one executor invocation per Job, one terminal result, no duplicate Apply.
- Exhaustive crash-window enumeration at every CRASH_POINTS boundary (success and unknown/quarantine paths); recovery/quarantine/no-auto-retry assertions; manual reconciliation only for in-doubt states.
- Fencing token in intent and reclaim; paused worker resume after a new owner; CAS tamper and invalid record rejection; dual-lease/clock rollback; approval revoke/change races; binding hash change; store partial failures at claim/intent/applying/outcome/terminal/unknown/quarantine; unknown/raising executor quarantine.
- Boundary: model imports only allowed stdlib modules; no production module references it; execute_s1_job/CLI unchanged; no real execution.

## 7. Files and boundaries

- docs/jobs/RW2_DURABLE_CLAIM_APPLY_BOUNDARY.md (this file)
- docs/jobs/RW2_M1_D1_D7_DECISION_PACK.md
- pipeline/jobs/rw2_claim_model.py (reference only)
- tests/jobs/test_rw2_claim_model.py, tests/jobs/test_rw2_boundary.py
- docs/jobs/README.md updated to state service boundary is not yet enforced.
- No changes to #414/#416/#420, #384–#399, execute_s1_job, CLI, s1_engine, schemas, or any verification/guest module. M1 D1–D7 and real Apply fault injection remain blocked.
