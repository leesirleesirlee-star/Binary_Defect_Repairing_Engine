# R-W2 durable claim / apply boundary — non-execution design (module:jobs)

## Current status (2026-12-25; current truth — supersedes all earlier current-status banners and tables below)

**This dated 2026-12-25 update is the current status for #455.** All earlier banners, "current" tables, and pre-merge/post-merge snapshots below are retained as **historical snapshots** and are superseded by this section. Where earlier tables describe #414 as pending/absent on main, #461 as unmerged, #468/T1 design as pending or undecided, #469–#471/#473/#476 or #442–#444 as open, #420 as awaiting disposition, Replay as active, or G0 as pending, they are historical records only and not current status.

- **Current main:** `febc6936746b6b856f29bef5a063d802f11c35a1` (`febc6936`, 2026-12-25); #455 is rebased onto this main. Current project-state context: `docs/plan/45-current-project-state-2026-12-25.md` (merged via #475).
- **#414 Service Guard:** formally APPROVED at exact Head `3ff821bf947681d38a293ec75204ca68c63523ef` (M1 review `6497344569`, D-03-EX-04 under #459) and **MERGED** as `1cc213962aca476d564005610f1220860f630579` at 2026-12-24T14:17:47Z. **A414-01 is accepted within the current non-production boundary — NOT pending re-review.** A414-02, A414-03 and A414-04 remain accepted only as **non-production residuals**. **P0-09 is NOT closed** (bootstrap Option A strict cutover, T2 module:gui writer integration and production Trust Root/IAM remain open).
- **#461:** merged `dd6bc071ea53e41655a2b101689dbd044362df0a` at 2026-12-24T14:24:20Z. **R-W2-01/R-W2-02 are merged/implemented on main.** The guard is on main (CLI `execute-s1` delegates guarded `execute_s1_job`; `_execute_s1_core` is private/test-only); E03/private-core remains A414-04 non-production residual.
- **#468 T1 design and implementation:** T1 design decisions were made; the T1 contract is **merged** as `39f4da49410037e2a7f4c660fff8ea7ba74bcb0b` at 2026-12-25T09:48:07Z. **T1 implementation is pending / not implemented; no T1 or T2 production code is implemented on main.** T1 Option A strict plus explicit audited registration/migration remains REQUIRED before P0-09 acceptance/production; T2 remains a MANDATORY separate module:gui writer PR before P0-09 acceptance/closure. R-W2-03 remains an audit-proposed candidate; T2/R-W2-03 scope remains open. T3/T5 remain conditional.
- **Docs/evidence PRs:** #469 (`95d63e94`), #470 (`b216fa54`), #471 (`21f26eef`), #473 (`a11891b9`), #476 (`1124caac`) merged; originals **#442/#443/#444 are closed** (successors merged). #416 (`14c5f892`) and #417 (`48742d71`) are also merged.
- **#420:** **closed, superseded** by the D1–D7 decision and #455 reference pack; it is not open and not current authority.
- **G0 (#466):** **NOT ADOPTED / NOT EFFECTIVE**; no governance or authorization change results from G0.
- **Replay:** #429/#430 and #431–#437 remain **DEFERRED / NOT ACTIVATED** per M1 (no replay activation claim; #437 is closed/not merged; #429–#436 remain open with `status:deferred`). No Replay activation is claimed.
- **Reference/decision-pack scope retained:** #455 remains a reference/decision pack; the R-W2 D1–D7 reference decisions and the `pipeline/jobs/rw2_claim_model.py` reference model scope are unchanged (**NON-PRODUCTION / not production wiring**; `REFERENCE_MODEL_ONLY = True`). R-W2-03/T2 and the Option A strict cutover remain open. **No P0-09 closure, Gate pass, Release, production Trust Root/key, production Verified/SUPPORTED, or exactly-once claim.**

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

### Crash matrix (four columns; all boundaries enumerated by the model tests)

| Persistent state after crash | Side-effect possibility | Allowed recovery (reference default) | Forbidden actions |
|---|---|---|---|
| no claim / prior state (before claim CAS) | none | a new claim may be attempted | any Apply without claim |
| CLAIMED, no durable intent (after claim CAS / before intent) | none | after lease expiry only: release to READY, then one new attempt may claim (D6 option) | Apply; auto-replay APPLYING; reclaim by stale owner |
| APPLY_INTENT_DURABLE (around durable intent write) | none; executor not called | OUTCOME_UNKNOWN -> QUARANTINED if crash leaves intent durable | releasing/retrying as if no intent; invoking executor after ambiguity without recovery; auto retry |
| APPLYING before executor (around applying write / before executor) | none | OUTCOME_UNKNOWN -> QUARANTINED (conservative reference default) | auto-execute or release; assume no side effect |
| APPLYING around executor (after executor / before outcome record) | possibly yes (executor invoked) | OUTCOME_UNKNOWN -> QUARANTINED | retry/assume success or failure; second executor call |
| OUTCOME_RECORDED (before/after outcome write) | yes | OUTCOME_RECORDED -> TERMINAL without re-execution | re-execute; discard recorded outcome |
| TERMINAL (before/after terminal write) | yes | recover to TERMINAL; duplicate request returns stored outcome | any further Apply/state mutation or auto retry |
| OUTCOME_UNKNOWN (around unknown write) | yes/maybe | OUTCOME_UNKNOWN -> QUARANTINED | automatic retry/automatic success |
| QUARANTINED (around quarantine write) | yes/maybe | explicit manual reconcile (actor/resolution/evidence) only | auto-unlock, auto-replay or auto-retry; exactly-once claim |

## 4. Reference model (pipeline/jobs/rw2_claim_model.py)

- Marker: REFERENCE_MODEL_ONLY = True; not imported by pipeline jobs, CLI, app, scripts or any production module (tests/jobs boundary checks enforce this).
- Pure logic only: dataclasses, enums, hashing; injected protocols ClaimStore, AuthorizationCheck, Executor, Clock, CrashHook. No filesystem/DB/network/subprocess/engine calls.
- `validate_record` checks state/field invariants (claim/binding/job identity, attempt id, fencing token, required intent/outcome fields, no unexpected outcome, READY release semantics). `_cas` rejects non-record/foreign/mismatched CAS results. Stale fencing/version writes are rejected.
- `CRASH_POINTS` includes both sides of claim, intent, applying, executor, outcome record, terminal, unknown and quarantine boundaries; tests enumerate every point.
- Rw2Policy switches parameterize open decisions without claiming them: authorize_at_claim, authorize_before_intent, allow_reclaim_claimed_without_intent, lease_ttl_s, intent_recovery="quarantine". Defaults are conservative reference choices, not M1 policy.
- ClaimCoordinator methods: submit(binding, approval_record, owner_id), recover(job_id), manual_reconcile(job_id, resolution, actor), observe(job_id). Results expose state, executor_invoked count, reason codes, outcome, intent/idempotency ids and fencing_token.
- **Serialization (reference only):** serialize_record/deserialize_record (schema rw2-claim-record-v1), serialize_intent/deserialize_intent (rw2-apply-intent-v1), serialize_outcome/deserialize_outcome (rw2-execution-outcome-v1), and binding serialization. Canonical JSON; strict exact-key checks; invalid state/fields, missing/unknown keys, wrong schema, tampered claim/binding/attempt/fencing/token/intent_sha are rejected with InvariantError. No silent field defaults or schema migration.
- **Restart/durability tests:** tests/jobs/test_rw2_serialization_restart.py uses a test-only atomic JSON-file store (rw2_test_support.JsonFileClaimStore) in a tmp sandbox, discards coordinator/store instances after every CRASH_POINT and reconstructs from durable files to verify recovery/quarantine/no-replay and round-trip equality. This is a mock/test store, not a production database or process-kill proof.
- **Storage conformance:** tests/jobs/test_rw2_storage_conformance.py runs a shared contract suite against in-memory and test JSON-file stores: create-if-absent, duplicate create, atomic CAS/stale version, one concurrent winner, fencing/version staleness, read-after-write, restart durability, failure injection with atomic preservation, corruption fail-closed, no temp-file leakage. Any future production DB adapter must pass an equivalent conformance suite; production DB is not implemented here.
- **Schedule properties:** tests/jobs/test_rw2_schedule_fuzz.py runs deterministic seeded schedules and exhaustive short interleavings over submit/recover/advance, asserting record invariants, serialization round-trips and at-most-one executor call; no new third-party test dependency.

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

tests/jobs/test_rw2_claim_model.py, test_rw2_boundary.py, test_rw2_serialization_restart.py, test_rw2_storage_conformance.py and test_rw2_schedule_fuzz.py cover:
- Serialization round-trip for every state/intent/outcome/binding, strict tamper rejection, test-only file-store restart and corruption fail-closed; storage conformance across in-memory and JSON-file stores; deterministic schedule/exhaustive interleaving properties.
- N=2/4/8/16/32 concurrent submitters x 5 rounds, shared in-memory CAS store + barrier: one executor invocation per Job, one terminal result, no duplicate Apply.
- Exhaustive crash-window enumeration at every CRASH_POINTS boundary (success and unknown/quarantine paths); recovery/quarantine/no-auto-retry assertions; manual reconciliation only for in-doubt states.
- Fencing token in intent and reclaim; paused worker resume after a new owner; CAS tamper and invalid record rejection; dual-lease/clock rollback; approval revoke/change races; binding hash change; store partial failures at claim/intent/applying/outcome/terminal/unknown/quarantine; unknown/raising executor quarantine.
- Boundary: model imports only allowed stdlib modules; no production module references it; execute_s1_job/CLI unchanged; no real execution.


### Multi-process storage conformance (2026-12-23b; test-only, non-production)

- tests/jobs/rw2_multiprocess_support.py + test_rw2_multiprocess_conformance.py: test-only fcntl-locked JSON-file store; independent spawned processes create/CAS/submit the same Job; one winner, one executor invocation, stale version/token rejected; child exits before rename (exit 17) or after rename before response (exit 18); restart loads durable old/new record; corrupt record fail-closed; fsync order temp -> replace -> dir; transaction test double commit failure/rollback leaves old record.
- No production DB/engine/Apply is used; fcntl tests skip where unavailable (e.g. Windows). Production DB adapter must implement equivalent conformance; see docs/jobs/RW2_STATE_INVARIANTS.md and RW2_M1_D1_D7_DECISION_PACK.md (2026-12-23b structured sections).

## 7. Files and boundaries

- docs/jobs/RW2_DURABLE_CLAIM_APPLY_BOUNDARY.md (this file)
- docs/jobs/RW2_M1_D1_D7_DECISION_PACK.md
- pipeline/jobs/rw2_claim_model.py (reference only)
- tests/jobs/test_rw2_claim_model.py, tests/jobs/test_rw2_boundary.py, tests/jobs/rw2_test_support.py, tests/jobs/test_rw2_serialization_restart.py, tests/jobs/test_rw2_storage_conformance.py, tests/jobs/test_rw2_schedule_fuzz.py, tests/jobs/rw2_multiprocess_support.py, tests/jobs/test_rw2_multiprocess_conformance.py, docs/jobs/RW2_STATE_INVARIANTS.md
- docs/jobs/README.md updated to state service boundary is not yet enforced.
- No changes to #414/#416/#420, #384–#399, execute_s1_job, CLI, s1_engine, schemas, or any verification/guest module. M1 D1–D7 and real Apply fault injection remain blocked.


## Wave 2A addendum (2026-12-24; D1–D7 decided, reference aligned; historical design text preserved above)

- **D1–D7 are DECIDED** (minimum Jobs Service Guard; #455 comment 7999667354; snapshot #448 comment 7999704790). The reference model is aligned to the decision and remains **non-production** (`REFERENCE_MODEL_ONLY = True`, not imported by production pipeline/app/scripts). Historical "pending/Wait" wording above is retained as history.
- **Production mapping on #414 head** `3ff821bf` (base `3e85fa1c`, CI `51591004747`, tests/jobs 252): reference `READY`→`PREPARED`, `CLAIMED`→`CLAIMED`, `APPLY_INTENT_DURABLE`→`APPLY_INTENT_DURABLE`, `APPLYING`→`APPLYING`, `OUTCOME_RECORDED`→`COMMITTED`, `TERMINAL`→`TERMINAL`, `OUTCOME_UNKNOWN`→`OUTCOME_UNKNOWN`, `QUARANTINED`→`QUARANTINED`. Production uses SQLite `claims`/`approvals`/`approval_epochs`/`revoked_approvals`/`audit_events`; reference uses injected CAS store/protocols.
- **Manual reconcile alignment:** reference `manual_reconcile(job_id, resolution, actor, evidence_digest)` now requires non-empty 64-hex SHA256 (`reconcile_evidence_required`/`reconcile_evidence_invalid`) and records actor/resolution/evidence_digest in the terminal outcome; production manual reconcile requires operator authorization + evidence_digest + version/token and records audit fields (`authorization_ref`, actor, resolution, evidence_digest) with `outcome_json=None`. Differences in binding/approval/outcome fields are tabulated in [RW2_REQUIREMENTS_TRACEABILITY.md](RW2_REQUIREMENTS_TRACEABILITY.md).
- **Main vs #414:** live main `3e85fa1c` does not contain #414; `s1_service.execute_s1_job` (line 755) and CLI (line 144) are unguarded; R-W2-01/02 open on main, implemented on #414 branch pending M1 review/merge. GUI/API writers remain Task JSON only (R-W2-03 candidate, pending M1 naming; bootstrap Option B current default pending M1).
- **Wave 2A audit:** [RW2_REQUIREMENTS_TRACEABILITY.md](RW2_REQUIREMENTS_TRACEABILITY.md), [RW2_RACE_TIMELINE_MATRIX.md](RW2_RACE_TIMELINE_MATRIX.md), [RW2_IMPLEMENTATION_TASK_BOOK.md](RW2_IMPLEMENTATION_TASK_BOOK.md), [RW2_AUTH04_ADVERSARIAL_AUDIT.md](RW2_AUTH04_ADVERSARIAL_AUDIT.md), [RW2_M1_REVIEW_PACK_2026-12-24.md](RW2_M1_REVIEW_PACK_2026-12-24.md). No exactly-once/P0-09/Trust Root/Release claim.


## Wave 2A post-merge addendum (2026-12-24, later snapshot)

**Current truth supersedes pre-merge notes above; historical design/audit text retained.** #414 APPROVED exact Head 3ff821bf (review 6497344569, D-03-EX-04 under #459) and MERGED as main 1cc21396 at 2026-12-24T14:17:47Z; AUTH-04 accepted; main now contains guard (execute_s1_job 1053 delegates execute_guarded_s1_job 1071-1073; CLI 172 routes; _execute_s1_core 1020 private/test-only); R-W2-01/R-W2-02 merged/implemented on main; #414 merge does not close P0-09 (#461 must rebase). M1 decisions: Bootstrap Option B temporary current non-production compatibility only; Option A strict + explicit audited registration/migration required before P0-09 acceptance/production; audit source=legacy_bootstrap/record/binding/revision + follow-up actor/evidence; no new JSON approval authoritative after cutover. Post-intent policy confirmed exactly AUTH-04-B. module:gui PR mandatory before P0-09 acceptance/closure; until then GUI JSON writes not formal SQLite approvals/revocations and residual stays matrix. R-W2-03 label candidate only; scope M1-required residual. T1/T2 required/mandatory gates; T3/T5 conditional; T4 post-merge executed for main 1cc21396. Reference model remains non-production (REFERENCE_MODEL_ONLY = True; manual_reconcile requires 64-hex evidence_digest). No exactly-once/P0-09/Trust Root/Release claim.

## Wave 2A follow-up addendum (2026-12-24): main advanced to dd6bc071 (#461 merged after #414)

**Current truth: live main is now dd6bc071ea53e41655a2b101689dbd044362df0a at 2026-12-24T14:24:20Z.** #461 (head d409f76c792dbb0a63b56799d1c155840cfde35d) was rebased onto 1cc21396 and merged after #414 as dd6bc071; it adds the Jobs auto-contract successor (pipeline/jobs/auto_contract.py, admission/CLI changes, docs/jobs/JOBS_SUCCESSOR_PARITY_MATRIX.md, tests) without changing the #414 Service Guard/AUTH-04 facts. Prior statements that "#461 must rebase" are historical (retained above); #461 is now rebased/merged. Main still contains the #414 guard; R-W2-01/R-W2-02 remain merged/implemented on main; #414 approval (review 6497344569, D-03-EX-04 under #459, AUTH-04 accepted), R-W2-03 label candidate / scope M1-required residual, Bootstrap Option B temporary non-production only / Option A required before P0-09 acceptance/production, module:gui mandatory before P0-09 acceptance/closure, T1 required/T2 mandatory/T3,T5 conditional, and T4 post-merge revalidation refreshed for dd6bc071 are unchanged. #414 and #461 merges do not close P0-09. Program context: open PRs 72, P0 36, open issues 27. #455 is rebased onto dd6bc071; prior heads 37fbe7a (CI run 51604018729), f9116c3 (CI run 51601152266 green), and a168c6f6 are preserved in backup branches. New head CI must run; no exactly-once/P0-09/Trust Root/Release claim.
