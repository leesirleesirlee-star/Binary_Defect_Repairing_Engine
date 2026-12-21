# R-W2-01/R-W2-02 Durable Claim and Service Approval Boundary Design

**Status:** PROPOSED DESIGN ONLY (Wave 6C-3). No runtime code, schema, migration or production behavior is changed by this document. Runtime implementation is BLOCKED pending M1 decisions D1–D7 and formal review/approval.

**Owner module:** module:jobs (M2 design). Related modules: module:repair, module:gui, module:test/infra.

**Evidence snapshot:** PR #417 head 88f9a2845d38505abcb81987d3ba73cff7e5cac5, docs/evidence/p0-09-1-wave5a; main cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0. R-W2-01: 25 rounds / 310 calls / 310 unique attempt_id / 1860 unique event_id / 310 apply_enter / 310 apply_exit / 0 apply errors / 25 of 25 duplicate rounds; control missing approval exit 2, apply 0. R-W2-02: direct pipeline.jobs.s1_service.execute_s1_job() without persisted Task approval still applied (apply_enter=1, claim unverified, execution completed, error null; task file absent). #414 added a public CLI approval test boundary on its PR head 0028c38d; it is not merged into main, and it does not protect the Python service boundary.

## 1. Scope, non-goals and decision gate

This design specifies two linked changes:

- R-W2-01: at-most-one Apply attempt under one durable execution claim for a Job, with explicit crash/unknown/quarantine semantics.
- R-W2-02: a service-level approval and binding boundary so a direct service call cannot perform Apply without a valid persisted approval; the Apply primitive is not a general-purpose caller API.

Non-goals: no exactly-once claim for external side effects; no automatic retry after an uncertain Apply; no new contract schema unless M1 chooses D5 with a contract-first PR/ADR; no product runtime edits in Wave 6C-3; no reopening of P0-4; no change to P0/Gate/Stage 0/T0-07/Release status.

All seven M1 decisions D1–D7 remain BLOCKED_PENDING_M1 (see docs/evidence/p0-09-1-wave5a/summary/WAVE6_M1_DECISION_ONE_PAGER.md and WAVE6_M1_DECISION_INDEX.json). Each section below names the decisions it depends on.

## 2. R-W2-01: state machine

### 2.1 States

| State | Meaning | Apply allowed? |
|---|---|---|
| READY | Job is admitted and has a valid persisted approval/strategy binding, but no execution claim exists | no |
| CLAIMED | One caller/process owns the Job execution claim; durable claim record exists | no |
| APPLY_INTENT_DURABLE | The claim owner has persisted the immutable Apply intent (job, strategy, approval, review binding, candidate/manifest expectations, attempt id) and fsync/atomic replace succeeded | no (intent only) |
| APPLYING | The irreversible Apply frontier has been entered for this attempt | yes, once for this attempt |
| OUTCOME_RECORDED | Apply result and all required outcome/CAS artifacts have been durably persisted and hash-bound | no |
| TERMINAL | Terminal outcome is committed and readable: completed, or a proven-safe terminal failure where Apply was never entered | no |
| OUTCOME_UNKNOWN | Crash/timeout/storage error means the system cannot prove whether Apply occurred or its result was persisted | no; fail closed |
| QUARANTINED | Reconciliation could not prove the outcome; the Job is blocked for verification/release | no; human/authorized reconciliation only |

### 2.2 Transitions and guards

| From | To | Trigger | Guard / required evidence | Failure behavior |
|---|---|---|---|---|
| READY | CLAIMED | claim acquire | valid persisted approval and bindings; immutable strategy bytes; atomic compare-and-set on Job state/version/epoch; exactly one writer wins | EXECUTION_BUSY or CLAIM_CONFLICT or APPROVAL_INVALID; Apply=0; no partial claim |
| CLAIMED | APPLY_INTENT_DURABLE | persist apply intent | claim token/epoch matches; approval still valid under the M1 D2 linearization rule; immutable strategy/contract/case-set digests; intent record fsynced/atomically replaced | fail closed; ambiguous intent -> OUTCOME_UNKNOWN or QUARANTINED; Apply=0 unless intent is proven durable |
| APPLY_INTENT_DURABLE | APPLYING | enter irreversible frontier | durable intent and attempt id exist; no other attempt for this claim | fail closed; never enter APPLYING without durable intent |
| APPLYING | OUTCOME_RECORDED | apply returned known result | result/candidate/manifest artifacts hash-bound and durably persisted | storage/persistence ambiguity -> OUTCOME_UNKNOWN; no retry |
| APPLYING | TERMINAL | proven-safe failure before Apply could execute | explicit error code and proof that Apply was not entered (no apply_enter event / no side effect) | otherwise OUTCOME_UNKNOWN or QUARANTINED; retry only if M1 D2/D4/D7 explicitly allows |
| APPLYING | OUTCOME_UNKNOWN | crash, timeout, storage error, or ambiguous response | cannot prove Apply absent | no auto Apply; reconciliation required |
| OUTCOME_RECORDED | TERMINAL | commit terminal outcome | outcome record and artifact hashes complete | incomplete outcome -> OUTCOME_UNKNOWN or QUARANTINED |
| OUTCOME_UNKNOWN | QUARANTINED | reconciliation unresolved | deterministic/manual proof cannot establish result | block VERIFIED/Release; audit record required |
| OUTCOME_UNKNOWN | TERMINAL | reconciliation proven completed | attempt/candidate/result hashes prove the exact result | if proof missing, remain QUARANTINED |
| QUARANTINED | TERMINAL | authorized manual resolution | M1/owner-defined reconciliation authority and audit record | no automatic path; no silent retry |
| TERMINAL | TERMINAL | replay/read | read persisted outcome only; verify hash/integrity; never invoke Apply | corrupt/missing outcome fails closed, no re-Apply |

### 2.3 Durable claim and intent

The claim must not rely on an in-process mutex. The design choice must be durable across processes and crash boundaries; the final storage choice is subject to M1 D5 (reuse Job store vs contract change). At minimum:

- A Job-scoped durable claim record contains: job_id, claim_id, attempt_id, execution_epoch, state, state_version, approval_digest, review_binding_digest, strategy_sha256, contract_sha256, case_set_sha256, intent_sha256, created/updated timestamps and recovery disposition.
- Claim acquisition is an atomic create or compare-and-set over the durable state store; only one process may transition READY -> CLAIMED for a Job. A lock file alone is not the correctness proof; the durable state/version is authoritative.
- The apply intent is persisted before entering APPLYING. It binds the immutable strategy bytes/digest, approval/review binding and expected candidate/manifest identities. The engine must consume the already-verified immutable bytes; it must not re-read a mutable path after verification (C10).
- The state record is updated with fsync + atomic replace (or an equivalent transaction) and records state_version/epoch; stale writers are rejected by CAS (C19). Corrupt/truncated/unknown-version state fails closed (C18/C20).
- No lease-based automatic reclaim that could execute Apply twice. If a lease is considered (D4), expiry may only move a claim to OUTCOME_UNKNOWN/QUARANTINED or require reconciliation; it must not automatically re-enter APPLYING. The safe default is unknown -> quarantine.

### 2.4 Approval revocation and binding linearization

R-W2-02 requires that no direct service call can Apply without a valid persisted approval. R-W2-01 requires a defined linearization point for revocation (D2):

- Approval is bound to job_id, request/contract/case-set, strategy descriptor/SHA and review binding; forged, expired, revoked or cross-Job approvals are rejected.
- Candidate linearization rule (to be confirmed by M1): revocation before claim acquisition prevents CLAIMED; revocation after CLAIMED but before APPLY_INTENT_DURABLE prevents intent; revocation after durable intent/APPLYING cannot undo an irreversible side effect, so the outcome must be recorded and a crash follows OUTCOME_UNKNOWN/QUARANTINED, never an automatic retry. Any different rule is a D2 decision, not an implementation default.
- No caller-supplied approved/valid/cas_verified boolean is accepted as proof; the protected service reads authoritative persisted state and revalidates bindings and immutable bytes.

### 2.5 Crash and persistence failure handling

- Crash before CLAIMED: safe to return to READY only if durable state proves no claim was committed; no Apply.
- Crash after CLAIMED, before APPLY_INTENT_DURABLE: recovery may return to READY/CLAIMED only with proof that no intent was durably recorded; otherwise quarantine.
- Crash after APPLY_INTENT_DURABLE, before or during APPLYING: OUTCOME_UNKNOWN/QUARANTINED; no automatic re-run; reconciliation uses attempt id, apply events, candidate/result hashes and durable intent.
- Crash after Apply returns but before OUTCOME_RECORDED/TERMINAL: reconcile from persisted attempt/candidate/result artifacts; if proof is incomplete, QUARANTINED; never re-Apply.
- Outcome/artifact write failure: treat as OUTCOME_UNKNOWN unless a prior durable record proves completion; never report Completed with partial artifacts.
- Quarantine and unsupported/manual recovery: block VERIFIED/Release; only an M1/owner-defined authorized reconciliation may move to TERMINAL and must record the decision and evidence.
- Replay of TERMINAL job reads the persisted outcome and returns it; Apply=0; no provider/model/guest invocation.

### 2.6 Invariants and observability

Invariants: at most one Apply attempt per execution claim; Apply<=1 for one Job claim; no automatic retry after uncertainty; TERMINAL replay never re-Apply; OUTCOME_UNKNOWN/QUARANTINED fail closed and block Verified/Release; approval validation and immutable strategy consumption occur before APPLYING; every transition has a durable state_version/epoch and audit record.

Required observability for C01–C20 tests: job_id, claim_id/attempt_id, state/version/epoch, apply_enter/apply_exit counts, durable intent hash, approval_digest/review_binding, strategy/contract/case-set hashes, candidate/manifest hashes, recovery decision, and event timestamps. Missing evidence is INCOMPLETE_EVIDENCE, not PASS.

## 3. R-W2-02: service approval boundary and call graph

### 3.1 Frozen call graph (current main and #414 evidence)

| Entry point | Type | Path to execution / Apply | Approval enforced? | Can Apply? | Source/evidence |
|---|---|---|---|---|---|
| GUI start / unified workspaces | Product | app/workspaces.py -> scripts/run_task.py -> public CLI execute-s1 -> service | #414 PR-head CLI boundary; main has no persisted-approval gate | yes, after approval on #414; on main only the existing CLI path is not a proof of service protection | app/workspaces.py; scripts/run_task.py:1021; summary/WAVE5_PR414_REVIEW_ADDENDUM.md |
| ws2d acceptance runner | Product/acceptance | scripts/ws2d_acceptance.py:985 -> public CLI execute-s1 | same as above | same as above | scripts/ws2d_acceptance.py |
| Public CLI execute-s1 | Product CLI | pipeline/jobs/__main__.py:_execute_s1 -> s1_service.execute_s1_job | #414 PR-head validate_execute_approval; not merged on main | approval-dependent on #414 head | pipeline/jobs/__main__.py:137-145; #414 head 0028c38d |
| Direct pipeline.jobs.s1_service.execute_s1_job | Internal Python API | s1_service.execute_s1_job -> s1_engine.apply_strategy | NO (reproduced on #414 head and main pattern) | YES without approval (apply_enter=1) | pipeline/jobs/s1_service.py:755,796; wave5/rw202 bypass log; #417 summary/WAVE5_RW202_CALL_GRAPH_AND_THREAT_BOUNDARY.json |
| pipeline.repair.s1_engine.apply_strategy | Engine primitive | direct Apply implementation | NO (research/test primitive) | yes in tests/research | pipeline/repair/s1_engine.py:423; tests/repair/test_s1_engine.py |
| pipeline.repair.apply_plan.apply_guard_plan | Repair planning/apply primitive | local apply guard plan | NO (non-product/research) | yes in research | pipeline/repair/apply_plan.py:1707; benchmark tools |
| benchmark/b-line/tools/* | Benchmark/research | local apply functions / strategy engine | NO (explicit non-product) | yes | benchmark/b-line/tools/run_live_repair.py:1524; run_s3_experiment.py:145; run_open_strategy.py:331; run_blind_track.py:394; run_universality_sweep.py:668 |
| scripts legacy/research direct apply | Legacy/research | apply_guard_plan/apply_strategy direct | NO (explicit non-product) | yes | Wave 5 static inventory; pipeline/repair/legacy_s1_cli.py:155 |
| tests direct calls | Test fixture | direct engine/service calls | NO (test-only) | yes | tests/jobs/test_s1_service.py; tests/repair/test_s1_engine.py |
| scripts/gui_live_repair.py | Retired non-product | exits without apply | n/a | no | tests/test_p0_gui_legacy_retirement.py |
| POST /api/pipeline/live | Retired route | 410 legacy_live_repair_retired | n/a | no | app/api.py:1386-1401; Wave 6C-2 route tests |

### 3.2 Target boundary

Recommended A+C (subject to D1): the protected service itself reads authoritative persisted approval/strategy/bindings and checks immutable bytes/CAS; the Apply primitive is not callable as a general product API. A CLI-only check is not sufficient because it does not protect the Python service or other callers. The boundary must reject:

- missing or invalid Task approval; missing/tampered approval record; forged approval digest; stale/expired/revoked approval; cross-Job approval; approval whose strategy/contract/case-set/review binding differs; caller-supplied approved/valid/cas_verified booleans; unknown backend/provider fields; symlinked or traversing storage paths; direct service calls without approval; direct Apply primitive calls from product paths; GUI/runner/ws2d bypass attempts; replay causing provider/Apply invocation.

Every rejection path must assert Apply=0 (apply_enter=0, apply_exit=0). Positive path: valid persisted approval + matching bindings + immutable strategy bytes executes exactly one Apply attempt; duplicate/replay returns persisted state/outcome (shared with R-W2-01). Non-product research/benchmark/test interfaces must remain explicitly separate and cannot be used as product protection evidence (ENG-01 boundary).

Required binding fields: job_id, request fingerprint, contract SHA, case-set SHA, strategy artifact SHA, review binding/approval digest, immutable strategy CAS ref, candidate/manifest expectations. The exact schema/interface change is subject to D5 (contract-first ADR if needed).

## 4. M1 decision dependencies (D1–D7)

| Decision | Design point blocked | Current status |
|---|---|---|
| D1 | A+C service deep approval/private Apply primitive; CLI-only vs deeper boundary | BLOCKED_PENDING_M1 |
| D2 | Linearization order claim -> durable intent -> Apply; revocation point | BLOCKED_PENDING_M1 |
| D3 | Who resolves OUTCOME_UNKNOWN/QUARANTINED after APPLYING crash | BLOCKED_PENDING_M1 |
| D4 | Lease allowed? expiry/reclaim semantics; default unknown/quarantine | BLOCKED_PENDING_M1 |
| D5 | Reuse Job store vs new contract schema/interface + ADR | BLOCKED_PENDING_M1 |
| D6 | idempotency key / attempt_id / duplicate-request semantics | BLOCKED_PENDING_M1 |
| D7 | C01–C20, migration, human recovery, audit log and acceptance criteria | BLOCKED_PENDING_M1 |

No default is chosen by M2; until M1 records each decision, implementation and crash/concurrency runtime tests remain BLOCKED. This document is a design proposal only and grants no approval/merge/acceptance.

## 5. Future implementation acceptance (after M1 D1–D7)

1. M1-required contract/ADR if D5 requires new schema; otherwise reuse approved Job store.
2. Protected service boundary and durable claim state machine implemented under module:jobs (and module:contract only if decided), with at-most-one Apply invariants.
3. C01–C20 implemented per docs/jobs/r-w2-c01-c20-fault-injection.md, including crash injection and negative Apply=0 cases.
4. Exact-head CI test+modules green, module ownership/import boundaries/ruff clean, review and one Code Owner approval per rules, merged-main rerun; PR-head or CI green alone is not acceptance.
5. R-W2-02 direct-service bypass negative becomes Apply=0; R-W2-01 N=2..32 concurrency and crash tests show Apply<=1 and fail-closed reconciliation. No VERIFIED/Release claim from local or CI evidence alone.
