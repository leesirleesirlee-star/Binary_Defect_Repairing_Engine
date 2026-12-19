# R1 Linearizable Authorization Boundary - Design and Test Matrix (P0-09-1-R1)

**Status: design/test-matrix only; R1 REMAINS OPEN. No implementation, no PASS, no production claim. This document records M1 D2 requirements, the current call-chain evidence, proposed atomic authorization/permit design and required tests for a future approved implementation PR after the P0-09-1 stack lands on unified main. It is not PR approval or a replacement for M1 D2.**

- Date: 2026-12-19 02:00 Asia/Singapore.
- Baseline: main 7fce867309f4; P0-09-1 stack #393->#392->#391->#390->#386->#385->#384 not yet merged; #367 updated to main; R1 OPEN.
- Authority: M1 formal D2 decision 2026-12-18 (#387 issuecomment-7843857469; 30-m1-decision-records-2026-12-18.md). D2 requires linearizable revocation at authorization boundaries, atomic critical section before Apply/Engine side effect, single-use bounded execution lease/permit, same serialization primitive for approval/revocation and Apply, fail-closed lock/CAS/stale-lock behavior, and quarantine/audit semantics for already-started tasks. #390-#393 immutable strategy bytes are a prerequisite, NOT a revocation mechanism.

## 1. Current call-chain evidence (read-only audit of main + open P0-09-1 stack)

| Boundary | Current location / behavior | R1 gap |
|---|---|---|
| Approval binding | pipeline/ai/strategy_authoring.py: GeneralS1ApprovalV1 canonical payload/digest, validate_approval_binding, validate_approval_with_cas | Binds job/request/descriptor, but does not serialize execution against revocation |
| Approval/revocation mutation | app/workspaces.py _revoke_approval uses tasks.idempotency_guard() global cross-process lock, fresh read then conditional update; stores approval.approved/revoked/revoked_at/previous_binding_digest | Global idempotency lock is not the per-job execution authorization boundary; no execution permit/epoch/consumption |
| Task persistence | app/tasks.py: var/tasks/<job_id>.json, atomic temp+fsync+os.replace, cross-process lock via idempotency_guard | Atomic writes exist, but no atomic task+approval+permit state transition shared with Jobs execute |
| Jobs execute-s1 entry | pipeline/jobs/__main__.py _execute_s1 in stack #390: validates caller-passed approval via public validate-approval CLI then calls execute_s1_job | Approval is supplied by caller and checked before service call; no single atomic re-read/consume of authoritative task+revocation+permit at the final Apply boundary |
| Jobs service/engine | pipeline/jobs/s1_service.py execute_s1_job -> prepare_context/_verify_inputs -> s1_engine.apply_strategy; #391/#392 pass verified strategy bytes | Engine has no authoritative approval/revocation/permit check immediately before first side effect |
| Apply side effect | pipeline/repair/s1_engine.py apply_strategy writes engine workdir/candidate/manifest under the service work path | First side effect must be preceded by the same atomic authorization transition; check-then-act outside it is insufficient |

Key conclusion: the current stack establishes approval validation and immutable strategy bytes, but not a shared per-job serialization primitive spanning app approval/revocation state and Jobs/Apply. The implementation therefore needs one authoritative task/authorization store or a single shared transaction interface usable by both app revocation and Jobs execute, not a second parallel task system.

## 2. Proposed authorization state model (must map to existing task fields/architecture)

| State | Meaning | Allowed transitions |
|---|---|---|
| PENDING | Awaiting human approval | APPROVED / terminal/expired |
| APPROVED | Current approval bound to job+request+strategy | EXECUTION_AUTHORIZED / REVOKED / stale |
| REVOKED | Approval revoked; no new execution | terminal; started jobs quarantined per rules |
| EXECUTION_AUTHORIZED | Atomic authorization transition committed; single-use permit issued | EXECUTING / FAILED (if start fails) |
| EXECUTING | Apply/Engine side effect begun | COMPLETED / FAILED / QUARANTINED |
| COMPLETED | Execution finished (not equal Verified) | terminal |
| FAILED | Execution failed (failure states monotonic; never Verified) | terminal/re-run needs new approval |
| QUARANTINED | Started before revocation or invalidated after start; result must not be Verified/Released | terminal until fresh approval+execution from frozen inputs |

- Linearization point: commit of the EXECUTION_AUTHORIZED transition + permit consumption. If revocation commits first, Apply must fail closed; if EXECUTION_AUTHORIZED commits first, task is treated as started before revocation and must be quarantined if revoked later.
- Revocation after start: stop/cancel subsequent safe steps, mark/quarantine approval_revoked; preserve immutable audit history; forbid production Verified/Release from that task; require fresh explicit approval and fresh execution from frozen inputs.
- Crash recovery must never infer APPROVED or re-issue/consume a permit; incomplete EXECUTION_AUTHORIZED/EXECUTING without durable start/audit record fails closed and is quarantined/reviewed.

## 3. Single-use execute permit (proposed fields)

schema_version, permit_id (unique random), job_id, request_fingerprint, approval_binding_digest, approval_epoch/revocation_epoch, strategy_sha256, strategy_size/bytes_digest, signer/identity if applicable, issued_at, not_before, not_after (bounded validity), consumed_at, consumed_by execution/attempt id, state (issued/consumed/expired/revoked).

Rules: permit is bound to one job/approval/strategy epoch; atomic consumption and execution authorization transition occur together; no renewal after revocation; replay/reuse rejected; expired permit rejected; permit alone is never authorization - the same critical section re-reads current authoritative task/approval/revocation state; revocation and execution consume the same lock/serialization primitive; lock failure/stale lock fails closed.

## 4. Atomic critical section (required ordering)

1. Acquire per-job serialization primitive (fail closed on lock error; stale-lock safe; same primitive for revoke and execute).
2. Read authoritative persisted task, approval, revocation state/epoch, immutable strategy identity/hash/bytes, permit/lease state.
3. Verify job/request/approval/strategy bindings, permit single-use/validity/epoch, and no revocation.
4. If revoked/invalid/expired/consumed/binding mismatch: fail closed, do not call Engine.
5. Atomically consume permit + transition to EXECUTION_AUTHORIZED (durably persisted before side effects; fsync/atomic replace under the lock).
6. Release lock; only then allow Apply/Engine side effects.
7. Record start/completion/quarantine audit records; revocation after start follows quarantine rules.

Implementation constraint: the transaction must cover app task/approval storage (app/workspaces.py, app/tasks.py) and the Jobs/Apply boundary (pipeline/jobs/s1_service.py, pipeline/repair/s1_engine.py). Either expose a shared authorization-store/transaction contract or have one component own the lock+CAS and have the other call it through a public boundary; do not implement two independent state machines. Module ownership and import boundaries must be checked (likely jobs + app/integration contract); final placement requires M1/M3 review and current-head approvals. Design after #384 merges onto unified main to avoid concurrent Jobs/Apply edits.

## 5. Required test matrix (must pass on unified main for R1 closure)

| ID | Scenario | Expected |
|---|---|---|
| R1-T01 | Revocation commits before Apply authorization transition | Apply fails closed; no Engine side effect |
| R1-T02 | Apply authorization transition commits before revocation | Task treated started; later revocation quarantines; no Verified/Release |
| R1-T03 | Concurrent revoke vs execute (threads/processes) | Exactly one linearization order; no lost revocation; no double authorization |
| R1-T04 | Permit replay / second execute with same permit | Rejected |
| R1-T05 | Expired permit | Rejected; no Engine side effect |
| R1-T06 | Permit job id/request fingerprint/approval digest mismatch | Rejected |
| R1-T07 | Strategy SHA/bytes changed after approval | Rejected or original frozen bytes used per stack; no unauthorized strategy |
| R1-T08 | Approval revoked after permit issuance, before execute | Execute fails closed; old permit unusable |
| R1-T09 | Lock failure / stale lock / crashed lock holder | Fail closed; no approval default; recovery does not auto-authorize |
| R1-T10 | Crash before/after EXECUTION_AUTHORIZED commit | Before commit: not authorized/no side effect; after commit: quarantine/audit, never Verified; no replay |
| R1-T11 | Multi-process duplicate consumption | Only one consumes permit/authorizes execution |
| R1-T12 | Revocation after start | Subsequent cancellable steps stopped where safe; result QUARANTINED/approval_revoked; immutable audit; no Verified/Release |
| R1-T13 | Fresh approval + fresh execution after revocation | Allowed only as new explicit authorization/epoch; no reuse of pre-revocation result |
| R1-T14 | GUI/CLI/runner paths | All go through same authorization boundary; no bypass; read-only display never grants execution |
| R1-T15 | Audit/tamper | Authorization/permit/revocation transitions auditable; forged flags/permit file cannot authorize |

Candidate test locations (after approved implementation): tests/jobs/test_r1_linearization.py, tests/app/test_r1_revocation_race.py, integration/multi-process tests; include deterministic barriers/events for thread/process races and subprocess tests for cross-process lock/CAS. No test may be skipped or converted to host-only mock as evidence.

## 6. Evidence required before R1 can close

- Approved implementation PR(s) based on unified main after #384; exact module ownership/import boundary check.
- Code files/locations for task store atomic transition, permit, lock, revocation integration, Engine pre-side-effect gate.
- Test command/result/CI run for all R1-T01..T15; no deselect/skip substitution.
- Concurrent/crash evidence and audit record examples.
- Current-head M1/M3 security review/approval and unified-main re-audit; update #383/#362/#381 and 23/29/30; R1 status only then changes from OPEN.
- Until then R1 remains OPEN; production Verified/Release remains blocked; no claim of strong real-time revocation.

## 7. Relation to D4 and other work

- D4 is COUNTERSIGNED by M1 for current non-production P0 scope (#387 comment 7848007416); D2 accepts R1 as a production residual for the current non-production P0 only. R1 remains OPEN and required before production Verified/Release, multi-tenant or untrusted-writer deployment. Formal R1 boundary decision request (A+C recommendation) is in 32.
- #390-#393 and #367 GUi/CLI integrity work remain separate prerequisites; they do not satisfy R1.
- Initial implementation should start after #384 merges to avoid conflicting jobs/apply edits; read-only analysis/test design can proceed now.


## 8. #384/#385 stack read-only findings (added 2026-12-19)

- scripts/run_task.py: load_task(var_root, task_id) reads var_root/tasks/<task_id>.json; check_approval() checks approved + binding_digest; _general_s1_approval_digest binds job request fingerprint + strategy descriptor; _run_general_s1_task forwards task.approval, review_binding_digest and var_root to the public execute-s1 CLI (#384 adds these three fields); _cancel_requested re-reads the task file for cancel.
- app/workspaces.py: approval digest/validation via public authoring CLI; _revoke_approval uses tasks.idempotency_guard() and a fresh task read/conditional update; task persistence via app/tasks.py (var/tasks/<id>.json atomic temp+fsync+replace, global idempotency lock).
- R1 implication: the runner reads/validates task approval, then invokes execute-s1, which validates the supplied approval snapshot and calls Jobs/Engine. Revocation from app/workspaces can update the task file between these steps. The per-job authorization critical section must serialize: (a) app revocation on the authoritative task, (b) runner's final read/consume of task approval/revocation epoch/strategy digest/permit before execute-s1, and (c) execute-s1/Apply's pre-side-effect authorization check. Caller-supplied approval and separate read-then-execute are insufficient for linearization.
- The transaction must agree on one authoritative task root/var_root and lock identity (no second task store); add execution_authorization/permit/revocation_epoch fields to the existing task record and consume the permit in the same lock/transaction that re-reads the current task approval/revocation state. If app and runner/Jobs cannot share one transaction interface without violating module boundaries, expose a public authorization-store boundary rather than duplicating state machines.
- Stack #384/#385 tests are prerequisites for approval forwarding/CLI parity but do not test the revocation/execute race; R1-T01..T15 remain required.


## 9. R1 prototype status and integration gap (2026-12-19)

- WIP branch p0/r1-auth-prototype (head 162a8185d93f77125e0251d4331f90885bb1662e) adds a standalone app/atomic_authorization.py prototype + tests/app/test_atomic_authorization.py: per-job fcntl file lock, authoritative task read, approval/revocation/strategy binding checks, single-use permit issued+consumed in one critical section with atomic temp+fsync+replace, revoke-before/after semantics (revoked vs started_quarantined with forbid_verified/forbid_release), load under same lock. 12 tests passed (replay/crash/revoke/race/mismatch); ruff passed. No PR/merge; not integrated.
- Integration gap: scripts/run_task.py is module:infra and may_depend_on does not include gui/app or jobs; app/workspaces.py is module:gui and may import jobs. The runner must share the same per-job serialization primitive and authoritative task/permit state with app revocation and Jobs execute-s1 without creating a second state machine or violating module boundaries. Options for M1/M3 review: (a) expose a public authorization boundary owned by one module with an explicit dependency/contract change, (b) move the primitive into a shared contract/integration module with frozen schema, or (c) have runner call a public Jobs/app authorization CLI inside the same lock protocol. This module-boundary decision is a prerequisite for R1 integration; it must be approved, not silently bypassed by direct imports.
- R1 remains OPEN; prototype does not close R1 and no production revocation claim is made. After #384 merged and the shared boundary is decided, integrate and run R1-T01..T15 on unified main.


## 10. M1 D4/D2 status update and formal boundary request (2026-12-19)

- M1 countersigned D1-D4 for current non-production P0 scope (#387 comment 7848007416; 2026-12-19 01:25 SGT). D2 accepts the limited disposition that no strong real-time revocation claim is made for current P0; R1 remains a tracked production residual, not a waiver for production. Production Verified/Release, multi-tenant or untrusted-writer deployment still require atomic authorization boundary, bounded one-time lease, same serialization primitive, pre-Apply/Engine re-check and quarantine semantics.
- R1 prototype Draft PR #397 remains a draft technical prototype and is not integrated. Review found substantive gaps (safe write/fsync, symlink-safe locking/read, cross-platform lock, multi-attempt/permit lifecycle, enforced lease validity, immutable audit history, and one transaction covering all Task JSON writers). Checklist is tracked in #397 and summarized in 32.
- Formal R1 boundary decision request: see 32-r1-authorization-boundary-decision-request.md (recommend module:jobs-owned A + infra runner calls public Jobs CLI C; contract defines schema only; R1-T16/T17 added).
