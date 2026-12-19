# R1 Shared Authorization Boundary - Formal Decision Request (M2 recommendation to M1/M3)

**Status: M2 technical recommendation and decision request (2026-12-19); NOT an approval, NOT a production authorization implementation, NOT R1 closure.** D4 is countersigned for current non-production P0 scope (#387 comment 7848007416); D2 accepts R1 as a production residual for that scope only. R1 remains OPEN; production Verified/Supported/Release remain blocked.

## 1. Recommendation: Option A + Option C

- **A (ownership):** module:jobs owns the single public authorization boundary and runtime state machine, operating on the existing var/tasks/<job_id>.json record (no second task system, no second authorization database).
- **C (runner adapter):** module:infra (scripts/run_task.py) continues to call the public Jobs CLI (python -m pipeline.jobs execute-s1); its local load_task()/check_approval() remain pre-checks, not final authority.
- **Contract:** module:contract defines frozen ExecutionAuthorizationV1 schema/interface semantics only; it does not own locks, runtime state or transactions.
- **GUI:** app/workspaces.py (module:gui) calls public Jobs authorization services for approval/revocation; it must not bypass the Jobs lock/transaction.
- **Rejected for runtime ownership:** Option B (contract/integration module owning runtime locks/state) - contract freezes schemas/interfaces, not live authorization state.

## 2. Required invariants

1. pipeline/jobs is the only authorization state-machine owner; existing var/tasks/<job_id>.json is authoritative.
2. Approval, revocation, execution authorization and **all other writes to the same Task JSON** use one per-job serialization/transaction primitive; stale snapshots must not overwrite Permit/Epoch/Revocation state.
3. Final authorization, Permit consume and execution-state transition happen in the same per-job critical section immediately before Apply/Engine side effects; re-read approval/revocation/epoch/strategy bytes/permit.
4. Revocation and execution authorization use the identical lock and authoritative record; failure to acquire lock fails closed.
5. Permits are single-use, attempt-scoped, epoch-bound and bounded-validity; validity must be enforced (explicitly define whether it limits submission-to-consume or consume-to-Engine-start). New explicit approval + new epoch may authorize a new attempt, but old permits/results cannot be reused.
6. Revocation history is immutable/auditable (events/attempts/epochs/permits/quarantine), not only mutable Task JSON state.
7. Already-started jobs are quarantined (forbid_verified/forbid_release must be enforced by downstream Verifier/Release gates); revoked-before-commit fails closed.
8. Crash/lock/file-safety: complete write loop + fsync + parent directory fsync; symlink/reparse-safe lock/read with verified storage root; explicit cross-platform lock support or documented fail-closed refusal; multi-process tests prove at most one winner.

## 3. Test additions beyond R1-T01..T15

- **R1-T16:** ordinary Task updates concurrent with authorization/revocation must not lose Permit, Epoch or Revocation state.
- **R1-T17:** revocation concurrent with Verifier final claim/Release must ensure a quarantined job never produces Verified or Release.

## 4. Prototype #397 review checklist (Draft; not integrated)

#397 is a useful standalone prototype (12 tests; branch full host suite 2401 passed/6 skipped/23 deselected/123 subtests). It is NOT production-ready. Required revisions before integration:
1. _write_task() must write all bytes in a loop and fsync parent directory after atomic replace.
2. Lock/read must not follow symlinks; use O_NOFOLLOW/dirfd or robust reparse-point checks and validate the real store root.
3. Only fcntl is implemented; add Windows msvcrt or explicit documented refusal; no silent no-lock fallback; add multi-process tests.
4. Retry/attempt lifecycle incomplete: current code rejects any existing permit_id; needs immutable authorization history, per-attempt records, approval epochs, and new explicit approval/epoch without reusing old permits/results (R1-T13).
5. not_after is generated but not enforced; define and test bounded-lease semantics.
6. Revocation history only mutates current Task JSON; add immutable audit event history with ordering validation.
7. Single transaction not yet shared: app/tasks.py uses global idempotency_guard(); prototype uses per-job fcntl lock. All writers to the Task JSON must use the same lock/transaction before integration.
8. forbid_verified/forbid_release are only data fields until downstream gates enforce them; add R1-T17 tests.

## 5. Requested decisions

- M1/M3: endorse/amend A+C ownership, contract schema ownership, and above invariants.
- M3: verifier/guest signing and production trust-root decisions remain separate; no production Verified/Release.
- M2: after formal approval and #384 merge, implement Jobs-owned boundary, integrate runner/CLI/GUI, run R1-T01..T17 and unified-main audit. Until then, #397 remains Draft and is not merged into the production path.
