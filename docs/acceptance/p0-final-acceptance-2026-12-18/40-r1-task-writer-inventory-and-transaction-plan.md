# R1 Task Writer Inventory and Unified Transaction Migration Plan (2026-12-19)

**Status: M2 inventory/plan under M1-approved R1 Option A+C; prototype evidence only, not R1 closure; R1 remains OPEN.**

## 1. Task JSON writer inventory (current main 536f6736 + prototype)

| Writer / entry | Module | Current write mechanism | Current locking | Parent-dir fsync | Gap / required action |
|---|---|---|---|---|---|
| app/tasks.py `_write` reached by create/update/approve/begin_start/set_execution | module:gui | temp file + _write_all + file fsync + os.replace | only idempotency_guard (global idempotency lock) for some callers; no per-job lock for update/approve/begin_start/set_execution | no | All task mutations must share Jobs per-job transaction; avoid losing Permit/Epoch/Revocation and audit events (R1-T16). |
| app/workspaces.py task read-modify-write paths (tasks.update under tasks.idempotency_guard at multiple sites; _write_json_atomic for artifacts) | module:gui | atomic JSON temp+fsync+replace for artifacts; tasks.update for task fields | idempotency_guard only; not per-job authorization lock | no | Task updates must use Jobs-owned public transaction; artifact writes remain separate, non-authorization. |
| scripts/run_task.py (contains direct write_text around line 142 and journal fsync around line 418) | module:infra | direct text/JSON writes; journal handling | runner-side; not Jobs per-job authorization lock | inspect | Must not mutate Task authorization/permit/epoch/revocation fields; route Task writes via Jobs public service; preserve pre-check-only rule. |
| pipeline/jobs/admission.py atomic artifact/job writes (os.replace around line 102) | module:jobs | temp + replace | not Task authorization store | inspect | Not the authorization Task store; must not become a second authorization system. |
| app/atomic_authorization.py prototype (job_lock, _write_task, update_task_fields, authorize/revoke/check) | module:gui prototype | temp + full write loop + file fsync + replace + parent-dir fsync (failure raises persist_uncertain) | per-job fcntl flock (blocking) + store symlink/O_NOFOLLOW and regular-file checks | yes | Prototype only; must move ownership to module:jobs public transaction API under R1 A+C; app/tasks.py and all other Task writers must call it. |

Additional observation: app/tasks.py already has `_lock_file` (fcntl/msvcrt) used by `idempotency_guard`, but it is not the per-job authorization transaction and does not cover all `_write` callers; do not confuse it with R1 per-job serialization.

## 2. R1-A/B/C/D migration plan (from M1-approved A+C)

- R1-A (this inventory): enumerate every Task JSON writer/read-modify-write; confirm no direct writes bypass the Jobs-owned transaction. Remaining: line-level confirmation for scripts/run_task.py and app/workspaces.py sites listed above before implementation PR.
- R1-B: module:jobs exposes the single public Task transaction service/CLI; GUI/Infra call public Jobs interfaces; Contract freezes ExecutionAuthorizationV1 schema only; no second Task/Authorization system; ordinary writers cannot overwrite Permit/Epoch/Revocation/audit.
- R1-C concurrency/crash tests required: ordinary update vs authorize; ordinary update vs revoke; two concurrent execute permits (one winner); execute vs revoke; revoke vs final claim; revoke vs release; process crash during write/fsync/replace/lock release; restart must not recover old permit; fsync failure must return persist_uncertain and not success.
- R1-D downstream enforcement: real Verifier Final Claim and Release paths must call authoritative quarantine gate; quarantine status is unconditional (verified_allowed=false, release_allowed=false even if stored forbid fields are false/malformed). Prototype enforce_quarantine_for_verdict is a helper only, not proof of production wiring.

## 3. Prototype hardenings completed this round (PR #397, head bae6ab89)

- Parent-directory fsync failure no longer swallowed: raises AuthorizationError(persist_uncertain); fault-injection test asserts no success and no second permit.
- Quarantine gate is unconditional for status quarantined, even when forbid_verified/forbid_release are false; test added.
- Task read verifies fstat regular file (rejects FIFO/device) with size cap; O_NONBLOCK open; test added.
- Per-job lock acquisition serialized with blocking flock; concurrent revoke/gate test added; R1-T16/T17 tests retained; 22 tests passed.
- Still open: all real Task writers integration (app/tasks.py, app/workspaces.py, scripts/run_task.py, pipeline/jobs), real Verifier/Release wiring for R1-T17, dirfd-based parent replacement hardening, Windows lock implementation (explicit fail-closed lock_unavailable remains), external immutable audit log, production readiness.

## 4. Boundary

- Prototype is on PR #397 Draft; not integrated; R1 OPEN; no production real-time-revocation claim; no production Verified/Release; no CI/allowlist/CODEOWNERS change; no self-approval/merge.
