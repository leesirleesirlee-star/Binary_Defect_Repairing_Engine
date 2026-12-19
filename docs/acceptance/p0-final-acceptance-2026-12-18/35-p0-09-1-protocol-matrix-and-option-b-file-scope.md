# P0-09-1 Runner-Jobs Protocol Matrix, Reproducer, Trusted Store and Option B File Scope

**Status: M2 decision-support evidence (2026-12-19); not an approval, merge, R1 closure, or production claim. M1/M3 decisions remain required.**

## 1. Protocol compatibility matrix

| Scenario | Runner | Jobs CLI | Expected result | Evidence / current observation |
|---|---|---|---|---|
| A | main old Runner (3 fields) | main old Jobs (3-field whitelist) | Existing behavior preserved | Current main tests; old payload accepted; no new fields |
| B | #384 new Runner (6 fields) | main old Jobs | Reject unknown fields | #384 0d07c8ac CI: modules success, test failure; main _execute_s1 rejects approval/review_binding_digest/var_root as invalid_request; tests/app/test_unified_workspaces, test_p0_four_surface_audit, tests/ws2d fail |
| C | main old Runner (3 fields) | new Jobs (Option A prototype) | Execute only if Jobs independently reads valid persisted Task approval | Prototype: old 3-field payload succeeds using persisted approval; missing/unapproved/mismatched task fails closed; service not called on rejection (tests/jobs 53 passed) |
| D | #384 new Runner (6 fields) | new Jobs with matching persisted Task | Execute | #398/#399 cumulative-stack CI test green; prototype new matching payload executes with verified strategy_bytes |
| E | new Runner | new Jobs, approval missing | Fail closed | tests/jobs: approval_required / approval_task_missing; no service call (existing + prototype) |
| F | new Runner | new Jobs, approval misbound | Fail closed | tests/jobs: approval_task_mismatch / approval_invalid; no service call |
| G | new Runner | new Jobs, Task replaced/mismatched | Fail closed | tests/jobs: approval_task_mismatch / approval_task_invalid; symlink/task replacement rejected; no service call |
| H | new Runner | new Jobs, Strategy CAS replaced | Fail closed | #398/#399 tests: strategy_cas_invalid; verified strategy_bytes path used; prototype preserves check |
| I | Runner var_root different from canonical | new Jobs | Fail closed | Prototype: var_root must be omitted or resolve exactly to root/var; symlink -> approval_task_invalid, other path -> invalid_var_root; forged store test rejects without service call |
| J | unknown backend/provider fields | any Jobs | Reject request | Prototype/tests: invalid_request before service |

Rejection checks required for every negative scenario: (1) CLI returns expected exit code/error; (2) s1_service.execute_s1_job is not called; (3) no partial Candidate/result/Evidence/Task writes.

## 2. Reproducers

- #384 red reproduction (current main): main 536f6736 _execute_s1 whitelist = {root, job, strategy_artifact}; #384 head 0d07c8ac payload adds approval, review_binding_digest, var_root; exact-head CI run 50446249152: modules success, test failure; failure classes tests/app/test_unified_workspaces, tests/app/test_p0_four_surface_audit, tests/ws2d setup.
- #386-standalone reproduction: main + #386 jobs-approval diff + #393 harness fix -> tests/jobs + tests/runner + tests/ws2d: 66 passed, 1 skipped, 8 ws2d errors.
- #384 + #386 + harness: main + #384 + #386 + harness fix -> 7 failed, 107 passed, 1 skipped, 7 errors; additional #390/#391/#385 layers required.
- Option A prototype branch p0/jobs-authoritative-task-adapter commit 0e8af0e1 (cumulative c2353889 + main 536f6736): tests/jobs 53 passed; broad subset 129 passed, 1 skipped, 6 failed (all tests/app/test_p0_four_surface_audit.py error-precedence expectations).

## 3. Trusted Task Store specification (Option A)

- Canonical store: root/var, tasks at root/var/tasks/<job_id>.json (root is the trusted control root passed to Jobs CLI). A future server-configured store may replace this only by explicit M1/M3 decision; it must be one canonical store, not caller-selected.
- Caller var_root is optional for old Runner compatibility; if present it must be a string, must not be a symlink, and must resolve exactly to canonical root/var; otherwise reject (approval_task_invalid for symlink, invalid_var_root for other paths).
- Old Runner (no approval/review_binding_digest/var_root): Jobs reads persisted task with load_persisted_approval; validates task id, repair_job == payload job, strategy_artifact == payload strategy; persisted approval/review_binding_digest are the sole authorization facts; canonical approval validation and Strategy CAS sha/size verification still run; verified immutable strategy_bytes passed to Engine.
- New Runner: caller approval/digest are consistency checks only and must equal persisted task; mismatch/stale fails closed.
- Task file safety: reject symlink/malformed/oversized task; verify inode/device/size/mtime between read and use as implemented in execution_approval.
- Unknown request fields (provider/backend/etc.) fail invalid_request; no fallback to caller-approved facts.
- Open decision: old-Runner compatibility default-enabled or migration/version flag; error precedence for unsupported jobs.

## 4. Option B fallback: precise Integration Bundle file scope

Minimal coupled bundle (current stack evidence):
- scripts/run_task.py (#384)
- scripts/ws2d_acceptance.py (#393/#398)
- pipeline/jobs/__main__.py (#386/#390)
- pipeline/jobs/execution_approval.py (#386/#390)
- pipeline/jobs/s1_service.py (#390/#399)
- pipeline/repair/s1_engine.py (#391)
- tests/jobs/test_execute_approval.py
- tests/jobs/test_s1_cli.py
- tests/jobs/test_s1_service.py
- tests/runner/test_run_task.py
- tests/repair/test_s1_engine.py
- tests/app/test_unified_workspaces.py
- docs/jobs/execute-approval.md

Governance: separate reviewed CI/governance PR; exact allowlist for these files only; module:integration + type:test (or M1-defined stack label); do not weaken modules/test/import-boundary checks; M1/M3 approve exact final head; no CODEOWNERS/reviewer/history bypass.

## 5. Negative Test Pack required

- Missing persisted task; malformed/oversized/symlink task; task job/strategy mismatch; unapproved/revoked approval; wrong review_binding_digest; stale approval epoch.
- Old Runner payload with arbitrary var_root (forged store) and symlink var_root.
- New Runner payload with wrong approval/digest/var_root; unknown provider/backend fields; missing strategy CAS; CAS sha/size replacement after boundary read; strategy bytes differ from manifest.
- Error precedence for unsupported jobs (job_not_accepted vs approval_task_invalid/approval_required) must be decided and tested.
- No service call and no partial writes on every rejection; tests/ws2d and tests/app/test_p0_four_surface_audit.py pass on the final chosen tree.

## 6. Recommendation

- Prefer Option A (Jobs authoritative Task Store backward-compatible adapter) as first experiment; prototype evidence supports old/new Runner paths and fail-closed var_root binding.
- Before merge: M1/M3 decide default-enable vs migration flag, canonical store ownership and unsupported-job error precedence; update full-stack tests; rerun tests/jobs, tests/runner, tests/ws2d, tests/app/test_unified_workspaces.py, tests/app/test_p0_four_surface_audit.py on exact head.
- Keep Option B as reviewed fallback with exact file list; M2 makes no CI/allowlist/CODEOWNERS change.
