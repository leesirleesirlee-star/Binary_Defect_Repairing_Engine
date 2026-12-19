# Option A protocol-compatibility prototype — results and decision note

**Status: M2 scratch prototype evidence for M1/M3 decision; NOT a merge candidate, NOT an approval, NOT production readiness, NOT R1 closure.**

## 1. Prototype location

- Branch: p0/jobs-authoritative-task-adapter (pushed to origin)
- Commit: 0e8af0e1755614b2b16e6b49ea9226942f2e866f
- Context: based on cumulative stack tree c2353889 (equivalent to #398 + #399) plus current main 536f6736 merge; the prototype is an experiment on top of the full stack, NOT independently mergeable on main and no PR is opened.
- Files changed: pipeline/jobs/__main__.py, pipeline/jobs/execution_approval.py, tests/jobs/test_execute_approval.py, new tests/jobs/test_runner_jobs_protocol_compat.py.

## 2. Implemented behavior (Option A experiment)

- Old Runner payload (only root/job/strategy_artifact): Jobs itself reads the authoritative persisted Task approval under canonical root/var/tasks/<job_id>.json via execution_approval.load_persisted_approval; caller approval is not required and is never trusted as a fact source.
- New Runner payload (approval/review_binding_digest present): existing validate_persisted_binding requires caller fields to equal persisted Task; mismatch/stale fails closed.
- var_root binding: if provided it must resolve exactly to canonical root/var; symlink var_root is rejected (approval_task_invalid); any other path is rejected (invalid_var_root). Omitted var_root (old Runner) uses canonical root/var.
- Job/strategy binding, canonical approval validation, Strategy CAS sha/size verification and verified strategy_bytes passing are unchanged.
- Unknown fields (provider/backend/etc.) still rejected as invalid_request; s1_service is not called on any rejected path.

## 3. Tests run and results

- tests/jobs: 53 passed, including 6 new protocol-compatibility tests:
  - old 3-field Runner payload succeeds using persisted approval (service receives verified strategy_bytes);
  - missing persisted task -> approval_task_missing; unapproved persisted task -> approval_required; no service call;
  - persisted task job mismatch -> approval_task_mismatch;
  - new Runner payload matching persists -> executes;
  - forged caller var_root pointing at a forged task store -> invalid_var_root, no service call;
  - unknown provider/backend fields -> invalid_request.
- Broader targeted run on current main + full stack + prototype: tests/jobs + tests/runner/test_run_task.py + tests/ws2d + tests/app/test_unified_workspaces.py + tests/app/test_p0_four_surface_audit.py -> 129 passed, 1 skipped, 6 failed.
- The 6 failures are in tests/app/test_p0_four_surface_audit.py only: those tests call execute-s1 with old 3-field payload for unsupported jobs and expect job_not_accepted, but approval validation now precedes s1_service and returns approval_task_invalid/approval_required. This is an error-precedence/test-expectation issue caused by moving approval checks to the Jobs boundary, not an authorization bypass; a stack test update or explicit ordering decision is required.

## 4. Open questions / needed M1/M3 decisions

1. Should old 3-field Runner payload compatibility be enabled by default (Option A) or gated behind an explicit migration flag/version?
2. Canonical Task Store: is root/var always authoritative for CLI, or should a server-configured trusted store be required? This prototype restricts caller var_root to canonical root/var; an arbitrary caller path is rejected.
3. Error precedence for unsupported jobs: preserve job_not_accepted (e.g., admission before approval / separate pre-check) or update tests to approval-required/invalid semantics?
4. The prototype remains on top of the full stack; if Option A is approved, M2 will need M1/M3 direction on which Jobs/runner PR(s) carry it and how the full-stack tests (including tests/app/test_p0_four_surface_audit) are updated without cross-module bypass.
5. Option B (reviewed exact-scope Integration Bundle) remains the fallback if error precedence/compatibility cannot be resolved safely.

## 5. Boundary

- No change to main, CI, allowlist, CODEOWNERS, approvals or reviews; no merge; no production Verified/Release claim; R1 remains OPEN; #384 0d07c8ac remains red and unapproved.
