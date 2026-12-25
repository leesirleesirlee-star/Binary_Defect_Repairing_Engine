# Option A Refresh Plan and Cross-Module Test Dependency (2026-12-19)

**Status: M2 implementation evidence and governance question; not an approval request for any current head; no self-merge/self-approval.**

## 1. Option A scratch validation result

- Branch: p0/jobs-authoritative-task-adapter; head 23faa765e23d024316c972a458180577b0dee787 (based on cumulative c2353889 + current main 536f6736).
- Files changed by Option A/test migration: pipeline/jobs/__main__.py, pipeline/jobs/execution_approval.py, tests/jobs/test_execute_approval.py, tests/jobs/test_runner_jobs_protocol_compat.py, tests/app/test_p0_four_surface_audit.py.
- Broad targeted suite on current main + cumulative stack + Option A + test migration: tests/jobs + tests/runner/test_run_task.py + tests/ws2d + tests/app/test_unified_workspaces.py + tests/app/test_p0_four_surface_audit.py -> 135 passed, 1 skipped, 0 failed.
- M1-2 error precedence implemented: request schema/unknown fields -> task/approval authorization -> admission/service. Old 3-field payload compatible by default only via Jobs-side canonical persisted Task approval; missing/unapproved/revoked/mismatch/symlink/arbitrary var_root fail closed; unknown fields rejected; Service not called on rejects.

## 2. Cross-module test dependency found during M1-2 migration

- To satisfy M1-2, tests/app/test_p0_four_surface_audit.py must change: supported CLI execute paths now need validly approved fixtures; unauthenticated unsupported/legacy/analysis_only old payloads now assert approval_task_invalid (not job_not_accepted/unsupported_intake_mode).
- scripts/check_modules.py --files reports that tests/app/test_p0_four_surface_audit.py belongs to module:gui; pipeline/jobs and tests/jobs belong to module:jobs. A single PR containing both touches modules gui, jobs and fails exactly-one-module label checks (declared module:jobs vs touched gui, jobs).
- Therefore Option A cannot land as a pure module:jobs PR while preserving current main tests; the GUI test contract migration is coupled to Jobs Option A (old behavior job_not_accepted -> new approval error).
- This is narrower than the earlier Jobs/Runner protocol coupling: only test file(s) under tests/app need coordination; no application GUI code change is required for Option A itself.

## 3. Requested M1/M3 direction (choose one)

1. Authorize a narrow, reviewed one-time cross-module bundle for Option A containing exactly: pipeline/jobs/__main__.py, pipeline/jobs/execution_approval.py, tests/jobs/test_execute_approval.py, tests/jobs/test_runner_jobs_protocol_compat.py, tests/app/test_p0_four_surface_audit.py; module:integration + type:test/type:fix; M1/M3 exact-head approval; no general allowlist expansion. Or
2. Assign the tests/app/test_p0_four_surface_audit.py migration to the GUI owner/#385 refresh, with an approved coordinated landing order (e.g., #385 refreshed to include the test contract change and landed with/coupled to Option A Jobs PR under M1-approved sequencing), or
3. Authorize another exact mechanism that preserves module boundaries and green exact-head CI.

## 4. Proposed PR refresh map under Option A (pending M1 direction)

- Jobs PR (#399 refresh/candidate): pipeline/jobs/__main__.py, pipeline/jobs/execution_approval.py, tests/jobs/test_execute_approval.py, tests/jobs/test_runner_jobs_protocol_compat.py; module:jobs.
- GUI test PR (#385 refresh or new gui test PR): tests/app/test_p0_four_surface_audit.py (and existing tests/app/test_unified_workspaces.py from #385); module:gui.
- Infrastructure runner PR (#384 refresh): scripts/run_task.py + tests/runner/test_run_task.py; module:infra; red until Jobs Option A lands, so M1 may authorize sequencing/coordination.
- #398/#399 remain candidates to refresh/rebased; old #384/#385/#386/#390/#391 heads remain unapproved; #384 0d07c8ac rejected; #392 closed.
- Full targeted suite must be rerun on exact head and on merged main after landing; no final acceptance is claimed here.

## 5. Boundary

- No main/CI/allowlist/CODEOWNERS change; no approval/merge; Option B not requested as blanket fallback; R1 remains OPEN; no production Verified/Release.
