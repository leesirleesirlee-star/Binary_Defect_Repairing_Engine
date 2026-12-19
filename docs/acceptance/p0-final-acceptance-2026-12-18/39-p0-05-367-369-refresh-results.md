# P0-05 #355/#367-#369 Local Refresh Rehearsal and PR Head Updates (2026-12-19)

**Status: M2 refresh/retest evidence under M1-7 direction; not an approval request, not final #355 acceptance. Exact-head CI and M1/M3 approval remain required.**

## Refreshed heads pushed (PR branches updated; old heads replaced)

| PR | Branch | New head | Base | Diff files | Local test evidence |
|---|---|---|---|---|---|
| #367 | p0/355-outcome-integrity | c8ca56e7c4f577f710c37a9ea6461e437f642391 | main 536f6736 | docs/jobs/outcome-integrity.md; pipeline/jobs/__main__.py; pipeline/jobs/outcome_integrity.py; tests/jobs/test_outcome_integrity.py | tests/jobs/test_outcome_integrity.py 16 passed |
| #368 | p0/355-outcome-integrity-gui | 9375262b4190ebfbd70b6c125e0df5813b970943 | refreshed #367 c8ca56e7 | app/static/ui/workspaces/workspaces.mjs; app/workspaces.py; docs/gui/p0-four-surface-audit.md; tests/app/p0_four_surface_support.py; tests/app/test_p0_four_surface_audit.py; tests/app/test_unified_workspaces.py; tests/app/test_verified_outcome_cas_revalidation.py | tests/app/test_verified_outcome_cas_revalidation.py + tests/app/test_p0_four_surface_audit.py 33 passed |
| #369 | p0/355-outcome-evidence-cli | 42d6273fc46e779119c851bb9b47636f33ebd7bb | refreshed #367 c8ca56e7 | docs/jobs/outcome-evidence-cli.md; pipeline/jobs/__main__.py; pipeline/jobs/outcome_evidence_cli.py; tests/jobs/test_outcome_evidence_cli.py | tests/jobs/test_outcome_evidence_cli.py 11 passed |

Observed CI immediately after push: #367 modules success/test in progress; #368 modules success/test in progress; #369 modules in progress/test in progress. 0 approvals.

## Notes and coordination

- All three refreshed heads are based on current main 536f6736 / refreshed #367; #368 and #369 are stacked on #367 as before.
- #368 modifies tests/app/test_p0_four_surface_audit.py. Option A (Jobs authoritative Task Store) also requires a test-contract migration in that same file (M1-2 error precedence). The refreshed #368 test file and Option A test migration must be coordinated to avoid conflicting edits; the combined contract must be tested when Option A refresh is integrated.
- No approvals requested on these new heads; M1/M3 current-head review and CI completion remain required. #382 PRE-MERGE is not final acceptance; #355 remains P0-blocking until #367-#369 merged and unified-main four-surface audit passes.
- Optional further negative tests listed in the plan (Candidate replacement, EvidenceBundle misbinding, CLI timeout/corruption, GUI consistency, read-only) are partially covered by existing #368 tests and must be re-verified on the final unified main.

## Boundary

- No main/CI/allowlist/CODEOWNERS change; no approval/merge; #384 0d07c8ac rejected; R1 OPEN; P0 OPEN; #355 P0-blocking; production Verified/Release blocked; Release NOT_REQUESTED.
