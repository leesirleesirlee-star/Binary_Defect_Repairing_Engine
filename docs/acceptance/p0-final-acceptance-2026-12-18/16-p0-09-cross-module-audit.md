# P0-09 cross-module pre-merge audit framework

**Status: IN PROGRESS; framework established, pre-merge results to be filled with exact commands/evidence. Final audit must be re-run on merged main. Do NOT mark unexecuted checks PASS.**

## Audit dimensions and required evidence

| Dimension | Core checks | Evidence to retain |
|---|---|---|
| State machine | rejected, unsupported, uncertain, not_run, unverified are not conflated; denominators retain failures | state transition tests / outcome semantics tests |
| Contract | original binary + frozen contract define allowed scope; binding verified | contract binding/negative tests |
| Verifier | independently derives allowed edits; does not trust engine self-report; never reads AI plan for verdict | verifier adversarial/negative tests; import boundary |
| Evidence | Candidate, Manifest, Proof, Oracle, Capability, CaseSet fully bound | EvidenceBundle / release envelope tests |
| AI boundary | AI does not apply, does not write verdict, does not self-certify compliance | architecture boundary tests / imports |
| Jobs/GUI | GUI is a thin layer over Jobs Service; no second task system | API/GUI/CLI parity tests |
| Cloud | host does not execute candidate; Cloud execution evidence real; original/candidate runs recorded | cloud acceptance run artifacts |
| Governance | CODEOWNERS, current-head review, required checks, stale approval invalidated | 12-governance-baseline.json + audit |

## Required invariants

1. Replay does not call the model.
2. Model cannot directly write Candidate.
3. Candidate never executes on Host.
4. Manifest match does not equal verifier pass.
5. Engine self-report does not equal independent verifier proof.
6. accepted does not equal verified.
7. unsupported does not equal failed repair.
8. not_run does not equal passed.
9. GUI does not compute verdict.
10. Old approval is not reusable after Head changes.

## Planned command/evidence set (pre-merge and post-merge)

- ruff check .; full host suite python -m pytest -q -m "not guest"; module ownership check on each PR; import boundaries; docs links; evidence index; schema/contract tests; GUI/Jobs E2E; cloud acceptance run 50246974972; generated artifact integrity checks.
- Each conclusion must cite commit SHA, workflow run/job id, artifact path, or test name.

## Pre-merge audit results (main db8c259 baseline)

- Running on main db8c259: ruff, full host suite, docs links, evidence index (see final section added after completion).
- PR-specific checks: recorded in governance baseline and PR bodies; re-run after any push/rebase.
- Pending pre-merge items: consolidated B6/B7 four-surface results (13); provider request-ID/over-read provenance closure (14); #275 detailed PDF content QA (15); final merged-head rerun after approvals.

## Exit criteria

Each invariant has a test or audit citation; failure states are not hidden; all conclusions cite commit/run/artifact; post-merge main rerun completed before closing #287/#283/#353/#275.
