# P0-09-1 Integration Blocker, R1 Boundary and Final Acceptance — M1/M3 Decision Request

**Status: M2 formal decision request to M1/M3 (2026-12-19). This is not an approval, merge, R1 closure, production Verified/Release approval, or capability admission. It records the current exact-head facts and requests decisions; M2 does not self-approve or self-merge.**

## 1. Current authoritative baseline

- Main: 536f67364162817ea2da47d3dcf5670951a5337c.
- D1-D4: countersigned by M1 for the current non-production P0 scope (#387 comments 7843857469, 7848007416).
- #275: CLOSED completed by M1 on 2026-12-18; PUBLICATION_DELIVERY MERGED; PUBLICATION_EVIDENCE_AUDIT COMPLETED_WITH_NOTES; M1 ACCEPTANCE RECORDED; #275 CLOSED.
- #383: merged via dff3cf90 (main now 536f6736); audit findings remain OPEN; merge is not final acceptance.
- #381 merged; #388 merged; #393 merged into #392 branch only; #392 closed/superseded by #398 + #399 and not merged.
- #355: P0-blocking; #367/#368/#369/#382 remain old-base/pre-merge work.
- P0 OPEN; R1 OPEN (accepted production residual for current non-production P0 only); Production Sandbox NOT_CONFIRMED; production Verifier signature/trust root not implemented; Production Verified/Release blocked; Release NOT_REQUESTED.
- P0-09-1 heads: #384 0d07c8ac (modules success, test failure), #385 56837949, #386 522119db, #390 f57477c2, #391 084fcac6, #398 cca76085 (cumulative-stack CI green), #399 c2353889 (cumulative-stack CI green). #398/#399 are NOT proven independently mergeable on main.
- Docs/R1: #395 head 44d80fa2 (CI green; this document added on the same branch); #396 head e86b89e3 (docs/Plan 44; CI to be rechecked); #397 head 915f890a (Draft prototype with hardening; not integrated; CI to be rechecked).

## 2. Why #384 cannot become green alone (protocol dependency)

Main pipeline/jobs/__main__.py _execute_s1 accepts only {root, job, strategy_artifact} and rejects any extra field with invalid_request. #384's Runner additionally forwards approval, review_binding_digest and var_root. #386/#390 add the Jobs acceptance/validation logic and consume those fields. Therefore:

- #384 refreshed alone onto main 536f6736 (head 0d07c8ac): modules success, test failure; failures include tests/app/test_unified_workspaces, tests/app/test_p0_four_surface_audit and tests/ws2d setup (runner did not persist s1-execution-result.json).
- #386 jobs-approval diff alone on main (+ harness fix): 66 passed, 1 skipped, 8 ws2d errors.
- #384 + #386 + harness fix on main: 7 failed, 107 passed, 1 skipped, 7 errors; additional stack layers are required.
- #398/#399 CI green only in the cumulative stack context. Bottom-up single-layer green landing (the earlier authorized order #384 -> #385 -> #386 -> #390 -> #391 -> #398 -> #399) is therefore not proven and must be treated as suspended pending M1 direction. This supersedes the optimistic wording in Plan 44 sections 14.12/14.13.

This is a cross-module Runner-Jobs request protocol and authorization-data-source dependency, not a label-only issue. It cannot be resolved by choosing another PR order alone.

## 3. Decisions requested from M1 (priority order)

### M1-1: Confirm the technical nature of the #384 red head

Confirm that the current blocker is a cross-module request protocol/authorization-data dependency requiring either a safe compatibility transition or an authorized atomic integration approach; do not approve/merge #384 0d07c8ac while red.

### M1-2: Choose the landing path

**Option A (preferred first experiment): Jobs authoritative Task Store backward-compatible adapter.**

Requirements:
1. Jobs owns reading the unique authoritative Task Store.
2. Jobs reads persisted approval and review binding from var/tasks/<job_id>.json (or the fixed trusted store configured by the server), not from caller-supplied approval facts.
3. Runner-supplied approval/digest fields, when present, are consistency checks only; they are never the source of authorization truth.
4. Old Runner omitting optional redundant fields may proceed only if Jobs can independently determine the unique trusted Task Store and read the persisted record.
5. Jobs must re-run canonical approval validation, re-check approval binding/request fingerprint/strategy descriptor, re-read and verify Strategy CAS SHA-256 and size, and pass verified immutable strategy_bytes to Engine.
6. Any missing field, mismatch, stale/expired/revoked approval, corrupted CAS, path escape, unknown backend/provider field or ambiguous Task Store must fail closed.
7. Clarify and bind var_root: var_root may only locate the already configured authoritative Task Store; a caller-supplied arbitrary directory must never become trusted approval state. Document the canonical store location, whether CLI may accept var_root, how it is bound/validated, how old Runner without var_root is resolved, and return approval_task_missing (or equivalent) when no unique trusted store exists.
8. Do not weaken the whitelist by ignoring authority; do not accept caller-provided approved:true as approval.

Request: authorize M2 to validate Option A in an isolated scratch branch without modifying main/CI or requesting merge. If Option A cannot safely satisfy real GUI/CLI task-store paths, reject it and authorize Option B.

**Option B (fallback): one-time reviewed cross-module Integration Bundle.**

Requirements:
1. Separate reviewed CI/governance PR first.
2. Exact file list for this integration only; no whole-directory exemptions (no whole pipeline/jobs or scripts).
3. Preserve exactly-one-module checks except for the reviewed bundle path exception; do not weaken modules, test, or import-boundary checks.
4. Use explicit integration/type labels; include full Jobs/Runner/GUI/WS2d tests.
5. No CODEOWNERS, reviewer, or history rewriting to bypass approval.
6. M1/M3 approve the exact final head.

If neither A nor B is accepted, M1 must specify a verifiable alternative: which PR enters main first, why the intermediate state is safe and passes full CI, and how old Runner cannot bypass the new authorization boundary and new Runner is not rejected.

### M1-3: Disposition of P0-09-1 PRs

- #384 0d07c8ac is red and must not be approved/merged.
- #392 stays CLOSED/superseded unless M1 reopens it.
- #398/#399 remain candidate split work; cumulative-stack CI is not main-independent acceptance.
- #385/#386/#390/#391 are not submitted for approval on old heads.
- Any new head/base refresh requires fresh exact-head CI and approval; M2 does not self-approve/merge.

## 4. R1 shared authorization boundary (M1-4, M1-5, M1-6)

Requested decision: confirm Option A + C.

- A: module:jobs owns the single authorization state machine over existing var/tasks/<job_id>.json; no second Task System or authorization database; Jobs manages approval, permit, epoch, attempt, revocation and consumption; all Task writers share one per-job transaction; module:contract freezes schema only.
- C: module:infra runner calls the public Jobs CLI; module:gui calls public Jobs services; no direct imports of internal Jobs/Repair/Verify/AI modules; local load_task/check_approval are pre-checks only, not a second authorization boundary.

Required R1 safety criteria: single-use permit consumption; enforced permit validity; epoch binding; same per-job serialization for revoke and execute; final authoritative re-check before Apply/Engine; crash recovery fail-closed; concurrent duplicate execution prevention; immutable authorization/revocation event history; quarantine of revoked tasks; ordinary Task writers must not overwrite authorization state; revocation vs Verifier final claim/Release safety. Explicitly require R1-T16 (ordinary Task update must not lose Permit/Epoch/Revocation) and R1-T17 (revoked/quarantined job must never produce Verified or Release).

Requested ownership: M1 threat model/policy/risk acceptance/trust boundary; M2 Jobs state machine/transactions/interfaces/CLI/GUI/Infra integration; M3 independent Verify final claim/quarantine requirements; M4 no Apply/Revoke/Release decision authority. #397 is only a standalone prototype and not R1 completion.

## 5. #355 GUI/CLI/Evidence acceptance plan (M1-7, M1-8)

- Refresh order proposed: #367 -> #368/#369, each with updated base, per-module file checks, import boundaries, module/host CI, final-head approval.
- Closing #355 requires: #367-#369 merged; Candidate CAS re-check before displaying Verified; OutcomeV2/EvidenceBundle bindings consistent; CLI read-only; GUI/CLI/API same persisted Outcome; CLI timeout/corruption/error fail closed; Candidate substitution/evidence misbinding/manifest tamper negative tests pass; final unified-main four-surface audit; M1/M3 review.
- #382 PRE-MERGE audit cannot be reported as final pass.

## 6. #383 P0-09 findings matrix (M1-9)

| Finding | Work | Closure criteria |
|---|---|---|
| P0-09-1 | #384-#399 Runner/Jobs authorization & Strategy CAS integration | Safe protocol transition or reviewed integration; exact-head CI and approval |
| P0-09-2 | Verifier signature | Independent signature, pinned trust root, signer identity, key governance |
| P0-09-3 | #355, #367-#369 | Unified-main GUI/CLI/Evidence final audit |
| P0-09-4 | Replay | Runtime proof Replay does not call model Provider |

For each: owner, deliverables, independent tests, linked PRs/issues, reviewer, evidence needed and residual risks. PR merge/audit-file merge/CI green/hash match do not equal Finding closure.

## 7. Production Verifier signing and trust root (M1-10)

D1 policy is already decided; no re-decision requested. Implementation ownership requested: M1 trust policy/signers/trust-root governance; M3 verifier signing and key management/canonical payload/verification; M2 Jobs/GUI/CLI/EvidenceBundle/ReleaseEnvelope interface binding; Release Owner release signature and human authorization. No TOFU; verifier key separate from engine/AI/Jobs/release/approval keys; historical unsigned evidence is not retroactively production Verified; missing/invalid signature fails closed.

## 8. Plan 44 review and update (M1-11, M1-12)

Request M1/M3 review of Plan 44 (P0-0..P0-10, P1-1..P1-8, P2-1..P2-5, #243/#348/#352 specials, Gate A-E, promotion criteria, owners/dependencies/stop conditions). Confirm research/PoC/validators/static checks do not auto-promote to SUPPORTED; P2 research does not claim production self-evolution; training requires real weight changes and Base-vs-Trained controls. Request approval to add the new blocker record to Plan 44: #384 0d07c8ac modules success/test failure; main CLI whitelist vs new Runner fields; #386 alone still not proven; #398/#399 cumulative-stack green only; #392 closed; original bottom-up order suspended; Jobs/Runner protocol compatibility and trusted Task Store task; R1 A+C not yet confirmed; #355 P0-blocking.

## 9. P0 Gate A-E acceptance (M1/M3)

- Gate A Stack Integrated: verified PR order, final-head CI and approvals.
- Gate B Legacy Compatible: historical S1.1 APIs and behavior differential tests.
- Gate C Unified General Upload: unregistered ELF via unified Jobs entry.
- Gate D Production Proof & Assurance: real Guest, valid Oracle, independent proofs, environment assurance.
- Gate E General-repair v1: support matrix, Evidence, OutcomeV2, Verified scope and release responsibility consistent.
Any gate lacking independent evidence remains OPEN/BLOCKED; documentation/PR merge does not close it. Guest Attestation is environment assurance, not a fifth correctness proof.

## 10. Work M2 can continue without waiting for M1 (research/prototype only; no main/CI/allowlist/CODEOWNERS changes; no self-approval/merge; no production path)

1. Runner-Jobs protocol compatibility matrix and scratch reproductions.
2. Trusted Task Store / var_root boundary validation.
3. #367-#369 local refresh rehearsal and negative tests.
4. #397 R1 prototype hardening (safe write/fsync, symlink/dirfd/inode checks, cross-platform lock, permit lifecycle, unified Task transaction, R1-T16/T17) — keep Draft.
5. Replay no-provider runtime proof.
6. P0-8 E2E/attack test matrix.
7. #383 Findings Matrix.
8. Plan 44 section 14.14/14.16 status corrections.
9. P1/P2 research-only PoCs and experiment design.

## 11. Questions requiring explicit M1/M3 answers

1. Approve prioritizing Option A (Jobs authoritative Task Store backward compatibility)?
2. If not, approve Option B (reviewed exact-scope Integration Bundle)?
3. Confirm #384 0d07c8ac is rejected for approval/merge while red?
4. Confirm var_root must bind to a trusted Task Store and cannot be arbitrary caller path?
5. Confirm #392 stays CLOSED/superseded?
6. How should #398/#399 adjust base/head/file scope under the chosen protocol path?
7. Formally approve R1 Option A+C? If not, specify alternative Jobs/Infra/GUI/Contract/Verify boundaries.
8. Confirm #355 closes only after #367-#369 integration and unified-main final audit?
9. Assign owners and closure criteria for #383 P0-09-1/2/3/4?
10. Assign M1/M3 implementation responsibilities for production Verifier signature/trust root?
11. Confirm Plan 44 as V2.0.1 execution supplement for M1/M3 review?
12. Confirm final acceptance owners, thresholds and evidence format for P0 Gate A-E?

Answers requested as APPROVE / REJECT / NEEDS_REVISION with scope, owner, implementable PR/issue, retained safety constraints, exact tests/acceptance thresholds, and final approval authority.

## 12. Non-negotiable red lines

1. M2 does not self-approve or self-merge.
2. No CI/allowlist/CODEOWNERS changes to bypass checks.
3. No second Task System or Authorization System.
4. AI proposes strategies only; no control of Apply/Verifier/Verdict/Release.
5. Independent Verifier derives allowed edits from Frozen Contract and Original Binary.
6. accepted != verified.
7. integrity_valid != verified.
8. Evidence hash match != verifier identity authenticity.
9. Guest Attestation is not a fifth correctness proof.
10. Unsupported/Not Run/Uncertain/Budget Exhausted/missing proof cannot upgrade to PASS.
11. No production real-time revocation claim while R1 is incomplete.
12. Production Sandbox must not be marked CONFIRMED without real acceptance.
13. No Production Verified claim without production trust root.
14. Release remains NOT_REQUESTED without formal authorization.
15. Research/PoC does not auto-promote to SUPPORTED.
