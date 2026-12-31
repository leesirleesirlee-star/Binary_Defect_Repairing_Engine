# M1/M3 Formal Response to P0-09-1 Decision Request (2026-12-19) — Recorded Decisions

Source: M1 comment 7861555336 on PR #399 (2026-12-19 05:25:45Z), responding to #395 docs 33/34 and exact-head evidence.
Scope: governance decisions only; not approval of any current PR head, production Verified/Release, capability admission, or Release authorization.

## M1-1 — CONFIRMED
- Cross-module Runner-Jobs request-protocol / authorization-data-source dependency; not a strategy_bytes implementation failure.
- #384 0d07c8ac is red and rejected for approval/merge; no red head will be approved/merged.

## M1-2 — Option A APPROVED as primary landing path
- M2 authorized to validate/implement Option A (Jobs-owned authoritative Task Store backward-compatible adapter) in an isolated scratch branch first; no main/CI/allowlist/CODEOWNERS changes.
- Option B is NOT authorized as blanket fallback; requires separate exact-scope M1 governance approval.
- Binding requirements:
  - Jobs is authorization authority; reads approval/review binding from unique canonical persisted Task Store (var/tasks/<job_id>.json or fixed server-configured trusted store), never caller approval facts; Runner approval/digest fields are consistency checks only.
  - Old 3-field payload (root, job, strategy_artifact) may remain compatible by default only when Jobs independently resolves canonical trusted Task Store and validates persisted approval; compatibility must not be gated by a switch that can disable authorization. New payload must match persisted approval/review_binding_digest; unknown fields rejected; missing/unapproved/expired/revoked task, mismatch, ambiguous store, corrupted CAS or path escape fail closed; approval_task_missing (or equivalent) when no unique trusted store.
  - Jobs owns canonical store root; var_root omitted -> server-configured canonical root/var, or must resolve exactly to canonical root (symlink rejected); caller arbitrary dir never trusted approval state.
  - Jobs re-runs canonical approval validation, binding/request-fingerprint/strategy-descriptor checks, Strategy CAS SHA-256/size verification, passes verified immutable strategy_bytes to Engine; no Service call on reject; no caller approved:true trust.
  - Error precedence: deterministic fail-closed order request schema/unknown fields -> task/approval authorization -> admission/service. Unauthenticated/old payload with no valid persisted approval returns approval error, not job_not_accepted; do not weaken approval to preserve old test expectation. Unsupported-job job_not_accepted tests must use a validly approved job fixture and still assert Service never called.
  - #384/#385/#386/#390/#391 current heads remain unapproved; #398/#399 remain candidate split work pending Option A refresh and current-head CI+review.

## M1-3 — PR dispositions
- #384 0d07c8ac rejected while red; #392 stays CLOSED/superseded; #393 closed and merged only into #392 branch, never main; #398/#399 candidates to refresh/rebased under Option A; #385/#386/#390/#391 old heads not approved; refreshed heads require fresh exact-head CI and approval.

## M1-4/5/6 — R1 Option A+C APPROVED
- module:jobs owns single authorization state machine over existing var/tasks/<job_id>.json (approval, permit, epoch, attempt, revocation, consumption); no second Task System/authorization DB; all Task writers share one per-job transaction; module:contract freezes schema only.
- module:infra Runner calls public Jobs CLI; module:gui calls public Jobs services; no direct imports of internal Jobs/Repair/Verify/AI modules; local checks are pre-checks only.
- Mandatory: single-use permit, enforced validity/epoch, same per-job serialization for revoke/execute, final authoritative recheck before Apply/Engine, crash recovery fail-closed, duplicate-execution prevention, immutable authorization/revocation audit history, quarantine of revoked tasks, ordinary Task writes unable to overwrite Permit/Epoch/Revocation. R1-T16 and R1-T17 are mandatory.
- R1 remains OPEN; no production real-time-revocation claim or production Verified/Release until implemented and approved. #397 remains Draft prototype, not R1 completion. Owners: M1 policy/risk; M2 Jobs state machine/interfaces; M3 verifier quarantine requirements; M4 no Apply/Revoke/Release authority.

## M1-7/8 — #355 acceptance plan APPROVED
- #355 closes only after #367 then #368/#369 refreshed, merged and pass unified-main four-surface parity/negative audit (Candidate CAS re-check, OutcomeV2/EvidenceBundle bindings, CLI read-only parity, timeout/corruption/tamper negatives, final #382 merged-head audit). #382 PRE-MERGE is not final acceptance; #389 replay transport-isolation proof necessary but not alone sufficient without merged-head evidence.

## M1-9 — P0-09 owners and closure
- P0-09-1: M2 owns Jobs/Infra/GUI integration under M1 policy; closure after approved Option A (or separately approved equivalent) merged, exact-head green, merged-main tests show old/new Runner paths fail closed and no Service call on rejects.
- P0-09-2: M3 owns verifier signing/key lifecycle/canonical payload/verification; M2 owns Jobs/GUI/CLI/EvidenceBundle integration; M1 owns trust policy/signer/trust-root approval; closure after D1 implementation, pinned trust root, key rotation/revocation/expiry, negative tests and merged-main audit. OPEN.
- P0-09-3: M2 owns Jobs/GUI/CLI evidence integrity and #367/#368/#369; M3 owns independent verifier-side evidence requirements; closure after merged-main four-surface audit and #382 final. OPEN.
- P0-09-4: M2 owns replay path hardening; M3 independently checks no-provider invariant; closure after runtime merged-head proof (not only tests/static checks). OPEN.
- Merge/audit-file merge/CI/hash match do not equal finding closure.

## M1-10 — Production verifier signing/trust-root responsibilities
- M1 trust policy, signer authorization, trust-root approval; M3 verifier signing/key custody/canonical payload/verification; M2 Jobs/GUI/CLI/EvidenceBundle/ReleaseEnvelope bindings; Release Owner release signature and human authorization.
- Verifier/approval/release keys purpose-separated; no TOFU; no production trust root/signing implementation approved; #387 is policy baseline only.

## M1-11/12 — Plan 44 and Gate A-E
- Plan 44 ACCEPTED as review/execution supplement, subject to correcting actual blocker record and suspending old strict #384-first order; not acceptance evidence; research/PoC/validators do not auto-promote.
- Gate A-E definitions accepted: M2 implementation/evidence; M3 independent verification/evidence; M4/M5 module review as required; M1 final acceptance authority. Gate closes only on exact-head merged-main evidence and formal current-head approvals; documentation merge/CI green/hash match not closure. All gates remain OPEN; Release NOT_REQUESTED.

## M2 acknowledgement and status
- M1/M3 decisions recorded; no production Verified/Release, production SUPPORTED, general-repair or commercial claim approved.
- Option A prototype continues on scratch branch p0/jobs-authoritative-task-adapter (head 23faa765): after migrating four-surface tests to M1-2 error precedence, broad targeted suite tests/jobs + tests/runner + tests/ws2d + tests/app/test_unified_workspaces.py + tests/app/test_p0_four_surface_audit.py -> 135 passed, 1 skipped, 0 failed.
- M2 will prepare refresh/rebased PR plan for #398/#399 under Option A, preserve exact-head CI/approval requirements, continue #397 R1-T16/T17 prototype, #367/#368/#369 local refresh, #400 replay PR review, and P0-09 findings maintenance.
- M2 does not self-approve/self-merge; no CI/allowlist/CODEOWNERS changes; no production path.
