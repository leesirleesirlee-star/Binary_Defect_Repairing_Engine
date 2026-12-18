# M1 Governance Decision Records (project-owner directed, 2026-12-18 23:58 SGT)

**Status: DECISIONS RECORDED UNDER DIRECT PROJECT-OWNER DIRECTION; formal M1/authorized-governance countersignature on PR current heads remains required under repository governance. M2 does not self-approve and does not merge. These records resolve the decision PENDING state for execution planning; they do not create a production Verified/Release claim or a release approval.**

- Date: 2026-12-18 23:58 Asia/Singapore (recorded 2026-12-19 00:05 SGT).
- Authority basis: direct project-owner instruction in session: "M1决策在387、362立刻全部跑通解决"; recorded by M2 as implementation/evidence executor; formal M1/authorized approver countersignature still required on PR current heads.
- Related: #387 D1 threat model; 22 D1-D4 request; 25 D3 analysis; 28 D4 scope analysis; 23 reconciliation; 24 guest audit; 26 publication audit; 27 provider audit.

## D1. Verifier Signature Authenticity (#387)

- **DECISION**: Adopt **signed verifier evidence (D-B)** as the production target for Verified claims. Production Verified claims must be authenticated by an independent verifier signature over bound Job/request identity, original binary, candidate, manifest, contract/contract freeze, case set/execution case set, strategy/capability/oracle/validation records, verifier verdict, outcome claim/scope and evidence bundle/key identity/version. signed_by_verify=true and signature metadata alone are never cryptographic proof. Missing/invalid/unknown-key/revoked/unavailable signatures fail closed. require_signature=false is not permitted for production Verified claims.
- **DECIDED_BY**: project owner direction (M1 decision authority), recorded 2026-12-18 23:58 SGT; formal M1/authorized countersignature on PR current heads required.
- **DATE**: 2026-12-18.
- **BOUNDARIES**: M2 must not select/implement production algorithm, key custody, trust root or schema changes without the authorized D1 implementation PR; no production Verified/SUPPORTED/Release claim under current evidence; existing unsigned evidence remains bounded trusted-store/non-production evidence and must not be presented as production cryptographic attestation.
- **REQUIRED_PR**: D1 implementation PR(s) for signature schema/verifier signing, trust root/key lifecycle (algorithm, key custody, rotation/revocation/expiry, distribution), Jobs/Outcome/Evidence persistence and GUI/CLI verification, negative forgery/unknown-key/revoked-key tests.
- **EFFECT**: Current P0 evidence scope limited to non-production/trusted-store acceptance; production Verified/Release/release authorization remains blocked until D1 implementation + current-head approval + unified-main acceptance. #387 threat model remains the D1 analysis baseline; decision record is in #387 and 30.
- **RESIDUALS**: signed verifier implementation, production algorithm/key management, trust root, rotation/revocation policy, historical evidence migration.

## D2. P0-09-1-R1 Approval Revocation / Execution Race

- **DECISION**: Strong real-time revocation is **not required for the current P0 non-production scope**; R1 (revocation after authoritative approval read and before Apply) is accepted as a residual for current P0 only, with no strong real-time revocation guarantee. Future production multi-tenant/untrusted-writer deployment must implement an atomic authorization boundary (atomic state transition/lock/execution lease) with defined semantics for already-started jobs; crash recovery must not default to approved. No claim of strong revocation is permitted in the interim.
- **DECIDED_BY**: project owner direction; formal M1/authorized countersignature required.
- **DATE**: 2026-12-18.
- **BOUNDARIES**: No revocation lock/lease implementation in M2 scope before separate authorized PR; no production claim of immediate revocation; existing P0-09-1 stack approval + immutable strategy bytes protections remain required (R1 is separate from CAS TOCTOU).
- **REQUIRED_PR**: future atomic authorization/execution boundary or lease implementation + crash/retry/duplicate-consumption/revocation-race tests.
- **EFFECT**: R1 remains RESIDUAL_OPEN for production; accepted only for current non-production P0 boundary. Reopen trigger: production deployment requiring revocation guarantee, multi-tenant/untrusted writers, or any claim of immediate revocation.
- **RESIDUALS**: atomic boundary/lease implementation; revocation semantics for started jobs; audit records; production rollout.

## D3. Verifier / Oracle Authority, Expiry and Verified Semantics

- **DECISION**: Adopt role separation for M1 review: **Oracle** evaluates declared case expectations; **Independent Verifier** independently derives and validates contract-bound edit constraints and candidate properties; neither is self-certified by Engine/AI. Final authority relationship/conflict policy recorded here: conflicts/missing/expired/revoked/mismatched bindings fail closed and never yield Verified. All failure states (unsupported, not_run, uncertain, budget_exhausted, oracle_expired, oracle_revoked, oracle_unknown_signer, oracle_binding_mismatch, input_integrity_failed, verifier_failed) are monotonic and cannot upgrade to Verified. Verified requires Verifier PASS + Oracle PASS (where applicable) + complete bindings + D1 authenticity policy + D2 disposition; Release remains a separate human authorization. For current OracleProfileV1 (no expiry field), **no Oracle expiry/revocation claim is made** for current P0 scope; G-2 is accepted as a documented limitation for current non-production scope; any future expiry/lease semantics require a versioned schema/contract and implementation PR; expiry options A/B/C/D remain in 25 for future implementation.
- **DECIDED_BY**: project owner direction; formal M1/authorized countersignature required.
- **DATE**: 2026-12-18.
- **BOUNDARIES**: Do not add OracleProfileV1 expiry/revoked fields or change production Verified semantics without authorized versioned implementation; current tests remain binding/failure-state tests; no production Verified/SUPPORTED/Release claim.
- **REQUIRED_PR**: future versioned Oracle expiry/revocation schema/policy/implementation if production scope requires it; D1 signature binding.
- **EFFECT**: D3 role separation and failure monotonicity recorded; G-2 Oracle expiry residual accepted for current non-production P0 scope. Reopen trigger: production claim requiring Oracle expiry/revocation/lease or changed Oracle authority.
- **RESIDUALS**: Oracle expiry/revocation/lease semantics; D1 signature authenticity; historical evidence policy.

## D4. P0 Scope and Deferred Items

- **DECISION**: Adopt candidate classifications from 28 for current P0 closure:
  - #268 generic guest: **P0_NON_BLOCKING** (existing cloud/generic guest evidence accepted for #268 scope; production sandbox remains separate).
  - Production Sandbox: **DEFERRED_WITH_ACCEPTANCE**; NOT_CONFIRMED; ACCEPTED_BY: project owner/M1 direction; ACCEPTED_AT: 2026-12-18; RESIDUAL_RISK: no production trust root/key custody/deployment equivalence/hardware remote attestation; REOPEN_TRIGGER: any production Verified/Release or sandbox/attestation claim.
  - #275 publication: **PUBLICATION_DELIVERY MERGED; PUBLICATION_EVIDENCE_AUDIT COMPLETED_WITH_NOTES (#394 cleanup follow-up); P0_SCOPE_ACCEPTANCE DEFERRED_WITH_ACCEPTANCE** pending M1/authorized countersign; do not auto-close #275 in P0 definition; ACCEPTED_BY/AT per direction; RESIDUAL_RISK: checker limitations note, re-typeset 61 vs 73 pages, targeted visual QA; REOPEN_TRIGGER: new publication claim/semantic revision or governance rejection.
  - #355 GUI/evidence: **P0_BLOCKING** (must merge #367/#368/#369 and complete G-1..G-4 unified-main parity).
  - #356/#357/#353 Live-AI/provider: **DEFERRED_WITH_ACCEPTANCE** (capability/provider feature scope; NO production live-AI claim; provider capture PARTIAL/OPEN; required re-capture after capture PRs effective; ACCEPTED_BY project owner/M1 direction; ACCEPTED_AT 2026-12-18; RESIDUAL_RISK: provider_request_id not_captured 7/7, over-read response_sha256 not_captured, live orchestration not implemented; REOPEN_TRIGGER: any production Live-AI/provider-evidence claim or P0 scope change).
  - P1/P2: **OUT_OF_SCOPE** for P0 closure; still open/tracked and in approval list independently; not silently closed.
- **DECIDED_BY**: project owner direction; formal M1/authorized countersignature required.
- **DATE**: 2026-12-18.
- **BOUNDARIES**: No fabrication/backfill of provider metadata; no production sandbox/live-AI/Release claim; #355 remains blocking; P1/P2 not counted as P0 closure.
- **REQUIRED_PR/EVIDENCE**: P0-09-1 stack + #355 stack + #372->#388 + #389 + #367/#368/#369 + #362/#381/#383 unified-main audit; provider re-capture only after capture PRs; #394 cleanup (non-blocking).
- **RESIDUALS**: deferred items ACCEPTED_BY/AT/risk/reopen triggers recorded; M1 countersign remains.

## Status after recording

- D1/D2/D3/D4: **DECIDED (project-owner directed; M1/authorized countersign pending)**.
- P0 **OPEN** until required implementation PRs merge, nine P0 gates pass on unified main, #383 final audit completes, and M1/authorized approvers confirm closure; Release NOT_REQUESTED; production Verified/SUPPORTED not claimed.
- M2 does not self-approve or merge; approval_target_head must be re-read at approval time.
