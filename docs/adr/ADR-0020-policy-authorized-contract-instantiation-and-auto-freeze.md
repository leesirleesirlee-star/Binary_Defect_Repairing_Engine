# ADR 0020 - Policy-authorized contract instantiation and automatic freeze

- **Status:** proposed, 2026-12-21 (M2 draft; not effective until formal Code Owner approval)
- **Date:** 2026-12-21
- **Deciders:** approval pool M1 (@leesirleesirlee-star), M3 (@chenfanaichifan), M4 (@hxw64), M5 (@lyz200807); any ONE APPROVED review satisfies the formal gate for module:contract PRs. M2 (@huajinyao) is implementer/ordinary reviewer, not a code owner.
- **Related:** [ADR-0012](ADR-0012-repair-job-v1.md) (RepairJobV1), [ADR-0013](ADR-0013-repair-contract-v1-and-s1-job-context.md) (RepairContractV1 / S1InputContextV1), [ADR-0014](ADR-0014-repair-contract-caseset-oracle-lifecycle.md) (RepairContract/CaseSet/Oracle lifecycle), [ADR-0015](ADR-0015-repair-job-outcome-v2-and-evidence-naming.md) (Outcome/Evidence naming), P0-5, P0-10.
- **Companions:** schemas/RepairPolicyPackV1.schema.json, schemas/PolicyApprovalRecordV1.schema.json, schemas/RepairIntentV1.schema.json, schemas/ContractInstantiationRecordV1.schema.json, schemas/RepairContractFreezeV2.schema.json, schemas/CaseSetV3.schema.json, reference semantics and compiler under schemas/, jobs integration under pipeline/jobs/, interface document [policy-contract-instantiation-v1.md](../interfaces/policy-contract-instantiation-v1.md).

## Context

ADR-0014 requires per-contract human-approved expectations and a human-frozen review for
every RepairJob. That protects authority but does not scale: a domain expert must approve
each instance even when the same policy applies. The design document "BDRE 合同生命周期自动化
升级方案" (2026-12-21) separates one-time Policy Pack approval from deterministic contract
instantiation and adds an independent verification handoff.

## Decision

1. **One-time authorization at policy layer.** A versioned, content-addressed
   RepairPolicyPackV1 defines scope, allowed edit ceiling, forbidden edits, typed intent
   contract, case generation rules, normative Oracle binding, execution policy and
   auto-freeze rules. PolicyApprovalRecordV1 binds the exact policy content hash,
   approver, role/scope, review reference, signature and revocation sequence.
2. **Deterministic instantiation per RepairJobV1.** A pure ContractCompiler consumes a
   RepairJobV1, deterministic facts, typed user intent, approved policy/approval and
   optional non-binding AI suggestions. It performs unique policy matching, parameter
   validation, contract compilation, CaseSetV3 generation and FreezeV2 construction. No
   model call, network access or wall clock participates in logical output.
3. **No self-declared approval.** Policy content does not carry approved=true or its own
   approval record hash. Approval validity, expiry and revocation are derived by
   validate_policy_authorization(policy, approval, trust_context, now) from an explicit
   TrustContext verifier. Missing/unverified trust context fails closed. P0-10 trust
   root/key custody is still required for production policy authorization.
4. **New artifacts, old artifacts unchanged.** Keep RepairContractDraftV1,
   RepairContractFreezeV1, RepairContractV1, CaseSetV2, OracleProfileV1 semantics and
   existing canonical vectors unchanged. Add RepairPolicyPackV1, PolicyApprovalRecordV1,
   RepairIntentV1, ContractInstantiationRecordV1, RepairContractFreezeV2, CaseSetV3.
   FreezeV2 supports two strict branches: human_frozen and policy_authorized_auto.
5. **Acyclic binding graph.** Policy sha256 -> approval record sha256; InstantiationRecord
   binds policy/approval/facts/intent/contract/CaseSetV3/Oracle; FreezeV2 binds
   InstantiationRecord and outputs; InstantiationRecord never binds FreezeV2. Audit-only
   timestamps (audit.generated_at, freeze.frozen_at, provenance.generated_at) are
   excluded from logical content hashes via documented normalization; policy/approval
   validity times remain content.
6. **First-phase capability ceiling.** Only existing RepairContractV1 semantics are
   emitted: patch_site/stub_code, min/max edits <= 16,
   criteria_source.kind=documented_process with policy:<id>@<version> reference. Only
   OracleExitV1 is auto-freezable; stdout/stderr/file/side-effect/differential checks
   remain out of scope and must not be claimed as checked. Only the built-in
   fixed_templates_v1 deterministic generator is accepted; unknown generators, Oracle
   profiles, architectures/formats/backends fail closed.
7. **Original Oracle precheck is external.** build_contract_freeze_v2 and the auto-freeze
   gate require an OracleValidationRecordV1 and Original Observation produced by M1
   Guest/Verify. Missing, invalid, unsupported or mismatching precheck yields
   needs_requirements (oracle_validation_missing / oracle_invalid), never a fabricated
   PASS and never a candidate-failure verdict.
8. **Jobs integration keeps one task model.** RepairJobV1 gains optional
   request.repair_intent, non-binding request.policy_hint, and top-level
   contract_lifecycle references/status. Jobs Service calls the public compiler, stores
   artifacts in the CAS, writes refs/hashes back and enforces the lifecycle gate before
   S1 execution. Old Job fingerprints/canonical vectors and the human path remain
   unchanged. auto_frozen is not execution approval and is not VERIFIED. This ADR does
   not change RepairJobV1 schema or reinterpret any existing RepairJobV1 field; the
   optional fields are introduced by the implementation PR as additive fields with old
   canonical vectors unchanged.
9. **Independent Verify and domain policy remain owned elsewhere.** M1 must independently
   recompute policy approval, bindings, allowed edits and Oracle precheck in
   pipeline/verify/ and guest/; M4 (#324 Feature Lead) must supply the first domain
   policy content. M2 does not implement these or claim production policy authorization
   without a trust root and independent verification.
10. **Fail-closed degradation.** Unique matching only; zero/multiple match, missing facts,
    out-of-range/conflicting parameters, expired/revoked/rolled-back policy, missing
    trust/Oracle precheck, tampering or scope expansion map to
    needs_requirements/manual_review_required/unsupported/stale/revoked/invalid; AI
    suggestions never bind or widen scope.
11. **Authority boundary.** Only a PolicyApprovalRecord bound to the exact policy
    content hash and verified by a TrustContext under the P0-10 trust root authorizes
    policy-layer auto-freeze. Policy JSON cannot self-certify approval; user intent,
    deterministic facts, request.policy_hint, AI suggestions/model output, execution
    environment/host/toolchain, wall clock, registry order and policy version number
    are inputs or context only, never approval authority. Callers cannot supply
    approval, approved=true or TrustContext JSON; M4 supplies policy content and M1
    independently verifies it.
12. **Applicability, priority and rejection.** A policy is applicable only by
    deterministic scope match against the job, binary-bound facts, intent and required
    bindings (formats, architectures, binary types, OS ABIs, defect classes, required
    facts, risk tier, allowed backends, Oracle profile and execution policy). No
    implicit priority exists from registry order, recency, display name, version number
    or specificity; policy_version and supersedes_policy_sha256 are integrity/lineage
    bindings, not precedence. Exactly one applicable authorized policy is required;
    zero match, multiple/conflicting matches, unorderable/ambiguous/rollback/superseded
    policies, expired/not-yet-valid/revoked approvals and unknown/invalid policy
    versions fail closed
    (needs_requirements/manual_review_required/unsupported/stale/revoked/invalid),
    never auto-freeze and never "best effort".
13. **Schema and version fail-closed.** Policy pack, approval record, intent, case
    templates and compiler artifacts carry exact schema_version/version tags; missing,
    unknown or extra fields, unsupported schema/version/tag values, invalid timestamps
    or conflicting hashes are rejected, not defaulted or guessed. Policy content is
    immutable and content-addressed; an approval binds the exact policy hash, never a
    caller-supplied string. New versions are explicit successors; old artifacts and
    canonical vectors are not mutated.

## Consequences

- Covered instances can be auto-frozen without per-instance expert approval once a
  verifiable approval root and M1/Guest precheck exist; out-of-policy instances remain
  explicit manual/requirements paths.
- Additional artifacts and Gate checks increase implementation/testing surface; policy
  production trust root and independent M1 verification are hard blockers for claiming
  production-grade auto-authorization.
- Rejected alternatives: mutating DraftV1/FreezeV1 in place (would forge human approval);
  declaring approval in policy JSON (self-certification); editing CaseSetV2 provenance to
  call policy-derived cases human-approved (false provenance); letting the compiler or AI
  select among policies (ambiguous authority).

## Status refresh — 2026-12-25 (current-main, after status cleanup)

**Status:** still proposed; not effective; no M1 approval and not merged. This addendum records
current facts without rewriting the 2026-12-21 decisions above; historical sections and prior
heads/review requests remain history. This refresh changes only these two docs on #445 and
does not modify #446–#453 branches/heads or any runtime/schema/artifact.

- **Base / PR state:** refreshed onto current main `febc6936746b6b856f29bef5a063d802f11c35a1`
  (2026-12-25; re-check main at push/review). #445 remains OPEN, 0 formal reviews; diff vs main
  is exactly these two docs. #446–#453 remain separate open stack PRs at their own heads; their
  exact heads, CI, residuals and frozen-vector checks are recorded in the merged CLJ1 review
  evidence package ([clj1-review-evidence-2026-12-25.md](../acceptance/clj1-review-evidence-2026-12-25.md)).
  This refresh does not claim approval, merge-readiness, or a full B1–B12 security closure.
- **M1 review / current-main facts:**
  - **A414-01 accepted:** #414 is merged at `1cc213962aca476d564005610f1220860f630579`; M1
    review `6497344569` accepted A414-01 on the limited Service Guard scope (persisted Task
    approval at execute-s1 boundary; caller authority rejected). This covers the limited
    non-production trusted-host boundary only: it does not close P0-09, does not provide a
    production Trust Root/IAM, and bootstrap Option B plus the separate module:gui writer
    remain open. #461 (`dd6bc071`) is also merged (system auto-contract requires human
    approval; not Verified, not execution authorization).
  - **T1 (#468) decisions made; implementation pending:** the T1 approval registration and
    migration contract is merged at `39f4da4941` (decision/design record only). T1
    implementation is pending: no register-approval/migrate-approval CLI and no Option A
    strict implementation are effective on current main; the accepted temporary Option B
    bootstrap remains limited. See [T1 contract](../jobs/T1_APPROVAL_REGISTRATION_MIGRATION_CONTRACT.md)
    and [T1 decision review](../jobs/T1_DECISION_REVIEW_2026-12-25.md).
  - **Replay DEFERRED / NOT ACTIVATED:** Wave 6D Replay (#429–#437) is not merged and not
    active on current main; the replay security review is merged (#473,
    [replay-security-review-2026-12-25.md](../acceptance/replay-security-review-2026-12-25.md))
    and activation/rebase/merge order remains an M1 decision. No Replay capability, activation,
    or consistency/Verified claim is made on main.
  - **Status cleanup:** #469–#471, #473 and #476 are merged; #442–#444 are closed
    (superseded by the merged docs successors); #420 is closed; #411 is closed; **G0 (#466) is
    NOT ADOPTED** (proposal only, not effective). Related queue PRs #474, #463, #342 and #455
    were refreshed/pushed and remain open/not merged at this refresh. The earlier Plan 45
    snapshot ([45-current-project-state-2026-12-25.md](../plan/45-current-project-state-2026-12-25.md))
    is a point-in-time capture; re-check live GitHub state for any later change.
- **Layer/security residual carried forward (not changed by this refresh):** #450 Jobs
  lifecycle uses frozen V1/V2 artifacts and Snapshot/Replay is **NOT wired**; #451 is
  **rescoped decision B** (single authoritative #448 manifest, frozen V1/V2/old vectors,
  staged OraclePrecheckBundleV1/ResourceBudgetV1/PolicyCaseTemplatesV1/policy_registries;
  B1–B12 and PolicyPack/Record/Freeze V2/V3 migration deferred pending M1); #452
  `contract_origin` and complete compiler replay are deferred; #453 OraclePrecheckBundle
  validation is syntax/binding-only precheck (M2 never resolves attestation_ref, proves Guest
  execution or claims full verification). Detailed deferred lists and B1–B12 statuses are in
  the evidence package.
- **Still not claimed:** effectiveness, M1 approval/merge, production P0-10 trust root, M1
  Phase-4 independent Verify/Guest, M4 #324 domain policy content, P0-5 completion, full
  CLJ1 B1–B12 closure, G0 adoption, Replay activation, or T1 implementation.
