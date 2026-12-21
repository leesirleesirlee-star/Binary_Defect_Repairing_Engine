# ADR 0020 - Policy-authorized contract instantiation and automatic freeze

- **Status:** proposed, 2026-12-21 (M2 draft; not effective until formal Code Owner approval)
- **Date:** 2026-12-21
- **Deciders:** approval pool M1 (@leesirleesirlee-star), M3 (@chenfanaichifan), M4 (@hxw64), M5 (@lyz200807); any ONE APPROVED review satisfies the formal gate for module:contract PRs. M2 (@huajinyao) is implementer/ordinary reviewer, not a code owner.
- **Related:** ADR-0012 (RepairJobV1), ADR-0013 (RepairContractV1 / S1InputContextV1), ADR-0014 (RepairContract/CaseSet/Oracle lifecycle), ADR-0015 (Outcome/Evidence naming), P0-5, P0-10.
- **Companions:** schemas/RepairPolicyPackV1.schema.json, schemas/PolicyApprovalRecordV1.schema.json, schemas/RepairIntentV1.schema.json, schemas/ContractInstantiationRecordV1.schema.json, schemas/RepairContractFreezeV2.schema.json, schemas/CaseSetV3.schema.json, reference semantics and compiler under schemas/, jobs integration under pipeline/jobs/, interface document docs/interfaces/policy-contract-instantiation-v1.md.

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
   unchanged. auto_frozen is not execution approval and is not VERIFIED.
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
