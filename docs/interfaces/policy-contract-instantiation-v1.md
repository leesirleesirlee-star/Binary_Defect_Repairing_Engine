# Policy-authorized contract instantiation interface (v1, proposed)

Status: proposed (2026-12-21, module:contract / module:jobs). This document is a
companion to ADR-0020. It is not an effective production specification until approved.

## Authorization chain

PolicyPack content hash -> PolicyApprovalRecord (verified by TrustContext) ->
RepairJobV1 (input_request_fingerprint + binary/facts/intent) -> deterministic
ContractCompiler -> RepairContractV1 + CaseSetV3 + ContractInstantiationRecordV1 ->
FreezeV2 -> Jobs execution gate -> M1 independent Verify (not implemented by M2).

## Hash and ID domains

- Policy: domain_sha256("RepairPolicyPackV1", policy_content); full immutable policy
  content; no self-declared approved/status field.
- Approval: domain_sha256("PolicyApprovalRecordV1", record).
- InstantiationRecord: logical hash excludes audit.generated_at and
  instantiation_record_id; instantiation_record_id = cir_<16 hex>; record hash domain
  ContractInstantiationRecordV1.
- CaseSetV3: content hash domain CaseSetV3, normalization excludes
  provenance.generated_at; case_set_id = cs_<16 hex>; execution projection hash is a
  separate domain and equals RepairContractV1.case_set_sha256 and
  RepairJobV1.cases.case_set_sha256.
- FreezeV2: hash domain RepairContractFreezeV2, normalization excludes freeze.frozen_at;
  branches human_frozen and policy_authorized_auto are mutually exclusive.
- contract_id = rc_<16 hex> derived deterministically from canonical RepairContractV1
  content without contract_id; old V1/V2 canonical vectors unchanged.

## Deterministic compiler API (schemas/contract_compiler.py)

  validate_policy_pack(policy_pack, approval_record, trust_context, now)
  resolve_policy_pack(job, facts, policy_registry, user_intent, trust_context, now)
  instantiate_contract(job, policy_pack, facts, user_intent, ai_suggestions=None, ...)
  validate_instantiation_record(record, artifacts, policy_pack)
  compile_repair_contract(instantiation_inputs) -> RepairContractV1
  compile_caseset_v3(instantiation_inputs) -> CaseSetV3
  build_contract_freeze_v2(instantiation_outputs, oracle_precheck) -> RepairContractFreezeV2
  validate_contract_freeze_v2(freeze, all_bound_artifacts, trust_context, now)

All functions are pure and deterministic for a fixed now gate value; no provider/model
call happens inside the compiler. TrustContext supplies trust_root_id,
verify_approval(approval, policy, now), and revocation_state(policy_id, approval_id).
Without a context, auto-freeze fails closed (trust_root_unavailable). Test-only contexts
live under tests/.

## First-phase limits

- Contract content only uses existing RepairContractV1 fields:
  criteria_source.kind = documented_process, reference policy:<id>@<version>;
  allowed edits subset of {patch_site, stub_code}, min/max <= 16.
- Only OracleExitV1 normative profile; profile_sha256 must equal
  oracle_profile_sha256(get_normative_profile("OracleExitV1", 1)); stdout/stderr/file/
  side-effect/differential remain not_checked/out of scope.
- Only deterministic fixed-template generator fixed_templates_v1 with content-addressed
  templates and parameter schema; unknown generator/profile fails closed.
- AI suggestions are hashed and recorded as non_binding; they cannot change matching,
  parameters, edits, Oracle or expectations.

## Resolution states

not_started, policy_match_pending, policy_matched, auto_freeze_ready, auto_frozen,
needs_requirements, manual_review_required, unsupported, stale, revoked, invalid.
Only auto_frozen may be passed to the Jobs execution gate; auto_frozen is not execution
approval and not VERIFIED.

## Jobs integration (M2)

- pipeline/jobs/contract_lifecycle.py resolves a policy-managed RepairJobV1 through the
  public compiler, atomically stores ContractV1/CaseSetV3/InstantiationRecord/FreezeV2/
  OracleValidationRecord in var/artifacts/sha256/<sha>, writes refs/hashes into
  job.contract, job.cases execution projection and job.contract_lifecycle.
- pipeline/jobs/s1_service.py revalidates the lifecycle gate in prepare_context and
  execute_s1_job: auto_frozen status, all CAS hashes, FreezeV2/policy/approval/
  instantiation/CaseSetV3/Oracle validation bindings, original Oracle precheck,
  non-revocation/non-expiry, and policy-derived provenance. Missing TrustContext/Oracle
  validation fails closed with policy_trust_context_required / policy_lifecycle_invalid.
- Old human path jobs without new fields keep existing behavior; old canonical vectors
  and request fingerprints are unchanged. A policy-referencing contract
  (criteria_source.reference starting policy:) requires lifecycle artifacts.
- M1/M4 handoff: M1 independently recomputes approval, policy, instantiation, freeze,
  CaseSet provenance, allowed edits and original Oracle precheck in verify/guest; M4
  (#324) supplies the first domain policy content. Until then M2 evidence is test-only and
  no production policy authorization or P0-5 completion is claimed.

## Test matrix summary

Schema/hash/lifecycle (policy approved/missing/tampered/expired/revoked/rollback; FreezeV2
branches; CaseSetV3 provenance; InstantiationRecord bindings; old vectors unchanged),
matching/params (unique/zero/multiple, scope, facts, AI overreach, missing/conflicting
params), tests/Oracle (deterministic templates, conflicting expectations, OracleProfile
checks, original mismatch -> oracle_invalid, unsupported/not_run non-PASS), Jobs gate
(CAS tamper, cross-job reuse, expired/revoked, missing trust/Oracle, direct service bypass,
old path regression, deterministic double-run).
