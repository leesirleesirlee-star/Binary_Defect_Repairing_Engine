# Policy-authorized contract instantiation interface (v1, proposed)

Status: proposed (2026-12-21, module:contract / module:jobs). This document is a
companion to [ADR-0020](../adr/ADR-0020-policy-authorized-contract-instantiation-and-auto-freeze.md).
It is not an effective production specification until approved.

## Authorization chain

PolicyPack content hash -> PolicyApprovalRecord (verified by TrustContext) ->
RepairJobV1 (input_request_fingerprint + binary/facts/intent) -> deterministic
ContractCompiler -> RepairContractV1 + CaseSetV3 + ContractInstantiationRecordV1 ->
FreezeV2 -> Jobs execution gate -> M1 independent Verify (not implemented by M2).

## Policy contract inputs and outputs

| Direction | Item | Role / requirement |
|---|---|---|
| Input | RepairJobV1, deterministic facts, typed user intent | Request and binary-bound facts; intent is a user request, not approval; job/facts binding is checked deterministically. |
| Input | Policy registry entry {policy pack, approval record} | Versioned, content-addressed policy content plus approval bound to its exact hash; registry order is not authority. |
| Input | TrustContext + explicit now gate | P0-10 verifier boundary and explicit validity/revocation evaluation time; missing/invalid trust fails closed. |
| Input | Parameter schema, CaseSet templates, optional AI suggestions | Parameter/template inputs are hash-bound; AI suggestions are non-binding and never widen scope or authority. |
| Input | External Oracle precheck (for freeze) | M1 Guest/Verify produced Original Observation + OracleValidationRecordV1; missing/invalid fails closed. |
| Output | Resolution status + reason codes | Deterministic matching/rejection state (see Resolution states); no execution right. |
| Output | RepairContractV1, CaseSetV3, ContractInstantiationRecordV1, RepairContractFreezeV2 | Versioned artifacts with acyclic hash/ID domains; no verdict, trust root or execution approval. |
| Output | Validation errors / no output | Fail-closed; unknown/missing fields, invalid versions, conflicts, expiry or revocation produce explicit rejection states, never partial success. |

## Policy applicability, priority and rejection

- **Applicability:** deterministic scope match only: request/facts values (input format,
  architecture, binary type, OS ABI, defect class, required facts, risk tier), allowed
  repair/execution backends, Oracle profile and execution policy, plus valid
  approval/revocation/expiry at the explicit now gate. A missing or mismatching
  fact/field makes the policy inapplicable (rejection reason), not a default match.
- **Priority:** no implicit priority. Registry order, display order, newest timestamp,
  display name, policy_version number, specificity or delegation do not choose among
  policies. policy_version and supersedes_policy_sha256 are lineage/integrity bindings;
  a supersedes chain does not act as a priority tie-breaker, and rollback/replay outside
  the approved chain fails closed.
- **Unique match / conflict:** exactly one applicable authorized policy is required. Zero
  applicable policies, multiple applicable policies, conflicting equal candidates,
  cyclic/unorderable supersedes lineage, ambiguous matches, or conflicting
  facts/params/intent fail closed (needs_requirements / manual_review_required /
  unsupported / invalid; ambiguity reason codes), never auto-freeze, never pick a
  "best" policy and never execute.
- **Expiry / revocation / version:** expired or not-yet-valid policy/approval,
  revoked/rolled-back approval or stale revocation sequence, unknown/invalid schema or
  version tags, and unsupported versions fail closed to
  stale/revoked/invalid/unsupported/manual_review_required; no partial result, no retry
  with a different policy, no default.

## Authority boundary

- Only a PolicyApprovalRecord bound to the exact policy pack content hash and verified by
  a TrustContext under the P0-10 trust root authorizes policy auto-freeze. Policy JSON
  cannot declare its own approval, approved status or approval hash; approval records
  cannot self-assert trust root validity; callers cannot supply approval JSON,
  approved=true or TrustContext JSON.
- User intent, deterministic facts, request.policy_hint, AI suggestions/model output,
  environment/host/toolchain, wall clock/current time, registry position and version
  number are inputs or context, never approval authority. AI suggestions are
  non-binding; environment/clock affect applicability/validity only through explicit
  bindings and the explicit now gate; facts/intent cannot expand policy scope or edits.
  Missing/unverifiable trust context, missing approval or conflicting authority fails
  closed (trust_root_unavailable / approval_unverified /
  policy_trust_context_required); production authorization still requires P0-10 trust
  root/key custody and M1 independent verification.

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
- Schema/version fail-closed: exact schema_version/version tags are required; unknown,
  missing or extra fields and unsupported/invalid schema, version or tag values are
  rejected, not defaulted, guessed or downgraded. Approval binds the exact policy
  content hash (not a caller-supplied string); policy/approval content is immutable and
  content-addressed; new versions are explicit successors, never in-place mutation.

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
params), applicability/priority/conflict/authority (scope match, zero/multiple/
conflicting/unorderable policies, unknown/missing/invalid fields and versions,
expiry/revocation/rollback, user/model/environment not approval authority), tests/Oracle (deterministic templates, conflicting expectations, OracleProfile
checks, original mismatch -> oracle_invalid, unsupported/not_run non-PASS), Jobs gate
(CAS tamper, cross-job reuse, expired/revoked, missing trust/Oracle, direct service bypass,
old path regression, deterministic double-run).

## Status refresh — 2026-12-25 (current-main, after status cleanup)

Status remains **proposed**; not effective, not M1-approved, not merged. The historical design
sections above are preserved. This addendum records current facts after the status cleanup;
it changes only the two #445 docs and does not modify #446–#453 branches/heads or runtime code.

- **Base / PR state:** refreshed onto current main `febc6936746b6b856f29bef5a063d802f11c35a1`
  (2026-12-25; re-check main at push/review). #445 remains OPEN with 0 formal reviews; diff vs
  main is only this interface and ADR-0020. #446–#453 remain separate open stack PRs at their
  own heads; exact heads/bases/CI/schema hashes/B1–B12 status are in the merged evidence
  package ([clj1-review-evidence-2026-12-25.md](../acceptance/clj1-review-evidence-2026-12-25.md)).
- **Current-main M1/status facts:**
  - **A414-01 accepted:** #414 merged at `1cc213962aca476d564005610f1220860f630579`; M1 review
    `6497344569` accepted A414-01 on the limited Service Guard scope (persisted approval at
    execute-s1; caller authority rejected). Limited non-production trusted-host boundary only:
    P0-09 is not closed; production Trust Root/IAM, bootstrap Option B residual and the
    separate module:gui writer remain open. #461 (`dd6bc071`) merged as system auto-contract
    requiring human approval (not Verified/authorization).
  - **T1 (#468) decisions made; implementation pending:** T1 contract merged at `39f4da4941`
    (decision record only); no register-approval/migrate-approval CLI and no Option A strict
    implementation are effective on current main; temporary Option B bootstrap remains
    limited. See [T1 contract](../jobs/T1_APPROVAL_REGISTRATION_MIGRATION_CONTRACT.md) and
    [T1 decision review](../jobs/T1_DECISION_REVIEW_2026-12-25.md).
  - **Replay DEFERRED / NOT ACTIVATED:** Wave 6D Replay (#429–#437) is not merged/active on
    current main; #473 replay security review is merged
    ([replay-security-review-2026-12-25.md](../acceptance/replay-security-review-2026-12-25.md));
    activation/rebase/merge needs M1 decision. No Replay capability/activation/Verified claim.
  - **Status cleanup:** #469–#471, #473 and #476 merged; #442–#444 closed; #420 closed;
    #411 closed; **G0 (#466) NOT ADOPTED** (proposal only). Queue PRs #474, #463, #342 and
    #455 were refreshed/pushed and remain open/not merged. Plan 45
    ([45-current-project-state-2026-12-25.md](../plan/45-current-project-state-2026-12-25.md))
    is an earlier point-in-time snapshot; re-check live state.
- **Implementation boundary for this interface (not changed by this refresh):** the Jobs
  integration described above is implemented in open #450/#452, not on current main. #450 uses
  frozen V1/V2 and does not wire the snapshot/replay path; #451 is rescoped decision B
  (B1–B12 and PolicyPack/Record/Freeze V2/V3 migration deferred pending M1; single #448
  CompilerManifestV1; frozen V1/V2/old vectors unchanged); #452 contract_origin and complete
  compiler replay are deferred; #453 OraclePrecheckBundle validation is syntax/binding-only
  precheck (no attestation resolution/Guest proof/full verification). No production policy
  authorization, P0-5 completion, full B1–B12 closure, Replay activation, T1 implementation or
  G0 adoption is claimed.
