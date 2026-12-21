# Policy contract lifecycle in Jobs (M2, J1)

Status: M2 implementation for ADR-0020 Phase 0-3. Not production policy authorization;
requires P0-10 trust root, M1 independent Verify/Guest and M4 (#324) domain policy content.

## Flow

1. Intake builds the single RepairJobV1 through admission.build_general_job. Optional
   request.repair_intent and request.policy_hint (non-binding) cause admission to add
   contract_lifecycle = {resolution_status: not_started, authorization_mode: null,
   reason_codes: []}. Old jobs without these fields and old canonical vectors are
   unchanged.
2. pipeline/jobs/contract_lifecycle.py calls the public schemas/contract_compiler.py API:
   resolve_policy_pack -> instantiate_contract -> external Oracle precheck ->
   build_contract_freeze_v2. No model/network/clock participates in logical hashes.
3. CAS artifacts: policy pack, approval record, contract (RepairContractV1), CaseSetV3,
   ContractInstantiationRecordV1, generated raw case descriptors, OracleValidationRecordV1,
   Original OracleObservationV1 (domain-hash addressed), RepairContractFreezeV2.
4. The accepted job is rebuilt through admission with the generated contract/case
   artifacts; contract_lifecycle is written with auto_frozen + refs only after the
   external Oracle precheck validates and the gate passes.
5. Without oracle_precheck (or a callable M1 precheck adapter) the result is
   needs_requirements / oracle_validation_missing; the job stays analysis_only. Without a
   TrustContext the result is manual_review_required / trust_root_unavailable.

## Services gate

pipeline/jobs/s1_service.py prepares context only after
contract_lifecycle.validate_policy_execution_gate passes. The gate re-reads and re-hashes
every CAS artifact, validates policy authorization with the caller TrustContext (expiry,
revocation, approval signature), instantiation record, freeze bindings, Oracle validation
record/original observation, oracle profile, contract/caseset/execution-projection hashes,
job cases against CaseSetV3 projection, and rejects policy-referencing contracts even when
optional lifecycle fields are absent. Missing trust -> S1ServiceInputError
policy_trust_context_required; other failures -> policy_lifecycle_invalid. Human-path jobs
without policy fields return no gate errors and keep existing behavior.

auto_frozen is not execution approval and is not VERIFIED.

## Test-only boundary

tests/contract/policy_fixtures.py TestTrustContext and test Oracle precheck builders are
test-only. Production use still needs a verifiable approval root/key custody (P0-10), M1
independent recomputation in pipeline/verify and guest, and real domain policy content
from M4 #324. No production policy authorization, P0-5 completion or general-commercial
claim is made.
