# Policy contract lifecycle in Jobs (M2, J1)

Status: M2 implementation for ADR-0020 Phase 0-3 on the refreshed #448/#449 stack (base #449 head `8b69e669`; #448 snapshot path `1da5dd05`). **Not production policy authorization**: requires P0-10 trust root, M1 independent Verify/Guest and M4 (#324) domain policy content. Current main is `dd6bc071`; this branch is stacked on the refreshed CLJ1 heads, not merged into main.

## Flow

1. Intake builds the single RepairJobV1 through admission.build_general_job. Optional request.repair_intent and request.policy_hint (non-authoritative hint) cause admission to add contract_lifecycle = {resolution_status: not_started, authorization_mode: null, reason_codes: []}. Old jobs without these fields and old canonical vectors are unchanged.
2. pipeline/jobs/contract_lifecycle.py calls the public schemas/contract_compiler.py API: resolve_policy_pack -> instantiate_contract -> external Oracle precheck -> build_contract_freeze_v2. No model/network/clock participates in logical hashes. repair_intent is the trusted canonical source: the admitted job.request.repair_intent and the resolver user_intent must match; a mismatch fails closed (`repair_intent_mismatch`), and the gate recomputes the input request fingerprint and compares against the instantiation record's `user_intent_sha256`. policy_hint is stored only as request metadata and never selects/authorizes a policy, alters lifecycle artifacts/fingerprints, or bypasses the gate.
3. CAS artifacts: policy pack, approval record, contract (RepairContractV1), CaseSetV3, ContractInstantiationRecordV1, generated raw case descriptors, OracleValidationRecordV1, Original OracleObservationV1 (domain-hash addressed), RepairContractFreezeV2.
4. The accepted job is rebuilt through admission with the generated contract/case artifacts; contract_lifecycle is written with auto_frozen + refs only after the external Oracle precheck validates and the gate passes.
5. Without oracle_precheck (or a callable M1 precheck adapter) the result is needs_requirements / oracle_validation_missing; the job stays analysis_only. Without a trusted policy authorization/trust context the result is manual_review_required / trust_root_unavailable or approval_unverified.

## Services gate and authority boundary

pipeline/jobs/s1_service.py prepares context only after contract_lifecycle.validate_policy_execution_gate passes. The gate re-reads and re-hashes every CAS artifact, validates policy authorization (expiry, revocation, approval signature/trust provider result), repair_intent binding and recomputed input_request_fingerprint, instantiation record, freeze bindings, Oracle validation record/original observation, oracle profile, contract/caseset/execution-projection hashes, job cases against CaseSetV3 projection, and rejects policy-referencing contracts even when optional lifecycle fields are absent. Missing trust -> S1ServiceInputError policy_trust_context_required; other failures -> policy_lifecycle_invalid. Human-path jobs without policy fields return no gate errors and keep existing behavior.

**Caller trust_context is forbidden on production execution entries.** execute_s1_job and execute_guarded_s1_job accept no trust_context/now caller fields and keep single execute_s1_job authority through ServiceGuard; prepare_context accepts no caller trust_context/now. A Jobs-owned trusted policy provider is not yet wired on this branch, so policy-managed jobs fail closed (policy_trust_context_required) in the guarded production path until that provider exists; test/pre-production code calls contract_lifecycle resolver/gate directly with TestTrustContext only (test-only boundary) and must not be treated as production authorization. There is no production policy authorization, P0-5 completion or general-commercial claim.

## Snapshot/replay residual (M1 decision pending)

#448 provides CompilerRuntimeSnapshotV1 and the snapshot/replay helper APIs validate_replay_environment, validate_contract_freeze_v3, instantiate_contract_v2. The #450 lifecycle gate uses the V1/V2 contract/instantiation/freeze path and does not call those helpers; the snapshot/V3 path is not wired into this Jobs lifecycle gate. Wiring it is an explicit residual/M1 decision before any claim that snapshot/replay is used in the authoritative path. No such claim is made.

## Test-only boundary

tests/contract/policy_fixtures.py TestTrustContext and test Oracle precheck builders are test-only. Production use still needs a verifiable approval root/key custody (P0-10), M1 independent recomputation in pipeline/verify and guest, and real domain policy content from M4 #324. auto_frozen is not execution approval and is not VERIFIED. No production policy authorization, P0-5 completion or general-commercial claim is made.
