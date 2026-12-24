# CLJ1 #445–#453 stack version audit (2026-12-24, M2 read-only)

**Status:** M2 read-only audit of the CLJ1 PR stack #445–#453. This document changes no code, no branch, no PR head and no design of #445–#453 or #414. It is not a review verdict, approval, acceptance or merge recommendation. All nine PRs have 0 formal reviews observed at the audited state; M1 review is pending; #448's gate is not cleared. No production policy authorization, trust root, Guest proof, P0-5 completion or trusted claim is made.

## 1. Stack facts and the broken #448 edge

Audited live heads (PR heads fetched read-only; main baseline 4263e242be7c7a8a7ded3658debcb56c81701d6f):

| PR | Head | Current base | Role in stack | Formal reviews |
|---|---|---|---|---|
| #445 | 775fcb03 | main 505f1915 | docs ADR-0020 + interface | 0 |
| #446 | ce103915 | #445 775fcb03 | policy pack / approval / repair intent V1 | 0 |
| #447 | 1566840d | #446 ce103915 | ContractInstantiationRecordV1 + RepairContractFreezeV2 | 0 |
| #448 | 1943914c | #447 1566840d | CaseSetV3 + compiler + CompilerRuntimeSnapshotV1 / CompilerManifestV1 / RecordV2 / FreezeV3 | 0 |
| #449 | 0455188e | **old #448 36410187** | optional RepairJobV1 lifecycle fields | 0 |
| #450 | ec7669fa | #449 0455188e | Jobs policy lifecycle resolution + S1 gate (V1/V2) | 0 |
| #451 | 90a7431c | #450 ec7669fa | contract security closure S1 (B1–B12) | 0 |
| #452 | fd191e0c | #451 90a7431c | Jobs lifecycle/CAS security S2 | 0 |
| #453 | 2de789e7 | #452 fd191e0c | strict lifecycle schemas + Oracle bundle S3 | 0 |
| #414 (prerequisite) | 5db5ab71 | main 4263e242 | Jobs Service Guard (D1–D7); pending M1 review | 0 |

**Broken edge:** #448 now contains two commits: old #448 36410187 (CaseSetV3 + deterministic compiler) and snapshot commit 1943914c (CompilerRuntimeSnapshotV1 path). #449's PR base still resolves to the **old** #448 head 36410187, and #450–#453 inherit that old base. Therefore #449–#453 contain **no snapshot path**: they still compile/store/validate ContractInstantiationRecordV1 and RepairContractFreezeV2 and call the legacy compiler. The dependency edge #448 1943914c -> #449 0455188e is broken; #449–#453 must be rebased onto a revised #448 head before their version semantics can be evaluated.

## 2. Conflict findings

### 2.1 Duplicate CompilerManifestV1 and shadowed functions (#448 vs #451)

- #448 adds schemas/CompilerManifestV1.schema.json as a **snapshot-bound runtime manifest**: schema_version CompilerManifestV1; required manifest_version, manifest_id, manifest_sha256, compiler (id bdre.contract_compiler, version contract-compiler-v2, rule_set_version policy-rules-v1, manifest_version compiler-manifest-v1, implementation_sha256), runtime_snapshot ref, input_bindings, output_bindings, audit.
- #451 adds the **same path and same schema_version** as a build-identity object: required compiler_id, compiler_version, rule_set_version, registry_version, rule_set_sha256, source_files_sha256, schema_bundle_sha256; compiler id bdre-contract-compiler; version contract-compiler-v1; no snapshot reference or manifest_id/manifest_sha256.
- #451 also defines build_compiler_manifest() and compiler_manifest_sha256() in schemas/contract_compiler.py. #448 imports build_compiler_manifest/compiler_manifest_sha256 from schemas/compiler_runtime.py at the top of the same module. A merge-tree preview shows the file auto-merging with the import and #451's zero-argument function definition both present; the definition shadows the import and #448's instantiate_contract_v2 call with snapshot kwargs fails at runtime. The duplicate manifest is also referenced by #451's input_artifacts.compiler_manifest and freeze requirements_binding.compiler_manifest_sha256, while #448's record/freeze already bind runtime_snapshot and compiler_manifest.
- **Classification:** #448's snapshot-bound CompilerManifestV1 is the new authoritative artifact (pending M1 review); #451's second CompilerManifestV1 is a duplicate/deprecated conflict and must not be merged as-is. Its source/schema/registry identity concepts must be folded into #448's snapshot compiler/schema_bundle or given a new explicitly named/versioned artifact after M1 decision. #451's security fixes must not be replayed onto V1/V2; they belong on V2/V3 (see sections 3 and 4).

### 2.2 Frozen V1/V2 mutations in #451 and #453

- #451 modifies ContractInstantiationRecordV1.schema.json, RepairContractFreezeV2.schema.json, CaseSetV3.schema.json, instantiation_semantics.py, shared policy_lifecycle_semantics.py, policy/legacy fixtures and old examples; #453 makes many new fields/arrays required (input_artifacts, policy_checks, execution, oracle_precheck, target arrays, mandatory OraclePrecheckBundleV1, intent_missing). These are security/strictness improvements, but as written they mutate the historical V1/V2 canonical surfaces and fixtures.
- M1's 2026-12-24 snapshot decision requires ContractInstantiationRecordV1 / RepairContractFreezeV2 canonical hash inputs and historical vector hashes to remain unchanged. #448 pins old vectors (OLD_CONTRACT_SHA256, OLD_CASESET_V3_SHA256, OLD_EXECUTION_SHA256, OLD_RECORD_ID/SHA256, OLD_FREEZE_SHA256) and imports legacy fixtures from test_contract_compiler.py/policy_fixtures.py; #451/#453 change those fixtures and legacy compiler outputs. Replaying #451/#453 as-is would therefore break old-vector reproducibility and violate the freeze boundary.
- **Classification:** V1/V2 schemas, legacy functions, old vectors and legacy fixtures are **historical frozen**. #451/#453 security/strictness behavior is required but must be reimplemented as **new authoritative** V2/V3 fields/validators/builders (RecordV2, FreezeV3, and possibly a versioned CaseSetV4 or M1-approved strict CaseSet path) while V1/V2 remain historical/test-only. #451's policy_registries.py, ResourceBudgetV1, PolicyCaseTemplatesV1 and OraclePrecheckBundleV1 must enter the snapshot schema bundle/compiler implementation list with version bumps; #453's final commit also restores four unrelated schema files, so only its strictness delta should be considered.
- #451's shared policy_lifecycle_semantics/instantiation_semantics changes also affect the old V1 path (validate_policy_authorization, TrustContext policy_version_state, half-open windows, revocation/version state); these must be version-gated or implemented as new V2/V3 functions so old historical behavior/vectors stay frozen. Test-only TrustContext/TestTrustContext fixtures are **test-only**, never production authorization.

### 2.3 #450/#452 caller trust_context versus #414 Service Guard

- Neither #450 nor #452 references service_guard at all. #450 adds trust_context/now parameters to public s1_service.execute_s1_job and directly calls prepare_context / _verify_inputs / _execute_prepared (Apply); #452 keeps this public path and its docs claim execute-s1 never accepts caller trust/Oracle status, which the signature contradicts. Their tests exercise prepare_context/gate/resolution directly, not the guarded service.
- #414 head 5db5ab71 (base main 4263e242, pending M1 review) is the Jobs Service Guard: public execute_s1_job(job, strategy_artifact, *, root, out_dir=None, strategy_bytes=None) delegates to execute_guarded_s1_job; CLI rejects caller authority fields; PersistedTaskAuthorizationProvider requires persisted canonical GeneralS1ApprovalV1 Task approval (task.repair_job == job); guard performs authorize -> claim -> prepare_context -> verify -> reauthorize -> durable intent -> Apply -> commit/terminal with quarantine/reconcile; no caller TrustContext/purpose/token/provider.
- **Dependency:** #414 must land (or be replaced by M1's exact approved head) before #450/#452. #450/#452 must preserve the guard boundary, move the policy lifecycle gate into the guarded prepare_context (after claim, before durable intent), remove caller trust from public execute_s1_job, treat auto_frozen as not execution approval (persisted Task approval still required unless M1 creates a new versioned provider), make policy trust Jobs-owned or fail closed, and bind lifecycle/policy/freeze/snapshot/execution projection in ExecutionBinding. #450/#452 as written are **deprecated for the execution boundary / not ready**; their lifecycle logic must be replayed onto V2/V3 and #414.
- #453's OraclePrecheckBundleV1 (original observation + validation record + guest provenance) is an evidence/binding artifact, **not Guest proof and not an execution proof**. It does not replace M1 independent Verify/Guest execution, a trust root, or a verifier signature; Jobs must still fail closed without an M1 provider/authority. Do not describe OraclePrecheckBundleV1 or auto_frozen as proof of Guest execution.

## 3. Version/artifact classification

| Item | Classification | Required treatment |
|---|---|---|
| #445 ADR-0020 / interface docs | proposed baseline, not-reviewed | Keep as stack baseline; later #448/#451/#453 addenda must describe V2/V3, not V1/V2 mutation. |
| #446 policy pack / approval / intent V1 | historical baseline; policy security semantics superseded by V2/V3 policy work | Freeze legacy fixtures for old vectors; replay B1–B4/B11 security semantics on V2/V3; no silent V1 change. |
| #447 RecordV1 / FreezeV2 / instantiation_semantics | historical frozen (test/vector only) | Do not edit schemas/functions/semantics/fixtures; old vectors stay pinned; authoritative path rejects them. |
| #448 old #448 36410187 CaseSetV3/compiler | historical baseline (old vectors) | Keep old vector outputs unchanged; do not use as new authoritative compile output without snapshot. |
| #448 1943914c CompilerRuntimeSnapshotV1 / CompilerManifestV1 / RecordV2 / FreezeV3 / compiler_runtime.py | new authoritative (M1 review PENDING; not merged) | Preserve snapshot path; extend V2/V3 fields and bundle/version only under M1 decision; old vectors untouched; exact-head review required. |
| #451 CompilerManifestV1 / build_compiler_manifest | duplicate/deprecated conflict | Drop or explicitly rename/version after M1 decision; fold identity into snapshot bundle/compiler implementation; never shadow #448 imports. |
| #451 B1–B12 + policy_registries / ResourceBudgetV1 / PolicyCaseTemplatesV1 / OraclePrecheckBundleV1, input artifacts/policy checks/execution, contract origin | new security work to replay (currently attached to V1/V2) | Replay onto V2/V3 only; update snapshot schema bundle/implementation files/versions; add V2/V3 tests; keep V1/V2 historical frozen. |
| #452 cas.py / origin gate / read-only CLI / replay / execution projection | new Jobs security work to replay | Rebase onto #451' + #414; rewrite to V2/V3 artifacts, snapshot/manifest CAS, replay environment validation, explicit target; guard integration. |
| #453 strictness / mandatory Oracle bundle | new strict enforcement to replay (currently attached to V1/V2) | Replay onto V2/V3 only; do not mutate V1/V2 schemas/tests/vectors; retain restore commit so unrelated schema files stay at base. |
| Policy/approval TrustContext and TestTrustContext fixtures | test-only | Keep under tests; never production-reachable authorization; Jobs-owned provider or fail closed until M1/P0-10 provides one. |
| Old no-snapshot V1/V2 records / legacy apply evidence | historical-only | Historical test/vectors only; never accepted by authoritative path; no silent migration/backfill. |
| #449–#453 old heads (current PR heads) | not-reviewed drafts with broken base | Rebase sequentially; do not merge current heads; 0 formal reviews; M1 review pending. |
| #414 Service Guard | pending M1 review, not merged | Prerequisite for #450/#452; exact head 5db5ab71 or M1-approved successor; guard boundary not weakened. |

## 4. Proposed rebuild order only (no code changes)

This is a proposed order/checklist for M1 decision and future implementation; nothing here was implemented by this audit. It assumes M1 confirms the freeze boundary and target policy.

1. **#414:** land the exact M1-approved Service Guard head (5db5ab71 or successor) on main; do not fold guard work into CLJ PRs.
2. **#445 → #446 → #447:** rebase docs/policy/V1-V2 PRs onto live main 4263e242 (or current main including #414); keep V1/V2 schemas/functions/fixtures/vectors frozen; land in order; exact-head review.
3. **#448:** rebase onto revised #447; keep old V1/V2 and old vector pins; do not claim gate cleared; M1 reviews exact head. Decide (M1) whether V2/V3 schema extensions and snapshot bundle/compiler version bumps needed by #451/#453 happen in #448 or in #451/#453 (which then require re-review).
4. **#449:** rebase onto #448'; update RepairJobV1 lifecycle refs to V2/V3 (FreezeV3, RecordV2, snapshot, manifest) while keeping old fields/examples/canonical vectors unchanged; M1 approves layout.
5. **#450:** rebase onto #449' and main+#414; rewrite lifecycle resolution/gate to V2/V3 (instantiate_contract_v2 with M1-decided target, build_contract_freeze_v3, snapshot/manifest/oracle bundle CAS, validate_replay_environment); integrate gate into guarded prepare_context; remove caller trust/direct Apply; extend binding; add guard-path zero-Apply/no-intent tests. auto_frozen remains not execution approval.
6. **#451:** rebase onto #450'; drop duplicate CompilerManifestV1/build functions and all V1/V2 schema/semantics/fixture edits; replay B1–B12 security closure onto V2/V3 (RecordV2, FreezeV3, CaseSet version, input_artifacts, policy_checks, execution, oracle_precheck, registry/budget/template schemas); update snapshot schema bundle/implementation list and versions; isolate legacy fixtures; update tests.
7. **#452:** rebase onto #451'; rewrite contract_lifecycle/CAS/gate/replay to V2/V3 + snapshot/manifest + environment mismatch handling; integrate #414 guard and read-only CLI; add tests for legacy rejection, tampered freeze/snapshot, replay mismatch, zero Apply/no intent.
8. **#453:** rebase onto #452'; replay strictness and mandatory OraclePrecheckBundleV1 onto V2/V3 only; keep V1/V2 historical untouched; drop the already-restored unrelated schema changes; tests for strict V2/V3 and legacy rejection.
9. **Per-PR gates:** each rebased head needs new exact-head CI and formal non-author Code Owner review; M2 does not self-approve or merge; M1 exact-head review pending for #448 and #414; no production policy trust provider/auto execution may be enabled before #451/#453 hardening lands and M1 records acceptance. D-03-EX candidates are M1-only records, not approval.

## 5. Non-claims

This audit is read-only evidence only. It does not modify any branch/PR/code, does not clear the #448 gate, does not approve/accept any PR, does not assert M1 decisions on target policy, V1/V2 boundary, duplicate manifest, guard provider or Oracle semantics, and does not claim Guest execution, production Trust Root, P0-10, P0-5/P0-7/P0-9 acceptance, Release or trusted capture. #448 and #414 remain pending M1 exact-head review; all stack heads remain not-reviewed drafts. See [compiler-runtime-snapshot-negative-audit-2026-12-24.md](compiler-runtime-snapshot-negative-audit-2026-12-24.md), [replay-v2-compatibility-matrix-2026-12-24.md](replay-v2-compatibility-matrix-2026-12-24.md) and [cross-stage-residual-risk-register.md](cross-stage-residual-risk-register.md) (CSR-04). P0-8 register ([p0-8-residual-register.md](p0-8-residual-register.md)) remains unchanged.
