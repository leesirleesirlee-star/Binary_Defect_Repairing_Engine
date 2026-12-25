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

## Addendum (2026-12-24): CompilerRuntimeSnapshotV1 and snapshot-bound v2/v3 artifacts (#448)

- **Status:** proposed addendum (M2 draft; not effective until formal Code Owner review). This
  addendum records the M1 decision on #448 and the contract-module implementation; it does
  not approve or merge #448 and does not claim Guest proof, independent verifier trust,
  signing attestation, P0-7/P0-10 or P0-5 completion.
- **Context:** The original #448 compiler record bound compiler.version,
  artifact_sha256 and rule_set_version, but not Python implementation/version/ABI,
  critical dependency versions/sources, lockfile digest, canonical serializer identity,
  schema bundle hash or environment/target/toolchain declarations. Mutating
  ContractInstantiationRecordV1 / RepairContractFreezeV2 canonical inputs would change
  historical canonical vector hashes.
- **Decision (M1, 2026-12-24):** Adopt an independent versioned
  CompilerRuntimeSnapshotV1 path (option A). Do not silently accept snapshot-less
  manifests and do not change historical canonical vector hashes. Require the versioned
  snapshot before #448 can be approved/merged; downstream #449-#453 must consume the
  versioned artifacts.
- **New artifacts and implementation:**
  - schemas/CompilerRuntimeSnapshotV1.schema.json, schemas/CompilerManifestV1.schema.json,
    schemas/ContractInstantiationRecordV2.schema.json,
    schemas/RepairContractFreezeV3.schema.json.
  - schemas/compiler_runtime.py: production environment capture, domain-separated
    hash/ID helpers, CompilerManifestV1 construction, authoritative validators and
    replay environment validation.
  - schemas/contract_compiler.py: snapshot-bound instantiate_contract_v2,
    build_contract_freeze_v3 and validator wrappers. Historical instantiate_contract,
    build_contract_freeze_v2 and their validators are unchanged and remain
    historical/test-only.
- **Binding:** The snapshot binds schema/snapshot version; Python implementation/version/
  ABI tag/cache tag; host OS/architecture with explicit output-dependency declaration;
  target OS/architecture/ABI (explicit target or documented host default, with explicit
  output-dependency declaration); toolchain applicability (explicit applicable=false and
  reason for the pure-Python schema compiler, not omission); critical dependency versions/
  sources and requirements.txt lockfile digest; canonical serializer id/version/domain
  separation and implementation digest; schema bundle versions, per-file SHA-256 and
  bundle hash; and compiler id/version/rule-set/manifest versions plus implementation
  digest. CaptureSource=production_environment and non_hashed_metadata
  (captured_at_utc/host_platform_release, display only) are explicitly classified;
  captured_at_utc is excluded from deterministic hashes. No secrets, absolute paths,
  usernames or environment-variable values are captured.
- **Hash chain:** snapshot_sha256 -> CompilerManifestV1 (snapshot ref + compiler identity +
  input/output bindings) -> ContractInstantiationRecordV2 (snapshot + manifest refs) ->
  RepairContractFreezeV3 (snapshot + manifest + record + compiler + policy/requirements
  bindings). Each hash uses an explicit domain. Any change to a bound input changes
  snapshot_sha256 and the new manifest/record/freeze hashes.
- **Fail-closed and historical compatibility:** Authoritative validation rejects missing/
  partial/unknown/contradictory fields, unknown versions, hash/id mismatches,
  environment/dependency/schema/compiler/target drift, missing snapshot/manifest
  artifacts, path traversal/secret-like content and test-only capture sources. Legacy
  ContractInstantiationRecordV1 / RepairContractFreezeV2 are rejected by the
  authoritative path (instantiation_record_v2_required / freeze_v3_required) with no
  silent migration, backfill or relabeling. Historical canonical vectors and hashes are
  preserved exactly. Test-only injection helpers live under tests/contract only; public
  production builders expose no environment override (only an optional explicit target
  declaration) and reject test-only/drifted snapshots.
- **Replay:** validate_replay_environment / validate_compiler_runtime_snapshot revalidate
  a stored snapshot against the current environment; any error (including
  environment_mismatch) must map to reject/unsupported/not_run, never PASS. Replay stays
  read-only with no model call and no automatic Apply.
- **Boundaries:** This is compilation provenance/reproducibility only. It is not a Guest
  proof, independent verifier trust root, signature attestation, or P0-7/P0-10/P0-5
  acceptance. M1 independent verification, trust root/key custody and M4 domain policy
  remain external requirements. Jobs/Verify integration for #449-#453 (CAS storage of
  snapshot/manifest artifacts, V3 gate, replay environment rejection) is downstream work
  in its own module PRs; this addendum changes no pipeline/jobs code.

## Rescope note (2026-12-25): #451 schema/control-plane refresh only

**Status:** proposed, not effective; M2 rescope pending M1 review. This revision does NOT
claim full CLJ1 B1-B12 security closure.

- **Single authoritative manifest:** #448's snapshot-bound `CompilerManifestV1` remains
the only authoritative schema/version; the old #451 duplicate build-identity manifest and
`build_compiler_manifest`/`compiler_manifest_sha256` overrides are dropped. No second
`schema_version: CompilerManifestV1` exists.
- **Frozen V1/V2:** `ContractInstantiationRecordV1` / `RepairContractFreezeV2` schemas,
legacy `instantiate_contract` / `build_contract_freeze_v2` / validator semantics and the
old canonical vectors are unchanged from the parent stack; no old-vector re-baselining.
- **Staged compatible assets:** `OraclePrecheckBundleV1`, `ResourceBudgetV1`,
`PolicyCaseTemplatesV1` schemas and `policy_registries.py` are added for downstream
#452/#453 work. OraclePrecheckBundleV1 keeps field compatibility with #453; strict
attestation_ref CAS-pattern and required_checks/normative binding enforcement belong to
#453 and are not claimed here. Registry IDs are consistent with the existing policy
fixtures; registry/target enforcement in the legacy V1/V2 compiler is not wired.
- **Deferred (M1 decision requested):** B1 auto-freeze-disabled enforcement, B2
risk-scope/`max_risk_tier`, B3 execution policy split/resource budget/projection, B4
policy_checks/target arrays in CaseSet, B5 authoritative-intent/fingerprint change, B8
non-vacuous case/Oracle-exit scope tightening, B9 FreezeV2 auto-only restriction, B10
input_artifacts/manifest/freeze bindings, B11 half-open/version-state/revocation
hardening, B12 OraclePrecheckBundle freeze binding/Guest provenance. Enforcing them
requires new PolicyPack/Record/Freeze V2/V3 fields or legacy-compiler changes that would
mutate frozen V1/V2 canonical inputs/vectors; they are deferred to an M1-approved
V2/V3 migration and are NOT implemented or claimed in this PR.

## S3 strict Oracle precheck and template note (2026-12-25, module:contract)

- **OraclePrecheckBundleV1 strict validation:** `guest_provenance.attestation_ref` is constrained to a safe CAS-style reference (`var/artifacts/sha256/<64 lowercase hex>`); arbitrary strings and path traversal are rejected. `validate_oracle_precheck_bundle` validates the bundle schema, original observation/record schemas and self-consistent bindings, guest verifier identity, optional CaseSetV3 case-id/expectation/result coverage, and binds bundle/record `required_checks`/`not_checked` exactly to the OracleExitV1 normative required set and complement. Narrowed/omitted/altered checks are rejected. M2 validation is syntax/binding-only: it never resolves `attestation_ref`, verifies a Guest attestation, proves a Guest run happened, or claims full verification/candidate-behaviour proof.
- **Versioned bypass and frozen path:** bundle-shaped/versioned precheck dicts with missing/unknown/wrong `schema_version`, `bundle_version`, `guest_provenance` or `adapter_id` are rejected as `oracle_precheck_bundle_required`; valid bundles are accepted by the strict validator and by the precheck path (strictly validated before external binding checks). The legacy raw `{original_observation, oracle_validation_record}` pair remains only the frozen V1/V2 compatibility path; frozen V1/V2 schemas, compiler semantics and old canonical vectors are unchanged. OraclePrecheckBundle freeze-binding/V2/V3 migration remains an M1 decision.
- **Template strictness:** `PolicyCaseTemplatesV1` requires per-template `target_invariant_ids` and `target_criterion_ids` (alongside generator identity); target coverage/non-vacuity rules remain in `policy_registries.build_policy_checks`. CaseSetV3 target schema changes and legacy compiler target enforcement stay deferred to avoid mutating frozen V1/V2 canonical inputs/old vectors.
