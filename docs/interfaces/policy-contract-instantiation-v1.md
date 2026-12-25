# Policy-authorized contract instantiation interface (v1 + snapshot-bound v2/v3, proposed)

Status: proposed (2026-12-21; snapshot-bound path added 2026-12-24, module:contract / module:jobs).
This document is a companion to [ADR-0020](../adr/ADR-0020-policy-authorized-contract-instantiation-and-auto-freeze.md)
(including its 2026-12-24 addendum). It is not an effective production specification
until approved.

## Authorization chain

PolicyPack content hash -> PolicyApprovalRecord (verified by TrustContext) ->
RepairJobV1 (input_request_fingerprint + binary/facts/intent) -> deterministic
ContractCompiler -> RepairContractV1 + CaseSetV3 + ContractInstantiationRecordV2 ->
CompilerManifestV1 + CompilerRuntimeSnapshotV1 -> RepairContractFreezeV3 -> Jobs
execution gate (#449-#453) -> M1 independent Verify (not implemented by M2).

Historical chain (unchanged, historical/test-only):
ContractInstantiationRecordV1 -> RepairContractFreezeV2. It remains valid for old
canonical vectors/tests but is NOT accepted by the authoritative snapshot-bound path.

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
- InstantiationRecordV1 (historical): logical hash excludes audit.generated_at and
  instantiation_record_id; instantiation_record_id = cir_<16 hex>; record hash domain
  ContractInstantiationRecordV1.
- InstantiationRecordV2: logical hash excludes audit.generated_at and
  instantiation_record_id; instantiation_record_id = cir2_<16 hex>; record hash domain
  ContractInstantiationRecordV2. It embeds runtime_snapshot and compiler_manifest refs.
- CaseSetV3: content hash domain CaseSetV3, normalization excludes
  provenance.generated_at; case_set_id = cs_<16 hex>; execution projection hash is a
  separate domain and equals RepairContractV1.case_set_sha256 and
  RepairJobV1.cases.case_set_sha256.
- FreezeV2 (historical): hash domain RepairContractFreezeV2, normalization excludes
  freeze.frozen_at; branches human_frozen and policy_authorized_auto are mutually
  exclusive.
- FreezeV3: hash domain RepairContractFreezeV3, normalization excludes
  freeze.frozen_at; version tag ContractFreezeLifecycleV3; branches human_frozen and
  policy_authorized_auto are mutually exclusive. It binds runtime_snapshot,
  compiler_manifest and ContractInstantiationRecordV2 and includes
  policy_authorization.instantiation_record_schema_version.
- CompilerRuntimeSnapshotV1: hash domain CompilerRuntimeSnapshotV1 over canonical
  {"schema_version", "snapshot_version", "hashed_fields"} only;
  snapshot_id = crs_<16 hex>; non_hashed_metadata is excluded.
- CompilerManifestV1: hash domain CompilerManifestV1 over
  {"schema_version", "manifest_version", "compiler", "runtime_snapshot",
  "input_bindings", "output_bindings"}; manifest_id = cm_<16 hex>; audit.generated_at
  is excluded.
- Schema bundle: domain ContractSchemaBundleV1 over bundle_version + ordered per-schema
  entries (name/version/file/sha256); compiler implementation: domain
  CompilerImplementationV1 over ordered per-file digests; canonical serializer
  implementation: domain CanonicalSerializerImplementationV1 over descriptor functions.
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
  instantiate_contract(job, policy_pack, facts, user_intent, ai_suggestions=None, ...)  # historical only
  validate_instantiation_record(record, artifacts, policy_pack)                       # historical only
  compile_repair_contract(instantiation_inputs) -> RepairContractV1
  compile_caseset_v3(instantiation_inputs) -> CaseSetV3
  build_contract_freeze_v2(instantiation_outputs, oracle_precheck)                    # historical only
  validate_contract_freeze_v2(freeze, all_bound_artifacts, trust_context, now)       # historical only
  instantiate_contract_v2(job, policy_pack, facts, user_intent, ..., target=None) -> snapshot-bound outputs
  build_contract_freeze_v3(instantiation_outputs, oracle_precheck, ...) -> RepairContractFreezeV3
  validate_instantiation_record_v2(record, artifacts=None, *, runtime_snapshot=None, compiler_manifest=None)
  validate_contract_freeze_v3(freeze, all_bound_artifacts, trust_context=None, now=None, *,
                              runtime_snapshot=None, compiler_manifest=None)
  validate_compiler_runtime_snapshot(snapshot)
  validate_compiler_manifest(manifest, runtime_snapshot, artifacts=None)

All functions are pure and deterministic for a fixed now gate value; no provider/model
call happens inside the compiler. TrustContext supplies trust_root_id,
verify_approval(approval, policy, now), and revocation_state(policy_id, approval_id).
Without a context, auto-freeze fails closed (trust_root_unavailable). Test-only contexts
live under tests/.

## Snapshot-bound authoritative path (#448, 2026-12-24)

M1 decision on #448 requires the versioned CompilerRuntimeSnapshotV1 path before #448
can be approved/merged. The contract module implements provenance/reproducibility only;
it is not a Guest proof, not an independent verifier trust root, not a signature
attestation, and not P0-7/P0-10 completion or P0-5 acceptance. Those remain external
blockers (M1 independent Verify/trust root; M4 domain policy).

### Artifacts

- schemas/CompilerRuntimeSnapshotV1.schema.json — captured compiler runtime environment.
- schemas/CompilerManifestV1.schema.json — compilation manifest binding compiler identity,
  snapshot reference, input bindings and output bindings.
- schemas/ContractInstantiationRecordV2.schema.json — snapshot-bound instantiation record.
- schemas/RepairContractFreezeV3.schema.json — snapshot-bound freeze.
- schemas/compiler_runtime.py — production capture, domain-separated hash/ID helpers,
  manifest construction, authoritative validators and replay environment validation.
- schemas/contract_compiler.py — instantiate_contract_v2, build_contract_freeze_v3 and
  validator wrappers; historical V1/V2 functions remain unchanged.

### CompilerRuntimeSnapshotV1 binding

snapshot_sha256 covers only "schema_version", "snapshot_version" and "hashed_fields";
non_hashed_metadata is explicitly classified non_semantic_display_only and excluded from
the hash. hashed_fields binds:

- capture_source: "production_environment" for production captures. Authoritative
  validation accepts only this value; "test_only_injection" exists only so negative
  tests can prove test-only snapshots are rejected.
- python: implementation (cpython), version, ABI tag (SOABI), cache tag.
- host: OS (darwin/linux), architecture (x86_64/aarch64), and an explicit
  output_dependency declaration (none_pure_python_schema_compiler).
- target: selection ("documented_host_default" or "explicit_target"), OS, architecture,
  ABI, and explicit output_dependency. The default is the documented host target; an
  explicit target may be passed to capture_runtime_snapshot/instantiate_contract_v2 and
  must be a known consistent (os, arch, abi) tuple. For the first-phase compiler an
  explicit target architecture must match deterministic facts architecture.
- toolchain: applicable=false with reason
  "pure_python_schema_compiler_no_native_toolchain", name/version/target null and flags
  empty (explicitly present, not omitted). The schema has an applicable=true branch for
  future native toolchains; the pure-Python compiler validator rejects it fail-closed.
- dependencies: lockfile path requirements.txt and its SHA-256; fixed critical package
  list attrs, jsonschema, jsonschema-specifications, referencing, rpds-py with installed
  version and installer source (pip/conda/poetry/uv). Not a free-form environment dump.
  Missing dependency metadata/source or unreadable lockfile fails capture closed.
- canonical_serializer: id bdre-canonical-json, version 1, domain separation
  domain-newline-v1 and implementation_sha256 derived from the serializer functions.
- schema_bundle: bundle_version contract-schema-bundle-v1, ordered entries with schema
  name, version, repository-relative file and per-file SHA-256, plus bundle_sha256. The
  bundle covers CaseSetV3, RepairContractV1, CompilerRuntimeSnapshotV1,
  CompilerManifestV1, ContractInstantiationRecordV1/V2, RepairContractFreezeV2/V3,
  OracleProfileV1, OracleObservationV1, OracleValidationRecordV1, RepairPolicyPackV1,
  PolicyApprovalRecordV1 and RepairIntentV1.
- compiler: compiler_id bdre.contract_compiler, version contract-compiler-v2,
  rule_set_version policy-rules-v1, manifest_version compiler-manifest-v1,
  implementation_sha256 over the compiler/runtime/reference-semantics source files
  (repository-relative paths and per-file SHA-256).

non_hashed_metadata contains classification, captured_at_utc and host_platform_release
(display only; sanitized pattern). No secrets, tokens, absolute host paths, usernames or
environment-variable values are captured; snapshot fields are allowlisted and validated
against secret-like content / path traversal.

### Determinism, drift and fail-closed rules

- Production builders capture the real environment: capture_runtime_snapshot has no
  override parameter (only optional target declaration); instantiate_contract_v2 accepts
  no snapshot/environment/dependency/compiler override. Test-only injection helpers live
  under tests/contract only and cannot produce an accepted manifest/record/freeze
  (capture_source=test_only_injection is rejected by authoritative validators/builders;
  public build_compiler_manifest also rejects test-only or drifted snapshots).
- Authoritative snapshot validation recomputes snapshot hash/id, validates schema and
  known versions (snapshot schema/format, compiler/rule-set/manifest versions, serializer,
  schema bundle, dependency set/order, target tuple, toolchain), compares all bound
  environment fields against a fresh production capture, and returns
  environment_mismatch + runtime_snapshot_environment_mismatch:<field> on any drift.
  Missing/partial/unknown/contradictory fields, path traversal/secret-like content and
  hash/id mismatch fail closed.
- Manifest validation recomputes hash/id, validates snapshot reference and compiler
  identity against the snapshot/current environment, and cross-checks every input and
  output binding against supplied artifacts.
- RecordV2 validation rejects legacy ContractInstantiationRecordV1
  (instantiation_record_v2_required / legacy_v1_record_rejected), requires snapshot and
  manifest references/artifacts, binds compiler/snapshot/manifest, and keeps V1's
  acyclic/non-freeze-binding rules (parameters containing freeze binding keys are
  rejected).
- FreezeV3 validation rejects legacy RepairContractFreezeV2 (freeze_v3_required /
  legacy_v2_freeze_rejected), requires snapshot and manifest artifacts (missing snapshot
  fails closed), binds cloud snapshot/manifest/compiler/record/policy/requirements and
  validates the Oracle precheck, contract bytes and TrustContext policy authorization.
- build_contract_freeze_v3 rejects legacy V1 outputs, snapshot-less outputs, manifest /
  record / snapshot mismatches, environment drift and invalid Oracle prechecks; it
  re-captures and revalidates the environment before emitting FreezeV3.
- Any change to a bound snapshot field changes snapshot_sha256 (and snapshot_id), and
  therefore CompilerManifestV1, ContractInstantiationRecordV2 and RepairContractFreezeV3
  hashes. Audit timestamps (snapshot captured_at_utc, record/manifest generated_at,
  freeze frozen_at) are excluded from deterministic hashes.
- Historical V1/V2 canonical vectors and hashes are preserved exactly; old validators
  stay available for historical vectors/tests only. No silent migration/backfill or
  relabeling of historical records; old V1/V2 artifacts are not authoritative.

### Validator artifact inputs

- instantiate_contract_v2 returns an output dict that includes the snapshot, manifest,
  record and all compilation artifacts; it can be passed as the artifacts dict to
  validate_compiler_manifest / validate_instantiation_record_v2.
- validate_contract_freeze_v3 expects all_bound_artifacts to contain: contract_bytes,
  binary_sha256, case_set_v3_sha256, execution_case_set_sha256, oracle_profile,
  runtime_snapshot, compiler_manifest; for policy_authorized_auto additionally
  instantiation_record, policy_pack, approval_record, job_id,
  input_request_fingerprint, user_intent_sha256, deterministic_facts; and input_hashes,
  facts (and the remaining instantiate_contract_v2 keys) so the manifest/record
  bindings and explicit-target/facts consistency can be cross-checked. Missing required
  artifacts fail closed.
- validate_compiler_manifest additionally needs job_id, binary_sha256,
  input_request_fingerprint, user_intent_sha256, deterministic_facts (or
  deterministic_facts_sha256), policy_pack, approval_record, input_hashes, contract_bytes,
  case_set_v3_sha256 and execution_case_set_sha256. When artifacts include facts, an
  explicit_target snapshot architecture must match facts.architecture; mismatches fail
  closed (compiler_manifest_target_facts_mismatch).

### Replay / environment mismatch

validate_replay_environment(snapshot) (and validate_compiler_runtime_snapshot) revalidates
a stored snapshot against the current real environment. Any non-empty result (including
environment_mismatch, runtime_snapshot_environment_mismatch:<field>, missing/invalid
snapshot, test-only capture source or unknown version) MUST map to a reject /
unsupported / not_run state; Replay must never convert an environment mismatch into PASS.
Replay remains read-only (no model call, no automatic Apply). Jobs/Verify consumers
(#449-#453) must call these validators and reject mismatches explicitly.

### Downstream integration notes (#449-#453)

- Jobs must store CompilerRuntimeSnapshotV1 and CompilerManifestV1 as separate CAS
  artifacts next to ContractInstantiationRecordV2 and RepairContractFreezeV3, and write
  their refs/hashes into job.contract / job.contract_lifecycle; execution gates must
  require FreezeV3 plus snapshot/manifest artifacts (V1 record/V2 freeze are rejected).
- Replay must validate the stored snapshot against the current environment and emit
  environment_mismatch / unsupported / not_run on mismatch, never PASS.
- #449-#453 adapters must not construct V2/V3 artifacts by hand; use
  instantiate_contract_v2/build_contract_freeze_v3 or the authoritative validators, and
  keep tests/contract/snapshot_fixtures.py out of production paths.
- No Guest proof, independent verifier trust root, signature attestation or
  P0-7/P0-10/P0-5 completion is claimed by this path.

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
  public compiler, atomically stores ContractV1/CaseSetV3/InstantiationRecord/Freeze/
  OracleValidationRecord in var/artifacts/sha256/<sha>, writes refs/hashes into
  job.contract, job.cases execution projection and job.contract_lifecycle.
- pipeline/jobs/s1_service.py revalidates the lifecycle gate in prepare_context and
  execute_s1_job: auto_frozen status, all CAS hashes, Freeze/policy/approval/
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
expiry/revocation/rollback, user/model/environment not approval authority), tests/Oracle
(deterministic templates, conflicting expectations, OracleProfile checks, original
mismatch -> oracle_invalid, unsupported/not_run non-PASS), snapshot path (snapshot
determinism/field completeness; drop/drift/unknown-version/hash-id mismatch;
manifest/record/freeze binding mismatches; legacy V1/V2 rejection; test-only injection
rejection; path traversal/secret-like rejection; replay environment mismatch; bound-field
chain hash propagation; capture failure fail-closed), Jobs gate (CAS tamper, cross-job
reuse, expired/revoked, missing trust/Oracle, direct service bypass, old path regression,
deterministic double-run).

## Rescope note (2026-12-25): #451 schema/control-plane refresh only

This revision does NOT claim full B1-B12 security closure. #448's snapshot-bound
`CompilerManifestV1` is the single authoritative manifest; the old #451 duplicate
build-identity schema/functions are removed. Frozen `ContractInstantiationRecordV1` /
`RepairContractFreezeV2` schemas, legacy compiler/validator semantics and old vectors are
unchanged. Staged compatible assets: `OraclePrecheckBundleV1` (fields compatible with
#453; strict attestation_ref pattern/normative binding deferred to #453),
`ResourceBudgetV1`, `PolicyCaseTemplatesV1`, `policy_registries.py`. B1-B12 enforcement
that needs new PolicyPack/Record/Freeze V2/V3 fields or legacy compiler changes is
**deferred pending M1 decision** (listed in the ADR rescope note); registry/target/
bundle checks are not wired into the legacy V1/V2 path and no full security-closure claim
is made.

## S3 strict precheck note (2026-12-25, module:contract)

- `OraclePrecheckBundleV1.guest_provenance.attestation_ref` requires
  `^var/artifacts/sha256/[a-f0-9]{64}$`; arbitrary strings/path traversal are rejected.
- `validate_oracle_precheck_bundle(bundle, caseset=None)` validates bundle/observation/
  record schemas, bindings, guest verifier identity, optional CaseSetV3 case coverage, and
  exact OracleExitV1 normative `required_checks`/`not_checked` (bundle and record).
  Narrowed/omitted/altered checks and versioned bundle bypasses are rejected
  (`oracle_precheck_bundle_required` for wrong/missing bundle versions). Validation is
  syntax/binding-only: M2 never resolves the attestation ref or proves Guest execution.
- `PolicyCaseTemplatesV1` requires `target_invariant_ids` and `target_criterion_ids` per
  template. Frozen V1/V2 schemas/legacy raw-pair compatibility/old vectors are unchanged;
  CaseSetV3 target schema and V2/V3 OraclePrecheckBundle freeze binding remain deferred.
