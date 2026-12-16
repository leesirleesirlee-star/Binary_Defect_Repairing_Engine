# RepairJobOutcomeV2, mappings and evidence/release naming interface (v2)

**Status:** proposed 2026-12-16 for P0-5 (module: `contract`; ADR-0015).
**Owners:** M1 contract policy; M3 verify claim/oracle; M2 Jobs/GUI/facade
implementation; M4 authoring consumes frozen context only.
**Consumers:** Verify (M3), Jobs/Facade (M2), GUI/API (M2), release governance
(M1/M2), #286 evidence/release assembly.
**Related:** ADR-0015, ADR-0014, ADR-0013, ADR-0012, plan/37 §3D/§8, Charter
V2.0.1 §3.5/§3.6/§7.9, `docs/interfaces/contract-caseset-oracle-lifecycle-v1.md`.

This document is the normative handoff for `RepairJobOutcomeV2` and the F2
naming decision for the post-verification evidence bundle and release envelope.
Existing V1 result models remain readable and untouched; mappings are additive
and fail-closed. Reference semantics live in `schemas/outcome_semantics.py`.

## 1. Outcome domains and wire vocabulary

`schemas/RepairJobOutcomeV2.schema.json`: top-level `schema_version =
RepairJobOutcomeV2`, `artifact_kind = binary_repair|runtime_mitigation`,
`job`, `bindings`, `finding`, `repair`, `verification`, `claim`,
`release`, `mapped_from`.

| Domain | Wire statuses | Notes |
|---|---|---|
| `job` | `status`: `queued`, `running`, `completed`, `failed`, `cancelled`; `lifecycle_state`: `admitted_static`, `needs_contract`, `needs_cases`, `needs_requirements`, `unsupported`, `ready_for_authoring`, `strategy_pending_review`, `approved`, `executing`, `completed`, `failed`, `cancelled` | mapping is validated: queued states -> `queued`, `executing` -> `running`, `completed` -> `completed`, `failed` -> `failed`, `cancelled` -> `cancelled` |
| `finding` | `hypothesis`, `confirmed`, `refuted`, `needs_requirements`, `unsupported` | never carries proof |
| `repair` | `not_started`, `candidate_generated`, `exhausted`, `blocked` | independent of claim |
| `verification` | `not_run`, `passed`, `failed`, `unsupported`, `uncertain` | oracle profile id/version, `oracle_validation_status`, reason codes, required/unsupported/not_checked checks, proof entries |
| `claim` | `verified`, `rejected`, `unverified`, `unsupported`, `not_run`, `uncertain`, `budget_exhausted`, `needs_requirements` | plus `reason_codes`, `verification_label`, `verified_scope`, writer/signature |
| `release` | `not_requested`, `approval_pending`, `staged`, `released`, `rolled_back` | non-not_requested requires verified claim and `release_envelope_sha256`; never rewrites claim/bundle |

Uppercase labels used in the Charter map to wire values: `NOT_RUN` =
`not_run`, `UNCERTAIN` = `uncertain`, `BUDGET_EXHAUSTED` =
`budget_exhausted`, `REJECTED` = `rejected`, `UNVERIFIED` = `unverified`,
`NEEDS_REQUIREMENTS` = `needs_requirements` with reason `oracle_invalid`
for ORACLE_INVALID.

Reason codes are a closed enum in the schema (also mirrored in
`outcome_semantics.REASON_CODES`): proof/execution codes from V1 plus
`requirements_*`, `contract_*`, `case_set_*`, `oracle_*`,
`legacy_*`, `proof_*`, `release_*`, `infrastructure_failure`,
`guest_unavailable`, `guest_attestation_untrusted`, `verifier_crash`,
`verification_uncertain`, `budget_exhausted`, `repair_budget_exhausted`,
`verification_budget_exhausted`, `unsupported_environment`,
`unsupported_artifact_kind`, `v2_binding_incomplete`,
`oracle_profile_requires_v2_execution`, `strategy_approval_*`.

## 2. Bindings (single hash authority)

All artifact/proof hashes live in `bindings`; proof entries carry status only.

| Binding | Meaning | Verified requirement |
|---|---|---|
| `binary_sha256` | frozen original binary hash | required for all outcomes |
| `input_evidence_bundle_sha256` | existing input-evidence hash domain `RepairEvidenceBundleV1` (nullable; also inside request fingerprint) | optional |
| `contract_sha256` | exact frozen RepairContractV1 artifact bytes hash | required verified/rejected/needs_requirements(oracle invalid) |
| `contract_freeze_sha256` | `RepairContractFreezeV1` content hash (domain `RepairContractFreezeV1`) | required |
| `requirements_draft_sha256` | `RepairContractDraftV1` content hash (domain `RepairContractDraftV1`) | required |
| `verification_evidence_bundle_sha256` | post-verification `RepairVerificationEvidenceBundleV1` hash | **required for verified**; non-null only after bundle freeze |
| `case_set_sha256` | frozen `CaseSetV2` content hash | required |
| `execution_case_set_sha256` | `RepairCaseSetV1` execution projection hash (matches `RepairContractV1.case_set_sha256` / `S1InputContextV1`) | required for binary_repair verified/rejected; null allowed for runtime_mitigation |
| `oracle_profile_sha256` | normative `OracleProfileV1` content hash | required verified/rejected/needs_requirements(oracle invalid) |
| `oracle_validation_record_sha256` | `OracleValidationRecordV1` content hash | required for verified; required for oracle-invalid needs_requirements; null for not_run |
| `strategy_sha256` | StrategyArtifactV1 hash | required binary_repair verified/rejected |
| `candidate_sha256` | candidate binary hash | required binary_repair verified/rejected; null for runtime_mitigation |
| `mitigation_artifact_sha256` | runtime mitigation artifact hash | required runtime_mitigation verified/rejected; forbidden binary_repair |
| `edit_manifest_sha256` | candidate edit manifest hash | required binary_repair verified/rejected; null runtime_mitigation |
| `behaviour_proof_sha256` / `compliance_proof_sha256` / `backend_specific_proof_sha256` | proof record hashes; passed/failed require non-null; not_run requires null | binary_repair requires behaviour+compliance passed (plus backend_specific if required=true); runtime_mitigation requires backend_specific passed and forbids behaviour/compliance |
| `evidence_bundle_sha256` (old name) | **renamed**; no such binding in OutcomeV2 | use the two explicit evidence fields above |
| `capability_profile_sha256` | optional WS4 capability profile hash; if scope.capability_profile non-null both match | optional |

Binding rules: proof status `passed` or `failed` requires a non-null bound
proof hash and `oracle_validation_status == valid`; `not_run` requires null
hash; every passed/failed proof hash must be in `bindings` (single authority).

## 3. Claim authority and verification derivation

`claim.writer`:
- `verify`: requires `signed_by_verify = true` and non-null
  `verdict_record_sha256`; the only writer permitted for `verified`.
- `jobs`: requires `signed_by_verify = false` and
  `verdict_record_sha256 = null`; may aggregate non-verified claims (and the
  not-run/unverified/unsupported/etc. projections) and can never write or
  override a verified claim.

`verification.status` is derived from artifact_kind, oracle validation
status, proof statuses and unsupported checks:
- oracle invalid => `not_run`;
- any required proof failed => `failed`;
- any unsupported required check/proof => `unsupported`;
- any required proof uncertain => `uncertain`;
- oracle validation unsupported => `unsupported`;
- oracle not valid: all proofs not_run => `not_run`, else `uncertain`;
- oracle valid: all required passed => `passed`; all required not_run =>
  `not_run`; otherwise `uncertain`.

`verified` additionally requires: job completed + request_fingerprint;
`verification.status = passed`; `oracle_validation_status = valid`;
`unsupported_checks = []`; required checks non-empty; matching label
(`BINARY_REPAIR_VERIFIED` / `MITIGATION_VERIFIED`); matching
`verified_scope`; `writer = verify`; `signed_by_verify = true`; non-null
`verdict_record_sha256`; reason codes exactly a subset of
`{candidate_generated, both_proofs_passed}` containing
`both_proofs_passed`; all required bindings non-null; no candidate/proof
mixing across artifact kinds.

`verified_scope` fields: `scope_label = "VERIFIED within declared scope"`,
`artifact_kind`, `capability_profile` (null or `{capability_id, version,
sha256}`), `contract_sha256`, `contract_freeze_sha256`, `case_set_sha256`,
`execution_case_set_sha256`, `oracle_profile {profile_id, profile_version,
sha256}`, `verification_profiles` (required proof kinds in order;
`[behaviour, compliance]` + optional `backend_specific` for binary_repair,
`[backend_specific]` for runtime_mitigation), `required_checks`,
`unsupported_checks` (empty), `not_checked` (profile complement; e.g.
`stdout_bytes`/`stderr_bytes` under OracleExitV1), `excluded_criteria`
(human-approved waivers from the contract freeze), `limitations`.
Verified labels/scope must always be displayed together; non-verified claims have
null label and null scope.

## 4. Failure attribution

| Condition | Claim | Verification | Job / notes |
|---|---|---|---|
| valid oracle + required proof failed with bound hash | `rejected`; failure reason code; never `both_proofs_passed`; release not_requested | `failed` | job `completed`; binary_repair requires candidate/manifest/strategy/contract/freeze/draft/case/oracle/validation bindings |
| missing required proof | `unverified` with gap/missing reason | `not_run`/`uncertain` (or `passed` only with missing-authority/evidence/scope/verdict reason) | job completed or failed |
| guest unavailable / attestation untrusted / input integrity failed | `unverified` or `uncertain` | `not_run`/`uncertain` | job failed where execution failed; never rejected/verified |
| verifier crash / result unconfirmed / binding mismatch | `uncertain` | `uncertain` | never verified |
| invalid/contradictory/expectation-uncovered oracle or original mismatch | `needs_requirements` with `oracle_invalid` (+ detail) | `not_run`; candidate proofs all `not_run` | never rejected/verified; oracle validation record bound |
| pre-execution missing/contradictory/unapproved requirements/contract/cases/oracle | `needs_requirements` with requirements/contract/case/oracle reason | `not_run`; proof hashes null; no candidate | job queued, lifecycle `needs_contract`/`needs_cases`/`needs_requirements` |
| unsupported ELF/environment/required check | `unsupported` | `unsupported` or `not_run` | boundary reason |
| search/verification budget exhausted | `budget_exhausted` with budget reason | `not_run`/`uncertain`; no proof passed/failed | repair `exhausted`; never rejected/verified |
| static-only ContractBindingV1 | `not_run` with `static_only_contract_binding` | `not_run` | job queued, lifecycle `admitted_static` |
| legacy replay | `unverified`/`unsupported`/`uncertain`/`not_run` with `legacy_result_not_generic_proof` | non-passed | never generic verified |

The semantic validator enforces these rules (for example a failed proof under a
valid oracle cannot be relabelled `unverified`; invalid oracle cannot be
`rejected`; Jobs cannot claim `verified`; unsupported checks forbid
`verified`).

## 5. F2 naming/version decision (post-verification bundle and release)

### 5.1 Existing input-evidence domain (unchanged)
`RepairEvidenceBundleV1` remains the input-evidence canonical hash domain used
by `pipeline/jobs/canonical.py`, `RepairJobV1.provenance.evidence_bundle_sha256`
and the request fingerprint. No schema/id/hash change. It is NOT the
post-verification bundle.

### 5.2 Post-verification immutable bundle: `RepairVerificationEvidenceBundleV1`
File: `schemas/RepairVerificationEvidenceBundleV1.schema.json`.
Hash: `SHA-256("RepairVerificationEvidenceBundleV1\n" + canonical_json(bundle))`.
Example: `schemas/examples/RepairVerificationEvidenceBundleV1-example.json`
(hash vector `448dbec08e5a3e2d1e294ff0cc4a38abe9ec938752774e199f3681d86d20f33c`).

Fields:
- `schema_version = RepairVerificationEvidenceBundleV1`, `artifact_kind`,
  `job_id`, `intake_mode`, `request_fingerprint`,
  `verification_label = BINARY_REPAIR_VERIFIED|MITIGATION_VERIFIED`;
- `bindings`: `binary_sha256`, `candidate_sha256`,
  `mitigation_artifact_sha256`, `edit_manifest_sha256`,
  `contract_sha256`, `contract_freeze_sha256`,
  `requirements_draft_sha256`, `case_set_sha256`,
  `execution_case_set_sha256`, `oracle_profile_id`,
  `oracle_profile_version`, `oracle_profile_sha256`,
  `oracle_validation_record_sha256`, `strategy_sha256`,
  `behaviour_proof_sha256`, `compliance_proof_sha256`,
  `backend_specific_proof_sha256`, `guest_attestation_sha256`,
  `toolchain_sha256`, `analysis_facts_sha256`,
  `model_prompt_provenance_sha256`, `verifier_verdict_sha256`;
- `verified_scope`: same fields as OutcomeV2 verified_scope;
- `frozen_by {role=verify, verifier_id, verifier_version}`, `frozen_at`,
  `immutable = true`, `policy_version = EvidenceBundleLifecycleV1`.

No release approval/signature/deployment/rollback field exists in the bundle.
`build_verification_evidence_bundle(outcome, *, guest_attestation_sha256,
toolchain_sha256, analysis_facts_sha256=None, model_prompt_provenance_sha256=None,
frozen_at, verifier_id, verifier_version)` freezes a bundle only from a
verified outcome and validates it against that outcome.
`validate_verification_evidence_bundle_semantics(bundle, outcome=None)`
checks required proof bindings per artifact_kind, normative oracle profile
closure/not_checked, verify-only frozen_by, label and (when outcome supplied)
all bindings, scope, label, mode and verdict hash.

### 5.3 Release envelope: `RepairReleaseEnvelopeV1`
File: `schemas/RepairReleaseEnvelopeV1.schema.json`.
Hash: `SHA-256("RepairReleaseEnvelopeV1\n" + canonical_json(envelope))`.
Example: `schemas/examples/RepairReleaseEnvelopeV1-staged-example.json`
(hash vector `7ab30ee35dbedc825bcbdf5d6b3a6ecd496df38c87eda5e048881a3c5af58520`).

Fields:
- `schema_version = RepairReleaseEnvelopeV1`, `artifact_kind`, `job_id`,
  `verification_evidence_bundle_sha256`,
  `verification_verdict_record_sha256`, `release_status =
  approval_pending|staged|released|rolled_back`;
- `human_approval {approver, approved_at, approval_record_sha256,
  scope=release_only}` (release approval, not correctness proof);
- `release_signature {signer, key_id, signing_purpose=release, algorithm,
  signature_sha256}` (separate signing purpose/key from verification);
- `deployment {status=not_deployed|staged|deployed|rolled_back,
  deployment_record_sha256, deployed_at}`;
- `rollback` null or `{reference, artifact_sha256}` (required for
  released/rolled_back);
- `created_at`, `created_by`, `policy_version =
  ReleaseEnvelopeLifecycleV1`.

`release_status` maps 1:1 to `OutcomeV2.release.status`;
`OutcomeV2.release.release_envelope_sha256 = release_envelope_sha256(envelope)`;
`OutcomeV2.release.release_envelope_sha256` is null iff status is
`not_requested`. `validate_release_envelope_semantics(envelope, bundle=None,
outcome=None)` checks deployment/rollback/approval/signature rules, bundle hash
and verdict-record binding, and outcome hash/status/claim equivalence. Release
envelopes never modify the frozen bundle, verified claim or outcome evidence.

### 5.4 Legacy console evidence
`EvidenceBundleV1` stays a legacy report bundle and is not reused.

### 5.5 Exact identifiers for #286
- schemas: `RepairVerificationEvidenceBundleV1`, `RepairReleaseEnvelopeV1`
  (plus OutcomeV2 fields `bindings.input_evidence_bundle_sha256`,
  `bindings.verification_evidence_bundle_sha256`,
  `release.release_envelope_sha256`);
- helpers: `verification_evidence_bundle_sha256`,
  `release_envelope_sha256`, `build_verification_evidence_bundle`,
  `validate_verification_evidence_bundle_semantics`,
  `validate_release_envelope_semantics`;
- context validation: `validate_outcome_against_context(outcome, context)`
  validates optional `verification_evidence_bundle` (required for verified)
  and `release_envelope` (for non-not_requested release), recomputing hashes
  and oracle validity/bundle/outcome consistency.

## 6. Versioned mappings

### 6.1 S1ExecutionResultV1 -> RepairJobOutcomeV2
`map_s1_execution_result_to_outcome_v2(result, *, migration=None,
verifier_verdict_sha256=None, lifecycle_state=None) -> dict`

`migration` keys: `contract`, `contract_artifact_bytes`,
`contract_freeze`, `requirements_draft`, `case_set`, `oracle_profile`,
`oracle_validation_record`, `original_observation`,
`verification_evidence_bundle_sha256`, `input_evidence_bundle_sha256`,
`request_fingerprint`, `capability_profile`, optional `artifact_kind`.

- source validated with `validate_execution_result_semantics` plus structure;
  invalid source raises `OutcomeMappingError`;
- V1 bindings carried as: binary, contract, strategy, candidate, edit manifest,
  behaviour proof (same fields); compliance_record_sha256 ->
  compliance_proof_sha256; case_set_sha256 -> execution_case_set_sha256;
  full CaseSetV2 hash -> case_set_sha256; freeze/draft/profile/validation
  hashes recomputed from supplied frozen artifacts;
- `verified` -> `verified` only with complete consistent V2 artifacts,
  valid bound oracle validation record (recomputed if original observation
  supplied), both proofs passed with hashes, request fingerprint, verification
  evidence bundle hash, and Verify `verifier_verdict_sha256`; claim carries
  label BINARY_REPAIR_VERIFIED, writer=verify, signed=true, verdict hash,
  scope with excluded criteria/not_checked/limitations, mapped_from
  S1ExecutionResultV1/verified;
- V1 `verified` with any missing/contradictory piece => `unverified` with
  explicit reasons (`verdict_record_missing`, `evidence_bundle_missing`,
  `oracle_validation_missing`, `oracle_binding_mismatch`,
  `proof_binding_mismatch`, `v2_binding_incomplete`, ...); never verified;
- V1 `unverified`: valid oracle + failed proof with hash => `rejected` with
  verification failed; without valid oracle validation => `unverified`/
  `uncertain` (never rejected); missing proofs => `unverified`; invalid
  oracle validation => `needs_requirements` + `oracle_invalid`; unsupported
  compliance proof => `unsupported`;
- V1 `not_run` => `not_run`, no oracle validation record bound, job queued
  lifecycle `admitted_static` (or supplied queued state);
- execution failed due engine/input integrity => claim `unverified`, job/
  lifecycle failed; engine failure reasons preserved; repair blocked;
- source V1 schema/examples are untouched; result hash for `mapped_from` is
  `SHA-256("S1ExecutionResultV1\n" + canonical_json(result))`.

### 6.2 Legacy VerdictV1 -> RepairJobOutcomeV2
`map_legacy_verdict_v1_to_outcome_v2(verdict, *, job_id,
request_fingerprint=None, lifecycle_state=None) -> dict`

- validates legacy shape; `intake_mode = legacy_fixture_demo`;
  `mapped_from {source_schema=VerdictV1, source_sha256=SHA-256("VerdictV1\n" +
  canonical_json(verdict)), source_status=original verdict}`;
- `verified_against_stated_criteria` / `rejected` / `unverified` =>
  claim `unverified` reason `legacy_result_not_generic_proof`; never
  `verified`, label/scope null;
- `unsupported` => claim/verification `unsupported`; `error` =>
  `uncertain`; `not_run` => `not_run`;
- legacy contract/case hashes are not placed into RepairContractV1/CaseSetV2
  binding slots; `VerdictV1` schema and fixtures are untouched.

## 7. Independent context verification

`validate_outcome_against_context(outcome, context)` recomputes and compares:
job/request/artifact identity; contract raw bytes hash; freeze/draft/case-set/
oracle profile/normative hash/validation record hash; oracle validity
recomputation from original observation; candidate observation recomputation
when supplied; proof/strategy/candidate/manifest/evidence/bundle hashes; scope
hashes; bundle/outcome consistency; release envelope hash/status and
bundle/outcome equivalence. For `verified` outcomes, missing required context
keys are errors (`context_missing_for_verified:<key>`) - incomplete bindings
cannot validate as verified.

## 8. Handoff (no pipeline code changed in this PR)

- **Verify (M3):** implement recomputation equivalent to ADR-0014; write claim
  with `writer=verify, signed_by_verify=true, verdict_record_sha256`; freeze
  `RepairVerificationEvidenceBundleV1` only for verified outcomes; never write
  release data into the bundle.
- **Jobs/Facade (M2):** gate execution with `evaluate_execution_gate`; persist
  lifecycle artifacts; only aggregate non-verified claims or relay Verify's
  signed claim; use `map_s1_execution_result_to_outcome_v2` with the complete
  migration context (including verifier verdict and verification evidence
  bundle); on missing pieces keep unverified/not_run rather than upgrading.
- **GUI/API (M2):** render persisted OutcomeV2 only; display verified label
  together with scope/not_checked/excluded_criteria/limitations; show NOT_RUN/
  UNCERTAIN/BUDGET_EXHAUSTED/NEEDS_REQUIREMENTS/ORACLE_INVALID explicitly.
- **#286 evidence/release:** build `RepairVerificationEvidenceBundleV1` from a
  verified OutcomeV2 + opaque evidence hashes; build
  `RepairReleaseEnvelopeV1` with release-only approval, separate release
  signature key/purpose, deployment record and rollback reference; keep
  `RepairJobV1.provenance.evidence_bundle_sha256` (input evidence) untouched.

## 9. Compatibility, gaps and unresolved dependencies

- V1 schemas/examples/records remain valid and unchanged; no destructive
  replacement.
- No runtime pipeline/verify/jobs code is changed here; integration requires
  the M2/M3 work above and production GuestBackend attestation before real
  general outcomes can be verified.
- Extension oracle profiles require a reviewed V2 execution/verification path
  before reaching approved/verified; current V1 path is OracleExitV1 exit-only.
- CapabilityProfileV1 remains optional/nullable until WS4; verified scope shows
  capability when available.
- Release signing key lifecycle and trust root are owned by release governance
  (M1/M2); this PR only fixes the envelope interface and separation rule.
