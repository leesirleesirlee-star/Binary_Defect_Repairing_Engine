# Contract, CaseSet and Oracle lifecycle interface (v1)

**Status:** proposed 2026-12-16 for P0-5 (module: `contract`; ADR-0014).
**Owners:** M1 contract policy; M3 case/oracle and verify review; M2 implementation
(Jobs/GUI/facade); M4 analysis/authoring supplies evidence only.
**Consumers:** Jobs + GUI/facade (M2), Verify (M3), Fixture migration (M3),
Authoring (M4), audit/evidence assembly.
**Related:** ADR-0014, ADR-0015, ADR-0012/0013, plan/36, plan/37 P0-5,
`docs/interfaces/repair-job-outcome-v2.md`.

This file is the normative handoff for general-upload contract/case/oracle
lifecycle. It adds new versioned artifacts; it does not modify or replace
`RepairContractV1`, `CaseSetV1`, `ContractBindingV1`, `S1InputContextV1` or
`S1ExecutionResultV1`. Reference semantics live in
`schemas/lifecycle_semantics.py` and `schemas/oracle_semantics.py`; WS2b/M3
implementations MUST enforce equivalent checks and fail closed.

## 1. Authority classes (never merged)

`RepairContractDraftV1` separates:

| Array | `authority` | Meaning | Binding? |
|---|---|---|---|
| `user_requirements[]` | `user_requirement` | User-submitted requirement | Must be addressed by an approved expectation before freeze |
| `ai_suggestions[]` | `non_binding_suggestion` | AI proposal with model/prompt/response hashes | Never binding; may only become an expectation through explicit human approval |
| `human_approved_expectations[]` | `human_approved` | Criterion + statement + `derived_from` + approver/timestamp/rationale | The only execution-binding expectation class once frozen |

Rules enforced by `validate_contract_draft_semantics` /
`draft_freeze_readiness_errors`:

- unique ids across each class; no cross-class id aliasing;
- non-empty `user_requirements` and `human_approved_expectations`;
- every user requirement referenced by at least one approved expectation
  (`requirements_missing:unaddressed_user_requirement:<id>`);
- approved expectation `derived_from` references an existing user
  requirement or AI suggestion; `approved_by`/`approved_at`/`rationale`
  required;
- AI suggestions can never carry binding authority;
- same `criterion` with different statement is
  `requirements_contradictory:criterion:<criterion>`; duplicates are rejected;
- `review.status = approved_for_freeze` requires
  `review_record_sha256`, at least one `approved` reviewer and no
  `rejected` reviewer;
- `semantic_validation.status = passed` requires empty `errors` and zero
  content errors; a passed declaration over content errors is
  `requirements_contradictory:semantic_validation_passed_with_errors`;
- freeze readiness additionally requires `case_set_sha256 != null`.

## 2. RepairContract lifecycle

### 2.1 `RepairContractV1` (existing, untouched)
Frozen content: `contract_id`, `defect_class`, `binary_sha256`,
`case_set_sha256` (execution projection), `allowed_edits`, `repair_policy`,
`stated_criteria`, `site_binding`, `criteria_source`.

### 2.2 `RepairContractFreezeV1` (new)
Required fields: `schema_version = RepairContractFreezeV1`,
`contract_version` (int >= 1), `contract_sha256` (raw artifact bytes hash),
`contract_schema = RepairContractV1`, `contract_id`, `binary_sha256`,
`case_set_sha256` (CaseSetV2 content hash),
`execution_case_set_sha256` (execution projection hash bound by
`RepairContractV1.case_set_sha256`), `oracle_profile {profile_id,
profile_version, profile_sha256}`, `requirements {draft_sha256}`,
`freeze {frozen_by, frozen_at, review_record_sha256, approval_kind=human_frozen,
policy_version=ContractLifecycleV1, semantics_version}`, `lifecycle_state =
frozen|invalidated`, `supersedes_contract_sha256`,
`supersedes_contract_version`, `invalidated`, `excluded_criteria[]`,
`migrated_from`, `policy_version = ContractLifecycleV1`.

Hash: `contract_freeze_sha256 = SHA-256("RepairContractFreezeV1\n" +
canonical_json(record))`. Draft hash:
`contract_draft_sha256 = SHA-256("RepairContractDraftV1\n" +
canonical_json(draft))`.

Version and invalidation:
- version 1 must not carry predecessor fields; version >= 2 requires
  `supersedes_contract_sha256` and
  `supersedes_contract_version == contract_version - 1`; predecessor hash
  cannot equal new contract hash;
- frozen records have `invalidated = null`; invalidated records carry
  `{invalidated_at, invalidated_by, reason_codes[], changed_artifact,
  replacement_contract_sha256, invalidates_freeze_sha256}`;
- `invalidate_contract_freeze(freeze, reason_code=..., changed_artifact=...,
  at=..., by=..., replacement_contract_sha256=None)` validates the
  reason/artifact pair (for example `binary_changed` + `binary`), keeps the
  old record bytes untouched and returns a new record binding the old record
  hash. Execution is blocked while `lifecycle_state != frozen`;
- `detect_contract_freeze_staleness(freeze, binary_sha256=..., contract_sha256=...,
  case_set_sha256=..., execution_case_set_sha256=..., oracle_profile_sha256=...,
  requirements_draft_sha256=...)` returns reason codes
  (`binary_changed`, `contract_changed`, `case_set_changed`,
  `oracle_profile_changed`, `requirements_changed`, `approval_revoked`).

Scope waiver:
- `excluded_criteria` entries are `{criterion, rationale, approved_by,
  approved_at}`. Known machine criteria: `stated_criteria.expected_valid_exit_code`,
  `stated_criteria.expected_invalid_exit_code` (covered by `exit_code`),
  `stated_criteria.expected_invalid_stderr` (covered only by profiles with
  `stderr_bytes`);
- a declared criterion not covered by the bound oracle profile MUST be listed in
  `excluded_criteria` or validation emits
  `oracle_scope_insufficient:<criterion>`; waiving an undeclared or already
  covered criterion fails; duplicate waivers fail;
- the waived criteria are copied to OutcomeV2 `verified_scope.excluded_criteria`
  and displayed with the verified label.

Migration:
- `migrated_from.source_schema = RepairContractV1` (with source artifact hash)
  is allowed for freezing an existing generic contract artifact;
- legacy `ContractV1`/`ContractV2` are fixture contracts: direct migration is
  rejected (`contract_invalid:legacy_ContractV2_requires_new_repair_contract_v1`);
  a human-authored `RepairContractV1` is required;
- `ContractBindingV1` is static-only and is rejected
  (`static_only_contract_binding:cannot_freeze_binding_as_contract`).

## 3. CaseSetV2 lifecycle

`CaseSetV2` fields: `schema_version = CaseSetV2`, `case_set_id =
cs_<16 hex>`, `case_set_version`, `supersedes_case_set_sha256`,
`binary_sha256`, `oracle_profile {profile_id, profile_version,
profile_sha256}`, `provenance {kind=general_upload|legacy_fixture_migration,
created_by=user|human_reviewer, created_at, review_record_sha256,
expectation_policy=user_supplied_or_human_approved_only,
policy_version=CaseSetLifecycleV1}`, `cases[]`, `policy_version`.

Per case: `case_id`, `category = valid|invalid|poc`, `input {argv, stdin
(null|{artifact_ref,sha256,size}), env, files[]}`, `expectation_provenance
{source=user_supplied|human_approved|legacy_frozen_human_approved, reference,
approved_by, approved_at}`, `expected_original`, `expected_candidate`.
Expected observations always declare `termination {exit_code, signal,
timed_out}` and declare the fields for every required profile check; fields
outside the profile scope are rejected (`oracle_scope_insufficient`).

Hashes:
- `case_set_sha256 = SHA-256("CaseSetV2\n" + canonical_json(case_set))`;
- `case_set_execution_sha256(case_set, profile)` projects cases to
  `RepairCaseSetV1` records (sorted by case_id). For `OracleExitV1` with
  simple exit-code expectations the example vector is
  `bdc44cb6af278ed703e69c6823bf9e0c235622081f999c18375fad34fc23b935` and matches
  `S1InputContextV1-example.json`. Extension profiles add their expectation
  fields to the projection.

Validation (`validate_case_set_semantics`):
- unique case ids; at least one `valid` and at least one `invalid`/`poc`;
- expectation source cannot be AI; `human_approved` requires approver/timestamp;
  `user_supplied` must not carry approval fields; migration-only source is
  rejected for `general_upload`;
- artifact refs equal `var/artifacts/sha256/<sha>`; relative safe paths; env
  key/value checks; input binding checks;
- conflicting expectations for the same input fail
  (`case_expectation_contradictory:same_input_different_expectation`);
- expectations must match the bound profile closure; the bound profile hash must
  equal the normative profile hash unless the profile document is supplied;
- version >= 2 requires predecessor hash and cannot supersede itself.

Legacy `CaseSetV1` migration (`migrate_legacy_case_set_v1`) returns
`{ok, case_set, errors, reason_codes}`:
- exit-only expectations migrate under `OracleExitV1`;
- any legacy `stdout`/`stderr` expectation under `OracleExitV1` is refused
  with `legacy_stdout_stderr_requires_output_oracle` (never silently
  dropped);
- under `OracleOutputV1`/`OracleIOV1` both streams must be declared for both
  original and candidate or migration refuses
  (`case_expectation_missing`);
- `crash_or_undefined` is refused as not deterministically representable;
- `stdin` string becomes a content-addressed artifact binding of its UTF-8
  bytes (`""` -> null); stdin/env legacy behaviour is documented in tests.

## 4. Oracle profiles and independent recomputation

| Profile | Extends | Required checks (closure) | not_checked |
|---|---|---|---|
| `OracleExitV1` | - | `exit_code`, `signal`, `timeout` | `stdout_bytes`, `stderr_bytes`, `file_outputs`, `side_effects`, `differential` |
| `OracleOutputV1` | ExitV1 | + `stdout_bytes`, `stderr_bytes` (exact raw base64 bytes, 4096 cap, truncated => unsupported) | `file_outputs`, `side_effects`, `differential` |
| `OracleIOV1` | OutputV1 | + `file_outputs` (exact workdir set, no traversal/undeclared files) | `side_effects`, `differential` |
| `OracleSideEffectV1` | ExitV1 | + `side_effects` (exact declared multiset) | `stdout_bytes`, `stderr_bytes`, `file_outputs`, `differential` |
| `OracleDifferentialV1` | ExitV1 | + `differential` (valid preserve original; invalid/PoC expected differs from original and candidate matches expected) | `stdout_bytes`, `stderr_bytes`, `file_outputs`, `side_effects` |

Normative profile hashes (version 1):
`OracleExitV1` `747843ec...`, `OracleOutputV1` `b8d4920b...`,
`OracleIOV1` `270f34f5...`, `OracleSideEffectV1` `a5efa24a...`,
`OracleDifferentialV1` `4c741c5e...` (full vectors in tests). Profile hash:
`oracle_profile_sha256 = SHA-256("OracleProfileV1\n" + canonical_json(profile))`.

- `validate_oracle_profile(profile, require_normative=True)` validates
  inheritance closure, comparison rules, explicit determinism declarations and
  equality to the registered normative document;
- declared tolerance/fixed seed/fixed clock/retry policies fail closed as
  unsupported; any non-normative profile cannot validate an oracle;
- `compose_oracle_profiles(profiles)` unions required checks, reports
  conflicting rules for the same check and returns `valid=false` on conflicts;
- legacy oracles are not accepted (`legacy_oracle_compatible = false`).

`OracleObservationV1` records raw observations per case: `case_id`,
`exit_code`, `signal`, `timed_out`, base64 `stdout_b64`/`stderr_b64`,
truncation flags, optional `files` and `side_effects`; top-level binds
`role`, `binary_sha256`, `case_set_sha256`, `oracle_profile_sha256`,
`verifier_version`, `observed_at`. Content hash domain:
`OracleObservationV1`.

`recompute_oracle_validation(profile, contract, case_set, original_observation,
*, contract_sha256, contract_freeze_sha256=None, job_request_fingerprint=None,
verifier_id, verifier_version, validated_at)` produces
`OracleValidationRecordV1`:
- `valid`: profile supported, expectations consistent, original observation
  matches expected original under all required checks, no contradictions;
- `invalid` + `oracle_invalid` (+ `oracle_original_mismatch` or
  `oracle_contradictory`): original behaviour mismatch, contradictory expected
  expectations, vacuous differential scope, uncovered expectations, non-normative
  profile. Candidate MUST NOT be rejected on this basis;
- `not_run`: missing observation, binding mismatch, missing/extra observation
  cases, input integrity failure;
- `unsupported`: required check could not be evaluated (for example truncated
  output).
Record hash: `oracle_validation_record_sha256 = SHA-256("OracleValidationRecordV1\n"
+ canonical_json(record))`.

`recompute_candidate_verification(profile, contract, case_set,
original_observation, candidate_observation, oracle_validation_record, *,
candidate_sha256)` returns `{status, reason_codes, oracle_validation_status,
required_checks, supported_checks, unsupported_checks, failed_checks,
not_checked, cases[], bindings}`. It passes only if the validation record is
valid and bound, every observation binding matches, every required check is
supported and every case passes. Truncated output, missing file/side-effect
observation, missing expectations or unsupported checks yield
`unsupported`/`not_run`, never `passed`. Invalid oracle yields
`not_run` with `oracle_invalid`.

## 5. Execution admission gate (P0-5 policy)

`evaluate_execution_gate(job=None, contract_binding_only=False,
binary_is_supported_elf=None, requirements_draft=None, contract=None,
contract_artifact_bytes=None, contract_freeze=None, case_set=None,
oracle_profile=None, oracle_validation_record=None, strategy_sha256=None,
strategy_approval=None, job_request_fingerprint=None,
current_bindings=None) -> {state, executable, reason_codes, errors}`

States and transitions (explicit, validated):

| State | Meaning | executable |
|---|---|---|
| `admitted_static` | job accepted with `ContractBindingV1` or analysis-only admission; static-only, never promoted | false |
| `needs_contract` | missing/invalid/invalidated/stale requirements draft, contract, freeze or binding | false |
| `needs_cases` | missing/invalid/stale CaseSetV2 or contract/case binding mismatch | false |
| `needs_requirements` | contradictory/unapproved draft, missing oracle profile, oracle/expectation mismatch, oracle scope insufficient, invalid oracle validation record, non-Exit profile not projectable to V1, invalid oracle record bindings | false |
| `unsupported` | unsupported ELF/admission or unsupported oracle validation record | false |
| `ready_for_authoring` | frozen contract + cases + oracle statically valid and projectable; no strategy yet | false |
| `strategy_pending_review` | strategy present without current approval, or approval bound to different strategy/job fingerprint | false |
| `approved` | all frozen inputs valid, approval current, no invalid oracle record | **true** |

`execution_gate_allows_execution(gate)` is true only for
`state == "approved" and executable == true`. Jobs, the runner/facade and the
GUI MUST NOT dispatch authoring/execution without an approved gate result (or,
for authoring, without the frozen contract/cases/oracle/case-set bindings
produced by the gate). Missing/contradictory requirements, stale/invalidated
freezes, unapproved strategies and invalid oracle records can never reach
execution as valid.

## 6. S1InputContextV1 projection and exact handoff

`project_case_set_to_s1_cases(case_set, profile) -> {case_set_sha256,
valid_case_ids, records}`:
- validates CaseSetV2, requires `OracleExitV1` and simple exit-code candidate
  expectations (`exit_code` int, `signal` null, `timed_out` false);
- otherwise raises `ValueError` with
  `oracle_profile_requires_v2_execution` or
  `case_expectation_not_projectable_to_s1_context_v1` - no silent downgrade;
- each projected record includes `raw_artifact` whose bytes are the canonical
  JSON of `{case_id, kind, input, expectation}` with
  `artifact_ref = var/artifacts/sha256/<sha>`, size and sha256, plus
  `canonical_sha256` computed with the existing `RepairCaseSetV1` rule;
- for the example CaseSetV2 the block's `case_set_sha256` equals the
  existing WS2b-0 vector `bdc44cb6...` and fields match
  `S1InputContextV1-example.json`.

Jobs/WS2b-3 handoff: build context using the frozen contract bytes (exact
`contract_sha256`), contract freeze, draft, CaseSetV2 + profile, and
`project_case_set_to_s1_cases`; require gate `approved`; run execution;
then map the result with ADR-0015 `map_s1_execution_result_to_outcome_v2`
supplying the frozen V2 artifacts and the Verify verdict hash. No pipeline code
is changed in this PR.

## 7. Exact reference API (module:contract)

`schemas/lifecycle_semantics.py`:
`contract_artifact_sha256`, `contract_draft_sha256`, `contract_freeze_sha256`,
`validate_contract_draft_semantics`, `draft_freeze_readiness_errors`,
`validate_contract_freeze_semantics`, `invalidate_contract_freeze`,
`detect_contract_freeze_staleness`, `validate_case_set_semantics`,
`migrate_legacy_case_set_v1`, `project_case_set_to_s1_cases`,
`evaluate_execution_gate`, `execution_gate_allows_execution`,
`validate_oracle_validation_record_bindings`.

`schemas/oracle_semantics.py`:
`canonical_json`, `domain_sha256`, `get_normative_profile`,
`normative_profiles`, `validate_oracle_profile`, `compose_oracle_profiles`,
`oracle_profile_sha256`, `oracle_observation_sha256`,
`oracle_validation_record_sha256`, `case_set_sha256`,
`validate_case_expectations_coverage`, `case_set_execution_sha256`,
`project_case_set_execution_records`, `s1_context_projection_errors`,
`recompute_oracle_validation`, `recompute_candidate_verification`.

## 8. Compatibility and migration summary

| Existing object | Status | Rule |
|---|---|---|
| `RepairContractV1` | unchanged | content contract consumed by new freeze record; existing examples/tests untouched |
| `ContractBindingV1` | unchanged | static-only; never promoted or frozen as executable contract |
| `ContractV1` / `ContractV2` | unchanged | legacy fixture contracts; never relabelled RepairContractV1; human-authored new generic contract required |
| `CaseSetV1` | unchanged | fixture path; migration helper to CaseSetV2 refuses silent stdout/stderr changes |
| `S1InputContextV1` / `S1ExecutionResultV1` | unchanged | exit-only V1 execution context/result; OutcomeV2 mapping in ADR-0015 |
| `OracleExitV1` | new | current generic S1 scope; stdout/stderr not judged; legacy output checks require explicit OracleOutputV1/IOV1 |

## 9. Gaps and unresolved dependencies

- M3 Verify must implement independent oracle recomputation equivalent to
  `oracle_semantics.py` and persist `OracleValidationRecordV1` (not in this
  PR).
- M2 Jobs/GUI/facade must persist frozen lifecycle artifacts and call the gate /
  projection (not in this PR).
- Non-Exit profiles, non-simple signal/timeout candidate expectations and
  composition require a reviewed V2 execution path before the gate can approve
  them; they are rejected by the current V1 projection.
- M4 Authoring interface consumes the frozen gate/context; it must not write
  requirements, expectations, cases, oracle or claims.
- CapabilityProfileV1 hashes are optional in OutcomeV2 until WS4 defines that
  artifact; verified scope lists capability when available.
