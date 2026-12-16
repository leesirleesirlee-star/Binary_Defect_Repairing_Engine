# ADR 0014 - RepairContract, CaseSet and Oracle lifecycle and profiles

- **Status:** proposed, 2026-12-16 (P0-5 contract freeze; module:`contract`)
- **Date:** 2026-12-16
- **Deciders:** approval pool M1 (@leesirleesirlee-star), M3 (@chenfanaichifan), M4 (@hxw64), M5 (@lyz200807); any ONE APPROVED review satisfies the formal gate for this module:contract PR. M2 (@huajinyao) is implementer/ordinary reviewer, not a code owner.
- **Related:** ADR-0012 (RepairJobV1), ADR-0013 (RepairContractV1 / S1InputContextV1 / S1ExecutionResultV1), plan/36 (legacy API compatibility boundary), plan/37 P0-5, Charter V2.0.1 §3.2, §3.4, §7.9, P0-5, §8 rule 13.
- **Companions:** `schemas/RepairContractDraftV1.schema.json`,
  `schemas/RepairContractFreezeV1.schema.json`, `schemas/CaseSetV2.schema.json`,
  `schemas/OracleProfileV1.schema.json`, `schemas/OracleObservationV1.schema.json`,
  `schemas/OracleValidationRecordV1.schema.json`, reference semantics
  `schemas/lifecycle_semantics.py` and `schemas/oracle_semantics.py`,
  examples under `schemas/examples/`, tests under `tests/contract/`, and the
  handoff document `docs/interfaces/contract-caseset-oracle-lifecycle-v1.md`.
  Outcome/claim mapping and the post-verification evidence-bundle naming
  decision are in ADR-0015.

## 1. Context

Charter V2.0.1 P0-5 requires the lifecycle of RepairContract, CaseSet and Oracle
Profile to be frozen, with explicit separation of user requirements, AI
suggestions and human-approved expectations, and with a policy that missing or
contradictory requirements cannot reach execution as valid. Existing WS2b-0
models on main are frozen and must not be replaced destructively:

- `RepairContractV1` is a complete frozen contract artifact (binary + case-set
  hashes, allowed edits, repair policy, stated criteria, site binding,
  criteria source). It has no creation/review/freeze record, no version chain,
  no invalidation record and no separation of user requirements from AI
  suggestions.
- `CaseSetV1` is fixture-oriented (`schema_version: 1`, `fixture_id`) and
  stores raw expected strings; it has no general-upload identity, per-case
  expectation provenance, oracle profile binding or execution-projection hash.
- `ContractBindingV1` is only a static-admission hash binding; P0-5 says it must
  never be silently promoted to an executable contract.
- `S1InputContextV1` and current generic `BehaviourProofV1` judge exit code,
  signal and timeout only; stdout/stderr are recorded but not judged. Legacy
  V0-V5 oracles judged stdout/stderr. Reusing the old result names or silently
  inheriting stdout/stderr checks would misstate proof scope.
- There is no versioned oracle profile, no oracle-validity precheck record and
  no independent recomputation of extension-profile checks (output bytes, files,
  side effects, differential behaviour).

This ADR freezes the lifecycle, hashes, versions, invalidation, migration and
oracle semantics; ADR-0015 freezes `RepairJobOutcomeV2` and the claim/release
mapping. No runtime service, guest or engine code is changed by this PR. Jobs,
Verify and Fixture owners receive a normative interface and reference
semantics to implement against.

## 2. Decision

### 2.1 Three authority classes (never merged)

`RepairContractDraftV1` keeps three separate arrays with immutable authority
labels:

| Class | Field | Authority label | Binding? |
|---|---|---|---|
| User requirement | `user_requirements[]` | `user_requirement` | Submitted need; must be addressed by a human-approved expectation before freeze |
| AI suggestion | `ai_suggestions[]` | `non_binding_suggestion` | Never binding; carries model/prompt/response provenance; may only become an expectation through explicit human approval |
| Human-approved expectation | `human_approved_expectations[]` | `human_approved` | The only class that binds after freeze; requires criterion, statement, `derived_from` (user requirement or AI suggestion), approver, timestamp and rationale |

Deterministic semantic validation (`validate_contract_draft_semantics`)
requires: unique ids; non-empty user requirements and approved expectations;
every user requirement addressed by at least one approved expectation; no
approved expectation derived from an unknown source; AI suggestions never carry
binding authority; no duplicate/conflicting criteria (same criterion with
different statement is `requirements_contradictory`); review status
`approved_for_freeze` only with a review record sha and at least one approving
reviewer and no rejecting reviewer; and `semantic_validation.status = passed`
only with zero content errors. `draft_freeze_readiness_errors` additionally
requires passed deterministic validation, approved review and a non-null
`case_set_sha256`.

### 2.2 RepairContract freeze, hash, version, invalidation, migration

`RepairContractV1` remains the frozen content contract. `RepairContractFreezeV1`
is its immutable lifecycle record:

- binds `contract_sha256` (SHA-256 of the exact frozen `RepairContractV1`
  artifact bytes, matching existing `S1InputContextV1.contract.sha256`),
  `contract_id`, `contract_version`, `binary_sha256`, the CaseSetV2 content hash
  `case_set_sha256`, the `RepairCaseSetV1` execution projection hash
  `execution_case_set_sha256` (the value `RepairContractV1.case_set_sha256`
  and `S1InputContextV1.cases.case_set_sha256` carry), the OracleProfileV1
  binding (id/version/hash), the requirements draft hash, human freeze review
  record and semantics/policy versions;
- `excluded_criteria` is the only way to scope out a machine-readable stated
  criterion that the bound oracle does not check (for example
  `stated_criteria.expected_invalid_stderr` under `OracleExitV1`). It requires
  criterion, rationale, approver and timestamp. Omitting a declared uncovered
  criterion yields `oracle_scope_insufficient`; waiving a covered or undeclared
  criterion is invalid. Nothing is silently dropped;
- `lifecycle_state` is `frozen` or `invalidated`. Frozen records carry
  `invalidated = null`. Invalidation creates a new immutable record via
  `invalidate_contract_freeze` that binds the prior record hash in
  `invalidated.invalidates_freeze_sha256` with reason code, changed artifact and
  optional replacement contract hash; the original frozen bytes are untouched;
- revisions increment `contract_version` and require
  `supersedes_contract_sha256` and `supersedes_contract_version = version - 1`;
  version 1 cannot supersede anything; predecessor hash cannot equal the new
  contract hash;
- `detect_contract_freeze_staleness` returns `binary_changed`,
  `contract_changed`, `case_set_changed`, `oracle_profile_changed`,
  `requirements_changed` or `approval_revoked` whenever current bindings differ
  from the frozen record;
- migration: an existing `RepairContractV1` artifact may be frozen under
  lifecycle policy (`migrated_from.source_schema = RepairContractV1`). Legacy
  `ContractV1`/`ContractV2` are fixture-adapter contracts and cannot be directly
  relabelled; they require a human-authored `RepairContractV1`.
  `ContractBindingV1` is static-only and cannot be frozen or promoted.

### 2.3 CaseSetV2: creation, hash, version, provenance, migration

`CaseSetV2` is the general-upload frozen case set; legacy `CaseSetV1` stays
untouched for the fixture path. It declares `case_set_id`,
`case_set_version`, optional predecessor hash, `binary_sha256`, the bound
`oracle_profile` ref, provenance (`kind`, `created_by`, `created_at`,
`review_record_sha256`, `expectation_policy`,
`policy_version = CaseSetLifecycleV1`), and `cases[]`.

- Content hash: `SHA-256("CaseSetV2\n" + canonical_json(document))`.
- Execution projection: `case_set_execution_sha256` projects cases to
  `RepairCaseSetV1` records. For `OracleExitV1` with simple exit-code
  expectations it equals the existing WS2b-0 hash
  (`bdc44cb6...` vector in the example); extension profiles extend the
  projection `expectation` with their own expectation fields. The projection
  hash is what `RepairContractV1.case_set_sha256` and `S1InputContextV1`
  carry.
- Every case has `category` (`valid`, `invalid`, `poc`), input
  (argv/stdin artifact binding/env/input files with content-addressed refs),
  `expectation_provenance` (`user_supplied`, `human_approved`, or
  migration-only `legacy_frozen_human_approved`; AI-authored expectations are
  rejected), `expected_original` and `expected_candidate`.
- Executable frozen sets require at least one valid case and at least one
  invalid or PoC case, unique case ids, no duplicate/conflicting input
  expectations, and expectations that exactly cover the bound profile's
  required checks. Declaring an expectation outside the profile scope (for
  example `stdout_b64` under `OracleExitV1`) is rejected as
  `oracle_scope_insufficient`; legacy stdout/stderr checks are not inherited
  silently.
- Legacy `CaseSetV1` migration (`migrate_legacy_case_set_v1`) never silently
  drops stdout/stderr: legacy stdout/stderr expectations under `OracleExitV1`
  are refused with `legacy_stdout_stderr_requires_output_oracle`; under
  `OracleOutputV1`/`OracleIOV1` both streams must be explicitly declared for
  original and candidate, else `case_expectation_missing`; `crash_or_undefined`
  is refused as not deterministically representable.
- Version revision rules mirror the contract: version 1 has no predecessor;
  version >= 2 requires a predecessor hash; self-supersession is rejected.

### 2.4 OracleProfileV1 and OracleExitV1

Five normative profiles are registered at version 1
(`schemas/oracle_semantics.py`): `OracleExitV1`, `OracleOutputV1`,
`OracleIOV1`, `OracleSideEffectV1`, `OracleDifferentialV1`. Profile documents
carry `oracle_family = generic_s1`, `legacy_oracle_compatible = false`,
inheritance, own checks, required-check closure, comparison rules and explicit
determinism declarations (randomness, clock/timezone, environment, filesystem,
retry, tolerance). Legacy oracles are not accepted as `OracleProfileV1`.

- **OracleExitV1** is the current generic S1 behaviour scope: `exit_code`,
  `signal`, `timeout` only. stdout/stderr are recorded in observations but
  are `not_checked`; file outputs, side effects and differential checks are
  also `not_checked`. A verified scope under this profile must say so.
- **OracleOutputV1** extends ExitV1 with exact raw stdout/stderr byte checks
  (`raw_bytes_base64`, no normalization, capture limit 4096 bytes, truncated
  captures unsupported, never passed).
- **OracleIOV1** extends OutputV1 with exact workdir output file set checks
  (relative paths only, no traversal, no undeclared files, file sha256/size and
  directory shape).
- **OracleSideEffectV1** extends ExitV1 with the exact declared side-effect
  multiset (declared kinds, targets, counts; undeclared effects fail).
- **OracleDifferentialV1** extends ExitV1 with scoped differential checks:
  valid cases must preserve the original observation on the declared compare
  checks; invalid/PoC cases must match the frozen expected candidate AND the
  expected candidate must differ from expected original (vacuous scope is
  oracle-invalid).
- Unexecuted or unsupported checks stay `not_run`/`unsupported`; an
  unsupported required check can never produce a pass.
- Composition (`compose_oracle_profiles`): required checks are the union;
  identical rules merge, differing rules for the same check conflict and fail
  closed; non-normative/tolerance/retry/randomness deviations fail closed.
- Determinism: undeclared non-determinism fails schema; declared tolerances,
  fixed seeds, fixed clocks or retries are rejected as unsupported by the
  reference recomputation (fail closed, never auto-ignored). Any profile not
  equal to a registered normative document is rejected.

### 2.5 Independent oracle recomputation and validity precheck

`schemas/oracle_semantics.py` is the reference for M3's implementation:

- `recompute_oracle_validation(profile, contract, case_set, original_observation, ...)`
  produces `OracleValidationRecordV1`. It checks profile normativity, case-set
  expectation coverage, contract/case-set/oracle/observation bindings, then
  confirms the **original** observation matches expected original behaviour for
  every required check. A mismatch yields `status = invalid` with
  `oracle_invalid` + `oracle_original_mismatch` and contradictions.
  Missing/inconsistent observations or bindings yield `status = not_run` with
  `input_integrity_failed`/`oracle_validation_missing` - infrastructure
  failures are never classified as oracle-invalid or candidate failures.
- `recompute_candidate_verification(...)` requires a valid validation record
  bound to the same inputs, validates candidate observation bindings and every
  required check, and returns passed/failed/unsupported/not_run/uncertain. It
  returns passed only when every required check is supported and passes; a
  truncated output, missing file observation, absent side-effect observation or
  absent expectation yields unsupported, never passed.
- M3 Verify MUST implement equivalent recomputation; storing a frozen oracle
  does not make it valid. Before judging a candidate, the verifier MUST obtain
  the original observation and record the validity precheck. If the oracle is
  invalid, contradictory or inconsistent with original behaviour, the outcome is
  `NEEDS_REQUIREMENTS` with reason code `oracle_invalid` and the candidate
  MUST NOT be marked rejected.

### 2.6 Execution admission gate (P0-5)

`evaluate_execution_gate` returns one explicit state and
`executable` boolean:

`admitted_static`, `needs_contract`, `needs_cases`, `needs_requirements`,
`unsupported`, `ready_for_authoring`, `strategy_pending_review`, `approved`.

Only `state = approved` with `executable = true` permits execution
(`execution_gate_allows_execution`). Rules:

- a job admitted with `ContractBindingV1` (or analysis-only admission) stays
  `admitted_static`; it is never promoted to a RepairContractV1 execution;
- missing draft/contract/freeze -> `needs_contract`; missing case set ->
  `needs_cases`; missing oracle profile -> `needs_requirements`;
- contradictory/unapproved/not-ready draft, missing exclusion waiver, oracle
  profile/expectation mismatch, tampered freeze/contract/case/oracle hashes ->
  `needs_requirements` or `needs_cases` (never approved);
- an invalidated or stale freeze -> `needs_contract` with
  `contract_invalidated`/`contract_stale` + `artifact_binding_mismatch`;
- an invalid oracle-validation record -> `needs_requirements` with
  `oracle_invalid`; an unsupported record -> `unsupported`; a missing one blocks
  execution as `needs_requirements` once supplied as non-valid;
- non-ExitV1 profiles or expectations not projectable to the exit-only
  `S1InputContextV1` are not executable through the existing V1 path
  (`oracle_profile_requires_v2_execution` / `case_expectation_missing`); a
  future V2 execution path must bind them explicitly;
- strategy absent -> `ready_for_authoring`; strategy present without current
  approval -> `strategy_pending_review` (`strategy_approval_missing` or
  `strategy_approval_stale` when the strategy hash or job request fingerprint
  differs); approved + valid frozen inputs + valid/absent oracle validation
  record -> `approved`.

### 2.7 S1InputContextV1 handoff

`project_case_set_to_s1_cases(case_set, profile)` builds the exact
`S1InputContextV1.cases` block for `OracleExitV1` with simple exit-code
expectations. For the example CaseSetV2 it reproduces the existing
`case_set_sha256 = bdc44cb6...`, case ids/kinds/inputs/expectations and
canonical case hashes; raw case artifacts are deterministically defined as
canonical JSON of the projected record. Extension profiles or expected
signal/timeout raise `ValueError` instead of downgrading silently. Jobs/WS2b-3
must use this projection plus the frozen contract/freeze/requirements/oracle
bindings, and must refuse execution unless `evaluate_execution_gate` returns
`approved/executable`.

## 3. Alternatives rejected

1. **Extend RepairContractV1 in place** - rejected: it is frozen and consumed by
   main's tests/examples; a destructive change would invalidate existing
   evidence and break legacy compatibility.
2. **Reuse CaseSetV1 fields for general uploads** - rejected: fixture-only shape,
   no provenance or oracle binding, raw stdout/stderr expectations would be
   silently ignored by the exit-only proof.
3. **Treat frozen oracle as valid** - rejected by Charter §7.9: oracle validity
   requires original-observation precheck; frozen means immutable, not correct.
4. **Let oracle profile inherit legacy stdout/stderr** - rejected: current
   generic S1 proof scope is exit/signal/timeout only; extension profiles must
   be opted into explicitly with their own expectations and recomputation.
5. **Promote ContractBindingV1 automatically** - rejected by P0-5: static
   admission is not repair support or contract execution.

## 4. Consequences

- Positive: missing/contradictory/stale/unapproved requirements fail before
  execution; every frozen artifact has a content hash, version and invalidation
  path; oracle scope and extension checks are explicit and independently
  recomputable; existing V1 schemas/examples remain valid and unchanged.
- Negative / follow-ups (not in this PR): M3 must implement independent
  recomputation equivalent to `oracle_semantics.py` and persist
  `OracleValidationRecordV1`; M2 Jobs/GUI must call the gate and persist freeze/
  draft/case-set/oracle artifacts; extension profiles need a reviewed V2
  execution/verification path before they can reach `approved`; M4 authoring
  consumes only frozen context/proposal services and never writes requirements,
  cases or oracle; evidence ledger numbers are unchanged (no new repair claim).
- Interface handoff: `docs/interfaces/contract-caseset-oracle-lifecycle-v1.md`.

## 5. Affected artifacts and owners

- Contract / schema: `schemas/RepairContractDraftV1.schema.json`,
  `schemas/RepairContractFreezeV1.schema.json`, `schemas/CaseSetV2.schema.json`,
  `schemas/OracleProfileV1.schema.json`,
  `schemas/OracleObservationV1.schema.json`,
  `schemas/OracleValidationRecordV1.schema.json`,
  `schemas/lifecycle_semantics.py`, `schemas/oracle_semantics.py`, examples,
  tests under `tests/contract/test_contract_lifecycle_v2.py` and
  `tests/contract/test_oracle_profiles_v2.py`. Existing schemas untouched.
- Fixture / corpus: unchanged.
- Verdict vocabulary: unchanged for V1; `RepairJobOutcomeV2` in ADR-0015.
- Module paths (`modules.json`): `schemas/`, `docs/interfaces/`,
  `docs/adr/`, `tests/contract/` (module `contract`).
- Codeowners: approval pool M1/M3/M4/M5 (any ONE APPROVED review).

## 6. Links

- Issue: #279 (Contract / CaseSet / Oracle lifecycle and RepairJobOutcomeV2 mapping)
- Plan: plan/37 P0-5; plan/36; Charter V2.0.1 §3.2, §3.4, §3.5, §7.9, P0-5, §8
- Gate record: none yet (proposed; M1/M3/M4/M5 approval required; M2 does not self-approve)
