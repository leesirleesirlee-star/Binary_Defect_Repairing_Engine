# ADR 0015 - RepairJobOutcomeV2 status domains, claim authority, mappings and post-verification evidence naming

- **Status:** proposed, 2026-12-16 (P0-5 contract freeze; module:`contract`)
- **Date:** 2026-12-16
- **Deciders:** approval pool M1 (@leesirleesirlee-star), M3 (@chenfanaichifan), M4 (@hxw64), M5 (@lyz200807); any ONE APPROVED review satisfies the formal gate for this module:contract PR. M2 (@huajinyao) is implementer/ordinary reviewer, not a code owner.
- **Related:** ADR-0012, ADR-0013, ADR-0014 (lifecycle/oracle), plan/37 P0-5/§3D/§8 failure table, Charter V2.0.1 §3.5, §3.6, §7.9, P0-5, P0-9, §8 rules 4, 13, 16.
- **Companions:** `schemas/RepairJobOutcomeV2.schema.json`,
  `schemas/RepairVerificationEvidenceBundleV1.schema.json`,
  `schemas/RepairReleaseEnvelopeV1.schema.json`,
  `schemas/outcome_semantics.py`, examples, tests under
  `tests/contract/test_outcome_v2_mapping.py`, and
  `docs/interfaces/repair-job-outcome-v2.md`.

## 1. Context

Existing result models are frozen and heterogeneous:

- `S1ExecutionResultV1` has one `claim_status` (`not_run`/`unverified`/`verified`)
  and binds binary/case-set/contract/strategy/candidate/manifest/compliance/
  behaviour hashes. It has no oracle profile or oracle-validity precheck, no
  `REJECTED` attribution, no `BUDGET_EXHAUSTED`/`NEEDS_REQUIREMENTS`/
  `UNCERTAIN`, no separate job/finding/repair/release domains, and was written
  by the S1 service rather than signed by Verify.
- Legacy `VerdictV1` (V0-V5 oracles judging stdout/stderr) and `RepairJobV1`
  remain in use for the frozen fixture/demo path and must stay readable.
- Charter §3.5 requires separate status domains (Job, Finding, Repair,
  Verification, Claim, Release), `artifact_kind` and `verified_scope`,
  verifier-only claim writing/signing, distinct failure attribution and the
  `BINARY_REPAIR_VERIFIED`/`MITIGATION_VERIFIED` labels.
- F2 naming collision reported by the Charter #275 crosswalk: main already uses
  `RepairEvidenceBundleV1` as the **input-evidence canonical hash domain**
  (`pipeline/jobs/canonical.py`, `RepairJobV1.provenance.evidence_bundle_sha256`,
  request fingerprint, ADR-0012), while Charter §3.6 uses the same name for the
  immutable **post-verification** bundle, and the legacy console
  `EvidenceBundleV1` is a third object. The issue #286 implementation is blocked
  until this is decided.

## 2. Decision - RepairJobOutcomeV2

`schemas/RepairJobOutcomeV2.schema.json` (title and `schema_version =
"RepairJobOutcomeV2"`) is an additive unified outcome next to the untouched V1
models. It contains:

- `artifact_kind`: `binary_repair` | `runtime_mitigation`;
- `job`: `job_id`, `intake_mode`, `request_fingerprint`, coarse `status`
  (`queued`|`running`|`completed`|`failed`|`cancelled`), explicit P0-5
  `lifecycle_state` (`admitted_static`, `needs_contract`, `needs_cases`,
  `needs_requirements`, `unsupported`, `ready_for_authoring`,
  `strategy_pending_review`, `approved`, `executing`, `completed`, `failed`,
  `cancelled`) and status/`reason_codes`;
- `bindings`: single hash authority for `binary_sha256`,
  `input_evidence_bundle_sha256` (existing input-evidence domain, nullable),
  `contract_sha256`, `contract_freeze_sha256`, `requirements_draft_sha256`,
  `verification_evidence_bundle_sha256` (post-verification bundle, nullable
  until frozen; required for verified), `case_set_sha256`,
  `execution_case_set_sha256`, `oracle_profile_sha256`,
  `oracle_validation_record_sha256`, `strategy_sha256`, `candidate_sha256`,
  `mitigation_artifact_sha256`, `edit_manifest_sha256`,
  `behaviour_proof_sha256`, `compliance_proof_sha256`,
  `backend_specific_proof_sha256`, `capability_profile_sha256`;
- `finding`: `hypothesis`|`confirmed`|`refuted`|`needs_requirements`|`unsupported`;
- `repair`: `not_started`|`candidate_generated`|`exhausted`|`blocked`;
- `verification`: `status` (`not_run`|`passed`|`failed`|`unsupported`|`uncertain`),
  oracle profile id/version, `oracle_validation_status`
  (`not_run`|`valid`|`invalid`|`unsupported`), oracle validation reason codes,
  `required_checks`, `unsupported_checks`, `not_checked`, and proof entries
  `{behaviour, compliance, backend_specific}` each with `required` and
  `status` (`not_run`|`passed`|`failed`|`unsupported`|`uncertain`);
- `claim`: `status` (`verified`|`rejected`|`unverified`|`unsupported`|
  `not_run`|`uncertain`|`budget_exhausted`|`needs_requirements`),
  `reason_codes`, `verification_label`, `verified_scope`, `writer`
  (`verify`|`jobs`), `signed_by_verify`, `verdict_record_sha256`;
- `release`: `status` (`not_requested`|`approval_pending`|`staged`|
  `released`|`rolled_back`), `release_envelope_sha256`, `reason_codes`;
- `mapped_from`: null or `{source_schema: S1ExecutionResultV1|VerdictV1,
  source_sha256, source_status}` preserving versioned migration provenance.

Lowercase wire values map to the Charter's upper-case labels
(`NOT_RUN`, `UNCERTAIN`, `BUDGET_EXHAUSTED`, `REJECTED`, `UNVERIFIED`,
`NEEDS_REQUIREMENTS` + `ORACLE_INVALID`).

### 2.1 Verifier-only verified claim

- `writer = verify` requires `signed_by_verify = true` and a non-null
  `verdict_record_sha256`. `writer = jobs` requires
  `signed_by_verify = false` and `verdict_record_sha256 = null`.
- A `verified` claim is valid only with `writer = verify` (Jobs may aggregate
  non-verified claims only; it can never write or sign `verified`), job
  `completed` + `request_fingerprint`, `verification.status = passed`,
  `oracle_validation_status = valid`, `unsupported_checks = []`, matching
  `verification_label` (`BINARY_REPAIR_VERIFIED` for `binary_repair`,
  `MITIGATION_VERIFIED` for `runtime_mitigation`), a matching
  `verified_scope`, `both_proofs_passed` in `reason_codes` with no other
  reason codes except `candidate_generated`, and every required binding
  non-null.
- `binary_repair` verified requires required proofs `behaviour` and
  `compliance` passed with bound hashes, plus `strategy`, `candidate`,
  `edit_manifest`, `execution_case_set`, `contract`, `contract_freeze`,
  `requirements_draft`, `case_set`, `oracle_profile`,
  `oracle_validation_record` and `verification_evidence_bundle` bound, and
  forbids `mitigation_artifact_sha256`.
- `runtime_mitigation` verified requires `backend_specific` proof passed with
  bound hash and `mitigation_artifact_sha256`; `behaviour`/`compliance` required
  flags are false and must be `not_run`; candidate/edit-manifest/behaviour/
  compliance proof bindings must be null so runtime mitigation cannot enter the
  binary-repair verified denominator.
- Any proof with status `passed` or `failed` requires a non-null proof hash and
  `oracle_validation_status = valid`; `not_run` requires a null hash.
- Verification status is derived from oracle validation status, proof statuses
  and unsupported checks; inconsistent records fail semantic validation.
- `verified` implies non-null `verified_scope`: `scope_label = "VERIFIED within
  declared scope"`, artifact_kind, optional capability profile, contract/freeze/
  case-set/execution-case-set hashes, oracle profile id/version/hash,
  `verification_profiles`, `required_checks`, empty `unsupported_checks`,
  `not_checked`, `excluded_criteria` (human-approved waivers from the contract
  freeze) and `limitations`. `OracleExitV1` verified scope therefore always
  records `stdout_bytes` and `stderr_bytes` as not checked.

### 2.2 Failure attribution (closed)

| Condition | Required claim status and shape |
|---|---|
| valid oracle + candidate regression or security condition unmet (a required proof failed with bound hash) | `rejected`; verification `failed`; `behaviour_failed`/`compliance_failed`/`backend_specific_failed`; never `both_proofs_passed` |
| missing required proof | `unverified` (verification `not_run`/`uncertain`; if verification `passed` and claim is unverified, only missing-authority/evidence/scope/signature reasons are allowed) |
| Guest cannot start / environment or attestation untrusted / input integrity failed | `unverified`/`uncertain`, job `failed` where execution failed; never rejected/verified |
| verifier crash / result unconfirmed / proof binding mismatch | `uncertain` with verification `uncertain`; never verified |
| oracle invalid, self-contradictory, expectation-uncovered or inconsistent with original observation | `needs_requirements` with reason `oracle_invalid` (plus detail), verification `not_run`, all candidate proofs `not_run`; candidate MUST NOT be `rejected` |
| missing/contradictory/unapproved requirements, contract, cases or oracle profile before execution | `needs_requirements` (or `unsupported` for unsupported ELF/environment), job `queued`, verification `not_run`, lifecycle in needs_* state, no candidate/proof hashes |
| search or verification budget exhausted | `budget_exhausted` with budget reason; verification `not_run`/`uncertain`; repair `exhausted`; never rejected/verified |
| required check unsupported | `unsupported`; verification `unsupported` or pre-execution boundary `unsupported`; never verified |
| static-only `ContractBindingV1` job | `not_run` with `static_only_contract_binding`; job queued, lifecycle `admitted_static`; never verified |
| legacy replay / verdict | `legacy_result_not_generic_proof`; never a generic `verified` |

`release` is independent: non-`not_requested` statuses require a verified
claim and a non-null `release_envelope_sha256`; release never modifies the
claim or evidence bundle.

### 2.3 Versioned mappings

**S1ExecutionResultV1 -> RepairJobOutcomeV2** (`map_s1_execution_result_to_outcome_v2`):

- source record is validated with the existing `validate_execution_result_semantics`
  (plus structural checks); an invalid/self-contradictory source raises
  `OutcomeMappingError`; it is never repaired or coerced into verified.
- The migration context may provide frozen `contract`, exact contract artifact
  bytes, `contract_freeze`, `requirements_draft`, `case_set`,
  `oracle_profile`, `oracle_validation_record`, original observation,
  request fingerprint, verification evidence bundle hash, input evidence bundle
  hash and capability profile. The V2 artifacts are validated; contract bytes,
  contract/freeze/draft/case-set/execution-case/oracle hashes are recomputed;
  when an original observation is supplied the validation record is
  independently recomputed and must match exactly.
- V1 `verified` maps to V2 `verified` ONLY if all V2 bindings are present and
  consistent, the oracle validation record is valid and bound, both proofs are
  passed with hashes, the strategy/candidate/manifest/proof hashes are bound,
  the request fingerprint and verification evidence bundle are present, and a
  Verify verdict hash (`verifier_verdict_sha256`) is supplied. The outcome
  binds that verdict, sets `writer = verify`, `signed_by_verify = true` and
  carries `mapped_from.source_status = "verified"`. Any missing/contradictory
  piece downgrades to a non-verified outcome with explicit reasons
  (`verdict_record_missing`, `evidence_bundle_missing`,
  `oracle_validation_missing`, `oracle_binding_mismatch`,
  `v2_binding_incomplete`, ...).
- V1 `unverified`: with a valid oracle validation record and a failed required
  proof bound by a hash, maps to `rejected` with verification `failed`; without
  a valid oracle validation record the same proof failure cannot be attributed
  and maps to `unverified`/`uncertain`; missing proofs map to `unverified`
  (`behaviour_missing`/`compliance_missing` as in V1); invalid oracle
  validation record maps to `needs_requirements` + `oracle_invalid`;
  unsupported compliance evidence maps to `unsupported`.
- V1 `not_run` maps to `not_run` with no oracle validation record bound;
  lifecycle defaults to `admitted_static` (or a supplied queued lifecycle
  state). `execution.status` maps `not_started -> queued`, `completed ->
  completed`, `failed -> failed`, `cancelled -> cancelled`.
- Existing V1 `S1ExecutionResultV1` records, schema and examples are untouched.

**Legacy VerdictV1 -> RepairJobOutcomeV2** (`map_legacy_verdict_v1_to_outcome_v2`):
`intake_mode = legacy_fixture_demo`, `mapped_from.source_schema = VerdictV1`
and the original label preserved in `source_status`. Legacy verdicts never
become generic verified: `verified_against_stated_criteria`/`rejected`/
`unverified` -> claim unverified with `legacy_result_not_generic_proof`;
`unsupported` -> unsupported; `error` -> uncertain; `not_run` -> not_run.
Legacy contract/case hashes are not promoted into RepairContractV1/CaseSetV2
slots. The legacy `VerdictV1` schema and fixtures remain untouched.

### 2.4 F2 naming/version decision (post-verification bundle and release)

| Object | Exact identity | Hash domain / schema | Notes |
|---|---|---|---|
| Input evidence (existing) | `RepairEvidenceBundleV1` | existing input-evidence canonical hash domain in `pipeline/jobs/canonical.py` | UNCHANGED. Remains `RepairJobV1.provenance.evidence_bundle_sha256` and part of the request fingerprint. Never reused for post-verification evidence |
| Post-verification immutable bundle | `RepairVerificationEvidenceBundleV1` | `schemas/RepairVerificationEvidenceBundleV1.schema.json`; hash `SHA-256("RepairVerificationEvidenceBundleV1\n" + canonical_json(bundle))` | New distinct schema id; frozen after a verified outcome; binds all frozen hashes/proofs/scope/verdict and opaque guest attestation/toolchain/analysis/provenance hashes; never contains release approval/signature/deployment |
| Release envelope | `RepairReleaseEnvelopeV1` | `schemas/RepairReleaseEnvelopeV1.schema.json`; hash `SHA-256("RepairReleaseEnvelopeV1\n" + canonical_json(envelope))` | Binds post-verification bundle hash, verifier verdict record hash, release-only human approval, release-purpose signature (separate key from verification signing), deployment record and rollback reference; never modifies the bundle or claim |
| Legacy console evidence | `EvidenceBundleV1` | `schemas/EvidenceBundleV1.schema.json` | UNCHANGED legacy report bundle; not used for post-verification evidence or input-evidence canonical hashing |

`RepairJobOutcomeV2.bindings` carries both `input_evidence_bundle_sha256`
(nullable; existing input-evidence hash) and
`verification_evidence_bundle_sha256` (post-verification bundle;
`build_verification_evidence_bundle`, `verification_evidence_bundle_sha256`,
`validate_verification_evidence_bundle_semantics`).
`RepairJobOutcomeV2.release.release_envelope_sha256` binds
`RepairReleaseEnvelopeV1`; `release_status` maps 1:1 to
`OutcomeV2.release.status`; helpers `release_envelope_sha256` and
`validate_release_envelope_semantics(envelope, bundle=None, outcome=None)`.
Context validation of a verified outcome accepts/validates both artifacts when
supplied and requires the verification evidence bundle for verified outcomes.
The bundle does not bind the mutable release domain; release state is a new
versioned envelope (and matching OutcomeV2 release field), never a rewrite of
the frozen bundle. Issue #286 can implement assembly against these ids, fields
and hash domains; exact field tables are in
`docs/interfaces/repair-job-outcome-v2.md`.

### 2.5 Interface handoff (no pipeline changes in this PR)

- **Verify (M3, module:verify):** on verification, independently recompute the
  oracle-validity record and candidate checks per ADR-0014; emit the verifier
  verdict record hash (`verdict_record_sha256`) and set claim with
  `writer=verify, signed_by_verify=true`; freeze
  `RepairVerificationEvidenceBundleV1` only for a verified outcome; never write
  release fields into the bundle.
- **Jobs/Facade (M2, module:jobs / module:infra):** call
  `evaluate_execution_gate` before authoring/execution; persist frozen drafts/
  freeze/case set/oracle artifacts; aggregate only non-verified claims or relay
  Verify's signed verdict; bind `input_evidence_bundle_sha256` and
  `verification_evidence_bundle_sha256`; invoke release through
  `RepairReleaseEnvelopeV1` without mutating the bundle.
- **GUI (M2, module:gui):** render persisted outcome fields only; always display
  `verified_scope`, `not_checked`, `excluded_criteria` and `limitations`
  with a verified label; never infer/upgrade verdict or hide NOT_RUN/UNVERIFIED/
  UNCERTAIN/BUDGET_EXHAUSTED/NEEDS_REQUIREMENTS/ORACLE_INVALID.
- **Authoring (M4, module:ai):** may propose a `StrategyArtifactV1` only from
  frozen context; never writes requirements, expectations, case sets, oracle or
  claim.

## 3. Alternatives rejected

1. **Overwrite S1ExecutionResultV1 in place** - rejected: breaks stored evidence
   and main's frozen examples/tests; mappings are additive and fail-closed.
2. **Keep one `evidence_bundle_sha256` name for all bundles** - rejected (F2):
   three distinct objects share the legacy name; post-verification evidence
   needs its own schema id and hash domain so input evidence, verification
   evidence and release cannot be confused or substituted.
3. **Let Jobs write verified when Verify is unavailable** - rejected: violates
   verifier-only claim and two-proof gate; Jobs aggregation downgrades to
   unverified/not_run.
4. **Treat any failed proof as rejected regardless of oracle validity** -
   rejected: oracle-invalid/unvalidated proof failures are
   needs_requirements/unverified/uncertain; rejected requires valid oracle.
5. **Map legacy verified verdicts into generic verified** - rejected: legacy
   V0-V5 stdout/stderr oracle was never the generic two-proof gate.

## 4. Consequences

- Positive: one explicit outcome with six domains and closed failure
  attribution; verified is verifier-signed and fully scope-bound; S1/legacy
  records remain readable with deterministic, fail-closed mappings; evidence
  bundle and release envelope names unblock #286 without touching main's
  input-evidence domain.
- Negative / follow-ups: Verify/Jobs/GUI must integrate the new schemas and
  helpers before the general path can emit OutcomeV2 (no runtime wiring in this
  PR); production GuestBackend remains unconfigured, so real general outcomes
  stay behaviour `not_run` / claim `unverified`; evidence denominators are
  unchanged; capability profile binding is optional until WS4 defines it.
- Tests: schema validity/examples, positive/negative/adversarial semantics,
  independent context recomputation, S1/legacy mappings, naming/hash vectors,
  bundle/envelope separation.

## 5. Affected artifacts and owners

- Contract / schema: `schemas/RepairJobOutcomeV2.schema.json`,
  `schemas/RepairVerificationEvidenceBundleV1.schema.json`,
  `schemas/RepairReleaseEnvelopeV1.schema.json`,
  `schemas/outcome_semantics.py`, examples, tests under
  `tests/contract/test_outcome_v2_mapping.py`. Existing V1 schemas untouched.
- Fixture / corpus: unchanged.
- Verdict vocabulary: V1 unchanged; new V2 labels/statuses only in OutcomeV2.
- Module paths (`modules.json`): `schemas/`, `docs/interfaces/`,
  `docs/adr/`, `tests/contract/` (module `contract`).
- Codeowners: approval pool M1/M3/M4/M5 (any ONE APPROVED review).

## 6. Links

- Issue: #279 (also addresses lead F2 naming request for #286)
- Related issues: #286 (blocked on naming decision), #275 (Charter crosswalk)
- Plan: plan/37 P0-5/§3D/§8; plan/36; Charter V2.0.1 §3.5, §3.6, §7.9, P0-5
- Gate record: none yet (proposed; M1/M3/M4/M5 approval required; M2 does not self-approve)
