# Verify tests

Owner: M1 (current; formerly M3 before ADR-0017). Tests for the deterministic V0-V5 verifier and the verdict writer.

`test_verifier.py` uses the frozen fixture bytes and synthetic
`ObservationV1`/`EditManifestV1` documents (the manifest is applied in memory;
nothing is executed). It covers the pass path, every failure/`not_run` path, the
`unsupported`/`error` envelopes, the CLI, `VerdictV1` schema validation and the
reproducible `verdict_sha256`. A missing observation must produce `not_run` or
`unverified`, never `verified_against_stated_criteria`.

## Live observations and V4 coverage

The G4.1 live path adds two constraints covered here:

- The committed `docs/plan/evidence/g3/observations-candidate-wsl2.json` must
  validate against `ObservationV1`, bind `binary.sha256` to the G3 candidate
  (`c010c006...b28`), and contain all nine frozen case ids.
- A live-style observation document is still judged by the same V0-V5 rules; a
  candidate-hash mismatch fails V0 and cannot produce
  `verified_against_stated_criteria`.

V4 recognises the two declared guard layouts:

```text
legacy 69-byte guard
G2-selected 90-byte guard (G3 candidate)
```

Any other layout is `not_run`; the verifier then returns `unverified`, never a
pass. `test_unrecognised_guard_layout_makes_v4_not_run` and the selected-plan
tests pin that rule; `live-ai-run-v1` does not weaken it for live plans.


## Capability scope binding

`test_capability_scope.py` (P1-1, issue #300) covers the adapter from
`CapabilityProfileV1` to OutcomeV2 `verified_scope.capability_profile` and
`bindings.capability_profile_sha256`: string version conversion, canonical
hash binding, schema validation of a patched verified outcome, strict complete-
request and dependency-snapshot requirements (missing fields, empty/partial
requests, omitted dependencies), actual-UTC expiry handling, non-supported/
forged/invalid profile rejection, scope mismatch detection and missing
binding/scope failures. Self-assembled profiles remain EXPERIMENTAL; no test
claims a verified SUPPORTED binding.

```bash
python -m pytest -q -m "not guest" tests/verify
```

## WS3 two-proof gate and coverage tests

`test_two_proof_gate.py` (with the deterministic fixture builder
`two_proof_fixtures.py`) exercises
`pipeline/verify/two_proof_gate.py` against a from-scratch frozen generic S1
world (real ELF zero-cave candidate that passes `contract_compliance`,
RepairContractV1/freeze/draft/CaseSetV2/OracleExitV1/oracle validation record,
BehaviourProofV1, GuestAttestationV1-shaped record). No ELF is executed.

- positive verified path: outcome passes `validate_outcome_semantics` and
  `validate_outcome_against_context`; `VerifierVerdictRecordV1` hash binds
  `claim.verdict_record_sha256`; verified evidence bundle validates; claim is
  writer=verify / signed_by_verify=true; artifact hashes recomputed from bytes and
  CAS loading works.
- missing-proof and single-proof paths: missing behaviour/compliance/both never
  verify, missing proof is `not_run` with null binding hash; forged verified
  flag is rejected.
- binding/candidate/artifact mutations: candidate substitution, manifest
  self-reports (`verdict</BT>/`executed_on_host</BT>), forged compliance records,
  per-field proof binding mutations (context/binary/contract/case-set/strategy/
  candidate plus guest record/environment/case-plan/runner-script/observation
  hashes), modified contract/original/strategy/CaseSetV2/draft/freeze, context
  modification and malformed context; none verify.
- self-report trust: proof declaring passed with failed or missing critical
  checks, or case results contradicting passed status, is rejected.
- guest trust: missing attestation, no validator (fail closed), forged auth,
  wrong image, wrong runner, reused snapshot, unconfirmed teardown, wrong
  candidate binding, disallowed attestation level, stale/expired timestamps;
  production resolver hook tested with a fake `guest.attestation` module.
- failure attribution: valid-Oracle trusted behaviour/compliance failures rejected;
  same failures with untrusted attestation or mismatched bindings are
  uncertain/unverified (never rejected); invalid Oracle/original mismatch is
  `needs_requirements` + `oracle_invalid` with all proofs `not_run`;
  verifier/infrastructure/guest failure uncertain; budget exhaustion
  `budget_exhausted`; unsupported compliance proof unsupported.
- signing: injected signer success, required-signature missing, release-purpose
  signer, raising signer, signature verifier and tampered signature.
- legacy isolation: `map_legacy_verdict_to_outcome_v2` never yields verified;
  legacy VerdictV1 passed as a generic behaviour proof is rejected; forged
  legacy-labelled verified outcome is rejected.
- weakened-binding mutation tests: outcome bindings/claim/scope/oracle/proof/
  reason and verdict-record claim/bindings/projection/verifier mutations are
  detected; Jobs writer cannot upgrade to verified; import-boundary AST check.

`test_two_proof_coverage.py` verifies the committed snapshot equals the
deterministic generator, every published denominator matches the manifest /
evidence-index / gate / compliance sources (44/19/25, 43/18, 17/17, 8/11/20,
six runs), every row has explicit not_run/unsupported/unknown statuses, legacy
records (VerdictV1, S1ExecutionResultV1, S1.1 compliance) cannot inflate current
generic coverage, only a complete verifier-signed verified outcome raises current
coverage, and source denominator drift raises `CoverageError`.

## Legacy ContractV2 compliance tests

`test_legacy_contract_compliance.py` covers the S1.1 compatibility surface in
`pipeline/verify/legacy_contract_compliance.py` without importing the repair
package or legacy wrapper tools:

- positive frozen S1.1 evidence: all seven `2026-12-14-s11-contract-revision`
  guard-manifest candidates (legacy check IDs/order preserved) and the three
  `2026-12-14-s2-blind` site-override candidates with artifact binding and
  `rebuild=True` diagnostics; synthetic zero-cave candidates with and without
  stub data;
- adversarial negatives: forged/self-consistent manifests that move the
  injected segment into the original file, overlap an existing `PT_LOAD`, or
  append trailing bytes; unknown ContractV2 primitive ID; manifest primitive
  not authorized by the Contract; manifest primitive mismatched with the
  manifest kind; unsupported manifest primitive; moved patch sites and manifest
  site claims;
  unauthorized/overlapping/out-of-bounds edits; zero-cave permission, non-zero
  cave, extra-byte and stub/data cap violations; injection W+X, unsupported
  `extend_pt_load` claim, alignment/size/no-policy violations; tampered
  original/contract/fixture/candidate/manifest/artifact; malformed inputs;
  invalid `site_override` shapes and operand maps (empty, non-register,
  malformed role names); forged rebuild/self-report claims and the rule that
  `rebuild` never changes `compliant`;
- result-vocabulary check: legacy `compliant/checks/failed/rebuilt` fields,
  no generic `status`/`schema_version`/`bindings` record, and `rebuild=True`
  never emits a legacy rebuild pass check;
- import-boundary checks: AST assertions on the module source plus a subprocess
  run proving `rebuild=True` loads no `pipeline.repair`, `pipeline.ai`,
  `pipeline.audit`, `benchmark` or `strategy_engine` module.

No test executes an ELF.
