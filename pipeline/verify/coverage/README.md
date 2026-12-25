# Generic two-proof coverage snapshot

Current owner: M1 (verify, after ADR-0017 / D-01A; formerly M3). Published by `pipeline.verify.two_proof_coverage`; do
not hand-edit the JSON snapshot.

Files:

- `current_two_proof_coverage.json` - deterministic per-case matrix built from
  the frozen B-line manifest, `benchmark/b-line/summary/evidence-index.json`,
  and the canonical nested 17-case gate `cases-index.json`/`gate-result.json`.
- `current_generic_evidence.json` - registry for current generic two-proof
  evidence entries. It is empty: no generic S1 two-proof
  `RepairJobOutcomeV2` is published yet.

## Commands

```bash
python -m pipeline.verify.two_proof_coverage --check
python -m pipeline.verify.two_proof_coverage --write
```

`--check` exits 1 if the committed snapshot differs from regenerated output.
Any denominator drift in the frozen sources raises `CoverageError` and emits
nothing.

## Recorded denominators (historic evidence)

| Item | Count |
|---|---|
| Manifest records | 44 (19 supported / 25 unsupported; 43/18 distinct binaries) |
| Closed-mechanism 17-case gate | 17/17 verified (behaviour-only; excludes two post-gate CWE-476 supported cases) |
| S1.1 independent ContractV2 compliance | 8 of 19 supported cases (20 active compliance files, six runs) |
| Behaviour-only supported cases | 11 |

These are all **historic** evidence. The 17-case gate is behaviour-only; S1.1
compliance is ContractV2/legacy; neither is a generic S1 two-proof claim.

## Current generic two-proof coverage

- Current verified generic two-proof cases: **0 of 44 (0 of 19 supported)**.
- Supported cases: generic `behaviour_proof` and `compliance_proof` are
  `not_run`, generic support is `unknown` (no generic RepairContractV1 /
  CaseSetV2 admission recorded), claim `unverified`.
- Unsupported cases: explicit `unsupported` support/proofs/claim.
- Every row carries `legacy_evidence.is_historic_only=true` and
  `counted_as_current_generic_proof=false`.

## Raising current coverage

Only complete, contract-valid, verifier-signed generic evidence entries
(`{"case_id", "outcome", "verdict_record"}`) may be added to
`current_generic_evidence.json`. The publisher validates
`validate_outcome_semantics(outcome)`,
`validate_verifier_verdict_record(record, outcome)`, verified claim status,
non-legacy `mapped_from` and membership in the manifest; legacy VerdictV1 /
S1.1 compliance records and forged/partial outcomes are counted under
`rejected_generic_evidence` and never raise current coverage.
