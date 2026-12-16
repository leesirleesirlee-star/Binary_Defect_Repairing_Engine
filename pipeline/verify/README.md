# `pipeline/verify` - deterministic checks and verdict writer

Owner: M3 (`verify` module). Gate: G3.

This package is the **only writer of `VerdictV1`**. It reads the frozen contract,
the frozen corpus, the guest observations, the `EditManifestV1` and the original
and candidate ELF bytes. It never executes an ELF, never reads the AI plan and
never imports `pipeline.ai`, `pipeline.audit` or `pipeline.repair`.

```text
pipeline/verify/elf64.py      read-only ELF64 parser (headers, sections, dynamic,
                              relocations); stdlib only
pipeline/verify/canonical.py  canonical JSON, hashes, status vocabulary
pipeline/verify/checks.py     V0-V5 check functions (no verdict label logic)
pipeline/verify/verdict.py    CLI, verdict assembly, success-rule enforcement
pipeline/verify/two_proof_gate.py
                              WS3 executable two-proof gate, verifier-only
                              OutcomeV2 claim writer + VerifierVerdictRecordV1
pipeline/verify/two_proof_coverage.py
                              deterministic per-case generic two-proof coverage
                              matrix publisher (snapshot under coverage/)
```

Only the existing `jsonschema` dependency is used (to validate inputs against the
frozen schemas and to refuse to write an invalid verdict). `capstone`/`pyelftools`
are not imported: the verifier decodes only the bytes the checks need.

## CLI

Candidate verification (G3 handoff H7 + H8):

```bash
python -m pipeline.verify.verdict \
  --contract fixtures/stack-overflow-01/contract.json \
  --cases fixtures/stack-overflow-01/cases/cases.json \
  --observations var/observations-candidate.json \
  --manifest var/edit-manifest.json \
  --original-elf fixtures/stack-overflow-01/vuln.elf \
  --candidate-elf var/candidate.elf \
  --out var/verdict.json
```

G1 original-binary check (kept for compatibility with
`fixtures/stack-overflow-01/original-check.json`):

```bash
python -m pipeline.verify.verdict --role original \
  --contract fixtures/stack-overflow-01/contract.json \
  --cases fixtures/stack-overflow-01/cases/cases.json \
  --observations fixtures/stack-overflow-01/observations-original.json \
  --out var/original-check.json
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | candidate is `verified_against_stated_criteria`, or the `--role original` check observed the original |
| 1 | a verdict was written but it is `rejected`, `unverified`, `unsupported` or `error` |
| 2 | an input file could not be read/decoded; no verdict was written |

`--now 2026-11-21T12:00:00Z` pins `produced_at` for reproducible test output.

## WS3 executable two-proof gate (`two_proof_gate.py`)

`pipeline.verify.two_proof_gate` is the M3 verifier-side gate for generic S1
claims (Charter V2.0.1 §3.4/§3.5/§7.1/§7.9, Plan 37 P0-9). It independently
validates the frozen S1 context and V2 artifacts, the independent compliance
record and the `BehaviourProofV1` record, recomputes the Oracle validation
record from the actual original observation, and writes the verifier side of
`RepairJobOutcomeV2` plus a canonical `VerifierVerdictRecordV1`.

Public API:

```python
evaluate_two_proof_gate(
    *,
    context,                      # validated S1InputContextV1
    frozen_context,               # contract/freeze/draft/case_set/oracle_profile/
                                  # oracle_validation_record/original(+candidate)
                                  # observation/toolchain/frozen_at/
                                  # expected_guest_environment + actual bytes or
                                  # artifact_root CAS; see module docstring
    candidate_path=None, candidate_bytes=None,
    edit_manifest_path=None, edit_manifest_bytes=None,
    behaviour_proof_path=None, behaviour_proof_bytes=None,
    compliance_record_path=None, compliance_record_bytes=None,
    guest_attestation=None,       # GuestAttestationV1-shaped record
    attestation_validator=None,   # explicit trusted validator hook
    attestation_verification_key=None, attestation_expected_key_id=None,
    require_attestation_authentication=True,
    allowed_attestation_levels=("config_record", "signed_runner_claim",
                                "rooted_measurement"),
    max_attestation_age_seconds=3600,
    signer=None, require_signature=False,
    verifier_id="verifier:m3-two-proof-gate", verifier_version=GATE_ID,
    validated_at=None, issued_at=None, now=None,
    artifact_root=None, budget_exhausted=False, budget_reason=None,
    verifier_error=None,
) -> dict   # {"outcome", "verdict_record", "verdict_record_sha256", "signature",
            #  "evidence_bundle", "oracle_validation_record", "checks", ...}
```

Independent validation performed by the gate:

- `context` schema + `S1InputContextV1` semantics; binary/contract/strategy
  hash recomputation from actual bytes (explicit bytes or content-addressed
  `artifact_root`; CAS path traversal/symlink/size/SHA checks fail closed);
- frozen `RepairContractV1`, `ContractFreezeV1`, `ContractDraftV1`,
  `CaseSetV2`, normative `OracleProfileV1` and `OracleValidationRecordV1`
  recomputed with the contract helpers (`recompute_oracle_validation`,
  `validate_contract_freeze_semantics`, `validate_case_set_semantics`,
  `project_case_set_to_s1_cases`, etc.);
- `BehaviourProofV1`: schema/checker/status, all six binding hashes, critical
  checks, failed-list consistency, case-result coverage/expectation consistency;
  passed/failed behaviour evidence is trusted only when the guest attestation
  passes the validator and freshness/environment checks;
- `ContractComplianceRecordV1`: schema/status/check consistency, all binding
  hashes (including manifest SHA-256), and a **fresh independent run** of
  `pipeline.verify.contract_compliance.check_candidate` over the actual
  candidate + manifest + original/contract bytes; the supplied record must equal
  the recomputed record canonically;
- proof binding identity: behaviour and compliance records must bind the same
  job/context/contract/execution-case-set/strategy/candidate hashes derived from
  the frozen inputs; any mismatch/stale/forged binding yields unverified or
  uncertain, never verified and never rejected;
- manifest self-reports (`checks`, `verdict`, `executed_on_host`) are never
  trusted; a candidate that violates compliance is rejected only when the
  independently recomputed compliance failure is bound and the Oracle is valid;
- `verifier_error` / `budget_exhausted` inputs and `unsupported` proof results
  map to the explicit Charter failure-attribution domains.

Failure attribution (all produced outcomes pass
`schemas.outcome_semantics.validate_outcome_semantics`; verified outcomes also
pass `validate_outcome_against_context` with the frozen context + evidence
bundle):

| Situation | Claim / verification | Proofs |
|---|---|---|
| both required proofs passed on identical bindings + valid Oracle + trusted guest attestation + complete bundle | `verified` / `passed` | passed/passed |
| missing proof | `unverified` / `not_run` or `uncertain` | missing proof `not_run`, hash null |
| invalid/mismatched/forged binding, candidate substitution, modified contract/cases/strategy | `unverified` / `uncertain` (never rejected) | uncertain/not_run |
| valid Oracle + trusted bound proof failure | `rejected` / `failed` | failed for the evidence-backed proof |
| guest/attestation failure, verifier crash, infrastructure failure | `uncertain` / `uncertain` (never verified/rejected) | uncertain |
| invalid Oracle / original-observation mismatch | `needs_requirements` + `oracle_invalid` / `not_run` | all `not_run`, never rejected |
| unsupported required check/proof | `unsupported` / `unsupported` | unsupported |
| budget exhaustion | `budget_exhausted` / `not_run` | all `not_run` |

### Verifier-only claim and canonical `VerifierVerdictRecordV1`

Every outcome emitted by the gate is written by Verify: `claim.writer =
"verify"`, `claim.signed_by_verify = true`, non-null
`claim.verdict_record_sha256`. The canonical record (domain
`VerifierVerdictRecordV1`) binds job, artifact kind, claim (status, reason
codes, label, verified scope, writer, signed flag), all outcome bindings except
the post-verdict bundle hash, verification (oracle/profile/checks/proof entries),
the attestation SHA-256, the outcome projection hash (with the two circular
fields normalised) and verifier identity. Its deterministic hash is
`domain_sha256("VerifierVerdictRecordV1", record)`.

Validation entry points for Jobs/GUI/evidence consumers:

```python
validate_verifier_verdict_record(record, outcome=None) -> list[str]
validate_two_proof_outcome(
    outcome, *, context=None, verdict_record=None, signature=None,
    signature_verifier=None, allow_jobs_aggregation=False,
    require_signature=False,
) -> list[str]
```

With the default `allow_jobs_aggregation=False`, a final claim must be
verifier-written/signed with a matching record; Jobs/GUI aggregation can never
write or upgrade a `verified` claim. `allow_jobs_aggregation=True` accepts only
non-verified Jobs-written outcomes with no verdict hash, never verified.
A mapped legacy `VerdictV1` is always non-verified and explicitly rejected if
someone claims it as generic verified (`legacy_verdict_cannot_map_to_generic_verified`).

### Guest attestation handoff (#281)

`guest_attestation` is a `GuestAttestationV1`-shaped record (the gate checks
schema version, explicit attestation level, trust root, timestamp/freshness,
pinned environment `image_digest`/`kernel`/`runtime`/`runner_version`,
cgroup/network/credential/host-mount isolation, two distinct fresh snapshot ids
with confirmed teardown, and the context/binary/candidate/environment/
observations/case-plan/runner-script/input-manifest bindings). The caller must
provide the trusted `expected_guest_environment` in `frozen_context`;
missing expectations fail closed.

Attestation authenticity is delegated to an explicit validator:

```python
validator(attestation, *, bindings, expected) -> {
    "trusted": bool,
    "attestation_level": "config_record"|"signed_runner_claim"|"rooted_measurement",
    "attestation_sha256": optional 64-hex,
    "reason_codes": [...], "errors": [...],
}
```

If no explicit `attestation_validator` is passed, the gate resolves the
production #281 hook via `resolve_production_attestation_validator(...)`, which
imports `guest.attestation` when present and calls:

```python
guest.attestation.validate_attestation(
    attestation, key=attestation_verification_key,
    expected_key_id=attestation_expected_key_id,
    require_authentication=require_attestation_authentication,
) -> list[str]   # empty == trusted
```

The production orchestrator must inject the verification key (or an equivalent
explicit validator bound to the trusted key/record). On this branch
`guest/attestation.py` (#281) is not yet present in the tree, so absent an
injected validator the gate fails closed: any behaviour proof that would be
passed/failed becomes `uncertain` with `guest_attestation_untrusted`, never a
passing behaviour proof and never `verified`. Missing, forged, stale,
wrong-image, wrong-runner, reused-snapshot, unconfirmed-teardown and
wrong-binding attestations are all tested as fail-closed.

### Signing handoff (#286)

`signer` is an optional purpose-separated hook called only after the verdict
record hash is fixed:

```python
signer(verifier_verdict_record_payload(record),
       record_sha256=record_sha) -> {
    "signer": str, "key_id": str, "signing_purpose": "verification",
    "algorithm": "Ed25519", "signature_sha256": 64-hex,
    "signed_record_sha256": record_sha,
}
```

Any release-purpose / malformed / raising signer fails closed: the claim is
downgraded to `unverified` / verification `passed` with
`claim_not_signed_by_verify` (never verified). With `require_signature=True`
a missing signer has the same downgrade. The signature metadata is returned
separately from the verdict record so the record hash stays deterministic; #286
must use a verification-purpose Ed25519 key distinct from the release key
(Charter §7.10) and bind the signature into its evidence/release chain.
`validate_two_proof_outcome(..., signature=..., signature_verifier=...,
require_signature=...)` validates signature purpose/algorithm/record binding and
the injected verifier.

### Jobs/GUI handoff

- M2 Jobs calls the gate after candidate generation and proof execution,
  passing the frozen `S1InputContextV1`, the frozen V2 artifacts (or
  `artifact_root`), actual candidate/manifest bytes or paths, the persisted
  `BehaviourProofV1` and `ContractComplianceRecordV1` bytes, the guest
  attestation record and (in production) the resolved attestation validator and
  signing hook. It persists the returned `outcome` (RepairJobOutcomeV2),
  `verdict_record`, `signature` and `evidence_bundle`; it must not edit
  claim/bindings/verification/record fields or upgrade claim status.
- GUI renders the persisted `RepairJobOutcomeV2` and must show
  `verified_scope` / `VERIFIED within declared scope` with the verified claim;
  it never infers proof status from legacy fields.
- A persisted outcome can be re-validated with `validate_two_proof_outcome`
  (and `validate_outcome_against_context`) before release assembly (#286).

## Per-case generic two-proof coverage (`two_proof_coverage.py`)

`pipeline/verify/coverage/current_two_proof_coverage.json` is generated
deterministically from the frozen B-line manifest, `evidence-index.json` and
the canonical 17-case gate evidence:

```bash
python -m pipeline.verify.two_proof_coverage --check   # fail on snapshot drift
python -m pipeline.verify.two_proof_coverage --write   # regenerate snapshot
```

Recorded historic denominators are preserved exactly (and checked against the
sources on every build): **44 manifest records / 19 supported / 25 unsupported**
(43/18 distinct binaries), **17/17** on the closed-mechanism 17-case
behaviour-only gate (excluding the two post-gate CWE-476 supported cases), and
**8 of 19** supported cases with S1.1 independent ContractV2 compliance (20
active compliance files across six runs), leaving **11 behaviour-only** cases.
Every one of the 44 cases is listed with:

- `legacy_evidence`: historic-only marker, gate status
  (`verified`/`not_in_gate`/`not_applicable`), S1.1 compliance status
  (`compliant`/`not_covered`/`not_applicable`), behaviour evidence class and
  `counted_as_current_generic_proof=false`;
- `current_generic`: `generic_support` (`unknown` for legacy-supported cases
  with no generic RepairContractV1/CaseSetV2 admission recorded; `unsupported`
  for manifest-unsupported cases), explicit `behaviour_proof` /
  `compliance_proof` statuses (`not_run`/`unsupported`), claim status
  (`unverified`/`unsupported`), reason codes and `two_proof_verified=false`.

Current generic two-proof coverage is **0 verified of 44 (0 of 19 supported)**
because no generic S1 two-proof `RepairJobOutcomeV2` is recorded yet; legacy
`VerdictV1` / gate / S1.1 `ContractV2` records are never counted as generic
verified proofs. `pipeline/verify/coverage/current_generic_evidence.json` is
the empty registry for future current generic evidence entries
(`{"case_id", "outcome", "verdict_record"}`); only complete, contract-valid,
verifier-signed verified outcomes with matching `VerifierVerdictRecordV1`
raise current coverage; legacy/forged entries are counted as rejected and never
inflate the matrix. See `pipeline/verify/coverage/README.md`.

## Checks

| Check | What it proves | Implementation |
|---|---|---|
| V0 identity | original hash = contract = manifest original; candidate hash = observation = manifest `preview.candidate_sha256_if_applied`; observed `argv_sha256` values match the frozen corpus; ELF header (except the entry field), program header table and section header table are byte-identical to the original; every changed byte is covered by a manifest edit range or by the reserved zero-filled tail (derived from the original image as the region after the last executable section of the R-X `PT_LOAD`); the original tail is zero-filled | `check_identity` |
| V1 structure | candidate parses as ELF64 x86-64 `ET_EXEC`; entry unchanged; `PT_LOAD` count/flags unchanged; no W+X; `.dynamic`/`.dynsym`/`.dynstr` and `DT_NEEDED` unchanged; no relocation targets an executable segment (no text relocation); patch site is a declared 5-byte `E8` call whose rel32 target is the declared cave entry; the original call target matches the copy target declared by the manifest; the cave is in the R-X `PT_LOAD`, inside the derived reserved tail, zero-filled in the original and holds exactly the declared trampoline bytes/hash; every edit has a matching preimage and postimage and maps vaddr to file offset; undo edits restore the original hash; applying the edits reproduces the candidate hash | `check_structure` |
| V2 valid behaviour | every `valid` case matches `expected_candidate` exactly: exit code, stdout bytes, stderr bytes, `signal: null`, `timed_out: false` | `check_valid` |
| V3 invalid response | every `invalid`/`poc` case exits 1, writes empty stdout, writes exactly `contract.stated_criteria.invalid_stderr` to stderr, has `signal: null` and no timeout; this includes the frozen 64-byte PoC case `invalid-64` | `check_invalid` |
| V4 boundary | the contract `max_valid_input_bytes` valid case is accepted and the `max_valid_input_bytes + 1` invalid case is rejected by the observations (with `capacity - terminator == max_valid` consistency), **and** static evidence for either recognised guard layout (frozen v1 or G2-selected plan) that the redirect target is inside the declared cave and that a length comparison against the contract-derived boundary precedes the tail jump to the original copy target, with no call to the copy target before the comparison | `check_boundary` |
| V5 reapply reproducibility (optional) | applying the manifest to the original in memory reproduces the candidate sha256 | `check_reapply` |

V4 static evidence is a bounded byte-pattern check over the declared cave code.
It recognises the two guard layouts G3 can hand it:

- the frozen v1 guard layout (capacity-immediate length scan);
- the G2-selected plan's guard (incremented length compared with the
  contract maximum-valid immediate, endbr64 + printable-ASCII scan, tail
  `e9 rel32` to the copy target).

The matcher accepts the register compare-immediate forms
`83 /7 ib`, `48 83 /7 ib`, `81 /7 id`, `48 81 /7 id`, `3d id` and `48 3d id`
whose immediate equals one of the two contract-derived boundary values
(`max_valid_input_bytes`, `max_valid_input_bytes + 1`). It deliberately does
not accept a memory compare or the printable-ASCII comparisons as a length bound. If the cave
code cannot be recognised (no boundary comparison, no tail jump to the copy
target), V4 is `not_run` with a reason, never `pass`. It is not a full
disassembly or a formal proof. The 90-byte selected-plan layout is locked by a
positive test (`test_selected_plan_guard_layout_passes_v4`) and a negative test
that removes the length compare.

## Verdict rules

`verdict` is a pure function of the criterion rows and the hash binding, computed
in one place (`pipeline.verify.verdict._decide`):

| Condition | `verdict` |
|---|---|
| every required check (V0-V4) `pass` and the identity hashes bind | `verified_against_stated_criteria` |
| any required check `fail` | `rejected` |
| any required check `not_run`, or the identity hashes do not bind | `unverified` |
| an input document is outside scope (`fixture_id`, schema/non-ELF64 original, invalid `EditManifestV1`) | `unsupported` |
| the verifier itself fails before a verdict exists | `error` |
| no criterion can be computed at all | `not_run` (never a success) |

`verified_against_stated_criteria` is scoped to the frozen `ContractV1` and
`CaseSetV1` documents bound by hash. It is not a proof of whole-program
correctness or security.

Defence in depth: `verify_candidate` refuses to return success unless the V0 hash
binding is true and every required row is `pass`, and `validate_verdict` refuses
to write a success whose required rows are not all `pass`. The frozen
`VerdictV1` schema is validated before the file is written.

## Missing is not passing

- A missing observation makes the affected V2/V3/V4 case `not_run`; the row
  aggregates to `not_run` and the verdict to `unverified`.
- A missing manifest preview hash makes V0 `not_run` (unverified).
- An unrecognised guard layout makes the V4 static part `not_run`.
- `criteria[].evidence_sha256` is `null` exactly for `not_run` rows; it is the
  sha256 of the canonical-JSON evidence payload for `pass`/`fail` rows.
- Reasons for every `not_run`/`fail` appear in `limitations`, and unmeasured
  cases plus `not_run` criterion ids appear in `coverage.unmeasured`.

## Determinism and reproducibility

- Evidence hashes are sha256 over canonical JSON (sorted keys, compact
  separators, UTF-8); the same inputs produce the same evidence hashes.
- `verdict_sha256` printed on stdout is sha256 over the canonical verdict with
  `produced_at` removed, so two runs on the same inputs agree even at different
  wall-clock times. Tests that need byte-identical files pass `--now`.
- `coverage.cases_run` counts corpus cases that have an observation; every other
  case is listed in `coverage.unmeasured`.

## Safety rules

- Parse bytes only: never execute, never write an ELF, never modify the original.
- Never read `docs/audit/fix-plan-v1.json`, `docs/audit/raw/**` or
  `fixtures/**/build/**`.
- The manifest is untrusted input: every value is re-derived from the ELF bytes
  or compared against the frozen fixture; the manifest's claimed hashes,
  invariants and reversibility are never trusted as evidence.
- `fixtures/stack-overflow-01` is the only in-scope fixture (ADR 0001 reserved
  tail). Another fixture needs a new verifier version and a gate.

## Tests

```bash
python -m pytest -q -m "not guest" tests/verify
```

`tests/verify/test_verifier.py` builds synthetic observations and an
`EditManifestV1`, applies the manifest to the frozen original **in memory** to
produce candidate bytes, and covers the pass path, every V0-V5 failure/not_run
path, the unsupported/error envelopes, the CLI, schema validation of the emitted
`VerdictV1` and the reproducible `verdict_sha256`. No test executes an ELF.
