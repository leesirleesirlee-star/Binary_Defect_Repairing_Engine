# `pipeline/verify` - deterministic checks and verdict writer

Current owner: M1 (`verify` module, after ADR-0017 / D-01A; formerly M3). Gate: G3.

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
pipeline/verify/behaviour.py
                              S1 independent behaviour proof runner; OracleExitV1
                              exit-code/signal/timeout scope, scope/binding
                              recomputation and guest-attestation binding
pipeline/verify/attestation.py
                              verify-side GuestAttestationV1 authentication,
                              pinned-environment/freshness/record binding checks
                              (shared with the #285 gate hook)
pipeline/verify/two_proof_gate.py
                              WS3 executable two-proof gate, verifier-only
                              OutcomeV2 claim writer + VerifierVerdictRecordV1
pipeline/verify/two_proof_coverage.py
                              deterministic per-case generic two-proof coverage
                              matrix publisher (snapshot under coverage/)
pipeline/verify/contract_compliance.py
                              WS2b generic S1 independent compliance
                              (ContractComplianceRecordV1; zero-cave only)
pipeline/verify/legacy_contract_compliance.py
                              S1.1 legacy ContractV2 compliance compatibility
                              (independent; legacy compliant/checks/failed result)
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

## Behaviour proof, guest attestation and scope binding (#282)

`pipeline.verify.behaviour.run_s1_behaviour_check(...)` produces the generic S1
`BehaviourProofV1` record from independent checks over the frozen
`S1InputContextV1`, the candidate bytes, a persisted `S1GuestRecordV1` and (for
production/attesting backends) an authenticated `GuestAttestationV1`. The
verifier never executes the original/candidate ELF on the host; execution is
owned by `guest.s1_guest` + the resolved production GuestBackend, and the
verifier independently re-reads and re-validates all evidence and bytes.

### Trust model and configuration

Production guest attestation trust is verified **in Verify**, not delegated to
the guest backend's self-report. `pipeline.verify.attestation` consumes the real
`guest/attestation.py` primitives and enforces:

- trusted HMAC-SHA256 key material resolved from Verifier configuration:
  `BDRE_GUEST_ATTESTATION_KEY` (required for authenticated attestations; at
  least 32 bytes; `hex:<hex>` or UTF-8 text) and optional stable
  `BDRE_GUEST_ATTESTATION_KEY_ID` (default `hmac-<sha256(key)[:16]>`, matching
  `guest.lima_backend.LimaBackendConfig`). The key is held in memory only and
  is **never** written into a proof, result, log or evidence artifact; only the
  public key id and attestation SHA-256 are recorded;
- custom `attestation_key` / `attestation_key_id` arguments to
  `run_s1_behaviour_check` when a caller/test injects them explicitly (tests do
  not require environment variables; production Jobs must inject the key into
  the verifier process environment);
- structure/scope/limits/honest-limitations validation
  (`validate_attestation_structure`), explicit HMAC verification
  (`verify_attestation_signature` with expected key id), and binding against the
  `S1GuestRecordV1` (`validate_attestation_against_record`) plus independent
  checks against the facts recomputed by Verify;
- expected production attestation level `config_record` by default (the only
  level emitted by #281; higher levels require an explicit expected/allowed
  policy override), configured trust root (`guest.attestation.DEFAULT_TRUST_ROOT`
  unless explicitly overridden), and freshness: `created_at` is not stale
  (default 3600s), not in the future (small clock-skew allowance), and optional
  `not_before` / `expires_at` are enforced; session timestamps must also be
  sane;
- pinned guest environment: `guest.guest_profile.IMAGE_DIGEST`,
  `GUEST_KERNEL`, `GUEST_RUNTIME`, `guest.run_cases.RUNNER_VERSION`, guest arch
  and VM type; `process_isolation=cgroup_v2`, network disabled, credentials
  isolated, no host mounts, non-root candidate uid/gid, read-only inputs,
  private per-case tmp, `candidate_executed_on_host=false`, checked/empty
  host-mount evidence;
- distinct fresh snapshot/instance/boot ids for original and candidate,
  per-case cleanup confirmed, both session teardowns confirmed, and evidence
  that the original and candidate guest environments are identical in shared
  fields;
- record consistency: the record returned by `s1_guest` must equal the
  persisted `s1-guest-record.json` bytes; `record.attestation_sha256` and
  `record.attestation_level` must match the attestation; `host_executed=false`
  and `defines_verdict=false` / `verdict=null`;
- `backend.verify_attestation(attestation)` is also invoked (when present) and
  must return no errors; the Verify-side HMAC/record checks remain authoritative
  even if a test double's verifier is permissive.

Honest trust statement: `config_record` is an orchestrator HMAC-signed record
attestation. It is **not** hardware remote attestation and **not** a complete
security proof; proofs/scope always record `hardware_remote_attestation=false`
and `full_security_proof=false`. The actual attested backend identity
(`backend_id`, kind, implementation/version, arch, vm type, image digest,
kernel, runtime, runner version, runner script SHA), `attestation_level`,
`attestation_sha256`, trust root and key id are recorded in the proof
`attestation`/`backend` fields and in `scope.attestation` (not hard-coded).

### Production backend resolution and test doubles

`behaviour._resolve_backend()` calls `guest.lima_backend.resolve_guest_backend()`
with the explicit environment configuration (`BDRE_GUEST_BACKEND`):

| Configuration | Resolver result | Behaviour result |
|---|---|---|
| `BDRE_GUEST_BACKEND` unset/empty | `None` | `not_run`, reason `guest_backend_unavailable`, failed check `guest_execution_completed` |
| unsupported mode (not `lima-vz`) | `UnavailableGuestBackend` (`backend_mode_unsupported`) | `not_run`, reason `guest_backend_unavailable` |
| `lima-vz` with missing/malformed/weak key or invalid key id/template | `UnavailableGuestBackend` (`attestation_key_*` / config code) | `not_run`, reason `guest_backend_unavailable` |
| `lima-vz` with valid key/key id | `LimaGuestBackend` bound to the configured key/template | executes via `guest.s1_guest`; attestation required |

Tests may monkeypatch `behaviour._resolve_backend` with a test-double
GuestBackend. A backend that exposes the attestation hooks
(`build_attestation` / `verify_attestation`) or a caller passing
`require_attestation=True` **must** present a valid authenticated attestation;
a missing/invalid one yields `not_run` / `guest_attestation_untrusted`, never
`passed`. A non-attesting test double (used by existing Jobs/guest
orchestration tests) exercises the legacy record-environment checks and is
explicitly labelled `attestation.mode=test_double_unattested`,
`attestation.required=false`, `attestation.verified=false`; the generic
two-proof gate never verifies an unattested proof and requires the proof's
attestation bindings plus a trusted `GuestAttestationV1`.

### Proof binding table

All values are recomputed by Verify from bytes/records; caller-supplied hashes
are only compared, never trusted. The proof binds:

| Binding | Source / verification |
|---|---|
| `job_id`, `intake_mode` | frozen `S1InputContextV1` |
| `request_fingerprint` | `context.provenance.job_request_fingerprint`; an optional caller-override argument must equal it |
| `context_sha256` | recomputed via `schemas.ws2b0_semantics.context_sha(context)` after schema/semantic validation |
| `binary_sha256` / `original_sha256` | SHA-256 of original bytes re-read from the frozen CAS |
| `contract_sha256` | SHA-256 of frozen `RepairContractV1` bytes after schema/semantic checks |
| `case_set_sha256` | frozen context case-set digest checked against semantic case set |
| `strategy_sha256` | SHA-256 of frozen `StrategyArtifactV1` bytes |
| `candidate_sha256` | SHA-256 of candidate bytes; must equal the caller-declared candidate SHA |
| `case_plan_sha256` | canonical case-plan summary recomputed from frozen case inputs |
| `input_manifest_sha256` | per-side `S1GuestInputV1` manifest objects recomputed and matched to the guest record |
| `runner_script_sha256` | SHA-256 of the frozen `guest/run_cases.py` |
| `guest_record_sha256` | SHA-256 of persisted `S1GuestRecordV1` bytes (returned record must equal persisted record) |
| `environment_sha256` | recomputed hash of the record environment declaration |
| `original_observations_sha256` / `candidate_observations_sha256` | re-read observation file SHA-256; observation payload bytes also validated for structure/coverage |
| `oracle_profile_id`, `oracle_profile_version`, `oracle_profile_sha256` | normative `OracleExitV1` v1 from `schemas.oracle_semantics`; only that normative profile is accepted |
| `attestation_sha256`, `attestation_level`, `backend_id` | from the authenticated attestation; `None` only for the explicit unattested test-double mode |

The `GuestAttestationV1` itself additionally binds context/binary/candidate/
environment/case-plan/runner-script/input-manifest/observations (and manifest
file hashes); Verify cross-checks both the record and the expected recomputed
facts.

### Declared Oracle scope (no broadening)

`BehaviourProofV1` is bound to the normative `OracleExitV1@1` profile and
declares `scope.oracle=candidate_exit_code_only`:

- judged `required_checks`: `exit_code`, `signal`, `timeout` for the
  candidate against the frozen per-case exit-code expectations; the candidate
  must not time out or terminate by signal; original observations are required
  and recorded (original exit/signal are not pass criteria);
- explicitly **not judged** (`not_checked`): `stdout_bytes`, `stderr_bytes`,
  `file_outputs`, `side_effects`, `differential`; stdout/stderr are
  `stdout_stderr_recorded_only=true`, `checks_candidate_stdout=false`,
  `checks_candidate_stderr=false`, `general_equivalence=false`;
- only `OracleExitV1` is supported by this checker. Passing a different/altered
  oracle profile yields `not_run` with `unsupported_expectation` (no guest
  provision, never passed). The gate additionally requires the proof's scope,
  profile id/version/SHA and checks to match the frozen OutcomeV2 profile.

### Binding when context lacks fields / OutcomeV2 mapping

- **Job/request fingerprint**: `S1InputContextV1` schema requires
  `provenance.job_request_fingerprint`. If it is absent/malformed, or a caller
  supplies `job_request_fingerprint` that differs, Verify fails closed
  (`inputs_independently_validated` failed, `input_invalid` reason,
  `not_run`, no guest provision). There is no fallback to an unbound default.
- **Oracle profile**: the S1 input context does not carry an oracle profile.
  Verify therefore binds the canonical normative `OracleExitV1@1` profile object
  and its SHA-256; callers may pass only the exact canonical profile object.
  `two_proof_gate`/OutcomeV2 must still bind the frozen
  `frozen_context.oracle_profile` and `expected_guest_environment`; the gate
  validates the proof's new bindings/scope against those frozen values, and
  missing/mismatched bindings map to unverified/uncertain, never verified.

### Failure attribution

`BehaviourProofV1.status` distinguishes semantic candidate failure from
guest/infrastructure/verifier failure:

| Condition | BehaviourProofV1 status | Two-proof gate / OutcomeV2 |
|---|---|---|
| candidate exit code/signal/timeout regression only, all prerequisites + trusted oracle + trusted attestation valid | `failed` (only candidate checks failed) | `rejected` / verification `failed` when the bound proof is trusted |
| guest backend unavailable/crash, guest error, cleanup/teardown unconfirmed, snapshot reuse, partial/missing case, malformed record/observation, environment/input integrity failure | `not_run` (failed non-candidate checks, explicit reasons) | `uncertain` (guest/infrastructure) or `unverified` for input integrity; never `rejected`/`verified` |
| missing, forged, stale/expired/not-before, wrong-image/kernel/runtime/runner, wrong trust root/key id/level, wrong snapshot/cleanup, wrong record/binding attestation | `not_run` with `guest_attestation_untrusted` and specific `attestation: ...` errors | `uncertain` with `guest_attestation_untrusted`; never `rejected`/`verified` |
| unsupported/conflicting oracle profile or caller/context mismatch | `not_run` with `unsupported_expectation` / `input_invalid` | `unsupported` / `unverified` / `uncertain`; never rejected |
| unattested legacy test-double path | legacy record checks; `test_double_unattested` marker | gate requires trusted attestation; never verified |

The gate maps behaviour `not_run` reasons (guest/cleanup/attestation/backend/
input) into explicit OutcomeV2 reason codes; cleanup/attestation/backend failures
are handled before proof-binding errors so they map to `uncertain` (never
`unverified` rejection-like semantics). Existing `tests/contract` mapping
tests ensure S1 `not_run` proofs do not become rejected candidate failures.

### Handoff

- **#281 production guest**: `LimaGuestBackend.build_attestation` remains the
  only producer of `GuestAttestationV1`; Verify validates it independently with
  the same `guest.attestation` primitives. The production key/key id are
  injected via `BDRE_GUEST_ATTESTATION_KEY` / `BDRE_GUEST_ATTESTATION_KEY_ID`
  into both guest orchestration and Verify processes; never persist the key.
- **#285 gate**: `resolve_production_attestation_validator` now returns the
  shared `pipeline.verify.attestation.make_gate_attestation_validator(...)`
  (same key policy and checks as behaviour). Callers may still inject an
  explicit validator; missing key/attestation fails closed. The gate rejects
  pre-#282 proofs missing the new job/request/oracle/attestation bindings and
  scope.
- **Jobs/GUI**: Jobs passes the frozen context/frozen V2 evidence (including
  `expected_guest_environment` and oracle profile), candidate/manifest bytes or
  paths, the persisted `BehaviourProofV1`, `ContractComplianceRecordV1`, and
  the `GuestAttestationV1` record to `evaluate_two_proof_gate`; it never edits
  proof/claim fields. GUI displays the bound scope/attestation summary and
  `VERIFIED within declared scope` only from the verifier-signed OutcomeV2.
- **#286 signing**: signer hook remains verification-purpose Ed25519 and binds
  the canonical `VerifierVerdictRecordV1` which includes the attestation SHA;
  it must not reuse release keys.

Tests: `tests/verify/test_behaviour_attestation.py` exercises the real
`guest/attestation.py` primitives with an in-process attesting test-double
GuestBackend (no ELF execution, no real Lima VM) covering positive binding,
missing key/attestation, forged HMAC, wrong trust root, stale/future/expired/
not-before, wrong pinned image/kernel/runtime/runner, wrong expected level,
snapshot reuse, partial run/missing case, cleanup failure, backend crash/
unavailable, record/binding/expected-hash mismatch, job-request and oracle
profile mismatch, and the shared gate validator policy. Mutation/negative tests
in `tests/verify/test_behaviour.py` and `tests/verify/test_two_proof_gate.py`
verify that weakened/removed authentication, hash, binding or attribution checks
are detected (each tamper fails closed and never yields passed/verified/rejected
candidate semantics). No host ELF execution is performed and no host-run real
guest result is claimed.

## WS3 executable two-proof gate (`two_proof_gate.py`)

`pipeline.verify.two_proof_gate` is the verifier-side gate for generic S1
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
- `BehaviourProofV1`: schema/checker/status, all binding hashes
  (job/intake/request fingerprint, context/contract/case-set/strategy/original/
  candidate, OracleExitV1 profile id/version/SHA-256, original SHA alias,
  attestation SHA-256/level and backend id), explicit exit-code/signal/timeout
  scope vs `not_checked` (stdout/stderr/file outputs/side effects/differential),
  critical checks, failed-list consistency, case-result coverage/expectation
  consistency; passed/failed behaviour evidence is trusted only when the guest
  attestation passes the shared production validator and the scope/bindings
  match the frozen context;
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

### Guest attestation handoff (#281/#282)

`guest_attestation` is a `GuestAttestationV1` record produced by the production
`guest.lima_backend.LimaGuestBackend` (`guest/attestation.py`). The gate checks
schema version, explicit attestation level/trust root, timestamp/freshness,
pinned environment `image_digest`/`kernel`/`runtime`/`runner_version`,
cgroup/network/credential/host-mount isolation, two distinct fresh snapshot ids
with confirmed teardown, and the context/binary/candidate/environment/
observations/case-plan/runner-script/input-manifest bindings. The caller must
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

If no explicit `attestation_validator` is passed, the gate resolves
`resolve_production_attestation_validator(...)`. On this branch (#282) that hook
returns the shared verify-side production validator built by
`pipeline.verify.attestation.make_gate_attestation_validator(...)`, the same
validator/key policy used by `pipeline.verify.behaviour`: it calls the real
`guest.attestation` primitives (`validate_attestation_structure`,
`verify_attestation_signature`, `validate_attestation_against_record`), resolves
the trusted HMAC key/key id from `BDRE_GUEST_ATTESTATION_KEY` /
`BDRE_GUEST_ATTESTATION_KEY_ID` (or explicit arguments), and enforces trust
root/level/freshness/pinned-environment/record bindings. It returns None only
when `guest.attestation` is unavailable; with the module present, a missing or
invalid key/attestation makes the validator return `trusted=false`
(fail-closed, never an implicit pass).

Missing, forged, stale/expired/not-before, wrong-image/kernel/runtime/runner,
wrong trust root, wrong key id, reused-snapshot, unconfirmed-teardown,
wrong-binding and unattested evidence all fail closed: any behaviour proof that
would be passed/failed becomes `uncertain` with `guest_attestation_untrusted`,
never a passing behaviour proof and never `verified`. See the #282 section below
for the shared trust model and config variables.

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

## Legacy ContractV2 compliance (`legacy_contract_compliance.py`)

The S1.1 legacy compliance surface is owned by
`pipeline.verify.legacy_contract_compliance`. It preserves the observed legacy
callable and CLI:

```python
check_candidate(
    *,
    case_dir,
    candidate_path,
    manifest_path,
    artifact_path=None,
    rebuild=False,
    site_override=None,
    parameters=None,
) -> dict
```

```bash
python -m pipeline.verify.legacy_contract_compliance \
  --case-dir <case-dir> --candidate <candidate.elf> --manifest <manifest.json> \
  [--artifact <strategy-artifact.json>] [--rebuild]
```

It independently reads the original ELF, frozen `ContractV2`, fixture manifest,
candidate ELF, edit manifest and optional artifact file. The legacy result keeps
`compliant`, `checks`, `failed`, `rebuilt`, `reconstruct_detail` and the binding
fields; it never emits a generic `ContractComplianceRecordV1` or a generic
`status`/`passed` field. The legacy boolean is not translated into the generic S1
record vocabulary.

What is re-derived independently (the manifest is a claim, never authority):

- identity hashes: original vs fixture/contract, contract/fixture file hashes,
  candidate SHA, artifact canonical SHA when an artifact path is supplied;
  legacy guard manifests are allowlisted by `kind` and the result records the
  bound contract/fixture hashes;
- the manifest `kind` allowlist (`strategy-apply-record` and
  `dsl-instruction-guard-manifest`), contract schema validity, and the
  verifier-owned primitive authorization registry (below): every declared
  ContractV2 primitive must be supported; the manifest primitive claim (when
  present) must be supported, permitted for the manifest kind, and authorized
  by at least one declared Contract primitive; the manifest kind must be
  authorized by at least one declared Contract primitive;
- site bytes from the frozen fixture defect site (or a validated
  `site_override` address/bytes/non-empty x86-64 `operand_map`), the manifest
  site instruction/address claims, and the patch range mapping uniquely to an
  original executable, non-writable, file-backed `PT_LOAD`;
- replay of the declared edits and injection entry onto the original image,
  requiring byte-exact equality with the candidate, exactly the two legacy edit
  names `patch_site` + `stub_code`, valid non-overlapping ranges, and no changed
  original bytes outside declared edit/PHDR ranges;
- the 5-byte `E9` redirect at the derived site offset to the declared cave;
- zero-cave path: unchanged file size/headers, cave bytes zero in the original,
  cave range mapped uniquely by an executable non-writable file-backed `PT_LOAD`,
  original entry point unchanged;
- injection path: one authorized `new_pt_load` conversion of a `PT_NOTE`
  header, RX/no-W+X across the candidate, contract kind/flag/size/alignment/
  `p_align` policy, original `PT_LOAD` preservation, appended tail hash, stub
  range matches the edit, and independent structural derivation: injected
  segment lies wholly in the page-aligned zero-padded appended tail ending at
  EOF, has a non-overlapping virtual range, and its file bytes outside the stub
  are zero; manifest `cave_path` must agree with the derived path;
- shared per-case stub/data caps (contract policy with frozen legacy fallback
  limits), manifest stub code/data split consistency when those fields exist;
- manifest `checks` claims are recorded as untrusted
  (`engine_declared_checks`, `engine_self_report_trusted=false`); a claimed
  `no_model_bytes_outside_declared_edits` is ANDed with an independent changed
  byte count and never trusted on its own.

### Primitive authorization registry (`legacy-contract-primitive-map@1`)

The verifier owns a versioned mapping instead of trusting an unconstrained
ContractV2 primitive token or an engine self-report. Every ContractV2
`allowed_edits.primitives` entry must be a supported contract primitive ID, and
the manifest kind/primitive must be authorized by those declared primitives:

| Edit primitive / manifest claim | Permitted manifest kind | Authorized contract primitives | Enforced edit shape |
|---|---|---|---|
| `dsl_instruction_guard` (guard manifest claim) | `dsl-instruction-guard-manifest` | `dsl_instruction_guard`, `length_guard`, `dsl_site_guard` | 5-byte `E9` site redirect + `stub_code` in one injected RX `new_pt_load` segment |
| `length_guard` | `strategy-apply-record` | `length_guard` | 5-byte `E9` site redirect + `stub_code` in zero cave or one injected RX `new_pt_load` |
| `dsl_site_guard` | `strategy-apply-record` | `dsl_site_guard` | same strategy-apply-record shape |
| `strategy_plan` | `strategy-apply-record` | `strategy_plan` | same strategy-apply-record shape |
| absent manifest `primitive` | any allowlisted kind authorized by a contract primitive | — | the declared Contract primitive must authorize the manifest kind |

- Contract primitive IDs `bypass_call`, `null_guard`, `format_literalize` and any
  unknown token are unsupported by this legacy verifier and fail closed in
  `contract_authorizes_edits`.
- The legacy S1.1 frozen guard evidence claims edit mechanism
  `dsl_instruction_guard` while its Contract declares `length_guard` /
  `dsl_site_guard`; the registry records that authorization relation explicitly
  (never by deriving trust from the manifest certificate/checks).
- New check IDs: `manifest_primitive_authorized` and
  `manifest_kind_authorized_by_contract`; both are added after the existing
  checks so legacy check order is preserved. Each check's evidence records
  `registry_version`, the declared/authorized primitives and the manifest kind.

Verifier independence is hard: this module imports only `pipeline.verify.elf64`
(plus stdlib and `jsonschema`). It does not import `pipeline.repair`,
`pipeline.ai`, `pipeline.audit`, any legacy wrapper tool, `importlib` or
`subprocess`.

### Rebuild diagnostic boundary

`rebuild=True` is diagnostic only. The verifier never invokes or imports the repair
engine. With `rebuild=True`, the checker still decides `compliant` solely from
its own derivation, returns `rebuilt: null`, and records a
`rebuild_diagnostic` object (`requested=true`, `performed=false`,
`affects_compliance=false`, facade owner). The M2 compatibility facade may
invoke the repair package's public CLI as a separate subprocess and append `rebuilt` fields;
rebuild equality (or a forged `rebuilt` record) can never change `compliant`.
The checker also rejects forged manifest `checks`/`rebuilt` claims because they
are ignored for the verdict.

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

`tests/verify/test_behaviour.py`, `test_behaviour_attestation.py`,
`test_two_proof_gate.py`, `test_two_proof_coverage.py` and the shared fixtures
(`two_proof_fixtures.py`, `attestation_fixture.py`) cover the generic behaviour
proof, verify-side GuestAttestationV1 authentication/bindings, the #285 gate
(including the real production resolver integration) and the negative/mutation
cases for every weakened authentication, hash, binding and failure-attribution
check. `pytest -m guest` tests (not run on the host here) are the only place a
real guest VM is exercised; host test results never claim a real guest run.

## Capability scope binding (P1-1, issue #300)

`pipeline/verify/capability_scope.py` adapts the contract-owned
`CapabilityProfileV1` (ADR-0016) to the OutcomeV2 representation:

- `verified_scope.capability_profile` has exactly `capability_id`,
  `version` (string) and `sha256`; `bindings.capability_profile_sha256`
  must equal `SHA-256("CapabilityProfileV1\n" + canonical_json(profile))`.
- `CapabilityProfileV1.version` is an integer; the adapter serialises it to a
  string for the OutcomeV2 scope (for example integer 1 becomes `"1"`).
- Execution binding requires a **complete normalized capability request**
  (`request=...`), a complete `current_dependency_versions` snapshot and a
  UTC reference time (`now` omitted uses actual current UTC). Missing request
  fields raise/return `missing_scope_fields:<path>`; omitted dependencies
  produce `dependency_versions_missing`; request/declaration differences
  produce `scope_mismatch:<field>`; partial matching is display-only via
  `require_complete_request=False`.
- In this P1-1 slice self-assembled profiles are capped at `EXPERIMENTAL` by
  the contract, so `capability_scope_from_profile(...)` with the default
  `require_supported=True` raises `capability_not_supported` and no binding
  can be verified as SUPPORTED. `require_supported=False` is display/assembly
  only and must never be treated as a verified claim.
- `validate_capability_scope(...)` and `verify_outcome_capability_binding(...)`
  fail closed on incomplete requests, omitted dependencies, missing/invalid
  bindings, missing scope, hash/id/version mismatch, unknown scope fields,
  invalid profiles, and STALE/BLOCKED/EXPERIMENTAL/ANALYSIS_ONLY/UNSUPPORTED
  profiles unless `require_supported=False` is explicitly requested for
  display-only validation.
- These helpers do not write a verified claim and do not replace full
  OutcomeV2 semantic validation; only the verifier may write verified claims.
  Independent issuer signature/artifact verification and held-out evaluation
  admission are future work (see ADR-0016).
