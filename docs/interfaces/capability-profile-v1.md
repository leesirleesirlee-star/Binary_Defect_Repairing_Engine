# CapabilityProfileV1, CapabilityDeclarationV1 and CapabilityEvidenceV1 (H18)

Issue #300 / ADR-0016 / Charter V2.0.1 section 3.3 and P1-1. Status: proposed.

## Handoff

| Artifact | Producer | Consumers | Schema | Frozen |
|---|---|---|---|---|
| `CapabilityDeclarationV1` | M2 contract (M4/M5 input) | registry consumers, review | `CapabilityDeclarationV1.schema.json` | proposed (ADR-0016) |
| `CapabilityEvidenceV1` | verifier/test harness evidence assembly | registry consumers, GUI, release audit | `CapabilityEvidenceV1.schema.json` | proposed (ADR-0016) |
| `CapabilityProfileV1` | capability certification flow (M2 storage, M3/M4/M5 evidence) | analysis, AI, repair, verify, Jobs, GUI, evidence/release | `CapabilityProfileV1.schema.json` | proposed (ADR-0016) |

A `CapabilityProfileV1` binds a declaration, hash-bound evidence and a derived
certification record. This P1-1 slice is **self-declared/assembly-only**: it
never derives `SUPPORTED`; a self-assembled repair profile is capped at
`EXPERIMENTAL` and a stored `SUPPORTED` is rejected. `SUPPORTED` is reserved
for a future independent verifier/issuer signed, artifact-verified evidence
bundle (see "Independent evidence trust boundary and SUPPORTED admission"
below). Its canonical hash is:

```text
capability_profile_sha256 = SHA-256("CapabilityProfileV1\n" + canonical_json(profile))
```

where `canonical_json` is sorted-key, compact UTF-8 JSON with no NaN, matching
the canonical JSON convention already used by the contract semantics modules.
This hash is the value bound into `RepairJobOutcomeV2.bindings.capability_profile_sha256`.

## Objects

### CapabilityDeclarationV1

Declares the claimed scope only; it never asserts `SUPPORTED`:

- identity: `capability_id`, `version`;
- format, architecture (ISA/bitness/endianness), environment (OS/ABI/loader/runtime);
- binary features: ELF type, PIE, stripped, relocation, linkage;
- defect mechanism and site kind (plus optional CWE/description);
- analysis toolchain (`tool_id`/`tool_version` entries, parser version);
- repair backend id/version and declared strategy atoms (nullable for analysis-only);
- verification profile: verifier id, proof types, oracle profile ids;
- guest profile id and guest image SHA-256.

### CapabilityEvidenceV1

Hash-bound evidence for one capability version:

- `tests`: positive, negative and attack test records with status
  (`passed`/`failed`/`not_run`), command, `evidence_sha256` and
  `run_record_sha256`;
- `evidence_refs`: run record/report/artifact/attestation/compliance proof/
  behaviour proof references with `ref_id`, kind and SHA-256;
- test ids and ref ids must be unique.

### CapabilityProfileV1

Top-level document containing `schema_version`, `capability_id`, `version`,
`declaration`, `evidence`, `certification`, `known_limitations`.

Certification/lifecycle fields live in `certification`:
`certification_version`, `certification_rule_version`, `certified_at`,
`valid_until`, `revoked_at`, `revocation_reason`, `recertification_triggers`,
`dependency_versions`, `derived_status`.

## Standard IDs (initial envelope)

- formats: `elf`, `pe`, `macho`, `wasm`;
- architectures: `x86-64`, `aarch64`; bitness 32/64; endianness little/big;
- OS: `linux`, `darwin`, `windows`; ABI: `sysv-amd64`, `aarch64-linux`, `ms-x64`, `darwin-arm64`;
- ELF types: `ET_EXEC`, `ET_DYN`, `ET_REL`; relocation: `none`, `static`, `dynamic`, `pie`; linkage: `static`, `dynamic`;
- site kinds: `memory_access`, `load_site`, `store_site`, `call_site`, `branch_site`, `format_site`;
- defect mechanisms: `stack_buffer_overflow`, `heap_buffer_overflow`, `use_after_free`, `format_string`, `integer_overflow`, `null_deref`;
- strategy atoms: `write_stream`, `skip_site`, `branch_error_block`, `exit`;
- repair backends: `s1-direct-patch`, `binary-rewriter`, `scribe-style`;
- analysis tools: `objdump`, `ghidra`, `capstone`, `angr`, `radare2`;
- proof types: `independent_compliance`, `behaviour`, `backend_specific`;
- oracle profiles: `OracleExitV1`, `OracleOutputV1`, `OracleIOV1`, `OracleSideEffectV1`, `OracleDifferentialV1`;
- guest profiles: `lima-vz-aarch64-qemu-x86-64-config-record`, `local-host-test`;
- test kinds: `positive`, `negative`, `attack`; statuses: `passed`, `failed`, `not_run`;
- evidence-ref kinds: `run_record`, `report`, `artifact`, `attestation`, `compliance_proof`, `behaviour_proof`;
- dependency keys: `repair_backend`, `verifier`, `oracle_profile`, `guest_image`, `parser_toolchain`, `execution_environment`, `analysis_toolchain`;
- recertification triggers: `repair_backend_changed`, `verifier_changed`, `oracle_profile_changed`, `guest_image_changed`, `parser_toolchain_changed`, `execution_environment_changed`, `analysis_toolchain_changed`, `dependency_version_changed`, `certification_expired`, `revocation`.

## Derivation rules (fail closed)

`derive_capability_status(profile, now=..., current_dependency_versions=...)`
returns one of `EXPERIMENTAL`, `ANALYSIS_ONLY`, `UNSUPPORTED`, `BLOCKED`,
`STALE` in this slice (`SUPPORTED` is reserved and never derived here):

1. `revoked_at` or `revocation_reason` present -> `BLOCKED`.
2. Reference time: `now` is timezone-qualified ISO-8601; when omitted the
   actual current UTC time is used (not a skipped check). An invalid explicit
   `now` fails closed as `STALE` with `invalid_reference_time:now`.
3. Certification dates present and `now >= valid_until` -> `STALE`.
4. Lifecycle dependency verification requires a complete
   `current_dependency_versions` snapshot (all seven keys). A missing,
   non-object or incomplete snapshot yields `STALE` and validation errors;
   any declared dependency key differing or missing -> `STALE`. Omitted
   snapshots are never treated as unchanged.
5. Repair backend declared -> `EXPERIMENTAL` (self-declared max; complete
   evidence/certification still validates shape and is reported in
   `capability_profile_errors` when a `SUPPORTED` claim is present, but can
   never raise the status).
6. No repair backend, analysis toolchain declared -> `ANALYSIS_ONLY`.
7. Otherwise -> `UNSUPPORTED`.

`capability_profile_errors(...)` requires the stored `derived_status` to
equal the derived status, requires a complete dependency snapshot whenever the
profile has certification dates/version or declared dependency versions, and
rejects any stored `SUPPORTED` with
`supported_requires_independent_attestation` (plus
`supported_requires_complete_evidence` when proof/certification fields are
incomplete). Revoked/expired/dependency-changed profiles must be stored as
`BLOCKED` or `STALE`; they cannot be claimed as supported.

### Request completeness and display-only matching

Consumers of this contract (analysis support gate, repair gate, AI authoring
context and verifier binding) must treat execution checks as fail-closed:

- execution calls require a **complete normalized capability request** covering
  all declared scope fields (format, architecture, environment, binary
  features, defect, analysis toolchain/parser, repair backend/version/strategy
  atoms, verification verifier/proofs/oracles, guest profile/image);
- missing required scope fields produce `missing_scope_fields:<path>` and
  `supported=false`/`allowed=false`; unknown fields or malformed types fail
  closed;
- partial request matching is **display-only** (for example support-matrix or
  non-decision views) and must never authorize repair, verification binding or
  a supported AI context;
- execution calls must also pass a complete dependency snapshot; omitted
  dependency snapshots produce `dependency_versions_missing` and cannot
  authorize any supported/verified/allowed result.

The contract module exposes the shared primitives
`capability_request_errors(request, require_complete_request=True)`,
`capability_request_missing_fields(errors)` and
`capability_request_scope_mismatches(profile, request)`. Analysis, AI, repair
and verifier-bind consumers must call these with the strict default; only
explicit display-only views may pass `require_complete_request=False`.

### Independent evidence trust boundary and SUPPORTED admission

This base slice has no independent verifier/issuer signatures, trust root or
artifact resolution; therefore no `SUPPORTED` profile is admitted. The
follow-up contract slice adds verification primitives
(`CapabilityAttestationV1`, `CapabilityTrustRootV1`,
`schemas/capability_attestation.py` — see
[capability-attestation-v1.md](capability-attestation-v1.md)) that verify an
independently signed evidence bundle against a pinned trust root, resolve and
SHA-256 verify immutable artifacts (repository-relative paths only), and check
an evaluation evidence standard separating development tests from independent
held-out/sealed evaluation (evaluator/issuer/verifier identity, denominator,
failure list, excluded samples and cross-environment/cross-sample results).
Those are verification primitives only: no admission decision is wired,
`derive_capability_status` still never returns `SUPPORTED`, and a single
synthetic ELF or single-suite pass is not generality/effectiveness evidence.
See ADR-0016 for the ISO/IEC/IEEE 15026-2, SLSA, in-toto and NIST SP 800-218
mapping; provenance/assurance-case separation and independent verification
remain mandatory before any `SUPPORTED` claim.

## Lifecycle and recertification

- `certification_version` starts at 1 for a certified profile; 0 means not certified.
- `certified_at`/`valid_until` are timezone-qualified ISO-8601 timestamps; both are required when certified and `valid_until > certified_at`.
- `revoked_at` and `revocation_reason` are both-or-neither; revocation dominates all other states.
- A dependency change (backend, verifier, oracle profile, guest image, parser/toolchain, execution environment, analysis toolchain) requires recertification before `SUPPORTED` may be claimed again.
- Unsupported/analysis-only or incomplete experimental capabilities may have `certification_version: 0`, null dates and empty triggers/dependency versions.

## Examples and tests

- `schemas/examples/CapabilityProfileV1-self-declared-complete-example.json`
  (complete self-declared evidence, correctly capped at `EXPERIMENTAL`)
- `schemas/examples/CapabilityProfileV1-experimental-example.json`
- `schemas/examples/CapabilityProfileV1-analysis-only-example.json`
- `schemas/examples/CapabilityProfileV1-unsupported-example.json`
- `schemas/examples/CapabilityProfileV1-stale-example.json`
- `schemas/examples/CapabilityProfileV1-revoked-example.json`
- `schemas/examples/CapabilityDeclarationV1-example.json`
- `schemas/examples/CapabilityEvidenceV1-example.json`
- `tests/contract/test_capability_profile_v1.py` covers positives, negatives and attacks: incomplete/failed/missing evidence, forged SUPPORTED, expiry, revocation, dependency change, future/equal timestamps, duplicates, identity mismatch and hash stability.

## Registry data

- `schemas/capabilities/` is the initial versioned capability registry source:
  `elf-x86-64-et-exec-s1.json` (EXPERIMENTAL; no bound evidence/certification yet)
  and `elf-x86-64-pie-stripped.json` (UNSUPPORTED with explicit refusal scope).
- No registry row is SUPPORTED until real hash-bound evidence, independent proof
  records and a certification window/dependencies exist; see
  `schemas/capabilities/README.md` and
  `tests/contract/test_capability_registry_data.py`.

## Certification workflow helpers

`schemas/capability_certification.py` operationalises the lifecycle rules
without allowing hand-written support claims:

- `certify_capability_profile(declaration, evidence, known_limitations=...,
  certified_at=..., valid_until=..., dependency_versions=...,
  recertification_triggers=..., now=..., current_dependency_versions=...)` —
  validates inputs, builds `CapabilityProfileV1`, derives `derived_status` via
  `derive_capability_status`, validates the resulting profile and fails closed
  with `CapabilityCertificationError` (`invalid_declaration`,
  `invalid_evidence`, `capability_mismatch`, `invalid_known_limitations`,
  `invalid_capability_profile`, `dependency_versions_missing`). This slice is
  self-declared only: the caller cannot supply SUPPORTED and the derived status
  is capped at EXPERIMENTAL. `now` omitted uses actual current UTC and never
  defaults to `certified_at`; an old window therefore yields STALE rather than
  reviving support. A complete current dependency snapshot is required
  explicitly; omitted snapshots raise `dependency_versions_missing`.
- `refresh_capability_status(profile, now=..., current_dependency_versions=...)`
  returns a copy with `derived_status` recomputed to STALE/BLOCKED/
  EXPERIMENTAL/ANALYSIS_ONLY/UNSUPPORTED after expiry, dependency change or
  revocation; the original profile is not mutated. It requires an explicit
  dependency snapshot and raises `dependency_versions_missing` otherwise.
- `invalidation_reasons(profile, now=..., current_dependency_versions=...)`
  reports `revoked`, `certification_expired`,
  `dependency_versions_missing` and/or `dependency_changed:<key>`.
- `revoke_capability_profile(profile, revoked_at=..., revocation_reason=..., now=...,
  current_dependency_versions=...)` records revocation and derives BLOCKED;
  both timestamp and non-empty reason are required, and the dependency
  snapshot is explicit.
- `tests/contract/test_capability_certification.py` covers self-declared
  profiles capped at EXPERIMENTAL, omitted-now old windows yielding STALE,
  forged evidence never becoming SUPPORTED, explicit dependency snapshot
  requirements, invalid input errors, STALE refresh, invalidation reasons and
  revocation.

## Scope limitations of this contract slice

This PR defines the contracts, standard IDs, derivation/validation semantics and
tests. It is deliberately conservative: self-assembled profiles are capped at
`EXPERIMENTAL`, so there is no production `SUPPORTED` capability in P1-1.
Downstream enforcement and consumption are follow-up slices of #300:
analysis capability detection and support-matrix enforcement; AI/repair/verify
consumers; GUI display of evidence, expiry and revocation; removal of
duplicated hard-coded role/site/backend mappings; and binding the profile hash
into every job outcome/evidence flow. Guest profiles cover the current
`config_record` HMAC attestation; stronger remote attestation is a separate
future capability and is not claimed here. Independent issuer signature
verification, artifact resolution and held-out/sealed evaluation admission are
required future work and are not claimed by this slice.
