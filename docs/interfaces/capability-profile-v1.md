# CapabilityProfileV1, CapabilityDeclarationV1 and CapabilityEvidenceV1 (H18)

Issue #300 / ADR-0016 / Charter V2.0.1 section 3.3 and P1-1. Status: proposed.

## Handoff

| Artifact | Producer | Consumers | Schema | Frozen |
|---|---|---|---|---|
| `CapabilityDeclarationV1` | M2 contract (M4/M5 input) | registry consumers, review | `CapabilityDeclarationV1.schema.json` | proposed (ADR-0016) |
| `CapabilityEvidenceV1` | verifier/test harness evidence assembly | registry consumers, GUI, release audit | `CapabilityEvidenceV1.schema.json` | proposed (ADR-0016) |
| `CapabilityProfileV1` | capability certification flow (M2 storage, M3/M4/M5 evidence) | analysis, AI, repair, verify, Jobs, GUI, evidence/release | `CapabilityProfileV1.schema.json` | proposed (ADR-0016) |

A `CapabilityProfileV1` binds a declaration, hash-bound evidence and a derived
certification record. Its canonical hash is:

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
returns one of `SUPPORTED`, `EXPERIMENTAL`, `ANALYSIS_ONLY`, `UNSUPPORTED`,
`BLOCKED`, `STALE`:

1. `revoked_at` or `revocation_reason` present -> `BLOCKED`.
2. Certification dates present and `now >= valid_until` -> `STALE`.
3. `current_dependency_versions` supplied and any declared dependency key differs or is missing -> `STALE`.
4. Repair backend declared and ALL of the following hold -> `SUPPORTED`:
   - analysis toolchain non-empty; repair backend version and strategy atoms non-empty;
   - verifier id, both `independent_compliance` and `behaviour` proof types, and oracle profile ids present;
   - guest profile id and valid guest image SHA-256;
   - at least one positive, one negative and one attack test, all `passed`, with valid hashes and unique ids;
   - evidence refs include at least one `compliance_proof` and one `behaviour_proof`;
   - certification version >= 1, rule version `CapabilityCertificationV1`, valid `certified_at`/`valid_until` window, all seven dependency versions, non-empty recertification triggers;
   - profile `known_limitations` non-empty and all identities/versions match.
5. Repair backend declared but proof incomplete -> `EXPERIMENTAL`.
6. No repair backend, analysis toolchain declared -> `ANALYSIS_ONLY`.
7. Otherwise -> `UNSUPPORTED`.

`capability_profile_errors(...)` also requires the stored `derived_status` to
equal the derived status. A hand-written `SUPPORTED` with missing evidence,
failed tests, missing independent proof, missing certification or missing
dependency versions is rejected (`supported_requires_complete_evidence`, plus
`derived_status_mismatch`). Revoked or expired/dependency-changed profiles
must be stored as `BLOCKED` or `STALE`; they cannot be claimed as supported.

## Lifecycle and recertification

- `certification_version` starts at 1 for a certified profile; 0 means not certified.
- `certified_at`/`valid_until` are timezone-qualified ISO-8601 timestamps; both are required when certified and `valid_until > certified_at`.
- `revoked_at` and `revocation_reason` are both-or-neither; revocation dominates all other states.
- A dependency change (backend, verifier, oracle profile, guest image, parser/toolchain, execution environment, analysis toolchain) requires recertification before `SUPPORTED` may be claimed again.
- Unsupported/analysis-only or incomplete experimental capabilities may have `certification_version: 0`, null dates and empty triggers/dependency versions.

## Examples and tests

- `schemas/examples/CapabilityProfileV1-supported-example.json` (SUPPORTED)
- `schemas/examples/CapabilityProfileV1-experimental-example.json`
- `schemas/examples/CapabilityProfileV1-analysis-only-example.json`
- `schemas/examples/CapabilityProfileV1-unsupported-example.json`
- `schemas/examples/CapabilityProfileV1-stale-example.json`
- `schemas/examples/CapabilityProfileV1-revoked-example.json`
- `schemas/examples/CapabilityDeclarationV1-example.json`
- `schemas/examples/CapabilityEvidenceV1-example.json`
- `tests/contract/test_capability_profile_v1.py` covers positives, negatives and attacks: incomplete/failed/missing evidence, forged SUPPORTED, expiry, revocation, dependency change, future/equal timestamps, duplicates, identity mismatch and hash stability.

## Scope limitations of this contract slice

This PR defines the contracts, standard IDs, derivation/validation semantics and
tests. Downstream enforcement and consumption are follow-up slices of #300:
analysis capability detection and support-matrix enforcement; AI/repair/verify
consumers; GUI display of evidence, expiry and revocation; removal of
duplicated hard-coded role/site/backend mappings; and binding the profile hash
into every job outcome/evidence flow. Guest profiles cover the current
`config_record` HMAC attestation; stronger remote attestation is a separate
future capability and is not claimed here.
