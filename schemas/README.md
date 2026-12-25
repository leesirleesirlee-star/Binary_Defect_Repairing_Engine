# Schemas

Owned by M1 (`contract` module). JSON Schema 2020-12. Every schema has an
`examples/` file and a test under `tests/contract/`.

| Schema | Producer | Consumer | Frozen |
|---|---|---|---|
| `ContractV1` | M1 | all | G1 |
| `FixtureManifestV1` | M3 | M4, M5 | G1 |
| `CaseSetV1` | M3 | verifier | G1 |
| `DisassemblyViewV1` | M4 | M5, M2 | G2 |
| `FindingV1` | M4 | M1, M5, M2 | G2 |
| `FixPlanV1` | M4 | M1, M3, M5 | G2 |
| `AuditReportV1` | M4 | M1 | G2 |
| `EditManifestV1` | M5 | M3, M2 | G3 |
| `CandidateV1` | M5 | M3, M2 | G3 |
| `ObservationV1` | M3 | M2, M1 | G3 |
| `VerdictV1` | M3 | M2, M1 | G3 |
| `TaskViewV1` | M2 | GUI | G4 |
| `EvidenceBundleV1` | M1 | report | G4 |
| `FixPlanV3` | M4 | M1, M5, M3 | proposed (ADR 0007) |
| `FindingV3` | M4 | M1, M5, M2 | proposed (ADR 0007) |
| `RepairContractDraftV1` | M2 | Jobs, Verify, M4 | proposed (ADR-0014) |
| `RepairContractFreezeV1` | M2 | Jobs, Verify, GUI | proposed (ADR-0014) |
| `CaseSetV2` | M2 (M3 review) | Jobs, Verify | proposed (ADR-0014) |
| `OracleProfileV1` | M2 (M3 review) | Verify, Jobs, M4 | proposed (ADR-0014) |
| `OracleObservationV1` | M3 | Verify | proposed (ADR-0014) |
| `OracleValidationRecordV1` | M3 | Jobs, Verify, GUI | proposed (ADR-0014) |
| `RepairJobOutcomeV2` | M2 | GUI, Verify, Jobs | proposed (ADR-0015) |
| `RepairVerificationEvidenceBundleV1` | M2/M3 | release, GUI, evidence | proposed (ADR-0015) |
| `RepairReleaseEnvelopeV1` | M1/M2 | release, GUI | proposed (ADR-0015) |
| `CapabilityDeclarationV1` | M2 | registry consumers, review | proposed (ADR-0016) |
| `CapabilityEvidenceV1` | M2/M3 evidence assembly | registry consumers, GUI, audit | proposed (ADR-0016) |
| `CapabilityProfileV1` | M2 certification | analysis, AI, repair, verify, Jobs, GUI, release | proposed (ADR-0016) |
| `CapabilityTrustRootV1` | M1 / independent trust administrator (out of band) | contract verifier, future admission, audit | proposed (ADR-0016 follow-up) |
| `CapabilityAttestationV1` | independent issuer/evaluator (future) | contract verifier, future admission, GUI, audit | proposed (ADR-0016 follow-up) |

## New in P0-5 (#279, ADR-0014/ADR-0015)

- New lifecycle/oracle/outcome schemas use self-identifying string
  `schema_version` constants (for example `"RepairContractDraftV1"`). Existing
  schemas and examples are unchanged; the old V1 result models stay readable.
- Semantic validation beyond JSON Schema is implemented in
  `schemas/lifecycle_semantics.py`, `schemas/oracle_semantics.py` and
  `schemas/outcome_semantics.py`; runtime services must enforce equivalent
  checks and fail closed.
- Evidence-bundle naming decision (F2): the existing input-evidence hash domain
  `RepairEvidenceBundleV1` (RepairJobV1.provenance.evidence_bundle_sha256) and
  legacy `EvidenceBundleV1` are unchanged. The post-verification immutable
  bundle is `RepairVerificationEvidenceBundleV1` and the release record is
  `RepairReleaseEnvelopeV1`; see ADR-0015 and
  `docs/interfaces/repair-job-outcome-v2.md`.

## New in P1-1 (#300, ADR-0016)

- `CapabilityDeclarationV1`, `CapabilityEvidenceV1` and
  `CapabilityProfileV1` define the versioned capability source: declared scope,
  hash-bound positive/negative/attack test evidence and derived certification.
- `schemas/capability_ids.py` holds standard IDs (formats, architectures,
  OS/ABI, site kinds, defect mechanisms, strategy atoms, backends, analysis
  tools, proof types, oracle profiles, guest profiles, dependency keys and
  recertification triggers).
- `schemas/capability_semantics.py` derives the support level
  (`EXPERIMENTAL`/`ANALYSIS_ONLY`/`UNSUPPORTED`/`BLOCKED`/`STALE` in this
  self-declared slice; `SUPPORTED` is reserved for future independently
  signed/artifact-verified evidence and is never derived here). A stored
  `SUPPORTED` is rejected with `supported_requires_independent_attestation`;
  revocation yields `BLOCKED`, actual-UTC expiry or dependency
  change/missing/incomplete snapshot yields `STALE`, and execution request
  completeness is validated with `missing_scope_fields:<path>`.
- New capability schemas use self-identifying string `schema_version` constants
  (for example `"CapabilityProfileV1"`), consistent with the ADR-0014/0015
  contract family; see ADR-0016 and
  `docs/interfaces/capability-profile-v1.md`.
- `schemas/capabilities/` holds the initial versioned capability registry rows
  (Linux x86-64 ET_EXEC EXPERIMENTAL; PIE/stripped UNSUPPORTED). No row claims
  SUPPORTED: self-declared derivation caps at EXPERIMENTAL and stored SUPPORTED
  is rejected; independent verifier/issuer signature and artifact verification
  remain future work. See `schemas/capabilities/README.md` and
  `tests/contract/test_capability_registry_data.py`.
- `CapabilityTrustRootV1` and `CapabilityAttestationV1` define pinned
  public-key trust material and independent evidence attestations;
  `schemas/capability_attestation.py` verifies issuer-signed attestation
  integrity and structural validation: canonical Ed25519 signature, safe
  immutable-artifact SHA-256/size resolution (including parent-directory
  symlink rejection) and the held-out/sealed evaluation standard. Trust-root
  provenance pinning is a caller/admission precondition (not proved by the
  verifier); independent verifier/evaluator signatures, recomputation of
  evaluation results and admission wiring remain future work. No admission
  decision is wired, `derive_capability_status` never returns `SUPPORTED`, and
  the checked-in example uses ephemeral test keys; see
  `docs/interfaces/capability-attestation-v1.md`.


## Rules

- A schema change is an ADR plus an M1 PR; all consumers review.
- Additive fields bump the minor version; removing or renaming bumps the major
  version. The old schema stays in the repository.
- `schema_version` is an integer in every payload.
- Examples are validated by `tests/contract/`.
- No schema carries source text, source paths, keys or client data.

## Naming

`<Name>V<major>.schema.json`, for example `ContractV1.schema.json`.

## New in #448 (snapshot-bound compiler path, ADR-0020 addendum)

- `CompilerRuntimeSnapshotV1` binds the actual compiler runtime environment and compiler/
  rule-set/manifest identity: Python implementation/version/ABI, host OS/arch, target
  OS/arch/ABI (explicit target or documented host default), explicit toolchain
  applicable=false+reason, critical dependency versions/sources + requirements.txt
  digest, canonical serializer id/version/domain separation + implementation digest,
  schema bundle versions + per-file SHA-256 + bundle hash, and compiler implementation
  digests. `hashed_fields` is bound by `snapshot_sha256`; `non_hashed_metadata`
  (captured_at_utc, host_platform_release) is display-only and excluded. No secrets,
  absolute paths, usernames or environment-variable values are included.
- `CompilerManifestV1` binds compiler identity, the snapshot reference and input/output
  bindings; `ContractInstantiationRecordV2` and `RepairContractFreezeV3` reference the
  snapshot and manifest and remain acyclic (record never binds the freeze).
- `schemas/compiler_runtime.py` implements production capture, domain-separated hashes,
  manifest construction, authoritative validators and replay environment validation.
  `schemas/contract_compiler.py` adds `instantiate_contract_v2`,
  `build_contract_freeze_v3` and validator wrappers.
- Historical `ContractInstantiationRecordV1` / `RepairContractFreezeV2` schemas,
  functions, canonical vectors and hashes are unchanged and remain historical/test-only;
  the authoritative path rejects V1 records / V2 freezes and missing snapshots. Test-only
  snapshot injection lives under `tests/contract/` and cannot produce accepted artifacts.
- Provenance/reproducibility only: not a Guest proof, independent verifier trust root,
  signing attestation, or P0-7/P0-10/P0-5 completion.

## New in #451 (rescoped 2026-12-25: schema/control-plane compatible assets only)

- `OraclePrecheckBundleV1`, `ResourceBudgetV1`, `PolicyCaseTemplatesV1` schemas and
  `schemas/policy_registries.py` are added as compatible assets for #452/#453.
  OraclePrecheckBundleV1 keeps fields compatible with #453; the strict attestation_ref
  CAS-pattern and normative required_checks/binding enforcement are deferred to #453.
- Single authoritative `CompilerManifestV1` remains #448's snapshot-bound manifest; the
  old #451 duplicate build-identity manifest is not added. Frozen
  `ContractInstantiationRecordV1` / `RepairContractFreezeV2` schemas and old canonical
  vectors are unchanged. B1-B12 enforcement needing new V2/V3 fields or legacy compiler
  changes is deferred pending M1 decision; no full security-closure claim is made.
