# Interfaces: frozen handoffs between seats

A handoff is a JSON artifact with a schema and a SHA-256. A chat message is only
a notification; it is not a handoff.

| ID | Artifact | Producer | Consumer | Schema | Frozen |
|---|---|---|---|---|---|
| H1 | `contract.json` | M1 (review M3) | M2, M3, M4, M5 | `ContractV1` | G1 |
| H2 | `fixture-manifest.json` | M3 | M4, M5 | `FixtureManifestV1` | G1 |
| H3 | `cases/{valid,invalid,poc}.json` | M3 | verifier; PoC only to M4 | `CaseSetV1` | G1 |
| H4 | `disassembly.json` + finding | M4 | M1, M5, M2 | `DisassemblyViewV1`, `FindingV1` | G2 |
| H5 | `fix-plan.json` (3 runs) | M4 | M1, M3, M5 | `FixPlanV1` | G2 |
| H6 | `audit-report.md` + raw responses | M4 | all | report template | G2 |
| H7 | `candidate.elf` + `edit-manifest.json` | M5 | M3, M2 | `EditManifestV1`, `CandidateV1` | G3 |
| H8 | `observations-*.json` | M3 | M2, M1 | `ObservationV1` | G3 |
| H9 | `verdict.json` | M3 verifier | M2, M1 | `VerdictV1` | G3 |
| H10 | `evidence-bundle.json` | M1 assembles | M2, report | `EvidenceBundleV1` | G4 |
| H11 | `var/events/{task_id}.jsonl` + SSE replay | runner (infra, M1) | M2 | `gui-events-v1` (this directory) | G2 |
| H12 | `requirements-draft.json` + contract freeze | M2 with M1 policy review | Jobs, Verify, M4 | `RepairContractDraftV1`, `RepairContractFreezeV1` | proposed (ADR-0014) |
| H13 | `case-set-v2.json` + oracle profile | M2/M3 | Jobs, Verify | `CaseSetV2`, `OracleProfileV1` | proposed (ADR-0014) |
| H14 | `oracle-observation.json` + validation record | M3 Verify | Jobs, Verify, GUI | `OracleObservationV1`, `OracleValidationRecordV1` | proposed (ADR-0014) |
| H15 | `outcome-v2.json` | M3 Verify claim / M2 Jobs aggregation | GUI, release, audit | `RepairJobOutcomeV2` | proposed (ADR-0015) |
| H16 | `verification-evidence-bundle.json` | M3 Verify (frozen after verification) | release, audit, GUI | `RepairVerificationEvidenceBundleV1` | proposed (ADR-0015) |
| H17 | `release-envelope.json` | release governance (M1/M2) | deploy, GUI, audit | `RepairReleaseEnvelopeV1` | proposed (ADR-0015) |
| H18 | `capability-profile-v1.json` | capability certification flow | analysis, AI, repair, verify, Jobs, GUI, release | `CapabilityProfileV1` (+ `CapabilityDeclarationV1`, `CapabilityEvidenceV1`) | proposed (ADR-0016) |
| H19 | `capability-attestation-v1.json` + pinned trust root | independent issuer/evaluator (future); trust root out of band | contract verifier, future capability admission, GUI, audit | `CapabilityAttestationV1` (+ `CapabilityTrustRootV1`) | proposed (ADR-0016 follow-up) |

## Rules

1. A consumer does not start until the producer commits the artifact with a
   SHA-256.
2. A frozen artifact changes only with a new version and an ADR. The old version
   stays readable.
3. The verifier consumes H7 and H8, not a chat description of the patch.
4. The GUI consumes H4-H9 as persisted JSON; it never imports the producer's
   code to recompute a result.
5. A model output (H5) is untrusted display data. It never changes the contract,
   the corpus, the tools or the verdict.

## P0-5 lifecycle and outcome handoffs

- [contract-caseset-oracle-lifecycle-v1.md](contract-caseset-oracle-lifecycle-v1.md)
  — RepairContractDraftV1/RepairContractFreezeV1, CaseSetV2, OracleProfileV1
  (OracleExitV1 current generic scope), independent oracle recomputation,
  legacy CaseSetV1 migration and the fail-closed execution gate.
- [repair-job-outcome-v2.md](repair-job-outcome-v2.md) — RepairJobOutcomeV2
  domains/failure attribution, verifier-only verified claim, S1ExecutionResultV1
  and legacy VerdictV1 mappings, and the F2 naming decision:
  `RepairVerificationEvidenceBundleV1` (post-verification bundle) and
  `RepairReleaseEnvelopeV1` (release envelope). Existing input-evidence
  `RepairEvidenceBundleV1` and legacy `EvidenceBundleV1` are unchanged.

## P1-1 capability handoff

- [capability-profile-v1.md](capability-profile-v1.md) — CapabilityProfileV1,
  CapabilityDeclarationV1, CapabilityEvidenceV1, standard IDs, fail-closed
  support-level derivation (`SUPPORTED`/`EXPERIMENTAL`/`ANALYSIS_ONLY`/`UNSUPPORTED`/
  `BLOCKED`/`STALE`), revocation/expiry/dependency-change invalidation and the
  canonical hash bound into `RepairJobOutcomeV2.bindings.capability_profile_sha256`.
- [capability-attestation-v1.md](capability-attestation-v1.md) —
  CapabilityAttestationV1/CapabilityTrustRootV1 independent evidence
  verification primitives (pinned Ed25519 trust root, immutable artifact
  size/SHA-256 resolution, held-out/sealed evaluation standard). Verification
  only: no admission decision is wired and `SUPPORTED` remains unreachable.

## Location

- Schemas: `schemas/`.
- Runtime artifacts: `var/` (gitignored), copied into evidence only by M1.
- Gate records: `docs/plan/records/`.
