# ADR-0016: CapabilityProfileV1, evidence-derived support levels and certification lifecycle

- Status: Proposed
- Date: 2026-12-16
- Issue: #300 (P1-1)
- Related: ADR-0014 (contract/case-set/oracle lifecycle), ADR-0015 (OutcomeV2 and evidence naming), Charter V2.0.1 sections 3.3 and 12.3 P1-1, plan/37 P1-1

## Context

BDRE has a working narrow General-repair v1 path, but support claims are not yet
represented by a versioned capability contract. Hard-coded capability-like
mappings exist across analysis, AI, repair, verify, GUI and benchmarks; a
developer could claim support without evidence, and there is no lifecycle
record for expiry, revocation or dependency change. Charter V2.0.1 section 3.3
requires capability declaration, evidence and certification to be separate,
with support levels derived from evidence and with STALE/BLOCKED invalidation.

## Decision

1. Add three contract-owned JSON Schemas (draft 2020-12):
   `CapabilityDeclarationV1.schema.json`, `CapabilityEvidenceV1.schema.json` and
   `CapabilityProfileV1.schema.json`.
2. Add `schemas/capability_ids.py` with the initial standard ID sets for formats,
   architectures, OS/ABI, ELF types, site kinds, defect mechanisms, strategy
   atoms, repair backends, analysis tools, proof types, oracle profiles, guest
   profiles, test kinds/statuses, evidence-ref kinds, dependency keys and
   recertification triggers.
3. Add `schemas/capability_semantics.py` implementing deterministic derivation:
   `derive_capability_status`, `capability_profile_errors`,
   `dependency_changes`, `is_supported_within_scope`, `declaration_errors`,
   `evidence_errors` and `capability_profile_sha256`.
4. `SUPPORTED` is never derived from self-assembled profiles in this slice.
   Self-declared evidence (even complete positive/negative/attack tests,
   hash-bound refs, independent compliance and behaviour proof records,
   certification dates, dependency versions and recertification triggers) is
   capped at `EXPERIMENTAL`. A stored `derived_status` of `SUPPORTED` is
   rejected with `supported_requires_independent_attestation`; a stored
   status that disagrees with derivation fails closed. `SUPPORTED` is reserved
   for future independently signed and artifact-verified evidence bundles (see
   "Evidence trust boundary and SUPPORTED admission" below).
5. Support levels are `SUPPORTED`, `EXPERIMENTAL`, `ANALYSIS_ONLY`,
   `UNSUPPORTED`, `BLOCKED`, `STALE`. Revocation yields `BLOCKED`; expiry
   (evaluated against an explicit UTC time or the actual current UTC time when
   `now` is omitted) or a changed/missing dependency snapshot yields `STALE`;
   a declared repair backend is capped at `EXPERIMENTAL`; analysis-only yields
   `ANALYSIS_ONLY`; otherwise `UNSUPPORTED`.
6. Certification/lifecycle fields (`certification_version`,
   `certification_rule_version`, `certified_at`, `valid_until`, `revoked_at`,
   `revocation_reason`, `recertification_triggers`, `dependency_versions`,
   `derived_status`) are part of the profile and validated fail-closed.
7. A canonical domain-separated hash
   `SHA-256("CapabilityProfileV1\n" + canonical_json(profile))` is exposed for
   binding into `RepairJobOutcomeV2.bindings.capability_profile_sha256`.

## Consequences

- Capability support claims become auditable, hash-bound objects. Editing a
  config flag or fabricating self-assembled evidence cannot produce
  `SUPPORTED`: derivation caps self-assembled profiles at `EXPERIMENTAL` and
  rejects a stored `SUPPORTED`. This is a limitation, not a production
  certification: the base P1-1 contract slice contains no independent
  verifier/issuer trust boundary; the follow-up verification primitives
  (CapabilityAttestationV1/CapabilityTrustRootV1) still do not wire an admission
  decision, so no profile in P1-1 is claimed as `SUPPORTED`.
- Existing hard-coded mappings can migrate incrementally to the standard IDs;
  until that migration completes, old paths remain readable but cannot claim
  capability-registry compliance.
- This contract slice is deliberately scoped to contract-owned files. The
  analysis support-matrix enforcement, AI/repair/verify consumers, GUI
  evidence/expiry/revocation display and outcome binding updates are follow-up
  module PRs under #300.
- `known_limitations` is mandatory (at least one non-empty string) so a
  profile cannot imply universal support without stating limits.
- The initial guest profile IDs describe the current aarch64 Lima + qemu-user
  x86-64 `config_record` HMAC attestation; hardware remote attestation is not
  claimed and will require its own profile ID and evidence.

## Evidence trust boundary and SUPPORTED admission

P1-1 intentionally separates untrusted evidence assembly from independent
certification. The capability certification helpers build profiles from
caller-supplied declaration/evidence and can only reach `EXPERIMENTAL`; they
are not an issuer, a verifier signature check or an artifact resolver.

Before any `SUPPORTED` capability may be admitted, a future slice must add all
of the following and bind them to an immutable evidence bundle:

1. An independent verifier/issuer identity and signature over the canonical
   profile/evidence bundle, verified against a pinned trust root; a
   self-assembled/unsigned/forged record must never be accepted.
2. Resolution and SHA-256 verification of every immutable artifact referenced
   by `evidence_refs` (repository-relative paths only, no traversal, missing
   or mismatched artifacts fail closed).
3. A declared evidence standard with explicit separation of development tests
   from independent held-out/sealed evaluation:
   - issuer/evaluator identity and independence from the patching author;
   - sealed dataset/commitment and evaluator-held holdout;
   - explicit denominator, per-sample results, failure list and excluded/failed
     samples (no silent dropping);
   - cross-environment and cross-sample results, including generalization
     limits; a single synthetic ELF or one development suite is not evidence of
     generality;
   - reproducible commands and evidence hashes; claims linked to evidence via
     explicit assumptions, following ISO/IEC/IEEE 15026-2 assurance-case
     discipline;
   - provenance generated by a trusted control plane and verified downstream
     (SLSA provenance), separation of duties/signing steps (in-toto), and
     NIST SP 800-218 (SSDF) treated as process evidence, not product
     correctness certification.
4. Only the independent verifier path (M3/M5 ownership, subject to a separate
   PR/review) may write the final `verified`/`SUPPORTED` state; M2 contract
   storage must never self-certify.

### Implementation status (follow-up PR)

The follow-up contract slice implements the **verification primitives** for
items 1–3 without wiring admission:

- `schemas/CapabilityTrustRootV1.schema.json` and
  `schemas/CapabilityAttestationV1.schema.json` define the pinned public-key
  trust root and the independent attestation/evaluation evidence bundle;
- `schemas/capability_attestation.py` provides
  `capability_attestation_errors(...)`, verifying the canonical
  domain-separated Ed25519 signature against the caller-supplied trust root,
  profile hash binding, safe immutable-artifact resolution with size/SHA-256
  checks (all path components including parent directories checked for
  symlinks), and the independent evaluation standard (distinct
  development/held-out sealed data, evaluator/issuer/verifier identity,
  denominator, failure/excluded lists, cross-environment and cross-sample
  results, at least two distinct binaries and two environments, claim
  assumptions/exclusions);
- the checked-in example and tests use ephemeral test keys only, not a
  production trust root or real evaluation evidence.

This is **issuer-signed attestation integrity and structural validation**, not
a complete independent multi-party certification chain. The verifier validates
the schema/keys/roles/time windows of the supplied trust root but does not
prove that the root is the project's pre-pinned root; verifier and evaluator
identities are issuer-signed declarations without independent verifier receipts
or evaluator signatures; and artifact hashes are not recomputed evaluation
results. These are recorded as admission-wiring preconditions in H19
(`docs/interfaces/capability-attestation-v1.md`), together with the hard rule
that an empty error list must never be used by a caller to write `SUPPORTED`.

No production trust root, independent issuer/verifier service, real
held-out/sealed evaluation or admission decision exists yet. `derive_capability_status`
is unchanged, so `SUPPORTED` remains unreachable and verification alone never
upgrades a capability. Provisioning that trust boundary, independent
verifier/evaluator proofs, artifact-role recomputation and wiring the verifier
into a separate admission decision remain future work (see
`docs/interfaces/capability-attestation-v1.md`).

Until that boundary exists, the registry and GUI must show no production
`SUPPORTED` rows; green CI and self-declared test records are not
generalization, effectiveness or commercial-readiness evidence.

## Rejected alternatives

- A single flat profile with a hand-written support level: violates the
  charter requirement and cannot be enforced mechanically.
- Copying contract capability/outcome semantics into each module: duplicates
  rules and diverges over time; contract owns the reference semantics.
- Treating revocation as a boolean removed from the registry: loses audit
  history; instead profiles are preserved with `revoked_at`,
  `revocation_reason` and status `BLOCKED`.
- Using calendar-free or timezone-less timestamps: breaks deterministic
  expiry checks; timezone-qualified ISO-8601 is required.

## References

- `schemas/CapabilityProfileV1.schema.json`
- `schemas/CapabilityDeclarationV1.schema.json`
- `schemas/CapabilityEvidenceV1.schema.json`
- `schemas/capability_ids.py`, `schemas/capability_semantics.py`
- `schemas/CapabilityAttestationV1.schema.json`, `schemas/CapabilityTrustRootV1.schema.json`, `schemas/capability_attestation.py`
- `docs/interfaces/capability-profile-v1.md`, `docs/interfaces/capability-attestation-v1.md`
- `tests/contract/test_capability_profile_v1.py`, `tests/contract/test_capability_attestation.py`
