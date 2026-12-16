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
4. `SUPPORTED` is derived, never hand-asserted: it requires complete
   positive/negative/attack tests (all passed), hash-bound evidence refs
   including independent compliance and behaviour proof evidence, a complete
   declaration chain, valid certification version/dates, all dependency
   versions and non-empty recertification triggers. A stored `derived_status`
   that disagrees with derivation fails closed.
5. Support levels are `SUPPORTED`, `EXPERIMENTAL`, `ANALYSIS_ONLY`,
   `UNSUPPORTED`, `BLOCKED`, `STALE`. Revocation yields `BLOCKED`; expiry or a
   dependency-version change yields `STALE`; missing repair proof yields
   `EXPERIMENTAL`; analysis-only yields `ANALYSIS_ONLY`; otherwise
   `UNSUPPORTED`.
6. Certification/lifecycle fields (`certification_version`,
   `certification_rule_version`, `certified_at`, `valid_until`, `revoked_at`,
   `revocation_reason`, `recertification_triggers`, `dependency_versions`,
   `derived_status`) are part of the profile and validated fail-closed.
7. A canonical domain-separated hash
   `SHA-256("CapabilityProfileV1\n" + canonical_json(profile))` is exposed for
   binding into `RepairJobOutcomeV2.bindings.capability_profile_sha256`.

## Consequences

- Capability support claims become auditable, hash-bound objects and can no
  longer be raised to `SUPPORTED` by editing a config flag.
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
- `docs/interfaces/capability-profile-v1.md`
- `tests/contract/test_capability_profile_v1.py`
