# Contract tests

Owner: M1. Validate `schemas/` examples, the result vocabulary and the handoff
artifacts. A schema change needs an ADR and an M1 PR.

P0-5 (#279, ADR-0014/ADR-0015): `test_contract_lifecycle_v2.py`,
`test_oracle_profiles_v2.py` and `test_outcome_v2_mapping.py` cover the
versioned RepairContract/CaseSet/Oracle lifecycle, independent oracle
recomputation and RepairJobOutcomeV2 mappings.

P1-1 (#300, ADR-0016): `test_capability_profile_v1.py` covers schema validity,
evidence-derived support levels, hand-written/forged SUPPORTED rejection,
self-declared EXPERIMENTAL cap, actual-UTC expiry, revocation, dependency
change/missing snapshot, strict request validation, lifecycle field validation
and canonical hashing. `test_capability_certification.py` covers the
evidence-derived certification workflow: self-declared profiles capped at
EXPERIMENTAL, omitted-now old windows yielding STALE (never `certified_at`),
forged evidence refusal, explicit dependency-snapshot requirements, refresh to
STALE, explicit invalidation reasons and revocation to BLOCKED.
`test_capability_attestation.py` covers independent attestation verification
primitives: schema validity and checked-in example verification, unsigned/
tampered/forged attestations, pinned trust-root key roles/windows, profile
binding, immutable artifact size/SHA-256/path/symlink checks, held-out/sealed
evaluation standard failures, and the unchanged EXPERIMENTAL ceiling (no
SUPPORTED admission wiring).
