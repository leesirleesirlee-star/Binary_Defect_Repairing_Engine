# Contract tests

Owner: M1. Validate `schemas/` examples, the result vocabulary and the handoff
artifacts. A schema change needs an ADR and an M1 PR.

P0-5 (#279, ADR-0014/ADR-0015): `test_contract_lifecycle_v2.py`,
`test_oracle_profiles_v2.py` and `test_outcome_v2_mapping.py` cover the
versioned RepairContract/CaseSet/Oracle lifecycle, independent oracle
recomputation and RepairJobOutcomeV2 mappings.

P1-1 (#300, ADR-0016): `test_capability_profile_v1.py` covers schema validity,
evidence-derived support levels, hand-written SUPPORTED rejection, expiry,
revocation, dependency change, lifecycle field validation and canonical hashing.
`test_capability_certification.py` covers the evidence-derived certification workflow:
rebuilding profiles with computed status, incomplete evidence refusal, refresh to
STALE, explicit invalidation reasons and revocation to BLOCKED.
