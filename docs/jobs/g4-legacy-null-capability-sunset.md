# G-4 legacy null-capability sunset enforcement (#355 / M1 decision 7869602331)

**Status:** implementation of the M1 G-4 date/acceptance boundary in module:jobs; not a general PASS of legacy null capability; no production permission.

## Policy (M1 comment 7869602331, 2026-12-19T15:23:57Z)

The narrow legacy S1 compatibility exception (legacy S1 mapped, verified Outcome whose immutable s1-execution-result.json exists, is schema-valid, hashes to mapped_from.source_sha256, matches job/original/candidate/manifest/contract/case-set/strategy/agent proof bindings and has non-empty verified scope) is accepted only for current non-production P0 historical evidence. Missing, tampered, unsupported or unauthentic provenance is invalid; non-legacy null capability is always fail-closed; runtime_mitigation null is not a legacy exception.

- General upload/repair, production paths, production Verified and Release must never create or accept null-capability outcomes.
- No new legacy null-capability producers may be added.
- The exception ends at the earlier of formal P0 acceptance or **2026-12-31 23:59:59 SGT**. After that stop, new verification/acceptance must reject null capability; historical null-capability records are read-only archive only and never production Verified evidence.

## Implementation

- file: pipeline/jobs/outcome_integrity.py
- constants: LEGACY_CAPABILITY_POLICY, LEGACY_CAPABILITY_STOP_AT (2026-12-31T23:59:59+08:00), LEGACY_CAPABILITY_FORMAL_P0_ACCEPTED (flipped only by a reviewed P0 acceptance change).
- inspect_verified_outcome_integrity and the internal legacy-null checker accept an optional now datetime, p0_accepted_at datetime and production_mode flag for deterministic tests; default now is current UTC.
- Fail-closed order: when the legacy path is evaluated, (a) malformed/naive now or p0_accepted_at returns legacy_policy_clock_invalid; (b) production_mode returns legacy_null_capability_production_forbidden; (c) cutoff = min(2026-12-31 23:59:59 SGT, p0_accepted_at when supplied); (d) formal acceptance flag true or now >= cutoff returns legacy_null_capability_stop_reached before any legacy exception; legacy_policy and legacy_scope are None and legacy_null_capability_allowed is not emitted.
- 2026-12-31 23:59:59 SGT is the cutoff instant and is rejected (fail-closed); the last allowed instant is one second earlier (23:59:58 SGT).
- Eligible legacy evidence result includes legacy_scope = legacy_s1_historical_verified_within_p0_scope; this is a bounded historical compatibility label, not general production VERIFIED.

## Tests

tests/jobs/test_outcome_integrity.py:
- test_legacy_null_capability_stops_at_sunset_boundary (allowed at 23:59:58 SGT; rejected at 23:59:59 SGT cutoff and after; no allowed warning; legacy_scope bounded label);
- test_legacy_null_capability_stops_on_formal_p0_acceptance (formal flag rejects);
- test_legacy_null_capability_rejects_invalid_clock_and_production (malformed/naive clock; production_mode always rejects);
- test_legacy_null_capability_stops_at_p0_acceptance_time (p0_accepted_at closes the exception at that instant);
- existing strict legacy tests remain unchanged.

GUI/CLI/API boundary: the Jobs public CLI/API result carries the same legacy_policy/legacy_scope and fail-closed issues; GUI must display the bounded label and must not recompute eligibility. A separate GUI-only PR is required if display text changes; no cross-module change is made here.

## Boundaries

This is a module:jobs change (M2 scope) implementing an M1-decided policy; it does not modify verifier code, Contract schemas, OracleProfileV1, Trust Root/signing, production Release or production Verified. G-2 remains DEFERRED_WITH_RESIDUAL; G-4 is accepted residual only within scope, not general PASS. M1 review/approval and normal merge authorization are still required; no merge is performed here.
