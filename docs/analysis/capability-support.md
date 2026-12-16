# Capability-profile matching and support matrix (P1-1, issue #300)

Owner: M4 analysis (implemented under project-owner lead direction by M2).
Consumes the contract-owned `CapabilityProfileV1` (ADR-0016, PR #301 / H18).

## Purpose

`pipeline/analyze/capability_support.py` answers one fail-closed question for
analysis, AI, repair, verify, Jobs and GUI consumers:

> Does an observed capability request fall inside a certified `SUPPORTED`
> capability profile?

It does not duplicate contract semantics: derivation and validation are
delegated to `schemas.capability_semantics`. A request is supported only when
all three conditions hold:

1. the profile passes `capability_profile_errors(...)` (evidence completeness,
   derived status consistency, certification/lifecycle and dependency versions);
2. `derive_capability_status(...)` is `SUPPORTED` (not STALE/BLOCKED/
   EXPERIMENTAL/ANALYSIS_ONLY/UNSUPPORTED);
3. the request matches the declared scope.

## API

- `request_errors(request)` — structural request validation; unknown fields are
  rejected instead of ignored.
- `scope_mismatches(profile, request)` — compares only request fields that are
  present; supports scalar fields, subset matching for strategy atoms / proof
  types / oracle profiles and declared analysis toolchain entries.
- `evaluate_capability_support(profile, request, now=..., current_dependency_versions=...)`
  — returns `supported`, derived `status`, `reasons`, `scope_mismatches`,
  `profile_errors`, `request_errors`, `capability_profile_sha256`, `valid_until`,
  `revoked_at`, `certification_version`, `capability_id`, `version`.
- `load_capability_profiles(paths, now=..., current_dependency_versions=...)` —
  loads explicit files or directories (directory scan skips non-profile JSON),
  validates at the supplied reference time, rejects duplicate capability id/version
  and raises `CapabilityRegistryError` with stable codes
  (`unreadable_profile`, `not_a_capability_profile`, `invalid_capability_profile`,
  `duplicate_capability_profile`).
- `select_capability_profile(profiles, request, ...)` — returns exactly one
  scope-matching valid profile; refuses ambiguity (`ambiguous_capability_profiles`),
  misses (`no_capability_profile_match`), invalid profiles and invalid requests.
- `support_matrix(profiles, ...)` — compact per-profile rows with derived/stored
  status, support flag, reasons, certification version, validity, revocation,
  known limitations, declaration summary, evidence counts and reference kinds.

## Fail-closed reason codes

| Reason | Meaning |
|---|---|
| `status_experimental` | repair backend declared but proof/certification incomplete |
| `status_analysis_only` | analysis capability without a certified repair backend |
| `status_unsupported` | no declared analysis or repair capability |
| `status_blocked` | revoked capability (`revoked_at`/`revocation_reason`) |
| `status_stale` | certification expired or a dependency version changed/missing |
| `scope_mismatch:<field>` | request differs from the declared scalar field |
| `scope_mismatch:<list>:<value>` | requested item is not declared |
| `scope_mismatch:analysis.toolchain:<tool>` | requested toolchain entry is not declared |
| `invalid_request:...` | malformed or unknown request field |
| `invalid_profile:<error>` | profile failed contract semantics |
| `no_capability_profile_match` | no scope-matching profile exists |
| `ambiguous_capability_profiles` | more than one valid profile matches; caller must resolve |
| `invalid_capability_profile` | the only scope-matching profile is invalid |

Request fields are limited to the declaration shape: `format`, `architecture`,
`environment`, `binary_features`, `defect`, `analysis`, `repair`, `verification`
and `guest`. Omitted fields are not constrained; present fields must match.
Nothing is inferred or defaulted to supported.

## Example

```python
from pipeline.analyze.capability_support import load_capability_profiles, select_capability_profile

profiles = load_capability_profiles(["path/to/capabilities"], now="2026-12-16T12:00:00Z")
result = select_capability_profile(profiles, request, now="2026-12-16T12:00:00Z")
if not result["supported"]:
    # expose result["status"] and result["reasons"]; never treat as supported
    ...
```

## Boundaries and follow-up work

- This slice provides matching, selection, loading and the support-matrix data
  model. Wiring it into Jobs admission, AI prompts, repair backends, verifier
  context and GUI display is follow-up work under #300.
- Existing hard-coded defect-class/site/backend mappings are not yet removed;
  removal is tracked as follow-up under #300.
- Tests use the contract example profiles under `schemas/examples/` as fixtures.
  Those examples are illustrative schema/semantics examples, not a production
  capability certification; the real capability registry must be populated and
  certified with real hash-bound evidence before any production `SUPPORTED` claim.
- `CapabilityProfileV1` includes `RepairJobOutcomeV2.bindings.capability_profile_sha256`;
  binding this hash into persisted outcomes is a follow-up contract/verify/jobs slice.
