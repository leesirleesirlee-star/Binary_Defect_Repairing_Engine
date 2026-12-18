# Capability-profile matching and support matrix (P1-1, issue #300)

Owner: M4 analysis (implemented under project-owner lead direction by M2).
Consumes the contract-owned `CapabilityProfileV1` (ADR-0016, PR #301 / H18).

## Purpose

`pipeline/analyze/capability_support.py` answers one fail-closed question for
analysis, AI, repair, verify, Jobs and GUI consumers:

> Does an observed capability request fall inside a supported capability
> profile?

It does not duplicate contract semantics: derivation and validation are
delegated to `schemas.capability_semantics`. In this P1-1 slice
self-assembled profiles are capped at `EXPERIMENTAL`, so **no request can be
`supported=true`** until an independent verifier/issuer-signed, artifact-
verified evidence bundle exists. The matcher still enforces every fail-closed
condition:

1. the profile passes `capability_profile_errors(...)` at the actual/explicit
   UTC reference time with a complete current dependency snapshot;
2. `derive_capability_status(...)` is `SUPPORTED` (reserved future state; never
   derived from self-assembly);
3. execution calls pass a **complete normalized capability request** covering
   every declared scope field, and missing fields produce
   `missing_scope_fields:<path>`;
4. the request matches the declared scope.

## API

- `request_errors(request, require_complete_request=True)` — structural and
  completeness validation. Missing required scope fields are reported as
  `missing_scope_fields:<path>`; unknown fields, malformed types and empty
  required lists are rejected. `require_complete_request=False` is
  display-only and permits partial-scope matching.
- `scope_mismatches(profile, request)` — compares only request fields that are
  present; supports scalar fields, subset matching for strategy atoms / proof
  types / oracle profiles and declared analysis toolchain entries.
- `evaluate_capability_support(profile, request, now=...,
  current_dependency_versions=..., require_complete_request=True)` — returns
  `supported`, derived `status`, `reasons`, `scope_mismatches`,
  `profile_errors`, `request_errors`, `missing_scope_fields`,
  `dependency_versions_provided`, `dependency_snapshot_complete`,
  `dependency_snapshot_sha256`, `evidence_trust` (always
  `self_declared`), `independent_verification_required: true`,
  `self_declared_evidence_only`, `capability_profile_sha256`, `valid_until`,
  `revoked_at`, `certification_version`, `capability_id`, `version`.
  `now` omitted uses the actual current UTC time; an explicit invalid `now`
  fails closed. `current_dependency_versions` must be explicit for execution
  calls; omitted snapshots yield `dependency_versions_missing` and
  `supported=false`.
- `load_capability_profiles(paths, now=..., current_dependency_versions=...)` —
  loads explicit files or directories (directory scan skips non-profile JSON),
  validates exhaustively at the supplied reference time and dependency snapshot,
  rejects duplicate capability id/version and raises `CapabilityRegistryError`
  with stable codes (`unreadable_profile`, `not_a_capability_profile`,
  `invalid_capability_profile`, `duplicate_capability_profile`). Lifecycle
  validation is fail-closed: dated profiles fail without a complete dependency
  snapshot.
- `select_capability_profile(profiles, request, ..., require_complete_request=True)`
  — returns exactly one scope-matching valid profile; incomplete requests return
  `selected=None, reason="missing_scope_fields"` with `missing_scope_fields`;
  invalid requests return `invalid_request`; ambiguity/misses/invalid profiles
  fail closed. A selected profile may still have `supported=false` (for
  example `EXPERIMENTAL`), which callers must never treat as supported.
- `support_matrix(profiles, ...)` — display-only compact per-profile rows
  (uses `require_complete_request=False`): derived/stored status, support flag
  (always false for self-assembled profiles), reasons, certification version,
  validity, revocation, dependency snapshot digest/provided flags, evidence
  trust, known limitations, declaration summary, evidence counts and reference
  kinds.

## Fail-closed reason codes

| Reason | Meaning |
|---|---|
| `missing_scope_fields:<path>` | execution request is missing a required normalized scope field or has an empty required list |
| `status_experimental` | self-assembled repair capability; capped at EXPERIMENTAL |
| `self_declared_evidence_only` / `independent_verification_required` | evidence is untrusted self-assembly; independent signature/artifact verification is not implemented in P1-1 |
| `status_analysis_only` | analysis capability without a certified repair backend |
| `status_unsupported` | no declared analysis or repair capability |
| `status_blocked` | revoked capability (`revoked_at`/`revocation_reason`) |
| `status_stale` | certification expired (actual/explicit UTC) or dependency snapshot changed/missing/incomplete |
| `dependency_versions_missing` | execution call omitted the current dependency snapshot |
| `dependency_snapshot_incomplete` | snapshot is missing one of the seven dependency keys |
| `scope_mismatch:<field>` | request differs from the declared scalar field |
| `scope_mismatch:<list>:<value>` | requested item is not declared |
| `scope_mismatch:analysis.toolchain:<tool>` | requested toolchain entry is not declared |
| `invalid_request:...` | malformed or unknown request field |
| `invalid_profile:<error>` | profile failed contract semantics |
| `no_capability_profile_match` | no scope-matching profile exists |
| `ambiguous_capability_profiles` | more than one valid profile matches; caller must resolve |
| `invalid_capability_profile` | the only scope-matching profile is invalid |

Request fields are limited to the declaration shape: `format`, `architecture`,
`environment`, `binary_features`, `defect`, `analysis`, `repair`,
`verification` and `guest`. Execution callers must supply a complete
normalized request; ``{}`, partial requests and empty required lists fail
closed with `missing_scope_fields`. Only display-only views may pass
`require_complete_request=False`. Nothing is inferred or defaulted to
supported.

## Example

```python
from pipeline.analyze.capability_support import (
    load_capability_profiles,
    select_capability_profile,
)

profiles = load_capability_profiles(
    ["path/to/capabilities"],
    now="2026-12-16T12:00:00Z",
    current_dependency_versions=current_dependency_versions,
)
result = select_capability_profile(
    profiles,
    complete_request,
    now="2026-12-16T12:00:00Z",
    current_dependency_versions=current_dependency_versions,
)
if not result["selected"] or not result["supported"]:
    # expose result["reason"], result["status"] and result["reasons"]; never
    # treat a missing/partial/stale/self-declared result as supported
    ...
```

## Evidence trust boundary and evaluation standard (follow-up)

This slice does not implement independent verifier/issuer signatures, trust
roots, immutable artifact resolution or held-out/sealed evaluation admission.
Self-assembled profiles are untrusted and capped at `EXPERIMENTAL`; a stored
`SUPPORTED` is rejected by contract validation. Before any `SUPPORTED`
capability is admitted, a future slice must bind an independently signed
evidence bundle to a pinned trust root, verify artifact SHA-256 manifests
(repository-relative paths only), and require an evaluation evidence standard
that separates development tests from independent held-out/sealed evaluation
and records evaluator/issuer identity, denominator, failure list, excluded
samples and cross-environment/cross-sample results. A single synthetic ELF or a
single development suite is not evidence of generality or effectiveness. See
ADR-0016 for the ISO/IEC/IEEE 15026-2, SLSA, in-toto and NIST SP 800-218
mapping.

## Boundaries and follow-up work

- This slice provides matching, selection, loading and the support-matrix data
  model. Wiring it into Jobs admission, AI prompts, repair backends, verifier
  context and GUI display is follow-up work under #300.
- Existing hard-coded defect-class/site/backend mappings are not yet removed;
  removal is tracked as follow-up under #300.
- Tests use the contract example profiles under `schemas/examples/` as fixtures.
  Those examples are illustrative schema/semantics examples, not production
  capability certifications; no example is `SUPPORTED`.
- `CapabilityProfileV1` includes
  `RepairJobOutcomeV2.bindings.capability_profile_sha256`; binding this hash
  into persisted outcomes is a follow-up contract/verify/jobs slice.

## Persisted capability view producer

`pipeline/analyze/capability_view.py` produces the `CapabilityListViewV1`
artifact rendered by the read-only GUI view (`app/capabilities.py`):

```bash
python -m pipeline.analyze.capability_view \
  --registry path/to/capabilities \
  --now 2026-12-16T12:00:00Z \
  --dependency-versions dependency-versions.json \
  --out var/capability-view.json
```

- Requires a complete current dependency-version JSON object
  (`--dependency-versions FILE`, all seven contract keys); omitted/incomplete
  snapshots raise `CapabilityViewError` (`dependency_versions_missing`/
  `dependency_snapshot_incomplete`) and exit non-zero without writing a view.
  The reference time is actual current UTC when `--now` is omitted; invalid
  reference times, unreadable/missing registry paths, invalid/tampered profiles
  and dependency drift fail closed with non-zero exit and no view.
- Self-assembled profiles are capped at `EXPERIMENTAL`, so the view never
  contains a `SUPPORTED` row; `counts_by_status` reflects
  EXPERIMENTAL/ANALYSIS_ONLY/UNSUPPORTED/STALE/BLOCKED only. Expiry and
  dependency drift are evaluated at the reference time/snapshot.
- The view contains `ok`, `registry_configured`, `now`,
  `dependency_versions_provided`, `dependency_snapshot_complete`,
  `dependency_snapshot_sha256`, `evidence_trust` (`self_declared`),
  `independent_verification_required: true`, `capabilities` rows and
  `counts_by_status`; it is written atomically (temp file + replace) with
  deterministic sorted JSON and no absolute registry path.
- The GUI reads only this persisted `CapabilityListViewV1` file; it imports no
  pipeline modules and rejects any view that claims a SUPPORTED/supported row,
  omits dependency snapshot metadata, or disagrees with the self-declared trust
  boundary. This closes the producer -> persisted view -> GUI loop for P1-1
  task 12.

