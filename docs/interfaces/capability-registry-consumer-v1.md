# Capability Registry Consumer and Certification Gaps (P1-1, #300)

**Status:** DESIGN CONTRACT — proposed; **PENDING M1 DECISIONS**; docs-only.
**Issue:** #300 (P1-1 — WS4 capability registry and support matrix).
**Baseline:** `origin/main` `dd6bc071ea53e41655a2b101689dbd044362df0a` (2026-12-24); branch `design/contract-capability-registry-consumer`.
**Scope of this PR:** this new file only. No production code, app code, tests, schemas, workflows or registry rows are changed. This document is a consumer/admission design contract; it is **not** a new capability profile/declaration/evidence/certification schema.
**No claim:** nothing in this document makes a capability `SUPPORTED`, makes a Release, or establishes production trust. See §10.

This contract is aligned with, and does not replace, [ADR-0016](../adr/ADR-0016-capability-profile-v1-and-certification.md), [capability-profile-v1.md](capability-profile-v1.md) (H18), [capability-attestation-v1.md](capability-attestation-v1.md) (H19), [capability-support.md](../analysis/capability-support.md) and the historical [P1 capability lifecycle regression audit](../acceptance/p1-capability-lifecycle-regression-audit.md).

## 0. Decision summary

1. **Keep the existing V1 capability objects canonical.** `CapabilityProfileV1`, `CapabilityDeclarationV1`, `CapabilityEvidenceV1`, `CapabilityAttestationV1` and `CapabilityTrustRootV1` remain the single capability source. The embedded `certification` block stays the profile lifecycle record. Do **not** add a competing `CertificationAssessmentV1`/`CapabilityCertificationV1` profile or duplicate declaration/evidence schemas. Future gaps are closed by (a) additive read-model fields on `CapabilityListViewV1`, and (b) one append-only admission record (`CapabilityAdmissionV1`, future M2 contract PR) that references the profile/attestation by hash. Existing V1 semantics do not change silently; any schema extension is a new versioned artifact with an ADR amendment/new ADR.
2. **Status authority is deterministic and never hand-written.** `REVOKED -> BLOCKED`; expiry, missing/incomplete dependency snapshot or dependency change -> `STALE`; self-declared repair backends are capped at `EXPERIMENTAL`; no repair backend with an analysis toolchain -> `ANALYSIS_ONLY`; otherwise `UNSUPPORTED`. `SUPPORTED` can only come from the independent verifier/issuer admission path, which does not exist yet. Manual edits, CI green, Job accepted and Contract generated are **never** sources of `SUPPORTED`.
3. **All ten required #300 profile field groups already exist in the V1 schemas** (identity/version/scope, target arch/format/ABI/OS, defect class/site kind/mechanism, backend, evidence IDs/refs/hashes, certification version/dates, revocation, dependency versions, recertification triggers, status). The real gaps are **independent proof binding, candidate-binary binding, admission/history and read-model consumer fields**, not missing base fields (§4).
4. **Independent proof binding:** `SUPPORTED` requires Behaviour Regression + Independent Compliance + security/attack + binary integrity/equivalence evidence, all bound to the **same candidate binary hash** and the same profile bundle, with a **pinned trust root**, recomputed artifact hashes and a **sealed/held-out** evaluation. A single binary or fixed fixture cannot claim `SUPPORTED` or family generality (§5).
5. **Read-only consumer/read-model contract:** extend `CapabilityListViewV1` additively with `evaluated_at`, `read_model_version`, dependency snapshot content, row-level lifecycle/invalidation/evidence/history/admission fields, and fail-closed rules for missing/expired/revoked/dependency drift/unknown ABI/unsupported scope. GUI and Jobs are read-only; unsupported uploads are refused/degraded explicitly; neither may write capability status (§6).
6. **Negative matrix:** the 11 required cases are mapped to existing tests, and the missing admission/candidate/read-model tests are recorded as future slices, never as current passes (§7).
7. **Owners:** M2 contract/jobs/gui; M4 analysis/ai and M1 verify are **handoff-only** (this task edits no M4/M1 code); owner/M1 decisions govern admission and trust root (§8, §9).

**Audit in one line (main `dd6bc071`):** `SUPPORTED` remains unreachable; there is **no admission wiring**, no production trust root/issuer/verifier service and no real sealed/held-out evidence; the two profile boundaries are ET_EXEC/S1 `EXPERIMENTAL` and PIE stripped `UNSUPPORTED` (detailed current implementation audit, gaps and #300 acceptance assessment in §2; no duplicate capability schema — §1.2).

## 1. Scope, authority and non-duplication

### 1.1 What is canonical

- `CapabilityDeclarationV1` declares claimed scope only; `CapabilityEvidenceV1` records tests and hash-bound evidence refs; `CapabilityProfileV1` binds declaration + evidence + embedded `certification` + `known_limitations`; `CapabilityAttestationV1` is the independent issuer-signed evaluation bundle; `CapabilityTrustRootV1` holds pinned public keys.
- Canonical hashes: `capability_profile_sha256 = SHA-256("CapabilityProfileV1\n" + canonical_json(profile))`; `attestation_signed_sha256 = SHA-256("CapabilityAttestationV1\n" + canonical_json(attestation without signature))`.
- Existing derivation/validation lives in `schemas/capability_semantics.py`; workflow helpers in `schemas/capability_certification.py`; attestation verification primitives in `schemas/capability_attestation.py`.

### 1.2 Non-duplication and extension rule

The 2026-12-23 M2 design note floated separate `CertificationAssessmentV1`/`CapabilityCertificationV1` objects. This contract **does not** split the embedded certification block into a second capability/certification schema: doing so would duplicate status, validity, revocation, dependency and trigger semantics and create two authorities. Instead:

| Need | Decision | Change to existing V1 schemas |
|---|---|---|
| Profile certification/lifecycle record | Keep `CapabilityProfileV1.certification` (embedded) as canonical | **None** |
| Independent admission decision + proof bindings + candidate binding + history | Add one append-only `CapabilityAdmissionV1` record (future M2 contract PR; references profile/attestation hashes; no duplicate declaration/evidence fields) | **None**; new record only |
| Consumer read model | Extend `CapabilityListViewV1` additively (view/row fields in §6) | **None** to profile/evidence/attestation schemas |
| Attestation evidence standard / proof signed by issuer | Prefer admission-side proof bindings; if issuer-signed fields must expand, use a new versioned `CapabilityAttestationV2` via ADR (M1 D6) | No silent V1 semantic change |
| Candidate/per-binary binding and generality | Admission record + read-model fields; profile remains capability-scope | **None** |

## 2. Current implementation audit (main `dd6bc071`)

### 2.1 Implemented on main

| Layer | File / artifact | What exists | What it does not do |
|---|---|---|---|
| Contract schemas | `schemas/CapabilityDeclarationV1.schema.json`, `CapabilityEvidenceV1.schema.json`, `CapabilityProfileV1.schema.json`, `CapabilityAttestationV1.schema.json`, `CapabilityTrustRootV1.schema.json` | Draft-2020-12 schemas; closed enums for standard IDs; strict `additionalProperties: false` | No admission record, read-model schema, candidate-binary binding or history schema |
| IDs | `schemas/capability_ids.py` | Standard ID sets, `SUPPORT_LEVELS`, `REQUIRED_PROOF_TYPES=("independent_compliance","behaviour")`, `EVIDENCE_REF_KINDS`, 7 `DEPENDENCY_KEYS`, 10 trigger IDs | Initial envelope only; proof-type enum has no security/attack or binary-integrity/equivalence category |
| Semantics | `schemas/capability_semantics.py` | `derive_capability_status`, `capability_profile_errors`, `declaration_errors`, `evidence_errors`, `dependency_changes`, `capability_request_errors`, `capability_request_scope_mismatches`, `is_supported_within_scope`, canonical profile hash | Self-assembled evidence is capped at `EXPERIMENTAL`; never returns `SUPPORTED`; evidence-ref artifact paths are syntax-checked only (not resolved/re-hashed); no admission |
| Certification helpers | `schemas/capability_certification.py` | `certify_capability_profile`, `refresh_capability_status`, `invalidation_reasons`, `revoke_capability_profile` (copy-on-write, explicit dependency snapshot, computed status) | Self-declared only; caller cannot get `SUPPORTED`; no admission/issuer path |
| Attestation primitives | `schemas/capability_attestation.py` | Ed25519 verification, canonical signed bytes, trust-root key/role/time validation, safe artifact resolution + size/SHA-256, structural evaluation standard, profile-hash binding | Not wired to any production path; caller-supplied trust root not pinned; no verifier/evaluator independent signatures; no result recomputation; no claim-scope cross-check; empty error list is **not** admission |
| Registry rows | `schemas/capabilities/elf-x86-64-et-exec-s1.json`, `elf-x86-64-pie-stripped.json` + `README.md` | Two validated rows (table §2.3) | No evidence/certification bound; no `SUPPORTED` row; no aarch64/PE/Mach-O/WASM/other defect rows |
| Analysis support | `pipeline/analyze/capability_support.py`, `pipeline/analyze/capability_view.py` | Fail-closed matcher/selection/support matrix; `CapabilityListViewV1` producer CLI (atomic write, complete dependency snapshot required, no absolute registry path) | Helpers not wired into execution; producer's rows are the only wired production output (to GUI) |
| AI / repair / verify consumers | `pipeline/ai/capability_context.py`, `pipeline/repair/capability_gate.py`, `pipeline/verify/capability_scope.py` | Prompt-safe context, repair gate, OutcomeV2 scope/binding helpers; all require `SUPPORTED` and full request/dependency context | No production caller on main (helpers + tests only); all deny today because `SUPPORTED` is unreachable |
| Jobs | `pipeline/jobs/service_guard.py`, `pipeline/jobs/outcome_integrity.py` | ExecutionBinding/OutcomeV2 record an opaque request-supplied `capability_profile` + binding hash; outcome integrity checks shape/hash binding and legacy null-capability policy | Does **not** validate capability semantics/status, call the repair/verify gates, consume the registry/read model, or refuse unsupported uploads by capability scope |
| GUI read view | `app/capabilities.py` + `GET /api/capabilities` (`app/api.py`) + `app/README.md` | Read-only persisted `CapabilityListViewV1` view via `BDRE_CAPABILITY_VIEW_FILE`; no pipeline imports; fail-closed on malformed/invalid/SUPPORTED/missing dependency metadata/count mismatch | No row-level `evaluated_at`/revocation reason/invalidation reasons/evidence refs/history/admission; no admission-trust mode; does not recompute lifecycle consistency |
| Tests | `tests/contract/test_capability_*.py`, `tests/analysis/test_capability_*.py`, `tests/verify/test_capability_scope.py`, `tests/repair/test_capability_gate.py`, `tests/ai/test_capability_context.py`, `tests/app/test_capabilities.py` | 116 capability tests pass on `dd6bc071` (local run, ruff clean for listed files) | No admission/candidate-binding/read-model-extension/history tests |

### 2.2 Deterministic status authority as implemented

`derive_capability_status(profile, now=..., current_dependency_versions=...)` is the single contract derivation. Current behavior (tests in `tests/contract/test_capability_profile_v1.py`):

1. `revoked_at` or `revocation_reason` present -> **`BLOCKED`** (revocation dominates; both-or-neither enforced; `revoke_capability_profile` records both on a copy).
2. Reference time: explicit `now` must be timezone-qualified ISO-8601; omitted `now` uses actual current UTC (never a skipped check); invalid explicit `now` -> **`STALE`** with `invalid_reference_time:now`.
3. `now >= valid_until` -> **`STALE`** (boundary equals expired; `valid_until > certified_at` enforced).
4. When lifecycle verification needs it (`certified_at`/`valid_until`, `certification_version >= 1`, or non-empty declared `dependency_versions`): missing/non-object/incomplete current snapshot -> **`STALE`**; declared non-empty partial snapshot is rejected (`missing_dependency_version:<key>`); any declared key differing/missing or undeclared current key -> **`STALE`** (`dependency_changes` is bidirectional). Omitted snapshot is never "unchanged". A3 from the 2026-12-18 audit is fixed on current main (tests `test_partial_declared_dependency_versions_rejected_and_drift_detected`, `test_partial_declared_dependency_versions_fail_closed_in_workflow`); the historical audit remains as-written for its older baseline.
5. Repair backend declared -> **`EXPERIMENTAL`** (self-declared maximum). Complete self-declared evidence/certification still cannot raise it; a stored `SUPPORTED` is rejected with `supported_requires_independent_attestation` (plus completeness errors).
6. No repair backend, analysis toolchain declared -> **`ANALYSIS_ONLY`**.
7. Otherwise -> **`UNSUPPORTED`**.

`capability_profile_errors` requires stored `derived_status == derived`, validates timestamps, revocation pairing, certification version/date consistency, triggers and dependency keys; any stored `SUPPORTED` always adds `supported_requires_independent_attestation` and `derived_status_mismatch` (plus `supported_requires_complete_evidence` when completeness fails). It never returns `SUPPORTED` from derivation.

### 2.3 Registry rows and current boundaries

| Row (file) | Scope | Certification / evidence | Derived status | Boundary / refusal |
|---|---|---|---|---|
| `elf-x86-64-et-exec-s1` | Linux x86-64 ELF `ET_EXEC`, PIE false, non-stripped, relocation `none`, linkage `static`; `stack_buffer_overflow` / `memory_access`; `s1-direct-patch@1.0.0` + `write_stream`/`skip_site`/`branch_error_block`; S1 verifier `m3-verify`; `independent_compliance` + `behaviour` proofs; `OracleExitV1`; Lima config-record guest profile | `certification_version=0`, null dates, no triggers, empty dependency versions; `evidence.tests=[]`, `evidence_refs=[]` | **`EXPERIMENTAL`** | Implementation exists, but no bound evidence/independent proof/certification; must never be presented as `SUPPORTED` |
| `elf-x86-64-pie-stripped` | Linux x86-64 ELF `ET_DYN`, PIE true, stripped true, relocation `pie`, linkage `dynamic`; no repair backend/atoms, empty analysis toolchain, `parser_version="none"`, verifier `"none"`, empty proofs/oracles, `local-host-test` guest | `certification_version=0`, null dates, empty tests/refs | **`UNSUPPORTED`** | PIE/ET_DYN + stripped explicitly out of envelope; requests must refuse with an unsupported reason, never fall back to the ET_EXEC row |

Only these two rows exist. Unknown scope (aarch64, PE, Mach-O, WASM, other ABIs/OS/defect classes/site kinds, PIE/stripped requests) is not matched by a repairable row and must fail closed with an explicit reason; it must never be mapped onto `elf-x86-64-et-exec-s1`. Current consumers implement this in the matcher (no match / `no_capability_profile_match` / mismatch reasons), but there is no production upload/Jobs refusal path yet.

### 2.4 Consumer surface and GUI read view

- **Analysis:** `pipeline/analyze/capability_support.py` loads profiles fail-closed, validates at explicit/actual reference time with complete dependency snapshot, requires complete normalized requests by default (partial requests only for explicit display-only views), and exposes `evaluate_capability_support`/`select_capability_profile`/`support_matrix`. `pipeline/analyze/capability_view.py` builds `CapabilityListViewV1` and writes it atomically; it requires `--dependency-versions` (all seven keys), defaults `--now` to actual UTC, and rejects invalid/tampered profiles or drift without writing.
- **AI / repair / verify:** helpers exist and are tested, but no production caller on main. `pipeline/ai/capability_context.py` refuses execution authoring without `SUPPORTED`, exposes display-only context with explicit `supported=false`; `pipeline/repair/capability_gate.py` denies non-SUPPORTED; `pipeline/verify/capability_scope.py` binds `verified_scope.capability_profile` + `capability_profile_sha256` and requires `SUPPORTED`. Because `SUPPORTED` is unreachable, these paths fail closed.
- **Jobs:** `service_guard.build_execution_binding` records an optional request-supplied `capability_profile` (opaque dict) with `capability_profile_present` and a binding hash; `outcome_integrity` checks the binding/hash shape and legacy null-capability rules. It does not validate capability semantics/status or refuse unsupported scope. Jobs has not yet consumed the capability registry/admission read model.
- **GUI:** `app/capabilities.py` reads only the persisted `CapabilityListViewV1` file configured by `BDRE_CAPABILITY_VIEW_FILE` (default `var/capability-view.json`), with no client-supplied path and no pipeline imports. Missing view -> `ok=true, registry_configured=false`, empty rows. Malformed/wrong schema/missing required view fields/inconsistent counts -> `ok=false`, empty rows, structured errors. It requires `dependency_versions_provided=true`, `dependency_snapshot_complete=true`, a SHA-256 `dependency_snapshot_sha256`, `evidence_trust="self_declared"`, `independent_verification_required=true`, and non-empty `now` when configured; any `supported=true` or `derived_status`/`stored_status == "SUPPORTED"` is rejected. Rows are returned as persisted; the GUI does not recompute status from the profile.
- **Current read-model gaps:** view-level `now` is the only evaluation time (no row-level or canonical `evaluated_at`); rows omit `certified_at`, `revocation_reason`, `invalidation_reasons`, evidence-ref IDs/hashes, dependency snapshot contents/drift details, `history`, admission authority/record, refusal/unknown-ABI reason and candidate binding; `declaration_summary` omits OS/ABI (environment), CWE, backend version and strategy atoms; GUI accepts a configured view without checking row lifecycle consistency (e.g. expired-but-not-STALE, revoked-but-not-BLOCKED) or a persisted `now` consistency with row `valid_until`. The read model is therefore insufficient for a fail-closed Jobs consumer and for audit-grade history.

### 2.5 Attestation primitives: guarantees vs admission preconditions

`schemas/capability_attestation.py` verifies an issuer-signed bundle against a **caller-supplied** trust root. It checks schema, canonical signature over all non-signature fields, active issuer key role/identity/time at `signed_at` and `now`, verifier key presence, pairwise-distinct issuer/verifier/evaluator declarations, structural evaluation standard (`held_out`/`sealed` split distinct from development suite; denominator/failure/excluded consistency; ≥2 distinct binaries, ≥2 environments, ≥2 cross-sample groups; cross-environment/cross-sample consistency; claim-scope exclusions/assumptions), safe repository-relative artifact resolution under `artifact_root` with parent symlink checks/size/SHA-256, and profile id/version/hash binding.

It does **not** establish:

- that the supplied trust root is the project's pre-pinned root (no pin/provenance check);
- independent verifier/evaluator signatures or trusted run records (only the issuer signs; verifier/evaluator identities are issuer declarations);
- recomputation of per-sample, cross-environment, cross-sample or dataset-commitment results from real artifacts (checked-in/test artifacts are synthetic JSON; `distinct_binaries=2` is a declared count, not two verified binaries);
- that evaluation evidence is sufficient for a support claim: the checked-in example/test fixture has `failure_count=1`, `excluded_count=1` and still verifies structurally; no acceptance threshold exists;
- that `claim_scope` fits the profile declaration or standard IDs (format/architecture/environment are arbitrary non-empty strings; lists are not restricted to standard IDs; no comparison with `declaration`);
- `CapabilityProfileV1` lifecycle validity (profile hash match only; profile semantics are not validated by the attestation verifier);
- an admission decision: an empty error list must never be used to write `SUPPORTED`, and `derive_capability_status` is unchanged.

### 2.6 #300 acceptance assessment

| #300 statement | Current status on `dd6bc071` | Evidence / gap |
|---|---|---|
| Goal: one versioned capability source and certification rules; support derived from evidence, never hand-asserted | **PARTIAL** — schemas/IDs/derivation/helpers/registry rows/GUI read view landed; independent admission and consumer wiring missing | §2.1–§2.5; #300 remains OPEN |
| Required 1–2: Profile/Declaration/Evidence schemas + standard IDs + ADR | **DONE** | ADR-0016, H18/H19, `schemas/capability_ids.py` |
| Required 3: deterministic derivation; `SUPPORTED` impossible without complete proof/certification; revocation -> BLOCKED; expiry/dependency change -> STALE; incomplete -> EXPERIMENTAL/ANALYSIS_ONLY/UNSUPPORTED | **DONE for self-declared profiles; positive SUPPORTED path absent** | Current derivation never returns `SUPPORTED`; stored `SUPPORTED` rejected; completeness errors exist only in the rejected-SUPPORTED branch; no admission |
| Required 4: lifecycle fields + dependency-change detection | **DONE** (including A3 partial-declared fix) | `certification.*`, `dependency_changes`, `invalidation_reasons`, tests |
| Required 5: known limitations + evidence refs/hashes | **PARTIAL** — fields/hashes exist; refs are not resolved/recomputed; no candidate/proof binding | `evidence_errors` syntax only; §5 gaps |
| Required 6: follow-up consumer slices (analysis, AI, repair, verify, GUI, migration) | **PARTIAL** — analysis helpers/view producer, AI/repair/verify helpers, GUI read view exist; Jobs/AI/repair/verify helpers are not wired; hard-coded mappings remain | §2.1/§2.4; slices §8 |
| Required 7: positive/negative/attack tests; forged SUPPORTED rejected; expiry/revocation/dependency invalidation | **DONE for contract helpers**; admission/candidate/read-model negative tests missing | §7 |
| Acceptance: capability without complete proof cannot become SUPPORTED | **PASS only via unreachability** (no code path produces SUPPORTED; stored SUPPORTED rejected) | Must remain true when admission is added; admission gate must enforce completeness |
| Acceptance: every SUPPORTED has certification version, validity window, dependency versions | **NOT EXERCISED POSITIVELY** — checks exist in the rejected-`SUPPORTED` completeness branch; no admitted SUPPORTED exists | Future admission and tests |
| Acceptance: dependency change or revocation automatically invalidates to STALE/BLOCKED and cannot be claimed supported | **DONE at profile/helper/consumer level**; read-model history/revocation details and admission invalidation missing | §2.2, §6, §7 |
| Independent verifier/issuer admission, pinned trust root, real sealed/held-out evidence | **NOT IMPLEMENTED** — no production trust root, issuer/verifier/evaluator service, real sealed/held-out evaluation, or admission wiring | §5; M1 decisions §9 |

### 2.7 Gap register

| ID | Gap | Owner of future work |
|---|---|---|
| G-01 | `SUPPORTED` unreachable; no admission gate/record/state transition; `capability_attestation_errors` has no production caller and empty errors are not admission | M2 contract (gate/schema) + owner/M1 (enablement) |
| G-02 | No production trust root/key custody/issuer/verifier/evaluator service; caller-supplied trust root not proven pinned; verifier/evaluator identities are issuer declarations | Owner/M1 (trust root/service) + M2 contract (pin check/preconditions) |
| G-03 | No real sealed/held-out dataset or evaluation evidence; structural verifier accepts synthetic JSON, declared counts, non-zero failures/exclusions; no per-sample/cross-env/cross-sample recomputation from artifacts | Owner/M1 verify + independent evaluator; M2 contract (artifact-role/recompute requirements) |
| G-04 | Four independent proof pillars (Behaviour Regression, Independent Compliance, security/attack, binary integrity/equivalence) are not defined/bound; profile proof-type enum lacks security/attack and binary-integrity/equivalence; evidence refs are generic hashes; no same-candidate-hash binding | M2 contract (proof binding/admission record) + M1 verify/M4 analysis/M5 repair handoffs |
| G-05 | No candidate binary binding in profile/attestation; `distinct_binaries` is a count; `claim_scope` is not checked against declaration/standard IDs or evaluated binaries; single binary/fixed fixture cannot be rejected by admission (only self-declared cap) | M2 contract (admission record/scope checks) + M1 verify handoff |
| G-06 | Profile `evidence_refs` artifact path is syntax-checked only; no artifact resolution, size/media/role, hash recomputation, or proof content binding | M2 contract (admission-side recompute) + M4 analysis/M1 verify handoffs |
| G-07 | Read model (`CapabilityListViewV1`) lacks `evaluated_at`, row lifecycle/invalidation/revocation reason, evidence refs, dependency snapshot content/drift, history, admission, unknown-ABI/refusal reason, candidate binding; GUI does not check row lifecycle consistency | M2 contract + M4 analysis (producer) + M2 gui (consumer) |
| G-08 | Jobs does not consume capability registry/admission; it binds an opaque request-supplied `capability_profile`; no unsupported-upload refusal/degradation; existing helpers (repair gate/verify scope/AI context) are not wired into Jobs | M2 jobs (read-only consumer) + M4/M1 handoffs for helper wiring |
| G-09 | Capability-like hard-coded literals remain in non-contract modules (e.g. `pipeline/verify/sanitizer.py`, `pipeline/verify/contract_compliance.py`, `pipeline/analyze/detect.py`, `pipeline/repair/s1_engine.py`, `pipeline/ai/strategy_authoring.py`, `app/g4.py`); migration to the versioned capability source is incomplete | M4/M1/M5/M2 module owners; M1 review |
| G-10 | No admission acceptance threshold/policy for held-out failures/exclusions; structural empty errors ≠ evidence sufficiency; example fixture has a failure and exclusion | Owner/M1 decision + M2 contract tests |
| G-11 | No append-only history/revocation event/admission record; profile updates are copy-on-write only in helpers; no read-model event projection | M2 contract + owner/M1 (retention/revocation policy) |
| G-12 | A3 from the 2026-12-18 audit (partial declared dependency snapshot) is fixed on current main; the audit doc remains a historical baseline, and no other audit residuals are claimed fixed unless tested (§7) | M2 contract (tracked) |

### 2.8 Test baseline (local, current main `dd6bc071`)

`tests/contract/test_capability_profile_v1.py`, `test_capability_attestation.py`, `test_capability_certification.py`, `test_capability_registry_data.py`; `tests/analysis/test_capability_support.py`, `test_capability_view.py`; `tests/verify/test_capability_scope.py`; `tests/repair/test_capability_gate.py`; `tests/ai/test_capability_context.py`; `tests/app/test_capabilities.py` -> **116 passed**; ruff on the capability implementation files -> clean. (The 2026-12-18 audit recorded 114 on its older baseline; the two additional tests are the A3 partial dependency fix.)

## 3. Deterministic status authority (target contract)

The target preserves all current V1 derivation semantics. A status is **derived** by authoritative code from explicit inputs, never asserted by an operator, CI, Job acceptance or Contract generation. Status shorthand: `REVOKED -> BLOCKED`; `expiry/dependency change/missing -> STALE`; self-declared cap `EXPERIMENTAL`; `ANALYSIS_ONLY`/`UNSUPPORTED`; `SUPPORTED` only via the independent verifier/issuer admission path; **never manual SUPPORTED / CI green / Job accepted / Contract generated**.

### 3.1 Authority table (precedence order)

| # | Condition at `evaluated_at` | Status / outcome | Authority | Rule |
|---|---|---|---|---|
| 0 | Invalid profile, invalid explicit `evaluated_at`, malformed/missing required lifecycle data, or missing/incomplete dependency snapshot when lifecycle needs it | Fail closed: structured errors; `STALE` for invalid reference time/expiry/dependency cases; consumers deny | Contract semantics | Never guess; never treat omission as unchanged/supported |
| 1 | `revoked_at` + non-empty `revocation_reason` | **`BLOCKED`** | Embedded certification revocation record | Both-or-neither; revocation dominates expiry/dependency/status; history preserved |
| 2 | `evaluated_at >= valid_until` | **`STALE`** | `certification.valid_until` + explicit evaluation time | Timezone-qualified ISO-8601; boundary equality is expired; no old window revival by omitting time |
| 3 | Current dependency snapshot missing/incomplete, declared non-empty partial snapshot, or any declared/current key drift (bidirectional) | **`STALE`** | `certification.dependency_versions` + complete 7-key `current_dependency_versions` snapshot | Missing never means unchanged; snapshot explicit at every decision |
| 4 | Self-declared repair backend (even with complete self-declared evidence/certification) | **`EXPERIMENTAL`** (maximum self-declared) | `declaration.repair.backend_id` | Evidence hashes/declarations cannot raise self-declared status |
| 5 | Analysis toolchain declared, no repair backend | **`ANALYSIS_ONLY`** | `declaration.analysis.toolchain` | Analysis-only; never a repair capability |
| 6 | Otherwise / unknown scope | **`UNSUPPORTED`** or explicit refusal (`no_capability_profile_match`, unknown ABI/scope) | Declaration + request matching | Unknown ABI/arch/format/OS/defect/site must refuse, not fall back |
| 7 | Only with independent admission: all gate checks in §5 pass, pinned trust root, active admission record | **`SUPPORTED`** | Independent verifier/issuer admission gate + admission record | **Not implemented**; default `supported=false`; no M2 self-certification |

### 3.2 What can never create or upgrade status

The following are **never** status authorities:

- **manual SUPPORTED** — manual edits to a profile/registry row, a stored `derived_status: SUPPORTED`, or a hand-written declaration/evidence block;
- CI green, a passing test run, a merged PR, or a successful `Job`/`OutcomeV2` acceptance;
- a generated `ContractV1`/case set/strategy artifact, or a request-supplied `capability_profile` binding;
- self-declared hashes/commands/test counts, including a "complete" self-declared profile;
- `capability_attestation_errors(...) == []` on its own (structural verification is not admission);
- a stale cached status, a GUI/persisted view row, or a caller-supplied trust root;
- wall-clock passage as a substitute for revocation (expiry is deterministic at `evaluated_at`; revocation/early return is explicit only).

Current guards to preserve: `capability_profile_errors` rejects stored `SUPPORTED`; `derive_capability_status` never returns `SUPPORTED`; consumers require derived `SUPPORTED`; GUI rejects any `SUPPORTED` row/status and any non-`self_declared` trust in P1-1; Jobs/outcome integrity checks binding shape/hash only and must add capability admission (S4) without self-certifying.

### 3.3 Evaluation time and dependency snapshot rules

- `evaluated_at` is a timezone-qualified ISO-8601 UTC timestamp. Producer normalizes once and persists it in the view/rows; consumers compare against it and never upgrade status using ambient wall clock.
- A omitted `now` at a contract/evaluation call uses actual current UTC (existing behavior, not a bypass); an explicit invalid value fails closed. Decision paths (admission/Jobs) must use an explicit persisted `evaluated_at` and explicit dependency snapshot.
- The current dependency snapshot has all seven keys (`repair_backend`, `verifier`, `oracle_profile`, `guest_image`, `parser_toolchain`, `execution_environment`, `analysis_toolchain`), non-empty strings; declared non-empty snapshot must also be complete; comparison is bidirectional; snapshot digest = SHA-256 of canonical sorted compact JSON.
- Expiry/revocation/dependency drift never auto-revives: a new certification version/profile or admission record is required.

## 4. Required-field coverage matrix

All ten required field groups exist in V1. Extensions below are **additive designs for future PRs**; none changes existing V1 semantics, enums or validation.

| Required field / group | Existing schema representation | Current validation / use | Coverage | Gap -> minimal extension (future, no V1 semantic change) |
|---|---|---|---|---|
| Identity / version / scope | `profile.capability_id`, `version`; copied in `declaration`/`evidence`; attestation `capability_id`/`version`/`profile_sha256`; registry filename + unique key | Pattern, integer >=1, cross-object identity match, unique registry rows, profile hash | **Covered** | None for identity; read model already exposes id/version/hash |
| Target arch / format / OS / ABI / binary features | `declaration.format`, `architecture.{isa,bitness,endianness}`, `environment.{os,abi,loader,runtime}`, `binary_features.{elf_type,pie,stripped,relocation,linkage}` | Closed standard-ID enums; complete normalized request matching | **Covered** (narrow initial ID envelope) | Unknown ABI/format refusal reason in read model/Jobs; `declaration_summary` add OS/ABI/loader/runtime (additive row field); registry/ID expansion requires ADR |
| Defect class / site kind / mechanism | `declaration.defect.{mechanism,site_kind,cwe,description}` | Mechanism/site closed enums; CWE pattern; request matching | **Covered** (6 mechanisms, 6 site kinds) | CWE/mechanism mapping catalog and removal of hard-coded mappings (G-09) in consumer modules; no profile change |
| Backend | `declaration.repair.{backend_id,backend_version,strategy_atoms}`; dependency key `repair_backend` | Standard IDs; nullable for analysis-only; gate requires backend/version/atoms | **Covered** as declaration | Bind actual backend execution/proof artifact + candidate hash in admission proof bindings; read model add backend version + strategy atoms |
| Evidence IDs / artifact refs / hashes | `evidence.tests[]` (`test_id`, `kind`, `status`, `command`, `evidence_sha256`, `run_record_sha256`); `evidence.evidence_refs[]` (`ref_id`, `kind`, `sha256`, optional `path`); `attestation.artifacts[]` (`artifact_id`, `path`, `sha256`, `bytes`, `media_type`) | Unique IDs, hash syntax, test kind/status, required-kinds for claimed SUPPORTED; artifact path syntax only for profile refs; attestation resolves size/SHA-256 | **Covered structurally; weak binding** | Resolve/recompute every artifact at admission; artifact roles + candidate hash + proof binding in admission record; expose sanitized `evidence_refs` + `proof_bindings` in read model; never expose commands/notes/private payloads |
| `certification_version`, `certified_at`, `valid_until` | `certification.*`; rule version const `CapabilityCertificationV1` | Version/date consistency, validity window, future-certification rejection, expiry STALE, completeness for claimed SUPPORTED | **Covered** | No profile change; read model row adds `certified_at`, `evaluated_at`; admission record binds window/version |
| `revoked_at` / reason | `certification.revoked_at`, `certification.revocation_reason` | Both-or-neither; revocation dominates; copy-on-write helper; BLOCKED | **Covered** at profile level | Read model row adds `revocation_reason`, `invalidation_reasons`, history event; admission record revocation binding; no profile change |
| `dependency_versions` | `certification.dependency_versions` (declared; 7-key when non-empty) + runtime `current_dependency_versions` snapshot | Completeness, bidirectional drift, missing/incomplete -> STALE, digest computed by consumers; not stored in profile | **Covered** as runtime/declared pair | Persist view-level `dependency_versions` snapshot content; row `dependency_drift` + `dependency_snapshot_sha256` (existing) + `invalidation_reasons`; admission binds snapshot digest; no profile change |
| `recertification_triggers` | `certification.recertification_triggers` | Allowed/unique; non-empty required when `SUPPORTED` is claimed (`invalid_recertification_triggers`); empty allowed for uncertified/EXPERIMENTAL | **Covered** | Read model row exposes triggers; admission record binds re-certification requirements; no profile change |
| Status | `certification.derived_status` + `derive_capability_status` | Six levels; stored must equal derived; `SUPPORTED` only rejected; no admitted status | **Covered for self-declared; admission status missing** | Add read model `admitted_status`/`admission` + history; add `CapabilityAdmissionV1`; keep derivation unchanged; only admission gate can set admitted `SUPPORTED` |
| Candidate binary / per-variant binding (required by independent proof and single-binary/fixed-fixture rule) | **Absent** from Profile/Declaration/Evidence/Attestation V1; `evidence_refs` may include an artifact hash but no candidate identity; attestation has `distinct_binaries` count + generic artifacts | Self-declared cap only; no candidate binding | **Gap** | Admission record binds `candidate_binary_sha256` and `evaluated_binaries[]` (distinct real hashes); read-model row exposes `candidate_binary_sha256`/`admission`; no profile change |
| Independent proof categories (Behaviour Regression, Independent Compliance, security/attack, binary integrity/equivalence) | Partially: `verification.proof_types` has `independent_compliance`/`behaviour`/`backend_specific`; `evidence_refs.kind` has `compliance_proof`/`behaviour_proof` (no security/attack or binary-integrity/equivalence kinds) | Required proof types + ref kinds checked only in claimed-SUPPORTED completeness | **Gap for admission** | Admission proof bindings with four categories + hashes + candidate hash + verifier identity; optional `CapabilityAttestationV2`/proof-record schema via ADR (M1 D6); no V1 enum change |
| Trust root / issuer / verifier / evaluator, pinned provenance | `CapabilityTrustRootV1` + `CapabilityAttestationV1` + verifier primitives | Caller-supplied root schema/roles/times/signature; no pinning; parties are declarations | **Partial primitives; no admission** | Trusted control plane pins canonical root hash/identity; independent verifier receipt/evaluator signature; admission record binds `trust_root_sha256`, `attestation_sha256`; owner/M1 decides provisioning |
| Evaluation time, history and invalidation reasons | `now` runtime input; view-level `now`; `invalidation_reasons` helper not in read model; no history | Derived at evaluation; copy-on-write helpers only | **Gap in read model** | View/row `evaluated_at`; row `invalidation_reasons`, `history`, `history_status`; append-only admission/event records; no profile change |

## 5. Independent proof binding and SUPPORTED admission gate

### 5.1 Candidate binary binding

- Define `candidate_binary_sha256` as the SHA-256 of the immutable candidate binary artifact (the same hash bound by `CandidateV1`/`OutcomeV2`; recomputed from bytes, not copied from a record).
- A profile/registry row is a **capability-scope** claim (format/arch/ABI/OS/features/defect/site/backend/proof scope). It is not by itself a per-binary support claim.
- Any `SUPPORTED` claim must bind a candidate binary hash (or an enumerated set of real distinct binary hashes for a family-scope claim) into the admission record, every proof record and the evaluation artifacts. A support claim is per capability **and** per binary variant (plan/37 P1-1 task 8); `SUPPORTED` for a capability scope requires admitted coverage of the relevant real binaries, not one fixture.

### 5.2 Four proof pillars, bound to the same candidate

| Pillar | Required evidence | Authority / producer | Binding required | Current state |
|---|---|---|---|---|
| **Behaviour Regression** | Frozen valid/invalid (and additional property/mutation) cases executed against the candidate binary; oracle results (e.g. `OracleExitV1` or declared oracle profiles); commands/run records/results hash; no silent failures/drops | Verifier/behaviour harness (M1 verify handoff; M4/M3 as assigned) | `candidate_binary_sha256`, profile hash, evidence bundle hash, case-set/oracle hashes; result artifact hash recomputed | Profile has `behaviour` proof type/ref kind and test kind positive/negative; no candidate binding/admission |
| **Independent Compliance** | Independent compliance proof using independent rules (not the S1 guard whitelist), independent of the patching author; compliance findings/evidence hash; verifier receipt | Independent verifier (M1 verify handoff) | Same candidate hash; profile/evidence hash; proof artifact hash recomputed; independent signer/receipt | Profile has `independent_compliance` proof type/ref kind; no independent receipt/candidate binding |
| **Security / attack** | Attack tests and security/regression evidence (all attack tests passed, negative tests passed; explicit failure list/exclusions; no unresolved security defect; security evidence report hash) | Verifier/security harness (M1 verify handoff) | Same candidate hash; attack/negative test records and security proof artifact hash; admission binds category hash | Profile has `attack` test kind and required negative/attack tests only in claimed-SUPPORTED completeness; no security proof category |
| **Binary integrity / equivalence** | Candidate binary SHA-256/bytes; ABI/stack/relocations/imports/segment permissions/symbols/declared rewrite footprint integrity checks; equivalence/translation validation where the method is sound and scoped; checks on the same candidate artifact | M4 analysis facts + M1 verify / M5 repair handoff | Same candidate hash; integrity/equivalence proof hash; no other binary may substitute | No proof type/category; no integrity/equivalence record in capability profile or admission |

**Same-candidate rule:** every proof record, evaluation artifact, attestation artifact and admission binding for a `SUPPORTED` claim must reference the same `candidate_binary_sha256` and the same `capability_profile_sha256` / evidence bundle. Any mismatch, missing pillar, substitution, or reference to another binary/run fails admission closed (`proof_candidate_mismatch`, `missing_proof_pillar:<name>`, `proof_artifact_mismatch`, `profile_binding_mismatch`) and yields no `SUPPORTED`.

### 5.3 Generality: no single binary / fixed fixture claims

- A **single binary** or a **fixed fixture** may be useful development/regression evidence, but cannot establish a family/any-ELF/general capability claim. `SUPPORTED` for a family/scope requires:
  - real, enumerated, distinct binary hashes (minimum 2 distinct real binaries per the attestation structural minimum; admission must bind their actual hashes and artifacts, not a count);
  - ≥2 environments with cross-environment consistency, recomputed from artifacts;
  - sealed/held-out evaluation separate from the development suite, with commitment verified against artifacts, explicit denominator/sample membership/failures/exclusions, per-sample and cross-sample results recomputed (no silent dropping);
  - a `claim_scope` that is a subset of the profile declaration and the evaluated scope (format/arch/environment/defect mechanisms/backends/excluded scope/assumptions), checked against standard IDs; a claim of "any ELF"/family generality beyond the evaluated binary set/scope is rejected (`claim_scope_exceeds_evaluation`, `generality_not_established`);
  - an explicit fixed-fixture exception: a fixed-fixture proof can support only that exact fixture/candidate (per-binary/per-fixture scope), never a family/any-ELF claim.
- Existing attestation structural tests reject declared `distinct_binaries=1`/`environment_count=1`/merged dev+held-out suite, but they do not establish real binaries, recomputation, candidate binding or claim-scope containment; admission adds those checks.

### 5.4 Pinned trust root, artifact recomputation, sealed/held-out evaluation

Before any `SUPPORTED` admission is enabled:

1. **Pinned trust root provenance.** The trusted control plane loads a fixed `CapabilityTrustRootV1` from trusted configuration (not request input), verifies its canonical SHA-256/identity against a pre-pinned value, and enforces key status/role/validity windows. A caller-supplied/forged root must be rejected by admission (`trust_root_not_pinned`, `trust_root_sha256_mismatch`); the existing verifier accepts only a caller-supplied root.
2. **Independent parties.** Issuer signs the attestation; verifier and evaluator must provide independent signatures or trusted run records/receipts bound to the same profile hash, evidence bundle and evaluation scope; identities/roles must be pairwise independent of the profile/patching author and of each other. Issuer-declared identity strings alone are not independence (M1 D2/D3).
3. **Artifact recomputation.** Every artifact referenced by profile evidence refs/admission/attestation is resolved repository-relative under a declared artifact root (no absolute/traversal/backslash, all path components incl. parents checked for symlinks), is a regular non-symlink file, and matches declared bytes/SHA-256. Dataset manifest, per-sample results, environment run records and proof records are role-bound and recomputed: dataset commitment, per-sample hash, environment/sample membership, denominator/failure/exclusion counts and cross-environment/cross-sample aggregates must match the actual artifacts. Declared `distinct_binaries`/`environment_count` must match enumerated real binary/environment artifacts.
4. **Sealed/held-out standard.** Real evaluator-held sealed/held-out data separate from development tests; commitment sealed before candidate repair; no leakage to patching author; explicit denominator, per-sample results, failure/excluded lists (no silent drops); cross-environment and cross-sample results; claim assumptions/exclusions. Structural validation plus a real evaluation is required; the checked-in example (synthetic JSON, declared `distinct_binaries=2`, `failure_count=1`, `excluded_count=1`) is not evidence.
5. **Admission threshold.** Owner/M1 must decide acceptable held-out failure/exclusion policy (current verifier accepts non-zero failures/exclusions structurally). Until decided, admission fails closed and no capability is `SUPPORTED`.

### 5.5 Admission gate (future, not implemented here)

Inputs: profile (validated by `capability_profile_errors`), attestation, pinned trust root, admission proof bindings (four pillars), candidate binary hash(es)/artifacts, sealed/held-out evaluation artifacts, complete current dependency snapshot, explicit `evaluated_at`, verifier/evaluator receipts.

Ordered checks (all fail closed; first failure rejects; no partial success):

1. Validate profile semantics at explicit `evaluated_at` with complete dependency snapshot; reject any stored `SUPPORTED` self-claim; derive base status (`EXPERIMENTAL`/etc.).
2. Verify attestation against the **pinned** trust root at `evaluated_at`; check signature, profile hash/id/version, roles/independence, time windows; reject caller-supplied/forged root.
3. Recompute every artifact hash/size/roles; verify dataset commitment/per-sample/cross-env/cross-sample results; verify sealed/held-out standard and that evaluation is not development/fixed-fixture-only; reject non-zero failures/exclusions unless policy explicitly permits (M1 D3/D4).
4. Verify all four proof pillars exist, bind same candidate hash/profile/bundle, and pass their independent checks/receipts; reject missing/other-candidate/other-binary/fixed-fixture-only.
5. Verify candidate binding, per-binary variant scope, claim_scope subset of declaration + standard IDs + evaluated scope; reject single-binary/family-generality/any-ELF overclaim.
6. Verify lifecycle: certification_version >= 1, rule version, certified_at/valid_until window, non-empty recertification triggers, complete 7-key dependency snapshot, no revocation, `evaluated_at < valid_until`.
7. Verify no stronger prior/conflicting admission state; append-only `CapabilityAdmissionV1` record with decision (`ADMITTED_SUPPORTED` or rejection reason), all input hashes, evaluated/valid/revoked times, dependency digest, identity/authority, history link.
8. Only the admission gate (independent authority; not M2 contract storage, Jobs, GUI or CI) may write an admission record; the read model may report `SUPPORTED`/`supported=true` only from an active matching admission record. Empty error lists from `capability_attestation_errors` are never admission.

Until this gate is implemented, reviewed and enabled by owner/M1, `derive_capability_status` stays unchanged and `SUPPORTED` stays unreachable.

## 6. Read-only consumer and read-model contract (`CapabilityListViewV1`)

### 6.1 Alignment and versioning

- `CapabilityListViewV1` remains the persisted read model produced by `pipeline/analyze/capability_view.py` from validated profiles and consumed by `app/capabilities.py` (and, after S4, Jobs) read-only. **GUI/Jobs only read**: they never write capability status, profiles or admission records.
- Additive extension: `read_model_version: 1` marks this extended model; existing fields keep their names/semantics. The producer and consumers are updated in coordinated slices (S1/S2/S3/S4). A configured view missing `read_model_version`/required new fields is **outdated**: GUI returns `ok=false`, empty rows, `read_model_outdated`; Jobs refuses (`capability_registry_outdated`). Missing view file stays the existing unconfigured empty view for GUI; Jobs treats it as unavailable/refuse. Legacy views are regenerated, never partially trusted.
- In P1-1 mode (`admission_enabled=false`, `evidence_trust="self_declared"`, `independent_verification_required=true`): no `SUPPORTED` row, `supported=false` for every row, any `SUPPORTED`/`supported=true`/`evidence_trust != "self_declared"` rejects the view. Future admission mode (`admission_enabled=true`, `evidence_trust="independent_admission"`) may display `SUPPORTED` only from active admission records; enabling it requires M2 contract+gui+analysis change, M1 D5, and no M2 self-approval.

### 6.2 View-level fields

| Field | Status | Contract |
|---|---|---|
| `schema_version` | existing | `CapabilityListViewV1` |
| `read_model_version` | **additive, required** | integer `1`; consumers reject missing/unknown |
| `ok`, `registry_configured` | existing | booleans; `registry_configured=false` only for missing view (empty rows) |
| `now` | existing | normalized UTC ISO-8601 evaluation reference time; required non-empty when configured |
| `evaluated_at` | **additive, required** | UTC ISO-8601; must equal `now`; all row statuses/fields are at this instant |
| `dependency_versions_provided`, `dependency_snapshot_complete`, `dependency_snapshot_sha256` | existing | all required (true/true/64-hex); digest = canonical sorted compact JSON SHA-256 |
| `dependency_versions` | **additive, required** | complete 7-key current snapshot actually used; digest recomputed and matched by consumers |
| `evidence_trust` | existing | P1-1: `"self_declared"` only; future: `"independent_admission"` only with admission records + M1 approval |
| `independent_verification_required` | existing | must be `true` in all cases |
| `admission_enabled` | **additive, required** | `false` in P1-1; `true` only when admission path is authorized/enabled; if `false`, no `SUPPORTED`/admission-present rows allowed |
| `capabilities`, `counts_by_status`, `errors` | existing | rows unique by (capability_id, version); counts equal derived_status counts; structured errors; fail closed empties rows |

### 6.3 Row-level fields

Existing row fields (`support_matrix`): `capability_id`, `version`, `capability_profile_sha256`, `derived_status`, `stored_status`, `supported`, `reasons`, `profile_errors`, `missing_scope_fields`, `evidence_trust`, `independent_verification_required`, `dependency_versions_provided`, `dependency_snapshot_complete`, `dependency_snapshot_sha256`, `certification_version`, `valid_until`, `revoked_at`, `known_limitations`, `declaration_summary`, `evidence_counts`, `evidence_ref_kinds`.

Additive required row fields:

| Field | Contract |
|---|---|
| `evaluated_at` | equals view `evaluated_at`; status snapshot instant |
| `certified_at` | UTC string or `null` (from `certification.certified_at`) |
| `revocation_reason` | non-empty string or `null`; present iff `revoked_at` present; must map to `BLOCKED` |
| `recertification_triggers` | array of valid trigger IDs (empty allowed only when uncertified/not claiming SUPPORTED) |
| `invalidation_reasons` | ordered explicit list: `revoked`, `certification_expired`, `dependency_versions_missing`, `dependency_changed:<key>` (canonical; admit-only rows add admission invalidation reasons if any); derived from `invalidation_reasons` helper semantics at `evaluated_at` |
| `dependency_drift` | sorted list of drifted/missing/current-extra keys (empty when none) |
| `evidence_refs` | array of `{ref_id, kind, sha256, path|null}` from profile/attestation evidence refs; safe relative paths only; no commands/notes/raw payloads; hashes exactly as declared (not recomputed by GUI) |
| `proof_bindings` | array of `{category: behaviour_regression\|independent_compliance\|security_attack\|binary_integrity_equivalence, sha256, candidate_binary_sha256, verifier_identity, ref_id}`; empty in P1-1; required non-empty for admitted SUPPORTED |
| `candidate_binary_sha256` | 64-hex or `null`; required for admitted SUPPORTED / per-binary row |
| `admitted_status` | `null` in P1-1; only `"SUPPORTED"` from active matching admission record (future) |
| `admission` | `null` in P1-1 or admission summary object (id, schema, profile/attestation/trust-root/candidate hashes, admitted_at/evaluated_at/valid_until/revoked_at/reason, dependency digest, decision, record sha256) |
| `supported` | boolean; `false` in P1-1; true only when admission is active/valid and status is admitted SUPPORTED |
| `history` | array of persisted lifecycle/admission events (below); empty `[]` if not recorded, never fabricated |
| `history_status` | `COMPLETE`/`PARTIAL`/`UNAVAILABLE`; current P1-1 producer emits `UNAVAILABLE` with `history=[]` until event log exists; GUI displays explicit unavailability |
| `refusal_reason` | null or canonical refusal code for non-repairable/unsupported scope rows (e.g. `capability_scope_unsupported`); never a support claim |
| `declaration_summary` | additive keys: `environment` (os/abi/loader/runtime), `defect_cwe`, `repair_backend_version`, `strategy_atoms`, `verifier_id` (existing keys retained) |

History event shape (inline read-model object; authoritative events from append-only admission/event records and versioned profiles): `{event: evaluated|certified|revoked|expired|dependency_changed|admission_recorded, at, status, profile_sha256, certification_version, reason|null, authority: contract_derivation|revocation_record|admission_gate, admission_id|null, dependency_snapshot_sha256|null}`. History is chronological, append-only, never synthesized from wall clock; revocation/recertification preserves prior events/profiles. No runtime event log exists yet (G-11); S1/S2 add the record and projection.

### 6.4 Fail-closed validation rules (GUI and Jobs)

A configured view/row is rejected (`ok=false`, empty rows, structured error; Jobs denies) if any of:

- unreadable/malformed JSON, wrong `schema_version`, missing/unknown `read_model_version`, missing required view/row fields, duplicate (capability_id, version), counts mismatch, `now`/`evaluated_at` invalid or unequal, `evaluated_at` not UTC ISO-8601;
- dependency snapshot fields not `true/true`, digest invalid or not equal to recomputed digest of `dependency_versions`, incomplete/extra keys;
- `evidence_trust`/admission mismatch: `evidence_trust != "self_declared"` in P1-1 mode, `admission_enabled=false` with an admission/SUPPORTED row, `supported=true` or status `SUPPORTED` without an active matching admission, admission hash/profile/scope/candidate/dependency/validity mismatch, expired/revoked admission;
- row lifecycle inconsistency at `evaluated_at`: `revoked_at`/`revocation_reason` present but status not `BLOCKED`; `valid_until <= evaluated_at` but status not `STALE`; `invalidation_reasons`/dependency drift present but status not `STALE` (except revocation dominance); `derived_status`/`stored_status`/`admitted_status` disagreement; `supported=true` with non-SUPPORTED; missing/invalid `revocation_reason` pairing; missing history/history_status; unsafe evidence-ref path/absolute/traversal or malformed hashes; unknown status/evidence trust; unconfigured view with rows;
- unknown ABI/arch/format/OS/scope in a Jobs request: no matching row -> explicit refusal (`unknown_capability_scope` or existing `no_capability_profile_match`/`scope_mismatch:*`), never fallback/inference.

New stable codes are proposals (exact strings M1 D5): `read_model_outdated`, `evaluated_at_invalid`, `dependency_snapshot_invalid`, `dependency_digest_mismatch`, `row_lifecycle_inconsistent:<reason>`, `row_revocation_reason_missing`, `row_supported_without_admission`, `admission_invalid`, `admission_trust_not_enabled`, `row_evidence_refs_invalid`, `history_status_invalid`, `unknown_capability_scope`, `capability_registry_unavailable`, `capability_registry_outdated`, `capability_stale`, `capability_blocked`, `capability_analysis_only_no_repair`, `capability_experimental_not_admitted`, `capability_scope_unsupported`.

### 6.5 GUI read-only behavior

- Reads only the configured persisted view (`BDRE_CAPABILITY_VIEW_FILE`; no client path), imports no pipeline module, computes no verdict, never writes/approves/executes. `GET /api/capabilities` remains session-protected.
- P1-1: any `SUPPORTED`/`supported=true`/`evidence_trust != "self_declared"` rejects the view; no capability can display as supported.
- Displays (per row): capability id/version/profile hash, derived/stored/admitted status, `supported=false`, evaluated_at, valid_until, certified_at, revoked_at/reason, invalidation reasons, dependency drift/digest, recertification triggers, known limitations, declaration summary (incl. OS/ABI/backend version/atoms), evidence counts/ref kinds/refs, proof bindings, history or explicit "history unavailable", refusal reason, admission summary when applicable.
- Degradation (never fabrication): missing view -> empty "not configured" state; outdated/invalid view -> `ok=false` + empty rows + error; unsupported row -> display metadata + limitations + `supported=false` (not a repair verdict/action); analysis-only -> display `ANALYSIS_ONLY` with explicit no-repair note; stale/blocked -> display reasons; history unavailable -> explicit label; admission absent -> no SUPPORTED. No upload/execute/approve actions in the capability view.

### 6.6 Jobs read-only consumer and unsupported-upload refusal/degradation

Jobs (M2) must consume the same read model/admission read-only at task admission/claim/execute; it never writes profiles/status/admission and never treats request-supplied `capability_profile` or CI/Job/Contract artifacts as capability authority. Until S4 is merged, Jobs' current opaque capability binding is not a support/admission gate.

| Case | Admission decision | Degradation / reason |
|---|---|---|
| Missing/unconfigured/outdated/invalid view | **Refuse** repair admission; no job/claim | `capability_registry_unavailable`/`capability_registry_outdated`; GUI shows unconfigured/degraded |
| Unknown ABI/arch/format/OS/defect/site (e.g. aarch64, PE, Mach-O, WASM, unknown ABI) | **Refuse** upload/repair; no job; never infer/fallback | `unknown_capability_scope`/`no_capability_profile_match`; display unsupported scope, not a row claim |
| Declared UNSUPPORTED row (e.g. PIE stripped) | **Refuse** repair; no job | `capability_scope_unsupported` + known limitations; GUI metadata only |
| `ANALYSIS_ONLY` | Analysis-only path may be offered; **no repair job** | `capability_analysis_only_no_repair`; explicit degradation |
| `EXPERIMENTAL` self-declared | **Refuse** repair admission; no job | `capability_experimental_not_admitted` (or `capability_not_supported:EXPERIMENTAL`); display only |
| `STALE` | **Refuse** new repair admission; existing bound job fails closed before claim/apply | `capability_stale` + invalidation reasons; require dependency refresh/recertification |
| `BLOCKED` | **Refuse** new repair admission; existing bound job fails closed | `capability_blocked` + revocation reason |
| `SUPPORTED` without active matching admission (P1-1 always) | **Refuse**; no job | `capability_supported_without_admission` |
| Admitted `SUPPORTED` matching candidate/profile/scope/window/deps (future) | May proceed only through existing approval/guard/claim/apply gates | Capability SUPPORTED never equals approval/Release/Job accepted |

Existing bound jobs re-check capability status/admission at claim/apply (and after revocation/expiry/dependency drift) and fail closed without auto-retry; no silent continuation or fallback to legacy/hard-coded mappings. Refusal happens before job/claim persistence; if an unsupported binary was already uploaded for analysis, GUI/Jobs display the refusal/degradation but never create a repair job.

### 6.7 Write-authority matrix

| Actor | May write | Must not write |
|---|---|---|
| M2 contract storage/helpers | Profiles in the registry (validated, self-declared status recomputed), evidence refs/hashes | `SUPPORTED` admission/status; cannot self-certify |
| M4 analysis/view producer | Persisted `CapabilityListViewV1` (read-only projection; deterministic) | Profiles/status overrides; `SUPPORTED` without admission record |
| M2 GUI | Nothing (read-only GET) | Capability files, view, status, approvals |
| M2 Jobs | Job/claim/attempt records under existing guards | Capability status/profiles/admission; cannot infer supported from Job acceptance |
| Independent admission gate (future; owner/M1-authorized) | Append-only `CapabilityAdmissionV1` / revocation events | Profile declaration/evidence edits; cannot bypass profile/dependency validity |
| M1 verify / M4 analysis / M5 repair handoffs | Their evidence/proof artifacts and receipts only | Capability profile/status edits |
| Owner/M1 | Trust root/key policy, admission enablement, decisions | Must not hand-mark a profile SUPPORTED without the gate |

## 7. Negative test matrix (11 required cases)

Existing tests are current-main `dd6bc071` tests (116 capability tests pass). **No admission tests exist because no admission path exists**; gap columns are required future tests, not current passes.

| ID | Required negative case | Required fail-closed outcome | Existing test coverage on main | Gap / future test (owner) |
|---|---|---|---|---|
| N-01 | **Behaviour only** (no independent compliance proof) | Cannot be `SUPPORTED`: self-declared derive `EXPERIMENTAL`; stored `SUPPORTED` rejected with `missing_required_proof_type:independent_compliance`/`missing_compliance_proof_evidence`; admission rejects missing Independent Compliance pillar | `tests/contract/test_capability_profile_v1.py::test_missing_required_proof_type_or_oracle_is_reported_for_supported_claim` (proof_types=["behaviour"]); `test_self_declared_profile_without_complete_evidence_is_still_experimental` (missing compliance ref); `test_self_declared_complete_profile_is_experimental_and_hash_bound`; `test_all_examples_cannot_be_flipped_to_supported` | Admission test: behaviour proof present + compliance proof absent/mismatch/same-candidate failures; read model stays `supported=false` (M2 contract S1 + M1 verify handoff) |
| N-02 | **Compliance only** (no behaviour proof) | Same, symmetric: `missing_required_proof_type:behaviour`/`missing_behaviour_proof_evidence`; admission rejects missing Behaviour Regression pillar | Partial: `test_self_declared_profile_without_complete_evidence_is_still_experimental` asserts `missing_behaviour_proof_evidence`; no test with `proof_types=["independent_compliance"]` | Add symmetric proof-type test and admission missing-behaviour-pillar test (M2 contract) |
| N-03 | **Hash-correct evidence but no trust source** | Complete self-declared hashes still derive `EXPERIMENTAL`; stored/forged `SUPPORTED` rejected (`supported_requires_independent_attestation`); unsigned/forged/tampered attestation, unknown/rogue/retired/expired/future trust key/root fail; empty verifier errors alone never admission; no consumer writes SUPPORTED | `test_forged_records_and_unsigned_evidence_cannot_create_supported`; `test_hand_written_supported_is_rejected_without_independent_attestation`; `test_wrong_evidence_hashes_and_missing_artifacts_fail_closed`; `tests/contract/test_capability_attestation.py::test_unsigned_forged_and_tampered_attestations_fail_closed`, `test_trust_root_rejects_unknown_rogue_and_unusable_keys`, `test_signed_at_future_and_bad_trust_root_shapes_fail`; `tests/analysis/test_capability_support.py::test_complete_request_against_self_declared_profile_is_experimental_not_supported` | Admission tests: pinned-root provenance (caller-supplied/forged root rejected), valid-attestation-without-admission rejected, no-write SUPPORTED; read model rejects SUPPORTED in self_declared mode (M2 contract/S1 + S3) |
| N-04 | **Expired** | `evaluated_at >= valid_until` -> `STALE`; omitted now uses actual UTC; invalid explicit now -> STALE/fail closed; stored mismatch rejected; consumers deny; GUI shows STALE | `test_expired_certification_derives_stale_and_blocked_from_revocation`; `test_omitted_now_uses_actual_utc_and_does_not_bypass_expiry`; `tests/contract/test_capability_certification.py::test_certify_never_defaults_reference_time_to_certified_at`, `test_refresh_requires_snapshot_and_recomputes_stale`; `tests/analysis/test_capability_support.py::test_expired_and_dependency_changed_profiles_fail_closed`, `test_omitted_now_does_not_bypass_expiry`; `tests/analysis/test_capability_view.py::test_view_reflects_expiry_and_dependency_drift_without_supported_rows`; `tests/app/test_capabilities.py::test_view_listing_displays_evidence_expiry_and_revocation_without_supported` | Admission expiry test at explicit evaluated_at; read-model row expiry/lifecycle-consistency rejection; Jobs refusal at expiry (S1/S3/S4) |
| N-05 | **Dependency changed** | Any declared/current key drift -> `STALE`; missing/incomplete snapshot -> STALE; partial declared snapshot rejected; execution refuses; view shows drift | `test_dependency_change_derives_stale`; `test_omitted_or_incomplete_dependency_snapshot_fails_closed`; `test_partial_declared_dependency_versions_rejected_and_drift_detected`; `tests/contract/test_capability_certification.py::test_refresh_requires_snapshot_and_recomputes_stale`, `test_invalidation_reasons_are_explicit_and_require_dependency_snapshot`, `test_partial_declared_dependency_versions_fail_closed_in_workflow`; analysis/view/app drift tests | Read-model `dependency_drift`/`invalidation_reasons` consistency + admission dependency digest mismatch tests (S1/S2/S3) |
| N-06 | **Missing evidence** | Missing/incomplete tests or refs cannot become SUPPORTED; self-declared profile may be valid EXPERIMENTAL with explicit gaps; stored SUPPORTED rejected (`supported_requires_complete_evidence`, `missing_evidence_refs`/`missing_*_evidence`); admission rejects missing evidence/proof bundle | `test_self_declared_profile_without_complete_evidence_is_still_experimental`; `test_hand_written_supported_without_certification_is_rejected`; `test_lifecycle_fields_required_for_a_supported_claim`; `test_identity_and_limitations_are_validated`; `tests/contract/test_capability_certification.py::test_incomplete_evidence_is_experimental_not_supported`, `test_forged_evidence_cannot_create_supported`; attestation `test_artifact_resolution_and_tampering_fail_closed` | Admission missing-evidence/proof-bundle rejection + profile evidence-ref resolution/recompute tests (G-06; S1 + M1 handoff) |
| N-07 | **Revocation** | `revoked_at` + non-empty reason -> `BLOCKED` (dominates expiry/deps); both-or-neither; historical records preserved; consumers deny; GUI shows revocation | `test_revocation_derives_blocked`; `test_invalid_timestamps_and_certification_consistency`; `test_expired_certification_derives_stale_and_blocked_from_revocation`; `tests/contract/test_capability_certification.py::test_revocation_sets_blocked_and_requires_snapshot`; `tests/app/test_capabilities.py::test_view_listing_displays_evidence_expiry_and_revocation_without_supported`; `tests/verify/test_capability_scope.py::test_validate_capability_scope_rejects_non_supported_and_tampered_profiles` | Admission revocation/mid-job blocked tests; read-model revocation reason/history/consistency tests (S1/S3/S4) |
| N-08 | **Missing negative tests** | Cannot be SUPPORTED; stored SUPPORTED rejected with `missing_negative_test`; failed/not_run test likewise `test_not_passed`; admission rejects missing negative-test evidence | `test_self_declared_profile_without_complete_evidence_is_still_experimental` (asserts `missing_negative_test`); `test_failed_or_not_run_test_cannot_be_supported`; evidence refs check in `_support_evidence_errors` | Admission missing-negative-test / failed-negative-test rejection + read model reasons (S1 + M1 handoff) |
| N-09 | **Missing attack tests** | Same: `missing_attack_test`; failed/not_run attack tests cannot support; admission rejects missing security/attack pillar | `test_self_declared_profile_without_complete_evidence_is_still_experimental` (asserts `missing_attack_test`); `test_failed_or_not_run_test_cannot_be_supported` | Admission missing-attack/security-pillar rejection (S1 + M1 handoff) |
| N-10 | **Single binary claims family generality** | Must not become SUPPORTED/family claim; structural single-binary attestation rejected; admission requires ≥2 enumerated real distinct binary hashes + artifacts recomputed, same-candidate proof bindings, claim_scope subset; family/any-ELF claim beyond evaluated binaries rejected | `tests/contract/test_capability_attestation.py::test_evaluation_standard_rejects_weak_or_incomplete_evidence` (`distinct_binaries=1` -> `distinct_binaries_below_minimum`); `test_schema_rejects_invalid_attestation_shapes`; `test_forged_records_and_unsigned_evidence_cannot_create_supported`; `test_all_examples_cannot_be_flipped_to_supported`; `tests/contract/test_capability_registry_data.py::test_registry_has_no_supported_claims_without_certified_evidence` | Admission single-real-binary family claim rejection (enumerated hashes/artifacts, candidate binding, claim_scope containment, no SUPPORTED) — S1 + M1 verify handoff |
| N-11 | **Fixed fixture claims any ELF** | Fixed fixture may cover only that exact fixture/candidate, never family/any-ELF; structural dev=held-out merge rejected; sealed/held-out real artifacts + recomputation required; admission rejects fixed-fixture/broad-scope claim; unknown ABI/format refused by Jobs; PIE stripped stays UNSUPPORTED | `test_evaluation_standard_rejects_weak_or_incomplete_evidence` (`development_suite_id == dataset_id` -> `development_suite_is_held_out_dataset`; counts/cross-env/cross-sample consistency; claim-scope assumptions/exclusions); `test_checked_in_example_attestation_and_trust_root_verify` (synthetic example only); `tests/contract/test_capability_profile_v1.py::test_all_examples_cannot_be_flipped_to_supported`; `test_capability_registry_data.py::test_registry_has_no_supported_claims_without_certified_evidence` (ET_EXEC EXPERIMENTAL, PIE stripped UNSUPPORTED); `tests/analysis/test_capability_support.py::test_scope_mismatch_is_fail_closed` | Admission fixed-fixture/any-ELF/all-scope rejection, recomputation, claim_scope-vs-declaration/standard-ID check; Jobs unknown-ABI/unsupported upload refusal tests — S1/S4 + M1 verify handoff |

## 8. Implementation slices and owners

This PR (S0) is docs-only. No production/test/schema changes. M4 analysis/ai and M1 verify are **handoff-only**: M2 does not edit their code; their slices are separate PRs owned by them. M2 owns contract/jobs/gui slices. Owner/M1 decisions gate admission/trust root.

| Slice | Scope | Owner (module) | Proposed files / artifacts (future PRs; exact names decided there) | Depends on | Acceptance |
|---|---|---|---|---|---|
| **S0** (this PR) | Design contract only | M2 (`module:contract`, docs) | `docs/interfaces/capability-registry-consumer-v1.md` only | — | Relative links/check checks; M1 decisions requested; no code/schema/status change |
| **S1** Contract admission + read-model contract | Add `CapabilityAdmissionV1` schema/validator/append-only record contract; pinned-root/trust-root precondition helper; read-model extension spec/tests; negative tests N-01..N-11 admission gaps; no change to existing V1 derivation/enums | M2 (`module:contract`) | `schemas/CapabilityAdmissionV1.schema.json` (proposed), new `schemas/capability_admission.py`/read-model constants, `tests/contract/`; ADR-0016 amendment/new ADR if schemas added | M1 D1–D6 decisions at least directional | Admission rejects without pinned root/proofs/candidate/sealed evidence; self-declared semantics unchanged; tests |
| **S2** Analysis read-model producer | Extend `CapabilityListViewV1` producer/support matrix rows per §6 (evaluated_at, dependency drift/invalidation, evidence refs, history status, admission fields when enabled, refusal reasons); keep read-only/deterministic/no SUPPORTED invention | M4 (`module:analysis`) — handoff only | `pipeline/analyze/capability_support.py`, `capability_view.py`, docs/analysis, `tests/analysis/` | S1 contract fields + M1 D5 | Producer emits extended rows; legacy valid profiles still `EXPERIMENTAL`/`UNSUPPORTED`; golden/determinism tests |
| **S3** GUI read-model consumer | Update `app/capabilities.py` to validate extended view/rows, lifecycle consistency, evaluated_at, revocation/invalidation/history/evidence refs, admission mode gating; display degradation; remain read-only/no pipeline imports | M2 (`module:gui`) | `app/capabilities.py`, `app/README.md`, `tests/app/test_capabilities.py` | S1; S2 or fixture view | FAIL closed on missing/expired/revoked/drift/unknown ABI/outdated/forged SUPPORTED; no SUPPORTED displayed in P1-1; tests |
| **S4** Jobs read-only consumer | Consume read model/admission at upload/admission/claim/execute; refuse unsupported/unknown scope; analysis-only degradation; no capability writes; re-check invalidation before claim/apply; no fallback to opaque request capability or legacy mappings | M2 (`module:jobs`) | `pipeline/jobs/` read-only consumer module + admission wiring, `tests/jobs/`, `docs/jobs/` | S1, S2; M1 D5; existing Jobs gates | Upload/repair refusal matrix implemented; unsupported scope creates no job; no SUPPORTED without admission; tests |
| **S5** M4 analysis/AI + M1 verify handoffs | Wire analysis/AI context to admission-aware read model; remove duplicated hard-coded mappings (G-09); M1 verify produces independent proof records/receipts/evaluation evidence with same-candidate binding; M4/M1 own PRs; no M2 edits | M4 (`module:analysis`/`module:ai`); M1 (`module:verify`, and M1/M3/M4/M5 approval as applicable); M5 repair gate as applicable | Their modules/tests/docs | S1; M1 D2–D4, D9 | Consumers deny without admission; proofs bind candidate; handoff reviewed |
| **S6** Admission/trust-root enablement | Provision production trust root/key custody/rotation, issuer/verifier/evaluator service, real sealed/held-out evaluation; enable admission gate + read-model admission mode; owner/M1 authorized; separate PR(s) and independent review | Owner/M1 (trust root/service/evaluation) + M2 contract (gate/schema) + M1 verify | Trust config/service/records; admission records; M2 read-model admission mode | M1 D1–D9; S1–S5 | Real signed admission records verified against pinned root; SUPPORTED only admitted; Release still separate |
| **S7** Release/outcome integration (out of scope) | Release envelope/outcome capability binding to admitted records; production release gates | M1/M2/M5 owners | Separate PRs | S6 + Release governance | Not claimed here |

## 9. M1 decisions requested

Default while undecided is fully fail-closed: **no admission, no production trust root, no SUPPORTED row/claim, no read-model admission mode, no Jobs repair admission**. Recommendations are non-binding.

1. **D1 — Admission enablement & authority.** Enable a SUPPORTED admission path at all in P1-1/P1-2, or keep unreachable? Who may issue/write admission records (independent verifier/issuer service vs M1 verify vs M3/M5)? Recommendation: keep unreachable until S6; admission authority separate from M2 storage/Jobs/GUI; M2 never self-certifies.
2. **D2 — Trust root & party independence.** Production trust-root provisioning, canonical root SHA-256 pinning, key custody/rotation, issuer/verifier/evaluator identities/organizations, independence rules, signed receipts/trusted run records. Recommendation: pinned root loaded only from trusted control plane; caller-supplied roots always rejected; independent verifier receipt + evaluator signature required.
3. **D3 — Sealed/held-out evaluation standard.** Dataset custody/sealing, commitment + artifact roles, per-sample/cross-env/cross-sample recomputation, minimum distinct binaries/environments/samples, development-vs-held-out separation, failure/exclusion policy/threshold (current example has `failure_count=1`, `excluded_count=1`), ISO/IEC/IEEE 15026-2/SLSA/in-toto/SSDF evidence mapping. Recommendation: zero silent failures/drops; threshold explicitly decided; real sealed evaluation required.
4. **D4 — Independent proof binding.** Approve four pillars (Behaviour Regression, Independent Compliance, security/attack, binary integrity/equivalence) on same candidate binary hash; per-binary vs family-scope claims; minimum real-binary/environment coverage; fixed-fixture limits; claim_scope containment against declaration/standard IDs. Recommendation: same-candidate hash binding mandatory; single binary/fixed fixture never family/any-ELF SUPPORTED.
5. **D5 — Read-model and consumer contract.** Approve additive `CapabilityListViewV1` fields (`read_model_version`, `evaluated_at`, dependency content, row lifecycle/revocation/invalidation/evidence/history/admission/refusal fields), migration/degradation for existing persisted views, GUI behavior in admission mode (display admitted SUPPORTED vs remain display-only non-SUPPORTED), and Jobs refusal/degradation code set. Recommendation: S3/S4 keep P1-1 self_declared-only rejection; separate M1 decision before admitting SUPPORTED into GUI.
6. **D6 — Schema/versioning.** Approve no duplicate certification schema; `CapabilityAdmissionV1` append-only record; whether issuer-signed evaluation/proof fields require `CapabilityAttestationV2` or admission-side proof bindings; ADR-0016 amendment/new ADR; backward-compatibility/freeze rules. Recommendation: keep V1 profile/evidence/attestation semantics; add admission record + read-model fields; version any signed-field expansion.
7. **D7 — Registry scope/promotion.** Which rows can be certified first (ET_EXEC/S1 remains `EXPERIMENTAL`; PIE stripped remains `UNSUPPORTED`); who approves registry row promotion; unknown ABI/PE/Mach-O/WASM refusal policy; relationship to release/outcome binding (SUPPORTED ≠ Release/production trust). Recommendation: no row promotion without admission + M1 review; unknown scope always refuses.
8. **D8 — History, revocation and re-certification.** Append-only event/admission retention; revocation effective time/epoch and reason; who may revoke; re-certification after dependency drift; historical profile/admission immutability and audit trail ownership. Recommendation: never overwrite history; revocation explicit with non-empty reason; prior admissions invalid after drift/revocation.
9. **D9 — Consumer migration/handoffs.** Order/ownership for removing hard-coded capability-like mappings (G-09), wiring analysis/AI/verify/repair helpers to admission-aware model, and M1/M4 review of handoff PRs. Recommendation: S1→S2/S3/S4 before any execution wiring; M4/M1 handoffs separate PRs; no M2 edits of M4/M1 code.

## 10. Nonclaims

- **No `SUPPORTED` capability** exists or is claimed by this document/PR or current main: registry rows are `EXPERIMENTAL` (ET_EXEC/S1) and `UNSUPPORTED` (PIE stripped); `derive_capability_status` never returns `SUPPORTED`; stored `SUPPORTED` is rejected.
- **No Release, production trust, production certification or commercial-readiness claim**; no production trust root, key custody, issuer/verifier/evaluator service, real sealed/held-out evaluation or admission decision exists.
- **No admission wiring** is implemented or authorized by this design; `capability_attestation_errors` empty list is not admission; M2 contract storage/Jobs/GUI never self-certify.
- **No code/schema/test/workflow/app/registry changes** in this PR; only this new document. No M4 analysis/ai or M1 verify code is edited; those are handoffs only.
- **No duplicate capability schema** is proposed or created; existing V1 capability schemas/semantics remain canonical and unchanged.
- **No CI-green/Job-accepted/Contract-generated = SUPPORTED** equivalence; no manual status claim; no fallback from unknown ABI/unsupported scope to ET_EXEC/S1 or hard-coded mappings.
- **No approval/merge/review resolution** is claimed by opening this PR; M1 decisions in §9 remain open/pending; `#300` stays OPEN.
- Historical 2026-12-18 audit findings/A3/fixes are reported as facts about their baselines; this document does not rewrite history or claim unverified fixes beyond the tests cited.

## 11. References and verification

Existing contracts and implementation:

- [ADR-0016](../adr/ADR-0016-capability-profile-v1-and-certification.md)
- [capability-profile-v1.md](capability-profile-v1.md) (H18) and [capability-attestation-v1.md](capability-attestation-v1.md) (H19); [interfaces README](README.md)
- Schemas: [CapabilityDeclarationV1](../../schemas/CapabilityDeclarationV1.schema.json), [CapabilityEvidenceV1](../../schemas/CapabilityEvidenceV1.schema.json), [CapabilityProfileV1](../../schemas/CapabilityProfileV1.schema.json), [CapabilityAttestationV1](../../schemas/CapabilityAttestationV1.schema.json), [CapabilityTrustRootV1](../../schemas/CapabilityTrustRootV1.schema.json)
- Contract logic: [capability_ids.py](../../schemas/capability_ids.py), [capability_semantics.py](../../schemas/capability_semantics.py), [capability_certification.py](../../schemas/capability_certification.py), [capability_attestation.py](../../schemas/capability_attestation.py)
- Registry: [schemas/capabilities/README.md](../../schemas/capabilities/README.md), [elf-x86-64-et-exec-s1.json](../../schemas/capabilities/elf-x86-64-et-exec-s1.json), [elf-x86-64-pie-stripped.json](../../schemas/capabilities/elf-x86-64-pie-stripped.json)
- Analysis/AI/repair/verify/Jobs/GUI: [capability_support.py](../../pipeline/analyze/capability_support.py), [capability_view.py](../../pipeline/analyze/capability_view.py), [capability_context.py](../../pipeline/ai/capability_context.py), [capability_gate.py](../../pipeline/repair/capability_gate.py), [capability_scope.py](../../pipeline/verify/capability_scope.py), [service_guard.py](../../pipeline/jobs/service_guard.py), [outcome_integrity.py](../../pipeline/jobs/outcome_integrity.py), [app/capabilities.py](../../app/capabilities.py), [app/README.md](../../app/README.md)
- Docs: [capability-support.md](../analysis/capability-support.md), [p1-capability-lifecycle-regression-audit.md](../acceptance/p1-capability-lifecycle-regression-audit.md), [plan/37](../plan/37-project-closeout-execution-backlog.md), [docs/README.md](../README.md)

Tests cited in §7: [test_capability_profile_v1.py](../../tests/contract/test_capability_profile_v1.py), [test_capability_attestation.py](../../tests/contract/test_capability_attestation.py), [test_capability_certification.py](../../tests/contract/test_capability_certification.py), [test_capability_registry_data.py](../../tests/contract/test_capability_registry_data.py), [test_capability_support.py](../../tests/analysis/test_capability_support.py), [test_capability_view.py](../../tests/analysis/test_capability_view.py), [test_capability_scope.py](../../tests/verify/test_capability_scope.py), [test_capability_gate.py](../../tests/repair/test_capability_gate.py), [test_capability_context.py](../../tests/ai/test_capability_context.py), [test_capabilities.py](../../tests/app/test_capabilities.py).

Local verification on `dd6bc071` (this docs-only branch adds no code): capability suite 116 passed; ruff clean for the capability implementation files; relative-link and diff checks are recorded in the PR body/checks. No live capability/provider calls were made; no production data was accessed.
