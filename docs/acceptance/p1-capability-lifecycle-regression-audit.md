# P1 Capability Profile and Lifecycle - Independent Regression Audit

**Status: DRAFT audit (docs-only). No implementation or capability-model changes are included in this PR. Findings are recorded for separate minimal fix PRs.**

- Audit date: 2026-12-18 (Asia/Singapore).
- Baseline code: origin/main db8c259dc290b633748c03aa71d0be6d4df63836 (audit branch adds only this document; code matches origin/main).
- Audit scope: the P1 capability profile/certification/lifecycle stack #301-#309 and its current production consumers (analysis, verify, repair, ai, app/GUI) and tests.
- No mutation of capability data, no provider call, no verifier/OutcomeV2 change, no P0 contract change.

## 1. Baseline: #301-#309 merge state

All nine PRs are closed/merged on main and their merge commits are ancestors of origin/main db8c259:

| PR | Merge commit | Title |
|---|---|---|
| #301 | c52e422d72608b002d3c031a4a5d0182149d27ca | CapabilityProfileV1 registry and evidence-derived certification |
| #302 | c746ba33ddaf32f44df9f7659fadeb2b30e649e2 | fail-closed capability profile matching and support matrix |
| #303 | 15cf573a5a92ee1c213def9fae03a0b1d4a2242d | bind CapabilityProfileV1 to OutcomeV2 capability scope |
| #304 | aed7cb08ca698f6d1cac00fc10e76ace053f8f14 | fail-closed capability gate for repair requests |
| #305 | 4d9aa0bc88a8c1512d20e81e3ddccd53ccc73f5d | prompt-safe capability context |
| #306 | 0e61d07fb01886e24fe55c00a155771729e53351 | read-only capability registry view |
| #307 | c180e2afd6ac5182f3ed85d90e2b554f1b5075c3 | persisted CapabilityListViewV1 |
| #308 | 9502e7dd66de7db135880bafc01273fadeb04466 | initial versioned capability registry rows |
| #309 | c77ee49cb3734bb5494ac2a2c8dbfd3039aa10ec | evidence-derived certification workflow helpers |

Baseline check command: for each merge commit, git merge-base --is-ancestor <merge> origin/main -> all true. No unmerged #301-#309 dependency remains. Historical CI/review records for those PRs are not treated as current evidence; verification below was re-run on the current code baseline.

## 2. Independent verification run on current baseline

Command:
    /tmp/bdre-venv/bin/python -m pytest -q -o addopts='' \
      tests/contract/test_capability_profile_v1.py tests/contract/test_capability_attestation.py \
      tests/contract/test_capability_certification.py tests/contract/test_capability_registry_data.py \
      tests/analysis/test_capability_support.py tests/analysis/test_capability_view.py \
      tests/verify/test_capability_scope.py tests/repair/test_capability_gate.py \
      tests/ai/test_capability_context.py tests/app/test_capabilities.py
Result: 114 passed, 1 warning (FastAPI TestClient deprecation) in 1.87s.

Command:
    /tmp/bdre-venv/bin/ruff check schemas/capability_semantics.py schemas/capability_attestation.py \
      schemas/capability_certification.py schemas/capability_ids.py \
      pipeline/analyze/capability_support.py pipeline/analyze/capability_view.py \
      pipeline/verify/capability_scope.py pipeline/repair/capability_gate.py \
      pipeline/ai/capability_context.py app/capabilities.py
Result: All checks passed!

## 3. Audit area results

### A1. Missing/invalid lifecycle inputs and boundary times fail closed - PASS

Evidence:
- schemas/capability_semantics.py:173-199: _parse_timestamp rejects non-strings/naive/malformed values; _reference_time uses actual UTC when now is omitted and returns invalid_reference_time:now for malformed explicit now.
- schemas/capability_semantics.py:544-590: derive_capability_status returns STALE for malformed reference time, revoked/revocation_reason => BLOCKED, now >= valid_until => STALE; self-assembled profiles never return SUPPORTED.
- schemas/capability_semantics.py:592-740: capability_profile_errors checks invalid timestamp fields, certification_in_future, valid_until_not_after_certified_at, revocation field pairing, certification_version/date consistency and derived_status mismatch.
- Tests: tests/contract/test_capability_profile_v1.py::test_omitted_now_uses_actual_utc_and_does_not_bypass_expiry, ::test_expired_certification_derives_stale_and_blocked_from_revocation, ::test_revocation_derives_blocked, ::test_invalid_timestamps_and_certification_consistency; tests/contract/test_capability_certification.py::test_certify_never_defaults_reference_time_to_certified_at; tests/contract/test_capability_attestation.py::test_omitted_now_uses_actual_utc_and_invalid_now_fails.
- Boundary reproduction on baseline: profile now == certified_at -> EXPERIMENTAL; now == valid_until -> STALE (valid_until is exclusive at expiry); matches now_dt >= valid_until.
Result: PASS.

### A2. Missing/incomplete current_dependency_versions rejects valid capability conclusions - PASS

Evidence:
- schemas/capability_semantics.py:201-213 (_requires_dependency_snapshot); 544-590 derive_capability_status returns STALE when snapshot missing or any DEPENDENCY_KEYS missing/empty; 696-708 capability_profile_errors reports dependency_versions_missing / invalid_current_dependency_versions / missing_current_dependency_version:<key>.
- schemas/capability_certification.py:65-142 certify requires a current snapshot; 143-171 refresh requires snapshot; 173-201 invalidation_reasons reports dependency_versions_missing; 203-240 revoke requires snapshot.
- pipeline/verify/capability_scope.py:79-134 rejects missing snapshot (dependency_versions_missing); pipeline/repair/capability_gate.py:60-90 denies; pipeline/ai/capability_context.py:123-204 refuses; pipeline/analyze/capability_view.py:65-83 requires complete snapshot.
- Tests: tests/contract/test_capability_profile_v1.py::test_omitted_or_incomplete_dependency_snapshot_fails_closed; tests/contract/test_capability_certification.py::test_certify_requires_explicit_dependency_snapshot, ::test_refresh_requires_snapshot_and_recomputes_stale, ::test_invalidation_reasons_are_explicit_and_require_dependency_snapshot, ::test_revocation_sets_blocked_and_requires_snapshot; tests/repair/test_capability_gate.py::test_missing_dependency_snapshot_and_expiry_deny_repair; tests/ai/test_capability_context.py::test_missing_dependency_snapshot_and_expiry_fail_closed.
Result: PASS for the current dependency snapshot (the runtime input that lifecycle decisions use).

### A3. Dependency snapshot binding and version-drift detection - DEFECT P1-1 (separate fix PR)

Finding: a non-empty but partial certification.dependency_versions (the declared snapshot inside the profile) is not required to contain all DEPENDENCY_KEYS unless stored_status == SUPPORTED. An explicitly empty dependency_versions {} is the existing "no declared lifecycle constraints, capped at EXPERIMENTAL" case (test_missing_lifecycle_fields_still_cap_at_experimental) and is not treated as this defect. _certification_complete_errors (schemas/capability_semantics.py:500-524) checks completeness only in the SUPPORTED branch at line 714; dependency_changes (526-541) iterates only keys present in declared. A certified profile (certification_version >= 1, valid dates) with a partial declared dependency_versions passes capability_profile_errors, derives EXPERIMENTAL, and a later drift in an undeclared dependency key is neither reported by dependency_changes nor detected by capability_profile_errors/derive/refresh.

Reproduction on baseline (schemas/examples/CapabilityProfileV1-self-declared-complete-example.json):
    p2 = copy of complete example with certification.dependency_versions = {first key only}
    capability_profile_errors(p2, now=2026-12-16T12:00:00Z, current_dependency_versions=full) -> []
    derive_capability_status(p2, now=2026-12-16T12:00:00Z, current_dependency_versions=full) -> EXPERIMENTAL
    current2 = full snapshot with last dependency key changed to 9.9.9
    dependency_changes(p2, current2) -> []
    capability_profile_errors(p2, ..., current_dependency_versions=current2) -> []
    derive_capability_status(p2, ..., current_dependency_versions=current2) -> EXPERIMENTAL
    refresh_capability_status(p2, ..., current_dependency_versions=current2) -> EXPERIMENTAL (no error)
(observed output: P1-1 declared_incomplete: [] EXPERIMENTAL; P1-1 undeclared_drift_changes: [] errors: [] derived: EXPERIMENTAL; P1-1 refresh accepts incomplete declared: EXPERIMENTAL.)

Impact / severity:
- Self-assembled profiles are capped at EXPERIMENTAL (SUPPORTED unreachable), so this does not create a SUPPORTED claim or bypass verification; the immediate failure is incomplete lifecycle drift detection and acceptance of an incomplete declared dependency snapshot for EXPERIMENTAL/certified profiles (and certification helper outputs).
- Requirement "dependency snapshot bound to capability profile and version drift recognizable" is only partially met when declared snapshot is incomplete.

Proposed minimal fix (separate module:contract PR, not in this audit PR):
- In capability_profile_errors, when _requires_dependency_snapshot(profile) and certification.dependency_versions is non-empty, require every key in DEPENDENCY_KEYS to be a non-empty string (e.g. missing_dependency_version:<key>), reusing the same rule as _certification_complete_errors; keep explicit empty {} as the existing no-constraints EXPERIMENTAL case; in dependency_changes, for a non-empty declared snapshot report missing declared keys and undeclared extra current keys as changes; reject undeclared current keys (invalid_current_dependency_key) and keep current snapshot completeness rules; comparison is bidirectional declared vs current key sets (declared-only, current-only and value-drift cases tested).
- Add negative tests: certified profile with non-empty partial declared dependency_versions -> error; missing declared key drift -> reported/rejected; refresh/certify with partial declared -> fail closed; verify explicit empty {} and legacy uncertified examples do not regress.

### A4. Historical capability records not overwritten or reinterpreted - PASS

Evidence:
- schemas/capability_certification.py:143-171 refresh_capability_status deep-copies the profile and returns a new document; input original is unchanged (test asserts profile["certification"]["derived_status"] remains EXPERIMENTAL after refresh).
- schemas/capability_certification.py:203-240 revoke_capability_profile deep-copies and adds revocation fields; original untouched (test asserts).
- schemas/capability_certification.py:173-201 invalidation_reasons is read-only.
- schemas/capabilities/*.json registry rows are static checked-in JSON validated by tests/contract/test_capability_registry_data.py (schema/semantics valid; no SUPPORTED claims without certified evidence).
- app/api.py:261-264 GET /capabilities is read-only; app/capabilities.py:153-190 reads a persisted view and returns failures without writing.
- No production code writes a profile's derived_status in place; derived status is recomputed or returned in a copy. Git history is the audit trail for registry files (no runtime overwrite endpoint).
Result: PASS.

### A5. failed / expired / unavailable / not_run states clearly distinguished - PASS

Evidence:
- Capability status vocabulary: BLOCKED (revocation), STALE (expiry/dependency drift/missing snapshot/invalid now), EXPERIMENTAL (self-assembled complete), ANALYSIS_ONLY, UNSUPPORTED (schemas/capability_semantics.py:544-590; SUPPORT_LEVELS in schemas/capability_ids.py).
- Evidence/test statuses are separately validated (evidence_errors enforces test statuses; failed/not_run tests cannot create SUPPORTED: tests/contract/test_capability_profile_v1.py::test_failed_or_not_run_test_cannot_be_supported).
- Consumers report explicit reasons rather than collapsing: pipeline/analyze/capability_support.py:117-127 _status_reasons; :135-208 evaluate_capability_support; app/capabilities.py validates status counts and rejects SUPPORTED rows (75-97); pipeline/analyze/capability_view.py:100-140.
- Tests: test_expired_certification_derives_stale_and_blocked_from_revocation, test_revocation_derives_blocked, test_analysis_only_and_unsupported_derivation, test_self_declared_complete_profile_is_experimental..., test_capability_attestation.py bad trust root/failed evaluation tests, tests/app/test_capabilities.py.
Result: PASS.

### A6. No bypass or direct-modification entrypoint for capability status - PASS (with residual note R1)

Evidence:
- Execution/verification/repair/ai consumers validate profile semantics/status before use: pipeline/verify/capability_scope.py:79-134 requires derived SUPPORTED; :190+ outcome binding checks; pipeline/repair/capability_gate.py:60-112 denies non-SUPPORTED; pipeline/ai/capability_context.py:123-204 execution authoring refuses non-SUPPORTED and renders prompt-safe display; pipeline/analyze/capability_support.py select/support_matrix validate.
- GUI/API: GET /capabilities only; app/capabilities.py rejects any row with supported=true or derived/stored SUPPORTED (supported_claim_without_independent_verification / supported_status_without_independent_verification), requires dependency_versions_provided=true, dependency_snapshot_complete=true, dependency_snapshot_sha256, evidence_trust=self_declared, independent_verification_required=true; unconfigured view must have no rows. app/workspaces.py capability projection is read-only and fails closed on invalid binding.
- Self-declared SUPPORTED is rejected by semantics (supported_requires_independent_attestation) and derive never returns SUPPORTED; tests test_hand_written_supported..., test_forged_records..., test_self_declared_profile_is_denied..., test_scope_from_profile..., test_authoring_context... verify.
- Writes: only capability view writer pipeline/analyze/capability_view.py:141-161 via its CLI (atomic temp+replace); it accepts a current dependency snapshot argument and validates build; no API route writes capability profiles/status.
Residual note R1 (safe gap, not a bypass): schemas/capability_attestation.py (capability_attestation_errors, line 783) provides independent-attestation verification primitives, but no production consumer calls it and derive_capability_status intentionally never returns SUPPORTED in this slice. Consequently SUPPORTED is unreachable (fail-closed), and wiring an independent attestation path into capability lifecycle is future work requiring a policy/contract decision. No bypass to SUPPORTED was found.
Result: PASS with R1 documented.

## 4. Summary

| Area | Result |
|---|---|
| A1 lifecycle missing/invalid/boundary time fail-closed | PASS |
| A2 missing/incomplete current_dependency_versions rejects valid capability conclusion | PASS |
| A3 declared dependency snapshot binding / drift detection | DEFECT P1-1 for non-empty partial declared snapshot (separate minimal fix PR); empty {} no-constraints case retained as documented EXPERIMENTAL policy |
| A4 historical records not overwritten/reinterpreted | PASS |
| A5 failed/expired/unavailable/not_run distinct | PASS |
| A6 bypass/direct modification entrypoints | PASS; residual R1 (attestation not wired; SUPPORTED unreachable) |

## 5. Follow-up / limitations

- Separate minimal fix PR for P1-1 (module:contract) must include targeted tests and rerun capability/registry/example suites; this audit PR contains no implementation.
- This audit covers capability lifecycle tests and consumers, not a full-repository run; full CI/current-head tests remain the merge gate for this and the fix PR.
- R1 and Oracle expiry policy remain M1/owner decisions or future work; this audit does not choose policy or modify frozen contracts.
- M2 does not self-approve/merge; current-head review/approval required.
