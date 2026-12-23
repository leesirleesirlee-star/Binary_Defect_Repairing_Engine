# P0 B6/B7 four-surface audit (#355 / #283)

Status: audit implemented on branch `p0/355-gui-route-capability` (worktree
`/tmp/bdre-p0-355`, base head `3de6c2ac`; stacked on PR #358). This document
does not approve or merge any PR and does not claim general repair capability
or a production verified outcome.

The consolidated automated audit is
`tests/app/test_p0_four_surface_audit.py`, with shared helpers in
`tests/app/p0_four_surface_support.py` and a Node DOM harness
`tests/app/workspaces_dom_harness.mjs` that loads the real
`app/static/ui/workspaces/workspaces.mjs` module (only `boot()` is replaced
with an exposure of `state`/`render`) and renders the API workspace view into
a minimal DOM.

## Four surfaces checked per scenario

1. **API** — HTTP status + JSON body / `detail.code` / workspace projection.
2. **Persisted** — `app.tasks.get(job_id)`, `RepairJobV1`, task artifact
   directory (`s1-execution-result.json`, `outcome-v2.json`, bundle/release),
   journal, and the content-addressed evidence files.
3. **GUI** — DOM text/attributes rendered by the actual
   `workspaces.mjs` renderer for the persisted workspace view (all four tabs
   where relevant), including disabled Start/Approve controls, badges,
   notices, and absence of verified label/scope for non-verified claims.
4. **CLI** — public `python -m pipeline.jobs` boundary
   (`verify`, `build-general`, `execute-s1`) and, for approvals, the public
   `python -m pipeline.ai.strategy_authoring validate-approval` boundary.
   When an OutcomeV2-only negative has no public CLI emitter/validator, the
   test asserts the strongest available CLI checks (`verify` returns the same
   job-integrity result, `build-general` reproduces the persisted job,
   `execute-s1` never emits verified) and the exact parity gap is listed
   below — no PASS is faked.

## Defect exposed and fixed by this audit

The DOM harness exposed a fail-closed GUI defect that the API-only tests
missed: `renderEvidenceRelease()` computed
`claim.verification_label || VERIFICATION_LABELS[ev.artifact_kind]`, so even an
`unverified` / `not_run` / `rejected` / `unsupported` claim rendered
`verification_label BINARY_REPAIR_VERIFIED` (or `MITIGATION_VERIFIED`) in the
key/value table from `artifact_kind` alone. The renderer now renders a
verification label only when `claim.status === 'verified'` (small change in
`app/static/ui/workspaces/workspaces.mjs`). Regression coverage:
`test_gui_renders_verified_label_only_for_verified_claim` and the
`assert_no_verified_label` checks throughout the audit; the genuine verified
OutcomeV2 positive control still renders `BINARY_REPAIR_VERIFIED` +
`VERIFIED within declared scope`.

## B6 positive / support matrix

Test file prefix: `tests/app/test_p0_four_surface_audit.py::`.

| Scenario | API | Persisted | GUI | CLI | Test |
|---|---|---|---|---|---|
| Registered + supported ELF | **Not reachable on the unified path**: upload SHA matches `fixtures/registry.json` and is routed to `legacy_fixture_demo` (201, accepted, legacy label); `GET /api/workspaces/jobs/{id}` -> 409 `legacy_demo_route_separate` | legacy task `intake_mode=legacy_fixture_demo`, `fixture_id=stack-overflow-01`, real RepairJobV1; not listed as a unified general job | generic job list DOM never contains the legacy job id; copy states legacy tasks stay on their separate entry | `jobs verify` -> `errors=[]`; `jobs execute-s1` -> exit 2 `{"error":"unsupported_intake_mode"}` | `test_b6_registered_supported_elf_legacy_route_separation` |
| Unregistered supported ELF | upload 201 accepted; authoring 200; approval 200; start 200; terminal view `claim=unverified`, compliance `passed`, behaviour `not_run`, candidate/manifest available | task approval current + strategy descriptor; journal H11 sequence; `s1-execution-result.json` (claim unverified); candidate/manifest/compliance/behaviour CAS files; no OutcomeV2/bundle/release | actual DOM: Job/Binary/Patch/Evidence tabs show job id, accepted, ELF64/EM_X86_64, authored+approved, UNVERIFIED + behaviour not_run + compliance passed; no verified label/scope | `execute-s1` on same frozen job+strategy equals persisted schema/job_id/bindings/proofs/claim_status/reason_codes; `verify` -> `[]`; `build-general` reproduces persisted job | `test_b6_unregistered_supported_elf_four_surfaces` |
| Unsupported ELF (ET_DYN) | upload 201 `admission=unsupported` `elf_unsupported_type`; workspace 200 claim `unsupported` / failure `UNSUPPORTED` / refusal; authoring & start 409 `needs_requirements` | task phase `unsupported`, job admission preserved, no strategy/candidate/result artifacts | DOM shows `unsupported`, `elf_unsupported_type`, refusal message, candidate unavailable, UNSUPPORTED; Start disabled; no verified label/scope | `build-general` output equals persisted job; `verify` -> `[]`; `execute-s1` -> exit 2 `{"error":"job_not_accepted"}` | `test_b6_unsupported_elf_four_surfaces` |
| Missing capability | S1 path in B6 above. Persisted verified OutcomeV2 with binding SHA but no profile: capability.available=false, error capability_profile_missing, no fabricated id/version/profile SHA; verified claim is downgraded to unverified (state UNVERIFIED, label/scope null, reason capability_binding_invalid); both Binary & Finding and Evidence & Release DOM show unavailable + error + note and no verified label; persisted file untouched; CLI verify/build-general clean | test_b7_missing_capability_and_binding_mismatch_four_surfaces | No OutcomeV2 CLI validator; legacy null-capability example remains schema-allowed verified policy note |
| Missing proof | behaviour proof `not_run` (`guest_backend_unavailable`), compliance `passed`; claim `unverified`, reason `behaviour_missing`, label/scope `null`, failure `UNVERIFIED`, attestation unavailable | result proofs unverified/not_run; CAS behaviour proof status `not_run` + reasons; compliance record present; result file unchanged | DOM shows UNVERIFIED, `behaviour_missing`, `not_run`, compliance passed; no verified label/scope | `execute-s1` emits identical claim/proofs/bindings; `verify` -> `[]` | `test_b6_missing_proof_four_surfaces` |

## B7 negative matrix

| Scenario | Actual fail-closed behaviour across surfaces | Test | Gap / note |
|---|---|---|---|
| Missing Oracle | Real S1 result: oracle `not_run`, no profile, explicit "S1ExecutionResultV1 does not carry the V2 oracle fields" note; CLI parity result has no oracle fields and claim unverified. Persisted verified OutcomeV2 with oracle fields stripped: API downgrades to `unverified` + `verified_claim_incomplete`, failure `UNVERIFIED`, oracle `not_run`; persisted file untouched; DOM shows UNVERIFIED + issue + oracle not_run, no verified label | `test_b7_missing_oracle_four_surfaces` | OutcomeV2 itself has no public CLI emitter/validator; CLI asserts job `verify` -> `[]` and `build-general` equality; real S1 path has full CLI parity |
| Invalid / inconsistent Oracle | Needs-requirements example: `needs_requirements` + `ORACLE_INVALID`, never verified/rejected; forged verified + invalid oracle -> `unverified` + `ORACLE_INVALID`; forged rejected + invalid oracle -> `uncertain` + `ORACLE_INVALID`; DOM shows NEEDS_REQUIREMENTS/UNVERIFIED/UNCERTAIN + ORACLE_INVALID notice, never verified label; persisted unchanged | `test_b7_invalid_or_inconsistent_oracle_four_surfaces` | Same OutcomeV2 CLI gap; CLI `verify`/`build-general` checked |
| Expired Oracle | **Not applicable to the model**: `OracleProfileV1` has no `valid_until`/`expires`/`expiry` field (asserted from the schema). Closest expiry controls: capability certification `valid_until` -> derived `STALE` and `is_supported_within_scope=false` at the contract layer; guest attestation `expires_at` enforced by Verify (existing tests). Four-surface fail-closed state reachable via `ORACLE_INVALID` | `test_b7_expired_oracle_model_gap_and_expiry_analogues_fail_closed` | No persisted "expired Oracle" state exists in the current schema; verifier-level expiry tests are `tests/verify/test_capability_scope.py`, `tests/verify/test_behaviour_attestation.py`, `tests/contract/test_capability_certification.py` |
| Missing capability | S1 path in B6 above. Persisted verified OutcomeV2 with binding SHA but no profile: capability.available=false, error capability_profile_missing, no fabricated id/version/profile SHA; verified claim is downgraded to unverified (state UNVERIFIED, label/scope null, reason capability_binding_invalid); both Binary & Finding and Evidence & Release DOM show unavailable + error + note and no verified label; persisted file untouched; CLI verify/build-general clean | test_b7_missing_capability_and_binding_mismatch_four_surfaces | No OutcomeV2 CLI validator; legacy null-capability example remains schema-allowed verified policy note |
| Capability canonical / profile binding mismatch | Profiles/bindings: binding SHA present + profile missing, profile SHA c vs binding SHA d, non-canonical profile SHA, non-canonical binding SHA -> all fail closed with exact errors (capability_profile_missing, capability_profile_binding_mismatch, capability_profile_sha256_invalid, capability_binding_sha256_missing_or_invalid), available=false, no placeholder id/version; verified claim downgraded to unverified with reason capability_binding_invalid; DOM shows error + note and no verified label in both tabs; persisted file unchanged; CLI verify/build-general clean | test_b7_missing_capability_and_binding_mismatch_four_surfaces; test_b7_capability_binding_mismatch_should_not_keep_verified_claim | Legacy null-capability verified example policy note only |
| Missing proof | Persisted verified OutcomeV2 with behaviour proof `not_run` -> API `unverified` + `verified_claim_incomplete`, failure UNVERIFIED, DOM UNVERIFIED + issue, no verified label/scope; persisted unverified example renders UNVERIFIED + both proofs `not_run`; persisted unchanged; CLI `verify`/`build-general` clean | `test_b7_missing_proof_outcome_four_surfaces` | Real-run missing-proof CLI parity is in B6; OutcomeV2 has no CLI emitter |
| Stale approval | Forged persisted approval digest: workspace view shows `stale_approval`, error text, `can_start=false`; `start` -> 409 `stale_approval`; persisted task approval `approved=false, revoked=true` with reason; DOM Start disabled + error; public authoring CLI `validate-approval` -> exit 3, `valid=false` with the same stale-digest error; `verify` -> `[]` | `test_b7_stale_approval_four_surfaces` | None for the tested flows; cross-job replay / contract & case tamper remain covered by existing `test_unified_workspaces.py` tests |
| Candidate SHA mismatch | Verifier two-proof gate output for substituted candidate bytes: claim `unverified`, reason `proof_binding_mismatch`, label/scope `null`, proofs `uncertain`; persisted OutcomeV2 validates semantics; API renders unverified/UNVERIFIED; DOM shows UNVERIFIED + proof_binding_mismatch + uncertain, no verified label; CLI `execute-s1` on same job+strategy -> unverified, `verify` -> `[]` | `test_b7_candidate_sha_mismatch_four_surfaces` | Exact OutcomeV2 claim/reason parity is not CLI-reproducible (no public OutcomeV2 CLI); verifier rejection itself is `tests/verify/test_two_proof_gate.py::test_candidate_substitution_and_forged_manifest_never_verify` |
| Manifest / candidate mismatch | Verifier gate output for candidate substitution + manifest `candidate_sha256` rewritten: claim `unverified` + `proof_binding_mismatch`, proofs uncertain; same four-surface checks as candidate mismatch | `test_b7_manifest_candidate_mismatch_four_surfaces` | Same OutcomeV2 CLI gap |
| Contract binding error | (a) Verifier gate outcome for modified frozen contract: claim `unverified` + `artifact_binding_mismatch`, failure UNVERIFIED, oracle not_run; API/DOM/persisted/CLI checks as above. (b) Admission contract binding mismatch upload: 201 `analysis_only` + `contract_binding_mismatch`; workspace GET and authoring -> 409 `artifact_integrity_mismatch` with `["contract: case_set_sha256 binding mismatch"]`; persisted task `analysis_only`, no artifacts; GUI generic list shows `analysis_only`/not_run and workspace view is refused; CLI `verify` returns the exact API problems, `build-general` reproduces the job, `execute-s1` -> exit 2 `job_not_accepted` | `test_b7_contract_binding_error_verifier_outcome_four_surfaces`; `test_b7_admission_contract_binding_mismatch_four_surfaces` | OutcomeV2 CLI gap for (a); (b) has full CLI parity |
| Unsupported ELF | Covered by B6 unsupported test (API, persisted, GUI, CLI) | `test_b6_unsupported_elf_four_surfaces` | None |
| Tampered verdict | Verified OutcomeV2 with label/scope stripped, with `writer=ai`/`signed_by_verify=false`/no verdict hash, forged rejected claim without failed bound proof, and S1 result claiming verified alone all fail closed: API unverified/uncertain + integrity issues, DOM UNVERIFIED/UNCERTAIN + issues, never verified label/scope; persisted file untouched; CLI `verify`/`build-general` clean. Positive control: genuine verified OutcomeV2 renders BINARY_REPAIR_VERIFIED + declared scope + separate bundle/release | `test_b7_tampered_verdict_four_surfaces` | OutcomeV2-level CLI gap; S1-result path covered by existing + audit tests |
| Missing EvidenceBundle / ReleaseEnvelope | Real S1 result only: bundle and release concepts unavailable, `#286` reasons, `tooling.available=false`, release `not_requested`; persisted dir has no outcome/bundle/release; DOM shows both concepts + 不可用 + #286 + not_requested; CLI parity result has no bundle/release and matches persisted result. Persisted verified OutcomeV2 without bundle/release records: both unavailable with explicit expected binding SHA + #286 reason. Outcome claiming `release=staged` without envelope: `release.warning=release_envelope_missing` + envelope unavailable, DOM shows warning + unavailable; no complete release claim | `test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces` | Bundle/release assembly tooling (#286) and OutcomeV2 persistence are not wired into the public Jobs CLI in this base; CLI checks job `verify`/`build-general` + S1 parity |

## Architecture / boundary checks

`test_architecture_gui_boundaries_and_no_verdict_write` plus existing
`tests/app/test_read_only_boundary.py` / `test_legacy_live_route_retired.py`:

- `app/*.py` contains no `pipeline.repair` / `pipeline.verify` / `pipeline.ai`
  import or text reference; the only `pipeline.ai` token is the exact public
  `pipeline.ai.strategy_authoring` CLI module string in `app/workspaces.py`.
  Importing `app.workspaces` in a clean subprocess loads zero `pipeline.*` /
  `app.backend` modules.
- `app/static/ui/workspaces/workspaces.mjs` contains no pipeline/app.backend
  imports, no `innerHTML`, no verdict endpoint and no direct `fetch(` other
  than the single `api()` helper; only `/api/workspaces/jobs`,
  `/api/session` and `/api/tasks/upload` are referenced. It only reads
  `claim.status`/`claim.state`; it never assigns a verdict or label, and the
  DOM renderer never mutates the API view.
- GUI consumes persisted verifier/result records: persisted result/OutcomeV2
  files stay byte-identical across API projection + all-tab DOM render + CLI
  reads; label/scope render only for a verified claim.
- API / persisted / GUI / CLI agree on the same supported job (claim
  `unverified`, identical bindings/proofs/job id), and `/api/pipeline/live`
  remains retired (`410 legacy_live_repair_retired`).

## Executed results (HEAD 8885d96 + claim-downgrade fix)

- tests/app/test_p0_four_surface_audit.py: 20 passed (no xfail), 1 warning.
- tests/jobs/test_outcome_integrity.py: 15 passed (hardened EvidenceBundle/Legacy/manifest/runtime rules).
- tests/app/test_verified_outcome_cas_revalidation.py: 12 passed (Candidate CAS integrity revalidation + legacy policy + malformed CLI output).
- tests/app full suite after CAS integrity hardening: 306 passed, 123 subtests passed, 1 warning.
- tests/app/test_unified_workspaces.py + test_legacy_live_route_retired.py baseline before changes: 29 passed.
- ruff check on changed files: All checks passed.
- module ownership: gui only relative to #358/#359 bases; base main check includes #358 stacked infra files (expected until #358 merges).
- Real GUI defect fixed: renderEvidenceRelease no longer shows a verified label for non-verified claims (only claim.status === verified shows label). Capability invalid/partial binding now downgrades verified claim to unverified; legacy null-capability verified example remains allowed policy note.

## Remaining gaps / residual risks (explicit, not PASS)

1. **No public CLI emits or validates `RepairJobOutcomeV2`,
   `RepairVerificationEvidenceBundleV1` or `RepairReleaseEnvelopeV1`** in this
   base. The runner/Jobs layer emits `S1ExecutionResultV1` only (see
   `scripts/ws2d_acceptance.py` production note and `pipeline/jobs/__main__.py`).
   For OutcomeV2-only negatives the audit asserts API/persisted/GUI fail-closed
   behaviour and CLI `verify` / `build-general` / `execute-s1` fail-closed
   status; exact OutcomeV2 claim/reason parity from a CLI is a documented gap
   pending upstream OutcomeV2 wiring.
2. **Expired Oracle is not representable**: `OracleProfileV1` has no expiry
   field. Expiry is enforced pre-persistence for capability certification
   (`valid_until` -> `STALE`) and guest attestations (`expires_at`); no
   persisted expired-oracle record can reach the GUI/CLI four-surface path.
3. **Capability invalid/partial binding now downgrades a persisted verified claim (fixed in #359).** The capability projection fails closed (available=false, errors, note, no fabricated id/version); when a persisted verified OutcomeV2 carries a capability profile or binding SHA but the projection reports errors, the API/view now downgrades claim status to unverified (state UNVERIFIED, label/scope removed, reason capability_binding_invalid) and appends the integrity issue. Regression: test_b7_capability_binding_mismatch_should_not_keep_verified_claim (no longer xfail) and the missing-capability binding case. A legacy verified outcome with neither capability_profile nor capability binding SHA (capability_profile=null, binding null; schema-allowed and the existing verified example) is still rendered as persisted verified; this legacy-null allowance is explicit and remains a policy note for owners.
4. **Candidate CAS integrity for verified claims (hardened follow-up PRs).** A read-only Jobs integrity inspection (pipeline/jobs/outcome_integrity.py, public CLI python -m pipeline.jobs inspect-outcome) verifies the bound Candidate/Mitigation CAS object exists and its actual SHA-256 matches the OutcomeV2 binding; verifies the EditManifest CAS hash, schema-valid V1/V2 shape and all candidate binding fields (conflicts fail); requires a schema-valid, immutable EvidenceBundle whose outer hash and internal job/intake/request/artifact/label/scope/original/candidate/manifest/contract/case-set/oracle/plan/proof/verifier-record bindings match the OutcomeV2; and checks contract/contract-freeze/case-set/execution-case-set/capability bindings. GUI calls it via subprocess (never imports pipeline internals), validates the full CLI result contract (fail closed on malformed/incomplete JSON), downgrades the displayed claim from verified to unverified when inspection fails or is unavailable (reason candidate_cas_integrity_failed; issues rendered), and never executes the verifier or mutates the persisted OutcomeV2. Legacy null-capability is accepted only with an S1ExecutionResultV1 mapped_from source_status=verified marker and valid historical fields (policy LEGACY_S1_MAPPED_NULL_CAPABILITY_V1); other double-null capability claims fail closed. runtime_mitigation exempts only execution_case_set (contract/contract-freeze/case-set still required). Tests: tests/app/test_verified_outcome_cas_revalidation.py 12 passed; tests/jobs/test_outcome_integrity.py 15 passed; existing verified-example fixtures attach real candidate/manifest CAS and matching EvidenceBundle objects via test helpers.
5. **Registered + supported ELF** cannot enter the unified workspace through
   the product upload API because registry SHA matches stay on the
   `legacy_fixture_demo` route, which the workspace API intentionally refuses;
   the audit covers that separation and uses an unregistered supported ELF for
   the supported four-surface flow.
6. **Admission contract binding mismatch (409)**: the workspace view is
   refused by artifact-integrity re-hash, so GUI coverage is the generic list
   row (`analysis_only`, not_run) plus the API 409; there is no workspace DOM
   claim to render (and none can become verified).

## Verification (run in /tmp/bdre-p0-355, base head 3de6c2ac)

- `/tmp/bdre-venv/bin/python -m pytest tests/app/test_p0_four_surface_audit.py -o addopts='' -q`
  -> `19 passed, 1 xfailed` in 24.35s (1 expected-failure gap: capability
  mismatch does not downgrade a persisted verified OutcomeV2 claim).
- `/tmp/bdre-venv/bin/python -m pytest tests/app -o addopts='' -q`
  -> `293 passed, 1 xfailed, 123 subtests passed in 68.33s` (includes the
  20 new audit tests: 19 passed + 1 xfailed).
- `/tmp/bdre-venv/bin/ruff check tests/app/test_p0_four_surface_audit.py tests/app/p0_four_surface_support.py`
  -> `All checks passed!` (no app Python changed; the only app change is the
  small `workspaces.mjs` label fix).
- `python scripts/check_modules.py --files app/static/ui/workspaces/workspaces.mjs tests/app/test_p0_four_surface_audit.py tests/app/p0_four_surface_support.py tests/app/workspaces_dom_harness.mjs docs/gui/p0-four-surface-audit.md --labels module:gui`
  -> `OK: every changed file matches the declared module` (all `gui`);
  `--base 70d7227` (PR #358 head `p0/283-legacy-gui-retirement`) and
  `--base 3de6c2ac` are run in the handoff; all files touched by this branch
  are under `app/`, `tests/app/` or `docs/gui/` (module `gui`).

## Update 2026-12-21: GUI-02 route-security automation and four-surface coverage matrix

**Scope:** this update adds tests/app/test_gui02_pipeline_live_route.py (new file), including Apply-boundary spies with a positive control, and records the existing field/negative coverage on current main. No production code was changed. This is not a final merged-head acceptance, not an M1 approval, and does not change P0/Gate/Stage 0/T0-07/Release status.

### GUI-02 retired route automation

tests/app/test_gui02_pipeline_live_route.py now covers the retired /api/pipeline/live surface:

- GET with or without a session -> 405 (method not allowed); PUT/PATCH/DELETE -> 405.
- Anonymous POST (no body, empty object, legacy body) -> 401 session_required.
- Session-only POST or wrong x-csrf-token -> 403 request_forbidden.
- Session + valid CSRF with no body, empty object, live-mode body, legacy payload and replay-mode body -> 410 legacy_live_repair_retired, with /api/pipeline/live and RepairJobV1 in problems.
- Malformed JSON -> 422; no variant returns 2xx and the /api/tasks and /api/workspaces/jobs snapshots are unchanged before/after (apply_count stays 0; no legacy task or workspace job is created).
- Apply=0 is now directly observed, not inferred only from snapshots: test spies replace the real execution boundaries app.workspaces._spawn_runner, pipeline.jobs.s1_service.execute_s1_job, pipeline.repair.s1_engine.apply_strategy and pipeline.repair.apply_plan.apply_guard_plan; every request asserts the spy call count stays zero. A positive-control test calls a spied boundary directly and proves the spy captures and counts it.

The committed Wave 5 probe recorded POST-without-auth as 403; the current main contract returns 401 session_required because require_session runs before require_csrf. The automated test asserts the current implementation contract (401 anonymous, 403 missing/wrong CSRF) and does not copy the historical probe value blindly.

### Required field mapping (persisted truth to GUI)

| Required field | Actual projection keys | API / persisted / CLI coverage | DOM coverage | Main test nodes |
|---|---|---|---|---|
| binary SHA | binary.sha256, contract binary_sha256, outcome bindings.binary_sha256 | admission contract re-hash; outcome integrity binding checks; execute-s1/verify CLI parity | Binary tab shows ELF identity; no verified label for mismatches | test_b6_unregistered_supported_elf_four_surfaces; test_b7_contract_binding_error_verifier_outcome_four_surfaces; tests/jobs/test_outcome_integrity.py::test_evidence_bundle_missing_schema_and_internal_mismatches (binary_sha256 parameter) |
| contract SHA | contract.sha256, bindings.contract_sha256 | contract binding checks and workspace artifact re-hash; verify/build-general CLI | contract mismatch refuses workspace view or downgrades claim | test_b7_admission_contract_binding_mismatch_four_surfaces; test_b7_contract_binding_error_verifier_outcome_four_surfaces |
| case-set SHA | cases.case_set_sha256, bindings.case_set_sha256 | case-set binding mismatch fails closed | analysis_only/not_run list row and no verified label | test_b7_admission_contract_binding_mismatch_four_surfaces; tests/jobs/test_outcome_integrity.py::test_contract_case_set_and_capability_bindings_fail_closed |
| strategy artifact SHA | patch_review.strategy descriptor/CAS, approval.strategy_sha256 | strategy authoring/CAS and approval binding; validate-approval CLI | strategy card and approval/Start disabled states | test_unified_workspaces.py::test_authoring_and_human_approval_binding_flow; test_changed_strategy_descriptor_or_cas_clears_approval; test_b7_stale_approval_four_surfaces |
| approval binding | approval.binding_digest, strategy_sha256, approved, revoked | stale/forged/replayed/cross-job approval rejection; validate-approval CLI | approval notice and Start disabled; no verified label | test_b7_stale_approval_four_surfaces; test_unified_workspaces.py::test_approval_replay_forgery_and_wrong_binding_are_revoked; test_cross_job_approval_replay_is_rejected |
| candidate SHA | evidence_release bindings.candidate_sha256, candidate CAS | candidate CAS integrity and proof-binding check; outcome-inspect CLI | UNVERIFIED + proof_binding_mismatch; no verified label | test_b7_candidate_sha_mismatch_four_surfaces; test_b7_manifest_candidate_mismatch_four_surfaces; test_verified_outcome_cas_revalidation.py::test_replaced_candidate_artifact_downgrades |
| manifest SHA | bindings.manifest_sha256, manifest CAS | manifest candidate mismatch and missing/mismatched manifest downgrade; outcome-inspect CLI | UNVERIFIED with explicit issue; no verified label | test_b7_manifest_candidate_mismatch_four_surfaces; test_verified_outcome_cas_revalidation.py::test_missing_and_mismatched_manifest_downgrade |
| capability profile | capability profile object, bindings.capability_profile_sha256 | capability projection fail-closed and binding mismatch; expiry analogue at contract layer | unavailable/error/note cells; verified claim downgraded; no verified label | test_b7_missing_capability_and_binding_mismatch_four_surfaces; test_b7_capability_binding_mismatch_should_not_keep_verified_claim; test_unified_workspaces.py::test_capability_binding_projection_and_fail_closed |
| oracle profile | oracle state/profile fields, OracleProfileV1 | missing/invalid/inconsistent oracle fail-closed; verify/CLI parity | ORACLE_INVALID/not_run with no verified label | test_b7_missing_oracle_four_surfaces; test_b7_invalid_or_inconsistent_oracle_four_surfaces; test_b7_expired_oracle_model_gap_and_expiry_analogues_fail_closed |
| compliance proof | proofs.compliance | compliance passed/not_run and proof binding; execute-s1 parity | compliance passed/not_run shown with UNVERIFIED | test_b6_unregistered_supported_elf_four_surfaces; test_b6_missing_proof_four_surfaces; test_b7_missing_proof_outcome_four_surfaces |
| behaviour proof | proofs.behaviour | behaviour not_run/missing and proof hash binding; execute-s1 parity | UNVERIFIED + behaviour_missing; no verified label | test_b6_missing_proof_four_surfaces; test_b7_missing_proof_outcome_four_surfaces; test_b7_candidate_sha_mismatch_four_surfaces |
| verification status | claim.status, failure_attribution.state | persisted OutcomeV2 state is not recomputed; verify/build-general CLI | label only when persisted claim.status is verified | test_gui_renders_verified_label_only_for_verified_claim; test_persisted_outcome_states_render_honestly |
| claim status | claim.status, reason_codes, verification_label | API/persisted/CLI parity checks; tampered fields fail closed | UNVERIFIED/REJECTED/NEEDS_REQUIREMENTS/NOT_RUN rendered truthfully | test_b7_tampered_verdict_four_surfaces; test_b7_missing_capability_and_binding_mismatch_four_surfaces; test_unified_workspaces.py::test_persisted_outcome_states_render_honestly |
| legacy scope | legacy fixture route, legacy_scope fields | legacy route separated; null-capability policy; GUI-07 pending #409 | legacy fixture job never appears in generic unified list; legacy mapped claim is unverified | test_b6_registered_supported_elf_legacy_route_separation; test_legacy_mapped_outcome_and_other_claims_render_truthfully; test_unified_workspaces.py::test_legacy_g4_demo_route_stays_separate |
| EvidenceBundle | evidence_bundle availability, record, bindings | missing/schema/internal mismatch/malformed CLI fail-closed; outcome-inspect CLI | unavailable/error/issue text; no verified label | test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces; test_verified_outcome_cas_revalidation.py::test_evidence_bundle_and_contract_capability_mismatch_downgrade; test_malformed_incomplete_integrity_cli_output_fails_closed |
| ReleaseEnvelope | release_envelope availability, record, release_status | missing envelope warning, separate from claim; no public OutcomeV2/ReleaseEnvelope CLI emitter in this base | release warning rendered; verified label never implied by release record | test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces; test_unified_workspaces.py::test_verified_outcome_shows_bindings_capability_and_separate_release |

### Required negative mapping

| Negative case | Automated coverage | Status / residual |
|---|---|---|
| missing evidence | test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces; test_b7_missing_proof_outcome_four_surfaces; tests/jobs/test_outcome_integrity.py::test_evidence_bundle_missing_schema_and_internal_mismatches | Covered; OutcomeV2 has no public CLI emitter (documented gap) |
| malformed evidence | test_verified_outcome_cas_revalidation.py::test_malformed_incomplete_integrity_cli_output_fails_closed; tests/jobs/test_outcome_integrity.py::test_evidence_bundle_missing_schema_and_internal_mismatches; test_missing_and_mismatched_manifest_downgrade | Covered; malformed CLI JSON fails closed |
| cross-job binding | test_verified_outcome_cas_revalidation.py::test_evidence_bundle_bound_to_another_job_downgrades_gui; test_unified_workspaces.py::test_cross_job_approval_replay_is_rejected | Covered (GUI downgrade + approval replay rejection) |
| cross-binary binding | tests/jobs/test_outcome_integrity.py::test_evidence_bundle_missing_schema_and_internal_mismatches (binary_sha256 parameter -> evidence_bundle_original_mismatch); new test_cross_binary_evidence_bundle_binding_is_downgraded in test_gui02_pipeline_live_route.py | Covered at integrity layer and new GUI downgrade test; outcome bindings.binary_sha256 mutation alone is not independently downgraded when the bundle is absent, so GUI remains fail-closed only when a bound bundle/integrity check is present; residual risk noted for owner review |
| stale approval | test_b7_stale_approval_four_surfaces | Covered (API/persisted/DOM/CLI) |
| revoked approval | test_unified_workspaces.py::test_approval_replay_forgery_and_wrong_binding_are_revoked; test_b7_stale_approval_four_surfaces | Covered |
| proof hash mismatch | test_b7_candidate_sha_mismatch_four_surfaces; test_b7_manifest_candidate_mismatch_four_surfaces; test_b7_contract_binding_error_verifier_outcome_four_surfaces | Covered; OutcomeV2 CLI parity gap remains |
| expired capability | test_b7_expired_oracle_model_gap_and_expiry_analogues_fail_closed; tests/contract/test_capability_certification.py (contract layer) | Partition: expiry enforced pre-persistence; no persisted expired capability four-surface record exists; documented gap, not a claimed GUI PASS |
| unknown scope | new test_unknown_scope_claim_is_downgraded_without_verified_label (test_gui02_pipeline_live_route.py); test_persisted_outcome_states_render_honestly | Covered for persisted claim scope_label mismatch: downgraded unverified, verified_scope null, no verified label, original bytes unchanged |
| missing ReleaseEnvelope | test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces | Covered (warning + unavailable; no verified implication); no public ReleaseEnvelope CLI emitter |

### GUI-02 residual limits

- GUI-07 remains pending #409 review/merge (bounded legacy scope label tests exist only on the PR branch, not on main).
- The expired Oracle/capability model gap and OutcomeV2/ReleaseEnvelope CLI emitter gap remain explicit; this update does not mark them PASS.
- The new tests run against main cd8c2cdc and are independent of the open GUI refactor #418; no #418 files are modified.
- A dedicated OutcomeV2 public CLI emitter/validator remains absent; API/persisted/DOM/CLI fail-closed checks are the strongest available assertions.

## Update 2026-12-21 (Wave 6C-4): Job-bound Outcome binary integrity and residual four-surface coverage

- The GUI now passes the persisted RepairJobV1 as job to the public Jobs inspect-outcome CLI for every verified OutcomeV2 integrity check. GUI still only displays the Jobs result (unverified + issues when integrity fails); it never computes a Verdict, upgrades a claim to VERIFIED, or rewrites Outcome/Manifest/Bundle/Candidate bytes.
- Tests/app fixtures now bind verified OutcomeV2 bindings.binary_sha256 to the persisted task's original Binary SHA before applying test mutations; tests that intentionally mutate the binding override it explicitly.
- New GUI regression tests in tests/app/test_verified_outcome_cas_revalidation.py cover: matching outcome binary with/without EvidenceBundle (preserving existing missing-bundle policy without faking Verified), changed outcome binary with and without a valid bundle, bundle bound to another binary, three-way Bundle/Outcome/Job binary inconsistency, and a tampered persisted RepairJobV1 binary SHA failing closed (409 or unverified, never VERIFIED). Read paths assert verifier_executed=false, outcome_mutated=false, and unchanged persisted bytes.
- New tests/app/test_p0_8_residual_four_surface.py covers ART-04 (missing Candidate CAS), ART-05 (replaced Candidate CAS; tampered bytes remain, no auto-repair), ART-06 (six Candidate/Manifest/Outcome conflict variants), and EVI-06 (EvidenceBundle internal binding mismatch with a recomputed outer hash matching Outcome). Each case asserts persisted bytes/SHA state, API workspace unverified + issue, public CLI python -m pipeline.jobs inspect-outcome (with job) integrity_error + issue + no verifier/outcome mutation, DOM without VERIFIED and showing the issue, and Apply=0 via spies on the real runner/service/Apply boundaries.
- Limits remain: outcome-inspect/evidence-inspect CLI commands do not accept job and are not the job-bound authority used by GUI; OutcomeV2/ReleaseEnvelope public CLI emitter gap and expired Oracle/capability model gap remain explicit. P0-8 ART-04/05/06/EVI-06 status stays PARTIAL in the register until a merged-main RUN_MAIN rerun; this PR does not self-accept or mark GUI-02/GUI-07 PASS.
