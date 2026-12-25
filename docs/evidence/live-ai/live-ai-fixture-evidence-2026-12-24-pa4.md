# PA-4 Refresh: OutcomeV2 Direct Bindings and Seven-Fixture Provider Evidence (2026-12-24; current-main refresh 2026-12-25)

**Status: READ-ONLY AUDIT REFRESH; NO NEW LIVE RUN; PROVIDER METADATA MISSING/NOT_RUN.**
PA-4 refresh of #464, module:infra. Worktree head before this refresh: 6feb6225.
This document is a new companion to
docs/evidence/live-ai/live-ai-fixture-evidence-2026-12-24.md (left untouched).
It uses only existing tracked docs/fixtures/evidence; it does not call a network,
provider, model or verifier, does not write Outcome/Evidence/CAS, does not modify
schemas or pipeline code, and never backfills missing fields.

**Current-main refresh (2026-12-25):** current main is `dd6bc071ea53e41655a2b101689dbd044362df0a`; #414 merged at `1cc2139` (Service Guard + AUTH-04 SQLite approval authority), #461 at `dd6bc07`, #460 at `3e85fa1` (#354 CLOSED); #445-#453 remain open. Live read-only snapshot: 77 open PRs, 27 open non-PR issues, open PR priority P0 37 / P1 24 / P2 7, Batch 2A 13 PRs / 0 formal reviews. Closed-unmerged #360/#361/#364/#366 (and #370/#371) are not main capability; the historical 7/7 Cloud candidate evidence is controlled historical evidence only, NOT current main capability and not a full-verification claim. Missing provider request_id/response_sha256/metadata remain MISSING/not_captured and are never backfilled; no new live/provider run was made. Distinct evidence layers remain distinct: OutcomeV2 direct bindings (binary/candidate/contract/case_set/oracle/strategy/proof_refs/verification_result/job_id/mapped_from) versus binary hash binding, guest observation, and verifier verdict; compiler runtime snapshot, guest identity/attestation and backend identity are NOT direct OutcomeV2 bindings on current main (#448 remains open; merged #414/#461/#460 add no OutcomeV2 fields). No full-verification, P0 acceptance, production Verified/Release or trusted-capture claim.

## 1. Summary

| Item | Status in this checkout |
|---|---|
| OutcomeV2 direct bindings: binary, candidate, contract, case_set, oracle (+ strategy, proof refs, verification result, job_id, mapped_from) | CURRENT / direct OutcomeV2 bindings; audit checks OK on the actual-schema fixture |
| Compiler runtime snapshot, guest identity, backend identity | NOT direct OutcomeV2 bindings on main; MISSING/UNKNOWN gaps (optional indirect refs only) |
| Seven-fixture 2026-12-18 Provider evidence | Raw evidence directory absent in checkout => NOT_RUN/MISSING; documented values marked (doc) only |
| 2026-12-12 null-deref-01 live evidence | Present, but request_id, explicit response_sha256 and response metadata remain MISSING |
| #360 / #361 / #364 / #366 / #370 / #371 | Recorded closed unmerged; not main capability |
| Provider metadata capture / three entrypoints | Not all three entrypoints save provider metadata; no merged capture path on main |
| New live/provider call | NOT_RUN (read-only audit; synthetic test fixtures only) |

## 2. OutcomeV2 direct-binding table (current main)

Source: scripts/audit/outcome_v2_binding_audit.py output field
direct_binding_table plus its direct-binding tests. No schema or pipeline
changes were made; schemas/ and pipeline/jobs/outcome_integrity.py are
unchanged and the existing read-only production validators are reused through
the public pipeline.jobs CLI.

| Domain | Current-main OutcomeV2 field(s) | Classification | Audit status | Note |
|---|---|---|---|---|
| binary | bindings.binary_sha256 (+ Job.binary.sha256, S1/bundle) | direct | CURRENT / OK | original binary binding is direct |
| candidate | bindings.candidate_sha256, edit_manifest_sha256 (+ CAS/manifest) | direct | CURRENT / OK | candidate/manifest integrity is direct |
| contract | bindings.contract_sha256, contract_freeze_sha256, requirements_draft_sha256 | direct | CURRENT / OK | contract refs are direct |
| case_set | bindings.case_set_sha256, execution_case_set_sha256 | direct | CURRENT / OK | case-set refs are direct |
| oracle | verification.oracle_profile, bindings.oracle_profile_sha256, oracle_validation_record_sha256 | direct | CURRENT / OK | profile id/version/sha + validation record ref are direct |
| strategy | bindings.strategy_sha256 | direct | CURRENT / OK | strategy ref is direct |
| proof_refs | bindings.behaviour_proof_sha256, compliance_proof_sha256, backend_specific_proof_sha256; verification.proofs.* | direct | CURRENT / OK | proof refs/statuses are direct |
| verification_result | verification.status/claim.*/verified_scope.*; bundle frozen_by/verifier_verdict | direct | CURRENT / OK | claim/verdict consistency is direct |
| job_id | job.job_id, job.intake_mode (+ Job/S1/bundle identity) | direct | CURRENT / OK | job identity is direct |
| mapped_from_source | mapped_from.source_schema/source_sha256/source_status | direct | CURRENT / OK (or NOT_APPLICABLE for native) | S1 source binding is direct when mapped |
| compiler runtime snapshot | NO direct OutcomeV2 field; indirect EvidenceBundle.bindings.toolchain_sha256 only | not direct | MISSING (optional ref can close only indirectly) | CompilerRuntimeSnapshotV1 not on main; no schema change made |
| guest identity / attestation | NO direct OutcomeV2 field; indirect EvidenceBundle.bindings.guest_attestation_sha256 only | not direct | MISSING (optional ref can close only indirectly) | no direct guest binding; no schema change made |
| backend identity | NO direct OutcomeV2 field; indirect S1ExecutionResultV1.execution.backend and RepairJobV1.request backends | not direct | MISSING/UNKNOWN gap (optional job/S1 observation only, e.g. execution_backend=github-linux, repair_backend=s1) | not OutcomeV2-bound; never fabricated as a direct field |

Audit script facts for the complete actual-schema fixture (existing
outcome_integrity fixture world + RepairJobV1-accepted.json + aligned legacy S1
compliance binding):

- status: MISSING, complete: false, actual_schema_complete: true;
  gaps: [compiler_runtime_snapshot, guest_identity]; backend identity is
  observed indirectly (OK in the binding detail, still direct_outcome_binding:
  false and a gap row in direct_binding_table).
- current_main_direct_domains: binary, candidate, contract, case_set, oracle,
  strategy, proof_refs, verification_result, job_id, mapped_from_source.
- direct_binding_table non-direct rows: compiler_runtime_snapshot, guest_identity,
  backend_identity (all direct_outcome_binding: false, current_main: false,
  gap: true).
- Optional supplied --compiler-runtime-snapshot / --guest-attestation refs are
  validated only against the indirect EvidenceBundle hashes and remain
  direct_outcome_binding: false; only then can the audit reach PASS. No
  OutcomeV2 schema field is added or implied.

## 3. Seven-fixture Provider evidence table (2026-12-18 evidence)

Fixtures: null-deref-01, over-read-01, format-string-01, double-free-01,
use-after-free-01, heap-overflow-01, stack-overflow-01.

**Raw 2026-12-18 evidence directory tests/cloud/p0_live_ai_2026-12-18/ is
absent in this checkout.** The matrix command

    python scripts/audit/live_ai_evidence_check.py --fixtures-root tests/cloud/p0_live_ai_2026-12-18

exits 1 with status **NOT_RUN**, seven rows all **NOT_RUN**, all provider columns
**MISSING**, and missing_fixtures = all seven fixtures. No evidence hash,
verdict artifact, usage value, retry/timeout/rate-limit field or request ID is
invented.

Values below are only what is explicitly recorded in tracked files:
(doc) = acceptance docs 14/18/27/06-provider-cloud-provenance.json (2026-12-18
audits/summaries, not the raw artifact); hashes without (doc) are from tracked
docs/acceptance/p0-final-acceptance-2026-12-18/provenance-binding.json.
Documented values are not independently re-validated against the absent raw
2026-12-18 artifacts here.

| Fixture | Provider | Requested model | Returned model | request_id | prompt_sha256 | response_sha256 | usage | retry | timeout | rate_limit | cloud run | candidate hash | verifier verdict | evidence hash |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| null-deref-01 | deepseek (doc) | deepseek-chat (doc) | deepseek-flash (doc) | MISSING | f02bba19fe6fc4f4af359641207fca6642e5ea1aa9abae297bd24cc806668b11 | d3391ce25e419df8150ce51ff81362cc2411f2a331ee6c766f7317666ae4f087 | MISSING | MISSING | MISSING | MISSING | 50246974972 (doc) | 293c9b8321793873ee83ca95754784c78f61c489df6f7bcaa3f9d27ef82a8769 | verified (doc; V4-static-certificate) | MISSING (evidence absent) |
| over-read-01 | deepseek (doc) | deepseek-chat (doc) | deepseek-flash (doc) | MISSING | f587b1ce7a7f74b1986cbb12f5e1b71ac8b1f3c9ae19e2077ecef94bdb35fc8a | MISSING | MISSING | MISSING | MISSING | MISSING | 50246974972 (doc) | d14377366437759b38aa478d76c14ea735d0f3c7ed4b9561a1660964a5355089 | verified (doc; V4-static-certificate) | MISSING (evidence absent) |
| format-string-01 | deepseek (doc) | deepseek-chat (doc) | deepseek-flash (doc) | MISSING | be92787cf27aebcb2f445219d55621393cf2979965f05ca38348f865254777af | cfb026e45a8318fdaea3001f0450f9170d0324e580e91bdd585352ca90d14f39 | MISSING | MISSING | MISSING | MISSING | 50246974972 (doc) | a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80 | verified (doc; V4-static-certificate) | MISSING (evidence absent) |
| double-free-01 | deepseek (doc) | deepseek-chat (doc) | deepseek-flash (doc) | MISSING | df8fce69594be63e32b5d9f03cb662beb423aeab9ffb7d2b635e736c2a47b3c1 | 3185cb18b5a515641b6f1fd8a321398ecd3fe86a19b88e5e8e94c3b208ded05e | MISSING | MISSING | MISSING | MISSING | 50246974972 (doc) | 36b79e436a0aec698fc3d8c4a4f78f178dd68ecd2cb02ed212362b15bb323812 | verified (doc; V4-static-certificate) | MISSING (evidence absent) |
| use-after-free-01 | deepseek (doc) | deepseek-chat (doc) | deepseek-flash (doc) | MISSING | 96343b345ba609c5c2c4e45a11146d1857ebb933a4995d98df701f2fbe4491a4 | d259edfa02a0713dc6681d74a5b6058701de61e112e96e58de7add130c3db82a | MISSING | MISSING | MISSING | MISSING | 50246974972 (doc) | 471562fcc3b10333ff91581d5330cdaea2a1c98c761ce890ff761887d6479170 | verified (doc; V4-static-certificate) | MISSING (evidence absent) |
| heap-overflow-01 | deepseek (doc) | deepseek-chat (doc) | deepseek-flash (doc) | MISSING | 88846398f6a82e52549be22cc2ddc7526b2f4f11890e2d03cefd514c171501e7 | 241f28d547781be659b64210c9f2270d83be96c93339616e9fb6e958b24c8b53 | MISSING | MISSING | MISSING | MISSING | 50246974972 (doc) | cefc7ff4e93db3a5a0629a140c3fd728e70465a0530dd929ca90689d0d604616 | verified (doc; V4-static-certificate) | MISSING (evidence absent) |
| stack-overflow-01 | deepseek (doc) | deepseek-chat (doc) | deepseek-flash (doc) | MISSING | 2629117f17a23742cfacf4d17a69270b0e69d8fe76eea8aa921186ea616d7314 | bfc9ab8f488c024562e73c48d85421b028214f2ee832e78a5347feea489dd429 | MISSING | MISSING | MISSING | MISSING | 50246974972 (doc) | 8e50aa4a1644108e14058a1556d313960b8428d01b99c55b2c58c70a3213ea58 | verified (doc; legacy V4-boundary) | MISSING (evidence absent) |

Table notes:

- request_id: all seven are MISSING (docs 14/18/27: provider_request_id
  not_captured/not exposed by the existing tools). Not derived from plan,
  candidate or response content.
- response_sha256: over-read-01 is MISSING (run_auto did not store the raw
  response; docs 14/18/27 say not_returned/not_captured). The other six are the
  tracked provenance-binding values. Legacy plan_sha256 is never used as
  response_sha256.
- usage: marked MISSING in this table because the raw 2026-12-18 files are absent
  and no usage values are present in the checkout. Acceptance audit 27 records
  model/usage present for six fixtures; that documented fact is not converted
  into values here.
- retry / timeout / rate_limit: MISSING for all seven. Audit 27 notes over-read-01
  had a 3-attempt failure history; no structured retry/timeout/rate-limit fields
  exist in the checkout and none are invented.
- cloud run: 50246974972 is documented for the 2026-12-18 evidence matrix (docs
  14; 7/7); later documented runs include 50264568670 (docs 06/27, 7/7). Raw
  run/verdict artifacts are absent in checkout, so the run IDs are (doc) only.
- verifier verdict: acceptance docs 14/27 report cloud verified 7/7 (six
  V4-static-certificate, stack-overflow-01 legacy V4-boundary). Per-fixture
  verdict artifacts are absent in checkout; values are (doc) only and are not
  a new verification claim here.
- evidence hash: MISSING for all seven because tests/cloud/p0_live_ai_2026-12-18/
  is absent in checkout; no hashes were computed from substitute files.

## 4. 2026-12-12 null-deref-01 existing evidence (still incomplete metadata)

Existing tracked evidence: docs/plan/evidence/live-ai-2026-12-12/ (3 runs; audit
records SHA-256 c0699032876850a3875732bb48f31c2b51a3d8c7eac8a7eb75d73db3c543dd52).
Checker result: status MISSING, not backfilled; legacy plan_sha256 matches
sha256(raw) for all three runs for audit only.

| Field | value |
|---|---|
| request_id | MISSING (not captured) |
| explicit response_sha256 | MISSING (legacy plan_sha256 is not renamed or used as response_sha256) |
| response metadata (finish_reason, created / envelope metadata) | MISSING |
| prompt content / provider / endpoint / timestamps | MISSING |
| timeout / retry / rate_limit | MISSING |
| provider | MISSING (only returned model deepseek-flash is recorded) |
| prompt_sha256 | a11ab656def951b3c1b162a08fbe24f5a49e9775001106b371240aa8f67f3c08 |
| response content (raw) | present in audit-records-3-runs.json (three raw strings) |
| usage | present per run (total_tokens 9459 / 9500 / 9607) |
| candidate hash | 04115ddd8dfc8f6fbfdd13623c395d08a0263dfc6b7a70209f2726b234a65b83 |
| verifier verdict | existing static-host and guest verdict files present (not re-verified here; README records verified_against_stated_criteria) |
| cloud run | NOT_RUN (2026-12-12 evidence is local guest-backed, not a cloud run) |

## 5. PR capability status and entrypoints

Recorded per PA-4 and refreshed on current main 2026-12-25: **#360, #361, #364, #366, #370 and #371 are closed unmerged and are
not main capability.**

The historical **7/7 Cloud candidate** evidence (acceptance docs 14/27; runs 50162537343 and 50264568670) is controlled historical evidence tied to the #360-era closed-unmerged work; it is **not current main capability**, not a merged provider-metadata capture path, and not a full-verification claim. Current main `dd6bc071` has #414/#461/#460 merged but no #360/#361/#364/#366/#370/#371 capability; provider request IDs and explicit response SHA remain MISSING/not_captured and are never backfilled.

- #360 (live candidates / cloud acceptance evidence): closed unmerged; not on
  main; not a production SUPPORTED/Verified capability.
- #361 (guard_authoring): closed unmerged; not on main.
- #364 (explicit audited legacy-repair adapter): closed unmerged; not on main.
- #366 (provider response metadata capture): closed unmerged; not on main;
  pipeline/ai/provider.py on main has no extract_response_metadata /
  provider_request_id / request_id_status and run_plan does not persist them.
- #370 (infra provider metadata sidecar): closed unmerged; not on main.
- #371 (guard_authoring metadata persistence): closed unmerged; not on main.

Three authoring entrypoints are documented (docs 18) and not all save provider
metadata:

1. benchmark/b-line/tools/run_live_repair.py: direct call_chat; does not persist
   provider request ID, response envelope metadata, timeout, retry or rate-limit
   fields (current main has no #366 metadata capture).
2. scripts/run_auto.py --planner live: uses run_plan; summary persists only
   model name/prompt_sha256 (and response_sha256 is not stored on the over-read
   path); no request ID/response metadata sidecar.
3. pipeline.ai.guard_authoring (#361): closed unmerged, not on main; docs 18
   records it as direct call_chat without #366 metadata persistence. Current
   main has no merged guard_authoring provider-metadata path.

No capture path from #360/#361/#364/#366/#370/#371 is present as a main capability.
Current main's provider/run_auto paths therefore do not supply the complete
provider metadata requested by this audit.

## 6. Commands / tests backing this refresh

- python scripts/audit/outcome_v2_binding_audit.py --root ... --job-id ... --job ...
  returns direct_binding_table; tests/infra/test_outcome_v2_binding_audit.py
  asserts current direct domains and the three non-direct MISSING/UNKNOWN gap
  rows.
- python scripts/audit/live_ai_evidence_check.py --fixtures-root tests/cloud/p0_live_ai_2026-12-18
  returns NOT_RUN for seven rows / all MISSING columns (absent evidence).
- python scripts/audit/live_ai_evidence_check.py --evidence docs/plan/evidence/live-ai-2026-12-12/audit-records-3-runs.json
  returns MISSING, never backfilled.
- tests/infra covers both scripts, including synthetic seven-fixture matrix rows,
  absent root NOT_RUN/MISSING, missing request_id/response_sha256/retry/timeout/
  rate_limit, no network/model imports/calls and no writes.

## 7. Non-claims

- Read-only audit refresh; no live provider/model/network call, no new provider
  evidence, no verifier execution, no Outcome/Evidence/CAS write, no schema or
  pipeline change, no pipeline/ai or M4 edits.
- Not a provider metadata completeness PASS: request IDs for seven fixtures and
  2026-12-12 null-deref-01, explicit response_sha256 for over-read-01 and
  2026-12-12 null-deref-01, and response metadata/timeout/retry/rate-limit are
  MISSING or documented-only; 2026-12-18 raw evidence is absent in checkout =>
  NOT_RUN/MISSING.
- Not a P0 closure, production SUPPORTED/Verified, release or merge approval
  claim; #360/#361/#364/#366/#370/#371 remain closed unmerged and not main capability. The 7/7 Cloud candidate evidence is historical only, not main capability; OutcomeV2/binary binding, guest observation and verifier verdict are distinct evidence layers; no full-verification claim is made.
