# Provider provenance completeness (#356/#357)

**Status: DELIVERED WITH EXPLICIT LIMITATIONS; NOT YET COMPLETE FOR REQUEST ID / OVER-READ RESPONSE HASH.**

## Existing evidence (#360 head 6e3abcba, cloud run 50246974972)

| Fixture | Authoring implementation binding | Candidate SHA-256 | Prompt SHA-256 | Response SHA-256 | Provider request ID | Cloud verified |
|---|---|---|---|---|---|---|
| null-deref-01 | run_live_repair @ main db8c259 | 293c9b83... | recorded | recorded | not_captured | yes (V4-static-certificate) |
| over-read-01 | run_auto --planner live @ main db8c259 | d1437736... | recorded | not stored by run_auto (limitation) | not_captured | yes (V4-static-certificate) |
| format-string-01 | run_live_repair + apply_plan @ main db8c259 | a6daa409... | recorded | recorded | not_captured | yes (V4-static-certificate) |
| double-free-01 | run_live_repair + apply_plan @ main db8c259 | 36b79e43... | recorded | recorded | not_captured | yes (V4-static-certificate) |
| use-after-free-01 | run_live_repair + apply_plan @ main db8c259 | 471562fc... | recorded | recorded | not_captured | yes (V4-static-certificate) |
| heap-overflow-01 | guard_authoring @ #361 5ecb5e79 + apply_plan @ db8c259 | cefc7ff4... | recorded (88846398...) | recorded (241f28d5...) | not_captured | yes (V4-static-certificate) |
| stack-overflow-01 | guard_authoring @ #361 f2696d29 + apply_plan @ db8c259 + legacy adapter @ #364 3d47d74b | 8e50aa4a... | recorded (2629117f...) | recorded (bfc9ab8f...) | not_captured | yes (legacy V4-boundary) |

Exact hashes, provider/model/usage, plan_id, normalization boundary and authoring source-file SHA are in tests/cloud/p0_live_ai_2026-12-18/provenance-binding.json and each fixture live-ai.json; not repeated here to avoid drift.

## What is proven

- Real provider calls (DeepSeek; requested model deepseek-chat, response model deepseek-flash); no mock transport labelled as live.
- Candidate generation entrypoints and source implementation revisions/files are bound by SHA-256 in provenance-binding.json.
- Raw responses exist for five fixtures in local staging (response.txt, JSON-encoded content string); provider envelope metadata (request id) was not captured by the existing provider/benchmark tools.
- Normalization boundary: contract_sha256, fixture_id, defect_class, cwe, model, plan_id, prompt/response hashes are injected by the deterministic engine; raw response fields are model-authored only; verifier does not read the live plan.

## Cloud artifact binding correction (A2 audit finding, fixed)

An external review flagged that provenance-binding.json still recorded cloud_run_verified=50245428823 while latest evidence described run 50246974972. Investigation:
- Both runs are real 7/7 successes with identical candidate SHAs: 50245428823 verified 7/7 on a52adbc0 (before provenance-binding.json was added); 50246974972 verified 7/7 on 6e3abcba (artifact cloud-acceptance-evidence id 17204596606); 50264568670 verified 7/7 on new head 44bd6c7f.
- Fix in #360 head 44bd6c7f: provenance-binding.json cloud_run_verified=50246974972, prior_cloud_run_verified=[50245428823]; cloud_verification_artifact records artifact id, summary SHA-256 276d6433..., merge ref/sha, run URL, verified_count=7; each fixture entry and live-ai.json now record cloud_verification with verifier_verdict, candidate/original/prompt/response SHA, criteria, github_run_id, artifact id/summary SHA, and verdict JSON SHA-256; evidence-matrix.json updated; artifact summary retained as cloud-verification-artifact-summary-50246974972.json.
- Candidate SHAs were asserted equal across provenance-binding, live-ai.json and the downloaded artifact summary. Verdict JSON hashes computed from the artifact. No candidate or verdict was modified.

## Provider metadata capture implementation (PR #366)

- PR #366 (branch p0/357-provider-metadata, head 25810f4542783ad22c65e825693b2a351d79816d, module:ai, base main db8c259): adds pure extract_response_metadata(response) and extends run_plan with provider_request_id, request_id_status (available / not_provided_by_provider), response_metadata; recursive secret redaction; response_sha256 unchanged; call_chat signature unchanged; 20 new tests in tests/ai/test_provider_metadata.py; ruff/full host tests/module/import boundaries reported passing.
- This code is NOT yet merged and does not retroactively change existing evidence. Existing 7 fixtures remain request_id not_captured; over-read-01 remains response hash not recorded. A future real provider re-call using the new capture path (with Cloud re-verification) is required to remove these limitations, or M1 must formally accept them as limitations.
- Investigation note: inverse reconstruction of over-read raw content from the bound plan is possible, but it is derived from plan/candidate, not an independently persisted raw response; it is therefore NOT used as response_sha256 evidence. Raw over-read response remains unavailable.

## Explicit limitations and closure path

1. Provider request ID: all existing evidence is not_captured because provider.call_chat/run_plan discards the provider response envelope id. Existing evidence must not be backfilled with guessed/unrelated IDs. Closure path: provider-boundary metadata capture (request_id, request_id_status available/not_provided_by_provider/not_captured, response metadata, secret redaction) with tests; then either real provider re-call for affected fixtures with Cloud re-verification, or a formal M1-accepted limitation. A code branch p0/357-provider-metadata is being reviewed/prepared; it is not yet merged or applied to existing evidence.
2. over-read-01 response_sha256: the successful run_auto report did not persist the raw response; local over-read-01 response files belong to a different prompt/attempt (prompt hash differs from the successful auto run f587b1ce...) and must not be treated as the verified candidate's raw response. Closure path: real provider rerun with raw-response capture and Cloud verification, or formal limitation acceptance. Do not derive response hash from plan/candidate.
3. Provider request IDs for the other six fixtures: same not_captured limitation; real re-call would change candidates; old candidates/runs must be retained.

## A3 audit finding (fixed in PR #365 description)

The initial #365 PR body still described the superseded 64-page export (b0f7cfb8...). It was updated to the fixed 61-page publication (b358d38a..., 2,048,168 bytes), with revision history explaining the 5 initial-defect fixes and that the 64-page hash is not the final publication.

## Required before final approval (unless M1 formally accepts limitations)

- Provider metadata capture code merged or explicitly accepted as follow-up.
- Per-fixture fields recorded with truthful statuses; no fabricated request IDs.
- over-read-01 raw response or formal limitation recorded in acceptance package and tracker.
- GUI plan_origin=live_model evidence for the product default path remains a separate open #353 item (evidence artifacts alone do not prove GUI display).
