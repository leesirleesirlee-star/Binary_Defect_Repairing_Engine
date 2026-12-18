# #366 Provider Metadata Review and Real Over-read Re-call Readiness

**Status: DRAFT readiness review. No real provider re-call has been executed for this record; no new live evidence is claimed. Old evidence limitations are retained, not backfilled.**

## 1. Purpose

External review (A-E) and the latest ChatGPT loop require:
1. an independent final review of #366 (provider response metadata capture);
2. preparation for a real provider over-read re-call for the seven P0 live-AI fixtures once #366 (and the capture integration below) is effective;
3. explicit capture/missing-marker rules and before/after artifact hash comparison; and
4. no reuse of old collection paths as new evidence.

## 2. #366 final-head review (2026-12-18)

- PR: #366 · title feat(ai): capture safe provider response metadata in run_plan (#357) · module:ai.
- Head: 25810f4542783ad22c65e825693b2a351d79816d · base: main db8c259dc290b633748c03aa71d0be6d4df63836 · merged: no · formal current-head reviews: none.
- Latest check-runs on this head: modules success, test success (earlier cancelled runs are superseded; current-head run only).
- Local independent verification: tests/ai 223 passed; tests/ai/test_provider_metadata.py 20 passed; ruff check . passed; check_modules --base db8c259 --labels module:ai OK; import boundaries OK (ai -> contract/analysis allowed).
- Changed files: pipeline/ai/__init__.py, pipeline/ai/provider.py, tests/ai/test_provider_metadata.py.

### 2.1 Review findings (positive)

- call_chat retains its raw JSON dict return; extract_response_metadata is pure/tolerant, prefers top-level id then request_id, records request_id_status=not_provided_by_provider when absent, copies usage without credential-bearing keys, never copies headers/authorization/api keys, falls back created/created_at for timestamp, and handles malformed choices.
- run_plan preserves legacy keys (prompt_sha256, response_sha256, model, usage, schema_valid, plan, raw, error) and adds provider_request_id, request_id_status, response_metadata per call; malformed/undecodable responses are records; HTTP/URL/timeout errors keep ProviderError/ProviderTimeoutError with secret redaction; metadata cannot mix across calls; tests cover secret leakage.
- Scope is appropriately limited to response metadata/provenance; no verifier or claim semantics changed.

### 2.2 Integration gaps to close before a real over-read re-call

#366 captures metadata only in pipeline.ai.provider.run_plan. The seven authoring entrypoints currently differ:

| Fixture | Authoring entrypoint (existing evidence) | Provider call today | Persists new #366 metadata? |
|---|---|---|---|
| null-deref-01 | benchmark/b-line/tools/run_live_repair.py | direct call_chat | NO - must call extract_response_metadata and persist safe metadata/request id |
| format-string-01 | benchmark/b-line/tools/run_live_repair.py + apply_plan | direct call_chat | NO |
| double-free-01 | benchmark/b-line/tools/run_live_repair.py + apply_bypass_call | direct call_chat | NO |
| use-after-free-01 | benchmark/b-line/tools/run_live_repair.py + apply_bypass_call | direct call_chat | NO |
| heap-overflow-01 | pipeline.ai.guard_authoring (#361) + apply_plan | direct call_chat | NO - #361 provider-record does not carry #366 metadata |
| stack-overflow-01 | pipeline.ai.guard_authoring (#361) + apply_plan + legacy adapter (#364) | direct call_chat | NO |
| over-read-01 | scripts/run_auto.py --planner live | run_plan | PARTIAL - run_plan returns metadata, but run_auto persists only model name/prompt_sha and does not write request id/metadata/response_sha256 |

Required follow-up integration (separate module-scoped PRs after/stacked on #366, not mixed into #366):
- module:infra: benchmark/b-line/tools/run_live_repair.py and scripts/run_auto.py persist provider_request_id, request_id_status, response_metadata, response_sha256, and safe response metadata sidecar; module:ai: guard_authoring (#361 branch) persists the same via extract_response_metadata (or guard_authoring is moved to run_plan).
- Tests must cover missing id, missing metadata capture path, redaction, malformed responses, and no header/secret persistence.
- Real over-read must not run until these paths are effective and merged; running earlier would reproduce the documented limitation.

## 3. Real over-read re-call capture rules

For each real provider call, persist only what the provider response actually supplied:
- provider_request_id: response envelope top-level id (or request_id fallback); absent + response captured -> request_id_status = not_provided_by_provider.
- Capture path not yet integrated / field not returned -> explicit not_returned marker (do not synthesize, infer, or backfill). Never copy headers, authorization, cookies, or API keys.
- response_sha256: SHA-256 of the raw model content using the existing authoring convention; if content not retained -> not_returned.
- response_metadata: provider_request_id, request_id_status, model, usage (sanitized), finish_reason, created, timestamp; plus authoring entrypoint/revision/source_file_sha256, prompt_sha256, fixture_id, model_requested.
- Evidence retention paths (new re-call evidence only; keep historical files as history):
  - tests/cloud/p0_live_ai_2026-12-18/<fixture>/provider-metadata.json (new sidecar)
  - tests/cloud/p0_live_ai_2026-12-18/<fixture>/{live-ai.json, live-plan.json, live-report.json, response.txt or response-round*.txt, provider-record.json where applicable, candidate.elf, edit-manifest.json}
  - tests/cloud/p0_live_ai_2026-12-18/{evidence-matrix.json, provenance-binding.json} updated with a NEW cloud-acceptance run on the new final head; prior runs retained as prior_cloud_run_verified/history.
  - GitHub Actions cloud-acceptance run/artifact id and artifact summary SHA bound in provenance-binding.json.

## 4. Before/after artifact and hash comparison (fill only after real re-call)

Old values (existing live-ai.json; all provider_request_id null and not captured; over-read response_sha256 null):

| Fixture | Old candidate SHA-256 | Old response SHA-256 | Old prompt SHA-256 | Old request id |
|---|---|---|---|---|
| null-deref-01 | 293c9b8321793873ee83ca95754784c78f61c489df6f7bcaa3f9d27ef82a8769 | d3391ce25e419df8150ce51ff81362cc2411f2a331ee6c766f7317666ae4f087 | f02bba19fe6fc4f4af359641207fca6642e5ea1aa9abae297bd24cc806668b11 | not captured |
| format-string-01 | a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80 | cfb026e45a8318fdaea3001f0450f9170d0324e580e91bdd585352ca90d14f39 | be92787cf27aebcb2f445219d55621393cf2979965f05ca38348f865254777af | not captured |
| double-free-01 | 36b79e436a0aec698fc3d8c4a4f78f178dd68ecd2cb02ed212362b15bb323812 | 3185cb18b5a515641b6f1fd8a321398ecd3fe86a19b88e5e8e94c3b208ded05e | df8fce69594be63e32b5d9f03cb662beb423aeab9ffb7d2b635e736c2a47b3c1 | not captured |
| use-after-free-01 | 471562fcc3b10333ff91581d5330cdaea2a1c98c761ce890ff761887d6479170 | d259edfa02a0713dc6681d74a5b6058701de61e112e96e58de7add130c3db82a | 96343b345ba609c5c2c4e45a11146d1857ebb933a4995d98df701f2fbe4491a4 | not captured |
| heap-overflow-01 | cefc7ff4e93db3a5a0629a140c3fd728e70465a0530dd929ca90689d0d604616 | 241f28d547781be659b64210c9f2270d83be96c93339616e9fb6e958b24c8b53 | 88846398f6a82e52549be22cc2ddc7526b2f4f11890e2d03cefd514c171501e7 | not captured |
| stack-overflow-01 | 8e50aa4a1644108e14058a1556d313960b8428d01b99c55b2c58c70a3213ea58 | bfc9ab8f488c024562e73c48d85421b028214f2ee832e78a5347feea489dd429 | 2629117f17a23742cfacf4d17a69270b0e69d8fe76eea8aa921186ea616d7314 | not captured |
| over-read-01 | d14377366437759b38aa478d76c14ea735d0f3c7ed4b9561a1660964a5355089 | not stored by run_auto (not_returned) | f587b1ce7a7f74b1986cbb12f5e1b71ac8b1f3c9ae19e2077ecef94bdb35fc8a | not captured |

New values columns to populate per real call: new prompt_sha256, new response_sha256, provider_request_id, request_id_status, response_metadata (model/usage/finish_reason/created/timestamp), new candidate_sha256, new edit_manifest_sha256, candidate_equal (bool, computed not assumed), cloud run id, independent verdict, scope (V0-V5 / legacy V4-boundary), notes. If a new response differs, the candidate may differ: do not claim unchanged identity without matching SHA-256; re-run independent cloud verification on the new head.

## 5. Acceptance gates before and after real re-call

- #366 final head CI green and current-head formal approval obtained (M2 does not self-approve/merge); capture integration PR(s) approved/merged; then real calls with real provider key only.
- Re-call evidence records request ID/metadata/response hash where returned; missing fields marked not_returned/not_provided_by_provider, never inferred.
- New cloud-acceptance run success on new final head; 7/7 independent verification or explicit honest failure/limitation; provenance-binding updated with new run and prior history.
- No old over-read limitations erased or rewritten; no Release/SUPPORTED overclaim.
