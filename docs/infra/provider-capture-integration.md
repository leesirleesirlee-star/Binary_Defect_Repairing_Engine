# Provider metadata capture integration (infra entrypoints)

Module:infra. Stacks on #366 (provider.py extract_response_metadata) and closes the authoring-entrypoint gaps recorded in #362 readiness doc 18.

## Covered entrypoints

- benchmark/b-line/tools/run_live_repair.py: each real provider round records a safe call entry (round, prompt_sha256, response_sha256, provider_request_id, request_id_status, response_metadata, error) in attempts and writes provider-metadata.json with calls[] + final{}. Top-level repair-report.json and cost.json carry provider_request_id/request_id_status/response_metadata for the final captured call. ProviderError/timeout records not_returned with no invented id/metadata.
- scripts/run_auto.py --planner live: persists provider-metadata.json before plan validation (so malformed-plan records are auditable) and on ProviderError (not_returned); summary.model additionally carries response_sha256/provider_request_id/request_id_status; summary.provider_metadata mirrors the sidecar.

## Rules

- Safe provenance only: no headers, authorization, cookies or API keys; derived from extract_response_metadata / run_plan response metadata.
- Per-call metadata never mixes across rounds/retries: calls[] retains each round; final is the last captured call.
- request_id_status=not_provided_by_provider when a response was captured without an id; not_returned when no response was captured. No synthetic request id or response hash; response_sha256 is hash of the actual captured model content.
- Preserves existing call behavior and legacy fields; no verifier/OutcomeV2/Verified changes; template planner path writes no provider metadata.

## Tests

tests/infra/test_capture_integration.py (3 passed): per-call metadata, sanitization, final selection, missing id/not_returned; run_auto live persistence before plan validation; provider error path without invention. No real provider call is executed by tests.
