# Failure / unsupported / uncertain / not_run audit

## Retained failure history
- over-read-01/failure-history.json: retained repeated run_live_repair apply failures (invalid/oversized guard intent; response hashes/prompt hashes/tokens recorded) before selecting the run_auto candidate.
- Cloud development runs retained: 50240827594 (failure), 50241800825 (failure), 50242470291 (success 5/7), 50242810290 (success 5/7), 50243642363 (success 6/7).
- heap-overflow-01: early live candidates (run_live_repair intent and run_auto offset-31 guard) were rejected by verifier on V2-valid-behaviour; retained in PR/evidence history; replaced by guard_authoring asm scan candidate which now verifies.
- stack-overflow-01: verifier unsupported (legacy EditManifestV1 requirement); recorded pending and xfailed, never silently passed.

## Status semantics
- Unsupported/rejected/not_run/uncertain are surfaced as actual verifier/UI values; cloud test records actual verdict for pending fixtures; summary.json distinguishes verified_count and pending_fixtures.
- Final cross-module failure-state audit (P0-09) remains pending until stack/PDF/GUI parity and final merged heads are complete.
