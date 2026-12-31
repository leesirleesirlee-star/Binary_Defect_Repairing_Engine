# 42 — WS6 benchmark run-record validation (P1-8 follow-up, issue #326)

**Status:** first run-record validation slice, 2026-12-17; validator only, not a benchmark run or verified claim.
**Owner/module:** M2 infra; approval pool M1/M3/M4/M5.
**Validator:** `benchmark/b-line/tools/benchmark_run_record.py`; tests: `tests/benchmark/test_benchmark_run_record.py`.

## Purpose

`validate_run_record(manifest, record)` binds a recorded WS6 run to its
pre-registration manifest (`sha256("BenchmarkPreregistrationV1\\n" + canonical JSON)`),
validates run metadata (commit, model name/revision, prompt/toolchain hashes),
trial coverage, per-case split/track/outcome/flags/localisation rank/costs and
failure-bucket accounting, and computes per-trial and aggregate summaries.

## Checks

- preregistration schema/tracks/trial_ids/cases/splits/failure buckets and hash binding;
- run keys/schema/run id/commit/model/prompt/toolchain;
- every declared trial present exactly once; every manifest case reported exactly
  once per trial; split and track must match the manifest; outcomes in
  verified/rejected/not_run/unsupported/uncertain; boolean false_accept/regression;
  positive-or-null localisation rank; non-negative finite costs;
- per-trial failure_buckets keys exactly match manifest buckets, non-negative integer
  counts, and their sum equals the number of non-verified results;
- computed summary: case/verified/non-verified counts, verified rate, false-accept and
  regression counts, outcome counts, failure bucket counts, token/guest/wall/human costs
  per trial and aggregate.

## Record and honest scope

`BenchmarkRunRecordValidationV1` carries run/preregistration/model/prompt/toolchain
binding, computed summary, checks, and claims: `benchmark_executed_by_validator=false`,
`outcomes_independently_verified=false`, `verdict_emitted=false`,
`general_capability_claimed=false`, `holdout_results_observed_by_validator=false`;
plus limitations.

Record validation only: no model/benchmark/tool execution, no oracle check of declared
outcomes, no verified verdict, no independent checks of commit/model/prompt/toolchain or
cost artefacts, no proof of when holdout results were observed or of prompt/memory/tuning
exclusion. Summaries aggregate declared per-case results; they do not establish
generalisation, causality or commercial readiness.

## Fail-closed codes

`invalid_manifest`, `invalid_record`, `invalid_run_metadata`, `manifest_hash_mismatch`,
`invalid_trial`, `duplicate_trial_id`, `trial_mismatch`, `invalid_result`,
`duplicate_case_id`, `unknown_case_reference`, `missing_case_result`, `split_mismatch`,
`track_mismatch`, `invalid_outcome`, `invalid_flag`, `invalid_cost`,
`failure_bucket_mismatch`, `failure_bucket_count_mismatch`.

## Aggregate benchmark report follow-up (same PR)

`benchmark/b-line/tools/benchmark_report.py` aggregates one or more recorded
runs after per-run validation:

- `build_benchmark_report(manifest, records)` validates every run with
  `validate_run_record` (same manifest hash, unique run IDs), then returns
  `schema_version=BenchmarkReportV1`, `backend_id=ws6-benchmark-report@1`,
  prereregistration identity/sha256, `run_ids`, per-run summaries (commit/model/
  prompt/toolchain, trial/case counts, computed aggregate, failure-bucket
  counts) and summed aggregate counts/rates/outcomes/buckets/costs;
- run-set completeness is **not** checked (runs are caller-supplied); the report
  emits no verdict and claims `benchmark_executed_by_validator=false`,
  `outcomes_independently_verified=false`, `verdict_emitted=false`,
  `general_capability_claimed=false`, `holdout_isolation_verified=false`,
  `run_set_completeness_claimed=false`, `report_is_decision=false`;
- fail-closed codes: `no_runs`, `invalid_run_record`,
  `duplicate_run_id` plus the underlying run-record validation codes.

Tests: `tests/benchmark/test_benchmark_report.py` (two-run aggregation,
per-run/aggregate consistency, claims/limitations/no paths, refusal paths).

## Report rate metrics follow-up (P1-8, 2026-12-19)

benchmark/b-line/tools/benchmark_report.py now exposes explicit risk/cost
rates over the complete declared case-report denominator (including rejected,
unsupported, not_run and uncertain outcomes): non_verified_rate, rejected_rate,
not_run_rate, unsupported_rate, uncertain_rate, false_accept_rate,
regression_rate, rates_denominator, and cost_per_verified (token/guest/wall/
human-review; null when verified_count is zero).

Artifact-kind-specific rates are not fabricated: artifact_kind_rates marks
available=false with binary_repair_verified_rate/runtime_mitigation_verified_rate
null because the run-record schema does not distinguish artifact kind. Report
still performs no execution, no outcome verification, no run-set completeness
check and emits no verdict/capability claim. Tests:
tests/benchmark/test_benchmark_report.py (14 passed).
