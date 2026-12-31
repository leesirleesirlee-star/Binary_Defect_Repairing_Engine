# WS6 benchmark pre-registration validator (P1-8, issue #326)

Owner: M2 infra/lead; review M1/M3/M4/M5. First P1-8 slice, main-based.

## Purpose

`benchmark/b-line/tools/benchmark_preregistration.py` makes the WS6
effectiveness-benchmark pre-registration machine-checkable before any run.
`validate_preregistration(manifest)` accepts a `BenchmarkPreregistrationV1`
document and returns a hash-bound `BenchmarkPreregistrationRecordV1`.

## What is validated

- Exact manifest keys and schema version; pre-registration id/date;
- Tracks: exactly `frozen_site` and `blind_localisation`;
- `trials` >= 2 with unique `trial_ids` of matching length;
- Positive budgets: attempts per case, wall-time seconds per case, token budget per case;
- Binaries: unique ids, 64-hex SHA-256, program, family, variant;
- Cases: unique ids, known binary reference, valid track; every case assigned to a split once;
- Splits: non-empty train and holdout; validation may be empty; no duplicate assignments or unknown cases;
- Holdout isolation: holdout binary ids and program families must be disjoint from train + validation;
- `metrics`: must contain required reporting set (per-class/macro verified rate, case + distinct-binary denominators, supported/unsupported/not_run, false-accept, regression, localisation rank, novelty, transfer, token/wall/guest/human cost); extras allowed without duplicates;
- `baselines`: must contain `legacy_closed_template`, `s1_direct_patch`, `raw_llm_random`, `manual`; `scribe` is allowed when ready;
- Non-empty unique `failure_buckets` slugs;
- `holdout_policy` must declare `sealed=true` and `enters_prompts_memory_feedback_or_tuning=false`.

## Record and honest scope

- Record includes `manifest_sha256` over `BenchmarkPreregistrationV1\n` + canonical JSON,
  declared counts/families, per-split counts/families, holdout isolation facts, checks,
  and explicit `claims`: `benchmark_executed=false`, `verified_claim=false`,
  `holdout_results_observed=false`; no source/fixture paths.
- Fail-closed `BenchmarkPreregistrationError` codes: `invalid_manifest`, `invalid_schema`,
  `invalid_tracks`, `invalid_trials`, `invalid_budget`, `invalid_binary`, `duplicate_binary_id`,
  `invalid_case`, `duplicate_case_id`, `unknown_binary_reference`, `invalid_split`,
  `duplicate_split_assignment`, `unknown_case_reference`, `unassigned_case`,
  `holdout_leakage`, `invalid_metrics`, `invalid_baselines`, `invalid_failure_buckets`,
  `holdout_not_sealed`.
- This slice does NOT execute a benchmark, call a model, read hidden labels, validate the
  declared corpus hashes against an external dataset or compute statistics; run execution,
  per-run evidence binding and the machine evidence index update are later P1-8 work.

## Tests

`tests/benchmark/test_benchmark_preregistration.py` covers a valid manifest and record/hash
binding, holdout binary/family leakage, split assignment errors, and all manifest refusals.
