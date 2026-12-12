# A-line benchmark metrics protocol (frozen)

- **Protocol version**: 1
- **Status**: FROZEN before the first sweep run (see `REPORT-harness.md` for the
  file hash recorded at freeze time and the first-run evidence).
- **Applies to**: the controlled **A-line** corpus only (`benchmark/a-line/`).
  It makes **no claim** about B-line (Juliet / real CVE) behaviour, about live
  LLM repair, or about whole-program correctness.
- **Harness**: `scripts/benchmark_sweep.py`
- **Manifest schema**: `benchmark/protocol/corpus-manifest.schema.json`
- **Change rule**: after the first recorded sweep, changing a formula, a
  denominator or the verdict mapping below requires a **new protocol version**
  (`version: 2`) and a new report. Numbers already published are never silently
  recomputed.

Everything in this document is fixed **before** any metric is produced. If a
number cannot be computed honestly under these definitions, it is reported as
`null` with an explicit reason; it is never estimated or extrapolated.

## 1. Unit of measurement and vocabulary

- **Case**: one entry of the corpus manifest (`cases[]`) with its directory,
  frozen `contract.json`, `cases/cases.json`, `fixture-manifest.json` and
  `vuln.elf`.
- **Eligible case**: a case whose declared input files exist and whose
  SHA-256 values match the corpus manifest (when hashes are supplied). Corpus
  entries that fail this check are reported in `corpus_errors` and are **not**
  counted in any metric; they are never silently dropped.
- **Verdict vocabulary** (fixed by `schemas/VerdictV1.schema.json`):
  `verified_against_stated_criteria`, `rejected`, `unverified`,
  `unsupported`, `error`.
- **Outcome mapping used by this protocol** (one outcome per eligible case):
  - `verified`: the verifier returned `verified_against_stated_criteria`.
  - `rejected`: the verifier returned `rejected`, **or** candidate
    construction failed before a VerdictV1 existed (compile stage). A
    compile-stage rejection has `verdict: null` and therefore **no**
    `verdict_sha256`; only `rejected_reason: "compile"` and the failing
    `stage` are recorded. No hash is invented for a verdict that does not
    exist.
  - `unverified`: the verifier returned `unverified` (a required check was
    `not_run`, or hashes did not bind). **Not a failure.**
  - `unsupported`: the verifier returned `unsupported` (input outside the
    declared multi-class scope, e.g. `contract.schema_version != 2`).
    **Single-listed, never counted as a failure.**
  - `error`: the verifier returned `error`, or a pipeline/guest stage failed
    for infrastructure reasons. Reported separately; never counted as a fix.

  `rejected` is the only outcome counted as a **failure**.

## 2. Frozen metrics

Let:

- `total` = number of **eligible** cases in the run (each manifest case that
  was attempted and produced one outcome).
- `verified` = cases with outcome `verified`.
- `unsupported` = cases with outcome `unsupported`.
- `error` = cases with outcome `error`.

### 2.1 Repair rate

```text
repair_rate = verified / total
```

- Frozen denominator: **all eligible cases**, including `unsupported` and
  `error` cases. This is the conservative definition: an unsupported case is
  not a repair.
- `unsupported` is **not** a failure: it is reported on its own line and never
  added to `rejected`, `rejected_classification`, or a failure count.
- A secondary diagnostic is reported next to it and is **never substituted** for
  the frozen value:
  ```text
  repair_rate_supported = verified / (total - unsupported - error)
  ```
  (reported as `null` when the denominator is 0).
- All fractions are reported as `{numerator, denominator, value}` where
  `value` is rounded to 6 decimal places. The fraction of integers is the
  authoritative value; the decimal is a convenience rendering.

### 2.2 Unsupported rate

```text
unsupported_rate = unsupported / total
```

- Single-listed in every report; it is **never** counted as a failure and never
  merged into `rejected`.
- `null` when `total == 0`.

### 2.3 Precision (controlled ground truth only)

Precision answers: *of the candidates the verifier labels verified, how many
actually conform to the controlled ground truth?*

```text
precision = |{verified AND ground_truth_measurable AND ground_truth_conforms}|
            / |{verified AND ground_truth_measurable}|
```

**Ground truth for A-line** is the frozen pair `contract.json` +
`cases/cases.json` (the case expectations are human-frozen before repair and
are not produced by the repair path). It is measured **independently of
`pipeline.verify`** by the harness, directly from the two guest observation
files:

1. `ground_truth_measurable`: every case's **original** observation matches its
   `expected_original` (exit code, signal, stdout, stderr as declared; undeclared
   fields are not compared). If the original does not behave as frozen, the
   ground truth is not validated for that case and the case is **excluded** from
   the precision denominator (counted in `ground_truth_not_measurable`, with the
   specific mismatches recorded).
2. `ground_truth_conforms`: every case's **candidate** observation matches its
   `expected_candidate` and shows no signal/timeout beyond what the expectation
   declares.

Rules:

- If `|{verified AND measurable}|` is 0, precision is `null` with an explicit
  reason (`no_verified_cases`, `no_ground_truth` or
  `ground_truth_not_measurable`). It is never estimated.
- Corpora without frozen case expectations (e.g. real-CVE B-line cases) have **no
  ground truth** for this metric: precision is reported as `null` /
  `not_measurable`, full stop. No proxy label is used.
- On A-line the verifier's V2/V3 checks and the independent ground-truth check
  read the same frozen case file by design. The harness therefore also reports
  `disagreements`: verified cases the ground truth rejects, and non-verified
  cases whose observations would conform. A non-empty disagreement list is a
  protocol defect and is listed in the report's limitations.
- Percentages/fractions rendered as `{numerator, denominator, value}`,
  `value` rounded to 6 decimals.

### 2.4 Cost per case

```text
cost_per_case = tokens + guest_exec_seconds + round_trips
```

Per eligible case, then aggregated as `mean` over cases:

- **tokens**: LLM prompt + completion tokens attributable to the repair loop for
  that case. The offline deterministic-template path used by this harness makes
  **zero provider calls**, so **tokens = 0** for every case. This is recorded
  from the plan's `model.provider` (`deterministic-template` for FixPlanV2,
  `human-authored-template` for FixPlanV3) and cross-checked by the harness
  asserting `provider_calls == 0`. A live-LLM path is not part of protocol v1;
  it would have to report its own measured token counts (never estimates).
- **guest_exec_seconds**: sum of the in-guest measured `duration_ms` of every
  guest run needed for the case (original run + candidate run), from
  `ObservationV1.cases[].duration_ms`, divided by 1000 and rounded to 3
  decimals. This is measured inside the guest, not host wall-clock.
- **round_trips**: number of repair iterations (plan → apply) executed for the
  case, i.e. the number of candidate builds fed back to verification. The
  offline template path is exactly **1** per case. Verifier invocations are
  reported separately as `verification_calls` and are not part of round trips.

Aggregates (all reported with numerator/denominator so they can be recomputed):

- `cost.tokens_total`
- `cost.guest_exec_seconds_total`, `cost.guest_exec_seconds_mean_per_case`
- `cost.round_trips_total`, `cost.round_trips_mean_per_case`
- host wall-clock and `limactl` overhead are reported as `*_wall_seconds` and
  are **diagnostic only**, never inside cost_per_case.

## 3. Rejected classification

Only cases with outcome `rejected` are classified. Categories are mutually
exclusive and assigned by precedence:

| category | meaning | assigned when |
|---|---|---|
| `cases` | dynamic criterion failed | required `V2-valid-behaviour` or `V3-invalid-response` is `fail` |
| `certificate` | static/identity/structure criterion failed | required `V0-identity`, `V1-structure` or `V4-static-certificate` is `fail` (and no V2/V3 failure) |
| `compile` | no candidate was produced | analysis, plan construction or `apply_plan` failed before a VerdictV1 existed; `stage` names the failing step |

`unsupported`, `unverified` and `error` cases are **never** put in this table.

## 4. Report contents (frozen template)

`summary.json` (machine) and `summary.md` (human) are written for every run.
`summary.json` MUST contain:

1. `protocol`: protocol version, path + SHA-256 of this document and of the
   manifest schema at run time.
2. `run`: corpus root, manifest path + SHA-256, mode
   (`manifest` / `registry-discovery` / `static-only`), pinned `--now`,
   git commit, Python version, guest identifier, case filter/limit, and the
   offline-template flags (`provider_calls: 0`, `tokens: 0`).
3. `metrics`: `total`, `eligible`, outcome counts, `repair_rate`,
   `repair_rate_supported`, `unsupported_rate`, `precision`, `cost`.
4. `verdict_distribution`: count per VerdictV1 word.
5. `rejected_classification`: `certificate` / `cases` / `compile` counts.
6. `cases[]`: one row per eligible case, sorted by `case_id`, with at least:
   `case_id`, `dir`, `defect_class`, `cwe`, `fixture_id`, `primitive`,
   `plan_format`, `input_sha256` (the four frozen files),
   `hash_binding`, `candidate_sha256`, `edit_manifest_sha256`,
   `observations` sha256s, `verdict`, `verdict_sha256`, `criteria`,
   `outcome`, `rejected_reason`, `stage`, `ground_truth`, `cost`.
7. `corpus_errors[]`: entries dropped before metrics, with the exact reason.
8. `limitations[]`: what the numbers do **not** prove.

`summary.md` MUST show: the four metrics, verdict distribution, rejected
classification, unsupported single line, one row per case with
`verdict_sha256` and `candidate_sha256`, and the reproducibility statement.

## 5. Reproducibility contract

- Every verdict is produced by `pipeline.verify.verdict` / the multi-class
  verifier with a pinned `--now` (`2026-12-12T00:00:00Z`), so
  `verdict_sha256` is deterministic: the verifier's canonicalisation excludes
  `produced_at` and its criterion evidence contains no wall-clock values.
- Every case row binds: the frozen input files by SHA-256 (corpus manifest,
  re-verified by the harness before use), the candidate by `candidate_sha256`,
  the edit manifest by its hash, and the verdict by `verdict_sha256`.
- Guest `ObservationV1` files contain execution-specific `started_at`,
  `environment` and `duration_ms` values; their file hashes are recorded as
  evidence but are **not** claimed byte-reproducible. `verdict_sha256` does not
  depend on those volatile fields (verified twice in
  `REPORT-harness.md`).
- No ELF is ever executed on the macOS host. Original and candidate executions
  happen only inside the Lima guest
  (`limactl shell binaryrepair -- ...`); the harness records the guest
  `uname`/`kernel`/`libc` from the observations.
- Re-running the sweep on the same corpus with the same guest produces the same
  `verdict_sha256` per case; measured durations and wall-clock totals may
  differ and are labelled as measurements.

## 6. Canonical commands

```bash
V=/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python

# A-line (manifest-driven, default corpus/out)
"${V}" scripts/benchmark_sweep.py --corpus benchmark/a-line --out benchmark/report/a-line

# Frozen-fixture smoke (registry-discovery mode; no manifest required)
"${V}" scripts/benchmark_sweep.py --corpus fixtures --out var/harness-smoke --cases heap-overflow-01,null-deref-01,over-read-01

# Static-only dry run when no Lima guest is available (verdicts become unverified;
# the report is explicitly marked static-only and is not a repair claim)
"${V}" scripts/benchmark_sweep.py --corpus benchmark/a-line --out var/static-only --skip-guest
```
