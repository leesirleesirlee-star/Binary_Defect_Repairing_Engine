# Benchmark metrics protocol (frozen)

**Status:** superseded as the A-line authority by `benchmark/protocol/metrics.md`
(protocol v1, frozen and executed on PR #127, with the first-run evidence). This
doc remains as the design rationale. Where the two differ, the frozen protocol
wins; in particular **precision** there is ground-truth-based (independent check
of the frozen case expectations), while the `scripts/run_benchmark.py` summary
field here is only a `certification_rate` (`verified/(verified+rejected)`).
**Owner:** M1.
**Companion:** `docs/plan/18-benchmark-and-search.md` (harness), issues #123-#126.

## 1. Per-fixture outcome buckets

Every fixture falls into exactly one bucket:

| Bucket | Meaning |
|---|---|
| `verified` | verdict word `verified_against_stated_criteria` |
| `rejected` | verdict word `rejected`, with a classified `reject_reason` |
| `unsupported` | verdict word `unsupported` (explicit engine refusal) |
| `unmeasured` | no scored verdict (missing guest evidence / no crash capture / `unverified` / `not_run` / `error`) |

## 2. Frozen metrics

For a corpus of N fixtures:

| Metric | Formula | Notes |
|---|---|---|
| repair rate | `verified / N` | the headline number |
| unsupported rate | `unsupported / N` | reported separately; **never counted as failure** |
| unmeasured rate | `unmeasured / N` | reported separately; never a failure |
| certification_rate | `verified / (verified + rejected)`, else `null` | harness-native diagnostic only; the authoritative **ground-truth precision** is defined in `benchmark/protocol/metrics.md` |
| cost per case | mean of `llm_tokens` / `guest_seconds` / `rounds` over fixtures with `cost.json` | fixtures without a cost record are excluded from the mean and counted as `cost unmeasured` |

## 3. Rejected classification

`reject_reason` is one of:

- `certificate` — V4-static-certificate failed;
- `cases` — V2-valid-behaviour or V3-invalid-response failed;
- `criteria:<ids>` — any other failing criteria.

## 4. Run protocol

1. The corpus manifest lists every fixture with the SHA-256 of its frozen inputs
   (`contract.json`, `fixture-manifest.json`, `vuln.elf`, `cases/cases.json`) and is
   committed to the repository.
2. A git tag is created **before** the run that produced any published numbers;
   numbers are always quoted with the tag.
3. The A-line runs on its own branch and never touches the acceptance PR (#113).
4. Cost schema (optional per-fixture `cost.json`):
   `{"llm_tokens": int, "guest_seconds": float, "rounds": int}`.

## 5. Scope of each metric by line

- **A-line (controlled corpus, ground truth available):** all five metrics.
- **B-line (real corpus, no independent ground truth):** repair rate, unsupported
  rate, unmeasured rate, cost per case. Precision is **not** reported for B-line.
