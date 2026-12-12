# Protocol reconciliation with PR #119 (final, after 0ec2833)

- **Status:** resolved. The captain aligned the two #123 implementations in
  0ec2833: benchmark/protocol/metrics.md (protocol v1, frozen and executed on
  PR #127, with first-run evidence) is the A-line metric authority; the M1
  docs/plan/19-benchmark-metrics.md remains as design rationale and defers to
  the frozen protocol where they differ.
- The A-line recorded run is unchanged by this alignment; no ELF is re-run.

## 1. Final naming

| Concept | Canonical name | Formula | Home |
|---|---|---|---|
| headline number | repair rate | verified / N (unsupported + unmeasured stay in denominator) | both docs, identical |
| separate, never a failure | unsupported rate | unsupported / N | both docs, identical |
| separate, never a failure | unmeasured rate | unmeasured / N; unmeasured = unverified + error + no_verdict | both docs, identical after mapping |
| ground-truth precision | precision | verified-and-conforms / verified-and-measurable (independent check of frozen case expectations) | benchmark/protocol/metrics.md (authoritative; A-line only) |
| harness-native diagnostic | certification_rate | verified / (verified + rejected), else null | scripts/run_benchmark.py (M1, PR #119) |
| cost | cost per case | mean of llm_tokens / guest_seconds / rounds over fixtures with cost.json; fixtures without a record = cost unmeasured | docs/plan/19 (PR #119); A-line composite 3.486 is display-only |
| verdict-level reject reason | reject_reason | certificate (V4) / cases (V2/V3) / criteria:<ids> | both; compile-stage failures carry no verdict and map to unmeasured with a stage diagnostic |

A-line run under this naming: repair_rate 1.0 (60/60), unsupported_rate 0.0,
unmeasured_rate 0.0 (0 unverified + 0 error + 0 no_verdict), precision 1.0
(60/60 ground-truth conforming), certification_rate 1.0 (60/(60+0)), cost
components tokens 0 / guest 2.486 s / rounds 1.0 (composite 3.486 display only).

## 2. Merge-order note

PR #119's doc now cites benchmark/protocol/metrics.md, which exists on the
PR #127 branch. Either order merges cleanly (the link resolves once both land);
to avoid a temporarily dangling reference, land PR #127 first or merge both in
one review pass.

## 3. B-line rules carried over

1. Canonical buckets: verified / rejected / unsupported / unmeasured.
2. precision is not reported for B-line; certification_rate may be shown as a
   harness diagnostic, never as the authority.
3. Per-fixture cost.json (llm_tokens / guest_seconds / rounds) is mandatory for
   the live path; A-line offline templates stay tokens = 0.
4. Model attribution is mandatory for any live run (see the B-line execution
   checklist): model id, prompt sha256 and tokens per case; a model change
   requires a new tag and re-run of both lines.
