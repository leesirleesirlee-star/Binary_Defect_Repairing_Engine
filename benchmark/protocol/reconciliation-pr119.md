# Protocol reconciliation with PR #119 (M1 canonical benchmark metrics)

- **Status:** Lead crosswalk. The recorded A-line run stays bound to protocol v1
  (benchmark/protocol/metrics.md, frozen before the run). This document maps that
  protocol to the canonical metric definitions in docs/plan/19-benchmark-metrics.md
  (PR #119, owner M1) and records the normalization decisions for the B-line run.
- **Trigger:** captain review 2026-12-12: PR #119 (M1 harness + canonical doc) and
  PR #127 (A-line corpus + sweep harness) are two implementations of the same
  issue #123; the formulas must be reconciled before either PR is merged.
- **Verdict of the comparison:** no contradiction on the headline numbers; three
  presentation-level differences need one canonical spelling. No ELF is re-run
  to reconcile this document (it maps the already recorded run).

## 1. Identical definitions (no change needed)

| Metric | Canonical (PR #119) | A-line v1 (PR #127) |
|---|---|---|
| repair rate | verified / N, unsupported and unmeasured stay in the denominator | identical (frozen as verified/total) |
| unsupported rate | unsupported / N, single-listed, never a failure | identical |
| corpus manifest | per-case SHA-256 of contract / fixture manifest / vuln.elf / cases | identical |
| tag before run | tag created before numbers are published | identical (a-line-corpus-2026-12-12) |
| branch isolation | A-line runs on its own branch, never PR #113 | identical |
| precision scope | A-line only; never reported for B-line | identical |
| verdict-level reject reasons | certificate (V4) / cases (V2/V3) / criteria:ids | certificate / cases / compile diagnostics (compile carries no verdict) |

## 2. Differences and one canonical mapping

| Topic | Canonical (PR #119) | A-line v1 (PR #127) | Mapping decision |
|---|---|---|---|
| unmeasured | unmeasured = total - scored (no VerdictV1); unmeasured rate reported | unverified / error / no_verdict reported as separate outcomes | unmeasured = unverified + error + no_verdict. A-line run: 0 unmeasured, so no number changes |
| precision | verified / (verified + rejected), else null | ground-truth conformance = verified-and-conforms / verified-and-measurable | different questions; keep canonical name precision = certified share of decided repairs; the A-line v1 number is renamed ground_truth_conformance in the crosswalk. A-line run: both 1.0 (0 rejected) |
| cost | mean of llm_tokens / guest_seconds / rounds over fixtures with cost.json; fixtures without a record are cost unmeasured | composite tokens + guest_seconds + round_trips over eligible cases | report components canonically (A-line: tokens 0, guest 2.486 s, round trips 1.0; composite 3.486 is a display convenience only). B-line must write per-fixture cost.json |
| rejected classification detail | certificate / cases / criteria:ids only | extra compile stage diagnostics | compile-stage failure has no verdict, so canonically it is unmeasured with a diagnostic stage; keep the diagnostic text but do not count it as a reject reason |
| live cost | per-run llm_tokens from the live path | A-line tokens = 0 (offline templates) | A-line cost must never be presented as live cost. Reference live evidence: G5-LIVE-AI first run total_tokens 9,459 (prompt 8,280 + completion 1,179) per docs/plan/evidence/live-ai-2026-12-12/audit-records-3-runs.json; the captain quotes roughly 9.5k tokens per run |

## 3. Decisions for the B-line run

1. Emit canonical buckets: verified / rejected / unsupported / unmeasured.
2. Report repair rate, unsupported rate, unmeasured rate and the three cost
   components; precision is not reported for B-line.
3. Per-fixture cost.json with llm_tokens / guest_seconds / rounds is mandatory for
   the live path; fixtures without it are counted cost-unmeasured.
4. Keep the A-line v1 report immutable; its addendum maps v1 rows to the canonical
   buckets above.
5. Merge order proposal: land PR #119 first as the canonical metric spec, then
   PR #127 as the A-line implementation that cites it (this document is the
   crosswalk; no formula in the recorded run changes).
