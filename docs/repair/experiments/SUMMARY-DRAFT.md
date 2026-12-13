# DSL route experiments — summary draft

**Status: draft for M1; not a decision.**

evidence-level: static-only

| experiment | evidence | tag |
|---|---|---|
| A: DSL vs stubs | `docs/repair/experiments/A` | `exp/A-2026-12-13` |
| B: role consumption | `docs/repair/experiments/B` | `exp/B-2026-12-13` |
| C: dispatch strategy | `docs/repair/experiments/C` | `exp/C-2026-12-13` |

## Bucket distributions

| experiment | verified | rejected | unsupported | unmeasured |
|---|---:|---:|---:|---:|
| A | 0 | 0 | 20 | 40 |
| B | 0 | 0 | 0 | 60 |
| C | 0 | 0 | 0 | 60 |

No verified or rejected row exists in this static-only run. `unsupported`
is reported inside A as a DSL-path limitation, not counted as failure.

## Metrics (static-only; no cost.json in A-line)

| experiment | repair rate | unsupported rate | unmeasured rate | certification_rate | cost |
|---|---:|---:|---:|---:|---|
| A | 0.000 | 0.333 | 0.667 | null | unmeasured |
| B | 0.000 | 0.000 | 1.000 | null | unmeasured |
| C | 0.000 | 0.000 | 1.000 | null | unmeasured |

## Recommendations (not decisions)

- A: the DSL path shows byte parity on the 30 length/null cases; bypass and
  literalize remain engine-owned degenerate actions and are not authored guards.
- B: only 10/60 A-line cases carry a frozen FindingV3 role binding; M1 should
  request the missing findings rather than infer roles in repair.
- C: both dispatch strategies choose the same closed mechanism on A-line;
  do not claim a repair-rate improvement from this data.

## Gate

All three gate evaluations are recorded in their evidence directories. Because
every row is unmeasured, gate acceptance only means no regression/contamination
on the frozen held-out list, not a performance claim.

## Evidence

- A: `docs/repair/experiments/A/` — manifest, baseline, candidate,
  heldout, gate-result, ledger, parity, summary.
- B: `docs/repair/experiments/B/` — manifest, baseline, candidate,
  heldout, gate-result, ledger, role-consumption-report, summary.
- C: `docs/repair/experiments/C/` — manifest, baseline, candidate,
  heldout, gate-result, ledger, dispatch, summary.

Final route choice is M1's; this file is a draft pending confirmation.
