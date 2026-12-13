evidence-level: static-only
# Experiment B — static-only

tag: `exp/B-2026-12-13`

No ELF was executed. No `verified`/`rejected` verdict is claimed; static
rows are `unsupported` or `unmeasured` only.

## B: role-consumption diagnostic

- frozen FindingV3 roles available: 10
- missing frozen finding: 50

| role binding | count |
|---|---:|
| `destination=rdi` | 10 |

This is input for M4's #152 work; it makes no per-callee or per-class lookup.

## Gate

The gate was evaluated with the frozen held-out split; because every row is
`unmeasured`, its acceptance is only a no-regression/contamination check, not
evidence of repair performance.

Evidence: `docs/repair/experiments/B/`

This is data and a recommendation input, not an M1 route decision.
