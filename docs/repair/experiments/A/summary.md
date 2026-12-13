evidence-level: static-only
# Experiment A — static-only

tag: `exp/A-2026-12-13`

No ELF was executed. No `verified`/`rejected` verdict is claimed; static
rows are `unsupported` or `unmeasured` only.

## A: DSL vs handwritten stubs

- cases: 60
- parity: 30
- byte-divergence: 0
- DSL-unsupported: 20
- not applicable to stubs: 10

| static result | count |
|---|---:|
| `dsl-unsupported` | 20 |
| `not_applicable` | 10 |
| `parity` | 30 |

## Gate

The gate was evaluated with the frozen held-out split; because every row is
`unmeasured`, its acceptance is only a no-regression/contamination check, not
evidence of repair performance.

Evidence: `docs/repair/experiments/A/`

This is data and a recommendation input, not an M1 route decision.
