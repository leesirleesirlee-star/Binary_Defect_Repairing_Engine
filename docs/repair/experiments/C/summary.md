evidence-level: static-only
# Experiment C — static-only

tag: `exp/C-2026-12-13`

No ELF was executed. No `verified`/`rejected` verdict is claimed; static
rows are `unsupported` or `unmeasured` only.

## C: dispatch strategy comparison

- changed cases: 0

| strategy | mechanism counts |
|---|---|
| baseline | `{'site_guard': 40, 'bypass_call': 10, 'literalize_format': 10}` |
| candidate | `{'site_guard': 40, 'bypass_call': 10, 'literalize_format': 10}` |

The two strategies choose the same closed mechanism for every A-line row;
static-only data cannot establish a repair-rate difference.

## Gate

The gate was evaluated with the frozen held-out split; because every row is
`unmeasured`, its acceptance is only a no-regression/contamination check, not
evidence of repair performance.

Evidence: `docs/repair/experiments/C/`

This is data and a recommendation input, not an M1 route decision.
