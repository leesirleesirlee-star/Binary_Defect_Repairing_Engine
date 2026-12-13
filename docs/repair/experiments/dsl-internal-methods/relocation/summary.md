evidence-level: static-only
# relocation

tag: `exp/dsl-relocation-2026-12-13`

- single-pass correct: 10/20
- two-pass correct: 20/20
- passes: {'single': 1, 'two': 2}
- certificate: unsupported: relocation is a compiler-internal algorithm, not a V4 artifact

Gate is recorded in `gate-result.json`; all rows are unmeasured, so
acceptance is only a no-regression/contamination check.

This is an internal implementation recommendation, not an M1 route decision.
