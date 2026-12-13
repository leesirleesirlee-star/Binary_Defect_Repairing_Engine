evidence-level: static-only
# jump-encoding

tag: `exp/dsl-jump-2026-12-13`

- adaptive target correctness: 20/20
- byte savings (all cases): 59
- long-jump C0 parity (long cases only): 5/5
- nested fragments: 5; nested long-jump parity 5/5
- certificate: unsupported: fragment has no generic V4 certificate

Gate is recorded in `gate-result.json`; all rows are unmeasured, so
acceptance is only a no-regression/contamination check.

This is an internal implementation recommendation, not an M1 route decision.
