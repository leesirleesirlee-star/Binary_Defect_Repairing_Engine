# DSL internal method experiments - decision reference

This directory records three static-only A/B experiments over DSL compiler
internals. It is data and a recommendation input; **M1 owns the route
decision**. Nothing here modifies production code, schemas or the public apply
interfaces.

## Recommended selections (for M1's use, not binding)

| Experiment | Baseline | Candidate | Recommendation |
|---|---|---|---|
| jump encoding | fixed rel32 | adaptive rel8/rel32 | Adaptive saves 59 bytes across the 20 fragments; the five dedicated long cases keep 5/5 C0 parity, and the five nested fragments keep 5/5 on their rel32 parts. Prototype it for new guards only, keep fixed rel32 for existing call-site emission. |
| relocation | single pass | two pass | Two-pass resolves 20/20 (single-pass 10/20 on forward labels). Keep the current fixup-then-resolve design. |
| role binding | shallow substitution | deep input validation | Deep validation accepts 10/10 frozen roles and rejects 4/4 malformed maps. It is repair-side input validation, not a substitute for M4's semantic role derivation (#152). |

## Task mapping

- #157: adaptive jump encoding prototype and two-pass relocation selection.
- #152: deep role validation as a repair-side consumer recommendation only.
- #150 literalize_format: not in scope of these compiler-internal experiments.

## Caveats

- evidence-level: static-only; no ELF executed; no verdict claimed.
- Jump/relocation fragments have no generic V4 artifact, so their certificate
  is `unsupported`, not `rejected`, and never counted as failure.
- Gate rows are `unmeasured`; gate acceptance is only a no-regression and
  no-contamination check, not a repair-rate result.
- Role sample is the 10 A-line overread fixtures that carry a frozen
  FindingV3-style role binding; the other 50 A-line fixtures have no frozen
  finding.

## Evidence and tags

- Evidence: `docs/repair/experiments/dsl-internal-methods/`
- Tags: `exp/dsl-jump-2026-12-13`, `exp/dsl-relocation-2026-12-13`,
  `exp/dsl-role-2026-12-13`
