# 23. Generality path: 3 mechanisms, one guard DSL, no per-class primitives

> **HISTORICAL BASELINE — not the current strategy space.** This document
> records the closed three-mechanism baseline that remains useful as a
> comparison and as the `FixPlanV3` closed path. Plan
> [31 — Open Strategy Evolution](31-open-strategy-evolution.md) adds the
> declarative Strategy Artifact and composed strategies; its S1/S1.1 evidence is
> the active direction. See [33](33-generality-progress-reset.md) for current
> state and denominators.

- Status: Proposed (authored by M2 under captain direction; M1 review = PR review)
- Date: 2026-12-13
- Supersedes: the rejected "one primitive per defect class" idea (see issues #150/#152/#162)

## 1. The three closed mechanisms

FixPlanV3.action is closed at exactly three mechanisms:

| mechanism | meaning | routes |
|---|---|---|
| guard | insert a site guard whose predicate the AI writes in the one guard DSL | length, null, overflow, division, uninitialised, ... (all memory-safety and value-predicate classes) |
| skip | bypass the dangerous callee at the site | UAF / double-free (bypass_call) |
| replace | replace the user-controlled argument at the site with a constant | format-string (literalize_format) |

The sanitizer error kind is kept as *context* passed to the AI; it is never a
dispatch key into a pre-built per-class predicate.

## 2. The one guard DSL: predicate IR

- A guard plan is an intent over semantic operands + six relations
  (lt/le/eq/ne/ge/gt) + and/or/not + reject/accept.
- Operand/role derivation comes from instruction semantics at the defect site
  (registers, memory forms, displaced replay), not from a function-name table.
- No arithmetic_guard / divisor_guard / init_guard primitives exist;
  they are site_guard with a different predicate the AI writes.
- The encoder (compile_guard_intent) maps the predicate IR to bytes
  deterministically (byte parity tests). Memory-safety guards stay
  byte-identical for existing fixtures.

## 3. End-to-end predicate IR (#169, coupled steps)

1. ai/prompt.py asks the model for a predicate-IR intent (not dsl-v1 assembly).
2. FixPlanV3.guard.language -> "intent"; guard.source holds the predicate IR.
3. apply_* calls compile_guard_intent with the plan operand map + parameters.
4. asm64 register-vs-register cmp (39 /r) is a dependency (separate PR).

## 4. Replace mechanism: literalize_format (#150)

- Replace the user-controlled format argument at the site with a constant.
- V4 certificate proves the replace shape; deterministic encoding; guest-verified.

## 5. Fixture-residue purge (#163)

- No strcpy, 32-byte, 31/32-byte constant in the active pipeline path.
- The frozen v1 builder is isolated as legacy, not read by the autonomous path.

## 6. Measurement (#161)

- Baseline is committed (benchmark/b-line/summary/): template 0/46 unsupported
  (scope 29 + sanitizer 9 + repair-shape 8); live 0/10/2 with 653,738 tokens.
- After the upgrades land: re-run template + live against the same frozen
  corpus, record a before/after table (per path verified/rejected/unsupported
  + live cost), name every bucket that did not move with its still-open
  blocker, and never claim a fix without the re-measured number. Any verified
  is guest-verified. unsupported stays its own column, never a failure.
