# Autonomous mechanism-space corpus evolve loop (task-36)

Mode: real closed loop over the frozen CWE-134 corpus (10 cases). Host
never executes an ELF; every original/candidate observation is produced by
the Lima guest and the case oracle. Zero provider calls. Inputs are only
the frozen corpus and its frozen fix-plans.

## System prior (honest scope)

The mechanism vocabulary is the fixed mutation-operator set (system prior,
not learned): guard-redirect-stub, skip-nop5, literalize-stub, literalize-inplace-window, literalize-inplace-call-rewrite.
The loop autonomously ranks/applies operators and the gate autonomously
accepts/rejects; no human edits a round outcome.

## Result

| round | failures | attempted mechanisms | accepted |
|---|---|---|---|
| 1 | 10 | skip-nop5, literalize-inplace-window | literalize-inplace-window |
| 2 | 4 | skip-nop5, literalize-inplace-call-rewrite | literalize-inplace-call-rewrite |
| 3 | 2 | skip-nop5, literalize-inplace-call-rewrite | - |

Final end-to-end verified: **8/10** (juliet-cwe134-char_console_fprintf-01, juliet-cwe134-char_console_printf-01, juliet-cwe134-char_console_snprintf-01, juliet-cwe134-char_console_vprintf-01, juliet-cwe134-char_environment_fprintf-01, juliet-cwe134-char_environment_printf-01, juliet-cwe134-char_environment_snprintf-01, juliet-cwe134-char_environment_vprintf-01)

Accepted mechanisms: literalize-inplace-window, literalize-inplace-call-rewrite

Rejected (gate): literalize-inplace-call-rewrite, skip-nop5

## Honest notes

- The loop is deterministic replayable: same frozen inputs + same guest
  produce the same trajectory/evidence hashes.
- The gate is the only acceptance authority; rejected operators are
  recorded with their full gate payloads in gate-result.json and their
  revision in ledger.json.
- Operators whose input (authored guard source / FixPlanV2 bypass plan) is
  absent from the frozen corpus fail closed as apply_error; no answer is
  invented to make them pass.
- Split is fixed before the loop: fit cases juliet-cwe134-char_console_fprintf-01, juliet-cwe134-char_console_printf-01, juliet-cwe134-char_console_snprintf-01, juliet-cwe134-char_console_vfprintf-01, juliet-cwe134-char_console_vprintf-01, juliet-cwe134-char_environment_fprintf-01; held-out juliet-cwe134-char_environment_printf-01, juliet-cwe134-char_environment_snprintf-01, juliet-cwe134-char_environment_vfprintf-01, juliet-cwe134-char_environment_vprintf-01.
- The verified count is what the guest/case-oracle measured on this run;
  if the corpus lacks a later refreeze, in-place operators may verify only
  a subset and the loop reports that subset, never a fabricated 10/10.

## Reproduce

    V=$(ls -d /Users/huageorge/Desktop/AI*/binary-repair-gui/.venv/bin/python)
    cd /tmp/inplace-repair-wt
    ${V} scripts/evolve_corpus_run.py


## Final gate decision (positive run)

The gate (paired holdout effect size + minimum-improvement rule + no-regression)
accepted two mechanisms; ledger final revision is 6:

| round | mechanism | holdout verified rate | delta | CI | min-improvement | accepted |
|---|---|---|---|---|---|---|
| 1 | literalize-inplace-window | 0.0 -> 0.5 | 0.5 | [0.0, 1.0] | gained 2 / rate 0.5 | yes |
| 2 | literalize-inplace-call-rewrite | 0.5 -> 0.75 | 0.25 | [0.0, 0.75] | gained 1 / rate 0.25 | yes |

Bootstrap: 2000 seeded replicates, seed 139, alpha 0.05, per-class minimum
sample 4 (uncontrolled-format-string); no regression in any round; skip-nop5
was proposed each round and rejected every time with "no measurable improvement"
(its authored FixPlanV2 input is absent from the frozen corpus, so it never
produces a candidate; the gate correctly refuses).

## The two honest rejections (vfprintf x2)

The final 8/10 is not hidden failure: juliet-cwe134-char_console_vfprintf-01
and juliet-cwe134-char_environment_vfprintf-01 remain end-to-end unverified
because the #206 proof discipline cannot decode-prove the refrozen 13-byte
form: the provable fprintf convention needs 15 bytes (rsi=constant,
rdx=data, rdi=stream preserved) while the site window is 13 bytes; the
refrozen 13-byte shape routes data through an indirect va_list and cannot be
proved by decoding. Per the captain ruling, increasing the window or copying
that unproven shape is refused: the two cases stay honestly rejected, which
is the correct answer to "would this still hold on another binary?".

## Positive + negative evidence (both retained)

- positive run: this directory (trajectory.json, gate-result.json, ledger.json,
  summary.md, README.md, SHA256SUMS; final 8/10, ledger revision 6).
- real negative run (0/10, all three mechanisms gate-rejected) preserved
  unchanged at docs/plan/evidence/evolve-corpus-run-2026-12-13-negative/
  with its own SHA256SUMS (self-checked).
