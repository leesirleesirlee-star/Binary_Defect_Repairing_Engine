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
| 1 | 10 | skip-nop5, literalize-inplace-call-rewrite, literalize-inplace-window | - |

Final end-to-end verified: **0/10** ()

Accepted mechanisms: none

Rejected (gate): literalize-inplace-call-rewrite, literalize-inplace-window, skip-nop5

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
