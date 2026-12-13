# Evolve gate acceptance: in-place literalize (no RX cave) breakthrough

Mode: **replayed frozen acceptance run**. Inputs are committed case-results;
no provider call and no ELF execution happen in this replay.

| metric | baseline | candidate |
|---|---|---|
| end-to-end verified | 0/10 | 10/10 |

Baseline = pre-in-place live records (all rejected). Candidate = in-place
re-verification on the refrozen CWE-134 corpus (all verified). Both are
cited by path and per-case SHA-256 in gate-result.json; the candidate
case-results are reused from the refrozen run, not copied.

## Gate (only acceptance authority)

- skill: skill-inplace-literalize-no-cave-replace (proposal propose-4e5ed2fa470fb687)
- mechanism origin: engineering proposal (in-place window rewrite + call-target
  rewrite, task-29/task-30); deterministic writer for the replay; the gate
  alone accepts or rejects
- split: sorted case ids; first 6 = fit (proposer/sweep), last 4 = held-out gate suite
- **held-out gate cases (n=4):** juliet-cwe134-char_environment_printf-01, juliet-cwe134-char_environment_snprintf-01, juliet-cwe134-char_environment_vfprintf-01, juliet-cwe134-char_environment_vprintf-01
- held-out verified rate: 0.0 -> 1.0
- paired Cliff's delta: **1.0**
- bootstrap CI (2000 reps, seed 139, alpha 0.05): **[1.0, 1.0]**
- per-class min sample: 4 (uncontrolled-format-string n=4)
- minimum-improvement: {"required_cases": 4, "required_rate": 1.0, "gained_cases": 4, "rate_delta": 1.0, "satisfied": true}
- mandatory fit failures pass; gate accepted: **True**

| class | n | delta | ci_lower | ci_upper |
|---|---|---|---|---|
| uncontrolled-format-string | 4 | 1.0 | 1.0 | 1.0 |

## Ledger injection

- ledger revision: 1
- active skill: ['skill-inplace-literalize-no-cave-replace']
- in-place mechanism commit: 90f334de3ab20ea74b44a868b8890a3d6847e3e0 (feat(repair): literalize in-place (window rewrite + call-target rewrite, no RX cave) with 8-check certificate (#150 follow-up, captain e2e))
- mechanism branch: feat/inplace-literalize-repair (sibling branch; not yet an ancestor of this evidence branch)
- frozen 10/10 evidence commit: 0ab67f19898d3cc753e7fde3b924704fce5db14a
- artifact hashes: [{"path": "pipeline/repair/literalize.py", "commit": "90f334de3ab20ea74b44a868b8890a3d6847e3e0", "blob_sha256": "666ef60d30e498fe118541d13c0a21dcadde127b786decbf3e1dd87a047680ba"}, {"path": "pipeline/repair/apply_plan.py", "commit": "90f334de3ab20ea74b44a868b8890a3d6847e3e0", "blob_sha256": "ca359365cad66d7cd06f716af04365d95c08059d6139e49e3c538916656a76de"}, {"path": "tests/repair/test_literalize.py", "commit": "90f334de3ab20ea74b44a868b8890a3d6847e3e0", "blob_sha256": "f952046045a6790e1f60eb23cbe6df341ea8993001b08aafaa6ba8a118067713"}]

## Scope caveat

This acceptance covers the *mechanism-level* in-place fallback on the
refrozen CWE-134 corpus: the 10/10 verified numbers are the frozen
case-oracle verdicts already committed by the in-place re-verification run.
The replay makes no new claim beyond those hashes: 0 provider calls, 0 ELF
executions, and no corpus edits. The two never-supported classes (real-CVE
heap/stack cases outside the format-string corpus) are unchanged and are
not part of this population.

## Reproduce

    V=$(ls -d /Users/huageorge/Desktop/AI*/binary-repair-gui/.venv/bin/python)
    cd /tmp/generality-wt
    ${V} scripts/evolve_bline_inplace_e2e.py

The evidence directory is self-checking via SHA256SUMS.
