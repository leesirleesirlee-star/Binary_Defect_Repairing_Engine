# S3 Experience Memory v1: episodic store, feature retrieval and three-arm comparison (2026-12-14)

S3 adds an experience-memory layer on top of the S2 blind track and S1.2 live
flow, and measures it with three controlled arms on the same model, case set and
runner limits:

- **Baseline** - no memory: blind localisation + blind repair without history
  replay and without memory hints.
- **Case Memory** - deterministic replay of the accepted Strategy Artifact of
  the *same case* under the *same contract hash* (engine -> independent
  compliance -> guest -> frozen oracle; zero AI calls/tokens).
- **Defect-class Memory** - episodes from **other (training)** cases retrieved
  by features (same binary_sha256 +3, same defect_class +2, same cwe +1, same
  target_function +1; retrieval requires same defect class or same binary) and
  injected as bounded hints into the localiser and repair prompts. Hints carry
  accepted sites/strategies and failure attributions, always with a usage rule:
  the current binary/contract/cases stay authoritative.

Memory snapshot = 4 **training** episodes built from the S2 evidence:
`cwe476-null-deref-stderr-01` (accepted), `juliet-cwe121-CWE129_fgets-01`
(accepted), `juliet-cwe122-c_CWE129_fgets-01` (repair_rejected failure
attribution), `juliet-cwe125-CWE129_fgets-01` (localisation_miss attribution).
The 4 **held-out** evaluation cases never enter the memory snapshot
(`held_out_cases_in_memory=false`, `train_eval_disjoint=true`):
`cwe476-null-deref-argv-01`, `juliet-cwe121-CWE129_fscanf-01`,
`juliet-cwe122-c_CWE129_fscanf-01`, `juliet-cwe125-CWE129_fscanf-01`.

## Experiment A - held-out cross-case (Baseline vs Defect-class Memory)

Command: `python benchmark/b-line/tools/run_s3_experiment.py --out <dir>`
(each arm: `run_blind_track.py --cases <4 held-out> --repair-cases all
--max-localise-attempts 2 --max-repair-attempts 2`; memory arm additionally
`--memory-file memory.json --memory-k 2`).

| metric | Baseline | Defect-class Memory | delta |
|---|---|---|---|
| localisation top-1 | 2/4 | 3/4 | **+1** |
| localisation top-3 | 4/4 | 4/4 | 0 |
| repair accepted (oracle + compliance) | 1/4 | 2/4 | **+1** (rate +25 pts) |
| repair attempts / guest verifications | 7 / 7 | 6 / 6 | -1 / -1 |
| localisation tokens | 36,374 | 42,102 | +5,728 |
| repair tokens | 66,317 | 74,195 | +7,878 |
| total tokens | 102,691 | 116,297 | +13,606 (+13.2 %) |
| negative transfer cases | - | 0 | - |

Per held-out case:

| case | baseline | memory | transfer |
|---|---|---|---|
| cwe476-null-deref-argv-01 | top-1 miss (store 0x401206; truth load 0x4011f6 rank 3); repair rejected (2 attempts) | **top-1 hit 0x4011f6; repair verified on attempt 1**; atoms [branch_error_block] only (adapted to argv stdout NULL-GUARDED / empty stderr) | changed top-1, top-1 gained, repair gained; tokens 28,710 -> 19,815; guest 2 -> 1 |
| juliet-cwe121-CWE129_fscanf-01 | top-1 hit; repair verified (1 attempt) | same top-1; repair verified | no change |
| juliet-cwe122-c_CWE129_fscanf-01 | top-1 hit; repair rejected (oracle invalid-100) | same top-1; repair rejected | no change (memory cost +6,810 tokens) |
| juliet-cwe125-CWE129_fscanf-01 | top-1 miss (over-read 0x4012c3; truth index load 0x4012be rank 2); repair rejected | same top-1 / same outcome | no change (memory cost +15,403 tokens) |

The only behavioural gain is the same-binary cross-contract transfer: the
argv case shares the binary with the training stderr episode (score 7:
same binary + class + cwe + function). The memory hint supplied the accepted
load site 0x4011f6 and the branch-to-error-block pattern; the localiser moved
the truth load to top-1 and the repair author correctly dropped the stderr
diagnostic (different contract) and used `branch_error_block` only, verified
on the first attempt. Cross-program records for CWE-121/122/125 did **not**
change top-1 or the repair outcome in this sample, and their hints increased
token usage; there was no negative transfer (no lost top-1 hit, no lost
accepted repair).

## Experiment B - within-case Case Memory replay

Saved accepted Strategy Artifacts for the training cases were replayed
deterministically (current contract hash lookup required; engine site_override
-> independent compliance 32 checks + rebuild -> guest -> frozen oracle):

| case | baseline tokens (S2 evidence) | memory replay tokens | AI calls | replay verified | compliance |
|---|---|---|---|---|---|
| cwe476-null-deref-stderr-01 | 20,524 | **0** | 0 | yes | compliant, rebuilt identical |
| juliet-cwe121-CWE129_fgets-01 | 18,117 | **0** | 0 | yes | compliant, rebuilt identical |
| total | **38,641** | **0** | 0 vs 2 | 2/2 vs 2/2 | - |

Verified rate is unchanged (2/2) while 38,641 tokens and 2 authoring AI calls
are saved; guest verification still runs (1 per replay) and the oracle remains
the verdict writer. No case-memory lookup is allowed without a matching contract
hash; failure episodes never provide case memory.

## Controls and honest boundary

- **Held-out discipline:** training and evaluation cases are disjoint; the
  evaluation cases are never in `memory.json`; memory is built only from the
  four training cases' S2 evidence. This is a small local holdout, **not** a
  sealed holdout; the same 7-binary frozen corpus is used, so this is not a
  cross-program generalisation claim.
- **Same conditions:** one model (deepseek-flash), same runner and attempt
  limits (2/2), same held-out case set, baseline arm has no memory hints and no
  history replay; memory arm uses only retrieved training episodes + the same
  code path.
- **n is tiny:** 4 held-out cases, one localisation answer per case per arm.
  The +1 top-1 / +1 repair gain is a single-case same-binary transfer, not a
  statistical claim; the +13.2 % token cost increase and the zero improvement
  on three cross-program cases are reported as measured.
- **Memory construction uses training truth** (site, truth rank) for failure
  attribution; held-out truth is never placed in `memory.json` or in hints.
- **Hints are not overrides:** localisation output is still validated against
  the current candidate table; repair still uses the current contract/cases and
  the frozen oracle; verdicts are never read from memory.
- **Scope:** episodic memory + feature retrieval + prompt hints + deterministic
  case replay; no weights are trained, no self-promotion, no prompt/skill
  mutation (S4), no population archive (S5).
- **Next (S3.2 / S4 candidates):** stronger feature retrieval (instruction/
  operand-pattern similarity), context-aware hint budgeting (only inject hints
  when contract/binary similarity exceeds a threshold or when baseline failed),
  failure-driven exploration budget, more held-out cases and sealed split.

## Files

- `s3-summary.json`: full experiment report (memory metadata, Experiment A
  comparison + per-case, Experiment B totals, controls).
- `memory.json`: the 4-episode training snapshot (held-out cases absent).
- `arms/baseline/`, `arms/memory/`: arm summaries, per-case localisation.json,
  repair-result.json, localise/repair prompts and responses, accepted artifacts
  (candidate, strategy-artifact, strategy-manifest, compliance, verdict).
- `case-memory-replay.json` + `case-memory/<case>/`: deterministic replay
  results and artifacts.
- Code: `benchmark/b-line/tools/experience_memory.py`,
  `run_s3_experiment.py`; memory hooks in `run_blind_track.py` /
  `blind_localise.py`; tests `tests/test_s3_memory.py` (7 host tests).
