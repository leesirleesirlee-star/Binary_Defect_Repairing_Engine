# S3 Experience Memory v1: episodic store, feature retrieval and three-arm comparison (2026-12-14)

S3 adds an experience-memory layer on top of the S2 blind track and evaluates
it in **two experiments covering three memory modes** (this is NOT a single
unified same-condition three-arm randomised trial):

- **Experiment A** (held-out, same runner/model/limits): Baseline (no memory)
  vs Defect-class Memory (cross-case hints).
- **Experiment B** (training cases): Case Memory replay (deterministic, zero AI)
  compared with the historical S2 baseline of those same training cases
  (different run time / arm construction; see notes below).

Scope note: the memory prompt hooks are integrated into the S2 blind track
(run_blind_track.py / blind_localise.py); Case Memory replay is executed by
run_s3_experiment.py. **The S1.2 GUI/API live flow is not modified by this
change**; wiring memory into the live flow is future work.

The three memory modes are:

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
| repair attempts | 7 | 6 | -1 |
| guest verifications (attempts that actually reached guest) | 6 | 6 | **0** |
| localisation tokens | 36,374 | 42,102 | +5,728 |
| repair tokens | 66,317 | 74,195 | +7,878 |
| total tokens | 102,691 | 116,297 | +13,606 (+13.2 %) |
| negative transfer cases | - | 0 | - |

Guest counting: an attempt counts as a guest verification only when it actually
entered U.guest_verify (the attempt record carries guest_executed=true or, for
legacy records, a non-null verdict). In the baseline arm
juliet-cwe125-CWE129_fscanf-01 attempt 1 was rejected by the engine (stub code
35 bytes > contract max_stub_bytes 33) before any guest run, so the baseline has
**7 repair attempts but 6 guest verifications**. In the memory arm the argv
saving (2 attempts / 2 guest -> 1 / 1) is offset by cwe125 fscanf where both
memory attempts reached the guest (2 attempts / 2 guest vs baseline 2 / 1):
**total guest verifications are unchanged (6 -> 6)**; memory reduces repair
attempts by 1 and one case drops from 2 repair attempts to 1.

Per held-out case:

| case | baseline | memory | transfer |
|---|---|---|---|
| cwe476-null-deref-argv-01 | top-1 miss (store 0x401206; truth load 0x4011f6 rank 3); repair rejected (2 attempts / 2 guest) | **top-1 hit 0x4011f6; repair verified on attempt 1** (1 attempt / 1 guest); atoms [branch_error_block] only (adapted to argv stdout NULL-GUARDED / empty stderr) | changed top-1, top-1 gained, repair gained; tokens 28,710 -> 19,815; attempts 2 -> 1; guest 2 -> 1 |
| juliet-cwe121-CWE129_fscanf-01 | top-1 hit; repair verified (1 attempt / 1 guest) | same top-1; repair verified (1 attempt / 1 guest) | no change |
| juliet-cwe122-c_CWE129_fscanf-01 | top-1 hit; repair rejected (2 attempts / 2 guest; oracle invalid-100) | same top-1; repair rejected (2 attempts / 2 guest) | no change (memory cost +6,810 tokens) |
| juliet-cwe125-CWE129_fscanf-01 | top-1 miss (over-read 0x4012c3; truth index load 0x4012be rank 2); attempt 1 engine-rejected (no guest), attempt 2 guest-rejected -> 2 attempts / 1 guest | same top-1 / same outcome; both attempts reached guest -> 2 attempts / 2 guest | no change to outcome; memory cost +15,403 tokens; guest +1 (this offsets argv's -1) |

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

| case | baseline tokens (S2 evidence) | memory replay tokens | baseline AI calls -> memory | baseline guest -> memory | replay verified | compliance |
|---|---|---|---|---|---|---|
| cwe476-null-deref-stderr-01 | 20,524 | **0** | 2 -> 0 | 1 -> 1 | yes | compliant, rebuilt identical |
| juliet-cwe121-CWE129_fgets-01 | 18,117 | **0** | 2 -> 0 | 1 -> 1 | yes | compliant, rebuilt identical |
| total | **38,641** | **0** | 4 -> 0 | 2 -> 2 | 2/2 vs 2/2 | - |

Verified rate is unchanged (2/2) while 38,641 tokens and 4 baseline AI calls
(1 localisation + 1 repair authoring per case) are saved; guest verification
still runs (1 per replay; 2 -> 2, unchanged) and the oracle remains the verdict
writer. Baseline values come from the S2 evidence of the same training cases;
they are historical comparisons, not a same-session arm run. No case-memory lookup is allowed without a matching contract
hash; failure episodes never provide case memory.

## Review fixes (S3.1)

1. **Guest verification counting fixed.** Guest verifications are no longer
   derived from the attempt count. Attempt records carry guest_executed (true
   only after U.guest_verify is actually invoked); engine/schema/compliance
   rejections stay false, and legacy records count only attempts with a
   non-null verdict. compare_arms reports repair attempts and guest
   verifications separately, per case and in total. Corrected Experiment A:
   baseline 7 attempts / **6** guest; memory 6 attempts / **6** guest; delta
   guest **0** (previously misreported as 7 -> 6).
2. **Memory-file loader enforces isolation (fail closed).** New
   validate_memory_snapshot requires: kind/schema_version; train_cases list
   with no duplicates; non-empty episodes; episode_count consistency; every
   episode case_id in train_cases; no duplicate episode case ids; every
   train_case has an episode; train_cases disjoint from the current evaluation
   cases; episodes disjoint from evaluation cases. run_blind_track.py validates
   --memory-file against its --cases at load time and run_s3_experiment.py
   validates the built snapshot against the held-out eval cases. A contaminated
   snapshot (held-out episode / overlap / duplicate / missing episode / count
   mismatch) is rejected; tests cover each case.
3. **Test additions:** guest-vs-attempt synthetic arms (engine rejection
   without guest, legacy vs explicit flags), episode guest/AI counts,
   snapshot-contamination/malformed tests, and source checks that both runners
   call the snapshot validator. 9 S3 host tests pass; S3 evidence was
   regenerated (memory snapshot, Case Memory replay, s3-summary) with corrected
   guest/AI counts; baseline/memory arm AI outputs are unchanged (no re-run of
   the AI arms was needed because the fix is in guest counting/reporting and
   loader validation).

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
  on three cross-program cases are reported as measured. Guest cost is
  unchanged (6 -> 6); repair attempts drop 7 -> 6.
- **Experiment design:** Experiment A is the controlled held-out comparison
  (Baseline vs Defect-class Memory, same session/runner/model/limits);
  Experiment B compares training-case Case Memory replay against the historical
  S2 baseline of the same training cases (different run, no baseline re-run in
  this session). It is not a unified same-condition three-arm RCT.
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
  failure-driven exploration budget, more held-out cases and sealed split;
  wiring memory into the S1.2 live flow remains future work.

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
