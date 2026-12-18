# B-line live rerun - generality batch (2026-12-13)

Re-measurement of the same frozen B-line corpus through the adapted live
tool after the generality batch (3 mechanisms + predicate-IR prompt +
literalize replace). Provider calls are real (`deepseek-flash`); the
BRKEY0 key was decoded in memory and injected as `DEEPSEEK_API_KEY` for
the subprocess only - never written to disk, logged, or committed.

## Run identity

| item | value |
|---|---|
| pinned --now | `2026-12-13T00:00:00Z` |
| per-case driver sha256 | `ad9186f8654b9a4e99afdbbd4dddd4f92daeb07cbc4aa4482748e814b281bcc5` |
| live tool sha256 | `54e06ccc1947d0d5d3293612278ed42760ede9609250120079547ec16d87f2b8` |
| sweep sha256 | `e2aff5e0e6b6e19049f8711e27f454d95d1ea68cfc1c546df1369108d3e6fa0e` |
| coverage | 12 of 17 runnable cases (10 printf-family juliet + 1 fscanf index + CVE-2021-3156); the other 5 index cases are shape-homologous to the fscanf case and were not re-run (Lead ruling) |

## Live buckets

| bucket | count |
|---|---|
| verified | 0 |
| rejected | 10 |
| unsupported | 2 |
| unmeasured | 0 |

## Cost (three components, separate)

| component | measured cases | total | mean per measured case |
|---|---|---|---|
| llm_tokens | 10 | 547332 | 54733.2 |
|  - prompt tokens | 10 | 439582 | 43958.2 |
|  - completion tokens | 10 | 107750 | 10775.0 |
| guest_seconds | 12 | 24.482 | 2.04 |
| rounds | 12 | - | 0.833 |

Live attempt status counts: `{"apply_failed": 9, "error": 1, "plan_rejected": 1, "unsupported": 1}`.

## Per-case results

| case | mechanism | expected action | plan action | live status | outcome | tokens | reason / detail |
|---|---|---|---|---|---|---|---|
| juliet-cwe134-char_console_printf-01 | replace | literalize_format | literalize_format | apply_failed | rejected | 54753 | no RX zero cave candidate for the replace redirect |
| juliet-cwe134-char_console_fprintf-01 | replace | literalize_format | literalize_format | apply_failed | rejected | 51049 | no RX zero cave candidate for the replace redirect |
| juliet-cwe134-char_console_snprintf-01 | replace | literalize_format | literalize_format | apply_failed | rejected | 54452 | no RX zero cave candidate for the replace redirect |
| juliet-cwe134-char_console_vprintf-01 | replace | literalize_format | literalize_format | apply_failed | rejected | 57058 | no RX zero cave candidate for the replace redirect |
| juliet-cwe134-char_console_vfprintf-01 | replace | literalize_format | None | plan_rejected | rejected | 60106 | provider response is not a FixPlanV3 |
| juliet-cwe134-char_environment_printf-01 | replace | literalize_format | literalize_format | apply_failed | rejected | 47309 | no RX zero cave candidate for the replace redirect |
| juliet-cwe134-char_environment_fprintf-01 | replace | literalize_format | literalize_format | apply_failed | rejected | 51936 | no RX zero cave candidate for the replace redirect |
| juliet-cwe134-char_environment_snprintf-01 | replace | literalize_format | literalize_format | apply_failed | rejected | 53923 | no RX zero cave candidate for the replace redirect |
| juliet-cwe134-char_environment_vprintf-01 | replace | literalize_format | literalize_format | apply_failed | rejected | 61852 | no RX zero cave candidate for the replace redirect |
| juliet-cwe134-char_environment_vfprintf-01 | replace | literalize_format | literalize_format | apply_failed | rejected | 54894 | no RX zero cave candidate for the replace redirect |
| juliet-cwe121-CWE129_fscanf-01 | None | None | None | unsupported | unsupported | None | defect site kind is 'store'; this live tool only patches direct CALL sites - the non-call instruction-guard apply path exists in pipeline.repair.apply_plan but  |
| CVE-2021-3156 | None | None | None | error | unsupported | None | run_live_repair.py exited 2 with status '': {"status": "error", "reason": "no defect_class/cwe: add roles.json or a valgrind report"} |

## Honest reading

- **No candidate was produced in this batch, so there is no verified repair
  and no verdict.** Every live attempt fails before candidate bytes exist;
  nothing is invented.
- The vocabulary/authoring adaptation improved plan authoring, but not
  uniformly: 10 provider-called cases; 9 recorded the expected action and stopped
  for lack of an applicable patch site; 1 produced no valid plan. Action mismatch
  down from 10 to 0; verified still 0/12.
- The remaining failure for the nine applicable plans is binary shape, not
  vocabulary: the nine Juliet targets have **no RX zero cave** (inspect_elf
  status `needs_cave`), and the redirect-to-cave encoder needs one, so the
  replace stub cannot be injected into these ELFs as compiled. The tenth
  provider-called case produced no valid plan (`rejected_plan_invalid`).
  Recorded as open blockers, not as a repair.
- The fscanf index case is refused before the provider (`unsupported_site_kind`):
  its defect site is a store, and the non-call instruction-guard apply path is
  not wired into the live driver yet (0 tokens). CVE-2021-3156 is refused the
  same as before (no defect site/class derived; 0 tokens).
- unsupported stays its own column and is never counted as a failure;
  rejected here is a candidate-construction failure (compile diagnostic), not a
  verifier rejection.

## Evidence

- Per-case live evidence: `live/cases/<case_id>/repair/live/{repair-report.json,cost.json,prompt.json,response.txt,fix-plan.json}`.
- Live aggregate: `live/summary.json`, `live/summary.md`.
- Full-corpus template aggregate in this dated directory: `summary.json`, `summary.md`.
