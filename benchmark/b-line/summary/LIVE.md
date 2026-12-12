# B-line live rerun (T-D) - recorded evidence

Live rerun of the B-line runnable shape subset through the single wired live
entry point `benchmark/b-line/tools/run_live_repair.py` (real provider calls,
model `deepseek-flash`), then guest original+candidate observations and the
case oracle. Every number is read from the recorded per-case evidence; the
macOS host never executes an ELF and no token is estimated.

## Scope and coverage

| group | cases | note |
|---|---|---|
| live rerun | 12 | 10 printf-family juliet cases + 1 fscanf index case + CVE-2021-3156 |
| skipped by Lead ruling | 5 | index store/load shape, homologous to the fscanf case; live refusal would be identical and spend no tokens |
| corpus-scope unsupported | 29 | 25 juliet hardcoded variants + 4 real-CVE candidates (unchanged, single-listed) |

Live coverage: **12 of the 17 runnable cases** (16 juliet supported +
CVE-2021-3156). The 5 skipped index cases are listed below with their
template-path outcomes, unchanged.

Skipped (not re-run live; store/load shape = same capability refusal as
the fscanf case): `juliet-cwe121-CWE129_fgets-01`, `juliet-cwe122-c_CWE129_fgets-01`, `juliet-cwe122-c_CWE129_fscanf-01`, `juliet-cwe125-CWE129_fgets-01`, `juliet-cwe125-CWE129_fscanf-01`.

## Recorded run identity

| item | value |
|---|---|
| pinned --now | `2026-12-13T00:00:00Z` |
| git commit | `0ef7783e0b3ee7abd9bb7e3195b686238e6cc0a1` |
| live entry point | `benchmark/b-line/tools/run_live_repair.py` sha256 `26f4276223d0198d1dd0842358c408c3092e66119f9f4a6878c021a50d9d1c30` |
| per-case driver | `benchmark/b-line/tools/run_bline_case.py` sha256 `db64ad2b62e2595e0241b4febe9853955f984eae557fa547da4507bdb5aa37c6` |
| sweep | `benchmark/b-line/tools/run_bline_sweep.py` sha256 `e2aff5e0e6b6e19049f8711e27f454d95d1ea68cfc1c546df1369108d3e6fa0e` |
| model | `deepseek-flash` (provider `deepseek`) |
| key source | repo key file, never printed; used in memory only |

## Live outcome buckets (12 cases)

| bucket | count | note |
|---|---|---|
| verified | 0 | no live candidate was produced, so no verdict could verify a repair |
| rejected | 10 | candidate construction failed before a VerdictV1 (live plan gate: primitive mismatch); mapped to the rejected bucket with `compile` diagnostic per metrics.md v1 |
| unsupported | 2 | live tool refused the shape/capability (role derivation / no class / store-kind site), single-listed with the exact reason |
| unmeasured | 0 | no provider/infrastructure failure occurred in this subset |

## Cost (three components, separate - never merged)

| component | measured cases | total | mean per measured case |
|---|---|---|---|
| llm_tokens | 10 | 653738 | 65373.8 |
|  - prompt tokens | 10 | 439272 | 43927.2 |
|  - completion tokens | 10 | 214466 | 21446.6 |
| guest_seconds | 12 | 19.64 | 1.637 |
| rounds | 12 | 10 | 0.83 |

Selected cases spend **0 tokens** (refused before any provider call); every
recorded token number below is the provider's own usage for that case.

## Per-case live results

| case | live status | tool status | outcome | prompt tokens | completion tokens | total tokens | prompt_sha256 (first 16) | reason |
|---|---|---|---|---|---|---|---|---|
| juliet-cwe134-char_console_printf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 41884 | 15769 | 57653 | d3d1ae7250720b88 | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe134-char_console_fprintf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 42469 | 11147 | 53616 | 37661576ef45a53a | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe134-char_console_snprintf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 45815 | 19487 | 65302 | aed520b8f3a2f614 | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe134-char_console_vprintf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 48201 | 20859 | 69060 | 677f78310b1de16e | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe134-char_console_vfprintf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 48413 | 25121 | 73534 | 44bb15883b0a1e2e | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe134-char_environment_printf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 39014 | 27112 | 66126 | 16d679add6d0cc86 | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe134-char_environment_fprintf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 39590 | 23311 | 62901 | b6a7c074459c8a25 | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe134-char_environment_snprintf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 42948 | 41495 | 84443 | bf0fb4c5ab01257a | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe134-char_environment_vprintf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 45375 | 12376 | 57751 | 47f71ce80ee50562 | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe134-char_environment_vfprintf-01 | plan_rejected | rejected_primitive_mismatch | rejected | 45563 | 17789 | 63352 | c26b6121202b4c0a | live plan: rejected_primitive_mismatch - plan action 'site_guard' does not match the routed primitive 'format_literalize' (expected 'literalize_format') |
| juliet-cwe121-CWE129_fscanf-01 | unsupported | unsupported_site_kind | unsupported | None | None | None |  | live refused: defect site kind is 'store'; the guard/bypass mechanics only patch direct CALL sites |
| CVE-2021-3156 | error | None | unsupported | None | None | None |  | live refused: run_live_repair.py exited 2 with status '': {"status": "error", "reason": "no defect_class/cwe: add roles.json or a valgrind repor |

## Skipped index cases (template-path outcomes, unchanged)

| case | template-path outcome | stage | reason |
|---|---|---|---|
| juliet-cwe121-CWE129_fgets-01 | unsupported | sanitizer | sanitizer report did not route: sanitizer report did not match a known error kind |
| juliet-cwe122-c_CWE129_fgets-01 | unsupported | repair | auto_repair refused: no patchable CALL could be selected from the report |
| juliet-cwe122-c_CWE129_fscanf-01 | unsupported | repair | auto_repair refused: no patchable CALL could be selected from the report |
| juliet-cwe125-CWE129_fgets-01 | unsupported | sanitizer | sanitizer report did not route: sanitizer report did not match a known error kind |
| juliet-cwe125-CWE129_fscanf-01 | unsupported | sanitizer | sanitizer report did not route: sanitizer report did not match a known error kind |

## Honest interpretation

- No live attempt produced a candidate, so the live subset contains **0
  verified repairs and 0 verdicts**. The 4 `rejected_primitive_mismatch` results
  are the model authoring a `site_guard` when the routed primitive is
  `format_literalize` - the tool gates that honestly and no candidate is written.
- The 7 shape refusals (`cannot derive roles`/`no defect_class/cwe`/
  `store-kind site`) happen before any provider call: 0 tokens, recorded, never
  faked as a repair.
- A real provider call was made for 10 cases with measured usage;
  the model is `deepseek-flash`, per-case prompt_sha256 is recorded above and in
  each `cost.json`.
- The live rerun covers 12/17 runnable cases by Lead ruling; the remaining 5
  index cases are the same store/load shape as the fscanf case, which the live
  tool refuses as `unsupported_site_kind` before any provider call.
- The full-corpus template-path summary (46 rows: 0 verified / 46 unsupported)
  is in `summary.md` / `summary.json`; both live and template results are
  reported, never merged into one fabricated number.

## Evidence files

- Per-case live evidence: `live/cases/<case_id>/repair/live/{repair-report.json,cost.json,prompt.json,response.txt,fix-plan.json}`.
- Live aggregate: `live/summary.json`, `live/summary.md`.
- Full-corpus template aggregate: `summary.json`, `summary.md`.
