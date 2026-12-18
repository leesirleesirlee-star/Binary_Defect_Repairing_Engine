# B-line before/after re-measurement (#161) - generality batch

Same frozen B-line corpus, re-run after the generality batch (3 closed
mechanisms, predicate-IR guard DSL, literalize_format replace). **Only measured
numbers are reported; no delta is assumed.**

## What changed between the two measurements

| item | before | after |
|---|---|---|
| base commit | `0ef7783e0b3ee7abd9bb7e3195b686238e6cc0a1` | `40d9c1e1fd70dd5dd04d64390095715f13f3de61` (generality batch 40d9c1e) |
| per-case driver sha256 | `db64ad2b62e2595e0241b4febe9853955f984eae557fa547da4507bdb5aa37c6` | `ad9186f8654b9a4e99afdbbd4dddd4f92daeb07cbc4aa4482748e814b281bcc5` |
| sweep sha256 | `e2aff5e0e6b6e19049f8711e27f454d95d1ea68cfc1c546df1369108d3e6fa0e` | `e2aff5e0e6b6e19049f8711e27f454d95d1ea68cfc1c546df1369108d3e6fa0e` |
| live tool sha256 | (committed baseline) | `54e06ccc1947d0d5d3293612278ed42760ede9609250120079547ec16d87f2b8` |
| corpus manifest | `c49db70302c5e86d3bde4ab7945cf19c063b58ad92e921ce66f2ce7471909327` | same file (frozen corpus unchanged) |
| cases-cve SHA256SUMS | `010c341369a18ca13b2978c7ecba8cdf35d3dbb2ec7c0cb3ff366498fe999ef2` | same file |
| pinned --now | `2026-12-13T00:00:00Z` | `2026-12-13T00:00:00Z` |

## Template path - 46 prepared cases

| bucket | before | after |
|---|---|---|
| verified | 0 | 0 |
| rejected | 0 | 0 |
| unsupported | 46 | 46 |
| unmeasured | 0 | 0 |
| total | 46 | 46 |
| unsupported by stage | `{"repair": 8, "sanitizer": 9, "scope": 29}` | `{"repair": 8, "sanitizer": 9, "scope": 29}` |
| guest_seconds total | 20.342 | 24.24 |

**Measured result: the template bucket did not move.** 0 verified /
0 rejected / 46 unsupported in both runs (stage split identical). This is
not an improvement and is not reported as one. Open blockers for this
bucket:

- The B-line template path still drives the legacy `scripts/auto_repair.py`,
  which this batch did not migrate to the 3-mechanism/predicate-IR path;
  it still refuses the 8 repair-shape cases (printf-family role signatures,
  no patchable CALL) and the sanitizer/router-unchanged splits stay 29
  scope + 9 sanitizer + 8 repair.
- Sanitizer evidence class: the local aarch64 guest still cannot run real
  x86-64 valgrind (same blocker as the baseline); the policy is unchanged.
- No candidate/verdict is produced, so no guest verification applies to this
  path in either run (nothing is claimed as fixed).

## Live path - 12 of 17 runnable cases

| metric | before | after |
|---|---|---|
| verified | 0 | 0 |
| rejected | 10 | 10 |
| unsupported | 2 | 2 |
| unmeasured | 0 | 0 |
| llm_tokens measured cases | 10 | 10 |
| llm_tokens total | 653738 | 547332 |
| llm_tokens mean per measured case | 65373.8 | 54733.2 |
| guest_seconds total | 19.64 | 24.482 |
| rounds mean | 0.833 | 0.833 |
| live tool statuses | `{"error": 1, "rejected_primitive_mismatch": 10, "unsupported_site_kind": 1}` | `{"apply_failed": 9, "error": 1, "rejected_plan_invalid": 1, "unsupported_site_kind": 1}` |

Live coverage in both runs: 10 printf-family juliet cases + 1 fscanf index
case + CVE-2021-3156; the other 5 index cases are shape-homologous to the
fscanf case and were not re-run (Lead ruling, 0 tokens).

**Measured result: the live outcome buckets did not move either**
(0 verified / 10 rejected / 2 unsupported in both runs). What moved is the
authoring path and the cost, and that is reported as such:

- The previous run's 10 rejections were `rejected_primitive_mismatch` (the
  model authored `site_guard` where the legacy per-class primitive table expected
  `literalize_format`). After the adaptation the sanitizer/router mechanism is
  `replace` and the prompt asks for the closed action. The corrected reading is:
  10 provider-called cases; 9 recorded the expected action and stopped for lack of
  an applicable patch site; 1 produced no valid plan. Action mismatch down from 10
  to 0; verified still 0/12.
- The remaining failure for the nine applicable plans is binary shape, not
  vocabulary: those Juliet targets have **no RX zero cave** (`inspect_elf` status
  `needs_cave`), and the redirect-to-cave encoders (guard and replace) require
  one, so `apply_failed: no RX zero cave candidate` is recorded per case. The
  tenth provider-called case produced no valid plan (`rejected_plan_invalid`).
  This is the named open blocker for the live rejected bucket.
- The fscanf index case is still `unsupported_site_kind` (store site; the non-call
  instruction-guard apply path is not wired into the live driver) and
  CVE-2021-3156 still yields no defect site/class; both spend 0 tokens and are
  single-listed unsupported, never failures.
- Cost moved as a measured quantity only: 547332 tokens after vs
  653738 before across 10 provider-called cases.

## Guest-verification statement

There is **no verified row in either path**, so no repair claim is made and
no guest verification applies. If a future run produces a candidate, the
driver executes original+candidate in the Lima guest and only the case oracle
can mark it verified; a static pass alone would never be reported as verified.

## Unsupported (single-listed, never a failure)

- Template: 46 unsupported (29 scope + 9 sanitizer + 8 repair-shape) in both
  runs; each carries its own reason in `summary.json`.
- Live: 2 unsupported (fscanf index store site, CVE-2021-3156) in both runs.

## Evidence

| artefact | sha256 |
|---|---|
| before template summary.json | `31e2217def88f45e90a4cc08ab8910d2aa842bebafea06cd5875c7df07b6920b` |
| before live summary.json | `8943a4b6349745026c764d10633cf7aad285572869e9bfa594039d575b86b048` |
| after template summary.json | `1ec85d674e41947314557af005de28d5db03cd94da4c4f6b3f202dbb618a1955` |
| after live summary.json | `a8629e094426bf476984b5c8c0bb46ab8475b71956267a713732457f2e923b3b` |

Commands used (V = venv python, run from the worktree):

```bash
V=/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python
"$V" benchmark/b-line/tools/run_bline_sweep.py --out benchmark/b-line/summary/2026-12-13-generality --sanitizer-mode native-rebuild --planner auto --now 2026-12-13T00:00:00Z
# live: same 12-case subset and driver, --planner live, provider key injected as
# DEEPSEEK_API_KEY for the subprocess only (decoded in memory from the BRKEY0 file)
```

## Incremental re-run: in-place literalize fallback + schema retry (task-29/task-30)

Two numbers, two scopes - never merged:

| stage | scope | result |
|---|---|---|
| refreeze 前（历史，2026-12-13 in-place 初跑） | 10 format-string live cases, real provider calls | **3 case-oracle-consistent / 7 rejected / 0 unsupported** (586987 tokens, 0 schema retry) |
| refreeze 后（本 run，0 new provider calls） | 同 10 cases 的 candidates 对 refrozen CaseSetV1 期望 | **10 / 10 case-oracle-consistent / 0 rejected / 0 unsupported** |

The 3/7/0 row is historical and is not rewritten: the 7 rejections were traced to the
frozen corpus (4 console expected_candidate newline semantics, 3+1 defect-site clone
selection), fixed upstream in the refreeze, and the same provider plans were re-applied
with 0 new tokens. The 10/10 row is a **cases-only driver comparison**: candidate
observations were compared against the refrozen CaseSetV1 expectations by the case oracle.

**Third number (evolve closed loop, #36/#213):** the autonomous mechanism-space loop
over the same 10 cases, with the gate as the only acceptance authority, accepted two
mechanisms in 3 rounds and reached end-to-end verified **8/10** (the two vfprintf cases
were honestly rejected: the provable calling convention needs a 15-byte window and the
site has 13 bytes). Evidence: docs/plan/evidence/evolve-corpus-run-2026-12-13/.

**No contract verdict was produced by this corpus.** In particular no
verified_against_stated_criteria verdict exists for any B-line case here; this is a
frozen-corpus consistency result, not a product-level guest-verified repair claim and not
an A/B gate result. Evidence:

| artefact | value |
|---|---|
| refrozen re-run | live/inplace-2026-12-13/cases-refrozen/REFROZEN.json |
| corpus refreeze evidence | benchmark/b-line/cases/_evidence/guest-verification-2026-12-13-refreeze.json sha256 a921e9a0467b3cfa53716e05f4db5995f9c8eaca71fb407547148bc08d8ea087 |
| per-case derivation | every CWE-134 case carries candidate_expectation_derivation (rule, guest-measured valid sink output, invalid original observation, expected bytes + sha256, frozen comparison) |

The 7 earlier rejections were not claimed as fixes: they were corpus-side defects, fixed
upstream and re-checked against the refrozen expectations. The 10/10 rows are case-oracle
consistent, cases-only.
