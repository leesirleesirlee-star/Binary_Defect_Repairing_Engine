# B-line benchmark sweep

Frozen measurement rules: `benchmark/protocol/metrics.md` (protocol v1) +
`benchmark/protocol/reconciliation-pr119.md` section 3 (B-line buckets).

| run field | value |
|---|---|
| corpus roots | benchmark/b-line/cases, benchmark/b-line/cases-cve |
| cases run | 46 |
| as_of (pinned) | 2026-12-13T00:00:00Z |
| git commit | 40d9c1e1fd70dd5dd04d64390095715f13f3de61 |
| harness | benchmark/b-line/tools/run_bline_case.py (ad9186f8654b9a4e99afdbbd4dddd4f92daeb07cbc4aa4482748e814b281bcc5) |
| guest | {"kernel": "6.8.0-149-generic", "limactl": "limactl", "machine": "aarch64", "python": "3.12.3", "uname_s": "Linux", "valgrind": "valgrind-3.22.0", "vm": "binaryrepair"} |
| sanitizer mode | native-rebuild |
| planner | auto |
| live provider | {"key_available": true, "key_source": "/Users/huageorge/Desktop/\u4e8c\u8fdb\u52362/var/assistant.key", "live_plan_application": "not_wired", "model_env": null, "reason": "scripts/auto_repair.py is the deterministic template path (it records a prompt sha256 but makes no provider call); the only wired live-plan path (scripts/run_auto.py --planner live) needs a fixture CrashContextV1 and is not applicable to an arbitrary real-ELF corpus case; per-case llm_tokens therefore stays null (never estimated)"} |
| cases manifest | benchmark/b-line/cases/manifest.json (c49db70302c5e86d3bde4ab7945cf19c063b58ad92e921ce66f2ce7471909327) counts={"supported": 16, "total": 41, "unsupported": 25} |

## Buckets

| bucket | count | rate |
|---|---|---|
| verified | 0 | 0.0 (repair_rate = 0/46) |
| rejected | 0 | failure count only; not a rate |
| unsupported | 46 | unsupported_rate = 1.0 (46/46) |
| unmeasured | 0 | unmeasured_rate = 0.0 (0/46) |

Precision is **not reported** for B-line by protocol.

## Cost (three components, never merged)

| component | measured cases | mean per case | total |
|---|---|---|---|
| llm_tokens | 0 | None | None |
| guest_seconds | 46 | 0.527 | 24.24 |
| rounds | 46 | 0.0 | - |

## Verdict distribution

| verdict | count |
|---|---|
| verified_against_stated_criteria | 0 |
| rejected | 0 |
| unverified | 0 |
| unsupported | 0 |
| error | 0 |
| verified | 0 |
| no_verdict | 46 |

## Rejected classification (only outcome rejected)

| category | count |
|---|---|
| certificate | 0 |
| cases | 0 |
| criteria | 0 |
| compile | 0 |

## Unsupported (single-listed, never a failure)

- 25x Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, so a CaseSetV1 valid case (an input that does not reach bad()) cannot be constructed honestly; the case set is not frozen.
- 2x auto_repair refused: cannot derive roles for fprintf@plt: no role signature for callee 'fprintf@plt'
- 1x auto_repair refused: cannot derive roles for printf@plt: no role signature for callee 'printf@plt'
- 1x auto_repair refused: cannot derive roles for snprintf@plt: no role signature for callee 'snprintf@plt'
- 1x auto_repair refused: cannot derive roles for vfprintf@plt: no role signature for callee 'vfprintf@plt'
- 1x auto_repair refused: cannot derive roles for vprintf@plt: no role signature for callee 'vprintf@plt'
- 2x auto_repair refused: no patchable CALL could be selected from the report
- 1x not frozen as cases. The defect is a race-condition authorization bypass, not a memory-safety crash; there is no crash oracle and the target is a DBus service, not a CLI ELF.
- 1x not frozen as cases. The defect is not a memory-safety bug in the engine's supported classes; there is no crash oracle.
- 1x not frozen as cases. The defect is real and the PoC is MIT-licensed, but the target is a multi-threaded network daemon and the required server stack is not available in the guest; no crash/CLI oracle can be frozen.
- 1x not frozen as cases. Two independent blockers: target ELF shape, and an execution-environment blocker that prevents full PoC reproduction in this guest. Evidence below is measured, not estimated.
- 1x sanitizer report did not route: no vendored C source for a native-aarch64 rebuild (the real-CVE target source is fetched by build.sh at build time and is not vendored), and a real x86_64 valgrind cannot run on this aarch64 guest (measured: qemu-x86_64 + valgrind-amd64 aborts with an internal MAPERR SIGSEGV); sanitizer evidence for this real-CVE target is deferred to a cloud x86_64 runner
- 8x sanitizer report did not route: sanitizer report did not match a known error kind


Breakdown by stage: repair=8, sanitizer=9, scope=29

## Unmeasured (unverified + error + no_verdict)

- none

## Per-case results

| case | corpus | class | sanitizer | outcome | verdict | candidate_sha256 | verdict_sha256 | guest s |
|---|---|---|---|---|---|---|---|---|
| CVE-2019-7304 | cve | None | - | unsupported | - | - | - | 0.0 |
| CVE-2021-3156 | cve | heap-buffer-overflow | unsupported:no vendored C source for a native-aarch64 rebuild (the real-CVE target source is fetched by build.sh at build time and is not vendored), and a real x86_64 valgrind cannot run on this aarch64 guest (measured: qemu-x86_64 + valgrind-amd64 aborts with an internal MAPERR SIGSEGV); sanitizer evidence for this real-CVE target is deferred to a cloud x86_64 runner | unsupported | - | - | - | 0.436 |
| CVE-2021-3560 | cve | None | - | unsupported | - | - | - | 0.0 |
| CVE-2021-4034 | cve | None | - | unsupported | - | - | - | 0.0 |
| CVE-2021-44142 | cve | None | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-CWE129_fgets-01 | juliet | stack-buffer-overflow | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.857 |
| juliet-cwe121-CWE129_fscanf-01 | juliet | stack-buffer-overflow | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.666 |
| juliet-cwe121-CWE129_large-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-char_type_overrun_memcpy-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-char_type_overrun_memmove-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-dest_char_declare_cpy-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-src_char_declare_cpy-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-c_CWE129_fgets-01 | juliet | heap-buffer-overflow | routed | unsupported | - | - | - | 0.68 |
| juliet-cwe122-c_CWE129_fscanf-01 | juliet | heap-buffer-overflow | routed | unsupported | - | - | - | 0.658 |
| juliet-cwe122-c_dest_char_cpy-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-c_src_char_cpy-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-char_type_overrun_memcpy-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-char_type_overrun_memmove-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-sizeof_struct-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-CWE129_fgets-01 | juliet | buffer-over-read | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.652 |
| juliet-cwe125-CWE129_fscanf-01 | juliet | buffer-over-read | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.65 |
| juliet-cwe125-CWE170_char_strncpy-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-char_alloca_loop-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-char_declare_loop-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-char_declare_memcpy-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-malloc_char_memmove-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe134-char_console_fprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 2.879 |
| juliet-cwe134-char_console_printf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 1.73 |
| juliet-cwe134-char_console_snprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 2.91 |
| juliet-cwe134-char_console_vfprintf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.623 |
| juliet-cwe134-char_console_vprintf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.668 |
| juliet-cwe134-char_environment_fprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 2.811 |
| juliet-cwe134-char_environment_printf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 2.841 |
| juliet-cwe134-char_environment_snprintf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 1.729 |
| juliet-cwe134-char_environment_vfprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 1.72 |
| juliet-cwe134-char_environment_vprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 1.73 |
| juliet-cwe416-malloc_free_char-01 | juliet | use-after-free | - | unsupported | - | - | - | 0.0 |
| juliet-cwe416-malloc_free_int-01 | juliet | use-after-free | - | unsupported | - | - | - | 0.0 |
| juliet-cwe416-malloc_free_long-01 | juliet | use-after-free | - | unsupported | - | - | - | 0.0 |
| juliet-cwe416-malloc_free_struct-01 | juliet | use-after-free | - | unsupported | - | - | - | 0.0 |
| juliet-cwe416-return_freed_ptr-01 | juliet | use-after-free | - | unsupported | - | - | - | 0.0 |
| juliet-cwe476-char-01 | juliet | null-pointer-dereference | - | unsupported | - | - | - | 0.0 |
| juliet-cwe476-deref_after_check-01 | juliet | null-pointer-dereference | - | unsupported | - | - | - | 0.0 |
| juliet-cwe476-int-01 | juliet | null-pointer-dereference | - | unsupported | - | - | - | 0.0 |
| juliet-cwe476-null_check_after_deref-01 | juliet | null-pointer-dereference | - | unsupported | - | - | - | 0.0 |
| juliet-cwe476-struct-01 | juliet | null-pointer-dereference | - | unsupported | - | - | - | 0.0 |

## Corpus errors (excluded from every metric, never silently dropped)

- none

## Not prepared (single-listed, no prepared case; never counted)

- none

## Limitations

- Scope: the prepared B-line external corpus only (selected Juliet cases + a prepared real-CVE subset). No claim about arbitrary binaries, whole-program correctness or other corpora follows.
- B-line precision is not reported: real-corpus cases do not carry the independent measured ground truth the protocol would require (reconciliation-pr119 section 3.2).
- verified means the frozen CaseSetV1 case-oracle accepted the candidate observations for this case set; it is not a proof of whole-program correctness or security.
- Sanitizer evidence provenance is recorded per case. On this aarch64 guest the native-x86_64 path cannot run real valgrind (measured), so the default fallback is a real native-aarch64 valgrind report of the same C source and trigger; the repair target stays the x86_64 ELF. Cloud x86_64 valgrind runs are the authoritative follow-up.
- unsupported cases are single-listed with their reasons and never counted as failures; compile-stage failures carry no verdict and land in unmeasured with a stage diagnostic.
- cost is reported as three measured components; llm_tokens is null when no real provider call produced a candidate (the offline deterministic-template path is never called a model repair).
- The macOS host never executes an ELF; execution happens only inside the Lima guest.

Generated by benchmark/b-line/tools/run_bline_sweep.py (sha256 e2aff5e0e6b6e19049f8711e27f454d95d1ea68cfc1c546df1369108d3e6fa0e).

---

## Live rerun (T-D, generality batch)

The same frozen corpus was re-run through the adapted live tool; the record
is [LIVE.md](LIVE.md) and [live/summary.json](live/summary.json), never merged
into the template buckets above.

- Coverage: 12 of the 17 runnable cases (10 printf-family juliet + 1 fscanf
  index + CVE-2021-3156); the other 5 index cases are shape-homologous to the
  fscanf case and were not re-run.
- Measured provider cost: 547332 tokens over 10 cases (model `deepseek-flash`); per-case tokens and prompt_sha256 are in
  each live case cost.json.
- Live buckets: {"rejected": 10, "total": 12, "unmeasured": 0, "unsupported": 2, "verified": 0}.
  Every live attempt fails before candidate bytes exist: the Juliet targets
  have no RX zero cave for the redirect-to-cave encoder, the fscanf store
  site has no wired non-call apply path, and CVE-2021-3156 yields no defect
  site/class. These are named blockers, not repairs.

## Before/after (#161)

See [BEFORE-AFTER.md](BEFORE-AFTER.md) for the full table. Summary:
the template bucket is unchanged (0 verified / 46 unsupported, split 29
scope + 9 sanitizer + 8 repair-shape) and the live outcome buckets are
unchanged (0 verified / 10 rejected / 2 unsupported). What moved is the live
authoring path (the model now emits the closed mechanism action
`literalize_format`) and the measured live token cost. No verified row exists in
either path, so no repair claim is made and no guest verification applies.
unsupported remains single-listed and is never counted as a failure.

---

## In-place literalize live re-run (task-29/task-30)

**Refreeze 前（历史）**：10 个 format-string live case 经 in-place fallback（无 RX cave）真实 provider 重跑，case-oracle 结果 **3/7/0**（3 case-oracle 一致 / 7 rejected：4 个 frozen-newline 期望不符 + 3 个 defect-site clone 不符），586987 tokens、0 schema retry。历史数字，不改写。Detail: live/inplace-2026-12-13/INPLACE.md。

---

## Final re-verification after corpus refreeze (task-31)

**Refreeze 后（cases-only 驱动比对）**：同一批 provider plans 在 refrozen CaseSetV1 上重放，10/10 candidates 的观测与 refrozen 期望在 case oracle 下一致（0 rejected / 0 unsupported，4 candidates rebuilt、6 reused，**0 new provider calls/tokens**）。**本语料未产出契约裁决（verified_against_stated_criteria）**：该 10/10 是 cases-only 一致性结果，不是产品级 guest-verified 修复声明，也不是 A/B gate 结论。Evidence: [live/inplace-2026-12-13/cases-refrozen/REFROZEN.json](live/inplace-2026-12-13/cases-refrozen/REFROZEN.json)；corpus refreeze evidence sha256: a921e9a0467b3cfa53716e05f4db5995f9c8eaca71fb407547148bc08d8ea087，含每例 candidate_expectation_derivation（rule / guest 实测 valid sink 输出 / invalid original 观测 / expected bytes+sha256 / 与 frozen 比对）。
