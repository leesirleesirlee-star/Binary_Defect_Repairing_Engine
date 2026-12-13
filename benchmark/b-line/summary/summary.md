# B-line benchmark sweep

Frozen measurement rules: `benchmark/protocol/metrics.md` (protocol v1) +
`benchmark/protocol/reconciliation-pr119.md` section 3 (B-line buckets).

| run field | value |
|---|---|
| corpus roots | benchmark/b-line/cases, benchmark/b-line/cases-cve |
| cases run | 46 |
| as_of (pinned) | 2026-12-13T00:00:00Z |
| git commit | 0ef7783e0b3ee7abd9bb7e3195b686238e6cc0a1 |
| harness | benchmark/b-line/tools/run_bline_case.py (db64ad2b62e2595e0241b4febe9853955f984eae557fa547da4507bdb5aa37c6) |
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
| guest_seconds | 46 | 0.442 | 20.342 |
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
| CVE-2021-3156 | cve | heap-buffer-overflow | unsupported:no vendored C source for a native-aarch64 rebuild (the real-CVE target source is fetched by build.sh at build time and is not vendored), and a real x86_64 valgrind cannot run on this aarch64 guest (measured: qemu-x86_64 + valgrind-amd64 aborts with an internal MAPERR SIGSEGV); sanitizer evidence for this real-CVE target is deferred to a cloud x86_64 runner | unsupported | - | - | - | 0.299 |
| CVE-2021-3560 | cve | None | - | unsupported | - | - | - | 0.0 |
| CVE-2021-4034 | cve | None | - | unsupported | - | - | - | 0.0 |
| CVE-2021-44142 | cve | None | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-CWE129_fgets-01 | juliet | stack-buffer-overflow | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.579 |
| juliet-cwe121-CWE129_fscanf-01 | juliet | stack-buffer-overflow | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.458 |
| juliet-cwe121-CWE129_large-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-char_type_overrun_memcpy-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-char_type_overrun_memmove-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-dest_char_declare_cpy-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe121-src_char_declare_cpy-01 | juliet | stack-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-c_CWE129_fgets-01 | juliet | heap-buffer-overflow | routed | unsupported | - | - | - | 0.443 |
| juliet-cwe122-c_CWE129_fscanf-01 | juliet | heap-buffer-overflow | routed | unsupported | - | - | - | 0.448 |
| juliet-cwe122-c_dest_char_cpy-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-c_src_char_cpy-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-char_type_overrun_memcpy-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-char_type_overrun_memmove-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe122-sizeof_struct-01 | juliet | heap-buffer-overflow | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-CWE129_fgets-01 | juliet | buffer-over-read | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.433 |
| juliet-cwe125-CWE129_fscanf-01 | juliet | buffer-over-read | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.434 |
| juliet-cwe125-CWE170_char_strncpy-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-char_alloca_loop-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-char_declare_loop-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-char_declare_memcpy-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe125-malloc_char_memmove-01 | juliet | buffer-over-read | - | unsupported | - | - | - | 0.0 |
| juliet-cwe134-char_console_fprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 2.568 |
| juliet-cwe134-char_console_printf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 1.499 |
| juliet-cwe134-char_console_snprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 2.618 |
| juliet-cwe134-char_console_vfprintf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.427 |
| juliet-cwe134-char_console_vprintf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.426 |
| juliet-cwe134-char_environment_fprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 2.575 |
| juliet-cwe134-char_environment_printf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 2.607 |
| juliet-cwe134-char_environment_snprintf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 1.516 |
| juliet-cwe134-char_environment_vfprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 1.491 |
| juliet-cwe134-char_environment_vprintf-01 | juliet | uncontrolled-format-string | routed | unsupported | - | - | - | 1.521 |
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

## Live rerun (T-D) - pointer and coverage

Live model reruns are recorded separately in [LIVE.md](LIVE.md) and
[live/summary.json](live/summary.json); they are **not merged** into the
template-path buckets above.

- Coverage: 12 of the 17 runnable cases (10 printf-family juliet cases +
  1 fscanf index case + CVE-2021-3156). The other 5 index cases are skipped
  by Lead ruling: the live tool refuses the same store/load shape before any
  provider call (0 tokens).
- Measured provider cost: 653,738 tokens over 10 cases (model deepseek-flash,
  mean 65,373.8 per measured case); per-case prompt_sha256 and token usage are
  in each live case cost.json and in LIVE.md.
- Live buckets: verified 0 / rejected 10 (candidate construction failed at the
  live plan gate; no VerdictV1 exists) / unsupported 2 / unmeasured 0.
- The template-path sweep above covers all 46 prepared cases:
  0 verified / 0 rejected / 46 unsupported / 0 unmeasured, with unsupported
  split by stage below.

---

## Cloud x86_64 valgrind (authoritative)

The cloud acceptance workflow (`cloud-acceptance.yml`) ran the target-ELF
valgrind capture on a **native x86_64 GitHub runner** (the local Lima guest is
aarch64, where real x86-64 valgrind cannot run - measured). Accepted green
runs:

| run | trigger | head | conclusion | tests |
|---|---|---|---|---|
| 49008156939 | workflow_dispatch | ad8ba00 | completed success | 15 |
| 49008456903 | workflow_dispatch | ad8ba00 | completed success | 15 |
| 49007742514 | pull_request | ad8ba00 | completed success | 15 |

On the runner every parametrized B-line target case (6 Juliet index cases +
CVE-2021-3156) **asserted green per case**: valgrind executed (recorded
`exit_code`), `report_bytes > 0` (a real report was captured from the process
streams), and the sanitizer router returned a non-null `finding` (routed, or an
honest unsupported). The green dispatch jobs report 15 collected/passed tests,
which includes these per-case assertions.

### Recorded limitations (environment, not hidden)

- pytest captured stdout by default, so per-case `BLINE_CLOUD_VALGRIND` JSON
  lines are not present in the published job log for passing tests.
- The uploaded `cloud-acceptance-evidence` artifact contains only the pytest
  basetemp; the `var/cloud-acceptance/bline-valgrind/` mirror files did not make
  it into the zip. This is recorded here as an environment limitation of the
  artifact upload - it is not a claim that the per-case reports do not exist.
- Therefore the per-case cloud report *contents* are supported by (a) the green
  per-case assertions above, executed on the x86_64 runner with the frozen
  triggers, and (b) the local native-aarch64 valgrind records shipped under
  `cases/<case_id>/` in this directory. No cloud report bytes are invented and
  no number is recomputed from an unavailable artifact.
- These runs are evidence that real x86-64 valgrind executes and routes on the
  prepared targets; they are **not a repair claim** (template path:
  0 verified / 46 unsupported; live path: 0 verified / 10 rejected /
  2 unsupported).
