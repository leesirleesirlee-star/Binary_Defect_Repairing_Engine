# B-line benchmark sweep

Frozen measurement rules: `benchmark/protocol/metrics.md` (protocol v1) +
`benchmark/protocol/reconciliation-pr119.md` section 3 (B-line buckets).

| run field | value |
|---|---|
| corpus roots | benchmark/b-line/cases, benchmark/b-line/cases-cve |
| cases run | 12 |
| as_of (pinned) | 2026-12-13T00:00:00Z |
| git commit | 40d9c1e1fd70dd5dd04d64390095715f13f3de61 |
| harness | benchmark/b-line/tools/run_bline_case.py (ad9186f8654b9a4e99afdbbd4dddd4f92daeb07cbc4aa4482748e814b281bcc5) |
| guest | {"kernel": "6.8.0-149-generic", "limactl": "limactl", "machine": "aarch64", "python": "3.12.3", "uname_s": "Linux", "valgrind": "valgrind-3.22.0", "vm": "binaryrepair"} |
| sanitizer mode | native-rebuild |
| planner | live |
| live provider | {"key_available": true, "key_source": "env:DEEPSEEK_API_KEY", "live_plan_application": "not_wired", "model_env": null, "reason": "scripts/auto_repair.py is the deterministic template path (it records a prompt sha256 but makes no provider call); the only wired live-plan path (scripts/run_auto.py --planner live) needs a fixture CrashContextV1 and is not applicable to an arbitrary real-ELF corpus case; per-case llm_tokens therefore stays null (never estimated)"} |
| cases manifest | benchmark/b-line/cases/manifest.json (c49db70302c5e86d3bde4ab7945cf19c063b58ad92e921ce66f2ce7471909327) counts={"supported": 16, "total": 41, "unsupported": 25} |

## Buckets

| bucket | count | rate |
|---|---|---|
| verified | 0 | 0.0 (repair_rate = 0/12) |
| rejected | 10 | failure count only; not a rate |
| unsupported | 2 | unsupported_rate = 0.166667 (2/12) |
| unmeasured | 0 | unmeasured_rate = 0.0 (0/12) |

Precision is **not reported** for B-line by protocol.

## Cost (three components, never merged)

| component | measured cases | mean per case | total |
|---|---|---|---|
| llm_tokens | 10 | 54733.2 | 547332 |
| guest_seconds | 12 | 2.04 | 24.482 |
| rounds | 12 | 0.833 | - |

## Verdict distribution

| verdict | count |
|---|---|
| verified_against_stated_criteria | 0 |
| rejected | 0 |
| unverified | 0 |
| unsupported | 0 |
| error | 0 |
| verified | 0 |
| no_verdict | 12 |

## Rejected classification (only outcome rejected)

| category | count |
|---|---|
| certificate | 0 |
| cases | 0 |
| criteria | 0 |
| compile | 10 |

## Unsupported (single-listed, never a failure)

- 1x live plan refused (shape/capability): defect site kind is 'store'; this live tool only patches direct CALL sites - the non-call instruction-guard apply path exists in pipeline.repair.apply_plan but is not wired into the B-line live driver yet (recorded blocker)
- 1x live plan refused (shape/capability): run_live_repair.py exited 2 with status '': {"status": "error", "reason": "no defect_class/cwe: add roles.json or a valgrind report"}


Breakdown by stage: live_plan=2

## Unmeasured (unverified + error + no_verdict)

- none

## Per-case results

| case | corpus | class | sanitizer | outcome | verdict | candidate_sha256 | verdict_sha256 | guest s |
|---|---|---|---|---|---|---|---|---|
| CVE-2021-3156 | cve | heap-buffer-overflow | unsupported:no vendored C source for a native-aarch64 rebuild (the real-CVE target source is fetched by build.sh at build time and is not vendored), and a real x86_64 valgrind cannot run on this aarch64 guest (measured: qemu-x86_64 + valgrind-amd64 aborts with an internal MAPERR SIGSEGV); sanitizer evidence for this real-CVE target is deferred to a cloud x86_64 runner | unsupported | - | - | - | 0.46 |
| juliet-cwe121-CWE129_fscanf-01 | juliet | stack-buffer-overflow | unsupported:sanitizer report did not match a known error kind | unsupported | - | - | - | 0.678 |
| juliet-cwe134-char_console_fprintf-01 | juliet | uncontrolled-format-string | routed | rejected | - | - | - | 3.03 |
| juliet-cwe134-char_console_printf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | rejected | - | - | - | 1.826 |
| juliet-cwe134-char_console_snprintf-01 | juliet | uncontrolled-format-string | routed | rejected | - | - | - | 4.247 |
| juliet-cwe134-char_console_vfprintf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | rejected | - | - | - | 0.754 |
| juliet-cwe134-char_console_vprintf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | rejected | - | - | - | 0.833 |
| juliet-cwe134-char_environment_fprintf-01 | juliet | uncontrolled-format-string | routed | rejected | - | - | - | 3.121 |
| juliet-cwe134-char_environment_printf-01 | juliet | uncontrolled-format-string | routed | rejected | - | - | - | 2.945 |
| juliet-cwe134-char_environment_snprintf-01 | juliet | uncontrolled-format-string | unsupported:sanitizer report did not match a known error kind | rejected | - | - | - | 2.653 |
| juliet-cwe134-char_environment_vfprintf-01 | juliet | uncontrolled-format-string | routed | rejected | - | - | - | 1.984 |
| juliet-cwe134-char_environment_vprintf-01 | juliet | uncontrolled-format-string | routed | rejected | - | - | - | 1.951 |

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
