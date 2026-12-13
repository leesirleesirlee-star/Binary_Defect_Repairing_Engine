# B-line smoke record

Smoke validation of the B-line driver chain, run before the full sweep and
recorded here from the same per-case evidence the sweep uses. Every number
is read from the recorded `case-result.json` files; the host never
executes an ELF.

## Environment (measured)

| item | value |
|---|---|
| host | macOS arm64; no ELF executed on the host |
| guest | Lima `binaryrepair`: Linux aarch64, kernel `6.8.0-149-generic`, python `3.12.3` |
| guest valgrind | `valgrind-3.22.0` installed in the guest (aarch64 native) |
| guest path visibility | the guest ro-mounts only `/Users/huageorge`; the worktree `/tmp/bline-wt` is not visible, so the driver host-copies case bytes to `/Users/huageorge/.bline-stage/` for the guest to read |
| measured dead end | real x86-64 valgrind on the x86-64 target is impossible on this aarch64 guest: `valgrind:amd64` under `qemu-x86_64` binfmt aborts at startup with `x86_64-binfmt-P: QEMU internal SIGSEGV {code=MAPERR, addr=0x20}` (measured twice) |
| rule applied | Lead ruling option A: recompile the same Juliet C source natively (aarch64) in the guest and run real native valgrind; the repair target stays the x86_64 ELF; provenance is recorded per case |

## Frozen inputs

| artefact | sha256 |
|---|---|
| cases/manifest.json | `c49db70302c5e86d3bde4ab7945cf19c063b58ad92e921ce66f2ce7471909327` |
| counts | `{"supported": 16, "total": 41, "unsupported": 25}` |
| per-case driver (run_bline_case.py) | `db64ad2b62e2595e0241b4febe9853955f984eae557fa547da4507bdb5aa37c6` |
| sweep (run_bline_sweep.py) | `e2aff5e0e6b6e19049f8711e27f454d95d1ea68cfc1c546df1369108d3e6fa0e` |
| pinned --now | `2026-12-13T00:00:00Z` |
| git commit at run time | `0ef7783e0b3ee7abd9bb7e3195b686238e6cc0a1` |

## Smoke cases

Command shape (run from the worktree; `$V` is the venv python):

```bash
$V benchmark/b-line/tools/run_bline_case.py --case-dir benchmark/b-line/cases/juliet-cwe121-CWE129_fgets-01 --corpus juliet --case-id juliet-cwe121-CWE129_fgets-01 --out benchmark/b-line/summary/cases/juliet-cwe121-CWE129_fgets-01 --stage-root /Users/huageorge/.bline-stage --run-id smoke1 --now 2026-12-13T00:00:00Z
```

The full sweep reruns every case through the same driver
(`run_bline_sweep.py`); the rows below are those recorded by the
final sweep.

| case | corpus | channel | sanitizer stage | repair stage | outcome | original calibration |
|---|---|---|---|---|---|---|
| juliet-cwe121-CWE129_fgets-01 | juliet | stdin | unsupported (sanitizer report did not match a known error kind) | blocked: sanitizer report did not route: sanitizer report did not match a known error kind | unsupported | True (3/3) |
| juliet-cwe122-c_CWE129_fgets-01 | juliet | stdin | routed (routed heap-buffer-overflow) | unsupported: auto_repair refused: no patchable CALL could be selected from the report | unsupported | True (3/3) |
| juliet-cwe134-char_environment_printf-01 | juliet | env | routed (routed stack-buffer-overflow) | unsupported: auto_repair refused: cannot derive roles for printf@plt: no role signature for callee 'printf@plt' | unsupported | True (2/2) |
| CVE-2021-3156 | cve | False | unsupported (no vendored C source for a native-aarch64 rebuild (the real-CVE target source is fetched by build.sh at build ) | blocked: sanitizer report did not route: no vendored C source for a native-aarch64 rebuild (the real-CVE target source is fetched by build. | unsupported | True (5/5) |

### What each smoke case exercised

- `juliet-cwe121-CWE129_fgets-01` (stdin): guest staging + `guest/sanitizer_runner.py` on a native-aarch64 rebuild + ObservationV1 original run + independent expected_original calibration. Valgrind reported 0 errors for this stack-index variant, so there is no routed finding and the case is single-listed unsupported with that exact reason (recorded, not hidden).
- `juliet-cwe122-c_CWE129_fgets-01` (heap): real valgrind routed `heap-buffer-overflow`; `scripts/auto_repair.py` then refused with `no patchable CALL could be selected from the report` (capability boundary), recorded as unsupported with the exact reason.
- `juliet-cwe134-char_environment_printf-01` (env): exercises per-case `env` support (`ADD = benignstring / %s%n%p`) through the guest wrapper; observations stay strict ObservationV1, env never enters the verdict; real valgrind routed `stack-buffer-overflow`; repair refused at role derivation (`printf@plt`).
- `CVE-2021-3156` (real CVE, cases-cve): exercises the cve-cases-v1 execution contract (argv[0]=sudoedit, euid 0 via `sudo -n`, clean env, cwd) through the corpus reference runner; original calibration matched 5/5 frozen rows; repair is unsupported because the real-CVE target has no vendored C source for a native rebuild and real x86-64 valgrind cannot run on this guest.

## What the smoke validates

- guest transport/staging despite the worktree living under host `/tmp`;
- real sanitizer evidence capture (native-aarch64 valgrind) and the sanitizer router;
- per-case `env` support with a strict ObservationV1 output;
- independent original calibration against the frozen case expectations:
  `3/3`, `3/3`, `2/2` and `5/5` matched for the four smoke cases;
- deterministic refusal/unsupported recording with exact reasons, never a
  fabricated candidate or verdict;
- hash binding: every input file SHA-256 is re-verified and recorded;
- per-case `verdict.json` / `cost.json` / evidence writing and the summary format.

## What the smoke does NOT validate (honest)

- No smoke case produced a candidate in deterministic-template mode, so the
  candidate -> guest candidate run -> case-oracle verdict path was not exercised
  end-to-end on a B-line candidate by this smoke. The full sweep reports
  0 verified / 46 unsupported for exactly this reason.
- The live rerun (T-D) is recorded separately in `LIVE.md`: 12 of the 17
  runnable cases were re-run through `tools/run_live_repair.py` with real
  provider calls: 10 measured calls, 653,738 tokens total (`deepseek-flash`),
  buckets verified 0 / rejected 10 (candidate construction failed at the live plan
  gate, `compile` diagnostic) / unsupported 2 (shape refusal). No live
  candidate or verdict exists and none is invented. The 5 skipped index cases
  share the fscanf case's store/load shape refusal (0 tokens).
- Cloud x86-64 valgrind on the target ELF is the Lead-planned authoritative
  follow-up; this guest record is explicitly the aarch64-native fallback.

## Full sweep readout (for context)

| metric | value |
|---|---|
| buckets | `{"rejected": 0, "total": 46, "unmeasured": 0, "unsupported": 46, "verified": 0}` |
| unsupported by stage | `{"repair": 8, "sanitizer": 9, "scope": 29}` |
| repair_rate | `{"definition": "verified / total (unsupported + unmeasured stay in the denominator)", "denominator": 46, "numerator": 0, "value": 0.0}` |
| unsupported_rate | `{"definition": "unsupported / total; single-listed, never a failure", "denominator": 46, "numerator": 46, "value": 1.0}` |
| unmeasured_rate | `{"definition": "unmeasured / total; unmeasured = unverified + error + no_verdict", "denominator": 46, "numerator": 0, "value": 0.0}` |
| cost | `{"cases_total": 46, "definition": "per case: llm_tokens + guest_seconds + rounds; components reported separately, never merged into one fabricated number", "guest_seconds": {"mean_per_case": 0.442, "measured_cases": 46, "total": 20.342}, "llm_tokens": {"mean_per_case": null, "measured_cases": 0, "note": "null when no case made a real provider call; never estimated", "total": null, "unmeasured_cases": 46}, "rounds": {"mean_per_case": 0.0, "measured_cases": 46}, "verification_calls_total": 0}` |

See `summary.md` and `summary.json` in this directory for the full
46-row table. This smoke file exists to make the environment dead-ends and
the smoke evidence reproducible, not to state a second set of numbers.

## Cloud x86_64 valgrind (authoritative) - pointer

Green cloud runs **49008156939 / 49008456903** (workflow_dispatch, head
`ad8ba00`, 15 tests, completed success) and **49007742514** (pull_request,
success) ran the per-case assertions on a native x86_64 runner: valgrind
executed with `exit_code` recorded, `report_bytes > 0`, sanitizer router
`finding` non-null. Recorded limitations (pytest stdout capture; artifact only
contains the pytest basetemp, so the `var/cloud-acceptance/` mirror is not
downloadable; per-case contents are supported by those green assertions plus
the local native-aarch64 reports) are in `summary.md` section
"Cloud x86_64 valgrind (authoritative)".
