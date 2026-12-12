# A-line controlled corpus (issue #124)

Deterministic, offline, controlled benchmark corpus for the six defect classes the
engine supports. **60 cases: 10 per class.** Every case is a frozen fixture
directory in the harness layout (`contract.json`, `fixture-manifest.json`,
`vuln.elf`, `cases/cases.json`) plus its build provenance (`build/fixture.json`,
`build/handle.s`).

This is a controlled corpus, not a real-world one. It exists to measure the repair
pipeline under frozen ground truth; no conclusion about real CVEs or the B-line
corpus follows from it.

## Case inventory

| class | CWE | repair primitive (frozen) | case prefix | capacity / boundary values across variants |
|---|---|---|---|---|
| stack-buffer-overflow | CWE-121 | length_guard | a-line-stack-* | 16, 24, 32, 48, 64, 96, 128, 16, 32, 64 |
| heap-buffer-overflow | CWE-122 | length_guard | a-line-heap-* | 16, 32, 64, 128, 24, 48, 96, 192, 32, 128 |
| null-pointer-dereference | CWE-476 | null_guard | a-line-null-* | 16, 32, 64, 128, 24, 48, 96, 192, 32, 128 |
| use-after-free | CWE-416 | bypass_call | a-line-uaf-* | 16, 32, 64, 128, 24, 48, 96, 192, 32, 128 |
| uncontrolled-format-string | CWE-134 | format_literalize | a-line-fmt-* | 31, 63, 127, 255, 15, 47, 95, 191, 127, 63 (max valid input bytes) |
| buffer-over-read | CWE-125 | dsl_site_guard | a-line-overread-* | 16, 32, 64, 128, 24, 48, 96, 192, 32, 128 |

Every case freezes **7 cases** (5 valid + 2 invalid; `cases/cases.json`), so the
corpus carries **420 frozen case rows** in total. Valid cases expect the original
to exit 0 with the class-defined output; invalid cases expect the original to
take **SIGSEGV**, and each invalid row also states the expected repaired
candidate behaviour under the frozen primitive.

### Variation axes

Ten variants per class share one layout grid; the capacity column above varies
independently:

| variant | code_vaddr | reserved_range | handle.s layout |
|---|---|---|---|
| v00 | 0x401400 | 0x401c00..0x402000 (R1) | A |
| v01 | 0x401300 | 0x401a00..0x402000 (R2) | B |
| v02 | 0x401500 | 0x401e00..0x402000 (R3) | A |
| v03 | 0x401600 | 0x401800..0x401c00 (R4) | B |
| v04 | 0x401400 | 0x401d00..0x402000 (R5) | A |
| v05 | 0x401700 | 0x401c00..0x402000 (R1) | B |
| v06 | 0x401300 | 0x401c00..0x402000 (R1) | A |
| v07 | 0x401500 | 0x401a00..0x402000 (R2) | B |
| v08 | 0x401600 | 0x401e00..0x402000 (R3) | A |
| v09 | 0x401400 | 0x401800..0x401c00 (R4) | B |

`handle.s` layouts are two audited register/call-site shapes per class. Both
keep the class guard semantics and the repair-primitive contract (same defect
call target, same argument roles, same frozen message); only the register
plumbing and instruction order differ.

## Layout

```
benchmark/a-line/
  generate.py              deterministic corpus generator (never executes an ELF)
  verify_guest.py          Lima-guest original-behaviour verifier
  manifest.json            corpus manifest: per-case file SHA-256, class, cwe
  registry.json            fixture registry next to the cases (required by
                           pipeline.analyze --fixture-dir)
  guest-verification.json  guest evidence for all 60 originals (volatile run)
  README.md                this file
  <case_id>/
    contract.json          ContractV2, binary_sha256 bound to this image
    fixture-manifest.json  FixtureManifestV2 written by fixtures/_builder/build.py
    vuln.elf               ELF64 ET_EXEC, non-PIE, x86-64
    cases/cases.json       CaseSetV1, thresholds tied to this variant
    cases/poc.txt          first invalid input bytes
    cases/template-guard.json   only for dsl_site_guard (over-read) cases
    build/fixture.json     builder config (provenance)
    build/handle.s         assembly listing (provenance)
    SHA256SUMS             builder-written file sums
```

Nothing outside this directory is written or modified. `fixtures/` and
`fixtures/registry.json` are read only.

## Generation

`generate.py` reuses the frozen multi-class builder
(`fixtures/_builder/build.py`): the checked-in gcc-built `stack-overflow-01`
ELF is the skeleton, each case's `handle` body is the assembly listing above,
and the builder patches `main`'s call, NOP-fills the old body, zero-fills the
reserved R-X window and rewrites the `handle` symbol. The generator then binds a
`ContractV2` to the produced bytes and writes the corpus manifest.

Determinism rules: no randomness, no network, no provider call, no wall clock
(`built_at` and `generated_at` are the frozen corpus timestamp
`2026-12-12T00:00:00Z`), and the builder itself rebuilds each image twice and
rejects any byte difference.

```
# V = /Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python
cd /Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/Bench_2026-12-12
"$V" benchmark/a-line/generate.py            # (re)write all 60 case dirs + manifest
"$V" benchmark/a-line/generate.py --check    # regenerate in a temp dir and byte-compare
```

Frozen result (final tree):

| artefact | SHA-256 |
|---|---|
| `manifest.json` | `711ff1fafde9236ae11094d1d8a6b2ec25f34c7e541b29831244ab500fb39f92` |
| `registry.json` | `546f9778ea40b51bd67372754c7d007e7913f7144730e776eac0cd5a54468cdd` |
| `generate.py` | `a9344c6926b09598f0fc8ea6bd8ef02ad8b8a384baf6a4be3ae94654f1cf4ae9` |
| `verify_guest.py` | `f24555cbbbc3c394f1fb2e77f103c19fe081129e8c00fc7fc1ec3e6dff5d5524` |
| `guest-verification.json` | `1f937b0698ca47e5d4cde421bfb4e5cb7ef7fc5c36500e9417dfe53941cad945` (volatile run evidence) |

`generate.py` was run twice; the second run reproduced the identical manifest
and every case file (`--check` printed `status: check_ok` with the manifest
SHA-256 above).

Representative case hashes:

| case | vuln.elf | contract.json | cases/cases.json | fixture-manifest.json |
|---|---|---|---|---|
| `a-line-stack-c16-v00` | `b5ecff4a6ce3ee7a7f2fa29b497f3c82ba085107dcff16fd3f871c13ed0e6f0f` | `fcce27f87e8574b361a99d42c5b04ff6c30d1e232180c9cd8b101115dfa504a4` | `7dc5cce30f77f1940f2d74c113e3ea4d2403265fb28193c7b78aa2b5bc9a4510` | `beab2f273cfe116f0c6e713324d9f8cfbac9bcd6f95ba22b78d3490afd2289b2` |
| `a-line-heap-c16-v00` | `4bc27e79deb163e9b98f9ca3821f6bb5a0d4e834562e8a353f4c4b9b81f7f7a8` | `2826959232aeb03c437bf2a1935dad55da105c20a76de885b44fd8845540aec3` | `63239935912220803fef7994c18797b3995fb07d98082df49279a945c54b2650` | `d2bef13fd9468406f90dc418f774225ef49a621e9bf81657115a5e6550a5d6cb` |
| `a-line-overread-c16-v00` | `80058998c8ebdd3d8a99cbb09077e60724da1743eea4ee49ff20153f14d4fe28` | `f2468e6664335792c01f71c1a8e07dc6e259ddc3559c84af3d97805a54aa1a04` | `bf1dde5a830520802c6308a4f88855f916d52a087c0d550c4ac08609854290b9` | `6513e158b48b7d37177b48ed03a59b665daa9d6af7ab1aa4b61b88a23dd2762b` |

`manifest.json` is the authority for all 60 rows; the table above is a spot
check.

## Validation

### 1. Schema validation (host, static)

All 60 `contract.json` (`ContractV2`), 60 `fixture-manifest.json`
(`FixtureManifestV2`) and 60 `cases/cases.json` (`CaseSetV1`) documents plus
`registry.json` (`FixtureRegistryV1`) validate against `schemas/` with zero
errors. Additional cross-document checks pass for all 60: contract `binary_sha256`
= manifest `binary.sha256` = SHA-256 of `vuln.elf`; contract parameters equal
manifest parameters; fixture ids agree across contract, manifest, cases and the
corpus manifest; the reserved window is inside the executable PT_LOAD and starts
after the generated `handle` body.

### 2. Determinism (host, static)

`generate.py` run twice, then `--check` against the checked-in tree:
`status: check_ok`, `cases: 60`, manifest SHA-256
`711ff1fafde9236ae11094d1d8a6b2ec25f34c7e541b29831244ab500fb39f92` both times.
The check byte-compares every file in every case directory and both root JSON
files.

### 3. Guest original-behaviour verification (all 60 cases)

The macOS host never executes an ELF; `verify_guest.py` packs the corpus into
one tar.gz, transfers it to the Lima aarch64 guest as base64 over stdin, and runs
`guest/run_cases.py` (x86-64 via `qemu-x86_64` binfmt) once per case with the
original `vuln.elf`. Every observation is compared with the frozen
`expected_original` row:

```
"$V" benchmark/a-line/verify_guest.py
```

Result: **60/60 cases matched, 0 mismatches**, 420/420 frozen rows matched.
Guest: `Linux 6.8.0-149-generic aarch64`, Python 3.12.3, `qemu-x86_64` binfmt
`enabled`. Crash cases run under qemu take ~1-3 s, so the driver passes
`--timeout 60`; the `run_cases.py` default of 2 s is too tight for a shared
aarch64 guest (that was the only cause of the first-run mismatches, all of which
were timeouts, and they disappeared with the explicit timeout).

Evidence: `guest-verification.json`
(`1f937b0698ca47e5d4cde421bfb4e5cb7ef7fc5c36500e9417dfe53941cad945`), which
binds every case to `vuln_elf_sha256`, `cases_sha256` and
`observations_sha256`. The file is run evidence, not a reproducible byte
artefact: it carries a start/finish timestamp and guest environment facts.

### 4. Pipeline compatibility (host, static; sampled one case per class)

Ad-hoc offline chain (same mechanics as `scripts/demo_multiclass.py`) on
`a-line-stack-c16-v00`, `a-line-heap-c16-v00`, `a-line-null-c16-v00`,
`a-line-uaf-c16-v00`, `a-line-fmt-c31-v00`, `a-line-overread-c16-v00`:
`pipeline.analyze` located the frozen defect site and `pipeline.repair`
produced a candidate for all six classes; V0-identity, V1-structure and
V4-static-certificate pass on all six (verdict `unverified` only because that
ad-hoc chain had no guest candidate observations). Candidate SHA-256:

| case | primitive | candidate.elf SHA-256 |
|---|---|---|
| a-line-stack-c16-v00 | length_guard | `d3e79f4c526b2ced0f99da502dc885c3a78f5413ad556212937a50e18d029940` |
| a-line-heap-c16-v00 | length_guard | `b8b7a66cd572fda99e70a9b1875b657db130bffd3525694045ff52f060049d3e` |
| a-line-null-c16-v00 | null_guard | `dfdcb904fb9b2b95829bd2c91d9d8559a99cb0c0e4fb95e45e4f2bb8de618729` |
| a-line-uaf-c16-v00 | bypass_call | `bdb265663c76806b98bfb636c3ba0dc89607eecf54aa3b2b58abf2c938cbb436` |
| a-line-fmt-c31-v00 | format_literalize | `a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80` |
| a-line-overread-c16-v00 | dsl_site_guard | `ea67bbd2552d6545d8f901e2845da6c84f2f5ed152c136192958f37462ec24dc` |

### 5. Candidate expectations (guest, sampled four classes)

For heap / null / uaf / fmt samples, the candidates from check 4 were also run in
the guest against the frozen `expected_candidate` rows of `cases/cases.json`:
**28/28 frozen rows matched** (7 rows per case). The two remaining classes
(stack, over-read) were verified end-to-end by the #123 harness smoke instead:
2/2 cases `verified_against_stated_criteria`, precision 1.0, with candidate
SHA-256 matching the table above (`d3e79f4c...` and `ea67bbd2...`), i.e. the
offline candidate build is byte-deterministic and those verdicts bind to
`verdict_sha256` `340a5cc3...` and `25fb131f...`
(`benchmark/protocol/smoke/a-line-sample/summary.json`). That smoke ran before
the last generator fix and recorded manifest SHA-256 `94f58644...`; the two
sampled case files are byte-identical to the final corpus, and the final
manifest is `711ff1fa...`.

Note: the ad-hoc candidate checks in 4 and 5 are not shipped as corpus scripts
because candidate generation belongs to the #123 harness; #126 runs the full
60-case sweep with guest candidate observations.

## Limitations (read before using the numbers)

* Controlled synthetic corpus: builder-injected assembly over one frozen gcc-built
  skeleton, not independent C builds, not real CVEs.
* Capacity is capped at 255 where a `length_guard` stub is used (the audited
  stub encodes `capacity_bytes` as an immediate; `pipeline.repair.stubs`
  enforces 1..255). The sweep stays at 16..192 for those classes; only the
  format-string domain bound goes to 255 (it is not a stub capacity).
* Code placement is limited to the zero-filled tail of the executable PT_LOAD:
  `code_vaddr` 0x401300..0x401700, reserved R-X windows inside
  0x401800..0x402000. The builder rejects any overlap with the reserved window,
  and the six-class fixtures cannot add a new segment.
* stack invalid rows use `2 x capacity` and `2 x capacity + 16` bytes so the
  unbounded copy reliably overwrites the saved return address and takes SIGSEGV.
  The exact `capacity`-byte boundary input is undefined behaviour that does not
  deterministically crash, so it is deliberately not frozen as a crash row.
  heap/null/over-read invalid rows use exactly `capacity` and `2 x capacity`.
* use-after-free invalid rows expect the repaired candidate to print the input
  twice (bypass_call suppresses the release); the leaked page is a recorded
  limitation of the audited primitive, not a correctness claim.
* over-read cases drive the defect through stdin with `argv = [""]` because
  `main` requires `argc == 2`; format-string cases keep the bogus variadic slot
  at `1` so a conversion directive deterministically faults.
* `generated_at` / `built_at` are the frozen corpus timestamp, not the wall
  clock, so that a rebuild is byte-identical.
* No unsupported cases exist in A-line: all 60 cases are inside the six
  supported classes. Unsupported handling is a harness concern, and unsupported
  cases are single-listed there, never counted as failures.
* No ELF is executed on the macOS host; all execution is guest-only.
