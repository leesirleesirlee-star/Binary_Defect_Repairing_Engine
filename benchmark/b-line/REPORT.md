# B-line preparation handoff report (GitHub issue #125, task-3)

> **HISTORICAL preparation report.** This was written before the full B-line
> sweeps and the S1/S1.1 experiments. It is retained for provenance, not as the
> current result or manifest summary. Current status and denominators:
> [`docs/plan/33-generality-progress-reset.md`](../../docs/plan/33-generality-progress-reset.md);
> evidence map: [`summary/README.md`](summary/README.md).

**Status: COMPLETE (preparation only).** All deliverables are written under
`benchmark/b-line/`; nothing is committed (Lead commits). No ELF was executed
on the host at any point; the only execution was `x86_64-linux-gnu-gcc` and
`readelf` inside the Lima guest. No full sweep was run.

## Deliverables

| # | Deliverable | Path | State |
|---|---|---|---|
| 1 | Juliet 1.3 download + license + selection | `juliet/selection.json`, `juliet/LICENSE-CC0-1.0.txt`, `juliet/sources/`, `juliet/support/` | done, hash-bound |
| 2 | Juliet compile harness (guest ELF64 ET_EXEC + readelf self-check + base64 return) | `fetch_juliet.sh`, `compile_juliet.sh`, `tools/guest_compile.sh`, `tools/assemble_build_report.py`, `select_juliet.py` | done, run twice with identical output |
| 3 | Compiled Juliet binaries | `binaries/cwe-{121,122,125,134,416,476}/*.elf` (30), `binaries/build-report.json`, `binaries/SHA256SUMS` | 30/30 PASS |
| 4 | Real-CVE candidates with public PoCs | `cve/candidates-spec.json`, `cve/poc-evidence.json`, `cve/nvd-cve-2.0.json` | 41 candidates, all links + NVD verified |
| 5 | Corpus manifest | `manifest.json` | generated deterministically |
| 6 | Documentation | `README.md` (31 KB: provenance, harness, full CVE table, caveats) | done |

## Key numbers

- Juliet: version 1.3 (2017-10-01), zip SHA-256
  `ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb`,
  license CC0 1.0 (license text sha256 `a2010f34…`).
- Selection: 30 C test cases (5 per engine-supported class CWE-121/122/125/134/
  416/476) out of 14,824 supported-class C files in the full suite.
  CWE-125 is served by Juliet's `CWE126_Buffer_Overread` (mapping recorded);
  CWE-415 is deferred (no fixture on this branch, PR #113).
- Compile: 30/30 PASS readelf self-check; guest
  `x86_64-linux-gnu-gcc 13.3.0` (Ubuntu 24.04), guest `uname -m` aarch64.
  Flags: `-O0 -g -fno-pie -no-pie -fno-stack-protector -DINCLUDEMAIN`.
  All ELF64 ET_EXEC EM_X86_64, non-PIE, debug info, `_bad`/`_good`/main
  symbols present, deterministic rebuild true.
- Reproducibility: 3 full compile runs → byte-identical `binaries/SHA256SUMS`
  (`884ac9cd…`); selection.json identical across runs (`1a9191cc…`);
  manifest.json identical across runs (`08b410e3…`).
- Real CVEs: 41 candidates, every one with a currently existing public PoC
  link (GitHub REST evidence) and an NVD CVE API 2.0 snapshot:
  - 14 directly ELF-relevant (5 userland binaries + 9 shared libraries, x86_64);
  - 26 kernel-target + 1 aarch64 Android PoC → technique references only,
    because the vulnerable artifact is not an ELF;
  - 15 NVD-CWE-aligned with an engine class (CWE-416 ×8, CWE-125 ×3, CWE-122 ×2,
    CWE-476 ×2);
  - 4 PoCs declare a license (MIT/Apache-2.0/GPL-3.0); most declare none →
    reference-only links, no PoC code vendored.

## Blocker / gap log (honest)

1. **CWE-134 real-CVE gap**: no verified ELF64 format-string CVE PoC repository
   was found in this pass; Juliet CWE134 covers the class.
2. **CWE-121 real-CVE gap**: no verified stacked-buffer-overflow CVE PoC repo;
   Juliet CWE121 covers the class.
3. **Kernel-vs-ELF mismatch**: most public real-CVE PoCs are kernel exploits —
   not ELF targets — so B-line's directly-repairable real-CVE pool is 14, not 41.
4. **CWE-125 mapping**: Juliet only ships CWE126 (over-read); semantic mapping
   is explicit per case.
5. **CWE-415 deferred**: PR #113 owns the double-free fixture.
6. **PoC licenses**: many repos declare no license; full run must not vendor
   PoC code without compatible terms.
7. **Network**: NVD API was slow (one timeout, retried successfully; all 41 NVD
   records are present). Direct `github.com` HTML was unreliable from this host
   (one timeout); all GitHub evidence uses `api.github.com`, consistent.
8. No download blocker remains; the 145 MiB Juliet zip is cached under
   `/tmp/bline-juliet-work` (verified SHA-256) and is not committed.

## Deferred to the B-line full run (after 2026-12-14 acceptance)

- widen the Juliet curated list from 30 to a run size, re-run `compile_juliet.sh`;
- acquire/build the 14 direct ELF real-CVE targets (with licenses), author
  contracts/cases, capture crashes locally in the guest;
- run the frozen V0–V5 verifier and report B-line metrics separately from
  A-line (unsupported rows stay separate, not failures).

## Suggested follow-ups (outside this task's write scope)

- A-line/harness owners may want `benchmark/b-line/manifest.json` rows reused
  as the external-corpus schema; it deliberately mirrors the #112 layout
  vocabulary (`status`, `sha256`, binary paths).
