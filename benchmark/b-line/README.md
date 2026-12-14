# B-line corpus preparation (GitHub issue #125)

> **HISTORICAL preparation handoff (2026-12-12/13).** The full B-line runs and
> S1/S1.1 experiments happened after this handoff was written. This README is
> not the current result report or manifest summary. Current status and
> denominators are in
> [`docs/plan/33-generality-progress-reset.md`](../../docs/plan/33-generality-progress-reset.md);
> the updated 17-case gate is under
> `summary/2026-12-13-universality/2026-12-13-universality/`. The top-level
> `summary/2026-12-13-universality/summary.md` beside it is the older 16-case
> snapshot.

**Status: PREPARATION ONLY.** This directory pins, licenses, selects and
hash-binds two external-corpus sources for the B-line benchmark:

1. a compiled, supported-class subset of the **NIST Juliet Test Suite for
   C/C++ v1.3**, and
2. a verified list of **41 real-CVE candidates with public proof-of-concept
   repositories**.

**No full sweep is run here.** No external-corpus case was executed; the only
execution that happened is compilation + `readelf` inspection inside the Lima
guest. Real-CVE PoCs are referenced by URL only — they are neither vendored nor
executed. The full B-line run (PoC acquisition, build, contracts, cases,
verdicts) happens after the 2026-12-14 acceptance.

Runs are deterministic: the Juliet selection, the compiled binaries and the
manifest are byte-reproducible (verified below), and every corpus row carries a
SHA-256 binding. Network observations (GitHub, NVD) are dated snapshots, not
verdicts.

## 1. Provenance and licenses

| Source | Version / date | Pinned locator | License | Local evidence |
|---|---|---|---|---|
| NIST Juliet Test Suite for C/C++ | v1.3, 2017-10-01 | [SARD test suite 112](https://samate.nist.gov/SARD/test-suites/112); zip: `https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip` | **CC0 1.0 Universal (public domain dedication)**. NIST states the suite is not subject to copyright protection in the US; foreign rights, if any, are dedicated under CC0 1.0. | `juliet/LICENSE-CC0-1.0.txt` (sha256 in `manifest.json`) |
| NIST NVD CVE API 2.0 | snapshot observed 2026-12-12 | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>` | US Government work / NVD terms of use; facts only (CVE description, CWE, CPE ranges) | `cve/nvd-cve-2.0.json` |
| GitHub public repositories | snapshot observed 2026-12-12 | `api.github.com` REST (`/repos/{o}/{r}`, `/search/repositories`, `/repos/{o}/{r}/contents`) | Per repository; **many PoC repos declare no license**, so they are reference-only links and are not redistributed here | `cve/poc-evidence.json` |

Juliet zip bytes are verified before use:

    URL:    https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip
    SHA256: ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb
    size:   145 MiB zip, ~640 MiB extracted C tree

The zip is downloaded once to `/tmp/bline-juliet-work` (not committed); only the
tiny license-clean subset below is vendored.

## 2. Juliet supported-class selection

Selection tool: `select_juliet.py` (deterministic, explicit curated list).
It copies **C-language, Linux-targetable test cases of the six engine-supported
defect classes**, plus the shared `testcasesupport` files, and records every
source SHA-256 in `juliet/selection.json`.

| Engine class | Defect class | Juliet directory | Vendored/compiled | C files in full Juliet class dir |
|---|---|---|---|---|
| CWE-121 | stack-buffer-overflow | `CWE121_Stack_Based_Buffer_Overflow` | 5 | 5906 |
| CWE-122 | heap-buffer-overflow | `CWE122_Heap_Based_Buffer_Overflow` | 5 | 3656 |
| CWE-125 | buffer-over-read | `CWE126_Buffer_Overread` (mapping, see below) | 5 | 1380 |
| CWE-134 | uncontrolled-format-string | `CWE134_Uncontrolled_Format_String` | 5 | 3360 |
| CWE-416 | use-after-free | `CWE416_Use_After_Free` | 5 | 150 |
| CWE-476 | null-pointer-dereference | `CWE476_NULL_Pointer_Dereference` | 5 | 372 |
| **total** | | | **30** | **14,824** |

Mapping and deferral notes (also recorded in `juliet/selection.json`):

- **Juliet 1.3 has no `CWE125_*` tree.** Its over-read class is
  `CWE126_Buffer_Overread` (read past the end of a buffer), the Juliet
  counterpart of this engine's CWE-125 over-read fixture. Each such case
  records `juliet_cwe: CWE126` while `engine_cwe` stays `CWE-125`.
- **CWE-415 (double free) is deferred.** Juliet 1.3 ships
  `CWE415_Double_Free`, but this branch has no CWE-415 fixture (it lands with
  PR #113), so it is listed in the manifest as deferred and is not compiled.
- Only the C tree is used (the zip's C++ tree is ignored); Windows-only
  (`*_w32_*`) test cases are never selected. Each vendored case is a complete
  standalone test case: with `-DINCLUDEMAIN` its file-local `main()` runs
  `good()` then `bad()`.
- 30 of 14,824 supported-class C files were selected and compiled (~0.2%).
  Widening the curated list is a B-line-run decision, not this task's.

Vendored layout:

    benchmark/b-line/
      juliet/
        selection.json           pinned selection + per-file sha256 (deterministic)
        LICENSE-CC0-1.0.txt
        sources/testcases/<CWE...>/...  30 vendored C test cases
        support/                std_testcase.h, std_testcase_io.h, io.c,
                                std_thread.c, std_thread.h
      binaries/                 30 ELF64 ET_EXEC + build-report.json + SHA256SUMS
      cve/                      candidates-spec.json, poc-evidence.json,
                                nvd-cve-2.0.json
      manifest.json             hash-bound corpus manifest (see section 5)
      select_juliet.py          deterministic selector
      fetch_juliet.sh           download + sha256-verify + extract + select
      compile_juliet.sh         host-side compile orchestration
      tools/guest_compile.sh    guest-side compile + readelf self-check
      tools/assemble_build_report.py  hash-bound collection of ELF bytes
      tools/build_manifest.py   manifest composer (deterministic)

## 3. Compile harness (host → Lima guest)

The macOS host never executes an ELF. `compile_juliet.sh` packs the vendored
sources (tar → base64) into the Lima guest
(`limactl shell binaryrepair`, aarch64 Ubuntu + qemu-x86_64 binfmt), compiles
there, runs the `readelf` self-checks there, proves a bit-identical rebuild,
and returns the binaries as base64 for the host to hash and store.

    bash benchmark/b-line/fetch_juliet.sh    # one-time: download + select (network)
    bash benchmark/b-line/compile_juliet.sh  # compile + self-check + base64 return
    <V> benchmark/b-line/tools/build_manifest.py

Exact guest compile command per test case:

    x86_64-linux-gnu-gcc -O0 -g -fno-pie -no-pie -fno-stack-protector         -DINCLUDEMAIN -I support <testcase>.c support/io.c         -o <case>.elf -lpthread

Guest `readelf` self-check (must all pass, otherwise the case is `FAIL` and no
binary is written):

- `Class: ELF64`
- `Type: EXEC` (non-PIE by construction)
- `Machine: Advanced Micro Devices X86-64` (EM_X86_64)
- symbols `<testcase>_bad`, `<testcase>_good`, `main` present
- `.debug_info` section present (built with `-g`, never stripped)
- rebuild determinism: two independent compilations produce the same SHA-256

The host then decodes the returned tar, cross-checks
`guest_sha256 == host_sha256`, and records everything in
`binaries/build-report.json` and `binaries/SHA256SUMS`.

### Result (this preparation pass)

- **30/30 cases PASS** the self-check; 0 failed.
- Guest toolchain: `x86_64-linux-gnu-gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0`,
  guest `uname -m` = `aarch64`.
- All 30 rebuild deterministically (`deterministic_rebuild: true` in the report).
- Re-running `compile_juliet.sh` a second time produced **byte-identical
  `binaries/SHA256SUMS`** (compared with `diff`), i.e. same input → same
  SHA-256 across runs as well as within a run.
- Each binary is ~20-40 KiB, dynamically linked ELF64 ET_EXEC with debug info.
- Selected binaries: 5 per engine class, one per curated sink/flow; see
  `binaries/SHA256SUMS` (30 lines, `<sha256>  <cwe>/<case>.elf`).

Independent host-side integrity check (bytes only, no execution): every stored
ELF starts with `\x7fELF`, `EI_CLASS=2` (ELF64), `e_type=2` (ET_EXEC),
`e_machine=62` (EM_X86_64) — matching the guest `readelf` report 30/30.

## 4. Real-CVE candidates with public PoCs (41)

Method (all observations 2026-12-12, evidence kept in
`cve/poc-evidence.json` and `cve/nvd-cve-2.0.json`):

1. curate CVEs with a public PoC repository;
2. verify the repository exists via the GitHub REST API
   (`GET /repos/{owner}/{repo}`, HTTP status recorded) or via
   `GET /search/repositories?q=<CVE>+in:name&sort=stars` when discovery was
   needed; for a few small/uncertain repos also `GET /repos/{owner}/{repo}/contents`;
3. pull authoritative affected software/version, CWE and severity from the
   NIST NVD CVE API 2.0 (CPE ranges are kept verbatim in the manifest);
4. mark each candidate's fit for an **ELF** repair engine.

Headline numbers (also in `manifest.json` → `cve_summary`):

- **41** candidates, all with a real, currently existing public PoC link.
- **14** are directly relevant to ELF targets: 5 userland binaries + 9 shared
  libraries (x86_64 ELF64).
- **26** target the Linux kernel (plus **1** aarch64 Android PoC —
  CVE-2019-2215): the vulnerable artifact is the kernel image, *not* an ELF, so
  these are technique references for B-line, not directly repairable ELF targets.
- **15** are NVD-CWE-aligned with an engine class: CWE-416 ×8, CWE-125 ×3,
  CWE-122 ×2, CWE-476 ×2.
- License posture: 4 PoCs declare a license (MIT/Apache-2.0/GPL-3.0); **most
  declare none** → reference-only links, code is not redistributed here. The
  full run must download PoCs itself under each repository's terms.
- No ELF64 CWE-134 (format-string) real-CVE PoC repository was verified in this
  pass → recorded as a class gap (Juliet CWE134 covers the class). No CWE-121
  real-CVE PoC either (Juliet CWE121 covers it).

| # | CVE | Affected software (NVD) | NVD versions (CPE) | PoC (public) | PoC license | Repo stars | NVD CWE | Fit for this engine |
|---|-----|--------------------------|--------------------|--------------|-------------|------------|---------|---------------------|
| 1 | CVE-2014-0160 | OpenSSL (Heartbleed) | openssl:openssl >= 1.0.1 < 1.0.1g; filezilla-project:filezilla_server < 0.9.44 | [FiloSottile/Heartbleed](https://github.com/FiloSottile/Heartbleed) | MIT | 2373 | CWE-125 | direct-elf64-target (shared library) |
| 2 | CVE-2015-0235 | glibc gethostbyname (GHOST) | gnu:glibc >= 2.0 < 2.18; oracle:communications_application_session_controller < 3.7.1 | [tobyzxj/CVE-2015-0235](https://github.com/tobyzxj/CVE-2015-0235) | Apache-2.0 | 0 | CWE-787 | direct-elf64-target (shared library) |
| 3 | CVE-2016-5195 | Linux kernel mm (Dirty COW) | canonical:ubuntu_linux all versions in CPE; canonical:ubuntu_linux all versions in CPE | [gbonacini/CVE-2016-5195](https://github.com/gbonacini/CVE-2016-5195) | no license declared in repository metadata (reference-only link; code not redistributed) | 341 | CWE-362 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 4 | CVE-2017-16995 | Linux kernel eBPF | linux:linux_kernel >= 4.9 < 4.9.72; linux:linux_kernel >= 4.10 < 4.14.9 | [Al1ex/CVE-2017-16995](https://github.com/Al1ex/CVE-2017-16995) | no license declared in repository metadata (reference-only link; code not redistributed) | 15 | CWE-119 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 5 | CVE-2018-1000001 | glibc getcwd() | gnu:glibc <= 2.26; canonical:ubuntu_linux all versions in CPE | [0x00-0x00/CVE-2018-1000001](https://github.com/0x00-0x00/CVE-2018-1000001) | no license declared in repository metadata (reference-only link; code not redistributed) | 31 | CWE-787 | direct-elf64-target (shared library) |
| 6 | CVE-2019-18683 | Linux kernel v4l2 vivid | linux:linux_kernel >= 3.18 < 4.4.204; linux:linux_kernel >= 4.5 < 4.9.204 | [Limesss/cve-2019-18683](https://github.com/Limesss/cve-2019-18683) | no license declared in repository metadata (reference-only link; code not redistributed) | 1 | CWE-362, CWE-416 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 7 | CVE-2019-2215 | Android kernel binder | google:android all versions in CPE; debian:debian_linux all versions in CPE | [kangtastic/cve-2019-2215](https://github.com/kangtastic/cve-2019-2215) | no license declared in repository metadata (reference-only link; code not redistributed) | 139 | CWE-416 | non-x86_64-poc |
| 8 | CVE-2019-7304 | Ubuntu snapd (dirty_sock) | canonical:snapd < 2.37.1; canonical:ubuntu_linux all versions in CPE | [initstring/dirty_sock](https://github.com/initstring/dirty_sock) | GPL-3.0 | 681 | CWE-863 | direct-elf64-target |
| 9 | CVE-2020-14386 | Linux kernel AF_PACKET | linux:linux_kernel >= 4.6 < 4.9.239; linux:linux_kernel >= 4.10 < 4.14.201 | [cgwalters/cve-2020-14386](https://github.com/cgwalters/cve-2020-14386) | no license declared in repository metadata (reference-only link; code not redistributed) | 42 | CWE-250, CWE-787 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 10 | CVE-2020-1971 | OpenSSL (EDIPARTYNAME) | openssl:openssl >= 1.0.2 < 1.0.2x; openssl:openssl >= 1.1.1 < 1.1.1i | [MBHudson/CVE-2020-1971](https://github.com/MBHudson/CVE-2020-1971) | no license declared in repository metadata (reference-only link; code not redistributed) | 7 | CWE-476 | direct-elf64-target (shared library) |
| 11 | CVE-2021-22555 | Linux kernel netfilter | netapp:c400_firmware all versions in CPE; netapp:c250_firmware all versions in CPE | [veritas501/CVE-2021-22555-PipeVersion](https://github.com/veritas501/CVE-2021-22555-PipeVersion) | no license declared in repository metadata (reference-only link; code not redistributed) | 40 | CWE-787 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 12 | CVE-2021-26708 | Linux kernel vsock | linux:linux_kernel >= 5.5 < 5.10.13; netapp:aff_baseboard_management_controller all versions in CPE | [azpema/CVE-2021-26708](https://github.com/azpema/CVE-2021-26708) | no license declared in repository metadata (reference-only link; code not redistributed) | 0 | CWE-667 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 13 | CVE-2021-3156 | sudo | sudo_project:sudo >= 1.8.2 < 1.8.32; sudo_project:sudo >= 1.9.0 < 1.9.5 | [blasty/CVE-2021-3156](https://github.com/blasty/CVE-2021-3156) | no license declared in repository metadata (reference-only link; code not redistributed) | 1035 | CWE-193 | direct-elf64-target |
| 14 | CVE-2021-33909 | Linux kernel seq_file (Sequoia) | linux:linux_kernel >= 3.12.43 < 3.13; linux:linux_kernel >= 3.16 < 4.4.276 | [Liang2580/CVE-2021-33909](https://github.com/Liang2580/CVE-2021-33909) | no license declared in repository metadata (reference-only link; code not redistributed) | 78 | CWE-190, CWE-787 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 15 | CVE-2021-3449 | OpenSSL (renegotiation) | openssl:openssl >= 1.1.1 < 1.1.1k; debian:debian_linux all versions in CPE | [riptl/cve-2021-3449](https://github.com/riptl/cve-2021-3449) | no license declared in repository metadata (reference-only link; code not redistributed) | 223 | CWE-476 | direct-elf64-target (shared library) |
| 16 | CVE-2021-3493 | Ubuntu overlayfs | canonical:ubuntu_linux < 18.04; canonical:ubuntu_linux >= 18.04.1 < 20.04 | [briskets/CVE-2021-3493](https://github.com/briskets/CVE-2021-3493) | no license declared in repository metadata (reference-only link; code not redistributed) | 448 | CWE-270, CWE-863 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 17 | CVE-2021-3560 | polkit | polkit_project:polkit < 0.119; debian:debian_linux all versions in CPE | [secnigma/CVE-2021-3560-Polkit-Privilege-Esclation](https://github.com/secnigma/CVE-2021-3560-Polkit-Privilege-Esclation) | no license declared in repository metadata (reference-only link; code not redistributed) | 127 | CWE-863, CWE-754 | direct-elf64-target |
| 18 | CVE-2021-4034 | polkit pkexec | polkit_project:polkit < 121; redhat:enterprise_linux_server_update_services_for_sap_solutions all versions in CPE | [arthepsy/CVE-2021-4034](https://github.com/arthepsy/CVE-2021-4034) | no license declared in repository metadata (reference-only link; code not redistributed) | 1179 | CWE-787, CWE-125 | direct-elf64-target |
| 19 | CVE-2021-4154 | Linux kernel cgroup | linux:linux_kernel >= 5.1 < 5.4.134; linux:linux_kernel >= 5.5 < 5.10.52 | [Markakd/CVE-2021-4154](https://github.com/Markakd/CVE-2021-4154) | no license declared in repository metadata (reference-only link; code not redistributed) | 66 | CWE-416 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 20 | CVE-2021-43267 | Linux kernel TIPC | linux:linux_kernel >= 5.10 < 5.10.77; linux:linux_kernel >= 5.11 < 5.14.16 | [zzhacked/CVE-2021-43267](https://github.com/zzhacked/CVE-2021-43267) | no license declared in repository metadata (reference-only link; code not redistributed) | 4 | CWE-1284 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 21 | CVE-2021-44142 | Samba vfs_fruit | samba:samba < 4.13.17; samba:samba >= 4.14.0 < 4.14.12 | [horizon3ai/CVE-2021-44142](https://github.com/horizon3ai/CVE-2021-44142) | MIT | 10 | CWE-125, CWE-787 | direct-elf64-target |
| 22 | CVE-2022-0185 | Linux kernel fs_context | linux:linux_kernel >= 5.1 < 5.4.173; linux:linux_kernel >= 5.5 < 5.10.93 | [Crusaders-of-Rust/CVE-2022-0185](https://github.com/Crusaders-of-Rust/CVE-2022-0185) | no license declared in repository metadata (reference-only link; code not redistributed) | 377 | CWE-190, CWE-191 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 23 | CVE-2022-0847 | Linux kernel pipes (Dirty Pipe) | linux:linux_kernel >= 5.8 < 5.10.102; linux:linux_kernel >= 5.15 < 5.15.25 | [Arinerron/CVE-2022-0847-DirtyPipe-Exploit](https://github.com/Arinerron/CVE-2022-0847-DirtyPipe-Exploit) | GPL-2.0 | 1141 | CWE-665 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 24 | CVE-2022-0995 | Linux kernel watch_queue | linux:linux_kernel >= 5.8 < 5.10.106; linux:linux_kernel >= 5.11 < 5.15.29 | [Bonfee/CVE-2022-0995](https://github.com/Bonfee/CVE-2022-0995) | no license declared in repository metadata (reference-only link; code not redistributed) | 497 | CWE-787 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 25 | CVE-2022-1015 | Linux kernel nf_tables | linux:linux_kernel < 5.16.18; fedoraproject:fedora all versions in CPE | [pqlx/CVE-2022-1015](https://github.com/pqlx/CVE-2022-1015) | no license declared in repository metadata (reference-only link; code not redistributed) | 210 | CWE-787 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 26 | CVE-2022-25636 | Linux kernel netfilter nf_dup_netdev | linux:linux_kernel >= 5.4 < 5.4.182; linux:linux_kernel >= 5.5 < 5.10.103 | [Bonfee/CVE-2022-25636](https://github.com/Bonfee/CVE-2022-25636) | no license declared in repository metadata (reference-only link; code not redistributed) | 438 | CWE-269 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 27 | CVE-2022-2586 | Linux kernel nf_tables nft_object | siemens:simatic_s7-1500_tm_mfp_firmware < 1.1; siemens:sinec_os < 2.4 | [aels/CVE-2022-2586-LPE](https://github.com/aels/CVE-2022-2586-LPE) | no license declared in repository metadata (reference-only link; code not redistributed) | 22 | CWE-416 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 28 | CVE-2022-2588 | Linux kernel cls_route | linux:linux_kernel < 4.9.326; linux:linux_kernel >= 4.10 < 4.14.291 | [Markakd/CVE-2022-2588](https://github.com/Markakd/CVE-2022-2588) | no license declared in repository metadata (reference-only link; code not redistributed) | 488 | CWE-416, CWE-415 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 29 | CVE-2022-27666 | Linux kernel esp6 | linux:linux_kernel >= 4.11 < 4.14.274; linux:linux_kernel >= 4.15 < 4.19.237 | [plummm/CVE-2022-27666](https://github.com/plummm/CVE-2022-27666) | no license declared in repository metadata (reference-only link; code not redistributed) | 204 | CWE-787 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 30 | CVE-2022-29582 | Linux kernel io_uring | linux:linux_kernel < 5.10.111; linux:linux_kernel >= 5.11 < 5.15.34 | [Ruia-ruia/CVE-2022-29582-Exploit](https://github.com/Ruia-ruia/CVE-2022-29582-Exploit) | no license declared in repository metadata (reference-only link; code not redistributed) | 76 | CWE-362 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 31 | CVE-2022-34918 | Linux kernel nf_tables | linux:linux_kernel >= 4.1 < 4.14.316; linux:linux_kernel >= 4.15 < 4.19.284 | [randorisec/CVE-2022-34918-LPE-PoC](https://github.com/randorisec/CVE-2022-34918-LPE-PoC) | BSD-3-Clause | 243 | CWE-843 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 32 | CVE-2022-37434 | zlib inflateGetHeader | zlib:zlib <= 1.2.12; fedoraproject:fedora all versions in CPE | [xen0bit/CVE-2022-37434_poc](https://github.com/xen0bit/CVE-2022-37434_poc) | no license declared in repository metadata (reference-only link; code not redistributed) | 3 | CWE-787, CWE-120 | direct-elf64-target (shared library) |
| 33 | CVE-2023-0179 | Linux kernel netfilter nft_payload | linux:linux_kernel >= 5.5.0 < 5.10.164; linux:linux_kernel >= 5.11 < 5.15.89 | [TurtleARM/CVE-2023-0179-PoC](https://github.com/TurtleARM/CVE-2023-0179-PoC) | MIT | 214 | CWE-190 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 34 | CVE-2023-0386 | Linux kernel overlayfs | debian:debian_linux all versions in CPE; netapp:h300s_firmware all versions in CPE | [xkaneiki/CVE-2023-0386](https://github.com/xkaneiki/CVE-2023-0386) | no license declared in repository metadata (reference-only link; code not redistributed) | 417 | CWE-282, NVD-CWE-Other | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 35 | CVE-2023-2640 | Ubuntu overlayfs (+ CVE-2023-32629) | canonical:ubuntu_linux all versions in CPE | [g1vi/CVE-2023-2640-CVE-2023-32629](https://github.com/g1vi/CVE-2023-2640-CVE-2023-32629) | no license declared in repository metadata (reference-only link; code not redistributed) | 137 | CWE-863 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 36 | CVE-2023-32233 | Linux kernel nf_tables | linux:linux_kernel >= 3.13 < 4.14.315; linux:linux_kernel >= 4.15 < 4.19.283 | [oferchen/POC-CVE-2023-32233](https://github.com/oferchen/POC-CVE-2023-32233) | no license declared in repository metadata (reference-only link; code not redistributed) | 53 | CWE-416 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 37 | CVE-2023-4911 | glibc ld.so (Looney Tunables) | netapp:bootstrap_os all versions in CPE; siemens:simatic_s7-1500_cpu_1518-4_pn\/dp_mfp_firmware >= 3.1.5 | [leesh3288/CVE-2023-4911](https://github.com/leesh3288/CVE-2023-4911) | no license declared in repository metadata (reference-only link; code not redistributed) | 394 | CWE-122, CWE-787 | direct-elf64-target (shared library) |
| 38 | CVE-2023-6246 | glibc __vsyslog_internal | gnu:glibc >= 2.36 < 2.39; fedoraproject:fedora all versions in CPE | [elpe-pinillo/CVE-2023-6246](https://github.com/elpe-pinillo/CVE-2023-6246) | no license declared in repository metadata (reference-only link; code not redistributed) | 8 | CWE-122, CWE-787 | direct-elf64-target (shared library) |
| 39 | CVE-2024-0582 | Linux kernel io_uring | linux:linux_kernel >= 6.4 < 6.6.5; linux:linux_kernel all versions in CPE | [ysanatomic/io_uring_LPE-CVE-2024-0582](https://github.com/ysanatomic/io_uring_LPE-CVE-2024-0582) | no license declared in repository metadata (reference-only link; code not redistributed) | 101 | CWE-416 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 40 | CVE-2024-1086 | Linux kernel netfilter nf_tables | netapp:h300s_firmware all versions in CPE; netapp:h500s_firmware all versions in CPE | [Notselwyn/CVE-2024-1086](https://github.com/Notselwyn/CVE-2024-1086) | MIT | 2463 | CWE-416 | kernel-target-only (PoC is ELF64 userspace but the vulnerable artifact is not an ELF) |
| 41 | CVE-2024-2961 | glibc iconv (ISO-2022-CN-EXT) | gnu:glibc >= 2.1.93 < 2.40; netapp:active_iq_unified_manager all versions in CPE | [kyotozx/CVE-2024-2961-Remote-File-Read](https://github.com/kyotozx/CVE-2024-2961-Remote-File-Read) | no license declared in repository metadata (reference-only link; code not redistributed) | 5 | CWE-787 | direct-elf64-target (shared library) |

```
Legend: NVD versions come from NVD CPE ranges (verbatim in manifest.json).
"Fit for this engine" is: direct-elf64-target = vulnerable artifact is an
x86_64 ELF (binary or shared library); kernel-target-only = PoC is an ELF64
userspace exploit but the vulnerable artifact is the kernel; non-x86_64-poc =
PoC targets another architecture.
```

All 41 rows are `status: "todo"` in `manifest.json`: the PoC link, license and
NVD metadata are recorded, but PoC acquisition/build/contract authoring is
deliberately deferred to the B-line full run.

## 5. manifest.json

`manifest.json` is generated deterministically by `tools/build_manifest.py`
from committed inputs (selection + build report + CVE spec/evidence). Contents:

- `sources`: Juliet version/URL/SHA-256/license (+ license text SHA-256), NVD
  API + observation date, PoC evidence providers + observation date.
- `juliet_cases` (30): each `status: "compiled"` with source `{path, sha256,
  bytes}`, binary `{path, sha256, bytes, elf_class, elf_type, elf_machine,
  pie, debug_info}`, `compile_evidence` (guest toolchain, `readelf` checks,
  determinism, transfer integrity).
- `juliet_todo` (6): per engine class, full-suite size vs compiled count and
  the remaining candidates, `status: "todo"`.
- `juliet_summary`, `cve_candidates` (41, `status: "todo"` + evidence),
  `cve_summary` (fit counts, class alignment, class gaps),
  `blockers_and_limitations`.
- `juliet/filter/deferred` records CWE-415 and the CWE-125→CWE126 mapping.

Regenerate and verify:

    <V> benchmark/b-line/tools/build_manifest.py
    <V> - <<'PY'
    import json, hashlib, pathlib
    root = pathlib.Path("benchmark/b-line")
    m = json.loads((root / "manifest.json").read_text())
    for case in m["juliet_cases"]:
        data = (root / case["binary"]["path"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == case["binary"]["sha256"]
    print("manifest hash binding ok:", m["juliet_summary"]["compiled"], "binaries")
    PY

## 6. Blockers, gaps and honest caveats

- **Preparation only.** Nothing from the external corpus ran; there are no
  B-line verdicts yet. Denominator/cost numbers for B-line do not exist here
  and must not be inferred from this directory.
- **Kernel vs ELF.** Most public real-CVE PoCs are kernel exploits; the
  vulnerable artifact is the kernel image, not an ELF shared object. Only 14 of
  41 candidates are directly ELF-relevant. This is a property of the public PoC
  ecosystem, not a selection bug.
- **Class coverage gaps.** No verified public CWE-134 and no CWE-121 real-CVE
  PoC repository in this pass; Juliet supplies controlled coverage for both.
  CWE-415 remains deferred (no fixture on this branch).
- **CWE-125 mapping.** Juliet uses CWE126 for over-read; the mapping is
  explicit per case and in the manifest. It is a semantic counterpart, not a
  CWE-number match.
- **Licenses.** Juliet is CC0 (clean). PoC repositories are links, not vendored
  code; many declare no license. The full run must respect repository terms and
  must not commit PoC code without a compatible license.
- **Network snapshots age.** GitHub/NVD observations are dated 2026-12-12 and
  can rot; re-verify before the full run.
- **Toolchain scope.** Binaries are dynamically linked against the guest's
  x86_64 Ubuntu libc under qemu-user. Runtime behavior of Juliet cases was not
  exercised in this preparation pass.
- **GitHub HTML vs API.** Direct `github.com` HTML requests were unreliable
  from this host (one 10 s timeout observed); all evidence uses `api.github.com`,
  which answered consistently.
- **No repository downloads were needed to prove the halt**: Juliet downloaded
  fully (SHA-256 verified); no download blocker remains.

## 7. Reproduction

    # 1. Juliet download + selection (network, ~145 MiB; cached under /tmp)
    bash benchmark/b-line/fetch_juliet.sh

    # 2. compile + readelf self-check + base64 return (Lima guest required)
    bash benchmark/b-line/compile_juliet.sh

    # 3. manifest
    /Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python \
        benchmark/b-line/tools/build_manifest.py

Determinism checks already performed:

- `select_juliet.py --force` twice → byte-identical `juliet/selection.json`;
- `compile_juliet.sh` twice → byte-identical `binaries/SHA256SUMS`
  (each run also double-compiles every case in the guest and compares hashes);
- `build_manifest.py` twice → byte-identical `manifest.json`.

Key SHA-256 bindings (full list in `binaries/SHA256SUMS`; manifest carries all):

| File | SHA-256 |
|---|---|
| Juliet 1.3 zip | `ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb` |
| `juliet/selection.json` | `1a9191ccc6e86c07cf3df1099490e6465d5b9658db7f0ddb541eb18b5b7e2eb4` |
| `binaries/SHA256SUMS` | `884ac9cda08305b113389cf4c1e4fe0325bf9849042b8899c20ab4ef24f5bab4` |
| `binaries/build-report.json` | `c5fcfd738ccc0fe37b51862013db56fae5689aa0429506f79805e411668860ae` |
| `cve/poc-evidence.json` | `2d006b2a8eef1ee3f287eaab4a0244a54f9a9dda2783521dd1d76e906a16b782` |
| `cve/nvd-cve-2.0.json` | `fc733a4a80c849892ab909757717452918c19f34dc770f4c115d2140919f1447` |
| `cve/candidates-spec.json` | `10ba40c636a327e6f68c1b87cdedf155c63867db47bc75ef05d7c7651b1b9b62` |

## 8. What this task deliberately does NOT do

- no B-line sweep, no verdicts, no repair-rate/unsupported/cost numbers;
- no external PoC binaries built or executed (kernel PoCs would need a
  disposable privileged VM, which is out of scope for preparation);
- no contracts/cases for external corpus entries yet;
- no commit/push (Lead commits); no touching PR #113 or the main checkout;
- no ELF execution on the macOS host, ever.
