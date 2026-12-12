# B-line real-CVE subset — cases-cve (preparation pass, 2026-12-13)

Frozen, guest-calibrated ground truth for real CVE targets, plus honest
`unsupported` records for the candidates that cannot be expressed as deterministic
cases under this engine's supported shape. **This directory is corpus
preparation only: no repair is claimed here and no LLM/provider call was made**
(DEEPSEEK_API_KEY is unavailable in this environment; no token numbers are
invented).

Selected candidates: the five `target_kind: userland-elf` entries of
`benchmark/b-line/cve/candidates-spec.json` (the "userland binary" subset).

## Outcome for the five candidates

| # | CVE | product | engine class fit | result | records |
|---|---|---|---|---|---|
| 1 | CVE-2021-3156 | sudo (sudoedit) | CWE-122 heap-buffer-overflow | **cases frozen** (3 valid + 2 invalid, guest-calibrated) + crash reproduced SIGABRT | `CVE-2021-3156/` |
| 2 | CVE-2021-4034 | polkit pkexec (PwnKit) | out-of-bounds write, not one of the six classes | **unsupported** — target is PIE ET_DYN; PoC cannot fully reproduce in the qemu guest (setuid not honoured by binfmt) | `CVE-2021-4034/unsupported.md` |
| 3 | CVE-2021-44142 | Samba `vfs_fruit` (`smbd`) | CWE-122/787 heap OOB | **unsupported** — network daemon + live SMB server stack required; PoC is an info-leak checker (MIT), no crash oracle; smbd/impacket absent in guest | `CVE-2021-44142/unsupported.md` |
| 4 | CVE-2019-7304 | snapd (dirty_sock) | authorization / operational, not memory-safety | **unsupported** — no crash oracle, no supported class; needs snapd service + SSO/SSH; snapd absent in guest | `CVE-2019-7304/unsupported.md` |
| 5 | CVE-2021-3560 | polkit | authorization race, not memory-safety | **unsupported** — DBus service race, probabilistic oracle; no supported class | `CVE-2021-3560/unsupported.md` |

Headline honest count: **1 of 5 candidates produced frozen cases; 4 are
unsupported with measured, per-candidate reasons** (no candidate was marked
supported without a real guest observation).

## Directory layout

    cases-cve/
      README.md                     this file
      SHA256SUMS                    SHA-256 of every file below
      runner/run_cases.py           guest-side reference runner (uid 0, argv0, env,
                                    frozen expected_original checking)
      CVE-2021-3156/
        vuln.elf                    frozen target (sudo 1.9.5p1 build, ET_EXEC non-PIE)
        build.sh                    guest build recipe (source SHA-256 checked)
        contract.json               cve-cases-contract-v1 (stated criteria; repair unsupported)
        cases/cases.json            cve-cases-v1 frozen rows + execution contract
        site-info.json              manual localisation (function/symbol + basis, not claimed exact)
        poc-evidence.md             measured crash/valid evidence, provenance, limits
        license.md                  sudo ISC + third-party reference licenses
        LICENSE-sudo-1.9.5p1.txt    upstream license text (verbatim)
        evidence/                   raw measured evidence (readelf, crash runs, calibration, runner observations)
      CVE-2021-4034/unsupported.md  + evidence/ (pkexec, poc-repos, other-tools)
      CVE-2021-44142/unsupported.md
      CVE-2019-7304/unsupported.md
      CVE-2021-3560/unsupported.md

Nothing outside `benchmark/b-line/cases-cve/` is modified; `benchmark/b-line/cases/`,
`benchmark/b-line/tools/` and the rest of the repo are untouched.

## Frozen case model (cve-cases-v1)

Real CVE targets need execution controls that the A-line `CaseSetV1` does not
carry, so `cases.json` is a documented variant (`document: cve-cases-v1`):

```json
{
  "target": {"binary": "vuln.elf", "binary_sha256": "...", "elf_type": "ET_EXEC",
             "elf_machine": "EM_X86_64", "non_pie": true},
  "execution": {
    "argv0": "sudoedit",
    "exec_uid": 0,
    "environment": {"mode": "clean", "vars": {"SUDO_EDITOR": "/bin/true"}},
    "cwd": "/tmp",
    "timeout_seconds": 30
  },
  "cases": [
    {"id": "...", "kind": "valid|invalid", "argv": ["-h"], "stdin": "",
     "expected_original": {"exit_code": 0, "stdout": "...", "stderr": "..."},
     "calibration": {"runs": 1, "stdout_sha256": "..."}}
  ]
}
```

Semantics for `expected_original` (strict, same shape as CaseSetV1):

* `exit_code` + `stdout` + `stderr` must match **byte-exactly** (utf-8 text); or
* `{"signal": "<NAME>"}` must match the fatal signal; or
* `{"crash_or_undefined": true}` accepts any fatal signal / non-clean exit.
* qemu-user appends its own `qemu: uncaught target signal ...` line to the
  target stderr on fatal signals, so rows whose oracle is a signal freeze only the
  signal; the glibc diagnostic signature is recorded in `calibration`/evidence.

`contract.json` is `cve-cases-contract-v1`: product/class identity, the frozen
valid/invalid criteria, measured ground truth, and — for the sudo target —
`repair_status: "unsupported"` with the concrete reason (the defect is a heap
corruption inside a 4,996-byte `parse_args` function of a full binary, not an
audited libc call-site guard; no sanitiser/automatic localisation in this phase).
Frozen cases are behavioural ground truth for detection/localisation metrics, **not**
a repair claim. `site-info.json` marks localisation as `manual` with its basis and
explicitly lists what is not claimed (faulting instruction, call-site address,
stack trace).

## Reproducing the frozen CVE-2021-3156 rows (guest only)

The macOS host never executes an ELF. Compile, transfer and run inside the Lima
guest (`limactl shell binaryrepair`):

    # 1. build the frozen target (guest; ~2 min; hash-checked source)
    bash benchmark/b-line/cases-cve/CVE-2021-3156/build.sh
    #    expected vuln.elf SHA-256:
    #    ad4991bb9d565d667b4736321f62c21574f2ad07406a8f3255a12a80a64cdabd

    # 2. run all frozen rows through the reference runner (guest; uid 0 via sudo -n)
    python3 benchmark/b-line/cases-cve/runner/run_cases.py \
        --case-dir benchmark/b-line/cases-cve/CVE-2021-3156

    # expected: summary {"cases": 5, "matched": 5, "mismatched": 0}
    # invalid rows: exit_code=-6, signal=SIGABRT

The runner rebuilds the child environment from `execution.environment.vars`,
sets `argv[0]` (sudo enters sudoedit mode from the program name) and runs as
uid 0 (`sudo -n`) — all three are frozen in `cases.json`. Transfer to the
guest follows the repository convention (tar → base64 over stdin; the host only
hashes and stores bytes).

## Measured evidence (summary)

* Crash reproduction: trigger shape = option `-s`, one 0x5C backslash byte, then
  1000 `A` bytes, as uid 0 with `argv[0]=sudoedit`; **8/8 runs SIGABRT (exit
  134)**, stdout empty, stderr starts with `malloc(): invalid size (unsorted)`
  (5 runs normal env + 3 runs `env -i`, identical stderr SHA-256
  `d62f0dd8...`); a 100-byte over-long argument also aborts.
* Valid calibration: `-h` exit 0 with a 2,544-byte help text
  (`f1b9fc42...`); no args exit 1 with a 144-byte usage message
  (`690010ca...`); no-op edit `/etc/hostname` with `SUDO_EDITOR=/bin/true`
  exit 0 with `sudoedit: /etc/hostname unchanged` (`c085e3d7...`).
* Reference-runner calibration in the guest: **5/5 frozen rows matched**
  (`evidence/guest-runner-observations.json`, SHA-256 `f1c2ef4d...`;
  runtime euid=0, Linux 6.8.0-149-generic aarch64, python 3.12.3).
* Build determinism: two independent builds (same pinned path) produce the
  byte-identical `vuln.elf` `ad4991bb...`.
* pkexec (unsupported): package `policykit-1_0.105-26ubuntu1.1_amd64.deb`
  SHA-256 `ab004937...` is **ET_DYN (PIE)**; non-root run refuses
  (`pkexec must be setuid root`); root `--version` works
  (`pkexec version 0.105`); PwnKit argc=0 + crafted GCONV env reaches the OOB
  environment write (GLib reports a failed `UTF-8` → `PWNKIT` conversion) but
  exits 127 with usage — **no crash signal**, no code-exec marker. See
  `CVE-2021-4034/unsupported.md`.

## Licenses

| source | license | how recorded here |
|---|---|---|
| sudo 1.9.5p1 (target binary) | ISC-style (upstream `doc/LICENSE`) | license text vendored verbatim (`CVE-2021-3156/LICENSE-sudo-1.9.5p1.txt`, SHA-256 `505c5955...`); binary redistributed under it |
| Qualys advisory (facts) | advisory text | link only |
| blasty/CVE-2021-3156 PoC | **no license declared** | link + pinned commit/tarball SHA-256 only, code not vendored |
| arthepsy/CVE-2021-4034 PoC | **no license declared** | link + pinned hash only |
| horizon3ai/CVE-2021-44142 PoC | MIT | link + pinned identity; no code vendored (no Samba stack actioned) |
| initstring/dirty_sock | GPL-3.0 | link + pinned hash only, no code vendored |
| secnigma/CVE-2021-3560 PoC | **no license declared** | link + pinned hash only |
| polkit / Samba / snapd upstream | LGPL-2.1+ / GPL-family / GPL-3.0 | not downloaded or redistributed in this pass, so not re-verified; recorded as such |

## Limitations (read before using these files)

1. **Only 1 of 5 candidates became cases.** The other four reasons are measured
   and per-candidate, not hand-waving: PIE target + qemu setuid limitation
   (pkexec); network-daemon shape (Samba); unsupported authorization classes
   (snapd, polkit). No case was fabricated to hit a target count.
2. **No repair claim.** The frozen sudo target is a full 1.6 MB binary; repair
   status is explicitly `unsupported` and localisation is `manual` (function +
   symbol evidence, no faulting instruction). Do not report these as repaired.
3. **Engine shape:** these records only make sense for a non-PIE ET_EXEC,
   supported-class repair path; the sudo target satisfies the ELF shape, the
   pkexec target does not.
4. **Environment-bound ground truth:** the frozen rows require uid 0, argv0
   `sudoedit`, clean env with `SUDO_EDITOR=/bin/true`, and the pinned guest
   toolchain/build path; the qemu loader's stderr line is excluded from strict
   comparison (signal-only rows).
5. **No live model step** (no API key); no tokens are reported anywhere.
6. Network observations (GitHub/NVD/Launchpad) are dated snapshots taken
   2026-12-12/13, not verdicts.
