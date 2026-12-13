# Juliet CWE-369 / CWE-190 fixtures - build and guest calibration (2026-12-13)

**Status:** static-only evidence for the two public-corpus fixtures from #117
(PR #148, M1 review blockers 4/6/9/10/3).
**Fixtures:** fixtures/juliet-cwe369-divide-01, fixtures/juliet-cwe190-overflow-01.
**Scope:** these classes are analysis-only on this branch (no audited repair
primitive or static certificate). This record documents the public-corpus
provenance, the deterministic build and the guest calibration of the original
binary. It is not a repair verdict.

## 1. Public corpus and license

- suite: NIST Juliet Test Suite for C/C++ 1.3 (2017-10-01),
  https://samate.nist.gov/SARD/test-suites/112
- zip sha256 (the suite fetched and verified during #125 preparation):
  ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb
- license: CC0 1.0 Universal (public domain dedication); the verbatim sources are
  committed under each fixture build/source.c

| fixture | verbatim Juliet source | source sha256 |
|---|---|---|
| juliet-cwe369-divide-01 | testcases/CWE369_Divide_by_Zero/s01/CWE369_Divide_by_Zero__int_fgets_divide_01.c | c4a5fc3d377ce8bd312ad00a50867e557c3a3e7aa982b45dc583732750209678 |
| juliet-cwe190-overflow-01 | testcases/CWE190_Integer_Overflow/s02/CWE190_Integer_Overflow__int_fgets_add_01.c | 1670ea33be573d5c9a9e6b451b397fcfb105b773db4d0cde5109ba6bfd58b020 |

## 2. Deterministic build (Lima guest only; the host never executes an ELF)

Toolchain observed in the guest: x86_64-linux-gnu-gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0; GNU ld (GNU Binutils for Ubuntu) 2.42.
Command (also committed as each fixture build/build.sh):

    x86_64-linux-gnu-gcc -O0 -g -fno-pie -no-pie -fno-stack-protector \
        -DINCLUDEMAIN -I build/support build/source.c build/support/io.c \
        -o vuln.elf -lpthread

Each fixture was compiled twice in the guest; the two builds are byte-identical
(the same hash as the committed vuln.elf):

| fixture | vuln.elf sha256 (build 1 = build 2) | size |
|---|---|---|
| juliet-cwe369-divide-01 | 6ecb2d44b8f3ffca16bd9fd40513a60ea612cde1c3f5870f87330665471818af | 26432 |
| juliet-cwe190-overflow-01 | fe0aa39660ccb2cab490b522accdc487362aec7c7b38312ef501ae25d9343a69 | 26568 |

## 3. Guest calibration of the original behavior

The committed vuln.elf was uploaded to the Lima guest and every frozen case in
cases/cases.json was executed twice via subprocess (no shell), stdin exactly as
frozen in the case. The host never executed an ELF. The calibration procedure is
the same one used by the fixture oracle:

    # inside the Lima guest (limactl shell binaryrepair)
    chmod +x fixtures/<fixture>/vuln.elf
    python3 <runner with the fixture cases>   # two runs per case

Observed (two runs identical for every case):

| fixture | case | kind | stdin | original observation |
|---|---|---|---|---|
| juliet-cwe369-divide-01 | valid-100-7 | valid | 100\n7\n | exit 0 (deterministic stdout recorded in cases/cases.json) |
| juliet-cwe369-divide-01 | valid-100-1 | valid | 100\n1\n | exit 0 (deterministic stdout recorded in cases/cases.json) |
| juliet-cwe369-divide-01 | invalid-100-0 | invalid | 100\n0\n | signal SIGFPE |
| juliet-cwe190-overflow-01 | valid-5-7 | valid | 5\n7\n | exit 0 (deterministic stdout recorded in cases/cases.json) |
| juliet-cwe190-overflow-01 | valid-5-0 | valid | 5\n0\n | exit 0 (deterministic stdout recorded in cases/cases.json) |
| juliet-cwe190-overflow-01 | invalid-5-intmax | invalid | 5\n2147483647\n | exit 0 (deterministic stdout recorded in cases/cases.json) |

Determinism: every case produced identical exit code, signal, stdout and stderr
across its two runs. The frozen expected_original values in cases/cases.json are
copied from these observations. Invalid cases use expected_candidate
crash_or_undefined because the class has no audited repair primitive
(declared_but_unimplemented).

## 4. Frozen hashes

Each fixture SHA256SUMS lists every committed artifact; the documents bind to
each other (contract.binary_sha256 = manifest.binary.sha256 = sha256(vuln.elf),
manifest.cases.sha256 = sha256(cases/cases.json), manifest.poc.sha256 =
sha256(cases/poc.txt), manifest.provenance.base_sha256 = sha256(build/source.c),
manifest.provenance.assembly.sha256 = sha256(build/defect.s)).

| fixture | contract sha256 | cases sha256 | manifest sha256 |
|---|---|---|---|
| juliet-cwe369-divide-01 | d5c919005bda5366b59276c337278265b104070a2ed8556690cd335bbf01f647 | 2324d025a3a8fb434211a5b74689a3592f452ba916c50f94dabdd27a9f203e21 | 2004d812ca295da98681296f25f1c65f6ac87d1d1407ee66b39b9e94d37c2c3b |
| juliet-cwe190-overflow-01 | ea1ccdd53ab1a9d719cc7241eba2224d4f790d190b0a8e355e6ba71df201c81c | 65ab23a13bbe5531b6f8f4f6a84d4c9bf18fa4812e787d0a4dccc3c0df6a93dc | ff0c538fb3e8a5cc4d2fff1eb068a7fd6b4ba2d9cb3f274ecc2fee5eb89dc4d1 |

## 5. Boundaries

- The manifest schema models defect_site as a call; both classes are
  instruction-level defects (idiv / add). The manifest records the main -> _bad
  call as its defect_site and the true instruction site in
  parameters.defect_instruction (address, bytes, mnemonic), exercised by the
  fixture tests.
- reserved_range records a genuinely zero-filled .text padding run; it is not a
  repair cave.
- evidence is static_only: no candidate, no verdict, no repair claim. This record
  is provenance + original-behavior calibration only.
- No network is used during the build or calibration; the guest executes the
  x86-64 target through qemu-user binfmt.

Reproduce: run each fixture build/build.sh in the Lima guest, then re-run the
calibration with the committed cases. The fixture tests (tests/fixture) verify
the document schemas, the hash bindings and the instruction-level defect site
without executing the ELF.

