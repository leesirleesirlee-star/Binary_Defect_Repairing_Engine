# juliet-cwe190-overflow-01 - CWE-190 integer-overflow
Class: integer-overflow (CWE-190)
Evidence: static_only (real public-corpus fixture; no candidate verdict)

## Provenance and license
Independent gcc build (schema value independent-c-build, ADR-0010) of a verbatim NIST Juliet 1.3 test case, not hand-written.
- suite: NIST Juliet Test Suite for C/C++ 1.3 (2017-10-01)
- source: testcases/CWE190_Integer_Overflow/s02/CWE190_Integer_Overflow__int_fgets_add_01.c
- license: CC0 1.0 Universal (public domain dedication)
- build: build/build.sh on the local Lima guest with x86_64-linux-gnu-gcc-13;
  two builds are byte-identical
- committed build inputs: build/source.c (verbatim), build/support/ (Juliet
  testcasesupport), build/defect.s (compiler -S listing)

## The defect
CWE190_Integer_Overflow__int_fgets_add_01_bad reads an int from stdin line 2 with fgets/atoi (line 1 is
consumed by goodB2G), then:
- CWE-369: divides 100 by it with no zero check; a zero divisor raises SIGFPE
  at the idivl instruction (contract parameters.defect_instruction).
- CWE-190: evaluates data + 1 with no INT_MAX check; INT_MAX wraps to INT_MIN
  (signed overflow is UB; the wrap is the calibrated deterministic behavior of
  this frozen build on the guest, not a portability claim).

## Manifest shape limitation
FixtureManifestV2 pins defect_site.kind to call, but this class's defect is a machine
instruction, not a call. The manifest records the main -> _bad call as defect_site
(the invocation of the defect function) and the true instruction site in
parameters.defect_instruction (address, bytes, mnemonic). reserved_range records the
largest genuinely zero-filled .text padding run; it is not a repair cave.

## Frozen contract and cases
contract.json (schema v2) freezes the stdin channel and the valid/invalid domains;
cases/cases.json freezes three cases with expected_original calibrated by two guest
runs each. Invalid cases set expected_candidate to crash_or_undefined because the class
has no audited repair primitive on this branch (declared_but_unimplemented, analysis-only). The fixture is for
localization and generalization evidence, not for a repair verdict.

Guest build/calibration evidence: 
docs/fixture/2026-12-13-juliet-fixtures.md
