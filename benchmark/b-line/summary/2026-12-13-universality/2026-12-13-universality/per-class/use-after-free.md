# use-after-free (CWE-416)

| metric | value |
|---|---|
| runnable | 1 |
| verified | 1 |
| rejected | 0 |
| unsupported_runnable | 0 |
| unsupported_corpus | 5 |

Verified cases: cwe416-uaf-argv-01

Unsupported corpus records (5): Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, so a CaseSetV1 valid case (an input that does not reach bad()) cannot be constructed honestly; the ca

Mechanism: bypass_call / skip-nop5 (5x NOP5 over the direct free@plt call at 0x401285). Candidate sha256 matches the corpus-frozen candidate; invalid original SIGSEGV -> invalid candidate exit 0, valid cases unchanged.
