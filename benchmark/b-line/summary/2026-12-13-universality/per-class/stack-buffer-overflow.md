# stack-buffer-overflow (CWE-121)

| metric | value |
|---|---|
| runnable | 2 |
| verified | 0 |
| rejected | 2 |
| unsupported_runnable | 0 |
| unsupported_corpus | 5 |

Verified cases: (none)

Rejected reasons (measured):
- case-oracle: exit_code expected 0 got 1; stdout expected b'Calling good()...\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\nFinished good()\nCalling bad()...\nERROR: Array index is out-of-bounds\nFinished bad()\n' got b''; stderr expected b'' got
- intent-lower: memory byte compare supports only eq/ne against an imm8, got ge

Unsupported (runnable but no measured verdict):

## Unsupported corpus records (5)

- Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, so a CaseSetV1 valid case (an input that does not reach bad()
