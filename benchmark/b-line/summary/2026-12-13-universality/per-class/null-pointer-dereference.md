# null-pointer-dereference (CWE-476)

| metric | value |
|---|---|
| runnable | 0 |
| verified | 0 |
| rejected | 0 |
| unsupported_runnable | 0 |
| unsupported_corpus | 5 |

Verified cases: (none)

Unsupported (runnable but no measured verdict):

## Unsupported corpus records (5)

- Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, so a CaseSetV1 valid case (an input that does not reach bad()
