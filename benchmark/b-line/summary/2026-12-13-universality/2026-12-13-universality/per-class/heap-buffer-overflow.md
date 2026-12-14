# heap-buffer-overflow (CWE-122)

| metric | value |
|---|---|
| runnable | 2 |
| verified | 2 |
| rejected | 0 |
| unsupported_runnable | 0 |
| unsupported_corpus | 5 |

Verified cases: juliet-cwe122-c_CWE129_fgets-01, juliet-cwe122-c_CWE129_fscanf-01

Unsupported corpus records (5): Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, so a CaseSetV1 valid case (an input that does not reach bad()) cannot be constructed honestly; the ca
