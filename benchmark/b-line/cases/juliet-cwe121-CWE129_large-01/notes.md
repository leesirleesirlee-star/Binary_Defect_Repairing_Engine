# juliet-cwe121-CWE129_large-01 (UNSUPPORTED)

Juliet 1.3 test case: testcases/CWE121_Stack_Based_Buffer_Overflow/s01/CWE121_Stack_Based_Buffer_Overflow__CWE129_large_01.c

**Status: unsupported.** Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, so a CaseSetV1 valid case (an input that does not reach bad()) cannot be constructed honestly; the case set is not frozen.

## Defect site (analysis only)

- confidence: auto-source-line
- kind: store
- address: 0x401287
- bytes: 8b45f8
- target: None
- instruction: mov -0x8(%rbp),%eax

## Guest probe evidence

- determinism of two empty runs: {"exit_equal": true, "signal_equal": true, "stdout_equal": true, "stderr_equal": true, "stable": true}
- argv/stdin invariance probe: {"argv_stdin_same_behavior": true, "env_add_changes_behavior": false}

