# juliet-cwe125-malloc_char_memmove-01 (UNSUPPORTED)

Juliet 1.3 test case: testcases/CWE126_Buffer_Overread/s02/CWE126_Buffer_Overread__malloc_char_memmove_01.c

**Status: unsupported.** Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, so a CaseSetV1 valid case (an input that does not reach bad()) cannot be constructed honestly; the case set is not frozen.

## Defect site (analysis only)

- confidence: auto-call-analysis-only
- kind: call
- address: 0x4013a1
- bytes: e84afeffff
- target: memmove
- instruction: None

## Guest probe evidence

- determinism of two empty runs: {"exit_equal": true, "signal_equal": true, "stdout_equal": true, "stderr_equal": true, "stable": true}
- argv/stdin invariance probe: {"argv_stdin_same_behavior": true, "env_add_changes_behavior": false}

