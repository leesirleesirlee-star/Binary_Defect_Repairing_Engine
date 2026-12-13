# juliet-cwe121-char_type_overrun_memmove-01 (UNSUPPORTED)

Juliet 1.3 test case: testcases/CWE121_Stack_Based_Buffer_Overflow/s01/CWE121_Stack_Based_Buffer_Overflow__char_type_overrun_memmove_01.c

**Status: unsupported.** Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, so a CaseSetV1 valid case (an input that does not reach bad()) cannot be constructed honestly; the case set is not frozen.

## Defect site (analysis only)

- confidence: auto-call-analysis-only
- kind: call
- address: 0x401271
- bytes: e831010000
- target: printLine
- instruction: None

## Guest probe evidence

- determinism of two empty runs: {"exit_equal": true, "signal_equal": true, "stdout_equal": true, "stderr_equal": true, "stable": true}
- argv/stdin invariance probe: {"argv_stdin_same_behavior": true, "env_add_changes_behavior": false}

