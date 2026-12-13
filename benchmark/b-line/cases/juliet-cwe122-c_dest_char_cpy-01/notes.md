# juliet-cwe122-c_dest_char_cpy-01 (UNSUPPORTED)

Juliet 1.3 test case: testcases/CWE122_Heap_Based_Buffer_Overflow/s10/CWE122_Heap_Based_Buffer_Overflow__c_dest_char_cpy_01.c

**Status: unsupported.** Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, so a CaseSetV1 valid case (an input that does not reach bad()) cannot be constructed honestly; the case set is not frozen.

## Defect site (analysis only)

- confidence: auto-call-analysis-only
- kind: call
- address: 0x401358
- bytes: e8d3fdffff
- target: strcpy
- instruction: None

## Guest probe evidence

- determinism of two empty runs: {"exit_equal": true, "signal_equal": true, "stdout_equal": true, "stderr_equal": true, "stable": true}
- argv/stdin invariance probe: {"argv_stdin_same_behavior": true, "env_add_changes_behavior": false}

