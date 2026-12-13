# juliet-cwe122-c_CWE129_fgets-01

Juliet 1.3 test case: testcases/CWE122_Heap_Based_Buffer_Overflow/s06/CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_01.c

- engine CWE: CWE-122 (Juliet CWE122)
- defect class: heap-buffer-overflow
- binary sha256: 798b8f28160deb83c2fa8d17ba5b96edefce96caae1583d60fbe0f2b24e04563
- parameterization: stdin

## Defect site

- confidence: auto-source-line
- kind: store
- address: 0x4013a3
- bytes: 8b45fc
- target: None
- instruction: mov -0x4(%rbp),%eax
- roles: {"base": "buffer", "index": "data", "bound": 10, "element": "int", "array_bytes": 40}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-7 | valid | 0 | None | True |
| valid-9-boundary | valid | 0 | None | True |
| invalid-100 | invalid | 0 | None | True |

