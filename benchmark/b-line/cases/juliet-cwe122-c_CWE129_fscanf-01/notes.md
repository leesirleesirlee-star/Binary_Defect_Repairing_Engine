# juliet-cwe122-c_CWE129_fscanf-01

Juliet 1.3 test case: testcases/CWE122_Heap_Based_Buffer_Overflow/s06/CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fscanf_01.c

- engine CWE: CWE-122 (Juliet CWE122)
- defect class: heap-buffer-overflow
- binary sha256: eadde4a177927604a404ec84e0b15a12d87f276d37a092ebb4ae4350fd78b0b6
- parameterization: stdin

## Defect site

- confidence: auto-source-line
- kind: store
- address: 0x401359
- bytes: 8b45ec
- target: None
- instruction: mov -0x14(%rbp),%eax
- roles: {"base": "buffer", "index": "data", "bound": 10, "element": "int", "array_bytes": 40}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-7 | valid | 0 | None | True |
| valid-9-boundary | valid | 0 | None | True |
| invalid-100 | invalid | 0 | None | True |

