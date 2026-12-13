# juliet-cwe121-CWE129_fgets-01

Juliet 1.3 test case: testcases/CWE121_Stack_Based_Buffer_Overflow/s01/CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_01.c

- engine CWE: CWE-121 (Juliet CWE121)
- defect class: stack-buffer-overflow
- binary sha256: eae48ab37a636aeaf658358fa0da66ab2220bea8393c35a8e84a3562472e51e2
- parameterization: stdin

## Defect site

- confidence: auto-source-line
- kind: store
- address: 0x401308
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

