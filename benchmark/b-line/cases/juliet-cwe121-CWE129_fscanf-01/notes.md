# juliet-cwe121-CWE129_fscanf-01

Juliet 1.3 test case: testcases/CWE121_Stack_Based_Buffer_Overflow/s01/CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_01.c

- engine CWE: CWE-121 (Juliet CWE121)
- defect class: stack-buffer-overflow
- binary sha256: 9f0e42ec710d62b4268df477749b247dce5438798e8a15f48ac4c26fcd71359e
- parameterization: stdin

## Defect site

- confidence: auto-source-line
- kind: store
- address: 0x4012be
- bytes: 8b45f8
- target: None
- instruction: mov -0x8(%rbp),%eax
- roles: {"base": "buffer", "index": "data", "bound": 10, "element": "int", "array_bytes": 40}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-7 | valid | 0 | None | True |
| valid-9-boundary | valid | 0 | None | True |
| invalid-100 | invalid | 0 | None | True |

