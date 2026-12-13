# juliet-cwe125-CWE129_fgets-01

Juliet 1.3 test case: testcases/CWE126_Buffer_Overread/s01/CWE126_Buffer_Overread__CWE129_fgets_01.c

- engine CWE: CWE-125 (Juliet CWE126)
- defect class: buffer-over-read
- binary sha256: bc5fb058527fc9c78b6d5d782445b9e9bf92e8b8fea0ea194f8e40631ecd337b
- parameterization: stdin

## Defect site

- confidence: auto-source-line
- kind: load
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

