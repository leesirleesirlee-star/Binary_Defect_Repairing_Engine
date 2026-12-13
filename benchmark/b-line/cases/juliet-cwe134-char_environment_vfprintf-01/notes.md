# juliet-cwe134-char_environment_vfprintf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_vfprintf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: 96a1f7964ac7b6e9ba45a1c242f241128c4e56934d21cdd758856e70bf2d3b97
- parameterization: env

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x40137b
- bytes: e840feffff
- target: vfprintf@plt
- instruction: call 0x40137b <vfprintf@plt>
- roles: {"format_argument_register": "rsi", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-benign | valid | 0 | None | True |
| invalid-format | invalid | 0 | None | True |

