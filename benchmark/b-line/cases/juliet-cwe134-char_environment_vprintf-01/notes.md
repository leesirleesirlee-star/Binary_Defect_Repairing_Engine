# juliet-cwe134-char_environment_vprintf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_vprintf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: d5da8edfa1e88f3d556c39d73ea169a2d33de3252cc680159432428a035e9e30
- parameterization: env

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x401374
- bytes: e847feffff
- target: vprintf@plt
- instruction: call 0x401374 <vprintf@plt>
- roles: {"format_argument_register": "rdi", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-benign | valid | 0 | None | True |
| invalid-format | invalid | 0 | None | True |

