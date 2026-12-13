# juliet-cwe134-char_environment_fprintf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_fprintf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: 235d59938e362b9f49e16d0b00c45598913f53779158bbe88527529dc2ebcafc
- parameterization: env

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x4013b2
- bytes: e8d9fdffff
- target: fprintf@plt
- instruction: call 0x4013b2 <fprintf@plt>
- roles: {"format_argument_register": "rsi", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-benign | valid | 0 | None | True |
| invalid-format | invalid | -11 | SIGSEGV | True |

