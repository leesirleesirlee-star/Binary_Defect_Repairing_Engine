# juliet-cwe134-char_console_vfprintf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_vfprintf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: 9333476c3ab63c282c660abda404182fb0ba71fcd980bff89b6028844b99e4bb
- parameterization: stdin

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x40135b
- bytes: e840feffff
- target: vfprintf@plt
- instruction: call 0x40135b <vfprintf@plt>
- roles: {"format_argument_register": "rsi", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-hello | valid | 0 | None | True |
| valid-empty | valid | 0 | None | True |
| invalid-format | invalid | 0 | None | True |

