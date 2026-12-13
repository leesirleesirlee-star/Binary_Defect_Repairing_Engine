# juliet-cwe134-char_console_fprintf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_fprintf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: f7b23b71cb03ea9434014acd62ab20866e1acf1f1a3425293b1e202777c372a9
- parameterization: stdin

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x4013f4
- bytes: e877fdffff
- target: fprintf@plt
- instruction: call 0x4013f4 <fprintf@plt>
- roles: {"format_argument_register": "rsi", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-hello | valid | 0 | None | True |
| valid-empty | valid | 0 | None | True |
| invalid-format | invalid | -11 | SIGSEGV | True |

