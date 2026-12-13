# juliet-cwe134-char_console_snprintf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_snprintf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: 623dec4943c7469de119f402893c6d3800d048335d7adae2be0b196fdb636760
- parameterization: stdin

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x401487
- bytes: e8b4fcffff
- target: snprintf@plt
- instruction: call 0x401487 <snprintf@plt>
- roles: {"format_argument_register": "rdx", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-hello | valid | 0 | None | True |
| valid-empty | valid | 0 | None | True |
| invalid-format | invalid | -11 | SIGSEGV | True |

