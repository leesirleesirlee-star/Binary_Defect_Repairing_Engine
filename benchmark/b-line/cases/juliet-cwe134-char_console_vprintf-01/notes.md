# juliet-cwe134-char_console_vprintf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_vprintf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: af24a8bb780f8aec2438142fb2569e83d9fc0bbaee66d8f529402c7b7090afc3
- parameterization: stdin

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x401354
- bytes: e847feffff
- target: vprintf@plt
- instruction: call 0x401354 <vprintf@plt>
- roles: {"format_argument_register": "rdi", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-hello | valid | 0 | None | True |
| valid-empty | valid | 0 | None | True |
| invalid-format | invalid | 0 | None | True |

