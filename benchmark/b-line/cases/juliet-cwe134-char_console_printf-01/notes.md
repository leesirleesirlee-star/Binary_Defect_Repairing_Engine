# juliet-cwe134-char_console_printf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_printf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: 72aba8b4f7ef61380873afc0ab6736be753f84783b535f151943acfb426b70cc
- parameterization: stdin

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x4013ca
- bytes: e851fdffff
- target: printf@plt
- instruction: call 0x4013ca <printf@plt>
- roles: {"format_argument_register": "rdi", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-hello | valid | 0 | None | True |
| valid-empty | valid | 0 | None | True |
| invalid-format | invalid | -11 | SIGSEGV | True |

