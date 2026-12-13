# juliet-cwe134-char_environment_printf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_printf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: 4bac7db37d0634a29bbca4778ab999da85a0f03ec06cc1569eb566fe03f96b28
- parameterization: env

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x401388
- bytes: e8b3fdffff
- target: printf@plt
- instruction: call 0x401388 <printf@plt>
- roles: {"format_argument_register": "rdi", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-benign | valid | 0 | None | True |
| invalid-format | invalid | -11 | SIGSEGV | True |

