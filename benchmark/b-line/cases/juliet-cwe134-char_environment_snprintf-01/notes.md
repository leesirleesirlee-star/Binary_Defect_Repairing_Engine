# juliet-cwe134-char_environment_snprintf-01

Juliet 1.3 test case: testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_snprintf_01.c

- engine CWE: CWE-134 (Juliet CWE134)
- defect class: uncontrolled-format-string
- binary sha256: da3a49a6325c6d1b8e42f63f7166d89d08d37bbb03f317a78ee7f9bb1ab3bef8
- parameterization: env

## Defect site

- confidence: auto-bad-path-clone
- kind: call
- address: 0x401445
- bytes: e816fdffff
- target: snprintf@plt
- instruction: call 0x401445 <snprintf@plt>
- roles: {"format_argument_register": "rdx", "format_data_source": "stdin line 2 (console) or ADD env var (environment)"}

Raw guest objdump: site/_bad.disassembly.txt

## Guest oracle (original binary, calibrated twice)

| case | kind | exit | signal | deterministic |
|------|------|------|--------|---------------|
| valid-benign | valid | 0 | None | True |
| invalid-format | invalid | -11 | SIGSEGV | True |

