# In-place literalize live re-run (task-29/task-30, 2026-12-13)

Real provider re-run of the 10 format-string B-line cases after the in-place literalize fallback (no RX cave) and the deterministic schema-invalid retry. No frozen corpus file was changed; model = deepseek-flash; key decoded in memory and injected as DEEPSEEK_API_KEY only.

## Result

| metric | value |
|---|---|
| cases | 10 |
| verified (guest case oracle) | 3 |
| rejected (candidate produced, guest verdict rejected) | 7 |
| unsupported | 0 |
| llm_tokens total | 586987 |
| schema retries total | 0 |
| guest_seconds total | 19.169 |

## Per-case

| case | outcome | verdict | replace_apply | inplace_mode | const | cert | tokens | rounds/retries | candidate sha256 | verdict sha256 |
|---|---|---|---|---|---|---|---|---|---|---|
| juliet-cwe134-char_console_printf-01 | rejected | rejected | inplace | window | 0x4020c8 | True | 58000 | 1/0 | 7b40133c79eedf35 | c5e25809847b0e72 |
| juliet-cwe134-char_console_fprintf-01 | rejected | rejected | inplace | window | 0x4020cc | True | 71525 | 1/0 | f68e623c0547b024 | 796dbcf678340327 |
| juliet-cwe134-char_console_snprintf-01 | verified | verified | inplace | window | 0x4020c8 | True | 52380 | 1/0 | 2ca9f60025aaeebe | e52ca42eb86dbd55 |
| juliet-cwe134-char_console_vprintf-01 | rejected | rejected | inplace | window | 0x4020c8 | True | 65848 | 1/0 | aa971362cdbb61bc | c7f8042df486a471 |
| juliet-cwe134-char_console_vfprintf-01 | rejected | rejected | inplace | window | 0x4020c8 | True | 62231 | 1/0 | 2bea4bab30cc421c | de210e1822f4b5d3 |
| juliet-cwe134-char_environment_printf-01 | verified | verified | inplace | window | 0x4020bc | True | 47097 | 1/0 | 1c2962d89530338c | 17046b7948ea3a42 |
| juliet-cwe134-char_environment_fprintf-01 | verified | verified | inplace | window | 0x4020c0 | True | 52643 | 1/0 | 7d4171acf6d8246d | 6eda8e79cd588804 |
| juliet-cwe134-char_environment_snprintf-01 | rejected | rejected | inplace | window | 0x4020c0 | True | 53625 | 1/0 | 068020d35a36c724 | e8e7bd39cd4f3f1f |
| juliet-cwe134-char_environment_vprintf-01 | rejected | rejected | inplace | window | 0x4020c0 | True | 68727 | 1/0 | efa37606776c107b | c1bb2aeeef5dbf07 |
| juliet-cwe134-char_environment_vfprintf-01 | rejected | rejected | inplace | window | 0x4020c0 | True | 54911 | 1/0 | 52e45b60d6b24549 | 470230adf6b1df8f |

## Why 7 cases are rejected (measured, not hidden)

- 4 console printf/fprintf/vprintf/vfprintf cases: the candidate is a real in-place literalize and the guest ran both binaries; the frozen expected_candidate (builder line 353: data = parts[1] + NL) inserts the raw stdin newline after the input, while the vulnerable program strips the trailing newline before calling printf. The guest candidate output matches the observable stripped input, so this frozen invalid expectation cannot be satisfied without breaking the frozen valid expectation (corpus expectation inconsistency).
- 3 environment vprintf/vfprintf/snprintf cases: the manifest defect site points at one of several PLT-call clones; the bad path calls a different clone, so the single-site in-place fix lands on a sink the bad path does not execute. Multi-site patch prototype started but not finished in the box (3 vprintf call sites measured: 0x401374/0x4014fb/0x401651).

## Evidence

- juliet-cwe134-char_console_printf-01: candidate 7b40133c79eedf35ffe2b6276944e21ab9781464891c7e164924835ec27d740b, verdict c5e25809847b0e7247a4b7f3206ca538d0b363ce3094a36ecbb9a2951d624b11, repair-report cases/juliet-cwe134-char_console_printf-01/repair/live/repair-report.json
- juliet-cwe134-char_console_fprintf-01: candidate f68e623c0547b024c031c3f6540b61231a2217e27cdb1ab8ded530fd4d5e7df8, verdict 796dbcf678340327f9216f03b70cc30fc35d76a556cf8db20e0093fc2fcd712a, repair-report cases/juliet-cwe134-char_console_fprintf-01/repair/live/repair-report.json
- juliet-cwe134-char_console_snprintf-01: candidate 2ca9f60025aaeebe1851ef9da36076b092b29a70a08a2197fe36810f3f9fcf3d, verdict e52ca42eb86dbd5545ab6e29803c90097f28c06f73835afe327db77f719e6cbd, repair-report cases/juliet-cwe134-char_console_snprintf-01/repair/live/repair-report.json
- juliet-cwe134-char_console_vprintf-01: candidate aa971362cdbb61bc2a46b0efa80f1acf778849bc4c842d0062c56d2f8c88d1e4, verdict c7f8042df486a4710d2851c094d31715d395316ad36047dfc68837de65e2156b, repair-report cases/juliet-cwe134-char_console_vprintf-01/repair/live/repair-report.json
- juliet-cwe134-char_console_vfprintf-01: candidate 2bea4bab30cc421cab86070787526b68d3b1d433fcafd1dd769dcb21cee67c61, verdict de210e1822f4b5d34644608e7671598d6857e3dd2c1c9169689d511900746295, repair-report cases/juliet-cwe134-char_console_vfprintf-01/repair/live/repair-report.json
- juliet-cwe134-char_environment_printf-01: candidate 1c2962d89530338c5f4b42af29e88f324dcd84ff2d0f3041368962e908e82fe9, verdict 17046b7948ea3a4200a89cce6944d6a4048848b89906058596acce0178c25e14, repair-report cases/juliet-cwe134-char_environment_printf-01/repair/live/repair-report.json
- juliet-cwe134-char_environment_fprintf-01: candidate 7d4171acf6d8246dd2ae161088d191e417f9e874e35407f0b2df9a9a5ef7f2de, verdict 6eda8e79cd58880463737bfd277a3b2ad99b87cfedcaec4634ebff2d5f056a19, repair-report cases/juliet-cwe134-char_environment_fprintf-01/repair/live/repair-report.json
- juliet-cwe134-char_environment_snprintf-01: candidate 068020d35a36c72426439a6aabbe40d862d3c02fc6ed119f9d3dea4b4f51549d, verdict e8e7bd39cd4f3f1f2b9aa4b035475d9a8a31eac2cc50d98fbca6e7832c1acef2, repair-report cases/juliet-cwe134-char_environment_snprintf-01/repair/live/repair-report.json
- juliet-cwe134-char_environment_vprintf-01: candidate efa37606776c107b8d8258fcbc3d5fd7db3aa72d80ae27d75e8af887b913bd13, verdict c1bb2aeeef5dbf07da428fe940e9473f92d8995105ffe167e1ec7923c9a57005, repair-report cases/juliet-cwe134-char_environment_vprintf-01/repair/live/repair-report.json
- juliet-cwe134-char_environment_vfprintf-01: candidate 52e45b60d6b2454918615b12f3a4c477d0b7b74d701349b92b8a0be00f0ea04e, verdict 470230adf6b1df8fba6c3d655b6ba17741344ebda6b24414945a950b4319d0ca, repair-report cases/juliet-cwe134-char_environment_vfprintf-01/repair/live/repair-report.json
## Refrozen corpus re-verification (task-31 fix, 2026-12-13)

The frozen corpus defects behind the 7 rejections were fixed upstream
(console expected_candidate now reflects the real strip semantics; the four
va_list cases point at the sink clone the bad path actually calls). The
existing provider plans were reused: 4 candidates rebuilt at the corrected
defect sites, 6 candidates reused unchanged; **0 new provider calls**.

| case | candidate | rebuilt? | case-oracle (cases-only) |
|---|---|---|---|
| juliet-cwe134-char_console_printf-01 | 7b40133c79eedf35 | no | consistent |
| juliet-cwe134-char_console_fprintf-01 | f68e623c0547b024 | no | consistent |
| juliet-cwe134-char_console_snprintf-01 | 2ca9f60025aaeebe | no | consistent |
| juliet-cwe134-char_console_vprintf-01 | dcfe5d1a1fc41b09 | yes | consistent |
| juliet-cwe134-char_console_vfprintf-01 | f6637d68002e1f30 | yes | consistent |
| juliet-cwe134-char_environment_printf-01 | 1c2962d89530338c | no | consistent |
| juliet-cwe134-char_environment_fprintf-01 | 7d4171acf6d8246d | no | consistent |
| juliet-cwe134-char_environment_snprintf-01 | 068020d35a36c724 | no | consistent |
| juliet-cwe134-char_environment_vprintf-01 | c82c31d4e733f7ac | yes | consistent |
| juliet-cwe134-char_environment_vfprintf-01 | c753ff2379004d41 | yes | consistent |

> **Superseded note (M1 review #207):** the pre-refreeze rows in this file are historical.
> The authoritative post-refreeze record is cases-refrozen/REFROZEN.json (10/10
> case-oracle-consistent against the refrozen CaseSetV1 expectations; cases-only driver
> comparison, no contract verdict). The evolve closed loop (#36/#213) adds a third number:
> end-to-end verified 8/10 via gate-accepted mechanisms.

## Reconciliation (refreeze 前 vs refreeze 后)

| stage | result |
|---|---|
| refreeze 前（历史，本文件上半部分） | **3 case-oracle-consistent / 7 rejected / 0 unsupported** (586987 tokens) |
| refreeze 后（0 new provider calls） | **10 / 10 case-oracle-consistent / 0 rejected / 0 unsupported** |

The refrozen row is a cases-only driver comparison against the refrozen CaseSetV1
expectations. **No contract verdict (verified_against_stated_criteria) was produced by this
corpus**; it is not a product-level guest-verified claim.

Refrozen corpus evidence: benchmark/b-line/cases/_evidence/guest-verification-2026-12-13-refreeze.json
(sha256 a921e9a0467b3cfa53716e05f4db5995f9c8eaca71fb407547148bc08d8ea087), with per-case candidate_expectation_derivation records.

Spend: 0 new tokens; the 586,987 tokens of the provider plans were already counted above.
