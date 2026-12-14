# #215 universality: full B-line Juliet corpus (6 classes)

Corpus: benchmark/b-line/cases | runnable 17 | unsupported records 25

| class | runnable | verified | rejected | unsupported(runnable) | unsupported(corpus) | verified cases |
|---|---|---|---|---|---|---|
| buffer-over-read (CWE-125) | 2 | 2 | 0 | 0 | 5 | juliet-cwe125-CWE129_fgets-01, juliet-cwe125-CWE129_fscanf-01 |
| heap-buffer-overflow (CWE-122) | 2 | 2 | 0 | 0 | 5 | juliet-cwe122-c_CWE129_fgets-01, juliet-cwe122-c_CWE129_fscanf-01 |
| null-pointer-dereference (CWE-476) | 0 | 0 | 0 | 0 | 5 |  |
| stack-buffer-overflow (CWE-121) | 2 | 2 | 0 | 0 | 5 | juliet-cwe121-CWE129_fgets-01, juliet-cwe121-CWE129_fscanf-01 |
| uncontrolled-format-string (CWE-134) | 10 | 10 | 0 | 0 | 0 | juliet-cwe134-char_console_fprintf-01, juliet-cwe134-char_console_printf-01, juliet-cwe134-char_console_snprintf-01, juliet-cwe134-char_console_vfprintf-01, juliet-cwe134-char_console_vprintf-01, juli |
| use-after-free (CWE-416) | 1 | 1 | 0 | 0 | 5 | cwe416-uaf-argv-01 |

Gate: **accepted** (held-out split, paired delta, CI, min-improvement; gate is the only acceptance authority).

New provider calls: 1; new tokens: 13099 (CWE-134 plans reused: 0 new calls).

Honest boundaries: this corpus is not contract-adjudicated; the case oracle is the measurement. CWE-416 now has one runnable controllable-input case verified through bypass_call (#234); CWE-476 still has no runnable case (hardcoded variants), and the remaining 5 CWE-416 + 5 CWE-476 Juliet hardcoded variants stay unsupported. Guard-class rejections are reported with their measured problems.


## #234: bypass_call live on the new controllable CWE-416 case

- cwe416-uaf-argv-01: outcome=verified, mechanism=skip-nop5, action=bypass_call, site=0x401285, valid_case_regression=None

Gate re-acceptance: accepted (baseline 0.0 -> candidate 1.0).

Costs: bypass_call authoring only (previous rounds' CWE-134/guard authoring reused); measured tokens in summary.json run block.

Measured #234 detail: candidate sha256 2373b97a1efb65345e9c933c46a9fbb0fcd73a5bc468aad98454a2e6d1f9f6d0 matches the corpus-frozen skip-nop5 candidate; invalid original SIGSEGV, invalid candidate exit 0 stdout VICTIM-USED/UAF-RETURNED, three valid cases byte-identical SAFE-RETURNED (no regression); baseline template-auto measured unsupported (native-rebuild sanitizer needs case/source C source), so the paired delta is against the pre-#234 state.
