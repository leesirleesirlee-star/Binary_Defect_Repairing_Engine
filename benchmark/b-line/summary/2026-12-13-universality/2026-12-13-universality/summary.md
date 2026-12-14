# #215 universality: full B-line Juliet corpus (6 classes)

Corpus: benchmark/b-line/cases | runnable 16 | unsupported records 25

| class | runnable | verified | rejected | unsupported(runnable) | unsupported(corpus) | verified cases |
|---|---|---|---|---|---|---|
| buffer-over-read (CWE-125) | 2 | 0 | 2 | 0 | 5 |  |
| heap-buffer-overflow (CWE-122) | 2 | 0 | 2 | 0 | 5 |  |
| null-pointer-dereference (CWE-476) | 0 | 0 | 0 | 0 | 5 |  |
| stack-buffer-overflow (CWE-121) | 2 | 0 | 2 | 0 | 5 |  |
| uncontrolled-format-string (CWE-134) | 10 | 10 | 0 | 0 | 0 | juliet-cwe134-char_console_fprintf-01, juliet-cwe134-char_console_printf-01, juliet-cwe134-char_console_snprintf-01, juliet-cwe134-char_console_vfprintf-01, juliet-cwe134-char_console_vprintf-01, juli |
| use-after-free (CWE-416) | 0 | 0 | 0 | 0 | 5 |  |

Gate: **accepted** (held-out split, paired delta, CI, min-improvement; gate is the only acceptance authority).

New provider calls: 6; new tokens: 151869 (CWE-134 plans reused: 0 new calls).

Honest boundaries: this corpus is not contract-adjudicated; the case oracle is the measurement. CWE-416/476 have no runnable Juliet case (structural hardcoded variants) and stay unsupported. Guard-class rejections are reported with their measured problems.


## Guard rerun after #230-#233 (continue_stdout, main cd120fa)

Corpus integrity repair: #226 changed four store-kind fixture-manifest.json files without refreshing cases/manifest.json; the four fixture_manifest_sha256 entries were resynced (manifest sha256 6b528d247377d226ca0a1ef2e7da405150ca8282e5f27b80a1145af22328ce65).

| case | reject_mode | outcome | measured reason |
|---|---|---|---|
| juliet-cwe121-CWE129_fgets-01 | continue_stdout | rejected | stdout expected b'Calling good()...\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\nFinished good()\nCalling bad()...\nERROR: Array index is out-of-bounds\nFinished bad()\n' got b'ERROR:  |
| juliet-cwe121-CWE129_fscanf-01 | continue_stdout | rejected | stdout expected b'Calling good()...\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\nFinished good()\nCalling bad()...\nERROR: Array index is out-of-bounds\nFinished bad()\n' got b'ERROR:  |
| juliet-cwe122-c_CWE129_fgets-01 | continue_stdout | rejected | stdout expected b'Calling good()...\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\nFinished good()\nCalling bad()...\nERROR: Array index is out-of-bounds\nFinished bad()\n' got b'ERROR:  |
| juliet-cwe122-c_CWE129_fscanf-01 | continue_stdout | rejected | stdout expected b'Calling good()...\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\n0\n0\n0\n0\n0\n0\n0\n1\n0\n0\nFinished good()\nCalling bad()...\nERROR: Array index is out-of-bounds\nFinished bad()\n' got b'ERROR:  |
| juliet-cwe125-CWE129_fgets-01 | continue_stdout | rejected | stdout expected b'Calling good()...\n0\n0\nFinished good()\nCalling bad()...\nERROR: Array index is out-of-bounds\nFinished bad()\n' got b'ERROR: Array index is out-of-bounds\nCalling good()...\n0\n0\ |
| juliet-cwe125-CWE129_fscanf-01 | continue_stdout | rejected | stdout expected b'Calling good()...\n0\n0\nFinished good()\nCalling bad()...\nERROR: Array index is out-of-bounds\nFinished bad()\n' got b'ERROR: Array index is out-of-bounds\nCalling good()...\n0\n0\ |

Outcome: 0/6 verified this round (same count as #215 and the #223/#224 rerun), but a different measured blocker: continue_stdout applies and writes the message, yet the guard's unbuffered write(1) appears before the program's buffered stdio output, and the branch-over-site skip continues into the program's own print loop (buffer zeros / stale value) instead of the program's error branch. One CWE-122 fscanf guard also rejected frozen valid inputs. No verified claim is made; negative results retained.

Gate re-acceptance: accepted (baseline 0.0 -> candidate 0.5; same stratified holdout rule; CWE-134 holdout drives the improvement, guard classes unchanged with no regression).

Costs: 6 guard authoring calls / 151869 tokens this round; cumulative authoring across the three rounds 1253001 tokens; CWE-134 plans reused (586,987 tokens already spent).
