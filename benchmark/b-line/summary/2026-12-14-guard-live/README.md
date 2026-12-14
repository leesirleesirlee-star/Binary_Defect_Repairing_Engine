# Guard classes: live-authored error_branch run (2026-12-14)

Round-4 guard-class reruns after the reject-mode work (#223/#224: terminate
-> continue -> continue_stdout -> error_branch). Six runnable CWE-121/122/125
cases plus the runnable CWE-416 case were verified by the real pipeline; each
case directory keeps the authored plan, the applied candidate/manifest, the
guest observations and the case-oracle verdict.

| case | defect class | outcome | candidate sha256 (12) |
|---|---|---|---|
| cwe416-uaf-argv-01 | use-after-free | verified | 2373b97a1efb |
| juliet-cwe121-CWE129_fgets-01 | stack-buffer-overflow | verified | 16cbb1cccf88 |
| juliet-cwe121-CWE129_fscanf-01 | stack-buffer-overflow | verified | 5d2ae9168307 |
| juliet-cwe122-c_CWE129_fgets-01 | heap-buffer-overflow | verified | 7cd2ff19104a |
| juliet-cwe122-c_CWE129_fscanf-01 | heap-buffer-overflow | verified | 0ff7c36e3fa4 |
| juliet-cwe125-CWE129_fgets-01 | buffer-over-read | verified | 4ba541ca21fa |
| juliet-cwe125-CWE129_fscanf-01 | buffer-over-read | verified | 1e6ce78ae931 |
| cwe476-null-deref-argv-01 | null-pointer-dereference | verified | 61251ee51833 |

## GUI usage

The conversation console registers the six guard-class candidates as verified
replay cases (app/pipeline_replay.py; candidates under benchmark/b-line/demo-kit/bline-verified/).
Dropping the frozen binary plus a valid and a failing case makes the GUI re-run
original+candidate on the Lima guest and recompute the case-oracle verdict.
The CWE-121 fgets case also supports the full live AI path from the GUI:
authoring -> apply -> guest -> verdict -> archive, with the mechanism gate
and the persistent evolution ledger.

## Boundary

The verdict is produced by the deterministic verifier from guest observations;
the model only authored the proposal. No contract verdict is claimed for this
corpus.