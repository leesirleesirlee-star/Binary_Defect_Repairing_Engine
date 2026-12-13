# #215 universality: full B-line Juliet corpus through the generality pipeline

Base: /tmp/generality-wt @ main b5d8cf6 (after #206 + #213 merges). Host never executes an ELF; all guest work in Lima binaryrepair.

## Inventory

| class | runnable | verified | rejected | unsupported (runnable) | unsupported (corpus) |
|---|---|---|---|---|---|
| buffer-over-read (CWE-125) | 2 | 0 | 2 | 0 | 5 |
| heap-buffer-overflow (CWE-122) | 2 | 0 | 2 | 0 | 5 |
| null-pointer-dereference (CWE-476) | 0 | 0 | 0 | 0 | 5 |
| stack-buffer-overflow (CWE-121) | 2 | 0 | 2 | 0 | 5 |
| uncontrolled-format-string (CWE-134) | 10 | 10 | 0 | 0 | 0 |
| use-after-free (CWE-416) | 0 | 0 | 0 | 0 | 5 |

## Gate (only acceptance authority)

- decision: **accepted**; reasons: []
- held-out split rule: per-class sorted ids: 1 held-out per guard class, first/middle/last for CWE-134
- held-out ids: juliet-cwe121-CWE129_fgets-01, juliet-cwe122-c_CWE129_fgets-01, juliet-cwe125-CWE129_fgets-01, juliet-cwe134-char_console_fprintf-01, juliet-cwe134-char_environment_fprintf-01, juliet-cwe134-char_environment_vprintf-01
- rates: baseline 0.0 -> candidate 0.5
- gate artifact: gate-result.json; ledger: ledger.json

## Costs (measured, not estimated)

- this authoritative run: 0 new provider calls (all 6 guard authoring responses reused; CWE-134 in-place plans reused).
- recorded guard authoring: 6 provider calls / 130,570 tokens (bounded prompt windows).
- development overhead this task: one discarded first authoring pass 6 calls / 927,650 tokens (fixture_id binding bug before apply); total authoring spent this task 1,058,220 tokens.
- CWE-134 plans: 586,987 tokens already spent on 2026-12-13, reused with 0 new calls.

## Apply paths exercised

- replace-inplace: {"candidates": 10, "verified": 10, "evidence": "live/inplace-2026-12-13/cases-refrozen"}
- guard-cave-free-injection: {"candidates": 4, "verified": 0, "rejected_case_oracle": 4, "note": "guard reject path writes stderr/exit 1; frozen expected_candidate for these corpus cases expects the program's own stdout bounds message, exit 0 and continued execution"}
- guard-intent-lowering: {"candidates": 2, "applied": 0, "rejected": 2, "note": "predicate-IR lowerer supports memory byte compares only eq/ne against imm8; the model authored lt/ge on a memory operand, so the honest outcome is rejected with the lowering reason"}
- skip-nop5: {"candidates": 0, "note": "not exercised: CWE-416/476 have no runnable CaseSetV1 case in the frozen corpus (hardcoded Juliet variants)"}

## Honest boundaries

- This corpus is not a contract-adjudicated suite; the frozen case oracle is the measurement, the gate is the only acceptance authority.
- CWE-121/122/125 guard candidates are applied with the raw-binary cave-free instruction guard; the measured case-oracle verdict is reported even when rejected.
- CWE-134 cases reuse the already-recorded real-provider in-place plans (0 new provider calls); their evidence lives in live/inplace-2026-12-13/cases-refrozen.
- CWE-416/476 have no runnable cases: the 10 Juliet hardcoded variants cannot express a valid CaseSetV1 case (unsupported.json reason); they are outside the gate denominator.
- CWE-121/122/125 guard authoring is real provider authoring: 2 cases rejected because the predicate-IR lowerer does not encode memory lt/ge; 4 applied candidates rejected by the frozen case oracle because the guard reject path (stderr, exit 1) differs from the frozen expected candidate (stdout message, exit 0, continued execution).

## Evidence

- per-case evidence: cases/<case_id>/ (authoring prompt/response/fix-plan/cost, apply artifacts, guest observations, verdict, case-result.json)
- per-class: per-class/<class>.json + .md; gate-result.json; ledger.json; SHA256SUMS


- all-case index: cases-index.json (41 records: 16 runnable + 25 corpus-unsupported)
