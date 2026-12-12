# Live model-authored repair evidence (2026-12-12)

This directory holds the evidence for the first **live** (real provider, not mock)
model-authored machine-code repair: a `deepseek-flash` call authored a `FixPlanV3`
guard for `fixtures/null-deref-01`, the engine compiled it to a candidate, and the
candidate was judged by the deterministic verifier.

## Provenance

| Item | Value |
|---|---|
| Fixture | `null-deref-01` (CWE-476, fixture revision 2) |
| Defect site | `0x401432` (`call strcpy@plt`) |
| Model | `deepseek-flash` (live API, 3 independent runs) |
| Prompt SHA-256 | `a11ab656def9…` (identical across the three runs) |
| Runs | 3/3 schema-valid FixPlanV3 |
| Chosen plan | run 1 (`plan-675caf0a34ed`); run 3 is the same guard |
| Candidate SHA-256 | `04115ddd8dfc8f6fbfdd13623c395d08a0263dfc6b7a70209f2726b234a65b83` |
| Host static verdict | `unverified` (V0/V1/V4 pass, V2/V3 `not_run` on the host) |

`audit-records-3-runs.json` keeps every raw response; the raw model text is
**untrusted display data**, never a verdict. Run 2's guard is retained as a real
model error: its length-scan path can accept a NULL destination, so plan selection
picks run 1/3 (the null-guard shape).

## Reproduce

```bash
python scripts/live_evidence.py \
  --fixture fixtures/null-deref-01 \
  --plan docs/plan/evidence/live-ai-2026-12-12/plan.json \
  --finding docs/plan/evidence/live-ai-2026-12-12/finding-v3.json \
  --out var/live/null-deref-01
```

The `live-ai-evidence` workflow runs the same step on a disposable Linux guest,
executes the original and the candidate, and writes the deterministic verdict;
the run id and verdict are recorded in `docs/plan/evidence/G5-LIVE-AI.md`.

## Boundary

The audit is a plan, not a verdict. The key never enters this directory, the
records or the logs. Dynamic success is claimed only from the guest run +
`pipeline.verify.verdict`, scoped to the frozen contract and corpus.