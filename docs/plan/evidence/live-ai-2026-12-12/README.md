# Live model-authored repair evidence (2026-12-12)

This directory holds the first **live** (real provider, not mock) model-authored
machine-code repair: a DeepSeek-compatible call authored a `FixPlanV3` guard for
`fixtures/null-deref-01`, the engine compiled it to a candidate, the disposable
guest executed it, and the deterministic verifier returned
`verified_against_stated_criteria`.

Full record: [`../G5-LIVE-AI.md`](../G5-LIVE-AI.md).

## Result

| Item | Value |
|---|---|
| Fixture | `null-deref-01` (CWE-476, revision 2) |
| Defect site | `0x401432` (`call strcpy@plt`) |
| Provider/model | live DeepSeek-compatible API, gateway model `deepseek-flash` |
| Runs | 3 independent; **3/3 schema-valid** `FixPlanV3` |
| Prompt SHA-256 | `a11ab656def951b3c1b162a08fbe24f5a49e9775001106b371240aa8f67f3c08` |
| Chosen plan | run 1 `plan-675caf0a34ed` (run 3 authored the same guard) |
| Candidate SHA-256 | `04115ddd8dfc8f6fbfdd13623c395d08a0263dfc6b7a70209f2726b234a65b83` |
| Guest original check | `observed_original` / `all_cases_match` |
| Guest verdict | **`verified_against_stated_criteria`** (V0–V4 pass, V5 `not_run`) |

## Commands

Host (compile only, never executes an ELF):

```bash
python scripts/live_evidence.py \
  --fixture fixtures/null-deref-01 \
  --plan docs/plan/evidence/live-ai-2026-12-12/plan.json \
  --finding docs/plan/evidence/live-ai-2026-12-12/finding-v3.json \
  --out var/live/null-deref-01
```

Guest (disposable Linux; here a Lima Ubuntu VM with `qemu-x86_64` binfmt because
the host is aarch64):

```bash
ulimit -c 0
python3 guest/run_cases.py --fixture fixtures/null-deref-01 --timeout 10 --out original.json
python3 guest/run_cases.py --fixture fixtures/null-deref-01 --elf candidate.elf --out candidate.json
```

Host verifier (deterministic, reads bytes only):

```bash
python -m pipeline.verify.verdict --fixture-dir fixtures/null-deref-01 \
  --contract fixtures/null-deref-01/contract.json \
  --cases fixtures/null-deref-01/cases/cases.json \
  --observations guest/candidate.json --manifest edit-manifest.json \
  --original-elf fixtures/null-deref-01/vuln.elf --candidate-elf candidate.elf \
  --out guest/verdict.json
```

## Files

- `plan.json`, `finding-v3.json` — the model-authored plan and the frozen role binding
- `audit-records-3-runs.json` — every raw live response (untrusted display data)
- `disassembly-view.json` — deterministic prompt input
- `candidate.elf`, `edit-manifest.json`, `verdict-static-host.json` — compiled artifacts and host static verdict
- `guest/` — original/candidate observations, original-check, deterministic verdict, guest environment
- `live-evidence.workflow.yml.txt` — the CI workflow the owner can add with a workflow-scoped token; this token cannot push it

## Boundary

The audit is a plan, not a verdict. The provider key never enters this directory,
the records or the logs. The guest ran the x86-64 target under `qemu-user`; the
original oracle matches all cases, but a native x86-64 rerun is recommended before
quoting this as the canonical dynamic evidence. The verdict is scoped to the frozen
contract and corpus.