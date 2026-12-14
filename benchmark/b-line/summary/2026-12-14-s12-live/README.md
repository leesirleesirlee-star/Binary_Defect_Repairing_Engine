# S1.2 GUI live integration: Strategy Artifact discovery + experience reuse (2026-12-14)

S1.2 wires the S1.1 open-strategy path into the GUI live repair flow while the
legacy three-mechanism baseline (error_branch / continue_stdout / continue)
stays first. One live run now follows:

1. **history first** - if a saved Strategy Artifact for the case matches the
   current frozen contract hash, re-apply it deterministically with the
   contract-aware engine, run the independent compliance checker, guest and
   frozen oracle. Verified -> verified, **zero model calls** (pathway
   `strategy_reuse`).
2. **legacy baseline** - the legacy AI-authored guard + closed mechanism set,
   unchanged, recorded in the mechanism ledger (pathway `legacy`).
3. **STRATEGY_DISCOVERY_REQUIRED** - only when history and legacy both fail:
   the model authors a declarative Strategy Artifact (strict schema, runner-bound
   provenance), the engine compiles/applies it, contract_compliance checks it
   independently (32 checks + manifest rebuild), the guest executes and the
   frozen oracle decides. Accepted -> saved to `var/evolve/strategy_history/`
   and the ledger (pathway `strategy_discovery`); the UI/API expose the
   artifact, manifest and verdict as downloads.

Acceptance requires BOTH `verdict == verified` AND `compliance.compliant == true`.

## Live runs (real provider, real Lima guest, frozen oracle)

Command: `python scripts/gui_live_repair.py --case-id <case> --mode live --out <dir>`

| run | case | pathway | legacy baseline | strategy | tokens | elapsed |
|---|---|---|---|---|---|---|
| discovery | cwe476-null-deref-stderr-01 | strategy_discovery | error_branch / continue_stdout / continue all rejected | 1st attempt valid+verified (atoms write_stream(fd=2)+branch_error_block) | 35,001 total (3,951 strategy) | 226.7 s |
| reuse | cwe476-null-deref-stderr-01 | strategy_reuse | not needed (history hit) | re-applied saved artifact; compliance 32 checks, manifest rebuild identical | **0** (0 AI calls) | **1.77 s** |
| legacy regression | cwe476-null-deref-argv-01 | legacy | error_branch verified (1/3 mechanisms explored) | not required | 28,531 | 86.3 s |

Discovery details: candidate `1a2a9b74...`, verdict `6a75984a...`, provenance
model deepseek-flash (provider/requested) while the model self-declared
`claude-sonnet-4-5` (recorded only as model_declared_by_model), contract
`a057e2f0...`, compliance compliant=true, failed=[], 32 checks, rebuilt
candidate+manifest byte-identical. Legacy authoring attempt 1 failed guard
lowering (memory base source unbound) -> recorded; attempt 2 guard lowered and
all three legacy mechanisms were rejected -> STRATEGY_DISCOVERY_REQUIRED.

Reuse details: history matched the current contract hash; engine replay +
compliance + guest + oracle verified; ledger for null-pointer-dereference now
records strategy accepted_runs=2, reuse_runs=1 with candidate/verdict hashes.

Legacy regression: existing three-mechanism path and mechanism ledger still
work; artifact downloads now include verdict.json as well.

## API/UI integration

- `POST /api/pipeline/live` (app/api.py) copies strategy-artifact.json and
  strategy-manifest.json into the run/task artifact dirs, returns
  `downloads.strategy_artifact` / `downloads.strategy_manifest`, records
  `pathway` + strategy info in the task pipeline record, and derives the task
  defect_class from the case contract.
- `GET /api/pipeline/replay/{run_id}/{name}` allows the two new artifact names
  (app/pipeline_replay.py).
- The live card (app/static/ui/chat/chat-view.mjs) renders pathway, legacy
  attempts, strategy attempts, bound provenance, contract hash, compliance
  checks/rebuild, declared validation plan vs independently executed CaseSet
  checks, and strategy downloads. chat-task.mjs reports the pathway-specific
  outcome sentence.
- cwe476-null-deref-stderr-01 is registered in LIVE_CASES and the verified
  replay registry; its demo-kit artifacts are saved under
  benchmark/b-line/demo-kit/bline-verified/cwe476-null-deref-stderr-01/.
- Real API test: `test_pipeline_live_api_reuses_saved_strategy` posts to
  /api/pipeline/live on this host, gets strategy_reuse verified, downloads the
  strategy artifact and manifest, and checks the task record (skipped when no
  guest/history is available).

## Evidence files

- cases/cwe476-null-deref-stderr-01/discovery/: live-result.json (full payload,
  attempts, compliance, phases), candidate.elf, strategy-artifact.json,
  strategy-manifest.json, edit-manifest.json, verdict.json, strategy prompt and
  raw response.
- cases/cwe476-null-deref-stderr-01/reuse/: live-result.json + artifacts.
- cases/cwe476-null-deref-argv-01/legacy/: live-result.json + artifacts.
- experience/: ledger snapshot and saved strategy history record.

## Honest boundary

- The strategy discovery run still relies on explicit guidance: the prompt
  states that the legacy closed set was tried and rejected, and asks for a new
  Strategy Artifact within the frozen contract. It does not claim autonomous
  detection of strategy-space insufficiency.
- The declared validation_plan is recorded as declared, not executed; the
  executed checks are the frozen CaseSet.
- Reuse is per-case + contract-hash bound (no cross-program transfer claimed);
  cross-class experience memory and ΔP measurement are S3 work.
