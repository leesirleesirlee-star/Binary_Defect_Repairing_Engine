# S1.2 GUI live integration: Strategy Artifact discovery + experience reuse (2026-12-14)

S1.2 wires the S1.1 open-strategy path into the GUI live repair flow while the
legacy three-mechanism baseline (error_branch / continue_stdout / continue)
stays first. One live run follows:

1. **history first** - if a saved Strategy Artifact for the case matches the
   current frozen contract hash, re-apply it deterministically with the
   contract-aware engine, run the independent compliance checker, guest and
   frozen oracle. Verified -> verified, **zero model calls** (pathway
   `strategy_reuse`). No provider key is required for this path.
2. **legacy baseline** - the legacy AI-authored guard + closed mechanism set,
   recorded per authoring attempt in the mechanism ledger (pathway `legacy`).
   Only reached when history did not produce a verified repair.
3. **STRATEGY_DISCOVERY_REQUIRED** - only when history and legacy both fail
   (or no provider key made them impossible): the model authors a declarative
   Strategy Artifact (strict schema, runner-bound provenance), the engine
   compiles/applies it, contract_compliance checks it independently (32 checks
   + manifest rebuild), the guest executes and the frozen oracle decides.
   Accepted -> saved to `var/evolve/strategy_history/` and the ledger (pathway
   `strategy_discovery`); UI/API expose artifact, manifest and verdict.

Acceptance requires BOTH `verdict == verified` AND `compliance.compliant == true`.

## Review fixes (PR #250 review, 2026-12-14)

1. **History reuse no longer depends on the provider key.** The key is loaded
   lazily and only required when the legacy AI baseline or strategy discovery
   actually needs an AI call. A missing key with a valid history yields
   `strategy_reuse` verified (0 tokens, 0 AI calls, `provider_key_available:
   false`); without history it yields a rejected payload with an explicit
   `provider_key_error` instead of aborting.
2. **Legacy facts are accurate.** `legacy_closed_set.mechanisms` is derived
   from the actual `MECHANISMS` tuple (3 mechanisms; no "terminate").
   `legacy_closed_set.state` distinguishes `all_mechanisms_rejected`,
   `partial`, `guard_lowering_failed`, `authoring_failed`, `failed` and
   `not_run`, and the note only claims what actually happened. The prompt
   facts carry the per-round records that produced the state.
3. **All legacy rounds are preserved.** `legacy_rounds` keeps every authoring
   attempt (authoring status, lowering status, gate status, gate attempts,
   error). Per-round gate results are flattened for display and for the
   strategy prompt facts (`authoring_attempt` on each entry); an earlier
   round's lowering failure is never overwritten by a later round.

Three targeted tests cover these: no-key history reuse (real driver subprocess
with guest, skipped without guest/history), accurate legacy facts/note for all
states, and two-round negative-evidence preservation; the live card renders
the accurate legacy state and all rounds.

## Live runs (real provider, real Lima guest, frozen oracle; post-fix rerun)

Command: `python scripts/gui_live_repair.py --case-id <case> --mode live --out <dir>`

| run | case | pathway | legacy baseline | strategy | tokens | elapsed |
|---|---|---|---|---|---|---|
| discovery | cwe476-null-deref-stderr-01 | strategy_discovery | attempt 1 lowering failed; attempt 2 executed error_branch / continue_stdout / continue, all rejected | attempt 1 schema-rejected, attempt 2 valid+verified (write_stream(fd=2)+branch_error_block) | 42,499 total (9,670 strategy) | 243.0 s |
| reuse | cwe476-null-deref-stderr-01 | strategy_reuse | not needed (history hit) | saved artifact re-applied; compliance 32 checks, manifest rebuild identical | **0** (0 AI calls) | 1.35 s |
| no-key reuse | cwe476-null-deref-stderr-01 | strategy_reuse | not needed | same, with `--key-file /tmp/no-such-key-xyz` and no env key; `provider_key_available=false` | **0** (0 AI calls) | 1.34 s |
| legacy regression | cwe476-null-deref-argv-01 | legacy | attempt 1 lowering failed; attempt 2 error_branch verified (partial, 1/3 mechanisms) | not required | 27,005 | 164.3 s |

Discovery details: candidate `1a2a9b74...`, verdict `6a75984a...`, provenance
model deepseek-flash (provider/requested) while the model self-declared
`gpt-5` (recorded only as model_declared_by_model), contract `a057e2f0...`,
compliance compliant=true, failed=[], 32 checks, rebuilt candidate+manifest
byte-identical. Prompt facts checked: mechanisms = [error_branch,
continue_stdout, continue], state all_mechanisms_rejected, rounds [attempt 1
lowering failed, attempt 2 gate 3 rejected]; gate.attempts kept all three
round-2 attempts with `authoring_attempt: 2`.

Reuse details: history matched the current contract hash; engine replay +
compliance + guest + oracle verified; ledger for null-pointer-dereference
records strategy accepted_runs=2, reuse_runs=2 after discovery + reuse + no-key
run.

Legacy regression: existing three-mechanism path and mechanism ledger still
work; both authoring rounds are kept (attempt 1 lowering failure + attempt 2
error_branch verified); artifacts include verdict.json.

## API/UI integration

- `POST /api/pipeline/live` (app/api.py) copies strategy-artifact.json and
  strategy-manifest.json into the run/task artifact dirs, returns
  `downloads.strategy_artifact` / `downloads.strategy_manifest`, records
  `pathway` + strategy info in the task pipeline record, and derives the task
  defect_class from the case contract.
- `GET /api/pipeline/replay/{run_id}/{name}` allows the two new artifact names
  (app/pipeline_replay.py).
- The live card (app/static/ui/chat/chat-view.mjs) renders pathway, legacy
  state + executed mechanisms + every attempt (tagged by authoring round),
  strategy attempts, bound provenance, contract hash, compliance
  checks/rebuild, declared validation plan vs independently executed CaseSet
  checks, and strategy downloads. chat-task.mjs reports pathway-specific
  outcome text.
- cwe476-null-deref-stderr-01 is registered in LIVE_CASES and the verified
  replay registry; its demo-kit artifacts are saved under
  benchmark/b-line/demo-kit/bline-verified/cwe476-null-deref-stderr-01/.
- Real API test: `test_pipeline_live_api_reuses_saved_strategy` posts to
  /api/pipeline/live on this host, gets strategy_reuse verified, downloads the
  strategy artifact and manifest, and checks the task record (skipped when no
  guest/history is available).

## Evidence files

- cases/cwe476-null-deref-stderr-01/discovery/: live-result.json (full payload,
  legacy rounds, attempts, compliance, phases), candidate.elf,
  strategy-artifact.json, strategy-manifest.json, edit-manifest.json,
  verdict.json, strategy prompts and raw responses for both attempts.
- cases/cwe476-null-deref-stderr-01/reuse/ and nokey/: live-result.json +
  artifacts (nokey run had no provider key).
- cases/cwe476-null-deref-argv-01/legacy/: live-result.json + artifacts.
- experience/: ledger snapshot and saved strategy history record.

## Honest boundary

- The strategy discovery run still relies on explicit guidance: the prompt
  states the actual legacy baseline outcome (all three mechanisms executed and
  rejected on attempt 2) and asks for a new Strategy Artifact within the frozen
  contract. It does not claim autonomous detection of strategy-space
  insufficiency.
- The declared validation_plan is recorded as declared, not executed; the
  executed checks are the frozen CaseSet.
- Reuse is per-case + contract-hash bound (no cross-program transfer claimed);
  cross-class experience memory and delta-P measurement are S3 work.
- Earlier S1.2 runs generated before this review fix used an inaccurate legacy
  facts object; they are superseded by the post-fix reruns in this directory
  and are not kept as evidence.
