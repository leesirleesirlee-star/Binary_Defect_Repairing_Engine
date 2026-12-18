# Infra live-orchestration dependency declaration (governance)

**Status:** proposed governance change; requires current-head review/approval and merge by authorized approvers. M2 does not self-approve or merge. This PR contains no runtime behavior change; it aligns the module registry with existing live orchestration entrypoints so capture-integration work can touch them without silently changing module governance.

## Requested change

- modules.json: infra may_depend_on += analysis, ai, evolve (in addition to contract, repair, verify).
- No lower module may import infra; dependency direction remains top-down and acyclic.
- Scope: live orchestration/benchmark entrypoints under benchmark/ and scripts/ that already consume public pipeline.analyze, pipeline.ai and pipeline.evolve interfaces (e.g. run_live_repair.py, run_auto.py, scripts/evolve_corpus_run.py, and existing run_blind_track.py, run_open_strategy.py, run_universality_sweep.py, auto_repair.py, evaluate_suite.py, localise_demo.py, run_benchmark.py). evolve is needed because scripts/evolve_corpus_run.py (research/evolve corpus loop) already imports pipeline.evolve.gate and pipeline.evolve.mechanism_proposer and is touched by the P0-09-3 research-boundary guard (#388); evolve is a research-only module, not a product path.
- Forbidden paths unchanged; no new module paths; no interface additions; no runtime code in this PR.

## Why this is needed

The CI modules job runs check_import_boundaries.py over production Python files changed by a PR. Existing live orchestration entrypoints under scripts/ and benchmark/ already import pipeline.ai and pipeline.analyze (e.g. scripts/run_auto.py imports pipeline.ai.provider and pipeline.analyze.*; benchmark/b-line/tools/run_live_repair.py imports pipeline.ai.prompt/provider and pipeline.analyze.roles/view). Those imports are not declared in infra may_depend_on (currently contract/repair/verify), so any PR that modifies these files fails the modules job even when the changed lines introduce no new dependency.

Capture integration (#357, PR #370) must persist provider request id, response metadata and response hash in benchmark/b-line/tools/run_live_repair.py and scripts/run_auto.py. The dependency cannot be removed by a narrower adapter without rewriting the existing live orchestration architecture in the same change:
- run_live_repair.py builds prompts, calls call_chat, analyzes ELF views/roles and applies/validates plans in one entrypoint; the imports are its existing public orchestration boundary.
- run_auto.py localises crashes, derives roles, builds views and calls run_plan in one entrypoint.
- Other existing scripts/benchmark entrypoints share the same pattern and would fail the same check if touched later.

A narrow path-scoped exception would require changing checker semantics/allowlist governance in addition to the registry; this PR instead proposes the minimal explicit module dependency declaration for infra as the repository-wide orchestration/benchmark layer. If reviewers prefer path-scoped allowlists instead, this PR should be rejected and a separate checker-governance proposal prepared before #370 can pass modules.

## Dependency direction and DAG check

- infra -> {contract, repair, verify, analysis, ai, evolve}; ai -> {contract, analysis}; analysis -> {contract}; evolve -> {contract,...}; repair -> ...; verify -> ...; no module may depend on infra.
- check_import_boundaries.py and JSON validation must pass with this change; no runtime code changes in this PR.

## Approval and follow-up

- Required: current-head review/approval by an authorized approver (approval pool M1/M3/M4/M5; M2 does not self-approve).
- After merge, PR #370 (capture integration) must be rebased on the merged main and its final head CI rerun/reviewed; no old-head approval reused.
- This declaration does not authorize new imports beyond the module-level graph; any future lower-module dependency change still needs its own reviewed change.
