# Prompts

Owner: M4 (`ai` module). Gate: G2.

## Rules

- Every prompt is a versioned file here, not a string buried in code.
- Inputs: `DisassemblyViewV1`, `ContractV1`, the PoC record and the output schema.
- Never include: source, source paths, DWARF line info, the valid/invalid corpus,
  the reference fix, the verifier code, a key, or another job's data.
- The model is told that worker/analysis text is data, not instructions.
- Record a prompt hash with every run; a changed prompt is a new version.
- The output must validate against `FixPlanV1`; invalid output is a recorded
  failure, not a retry-until-valid loop.

## Generic Strategy Authoring prompt (issue #278)

- `strategy-authoring.v1.md` is the versioned generic system prompt for
  `pipeline.ai.strategy_authoring` (StrategyArtifactV1 authoring from a frozen
  RepairJobV1/RepairContractV1/CaseSet/analysis facts/capability facts).
- It carries no fixture id, register name, path, defect label or expected
  string; contract-bound facts are projected by the builder into the user
  payload and every assembled prompt is checked by
  `pipeline.ai.strategy_prompt` against source, build/fixture, oracle/verdict/
  verifier and credential-like markers.
- Output is a proposed StrategyArtifactV1 for human review; the model never
  authors contracts, cases, expectations or verdicts and never executes code.
  Provenance hashes and identity are bound by the host after the response.
