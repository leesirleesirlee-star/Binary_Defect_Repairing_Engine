# `pipeline/ai` - provider transport and prompt builder

Owner: M4 (`ai` module). Gate: G2.

## Input

- `DisassemblyViewV1`.
- `ContractV1` or `ContractV2` (stated criteria, allowed edits, diagnostic
  hypothesis marked as a hypothesis).
- `FindingV2`/`FindingV3` for the multi-class and guard-authoring paths.
- PoC input and its observed output.
- The selected `FixPlan` JSON Schema.

## Output

- A parsed, schema-validated `FixPlanV1`, `FixPlanV2` or `FixPlanV3`, or a typed
  failure (`provider_failed`, `invalid_output`, `timeout`, `unauthorized`).

## Schema generations

| Version | Selection | Plan shape |
|---|---|---|
| 1 | a ContractV1 without an explicit version | primitive-free legacy plan |
| 2 | a ContractV2 (or `plan_schema_version=2`) | one audited primitive from `allowed_edits.primitives` |
| 3 | `plan_schema_version=3` only (opt-in) | a guard program over symbolic roles (dsl-v1) |

Version 3 is never inferred from a contract. The plan names roles
(`destination`, `source`, `size`); the register binding stays in the finding
(`FixtureManifestV3.roles`), so a plan that uses a role the finding does not bind
is recorded as `schema_valid: false` instead of being compiled. The engine
compiles an accepted guard with `pipeline.repair.dsl.compile_guard`; the model
never writes bytes.

## Rules

- The prompt never contains source, source paths, the valid/invalid corpus, the
  reference fix, the verifier code or a key.
- Model output is untrusted data. It cannot change the contract, the tools, the
  scope or the verdict.
- Record prompt hash, response hash, model id, token usage and timestamp.
- Three runs for the audit; no silent retry that hides a failure.
- Without a provider key the transport raises before any network call, so a live
  audit stays `not_run`; the mock-provider path is what the offline tests cover.
- The transport is adapted from the archive `binaryrepair_ai/client.py`; the old
  candidate schema and old prompts are not reused.
