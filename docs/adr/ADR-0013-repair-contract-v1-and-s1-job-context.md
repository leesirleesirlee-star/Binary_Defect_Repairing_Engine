# ADR 0013 - RepairContractV1 and the explicit S1 job input/evidence interface

**Status:** proposed, 2026-12-15 (WS2b-0 contract freeze; module:`contract`)
**Related:** ADR-0012 (RepairJobV1 admission, merged in #261), plan/34 WS2b-WS3.
**Authority / review:** approval pool M1 (@leesirleesirlee-star), M3
(@chenfanaichifan), M4 (@hxw64), M5 (@lyz200807); any ONE APPROVED review
satisfies the formal gate for this module:contract PR. M2 (@huajinyao) is
implementer/ordinary reviewer, not a code owner.
**Companions:** `schemas/RepairContractV1.schema.json`,
`schemas/S1InputContextV1.schema.json`,
`schemas/S1ExecutionResultV1.schema.json` and examples under
`schemas/examples/`.

## 1. Context and the gap WS2a left open

WS2a (#261) landed RepairJobV1 admission: arbitrary ELF + structured cases +
evidence (+ optional ContractBindingV1) get honest `accepted` /
`analysis_only` / `unsupported` / `invalid` states, and
`accepted` means static admission only (`execution=not_started`,
`proofs=not_run`, general old execution routes return
`409 execution_not_wired`).

Two interface gaps must be frozen before any engine or compliance file moves:

1. **ContractBindingV1 is only a hash binding.** It carries
   `binary_sha256` + `case_set_sha256` and explicitly is not a repair
   contract. The S1 strategy engine still reads a frozen fixture directory
   (`vuln.elf`, `fixture-manifest.json`, `contract.json`) and a
   `fixture-manifest` `defect_site` / `defect_class`. Moving it
   unchanged into `pipeline/repair/` would only hide the fixture dependency.
2. **No unified general execution service exists.** `pipeline/jobs/__main__.py`
   only has `build-general` / `build-legacy` / `verify`;
   `scripts/run_task.py` resolves `fixture_id`,
   `fixtures/<id>`, plans and contracts, and
   `scripts/gui_live_repair.py` still owns an independent S1 live loop with
   dynamic `load_tool()` imports of `benchmark/b-line/tools/`.

WS2b-0 therefore freezes three schemas and the slice boundaries; it does not
move engine/compliance code and does not change WS2a admission schemas.

## 2. Decision

### 2.1 Contract taxonomy (three distinct artifacts)

| Artifact | Role | Bound inputs | Used by |
|---|---|---|---|
| `ContractBindingV1` | lightweight hash binding (WS2a) | `binary_sha256`, `case_set_sha256` | general upload admission only |
| `RepairContractV1` (new) | complete frozen repair contract for general S1 jobs | binary + case-set + `allowed_edits` + `repair_policy` + `stated_criteria` + `site_binding` + `criteria_source` | WS2b execution service, S1 engine, independent compliance |
| `ContractV1` / `ContractV2` | legacy frozen-fixture contracts | existing fixture fields | `legacy_fixture_demo` adapter only |

`ContractBindingV1` is **not** extended into a repair contract. A general
job that wants execution needs a `RepairContractV1` artifact in addition to
(or instead of) the binding; WS2b-3 will validate it with the formal schema and
require `binary_sha256` and `case_set_sha256` to equal the job's frozen
hashes. Legacy ContractV1/V2 artifacts remain validated against their own
schemas and are never relabelled RepairContractV1.

`RepairContractV1` required fields:

- `schema_version = "RepairContractV1"`, `contract_id` (`rc_<16 hex>`),
  `defect_class`;
- `binary_sha256`, `case_set_sha256` — binding to the job;
- `allowed_edits` — `mode="bounded_patch"`, `edit_names` subset of
  `["patch_site", "stub_code"]`, `min_edits` / `max_edits` bounds;
- `repair_policy` — `stub` (arch x86-64, max bytes, RIP-relative
  relocation), `injection` (existing executable segment tail, cap),
  `segment_permissions`: all four constraints are **const true** in the
  schema — `forbid_wx`, `forbid_new_segments`,
  `forbid_new_imports`, `forbid_text_relocation` — so a valid
  RepairContractV1 can never relax the safety boundary;
- `stated_criteria` — valid/invalid behaviour text plus optional exit
  codes/stderr;
- `site_binding` — `address`, `instruction_hex`, `target`,
  `function`, `source` (`human_contract` / `analysis_fact` /
  `localisation_prediction` / `frozen_fixture`), `evidence` and optional
  `operand_map`;
- `criteria_source` — `kind` (`human_frozen` or `documented_process`)
  plus a concrete `reference`.

### 2.2 S1InputContextV1 — explicit, fixture-free execution inputs

`schemas/S1InputContextV1.schema.json` defines the only input bundle the
promoted S1 services may consume. It contains:

- `job_id` (16-hex `tsk_`), `intake_mode`, optional
  `legacy_catalog_ref` only for `legacy_fixture_demo`;
- `binary` (`artifact_ref`, `original_name`, `size`, `sha256`);
- `cases` — frozen `case_set_sha256`, `valid_case_ids` and only
  `validation_status="valid"` execution records (input argv/stdin/env +
  expectation + raw artifact + canonical hash);
- `contract` — `artifact_ref`, `sha256`, `schema="RepairContractV1"`,
  `contract_id`, `defect_class` and the binary/case-set binding;
- `strategy` — null or a frozen `StrategyArtifactV1` reference
  (`artifact_ref` + `sha256`). Strategy authoring stays with M4 / the
  frozen `StrategyArtifactV1` interface; Jobs does not import `ai` or
  `audit` modules and does not implement prompt or model calls
  (`modules.json`: `jobs` may depend on contract/analysis/repair/verify only);
- `execution` — `backend="github-linux"` and
  `isolation="disposable_guest"`;
- `provenance` — `job_request_fingerprint` plus binary, case-set,
  contract and strategy SHA-256 bindings.

No `case_dir`, `fixture_id` or registry field exists in the context.
`legacy_fixture_demo` is only a labelled adapter that materialises the
same context from frozen fixture inputs.

**Context hash:** `input_context_sha256 = SHA-256("S1InputContextV1\n" +
canonical_json(context))` using the ADR-0012 `RepairJobCanonicalV1` JSON rules
(UTF-8, sorted keys, compact separators, no floats/NaN). The example context
hash is fixed as a vector (`82f8c18e3b5343eac63455f1125096a995fb032411ef02c92133503d7a8cb197`)
and every `S1ExecutionResultV1` example must carry exactly this value.

**Normative semantic validation (beyond JSON Schema).** JSON Schema cannot
express cross-field equality; the reference implementation is
`schemas/ws2b0_semantics.py` (`validate_input_context_semantics`) and
WS2b-1/2/3 runtime services MUST enforce equivalent rules and fail closed:

- `contract.binary_sha256 == binary.sha256 == provenance.binary_sha256`;
- `contract.case_set_sha256 == cases.case_set_sha256 == provenance.case_set_sha256`;
- `contract.sha256 == provenance.contract_sha256`;
- `strategy` is null iff `provenance.strategy_sha256` is null; otherwise
  `provenance.strategy_sha256 == strategy.sha256`;
- binary, contract, strategy and each case `raw_artifact` /
  `stdin_artifact_ref` are content-addressed
  `var/artifacts/sha256/<sha>` with matching SHA;
- each case `canonical_sha256` is recomputed with
  `RepairCaseCanonicalV1`; `cases.case_set_sha256` is recomputed with
  `RepairCaseSetV1` from the execution records; `valid_case_ids` equals the
  sorted record case ids (no duplicates; only `validation_status="valid"`);
- WS2b-3 additionally loads `contract.artifact_ref`, validates it against
  `RepairContractV1.schema.json`, and requires its `binary_sha256` /
  `case_set_sha256` to equal the job/context hashes before execution.

### 2.3 S1ExecutionResultV1 — unified evidence and fail-closed claim

`schemas/S1ExecutionResultV1.schema.json` is the single evidence record for
one job execution attempt:

- `bindings`: SHA-256 of binary, case-set, full RepairContractV1 artifact,
  StrategyArtifactV1, candidate, edit manifest, compliance record, behaviour
  proof (strategy/candidate/manifest/compliance/behaviour may be null before
  those artifacts exist);
- `execution`: `backend="github-linux"` and status
  `not_started` / `completed` / `failed` / `cancelled`;
- `proofs.behaviour`: `not_run` / `passed` / `failed` + proof SHA-256
  (the isolated guest run of the frozen case-set; never produced by the
  engine);
- `proofs.compliance`: `not_run` / `passed` / `failed` /
  `unsupported` + independent checker identity + compliance record SHA-256
  (never trusted from engine self-report);
- `claim_status`: `not_run` / `unverified` / `verified`, with
  `verdict_reason_codes`.

Schema-enforced fail-closed rules:

- `verified` requires `execution.status = completed`, a non-null candidate,
  manifest, strategy, compliance record and behaviour proof hash, AND
  `proofs.behaviour.status = passed` AND `proofs.compliance.status = passed`
  plus reason code `both_proofs_passed`. A candidate generated by S1
  without both proofs is `unverified`, never `verified`.
- `not_run` requires `execution.status = not_started`, no candidate /
  manifest / proof hashes, and both proofs `not_run`.
- `unverified` cannot combine `execution.status = completed` with both proofs
  `passed`.
- `accepted` (WS2a admission) is not a claim status and can never be written
  as `verified`; Jobs, GUI and legacy paths cannot promote a result without
  the evidence record.

**Hash authority and semantic validation (beyond JSON Schema).** Proof objects
carry only status (+ `checker` for compliance); all proof/candidate/artifact
hashes live in `bindings` — the **single hash authority**. Duplicate
`proofs.*.proof_sha256` / `record_sha256` fields are not part of the schema and
are rejected as extra properties, so one proof cannot be bound to two
different hashes. JSON Schema cannot express cross-field equality; the
reference validator `schemas/ws2b0_semantics.py`
(`validate_execution_result_semantics`) and WS2b-3 runtime enforce:

- `execution.status = not_started` => `claim_status = not_run`, both proofs
  `not_run`, and no candidate/manifest/proof bindings (so
  `not_started + unverified` and `not_started + verified` are rejected);
  conversely `not_run` => `not_started` (a failed/cancelled run cannot be
  `not_run`);
- `verified` requires `both_proofs_passed` and no missing/failed proof reason
  codes; `unverified` requires at least one of `behaviour_missing`,
  `behaviour_failed`, `compliance_missing`,
  `compliance_unsupported`, `compliance_failed` and must not carry
  `both_proofs_passed`;
- `input_context_sha256` equals the S1InputContextV1 hash; `bindings`
  binary/case-set/contract/strategy hashes equal the context; `job_id` /
  `intake_mode` equal the context;
- `RepairContractV1` semantic validator also enforces
  `min_edits <= max_edits` and all four security constraints true.

### 2.4 Package boundaries and WS2b slices

Module ownership (modules.json): `pipeline/repair/` = M5,
`pipeline/verify/` = M3, `pipeline/jobs/` = M2,
`benchmark/` + `scripts/` = M2 infra. Each slice is a separate PR
with one module label:

1. **WS2b-0 — this PR (M2, `module:contract`):** freeze
   `RepairContractV1`, `S1InputContextV1`,
   `S1ExecutionResultV1`, this ADR, examples and contract tests. No
   engine/compliance move, no WS2a schema change.
2. **WS2b-1 — S1 engine promotion (M5, `module:repair`):** promote the
   engine to `pipeline/repair/s1_engine.py` with an explicit context interface
   (`apply_strategy(context: S1InputContextV1, artifact, out_dir)`), not
   `case_dir`; remove `fixture-manifest` / `fixture` / `vuln.elf`
   directory reads; validate context/contract/strategy hashes; no alias edits
   in this slice.
3. **WS2b-2 — compliance package promotion (M3, `module:verify`):** promote
   the independent checker to `pipeline/verify/contract_compliance.py` with
   inputs = original binary + RepairContractV1 + candidate + edit manifest (+
   optional strategy artifact); it independently recomputes allowed edit ranges
   and bindings from the original inputs, never trusts engine self-reported
   checks, and returns `unsupported` / `not_run` for edit shapes outside
   the currently implemented checker (the two-edit / 5-byte E9 / cave checks
   stay a declared limited checker, not a general verifier; generalisation is
   WS3). It never emits `passed` for an unsupported shape.
4. **WS2b-3 — unified S1 execution service (M2, `module:jobs`):** add
   `pipeline/jobs/s1_service.py` orchestration driven by RepairJobV1 + frozen
   StrategyArtifactV1: build/validate `S1InputContextV1` (require full
   RepairContractV1 bound to binary + case set), call M5 engine, M3 compliance
   and M3 guest behaviour, write `S1ExecutionResultV1` evidence
   (`var/executions/` or job artifacts) and bind all hashes. General path
   never queries registry SHA or `fixtures/<id>`; legacy fixture tasks
   enter the same service only through `legacy_fixture_demo` adapter.
   Jobs does not import `pipeline/ai` / `pipeline/audit` or author prompts.
5. **WS2b-4 — old entry compatibility and run_task convergence (M2,
   `module:infra`):** turn `benchmark/b-line/tools/` engine/compliance
   modules into thin aliases of the promoted packages; make
   `scripts/run_task.py` a thin caller of the unified service (general tasks
   never resolve `fixture_id`); preserve legacy fixture replay.
6. **WS2c (M2, `module:infra`):** make `scripts/gui_live_repair.py` a thin
   caller of the same job/service interface; it may no longer own an
   independent live repair/compliance/evidence loop.
7. **Docs sync (M2, `module:infra`):** update AGENTS.md current-state
   wording and plan/34 ownership/WS2a delivered notes in the corresponding
   infra docs PR.

## 3. WS2b acceptance gates (hard requirements)

| Gate | Pass condition |
|---|---|
| Unregistered ELF | Valid unregistered ELF + frozen cases + RepairContractV1 + StrategyArtifactV1 enters the unified S1 service with no registry SHA or `fixtures/<id>` lookup |
| Contract binding | Changing binary or case-set invalidates the old RepairContractV1 (execution stops before engine/candidate) |
| S1 engine | `pipeline/repair/s1_engine.py` compiles/applies a strategy from explicit S1InputContextV1 only |
| Compliance | `pipeline/verify/contract_compliance.py` independently recomputes allowed edits from original binary + contract + candidate + manifest; unsupported shapes return `unsupported`/`not_run`, never pass |
| Behaviour | Candidate runs the frozen case-set in the isolated guest (M3 runner, no host execution) |
| Legacy replay | Existing fixture demo replay still passes through the legacy adapter |
| Missing proof | Missing behaviour or compliance proof => `unverified` / `not_run`, never `verified` |
| Evidence | Every result binds one job's frozen binary/case-set/contract/strategy/candidate/compliance/behaviour hashes |
| Module boundary | `app/` never imports repair/verify/AI internals; Jobs never imports ai/audit; engine/compliance do not write each other's proof |

## 4. Consequences and non-goals

- This PR changes no runtime code; WS2a admission and legacy fixture flows are
  untouched. `ContractBindingV1` stays lightweight and WS2a-valid.
- WS2b-1/2/3/4 can now be reviewed independently with explicit schemas instead
  of guessing fixture-directory semantics; WS3 will generalize compliance and
  strengthen the two-proof gate across all claimed cases.
- Non-goals of WS2b-0: engine/compliance code moves, compliance generalisation,
  GUI live cleanup, backend additions, new evidence/gate claims, or changes to
  WS1 frozen evidence.
