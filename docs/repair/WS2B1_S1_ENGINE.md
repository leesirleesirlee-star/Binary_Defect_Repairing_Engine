# WS2b-1: S1 engine with explicit S1InputContextV1 input

**Module:** repair (M5). **Slice:** WS2b-1 of plan/34, after WS2b-0 contract
freeze (#262). **Status:** implementation ready for review; no legacy alias
changes (WS2b-4 owns aliases).

## Interface

`pipeline/repair/s1_engine.py` exposes:

    apply_strategy(context, artifact, out_dir, *, artifact_root=None, parameters=None)

- `context`: a strict `S1InputContextV1` (ADR-0013). Validated against
  `schemas/S1InputContextV1.schema.json` and
  `schemas/ws2b0_semantics.py::validate_input_context_semantics` before any
  artifact is loaded. `strategy` must be non-null.
- `artifact`: parsed `StrategyArtifactV1`; must equal the frozen artifact bytes
  stored at `context.strategy.artifact_ref`. The schema is read from
  contract-owned `schemas/StrategyArtifactV1.schema.json` (M5 repair depends on
  contract, not infra; the legacy benchmark path is not read at runtime).
  Schema + semantic validation
  (defect class == `contract.defect_class`, guard site, predicate IR, reject
  plan atoms/terminal, provenance prompt/response hashes, forbidden keys).
- `artifact_root`: repository/artifact root containing
  `var/artifacts/sha256/<sha>` (defaults to repo root).
- `parameters`: optional predicate lowering parameters (default `{}`).

CLI: `python -m pipeline.repair.s1_engine --context CONTEXT.json --artifact
ARTIFACT.json --out OUT_DIR --artifact-root ROOT`.

The engine never reads a case or fixture directory, never imports a fixture
manifest, never calls a model, never executes the candidate and never writes a
verdict (`executed_on_host: false`, `verdict: null`).

## Input integrity performed by the engine

- Context schema + semantic validation (contract/binary/case-set/provenance
  hash equality, content-addressed refs, canonical case hashes, sizes).
- Every referenced artifact (binary, contract, strategy) is loaded from
  `var/artifacts/sha256/<sha>` under `artifact_root` and checked for:
  every path component under the resolved root (var, artifacts, sha256, file)
  is a real non-symlink entry, the final resolved path is contained inside
  `artifact_root` (a parent-directory symlink such as `root/var -> outside` is
  rejected), regular file, declared size, actual SHA-256, and content-addressed
  path equal to actual SHA.
- Loaded contract must satisfy `RepairContractV1.schema.json`, the semantic
  validator, and its `contract_id`/`defect_class`/`binary_sha256`/
  `case_set_sha256` must equal the context summary/bindings; loaded strategy
  bytes must parse to the `artifact` argument.

WS2b-3 remains responsible for its own runtime integrity checks before calling
this engine (ADR-0013 section 2.2); this module repeats them as defense in
depth.

## Supported RepairContractV1 subset in WS2b-1 (fail closed otherwise)

- Zero-cave executable-space patch only. No new segments and no injection:
  `RepairContractV1` fixes `forbid_new_segments=true`; the legacy engine's
  `new_pt_load` injection is not used. If no usable zero cave fits
  `repair_policy.stub.max_bytes`, the engine raises `StrategyError`.
- Exactly two declared edits: `patch_site` + `stub_code`; `allowed_edits` must
  authorize both and its min/max bounds must contain 2.
- `repair_policy.stub.arch == x86-64`, `relocation == rip_relative`; compiled
  stub blob must fit `repair_policy.stub.max_bytes` and the existing code/data
  limits.
- `site_binding` address/instruction must match binary bytes at that address;
  instruction must decode as exactly one non-call instruction; `operand_map`
  defaults to `{destination: eax, source: rbp}` when absent (set explicitly for
  other registers).
- Reject message = `stated_criteria.expected_invalid_stderr` (UTF-8). A
  `write_stream` atom requires a non-empty message.
- `branch_error_block` requires recovering the frozen error-block target from
  the diagnostic literal in the binary; WS2b-1 fails closed when it cannot be
  recovered (the old frozen-fixture error-block target is not part of
  `RepairContractV1`). Strategies using `write_stream` + `skip_site`/`exit`, or
  `branch_error_block` with a deterministically recoverable error block, work.
- Successor eviction safety: when the site instruction is shorter than the
  5-byte E9 patch, the clobbered successor bytes are replayed verbatim only
  after @@BT@@pipeline.repair.dsl._validate_successor_prefix@@BT@@ accepts them: the prefix
  must be complete instructions and contain no control-flow / OS-transfer and
  no RIP-relative or absolute-address operand; otherwise the engine raises
  @@BT@@StrategyError@@BT@@. The manifest records
  @@BT@@checks.successor_prefix_safe_to_replay = true@@BT@@.
- Candidate checks: E9 redirect to cave, verbatim displaced replay, return
  target, message data length, no changes outside declared edit ranges, entry
  point unchanged, identical PT_LOAD layout, no W+X segment.

## Output

Writes `candidate.elf`, `strategy-manifest.json` and `strategy-artifact.json`
to `out_dir`, and returns status/hashes. Manifest (`schema_version: 2`,
`kind: s1-apply-record`) binds: `job_id`, `intake_mode`, `context_sha256`,
`contract_sha256`, `binary_sha256`, `case_set_sha256`, `strategy_sha256`,
candidate/original hashes, site binding metadata, edit ranges and byte-derived
checks. No fixture or case-directory fields are present.

## Tests

`tests/repair/test_s1_engine.py` builds a synthetic ELF with a zero cave and a
valid `S1InputContextV1`/`RepairContractV1`/`StrategyArtifactV1`, then covers:
explicit-context apply (candidate, manifest bindings, edit-range/ELF checks),
context semantic mismatch, tampered/missing/symlink artifacts (including
parent-directory symlinks at `var` and `var/artifacts`), artifact
argument mismatch, missing frozen strategy, contract summary/schema/binding
mismatches, unsupported edit policies, site instruction mismatch, truncated
and control-flow successor prefixes, direct RIP-relative/absolute successor
prefix validation, artifact semantics (defect class, terminal atom, forbidden
key), missing reject message, unrecoverable `branch_error_block` (fail
closed), and absence of fixture/case directory interface tokens in the engine
source.

## Not in WS2b-1

- Compliance promotion (WS2b-2, M3 module:verify).
- Unified job execution service and runtime file validation orchestration
  (WS2b-3, M2 module:jobs).
- Alias/convergence edits in `benchmark/b-line/tools/` and `scripts/run_task.py`
  (WS2b-4), GUI live cleanup (WS2c).
- Compliance generalization and two-proof gate strengthening (WS3).
- Injection into an existing executable segment tail / new segment support.
