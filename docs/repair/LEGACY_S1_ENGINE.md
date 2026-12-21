# Legacy S1.1 Strategy Artifact engine adapter (issue #276)

**Owner:** M5 (`module:repair`). **Status:** implementation for review; this
adapter is a compatibility extraction, not a new capability or generality
claim. **Boundary:** Plan 36 (legacy API compatibility boundary, PR #273) and
Plan 37 §3A/§3B (project closeout backlog, PR #274).

## Purpose

`pipeline/repair/legacy_s1_engine.py` owns a behaviour-preserving extraction of
the historical S1.1 contract-aware strategy engine that previously lived at
`benchmark/b-line/tools/strategy_engine.py`. It preserves the legacy
fixture/ContractV2 surface for S1.1 replay and the current GUI-live caller.

It is deliberately separate from the generic S1 engine
(`pipeline/repair/s1_engine.py`, WS2b-1). The generic engine consumes
`RepairContractV1` + `S1InputContextV1` + `StrategyArtifactV1` and supports
zero-cave executable-space patches only. The legacy engine consumes
`ContractV2` + fixture manifest + fixture case directory and supports the
historical contract-authorized `new_pt_load` injection and `site_override`
semantics. Neither module aliases, wraps or converts the other's contract;
do not synthesize one shape from the other.

This PR does **not** edit `benchmark/`, `scripts/`, `schemas/` or
`pipeline/verify/`. Reducing the benchmark tools to compatibility shims is the
M2 facade task (#280). M3's legacy compliance adapter (#277) remains
independent and must not import this engine.

## Files

| path | role |
|---|---|
| `pipeline/repair/legacy_s1_engine.py` | legacy public API, engine logic and historical `main()` CLI |
| `pipeline/repair/legacy_s1_cli.py` | structured subprocess CLI for a facade (`rebuild=True` diagnostic etc.) |
| `pipeline/repair/legacy_s1_strategy_artifact_v1.schema.json` | byte-identical package-owned copy of the frozen legacy StrategyArtifactV1 schema |
| `tests/repair/test_legacy_s1_engine.py` | API, golden, historical-evidence, negative, adversarial and import-boundary tests |
| `tests/repair/test_legacy_s1_cli.py` | historical CLI parity and structured facade CLI tests |
| `tests/repair/golden/legacy_s1/` | recorded pre-extraction outputs and exact negative error table |

The engine still reads the contract-owned `schemas/ContractV2.schema.json` for
`validate_contract`. It no longer reads any schema or tool from
`benchmark/` at runtime; the package-owned StrategyArtifactV1 schema copy is
checked against the historical schema by the tests.

## Backward-compatible surface (preserved exactly)

### Public Python API

```python
class StrategyError(ValueError): ...


def validate_contract(contract: dict[str, Any]) -> None: ...
def validate_artifact(
    artifact: Any,
    *,
    fixture_manifest: dict[str, Any],
    case_id: str | None = None,
) -> dict[str, Any]: ...
def apply_strategy(
    artifact: dict[str, Any],
    *,
    case_dir: str | Path,
    out_dir: str | Path,
    parameters: dict[str, int] | None = None,
    site_override: dict[str, Any] | None = None,
) -> dict[str, Any]: ...
```

- `StrategyError` is still a `ValueError` subclass, raised with the same
  historical messages and `from` exception chains. Every legacy raise site is
  preserved, including message text and ordering.
- `validate_contract` returns `None` on success and validates against
  `ContractV2.schema.json`.
- `validate_artifact` is keyword-only for `fixture_manifest`/`case_id` and
  returns `{"valid": True, "strategy_id": ..., "atoms": [...], "case_id": ...}`.
  It enforces the strict legacy StrategyArtifactV1 schema, scans the artifact
  for forbidden keys (`verdict`, `oracle`, `oracle_edit`, `test_override`,
  `expected_candidate`, `expected_output_override`, `skip_verification`),
  checks fixture `defect_class`, guard site, predicate-IR parsing, reject-plan
  atom vocabulary/ordering/terminal rule, stream descriptor/message reference,
  and lowercase SHA-256 provenance fields.
- `apply_strategy` returns the exact historical 10 keys:
  `status`, `candidate`, `candidate_sha256`, `manifest`, `atoms`,
  `entry_vaddr`, `stub_size`, `reject_message_len`, `cave_path`,
  `injection`. It still writes `candidate.elf`, `strategy-manifest.json`
  (indent 2, sorted keys, trailing newline) and `strategy-artifact.json`
  (indent 2, `ensure_ascii=False`, trailing newline) under `out_dir`.
- `enforce_stub_bounds(contract, stub_code_len, stub_data_len)` and
  `compile_strategy_stub(...)` remain available at their historical names and
  signatures for callers that used the old module directly.
- The manifest format is unchanged: `schema_version: 1`,
  `kind: "strategy-apply-record"`, the same edit names (`patch_site`,
  `stub_code`), injection delta view (`kind`, `phdr_index`, `original`,
  `injected`, `appended_range`, `stub_range`), per-case `limits`,
  `stub_code_hex`/`stub_data_hex`, byte-derived `checks`,
  `executed_on_host: false`, `verdict: null`, and `site_source` only for a
  `site_override` apply.

### Legacy engine semantics

- Inputs are read only from `case_dir/fixture-manifest.json`,
  `case_dir/contract.json` and `case_dir/vuln.elf`. No hidden case file,
  fixture `build/` source, oracle or verifier state is read.
- Binary identity: `vuln.elf` SHA-256 must match
  `fixture-manifest.binary.sha256` and (when present)
  `contract.binary_sha256`. The fixture ELF must parse as ELF64.
- Error/reject resolution: reject message comes from the fixture
  `reject.message_literal` (UTF-8); if absent, the historical fallback extracts
  `ERROR:...` from `contract.stated_criteria.invalid_response` and appends a
  newline. Error-block target comes from fixture `reject.skip_target`; if
  absent and a message exists, the engine attempts the historical
  `_recover_error_block` search in the binary; if recovery fails the
  `branch_error_block` atom fails closed.
- Cave selection: an existing zero cave in an original executable,
  non-writable PT_LOAD that fits the contract stub+data requirement and is
  reachable by the 5-byte E9 redirect is always preferred. Its bytes must be
  zero-filled and the final cave must still lie in that original PT_LOAD.
- Injection: only when no usable zero cave exists and
  `allowed_edits.injection.allowed` is true. The engine performs the historical
  `new_pt_load` injection (`segment_inject.inject_executable_space`), enforces
  policy kinds, single segment, RX/no W+X, `max_new_segment_bytes`, alignment,
  unchanged entry point and unchanged original PT_LOAD list, and the per-case
  `max_stub_bytes`/`max_data_bytes` caps on both zero-cave and injection paths.
  `extend_pt_load` is not selected by this engine and is rejected by the
  historical policy check when selected `new_pt_load` is not authorized.
- Stub compilation: the displaced instruction is decoded as exactly one
  non-call instruction; replay length/patch size follow the historical rule
  (8-byte site displaces 8 bytes, shorter sites patch 5 bytes and replay 5);
  predicate lowering uses `parameters` and the site `operand_map`.
- `site_override`: must be a dict with a truthy `address` (hex string),
  non-empty `bytes` (hex), `operand_map` non-empty; bytes are compared against
  the original binary at that address before use. Extra keys in the override
  object are ignored, as before. On success the manifest has
  `site_source: "blind_localisation_prediction"`; the frozen-fixture path has no
  `site_source` key. Passing the fixture site as an override produces the same
  candidate bytes as the default path and only adds `site_source` to the
  manifest.

### Historical CLI (`legacy_s1_engine.main`)

```bash
python -m pipeline.repair.legacy_s1_engine \
  --artifact ARTIFACT.json --case-dir CASE_DIR --out OUT_DIR \
  [--parameters '{"bound":10,"array_bytes":40,"element_bytes":4}']
```

The four historical flags, defaults (`--parameters` defaults to `"{}"`), result
JSON printing (`json.dumps(result, indent=2)` plus newline) and return code 0
are preserved. Failures still propagate as exceptions (no traceback swallowing)
exactly as the old tool's `main()` did.

## Additive compatibility extensions (new, not historical)

### Stable `StrategyError.code`

The historical engine had no machine-readable error codes. Each raised
`StrategyError` now also carries a stable `.code` string (class default
`"strategy_error"`); exception type and messages are unchanged. Codes are
listed in `legacy_s1_engine.ERROR_CODES`:

| code | trigger (authoritative compatibility is still the historical message) |
|---|---|
| `invalid_contract` | ContractV2 schema validation failure |
| `invalid_artifact` | artifact not an object, schema violation, guard site, predicate-IR, reject-plan semantics, provenance digest |
| `forbidden_artifact_key` | forbidden key found by the recursive artifact scan |
| `precondition_mismatch` | `preconditions.defect_class` differs from fixture `defect_class` |
| `binary_sha_mismatch` | `vuln.elf` does not match fixture or contract SHA-256 |
| `invalid_fixture_elf` | `vuln.elf` cannot be parsed as ELF64 |
| `site_override_invalid` | override missing address/bytes/operand_map |
| `site_override_mismatch` | override bytes differ from the binary at the address |
| `no_applicable_patch_path` | no usable zero cave and contract does not authorize injection |
| `injection_failed` | authorized `inject_executable_space` failed |
| `injection_kind_not_authorized` | engine selected a kind not in contract `kinds` |
| `injection_policy_violation` | injected segment/PHDR/flags/alignment/caps policy check failed |
| `unsupported_instruction` | displaced instruction is not a supported non-call instruction |
| `invalid_site_instruction` | instruction bytes are not exactly one decoded instruction |
| `site_instruction_mismatch` | fixture/override instruction differs from binary bytes |
| `predicate_lower_failed` | predicate-IR lowering failed |
| `missing_reject_message` | `write_stream` with no reject message |
| `missing_error_block` | `branch_error_block` with no fixture/recovered target |
| `stub_bounds_exceeded` | stub code/data or message exceeds contract/global caps |
| `stub_assemble_failed` | stub assembly failed, zero bytes, or label placement |
| `stub_compile_failed` | legacy `DslError` compile wrapper |
| `zero_cave_not_usable` | selected zero cave is not in original RX non-writable PT_LOAD |
| `cave_not_zero_filled` | selected cave/segment bytes are non-zero |
| `candidate_invalid_elf` | produced candidate no longer parses as ELF64 |
| `candidate_self_check_failed` | E9 redirect self-check failed |
| `candidate_edit_range_violation` | candidate differs outside declared edit/injection ranges |
| `strategy_error` | default for manually constructed `StrategyError` |

### Structured facade CLI (`legacy_s1_cli`)

```bash
python -m pipeline.repair.legacy_s1_cli \
  --artifact ARTIFACT.json --case-dir CASE_DIR --out OUT_DIR \
  [--parameters JSON] \
  [--site-override JSON | --site-override-file PATH]
```

This is the package-owned subprocess entry point for an infra facade that must
invoke the engine without importing it (for example the historical
`rebuild=True` comparison after the M3 checker has independently determined
compliance). It uses the same `--artifact/--case-dir/--out/--parameters` inputs
plus site-override support, writes the same three files via `apply_strategy`,
and prints one JSON envelope to stdout:

```json
{
  "error_code": null,
  "error": null,
  "kind": "legacy-s1-cli-result",
  "ok": true,
  "result": { "...": "exact apply_strategy return value" },
  "schema_version": 1
}
```

On failure `ok` is `false`, `result` is `null`, `error` is the historical
message, and `error_code` is either a `StrategyError.code` or one of the
CLI request codes:

| exit | meaning | `error_code` values |
|---|---|---|
| 0 | applied | `null` |
| 1 | engine rejection (`StrategyError`) | any `StrategyError.code` above |
| 2 | bad request / unreadable input | `usage_error`, `invalid_json`, `invalid_request`, `io_error`, `invalid_input` |
| 3 | unexpected internal error | `internal_error` |

`--parameters` must decode to a JSON object or `null` (the historical
`parameters=None` default); non-object values are `invalid_request`. The CLI
never prints tracebacks, never writes a verdict and does not import the verify
module.

## What is NOT backward-compatible / intentionally distinct

- The legacy API is not an alias for `pipeline.repair.s1_engine`:
  `RepairContractV1`, `S1InputContextV1`, `StrategyArtifactV1` (contract-owned
  generic schema), `artifact_root`, job/context hashes and the generic
  `s1-apply-record` manifest are a different surface. Do not pass
  `ContractV2`/fixture inputs to the generic engine or `RepairContractV1`
  inputs to this adapter.
- The package-owned StrategyArtifactV1 schema is frozen to the historical
  legacy schema. Changing it would be a semantic change requiring a reviewed
  update; it is not synced to the generic contract-owned schema.
- `StrategyError.code` and the structured CLI are additive; code callers that
  only rely on the historical `StrategyError` type/messages keep working, but
  code that expects no extra attribute or exactly the old CLI behaviour should
  use `legacy_s1_engine.main`.
- This engine does not implement `extend_pt_load` (history selected
  `new_pt_load` only), does not write compliance/manifest verdicts and does
  not validate an existing strategy manifest. Independent compliance is M3's
  checker; rebuild comparison/orchestration is the M2 facade.
- The `site_override` manifest records `blind_localisation_prediction` without
  validating that the site came from a localisation record; callers remain
  responsible for the blind-track provenance around it, as before.
- Legacy result records remain legacy/demo records; they do not satisfy the
  generic two-proof gate and are not general-repair capability claims.

## Differential regression and evidence

`tests/repair/golden/legacy_s1/` records deterministic outputs generated once
from the pre-extraction engine at `origin/main` `f68b93e`:

- four positive scenarios (S1.1 stderr write_stream+branch_error_block
  injection, argv branch_error_block injection, Juliet S2 blind
  `site_override` with recovered error block, synthetic zero-cave path)
  comparing exact `candidate.elf`, `strategy-manifest.json`,
  `strategy-artifact.json` bytes, normalized return value and manifest checks;
- 26 negative/adversarial scenarios comparing exact historical
  `StrategyError` messages plus the new stable codes;
- historical cross-checks: the pre-extraction engine reproduces the recorded
  S1.1 evidence under
  `benchmark/b-line/summary/2026-12-14-s11/cases/cwe476-null-deref-stderr-01/`
  and the S2 blind Juliet evidence under
  `benchmark/b-line/summary/2026-12-14-s2-blind/cases/juliet-cwe121-CWE129_fgets-01/`
  byte-for-byte for candidate and manifest. The tests also re-run those
  historical inputs through the package adapter against the historical files
  and assert the evidence files are unchanged.

Tests do not execute any ELF on the host, do not read fixture `build/`
source, do not rewrite historical evidence and never update goldens
automatically. See `tests/repair/golden/legacy_s1/README.md` for provenance,
the synthetic zero-cave derivation and the update policy.

## Follow-ups outside this PR

- #280 (M2, `module:infra`): reduce `benchmark/b-line/tools/strategy_engine.py`
  to a compatibility shim re-exporting this package API/`main`, and make the
  legacy compliance facade invoke `legacy_s1_cli` as a subprocess for
  `rebuild=True` diagnostics only, never changing M3's compliance verdict.
- #277 (M3, `module:verify`): independent legacy compliance adapter; must not
  import this module.
- WS2c: explicit legacy-vs-general GUI routing and removal of the dynamic
  benchmark loading only after the facade is regression-tested.
