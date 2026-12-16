# Legacy S1.1 engine differential golden fixtures

These snapshots are deterministic outputs recorded once from the **pre-extraction**
legacy S1.1 engine. They exist only to detect unintended behaviour changes in
`pipeline.repair.legacy_s1_engine` and `pipeline.repair.legacy_s1_cli`. They
are not repair evidence, not a candidate for the general path and not a verdict.

## Provenance

- Source base: `origin/main` commit `f68b93e46558343f27310cba512c3658ed792b41`.
- Pre-extraction implementation: `benchmark/b-line/tools/strategy_engine.py`
  at that commit, SHA-256
  `91285c96a7fe664bb725b6d6977e8efb80fdc6bffa78061934f374fc5ac7b3b0`.
- Legacy StrategyArtifactV1 schema:
  `benchmark/b-line/strategies/strategy-artifact-v1.schema.json`, SHA-256
  `017bcf5420f7d016ddc1c142f951fa0113e6d5b1ead30993766abd1be4bb53c6`
  (copied byte-for-byte to
  `pipeline/repair/legacy_s1_strategy_artifact_v1.schema.json`).
- ContractV2 schema: `schemas/ContractV2.schema.json`, SHA-256
  `69f3f7b846cb62238c999d784873f3d82c91cb154902633d42645bb65a7a348a`.
- Input cases under `inputs/` are exact copies of the frozen public
  `benchmark/b-line/cases/<case>/{contract.json,fixture-manifest.json,vuln.elf}`
  inputs (plus the synthetic zero-cave variant described below); their SHA-256
  values are recorded in `golden.json`.
- Artifacts under `artifacts/`:
  - `stderr_s11.json`: exact copy of the historical S1.1 evidence artifact at
    `benchmark/b-line/summary/2026-12-14-s11/cases/cwe476-null-deref-stderr-01/strategy-artifact.json`.
  - `juliet_blind.json`: exact copy of the historical S2 blind evidence artifact
    at `benchmark/b-line/summary/2026-12-14-s2-blind/cases/juliet-cwe121-CWE129_fgets-01/strategy-artifact.json`.
  - `argv_branch_error_block.json`: a small deterministic artifact authored for
    this golden set to exercise the `branch_error_block`-only injection path.

## Recorded scenarios

`golden.json` lists four scenarios. Each `expected/<id>/` directory holds the
exact bytes written by the pre-extraction engine (`candidate.elf`,
`strategy-manifest.json`, `strategy-artifact.json`) and the normalized return
value (`result.json`, with the output directory replaced by `<OUT>`):

| scenario | input case | path | notes |
|---|---|---|---|
| `stderr_s11_injection` | `cwe476-null-deref-stderr-01` | `authorized_injection` | write_stream + branch_error_block; reproduces historical S1.1 evidence byte-for-byte |
| `argv_injection_branch_error_block` | `cwe476-null-deref-argv-01` | `authorized_injection` | branch_error_block only |
| `juliet_blind_site_override` | `juliet-cwe121-CWE129_fgets-01` | `authorized_injection` | historical S2 blind site_override + recovered error block; reproduces historical S2 evidence byte-for-byte |
| `zero_cave_stderr` | `zero-cave-synthetic` | `zero_cave` | existing RX cave preferred; no `injection` manifest field |

The synthetic `zero-cave-synthetic` input is derived from the stderr case by
extending the executable PT_LOAD's `p_filesz` and `p_memsz` by `0x400` over
the existing zero-filled gap in the file, then updating
`fixture-manifest.json` and `contract.json` binary SHA-256/size to the derived
binary. The derivation is deterministic and the exact derived input is
committed under `inputs/zero-cave-synthetic/`.

Historical cross-checks recorded in `golden.json`:

- `stderr_s11_injection` candidate bytes and manifest bytes equal
  `benchmark/b-line/summary/2026-12-14-s11/cases/cwe476-null-deref-stderr-01/`
  (`candidate.elf`, `strategy-manifest.json`).
- `juliet_blind_site_override` candidate bytes and manifest bytes equal
  `benchmark/b-line/summary/2026-12-14-s2-blind/cases/juliet-cwe121-CWE129_fgets-01/`
  (`candidate.elf`, `strategy-manifest.json`).

## Negative error table

`errors.json` records 26 negative/adversarial scenarios. For each scenario the
`expected.message` and exception type were captured from the pre-extraction
engine (with the temporary case directory normalized to `<CASE_DIR>` where an
error includes the binary path). `expected.code` is the stable
`StrategyError.code` classification added by the package adapter; messages
and exception semantics are unchanged from the historical engine.

## Update policy

- A failing golden test must be investigated; **do not auto-update** the
  snapshots.
- These fixtures were generated once from the pre-extraction implementation
  and must never be rewritten from the package adapter (that would make the
  differential check circular). Any intentional semantic change requires a
  reviewed design, an explicit fixture/evidence impact assessment and a manual
  update with recorded old/new hashes.
- Tests never modify the historical evidence under `benchmark/b-line/summary/`.

## Run

```bash
python -m pytest -q tests/repair/test_legacy_s1_engine.py tests/repair/test_legacy_s1_cli.py
```
