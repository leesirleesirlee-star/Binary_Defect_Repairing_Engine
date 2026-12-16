# Pre-extraction golden outputs for the legacy facade differential tests

These files were recorded from the **pre-extraction** tools at the #280 base
(worktree base commit `26f16a9`, umbrella merge of #276 and #277) **before**
`benchmark/b-line/tools/strategy_engine.py` and
`benchmark/b-line/tools/contract_compliance.py` were reduced to shims.

They are read-only regression evidence owned by `module:infra`; tests never
rewrite them and no candidate or original ELF was executed to produce them
(the tools are static compilers/checkers only).

## Files and commands

| golden file | recorded from |
|---|---|
| `engine_cli_historical_stdout.txt` | `python benchmark/b-line/tools/strategy_engine.py --artifact benchmark/b-line/summary/2026-12-14-s11/cases/cwe476-null-deref-stderr-01/strategy-artifact.json --case-dir benchmark/b-line/cases/cwe476-null-deref-stderr-01 --out out --parameters '{"bound": 10, "array_bytes": 40, "element_bytes": 4}'` run from a temporary working directory (relative `out`, exit 0, empty stderr) |
| `compliance_cli_guard_stdout.txt` | `python benchmark/b-line/tools/contract_compliance.py --case-dir benchmark/b-line/cases/cwe476-null-deref-argv-01 --candidate benchmark/b-line/summary/2026-12-14-s11-contract-revision/cases/cwe476-null-deref-argv-01/candidate.elf --manifest benchmark/b-line/summary/2026-12-14-s11-contract-revision/cases/cwe476-null-deref-argv-01/edit-manifest.json` (exit 0) |
| `compliance_cli_strategy_rebuild_stdout.txt` | the same checker on the `2026-12-14-s11` strategy candidate/manifest/artifact with `--artifact ... --rebuild` (exit 0) |
| `compliance_cli_tampered_stdout.txt` | the same checker on the `2026-12-14-s11` strategy evidence with byte `0x100` of the candidate flipped (`^= 0xFF`), no `--artifact` (exit 1) |
| `compliance_cli_manifest_mismatch_stdout.txt` | the same checker on the `cwe476-null-deref-argv-01` guard evidence with `edit-manifest.json.contract_sha256` set to `"0" * 64` (exit 1) |
| `metadata.json` | exit codes, stderr, stdout SHA-256 and summary fields for the recorded runs above |

## Expected differential

The M3 package checker adds independent check IDs and result fields, and #280
removes the old rebuild check from `checks`/`failed` (rebuild is diagnostic
only). The facade tests therefore compare the **legacy projection**:

* `compliant`, `failed`, all binding hashes, `site_binding`, `site_vaddr` and
  `reconstruct_detail` equal the pre-extraction values (for negative cases the
  old failed IDs are a subset of the new independently derived failed IDs);
* every pre-extraction check ID is still present in the same relative order
  with the same `passed` value (except the removed rebuild check
  `manifest_rebuilt_from_original_contract_artifact_and_equals`);
* CLI stdout is still `json.dumps(result, indent=1) + "\n"` with exit code 0/1,
  and the engine shim CLI stdout is byte-identical to the recorded golden.
