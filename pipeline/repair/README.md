# `pipeline/repair` - cave finder, patch writer, edit manifest

Owner: M5 (`repair` module). Gate: G3.

## Active path vs frozen legacy v1 (issue #163)

The **active** repair path is the FixPlanV2/V3 one: `apply_plan.py`,
`guard_intent.py` (predicate-IR compiler), `dsl.py`, `stubs.py`, `asm64.py`,
`elf64.py`, `cave_finder.py`, `fixplan_reader.py` and `plan_v2.py` (which only
reads the frozen v1 manifest shape through data-driven lookup).

The legacy S1.1 fixture/replay surface is a separate compatibility adapter,
`legacy_s1_engine.py` (plus the structured subprocess CLI `legacy_s1_cli.py`
and a package-owned copy of the frozen legacy StrategyArtifactV1 schema). It
preserves the historical ContractV2 + fixture-manifest API/CLI, injection and
`site_override` behaviour and deterministic outputs; it is not an alias for
the generic `s1_engine.py`, does not import `pipeline.verify` or `benchmark/*`,
and does not write verdicts. See `docs/repair/LEGACY_S1_ENGINE.md` and
`tests/repair/test_legacy_s1_engine.py` / `test_legacy_s1_cli.py`.

The **frozen single-fixture v1** implementation lives in `pipeline/legacy_v1/`
(`repair_guard.py`, `repair_patch_writer.py`, `repair_apply_fixplan.py`,
`repair_validate_fixture.py`). It is reachable only through the thin
compatibility shims at the old module paths, exists for the frozen
`stack-overflow-01` schema-1 fixture, and must not be imported by the
autonomous path. `tests/repair/test_legacy_isolation.py` enforces both the
import isolation and the absence of first-fixture residue outside the legacy
package.

## Input

- The original ELF.
- The approved `FixPlanV1`/`FixPlanV2`/`FixPlanV3` from G2.
- `ContractV1`/`ContractV2` (allowed edits).

## Output

- `candidate.elf`.
- `EditManifestV1`: every offset, vaddr, original bytes, new bytes and reason.
- A reproducible patch script.

## Rules

- **Do not apply a fix to the fixture before G2 approves a plan.** Generic ELF
  editing primitives and dry-run manifests are allowed during G1/G2.
- Only the edits in the approved plan and the contract: one 5-byte redirect, a
  cave in the existing R-X segment, no new segment, no new import, no W+X.
- The valid path must keep the original callee semantics and the return value;
  the invalid path writes the exact contract stderr line and exits 1.
- Never read `pipeline/verify/` or `fixtures/**/cases/`.
- The candidate is handed to M3; M5 does not sign the verdict.

## Dry-run tools (M5, current)

These are pure-Python, standard-library-only tools. They do not execute an ELF
and do not write a candidate.

```text
pipeline/repair/elf64.py            ELF64 header/segment/section/vaddr parser and
                                    in-memory edit preview
pipeline/repair/cave_finder.py      conservative zero-tail finder and overlap
                                    checks
pipeline/repair/self_check.py       structural self-check (not a verdict)
pipeline/legacy_v1/repair_guard.py  frozen v1 hand-encoded guard (legacy only)
pipeline/legacy_v1/repair_patch_writer.py
                                    frozen v1 dry-run manifest writer (legacy only)
```

Example on a synthetic image (never the frozen fixture):

```bash
python -m pipeline.repair.cave_finder \
  --elf var/synthetic.elf --start 0x401211 --end 0x402000 \
  --min-size 111 --patch-site 0x401194

python -m pipeline.repair.patch_writer \
  --elf var/synthetic.elf --patch-site 0x401194 --cave 0x401220 \
  --strcpy-plt 0x401060 --cave-limit 0x402000 \
  --fixture-id synthetic-01 --plan-id preflight-01 \
  --manifest-version v1 --out var/manifest.json

python -m pipeline.repair.self_check \
  --elf var/synthetic.elf --manifest var/manifest.json
```

`--manifest-version v1` emits the schema-valid `EditManifestV1`
(`schema_version: 1`, `manifest_kind: EditManifestV1`). The default `draft` mode
keeps the older `m5-dryrun-v0` shape for existing callers. The `self_check`
result is structural only and is not a verdict.

`cave_finder` has two modes: an explicit approved range for fixture preflight,
and an all-file-backed-R-X scan (`find_caves_in_segments`) for the product
interface. The reserved tail is a fixture convenience, not a product assumption;
absence of a cave returns `no_candidate` and must not trigger a silent segment
extension.

See `docs/repair/guard-abi.md` for the guard byte layout and ABI review note, and
`docs/repair/dryrun-tools.md` for assumptions, error codes and the preflight
command.
