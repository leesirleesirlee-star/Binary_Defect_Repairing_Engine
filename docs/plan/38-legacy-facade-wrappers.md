# 38 — Legacy S1.1 compatibility facade and benchmark wrappers (issue #280)

**Status:** implementation record for review, 2026-12-16; not a generality or
verification claim. **Owner/module:** M2, `module:infra`. **Depends on:**
#276 (`pipeline.repair.legacy_s1_engine` / `legacy_s1_cli`, M5) and #277
(`pipeline.verify.legacy_contract_compliance`, M3), both merged in the umbrella
base `26f16a9`. **Parent design:** Plan 36 (legacy API compatibility boundary,
PR #273) and Plan 37 §3A/§3B (closeout backlog, PR #274). Those documents are on
open PRs and are not modified by this change.

> **Retirement note (2026-12-18, #354 / #283-A):** scripts/gui_live_repair.py is now a retired shim that always returns legacy_gui_live_repair_retired (exit 3); the former independent live driver is retained only at tests/legacy/gui_live_repair_reference.py with explicit BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR=1 opt-in. Production repair must use RepairJobV1 through the unified Jobs Service. Historical descriptions below describe the pre-retirement state; removal of /api/pipeline/live and GUI capability/evidence integration are tracked in #355.

## 1. Scope

This change reduces the two historical B-line S1.1 tools to thin compatibility
wrappers over the package-owned adapters:

| path | role after #280 |
|---|---|
| `benchmark/b-line/tools/strategy_engine.py` | thin compatibility shim that re-exports `pipeline.repair.legacy_s1_engine`; no engine implementation remains here |
| `benchmark/b-line/tools/contract_compliance.py` | compatibility facade that forwards compliance to `pipeline.verify.legacy_contract_compliance` and orchestrates the diagnostic-only `rebuild=True` comparison as a separate M5 CLI subprocess |
| `tests/legacy_compat/test_legacy_facades.py` | differential, subprocess-boundary, forged-record and import-boundary tests |
| `tests/legacy_compat/golden/` | pre-extraction CLI stdout goldens and run metadata (read-only) |
| `benchmark/b-line/tools/README.md` | short pointer to the compatibility wrappers |

Not changed: `pipeline/**`, `schemas/**`, `modules.json`, fixtures/corpus
contracts, historical benchmark evidence, `app/**`, `scripts/**` callers. The
legacy fixture/replay path remains separate from the generic S1 upload/Jobs
path; no task system, job lifecycle, queue or verdict writer is created here.

## 2. Strategy engine shim

`benchmark/b-line/tools/strategy_engine.py` re-exports the M5 package public
surface explicitly:

- `__all__` equals `pipeline.repair.legacy_s1_engine.__all__`;
- every listed name is the package object itself (`StrategyError`, `main`,
  `apply_strategy`, `validate_contract`, `validate_artifact`,
  `enforce_stub_bounds`, `compile_strategy_stub`, constants, `ERROR_CODES`);
- `ROOT` is the repository root and `STRATEGY_SCHEMA_PATH` is the
  package-owned legacy schema copy, not a benchmark path;
- a module `__getattr__` forwards other historical module attributes (for
  example imported helpers/constants) to the M5 module for compatibility;
- the shim inserts the repository root into `sys.path` before importing, so
  importlib-by-file-path callers work from any working directory.

The file contains no engine functions or classes other than the one-line
`__getattr__`; `if __name__ == "__main__": raise SystemExit(main())` preserves
the historical CLI flags (`--artifact`, `--case-dir`, `--out`,
`--parameters`), stdout JSON (`indent=2`), exit 0 and uncaught
`StrategyError` behaviour. It is the legacy ContractV2 surface only and never
aliases the generic `pipeline.repair.s1_engine`.

## 3. Contract-compliance facade

`benchmark/b-line/tools/contract_compliance.py` keeps the historical public
surface:

- `check_candidate(*, case_dir, candidate_path, manifest_path, artifact_path=None,
  rebuild=False, site_override=None, parameters=None)` — exact keyword-only
  signature and defaults;
- `check_contract` is re-exported (identity) from M3; other historical helper
  attributes fall through to the M3 module via `__getattr__`;
- CLI flags (`--case-dir`, `--candidate`, `--manifest`, `--artifact`,
  `--rebuild`), result printing (`json.dumps(result, indent=1)`) and exit
  codes (0 compliant / 1 non-compliant, argparse 2 for bad flags);
- legacy result fields `compliant`, `case_id`, `candidate_sha256`,
  `manifest_sha256`, `contract_sha256`, `fixture_manifest_sha256`,
  `original_sha256`, `site_binding`, `site_vaddr`, `checks`, `failed`,
  `rebuilt`, `reconstruct_detail`, plus M3's additive fields (`checker`,
  `engine_declared_checks`, `engine_self_report_trusted`,
  `rebuild_diagnostic`).

### 3.1 M3 is the only compliance authority

The facade calls `pipeline.verify.legacy_contract_compliance.check_candidate`
with the caller's arguments and returns M3's `compliant`, `checks`, `failed`,
hashes, `reconstruct_detail` and M3's independent check IDs. It contains no
check logic, never re-derives edits or manifest facts, and does not catch or
rewrite M3 exceptions. M3 remains free of repair/benchmark/subprocess/importlib
imports. The facade imports only stdlib plus M3; it never imports
`pipeline.repair` or `pipeline.repair.legacy_s1_engine`.

### 3.2 `rebuild=True` diagnostic boundary

When `rebuild` is falsy, the facade returns the M3 result unchanged.
When `rebuild` is truthy:

1. M3 is still called first and produces the compliance verdict. Its
   `checks`/`failed`/`compliant` never depend on rebuild.
2. The facade only attempts a rebuild when `artifact_path` is supplied and the
   parsed manifest `kind` is `strategy-apply-record`; otherwise `rebuilt` stays
   `null` and `rebuild_diagnostic` records `status="skipped"`,
   `performed=false`, `affects_compliance=false` with a reason.
3. For an attempted rebuild the facade runs the M5 package-owned public CLI as
   a separate subprocess, from repository root with the interpreter running the
   facade:

   ```
   python -m pipeline.repair.legacy_s1_cli \
     --artifact <artifact> --case-dir <case-dir> --out <temp>/apply \
     --parameters <JSON> [--site-override-file <temp>/site-override.json]
   ```

   Inputs are resolved to absolute paths; `parameters` uses the historical
   default `{"bound": 10, "array_bytes": 40, "element_bytes": 4}` when the
   caller passes `None` or an empty dict; `site_override` is passed through.
   Default subprocess timeout is `REBUILD_TIMEOUT_SECONDS = 120.0`. The
   subprocess never receives the candidate path and never executes a candidate
   or original ELF; it runs only the M5 Python CLI, which statically reads the
   frozen inputs and writes regenerated output.

4. The facade compares the **actual regenerated files** in the temporary output
   directory with the supplied candidate bytes and parsed manifest object:
   - `candidate_identical`: regenerated `candidate.elf` bytes equal supplied
     candidate bytes;
   - `manifest_identical`: parsed regenerated `strategy-manifest.json` equals
     the parsed supplied manifest (historical dict-equality semantics);
   - `rebuilt_candidate_sha256` / `rebuilt_manifest_sha256`: SHA-256 of the
     regenerated candidate bytes and of
     `json.dumps(rebuilt_manifest, sort_keys=True).encode()` (the historical
     formula).
   The CLI stdout envelope is only a success gate. Its self-reported hashes,
   paths and `ok` flag are never used as comparison evidence, so a forged
   engine envelope cannot make different files look identical.

5. The comparison is attached under the legacy `rebuilt` key and mirrored into
   `rebuild_diagnostic`. Neither `checks` nor `failed` nor `compliant` is
   modified; the old `manifest_rebuilt_from_original_contract_artifact_and_equals`
   check is intentionally no longer emitted because rebuild is diagnostic only.

### 3.3 `rebuilt` / `rebuild_diagnostic` diagnostic fields

```json
{
  "candidate_identical": true,
  "manifest_identical": true,
  "rebuilt_candidate_sha256": "<64 hex or null>",
  "rebuilt_manifest_sha256": "<64 hex or null>",
  "performed": true,
  "status": "matched | mismatch | skipped | timeout | engine_rejected | engine_error | invalid_output | subprocess_error | input_error",
  "error_code": null,
  "error": null,
  "returncode": 0,
  "timeout_seconds": 120.0,
  "affects_compliance": false,
  "source": "pipeline.repair.legacy_s1_cli"
}
```

- On success `status` is `matched` (both identical) or `mismatch` (actual
  comparison differs), `performed=true`, hashes are populated, `error` is null.
- On any failure or timeout, `performed=false`, both `*_identical` booleans
  are `false` (fail closed), hashes are `null`, `status`/`error_code` are
  explicit, and `error` carries a bounded diagnostic message:
  - timeout: `status="timeout"`, `error_code="rebuild_timeout"`;
  - engine CLI nonzero exit with its structured envelope:
    `status="engine_rejected"`, `error_code=<envelope error_code>` (for example
    `invalid_artifact`), `returncode` recorded;
  - nonzero exit without an envelope: `status="engine_error"`,
    `error_code="rebuild_nonzero_exit"`;
  - exit 0 but invalid/incomplete envelope: `status="invalid_output"`,
    `error_code="rebuild_invalid_output"`;
  - exit 0, success envelope, but missing/unreadable output files:
    `status="invalid_output"`, `error_code="rebuild_missing_output"`;
  - subprocess spawn failure: `status="subprocess_error"`,
    `error_code="rebuild_subprocess_error"`;
  - supplied candidate unreadable or parameter serialization error:
    `status="input_error"` with an explicit `error_code`.
- `rebuild_diagnostic` (owned by M3 in shape) is updated by the facade with
  `requested=true`, `owner="M2 legacy compatibility facade"`,
  `performed`, `status`, `candidate_identical`, `manifest_identical`,
  `error_code`, `error`, `returncode`, `timeout_seconds`,
  `artifact_path_provided`, `parameters_provided`, `reason` and
  `affects_compliance=false`. When skipped, `rebuilt` remains `null`.

## 4. Behavioural differences from the pre-extraction tools

These are intentional and bounded by Plan 36/37 and the M3/M5 adapter
decisions:

1. **Compliance checks** come from the independent M3 checker, which emits
   additional check IDs (for example `manifest_kind_allowlisted`,
   `no_changed_bytes_outside_authorized_ranges`,
   `injection_segment_in_appended_tail`, `stub_code_data_split_matches_manifest`,
   `artifact_sha256_matches_manifest`) and stronger derived failures. The
   pre-extraction check IDs are preserved in order with the same results for
   the historical positive evidence; for tampered candidates M3 may fail
   additional checks. As a result `len(result["checks"])` is larger (callers
   such as the GUI-live and blind-track runners already record the length
   dynamically).
2. **Rebuild is diagnostic only.** `rebuild=True` no longer appends
   `manifest_rebuilt_from_original_contract_artifact_and_equals` to
   `checks`/`failed` and can never change `compliant`. Rebuild success,
   mismatch, engine rejection, timeout and forged records leave M3's verdict
   untouched.
3. **Failure reporting.** The historical in-process rebuild set `rebuilt` to
   `null` and appended a failed check on exception. The facade keeps
   `compliant/checks/failed` independent and returns an explicit diagnostic
   `rebuilt` object with fail-closed `false` comparisons plus error fields.
4. **M3 fail-closed input handling.** Missing/malformed inputs now return a
   non-compliant M3 result with check IDs (for example
   `candidate_binary_readable`) instead of raising during file reads. The
   facade forwards that result unchanged; M3 exceptions still propagate.
5. **Artifact binding.** Supplying `artifact_path` makes M3 verify
   `artifact_sha256_matches_manifest` even when `rebuild=False` (historical
   checker only read the artifact during rebuild).
6. **Timeout.** The subprocess rebuild has a 120 s default timeout (the
   historical in-process call had none).

No frozen fixture, ContractV2, corpus contract, manifest, candidate or
historical evidence file is modified by this change.

## 5. Verification evidence

Observed on this branch (base `p0/legacy-adapters-umbrella` `26f16a9`,
2026-12-16) with `/tmp/bdre-venv/bin/python` and `/tmp/bdre-venv/bin/ruff`:

- `ruff check .` — `All checks passed!`
- `python -m pytest -q -m "not guest"` — exit 0 (full host suite). Guest tests
  are `not_run` on this host and stay deselected/skipped, never reported as
  passed. The non-quiet summary for the same selection is
  `1810 passed, 6 skipped, 8 deselected, 123 subtests passed in 55.55s`.
- targeted legacy regression
  `python -m pytest tests/test_strategy_engine.py tests/test_s11_contract_revision.py tests/test_s2_blind.py tests/test_s12_live_strategy.py tests/legacy_compat/`
  — `101 passed, 2 skipped` (`tests/legacy_compat/` alone: `33 passed`; the two
  skipped tests require the Lima guest/limactl and are not host results).
- `python scripts/check_modules.py --base p0/legacy-adapters-umbrella --labels
  module:infra` — lists only this commit's `module:infra` files and reports
  `OK: every changed file matches the declared module`.

Differential coverage in `tests/legacy_compat/test_legacy_facades.py`:

- engine shim: identity of every package `__all__` name, no implementation
  AST, importlib-by-file-path from a foreign cwd (including
  `scripts/gui_live_repair.py`'s `load_tool` and `run_open_strategy` /
  `run_blind_track` / `run_s3_experiment` imports), historical S1.1
  candidate/manifest/result bytes and exact pre-extraction CLI stdout/exit code,
  uncaught-error parity;
- compliance facade: historical guard evidence (7 cases) and S2 blind evidence
  (3 cases) vs historical `compliance.json` and pre-extraction CLI stdout
  goldens for candidate, manifest, `compliant`, `checks`, `failed`, hashes,
  `reconstruct_detail`, `rebuilt` and CLI formatting/exit codes; M3 identity
  forwarding and exception propagation;
- `rebuild=True`: M5 CLI subprocess success (historical `rebuilt` hashes
  reproduced), manifest-only mismatch, candidate mismatch, engine rejection
  via a hash-bound invalid artifact, real timeout, fake timeout/OSError/raw
  nonzero exit, forged engine stdout with different files, forged engine
  success with missing files, forged manifest `rebuilt`/check claims,
  candidate-identical rebuild on a non-compliant manifest claim, skipped
  rebuild (no artifact / guard manifest), command-capture proving the
  candidate path is never passed to the subprocess;
- boundaries: AST/import checks that verify does not import repair, the facade
  imports only stdlib + M3 and never imports M5/benchmark engine/generic
  S1/jobs/app, a fresh subprocess confirms no `pipeline.repair` is loaded in
  the parent after `rebuild=True`, and no candidate/original ELF is executed.

## 6. Limitations and follow-ups

- This is a compatibility extraction, not a migration of `scripts/gui_live_repair.py`,
  `run_open_strategy.py`, `run_blind_track.py` or `run_s3_experiment.py` to
  the Jobs/general-upload path. WS2c remains a separate change: the legacy
  fixture/demo route must stay explicitly labelled and the general upload flow
  must use frozen StrategyArtifact + approval + Jobs CLI. No caller was
  rewritten here.
- The legacy result vocabulary remains separate from `ContractComplianceRecordV1`
  and cannot satisfy the generic two-proof gate. Legacy `compliant` is not
  converted to a generic `passed` status.
- M3/M5 adapters are owned by other modules; this PR relies on their merged
  umbrella state and does not modify or re-review them. A formal approval from
  M1/M3/M4/M5 is still required for this change; M2 does not self-approve.
- The `rebuild=True` diagnostic only reports regeneration equality/mismatch. It
  is not a proof of compliance or behaviour; the independent M3 checker and
  guest oracle remain the only authorities.
- The facade's subprocess timeout diagnostic was verified with a real timeout
  and with injected subprocess failures; no candidate or original ELF is
  executed on the host by this change.
