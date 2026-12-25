# WS2a: RepairJobV1 admission (one front door)

> **T1 design contract (DESIGN — PENDING M1 DECISION; docs-only, no production change):** [T1_APPROVAL_REGISTRATION_MIGRATION_CONTRACT.md](T1_APPROVAL_REGISTRATION_MIGRATION_CONTRACT.md) defines the Option A strict approval-registration/migration API, CLI, operator authorization, audit payload, 12-scenario test contract, T2 module:gui contract and M1 decision checklist; D1–D7 design review companion: [T1_DECISION_REVIEW_2026-12-25.md](T1_DECISION_REVIEW_2026-12-25.md) on current main `dd6bc071`. T1 is required before P0-09 acceptance/production; T2 is mandatory before P0-09 acceptance/closure. No P0-09 closure, Trust Root/IAM, Release/Verified or exactly-once claim.

This module implements ADR-0012 (merged in #260): a generic admission model for
arbitrary uploaded ELFs, cases, evidence and contracts, replacing registry-SHA
matching and filename heuristics on the general upload path.

## Layout

- `pipeline/jobs/canonical.py` - canonical JSON v1 and the exact SHA-256 domains
  from ADR-0012 section 2.8 (`RepairCaseCanonicalV1`, `RepairCaseSetV1`,
  `RepairCaseBundleV1`, `RepairEvidenceBundleV1`, `RepairJobRequestV1`), including
  the omitted-vs-`{}` `backend_params` normalization. Normative vectors live in
  `schemas/examples/RepairJobV1-canonical-vectors.json`.
- `pipeline/jobs/elf_facts.py` - static ELF admission facts (jobs-owned
  header/program-header parser needed by admission policy): class, endianness,
  machine, type, OS ABI, header/program-header bounds, PT_LOAD bounds/alignment/
  overlap, truncated, section-header presence. Supported envelope is Linux
  x86-64, ELF64, little-endian, `ET_EXEC`, System V/Linux ABI; well-formed ELFs
  outside the matrix (ET_DYN/PIE, normal ET_REL with no program headers, ELF32,
  big-endian, other machine/ABI) are `unsupported`; corrupt/truncated bytes or
  non-current `e_version` are `invalid`; a stripped ELF without section headers
  is not invalid. No host execution. Deeper disassembly/findings stay in M4's
  `pipeline/analyze/` (not touched by this PR).
- `pipeline/jobs/backends.py` - `repair_backend` (`s1` implemented) and
  `execution_backend` (`github-linux` implemented; `managed-sandbox` and
  `private-sandbox` are placeholders).
- `pipeline/jobs/admission.py` - `RepairJobV1` assembly and admission policy:
  `accepted` / `analysis_only` / `unsupported` / `invalid`; `kind` vs
  `validation_status` are orthogonal; `raw_artifact` + `raw_sha256` on every
  case (including invalid); invalid records have `canonical_sha256=null` and
  stay in `case_bundle_sha256` but never enter `case_set_sha256`;
  `accepted` requires in-matrix ELF, >=1 valid case, formally validated
  `ContractBindingV1` binding `binary_sha256` + `case_set_sha256`, and
  implemented repair + execution backends. `accepted` never means executed or
  verified; proofs stay `not_run` and execution stays `not_started` in WS2a.
  Evidence is part of request identity via `evidence_bundle_sha256` in provenance
  and `request_fingerprint`. stdin is verified by storing content-addressed
  `stdin_base64` or re-hashing an explicit `var/artifacts/sha256/<sha>` ref;
  missing/mismatched stdin makes the case invalid. argv/env have structural
  bounds (non-empty argv, non-empty argv[0], no NUL, env key regex). Cases with
  broken argv/env/stdin stay preserved as invalid with `canonical_sha256=null`.
- `pipeline/jobs/__main__.py` - the public CLI boundary used by `app/` and
  process-based callers. Commands read one JSON object on stdin:
  `build-general|build-legacy|verify|execute-s1`. The `execute-s1` command
  accepts exactly `root`, `job` and `strategy_artifact`; it calls the fixed
  `s1_service.execute_s1_job()` API and accepts no backend/provider override.
  An unverified result is still a successful service invocation and is returned
  as `S1ExecutionResultV1`; invalid request/context exits 2 with an error
  object. `app/` and infra scripts can cross this boundary via subprocess
  without importing Jobs internals.

## App integration

- `app/g4.py` routes non-registry uploads to `_create_general_task` (RepairJobV1
  `general_upload`); registry matches keep the frozen fixture/demo adapter and
  persist a `legacy_fixture_demo` job with `legacy_catalog_ref`. General uploads
  never get a synthetic `fixture_id`. Upload task ids are 16 hex chars
  (`tsk_<16hex>`); legacy draft tasks keep 24 hex ids.
- General contract artifacts must be `ContractBindingV1` validated against
  `schemas/ContractBindingV1.schema.json`; a two-SHA JSON labelled ContractV2 is
  `contract_invalid`. Legacy fixture uploads validate the frozen ContractV1/V2
  artifact against its formal schema before deriving the case-set binding.
- Task/index/artifact writes use a write-all loop around `os.write` (short
  writes are retried until the full payload is written) before `fsync` +
  `os.replace`; tests force short writes on tasks, g4 blob storage and jobs
  stdin storage.
- Artifacts are content-addressed under `var/artifacts/sha256/<sha>`; job JSON
  stores refs + sizes + SHA-256. `GET /api/tasks/{id}` and idempotency replay
  re-hash every referenced artifact (binary, raw cases, stdin, evidence,
  contract), recompute case/evidence bundle hashes and `request_fingerprint`,
  and fail closed with `artifact_integrity_mismatch` (HTTP 409) on mutation or
  missing files.
- Idempotency: `idempotency_guard()` in `app/tasks.py` holds a platform
  file-lock adapter (`fcntl.flock` on Unix, `msvcrt.locking` on Windows; the
  module imports and locks cleanly when `fcntl` is unavailable) + in-process
  re-entrant lock across lookup -> task write -> index record, so concurrent
  uploads with the same key create exactly one job.
  Same key + same fingerprint replays the existing job; same key + different
  input (including different evidence) returns 409 `idempotency_conflict` and
  leaves the old job untouched.
- WS2a general jobs are static admission only: `plans=[]`,
  `analysis_status=not_run`; old approve / decision / start / audit-live routes
  return `409 execution_not_wired` until WS2b wires the shared execution
  service. Legacy fixture/demo tasks keep their existing `phase`/G4 flow.
  When the legacy analyzer reports no supported finding the adapter records
  `unsupported` + `analysis_no_supported_finding`.

## Upload payload additions (backward compatible)

`/api/tasks/upload` adds optional fields: `contract_name` + `contract_base64`
(`ContractBindingV1` JSON), `evidence_files`
(`[{name, content_base64, kind?, evidence_id?}]`), `repair_backend`,
`execution_backend`, `backend_params`, `idempotency_key`. General uploads take
structured case descriptors in `case_files` (`.json` items with
`case_id`, `kind`, `input.argv`, optional `input.env` / `stdin_base64` /
`stdin_name` or explicit `stdin_artifact_ref` + `stdin_sha256`,
`expectation.exit_code`); legacy fixture uploads keep the historical oracle
JSON / plain-text case lists through the labelled adapter.

## Tests

- `tests/jobs/test_elf_facts.py` - 8 static ELF facts tests (support matrix,
  corrupt/truncated segments, overlap, e_version, normal ET_REL, stripped ELF).
- `tests/jobs/test_s1_cli.py` - fixed `execute-s1` process boundary, result
  forwarding and rejection of caller-selected backend/provider fields.
- `tests/jobs/test_ws2a_admission.py` - 19 tests: canonical vectors +
  evidence bundle, admission rules, formal contract validation, mixed/duplicate
  cases, stdin content binding/tampering, argv/env bounds, backends,
  backend_params, evidence fingerprint, integrity recalculation, legacy
  ContractV1/V2 adapters.
- `tests/app/test_ws2a_upload.py` - 25 API acceptance tests including the key
  unregistered in-matrix ELF reaching `accepted` through `/api/tasks/upload`,
  no fake `fixture_id`, hash traceability, stdin/artifact mutation
  fail-closed, evidence-driven idempotency conflict, same-key replay, concurrent
  same-key one-job guarantee, cross-process guard exclusivity, Windows
  msvcrt lock fallback + fcntl-less import test, short-write write-all tests,
  closed old execution routes, ContractBindingV1 validation, argv/env bounds, ET_REL and
  bad ELF version, and no `verified` state.
