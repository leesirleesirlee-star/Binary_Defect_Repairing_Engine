# WS2a: RepairJobV1 admission (one front door)

This module implements ADR-0012 (merged in #260): a generic admission model for
arbitrary uploaded ELFs, cases, evidence and contracts, replacing registry-SHA
matching and filename heuristics on the general upload path.

## Layout

- `pipeline/jobs/canonical.py` - canonical JSON v1 and the exact SHA-256 domains
  from ADR-0012 section 2.8 (`RepairCaseCanonicalV1`, `RepairCaseSetV1`,
  `RepairCaseBundleV1`, `RepairJobRequestV1`), including the omitted-vs-`{}`
  `backend_params` normalization. Normative vectors live in
  `schemas/examples/RepairJobV1-canonical-vectors.json`.
- `pipeline/jobs/backends.py` - `repair_backend` (`s1` implemented) and
  `execution_backend` (`github-linux` implemented; `managed-sandbox` and
  `private-sandbox` are placeholders).
- `pipeline/jobs/admission.py` - `RepairJobV1` assembly and admission policy:
  `accepted` / `analysis_only` / `unsupported` / `invalid`; `kind` vs
  `validation_status` are orthogonal; `raw_artifact` + `raw_sha256` on every
  case (including invalid); invalid records have `canonical_sha256=null` and
  stay in `case_bundle_sha256` but never enter `case_set_sha256`;
  `accepted` requires ELF in the support matrix, >=1 valid case, a contract
  binding `binary_sha256` + `case_set_sha256`, and implemented repair +
  execution backends. `accepted` never means executed or verified; proofs
  stay `not_run` and execution stays `not_started` in WS2a.
- `pipeline/jobs/__main__.py` - the public CLI boundary used by `app/`:
  `python -m pipeline.jobs build-general|build-legacy|verify` reading one JSON
  object on stdin. `app/` has no `pipeline.*` imports; the GUI/API remains a
  thin caller crossing the public CLI boundary (enforced by an existing app
  boundary test).
- ELF facts are produced by the analysis boundary
  (`pipeline/analyze/elf_facts.py`): pure byte parsing, no execution, content
  not filename; supported envelope is Linux x86-64, ELF64, little-endian,
  `ET_EXEC`, System V/Linux ABI; stripped ELF (no section headers) is not
  invalid; corrupt/truncated headers/segments are invalid; well-formed ELFs
  outside the matrix are unsupported.

## App integration

- `app/g4.py`: `create_task` routes non-registry uploads to
  `_create_general_task` (RepairJobV1 `general_upload`); registry matches keep
  the frozen fixture/demo adapter and persist a `legacy_fixture_demo` job with
  `legacy_catalog_ref`. General uploads never get a synthetic `fixture_id`.
  Upload-created task ids are 16 hex chars (`tsk_<16hex>`); legacy draft tasks
  keep 24 hex ids.
- Artifacts are stored content-addressed under `var/artifacts/sha256/<sha>`;
  the job JSON stores only refs + sizes + SHA-256 values. `GET /api/tasks/{id}`
  and idempotency replay re-hash every referenced artifact through the CLI and
  fail closed with `artifact_integrity_mismatch` (HTTP 409) on mutation/missing
  files.
- Idempotency: `idempotency_key` + `request_fingerprint`; same key + same
  fingerprint returns the existing job (replayed); same key + different
  fingerprint returns HTTP 409 `idempotency_conflict` and leaves the existing
  job untouched.
- `app/tasks.py` persists/reads RepairJobV1 records and maintains the
  idempotency index in `var/tasks/_idempotency.json`.
- General uploads are static admission only in WS2a (`plans=[]`,
  `analysis_status=not_run`); repair execution/GUI live wiring is WS2b/WS2c.
  Legacy fixture tasks keep their existing `phase`/G4 demo flow, with
  `repair_job` attached and `phase` derived from the legacy adapter; when the
  legacy analyzer reports no supported finding the adapter records
  `unsupported` + `analysis_no_supported_finding`.

## Upload payload additions (backward compatible)

`/api/tasks/upload` adds optional fields: `contract_name` + `contract_base64`
(JSON with `binary_sha256` and `case_set_sha256`), `evidence_files`
(`[{name, content_base64, kind?, evidence_id?}]`), `repair_backend`,
`execution_backend`, `backend_params`, `idempotency_key`. General uploads take
structured case descriptors in `case_files` (`.json` items with
`case_id`, `kind`, `input.argv`, optional `input.env`/stdin pair,
`expectation.exit_code`); legacy fixture uploads keep the historical oracle
JSON / plain-text case lists through the labelled adapter.

## Tests

- `tests/analysis/test_elf_facts.py` - static ELF facts and support matrix.
- `tests/jobs/test_ws2a_admission.py` - canonical vectors, admission rules,
  mixed/duplicate cases, backends, integrity, legacy adapter.
- `tests/app/test_ws2a_upload.py` - 13 API acceptance tests including the key
  unregistered in-matrix ELF reaching `accepted` through `/api/tasks/upload`,
  no fake `fixture_id`, hash traceability, idempotency, mutation fail-closed,
  and no `verified` state.
