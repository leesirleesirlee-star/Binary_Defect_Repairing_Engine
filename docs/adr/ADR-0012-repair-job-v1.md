# ADR 0012 - RepairJobV1: one generic admission model and job orchestration ownership

**Status:** proposed, 2026-12-15 (WS2a design, project-owner version)
**Supersedes:** the fixture/registry-SHA admission behaviour of `app/g4.py` for
general uploads only; the legacy fixture/demo route remains a labelled adapter.
**Authority / review:** decision authority is the project owner's WS2a design
version (2026-12-15). Drafted and owned by the lead (@huajinyao) under that
direction; approval is requested from M3 (@chenfanaichifan) only.
**Companion schema:** `schemas/RepairJobV1.schema.json` (+ four examples under
`schemas/examples/RepairJobV1-*.json`).

## 1. Context

The product already has upload, probing, task persistence and execution status
(`app/api.py`, `app/g4.py`, `app/tasks.py`) plus an independent S1 live
route (`scripts/gui_live_repair.py`). Those paths are still fixture/registry
centred:

- `g4.create_task()` matches uploads by SHA-256 against `fixtures/registry.json`;
  unmatched ELFs become `phase=unsupported` and often get a synthetic
  `fixture_id = "upload-<sha8>"`.
- file-extension and filename heuristics (`.elf`, `poc`/`invalid`/`crash`/`error`) drive
  classification and valid/invalid case splitting.
- `app/pipeline_replay.py` carries hardcoded live-case and candidate maps.
- `phase`, admission, execution and proof outcomes can be conflated.

The project direction (plan/34, D3-D7) is one front door, honest capability
boundaries and a two-proof gate. WS2a therefore introduces **one generic
admission model** and migrates the existing task path to it; it must not create
a second, parallel task system.

## 2. Decision

### 2.1 RepairJobV1 is an admission record, not a verdict

`schemas/RepairJobV1.schema.json` defines the single admission object. It contains
immutable input references, static analysis facts and the admission decision.
It contains no repair candidate and no verdict. `admission.status = accepted`
only means "admitted to the repair pipeline"; it never means executed, repaired
or verified. `proofs.behaviour` and `proofs.compliance` remain `not_run` in WS2a and are
promoted only by WS3.

### 2.2 Layers and single status authority

| Layer | Field | Meaning |
|---|---|---|
| Admission | `admission.status` ∈ `accepted` / `analysis_only` / `unsupported` / `invalid` | Whether a trustworthy job was admitted, and why not |
| Execution | `execution.status` ∈ `not_started` / `queued` / `running` / `completed` / `failed` / `cancelled` | Pipeline lifecycle only; never implies proof |
| Behaviour proof | `proofs.behaviour.status` ∈ `not_run` / `passed` / `failed` | Frozen oracle/guest result (WS3) |
| Compliance proof | `proofs.compliance.status` ∈ `not_run` / `passed` / `failed` | Independent compliance result (WS3) |

Legacy `phase` may be emitted in API responses for old UI compatibility, but it
is **derived** from these fields and is never persisted or treated as authority.

### 2.3 Intake modes; no fake fixture ids

- `intake_mode = "general_upload"`: arbitrary uploaded ELF + cases + evidence
  (+ optional contract). `fixture_id` is not part of RepairJobV1 at all;
  `legacy_catalog_ref` must be absent/null. A general task is never made to look
  like a catalog fixture.
- `intake_mode = "legacy_fixture_demo"`: adapter path for frozen fixtures /
  the demo catalog; requires `legacy_catalog_ref`. Registry lookups live only in
  this adapter, never in general admission.

### 2.4 Immutable artifacts and references

Original ELF, case inputs, evidence files and contract are stored as immutable
content-addressed artifacts. The job JSON stores only `artifact_ref`, `size` and
`sha256`; it never embeds file bytes. Admission re-hashes the referenced
artifacts; any mismatch or missing artifact fails closed.

### 2.5 Case model: kind and validation_status are orthogonal

Each case record has:

- `kind` ∈ `valid_regression` | `invalid_poc` — **test semantics**.
  `invalid_poc` is a legitimate, parseable input intended to trigger the defect;
  it is not a malformed upload.
- `validation_status` ∈ `valid` | `invalid` — **whether this case object/file
  parsed and validated structurally**. Invalid entries carry a `reason_code`.
- `raw_sha256` of the uploaded case artifact and `canonical_sha256` of the
  normalized case object (null for structurally invalid records).

`kind` and `validation_status` are independent: `invalid_poc + valid` is normal;
`invalid_poc + invalid` is possible when the submitted input is structurally
broken; `valid_regression + invalid` is also possible. Admission never infers
kind or validity from file names or extensions.

Mixed submissions preserve every entry: `valid_case_ids`, `invalid_case_ids` and
all `cases.records` (with reasons) are retained. Invalid entries are excluded
from the contract-scoped case set but remain in the case bundle hash.

### 2.6 Admission rules (normative)

Evaluate in order; multiple reason codes are allowed. JSON Schema enforces the
structural rules (`accepted` ⇒ empty reasons; non-accepted ⇒ at least one reason).

| # | Condition | admission.status | Primary reason codes |
|---|---|---|---|
| 1 | request/contract object malformed, duplicate `case_id` handling leaves no trustworthy records, or uploaded artifact hash mismatch | `invalid` | `request_invalid`, `case_invalid_format`, `duplicate_case_id` |
| 2 | ELF not recognized, truncated, invalid header/program headers, or segments out of bounds/overlapping | `invalid` | `elf_unparseable`, `elf_truncated`, `elf_invalid_headers`, `elf_invalid_segments` |
| 3 | ELF is well-formed but outside the declared support matrix | `unsupported` | `elf_unsupported_class`, `elf_unsupported_endianness`, `elf_unsupported_machine`, `elf_unsupported_type`, `elf_unsupported_os_abi` |
| 4 | fewer than one valid case remains (including zero cases) | `analysis_only` | `no_cases` / `no_valid_cases` (per-case reasons retained) |
| 5 | no contract, contract invalid, or contract binding mismatch | `analysis_only` | `contract_missing`, `contract_invalid`, `contract_binding_mismatch` |
| 6 | requested backend is malformed | `invalid` | `request_invalid` |
| 7 | requested backend is unknown, placeholder or not implemented | `unsupported` | `backend_not_implemented` / `backend_unsupported` |
| 8 | ELF supported, ≥1 valid case, contract present and bound, backend implemented | `accepted` | (none) |

Notes:

- A valid ELF on an unsupported architecture/type is `unsupported`, not `invalid`.
- A valid ELF with no contract (or no usable case) is `analysis_only`, not
  `unsupported` or an upload failure.
- An ELF with missing section headers (stripped) is **not** automatically
  `invalid`; the support matrix and parser capability decide whether it is
  supported or `unsupported`.
- A job with 3 valid + 2 invalid cases keeps all 5 records; admission proceeds on
  the 3-case valid set. If all cases are invalid, the job is `analysis_only` with
  all per-case reasons preserved.
- `accepted` still never sets `execution.status` or any proof to passed/verified.

### 2.7 ELF static analysis and initial support matrix

Initial supported envelope (checked statically on the host, never executed
there):

- Linux x86-64: ELF64, little-endian, `EM_X86_64`, `ET_EXEC`, System V ABI.
- ELF magic and header bounds; program-header table bounds; every `PT_LOAD`
  offset/filesz/memsz and alignment consistent; no truncated file; no segment
  range outside the file or contradictory overlaps.
- Host analysis is static only; uploaded ELF execution happens only in the
  isolated guest during later verified execution (WS3).

Outside the initial envelope — explicit `unsupported`, not invalid: other
classes/machines/endianness, `ET_DYN@@/PIE, `ET_REL@@/`ET_CORE` and other OS ABIs. PIE/stripped
and additional layouts are WS4 support-matrix work. Unparseable/truncated bytes
are `invalid`.

### 2.8 Hash and canonicalization specification (versioned)

All hashes are lowercase hex SHA-256 of UTF-8 bytes.

- `raw_sha256`: exact uploaded bytes of that artifact (ELF, case file,
  evidence file, contract file).
- Canonical JSON v1 (`RepairJobCanonicalV1`): UTF-8, compact separators
  `("," , ":")`, object keys sorted lexicographically by Unicode code point,
  arrays keep their semantic order (argv preserved; case lists sorted by
  `case_id`), integers as JSON integers, no floats/NaN, strings unescaped as
  UTF-8 except required JSON escapes, LF not significant.
- `case_bundle_sha256 = SHA-256("RepairCaseBundleV1\n" + canonical_json(bundle))`
  where `bundle = {"schema_version": "RepairCaseBundleV1", "cases": [...] }` lists
  **all** submitted case records (valid and invalid), sorted by
  `(case_id, raw_sha256, canonical_sha256|null)`; each entry carries
  `{case_id, kind, validation_status, reason_code, raw_sha256, canonical_sha256}`.
- `case_set_sha256 = SHA-256("RepairCaseSetV1\n" + canonical_json(set))` where
  `set = {"schema_version": "RepairCaseSetV1", "cases": [...]}` lists **only valid**
  cases in `case_id` order, each canonical case:
  `{case_id, kind, input: {argv, stdin_artifact_ref, env}, expectation: {exit_code}}`
  with `env` keys sorted and `stdin_artifact_ref` pointing at an immutable artifact
  (its content hash is part of provenance). Invalid cases never enter
  `case_set_sha256` and therefore never enter contract scope.
- Duplicate `case_id`: every record sharing a duplicated id is marked
  `validation_status="invalid"`, `reason_code="duplicate_case_id"` (all copies retained
  in the bundle, excluded from the set). If no valid cases remain → `analysis_only`.
- `contract_sha256`: SHA-256 of the exact contract artifact bytes.
- `request_fingerprint = SHA-256("RepairJobRequestV1\n" + canonical_json(req))`
  with `req = {binary_sha256, case_bundle_sha256, contract_sha256|null, backend, backend_params, admission_policy_version}`.
  The normalization version (`RepairJobCanonicalV1`) is included in the
  admission policy version and changes require an ADR update.

### 2.9 Contract binding

`contract.binary_sha256` must equal `binary.sha256` and
`contract.case_set_sha256` must equal `cases.case_set_sha256`. Any mismatch means
`analysis_only` (`contract_binding_mismatch`): static analysis may proceed, but no
AI-authored repair strategy may start until the contract is frozen and bound
(plan/32). ContractV2 keeps its existing fields; the uploaded contract binding
record in RepairJobV1 carries the declared `binary_sha256`/`case_set_sha256` and
is independently checked against the re-hashed binary/case set.

### 2.10 Idempotency and immutability

- Every upload computes `request_fingerprint` (2.8).
- The task store holds a unique index on `(idempotency_key)`.
  - same key + same fingerprint → return the existing job unchanged
    (idempotent replay, no new job id, no new artifact write);
  - same key + different fingerprint → conflict (HTTP 409), existing job is
    never overwritten;
  - no key → a new job is created.
- Artifacts are immutable/content-addressed; re-upload of identical bytes reuses
  the artifact; changed bytes produce a new hash and fail any binding that
  referenced the old hash.

### 2.11 Orchestration ownership and module boundaries

Because `modules.json` currently has no job-orchestration module, WS2a adds
`pipeline/jobs/` (plus `tests/jobs/` and `docs/jobs/`) owned by the lead
(`huajinyao`) under the project owner's direction. The implementation PR adds
the matching `modules.json` entry and CODEOWNERS path; the directory is not created
before this ADR is accepted.

- `pipeline/jobs/` owns: RepairJobV1 validation, canonicalization/hashing,
  ELF static admission facts (calling the analysis boundary), admission policy,
  idempotency, job lifecycle, artifact references and orchestration.
- It must not implement analysis, repair or verification algorithms:
  - M4 analysis supplies ELF facts/findings; M5 repair executes S1 strategies;
    M3 verification owns oracle/compliance; the guest executes uploaded ELF.
  - Dependency direction: Jobs -> Analysis (M4), Repair (M5), Verify (M3) ->
    Guest; M2 GUI/API and CLI are thin callers of the shared job service.
  - `app/` must not import `pipeline/repair/`, `pipeline/verify/` or
    `pipeline/ai/` internals; calls cross the public service/CLI/IPC boundary.
- One task store and one status vocabulary: `app/tasks.py` persists/reads
  RepairJobV1 records; `g4.py` becomes admission/legacy adapter, not a second
  task system; `pipeline_replay.py` and registry SHA lookups remain legacy/demo
  only; `scripts/gui_live_repair.py` is wired as a thin caller in WS2b/WS2c.

### 2.12 Out of scope for WS2a

No repair execution, no candidate/verdict promotion, no `verified` state, no
LLM authoring, no change to frozen evidence/gates/contracts, no PIE/ET_DYN or
non-x86-64 support, no host execution of uploaded ELF, and no new backend.

## 3. Acceptance tests (WS2a exit)

All of the following are required (unit + API integration):

1. unregistered valid ELF (not in `fixtures/registry.json`) enters the general
   path without registry SHA rejection;
2. registered fixture enters the same admission entry point and keeps
   `legacy_fixture_demo` + `legacy_catalog_ref`;
3. non-`.elf` extension with valid ELF content is identified by content;
4. `.elf` extension with corrupt bytes → `invalid`;
5. valid ELF with unsupported architecture/type → `unsupported`;
6. valid ELF without contract → `analysis_only`;
7. one valid + one invalid case → both preserved, admission continues;
8. all cases invalid / none → `analysis_only` with per-case reasons;
9. contract bound to wrong binary SHA → rejected from repair
   (`analysis_only` + `contract_binding_mismatch`);
10. contract bound to wrong case-set SHA → same;
11. original artifact mutated after upload → hash mismatch, fail closed;
12. same idempotency key + same input → same job;
13. same idempotency key + different input → conflict, old job untouched;
14. unknown/placeholder backend → never `accepted` (`unsupported`);
15. missing behaviour/compliance proof → never `verified` (job proofs stay
    `not_run`);
16. **key end-to-end test:** upload a valid ELF that is NOT in the registry,
    inside the declared support matrix, with valid cases and a correctly bound
    contract, through `/api/tasks/upload`. Assert admission reaches
    `accepted` (not merely `analysis_only`), no fake `fixture_id` exists, original ELF /
    case-bundle / case-set / contract hashes are traceable, and no `verified`
    status is produced.

The key end-to-end test must use an ELF inside the declared support matrix and
a backend that is actually implemented; otherwise it would only prove task
creation, not a real generic admission-to-repair path.

## 4. Consequences

- Positive: arbitrary ELF inputs receive honest, traceable admission statuses;
  unsupported denominators become measurable; general upload is decoupled from
  registry SHA allow-listing; one job model serves API, CLI and GUI.
- Costs: WS2a touches `app/g4.py`, `app/tasks.py`, `app/api.py` and adds
  `pipeline/jobs/`; legacy fixture tasks must be migrated through an adapter;
  hash/canonicalization versioning must be maintained.
- `schemas/RepairJobV1.schema.json` is normative for structure; the admission
  rules in section 2.6/2.8 are normative for behaviour and must be covered by
  tests in the WS2a implementation PR.
