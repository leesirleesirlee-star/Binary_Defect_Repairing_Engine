# ADR 0012 - RepairJobV1: one generic admission model and job orchestration ownership

**Status:** proposed, 2026-12-15 (WS2a design, project-owner version)
**Supersedes:** the fixture/registry-SHA admission behaviour of `app/g4.py` for
general uploads only; the legacy fixture/demo route remains a labelled adapter.
**Authority / review (project-owner direction, 2026-12-15):** M3
(@chenfanaichifan) is the sole formal PR approver; the M1 seat is temporarily
absent. M2 (@huajinyao) acts as lead/implementer for contract, infra, evolve,
jobs and GUI/API under the project owner's direction, and is an ordinary
(non-code-owner) reviewer. M3 is the only code owner on every path, so
branch protection's `require_code_owner_review` can only be satisfied by an M3
APPROVED review. This PR updates
`AGENTS.md`, `modules.json`, `.github/CODEOWNERS` and
`docs/plan/01-team-ownership.md` so repository rules match this baseline.
**Companion schema:** `schemas/RepairJobV1.schema.json` (+ examples under
`schemas/examples/RepairJobV1-*.json` and normative canonical hash vectors in
`schemas/examples/RepairJobV1-canonical-vectors.json`).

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

Original ELF, **raw case descriptors**, stdin/case inputs, evidence files and
contract are stored as immutable content-addressed artifacts. The job JSON
stores only `artifact_ref`, `size` and `sha256`; it never embeds file bytes.
Each case record carries `raw_artifact` (`artifact_ref`, `size`, `sha256`) so the
original uploaded case file is always recoverable; `raw_sha256` is required
and must equal `raw_artifact.sha256` for every submitted case, including
structurally invalid ones. `stdin_artifact_ref` plus `stdin_sha256` bind optional
stdin content. Admission re-hashes the referenced artifacts; any mismatch or
missing artifact fails closed.

### 2.5 Case model: kind and validation_status are orthogonal

Each case record has:

- `kind` ∈ `valid_regression` | `invalid_poc` — **test semantics**.
  `invalid_poc` is a legitimate, parseable input intended to trigger the defect;
  it is not a malformed upload.
- `validation_status` ∈ `valid` | `invalid` — **whether this case object/file
  parsed and validated structurally**. Invalid entries carry a `reason_code`.
- `raw_artifact` (`artifact_ref`, `size`, `sha256`) and `raw_sha256` of the
  uploaded case artifact; `raw_sha256` is required for every submitted case and
  must equal `raw_artifact.sha256`. `canonical_sha256` is the hash of the
  canonical case object and is **required to be null when
  `validation_status = invalid`** (schema-enforced).
- `input.stdin_artifact_ref` / `input.stdin_sha256`: null together, or a
  content-addressed ref + lowercase hex SHA-256 together. `stdin_sha256` is
  part of the canonical case object and therefore of `case_set_sha256`:
  changing stdin bytes while everything else stays identical must change the
  case-set hash.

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
| 1 | request/case record malformed (missing raw artifact/hash, stdin ref/hash mismatch, invalid canonical hash), duplicate `case_id` handling leaves no trustworthy records, or uploaded artifact hash mismatch | `invalid` | `request_invalid`, `case_invalid_format`, `duplicate_case_id` |
| 2 | ELF not recognized, truncated, invalid header/program headers, or segments out of bounds/overlapping | `invalid` | `elf_unparseable`, `elf_truncated`, `elf_invalid_headers`, `elf_invalid_segments` |
| 3 | ELF is well-formed but outside the declared support matrix | `unsupported` | `elf_unsupported_class`, `elf_unsupported_endianness`, `elf_unsupported_machine`, `elf_unsupported_type`, `elf_unsupported_os_abi` |
| 4 | fewer than one valid case remains (including zero cases) | `analysis_only` | `no_cases` / `no_valid_cases` (per-case reasons retained) |
| 5 | no contract, contract invalid, or contract binding mismatch | `analysis_only` | `contract_missing`, `contract_invalid`, `contract_binding_mismatch` |
| 6 | requested backend is malformed | `invalid` | `request_invalid` |
| 7 | `repair_backend` unknown/not implemented (only `s1` implemented) OR `execution_backend` unknown/placeholder (`github-linux` implemented; `managed-sandbox` / `private-sandbox` placeholders) | `unsupported` | `backend_not_implemented` / `backend_unsupported` |
| 8 | ELF supported, ≥1 valid case, contract present and bound, `repair_backend` + `execution_backend` both implemented | `accepted` | (none) |

Notes:

- `request` carries two distinct backends: `repair_backend` (strategy engine,
  e.g. `s1`) and `execution_backend` (execution environment, e.g.
  `github-linux`). Both must be implemented for `accepted`; the current
  `app/backend.py` marks only `github-linux` implemented, while
  `managed-sandbox` and `private-sandbox` are placeholders.
- `accepted` is structurally constrained in the schema: `contract` must be a
  non-null object carrying both binding hashes, and `cases.valid_case_ids` has
  at least one item. Runtime admission still verifies `contract.sha256` and
  the binary/case-set binding equality; JSON Schema cannot enforce those.
- Legacy fixture/demo adapter: when the legacy analyzer reports no supported
  finding (`analysis_status != ok`), the adapter records the job as
  `unsupported` with reason code `analysis_no_supported_finding`; the legacy
  task keeps its derived `phase` and labelled `legacy_fixture_demo` intake.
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
- `case_canonical_sha256 = SHA-256("RepairCaseCanonicalV1\n" + canonical_json(case))`
  (stored as `canonical_sha256`; null for invalid records).
- Canonical case object: `{case_id, kind, input: {argv, stdin_artifact_ref,
  stdin_sha256, env}, expectation: {exit_code}}` with `env` keys sorted and
  `stdin_artifact_ref`/`stdin_sha256` bound together (null iff both null). The
  stdin content hash is part of the hashed object, so changing only stdin
  content changes `case_set_sha256` and `case_canonical_sha256` even if the ref string
  is unchanged.
- `case_bundle_sha256 = SHA-256("RepairCaseBundleV1\n" + canonical_json(bundle))`
  where `bundle = {"schema_version": "RepairCaseBundleV1", "cases": [...] }` lists
  **all** submitted case records (valid and invalid), sorted by
  `(case_id, raw_sha256, canonical_sha256|null)`; each entry carries
  `{case_id, kind, validation_status, reason_code, raw_artifact, raw_sha256,
  canonical_sha256}` (with `raw_sha256 == raw_artifact.sha256`).
- `case_set_sha256 = SHA-256("RepairCaseSetV1\n" + canonical_json(set))` where
  `set = {"schema_version": "RepairCaseSetV1", "cases": [...]}` lists **only valid**
  cases in `case_id` order, each canonical case as defined above. Invalid cases
  never enter `case_set_sha256` and therefore never enter contract scope.
- `request_fingerprint = SHA-256("RepairJobRequestV1\n" + canonical_json(req))`
  with `req = {binary_sha256, case_bundle_sha256, contract_sha256|null,
  repair_backend, execution_backend, backend_params, admission_policy_version}`.
  `backend_params` is optional in the schema; omitted and explicit `{}` are
  normalized to `{}` before hashing (vectors `backend_params_omitted` and
  `backend_params_empty` must have the same fingerprint).
- Normative test vectors live in
  `schemas/examples/RepairJobV1-canonical-vectors.json`: case canonical hashes,
  case set base / stdin-added / stdin-changed-same-ref, case bundle with a
  valid + invalid record, and request fingerprints with different execution
  backends. Tests recompute every vector from the specification; changing only
  stdin content must change the case-set hash, and invalid records must change
  the bundle hash without changing the set hash.
- Duplicate `case_id`: every record sharing a duplicated id is marked
  `validation_status="invalid"`, `reason_code="duplicate_case_id"` (all copies retained
  in the bundle, excluded from the set). If no valid cases remain → `analysis_only`.
- `contract_sha256`: SHA-256 of the exact contract artifact bytes.
- The normalization version (`RepairJobCanonicalV1`) is included in the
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

Under the project-owner direction (2026-12-15), the M1 seat is temporarily
absent. WS2a adds `pipeline/jobs/` (plus `tests/jobs/` and `docs/jobs/`) owned
by **M2 (@huajinyao)** as lead/implementer, with **M3 (@chenfanaichifan) as the
sole formal approver and the only code owner**. M2 is implementer/ordinary
reviewer, **not** a code owner; M3 is the only CODEOWNERS entry, so GitHub's
required code-owner approval can only be satisfied by M3. This PR adds the
`jobs` module to `modules.json` and updates `.github/CODEOWNERS`,
`AGENTS.md` and `docs/plan/01-team-ownership.md` so module ownership and the
approval gate match the baseline; the `pipeline/jobs/` directory itself is
created only in the WS2a implementation PR.

- `pipeline/jobs/` owns: RepairJobV1 validation, canonicalization/hashing,
  ELF static admission facts (calling the analysis boundary), admission policy,
  idempotency, job lifecycle, artifact references and orchestration.
- It must not implement analysis, repair or verification algorithms:
  - M4 analysis supplies ELF facts/findings; M5 supplies repair strategies/edits
    (`repair_backend = s1` is the S1 strategy engine); the execution backend
    (`execution_backend = github-linux` is the only implemented backend;
    `managed-sandbox` / `private-sandbox` are placeholders) is a separate
    capability checked by admission; M3 owns verification/oracle/compliance;
    the guest executes uploaded ELF. Jobs never executes uploaded ELF on the
    host.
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
    contract, through `/api/tasks/upload`, requesting `repair_backend = s1` and an
    implemented `execution_backend = github-linux`. Assert admission reaches
    `accepted` (not merely `analysis_only`), no fake `fixture_id` exists, original ELF /
    raw case artifacts / case-bundle / case-set / contract hashes are traceable,
    and no `verified` status is produced.
17. canonical hash vectors in `schemas/examples/RepairJobV1-canonical-vectors.json`
    are reproduced by the implementation: changing only stdin content changes
    `case_set_sha256`; invalid records change only the bundle hash; changing
    `repair_backend` or `execution_backend` changes `request_fingerprint`;
    omitted `backend_params` and explicit `{}` produce the same fingerprint.
18. schema-level negative checks: `accepted` + `contract: null` and
    `accepted` + empty `cases.valid_case_ids` are rejected; the admission
    service still verifies contract binary/case-set hash equality at runtime.

The key end-to-end test must use an ELF inside the declared support matrix and
a backend that is actually implemented; otherwise it would only prove task
creation, not a real generic admission-to-repair path.

## 4. Consequences

- Positive: arbitrary ELF inputs receive honest, traceable admission statuses;
  unsupported denominators become measurable; general upload is decoupled from
  registry SHA allow-listing; one job model serves API, CLI and GUI.
- Costs: WS2a touches `app/g4.py`, `app/tasks.py`, `app/api.py` and adds
  `pipeline/jobs/`; legacy fixture tasks must be migrated through an adapter;
  hash/canonicalization versioning must be maintained. This PR also updates the
  governance files (AGENTS.md, modules.json, CODEOWNERS, plan/01) to the
  2026-12-15 project-owner baseline: M3 sole formal approver and only code
  owner, M2 lead/implementer for contract/infra/evolve/jobs/GUI (not a code
  owner), M1 seat temporarily absent.
- `schemas/RepairJobV1.schema.json` is normative for structure; the admission
  rules in section 2.6/2.8 are normative for behaviour and must be covered by
  tests in the WS2a implementation PR.
