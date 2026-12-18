# ADR 0012 - RepairJobV1: one generic admission model and job orchestration ownership

**Status:** proposed, 2026-12-15 (WS2a design, project-owner version)
**Supersedes:** the fixture/registry-SHA admission behaviour of `app/g4.py` for
general uploads only; the legacy fixture/demo route remains a labelled adapter.
**Authority / review (project-owner direction, 2026-12-15; approval policy
updated):** the approval pool is M1 (@leesirleesirlee-star), M3
(@chenfanaichifan), M4 (@hxw64) and M5 (@lyz200807). **Any ONE APPROVED review
from these four satisfies the formal approval gate for ANY content/path**;
CODEOWNERS lists all four on every path, so branch protection's
`require_code_owner_review` is satisfied by any one of them. M2 (@huajinyao)
acts as lead/implementer for contract, infra, evolve, jobs and GUI/API under
the project owner's direction, and is an ordinary (non-code-owner) reviewer
(not a code owner). This PR updates `AGENTS.md`, `modules.json`,
`.github/CODEOWNERS` and `docs/plan/01-team-ownership.md` so repository
rules match this baseline.
**Companion schema:** `schemas/RepairJobV1.schema.json` (+ examples under
`schemas/examples/RepairJobV1-*.json` and normative canonical hash vectors in
`schemas/examples/RepairJobV1-canonical-vectors.json`).

> **Retirement note (2026-12-18, #283-A/#355):** the legacy independent
> scripts/gui_live_repair.py driver has been retired (PR #358: shim returning
> legacy_gui_live_repair_retired; historical reference isolated under
> tests/legacy/gui_live_repair_reference.py with explicit opt-in only). The
> legacy /api/pipeline/live route is retired to HTTP 410 (#359) and the chat
> live/evolve action is removed. Product repair uses the four-workspace GUI
> over RepairJobV1 and the unified Jobs Service; wording below describing the
> legacy live caller as a current/thin caller is historical intent, not current
> product capability.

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

Original ELF, **raw case descriptors**, stdin artifacts, evidence files and
contract are stored as immutable content-addressed artifacts
(`var/artifacts/sha256/<sha>`). The job JSON stores only `artifact_ref`,
`size` and `sha256`; it never embeds file bytes. Each case record carries
`raw_artifact` (`artifact_ref`, `size`, `sha256`) so the original uploaded
case file is always recoverable; `raw_sha256` is required and must equal
`raw_artifact.sha256` for every submitted case, including structurally invalid
ones. Optional stdin content is bound by `stdin_artifact_ref` +
`stdin_sha256`: admission either stores/derives it from `input.stdin_base64`
(content-addressed) or accepts an explicit content-addressed reference
(`var/artifacts/sha256/<sha>`), then **reads and re-hashes the actual stdin
artifact from disk**; missing, escaping, non-content-addressed or
content-mismatched stdin marks that case `validation_status="invalid"` (with
`reason_code="case_invalid_format"`), never a valid case. Admission re-hashes
every referenced artifact (ELF, raw case, stdin, evidence, contract); any
mismatch or missing artifact fails closed.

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
  content-addressed ref (`var/artifacts/sha256/<sha>`) + lowercase hex SHA-256
  together, verified by re-hashing the stored artifact; a descriptor may
  supply `input.stdin_base64` (and optional `stdin_name`) instead, which admission
  stores content-addressed and re-hashes. Either way `stdin_sha256` is part of
  the canonical case object and of `case_set_sha256`: changing stdin bytes
  while everything else stays identical changes the case-set hash.
- Pre-execution structural constraints on `input.argv` / `input.env`:
  `argv` is a non-empty list of strings (1..256, each <= 4096 bytes),
  `argv[0]` non-empty, and no NUL in any argument; `env` is an object
  (<= 128 entries), keys match `^[A-Za-z_][A-Za-z0-9_]*$` (<= 128 bytes),
  values are strings (<= 4096 bytes) without NUL. Violations mark the case
  structurally invalid (preserved with reason), never valid.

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
- Contract artifacts are formally validated, not just SHA-checked. General
  uploads require `schema_version="ContractBindingV1"` matching
  `schemas/ContractBindingV1.schema.json` (binary + case-set binding only, never
  labelled ContractV2); a two-SHA JSON labelled `ContractV2` fails formal
  ContractV2 schema validation and is rejected as `contract_invalid`. The legacy
  fixture/demo adapter validates frozen `ContractV1`/`ContractV2` artifacts
  against `schemas/ContractV1.schema.json` / `ContractV2.schema.json` before
  deriving the case-set binding.
- Evidence is part of request identity: a versioned
  `RepairEvidenceBundleV1` hash (`evidence_bundle_sha256`) is stored in
  provenance and included in `request_fingerprint`; changing evidence changes
  the fingerprint and an idempotency conflict, never a replay of the old job.
- General uploads are static admission only in WS2a: the old approve / decision
  / start / audit-live routes return `409 execution_not_wired` until WS2b's
  shared execution service is wired.

### 2.7 ELF static analysis and initial support matrix

Initial supported envelope (checked statically on the host, never executed
there):

- Linux x86-64: ELF64, little-endian, `EM_X86_64`, `ET_EXEC`, System V ABI.
- ELF magic and header bounds, including both `e_ident` version and header
  `e_version == 1` (EV_CURRENT; non-current versions are invalid); program-header
  table bounds; every `PT_LOAD` offset/filesz/memsz and alignment consistent;
  no truncated file; no segment range outside the file or contradictory
  overlaps. Normal `ET_REL` objects (no program headers: `e_phnum=0`,
  `e_phentsize=0`) are well-formed and classified `unsupported` by type, not
  invalid; section headers are optional (stripped ELF is not invalid).
- Host analysis is static only; uploaded ELF execution happens only in the
  isolated guest during later verified execution (WS3).

Outside the initial envelope — explicit `unsupported`, not invalid: other
classes/machines/endianness, `ET_DYN`/PIE, `ET_REL`/ET_CORE` and other OS ABIs. PIE/stripped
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
- `evidence_bundle_sha256 = SHA-256("RepairEvidenceBundleV1\n" +
  canonical_json(bundle))` where `bundle = {"schema_version":
  "RepairEvidenceBundleV1", "evidence": [...] }` lists `{evidence_id, kind,
  artifact_ref, size, sha256}` sorted by `(evidence_id, sha256, artifact_ref)`.
- `request_fingerprint = SHA-256("RepairJobRequestV1\n" + canonical_json(req))`
  with `req = {binary_sha256, case_bundle_sha256, evidence_bundle_sha256,
  contract_sha256|null, repair_backend, execution_backend, backend_params,
  admission_policy_version}`.
  `backend_params` is optional in the schema; omitted and explicit `{}` are
  normalized to `{}` before hashing (vectors `backend_params_omitted` and
  `backend_params_empty` must have the same fingerprint).
- Normative test vectors live in
  `schemas/examples/RepairJobV1-canonical-vectors.json`: case canonical hashes,
  case set base / stdin-added / stdin-changed-same-ref, case bundle with a
  valid + invalid record, evidence bundle (empty + sample), and request
  fingerprints with different execution backends and changed evidence. Tests
  recompute every vector from the specification; changing only stdin content
  must change the case-set hash, invalid records must change the bundle hash
  without changing the set hash, and changing evidence must change
  `request_fingerprint`.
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
(plan/32).

Two contract artifact classes are kept distinct:

- `ContractBindingV1` (`schemas/ContractBindingV1.schema.json`): the formal
  lightweight envelope for general uploads — `schema_version` const
  `ContractBindingV1`, `binary_sha256`, `case_set_sha256`, no extra fields.
  It is validated with a Draft 2020-12 validator; it is never labelled
  ContractV2.
- `ContractV1` / `ContractV2` (`schemas/ContractV1.schema.json` /
  `schemas/ContractV2.schema.json`): full formal repair contracts (criteria,
  allowed edits, environment assumptions, criteria source, binary hash, ...).
  They must pass their formal schema validator. General uploads do not accept
  them as a binding (they carry no `case_set_sha256`); the legacy fixture/demo
  adapter validates the frozen ContractV1/V2 artifact against its schema and
  derives the case-set binding after binary-hash equality is checked.

### 2.10 Idempotency and immutability

- Every upload computes `request_fingerprint` (2.8), including the binary,
  case bundle, **evidence bundle**, contract hash and both backends; changing
  evidence is a different request, not an idempotent replay.
- The task store holds a unique index on `(idempotency_key)`. The whole
  compare-and-create sequence (lookup → task write → index record) executes
  under `app.tasks.idempotency_guard()`, a cross-process platform file-lock
  adapter (`fcntl.flock` on Unix, `msvcrt.locking` on Windows) plus an
  in-process re-entrant lock; concurrent uploads with one key cannot create two jobs.
- Atomic task/artifact/index writes use a write-all loop (repeating `os.write`
  until every byte is written, then `fsync` + `os.replace`), because `os.write`
  may legally return short writes; partial files are never published.
  - same key + same fingerprint → return the existing job unchanged
    (idempotent replay, no new job id, no new artifact write);
  - same key + different fingerprint → conflict (HTTP 409), existing job is
    never overwritten;
  - no key → a new job is created.
- Artifacts are immutable/content-addressed; re-upload of identical bytes reuses
  the artifact; changed bytes produce a new hash and fail any binding that
  referenced the old hash.

### 2.11 Orchestration ownership and module boundaries

Under the project-owner direction (2026-12-15), WS2a adds `pipeline/jobs/`
(plus `tests/jobs/` and `docs/jobs/`) owned by **M2 (@huajinyao)** as
lead/implementer. The approval pool is **M1 (@leesirleesirlee-star), M3
(@chenfanaichifan), M4 (@hxw64) and M5 (@lyz200807): any ONE APPROVED review
from these four satisfies the formal approval gate for any content/path**.
M2 is implementer/ordinary reviewer, **not** a code owner; CODEOWNERS lists the
four approval-pool members on every path. This PR adds the `jobs` module to
`modules.json` and updates `.github/CODEOWNERS`, `AGENTS.md` and
`docs/plan/01-team-ownership.md` so module ownership and the approval gate
match the baseline; the `pipeline/jobs/` directory itself is created only in
the WS2a implementation PR.

- `pipeline/jobs/` owns: RepairJobV1 validation, canonicalization/hashing,
  ELF admission facts (`pipeline/jobs/elf_facts.py`: header/program-header
  parsing and support-matrix classification only — M4 still owns deeper
  analysis/disassembly/findings, so M2 does not touch `pipeline/analyze/`),
  admission policy, idempotency, job lifecycle, artifact references and
  orchestration.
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
Old approve / decision / start / audit-live routes are explicitly closed for
`general_upload` jobs (`409 execution_not_wired`) until WS2b's shared
execution service is wired; legacy fixture/demo tasks keep their adapter flow.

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
19. stdin artifacts: `stdin_base64` is stored content-addressed and re-hashed;
    an explicit ref must be `var/artifacts/sha256/<sha>` and its bytes must
    re-hash to `stdin_sha256`; missing/mismatched stdin makes the case invalid
    (never accepted); mutating the stored stdin file fails closed on read.
20. evidence identity: `evidence_bundle_sha256` is stored in provenance and
    included in `request_fingerprint`; same idempotency key with different
    evidence → 409 `idempotency_conflict`; canonical vectors include empty and
    sample evidence bundles plus an evidence-changed fingerprint vector.
21. formal contract validation: `ContractBindingV1` validates against its
    schema; a two-SHA JSON labelled `ContractV2` and extra/unknown-version JSON
    are `contract_invalid` (analysis_only); legacy adapter validates frozen
    ContractV1/ContractV2 against their formal schemas.
22. ELF version/type edge cases: `e_version != 1` is invalid; a normal
    `ET_REL` (no program headers) is `unsupported`, not invalid; stripped ELF
    remains supported/unsupported by matrix, never automatically invalid.
23. concurrency: same idempotency key + same input from concurrent threads /
    processes creates exactly one job; the guard serializes check/create/index.
    Old general-upload approve/decision/start/audit-live routes return
    `409 execution_not_wired`.
24. argv/env structural bounds: non-empty argv, non-empty argv[0], no NUL,
    valid env keys/values; violations mark the case invalid and preserved.

The key end-to-end test must use an ELF inside the declared support matrix and
a backend that is actually implemented; otherwise it would only prove task
creation, not a real generic admission-to-repair path.

## 4. Consequences

- Positive: arbitrary ELF inputs receive honest, traceable admission statuses;
  unsupported denominators become measurable; general upload is decoupled from
  registry SHA allow-listing; one job model serves API, CLI and GUI.
- Costs: WS2a touches `app/g4.py`, `app/tasks.py`, `app/api.py`, adds
  `pipeline/jobs/` and `schemas/ContractBindingV1.schema.json`; legacy fixture tasks
  must be migrated through an adapter; hash/canonicalization versioning must
  be maintained. Governance baseline (2026-12-15): approval pool M1/M3/M4/M5
  (any ONE APPROVED review approves any content), M2 lead/implementer for
  contract/infra/evolve/jobs/GUI (not a code owner).
- `schemas/RepairJobV1.schema.json` is normative for structure; the admission
  rules in section 2.6/2.8 are normative for behaviour and must be covered by
  tests in the WS2a implementation PR.
