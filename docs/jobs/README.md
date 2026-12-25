# WS2a: RepairJobV1 admission (one front door)

## Current status (2026-12-25; current truth — supersedes all earlier current-status banners and tables below)

**This dated 2026-12-25 update is the current status for #455.** All earlier banners, "current" tables, and pre-merge/post-merge snapshots below are retained as **historical snapshots** and are superseded by this section. Where earlier tables describe #414 as pending/absent on main, #461 as unmerged, #468/T1 design as pending or undecided, #469–#471/#473/#476 or #442–#444 as open, #420 as awaiting disposition, Replay as active, or G0 as pending, they are historical records only and not current status.

- **Current main:** `febc6936746b6b856f29bef5a063d802f11c35a1` (`febc6936`, 2026-12-25); #455 is rebased onto this main. Current project-state context: `docs/plan/45-current-project-state-2026-12-25.md` (merged via #475).
- **#414 Service Guard:** formally APPROVED at exact Head `3ff821bf947681d38a293ec75204ca68c63523ef` (M1 review `6497344569`, D-03-EX-04 under #459) and **MERGED** as `1cc213962aca476d564005610f1220860f630579` at 2026-12-24T14:17:47Z. **A414-01 is accepted within the current non-production boundary — NOT pending re-review.** A414-02, A414-03 and A414-04 remain accepted only as **non-production residuals**. **P0-09 is NOT closed** (bootstrap Option A strict cutover, T2 module:gui writer integration and production Trust Root/IAM remain open).
- **#461:** merged `dd6bc071ea53e41655a2b101689dbd044362df0a` at 2026-12-24T14:24:20Z. **R-W2-01/R-W2-02 are merged/implemented on main.** The guard is on main (CLI `execute-s1` delegates guarded `execute_s1_job`; `_execute_s1_core` is private/test-only); E03/private-core remains A414-04 non-production residual.
- **#468 T1 design and implementation:** T1 design decisions were made; the T1 contract is **merged** as `39f4da49410037e2a7f4c660fff8ea7ba74bcb0b` at 2026-12-25T09:48:07Z. **T1 implementation is pending / not implemented; no T1 or T2 production code is implemented on main.** T1 Option A strict plus explicit audited registration/migration remains REQUIRED before P0-09 acceptance/production; T2 remains a MANDATORY separate module:gui writer PR before P0-09 acceptance/closure. R-W2-03 remains an audit-proposed candidate; T2/R-W2-03 scope remains open. T3/T5 remain conditional.
- **Docs/evidence PRs:** #469 (`95d63e94`), #470 (`b216fa54`), #471 (`21f26eef`), #473 (`a11891b9`), #476 (`1124caac`) merged; originals **#442/#443/#444 are closed** (successors merged). #416 (`14c5f892`) and #417 (`48742d71`) are also merged.
- **#420:** **closed, superseded** by the D1–D7 decision and #455 reference pack; it is not open and not current authority.
- **G0 (#466):** **NOT ADOPTED / NOT EFFECTIVE**; no governance or authorization change results from G0.
- **Replay:** #429/#430 and #431–#437 remain **DEFERRED / NOT ACTIVATED** per M1 (no replay activation claim; #437 is closed/not merged; #429–#436 remain open with `status:deferred`). No Replay activation is claimed.
- **Reference/decision-pack scope retained:** #455 remains a reference/decision pack; the R-W2 D1–D7 reference decisions and the `pipeline/jobs/rw2_claim_model.py` reference model scope are unchanged (**NON-PRODUCTION / not production wiring**; `REFERENCE_MODEL_ONLY = True`). R-W2-03/T2 and the Option A strict cutover remain open. **No P0-09 closure, Gate pass, Release, production Trust Root/key, production Verified/SUPPORTED, or exactly-once claim.**

> **T1 design contract (current status 2026-12-25; docs-only design/decisions, no production change):** [T1_APPROVAL_REGISTRATION_MIGRATION_CONTRACT.md](T1_APPROVAL_REGISTRATION_MIGRATION_CONTRACT.md) defines the Option A strict approval-registration/migration API, CLI, operator authorization, audit payload, 12-scenario test contract, T2 module:gui contract and M1 decision checklist; D1–D7 design review companion: [T1_DECISION_REVIEW_2026-12-25.md](T1_DECISION_REVIEW_2026-12-25.md). **T1 design decisions were made; the contract is merged as `39f4da49410037e2a7f4c660fff8ea7ba74bcb0b`; T1 implementation is pending / not implemented; T2 is mandatory before P0-09 acceptance/closure and is not implemented.** T1 is required before P0-09 acceptance/production. No P0-09 closure, Trust Root/IAM, Release/Verified or exactly-once claim.

> **Wave 2B T1/T2 addendum (2026-12-25, historical snapshot — superseded by the 2026-12-25 current-status update):** T1 (Bootstrap Option A strict + explicit registration/migration) and T2 (GUI writer integration via Jobs public API) are formal required/mandatory per M1 review 6497344569; T1 contract design is a separate docs-only module:jobs PR (T1_APPROVAL_REGISTRATION_MIGRATION_CONTRACT.md; [PR #468](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/468)); **no T1/T2 production code is implemented now**; T1 implementation waits on M1 contract confirmation; T2 waits on T1 public API and remains a separate module:gui PR; T3/T5 conditional; R-W2-03 remains audit-proposed candidate pending M1 naming. #416 refresh in progress; #420 superseded awaiting M1 disposition. No P0-09/Trust Root/Release/exactly-once claim.

> **R-W2 follow-up status (2026-12-24, historical snapshot — superseded by the 2026-12-25 current-status update):** live main is now **dd6bc071ea53e41655a2b101689dbd044362df0a** at **2026-12-24T14:24:20Z**; **#461** (head d409f76c792dbb0a63b56799d1c155840cfde35d) was rebased onto 1cc21396 and **merged after #414 as dd6bc071** (Jobs auto-contract successor; guard/AUTH-04 facts unchanged). Prior "#461 must rebase" text is historical. Main still contains the #414 guard; R-W2-01/R-W2-02 remain merged/implemented on main; M1 decisions (review 6497344569, D-03-EX-04 under #459, AUTH-04 accepted; Option B temporary non-production only/Option A required before P0-09 acceptance/production; AUTH-04-B confirmed; module:gui PR mandatory before P0-09 acceptance/closure; R-W2-03 label audit-proposed candidate/M1-required residual; T1 required, T2 mandatory, T3/T5 conditional, T4 executed for dd6bc071) are unchanged; #414/#461 merges do not close P0-09. Program context: open PRs 72, P0 36, open issues 27. #455 rebased onto dd6bc071; prior heads 37fbe7a (CI 51604018729), f9116c3 (CI 51601152266 green), a168c6f6 preserved; new head CI must run. No P0-09/Trust Root/Release/exactly-once claim.

> **R-W2 post-merge status (2026-12-24, historical snapshot — superseded by the 2026-12-25 current-status update):** **#414 APPROVED** at exact Head 3ff821bf947681d38a293ec75204ca68c63523ef (M1 review 6497344569, D-03-EX-04 under #459) and **MERGED as live main 1cc213962aca476d564005610f1220860f630579 at 2026-12-24T14:17:47Z**. Main 1cc21396 now contains the Service Guard/SQLite approvals authority (AUTH-04 accepted); **R-W2-01/R-W2-02 are merged/implemented on main** (pre-merge audit text below retained as history). **M1 decisions:** Bootstrap **Option B is accepted only as temporary current non-production compatibility mode** (before P0-09 acceptance/production remove implicit bootstrap / Option A strict + explicit audited registration/migration; audit must identify source=legacy_bootstrap, record/binding/revision and follow-up actor/evidence; no new JSON approval authoritative after cutover); post-intent policy confirmed exactly AUTH-04-B; **separate module:gui PR is MANDATORY before P0-09 acceptance/closure** (app writers must call Jobs registration/revocation APIs, surface errors, cover approve->start, revoke->block, JSON-only edit not authoritative, integrity invalidation, migration; until then GUI JSON writes are not formal SQLite approvals/revocations and operators use Jobs revoke-approval; residual stays matrix). **R-W2-03 label remains audit-proposed candidate; its scope is now M1-required residual.** T1 required before P0-09 acceptance/production; T2 mandatory before P0-09 acceptance/closure; T3/T5 conditional; T4 post-merge revalidation executed for main 1cc21396. #455 rebased onto 1cc21396; prior heads f9116c3 (CI 51601152266 green) and a168c6f6 preserved; new head CI must run. #354 accepted/closed 2026-12-24T14:15:13Z (comment 8035812683); open issues 27. **#414 merge does not close P0-09; #461 must rebase.** No P0-09/Trust Root/Release/exactly-once claim. Wave 2A docs: [RW2_M1_REVIEW_PACK_2026-12-24.md](RW2_M1_REVIEW_PACK_2026-12-24.md) and links ther... (line truncated to 2000 chars)

> **R-W2 Wave 2A status (2026-12-24, historical snapshot — superseded by the 2026-12-25 current-status update):** M1 **D1–D7 DECIDED** for the minimum Jobs Service Guard (#455 comment 7999667354; snapshot #448 comment 7999704790). **#414 current Head `3ff821bf947681d38a293ec75204ca68c63523ef`**, base live main `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7`, CI run **51591004747** test+modules success, `tests/jobs` **252 passed** (AUTH-04 25, audit 109), includes `docs/jobs/AUTH04_FINAL_REVIEW/`; **M1 review pending, not merged**. Live main `3e85fa1c` **does not contain #414** (no guard/store; `execute_s1_job` unguarded): **R-W2-01/R-W2-02 are open on main and implemented on #414 branch pending M1/merge**. **R-W2-03 is an audit-proposed candidate only** (GUI/API Task JSON writers + bootstrap authority consistency; pending M1 naming; not part of D1–D7 minimum). #455 remains the reference/decision pack (non-production, rebased onto `3e85fa1c`; pre-rebase head `a168c6f6` preserved via backup branch); #420 remains historical input. Bootstrap Option B is current default pending M1; reference `manual_reconcile` now requires 64-hex `evidence_digest`. Wave 2A docs: [RW2_M1_REVIEW_PACK_2026-12-24.md](RW2_M1_REVIEW_PACK_2026-12-24.md), [RW2_REQUIREMENTS_TRACEABILITY.md](RW2_REQUIREMENTS_TRACEABILITY.md), [RW2_RACE_TIMELINE_MATRIX.md](RW2_RACE_TIMELINE_MATRIX.md), [RW2_IMPLEMENTATION_TASK_BOOK.md](RW2_IMPLEMENTATION_TASK_BOOK.md), [RW2_AUTH04_ADVERSARIAL_AUDIT.md](RW2_AUTH04_ADVERSARIAL_AUDIT.md). **No confirmed production defect requiring #414 change.** No P0-09/Trust Root/Release/exactly-once claim. No R-W2 acceptance/closure. The older banner and pre-decision text below are preserved as history.

> **R-W2 status (2026-12-24; historical snapshot — superseded by the 2026-12-25 current-status update):** M1 **D1–D7 are DECIDED** — reference **#455 comment 7999667354**, snapshot decision reference **#448 comment 7999704790** — limited to the **minimum Jobs Service Guard**; this is **not** production Trust Root, production key, Release, exactly-once, or P0-09 acceptance. **#414 Service Guard** implementation: Head `5db5ab71016564a56c2bea99f5ec5724c959d808`, base main `4263e242be7c7a8a7ded3658debcb56c81701d6f`, exact CI run **51387405213** success, **0 formal reviews**, **M1 review pending**; the submitted D1–D7 implementation does **not** equal acceptance. **#448 snapshot** is implemented and pending review. **#455 remains the reference/decision pack**; **#420 is historical decision input**, superseded by the #455 decision (+ M1 decision), not current authority. No claim of R1/#395 D4 completion. Details: `docs/jobs/RW2_DECISION_STATUS_2026-12-24.md`; the pre-decision R-W2 text below is preserved as history.

This module implements ADR-0012 (merged in #260): a generic admission model for
arbitrary uploaded ELFs, cases, evidence and contracts, replacing registry-SHA
matching and filename heuristics on the general upload path.

**Current main (2026-12-25):** `febc6936746b6b856f29bef5a063d802f11c35a1`. **#414 Service Guard** merged as `1cc21396` after M1 approval at exact Head `3ff821bf` (review `6497344569`, D-03-EX-04; **A414-01 accepted within the current non-production boundary**, not pending re-review; A414-02/03/04 remain accepted non-production residuals; **P0-09 is NOT closed**); **#461** merged as `dd6bc071`; **#468 T1 design** merged as `39f4da49` (**T1 implementation pending / not implemented**); #469/#470/#471/#473/#476/#416/#417 merged; #420 closed superseded; Replay #429/#430/#431–#437 DEFERRED / NOT ACTIVATED; G0 #466 NOT ADOPTED / NOT EFFECTIVE. The approval/execution boundary is documented in [execute-approval.md](execute-approval.md); design and residual records are in [service-guard.md](service-guard.md), [APPROVAL_AUTHORITY_MODEL.md](APPROVAL_AUTHORITY_MODEL.md), [AUTH04_FINAL_REVIEW/](AUTH04_FINAL_REVIEW/IMPLEMENTATION_SUMMARY.md) and [JOBS_SUCCESSOR_PARITY_MATRIX.md](JOBS_SUCCESSOR_PARITY_MATRIX.md). No production Trust Root/key, Release or production Verified claim is made.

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
  With `auto_contract=true` (JSON boolean) and `defect`, and no explicit
  `contract_ref`, `build-general` attaches a system-generated provisional
  `RepairContractV1` draft (`documented_process` criteria source); it is
  admission-only and still requires normal human approval before execution — it
  is not approval, Verified or execution authorization.
- `pipeline/jobs/__main__.py` - the public CLI boundary used by `app/` and
  process-based callers. Commands read one JSON object on stdin:
  `build-general|build-legacy|verify|execute-s1|manual-reconcile|revoke-approval|inspect-outcome|outcome-inspect|outcome-validate|evidence-inspect|evidence-validate`.
  - `execute-s1` accepts only `root`, `job` and `strategy_artifact`.
    Caller authority fields (`approval`, `review_binding_digest`, `approved`,
    `trust_context`, `purpose`, `var_root`, `claim`, `claim_id`, `fencing_token`,
    `owner_id`, `revocation_epoch`) are rejected as `caller_authority_rejected`;
    any other extra key (including caller `backend`/`provider`) is
    `invalid_request`. The CLI delegates to the fixed guarded
    `s1_service.execute_s1_job()` entry; the guard validates the persisted Task
    approval and SQLite authority, claim and durable intent internally. Guard
    rejection prints
    `{"error":"service_guard","code":...,"reason_codes":[...],"claim":...}`
    and exits non-zero (2 authorization/conflict, 3 quarantine/unknown) with no
    `S1ExecutionResultV1`. An authorized execution may return an unverified
    `S1ExecutionResultV1` with exit 0; exit 0 does not mean VERIFIED.
  - `build-general` fields: `root`, `binary_ref`, optional `binary_sha256`,
    `case_files`, optional `evidence_files`, optional `contract_ref`, `job_id`,
    optional `original_name`, `request`, optional `idempotency_key`, and
    optional `auto_contract` (JSON boolean) + `defect` (string) for the #461
    provisional auto-contract draft. `build-legacy` keeps the frozen
    fixture/demo adapter fields. `manual-reconcile` (`root`, `job_id`, `actor`,
    `resolution`, `evidence_digest`, `expected_version`, `expected_token`) and
    `revoke-approval` (`root`, `job_id`, `actor`, `reason`, `evidence_digest`)
    are operator-only commands requiring the owner/M1-provisioned
    `var/jobs/operator-authorizations.json`; actor alone is not authority.
    `inspect-outcome`/`outcome-inspect`/`outcome-validate`/`evidence-inspect`/
    `evidence-validate` are read-only persisted-outcome/evidence commands and
    never execute the engine or grant execution authority.
- `pipeline/jobs/service_guard.py` - D1-D7 Service Guard:
  `PersistedTaskAuthorizationProvider`, execution-binding construction,
  `ServiceGuard.execute`, `execute_guarded_s1_job`, `revoke_approval` and
  `manual_reconcile`. State machine:
  `PREPARED -> CLAIMED -> APPLY_INTENT_DURABLE -> APPLYING -> COMMITTED -> TERMINAL`
  plus `OUTCOME_UNKNOWN` / `QUARANTINED`. No formal approval = no execution;
  post-intent uncertainty is quarantined, never auto-retried; manual
  reconciliation is operator-only and never claims PASS/Verified.
- `pipeline/jobs/service_guard_store.py` - host-side SQLite store at
  `root/var/jobs/service_guard.sqlite3` (schema v2; WAL, synchronous=FULL,
  `BEGIN IMMEDIATE` CAS, unique `job_id`, monotonic fencing token, append-only
  audit, immutable terminal/approval triggers). `approvals.status` and
  `approval_epochs` are the approval authority; `revoked_approvals` is history,
  not a second authorization source. SQLite triggers are API invariants under
  the accepted non-production trusted-host boundary, not host/root tamper
  protection.
- `pipeline/jobs/execution_approval.py` - canonical Task approval validation and
  immutable Strategy CAS reads used by the provider: `validate_execute_approval`,
  `validate_persisted_binding`, `load_persisted_approval`,
  `read_verified_strategy`. Canonical validation goes through the public
  Strategy Authoring `validate-approval` CLI (`valid=true`, `cas_verified=true`);
  malformed, missing, stale, cross-job, symlinked or oversized inputs fail
  closed.
- `pipeline/jobs/auto_contract.py` - #461 system-generated provisional
  `RepairContractV1` draft builder for Chat/general uploads. The draft uses
  `criteria_source.kind="documented_process"`, is hash-bound and persisted by
  `build-general`; it is a provisional boundary only (entry point/PT_LOAD
  fallback, not binary localisation) and **requires human approval before any
  execution**. It does not make a job Verified or authorize `execute-s1`; #461
  is Jobs-only — GUI/API upload forwarding of `auto_contract`/`defect` is a
  separate pending integration dependency.

## Approval and execution boundary (current main)

- **Authority:** SQLite `var/jobs/service_guard.sqlite3` is the sole approval
  authority for the guarded execution path; `var/tasks/<job_id>.json` is
  canonical input/validation material and a **Task JSON compatibility
  projection**, not an independent authorization/revocation authority after
  registration. Direct JSON edits/deletes (including `approved:false`) are not
  formal revocation and cannot change a registered active row, epoch or revoked
  history.
- **Bootstrap / T1:** M1 accepted **Bootstrap Option B** only as a temporary
  current non-production compatibility mode (one-time import of canonical
  approved Task JSON only when no SQLite `approvals` rows exist; no re-bootstrap
  or resurrection once any row exists). Before P0-09 acceptance and production,
  implicit bootstrap must be removed (Option A strict) or replaced by explicit
  audited registration/migration. **T1 Option A is design-pending and not
  effective on main**; there is no explicit registration/migration CLI on main
  yet.
- **Post-intent policy (M1-confirmed):** durable intent commit is the
  authorization linearization point. Revoke before intent → Apply=0/no intent/no
  dispatch; revoke after durable intent is audited and does not cancel the
  already-authoritative first dispatch. At-most-once dispatch only; no
  auto-retry, no auto-rollback, no exactly-once claim. Uncertain outcomes →
  `OUTCOME_UNKNOWN`/`QUARANTINED`; only operator-authorized `manual-reconcile`
  may finalize to `TERMINAL`. Approval expiry/revocation/crash recovery never
  dispatch the executor.
- **GUI writer residual:** a separate `module:gui` PR is mandatory before P0-09
  acceptance/closure; GUI/API writers (`app/tasks.py`, `app/workspaces.py`,
  `app/api.py`) must call Jobs registration/revocation APIs. Until then GUI JSON
  writes are not formal approvals/revocations; operators must use Jobs
  `revoke-approval`.
- **#461 auto-contract:** provisional `RepairContractV1` draft only; **requires
  human approval** before execution; no Verified/execution authorization, no
  bypass of the guard. `build-general` remains static admission
  (`proofs=not_run`, `execution=not_started`).
- **No P0-09 closure/acceptance:** #414 merged and #461 merged do not close
  P0-09; bootstrap residual + GUI writer PR + production Trust Root/IAM remain
  open. No production Trust Root/key, Release, production Verified or
  exactly-once claim. See [execute-approval.md](execute-approval.md) for the
  full payload/state/reference details.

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

The Jobs CLI (`build-general`) additionally accepts optional `auto_contract`
(JSON boolean) and `defect` (string) for #461 provisional `RepairContractV1`
drafts; GUI/API `/api/tasks/upload` forwarding of these two fields is **not** on
main (#461 is Jobs-only; pending separate GUI/API PR). Auto-contract still
requires human approval and never authorizes execution or implies Verified.

## Tests

- `tests/jobs/test_elf_facts.py` - 8 static ELF facts tests (support matrix,
  corrupt/truncated segments, overlap, e_version, normal ET_REL, stripped ELF).
- `tests/jobs/test_s1_cli.py` - guarded `execute-s1` process boundary: guard
  rejection JSON/exit codes without an S1 result, caller authority field
  rejection, and authorized result forwarding.
- `tests/jobs/test_execute_approval.py` - canonical Task approval validation,
  caller authority rejection, persisted Task failures, Strategy CAS
  replacement/verified-bytes reuse, guarded end-to-end execution with persisted
  approval.
- `tests/jobs/test_service_guard.py`, `test_service_guard_auth04_atomic.py`,
  `test_service_guard_crash_matrix.py`, `test_service_guard_recovery.py`,
  `test_service_guard_entry_graph.py`, `test_service_guard_adversarial.py` -
  Service Guard state machine, SQLite approval authority/revocation/expiry,
  post-intent quarantine/manual reconcile, crash matrix, entry graph and
  adversarial audit tests (see `AUTH04_FINAL_REVIEW/` and
  `SERVICE_GUARD_RESIDUAL_MATRIX_2026-12-24.md`).
- `tests/jobs/test_runner_jobs_protocol_compat.py` - three-field Runner payload
  through the guard and caller-authority rejection.
- `tests/jobs/test_p0_09_entry_inventory.py` - execution-entry inventory; the
  old open-bypass xfail is replaced by guarded-entry evidence.
- `tests/jobs/test_ws2a_admission.py` - 21 tests: canonical vectors + evidence
  bundle, admission rules, formal contract validation, mixed/duplicate cases,
  stdin content binding/tampering, argv/env bounds, backends, backend_params,
  evidence fingerprint, integrity recalculation, legacy ContractV1/V2 adapters,
  and #461 provisional auto-contract draft/acceptance behavior.
- `tests/jobs/test_jobs_successor_parity.py` - 14 #461 Jobs-only parity tests:
  auto-contract build/verify/tamper, error-contract compatibility, read-only
  Outcome/Evidence CLI, legacy null-capability sunset and GUI boundary checks.
- `tests/app/test_ws2a_upload.py` - 25 API acceptance tests including the key
  unregistered in-matrix ELF reaching `accepted` through `/api/tasks/upload`,
  no fake `fixture_id`, hash traceability, stdin/artifact mutation
  fail-closed, evidence-driven idempotency conflict, same-key replay, concurrent
  same-key one-job guarantee, cross-process guard exclusivity, Windows
  msvcrt lock fallback + fcntl-less import test, short-write write-all tests,
  closed old execution routes, ContractBindingV1 validation, argv/env bounds, ET_REL and
  bad ELF version, and no `verified` state.

## R-W2 service authorization / durable claim boundary (design only, 2026-12-22)

> **Pre-decision record (2026-12-22/23), preserved as history.** The bullets in this section were written while D1–D7 were WAIT_M1_DECISION. For the current post-decision status, see the 2026-12-25 current-status section at the top of this file and `docs/jobs/RW2_DECISION_STATUS_2026-12-24.md`.

- **Wave 2A audit (2026-12-24, later snapshot):** #414 head `3ff821bf` (base `3e85fa1c`, CI `51591004747`, tests/jobs 252) implements R-W2-01/R-W2-02 on the branch pending M1/merge; main `3e85fa1c` remains unguarded/open (no guard/store). R-W2-03 is a candidate only (GUI/API Task JSON writers + bootstrap authority consistency; pending M1 naming). Reference model aligned (`manual_reconcile` requires 64-hex `evidence_digest`; D1–D7 conservative defaults pinned; non-production only). Full audit docs: [RW2_M1_REVIEW_PACK_2026-12-24.md](RW2_M1_REVIEW_PACK_2026-12-24.md) and links therein. Historical bullets below retain pre-Wave-2A wording.

- Current execute-s1 CLI approval (#414) is not a service-layer security boundary; direct s1_service.execute_s1_job() calls can bypass CLI approval and concurrent requests can duplicate Apply. This remains open and is not fixed by the reference model in this PR.
- Target design is in docs/jobs/RW2_DURABLE_CLAIM_APPLY_BOUNDARY.md: one public JobsService method, protected claim/execution credential, single-writer durable claim, durable apply intent, OUTCOME_UNKNOWN/QUARANTINED handling, and no exactly-once claim. M1 D1–D7 decision pack is in docs/jobs/RW2_M1_D1_D7_DECISION_PACK.md.
- pipeline/jobs/rw2_claim_model.py is a NON-PRODUCTION pure reference model only; it is not imported by the CLI, s1_service, app or scripts. All simulation tests use mock/no-op executors and in-memory stores. No real Apply fault injection is performed.
- The reference model explicitly names fencing_token (monotonic attempt generation; initial claim=1, increment on reclaim) and enumerates all crash boundaries (claim, intent, applying, executor, outcome record, terminal, unknown, quarantine). It validates record invariants and CAS results; stale fencing/version writes and tampered records fail closed.
- M1 D1–D7 in the decision pack use the latest task-book definitions: D1 approval source/verification, D2 claim uniqueness, D3 intent durability/fencing, D4 executor idempotency, D5 approval revoke/change race, D6 crash recovery, D7 manual recovery/audit. The pack includes a crosswalk to the earlier #455 dimension labels and remains WAIT_M1_DECISION.
- R-W2 P0-09 preparation (2026-12-23c, docs-only): RW2_EXECUTION_ENTRY_INVENTORY.md (CLI/API/service/engine/runner/replay/test caller inventory), RW2_BYPASS_TEST_PLAN.md (bypass scenarios and expected fail-closed assertions), and executable D1-D7 decision matrix with Owner and full fields. Still WAIT_M1_DECISION; no production Apply/service change.
- R-W2 multi-process conformance hardening (2026-12-23b): state invariants doc, test-only fcntl/atomic JSON multiprocess store with crash-before/after-rename, stale version/fencing rejection, transaction rollback double, and structured D1–D7 options/impact/minimal implementation/tests/rollback/default fail-closed. Still reference/mock only; no production DB/service guard/real Apply.
- R-W2 reference-model hardening (2026-12-23): versioned serialization for ClaimRecord/ApplyIntent/ExecutionOutcome, test-only JSON-file store, restart-after-crash tests at every CRASH_POINT, storage conformance tests (in-memory + test file store), and deterministic schedule fuzz. Still mock/reference only; no production DB, service guard, real Apply or fault injection; #414/#455 remain non-production and WAIT_M1_DECISION.
- policy TrustContext is never accepted from JSON/CLI; auto_frozen is not execution approval and not VERIFIED.
- CLI vs service boundary: CLI/GUI/runner callers must eventually use the public Jobs service entry; direct engine/apply imports or caller-supplied approved booleans are forbidden. This is a target rule, not yet enforced in production code.
