# Jobs successor parity matrix (#461 / #438 Jobs parts)

**Status:** M2-authored Jobs-only parity audit evidence (2026-12-24). **Not acceptance, not an approval, not a merge, not a Gate A–E PASS, and not a release or production claim.**
**Base main:** `4263e242be7c7a8a7ded3658debcb56c81701d6f`
**#461 current head:** `f9c4f7a7bea4179e890a92b80e1061259538533c` (branch `fix/jobs-wave6c-successor`)
**#438 Jobs-parts reference:** PR #438 head `9bb3c0bbff81354bdcd1337ad9e2199fb59e941e` (read-only comparison; #438 was not edited)
**Scope:** Jobs-only successor. This audit and its tests are confined to module:jobs (`docs/jobs/`, `tests/jobs/`); no GUI/API files were edited, and no #462/#438 edits were made.

## 1. Sources compared (#438 Jobs parts vs #461 current)

| File | #438 at `9bb3c0bb` | #461 at `f9c4f7a7` | Assessment |
| --- | --- | --- | --- |
| `pipeline/jobs/__main__.py` | `build-general` forwards `auto_contract`/`defect`; `inspect-outcome` lacks the `job` binding (old base predates #422) | Same `auto_contract`/`defect` forwarding; `inspect-outcome` preserves main's `job` binding via commit `f9c4f7a7`; error JSON/exit codes unchanged | Jobs parity for the #438 auto-contract slice; `inspect-outcome` is a **main-parity improvement**, not a regression. #438's old base dependency is not carried into #461. |
| `pipeline/jobs/admission.py` | `build_general_job(..., auto_contract=False, defect="")` auto-contract branch | Same logic; line-wrapping only | Behavior parity. |
| `pipeline/jobs/auto_contract.py` | Provisional `RepairContractV1` draft builder | Same logic; unused `canonical` import removed; formatting only | Behavior parity. |
| `tests/jobs/test_ws2a_admission.py` | 2 auto-contract tests | Same 2 tests; formatting only | Test parity. |
| #438 GUI/API wiring (`app/api.py`, `app/g4.py`, workspace UI) | #438 forwards `auto_contract`/`defect` from upload to `build-general` | Not in #461 (Jobs-only extraction) | **Gap G-1** below: integration dependency, not a Jobs-only defect. |

## 2. Requirement parity matrix

| Requirement | Jobs-only evidence (source/tests) | GUI/API side evidence (read-only) | Parity status | Residual / note |
| --- | --- | --- | --- | --- |
| **persisted RepairJobV1/Outcome/Evidence data source** | `build-general` persists input CAS blobs and the auto-generated `RepairContractV1` under `var/artifacts/sha256/` and returns a `RepairJobV1` with artifact refs + SHA-256; `verify` re-hashes every persisted artifact; `inspect-outcome` reads supplied persisted Job/Outcome/Evidence + CAS; `outcome-inspect`/`outcome-validate`/`evidence-inspect`/`evidence-validate` read only `var/artifacts/<job_id>/`; persisted bytes stay identical across reads. | `app/g4.py` persists the returned job as `repair_job`; `app/workspaces.py` reads the persisted task/job/Outcome/Evidence and calls the public Jobs CLI; neither module derives Outcome/Evidence. | VERIFIED_BY_JOBS_TEST | No Jobs defect found. Direct in-process `root=None` callers must materialize the contract blob themselves (O-2). |
| **no GUI direct imports of Jobs private logic** | `pipeline/jobs/*.py` imports no `app`/`scripts`/`benchmark` modules and exposes only the documented public CLI commands. | AST scan of all `app/**/*.py`: no `pipeline`/`pipeline.*` imports; runtime import of `app.workspaces` and `app.g4` loads no `pipeline` module; `app/g4.py` and `app/workspaces.py` cross the boundary via `[sys.executable, "-m", "pipeline.jobs", command]` subprocess only, with no `pipeline.jobs.` private path and no `shell=True`. | VERIFIED_BY_JOBS_TEST | No private-import gap found. |
| **API/CLI/GUI shared job_id/binding/persisted state** | `build-general` returns `job_id`, `binary.sha256`, `cases.case_set_sha256`, `contract.sha256`, `provenance.contract_sha256`, `provenance.request_fingerprint`; `verify` and `inspect-outcome` bind the same persisted `job_id`/binary/Outcome/Evidence; `outcome-inspect`/`evidence-inspect` address the same `job_id` artifact directory. | `app/g4.py` passes `job_id`, artifact refs, `contract_ref`, `request`, `idempotency_key` to `build-general` and reads `job["job_id"]`, `job["provenance"]["contract_sha256"]`, `job["provenance"]["request_fingerprint"]`, `job["binary"]["sha256"]`; `app/workspaces.py` `_binding_snapshot` uses the same job_id/request_fingerprint/binary/contract/case-set/evidence fields and passes the persisted `job` to `inspect-outcome`. | VERIFIED_BY_JOBS_TEST | GUI auto-contract forwarding is pending **G-1**; shared job_id/binding/persisted-state fields themselves match on the current base. |
| **missing/wrong/expired binding fail closed** | Missing job/binary/bundle/candidate/contract/auto-draft binding is rejected or downgraded (admission `analysis_only`/`unsupported`, integrity `integrity_error`, `valid=false`, verify `errors`); wrong `job_id`/`binary_sha256`/`contract_sha256`/`case_set_sha256`/capability binding fails closed; tampered auto-contract draft binding is never silently substituted. Time-bounded legacy S1 null-capability binding stops at the sunset/clock boundary (2026-12-31 23:59:59 SGT, P0 acceptance, production forbidden; invalid clock fails closed). | `app/workspaces.py` validates the complete integrity result and downgrades the displayed claim when `ok`/`status` is not verified; it passes `job` to `inspect-outcome` (the legacy omitted-job warning path is not the product GUI path). | VERIFIED_BY_JOBS_TEST | Scope note **G-2**: Jobs has no approval/strategy TTL; the only expired/time-bounded binding in Jobs is the legacy S1 null-capability policy window. Approval/strategy expiry belongs to authoring/contract modules. |
| **GUI/API never create verdict** | Jobs public commands emit no `VerdictV1` and write no `verdict.json`: `build-general` returns only `RepairJobV1` (proofs `not_run`, execution `not_started`); `verify` returns only `{"errors": [...]}`; `inspect-outcome`/`outcome-inspect`/`evidence-inspect` are read-only with `verifier_executed=false`/`outcome_mutated=false`; `execute-s1` returns `S1ExecutionResultV1` (no VerdictV1). | `app/workspaces.py` and `app/g4.py` contain no `verdict.json`/`VerdictV1` and no verdict-writing calls; `app/api.py` reads a persisted `verdict.json` only for legacy display/export and writes no product verdict. Legacy replay (`app/pipeline_replay.py`) and the legacy task runner (`scripts/run_task.py`) write their own historical verdict files outside this Jobs product path and are documented as separate legacy surfaces. | VERIFIED_BY_JOBS_TEST | No product GUI/API/Jobs verdict creation found. |
| **error output compatibility** | Unknown/missing/extra subcommand, malformed/non-object stdin, bad refs/escapes/SHA mismatches, bad `inspect-outcome` types, bad `execute-s1` caller fields and bad `outcome-*`/`evidence-*` payloads all print exactly `{"error": "invalid_request"}` and exit 2. `verify` keeps the compatibility shape `{"errors": [...]}` with exit 0 (`["job: missing"]` for a missing/non-object job). `outcome-validate`/`evidence-validate` exit 1 when not valid; inspect commands exit 0 for any persisted-state status and 2 only for invalid requests. | `app/g4.py` `_jobs_call` parses `{"error": "<code>"}` from stdout and maps to `G4Error(422, code)`; `app/workspaces.py` treats non-zero integrity CLI exit or invalid result shape as 502 fail-closed. | VERIFIED_BY_JOBS_TEST | No error-contract gap found; #461 keeps main/#438 JSON shapes. |

## 3. Findings and scope boundaries

- **G-1 — GUI/API auto-contract forwarding is pending (integration dependency, not a Jobs-only defect).** #438's GUI/API changes pass `auto_contract` and `defect` from the upload API through `app/g4._create_general_task` into `pipeline.jobs build-general`. #461 is the Jobs-only successor extracted from #438; its base GUI/API does **not** forward those two optional fields, so end-to-end GUI auto-contract requires the paired GUI PR (#438 GUI parts or a gui-module successor). The Jobs CLI already accepts both fields with tests here; **no GUI file was edited by #461 or by this audit**. Manual uploads can pass `auto_contract`/`defect` directly to the public CLI.
- **O-1 — truthy input coercion (same as #438; recorded, not changed).** `pipeline/jobs/__main__.py` forwards `bool(payload.get("auto_contract"))` and `str(payload.get("defect") or "")`. A non-boolean truthy value such as the string `"false"` would enable auto-contract; callers must send JSON `true`/`false` and a string defect. This matches #438 behavior; changing it would alter Jobs input compatibility and was not required for parity.
- **O-2 — in-process `root=None` auto-contract (same as #438; recorded, not changed).** Direct in-process `admission.build_general_job(root=None, auto_contract=True)` returns an accepted job whose `contract.artifact_ref` points at `var/artifacts/sha256/<draft_sha>` without writing it. The public CLI always passes `root` and persists the draft (verified); direct in-process callers must pass `root` or materialize the blob, and `verify` fails closed if the artifact is missing.
- **G-2 — expired binding scope.** The Jobs module has no approval TTL or strategy expiry fields. The only time-bounded binding in Jobs is the legacy S1 null-capability policy window (stop at `2026-12-31 23:59:59 SGT` or formal P0 acceptance; production mode forbidden; invalid clock fails closed). Approval/strategy expiry is owned by authoring/contract modules and is out of Jobs scope.
- **No Jobs-only production code change was needed, and no production code change was made by this audit.** #461's Jobs diff is behavior-parity with #438's Jobs parts plus the main-preserved `inspect-outcome` job binding. The only end-to-end gap found is G-1 in GUI/API wiring, which is outside Jobs-only write scope; the remaining items are observations/scope notes. #438 and #462 were not modified.

## 4. Jobs-only test mapping

`tests/jobs/test_jobs_successor_parity.py` covers:

- persisted RepairJobV1 auto-contract build + contract CAS persistence + `verify` re-hash/tamper/missing fail-closed;
- no-auto-contract `analysis_only` behavior; explicit/invalid contract never overridden; unsupported ELF/invalid cases fail closed;
- error output compatibility for `build-general`, `verify`, `inspect-outcome`, `execute-s1`, `outcome-*`/`evidence-*` (exact JSON/exit codes);
- persisted Outcome/Evidence read-only CLI source and `inspect-outcome` job binding: valid, omitted-job compatibility warning, missing/wrong binding and missing bundle/candidate fail closed;
- expired legacy null-capability binding (sunset, invalid clock, production) fails closed;
- static/runtime GUI boundary checks (no direct pipeline/jobs imports, subprocess-only public CLI, shared job_id/binding field usage, no product verdict creation);
- parity-matrix document coverage and non-claims.

Existing Jobs suites remain the deeper coverage: `tests/jobs/test_ws2a_admission.py`, `test_outcome_integrity.py`, `test_outcome_evidence_cli.py`, `test_s1_cli.py`, `test_s1_service.py`, `test_elf_facts.py`.

## 5. Local verification (final `f9c4f7a7` + this audit commit)

- `pytest -q -o addopts='' tests/jobs`: **93 passed** locally (14 new parity tests in `test_jobs_successor_parity.py` + 79 pre-existing jobs tests). Local only; not CI, not acceptance.
- `ruff check .`, `python scripts/check_modules.py --base origin/main --labels module:jobs`, `python scripts/check_import_boundaries.py --base origin/main --labels module:jobs`, `git diff --check`: recorded in the commit report; module scope is `docs/jobs/` + `tests/jobs/` only.

## 6. Explicit non-claims

- This matrix and its tests are Jobs-only audit evidence; they are **not** M1 review/approval/acceptance, not a merge, not a Gate A–E PASS, and not a release/verification claim.
- No GUI files were changed; #438 and #462 were not modified; the #461 branch remains Jobs-only.
- G-1 is an integration dependency (GUI/API auto-contract forwarding), not a claim that GUI auto-contract works on this base. O-1/O-2 are documented observations, not fixes. #461 is not merged or accepted here.
