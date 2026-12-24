# Legacy Retirement Current-Main Audit (#354 / #460 Acceptance Package, W5)

**Status: docs-only acceptance-package audit. NOT acceptance, NOT a review, NOT a merge, and NOT a closure of #354. No production code, tests, acceptance register or status docs are changed by this document; it adds only this new file under `docs/acceptance/`. #354 remains OPEN.**

- Audit date: 2026-12-24 (Asia/Singapore).
- Repository: `leesirleesirlee-star/Binary_Defect_Repairing_Engine`.
- Acceptance target: **#354** — retire or legacy-isolate `scripts/gui_live_repair.py` execution path (#283-A).
- PR under audit: **#460** (OPEN, 0 formal reviews, mergeable state `blocked`), branch `fix/infra-legacy-isolation-matrix`.
- Base main: `4263e242be7c7a8a7ded3658debcb56c81701d6f`.
- Audited test head: `98939f0a6360dc6f73f6ae3b4dbb012a49e1c960` (test-only change: `tests/test_legacy_isolation_matrix.py`, 17 tests = 7 original + 10 PA-5 extension).
- Exact-head CI for test head `98939f0a`: **run 51495606788**, event `pull_request`, conclusion `success`; jobs `modules` and `test` both `success` ([run](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/51495606788), [modules job](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/51495606788/job/159141670713), [test job](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/51495606788/job/159141671018)). **This docs-only audit commit on top of `98939f0a` is a new head and is not covered by that run; fresh exact-head CI is required for the docs head and was not inherited.**
- Related PRs: **#358** and **#359** are MERGED, but **#358/#359 MERGED != Legacy retirement ACCEPTED**; **#355 is CLOSED**, but **#355 CLOSED is not completion** and does not close #354. **#460 CI PASS != #354 ACCEPTED.** #462 (explicit fail-closed `mode=legacy` routing) remains OPEN and unmerged; #463 (PA-3 remaining docs/checklist) is a separate open PR and none of its files are edited by this document.

## 1. Bottom line

- **Legacy cannot be a new default production execution entry on current main `4263e242` + #460 test head `98939f0a`.** The legacy GUI live shim is retired and always refuses; the old `/api/pipeline/live` route is removed (410); default chat has no legacy-live callsite; Workspace start refuses legacy jobs with a 409 marker before approval/runner; legacy direct apply writes only an explicit legacy out directory; legacy results cannot write production OutcomeV2/EvidenceBundle/ReleaseEnvelope; and no legacy path bypasses the Jobs Service/Apply/runner boundary.
- **All 17 current matrix tests map to #354 acceptance checks** (Section 3) and pass locally: `17 passed` on test head `98939f0a`.
- **No acceptance is recorded here.** #354 remains OPEN pending M1 exact-head review/acceptance, merge of the accepted PRs, and re-verification on the merged main head (Section 6).

## 2. Legacy execution surfaces and refusal evidence (current main + #460 head)

| Surface | Current implementation (base main `4263e242`) | Observed behavior / evidence | Default production execution entry? |
|---|---|---|---|
| `scripts/gui_live_repair.py` | Retired shim; no `pipeline`/`benchmark`/`app` imports; no opt-in env reference ([shim](../../scripts/gui_live_repair.py)) | Direct script, script with legacy args, and `python -m scripts.gui_live_repair` exit 3 with `status:"retired"`, `error:"legacy_gui_live_repair_retired"`, `executed:false`, `production_path_allowed:false`, RepairJobV1 guidance; no output dir/files; no `var/` writes. Default and forged opt-in env both refuse. Tests: existing #3; PA-5 #1, #3, #8. | **No** — always refuses; cannot be a default or opt-in production entry. |
| Historical reference driver | `tests/legacy/gui_live_repair_reference.py` is isolated historical material; no product module imports it ([reference](../../tests/legacy/gui_live_repair_reference.py), [README](../../tests/legacy/README.md)) | With `BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR` unset the reference exits 3 with retired payload, no out dir/files; forged values `true`/`yes`/`0`/`""` also refuse; only explicit `=1` is the documented legacy/demo reference opt-in and is not a production entry. Tests: existing #2, #3; PA-5 #2, #3. | **No** — test/legacy reference only; requires explicit opt-in and is not imported by product code. |
| `/api/pipeline/live` | Retired route in `app/api.py` ([api](../../app/api.py)); auth + CSRF guarded | GET/PUT/PATCH/DELETE 405; anonymous 401 `session_required`; missing/wrong CSRF 403 `request_forbidden`; malformed JSON 422; session+CSRF POST with empty/`{}`/live/replay bodies returns 410 `legacy_live_repair_retired` with `/api/pipeline/live` and RepairJobV1 guidance; forged opt-in env in-process does not change 410; no apply/runner spies; no `var/`/Job/Outcome/Evidence/Release writes; refusal has no success projection. Tests: existing #1, #7; PA-5 #4. | **No** — route is removed in favor of RepairJobV1/Jobs Service and always refuses. |
| `mode=legacy` (chat routing selector) | **Not present on current main `4263e242`**: no `?mode=legacy` routing in `app/` or `scripts/`; default chat path only uploads and uses replay; the old legacy-live UI branch says retired and finishes failed. Explicit `?mode=legacy` / 409-marker fail-closed routing is proposed only in open PR **#462** (head `be46f55`, unmerged, not accepted, not part of #460). | #460 does **not** implement or claim `mode=legacy`; it verifies the current-main default chat path has no legacy live/evolve callsite and that the retired branch performs no `api()` call and ends `finish(chat,'failed')` (never `completed`/verified). Tests: existing #2; PA-5 #5. #462 routing remains pending M1 and is covered by the separate PA-3/#463 checklist, not this test matrix. | **No** — no default route; explicit legacy selector exists only as an unmerged #462 proposal. |
| Legacy env marker `BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR` | Production shim does not read it; reference accepts only exact `"1"` for legacy-only reproduction | Shim refuses even with `=1`; reference refuses `true`/`yes`/`0`/empty; setting `=1` in the web/API/Workspace process does not enable legacy live or Workspace start. Tests: existing #3; PA-5 #3, #4, #6. | **No** — env cannot enable a production legacy entry. |
| Workspace start `/api/workspaces/jobs/{id}/start` and direct `workspaces.start` | General four-workspace surface requires `intake_mode=general_upload`; legacy tasks raise 409 marker in `_require_general_task` before approval/strategy/runner ([workspaces](../../app/workspaces.py)) | Direct `workspaces.start`/`_require_general_task` and API start/refusal paths return 409 `legacy_demo_route_separate` for `legacy_fixture_demo`; no approval consumed, no runner spawn, no `_spawn_runner`/`execute_s1_job`/apply calls, no `var/` writes; legacy job absent from general listing. Tests: existing #4, #5; PA-5 #6, #7. | **No** — legacy jobs cannot start through the unified workspace/Jobs path. |
| Legacy marker error `legacy_demo_route_separate` | Raised only as a workspace 409 `WorkspaceError` (`workspaces.py`); absent from `app/api.py`, other app modules and static assets | Marker is 409-only; error detail carries no `workspace`/`claim`/`verdict`/`start`/`can_start`/`evidence_release` success keys; UI generic non-2xx handler throws and shows `state.error`, no success special-case; no apply/runner calls or `var/` writes. Tests: existing #4, #5; PA-5 #7. | **N/A** — refusal marker only, never a success/execution entry. |
| CLI inspect / execution | `python -m pipeline.jobs` commands ([CLI](../../pipeline/jobs/__main__.py), [service](../../pipeline/jobs/s1_service.py)); `execute-s1` uses fixed `s1_service.execute_s1_job`; inspect commands are read-only; legacy structured CLI is a separate historical facade ([legacy CLI](../../pipeline/repair/legacy_s1_cli.py)) | `execute-s1` requires `general_upload` and refuses a `legacy_fixture_demo` job with exit 2 `{"error":"unsupported_intake_mode"}`; CLI rejects caller backend/provider overrides; `outcome-inspect`/`outcome-validate`/`evidence-inspect`/`evidence-validate`/`inspect-outcome` report `verifier_executed:false`, `outcome_mutated:false` and leave artifacts byte-identical; legacy CLI reject request exits 2 without output, and legacy direct apply writes only its explicit `--out` dir (never product Job/Outcome/Evidence/Release). Tests: existing #6; PA-5 #8; referenced CLI tests in Section 2.1. | **No** — legacy job is refused by `execute-s1`; legacy CLI is historical/facade-only and writes only explicit legacy output. |
| Replay `/api/pipeline/replay` / `app/pipeline_replay.py` | Frozen-candidate guest replay only; stdlib-only module; auth+CSRF guarded ([replay](../../app/pipeline_replay.py)) | Auth rejects 401/403; unavailable guest returns 503 `pipeline_replay_unavailable`; no legacy engine/`gui_live_repair`/apply/Outcome/Evidence/Release/approval tokens; no model/provider transport calls; read-only (no release/approval/outcome writes); verdict is `legacy_replay_evidence` / `claim_status:"unverified"`, never product Verified/Release. Tests: existing #6, #7; referenced replay tests in Section 2.1. | **No** — legacy replay evidence only; not a production repair/Verified/Release entry. |
| Old `apply_strategy` primitive / direct Apply | Product `pipeline.repair.s1_engine.apply_strategy` consumes generic `S1InputContextV1` and is called by `s1_service.execute_s1_job`; `apply_plan.apply_guard_plan` is the bounded Apply primitive; legacy `legacy_s1_engine.apply_strategy` is a separate historical engine ([s1_engine](../../pipeline/repair/s1_engine.py), [legacy engine](../../pipeline/repair/legacy_s1_engine.py)) | No app/GUI/chat/Workspace/legacy path imports or calls the product apply/runner primitives (static scan existing #2; apply/runner spies empty in existing #5, #7 and PA-5 #4, #6, #8). Direct calls to `apply_strategy`/`apply_guard_plan` outside `execute-s1` remain the documented research/legacy direct-apply boundary (P0-8 ENG-01), not a product execution/approval entry. Legacy CLI success applies through legacy engine only into explicit `--out` and leaves no Job/Outcome/Evidence/Release; its envelope is not an OutcomeV2. Tests: existing #2, #7; PA-5 #8. | **No** — product Apply is reached only through the Jobs Service boundary; legacy direct-apply is isolated research/legacy surface, not a default entry or approval-gate proof. |
| Legacy Outcome / Evidence / Release writes | Production OutcomeV2/EvidenceBundle/ReleaseEnvelope write paths are `scripts/evidence_release.py` (e.g. `bind-outcome`, `build-bundle`, `create-release`; API `bind_outcome_release`) and `schemas/outcome_semantics.py` builders ([release tooling](../../scripts/evidence_release.py), [semantics](../../schemas/outcome_semantics.py)) | Raw legacy CLI result fails `bind-outcome` with `outcome_invalid`; legacy `VerdictV1` mapping yields `status:"unverified"`, no verification label/verified scope, `legacy_result_not_generic_proof`, and `bind-outcome` refuses it with `outcome_not_verified`; `build_verification_evidence_bundle` raises only-verified; `build_bundle`/`create_release`/`bind_outcome_release` refuse legacy/unverified outcomes (`outcome_not_verified`/`outcome_invalid`); CLI `build-bundle` writes no output. No Outcome/Evidence/Release files or `var/` writes are produced. Tests: PA-5 #9, #10; existing #5, #7 zero-outcome checks; related render test referenced in Section 2.1. | **No** — legacy results cannot be written as production Outcome/Evidence/Release, and cannot produce a verified/release claim. |

### 2.1 Supplementary current-main evidence (not part of the 17-test matrix)

These existing tests were also run locally on test head `98939f0a` as supporting evidence (they are not counted in the 17-test mapping):

- `tests/app/test_p0_four_surface_audit.py::test_b6_registered_supported_elf_legacy_route_separation` — legacy fixture upload stays `legacy_fixture_demo`; workspaces 409 marker; GUI hides it; `jobs verify` is clean while `jobs execute-s1` exits 2 `unsupported_intake_mode`.
- `tests/jobs/test_s1_cli.py` — `execute-s1` calls only the fixed Jobs service; caller backend/provider payload is rejected (exit 2 `invalid_request`).
- `tests/jobs/test_outcome_evidence_cli.py::test_all_four_commands_leave_artifacts_byte_identical` — inspect/validate commands are read-only.
- `tests/app/test_pipeline_replay_transport_isolation.py` — replay makes zero model/provider transport calls, has no AI/provider imports, is read-only (no release/approval/outcome writes), and its API/GUI surface is `legacy_replay_evidence`/unverified without product Verified.
- Full Replay isolation file (`tests/app/test_pipeline_replay_transport_isolation.py`), `tests/app/test_unified_workspaces.py`, `tests/release/` and `tests/verify/` contain additional negative/adversarial coverage; they are not part of #460's 17-test matrix and are not claimed as re-run here unless listed in Section 5.

## 3. #354 acceptance matrix and 17-test mapping

### 3.1 #354 acceptance matrix (A1–A13)

| ID | #354 acceptance requirement | Current state on base main `4263e242` + test head `98939f0a` | Evidence (tests/files) |
|---|---|---|---|
| A1 | Direct legacy script execution is retired and always refuses; no artifacts or production state written. | PASS (local + CI on test head; M1 acceptance pending) | Existing #3; PA-5 #1; [shim](../../scripts/gui_live_repair.py) |
| A2 | Default environment (no opt-in) cannot run legacy live/reference path. | PASS (local + CI; M1 acceptance pending) | Existing #3; PA-5 #2 |
| A3 | Forged `BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR` cannot enable legacy execution in shim/reference/web/Workspace. | PASS (local + CI; M1 acceptance pending) | Existing #3; PA-5 #3, #4, #6 |
| A4 | Old `/api/pipeline/live` route is retired (auth/CSRF/405/422/410) and side-effect free. | PASS (local + CI; M1 acceptance pending) | Existing #1, #7; PA-5 #4 |
| A5 | `mode=legacy` / chat routing: default chat path has no legacy live/evolve callsite and retired branch fails closed, never succeeds. | Current main has no `?mode=legacy` routing; explicit fail-closed `?mode=legacy` is #462 OPEN/unmerged, not claimed by #460. Default chat path fixed/verified on current main. | Existing #2; PA-5 #5; [chat-task.mjs](../../app/static/ui/chat/chat-task.mjs), [chat-view.mjs](../../app/static/ui/chat/chat-view.mjs); #462 pending |
| A6 | Workspace start refuses legacy jobs before approval/runner and cannot bypass the Jobs Service boundary. | PASS (local + CI; M1 acceptance pending) | Existing #4, #5; PA-5 #6, #7 |
| A7 | `legacy_demo_route_separate` exists only as a workspace 409 refusal, never a success projection/display. | PASS (local + CI; M1 acceptance pending) | Existing #4, #5; PA-5 #7; [workspaces.py](../../app/workspaces.py) |
| A8 | CLI inspect/execution: inspect is read-only; `execute-s1` refuses legacy jobs; legacy CLI has no product output path. | PASS (local + CI; supplementary CLI tests pass; M1 acceptance pending) | Existing #6; PA-5 #8; Section 2.1 CLI tests |
| A9 | Replay is read-only frozen-candidate guest replay, no model/provider call, no legacy/apply/Outcome/Evidence/Release writes, unverified legacy evidence only. | PASS (local + CI for matrix tests; supplementary replay tests pass; M1 acceptance pending) | Existing #6, #7; Section 2.1 replay tests |
| A10 | Old `apply_strategy`/`apply_guard_plan` primitives are not reachable from legacy/GUI/Workspace/chat/replay paths; legacy direct apply is isolated explicit-out only; no Jobs Service Guard bypass. | PASS (local + CI for matrix tests; research/legacy boundary remains documented, not product proof) | Existing #2, #7; PA-5 #8; [s1_engine](../../pipeline/repair/s1_engine.py), [legacy engine](../../pipeline/repair/legacy_s1_engine.py), [s1_service](../../pipeline/jobs/s1_service.py) |
| A11 | Legacy results cannot write production OutcomeV2/EvidenceBundle/ReleaseEnvelope or produce verified/release claims. | PASS (local + CI; M1 acceptance pending) | PA-5 #9, #10; existing #5, #7 |
| A12 | Zero side effects: no new production Job/Outcome, no Evidence/Release writes, no Jobs Service Guard bypass, refusals not displayed as success. | PASS for the 17-test matrix (full-`var/` pre/post snapshots; apply/runner spies; refusal-shape assertions). | Existing #5, #7; PA-5 #1–#10 |
| A13 | #354 closure gate: #460 CI PASS != #354 ACCEPTED; #358/#359 MERGED != Legacy retirement ACCEPTED; #354 OPEN; #355 CLOSED not completion; M1 exact-head review/merge/re-run required. | **OPEN / NOT ACCEPTED** | This document Section 6; #354 issue; #460 open; M1 acceptance not recorded |

### 3.2 Mapping all 17 current tests (7 existing + 10 PA-5)

| # | Test node (`tests/test_legacy_isolation_matrix.py::...`) | Origin | Matrix IDs | Negative / zero-side-effect assertions |
|---|---|---|---|---|
| 1 | `test_legacy_route_auth_csrf_and_retired_410` | existing | A4, A12 | Anonymous 401, missing CSRF 403, session+CSRF 410 `legacy_live_repair_retired` with problems naming route + RepairJobV1; refusal not success. |
| 2 | `test_default_gui_and_workspaces_have_no_legacy_execution_callsite` | existing | A5, A7, A8, A9, A10 | AST/import/static scan: no legacy callsite in app/workspaces/static/scripts; no `pipeline` imports in app product modules; no product `apply_strategy` calls; pipeline/jobs only imports current s1_engine; legacy references isolated. |
| 3 | `test_shim_refuses_default_and_forged_opt_in_env` | existing | A1, A2, A3 | Shim imports no pipeline/benchmark/app; default + forged env (1/true/yes) exit 3 retired payload with `executed:false`, no out; env token absent from shim, only reference retains opt-in. |
| 4 | `test_forged_legacy_marker_is_workspace_scope_only_and_no_apply_import` | existing | A6, A7, A10 | Marker only inside workspace 409 `WorkspaceError`; absent from api/other app/static; api has no `apply_strategy`/`from pipeline.repair`. |
| 5 | `test_legacy_marker_is_409_only_and_never_dispatches` | existing | A6, A7, A12 | Legacy upload -> `legacy_fixture_demo`; six workspace view/action calls all 409 marker; no apply spy; task bytes/artifact listing/outcome snapshot/listing unchanged; non-legacy missing 404 not marker. |
| 6 | `test_legacy_cli_gui_and_replay_cannot_restore_old_execution` | existing | A5, A8, A9, A10 | Legacy engine importer allowlist; legacy CLI invalid request exits 2, no out, outcome snapshot unchanged; start-legacy-gui.sh never invokes in-repo legacy driver/live route; Replay stdlib-only, no legacy/apply/outcome/approval/release tokens, `legacy_replay_evidence`/unverified signature. |
| 7 | `test_every_legacy_reject_path_is_apply_and_outcome_zero` | existing | A4, A9, A12 | Apply spy positive control; live route 405/401/403/422/410 variants; replay 401/403/503; apply spy empty; outcome snapshot and `/api/tasks`/`/api/workspaces/jobs` snapshots unchanged. |
| 8 | `test_pa5_direct_legacy_script_execution_refused_and_side_effect_free` | PA-5 #1 | A1, A2, A12 | Direct shim (no args/legacy args/module) exits 3 retired; no out/files; full `var/` snapshot unchanged. |
| 9 | `test_pa5_default_environment_refuses_legacy_reference_without_writes` | PA-5 #2 | A2, A12 | Reference with opt-in unset exits 3 retired, no out/files, full `var/` snapshot unchanged. |
| 10 | `test_pa5_forged_legacy_opt_in_env_cannot_enable_execution` | PA-5 #3 | A1, A3, A12 | Reference refuses `true`/`yes`/`0`/empty; production shim refuses `=1`; no out/files; full `var/` snapshot unchanged. |
| 11 | `test_pa5_old_api_call_rejected_without_production_writes` | PA-5 #4 | A3, A4, A12 | Forged env in-process; `/api/pipeline/live` 410 refusal shape (no success keys); apply/runner spies empty; full `var/` snapshot + task/job API snapshots unchanged. |
| 12 | `test_pa5_gui_default_chat_path_refuses_legacy_live_without_success` | PA-5 #5 | A5, A12 | Default chat uses upload/replay only; retired legacy branch has no `api()` call, no legacy tokens, ends `finish(chat,'failed')`, never completed/verified; legacy replay label not production Verified/Release. |
| 13 | `test_pa5_workspace_start_refuses_legacy_job_before_runner_or_approval` | PA-5 #6 | A3, A6, A10, A12 | Direct `workspaces.start`/guard with forged env refuses 409 marker before approval/runner; no `can_start`/`run_id` success fields; apply spies empty; full `var/` snapshot unchanged. |
| 14 | `test_pa5_legacy_marker_error_is_refusal_not_success` | PA-5 #7 | A6, A7, A12 | Direct view/start/guard errors 409 marker; API mapping 409 detail has no success keys; UI generic non-2xx throws and shows `state.error`, no marker success special-case; apply spies empty; full `var/` snapshot unchanged. |
| 15 | `test_pa5_legacy_path_direct_apply_is_not_product_boundary` | PA-5 #8 | A8, A10, A11, A12 | Legacy CLI success writes only tmp legacy out (candidate/manifests), no product result files; envelope not OutcomeV2; product apply/runner/Jobs spies empty; full `var/` snapshot unchanged. |
| 16 | `test_pa5_legacy_result_cannot_write_production_outcome` | PA-5 #9 | A11, A12 | Raw legacy result invalid Outcome; legacy-mapped outcome unverified with `legacy_result_not_generic_proof`, no label/scope; `bind-outcome` refuses raw/mapped (`outcome_invalid`/`outcome_not_verified`, `ok:false`), writes no output; no Outcome files; full `var/` snapshot unchanged. |
| 17 | `test_pa5_legacy_result_cannot_write_evidence_or_release` | PA-5 #10 | A11, A12 | Legacy result/mapped outcome rejected by `build_verification_evidence_bundle`, `build_bundle`, `create_release`, `bind_outcome_release`, and CLI `build-bundle` (`outcome_not_verified`/`outcome_invalid`, no output); no Evidence/Release/Outcome files; full `var/` snapshot unchanged. |

Counts: **17 total = 7 existing (origin `14ea5d05` + `9ea835d3`) + 10 PA-5 (origin `98939f0a`)**.

## 4. Negative test mapping and zero-side-effect evidence

### 4.1 Negative test mapping

| Negative condition | Tests / assertions |
|---|---|
| Direct legacy script default/no-arg/module execution | PA-5 #1; existing #3 |
| Default env without legacy opt-in | PA-5 #2; existing #3 |
| Forged `BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR` (shim/reference/web/Workspace) | PA-5 #3, #4, #6; existing #3 |
| Old live API auth/CSRF/method/malformed/body variants | existing #1, #7; PA-5 #4 |
| Legacy chat/live action and explicit legacy mode absence on current main | PA-5 #5; existing #2, #6; #462 routing is separate/unmerged |
| Workspace view/list/start/authoring/approve/cancel for legacy job | existing #5; PA-5 #6, #7 |
| Legacy marker scope / 409-only / non-success display | existing #4, #5; PA-5 #7 |
| Legacy direct apply cannot write product Outcome/Evidence/Release or bypass Apply/Jobs spies | PA-5 #8; existing #2, #7 |
| Legacy result -> OutcomeV2 write refused | PA-5 #9 |
| Legacy result -> EvidenceBundle/ReleaseEnvelope write refused | PA-5 #10 |
| Replay unavailable/auth reject and no provider/legacy/apply/Outcome/Evidence/Release writes | existing #6, #7; supplementary replay tests (Section 2.1) |
| CLI legacy fixture execution rejected (`unsupported_intake_mode`), inspect read-only | supplementary CLI tests (Section 2.1); existing #6; PA-5 #8 |
| Legacy `VerdictV1` mapping never verified | PA-5 #9; existing render test `tests/app/test_unified_workspaces.py::test_legacy_mapped_outcome_and_other_claims_render_truthfully` (supplementary, not in 17) |

### 4.2 Zero-side-effect evidence

- **No new production Job/Outcome:** PA-5 tests 8–17 snapshot every file under `var/` (including `var/tasks`, `var/artifacts`, CAS/task artifacts) before and after each action via `_production_snapshot()`; existing tests 5 and 7 additionally snapshot task bytes/artifact listing and `/api/tasks`/`/api/workspaces/jobs` responses and outcome files.
- **No Evidence/Release (or other production `var/`) writes:** the full-`var/` snapshot equality catches any new/changed Outcome, EvidenceBundle, ReleaseEnvelope or task file; PA-5 #9/#10 additionally assert no Outcome/Evidence/Release files in their temp output dirs and no output file from refused CLI commands.
- **No Jobs Service Guard bypass:** `_ApplySpy`/`apply_spy` intercepts `workspaces._spawn_runner`, `s1_service.execute_s1_job`, `s1_engine.apply_strategy` and `apply_plan.apply_guard_plan` and asserts they stay empty across existing #5/#7 and PA-5 #4/#6/#7/#8; product code/static imports keep legacy modules out of app/pipeline/jobs.
- **Refusal not displayed/written as success:** retired subprocess payloads must have `status:"retired"`, `error:"legacy_gui_live_repair_retired"`, `executed:false`, `production_path_allowed:false`, and no success keys; HTTP refusals must be non-2xx with `detail.code` and no success projection keys; Workspace errors carry no `can_start`/`run_id`/`workspace`/`claim`; legacy results are unverified labelled or rejected with `ok:false`; chat retired branch has no `api()` call and ends `finish(chat,'failed')`.

## 5. Verification record

Commands/results on test head `98939f0a6360dc6f73f6ae3b4dbb012a49e1c960` (local macOS arm64, Python 3.11.8, `PYTHONPATH=/Users/huageorge/Desktop/二进制2/.venv/lib/python3.11/site-packages`, interpreter `/Users/huageorge/anaconda3/bin/python3` unless noted):

```text
python -m pytest -o addopts='' -q --tb=short -p no:cacheprovider tests/test_legacy_isolation_matrix.py
17 passed in 3.81s

python -m pytest -o addopts='' -q --tb=short -p no:cacheprovider \
  tests/test_legacy_isolation_matrix.py tests/test_p0_gui_legacy_retirement.py \
  tests/app/test_legacy_live_route_retired.py tests/app/test_gui02_pipeline_live_route.py \
  tests/test_s12_live_strategy.py tests/repair/test_legacy_s1_cli.py
54 passed, 2 skipped in 6.65s

python -m pytest -o addopts='' -q --tb=short -p no:cacheprovider \
  tests/app/test_p0_four_surface_audit.py::test_b6_registered_supported_elf_legacy_route_separation \
  tests/jobs/test_s1_cli.py \
  tests/jobs/test_outcome_evidence_cli.py::test_all_four_commands_leave_artifacts_byte_identical \
  tests/app/test_pipeline_replay_transport_isolation.py::test_replay_is_read_only_and_writes_no_release_or_approval_state \
  tests/app/test_pipeline_replay_transport_isolation.py::test_replay_api_and_gui_surface_legacy_evidence_without_product_verified \
  tests/app/test_pipeline_replay_transport_isolation.py::test_replay_module_has_no_ai_provider_transport_imports
7 passed in 2.40s
```

Exact-head CI on test head `98939f0a`: **run 51495606788** (event `pull_request`, conclusion `success`; `modules` job 159141670713 success, `test` job 159141671018 success). The CI job uses Ubuntu/Python 3.12 and runs `ruff check .`, host pytest `-m "not guest"`, module scope and import-boundary checks; local macOS/Python 3.11 runs above are additional, not a substitute for exact-head CI.

This audit commit adds only `docs/acceptance/legacy-retirement-current-main-audit.md` on top of `98939f0a`; it changes no production code, tests, schema, acceptance register or status doc. The new docs head is not covered by run 51495606788 and needs its own exact-head CI/review before any acceptance claim.

## 6. Non-claims and closure status

- **#460 CI PASS != #354 ACCEPTED.** Green exact-head CI (run 51495606788) and local 17 passed are necessary evidence only; they are not M1 APPROVED/ACCEPTED, not a merge, and not #354 closure.
- **#358/#359 MERGED != Legacy retirement ACCEPTED.** Merged historical PRs do not substitute for exact-head review/acceptance of current #460 (or its approved successor) and merged-main re-verification.
- **#354 remains OPEN.** No acceptance, closure, approval or merge is recorded or implied by this document. M2 is not a code owner and cannot accept its own PR.
- **#355 CLOSED is not completion.** Closed #355 does not complete GUI/CLI/evidence acceptance or close #354.
- **#460 is OPEN** with 0 formal reviews at capture; **#462** (explicit `mode=legacy` routing) and **#463** (PA-3 docs/checklist) are separate open PRs; full `mode=legacy` routing acceptance remains pending in #462 and is not claimed here. No file owned by #463 is edited by this audit.
- **No production/acceptance register change:** this PR's #460 diff remains the test matrix file plus this new audit document; no production code, schema, contract, acceptance register (`p0-8-residual-register`), or status doc is changed. #354 status docs remain owned by their separate process (PA-3/#463); this audit does not edit them.
- **Boundaries:** these tests prove legacy isolation/refusal and zero side effects for the covered 17 tests on the current main base; they are not a Guest proof, production trust root, signature attestation, exactly-once guarantee, or P0-7/P0-10/P0-5 acceptance. Legacy reference `BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR=1` remains a documented legacy/demo reference opt-in (not a production entry and not exercised end-to-end here); legacy fixture/demo G4 tasks remain separately routed, not a general production job; direct `apply_strategy`/`apply_guard_plan` calls remain the documented research/legacy boundary, not an approval gate.

**Required before #354 can close:** M1 exact-head review/acceptance of the current #460 head (including this docs commit and fresh exact-head CI), merge of the accepted PR set, re-run of the matrix and related GUI/CLI/Replay checks on the merged main head, and an explicit M1 closure record in #354. Until then, #354 stays OPEN.
