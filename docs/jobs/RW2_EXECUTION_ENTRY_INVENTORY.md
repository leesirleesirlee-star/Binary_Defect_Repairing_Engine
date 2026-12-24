# R-W2 execution entry inventory (2026-12-23c; read-only analysis, no production change)

Status: **WAIT_M1_DECISION / non-production planning only.** This inventory maps paths that can reach S1 execution/Apply so M1 can decide the service boundary and bypass tests. It does not modify production code or imply #414 is safe.

| Entry | Location | Real execution reachable? | CLI approval | Service claim | Intent/fencing | Current gap / note |
|---|---|---|---|---|---|---|
| Jobs CLI execute-s1 | `pipeline/jobs/__main__.py` (`execute-s1`, `_execute_s1`) -> `s1_service.execute_s1_job` | yes | CLI persists/checks approval (per #414) | no | no | CLI-only check; direct service call bypasses CLI |
| Jobs service function | `pipeline/jobs/s1_service.py::execute_s1_job` -> `s1_engine.apply_strategy` | yes | no (none enforced here) | no | no | primary R-W2-02 bypass: any Python caller with a frozen job/strategy can invoke |
| S1 engine direct | `pipeline/repair/s1_engine.py::apply_strategy` (and callers) | yes (engine write path) | no | no | no | repair module primitive; protected service must be the only production caller |
| Legacy S1 engine/CLI | `pipeline/repair/legacy_s1_engine.py::apply_strategy`, `pipeline/repair/legacy_s1_cli.py` | legacy path | separate legacy flow | no | no | legacy compatibility is outside S1 service; must stay separate/not become default |
| API run_pipeline_live | `app/api.py::run_pipeline_live` | retired route (410 per #359/#421) | n/a | n/a | n/a | verify remains retired; GUI/API must not regain default live path |
| API upload/workspaces | `app/api.py` `/api/tasks/upload`, `app/workspaces.py` job dispatch | triggers Jobs CLI boundary | Jobs CLI boundary | no | no | workspaces dispatches through public `execute-s1` CLI; verify it never imports engine directly |
| GUI task upload | `app/static/ui/workspaces/workspaces.mjs`, `app/static/ui/chat/chat-general.mjs` -> `/api/tasks/upload` | indirectly via Jobs CLI | Jobs CLI | no | no | GUI renders persisted state; no verdict computation |
| Runner scripts | `scripts/run_task.py` calls `python -m pipeline.jobs execute-s1`; `scripts/ws2d_acceptance.py` uploads/executes; `scripts/accept_local.py` | yes via public CLI in test harness | Jobs CLI | no | no | verify subprocess-only, no direct engine/service import |
| Legacy/demo live driver | legacy `scripts/gui_live_repair.py`/archived path (check live main) | legacy/demo | legacy | no | no | retired default; must not be treated as production path |
| Replay | `pipeline/jobs/replay.py` -> `prepare_context` + `s1_engine.apply_strategy` (fixtures) | fixture replay only | n/a | no | no | no OutcomeV2/EvidenceBundle/ReleaseEnvelope; not production execution |
| Tests/research/benchmark | `tests/`, `benchmark/`, research scripts | test/mock or fixture only | mostly CLI fixture | no | no | non-production callers must be separated via explicit test-only API before service guard; no production import |
| Retry/duplicate request | CLI/service callers may re-submit | depends on caller | CLI per call | no | no | no durable claim/fencing; duplicate Apply risk R-W2-01 remains |

**Findings (no fixes in this round):** #414 adds persisted-approval enforcement at the CLI boundary but `execute_s1_job` remains directly callable and there is no service-side approval/claim/fencing enforcement; `pipeline/repair` primitives remain reachable by direct imports. R-W2-01/R-W2-02 remain open. M1 D1–D7 decisions and a protected service boundary are prerequisites before production wiring.


## Wave 2A refreshed entry inventory (2026-12-24): main `3e85fa1c` vs #414 branch `3ff821bf`

**Correction to the historical table above:** the old table was written before #414 grew its guarded service/CLI and described `execute_s1_job`/R-W2-01/02 as open without distinguishing branch vs main. Historical text above is retained as history; current facts are below. **Main `3e85fa1c` does not contain #414**; **#414 branch `3ff821bf` (base `3e85fa1c`, CI `51591004747`, tests/jobs 252) implements R-W2-01/R-W2-02 pending M1 review/merge.**

| Entry | Live main `3e85fa1c` | #414 branch `3ff821bf` | Reference / non-production | Current note / M1 gate |
|---|---|---|---|---|
| Jobs CLI `execute-s1` | `pipeline/jobs/__main__.py:_execute_s1` (line 144) calls `s1_service.execute_s1_job`; allowed keys root/job/strategy; **no guard/approval enforcement on main**. | `_execute_s1` (line 172) calls `s1_service.execute_s1_job`; #414 adds persisted approval/guard path; caller authority fields rejected. | Reference `ClaimCoordinator.submit` not wired. | **R-W2-02 implemented on #414 branch pending M1/merge; open on main.** |
| Jobs service `execute_s1_job` | `pipeline/jobs/s1_service.py` line 755 directly calls S1 core; **unguarded, directly callable; R-W2-02 open on main.** | `execute_s1_job` (line 1053) has no caller authority params and delegates `execute_guarded_s1_job` (1071–1073); `ServiceGuard.execute` (648) enforces approval/claim/intent/fencing/quarantine. | Reference model non-production only; not imported by production. | **R-W2-02 implemented on #414 branch pending M1/merge.** |
| Private/test S1 core | `_execute_s1_core` absent on main. | `_execute_s1_core` (s1_service line 1020) private/test-only; no production caller; entry graph static/runtime tests enforce (`test_static_private_core_and_e03_engine_primitive_are_residual`, `test_runtime_private_core_and_engine_primitive_are_unguarded_residual`). | Test-only/reference; no production import. | Internal residual accepted M1 A414-04; product exposure needs module:repair permit (T3 conditional). |
| S1 engine direct `apply_strategy` / module CLI | `pipeline/repair/s1_engine.py` unchanged; no guard/permit; direct import/CLI can Apply. | Same engine primitive (no guard/permit); guarded production call site is `_execute_prepared`; E03 residual accepted A414-04. | Reference model imports only stdlib and does not call engine. | **Internal residual accepted non-production; no production bypass in guarded graph; T3 conditional.** |
| Legacy S1 engine/CLI | Legacy compatibility path unchanged; outside S1 service. | Same. | Not modeled. | Must stay separate/not default. |
| API retired live route `run_pipeline_live` | Retired (410 per #359/#421); unchanged. | Same. | Not modeled. | Verify remains retired. |
| GUI/API Task JSON writers (`app/tasks.py`, `app/workspaces.py`, `app/api.py`) | `app/tasks.py` `_write` (60)/`approve` (310)/`task["approval"]=...` (319); `app/workspaces.py` `_revoke_approval` (743)/`invalidate_for_integrity` (800)/`approve` (3043)/`fresh["approval"]=...` (3180, 2802); `app/api.py` `approve_task` (603)/`start_task` (671). Direct Task JSON only; no `service_guard_store`/`register_approval`/`revoke_approval` calls. | Same app files (no app changes in #414); `start` spawns `scripts/run_task.py` → Jobs CLI (guarded once #414 merged); JSON revoke is not formal SQLite revoke. | Reference model has no GUI/API writer. | **R-W2-03 candidate pending M1 naming; T2 separate module:gui conditional; bootstrap Option B current default pending M1.** |
| Runner scripts (`scripts/run_task.py`, `scripts/ws2d_acceptance.py`, `scripts/accept_local.py`) | `run_task.py` calls Jobs CLI; acceptance script via CLI/API. | Same; after merge CLI path is guarded. | Not production reference. | No direct engine bypass found in production callers; verify after merge (T4). |
| Replay (`pipeline/jobs/replay.py`) | Absent on main/#414 branch; inventory references are stale; read-only `app/pipeline_replay.py` has no production execution import. | Same (fixture/replay only; no production path). | Reference not wired. | E09 inventory drift R-13; no production bypass. |
| Tests/research/benchmark | Test/mock/fixture only; test-only APIs. | Same; entry graph tests assert no production import/bypass flags. | Reference tests use mock/no-op executor; no real Apply. | Non-production; no production import. |
| Retry / duplicate request | No durable claim/duplicate Apply protection on main; R-W2-01 open. | SQLite single claim + intent/fencing + at-most-once/quarantine; terminal duplicate exact binding returns stored outcome only; G01/G02/G03/G04/AUTH-04-A/B/G/crash tests. | Reference CAS/state machine/restart/storage conformance tests. | **R-W2-01 implemented on #414 branch pending M1/merge; open on main.** |


## Wave 2A post-merge entry inventory (2026-12-24): current main 1cc21396 contains #414 guard

**Current truth supersedes pre-merge tables above; historical tables retained.** #414 was APPROVED exact Head 3ff821bf (review 6497344569, D-03-EX-04 under #459) and MERGED as main 1cc21396 at 2026-12-24T14:17:47Z. Current main matches the #414 branch production graph:

| Entry | Current main 1cc21396 (guard merged) | Reference / non-production | Note / gate |
|---|---|---|---|
| Jobs CLI execute-s1 | pipeline/jobs/__main__.py:_execute_s1 (172) -> s1_service.execute_s1_job; caller authority fields rejected; CLI also hosts operator revoke-approval/manual-reconcile using service_guard (not an execute bypass). | Reference ClaimCoordinator.submit not wired. | R-W2-02 merged/implemented on main; entry graph 12 tests. |
| Jobs service execute_s1_job | pipeline/jobs/s1_service.py (1053) no caller authority params; delegates execute_guarded_s1_job (1071-1073) -> ServiceGuard.execute (648). | Not production reference. | R-W2-01/R-W2-02 merged/implemented on main. |
| Private/test S1 core | _execute_s1_core (1020) private/test-only; no production caller; entry graph tests enforce. | Test-only. | E03/private core internal residual accepted A414-04; T3 conditional. |
| S1 engine direct apply_strategy / module CLI | Unchanged primitive, no guard/permit; guarded production call is _execute_prepared; internal residual accepted A414-04. | Reference model never imports engine. | T3 conditional if product exposure. |
| Legacy S1 engine/CLI | Separate legacy compatibility path; not default. | Not modeled. | Outside S1 service. |
| API retired live route | Retired (410); unchanged. | Not modeled. | Verify remains retired. |
| GUI/API Task JSON writers (app/tasks.py, app/workspaces.py, app/api.py) | Unchanged by #414; direct Task JSON writes only; no Jobs SQLite registration/revocation API calls; approve (310)/_revoke_approval (743)/invalidate_for_integrity (800)/approve (3043)/api.approve_task (603)/start_task (671). | No reference GUI writer. | M1: module:gui PR MANDATORY before P0-09 acceptance/closure; R-W2-03 label candidate, scope M1-required residual; Option B temporary only; operators use Jobs revoke-approval until then. |
| Runner scripts / replay / tests | run_task.py calls guarded Jobs CLI; replay absent/fixture-only; tests not production. | Reference tests mock-only. | No production bypass; T4 revalidation continues after future main changes. |
| Retry / duplicate request | SQLite claim/intent/fencing + quarantine; terminal duplicate exact binding returns stored outcome only; no exactly-once. | Reference CAS/state machine. | R-W2-01 merged/implemented on main; no auto retry. |

Pre-merge Wave 2A table above (main 3e85fa1c unguarded vs #414 branch guarded) is retained as historical audit context. GUI writers remain JSON-only on main; T1 (Option A explicit registration/migration) required before P0-09 acceptance/production; T2 mandatory before P0-09 acceptance/closure; #414 merge does not close P0-09; #461 must rebase.
