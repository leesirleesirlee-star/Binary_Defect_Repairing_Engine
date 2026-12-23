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
