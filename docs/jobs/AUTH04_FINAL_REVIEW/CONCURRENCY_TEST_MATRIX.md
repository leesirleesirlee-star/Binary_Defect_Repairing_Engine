# AUTH-04 Final Review — Concurrency Test Matrix

Status: **IMPLEMENTED — PENDING M1 RE-REVIEW**. All tests listed are in `tests/jobs` and passed in the final-review local run (**252 passed**, 29.04s). Related: [TRANSACTION_LINEARIZATION.md](TRANSACTION_LINEARIZATION.md), [AUTHORITY_STATE_MACHINE.md](AUTHORITY_STATE_MACHINE.md).

## 1. AUTH-04-G — two-process deterministic revoke vs intent

File: `tests/jobs/test_service_guard_auth04_atomic.py`  
Test: `test_auth04_g_two_process_revoke_vs_intent_deterministic_order[revoke_first]` and `[intent_first]`  
Mechanism: `multiprocessing.get_context("fork")`; two child processes — a guard worker (`_g_guard_worker`) running `ServiceGuard.execute` with a `CoordinatedStore(SQLiteClaimStore)` whose `record_intent` blocks on Events, and a revoke worker (`_g_revoke_worker`) calling the public `service_guard.revoke_approval(root, actor="m1", reason="concurrent formal revoke", evidence_digest="d"*64, now=100)`. Parent coordinates `entered`/`start_revoke`/`revoke_done`/`proceed` Event barriers; no timing sleeps decide the winner.

| Order | Barrier commit order | Guard outcome | Store / audit assertions |
|---|---|---|---|
| `revoke_first` | Guard worker enters `record_intent` override, signals `entered` and waits on `proceed` **before** calling `super().record_intent`. Parent starts revoke worker; revoke commits epoch 1/status REVOKED; parent sets `proceed`; guard's `super().record_intent` then runs. | `("authorization_error", "authorization_revoked", apply_count=0)`; `GuardAuthorizationError`; no dispatch. | `revoke_result == ("ok", 1)`; claim state **PREPARED**; `intent_sha256 is None`; no `apply_intent_durable`, no `apply_started`; events `approval_registered, claim_acquired, approval_revoked, claim_released`; `approval_revoked` before `claim_released`; `target_source="sqlite"`; epoch 1; active approval None. |
| `intent_first` | Guard worker calls `super().record_intent` first (APPLY_INTENT_DURABLE + audit committed), then signals `entered` and waits on `proceed` **after** intent commit. Parent runs revoke worker; revoke commits epoch 1/REVOKED while intent is durable; parent sets `proceed`; guard returns to dispatcher. | `("ok", 1, job_id)`; Apply=1 once; TERMINAL. | `revoke_result == ("ok", 1)`; state **TERMINAL**; exact events `approval_registered, claim_acquired, apply_intent_durable, approval_revoked, apply_started, outcome_committed, terminal`; `apply_intent_durable < approval_revoked < apply_started`; `apply_intent_durable` count 1; `apply_started` count 1; epoch 1; active None; `target_source="sqlite"`. |

Both orders assert: no double intent (`apply_intent_durable` ≤ 1), no second dispatch (`apply_started` ≤ 1), no lost revoke (epoch 1, status REVOKED, audit `approval_revoked`), and deterministic commit-order invariants. The child guard worker patches only the orchestration/executor boundary (`prepare_context`/`_verify_inputs`/`_execute_prepared` return a synthetic completed result and count Apply) and uses the real `SQLiteClaimStore`, real `ServiceGuard`, real provider/persisted Task JSON, and public `revoke_approval`.

## 2. Existing G01 / G02 / G08 concurrency and ordering evidence

File: `tests/jobs/test_service_guard_adversarial.py` (all 72 tests pass; 109 audit tests total including crash matrix 25 and entry graph 12).

### 2.1 G01 — multi-process same job / at most one executor (5 tests)

| Exact test | Concurrency setup | Key assertions |
|---|---|---|
| `test_g01_multiprocess_same_job_at_most_one_executor[2,4,8,16,32]` | N forked workers, real store/guard, executor spy; fake provider holds constant binding. | All workers exit 0; `apply_calls <= 1`; one `claim_acquired`/one `apply_intent_durable`; `apply_started` count == Apply count and ≤ 1; `outcome_committed`/`terminal` ≤ 1; at most one `"ok"`; losers are `"guard_error"` with `claim_conflict`/`claim_not_acquirable`/`stale_version`/`apply_unknown`; final state TERMINAL if winner ok else QUARANTINED. |
| `test_g01_real_persisted_provider_multiprocess_at_most_one_executor[2,4]` | Same race with real persisted Task provider. | Apply ≤1; one `claim_acquired`/`apply_intent_durable`; `apply_started` == Apply; no `authorization_required` loser; final state TERMINAL or QUARANTINED. |
| `test_g01_concurrent_duplicate_must_not_quarantine_inflight_claim` | Winner process inside executor (Apply entered); second forked process calls execute; then winner released. | Second process cannot enter executor (counter stays 1); duplicate rejects; **winner state TERMINAL**; no active-claim quarantine (DEFECT-1/FIX-01 regression). |
| `test_g01_concurrent_request_must_not_quarantine_between_intent_and_applying` | Winner blocked in `mark_applying` store override at APPLY_INTENT_DURABLE; duplicate guard executes/conflicts; winner then released. | Duplicate gets `claim_not_acquirable` and Apply count 0; winner reaches `completed_result`, Apply=1, TERMINAL (no pre-dispatch quarantine). |
| `test_g01_unauthorized_execute_must_not_quarantine_inflight_claim` | Winner in APPLYING/executor; direct unapproved `s1_service.execute_s1_job` call while winner active. | Direct call raises `authorization_required`; Apply count remains 1 (only winner); winner returns completed result and TERMINAL; unauthorized caller does not mutate/quarantine active claim. |

### 2.2 G02 — two-process claim/CAS (2 tests)

| Exact test | Concurrency setup | Key assertions |
|---|---|---|
| `test_g02_two_process_claim_race_exactly_one_owner` | Two forked processes race `acquire` after pre-initializing store (isolates OBS-3 journal-mode first-open). | Exactly one winner token 1/version 1; one `claim_conflict`; single claim row; no double owner. |
| `test_g02_two_process_reclaim_then_stale_owner_cas_rejected` | Two-process claim/reclaim + stale owner CAS attempts. | Loser conflict; expired no-intent claim reclaim yields token 2/version 2; stale owner token/version writes rejected; final TERMINAL owned by token 2; expected 6-event audit sequence. |

Also in `tests/jobs/test_service_guard.py`: `test_multiprocess_acquire_single_owner_and_unique_row` (4 forked acquires → one `"ok"`, three conflicts, one claim row, audit `["claim_acquired"]`).

### 2.3 G08 — SQLite contention / WAL / first-open availability (selected tests)

| Exact test | Setup | Key assertions |
|---|---|---|
| `test_g08_store_connection_pragmas_and_wal` | Store pragmas + WAL multi-connection behavior. | WAL/FULL/foreign_keys/busy_timeout/integrity valid; committed data visible to new connections; busy_timeout honored. |
| `test_g08_multiprocess_distinct_jobs_contention` | N forked workers with distinct jobs after pre-initialization. | All distinct jobs acquire/complete; no cross-job interference; single row per job. |
| `test_g08_wal_reader_snapshot_and_busy_timeout_under_write_lock` | Reader snapshot while writer holds lock. | WAL reader sees snapshot; writer waits busy_timeout rather than corrupting/failing open. |
| `test_g08_journal_mode_switch_under_contention_fails_closed_store_busy` | Another connection holds write lock on non-WAL DB while first open attempts `PRAGMA journal_mode=WAL`. | Fails closed `store_busy` in <2s (busy_timeout not covering journal-mode switch; R-8 env residual); no row; subsequent retry succeeds. |
| `test_g08_read_only_connection_reads_but_writes_fail_closed_zero_apply` | Read-only SQLite connection + guard. | Reads work; writes fail `store_unavailable`; Apply=0. |
| `test_g08_corrupt_database_row_and_schema_fail_closed_zero_apply` | Corrupt DB/row/JSON/schema. | Fail closed `store_corrupt`/`store_unavailable`; Apply=0; no claim. |
| `test_g08_schema_reopen_must_detect_missing_immutability_triggers` | Drop immutability/append-only triggers then reopen. | Reopen fails closed `migration_failed` (DEFECT-3/FIX-03 regression). |

## 3. Guard/Crash process-level concurrency and restart evidence

File: `tests/jobs/test_service_guard_crash_matrix.py` (25 tests pass).

| Area | Exact tests | Assertions |
|---|---|---|
| Real process exits with restart/retry | `test_crash_after_claim_during_prepare_real_process_exit`, `test_crash_after_prepare_before_intent_real_process_exit`, `test_crash_after_intent_before_applying_real_process_exit_quarantines`, `test_crash_after_applying_before_executor_real_process_exit`, `test_crash_during_executor_real_process_exit_quarantines_no_retry`, `test_crash_after_executor_before_commit_real_process_exit_loses_result`, `test_crash_after_commit_before_terminal_real_process_exit_recovers_terminal_no_apply`, `test_crash_after_terminal_real_process_exit_duplicate_no_apply` | Forked child exits at window; fresh store/guard retry; pre-intent reclaim Apply=1 token+1; post-intent quarantine/retry conflict Apply=0; no duplicate dispatch; COMMITTED recovery TERMINAL no Apply; TERMINAL duplicate returns stored outcome no Apply. |
| Revocation + crash | `test_crash_revoked_before_intent_with_process_exit_and_recovery`, `test_crash_revoked_after_intent_with_process_exit_quarantines_no_rollback`, `test_crash_committed_with_revocation_recovers_terminal_without_apply` | Revoke before intent: recovery PREPARED then retry `approval_revoked` Apply=0; revoke + post-intent crash: QUARANTINED, retry `approval_revoked` Apply=0, no rollback; COMMITTED+revoke recovery TERMINAL no Apply. |
| Quarantine retry / executor isolation | `test_crash_recovery_never_calls_executor_post_intent[APPLY_INTENT_DURABLE|APPLYING|OUTCOME_UNKNOWN|QUARANTINED]`, `test_crash_unresolved_quarantine_blocks_success_and_cli` | Recovery never calls executor; retry conflicts Apply=0; CLI blocks unresolved quarantine before/after reconcile with exit 2/`claim_not_acquirable`. |

## 4. A2-2 six-scenario restart/retry mapping

Canonical A2-2 scenarios and restart/retry coverage (no duplicate crash matrix test added; only missing scenario 6 test added):

| # | A2-2 scenario | Existing/new tests | Restart/retry assertion |
|---|---|---|---|
| 1 | intent 提交后、dispatch 前崩溃 | `test_crash_after_intent_before_applying_real_process_exit_quarantines`, `test_crash_after_applying_before_executor_real_process_exit` | fresh guard retry conflict, Apply=0; no executor call; QUARANTINED. |
| 2 | dispatch 开始后、结果写回前崩溃 | `test_crash_during_executor_real_process_exit_quarantines_no_retry`, `test_crash_after_executor_before_commit_real_process_exit_loses_result` | marker/Apply count stays 1; recovery QUARANTINED; retry conflict Apply=0, no re-dispatch. |
| 3 | 外部效果已经发生，但本地状态未记录 | `test_crash_after_executor_before_commit_real_process_exit_loses_result`, `test_crash_executor_exception_inprocess_quarantines_no_retry`, `test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch` | marker=1/candidate-outcome NULL; recovery QUARANTINED; retry conflict Apply=0; operator reconcile only; no auto re-execute. |
| 4 | quarantine 后再次调用执行入口 | `test_crash_after_intent_before_applying...`, `test_crash_after_applying...`, `test_crash_during_executor...`, `test_crash_after_executor_before_commit...`, `test_crash_unresolved_quarantine_blocks_success_and_cli`, `test_crash_recovery_never_calls_executor_post_intent[...]`, `test_g15_recovery_quarantine_cannot_reexecute[...]` | retry/CLI denied with conflict/`claim_not_acquirable`, Apply=0, executor spy count unchanged. |
| 5 | quarantine 状态下审批被撤销 | `test_crash_revoked_after_intent_with_process_exit_quarantines_no_rollback`, `test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch` | retry `approval_revoked`/`authorization_revoked`, Apply=0; state remains QUARANTINED; epoch 1; `target_source="sqlite"`. |
| 6 | quarantine 后授权人工 reconcile | `test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch`, `test_crash_manual_reconcile_only_operator_and_allowed_states` | new test: operator reconcile after revoke → TERMINAL; fresh guard/restart retry denied, Apply stays 1, events unchanged; operator-only checks. |

## 5. Limits

- Concurrency evidence is single-host SQLite (WAL, `BEGIN IMMEDIATE`); no multi-host/distributed claim.
- Real-process crash windows are `os._exit` between committed store operations, not SIGKILL mid-transaction/fsync/power-loss (R-12).
- `g01_multiprocess...` and `g02...` pre-initialize SQLite to isolate claim contention from OBS-3 first-open WAL contention (R-8, explicitly tested separately).
- No exactly-once or post-intent rollback claim (R-3/R-4). See [RESIDUAL_RISK_MATRIX.md](RESIDUAL_RISK_MATRIX.md).
