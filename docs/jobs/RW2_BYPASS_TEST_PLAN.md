# R-W2 bypass test plan (2026-12-23c; plan only, no production Apply)

Status: **PLAN ONLY / WAIT_M1_DECISION.** No production behavior changed. All future tests must observe side-effect free rejection (executor calls = 0, candidate/outcome unchanged) and record reason codes/audit evidence; use mock/test-only executor for pre-decision checks and real engine only after M1/Owner authorization.

| Scenario | Entrypoints to exercise | Expected result | Observable assertion |
|---|---|---|---|
| Direct call without Approval | `execute_s1_job` direct; API/CLI; runner import | reject before claim/Apply | executor calls 0; no outcome/candidate mutation |
| Approval expired | CLI/service direct; stale approval record | reject | executor 0; reason approval_expired |
| Approval for another Job | CLI/service with mismatched job binding | reject | approval_job_mismatch; executor 0 |
| Approval for another Intent | service/intent mismatch | reject | approval_intent_mismatch; executor 0 |
| Claim absent | service call without active claim | reject | claim_missing; executor 0 |
| Stale fencing token | paused/stale worker after reclaim | reject stale write | stale_fencing_rejected; no outcome overwrite; executor 0 |
| Active Claim exists | concurrent request same Job | return held/conflict, no second Apply | executor total <=1; one claim owner |
| Ambiguous outcome | crash/timeout/unknown executor result | quarantine, no auto replay | OUTCOME_UNKNOWN/QUARANTINED; duplicate request executor 0 |
| Store corrupt/unavailable | bad record / CAS failure / read error | fail closed | no claim/Apply; explicit error; no partial write |
| Retry/replay entry | duplicate CLI, replay path, test/research direct call | reject or replay-only with zero production Apply | replay/provider calls/fixtures do not create OutcomeV2/Release |
| Test-only bypass | test/research/benchmark callers | explicit test-only API only | production import forbidden; test flag cannot authorize production service |

Mapping to D1–D7: D1/D5 approval authority and revalidation; D2/D3 claim/intent/fencing; D4 idempotency; D6 crash/quarantine; D7 manual reconciliation. Executable tests wait for M1 D1–D7 and protected service design; this plan does not claim R-W2-01/R-W2-02 fixed.


## Wave 2A addendum (2026-12-24): production/reference traceability and remaining gaps

Historical plan above retained. Current production tests are at #414 head `3ff821bf` (base `3e85fa1c`, CI `51591004747`, tests/jobs 252); main `3e85fa1c` does not contain #414 and remains unguarded.

| Scenario | Production #414 tests | Reference model tests | Remaining gap / note |
|---|---|---|---|
| Direct call without approval / no persisted approval | `test_g14_direct_execute_without_persisted_approval_zero_apply`, `test_g14_direct_execute_with_unapproved_task_zero_apply`, `test_g14_public_entry_signature_and_cli_caller_authority_rejection`, `test_direct_service_call_requires_persisted_approval_zero_apply`, entry graph `test_runtime_direct_execute_without_approval_reaches_guard_not_executor` | `test_authorization_binding_mismatch_rejected`, `test_approval_revocation_race_and_checkpoint_switch` | Main unguarded pre-merge (R-W2-02 open on main); #414 branch guarded. |
| Approval expired / wrong job/intent/strategy/binding | `test_provider_rejects_expired_and_missing_approval`, `test_g09_*`, `test_g12_*`, `test_g13_*`, `test_auth04_h_expired_approval_applies_zero`, `test_auth04_h_epoch_mismatch_applies_zero` | reference authorization mismatch/revoke tests | No production defect; Option B bootstrap pending M1. |
| Claim absent / stale fencing / active claim conflict | `test_g01_*`, `test_g02_*`, `test_g03_*`, `test_g04_*`, `test_multiprocess_acquire_single_owner_and_unique_row`, `test_stale_worker_cannot_intent_or_commit_after_reclaim` | `test_single_claim_terminal_and_duplicate_requests`, `test_fencing_token_bound_to_intent_and_reclaim`, `test_paused_worker_resume_cannot_overwrite_new_owner`, multiprocess conformance | Main lacks claim; #414 branch pending M1. |
| Ambiguous outcome / quarantine / retry | `test_auth04_b_post_intent_revoke_executor_failure_quarantines_once`, `test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch`, crash matrix quarantine/duplicate/retry tests, `test_g15_*` | `test_unknown_or_raising_executor_quarantines_then_manual_reconcile`, `test_post_intent_crash_quarantines_without_replay`, exhaustive crash windows | No auto replay; manual reconcile evidence_digest required in reference. |
| Manual reconcile bypass / missing evidence / unauthorized | `test_crash_manual_reconcile_only_operator_and_allowed_states`, `test_auth04_quarantine_formal_revoke_manual_reconcile_restart_no_dispatch`, G11 tests | `test_manual_reconcile_requires_valid_evidence_digest`, `test_manual_reconcile_evidence_digest_argument_is_required`, `test_unknown_or_raising_executor_quarantines_then_manual_reconcile` | Reference requires evidence_digest; production requires operator file+evidence_digest+version/token. |
| Store corrupt/unavailable / intent/commit failure | `test_auth04_f_*`, `test_g08_corrupt_database_row_and_schema_fail_closed_zero_apply`, `test_g07_*`, crash intent/commit failure tests | `test_store_unavailable_fails_closed_at_each_phase`, `test_store_failures_after_executor_and_quarantine`, `test_transaction_commit_failure_rolls_back_atomically`, serialization corruption | Applying-write failure lacks dedicated production test (adjacent crash/reference coverage; F5). |
| Replay/test-only/GUI writer bypass | entry graph 12 tests, `test_static_production_import_boundaries_and_no_bypass_flags`, `test_static_call_graph_only_cli_guard_private_core_and_e03_edges` | `test_reference_model_is_not_imported_by_production_modules`, `test_reference_model_does_not_replace_execute_s1_job_signature` | GUI/API writers remain direct Task JSON (R-W2-03 candidate, pending M1 naming); E03 internal residual A414-04; Option B bootstrap pending M1. |

No new production bypass was confirmed. Remaining gaps are decision/scope items (bootstrap Option A/B, GUI/API writer integration, E03 permit, applying-write failure test, main pre-merge) rather than a confirmed #414 defect. See [RW2_REQUIREMENTS_TRACEABILITY.md](RW2_REQUIREMENTS_TRACEABILITY.md), [RW2_RACE_TIMELINE_MATRIX.md](RW2_RACE_TIMELINE_MATRIX.md), [RW2_AUTH04_ADVERSARIAL_AUDIT.md](RW2_AUTH04_ADVERSARIAL_AUDIT.md).


## Wave 2A post-merge addendum (2026-12-24, later snapshot)

**Current truth supersedes pre-merge notes above; historical plan retained.** #414 APPROVED exact Head 3ff821bf (review 6497344569, D-03-EX-04 under #459), MERGED as main 1cc21396 at 2026-12-24T14:17:47Z; AUTH-04 accepted; main now guarded; R-W2-01/R-W2-02 merged/implemented on main. Production tests in the Wave 2A traceability table above now run against merged main guard. Remaining gaps/gates: T1 Option A explicit audited registration/migration required before P0-09 acceptance/production (bootstrap Option B temporary non-production only; audit source=legacy_bootstrap/record/binding/revision + follow-up actor/evidence; no new JSON approval authoritative after cutover); T2 module:gui PR mandatory before P0-09 acceptance/closure (approve->start, revoke->block, JSON-only not authoritative, integrity invalidation, migration); T3/T5 conditional; applying-write failure production test coverage note F5; operators use Jobs revoke-approval until GUI integration. #414 merge does not close P0-09; #461 must rebase. No exactly-once/P0-09/Trust Root/Release claim.

## Wave 2A follow-up addendum (2026-12-24): main advanced to dd6bc071 (#461 merged after #414)

**Current truth: live main is now dd6bc071ea53e41655a2b101689dbd044362df0a at 2026-12-24T14:24:20Z.** #461 (head d409f76c792dbb0a63b56799d1c155840cfde35d) was rebased onto 1cc21396 and merged after #414 as dd6bc071; it adds the Jobs auto-contract successor (pipeline/jobs/auto_contract.py, admission/CLI changes, docs/jobs/JOBS_SUCCESSOR_PARITY_MATRIX.md, tests) without changing the #414 Service Guard/AUTH-04 facts. Prior statements that "#461 must rebase" are historical (retained above); #461 is now rebased/merged. Main still contains the #414 guard; R-W2-01/R-W2-02 remain merged/implemented on main; #414 approval (review 6497344569, D-03-EX-04 under #459, AUTH-04 accepted), R-W2-03 label candidate / scope M1-required residual, Bootstrap Option B temporary non-production only / Option A required before P0-09 acceptance/production, module:gui mandatory before P0-09 acceptance/closure, T1 required/T2 mandatory/T3,T5 conditional, and T4 post-merge revalidation refreshed for dd6bc071 are unchanged. #414 and #461 merges do not close P0-09. Program context: open PRs 72, P0 36, open issues 27. #455 is rebased onto dd6bc071; prior heads 37fbe7a (CI run 51604018729), f9116c3 (CI run 51601152266 green), and a168c6f6 are preserved in backup branches. New head CI must run; no exactly-once/P0-09/Trust Root/Release claim.
