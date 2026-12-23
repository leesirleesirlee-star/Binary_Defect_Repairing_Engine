# Jobs Service Guard (D1-D7, 2026-12-24)

Status: M2 implementation for M1 review. This implements the minimum D1-D7 Service Guard authorized in #455/#414 on 2026-12-24. It is NOT P0-09 closure, exactly-once proof, a production Trust Root or signing authority, a Release gate, or a production Verified claim. M1 must review the final exact head; R-W2-01/R-W2-02 closure is M1's decision.

## 1. Public boundary

- Production entry: python -m pipeline.jobs execute-s1 with payload keys only root, job, strategy_artifact. Caller approval records, approved booleans, review_binding_digest, trust_context, purpose, claim/claim_id, fencing_token, owner_id, revocation_epoch and alternate var_root are rejected as caller_authority_rejected/invalid_request before the service.
- Public service entry: pipeline/jobs/s1_service.execute_s1_job(job, strategy_artifact, *, root, out_dir=None, strategy_bytes=None) delegates to pipeline/jobs/service_guard.execute_guarded_s1_job. It accepts no caller authorization, claim, token, owner, purpose or provider argument.
- Internal S1 orchestration is _execute_prepared/_execute_s1_core. _execute_s1_core is explicitly private/test-only and is not called by production entries (tests use it only for engine-focused coverage). Direct execute_s1_job without canonical persisted approval is rejected with authorization_required before any Apply.
- CLI execute-s1 on guard rejection prints {"error":"service_guard","code":...,"reason_codes":[...],"claim":...} and returns non-zero (2 for authorization/conflict, 3 for quarantine/unknown). It never prints an S1 execution result on rejection.
- New operator-only CLI commands: manual-reconcile and revoke-approval. They require the owner-provisioned operator authorization file; actor alone is not authority.

## 2. D1/D2 authorization

- Trusted provider: PersistedTaskAuthorizationProvider reads root/var/tasks/<job_id>.json using the strict no-follow/containment/size/TOCTOU checks in execution_approval.load_persisted_approval and validates the canonical GeneralS1ApprovalV1 through the public Strategy Authoring CLI (validate-approval --root). No approval digest algorithm is copied, no caller fact is trusted.
- Purpose is fixed to execute_s1. A persisted approval declaring another purpose is rejected. Production Trust Root and production signing keys are not implemented or generated.
- ExecutionBinding (domain Rw2JobExecutionBindingV1) binds purpose, job_id, request_fingerprint, binary/contract/case_set/evidence hashes, strategy descriptor and sha256, approval record sha256, approval binding digest/version (canonical review_binding_digest), explicit approval expiry metadata when present, admission policy + D-04 guard policy binding, revocation_epoch, repair/execution backend + backend_params, execution declaration, OracleExitV1 normative profile + contract criteria/source, capability/backend binding (with explicit capability_profile_present marker; absent optional capability profile is recorded, not silently ignored), and intent scope (at-most-once, no post-intent auto-retry). Candidate sha256 is an outcome binding written only after executor success; it is not fabricated before execution.
- Current non-production authority is the canonical persisted human approval. Issuer is read from persisted approval/task fields only; absent attribution is recorded as unattributed-persisted-approval, never filled from caller input. Production P0-10 trust root remains separate and blocked.
- Revocation: approval_epochs in SQLite starts at 0; operator-authorized revoke_approval increments it transactionally. The authorization binding includes the epoch; acquire and record_intent check it; the provider is re-run after claim and before intent. Revocation that commits before intent blocks Apply and releases the no-intent claim. Revocation that commits after durable intent does not undo the intent; it is audited and no automatic retry/rollback occurs.
- The persisted Task approval file is not in the same filesystem transaction as SQLite. The provider is re-read immediately before intent and the intent transaction checks the current SQLite epoch/approval digest; a Task replacement after the check but before the write is a documented residual of the non-production file-based approval source. No production key/trust root is claimed.

## 3. D3/D4 durable store and fencing

- Store: root/var/jobs/service_guard.sqlite3, created with 0700 directory and 0600 file, rejecting symlinks/non-regular files. PRAGMA WAL, synchronous=FULL, busy_timeout=5000, foreign_keys=ON. Every write uses explicit BEGIN IMMEDIATE with commit/rollback; SQLite errors fail closed. No fcntl JSON store or in-process lock is used as a safety proof; #455 rw2_claim_model remains a reference/test-only model.
- Migration: schema_migrations v1. First use creates the schema atomically; concurrent initialization re-checks a complete current schema. Unknown/incomplete/corrupt schemas fail closed. No automatic claim rows are created for old Jobs; an old Job gets a Claim only through an explicit authorized execute request. Existing Task approvals are authorization inputs only, not execution rights.
- Tables: claims (job_id PRIMARY KEY UNIQUE, claim_id UNIQUE, state, version, fencing_token, owner/lease, binding/approval digests, approval_version, revocation_epoch, intent/operation/idempotency/attempt, candidate/outcome digests and outcome_json, reason_codes, timestamps, reconciled_by); fencing_counters (per-job last_token); approval_epochs; audit_events (append-only triggers deny UPDATE/DELETE; terminal claim trigger denies later UPDATE; claim DELETE denied).
- Fencing: token is generated only by the store on first acquisition/reclaim, starts at 1 and increases strictly per new owner; callers cannot supply it. Every transition checks claim_id, owner, version, token and allowed state; stale owner/version/token and wrong Job/Intent writes are rejected. Fencing is not an authorization signature.
- Single owner: UNIQUE(job_id), transactional CAS and state checks allow at most one effective owner. Duplicate requests during an active claim return conflict; repeated execute on a TERMINAL claim with the exact same authorized binding returns the stored terminal outcome only after recomputing outcome_sha256, without a second Apply. A different binding on an existing job is rejected as binding_mismatch.

## 4. D5/D6/D7 state machine

PREPARED -> CLAIMED -> APPLY_INTENT_DURABLE -> APPLYING -> COMMITTED -> TERMINAL. Exception states: OUTCOME_UNKNOWN, QUARANTINED.

- Acquisition: no row -> create PREPARED then CLAIMED in one transaction (version=1, token=1); existing PREPARED -> CLAIMED; an expired CLAIMED with no intent may be reclaimed with token+1; an active CLAIMED or any post-intent state cannot be acquired by a second executor; an expired no-intent claim is released to PREPARED by recovery and a new acquisition increments token/version.
- Input preparation and verification happen after authorization+claim and BEFORE durable intent. A failure releases the no-intent claim and returns the normal input/integrity error; it cannot enter intent or call Apply.
- APPLY_INTENT_DURABLE is the linearization point: the intent transaction checks owner/version/token, approval digests/version, current epoch and no existing intent. Once committed, crash/timeout/exception/unknown result never auto-rolls back or auto-retries.
- Executor is called only after APPLYING is committed. A successful executor result is committed with CAS to COMMITTED (candidate/outcome/result_json stored) then to TERMINAL. Executor exception or a non-completed post-intent result -> OUTCOME_UNKNOWN then QUARANTINED; never a normal failed/PASS result and never automatically retried.
- recovery: APPLY_INTENT_DURABLE/APPLYING without result -> OUTCOME_UNKNOWN -> QUARANTINED; OUTCOME_UNKNOWN -> QUARANTINED; COMMITTED with stored outcome may be finalized to TERMINAL without calling Apply; expired CLAIMED without intent -> PREPARED. No path dispatches the executor during recovery. A stale worker cannot commit/advance terminal state.
- Outbound side effects already performed by an executor before a crash cannot be undone by fencing; fencing only prevents old owners from committing or advancing state. at-most-once dispatch is claimed, not exactly-once. Replay is read-only and gains no new execution right.
- manual_reconcile: only operator-authorized actor, from QUARANTINED or OUTCOME_UNKNOWN, with resolution in applied_observed/no_apply_observed/unknown_accepted, evidence sha256, expected version/token, and authorization_ref from the operator file. Records actor/resolution/evidence/authorization/timestamp, transitions to TERMINAL. Missing actor/evidence/authorization, non-quarantine state, wrong version/token and duplicate terminal writes are rejected. Unresolved quarantine blocks success finalization (execute never returns an S1 result). Terminal manual reconciliation does not claim PASS or Verified.

## 5. Operator authorization file

- Path: root/var/jobs/operator-authorizations.json. It is owner/M1-provisioned, read-only, no-follow and size-bounded. Absence denies all manual_reconcile/revoke_approval. M2/worker code never creates or writes the production file and cannot self-unlock.
- Schema: {"schema_version":"OperatorAuthorizationV1","authorizations":[{"authorization_id":"...","actor":"...","actions":["manual_reconcile","revoke_approval"],"job_ids":["*"] or ["tsk_..."],"not_before_utc":"...","valid_until_utc":"..."}]}.
- actor is matched against the persisted entry; action and job scope must match; expiry/not-before are enforced with timezone-qualified timestamps. authorization_ref is derived from the matched entry. Tests use temporary files with test actors only.

## 6. Tests and evidence

- tests/jobs/test_service_guard.py covers direct-service rejection with zero Apply, caller-authority CLI rejection, authorized exactly-once flow and audit, authorization loss before intent, intent-write failure without executor, post-intent exception -> quarantine -> operator-only manual reconcile, stale worker/reclaim/fencing, revocation race before intent, operator expiry/action checks, terminal/audit immutability, corrupt/unknown schema/symlink DB, persisted canonical provider + guarded CLI execution, expired/missing approval, and multiprocess single-owner acquisition.
- tests/jobs/test_execute_approval.py covers canonical approval validation, missing/invalid task, symlink/oversized task, caller authority rejection, provider CAS/mismatch, validator unavailable, and an end-to-end real-engine guarded execution with persisted approval.
- tests/jobs/test_runner_jobs_protocol_compat.py verifies the three-field Runner payload goes through the guard and rejects caller authority fields.
- tests/jobs/test_p0_09_entry_inventory.py no longer carries the open-bypass xfail; E02 now records the guarded service entry. docs/jobs/p0-09-execution-entry-inventory.{json,md} updated.
- Existing tests that need engine internals use private _execute_s1_core explicitly (test-only); production code never calls it. Full host suite, targeted tests, ruff and check_modules are run before exact-head CI and M1 review.

## 7. Residuals and non-claims

- Not P0-09 completion; not exactly-once; not production Trust Root/key/custody/KMS/HSM/Release; no production Verified; no M1 acceptance until M1 reviews final Head.
- Persisted Task approval remains a file source; approval mutation/revocation coordination beyond the SQLite epoch and pre-claim/pre-intent re-reads is not claimed as atomic with the Task store. No production trust root is implied.
- E03 pipeline/repair/s1_engine.apply_strategy remains a repair-module primitive. Jobs PR audits production call sites and keeps all production S1 entries on execute_s1_job; if M1 requires an engine-issued permit/unforgeability at that layer, open a separate module:repair PR. Legacy E04 and replay E09 are not production S1 execution paths.
- #455 reference model and fcntl test double are not production security evidence; #420 is decision input only.
