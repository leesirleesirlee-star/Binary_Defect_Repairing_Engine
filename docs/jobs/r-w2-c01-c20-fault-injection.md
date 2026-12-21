# R-W2-01 C01–C20 Fault Injection and Recovery Matrix

**Status:** PROPOSED SPECIFICATION ONLY (Wave 6C-3). Not implemented, not executed, not PASS. Runtime crash/concurrency tests remain BLOCKED pending M1 D1–D7 and the implementation of docs/jobs/r-w2-durable-claim-approval-design.md.

**Evidence baseline:** PR #417 head 88f9a2845d38505abcb81987d3ba73cff7e5cac5; main cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0. Current R-W2-01 evidence: 25 rounds / 310 calls / 310 apply_enter / 310 apply_exit / 25 duplicate rounds. Current state is REPRODUCED, not fixed; R-W2-02 bypass remains REPRODUCED.

## 1. State and recovery rules used by all cases

States: READY -> CLAIMED -> APPLY_INTENT_DURABLE -> APPLYING -> OUTCOME_RECORDED -> TERMINAL; exception branches APPLYING -> OUTCOME_UNKNOWN -> QUARANTINED -> authorized human reconciliation. A proven-safe failure may become TERMINAL only when Apply was never entered. Apply is allowed only in APPLYING and only after a durable intent. OUTCOME_UNKNOWN/QUARANTINED fail closed, block VERIFIED/Release, and never auto-retry. TERMINAL replay reads the persisted outcome only (Apply=0).

Each case records: job_id, claim_id, attempt_id, state/state_version/epoch, apply_enter count, apply_exit count, durable intent hash, approval/review binding, strategy/contract/case-set hashes, candidate/manifest hashes, artifact hashes, injection point, recovery decision and timestamps. Missing evidence is INCOMPLETE_EVIDENCE, never PASS.

## 2. C01–C20 matrix

| Case | Injection / scenario | Precondition | Expected state/result (fail-closed) | Apply bound | Observable assertion | Decision dependency | Current status |
|---|---|---|---|---|---|---|---|
| C01 | N=2 identical Job concurrent CLI execute-s1 | valid persisted approval, strategy and Job | one claim wins; one Apply attempt; loser EXECUTION_BUSY or CLAIM_CONFLICT; no duplicate | <=1 | one state/version claim; apply_enter<=1; loser no Apply | D1, D2, D6, D7 | REPRODUCED (310/310 apply, 25/25 duplicate rounds) |
| C02 | N=4/8/16/32 independent processes same Job | same as C01 | same single-winner result at every N | <=1 | apply_enter<=1; duplicate_apply_round_count==0; apply_error==0 | D1, D2, D4, D7 | REPRODUCED (legacy 150/150 and 160/160) |
| C03 | same-process multithreaded execute-s1 | same as C01 | job-scoped durable claim, not only in-process mutex; one Apply | <=1 | concurrent threads observe one claim; per-job lock cross-thread correctness | D2, D4, D7 | NOT_RUN |
| C04 | two different job IDs concurrent | two valid approved Jobs | different Jobs may proceed concurrently; no global serialization requirement | <=1 per Job | both complete or one blocked only by its own state; no cross-job lock exclusion | D2, D7 | NOT_RUN |
| C05 | simultaneous claim CAS submissions | state READY with version/epoch | exactly one CAS commits CLAIMED; all others rejected; no Apply | 0 before claim / <=1 after | state_version advanced once; rejected writers have no Apply | D2, D5, D7 | NOT_RUN |
| C06 | identical request submitted twice sequentially | persisted terminal or in-flight Job | read existing state/outcome; no second Apply | 0 for replay | same job/outcome identity; apply_enter=0 on second request | D2, D6, D7 | NOT_RUN |
| C07 | approval revoked before claim acquisition | persisted approval then revoke | claim rejected; state stays READY/rejected; no Apply | 0 | apply_enter=0; no claim record or claim rejected with approval reason | D1, D2, D6 | NOT_RUN |
| C08 | approval revoked after CLAIMED before Apply intent | claim exists, approval then revoked | per M1 D2 linearization: reject before intent/APPLYING or quarantine if intent ambiguous; no silent Apply | 0 expected | apply_enter=0; revoked decision/audit record; no auto retry | D1, D2, D3 | NOT_RUN |
| C09 | strategy CAS missing/replaced before validation | approval bound to strategy A; CAS tampered | reject before Apply; explicit integrity/approval error | 0 | apply_enter=0; no candidate created | D1, D2 | NOT_RUN on main (PR #414 head has partial test) |
| C10 | strategy bytes replaced after validation before use | immutable strategy bytes verified; external path bytes changed | use already-verified immutable bytes or reject; never re-read mutable path; one Apply max | <=1 | digest of bytes consumed equals approved digest; apply<=1 | D1, D2, D6 | NOT_RUN |
| C11 | crash before CLAIMED commit | READY, injection before CAS/commit | no durable claim; may remain READY/recover only with proof no claim; no Apply | 0 | state proves no CLAIMED; apply_enter=0 | D2, D3, D7 | NOT_RUN |
| C12 | crash after CLAIMED before APPLY_INTENT_DURABLE | durable CLAIMED, no durable intent | recover only with proof no intent; otherwise quarantine; no Apply | 0 | intent hash absent; no apply_enter; recovery record | D2, D3, D7 | NOT_RUN |
| C13 | crash after APPLYING entry, before Apply returns | durable intent + APPLYING, SIGKILL/injected exception | OUTCOME_UNKNOWN -> QUARANTINED if unresolved; no automatic re-run | <=1 | apply_enter<=1; state OUTCOME_UNKNOWN/QUARANTINED; no second apply after restart | D2, D3, D4, D7 | NOT_RUN |
| C14 | crash after Apply returns before OUTCOME_RECORDED/TERMINAL | Apply result exists, result write interrupted | reconcile attempt/candidate/result hashes; if proof incomplete QUARANTINED; never re-Apply | <=1 | outcome not marked terminal without durable proof; no second apply | D3, D4, D7 | NOT_RUN |
| C15 | response lost after COMPLETED/TERMINAL | durable terminal outcome | retry returns same persisted outcome; Apply=0 | 0 | same job/outcome identity; apply_enter=0 | D2, D6, D7 | NOT_RUN |
| C16 | claim/lock acquire timeout | contention or stale lock, no proof of no Apply | EXECUTION_BUSY/fail-closed; no Apply; do not auto-reclaim unknown state | 0 | apply_enter=0; explicit busy/error code; no lease-based re-Apply | D2, D4, D7 | NOT_RUN |
| C17 | lock/state path symlink or traversal | malicious/misplaced storage path | reject path before filesystem use; fail closed | 0 | no write outside store; apply_enter=0; explicit error | D4, D5 | NOT_RUN |
| C18 | state file truncated/corrupt | existing state file damaged | fail closed; no guessing state; no Apply unless valid durable proof permits | 0 | apply_enter=0; explicit corruption error; no auto-repair | D3, D5, D7 | NOT_RUN |
| C19 | epoch rollback/stale writer | old process/epoch tries to commit | CAS reject stale writer; no overwrite; no Apply | 0 | state_version/epoch unchanged; rejected writer has no apply | D2, D5, D7 | NOT_RUN |
| C20 | unknown state field/version | unknown schema/state version | fail closed; no inference or migration; no Apply | 0 | explicit unsupported/unknown error; apply_enter=0 | D5, D7 | NOT_RUN |

## 3. Injection and evidence requirements (test-only)

- Inject SIGKILL/exceptions/delays/corrupt files at: before/after claim CAS, before/after intent persistence, before/after APPLYING entry, after Apply return before result write, after terminal write before response, and during lock/state access. Injection hooks must be test-fixture only and must not become production backdoors.
- Recovery may return a claim to READY/CLAIMED only when durable evidence proves no Apply intent or that the intent attempt never executed. A lock timeout, lease expiry or process death alone is never proof that Apply did not occur.
- OUTCOME_UNKNOWN and QUARANTINED block VERIFIED/Release and require M1/owner-defined authorized reconciliation; reconciliation must record the decision, actor/authority and evidence.
- Each test must record the observability fields above and assert Apply counts; missing proof is INCOMPLETE_EVIDENCE, not PASS. Tests must not use hidden retries or automatic cleanup that masks duplicate Apply.
- No execution or PASS is claimed by this document; all C01–C20 remain not run/blocked until M1 D1–D7 and implementation land.

## 4. Acceptance for future runtime implementation

- All C01–C20 implemented at the appropriate test layer (jobs concurrency/crash harness plus contract tests where D5 adds schema), with negative paths asserting Apply=0 and positive paths Apply<=1.
- R-W2-01 telemetry/concurrency evidence (25 rounds/310 calls/25 duplicate) re-run after implementation must show no duplicate Apply under one claim; R-W2-02 direct-service negative must show Apply=0.
- Exact-head CI test+modules green, module/import boundaries/ruff clean, review and formal approval by the repository process, merged-main rerun; local/CI green is not by itself M1 acceptance or Gate/Release acceptance.
