# R-W2 M1 D1–D7 decision pack (M2 preparation; WAIT_M1_DECISION)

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

> **Post-decision status addendum (2026-12-24).** M1 **D1–D7 are DECIDED** — reference **#455 comment 7999667354**; snapshot decision reference **#448 comment 7999704790**. Scope is limited to the **minimum Jobs Service Guard**; this is **not** production Trust Root, production key, Release, exactly-once, or P0-09 acceptance. Current implementation: **#414 Service Guard** Head `5db5ab71016564a56c2bea99f5ec5724c959d808` (base main `4263e242be7c7a8a7ded3658debcb56c81701d6f`), exact CI run **51387405213** success, **0 formal reviews**, **M1 review pending**; the submitted D1–D7 implementation does **not** equal acceptance. **#448 snapshot** is implemented and pending review. **#455 remains the reference/decision pack**; **#420 is historical decision input**, superseded by the #455 decision (+ M1 decision), not current authority. No claim of R1/#395 D4 completion. See `docs/jobs/RW2_DECISION_STATUS_2026-12-24.md`.
>
> The pre-decision text below is preserved unchanged as the historical record (2026-12-22/23). Where it says WAIT_M1_DECISION or that decisions are pending, read it with this addendum.

Status: **WAIT_M1_DECISION**. M2 does not answer these decisions. The reference model parameterizes the choices below for non-execution simulation; defaults are conservative reference behavior, not approved policy. No production service authorization, durable claim, or real Apply fault injection is enabled.

## Primary decision table — latest task-book definitions (2026-12-22)

| ID | Decision needed | Options (non-exhaustive) | M2 reference recommendation | If deferred / not chosen | Related evidence/tests |
|---|---|---|---|---|---|
| D1 | Authoritative approval source and verification interface | (a) signed approval from a trusted Provider/TrustContext bound to job/request/binary/contract/case/strategy/approval version/revocation epoch; (b) caller-supplied JSON/CLI approval only; (c) approval boolean | Use a trusted authorization provider (TrustContext) whose decision binds all lineage digests and approval version/revocation epoch; never accept caller-supplied approved=true or TrustContext from JSON. Production trust root/P0-10 remains Owner/M1 work. | Caller-controlled or stale approval can authorize Apply; CLI approval cannot protect direct service calls. | authorization_binding_mismatch, approval revoke races, boundary tests; OLD refs #414/#455 |
| D2 | Claim uniqueness / single-writer boundary | (a) durable database UNIQUE(job_id) + transactional CAS; (b) filesystem lock; (c) in-process lock only | Durable unique constraint per Job + atomic CAS version; in-process locks are not cross-process safety. Only one claim/attempt can own a Job; duplicate requests return current state/conflict or existing outcome; no second executor call. | Concurrent direct service calls can duplicate Apply; no service-level guarantee. | concurrent N=2..32 x5; claim_conflict/claim_held; CAS tamper; paused worker |
| D3 | Apply intent durability and fencing token | (a) persist intent + monotonic fencing token before any executor call; (b) linearize only at executor invocation; (c) no durable intent | Persist APPLY_INTENT_DURABLE with binding digest, operation/idempotency key and fencing_token before executor invocation. Failed intent write never executes. Every later write/recovery checks fencing token and version; old worker cannot advance. | Without durable intent, crash-after-Apply cannot be distinguished from no Apply; no exactly-once argument possible. | fencing_token in intent; store failure at intent/applying; paused worker resume; CAS checks |
| D4 | Executor idempotency strategy | (a) executor accepts idempotency_key and supports safe lookup/retry; (b) executor is not idempotent, treat as at-most-once attempt; (c) auto retry | Do not assume idempotency until the chosen engine provides an operation-id lookup/dedup proof. Persist operation_id/idempotency_key in intent; default at-most-once dispatch + ambiguous-outcome quarantine; no auto retry. | Retry can duplicate side effects; claiming exactly-once without engine proof is invalid. | executor unknown/raising; no_auto_retry; manual reconcile only; duplicate requests no re-execution |
| D5 | Approval revoke/change race and revalidation point | (a) validate at claim only; (b) validate at claim + immediately before durable intent; (c) additional pre-apply checkpoint | Validate at claim and revalidate before the durable intent write (linearization); revocation before intent blocks Apply; revocation after linearization does not auto-rollback; define quarantine/manual handling. Binding digest changes invalidate old claims. | Revocation window depends on chosen point; policy switch demonstrates claim-only vs pre-intent behavior without claiming production choice. | approval revoke at pre-intent; policy switch test; binding change invalidation |
| D6 | Crash recovery semantics | (a) release only expired CLAIMED without intent; quarantine post-intent; (b) auto-retry APPLYING; (c) infer success from temp files | Conservative default: lease expiry releases only CLAIMED with no durable intent; APPLYING/OUTCOME_UNKNOWN/QUARANTINED never auto-replayed; clock rollback never enables duplicate claim; crash after intent quarantines. | Auto replay risks duplicate side effects; lease expiry only proves ownership loss, not absence of side effects. | exhaustive crash-window tests (all CRASH_POINTS); clock rollback; store failures |
| D7 | Manual recovery, audit and unlock conditions | (a) explicit authorized manual_reconcile with actor/resolution/evidence to TERMINAL; (b) automatic compensation; (c) manual edit of state files | Only explicit manual reconciliation from OUTCOME_UNKNOWN/QUARANTINED to TERMINAL, recording actor, resolution and audit fields; define required evidence, approver role and unlock conditions. No automatic resolution; no state-file editing. | Unknown side effects never close; unresolved quarantine blocks Job finalization. | manual_reconcile tests; rejected reconcile for non-quarantine; audit fields |

## Crosswalk to the earlier #455 dimension labels (2026-12-22)

The previous version of this pack used a different seven-dimension split. To avoid ambiguity, the task-book D1–D7 above is primary; mapping:

| Earlier dimension | Maps to |
|---|---|
| Earlier D1 execution lock / single-writer boundary | D2 (and D1 for approval authority) |
| Earlier D2 approval revalidation point | D5 |
| Earlier D3 claim ownership / duplicate request semantics | D2 |
| Earlier D4 durable intent and linearization point | D3 |
| Earlier D5 crash-after-apply unknown / quarantine / human reconciliation | D6 and D7 |
| Earlier D6 expiry / lease / worker recovery and no auto replay | D6 |
| Earlier D7 persistent record schema / migration / compatibility | D2/D3 storage choices; schema adapter remains open |

## Open questions to M1

1. Which trusted approval source/verification interface is authoritative (D1), and which TrustContext/Provider/key provenance is required? P0-10 production trust root remains Owner/M1 work.
2. Which durable store/unique constraint/transaction mechanism is authoritative (D2), and what is the migration/backward compatibility rule for existing persisted Jobs?
3. Must intent + fencing token be persisted in the same transaction as the claim transition (D3), and what exact fencing token/operation id does the engine accept?
4. Does the chosen engine support idempotency-key lookup/dedup (D4), or must the system stay at-most-once dispatch + quarantine?
5. Which approval checkpoint(s) are mandatory (D5), and what happens when revocation/change lands after durable intent?
6. Which crash states are auto-recoverable vs quarantine-only (D6), and who/what is authorized to perform manual reconciliation with which audit evidence (D7)?

## Not claimed

- The model now includes versioned serialization/restart/storage-conformance tests (mock JSON-file store only); this does not implement production persistence, migration, or process-kill fault injection. D2/D3/D7 remain open and must define the production conformance suite/transaction boundaries.
- No M1 decision is made or implied by this pack.
- No production service authorization, durable claim, or Apply recovery is implemented.
- No real Apply fault injection, no exactly-once guarantee, no P0-09 completion or release/VERIFIED claim.
- #414 remains the CLI-layer approval PR; direct execute_s1_job still bypasses CLI and is unchanged by this design PR.

## Structured decision mapping (2026-12-23b; options A/B/C, impact, minimal implementation, tests, rollback, default fail-closed)

### D1 — Authoritative approval source / verification interface
- Options: **A** trusted authorization provider/TrustContext bound to job/request/binary/contract/case/strategy/approval version/revocation epoch; **B** caller-supplied JSON/CLI approval; **C** caller approval boolean.
- Security impact: B/C allow caller-controlled or stale approval to authorize Apply and cannot protect direct service calls; A requires P0-10 Trust Root/PolicyApproval key custody and revocation state.
- Minimal implementation: service-owned TrustContext boundary + signed/authoritative decision; no caller-supplied approved=true or JSON TrustContext.
- Tests: authorization_binding_mismatch, cross-job/policy/environment replay, approval revoke/version/epoch mismatch, missing/unknown/revoked key -> fail closed.
- Rollback/failure: invalid/unavailable authorization provider fails closed (no claim); approval change/revocation invalidates old claims.
- If undecided: fail closed; CLI-only approval never treated as service-layer authorization (#414/R-W2-02 open).

### D2 — Claim uniqueness / single-writer boundary
- Options: **A** durable DB UNIQUE(job_id) + transactional CAS; **B** filesystem lock; **C** in-process lock only.
- Security impact: C cannot protect cross-process/service duplicates; B has host/FS failure and portability limits; A is recommended contract.
- Minimal implementation: unique job constraint + atomic CAS version/fencing, duplicate request returns current outcome/conflict.
- Tests: concurrent N=2..32, two independent processes, stale version, crash/restart, failure injection, transaction rollback, corruption fail-closed.
- Rollback/failure: CAS/commit failure leaves old record; no partial claim; retry observes current record; no second executor call.
- If undecided: fail closed; no auto-retry/duplicate claim; storage conformance suite applies (tests/jobs/test_rw2_storage_conformance.py, test_rw2_multiprocess_conformance.py).

### D3 — Apply intent durability and fencing token
- Options: **A** persist APPLY_INTENT_DURABLE + monotonic fencing token before executor; **B** linearize only at executor invocation; **C** no durable intent.
- Security impact: B/C make crash-after-Apply indistinguishable from no Apply and prevent safe recovery; A is linearization point.
- Minimal implementation: atomic claim/intent record with intent_sha256, operation/idempotency key, binding, approval binding, fencing token; every write checks token/version.
- Tests: intent write failure never executes; crash before/after intent; paused worker resume; stale token rejected; restart rebuilds from durable files.
- Rollback/failure: failed intent write -> no executor; post-intent failure -> OUTCOME_UNKNOWN/QUARANTINED, never auto-retry.
- If undecided: fail closed; no executor before durable intent; no exactly-once claim.

### D4 — Executor idempotency strategy
- Options: **A** executor supports idempotency key lookup/dedup with proof; **B** executor non-idempotent, at-most-once attempt; **C** auto retry.
- Security impact: C can duplicate side effects; A requires engine operation-id/dedup proof; B is safe default but leaves ambiguous outcomes.
- Minimal implementation: persist operation_id/idempotency_key in intent; default at-most-once dispatch + OUTCOME_UNKNOWN/QUARANTINED.
- Tests: unknown/raising executor, duplicate requests, crash windows, no auto retry, manual reconcile only.
- Rollback/failure: ambiguous outcome -> quarantine; no automatic compensation/replay without M1 decision.
- If undecided: B + quarantine.

### D5 — Approval revoke/change race and revalidation point
- Options: **A** validate at claim only; **B** validate at claim + immediately before durable intent; **C** additional pre-apply checkpoint.
- Security impact: A leaves revocation window before intent; C narrows window but needs extra durable protocol; B recommended.
- Minimal implementation: revalidate before durable intent; bind approval version/revocation epoch and lineage digests; revocation before intent blocks Apply.
- Tests: revoke at pre-intent, claim-only vs pre-intent policy switch, binding change invalidates claim, revocation after linearization does not auto-rollback.
- Rollback/failure: revocation before intent -> no Apply; after intent -> quarantine/manual policy, no auto-rollback.
- If undecided: fail closed at claim and pre-intent.

### D6 — Crash recovery semantics
- Options: **A** release only expired CLAIMED without intent; quarantine post-intent; **B** auto-retry APPLYING; **C** infer success from temp files.
- Security impact: B/C can duplicate Apply or claim success without evidence; A is conservative.
- Minimal implementation: lease expiry releases only no-intent CLAIMED; APPLYING/OUTCOME_UNKNOWN/QUARANTINED never auto-replayed; clock rollback never enables duplicate claim; restart reads durable records.
- Tests: all 16 CRASH_POINTS, restart/process crash, lease expiry, clock rollback, store failures, fsync/rename order.
- Rollback/failure: no automatic replay; corrupted/incomplete records fail closed; manual reconciliation for in-doubt.
- If undecided: A/quarantine.

### D7 — Manual recovery, audit and unlock conditions
- Options: **A** explicit authorized manual_reconcile with actor/resolution/evidence to TERMINAL; **B** automatic compensation; **C** manual edit of state files.
- Security impact: B can hide ambiguity/duplicate side effects; C bypasses audit and immutability; A keeps evidence.
- Minimal implementation: manual_reconcile only from OUTCOME_UNKNOWN/QUARANTINED; record actor, resolution, evidence digest, audit timestamp; role/approver defined by M1.
- Tests: rejected reconcile for non-quarantine, missing actor/evidence, unauthorized actor, audit fields preserved, no state-file editing.
- Rollback/failure: failed reconcile leaves quarantined; no automatic unlock; unresolved quarantine blocks Job finalization.
- If undecided: A only; quarantine remains blocking; no automatic unlock.

**Still WAIT_M1_DECISION:** none of these options is selected or implemented as production policy. The reference model is non-production; #414 remains CLI-only and R-W2-01/R-W2-02 remain open.

## Executable decision matrix (2026-12-23c; Owner = M1/Owner, must be decided in writing)

| ID | Decision | Options A/B/C | Security impact | Minimum implementation | Required tests | Rollback / failure | Undecided fail-closed | Owner |
|---|---|---|---|---|---|---|---|---|
| D1 | Authoritative approval source/interface | A trusted TrustContext bound to full lineage/version/revocation; B caller JSON/CLI; C approval boolean | B/C allow caller/stale approval to authorize Apply | Service-owned TrustContext + P0-10 key/revocation state; no caller approved=true | missing/unknown/revoked/expired key; cross-job/policy/env replay; approval version/epoch mismatch | revocation/unknown provider blocks claim; no fallback | fail closed; CLI approval never treated as service authorization | M1 + Owner |
| D2 | Claim uniqueness/single writer | A durable UNIQUE(job)+transactional CAS; B filesystem lock; C in-process lock | C cannot stop cross-process duplicates; B host/FS limits | unique job constraint + atomic CAS/version/fencing | concurrent N=2..32, two-process create/CAS/submit, stale version, store failure/rollback | CAS/commit failure leaves old record; no partial claim | fail closed; storage conformance suite mandatory | M1 + Owner |
| D3 | Intent durability/fencing | A durable APPLY_INTENT_DURABLE + monotonic token before executor; B linearize at executor; C no durable intent | B/C make crash-after-Apply ambiguous/unsafe | atomic intent record with operation/idempotency/binding/fencing; all writes check version/token | intent failure no executor; crash before/after intent; paused worker; restart | failed intent -> no Apply; post-intent -> quarantine, no auto retry | fail closed; no executor before durable intent | M1 + Owner |
| D4 | Executor idempotency | A engine idempotency lookup/dedup proof; B at-most-once attempt; C auto retry | C can duplicate side effects | persist operation/idempotency key; default B + quarantine | unknown/raising executor, duplicate request, crash windows, no auto retry | ambiguous -> quarantine; no auto compensation | B + quarantine; no exactly-once claim | M1 + Owner |
| D5 | Approval revoke/change revalidation | A claim only; B claim + pre-intent; C extra pre-Apply | A leaves revocation window; C needs extra durable protocol | revalidate before intent; bind version/revocation epoch/lineage | revoke at pre-intent; claim-only vs pre-intent policy switch; binding change | revocation before intent blocks; after intent no auto-rollback | fail closed at claim and pre-intent | M1 + Owner |
| D6 | Crash recovery | A release only expired CLAIMED without intent, quarantine post-intent; B retry APPLYING; C infer from temp | B/C can duplicate Apply or claim false success | lease expiry only no-intent CLAIMED; post-intent quarantine; clock rollback shielded | all 16 CRASH_POINTS, restart, process crash, lease expiry, store failure | no auto replay; corruption fail-closed; manual reconciliation only | A/quarantine | M1 + Owner |
| D7 | Manual recovery/audit | A explicit authorized reconcile with actor/resolution/evidence; B auto compensation; C edit state files | B hides ambiguity; C bypasses audit | manual_reconcile only from OUTCOME_UNKNOWN/QUARANTINED; record audit fields | reject non-quarantine/unauthorized/missing actor/evidence; audit preserved | failed reconcile stays quarantined; unresolved blocks finalization | A only; no auto unlock | M1 + Owner |

See RW2_EXECUTION_ENTRY_INVENTORY.md and RW2_BYPASS_TEST_PLAN.md for the #414/#420/#422/#455 service-boundary preparation. No production code/Apply is changed in this round; M1 D1–D7 remain WAIT_M1_DECISION.


## Wave 2A post-decision addendum (2026-12-24)

- **D1–D7 DECIDED** for the minimum Jobs Service Guard (#455 comment 7999667354; snapshot reference #448 comment 7999704790). Historical pre-decision text above is retained; references below update the implementation snapshot.
- **#414 current Head:** `3ff821bf947681d38a293ec75204ca68c63523ef`, base main `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7`; CI `51591004747` test+modules success; tests/jobs 252 (AUTH-04 25, audit 109); M1 review pending; not merged. Live main `3e85fa1c` has no #414 guard; R-W2-01/R-W2-02 open on main, implemented on #414 branch.
- **R-W2-03 candidate:** audit-proposed GUI/API Task JSON writers + bootstrap authority consistency; pending M1 naming/definition (not part of D1–D7 minimum).
- **Reference alignment:** `manual_reconcile` requires `evidence_digest` (64-hex; `reconcile_evidence_required`/`reconcile_evidence_invalid`); D1–D7 conservative defaults pinned; reference remains non-production (`REFERENCE_MODEL_ONLY = True`).
- See `RW2_REQUIREMENTS_TRACEABILITY.md`, `RW2_RACE_TIMELINE_MATRIX.md`, `RW2_IMPLEMENTATION_TASK_BOOK.md`, `RW2_AUTH04_ADVERSARIAL_AUDIT.md`, `RW2_M1_REVIEW_PACK_2026-12-24.md`. No exactly-once/P0-09/Trust Root/Release claim.


## Wave 2A post-merge addendum (2026-12-24, later snapshot)

**Current truth supersedes pre-merge notes above; historical text retained.** #414 APPROVED exact Head 3ff821bf (review 6497344569, D-03-EX-04 under #459) and MERGED as main 1cc21396 at 2026-12-24T14:17:47Z; AUTH-04 accepted; main now guarded; R-W2-01/R-W2-02 merged/implemented on main; #414 merge does not close P0-09 (#461 must rebase). M1 decisions: Bootstrap Option B temporary current non-production compatibility mode only; before P0-09 acceptance/production remove implicit bootstrap (Option A strict) + explicit audited registration/migration; audit source=legacy_bootstrap, record/binding/revision, follow-up actor/evidence; no new JSON approval authoritative after cutover. Post-intent policy confirmed exactly AUTH-04-B. module:gui PR mandatory before P0-09 acceptance/closure (app writers call Jobs APIs; approve->start, revoke->block, JSON-only not authoritative, integrity invalidation, migration; operators use Jobs revoke-approval until then). R-W2-03 label remains audit-proposed candidate; scope now M1-required residual. T1 required before P0-09 acceptance/production; T2 mandatory before P0-09 acceptance/closure; T3/T5 conditional; T4 post-merge revalidation executed for main 1cc21396. #354 accepted/closed 2026-12-24T14:15:13Z comment 8035812683; open issues 27.

## Wave 2A follow-up addendum (2026-12-24): main advanced to dd6bc071 (#461 merged after #414)

**Current truth: live main is now dd6bc071ea53e41655a2b101689dbd044362df0a at 2026-12-24T14:24:20Z.** #461 (head d409f76c792dbb0a63b56799d1c155840cfde35d) was rebased onto 1cc21396 and merged after #414 as dd6bc071; it adds the Jobs auto-contract successor (pipeline/jobs/auto_contract.py, admission/CLI changes, docs/jobs/JOBS_SUCCESSOR_PARITY_MATRIX.md, tests) without changing the #414 Service Guard/AUTH-04 facts. Prior statements that "#461 must rebase" are historical (retained above); #461 is now rebased/merged. Main still contains the #414 guard; R-W2-01/R-W2-02 remain merged/implemented on main; #414 approval (review 6497344569, D-03-EX-04 under #459, AUTH-04 accepted), R-W2-03 label candidate / scope M1-required residual, Bootstrap Option B temporary non-production only / Option A required before P0-09 acceptance/production, module:gui mandatory before P0-09 acceptance/closure, T1 required/T2 mandatory/T3,T5 conditional, and T4 post-merge revalidation refreshed for dd6bc071 are unchanged. #414 and #461 merges do not close P0-09. Program context: open PRs 72, P0 36, open issues 27. #455 is rebased onto dd6bc071; prior heads 37fbe7a (CI run 51604018729), f9116c3 (CI run 51601152266 green), and a168c6f6 are preserved in backup branches. New head CI must run; no exactly-once/P0-09/Trust Root/Release claim.
