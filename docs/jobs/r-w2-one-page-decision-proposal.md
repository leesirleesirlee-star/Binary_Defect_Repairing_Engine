# R-W2 one-page decision proposal — service boundary, durable claim, and #414 disposition

> **Status update (2026-12-24, post-merge): #420 remains SUPERSEDED historical decision input — not current authority.** **#455 remains the reference/decision pack** with the R-W2 audit (updated #455 head `f9116c30b695b0410d78deb7c3faeac2bd81c669` at this snapshot; audit links below); M1 **D1–D7 are DECIDED**, reference **#455 comment 7999667354** (2026-12-24; snapshot decision reference **#448 comment 7999704790**), limited to the **minimum Jobs Service Guard**.
>
> **Current implementation (2026-12-24):** **#414 Service Guard** was **APPROVED at exact Head `3ff821bf947681d38a293ec75204ca68c63523ef`** by M1 (**review `6497344569`**, **D-03-EX-04**) and **MERGED as main `1cc213962aca476d564005610f1220860f630579`** at **2026-12-24T14:17:47Z**. **R-W2-01/R-W2-02 are implemented and merged on main** (not branch-only/pending); the historical Head `ee74c2f6` review `6492448066` remains historical. **#414 merge does not close P0-09** (bootstrap residual + GUI writer PR + production Trust Root/IAM remain open). Current main is `dd6bc071ea53e41655a2b101689dbd044362df0a` (after #461 merge).
>
> **M1 decisions (2026-12-24):** **Bootstrap Option B** is accepted only as a **temporary current non-production compatibility mode**; **before P0-09 acceptance and before production** remove the implicit bootstrap (**Option A strict**) / require explicit audited registration or migration (no new JSON approval may become authoritative after cutover). **Post-intent confirmed:** durable intent commit is the authorization linearization point; revoke before intent → Apply=0/no intent; revoke after durable intent is audited and does not cancel the already-authoritative first dispatch; at-most-once dispatch, no auto retry, unknown → OUTCOME_UNKNOWN→QUARANTINED, operator manual_reconcile only; no exactly-once/auto-rollback claim. **GUI writer:** a separate **`module:gui` PR is mandatory before P0-09 acceptance/closure**; GUI writers (`app/tasks.py`, `app/workspaces.py`, `app/api.py`) must call Jobs registration/revocation APIs (or trusted Jobs service), surface errors and cover approve→start, revoke→block, JSON-only edit not authoritative, integrity invalidation and migration; **until that lands, GUI JSON writes are not formal approval/revocation** (operators use Jobs `revoke-approval`; residual stays in the matrix). **#461** was rebased onto `1cc21396` after #414 and **MERGED as main `dd6bc071ea53e41655a2b101689dbd044362df0a`** at **2026-12-24T14:24:20Z**; M1's prior '#461 must rebase' requirement is satisfied. Related: **#354 accepted/closed by M1 at 2026-12-24T14:15:13Z** (comment `8035812683`).
>
> **R-W2-03 (audit-proposed candidate; scope updated per M1):** M1-required **GUI writer residual** / **`module:gui` mandatory before P0-09 acceptance** (label still audit-proposed); GUI writers must call Jobs registration/revocation APIs; until then JSON is not formal approval/revocation.
>
> **#455 R-W2 audit references (updated #455 head `f9116c30` at this snapshot; links target the #455 branch):** [docs/jobs/RW2_REQUIREMENTS_TRACEABILITY.md](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/design/jobs-rw2-durable-claim-boundary/docs/jobs/RW2_REQUIREMENTS_TRACEABILITY.md), [docs/jobs/RW2_IMPLEMENTATION_TASK_BOOK.md](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/design/jobs-rw2-durable-claim-boundary/docs/jobs/RW2_IMPLEMENTATION_TASK_BOOK.md), [docs/jobs/RW2_M1_REVIEW_PACK_2026-12-24.md](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/design/jobs-rw2-durable-claim-boundary/docs/jobs/RW2_M1_REVIEW_PACK_2026-12-24.md), and [PR #455](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/455).
>
> **M1 disposition requested on #420:** confirm superseded / closure (this document does not close, merge, approve or comment; Lead handles the PR comment). **No acceptance, exactly-once, Trust Root or Release claim** is made; **no P0-09 closure**; no claim of R1/#395 D4 completion.
>
> The 2026-12-22 proposal below is preserved unchanged as historical decision input; read it with the #455 decision pack and the M1 decision above.

Status: **PROPOSED FOR M1/M4 DECISION (2026-12-22)**. No runtime code, schema, migration, policy or production behavior is changed by this document. M2 does not decide D1–D7 and does not claim P0-09 completion.

Scope: **R-W2-01** (concurrent/direct execute-s1 can duplicate Apply; no job-level durable claim/idempotency) and **R-W2-02** (direct `pipeline.jobs.s1_service.execute_s1_job()` can bypass persisted approval). Evidence: #414 head `0028c38d52dae7a6b8b07e7df403fbc73a83a519`; #455 reference model and D1–D7 pack; Wave5 evidence (#417); R-W2-01 25/25 duplicate rounds; R-W2-02 direct service call apply_enter=1; #414 protects only the CLI boundary.

## Answers to the seven questions in #414

**Q1 — service boundary (A+C).** Recommend **A+C**: the public Jobs service is the only execution entry. `execute_s1_job` becomes a protected service (or a private implementation behind a single public wrapper) that requires a validated persisted approval/capability; engine/Apply primitives are not public. CLI/GUI/runner call only this entry. Test/research callers use an explicit test-only/non-production API that production code cannot import. No caller-supplied `approved=true` boolean, TrustContext or engine payload.

**Q2 — state machine and linearization.** Accept `READY -> CLAIMED -> APPLY_INTENT_DURABLE -> APPLYING -> OUTCOME_RECORDED -> TERMINAL`. The linearization point is durable `APPLY_INTENT_DURABLE`. Approval is validated at claim and revalidated immediately before durable intent, bound to job/request/binary/contract/case/strategy/approval version/revocation epoch. Revocation before intent blocks Apply; after durable intent there is no auto rollback or auto retry. Unknown/ambiguous outcomes follow Q3.

**Q3 — unknown after APPLYING.** APPLYING crash/timeout/storage ambiguity -> `OUTCOME_UNKNOWN -> QUARANTINED`; no automatic retry/replay. Only explicitly authorized human reconciliation (actor, resolution, evidence, audit) may move to TERMINAL. No exactly-once claim; semantics are at-most-once attempt plus ambiguous-outcome quarantine.

**Q4 — lease/fencing.** Use a monotonic **fencing token** (initial claim=1, increment on reclaim) plus version CAS. A lease applies only to `CLAIMED` with no durable intent; lease expiry only releases that state for a new attempt. `APPLYING`/`OUTCOME_UNKNOWN`/`QUARANTINED` are never auto-reclaimed or replayed. Stale workers are rejected by version/fencing token; clock rollback does not produce a duplicate claim.

**Q5 — storage/schema.** Recommend a durable atomic DB transaction or verified compare-and-swap with `UNIQUE(job_id)`. If current Job persistence cannot provide it, first a minimal `module:contract` schema/interface PR (new versioned record; no silent V1 change), then a `module:jobs` adapter. Replay/read paths use only the persisted outcome. Make execution epoch/fencing fields explicit and define migration/backward compatibility. M1 decides D2/D3/D7.

**Q6 — non-production callers.** Migrate research/benchmark/legacy direct callers to an explicit test-only/non-production API (separate module/import boundary; production cannot import it), or reject public direct execution. After migration, public execution is only through service authorization; no permanent production test hook.

**Q7 — #414 disposition.** Recommend **hold #414**: do not merge it as P0-09 closure and do not grow it into a big stack. After M1/M4 agree direction: (1) a small `module:jobs` R-W2-02 service-guard PR (stacked on #414 or independent), (2) a small durable claim/intent PR (R-W2-01), (3) recovery/quarantine tests and exposure, one minimal PR at a time. If M1 chooses to land #414 incrementally, it is acceptable only as an explicitly non-closing CLI-boundary increment with R-W2-01/02 and P0-09 kept OPEN.

## Minimal R-W2-02 service-layer protection (proposal only)

- **Protected entry:** `execute_s1_job` (or a new `execute_authorized_s1_job`) validates the persisted approval and bindings itself. The CLI may keep its precheck, but it cannot be the only check.
- **Capability design (preferred if A+C):** a server-issued immutable grant/execution context produced only by `execution_approval` after validation; the internal `_execute_s1_after_authorization` primitive is not exported; no caller `approved` boolean or TrustContext JSON.
- **Test-only API:** an explicit non-production test factory/context for research/benchmark tests; production import boundaries forbid it; callers cannot self-mint a grant from request data.
- **Tests:** direct Python call with missing/revoked/mismatched approval fails with Apply=0; CLI and service paths share validation; existing CLI/runner compatibility tests updated; authorized paths unchanged.
- **Estimated files:** `pipeline/jobs/s1_service.py`, `pipeline/jobs/execution_approval.py`, `pipeline/jobs/__main__.py`, `tests/jobs/*`, `docs/jobs/*` — module:jobs only. Not implemented until M1/M4 agree direction.

## Proposed decision sequence

1. M1/M4 confirm Q1 (A+C), Q2–Q4 semantics, Q5 storage approach, Q6 caller migration, Q7 #414 handling.
2. M2 implements one small `module:jobs` PR at a time; each exact-head CI and non-author Code Owner review; no big stack.
3. Only after durable claim/intent implementation and tests, update P0-09. Real Apply fault injection only on M1 written authorization under D6/D7.

## References

- #414 (CLI-boundary persisted approval PR; R-W2-01/02 remain open); #420 (this one-page proposal); #455 (non-production reference model, crash-window analysis, D1–D7 decision pack); #417 (Wave5 evidence); #405 ADR-0019 (not effective, not authorization).
