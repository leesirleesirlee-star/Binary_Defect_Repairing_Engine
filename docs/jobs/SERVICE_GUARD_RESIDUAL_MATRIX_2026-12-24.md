# Jobs Service Guard — Residual Matrix (A414, 2026-12-24; AUTH-04 rework)

Status: **implementation/audit evidence only; not approval, acceptance, or P0-09 closure.** This matrix updates the AUTH-04/A414-01 status on the #414 branch rebased onto main `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7`, replacing the `ee74c2f6` block status for this branch. Historical `5db5ab71`/`0c69af42` evidence remains in [SERVICE_GUARD_INDEPENDENT_AUDIT.md](SERVICE_GUARD_INDEPENDENT_AUDIT.md) and in git history; M1 review `6492448066` remains the blocking review of `ee74c2f6`. New Head status: **IMPLEMENTED — PENDING M1 RE-REVIEW**. No row below is asserted as fully accepted except the explicit M1 dispositions quoted from review `6492448066`.

**Non-claims:** no P0-09 closure; no exactly-once; no production Trust Root, signing/key custody, production approval, Release, or production Verified claim. SQLite triggers are API invariants under the accepted trusted-host/OS-account boundary, not host/root tamper protection. GUI/API Task approval writers outside module:jobs remain unchanged; legacy unregistered bootstrap and post-intent policy are submitted for M1 confirmation.

## 1. Legend

| Field | Meaning |
|---|---|
| `classification` | `implementation_defect_fixed` — defect found earlier and fixed/verified on the new Head; `trust_boundary_residual` — current non-production trust-boundary limitation; `environment_risk` — fail-closed availability/coverage/operational risk; `theoretical_limit` — inherent at-most-once / non-atomic side-effect / rollback limit. |
| `R-1..R-14` | Audit residual ID from the audit document. |
| `FIX-01..06` | Previously fixed implementation defects (DEFECT-1..4 / OBS-1..2), re-verified on the new Head. |
| `m1_decision` | M1 review `6492448066` disposition or pending new-Head review. |

## 2. A414 rows

Only A414-01..A414-04 are approved residual IDs. At-most-once/exactly-once and no-rollback limits (R-3/R-4) and environment risks (R-8/R-12/R-13/R-14) remain separate R-* rows without A414 IDs.

| ID | Residual | classification | status on new Head | R mapping | evidence/tests | M1 disposition / next gate |
|---|---|---|---|---|---|---|
| **A414-01** | **AUTH-04 approval/revocation state vs durable intent atomic window.** | `implementation_defect_fixed` | `IMPLEMENTED_PENDING_M1_REREVIEW` | R-1 | SQLite `approvals` is authoritative; `approvals.status` + `approval_epochs` + `revoked_approvals` history commit in one `BEGIN IMMEDIATE` with intent; `register_approval`, `acquire`, `record_intent`, `revoke` in `service_guard_store.py`/`service_guard.py`. AUTH-04-A formal revoke after pre-intent revalidation before `record_intent` → **Apply=0**, PREPARED, no intent/APPLYING. AUTH-04-B intent-first → revoke after durable intent audited, Apply=1 once/TERMINAL, retry denied; uncertain result QUARANTINED. AUTH-04-G two-process deterministic orders. Old raw JSON Apply=1 reproduction preserved as historical evidence in `tests/jobs/historical_service_guard_auth04_file_replacement.py` (not collected, not remediation PASS). | M1 review `6492448066` required atomic/linearizable fix and re-run at new Head. Pending new-Head re-review. Bootstrap/JSON semantics in `APPROVAL_AUTHORITY_MODEL.md` pending M1 confirmation. |
| **A414-02** | Issuer unsigned/unattributed persisted Task/operator JSON file; no signature/trust root. | `trust_boundary_residual` | `ACCEPTED_NON_PRODUCTION_BY_M1_6492448066` | R-2, R-10 | Provider validates canonical approval via public CLI; issuer attribution is not authentication; operator authorization file trusted host input. Tests G11/G12/G14 and entry graph. | **M1 review `6492448066`:** accepted only within current non-production host-file trust boundary; not authentication, not production trust root; production requires P0-10 signing/key/IAM. |
| **A414-03** | Raw SQLite writer/DROP trigger outside Store API. | `trust_boundary_residual` | `ACCEPTED_NON_PRODUCTION_BY_M1_6492448066` | R-6 | Store API + required v2 tables/columns/indexes/triggers fail closed on missing objects; raw writer outside boundary. New approvals triggers are immutable/transition/no-delete invariants. | **M1 review `6492448066`:** accepted only for trusted-host/OS-account boundary; production needs external DB/OS protections; consider `PRAGMA recursive_triggers=ON`/documented limit. |
| **A414-04** | E03 engine primitive/private core direct import. | `trust_boundary_residual` | `ACCEPTED_NON_PRODUCTION_BY_M1_6492448066` | R-5, R-11 | Entry graph static/runtime tests (12); all production entries remain on `execute_s1_job`; E03/E04/E09 not production S1 paths. | **M1 review `6492448066`:** accepted as internal host-code surface only; product exposure needs separate module:repair permit/unforgeability PR. |

## 3. Accepted trust-boundary / theoretical / environment rows (M1 dispositions quoted)

| Row(s) | Residual | status / M1 disposition |
|---|---|---|
| **R-3/R-4** | at-most-once dispatch; post-intent side effects cannot be rolled back; uncertain outcomes quarantine/manual reconcile. | **Accepted for current non-production by M1 review `6492448066`:** at-most-once + quarantine + authorized manual reconcile; no exactly-once/auto-rollback claim. AUTH-04-B policy: durable intent is the linearization point; post-intent revoke does not cancel the first authorized dispatch and never permits a second dispatch; uncertain result → QUARANTINED. |
| **R-8/R-12/R-13/R-14** | OBS-3 first-open contention availability; crash/fault-injection coverage limits; trigger/inventory drift; permission side-effect cleanup. | **Accepted as fail-closed/availability/coverage/documentation/permission residuals for current non-production by M1 review `6492448066`**; production requires more fault injection/resource/cleanup verification; inventory cleanup documented. |
| **R-1** | Historical file-vs-SQLite non-atomicity. | Mapped to A414-01; addressed by SQLite approval authority on the new Head, pending M1 re-review. Legacy bootstrap only when no approvals rows exist (pending M1 confirmation). |
| **R-2/R-6/R-10/R-11** | Mapped to A414-02/A414-03/A414-04; see §2. | M1 dispositions in §2. |

## 4. Fixed defects re-verification on new Head

| ID | Defect | New-Head re-verification | M1 gate |
|---|---|---|---|
| **FIX-01** | DEFECT-1: recovery before authorization quarantined active post-intent claims. | All existing G01/crash regression tests pass on new Head; recovery still gated after authorization/binding validation. | Pending M1 acceptance at new Head. |
| **FIX-02** | DEFECT-2/OBS-4: single-latest revocation target allowed resurrection and denied fresh same-binding records. | Exact-record history and `approvals` status/no-resurrection tested by G05 + AUTH-04-C/D/E (old/superseded rejected, new digest allowed). | Pending M1 acceptance at new Head. |
| **FIX-03** | DEFECT-3: dropped triggers accepted on reopen. | Required v2 schema objects include claims/audit/approvals triggers and unique active-approval index; missing-object/migration tests fail closed. | Pending M1 acceptance at new Head. |
| **FIX-04** | DEFECT-4: malformed executor result escaped quarantine. | Crash matrix tests pass; malformed/non-completed results route to OUTCOME_UNKNOWN/QUARANTINED. | Pending M1 acceptance at new Head. |
| **FIX-05** | OBS-1 embedded intent identity not cross-checked. | G09 + approval_revision checks pass; mismatched identity rejected before intent. | Pending M1 acceptance at new Head. |
| **FIX-06** | OBS-2 provider strategy/request binding not cross-checked. | G13 + provider binding mismatch tests pass; SQLite register re-checks approved/binding identity. | Pending M1 acceptance at new Head. |

## 5. AUTH-04 verification (new Head: implemented, pending M1 re-review)

- **Old evidence (preserved):** `ee74c2f6` / earlier `0c69af42` raw Task JSON replacement after pre-intent revalidation produced Apply=1 and TERMINAL. It is preserved in `tests/jobs/historical_service_guard_auth04_file_replacement.py` (non-collected historical archival module, not a remediation PASS) and in git history; it is not treated as an acceptable residual.
- **New authoritative behavior:** SQLite `approvals` + revocation epoch/history is checked in the same transaction as durable intent. Formal revocation committed before intent blocks Apply=0 with no side effects (AUTH-04-A); revoke after intent is audited and does not cancel the already durable first dispatch, with no second dispatch (AUTH-04-B). Details and bootstrap decision questions are in [APPROVAL_AUTHORITY_MODEL.md](APPROVAL_AUTHORITY_MODEL.md).
- **AUTH-04 test matrix:** `tests/jobs/test_service_guard_auth04_atomic.py` — 23 tests: A (revoke-before-intent), B (intent-first dispatch/quarantine), C (revoked retry), D (new record supersedes old), E (no resurrection), F (v1→v2 migration, missing schema objects, future version, corrupt approval JSON/digest), G (two-process deterministic revoke-vs-intent both orders), H (expired/epoch/revision mismatch), plus JSON-independence tests.
- **Scope note:** new Head modifies module:jobs only (store/guard/tests/docs). app/gui/ai/script approval writers remain unchanged; registration at GUI/API write time is a follow-up requiring separate authorization. This is a non-production implementation, not P0-09/known production acceptance.
- **Final review package:** [AUTH04_FINAL_REVIEW](AUTH04_FINAL_REVIEW/IMPLEMENTATION_SUMMARY.md) (implementation summary, authority state machine, transaction linearization, migration/rollback evidence, concurrency and negative matrices, residual risk matrix, bootstrap/post-intent/GUI writer decisions, CI evidence, SHA256SUMS).
- **Request to M1:** confirm SQLite authority model, legacy bootstrap defaults and post-intent policy; re-verify AUTH-04-A..H and FIX-01..06; decide AUTH-04/A414-01 on the new Head. Do not treat this document as approval.
