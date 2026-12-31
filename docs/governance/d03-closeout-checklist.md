# D-03 closeout checklist (2026-12-24; read-only review aid)

Status: **read-only checklist / proposal input — NOT a closure record and NOT an authorization.** D-03 (#459) is **ACTIVE** and remains separate from this G0 proposal; **G0 is NOT EFFECTIVE**. This document closes no PR or issue and changes no approval, acceptance or register. **No fake APPROVED/ACCEPTED/PASS/Release statement is made by this document.**

- Snapshot: main `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` (`3e85fa1c`, includes #460 merged); 73 open PRs, 28 open non-PR Issues; nine current PR heads in [current-head-review-packet-2026-12-24.md](../acceptance/current-head-review-packet-2026-12-24.md).
- G0 proposal: [whole-project-two-person-execution-delegation-proposal.md](whole-project-two-person-execution-delegation-proposal.md) — proposed, NOT EFFECTIVE; requires written M1/project-owner decision with effective date and revocation terms. This checklist does not adopt G0.
- D-03 source: issue **#459** ("D-03 临时双人执行与 Critical 复核例外 (2026-12-23)"), ACTIVE from 2026-12-23; authorized by the project owner / M1; D-03 is a temporary P0 execution and Critical-review exception, **not an approval** and **not a governance-configuration change**.

## 1. D-03 source and current status

- **Status:** ACTIVE (temporary, time-limited, revocable). Issue: #459. Authorizer: project owner / M1 (@leesirleesirlee-star).
- **Scope:** **P0-only**; two-person execution by M2 (@huajinyao) as implementation author with M1 as independent technical/security/evidence reviewer and non-author Code Owner formal approver, subject to actual required checks, current-Head review and branch protection.
- **Expiry:** ends on the **earlier of M4's return or 2026-12-31 23:59:59 SGT**; renewable/revocable only by a written project-owner record. See §5.
- **Unchanged by D-03:** CODEOWNERS, `protect-main` ruleset, approval pool (M1/M3/M4/M5), required checks, branch protection, `modules.json`, module owner-of-record, ADR-0019, production Trust Root/key custody/Release, production Verified/SUPPORTED and any non-P0 permission. M2 remains not a code owner.
- **Critical P0 exception:** while M4 is absent, a Critical P0 PR authored by M2 and independently reviewed by M1 on the final Head may use the temporary "second independent active reviewer" gap only when M1 records a `D-03-EX` entry (id, exact Head/Base, CI, review findings, Critical gap, accepted residual); it is not 100% dual review coverage and is not M4/M3/M5 approval.
- **M1 exact-head standard:** M1 must review the exact final Head and submit a formal non-author Code Owner APPROVED; M1 must not approve based only on CI, an old head, a COMMENTED review or positive design feedback; old-head approvals are not reused; D-03 is not an approval.

## 2. D-03 PR list/status

### 2.1 Merged PRs with recorded D-03-EX entries

| PR | Merge / status | D-03-EX record | Notes |
|---|---|---|---|
| #419 | closed/merged (`2fd475d4`) | **D-03-EX-02** recorded | P0-8 residual register + validator; recorded per #417 mapping. |
| #423 | closed/merged (`4263e242`) | **D-03-EX-03** recorded | GUI job-bound Outcome binary + P0 residual four-surface; not P0-8 acceptance. |

### 2.2 Merged during the D-03 period (D-03-EX gap to confirm)

| PR | Merge / status | D-03-EX record | Notes |
|---|---|---|---|
| #460 | merged as `3e85fa1c`; M1 APPROVED at `2792705f` | **D-03-EX id not found in the approval review** — confirm with M1 whether D-03 exception was used and record an id if required | Legacy isolation regression matrix; main revalidation performed on `3e85fa1c` with **17/17 passed** (comment `8032289415`); **#354 remains OPEN pending M1 acceptance**; merge and M1 approval are not #354 acceptance. |

### 2.3 Open PRs currently at a review head (D-03-EX candidates pending M1 record)

All nine current-head PRs have exact-head CI `test`+`modules` success (including #414 new head `1106b39b`, run `51582843848`). All nine have **0 current formal approvals** at their current heads unless noted; CI success does not replace M1 exact-head approval.

| PR | Current head | Current review state | D-03-EX / status |
|---|---|---|---|
| #414 | `1106b39b` | 0 formal reviews at new head; historical M1 review `6492448066` CHANGES_REQUESTED (REQUEST_CHANGES) on old head `ee74c2f6` preserved, not a review of `1106b39b`; no approval | D-03-EX candidate pending M1; AUTH-04 SQLite authority rework (A414-01 approval/intent atomic window); exact CI `test`+`modules` success run `51582843848`; old head/review not reusable |
| #448 | `1943914c` | 0 formal reviews at current head | D-03-EX candidate pending M1; base stack parent #447 `1566840d` (not main) |
| #454 | `1dc7b37c` | 0 formal reviews | D-03-EX candidate pending M1 |
| #461 | `751e4031` | 0 formal reviews | D-03-EX candidate pending M1; Jobs successor from #438 |
| #463 | `68393b5b` | 0 formal reviews | D-03-EX candidate pending M1 |
| #417 | `175ec344` | 0 formal reviews | D-03-EX candidate pending M1 |
| #465 | `7f96766b` | 0 formal reviews | D-03-EX candidate pending M1 |
| #464 | `931e1ddc` | 0 formal reviews | D-03-EX candidate pending M1 |
| #342 | `326abff2` | only an old **DISMISSED** review (not current head) | D-03-EX candidate/not-applicable wording in history; M1 to confirm; old review not reusable |

Additional open P0 PRs outside the nine-head packet: **#462** (`be46f552`, GUI fail-closed successor; 0 formal reviews; D-03-EX candidate/disposition required if D-03 is used; not an approval), **#438** (M1-authored; **excluded from D-03**; Jobs part #461; GUI remainder needs an M2-authored successor or remains parked), and the deferred/stack P0 PRs grouped in §2.4. They are not approved or accepted by this checklist.

### 2.4 Other open P0 PRs (queues; no current-head approval claimed)

- **Deferred docs/P0:** #416, #420, #405, #395, #396, #373 — see [legacy-pr-disposition-proposal.md](legacy-pr-disposition-proposal.md); proposals only, no closes executed.
- **GUI stack:** #424–#428 (P0, open); **#438** is M1-authored and excluded from D-03; #462 is the fail-closed route successor.
- **Replay stack:** #429–#436 (P0, open; #431–#436 deferred).
- **Contract/Jobs CLJ1 stack:** #445–#453 (P0, open; per earlier review direction, audit per-stack base/head, review and merge sequentially; do not bulk-merge; D-03-EX disposition by M1 where D-03 is used).
- **R-W2 / design:** #405 (ADR-0019 PROPOSED/BLOCKED/NOT EFFECTIVE), #416, #420; #455 open design/decision-pack PR.

## 3. D-03-EX gaps

| Gap | Status | Read-only next step |
|---|---|---|
| No central D-03-EX ledger file in `main`; entries live in PR comments/mapping | OPEN | M1 should maintain/confirm the D-03-EX ledger (id, exact Head/Base, CI, review evidence, Critical gap, accepted residual) in a traceable record; this checklist does not create one. |
| Open D-03-EX candidates lack M1-recorded ids (#414, #448, #454, #461, #462, #463, #417, #465, #464; #342 to confirm) | OPEN | M1 records an id only when D-03 is actually relied on; otherwise ordinary exact-head review applies. A candidate is not an entry and not an approval. |
| #460 merged with M1 APPROVED at `2792705f`; no D-03-EX id found in the approval review | OPEN / confirm | M1 confirms whether the Critical-review gap exception was used; record/confirm an id if required; otherwise note not applicable. |
| #414 AUTH-04 CHANGES_REQUESTED on old head `ee74c2f6` (review `6492448066`; A414-01 approval/intent atomic window; test shows Apply=1, TERMINAL); new head `1106b39b` is the AUTH-04 SQLite authority rework with exact CI `test`+`modules` success run `51582843848` and 0 formal reviews at new head | OPEN | M1 reviews new head `1106b39b` on its exact CI; historical review `6492448066` on `ee74c2f6` is preserved as history, not a current-head verdict and not reusable. D-03-EX cannot substitute for review or approval. |
| #342 old DISMISSED review and inconsistent D-03-EX comments (not applicable vs candidate) | OPEN / confirm | M1 confirms P2 docs do not use D-03; old review not reusable; no current-head approval. |
| Merged D-03-EX-02 (#419) and D-03-EX-03 (#423) | RECORDED (historical) | Preserve; no re-approval or retroactive change. |
| P1/P2 or M4 `analysis`/`ai`/`audit` work relying on D-03 | **NOT ALLOWED / OUT OF SCOPE** | Do not use D-03; see §4. |

## 4. Boundary check (P1/P2 or M4 modules)

- **P1/P2 are not covered by D-03.** D-03 is **P0-only** and has **no P1/P2** authorization. P1/P2 work (including P1/P2 issues/PRs such as #348, #411 and any P1/P2 docs or code) must not rely on D-03, must not be labeled or treated as D-03 exception work, and needs its own authorization under current governance. G0, if adopted, would need explicit written scope; this proposal does not grant P1/P2 under D-03.
- **M4 modules are excluded from D-03.** D-03 **does not cover M4's `analysis`/`ai`/`audit` modules**; M2 must not write those paths under D-03. The G0 proposal would delegate all 12 modules to M2 only after a written M1/Owner decision with an effective date; until then, current M4 ownership/consultation rules apply. Any G0-effective work in those modules must rest on the G0 decision, not D-03.
- **M1-authored PRs are outside D-03.** M1-authored PRs (#438, #442–#444, etc.) are not self-approved and are not D-03 exception work; they require an M2-authored takeover/re-submission (and single-module split where needed) or remain parked.
- **Per-PR boundaries:** one PR, one module; no `module:integration` substitute for ownership/approval; exact-head M1 review; no admin bypass, skipped CI, forged M3/M4/M5 approvals, M2 self-approval, or M1 self-approval; no P1/P2 or M4 module write under D-03.
- **No acceptance/register changes:** D-03 does not change frozen registers, counts, `m1_acceptance`, P0 Gate A–E, #354 closure or issue closures.

## 5. Expiry rules

- D-03 is **ACTIVE** from 2026-12-23 and ends on the **earlier of M4's return or 2026-12-31 23:59:59 SGT** (the written project-owner record controls; renewable or revocable only in writing).
- On expiry or revocation: the M4-absent Critical second-review exception ends; new Critical P0 PRs return to the normal requirement (author-external second independent active reviewer / M4 as applicable), and M1 still must review each exact final Head and record a formal non-author APPROVED. No automatic extension, no implied renewal, no backdated approval; already-merged items are not retroactively given M4 approval, and existing D-03-EX records remain historical records.
- Expiry/revocation of D-03 does **not** make G0 effective and does not change the formal GitHub approval pool, CODEOWNERS, ruleset, branch protection or module ownership. G0 effectiveness requires its own written M1/project-owner decision with effective date and revocation terms; if G0 becomes effective, D-03's relationship to G0 must be recorded explicitly (keep until expiry, revoke early, or successor), with no implied change.
- D-03 clean-up/closeout and legacy dispositions are held until G0 becomes effective (if adopted) and then require separate M1/Owner decisions; no clean-up, closure or acceptance is executed by this checklist or the G0 PR.

## 6. Successor items

1. **G0 written decision:** M1 + project owner record adopt/reject/amend, exact scope, effective date/time (SGT), revocation/expiry terms, and relationship to D-03; until then G0 is NOT EFFECTIVE.
2. **D-03-EX ledger confirmation:** M1 confirms/records D-03-EX ids for open candidates that actually rely on D-03, and confirms #460's D-03-EX status; preserves D-03-EX-02 (#419) and D-03-EX-03 (#423).
3. **#414 AUTH-04:** new head `1106b39b` (rebased onto main `3e85fa1c`; AUTH-04 SQLite authority rework) is the current head; exact CI `test`+`modules` success run `51582843848`; 0 formal reviews at new head. Preserve historical M1 review `6492448066` REQUEST_CHANGES on old head `ee74c2f6`; M1 reviews the new exact head and records a new exact-head review. No old-head review or D-03-EX substitutes for approval.
4. **#460 / #354:** merged-main revalidation of #460 was performed on main `3e85fa1c` with **17/17 passed** (comment `8032289415`); **#354 remains OPEN pending M1 acceptance**; approval/merge of #460 is not #354 acceptance or completion; #355 closed is not completion.
5. **Legacy PR/issue dispositions:** #416, #420, #395, #396, #373, #405, #348, #411, #459, #438 remain as recorded in [legacy-pr-disposition-proposal.md](legacy-pr-disposition-proposal.md); only read-only proposals are offered; no PR or issue is closed, merged, relabeled or otherwise changed by this PR.
6. **#438:** Jobs part #461 is a separate successor; GUI remainder remains M1-authored/not D-03-eligible until an M2-authored successor or M1/Owner disposition; no close executed.
7. **#405 ADR-0019:** PROPOSED/BLOCKED/NOT EFFECTIVE; remains separate; do not treat as authorization; if G0 is adopted, M1/Owner decide its historical/superseded disposition.
8. **#459:** remains open while ACTIVE; M1/Owner close or record successor only on expiry/revocation/written decision; no close executed here.
9. **No P1/P2 or M4-module D-03 expansion; no acceptance/register changes; no fake APPROVED/ACCEPTED/PASS/Release claim.**

## 7. Non-claims

- G0 is NOT EFFECTIVE; this checklist creates no authorization and no closure.
- D-03 is not approval; no current-head formal approval is claimed for any open PR; #414 new head `1106b39b` has 0 formal reviews (historical M1 CHANGES_REQUESTED review `6492448066` on `ee74c2f6` preserved); #342 has only an old DISMISSED review; #460's merge/approval does not finish #354 (main revalidation 17/17 passed, #354 remains OPEN pending M1 acceptance).
- No P1/P2 or M4 module work is authorized by D-03; no P1/P2 D-03 expansion; no closure of #416/#420/#395/#396/#373/#405/#348/#411/#459/#438.
- No acceptance/register change; no two-person independent implementation claim; no fake APPROVED/ACCEPTED/PASS/Release statement.
