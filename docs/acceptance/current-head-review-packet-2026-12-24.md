# Current-head review packet — 2026-12-24

Status: **read-only review snapshot; not approval, not acceptance, not a merge request action.** This packet records nine current PR heads and separate merged-main revalidation state. **G0 is NOT EFFECTIVE**; this packet is part of the G0 docs-only PR and does not create authorization or approval. **No fake APPROVED/ACCEPTED/PASS/Release statement is made by this document.** PR CI `test`+`modules` success does not replace M1 exact-head approval.

- **Snapshot:** 2026-12-24 (SGT); main `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` (`3e85fa1c`); **72 open PRs** and **28 open non-PR Issues**.
- **Authority:** live GitHub heads, checks and reviews remain authoritative; this packet is a point-in-time review aid. The nine heads below are the current review set; **#460 is NOT one of the 9** and is tracked separately in §2.
- **M1 exact-head rule:** every PR below requires **M1 exact-head APPROVED** on the exact final Head (plus M1 merger authorization under the G0 proposal if it becomes effective; until then current D-03/formal rules apply). PR CI `test`+`modules` success is necessary but does **not** replace M1 exact-head approval. M1 must not approve based only on CI, an old head, a COMMENTED review or positive design feedback. Old DISMISSED/COMMENTED reviews are not current approvals; M1-authored PRs are not self-approved.

## 1. Current-head review rows (9 PRs)

| PR | Current head | Base | Exact-head CI (`test`+`modules`) | Current formal review / approval | Exact-head requirement / next action |
|---|---|---|---|---|---|
| #414 | `1106b39b` | main `3e85fa1c` | **pending / update when known** | 0 formal reviews at new head; **historical M1 review `6492448066` CHANGES_REQUESTED (REQUEST_CHANGES) on old head `ee74c2f6`** preserved — not a review of `1106b39b`; no approval | M1 exact-head APPROVED required on `1106b39b`; **AUTH-04 SQLite authority rework** (A414-01 approval/intent atomic window); exact-head CI pending/update when known; old head/review not reusable. |
| #448 | `1943914c` | stack parent #447 `1566840d` | success | 0 formal reviews at current head; no approval | M1 exact-head APPROVED required; base is not main (stack parent #447; ancestry DIVERGED); CI alone not approval. |
| #454 | `1dc7b37c` | main `4263e242` | success | 0 formal reviews at current head; no approval | M1 exact-head APPROVED required; real P0-8 main capture still blocked/NOT_RUN; CI alone not approval. |
| #461 | `751e4031` | main `4263e242` | success | 0 formal reviews at current head; no approval | M1 exact-head APPROVED required; Jobs successor from #438; CI alone not approval. |
| #463 | `68393b5b` | main `4263e242` | success | 0 formal reviews at current head; no approval | M1 exact-head APPROVED required; CI alone not approval. |
| #417 | `175ec344` | main `4263e242` | success | 0 formal reviews at current head; no approval | M1 exact-head APPROVED required; CI alone not approval. |
| #465 | `7f96766b` | main `4263e242` | success | 0 formal reviews at current head; no approval | M1 exact-head APPROVED required; CI alone not approval. |
| #464 | `931e1ddc` | main `4263e242` | success | 0 formal reviews at current head; no approval | M1 exact-head APPROVED required; CI alone not approval. |
| #342 | `326abff2` | main `4263e242` | success | only an old **DISMISSED** review (not current head); no current approval | M1 exact-head APPROVED required; old DISMISSED review is not reusable; CI alone not approval. |

**Current-head formal approvals in the nine rows: 0.** #414 has 0 formal reviews at new head `1106b39b` (the historical M1 review `6492448066` CHANGES_REQUESTED applies to old head `ee74c2f6`, is preserved as history and is not reusable); #342 has only the old DISMISSED review; the other seven have no formal reviews at their current heads. CI `test`+`modules` success is recorded on eight current heads; #414's new head exact CI is pending/update when known. CI success does not change the approval count.

## 2. Separate merged-main revalidation row — #460 (NOT one of the 9)

| PR | State / merge | Review record | Revalidation / open issue | Requirement |
|---|---|---|---|---|
| #460 | merged as `3e85fa1c` (main snapshot) | **M1 APPROVED at `2792705f`** before merge (recorded merged-PR fact, not a G0 approval) | merged-main revalidation pending; **#354 remains OPEN**; merge/approval is not #354 acceptance or completion; #355 closed is not completion | Revalidate the merged suite on main `3e85fa1c` under M1/Owner direction; do not treat #460 merge or approval as #354 closure, Gate acceptance or completion. |

#460 is **NOT** one of the 9 current-head review rows; it is merged, so it appears only in this separate merged-main revalidation row. The D-03-EX status of #460 is recorded as a gap to confirm in [d03-closeout-checklist.md](../governance/d03-closeout-checklist.md).

## 3. Review standards applied to this packet

- **Exact head only:** M1 reviews the exact final Head SHA; any new commit requires a new exact-head review; old-head approvals are not reused.
- **CI is not approval:** PR CI `test`+`modules` success does not replace M1 exact-head approval; green checks, positive design feedback, COMMENTED reviews and CI-only reports are not APPROVED/ACCEPTED.
- **Roles distinct:** formal GitHub approval pool remains M1/M3/M4/M5; M2 is not a code owner and must not self-approve or self-merge. Under the non-effective G0 proposal, M1 would be the sole project-designated independent reviewer/approver/merger authorizer and M1 exact-head APPROVED would be a project-internal requirement; G0 is **NOT EFFECTIVE** until a written M1/project-owner decision records an effective date.
- **D-03:** ACTIVE, temporary, **P0-only**, ends on the earlier of M4's return or **2026-12-31 23:59:59 SGT**; no P1/P2; does not cover M4's `analysis`/`ai`/`audit` modules; D-03-EX gaps are tracked separately; D-03 is not approval.
- **No actions:** this packet does not approve, merge, close, relabel or comment on any PR/issue; it changes no acceptance or register state. #414 is now at new head `1106b39b` (rebased onto main `3e85fa1c`; AUTH-04 SQLite authority rework) with exact CI/review pending/update when known; the historical M1 review `6492448066` on old head `ee74c2f6` is preserved as history; verify live GitHub before any approval.

## 4. Related

- [whole-project-two-person-execution-delegation-proposal.md](../governance/whole-project-two-person-execution-delegation-proposal.md) — G0 proposal, NOT EFFECTIVE.
- [module-delegation-matrix-2026-12-24.md](../governance/module-delegation-matrix-2026-12-24.md)
- [d03-closeout-checklist.md](../governance/d03-closeout-checklist.md)
- [legacy-pr-disposition-proposal.md](../governance/legacy-pr-disposition-proposal.md)
