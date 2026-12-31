# Module delegation matrix — 2026-12-24 (G0 proposal; NOT EFFECTIVE)

Status: **PROPOSED — NOT EFFECTIVE.** Companion to [whole-project-two-person-execution-delegation-proposal.md](whole-project-two-person-execution-delegation-proposal.md). This matrix describes a proposal only; it creates no authorization, changes no owner of record, changes no approval pool/CODEOWNERS/ruleset, and does not make G0 effective. **G0 is NOT EFFECTIVE** until a written M1/project-owner decision records an effective date. **No fake APPROVED/ACCEPTED/PASS/Release statement is made by this document.**

- Snapshot: main `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` (`3e85fa1c`), 73 open PRs, 28 open non-PR Issues; #460 merged as `3e85fa1c` and revalidated on main `3e85fa1c` with 17/17 passed (comment `8032289415`); #354 remains OPEN pending M1 acceptance.
- Authority for current owners: [modules.json](../../modules.json) on main `3e85fa1c` (12 modules, unchanged by this proposal). **M2 is the proposed implementation_delegate only; M2 is not a code owner/approval_owner.** Owner_of_record vs implementation_delegate vs approval_owner are distinct (see proposal §2).
- Formal GitHub approval pool (unchanged): **M1/M3/M4/M5** — M1 (@leesirleesirlee-star), M3 (@chenfanaichifan), M4 (@hxw64), M5 (@lyz200807); any ONE valid APPROVED review from these four satisfies the formal GitHub gate for any content/path. Project-internal requirement (proposed): **M1 exact-head APPROVED**; M1 is the sole project-designated independent reviewer/approver/merger authorizer for work under G0.
- `module:integration` is a cross-module tag, **not a 13th owner module**. The registry has exactly **12 owner modules**; M3 and M5 hold seats and approval-pool eligibility but no module-owner rows. One PR, one module; no `module:integration` substitute for ownership/approval.

## 12-module matrix

| Module | Current owner_of_record (main modules.json) | Proposed implementation_delegate | Project approver (project-internal) | Current formal code-owner pool | D-03 coverage |
|---|---|---|---|---|---|
| contract | M2 (@huajinyao) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only if P0 scope; no P1/P2; D-03-EX per Critical P0; not effective for G0 |
| infra | M2 (@huajinyao) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only if P0 scope; no P1/P2; D-03-EX per Critical P0; not effective for G0 |
| fixture | M1 (@leesirleesirlee-star) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only; #459 permits temporary M2 P0 writes into M1 owner-of-record paths; no P1/P2; D-03-EX per Critical P0 |
| guest | M1 (@leesirleesirlee-star) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only; #459 permits temporary M2 P0 writes into M1 owner-of-record paths; no P1/P2; D-03-EX per Critical P0 |
| verify | M1 (@leesirleesirlee-star) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only; #459 permits temporary M2 P0 writes into M1 owner-of-record paths; no P1/P2; D-03-EX per Critical P0 |
| analysis | M4 (@hxw64) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only; NOT covered by D-03 (M4-owned); proposed G0 delegation only after G0 becomes effective by written M1/Owner decision; no P1/P2 |
| ai | M4 (@hxw64) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only; NOT covered by D-03 (M4-owned); proposed G0 delegation only after G0 becomes effective by written M1/Owner decision; no P1/P2 |
| audit | M4 (@hxw64) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only; NOT covered by D-03 (M4-owned); proposed G0 delegation only after G0 becomes effective by written M1/Owner decision; no P1/P2 |
| repair | M2 (@huajinyao) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only if P0 scope; no P1/P2; D-03-EX per Critical P0; not effective for G0 |
| gui | M2 (@huajinyao) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only if P0 scope; no P1/P2; D-03-EX per Critical P0; not effective for G0 |
| jobs | M2 (@huajinyao) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only if P0 scope; no P1/P2; D-03-EX per Critical P0; not effective for G0 |
| evolve | M2 (@huajinyao) | M2 (@huajinyao) | M1 (@leesirleesirlee-star) | M1/M3/M4/M5 | D-03 P0-only if P0 scope; no P1/P2; D-03-EX per Critical P0; not effective for G0 |

## Notes and boundaries

- **Owner counts (main `modules.json`):** M1 owns 3 modules (`fixture`, `guest`, `verify`); M2 owns 6 modules (`contract`, `infra`, `gui`, `jobs`, `evolve`, `repair`); M4 owns 3 modules (`analysis`, `ai`, `audit`). Total: 12 owner modules. M3 (@chenfanaichifan) and M5 (@lyz200807) hold seats and approval-pool eligibility with no module-owner rows.
- **Owner_of_record is not implementation_delegate or approval_owner.** Under G0, M2 would be the implementation_delegate for all 12 modules but would not become owner_of_record for any of them, would not become an approval_owner, and would not become a merger authorizer. Owners of record remain as shown above; the formal approval pool remains M1/M3/M4/M5; M1 is the project-designated independent reviewer/approver/merger authorizer under the proposal.
- **D-03 coverage is limited.** D-03 (#459) is ACTIVE, temporary, **P0-only**; it ends on the earlier of M4's return or **2026-12-31 23:59:59 SGT**; it does not cover P1/P2, does not cover M4's `analysis`/`ai`/`audit` modules, and does not change CODEOWNERS/ruleset/approval pool/owner-of-record. `fixture`/`guest`/`verify` are M1 owner-of-record paths where #459 permits temporary M2 P0 writes only under D-03 conditions. Every Critical P0 using D-03 requires an M1-recorded `D-03-EX`; no D-03-EX is created or modified by G0.
- **G0 effective status:** G0 is NOT EFFECTIVE. The proposed M2 implementer role for M4's `analysis`/`ai`/`audit` modules is only a proposal and is not authorized by D-03 or this matrix; it would require a written M1/Owner decision with effective date/revocation for G0. Until then, current D-01A ownership, ADR-0018/CODEOWNERS formal approval and D-03 P0-only scope apply unchanged.
- **No governance-file changes:** `modules.json`, `.github/CODEOWNERS`, `.github/workflows`, ADR-0018, `AGENTS.md` and `CONTRIBUTING.md` are unchanged by this PR; the matrix is documentation only.
- **Non-claims:** no authorization, approval, merge, acceptance, release, Trust Root/key, production claim, two-person independent implementation claim, P1/P2 D-03 expansion, or PR/issue closure is made. #460 merged-main revalidation was performed on main `3e85fa1c` with 17/17 passed (comment `8032289415`); #354 remains OPEN pending M1 acceptance; test evidence only, no acceptance claimed.

## Related

- [whole-project-two-person-execution-delegation-proposal.md](whole-project-two-person-execution-delegation-proposal.md)
- [d03-closeout-checklist.md](d03-closeout-checklist.md)
- [legacy-pr-disposition-proposal.md](legacy-pr-disposition-proposal.md)
- [current-head-review-packet-2026-12-24.md](../acceptance/current-head-review-packet-2026-12-24.md)
- [modules.json](../../modules.json); [.github/CODEOWNERS](../../.github/CODEOWNERS); [ADR-0017](../adr/ADR-0017-module-ownership-d01a.md); [ADR-0018](../adr/ADR-0018-review-policy-clarification.md)
