# Whole-project two-person execution delegation proposal (G0)

Status: **PROPOSED — NOT EFFECTIVE. G0 is NOT EFFECTIVE.** This is a docs-only proposal for a written M1/project-owner decision. This proposal does NOT create authorization. It does not change module owners of record, the GitHub approval pool, CODEOWNERS, rulesets, branch protection, required checks, D-03, ADR-0019, or any PR/issue state.

- **Date / snapshot:** 2026-12-24 (SGT). Current main is `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` (`3e85fa1c`, includes #460 merged); 73 open PRs (audit baseline 72 + this PR #466) and 28 open non-PR Issues.
- **Author / PR scope:** M2 (@huajinyao), docs-only, expected label `module:infra`. This PR makes no product or test-behavior change.
- **Current state that this proposal does not alter:** #460 is merged as `3e85fa1c`; the merged-main revalidation was performed on main `3e85fa1c` with **17/17 passed** (comment `8032289415`); **#354 remains OPEN pending M1 acceptance**; **#414** is at new head `1106b39b` (rebased onto main `3e85fa1c`; **AUTH-04 SQLite authority rework**; exact CI `test`+`modules` success run `51582843848`; **0 formal reviews at new head**); the historical M1 review `6492448066` **CHANGES_REQUESTED (REQUEST_CHANGES)** on old head `ee74c2f6` is preserved and is not a review of `1106b39b`; the nine current PR heads and review states are recorded in [current-head-review-packet-2026-12-24.md](../acceptance/current-head-review-packet-2026-12-24.md). PR CI test+modules success does not replace M1 exact-head approval. #405 (ADR-0019) remains PROPOSED / BLOCKED / NOT EFFECTIVE and is not authority.
- **Decision required:** a written decision by M1 and the project owner (M1/Owner). Until that decision is recorded and an effective date is set, **G0 has no effect** and current governance applies unchanged: ADR-0017 / D-01A module ownership, ADR-0018 / CONTRIBUTING formal approval and the current CODEOWNERS approval pool, and D-03 (#459) temporary P0-only exception.

## 1. Proposal (only if made effective by written decision)

1. **Sole engineering implementer — M2 (@huajinyao) for all 12 modules.** Under a written delegation, M2 is the sole engineering implementer for all 12 modules: `contract`, `infra`, `fixture`, `guest`, `verify`, `analysis`, `ai`, `audit`, `repair`, `gui`, `jobs`, `evolve`. M2 writes implementation, tests and docs for those modules subject to the review and independent-verification controls below. "Sole engineering implementer" describes implementation authorship only; it does not make M2 an owner of record, an approval owner or a merger authorizer.
2. **Sole project-designated independent reviewer / approver / merger authorizer — M1 (@leesirleesirlee-star).** M1 is the sole project-designated independent reviewer, approver and merger authorizer for work executed under this delegation. No PR under this arrangement is ready for merge without M1's independent review and **M1 exact-head APPROVED** review on the exact final Head, plus M1's explicit merge authorization. M1 must perform an independent technical, security, evidence and negative-test review; M1 must not approve based only on CI, an old head, a COMMENTED review, or positive design feedback. M1 must not approve M1-authored work and must not self-approve. M2 must not self-approve, self-merge, or merge without M1 authorization.
3. **GitHub formal approval pool remains M1/M3/M4/M5.** This proposal does not change `.github/CODEOWNERS`, the `protect-main` ruleset, required checks, branch protection, `modules.json` or the formal approval pool. The current formal approval pool remains M1 (@leesirleesirlee-star), M3 (@chenfanaichifan), M4 (@hxw64) and M5 (@lyz200807); any ONE valid APPROVED review from that pool satisfies the GitHub formal approval gate for any content/path, and M2 remains not a code owner. The project-internal requirement is stricter than the GitHub gate: under this arrangement, **M1 exact-head APPROVED** is required in addition to whatever the GitHub formal gate requires; an APPROVED review from M3, M4 or M5 alone, or any old-head/COMMENTED/CI-only review, does not satisfy the project-internal requirement.
4. **One PR, one module.** Every PR has exactly one `module:<id>` label and touches only that module's paths; cross-module work is split into single-module PRs or separately approved integration. `module:integration` is a cross-module tag, **not a 13th owner module**, and is not a substitute for single-module ownership, review or approval. Expectation/verifier changes are never bundled with repair implementation to move the target.
5. **Legacy PR disposition is proposals only.** [legacy-pr-disposition-proposal.md](legacy-pr-disposition-proposal.md) contains read-only disposition suggestions for #416/#420/#395/#396/#373/#405/#348/#411/#459/#438. No PR or issue is closed, merged, relabeled or otherwise changed by this proposal.
6. **D-03 remains a separate temporary P0-only exception.** D-03 (#459) remains ACTIVE, temporary and P0-only: it ends on the earlier of M4's return or **2026-12-31 23:59:59 SGT**, is renewable/revocable only in a written project-owner record, is not expanded to P1/P2 (no P1/P2 under D-03), and **does not cover M4's `analysis`/`ai`/`audit` modules**. D-03 is not an approval, does not change CODEOWNERS/ruleset/approval pool/owner-of-record, and every Critical P0 relying on it needs an M1-recorded `D-03-EX` entry (id, exact Head/Base, CI, review evidence, Critical gap, accepted residual). G0 neither extends nor revokes D-03 by itself; D-03 clean-up/closeout and legacy dispositions are held until G0 becomes effective (if adopted) and then require separate M1/Owner decisions. See [d03-closeout-checklist.md](d03-closeout-checklist.md).

## 2. Keep owner_of_record vs implementation_delegate vs approval_owner distinct

| Concept | Who / current state | Meaning |
|---|---|---|
| `owner_of_record` | Current `modules.json` owners: M1 (@leesirleesirlee-star) for `fixture`, `guest`, `verify`; M2 (@huajinyao) for `contract`, `infra`, `gui`, `jobs`, `evolve`, `repair`; M4 (@hxw64) for `analysis`, `ai`, `audit`. | Registry ownership and accountability as recorded in `modules.json` under D-01A / ADR-0017. **Unchanged by this proposal.** The owner of record remains the accountable owner for the module even when another person implements a change. |
| `implementation_delegate` | Proposed: M2 (@huajinyao) for all 12 modules, only after a written decision and effective date. | Person authorized to author implementation/tests/docs inside a module under the delegation. A delegate does **not** become `owner_of_record`, does not become an `approval_owner`, and does not gain approval or merge authority. |
| `approval_owner` (formal GitHub approval) | Current CODEOWNERS approval pool: M1/M3/M4/M5 (@leesirleesirlee-star, @chenfanaichifan, @hxw64, @lyz200807); M2 is not a code owner. | Holder of formal GitHub code-owner approval authority. Any ONE valid APPROVED review from the pool satisfies the GitHub formal gate. **Unchanged by this proposal.** |
| Project-designated independent reviewer / approver / merger authorizer | Proposed: M1 (@leesirleesirlee-star) only, under the written delegation. | Project-internal role layered on top of the formal pool: M1 independently reviews each exact final Head, must record exact-head APPROVED, and is the only merger authorizer for work under this arrangement. M1 is also a member of the formal approval pool; the project-internal M1 requirement and the formal pool are distinct and both are preserved. |

## 3. Authorization, effective date and revocation

- **This proposal does NOT create authorization.** It is a request for a written decision by M1 and the project owner (M1/Owner). No delegation, cross-module write access, extra approval or merge authority exists until that decision is recorded.
- **Required written decision fields:** decision (adopt, reject or amend), exact scope (all 12 modules; any P1/P2 scope must be stated explicitly and is not granted by D-03), effective date/time (SGT), and revocation/expiry terms. The decision must be traceable to a dated record (for example an M1/project-owner comment on this PR or issue, or an ADR) and must confirm that CODEOWNERS, the approval pool, ruleset, required checks, module ownership and required governance files are unchanged.
- **Effective date:** G0 is NOT EFFECTIVE until the written decision records an effective date/time. Before that, current governance applies unchanged: M2 remains an implementation owner only for its current modules, D-03 allows only its temporary P0-limited scope, and M2 is not a code owner.
- **Revocation:** the project owner/M1 may revoke the delegation in writing at any time, with a traceable revocation record and effective date/time. Revocation is prospective: after revocation, work returns to current ownership and approval rules; no retroactive approval is created, and in-flight PRs must satisfy the then-current rules. Renewal or scope change likewise requires a written, dated record.
- **Relationship to D-03:** D-03 remains ACTIVE under its own terms until its expiry (earlier of M4 return or 2026-12-31 23:59:59 SGT) or written revocation, regardless of G0's status. G0 does not authorize P1/P2 work under D-03 and does not cover M4's `analysis`/`ai`/`audit` modules under D-03. Any G0-effective work in those modules must rest on the G0 written decision itself, not on D-03.
- **No hidden authorization:** no M2 self-approval, no M1 self-approval, no admin bypass, no skipped CI, no forged M3/M4/M5 approval, no "LGTM in chat" or positive design feedback treated as approval.

## 4. M1 exact-head review standard

- M1 reviews the **exact final Head** and records the head SHA; approval is valid only for that exact head. Any new commit invalidates the previous approval and requires a new exact-head review.
- M1 **must not approve based only on CI**, an old head, a COMMENTED review, or positive design feedback. Required checks are necessary but not sufficient; M1 must review the implementation, tests/evidence, failure and negative cases, security boundaries and residual risks.
- Old-head approvals are not reused; an old DISMISSED or COMMENTED review is not a current approval; a CI test+modules success is not an approval. M1-authored PRs are not self-approved and require the applicable non-author approval route or remain parked.
- The proposed project-internal requirement is **M1 exact-head APPROVED**; the formal GitHub gate remains the current pool. This proposal does not weaken either gate.

## 5. Independent verification controls (non-negotiable; unchanged by delegation)

These controls remain binding under the proposal and cannot be traded away by implementation efficiency or by giving one person all 12 modules:

- **Verify from the original binary and frozen contract.** Verify derives allowed edits and verdicts from the **original binary and the frozen contract** (plus the frozen fixture/oracle), never from an AI StrategyArtifact, never from the repair engine, and never from the repair manifest as truth. A manifest is a claim, not authority; independently replay declared edits and check identity bindings as required by [plan/32](../plan/32-independent-verification-redline.md).
- **No AI StrategyArtifact as truth.** An AI-authored StrategyArtifact is an input claim, not evidence of correctness; the independent compliance checker and behaviour oracle must derive and prove compliance/behaviour independently.
- **No Repair import.** Verify must not import Repair internals (for example `pipeline.repair`), and Repair must not import `pipeline.verify`; module forbidden paths, dependency direction and import-boundary checks remain enforced. The public interfaces and ownership records stay as they are.
- **Repair cannot read hidden Case/Verifier.** Repair must not read hidden cases, the hidden corpus, verifier internals, or expected results; fixture/case isolation, forbidden paths and negative tests remain mandatory.
- **M1 adversarial review of Verify.** M1 (as the independent reviewer) reviews Verify changes adversarially: unlisted edits, moved patch sites, over-cap injection, cave memory permissions, forged provenance, missing bindings, fail-closed behavior and negative tests. Happy-path tests or green CI alone are not enough.
- **Frozen expectation changes are separately approved.** Changes to frozen contracts, expectations, the oracle/hidden cases or verifier criteria must be separate single-module PR(s) with explicit **M1 exact-head APPROVED** and separate review; they must not be bundled with repair/implementation changes to suit a candidate or make a failing result pass.
- **One person writing both modules is NOT two-person independent implementation.** Even if M2 implements `repair` and `verify`/`fixture`/`guest` under this proposal, that is **not two-person independent implementation**, not independent human verification, and not 100% dual independent review. The software independent verifier, M1's adversarial review, frozen expectations, separate expected-result approval and fail-closed negative tests remain mandatory. Do not claim two-person independent implementation or that this closes the D-03 Critical review gap.

## 6. Non-claims and boundary

- **No fake APPROVED/ACCEPTED/PASS/Release statement is made by this document.** G0 is NOT EFFECTIVE; this document creates no authorization, approval, merge, acceptance, release, Trust Root/key custody or production claim.
- No acceptance/register change: frozen registers, counts, `m1_acceptance`, statuses and issue closure states are unchanged.
- No change to `modules.json` (12 modules), `.github/CODEOWNERS`, `.github/workflows`, ADR-0018, `AGENTS.md` or `CONTRIBUTING.md`. No change to the approval pool, ruleset, required checks, branch protection, D-01A ownership, D-03 or ADR-0019.
- No P1/P2 work is authorized by D-03 or by this non-effective proposal; no legacy PR/issue is closed; #460 merged-main revalidation was performed on main `3e85fa1c` with 17/17 passed (comment `8032289415`); **#354 remains OPEN pending M1 acceptance**; #355 closed is not completion.
- No two-person independent implementation, 100%-dual-review, exactly-once, production Verified/SUPPORTED or Release claim is made.

## 7. Requested decision

M1 and the project owner are requested to record a written decision on G0:

1. **Adopt / reject / amend** the proposal, and if adopted record the exact scope, effective date/time (SGT) and revocation/expiry terms.
2. Confirm that the GitHub formal approval pool remains M1/M3/M4/M5 and that CODEOWNERS, ruleset, required checks and module owners of record are unchanged.
3. Confirm the relationship to D-03 (#459), including that D-03 remains P0-only and does not cover M4's `analysis`/`ai`/`audit` modules.
4. Record the disposition of the D-03-EX gaps and legacy PR proposals separately; no closure or acceptance is requested by this PR.

M1 exact-head review of this docs-only PR is requested; review or comment is not itself approval or effectiveness.

## 8. Related documents

- [module-delegation-matrix-2026-12-24.md](module-delegation-matrix-2026-12-24.md) — 12-module matrix (owner_of_record, proposed implementer, project approver, formal pool, D-03 coverage).
- [d03-closeout-checklist.md](d03-closeout-checklist.md) — D-03 PR/status list, D-03-EX gaps, boundary checks, expiry rules and successor items.
- [legacy-pr-disposition-proposal.md](legacy-pr-disposition-proposal.md) — read-only disposition suggestions; no closes executed.
- [current-head-review-packet-2026-12-24.md](../acceptance/current-head-review-packet-2026-12-24.md) — nine current PR heads and the separate #460 merged-main revalidation row.
- Current baseline: [modules.json](../../modules.json), [.github/CODEOWNERS](../../.github/CODEOWNERS), [ADR-0017](../adr/ADR-0017-module-ownership-d01a.md), [ADR-0018](../adr/ADR-0018-review-policy-clarification.md), [plan/01-team-ownership.md](../plan/01-team-ownership.md), [plan/32-independent-verification-redline.md](../plan/32-independent-verification-redline.md).
- External records: D-03 issue #459; #405 ADR-0019 (not effective); #460 merged `3e85fa1c`; #354 OPEN pending M1 acceptance; #411, #348, #438, #416, #420, #395, #396, #373.
