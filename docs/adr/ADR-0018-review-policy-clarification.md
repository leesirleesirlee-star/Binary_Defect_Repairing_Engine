# ADR-0018: Review-policy clarification — formal approval vs owner consultation (D-02)

- **Status:** accepted, 2026-12-20 (project-owner direction; becomes effective when merged)
- **Date:** 2026-12-20
- **Deciders:** Project owner / M1 (@leesirleesirlee-star) selected Option A and the limited scope on 2026-12-20; the implementing PRs still require formal approval under the current CODEOWNERS pool by a non-author eligible approver.
- **Supersedes:** The conflicting sentence in `CONTRIBUTING.md` section Review: "The module owner reviews; M1 reviews gate PRs and all shared files." Historical ADRs and the 2026-12-15/2026-12-19 records in `docs/plan/01-team-ownership.md` are retained as history.
- **Related:** issue #411, D-02, E1-01, `.github/CODEOWNERS`, `AGENTS.md`, `modules.json`, `docs/plan/01-team-ownership.md`, `BDRE-E1-01-Policy-Decision-Brief-2026-12-20.md`

## Context

The live governance settings and most current guidance say that formal approval is made by any ONE code owner from the four-person approval pool:

- `.github/CODEOWNERS` functional lines list M1, M3, M4 and M5 on every path;
- the `protect-main` ruleset (id 27712309) requires one approving review with code-owner review, current checks `test` and `modules`, branch up to date, and squash-only merge;
- `AGENTS.md`, `modules.json` and `docs/plan/01-team-ownership.md` describe the pool as M1/M3/M4/M5, any ONE APPROVED review; M2 is an implementation owner and ordinary reviewer, not a code owner.

`CONTRIBUTING.md` Review still says "The module owner reviews; M1 reviews gate PRs and all shared files." That conflicts with the four-person formal-approval rule and became more ambiguous after D-01A (ADR-0017) made the current module owners M1, M2 and M4. Two teammates could give different answers to "who may formally approve this shared-file change?", which prevents a clean E0-01/E2 review-card baseline.

## Options

1. **Option A — CODEOWNERS formal gate + owner consultation (chosen).** Formal approval remains any ONE valid `APPROVED` review from the current CODEOWNERS approval pool (M1/M3/M4/M5), with required checks and branch-protection rules. Input from affected module owners is consultation, recorded as technical input, not formal approval or veto. M2 remains implementer/ordinary reviewer, not a code owner.
2. **Option B — make M1 a required reviewer for all gate/shared changes.** Would change approval routing and/or add a bottleneck, and would conflict with the live four-person pool unless CODEOWNERS/rules were separately changed. Rejected.
3. **Option C — adopt #348's M3-exclusive approval for verification/guest paths.** That proposal is open/unmerged, would reduce the pool for those paths, and M3 is outside the active three. Rejected for D-02.
4. **Do nothing.** Leaves two conflicting current guides and prevents a reliable review-card baseline. Rejected.

## Decision

1. **Formal approval follows the current CODEOWNERS approval pool.** Any ONE valid `APPROVED` review from M1 (@leesirleesirlee-star), M3 (@chenfanaichifan), M4 (@hxw64) or M5 (@lyz200807), together with the required checks and current branch-protection rules, satisfies the formal gate. Never approve your own PR; an unavailable approver is a reason to hold, not to lower the rule. M2 (@huajinyao) remains an implementer/ordinary reviewer, **not** a code owner.
2. **Affected module-owner input is consultation.** For shared interfaces or contract changes, request and record input from the affected module owner(s). That input is technical advice; it is not formal approval and does not create a veto unless a separate current rule says otherwise. Current rules include required checks, independent-verification requirements and contract/fixture protection; this ADR adds no new mandatory approver and removes none.
3. **Limit of this change.** Only the `CONTRIBUTING.md` Review section and this ADR are changed. There is **no change** to CODEOWNERS functional lines, the approval pool, the `protect-main` ruleset, branch protection, required status checks, `test`/`modules` gates, CI, module ownership, module path scopes or any contract/verdict/capability/release semantics.
4. **Effective on merge.** Until this ADR and its `CONTRIBUTING.md` implementation merge, teams follow the live CODEOWNERS/ruleset policy for formal approval and record the conflict as unresolved. After merge, `CONTRIBUTING.md` uses the wording below and the current CODEOWNERS/AGENTS/modules policy is unambiguous.
5. If CODEOWNERS or the live ruleset later changes, the actual current settings govern; this ADR does not freeze their content. Any change to the approval pool, routing or required checks requires its own decision and authorization.

The implementing `CONTRIBUTING.md` Review wording is:

> - Formal approval: any ONE APPROVED review from the current CODEOWNERS approval pool (M1/M3/M4/M5), plus green `ci / test` and `ci / modules` and the current branch-protection rules.
> - Request and record input from affected module owners for shared interfaces or contracts. That input is consultation, not formal approval.
> - M2 is an implementer/ordinary reviewer, not a code owner. Never approve your own PR; never merge with a failing required check.
> - Squash merge only; delete the branch after merge.

## Consequences

- **Positive:** the review guidance, live ruleset, CODEOWNERS, AGENTS and modules registry now state one formal-approval rule; E0-01 answers and E2 review cards can use a single reference; no new gate or permission change.
- **Negative/risks:** M1 is no longer described as an obligatory reviewer of all shared files; affected owners must be consulted deliberately and the consultation recorded. M3/M5 remain formally eligible but are outside the active three, so the pilot does not assume their availability. Approvals are not transferable and stale approvals must be re-obtained on a changed head per the existing ruleset.
- **Follow-up work:** merge this contract ADR PR and the stacked `module:infra` CONTRIBUTING PR with normal checks and current-head reviews; then E1-02 can link to the single clarified policy. No approval or permissions change is made by this ADR alone.

## Affected artifacts and owners

- Contract / schema: this new ADR file under `docs/adr/` (module:contract); no schema change.
- Fixture / corpus: none.
- Verdict vocabulary: none.
- Module paths / registry: none.
- Codeowners: unchanged.
- Docs: `CONTRIBUTING.md` Review section only, in a separate stacked `module:infra` PR.

## Links

- Issue: #411
- PRs: the `module:contract` ADR PR and stacked `module:infra` CONTRIBUTING PR under issue #411
- Evidence: `BDRE-E0-Governance-Audit-2026-12-20.md` (ruleset audit), `BDRE-E1-01-Policy-Decision-Brief-2026-12-20.md` (decision options)
