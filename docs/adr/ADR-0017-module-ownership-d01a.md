# ADR-0017: Module ownership D-01A for the active three-seat roster

- **Status:** accepted, 2026-12-19 (project-owner direction; becomes effective when merged)
- **Date:** 2026-12-19
- **Deciders:** Project owner / M1 (@leesirleesirlee-star) authorised the change and target ownership; the implementing PR requires formal approval from M4 (@hxw64) (see Conflict of interest).
- **Supersedes:** The module-owner assignments for `fixture`, `guest`, `verify` and `repair` in `docs/plan/01-team-ownership.md` sections 0 and 3. The earlier text is retained as history.
- **Related:** D-01A, E1-07, `modules.json`, `AGENTS.md`, `.github/CODEOWNERS`, `docs/plan/01-team-ownership.md`, `START-HERE.md`, `docs/README.md`

## Context

On 2026-12-19 the project owner confirmed the active maintainers for the three-person pilot are M1 (@leesirleesirlee-star), M2 (@huajinyao) and M4 (@hxw64). M3 (@chenfanaichifan) and M5 (@lyz200807) remain seats in the approval pool, but they are not in the active three.

At main `536f673`, `modules.json` still records M3 as owner of `fixture`, `guest` and `verify`, and M5 as owner of `repair`. Under that registry only 8 of the 12 modules have an owner among the active three. A coordination backup does not grant write scope, so the four remaining modules cannot be treated as available capacity without an ownership decision.

The project owner first authorised the owner-change route and then asked for the target ownership in D-01A to be implemented. This ADR records that direction and the resulting allocation. The change is governance-only: it does not change the product, contracts, fixtures, verdict vocabulary, evidence requirements or any approval rule.

Open proposal #348 and stacked PRs #349/#350 would make M3 an exclusive formal approver for independent verification and guest paths. They are not merged and are not adopted or changed by this ADR. Approval routing remains the existing four-person pool. If this ADR merges first, those open PRs need to be rebased or closed by their owners.

Repair must remain separate from the verifier and from frozen expectations. Moving all four modules to one owner would make one person the sole owner for both repair implementation and verification/fixture expectations. That option was rejected.

## Options

1. **Keep M3/M5 as owners and rely on coordination only.** No approval change, but four modules still lack an active owner and subject-matter responsibility remains with unavailable seats. Rejected.
2. **Move all four modules to M1.** Closes the owner gap, but combines repair and verification/fixture under one owner and weakens the repair/verification boundary. Rejected.
3. **Move `fixture`, `guest` and `verify` to M1, and `repair` to M2.** All 12 modules get an active owner while analysis/AI/audit (M4), repair (M2) and verification/fixture (M1) remain different owners. Chosen.
4. **Do nothing.** Leaves only 8 directly writable modules and leaves the registry inconsistent with the confirmed active roster. Rejected.

## Decision

1. After this ADR and the implementation merge, `modules.json` records the following owner and seat changes:

   | Module | Previous owner | New owner | New seat |
   |---|---|---|---|
   | `fixture` | `@chenfanaichifan` (M3) | `@leesirleesirlee-star` | M1 |
   | `guest` | `@chenfanaichifan` (M3) | `@leesirleesirlee-star` | M1 |
   | `verify` | `@chenfanaichifan` (M3) | `@leesirleesirlee-star` | M1 |
   | `repair` | `@lyz200807` (M5) | `@huajinyao` | M2 |

   The resulting module counts are M1: 3 (`fixture`, `guest`, `verify`), M2: 6 (`contract`, `infra`, `gui`, `jobs`, `evolve`, `repair`) and M4: 3 (`analysis`, `ai`, `audit`). M3 and M5 no longer have module-owner rows.

2. **Approval and implementation authority are not changed.** The formal approval pool remains M1 (@leesirleesirlee-star), M3 (@chenfanaichifan), M4 (@hxw64) and M5 (@lyz200807), with any ONE APPROVED review satisfying the documented formal gate. `CODEOWNERS` approval lines, the `protect-main` ruleset, required `test`/`modules` checks, merge permissions and CI enforcement remain unchanged. M2 remains an implementation owner and ordinary reviewer, **not** a code owner. M3 and M5 keep their seats and approval-pool eligibility without owning module rows.

3. **Separate repair from verification and frozen expectations.** M1 owns `fixture`, `guest` and `verify`; M2 owns `repair`; M4 owns `analysis`, `ai` and `audit`. For one behaviour claim, repair implementation and verification/expected-result changes remain separate module PRs and must not have the same person as sole author or sole decision source on both sides. Frozen contract/corpus rules and the independent-verification red line in `docs/plan/32-independent-verification-redline.md` remain in force. Ownership does not merge modules or allow one module to read another module's forbidden paths.

4. **Conflict of interest and approval for this change.** Implementing this ADR makes M1 and M2 beneficiaries: M1 gains three module rows and M2 gains `repair`. Both must disclose that role. Under the active-three pilot rule, a Critical change needs the author plus two independent active reviewers. The implementation is authored by M1 or M2, the other active members review independently, and **M4 (@hxw64) must give the formal approval** because M4 is the only active approval-pool member who does not gain a module from this change. M1's review or approval cannot substitute for M4's formal approval. If M4 has contributed implementation or is unavailable, do not merge.

5. **Effective state and rollback.** This decision takes effect only when the `module:contract` ADR PR and the `module:infra` registry/docs PR are merged to `main` and the merged registry is re-read. Before the registry PR merges, the previous owners remain authoritative and the active three directly write only the 8 modules they already own. After merge, `modules.json` is the machine-readable source of truth; any later reversal requires an authorised follow-up ADR/PR, not a silent edit. Historical decision records are not rewritten.

## Consequences

- **Positive:** all 12 modules have an owner among the active three; the 3/6/3 split matches the pilot primary-coordinator matrix; repair, verification/fixture and analysis/AI/audit retain separate owners; no approval or security gate is weakened.
- **Costs and risks:** M2 carries six module rows and the main implementation load; weekly load review must watch this concentration. M3 and M5 remain formally eligible approvers but are outside the active three, so the pilot must not assume their availability. The open #348/#349/#350 stack overlaps this area and will need rebase or closure if this change lands first.
- **Follow-up work:** update `modules.json`, `CODEOWNERS` comments, `AGENTS.md`, the ownership amendment and onboarding/docs references; add registry tests that lock the 12-module 3/6/3 ownership; complete the independent review and M4 formal approval before merge. Any change to the approval pool, approval-routing rules or branch protection needs a separate decision.

## Affected artifacts and owners

- Contract / schema: none. `docs/adr/ADR-0017-module-ownership-d01a.md` is an ADR file under the contract path, delivered as a `module:contract` PR.
- Fixture / corpus: ownership only; no fixture, case or oracle content changes.
- Verdict vocabulary: none.
- Module paths (`modules.json`): round-trip edits for the four moved rows and ownership metadata; path scopes and dependency lists unchanged.
- Codeowners: comments only in `.github/CODEOWNERS`; all approval lines remain the four-person pool.
- Documentation/tests: `AGENTS.md`, `docs/plan/01-team-ownership.md` amendment, `START-HERE.md`, `docs/README.md`, historical-scope note in `docs/plan/04-module-matching.md`, `tests/test_module_map.py`.

## Links

- Issue: #401
- PRs: #402 (this `module:contract` ADR); the stacked `module:infra` registry/docs PR is linked under issue #401
- Gate record: none; this is a governance ownership decision, not a product or evidence gate
