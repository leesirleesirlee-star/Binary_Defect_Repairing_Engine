# ADR-0019: Temporary Two-Person P0 Execution Delegation

- **Status:** PROPOSED — NOT ACCEPTED — NOT EFFECTIVE
- **Date:** 2026-12-19
- **Author / temporary executor:** P (@huajinyao / M2)
- **P0 team:** P/M2 is the sole P0 implementation executor; M1 (@leesirleesirlee-star) is the sole P0 technical reviewer, Code Owner approver, and internal acceptance authority.
- **Required governance basis:** a written authorization by the recognized project owner who issued the 2026-12-15 project-owner direction (or a formally documented successor with the same authority). This is a one-time authorization of P's temporary execution scope, not a request for M3/M4/M5 participation. M1 reviews the implementation as an existing Code Owner; this ADR does not expand M1's GitHub permissions or Code Owner authority.
- **Explicit exclusion:** M3, M4, and M5 are not P0 executors, reviewers, approvers, fallback approvers, verification operators, or task dependencies under this ADR. Do not request them on P0 PRs or assign them P0 work.
- **Related:** modules.json, AGENTS.md, CONTRIBUTING.md, .github/CODEOWNERS, protect-main ruleset, ADR-0018 (separate and not effective), D-01A #402/#403 (separate workstream), #404 retrospective audit (separate and blocked), T0-02/T0-05.

## 1. Context and current constraints

- P0 remains OPEN; Gate A-E remain OPEN; Stage 0 remains BLOCKED; Release remains NOT_REQUESTED.
- The current module registry assigns the record owners by module. This ADR does not transfer or rewrite those owner-of-record assignments.
- Current AGENTS.md and CONTRIBUTING.md prohibit cross-module edits by a non-owner. A temporary P0 execution delegation and a corresponding implementation PR are therefore required before P edits another module's paths.
- The current protect-main ruleset requires one approving Code Owner review. M1 is already listed in CODEOWNERS for every path, so M1 alone can satisfy the current formal approval gate. No M3/M4/M5 approval is necessary for a P0 PR.
- P authors P0 implementation PRs. M1 does not author the P0 implementation being reviewed, and does not approve M1-authored work. This avoids self-approval.
- The system-level Independent Verifier remains a mandatory software component. It must independently derive allowed edits from the frozen contract and original binary and must not trust the engine, model, or manifest self-report. This software independence is not a requirement for M3 to participate as a person.
- The two-person arrangement is an internal project execution and review arrangement. It is not represented as an external third-party audit or independent certification.

## 2. Proposed decision: two-person P0 operating model

| ID | Term | Decision |
|---|---|---|
| A01 | P0 implementation executor | P = @huajinyao / M2 only |
| A02 | P0 task scope | P0-0 through P0-10, under the currently approved V2.1.0 task set and its accepted clarifications |
| A03 | Temporary module scope | contract, infra, gui, jobs, evolve, repair, fixture, guest, verify, analysis, ai, audit; only files required by an approved P0 task |
| A04 | Delegation type | temporary P0 execution delegation; no permanent module ownership transfer |
| A05 | P execution rights | P may implement code, tests, documentation, and P0 integration changes within the delegated module paths after this ADR becomes effective |
| A06 | Module boundaries | one module per PR; exactly one module label; no general module:integration bypass; no unrelated cleanup |
| A07 | Sole P0 reviewer | M1 performs the technical review of each P-authored P0 PR |
| A08 | Sole P0 formal approver | M1 uses the existing Code Owner status to submit the exact-head APPROVED review required by protect-main |
| A09 | Review record | M1's review records the technical review checklist and the formal Code Owner decision separately in the same review record; no second human reviewer is required for P0 |
| A10 | Project-owner authorization | the recognized project owner records the one-time delegation authorization before cross-module implementation begins; this does not make the project owner a P0 executor or routine reviewer |
| A11 | Recusal | P must not approve or merge P's own work. M1 must not approve a PR authored by M1. M1 is not recused from this ADR solely because the existing Code Owner approval process is being applied; no new M1 permission or authority is granted |
| A12 | Term | from the effective date until P0 acceptance, earlier revocation, or the recorded expiry date |
| A13 | Existing owners | module owner-of-record entries remain unchanged; M3/M4/M5 retain their historical ownership records but have no assigned P0 duties under this temporary plan |
| A14 | Historical gaps | no historical review, approval, audit, or merge is retroactively certified or cured by this ADR |

## 3. Authorization and review path

1. The recognized project owner issues a written one-time authorization for P's temporary P0 cross-module execution scope. The authorization must identify the scope, effective date, expiry/termination condition, and the fact that module ownership remains unchanged.
2. P records that authorization in the approval table below and implements the corresponding rules PR. If the recognized project-owner authority cannot be evidenced, this ADR remains BLOCKED; do not substitute M3, M4, or M5 as fallback approvers.
3. M1 reviews the ADR/rules implementation as an existing Code Owner and records one exact-head APPROVED review only after confirming that the written project-owner authorization exists, the scope is limited, the module checks enforce the delegation, and no CODEOWNERS/ruleset bypass was introduced.
4. For every later P0 implementation PR, request M1 only. M1 performs the technical review and formal Code Owner approval. Do not request M3/M4/M5, and do not make their review or approval a merge prerequisite.
5. Each PR still requires exact-head test/modules success, resolved threads, the required M1 review, and all ordinary repository checks. No old approval is carried over after a Head change.
6. If the project-owner authorization is absent or invalid, cross-module P0 writes remain BLOCKED. The permitted M2-owned work may continue within current module boundaries.

## 4. Implementation phases

1. **ADR PR:** record this two-person operating model and the project-owner authorization; no business-code changes.
2. **Delegation-enforcement PR:** after the authorization is recorded, update AGENTS.md, CONTRIBUTING.md, and the module-scope checker so that P is accepted as the temporary P0 executor only for declared P0 tasks, declared module paths, and the effective term. The checker must fail closed for expired, out-of-scope, or unlabelled changes.
3. **P0 implementation PRs:** P authors one-module-at-a-time changes. M1 is the only requested P0 reviewer and the only P0 formal approver. Preserve current CODEOWNERS and protect-main rules unless a separate, explicit project-owner decision changes them.
4. **P0 acceptance:** M1 reviews the evidence matrix and signs the internal P0 acceptance record. This does not automatically authorize production Release.

## 5. Verification and independence boundaries

- The Independent Verifier remains a separate deterministic software component. It derives the allowed edit set from the frozen contract and original binary, independently validates the candidate, and writes its own verdict. Engine self-report and candidate-manifest equality are never sufficient.
- The Behaviour Proof and Compliance Proof must bind the same immutable Original, Contract, CaseSet, Oracle, Strategy, Candidate, and execution context hashes.
- P may implement both the engine and verifier modules under this temporary execution delegation, but must preserve strict package/API separation and negative tests. M1 reviews the code, test independence, mutation cases, and evidence. The project must disclose that it has no separate third-party human auditor under the two-person arrangement.
- No missing, unsupported, not_run, unverified, uncertain, timed_out, or budget_exhausted result may be treated as PASS.
- M1's review is a human engineering review; it does not replace the Independent Verifier's runtime/structural checks, and the verifier does not replace M1's review.

## 6. Explicitly separate workstreams (not P0 staffing dependencies)

- **#369:** existing M2/jobs work; its current-head review remains a separate M1 task and does not depend on this ADR.
- **D-01A #402/#403:** a separate ownership/governance workstream, not a P0 prerequisite. No M4 approval is required for the two-person P0 plan. Do not merge or alter those PRs as part of this ADR.
- **#404 retrospective audit:** remains BLOCKED as a separate historical governance audit. It is not a precedent for repair writes and does not assign a P0 task to M3/M4/M5.
- **T0-07 / Stage 0:** retain their current statuses until the required source materials and M1 acceptance are complete. They do not assign P0 work to M3/M4/M5.
- **Production trust-root key custody / Release:** this ADR grants no production key custody, Release authority, or production SUPPORTED claim. Any such work remains outside this temporary P0 delegation unless separately authorized by the recognized project owner.

## 7. Evidence and authorization record

| Record | Authority / owner | Date | Exact document or commit | Decision |
|---|---|---|---|---|
| Project-owner delegation authorization | Recognized project owner under the 2026-12-15 direction | pending | pending written record | PENDING |
| ADR technical and Code Owner review | M1, existing Code Owner | pending | exact PR head to be reviewed | PENDING |

**Current disposition: PROPOSED / BLOCKED / NOT EFFECTIVE.** No cross-module P0 implementation may begin under this ADR until the project-owner authorization is recorded and M1 has approved the exact ADR head. No M3/M4/M5 review or approval is requested or required by this ADR.
