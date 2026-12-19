# ADR-0019: Temporary Two-Person P0 Execution Delegation

- **Status:** PROPOSED — NOT ACCEPTED — NOT EFFECTIVE
- **Date:** 2026-12-19
- **Owner author:** P (@huajinyao / M2)
- **Approval required:** one unconflicted qualified approver from M3, M4, or M5 (or a formally authorized higher project-governance authority). M1 (@leesirleesirlee-star) must recuse from approving this ADR because it affects M1's own review/approval role; P/M2 cannot approve their own expansion. If no qualified unconflicted approver is available, this ADR remains BLOCKED.
- **Related:** modules.json, AGENTS.md, CONTRIBUTING.md, CODEOWNERS, protect-main ruleset, ADR-0018 (separate, not effective), D-01A #402/#403 (separate), #404 retrospective audit (BLOCKED), T0-02/T0-05.

## 1. Context

- P0 remains OPEN; Gate A-E OPEN; Release NOT_REQUESTED; Stage 0 BLOCKED.
- Current modules.json assigns P/M2 to contract, infra, gui, jobs, evolve; M3 to fixture, guest, verify; M4 to analysis, ai, audit; M5 to repair. Cross-module writes require a formal temporary delegation or other valid governance authorization.
- M1 is already in the CODEOWNERS approval pool and can satisfy the formal approval gate for any path; this ADR does not need to remove M3/M4/M5 from CODEOWNERS or transfer module ownership to enable M1's formal approvals.
- M1 is also the author/approver/merger of #404 and cannot self-certify the historical governance process. #404 audit remains BLOCKED pending an unconflicted authorized decision.
- M4 (@hxw64) was active on 2026-12-19 (batch review/APPROVED of docs-only #382/#373); this is activity evidence only, not approval of this ADR or D-01A.
- A temporary delegation is needed so P can complete P0 engineering across modules while preserving single-module PRs, independent technical review, formal approval, M3 independent verification, and recusal rules.

## 2. Proposed Decision (temporary, not a transfer of ownership)

| ID | Term | Proposed content |
|---|---|---|
| A01 | Authorized executor | P = @huajinyao / M2 |
| A02 | Task scope | P0-0 through P0-10 as defined by the approved V2.1.0 task set and the P0 remaining-task plan |
| A03 | Module scope | contract, infra, gui, jobs, evolve, repair, fixture, guest, verify, analysis, ai, audit — implementation within each module's paths only |
| A04 | Type of authorization | temporary P0 execution delegation; owner-of-record remains unchanged |
| A05 | Execution permissions | modify code, tests, docs, and related implementation within the delegated task/path scope; no unilateral schema/interface changes without the required ADR/review |
| A06 | PR rule | one PR per module and per task scope; no cross-module bundling; module:integration is not a general bypass |
| A07 | Technical review | M1 is designated temporary module technical reviewer for P's P0 PRs, with technical review recorded separately; if current rules require a different person for any module, a formal exception or additional reviewer must be obtained first |
| A08 | Formal approval | M1, as an existing CODEOWNERS approval-pool member, may give formal Code Owner approval under current rules; M3/M4/M5 retain their current CODEOWNERS/approval rights |
| A09 | Review records | Module Technical Review and Formal Code Owner Approval must be recorded separately even when performed by the same M1 |
| A10 | Term | from the ADR's formal effective date until P0 acceptance or earlier revocation |
| A11 | Recusal | P must not approve P's own work; M1 must not self-approve the expansion of M1's role or self-certify #404; any approver with a conflict must disclose and recuse |
| A12 | Termination | P0 completion, authorization revocation, permission expiry, or failure of security/independence conditions |
| A13 | Existing ownership | modules.json owners remain unchanged unless a separate formal decision changes them; no transfer of M3/M4/M5 ownership occurs by this ADR |
| A14 | Historical gaps | #367/#368/#404 historical review/governance gaps are not cured by this ADR; #404 remains BLOCKED and is not a repair precedent |

## 3. Approval path

1. Preferred: one unconflicted M3/M4/M5 member gives a one-time formal governance approval of this ADR (no daily engineering participation required); the approval must be recorded against the exact ADR version/commit.
2. If none is available: a higher project-governance authority with verifiable appointment authority provides a written exception covering who may approve, scope, term, recusal, and alignment with current GitHub protections.
3. This ADR cannot be approved by M1 acting alone on the expansion of M1's role, nor by P/M2. Administrator bypass, fabricated reviews, or CI/workflow changes are not substitutes.
4. If neither path is available, this ADR and cross-module P0 work remain BLOCKED.

## 4. Implementation phases (only after the ADR is effective)

1. **ADR PR (this change):** record the decision, responsibility matrix, term, and approval; no business code.
2. **Rules/implementation PR (after approval):** update AGENTS.md/CONTRIBUTING.md and, if needed, module-execution checks to recognize delegated executors; preserve original owner-of-record and module seats; add audit constraints for term/task/path; no changes to CODEOWNERS/ruleset/modules.json unless separately approved and consistent with the approval.
3. **P0 engineering PRs:** one module per PR; M1 technical review and formal approval recorded separately; M3 independent verification remains separate and cannot be replaced by M1's approval; M4 D-01A approval and other specific approvals remain required where applicable.

## 5. Boundaries and exclusions

- #369 is an existing M2/jobs PR and does not depend on this ADR; its refresh is independent. This ADR does not authorize any additional #369 scope.
- D-01A #402/#403: M4 formal approval remains required; this ADR's approval does not substitute for it; #402/#403 are not merged; M1 must recuse as author/beneficiary.
- #404: retrospective audit remains BLOCKED pending the authorized unconflicted decision; repair writes are not authorized by #404 precedent.
- M3 independent verification: P0-09-2, P0-09-3 and R1-T17 remain HELD/BLOCKED; M1's PR approval does not replace them.
- T0-07 remains PARTIAL/NOT ACCEPTED; T0-02/T0-05/T0-06 remain subject to independent review; this ADR does not close them.
- Production support/Release remains NOT_REQUESTED; this ADR does not grant approval for Release or production trust-root key custody.
- D1 key custody/trust-root roles remain with the designated roles unless separately changed by formal governance; P/M2 does not take over key custody by this ADR.

## 6. Evidence and open items

- Current #404 audit is BLOCKED (M1 disclosure comment 7868177154); #367/#368/#404/#400 formal approvals are historical facts only.
- Current approvals on #382/#373 are docs-only reviews, not approvals of this ADR or D-01A.
- P0 remaining plan and T0 records are external/local evidence pending formal submission and review.
- This ADR does not by itself authorize any PR merge; each PR still requires its exact-head approval and applicable gates.

## 7. Approval record (to be completed only by an authorized unconflicted approver)

| Approver | Role | Date (UTC/SGT) | ADR commit reviewed | Decision | Conditions | Recusal/notes |
|---|---|---|---|---|---|---|
| (none yet) | — | — | — | PROPOSED | — | — |

**Current disposition: PROPOSED / BLOCKED — no qualified unconflicted approval recorded.**
