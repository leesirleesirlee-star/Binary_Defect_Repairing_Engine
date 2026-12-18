# M1 Governance Decision Request - P0 Full Clearance

**Status: M1 FORMAL DECISIONS RECORDED for D1-D3 (M1 @leesirleesirlee-star, 2026-12-18; source #387 issuecomment-7843857469 / #362 issuecomment-7843858524); D4 is NOT decided by that record and remains PROJECT_OWNER_DIRECTION_RECORDED / PENDING_FORMAL_M1_D4. See 30-m1-decision-records-2026-12-18.md (authoritative verbatim decision record). PENDING references below are the original request.** Docs-only; no production implementation, key/signing scheme, schema change, permission change or CODEOWNERS change is made or implied by this document. M2 does not decide these items and does not self-approve/merge.**

- Date: 2026-12-18 22:35 Asia/Singapore.
- Baseline: main 0d0ce564867de524786e58a65a846864cbe2137b; open PRs 57 (snapshot); P0 critical chain 0 approvals / 0 merged; 6 PRs merged since prior snapshot (#358/#359/#363/#365/#374/#375).
- Temporary responsibility arrangement (proposal, not yet applied to GitHub): M1 coordinates P0 clearance and M1-owned governance decisions; M2 continues implementation/tests/docs/evidence/audit preparation; M3's review/coordination tasks may be temporarily coordinated by M1 while M3 is unavailable. This does NOT transfer formal approval/merge rights or change CODEOWNERS; any formal approval/merge must follow current repository governance and authorized current-head review. M2 never self-approves or merges.

## D1. Verifier Signature Authenticity (P0-09-2, #387)

Context: P0-09 audit #383 found that product persistence/GUI/CLI integrity validates internal consistency and bindings but not cryptographic verifier authenticity; two_proof_gate signature hooks are optional/default require_signature=false; OutcomeV2/EvidenceBundle carry no verifier signature; a local artifact writer could forge signed_by_verify=true with consistent artifacts. Threat model/options are in #387 (PENDING_M1_DECISION).

M1 must decide:
1. Whether production Verifier Attestation for Verified claims must use cryptographic signatures (or explicitly accept a trusted-artifact-store threat model with bounded deployment assumptions).
2. Signature algorithm and key/trust-root ownership responsibility (no algorithm selected by M2).
3. Private-key custody/storage, rotation, revocation, expiry and public-key distribution/trust root requirements.
4. Exact signed payload/coverage: Job/request identity, Original Binary, Candidate, Manifest, Contract, Contract freeze, CaseSet/Execution CaseSet, Strategy/Capability/Oracle/Validation records, Verifier verdict, Outcome claim/scope, EvidenceBundle hash/key identity/version.
5. Independent verification requirements at persistence and GUI/CLI projection; behavior for missing/invalid/unknown-key/rotated/revoked signatures (fail closed).
6. Scope of any production Verified/Release prohibition until D1 implementation/schema version/trust root are approved and tested; treatment of existing unsigned evidence/historical results.

Until D1 decision: do not implement production signing/key management, do not treat signed_by_verify=true or signature metadata as cryptographic proof, do not claim production-grade verifier authentication, and keep production Verified/SUPPORTED/Release blocked where applicable.

## D2. P0-09-1-R1 Approval Revocation / Execution Race

Context: P0-09-1 stack enforces authoritative persisted task approval and immutable strategy bytes through Jobs -> Service -> Engine, but a task revocation after the authoritative read and before Apply is not protected by a lock/atomic transition/lease.

M1 must decide:
1. Whether strong real-time revocation is required for this product.
2. Whether to authorize lock, atomic state transition, execution lease or another mechanism; where the final atomic authorization check belongs (before Apply/Engine).
3. Semantics for tasks already in execution when revocation occurs (cancel, complete, fail, audit-only).
4. Required evidence/limitations for the interim: no strong real-time revocation claim; current P0-09-1-R1 residual remains open until a mechanism is approved and implemented.

## D3. Verifier / Oracle Authority and Semantics

Decision-support options, binding matrix, failure states and negative tests: 25-d3-oracle-authority-impact-analysis.md (PENDING_M1_DECISION).

Context: P0-09/P1 audits and #387 identify unresolved governance semantics separate from code defects.

M1 must decide:
1. Final authority of Oracle verdicts and how independent verification results bind to OutcomeV2.
2. Trust root and required inputs for Independent Verifier; treatment of Engine self-report, AI outputs, fact extractors and provider metadata as non-authoritative inputs.
3. Handling of failed, unsupported, not_run, uncertain, budget_exhausted and Oracle expiry states; no upgrade of non-pass states to Verified.
4. Necessary conditions for production Verified and Release; separation of Evidence integrity, verifier authenticity and human release authorization.
5. Which capability classes/backends may enter the production path (E9/Scribe research-only PoCs and P1 tracks remain research-only unless separately approved).

## D4. P0 Scope, Deferred Items and Historical Evidence (confirmation)

Decision-support evidence: 26-publication-evidence-audit.md (#275), 27-provider-capture-evidence-boundary-audit.md (#356/#357), 28-d4-scope-impact-analysis.md (candidate classifications only; PENDING_M1_DECISION).

M1/owner confirmation requested:
1. #268 (generic guest runner/real Linux guest acceptance): issue is closed in GitHub; evidence audit 24-guest-sandbox-evidence-audit.md records GUEST_CLOUD_ACCEPTANCE_CONFIRMED (#360 cloud run 50264568670, 7/7, open PR) and GENERIC_GUEST_ACCEPTANCE_CONFIRMED (real root-guest cgroup + Lima/VZ backend evidence), while PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED remains NOT CONFIRMED. Confirm whether existing evidence is sufficient for P0 closure of #268/generic guest, and what additional production sandbox/deployment evidence M1 requires.
2. #275 (Charter V2.0.1 publication/reference/provenance): issue is closed and PR #365 is merged; publication/reference/provenance acceptance is marked DEFERRED pending M1 confirmation, not automatically CLOSED by merge. Confirm whether it affects this P0 completion definition.
3. #355 (GUI capability/evidence integration/legacy route retirement): issues/PRs partly merged (#359 merged) and remaining PRs (#367/#368/#369/#382) open; confirm acceptance expectations after P0-09 stack.
4. #356/#357/#353 live-AI/provider scope: open; capture integration #370 blocked by #372; real over-read re-call deferred; confirm allowed scope and whether P0 requires live orchestration now or can remain deferred/guarded.
5. P1/P2 stacks (#311-#318, #320/#322, #327-#330, #336-#345, #349-#351, #374-#380): confirm which are in the P0 clearance boundary versus tracked separately; do not close P0 by silently dropping them.

## Requested decision format

For each of D1, D2, D3, D4 record: DECISION (approved option/scope), DECIDED_BY (authorized role), DATE, BOUNDARIES (allowed/forbidden), REQUIRED IMPLEMENTATION PR(S), EFFECT ON P0/Verified/Release, RESIDUALS. Until recorded, status is PENDING_M1_DECISION and M2 does not implement or claim approval.


## D5 follow-up / final acceptance
- Unified-main final audit plan/template: 29-unified-main-final-audit-plan.md (PENDING after authorized merges; nine P0 gates + #383 final audit + closure table; M2 prepares/executes evidence, M1/approvers decide/approve).
