# External independent review record (ChatGPT web, 2026-12-18)

**Status:** review received and dispositioned; not approval. Full reply texts are preserved in the workspace (chatgpt-reply-BC-2026-12-18.md, chatgpt-reply-DE-2026-12-18.md) and were relayed into the DeepSeek Harness session.

## A. P0 blockers / false-PASS audit

- A1: 7/7 real provider + Cloud verifier evidence, candidate/original SHA binding, AI not writing verdict, #361 guard authoring (category coverage incomplete), #364 explicit fail-closed adapter, #359 two real GUI defects fixed, #365 final 61-page PDF QA, #366 metadata capture (not historical evidence) — acknowledged.
- A2 (FIXED): provenance-binding.json recorded cloud_run_verified=50245428823 while latest evidence cited 50246974972. Re-audited: both runs are real 7/7 successes on identical candidate SHAs (50245428823 on a52adbc0 before provenance metadata; 50246974972 on 6e3abcba). #360 new head 44bd6c7f sets cloud_run_verified=50246974972, keeps prior_cloud_run_verified=[50245428823], records artifact 17204596606 summary SHA-256 276d6433..., per-fixture verdict JSON SHA-256/candidate/original/prompt/response/criteria/github_run_id; live-ai.json and evidence-matrix.json synced; downloaded artifact summary retained as cloud-verification-artifact-summary-50246974972.json; candidate hashes asserted equal; cloud run 50264568670 success on 44bd6c7f.
- A3 (FIXED): #365 PR description updated from superseded 64-page export b0f7cfb8... to fixed 61-page PDF b358d38a... (2,048,168 bytes), with the 5 initial defects and superseded history.

## B. #353 product-default Live-AI path

External review conclusion: #353 and #355 are not in conflict; do NOT restore old /api/pipeline/live; migrate Live-AI into RepairJobV1 + unified Jobs Service, with GUI reading persisted provenance. Must not unilaterally change scope to benchmark-only; if deferring default live-AI, GUI plan_origin=live_model, provider/Cloud GUI display, or guard-class validation, M1 must formally approve the scope change. Recommended new work packages (NOT YET IMPLEMENTED):
1. AI authoring/guard hardening (module:ai): per-class schema/semantic/compiler/negative tests, guard classes mapping, stack adapter boundaries; existing #361/#364/#366 are partial and must not be equated with full system.
2. Jobs Service live-AI orchestration (module:jobs + module:ai): add authoring states within RepairJobV1 (no second LiveRepairJob); LivePlanProvenanceV1 (origin, provider, requested/response model, request id/status, prompt/response/envelope SHA, usage, generated_at, authoring revision, strategy artifact SHA); engine applies; formal approval remains; mock/template must be labelled and never shown as live_model; replay reuses StrategyArtifact without provider call.
3. GUI live-AI evidence projection (module:gui): show plan_origin, provider/model/request id/prompt/response/usage, strategy artifact SHA, approval, candidate/original/cloud run/verifier/evidence from persisted data; no GUI verdict computation; tests: Jobs lifecycle, replay-no-provider, GUI projection, GUI/CLI parity, real Cloud product default path.
- Current state: NOT implemented; #353 remains OPEN; requires implementation or M1 formal scope decision.

## C. #355 four-surface remaining gaps

External review: four-surface = API + persisted artifacts + GUI + CLI for the same RepairJobV1; verifier remains sole independent verifier.
- P0 MUST-FIX (not yet implemented):
  1. GUI trusts persisted verified claim and does not re-check Candidate CAS. Add read-only integrity inspection (outcome, candidate artifact, manifest, evidence bundle; recompute candidate SHA; verify hashes/bindings; downgrade to unverified/integrity_error on mismatch without rewriting verifier verdict). Proposed files pipeline/jobs/outcome_integrity.py + tests/jobs/test_outcome_integrity.py + tests/app/test_verified_outcome_cas_revalidation.py.
  2. OutcomeV2/EvidenceBundle CLI inspect/validate (currently no public CLI emits/validates OutcomeV2/bundle/release; only fail-closed status checks).
  3. Legacy null-capability verified outcome isolation/policy (current schema-allowed; owner decision needed).
  4. Oracle validity policy: decide immutable/versioned/content-addressed (no time expiry) vs real time expiry/revocation; ADR/policy required; currently OracleProfileV1 has no expiry field.
- May be explicitly deferred residual risk (M1 acceptance): Release emitter; registered fixture migration to unified entrypoint (currently legacy_fixture_demo separation).
- Current state: four-surface audit exists with 20 tests + app 294 passed and two fixes, but the above P0 must-fix items are NOT closed; #355 remains OPEN.

## D. Provider request-ID / over-read response hash

External review minimum closure: merge #366 capture capability first; only then perform a REAL provider re-call for over-read-01, saving request/response times, requested/response model, request_id with truthful status (not_returned if absent), raw provider envelope or controlled raw response, response_sha256 of actual raw content, provider_envelope_sha256, usage, generated_at; pass response through schema/semantic validation; run approval → deterministic apply → candidate → GitHub Cloud → independent verifier → OutcomeV2 → EvidenceBundle; preserve old evidence untouched; new separate record. Do not reconstruct raw response from plan/strategy; do not claim historical request IDs; do not put real re-call into #366 unit tests.
- Current state: NOT done; existing evidence remains not_captured / response hash not stored; #366 open (head 25810f45); #357 remains OPEN.

## E. Recommended execution order (external review)

1. Close #360/#365 evidence/publication (A2/A3 fixed; cloud run 50264568670 on #360 44bd6c7f; #365 61-page checker pass).
2. Review/merge #366 metadata capability (current-head approval required).
3. After #366 merge: real provider re-call for over-read-01 only; full chain; preserve history.
4. #355 P0 four-surface closure: OutcomeV2/Evidence CLI, Candidate CAS revalidation, capability fail-closed, legacy null-capability isolation, Oracle validity policy.
5. #353 Live-AI product default path: unified RepairJobV1 + Jobs authoring + GUI projection; no old route/no second task system.
6. P0-09 final audit on clean merged main + final M1 review package + approvals.

## Approval/decision boundaries (external review)

- M1/authorized decisions: keep #353 default live_model objective vs scope adjustment; Oracle validity policy; historical evidence/legacy exceptions/residual risks; final P0-09 and release approval.
- Formal PR approvals: #366, #355, #353 dependency stack and all current PR heads require authorized current-head approval; M2 never self-approves; stacked PRs re-checked after rebase; stale approvals not reused.

## Follow-up confirmation (ChatGPT, 2026-12-18)

- A2/A3: ChatGPT confirms the original blockers are eliminated based on the recorded fixes (A2 new head 44bd6c7f binding + run 50264568670; A3 #365 fixed 61-page PDF description). It notes final truth remains subject to independent artifact/SHA recomputation.
- Recommended next minimal PR: #355 Candidate CAS Integrity PR, not expanding #366 and not mixing real provider re-call.
  - Scope: GUI verification display integrity only: add pipeline/jobs/outcome_integrity.py with inspect_verified_outcome_integrity(...) (candidate existence/SHA, OutcomeV2/Manifest/EvidenceBundle/Contract/CaseSet/Capability binding; no verifier re-execution, no verdict rewrite); app/workspaces.py calls it read-only for persisted Outcome; downgrade to unverified/integrity_error on mismatch; UI only displays backend state and never computes verified.
  - Tests: candidate match keeps verified; candidate missing/replaced/SHA mismatch downgrades; manifest/outcome/evidence binding mismatch downgrades; contract/case set/capability missing/mismatch downgrades; original verifier verdict unchanged; no verifier internal imports/execution in GUI.
  - Merge gate: tests + ruff + test/modules CI green; no second job/verification system; GUI only consumes integrity result; current-head authorized approval.
- Full confirmation reply saved in workspace chatgpt-reply-confirm-2026-12-18.md.
