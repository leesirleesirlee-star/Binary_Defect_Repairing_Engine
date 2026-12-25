# Live-AI Orchestration v1 - Read-only Architecture and Boundary Design

**Status: DRAFT design freeze proposal for #353. Docs-only; no runtime implementation, no new dependency, no schema or contract change. Does not authorize Live-AI product wiring, Oracle expiry policy, or changing the seven-fixture live_model scope; those require separate approved decisions and effective code/evidence PRs.**

## 1. Purpose and non-goals

This document fixes the boundary of a future Live-AI product path through the existing unified repair pipeline. The goal is to map each stage onto existing public interfaces, persisted artifacts and failure states so implementation can be reviewed without creating a second job, outcome or evidence system.

Non-goals in this design round:
- No implementation of Live-AI orchestration or provider calls.
- No restoration of legacy /api/pipeline/live or old Chat live/evolve entrypoints.
- No candidate self-certification, no GUI/CLI-generated Verified, no production SUPPORTED claim.
- No synthetic/template/mock backfill of missing real provider evidence.
- No Oracle expiry policy decision; no change to the existing seven-fixture live_model scope or old evidence.

## 2. Stage model and existing boundaries

### Stage 1 - Admission
- **Owner:** module:jobs (public Jobs CLI/RepairJobV1 admission), module:gui upload/view only.
- **Single entrypoint:** RepairJobV1 admission (Jobs CLI build-general/build-legacy; GUI upload creates the same task/RepairJobV1). No second job model or side channel may start authoring.
- **Inputs:** original binary, optional contract/case files, request fingerprint, intake mode (general_upload; legacy paths explicitly isolated).
- **Outputs/persistence:** RepairJobV1 + job artifacts under var/artifacts/<job_id>/ (repair-job.json etc.), admission reason codes; existing artifact integrity verification via Jobs verify.
- **Failure handling:** invalid/unsupported supply/contract => explicit admission/static status and reason codes; no silent fallback to legacy demo routes; no authoring until admitted/frozen inputs exist.
- **Tests:** admission/ownership boundary tests; legacy GUI live route retirement tests; module/import boundaries.

### Stage 2 - Authoring
- **Owner:** module:ai public authoring interfaces (strategy_authoring, guard_authoring, provider.run_plan / provider.extract_response_metadata) invoked from Jobs/authoring CLI; module:infra live entrypoints (run_live_repair.py, run_auto.py) are evidence/benchmark drivers, not a second product job system.
- **Inputs:** frozen RepairJobV1 inputs, contract/finding/cases, provider/model request configuration, real provider key from environment/key file (never persisted).
- **Outputs/persistence:** Strategy Artifact / FixPlanV3 bound to contract/fixture/prompt/response hashes; provider metadata (provider_request_id, request_id_status, response_metadata per #366/#370/#371) and response_sha256 from actual captured content in provider-record/provider-metadata sidecars; live evidence under tests/cloud/p0_live_ai_2026-12-18/<fixture> when the benchmark/evidence collection path is used.
- **Failure handling:** provider HTTP/timeout => ProviderError/ProviderTimeoutError with redacted error, record not_returned (no invented request id/hash); malformed response/schema invalid => schema_valid=false record with actual metadata if captured; missing id => not_provided_by_provider; no silent retry beyond the explicit deterministic policy; no template/mock used to fill real provider evidence; replay never calls the model.
- **Provider capture gate:** real over-read re-call requires #366 effective/merged AND capture paths (#370 infra, #371 ai stacked on #361) effective/merged; old evidence limitations remain unless a real new call replaces them; seven-fixture scope unchanged.

### Stage 3 - Validation
- **Owner:** module:verify (deterministic semantics/gate) + module:contract schemas; module:ai validates provider output schema/action binding only.
- **Inputs:** authored Strategy/FixPlan, frozen Contract/CaseSet/Oracle, candidate/manifest after apply.
- **Outputs:** schema/semantic validation errors, fail-closed plan binding, candidate/manifest hashes; no approval/verification claim from validation alone.
- **Failure handling:** invalid plan/action/guard => explicit error/schema_valid=false/unsupported; no fallback template substitution to pretend a live plan passed; validation never writes verified Outcome.
- **Tests:** negative schema/semantic/binding cases; boundary/red-line tests; provider metadata missing/invalid cases.

### Stage 4 - Approval (deterministic apply boundary)
- **Owner:** module:gui/human review + module:jobs/repair apply boundary; authorized human approval only.
- **Inputs:** reviewed diff/candidate/manifest binding, review binding digest, approval record, approval digest. Approval is atomically bound to the specific Job (job_id), Strategy/plan, Candidate (and candidate hash) and frozen Contract/CaseSet; any change to these inputs after approval invalidates the approval (stale_approval/refusal), and the old approval cannot be reused.
- **Outputs:** approval record bound to exact candidate/plan/review digest; apply allowed only with valid current approval; stale/revoked approval => stale_approval/refusal.
- **Failure handling:** no valid approval => apply refused; candidate/diff change after approval invalidates digest; approval never equals verification; M2 does not self-approve; formal CODEOWNER approvals are separate from product approval records.
- **Tests:** review/approval/stale/revoked/tamper tests; deterministic apply tests; no apply from legacy live path.

### Stage 5 - Execution
- **Owner:** module:jobs S1/runner orchestration + supported backend (e.g. GitHub Ubuntu x86_64 cloud run; guest backend only when available). Candidate is applied/executed only in the supported environment, never on host for ELF execution.
- **Inputs:** approved plan/apply artifact, frozen contract/cases, candidate/manifest.
- **Outputs:** candidate.elf, edit-manifest, execution records, s1-execution-result.json or equivalent persisted task artifact; S1 result schema-valid; deterministic reapply identity (V5).
- **Failure handling:** backend unavailable/timeout/guest attestation missing => explicit backend/execution error or not_run/unsupported state; never promoted to verified; no fallback to legacy live endpoint; no execution of untrusted candidate on host.
- **Tests:** runner/execution tests, supported backend evidence, guest/attestation fail-closed tests; no production SUPPORTED claim.

### Stage 6 - Verification
- **Owner:** module:verify independent verifier (pipeline.verify.verdict/two_proof_gate), not the candidate, not authoring, not GUI/CLI.
- **Inputs:** frozen Contract/CaseSet/Oracle/profile/validation record, candidate/manifest bytes, execution/proof records, backend attestation where required.
- **Outputs:** VerifierVerdict / OutcomeV2 (claim/verified_scope/proofs/oracle) + RepairVerificationEvidenceBundleV1; ReleaseEnvelope only via separate approved release flow when applicable.
- **Failure handling:** rejected/unverified/uncertain/not_run/budget_exhausted/needs_requirements with explicit reasons and scope; candidate never self-certifies compliance; missing proof/oracle/capability/legacy source fails closed; accepted != verified.
- **Tests:** verify suite, negative gate tests, OutcomeV2 schema/semantics, integrity checks, proof scope exclusions.

### Stage 7 - Persistence
- **Owner:** module:jobs artifact/CAS storage; immutable content-addressed artifacts; no second Outcome/Evidence system.
- **Inputs:** verifier outcome/bundle, candidate/manifest CAS, legacy S1 source records when applicable.
- **Outputs:** task artifacts: outcome-v2.json, verification-evidence-bundle.json, release-envelope.json (when staged), candidate/manifest CAS, s1-execution-result.json; persisted outcome/verdict is never rewritten by display checks.
- **Failure handling:** missing/duplicate/corrupt CAS or binding mismatch => integrity_error; no repair/backfill of historical evidence; old evidence limitations retained; no overwrite of verified outcome by GUI/CLI.
- **Tests:** CAS integrity, integrity revalidation (#367/#368), Outcome/Evidence CLI (#369), immutable artifact tests, no-mutation assertions.

### Stage 8 - Projection
- **Owner:** module:gui read-only workspaces + module:jobs public CLI (inspect/validate).
- **Inputs:** persisted task state/OutcomeV2/bundle/release envelope.
- **Outputs:** read-only API/DOM projections and CLI inspect/validate status (valid|invalid|incomplete|missing); verified label only when persisted claim is verified and read-only integrity passes; integrity failures/CLI unavailable downgrade display to unverified with issues; persisted outcome unchanged. Verification must complete and form the formal persisted OutcomeV2/EvidenceBundle first; if persistence fails, projection must not show success/Verified. GUI/CLI read only authoritative persisted results (artifacts/outcome/bundle/release), never running progress state, logs, model responses or recomputed claims.
- **Failure handling:** integrity failure/unavailable/malformed CLI => fail closed (unverified display, reason candidate_cas_integrity_failed/integrity_check_unavailable); no UI-computed Verified; no CLI-generated Verified; missing/incomplete never rendered valid.
- **Tests:** four-surface audit, GUI DOM tests, CLI inspect/validate tests, path/IO/TOCTOU tests, read-only boundary tests.

## 3. Failure-state vocabulary (must map to existing states/reason codes)

- Admission/authoring: admitted/queued, authoring failed/schema_invalid, provider_error/timeout (not_returned), invalid_plan/mechanism_mismatch, unsupported.
- Approval: review required, blocked (mandatory dependency/approval missing), stale_approval, revoked, not approved.
- Execution: backend_unavailable/timeout, guest_attestation_missing, execution not_run/failed.
- Verification: verified, unverified, rejected, uncertain, not_run, needs_requirements, budget_exhausted, oracle_invalid, unsupported.
- Persistence/integrity: integrity_error (candidate/manifest/bundle/contract/case-set/capability/legacy source mismatch), missing, incomplete, invalid.
- Distinction rule: rejected = verifier rejected a valid oracle outcome; blocked = prerequisite/approval/dependency missing; unsupported = out of declared scope/backend capability; failed = attempted stage error (provider/backend/execution); incomplete = object exists but required companion/binding missing; invalid = schema/hash/binding mismatch or malformed object; not_run = stage not executed. Projections must not collapse these into one generic failed state.
- Projection: read-only status with explicit reason codes; never upgrade persisted state.

## 4. Red lines (must remain enforced)

1. Replay does not call the model.
2. No apply without a valid current approval.
3. Candidate cannot self-certify compliance.
4. accepted != verified; valid structural integrity in CLI != re-executed verifier.
5. GUI/CLI never generate Verified; they only project/downgrade persisted evidence.
6. Missing provider evidence cannot be filled by templates, mocks, old runs, or synthetic ids/hashes; mark not_provided_by_provider/not_returned.
7. Do not restore old /api/pipeline/live or old Chat live/evolve entrypoints.
8. No second Job, Outcome, EvidenceBundle or provider metadata schema system.
9. No Oracle expiry policy decision or seven-fixture live_model scope change in this design round.
10. M2 does not self-approve/merge; no old-head CI/approvals reused.

## 5. Implementation prerequisites (not created by this design)

- #358 -> #359 -> #367 -> (#368, #369) merged with current-head approvals.
- #366 -> #370 and #366/#361 -> #371 (capture integration) effective/merged before any real over-read re-call; #372 governance dependency decision resolved.
- Provider evidence, OutcomeV2/EvidenceBundle, approval/apply, backend execution and verifier boundaries stable; then implement orchestration as module-scoped PRs with tests mapped in the acceptance matrix.
- M1 decisions: #353 default live_model objective vs scope, Oracle expiry policy, historical evidence/legacy exceptions/residual risks, final P0 acceptance/release.
