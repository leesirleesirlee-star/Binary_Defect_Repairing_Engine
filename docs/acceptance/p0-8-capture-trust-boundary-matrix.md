# P0-8 capture trust-boundary matrix (2026-12-24)

Status: trust-boundary contract only. **Real capture: NOT_RUN.** This document defines the five P0-8 capture layers and the single-module boundary; it does not add a workflow file, does not perform a capture, and does not claim `api_capture_verified`, `trusted_capture_attested`, production attestation, P0-8/clean-main acceptance, Release or M1 approval.

## 0. State separation (do not collapse)

| State | Meaning | Current status |
|---|---|---|
| `structural_only` | Read-only/offline validator over a supplied capture bundle; internal consistency and structural rules only. | **NOT_RUN** for a real capture; synthetic fixtures only. |
| `api_capture_verified` | Capture-tool provenance record from read-only GitHub API GETs for the expected repository/run/SHA, with raw API responses and artifact bytes bound into the manifest and SHA256SUMS. | **NOT_RUN** for a real capture; blocked on Owner/M1 workflow landing and a real main push run. |
| `trusted_capture_attested` | Owner trust root / production attestation of capture authority (P0-10 trust root, signing key, attestation policy). | **NOT_RUN / NOT_AVAILABLE**; not implemented; never claimed. |

- **`structural_only` != `api_capture_verified` != `trusted_capture_attested`.** They are distinct states; a higher-sounding label must not be inferred from a lower one.
- **Hash consistency does not prove source authenticity.** SHA-256 matching between manifest, raw API files, artifact zips and extracted files proves byte consistency of the supplied bundle, not that the bytes came from GitHub, an official run, or an Owner-authorized source.
- **No production attestation is claimed.** `attestation` remains `not_available_pending_P0-10`; there is no signing key, trust root, KMS/HSM custody or production attestation in this PR.
- **No real capture exists at this snapshot:** current main `dd6bc071`, `.github/workflows/p0-8-evidence.yml` is not on main (workflows on main are only build-fixture.yml, ci.yml, cloud-acceptance.yml and guest-evidence.yml), the current main push run `51604096640` at `dd6bc071` had `test` success and `modules` skipped (not a double-green run), and no main push run has the required unique `test`+`modules` success and artifacts. Runtime fields are `NOT_RUN`/`null` in [p0-8-main-capture-preflight.json](p0-8-main-capture-preflight.json); no result is recorded in [p0-8-main-capture-result-template.json](p0-8-main-capture-result-template.json). Real main capture is **BLOCKED / NOT_RUN**. The proposed workflow content is preserved at historical commit `30dc41c`; preflight is pinned to main `dd6bc071` and must be regenerated if main advances. P0-8 frozen denominator remains 36 cases (18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN) and the #419 frozen register is unchanged; no acceptance/Verified/Trust Root claim is made.

## 1. Five layers

### Layer 1 — Local structural consistency

- **`inputs`:** an existing capture bundle directory (capture-manifest.json, SHA256SUMS, raw/api/*, files/*), expected 40-hex main SHA, optional expected run ID, repository `scripts/module_registry.py`/`modules.json`, and the read-only validator [scripts/verify_p0_8_main_capture.py](../../scripts/verify_p0_8_main_capture.py) (default `--mode acceptance`).
- **`checks`:** manifest/SHA256SUMS baseline validation (`validate_capture_bundle`), manifest-present, declared `capture_method=github_api`, main-push event/`head_branch=main`, exact expected main SHA, required workflow `p0-8-evidence` / `.github/workflows/p0-8-evidence.yml`, exactly one successful `test` job and one successful `modules` job, unique required artifacts, strict JUnit XML, module-scope.json against registry truth (exactly one touched module), artifact digest/size/expiry, run ID/attempt/workflow ID bindings, unique run mapping. The validator is offline/read-only: no network, GitHub access, subprocesses or file writes.
- **`proves`:** the supplied bundle is internally consistent and satisfies the structural validator rules; exit 0 is structural success only (`structural_only=true`, `official_capture_claimed=false`, `p0_8_acceptance_claimed=false`).
- **`does_not_prove`:** that the bundle came from GitHub or a real main run; that API responses/artifacts are authentic; test quality/coverage or that all 36 cases were observed; Owner/M1 review; `api_capture_verified` as a live-capture fact; `trusted_capture_attested`; production attestation; P0-8 acceptance. A coherently fabricated bundle with matching hashes passes structural checks.
- **`current_status`:** **NOT_RUN** for real capture; no real main capture bundle exists. Synthetic-fixture tests only: [tests/acceptance/test_p0_8_main_capture.py](../../tests/acceptance/test_p0_8_main_capture.py) (128 tests at this head), and the validator's report always carries `structural_only=true` / `real_capture_claimed=false`.

### Layer 2 — GitHub API capture authenticity

- **`inputs`:** read-only GitHub REST API GETs for repository, workflow run, jobs, artifacts and main ref, plus artifact zips; operator token from `GITHUB_TOKEN`/`GH_TOKEN` in the environment (never printed or persisted); expected repository/SHA/run ID; captured raw API responses (`raw/api/repo.json`, `run.json`, `jobs-1.json`, `artifacts-1.json`, `main-ref.json`, artifact zips), `capture-manifest.json` and `SHA256SUMS`. Tools: [scripts/p0_8_github_capture.py](../../scripts/p0_8_github_capture.py) and [scripts/p0_8_evidence_capture.py](../../scripts/p0_8_evidence_capture.py) (`capture` / `validate`).
- **`checks`:** repository id/full_name; run ID/attempt/workflow ID; `event=push`; `head_branch=main`; `head_sha` equals expected main SHA; same-run job/artifact pagination; required `test`/`modules` success; artifact digest/size; raw API response hashes; safe zip extraction; post-download main-ref recheck; `api_base=https://api.github.com`; consistent capture tool version; manifest/SHA256SUMS binding. `validate_capture_bundle` returns `state=api_capture_verified` only when these pass for `capture_method=github_api`.
- **`proves`:** the capture tool recorded read-only API responses for the expected repository/run/SHA and bound the raw responses and artifact bytes into the manifest; it is a capture-tool provenance record (`official_observed=true` only from a validated API capture).
- **`does_not_prove`:** cryptographic authenticity or signature of the API responses/GitHub account; trustworthiness of the capture host/token holder; Owner trust root or production attestation; test quality or P0-8 acceptance. **Hash consistency in the bundle does not prove source authenticity**; a capture is not `trusted_capture_attested` and is not signed.
- **`current_status`:** **NOT_RUN** for real capture. The capture path is blocked: no `p0-8-evidence` workflow on main, no real main push run with required artifacts, and no run ID/artifact IDs/digests exist (see preflight `run_id=null`, `artifact_ids`/`artifact_digests` null). Do not substitute a PR run, local build or historical artifact.

### Layer 3 — Workflow run identity

- **`inputs`:** raw API `run.json`, `jobs-1.json`, `artifacts-1.json`, `main-ref.json`, expected main SHA, required workflow name/path, and the manifest workflow/run bindings.
- **`checks`:** `event=push`, `head_branch=main`, `head_sha` equals expected main SHA; workflow name `p0-8-evidence` and path `.github/workflows/p0-8-evidence.yml` (not ci.yml and not a PR run); no PR impersonation; completed run with `conclusion=success`; exactly one successful job named `test` and one named `modules`; jobs/artifacts bound to the same run ID, attempt and workflow ID; unique run mapping; manifest/raw run/jobs/artifacts consistency. In `--mode acceptance`, workflow overrides are rejected (`workflow_override_not_allowed_in_acceptance`); synthetic mode is test-only.
- **`proves`:** GitHub-observed workflow run identity: the run is the required main-push run of the required workflow at the exact expected main SHA, with the required unique jobs successful and artifacts bound to that run. A `workflow_dispatch` run is **not** a main push run and is rejected (`workflow_event_not_push`); workflow_dispatch is diagnostics only.
- **`does_not_prove`:** that the test suite is complete or covers all 36 residual cases; test quality; that the workflow/checkout content is trustworthy beyond the run; Owner/M1 review; trust root/attestation; P0-8 acceptance. Multi-module scope is rejected at Layer 4 (see §2).
- **`current_status`:** **NOT_RUN** for real capture. No `p0-8-evidence` run exists on main; the workflow file is absent from main; no `run_id` (null). The current main push run `51604096640` at `dd6bc071` had `test` success and `modules` skipped (not a double-green run) and produced no P0-8 artifacts, so it cannot be used; real main capture is BLOCKED/NOT_RUN.

### Layer 4 — Artifact integrity + provenance

- **`inputs`:** `p0-8-evidence-test` and `p0-8-evidence-modules` artifacts (raw API metadata + zips), extracted files, manifest `artifacts`/`files`/`raw_responses`, JUnit XML `junit.xml`, module-scope `module-scope.json`, and repository `modules.json` via `scripts/module_registry.py`.
- **`checks`:** required artifact names present exactly once; artifact digest `sha256:<64-hex>` and size match raw zip bytes and manifest; zip safety (no encryption, traversal, symlink, duplicate entries, oversized files/ratio/total; entry-count bound); every extracted file's bytes/SHA-256 match manifest; strict JUnit validation (namespace-aware localname; `testsuite` root or `testsuites`; required non-negative integer `tests/failures/errors/skipped` attrs; exact testcase/failure/error/skipped counts; zero failures/errors/skipped; root totals equal suite sums; at least one testcase; DTD/ENTITY and unknown tags rejected); module-scope validation against registry truth (non-empty files, unique safe relative paths, module/owner equality per path, `touched_modules` equality with distinct row modules, no duplicate/unknown modules, `declared_module` equal to the unique touched module, empty errors, valid registry, exactly one touched module); artifact expiry/`expires_at`; run binding; manifest `SHA256SUMS`.
- **`proves`:** artifact bytes match captured API metadata and manifest; strict JUnit and single-module module-scope contracts hold; artifacts belong to the same run; the module-scope artifact has exactly one touched module consistent with registry truth.
- **`does_not_prove`:** that all 36 frozen cases were observed or that tests are meaningful/complete; that the collected module-scope rows are the true git diff (validator does not recompute git history; it validates the collected module-scope document against registry truth); API source authenticity beyond Layer 2; Owner trust root/production attestation; P0-8 acceptance. Hash/digest consistency alone does not prove source authenticity.
- **`current_status`:** **NOT_RUN** for real capture. No artifact IDs, digests, sizes or expiry exist (preflight `artifact_ids`/`artifact_digests` = `null`); synthetic fixtures only.

### Layer 5 — Owner trust root + production attestation

- **`inputs`:** P0-10 production trust root, Owner/M1-controlled signing key/custody (KMS/HSM), attestation policy, revocation state, Owner/M1 authorization and acceptance decision; an attestation over the capture manifest/SHA256SUMS and raw provenance.
- **`checks`:** none implemented or run. Future checks would verify signature/attestation against an Owner-provisioned root/key, validity/revocation, and accepted policy over the capture evidence. `validate_capture_bundle` and the PA-6 validator always report `attestation=not_available_pending_P0-10`; no attestation verification exists.
- **`proves`:** at present, **nothing**. If later implemented, at most Owner-attested provenance; it still would not by itself prove test quality or P0-8 acceptance.
- **`does_not_prove`:** current evidence is not production-attested; there is no Owner trust root, production key, Release, or P0-8 acceptance. `trusted_capture_attested` is not claimed; do not infer it from `api_capture_verified` or green CI.
- **`current_status`:** **NOT_RUN / NOT_AVAILABLE** — P0-10 production Trust Root/key/Release remains Owner/M1 blocked; no production attestation is claimed. `trusted_capture_attested` requires P0-10 and separate Owner/M1 authorization.

## 2. Single-module boundary (workflow + validator constraint)

P0-8 accepts **exactly one touched module** only when the required workflow collects one **single-module squash merge/run**. A multi-module main push must be **rejected / NOT_APPLICABLE**, never inferred as a single module.

- **Workflow constraint:** the proposed `modules` job (commit `30dc41c`, not added to main by this PR) computes `BASE` from `github.event.before` (fallback `HEAD^`), then runs `python scripts/check_modules.py --base "$BASE" --json > artifacts/module-scope.json` and `python scripts/check_import_boundaries.py --base "$BASE"`. It records all changed files and their modules as-is; it does **not** filter to one module or select a "primary" module.
- **Validator constraint:** [scripts/verify_p0_8_main_capture.py](../../scripts/verify_p0_8_main_capture.py) validates `module-scope.json` against `scripts/module_registry.py` and rejects: empty/invalid files, unsafe/duplicate paths, rows whose module/owner differ from the registry match, `touched_modules` mismatch/duplicates/unknowns, `declared_module` mismatch, non-empty `errors`, invalid/ambiguous registry, and **`touched_modules_not_single` when the distinct touched-module count is not 1**. A multi-module scope fails validation; it is not accepted and not coerced.
- **Required behavior:** if a main push (including a multi-module squash merge) touches more than one module, P0-8 capture is **NOT_APPLICABLE** for that run; do not infer one module, do not drop rows, do not narrow the diff after the fact. The capture target must be a run whose collected module-scope confirms exactly one touched module (a single-module squash merge/run); otherwise wait for an approved single-module run or follow a separately approved scope process.
- **Ownership:** only `module:infra` owns these P0-8 capture docs/validators; the workflow file is Owner/M1-only (M2 token lacks GitHub workflow scope). No workflow file is added by this PR.

## 3. Current status summary

| Layer | State label | Real capture `current_status` | Evidence available now |
|---|---|---|---|
| 1 | `structural_only` | **NOT_RUN** | Synthetic fixtures only (128 tests); no real bundle. |
| 2 | `api_capture_verified` | **NOT_RUN** | None; blocked on workflow on main + real main push run; no run/artifact data. |
| 3 | workflow run identity | **NOT_RUN** | No required `p0-8-evidence` run on main; `run_id=null`. |
| 4 | artifact integrity + provenance | **NOT_RUN** | No artifact IDs/digests/expiry; `null` in preflight. |
| 5 | `trusted_capture_attested` | **NOT_RUN / NOT_AVAILABLE** | P0-10 blocked; no production attestation. |

## 4. Non-claims

- No real P0-8 main capture; `NOT_RUN` for all runtime fields; no `run_id`, artifact IDs or digests.
- No `api_capture_verified`, no `trusted_capture_attested`, no production attestation, no Owner trust root/key/Release.
- No P0-8/clean-main acceptance; 36-case denominator, frozen 18/9/4/5 counts, P08-R001–R010 PENDING and `m1_acceptance` are unchanged; M1 acceptance remains pending.
- No workflow file is added or modified by this PR; M2 token lacks workflow scope; Owner/M1 action is required (see [p0-8-owner-runbook.md](p0-8-owner-runbook.md)).
- Structural-only success is not source authenticity and not acceptance; hash consistency does not prove source authenticity.

## 5. References

- [p0-8-owner-runbook.md](p0-8-owner-runbook.md) — Owner/M1 workflow application, capture, failure/rollback, retention and M2 read-only verification.
- [p0-8-main-capture-preflight.json](p0-8-main-capture-preflight.json) — preflight with all runtime fields `NOT_RUN`/`null` (main `dd6bc071`, workflow `p0-8-evidence`; regenerate if main advances). Proposed workflow content: historical commit `30dc41c`; no workflow file added by this PR.
- [p0-8-main-capture-result-template.json](p0-8-main-capture-result-template.json) — result template with every result field `NOT_RUN`, `accepted=false`, `m1_acceptance=PENDING`.
- [p0-8-clean-main-acceptance.md](p0-8-clean-main-acceptance.md) §§9–11; [p0-8-clean-main-review-checklist.md](p0-8-clean-main-review-checklist.md); [p0-8-evidence-workflow-proposal.md](p0-8-evidence-workflow-proposal.md).
- Validator and tests: [scripts/verify_p0_8_main_capture.py](../../scripts/verify_p0_8_main_capture.py), [tests/acceptance/test_p0_8_main_capture.py](../../tests/acceptance/test_p0_8_main_capture.py); capture tooling: [scripts/p0_8_evidence_capture.py](../../scripts/p0_8_evidence_capture.py), [scripts/p0_8_github_capture.py](../../scripts/p0_8_github_capture.py), [scripts/p0_8_capture_validation.py](../../scripts/p0_8_capture_validation.py).
