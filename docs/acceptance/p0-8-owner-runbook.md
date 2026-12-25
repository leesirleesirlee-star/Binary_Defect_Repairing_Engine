# P0-8 Owner/M1 runbook — main evidence workflow and capture (2026-12-24; refreshed 2026-12-25)

Status: **Owner/M1 procedure only; real capture status NOT_RUN; no workflow file is added by this PR.** This runbook does not claim `api_capture_verified`, `trusted_capture_attested`, production attestation, Verified, Trust Root, P0-8/clean-main acceptance, Release or M1 approval. P0-8 frozen denominator remains 36 cases (18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN) and the #419 frozen register is unchanged. M2 token lacks GitHub workflow scope; only Owner/M1 (or an explicitly authorized CI owner with workflow-scope credential) may land the workflow. See [p0-8-capture-trust-boundary-matrix.md](p0-8-capture-trust-boundary-matrix.md) for the five-layer boundary.

## 0. Ownership and current blocker (2026-12-25 refresh)

- **Owner/M1 only:** adding/modifying/deleting `.github/workflows/p0-8-evidence.yml` requires GitHub workflow scope. **M2's token lacks workflow scope**, so M2 must not add or push workflow files, must not bypass the scope restriction, and must not use a PR run or local build as a substitute for a main capture.
- **Current main:** `dd6bc071ea53e41655a2b101689dbd044362df0a` (`dd6bc071`). The required `p0-8-evidence` workflow is **not** present on main; workflows on main are only build-fixture.yml, ci.yml, cloud-acceptance.yml and guest-evidence.yml; `ci.yml` gates `modules` to pull requests, and the current main push run `51604096640` had `test` success and `modules` skipped (not a double-green run), with no P0-8 artifacts. Real main capture is therefore **BLOCKED / NOT_RUN**. The proposed workflow content is preserved at historical commit `30dc41c` on this PR branch; preflight is pinned to main `dd6bc071` and must be regenerated if main advances.
- **M2 scope:** docs-only and read-only verification. M2 may inspect evidence and run the read-only/offline validators; M2 does not approve, merge, label, or set acceptance.
- **No governance changes:** do not change `ci.yml`, required PR checks, `CODEOWNERS`, rulesets or the approval pool. The proposed workflow is an additional evidence-only workflow.

## 1. Proposed workflow contents (not added by this PR)

The workflow was committed on the PR branch at historical commit `30dc41c` and removed from the PR diff at HEAD to respect M2's write scope. Exact content for Owner/M1 review/application (`git show 30dc41c:.github/workflows/p0-8-evidence.yml`):

```yaml
name: p0-8-evidence

# Evidence-only workflow for P0-8 main capture. It does NOT change ci.yml or
# the required PR checks. On a main push it produces the unique test+modules
# jobs and JUnit/module artifacts required by scripts/p0_8_github_capture.py.
on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: p0-8-evidence-${{ github.ref }}
  cancel-in-progress: false

jobs:
  test:
    name: test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
          cache: pip
      - name: Install
        run: |
          python -m pip install --upgrade pip
          python -m pip install -r requirements.txt
      - name: Run host tests with JUnit evidence
        run: |
          mkdir -p artifacts
          python -m pytest -q -m "not guest" --junitxml=artifacts/junit.xml
      - name: Upload JUnit evidence
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: p0-8-evidence-test
          path: artifacts/junit.xml
          if-no-files-found: error
  modules:
    name: modules
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Check module scope and import boundaries against previous main
        run: |
          mkdir -p artifacts
          BASE="${{ github.event.before }}"
          if [ -z "$BASE" ] || [ "$BASE" = "0000000000000000000000000000000000000000" ]; then BASE="$(git rev-parse HEAD^)"; fi
          python scripts/check_modules.py --base "$BASE" --json > artifacts/module-scope.json
          python scripts/check_import_boundaries.py --base "$BASE"
      - name: Upload module evidence
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: p0-8-evidence-modules
          path: artifacts/module-scope.json
          if-no-files-found: error
```

Notes for review:
- File path/name: `.github/workflows/p0-8-evidence.yml` / `p0-8-evidence`; required jobs are exactly `test` and `modules`; artifacts are `p0-8-evidence-test` (`junit.xml`) and `p0-8-evidence-modules` (`module-scope.json`).
- `if: always()` uploads artifacts even when a step fails, so a failed run may still have artifacts; the validator requires completed run success and both jobs success, so a failed run is rejected. Never treat such artifacts as valid capture.
- The workflow uses `actions/checkout@v4`, `actions/setup-python@v5` and `actions/upload-artifact@v4` (major-version tags). Owner/M1 should pin to full commit SHAs if repository policy requires immutable action pins.
- This is the only workflow content proposed; no other `.github/workflows` file is changed.

## 2. Triggers, permissions, inputs and outputs

**Triggers**
- `push` to `main` — the P0-8 capture trigger. Each main push produces a run tied to the pushed commit SHA.
- `workflow_dispatch` — optional for diagnostics only. **A `workflow_dispatch` run is NOT a main push run** and is rejected by the validator (`workflow_event_not_push`); do not use it for P0-8 capture.

**Permissions**
- `permissions: contents: read` only; no write tokens, no secrets, no `pull_request_target`, no PR trigger. Do not add repository/PR write permissions or secrets to this workflow.
- Concurrency group `p0-8-evidence-${{ github.ref }}` with `cancel-in-progress: false` so evidence runs are not cancelled by a newer queued run.

**Inputs**
- No user-supplied workflow inputs or secrets. The workflow consumes repository state at the checked-out head SHA, `requirements.txt`, and (for `modules`) the base SHA from `github.event.before` (fallback `HEAD^`) to compute the changed-file module scope and import-boundary check.
- Owner/M1 controls the capture target by merging the P0-8 change to main as a **single-module squash merge/run** (see single-module boundary in the trust-boundary matrix) and recording that exact main SHA. The preflight in this PR is pinned to current main `dd6bc071`; after the workflow lands or main advances, create a new dated preflight for the new expected main SHA — do not reuse a stale expected SHA.

**Outputs**
- GitHub Actions run: `run_id`, `run_attempt`, `workflow_id`, event/head branch/head SHA, conclusion, run URL.
- Jobs: exactly `test` and `modules` (both must be successful for capture).
- Artifacts: `p0-8-evidence-test` containing `junit.xml`; `p0-8-evidence-modules` containing `module-scope.json`.
- Capture bundle created read-only by the capture CLI: `capture-manifest.json`, `SHA256SUMS`, `raw/api/*.json`, `raw/api/artifact-<id>.zip`, `files/artifact-<id>/...`, and `raw/api/main-ref.json`. The manifest binds repository id, run id/attempt/workflow id, jobs, artifacts, raw response hashes and extracted file hashes.

## 3. Owner/M1 step-by-step

1. **Review the workflow.** Owner/M1 with workflow scope reviews the content in §1 / commit `30dc41c` and confirms it does not change `ci.yml`, required PR checks, `CODEOWNERS`, rulesets or the approval pool. Confirm M2 cannot and does not push the workflow file.
2. **Land the workflow on main (Owner/M1 only).** Using a credential with GitHub workflow scope, add `.github/workflows/p0-8-evidence.yml` to `main` through the normal protected-main process. Record the exact main SHA intended for P0-8 capture. Do not bypass branch protection and do not use a PR branch run as a substitute.
3. **Produce the main push run.** Merge the P0-8 change as a single-module squash merge (or otherwise bring main to the intended SHA by a main push) so the `p0-8-evidence` workflow runs with `event=push` on `main`. Wait for both `test` and `modules` jobs to complete; do not capture from a running, queued, cancelled or failed run. If the changed files span multiple modules, stop: P0-8 capture is **NOT_APPLICABLE** for that push; do not infer a single module (see matrix §2).
4. **Verify run identity from GitHub.** On the run page/API confirm: `event=push`, `head_branch=main`, `head_sha` equals the intended main SHA, workflow name `p0-8-evidence` / path `.github/workflows/p0-8-evidence.yml`, completed conclusion `success`, exactly one successful `test` job and one successful `modules` job, artifacts `p0-8-evidence-test` and `p0-8-evidence-modules` with sizes and digests, and artifact expiry. Record `run_id`, `run_attempt`, `workflow_id`, artifact IDs/digests/sizes and run URL.
5. **Capture raw API evidence read-only.** With a read-only token exported only in the environment (`GITHUB_TOKEN` or `GH_TOKEN`; never print, log, commit or pass it as an argument), from the repository root run the capture CLI against a new/empty output directory:

   ```bash
   python -m scripts.p0_8_evidence_capture capture \
     --run-id <RUN_ID> \
     --expected-head <40-hex-MAIN-SHA> \
     --out-dir <NEW_DATED_CAPTURE_DIR>
   ```

   The command uses read-only GitHub REST GETs, writes only inside `out-dir`, and refuses a non-empty directory. It binds raw API responses, artifact zips, extracted files, `capture-manifest.json` and `SHA256SUMS`. Then validate the bundle offline:

   ```bash
   python -m scripts.p0_8_evidence_capture validate \
     --manifest <NEW_DATED_CAPTURE_DIR>/capture-manifest.json \
     --capture-root <NEW_DATED_CAPTURE_DIR> \
     --candidate-head <40-hex-MAIN-SHA>
   ```

   Expect `state=api_capture_verified` and exit 0. If the tool reports `main_moved_during_capture`, wrong SHA/run, digest/size mismatch, missing/expired artifact or any error, stop: do not use the bundle; re-run against the exact target SHA after resolving the cause. Do not hand-edit manifests, hashes or artifacts.
6. **Run the PA-6 validator in acceptance mode.** Read-only/offline:

   ```bash
   python scripts/verify_p0_8_main_capture.py \
     --capture-dir <NEW_DATED_CAPTURE_DIR> \
     --expected-main-sha <40-hex-MAIN-SHA> \
     --expected-run-id <RUN_ID> \
     --mode acceptance
   ```

   Exit 0 = **structural validation only** (`structural_only=true`, `real_capture_claimed=false`); exit 1 = capture rejected; exit 2 = input/usage error. Do not use `--expected-workflow` overrides in acceptance mode (rejected). Save the JSON report to the evidence directory. Success here still does not claim a real capture, `api_capture_verified`, `trusted_capture_attested`, P0-8/clean-main acceptance, Release or M1 approval.
7. **Run the read-only aggregator after merges.** From a clean worktree at the captured main SHA, with the extracted JUnit directory and the verified capture manifest/root:

   ```bash
   python -m scripts.p0_8_clean_main_acceptance \
     --source-root /path/to/clean-worktree-at-main-sha \
     --candidate-head <40-hex-MAIN-SHA> \
     --base-main-sha <base-main-sha> \
     --register docs/acceptance/p0-8-residual-register.json \
     --mapping docs/acceptance/p0-8-clean-main-mapping.json \
     --run-id <RUN_ID> \
     --junit-dir <dir-containing-extracted-junit.xml> \
     --capture-manifest <NEW_DATED_CAPTURE_DIR>/capture-manifest.json \
     --capture-root <NEW_DATED_CAPTURE_DIR> \
     --json-out <path> --markdown-out <path>
   ```

   Only a validated `api_capture_verified` manifest can yield `official_observed=true`; frozen statuses are never upgraded; `acceptance_decision` is always `NOT_ACCEPTED_M1_PENDING`. Exit codes: 0 structurally valid, 1 regression/incomplete/evidence issue, 2 input/clean-worktree/HEAD error, 3 untrusted/no manifest.
8. **Record and hand off.** Store the capture bundle, validator report, aggregator report and run metadata in a new dated evidence directory following repository evidence conventions; preserve old evidence and historical SHAs. Do not edit frozen registers or `m1_acceptance`; no acceptance is implied. Only after Owner/M1 review and explicit M1 acceptance may status be updated in a separate reviewed change. Report only the highest state actually established: `structural_only` (offline validator) or `api_capture_verified` (live read-only capture validated) — never `trusted_capture_attested` without P0-10 Owner trust root and separate authorization.
9. **M2 read-only verification.** M2 may independently verify the recorded evidence as described in §7 and report findings read-only; M2 does not write workflow/evidence on main, approve, merge, close, label or change acceptance.

## 4. Failure and rollback

- **Failed / cancelled / incomplete run, missing artifact or wrong job:** no capture. Do not capture from a failed run even if `if: always()` uploaded artifacts; do not edit or re-upload artifacts to fit the contract. Record the failed run ID as rejected evidence, fix the cause, and produce a **new** main push run with a new run ID. Never map old artifacts to a new SHA.
- **Wrong event/branch/SHA or PR run:** rejected by the validator (`workflow_event_not_push`, `workflow_head_branch_not_main`, `main_sha_mismatch`, `pr_run_impersonation`, `workflow_not_successful`, `required_workflow_mismatch`). Do not substitute a PR run, `workflow_dispatch` run, local build or historical artifact; re-run on main for the exact SHA.
- **Multi-module scope:** if `module-scope.json` reports more than one touched module (or validator returns `touched_modules_not_single`), P0-8 capture is **NOT_APPLICABLE** for that run. Do not infer a single module, drop rows, narrow the diff or rewrite the collected scope; wait for an approved single-module squash merge/run.
- **Tampered, expired or superseded evidence:** reject it; do not repair hashes by hand. Artifact expiry is enforced by the validator; if artifacts expired before capture, the run must be re-executed (new run ID) and captured before expiry. If main moved (`main_moved_during_capture`), discard and capture against the intended exact SHA; old evidence remains historical for its old SHA only.
- **Workflow rollback:** if the workflow must be removed or disabled, Owner/M1 reverts only `.github/workflows/p0-8-evidence.yml` via the protected-main process. Do not change `ci.yml`, required checks, `CODEOWNERS`, rulesets or the approval pool as part of rollback. Removal creates a new main SHA; prior captures remain valid only as point-in-time evidence for their captured SHA, and the new SHA has no capture (NOT_RUN/BLOCKED) until a fresh run is captured. Do not delete failed/partial evidence; mark it rejected/not accepted and keep the audit trail.
- **No acceptance on failure:** any error, mismatch or rollback leaves `accepted=false` and `m1_acceptance=PENDING`; no register/acceptance state changes.

## 5. Log redaction

- The workflow uses no secrets and only `contents: read`; do not add secrets, write tokens or `pull_request_target` to it. Logs contain test output and module/import-check output (test names, paths, module names/owners, hashes), not credentials.
- The capture CLI reads `GITHUB_TOKEN`/`GH_TOKEN` from the environment only for read-only GETs and never persists or prints the token; never put a token in command-line arguments, files, issue/PR comments or committed evidence. Do not enable shell tracing (`set -x`) or dump the environment in workflow steps or capture commands.
- Raw API responses recorded in the bundle are sanitized JSON bodies (no `Authorization` headers, no token, no PR/review/comment bodies). Before committing evidence, inspect the bundle and logs for accidental sensitive content; redact only in a separate sanitized reporting artifact, never in the hashed raw evidence.
- If a token or secret is exposed, stop capture, revoke/rotate the credential, redact the exposure from any report, and do not treat the affected capture as trustworthy; record the incident for Owner/M1.

## 6. Artifact retention and evidence storage

- The proposed workflow does not set `retention-days`; artifacts follow the repository's default GitHub Actions artifact retention policy (GitHub default is 90 days unless the repository configures otherwise — verify the live setting before relying on it). The validator enforces artifact `expires_at` and rejects expired artifacts.
- Capture promptly after the run completes and before artifact expiry. Downloaded raw responses, artifact zips, extracted files, `capture-manifest.json` and `SHA256SUMS` are retained in the dated evidence directory under repository evidence conventions; retain them with the run ID, exact main SHA, validator/aggregator reports and SHA256SUMS, and preserve older evidence rather than overwriting it.
- Do not rely on GitHub artifact retention as the only copy of evidence; do not re-upload manually altered artifacts. If artifacts expire before capture, re-run the main workflow (new run ID) and capture the new run; never extend or fake `expires_at`.
- Evidence must remain read-only for verifiers: M2 read-only verification uses the stored bundle and GitHub GET/UI only.

## 7. M2 read-only verification

M2 may verify, without writing GitHub or repository state:

1. **Read the evidence metadata:** confirm the capture directory contains `capture-manifest.json`, `SHA256SUMS`, `raw/api/*`, `files/*`; confirm run ID, exact main SHA, workflow name/path, event/branch, both jobs success, artifact names/IDs/digests/sizes and expiry from raw API JSON; never trust a summary alone. Check `SHA256SUMS` (e.g. `shasum -a 256 -c SHA256SUMS` from the capture directory).
2. **Run the read-only/offline validators:** `python -m scripts.p0_8_evidence_capture validate --manifest <dir>/capture-manifest.json --capture-root <dir> --candidate-head <sha>` for capture provenance, and `python scripts/verify_p0_8_main_capture.py --capture-dir <dir> --expected-main-sha <sha> --expected-run-id <run_id> --mode acceptance` for structural validation. Record exit codes and full JSON output; note that exit 0 from the validator is `structural_only`, not acceptance, and only a validated `api_capture_verified` capture is `official_observed`.
3. **Independently spot-check GitHub read-only (GET/UI):** confirm the run URL, event `push`, branch `main`, head SHA, workflow name/path, test/modules job conclusions, artifact IDs/digests and expiry; confirm `.github/workflows/p0-8-evidence.yml` is on main at the captured SHA. Do not use write APIs, labels, comments with mutations, merges, approvals or workflow edits.
4. **Check trust-boundary separation:** confirm the report does not label `structural_only` or `api_capture_verified` as `trusted_capture_attested`; confirm no production attestation, Owner trust root, Release, P0-8/clean-main acceptance or `m1_acceptance` change is claimed; confirm hash consistency is not presented as source authenticity.
5. **Report read-only:** M2 reports verification findings to Owner/M1 (including any mismatch as rejected/NOT_RUN); M2 does not approve, merge, close, label, push workflow files or set acceptance. Owner/M1 and M1 acceptance remain authoritative.

## 8. Non-claims and references

- No workflow file is added to main by this PR; no real main capture exists; all runtime fields remain `NOT_RUN`/`null`; no `api_capture_verified`, `trusted_capture_attested`, production attestation, Owner trust root/key/Release, P0-8/clean-main acceptance or M1 approval is claimed.
- No acceptance/register changes: frozen 36-case denominator, 18/9/4/5 counts, P08-R001–R010 PENDING and `m1_acceptance` remain unchanged; `acceptance_decision` stays `NOT_ACCEPTED_M1_PENDING`.
- Related: [p0-8-capture-trust-boundary-matrix.md](p0-8-capture-trust-boundary-matrix.md), [p0-8-main-capture-preflight.json](p0-8-main-capture-preflight.json), [p0-8-main-capture-result-template.json](p0-8-main-capture-result-template.json), [p0-8-evidence-workflow-proposal.md](p0-8-evidence-workflow-proposal.md), [p0-8-clean-main-acceptance.md](p0-8-clean-main-acceptance.md) §§9–11.
