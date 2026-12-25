# P0-8 main evidence workflow proposal (Owner/M1 action required)

Status: 2026-12-24 preparation; current-main facts refreshed 2026-12-25. This document does NOT add a workflow file to main and does not claim capture. M2 lacks GitHub workflow scope; only M1/Owner with an appropriately scoped credential can land the workflow and run it on main. The workflow was committed on this PR branch in historical commit 30dc41c and then removed from the PR diff at HEAD to respect M2 write scope; it can be reviewed/applied from that commit or recreated from the content below. Do not treat PR-run artifacts, local captures or historical artifacts as main capture. Preflight is pinned to current main dd6bc071 and must be regenerated if main advances.

## 1. Live verified blocker (2026-12-25 refresh)

- Current main: dd6bc071ea53e41655a2b101689dbd044362df0a (dd6bc071).
- Workflows on main: build-fixture.yml, ci.yml, cloud-acceptance.yml, guest-evidence.yml only. There is no p0-8-evidence.yml.
- .github/workflows/ci.yml defines the modules job with if: github.event_name == 'pull_request'; on a main push only test runs and modules is skipped.
- The current main push run for dd6bc071 (run 51604096640) had test success and modules skipped (not a double-green run); it produced no audit artifacts of the shape required by P0-8 capture. Other historical artifacts must not be attributed to this main SHA.
- Therefore a real main capture is BLOCKED / NOT_RUN and a real api_capture_verified capture against this main is BLOCKED. PR runs or locally fabricated manifests are not substitutes. api_capture_verified is a capture-tool provenance record, not trusted_capture_attested; the latter remains blocked by P0-10 Trust Root. No acceptance, Verified or Trust Root claim is made.

## 2. Required workflow shape (from historical commit 30dc41c on this branch)

File: .github/workflows/p0-8-evidence.yml

Key properties:
- name: p0-8-evidence
- trigger: push to main; optional workflow_dispatch. It must be a main push run, not a PR run.
- permissions: contents: read only. No write tokens, no pull_request_target, no secrets.
- concurrency: group per ref; cancel-in-progress false so a run's evidence is not cancelled by another.
- job test (exactly name: test): checkout, Python 3.12 setup, pip install -r requirements.txt, run host tests with --junitxml=artifacts/junit.xml, upload artifact p0-8-evidence-test (path artifacts/junit.xml, if-no-files-found: error).
- job modules (exactly name: modules): checkout with fetch-depth: 0, Python 3.12, compute BASE from github.event.before (fallback HEAD^), run scripts/check_modules.py --base BASE --json > artifacts/module-scope.json and scripts/check_import_boundaries.py --base BASE, upload artifact p0-8-evidence-modules (path artifacts/module-scope.json, if-no-files-found: error).
- Do not change ci.yml required PR checks, CODEOWNERS, ruleset or approval pool. This is an additional evidence-only workflow.

The exact file can be read from branch history:
    git show 30dc41c:.github/workflows/p0-8-evidence.yml
(30dc41c is the historical commit that added it on this PR branch; the workflow was removed at HEAD only because M2 cannot push workflow files.)

## 3. Owner/M1 application and run checklist

1. Review this proposal and the workflow content from commit 30dc41c; confirm it does not alter required PR checks or governance.
2. Using a credential with GitHub workflow scope (Owner/M1 or explicitly authorized CI owner), add .github/workflows/p0-8-evidence.yml to main via the normal protected-main process. M2 must not attempt to bypass workflow scope or use a PR run as a substitute.
3. Ensure main is at the intended SHA and trigger the main push run (or workflow_dispatch on main); wait until both jobs finish.
4. Verify from GitHub API (not from local files):
   - event == push and head_branch == main; head_sha == intended main SHA;
   - workflow path/name is p0-8-evidence; not ci.yml and not a PR run;
   - exactly the required test and modules jobs, both success;
   - artifacts p0-8-evidence-test and p0-8-evidence-modules exist, with size and sha256 digest; download and validate JUnit XML and module-scope.json;
   - run id/attempt recorded; no artifact from another run attributed to this one.
5. Record the raw API evidence in a new dated evidence directory; run the existing capture/validation scripts (scripts/p0_8_github_capture.py, scripts/p0_8_capture_validation.py, scripts/p0_8_clean_main_acceptance.py) against that verified manifest. Run the read-only/offline PA-6 main-capture validator [scripts/verify_p0_8_main_capture.py](../../scripts/verify_p0_8_main_capture.py) (tests: [tests/acceptance/test_p0_8_main_capture.py](../../tests/acceptance/test_p0_8_main_capture.py)) for the main push event, exact main SHA, required p0-8-evidence workflow, unique test+modules success, JUnit/module-scope artifacts, digest/expiry, run ID and unique run mapping. Its success is structural only and never claims a real P0-8 capture. Only then may a capture be labelled api_capture_verified. No acceptance is implied; m1_acceptance remains PENDING.
6. Update the current-state mapping and tracker with the verified run; preserve old evidence; never change historical source SHAs; never set m1_acceptance or Gate A–E to accepted.

## 4. Verification before capture

- Existing tests cover capture provenance, local-vs-API separation, fail-closed missing/malformed/untrusted manifests, and fixture hygiene: run tests/test_p0_8_evidence_capture.py and tests/test_p0_8_clean_main_acceptance.py (plus targeted scripts) on this branch's head.
- PA-6 main-capture validator: run tests/acceptance/test_p0_8_main_capture.py and python scripts/verify_p0_8_main_capture.py on a synthetic or future capture bundle. Default --mode acceptance fixes the required p0-8-evidence workflow and rejects explicit workflow overrides; --mode synthetic is test-only and allows overrides. It validates main push event, exact main SHA, required workflow, test+modules success, strict JUnit/module-scope artifacts against scripts/module_registry.py, artifact digest, run ID, artifact expiry, provenance/manifest and unique run mapping; it rejects PR-run impersonation, wrong SHA/event, missing test/modules/artifact/manifest, expired/tampered artifacts, duplicate run mapping, multi-module scope and invalid registry. Success is structural only, not a real capture claim.
- Negative cases that must remain fail closed: PR run used as main capture; wrong head SHA; wrong event/branch; missing module job/artifact; failed/skipped jobs; wrong artifact digest/size; manifest claiming official_observed without API verification; local/offline manifest treated as API; historical artifact attributed to new main; forged trusted_capture_attested; missing workflow id/path.
- After Owner lands the workflow, M2 may run the read-only capture/validation against the real main run and report api_capture_verified only; trusted_capture_attested requires P0-10 Trust Root and separate Owner/M1 authorization.

## 5. Non-claims

- No workflow file is added to main by this PR; no p0-8-evidence.yml exists on main dd6bc071; current main push run 51604096640 had test success and modules skipped (not a double-green run).
- No real main capture exists yet; real main capture is BLOCKED / NOT_RUN on Owner/M1 workflow scope + main run artifacts; preflight is pinned to main dd6bc071 (regenerate if main advances).
- No P0-8 acceptance, clean-main acceptance, Gate A–E, Release, Verified or Trust Root claim; P0-8 frozen denominator remains 36 cases (18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN), the #419 frozen register is unchanged, and P08-R001–R010 PENDING states are unchanged.
