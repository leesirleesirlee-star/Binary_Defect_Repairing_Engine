# P0 live-AI candidate evidence (2026-12-18, #356/#357)

This directory contains committed candidate artifacts produced by real provider
calls (no mock transport) for the seven runnable fixtures, plus the GitHub-cloud
and independent-verifier acceptance test in
tests/cloud/test_p0_live_ai_acceptance.py.

## Contents

- evidence-matrix.json: summary per fixture (tool, model, prompt/response
  hashes, action, plan id, original/candidate SHA-256, manifest schema).
- <fixture>/live-ai.json: normalized provenance for that fixture.
- <fixture>/candidate.elf and edit-manifest.json: EditManifestV2 artifacts used
  by the independent verifier.
- <fixture>/live-plan.json, live-report.json, optional response.txt and
  finding-v3.json: raw live-AI authoring evidence.
- stack-overflow-01/roles-adapter.json: legacy schema-1 fixture adapter context
  (defect_class/CWE/site/roles) used to run the generic live authoring tool
  without modifying the frozen fixture.
- over-read-01/failure-history.json: retained failed live attempts before the
  selected candidate.

## Real provider generation

The API key was supplied through an explicit host key file; it is never stored
here or printed. Existing audited tools were used:

- benchmark/b-line/tools/run_live_repair.py (real provider -> FixPlanV3 ->
  deterministic apply) for null-deref-01, double-free-01, use-after-free-01,
  format-string-01 and stack-overflow-01.
- scripts/run_auto.py --planner live for over-read-01 and heap-overflow-01
  (the run_live_repair prompt path produced over-large/invalid intent guards;
  selected run_auto plans applied; over-read failures are retained).
- format-string-01: live FixPlanV3 + finding applied through
  python -m pipeline.repair.apply_plan to produce EditManifestV2 (literal
  format frozen in the fixture).
- double-free-01 / use-after-free-01: apply_bypass_call with the live plan id
  and frozen fixture identity; candidate hashes equal the live driver candidates.
- stack-overflow-01: live tool ran on a temporary normalized copy adding
  roles-adapter.json; the frozen fixture directory was not modified.
- Guard fixtures: manifests already emitted by the audited apply path.

## GitHub cloud + independent verifier acceptance

tests/cloud/test_p0_live_ai_acceptance.py runs only under the cloud-acceptance
workflow on the GitHub Actions Ubuntu x86_64 runner. It verifies
original/candidate/manifest SHA-256 bindings, executes original and candidate
through guest/run_cases.py, invokes pipeline.verify.verdict independently,
requires verified_against_stated_criteria with V0-V4 pass for verified fixtures,
and writes per-fixture evidence plus summary.json to
var/cloud-acceptance/p0-live-ai/ (uploaded as the workflow artifact) with
GITHUB_RUN_ID / workflow / run URL, runner identity and hashes.

## Cloud verification status (2026-12-18, run 50242470291)

The GitHub cloud-acceptance workflow run 50242470291 (success; artifact
cloud-acceptance-evidence) verified 5/7 fixtures on the Ubuntu x86_64 runner:
null-deref-01, over-read-01, format-string-01, double-free-01,
use-after-free-01.

Still pending and NOT treated as verified:
- heap-overflow-01: live candidates rejected (V2-valid-behaviour fail) for both
  run_live_repair and run_auto plans; guard-class authoring needs #356 work.
- stack-overflow-01: legacy ContractV1 verifier requires EditManifestV1 but the
  live candidate carries EditManifestV2 (unsupported); guard semantics also need
  #356 work.

The cloud test records actual verdicts for these two and xfails them; it never
silently passes; summary.json reports verified_count / pending_fixtures.

## Limits and honesty notes

- over-read-01: selected run_auto report does not store response_sha256; the
  limitation is recorded (prompt hash, plan/candidate hashes present).
- Provider request IDs are not exposed by the existing benchmark tools;
  timestamps and content hashes are recorded.
- stack-overflow-01 is the legacy schema-1 fixture and uses the legacy path;
  no ContractV2 coverage claim.
- A cloud-verified candidate is verified only within its own frozen Contract,
  CaseSet, Oracle and proof scope; not a whole-program or production SUPPORTED
  claim.
