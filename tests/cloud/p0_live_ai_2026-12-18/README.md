# P0 live-AI candidate evidence (2026-12-18, #356/#357)

Real provider calls (no mock transport) produced candidates for all seven
runnable fixtures; committed artifacts are under this directory and the
GitHub-cloud + independent-verifier test is
tests/cloud/test_p0_live_ai_acceptance.py.

## Contents and provenance

- evidence-matrix.json: per-fixture tool, model, prompt/response hashes,
  action, plan id, original/candidate SHA-256, manifest schema.
- each fixture: candidate.elf + edit-manifest.json (EditManifestV2),
  live-ai.json (normalized provenance), live-plan.json, live-report.json,
  optional response.txt/finding-v3.json, provider-record.json.
- over-read-01/failure-history.json: retained failed live attempts before the
  selected run_auto candidate.
- stack-overflow-01/roles-adapter.json: legacy schema-1 fixture context used in
  a temporary copy; frozen fixture unmodified.

## Real provider generation

The API key was supplied through an explicit host key file and is never stored
or printed. Tools: benchmark/b-line/tools/run_live_repair.py for null-deref-01,
double-free-01, use-after-free-01, format-string-01 and stack-overflow-01;
scripts/run_auto.py --planner live for over-read-01; new
pipeline.ai.guard_authoring (PR #361) for heap-overflow-01, whose asm guard
loops over capacity_bytes; format-string-01 live FixPlanV3 + finding was applied
through pipeline.repair.apply_plan to EditManifestV2; bypass fixtures were
applied via apply_bypass_call with the live plan id. Formats/literals remain
frozen in fixtures; model never writes a verdict.

## GitHub cloud + independent verifier

tests/cloud/test_p0_live_ai_acceptance.py runs only on the GitHub Actions
Ubuntu x86_64 runner under cloud-acceptance. It verifies hashes, executes
original and candidate through guest/run_cases.py, invokes
pipeline.verify.verdict independently, requires verified_against_stated_criteria
with V0-V4 pass, and writes per-fixture evidence + summary.json with
GITHUB_RUN_ID/workflow/run URL, runner identity and verdict criteria to
var/cloud-acceptance/p0-live-ai/ (uploaded artifact).

## Status at this head

- Previous green cloud run 50242470291 verified 5/7 (null-deref, over-read,
  format-string, double-free, use-after-free).
- heap-overflow-01 now uses the guard_authoring asm scan guard (PR #361) and is
  expected to verify in the new cloud run on this head.
- stack-overflow-01 remains pending and is xfailed: legacy ContractV1 verifier
  requires EditManifestV1 while the live candidate carries EditManifestV2, and
  its live guard semantics still need #356 work.
- over-read-01: selected run_auto report does not store response_sha256;
  provider request IDs are not exposed by existing tools; limitations recorded.
- Verification is scoped to each fixture's frozen Contract/CaseSet/Oracle/proof
  scope; not whole-program or production SUPPORTED.
