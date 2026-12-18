# P0 live-AI candidate evidence (2026-12-18, #356/#357)

Real provider calls (no mock transport) produced candidates for all seven
runnable fixtures; artifacts are committed here and verified by
tests/cloud/test_p0_live_ai_acceptance.py on the GitHub Actions Ubuntu x86_64
runner (cloud-acceptance workflow).

## Cloud verification status

- Cloud-acceptance run **50246974972** (success on head 6e3abcba, artifact
  cloud-acceptance-evidence id 17204596606) verified **7/7** fixtures on the
  GitHub Ubuntu x86_64 runner through the independent pipeline.verify.verdict:
  null-deref-01, over-read-01, format-string-01, double-free-01,
  use-after-free-01, heap-overflow-01, stack-overflow-01.
- Prior run 50245428823 (success on a52adbc0, before provenance-binding.json
  was added) verified the same candidate SHAs 7/7. provenance-binding.json now
  reflects the 50246974972 run (cloud_run_verified), retains
  prior_cloud_run_verified, and records per-fixture verdict JSON SHA-256,
  candidate/original SHA-256, criteria and artifact summary SHA-256 from the
  downloaded artifact (retained as cloud-verification-artifact-summary-50246974972.json).
- ContractV2 fixtures require V0-V4-static-certificate pass; stack-overflow-01
  uses the legacy ContractV1 verifier path and its V4 criterion is named
  V4-boundary (pass). All verified verdicts are verified_against_stated_criteria.
- Earlier cloud runs (50240827594, 50241800825 failures; 50242470291,
  50242810290, 50243642363 successes; 50245145614 failure due to a test
  criterion-name mismatch after the verifier itself passed) are retained as
  development history; failed candidates and over-read apply failures are kept.
- This metadata/provenance commit changes only evidence documentation/JSON; the
  cloud workflow rerun on this head verifies the same candidates. The artifact
  binding clarifies that provenance-binding.json authoring metadata corresponds
  to the 50246974972 run; the earlier 50245428823 run verified identical
  candidate SHAs before that metadata file existed.

## Provenance and implementation binding

provenance-binding.json records, for every fixture, the authoring entrypoint,
implementation revision, source-file SHA-256 and normalization boundary:
- heap-overflow-01: pipeline.ai.guard_authoring at #361 head 5ecb5e79
  (guard_authoring.py sha256 fd6ed392...) + apply_plan at main db8c259;
- stack-overflow-01: pipeline.ai.guard_authoring at #361 head f2696d29
  (guard_authoring.py sha256 71c134df...) + apply_plan at db8c259 + explicit
  legacy adapter #364 at 3d47d74b (candidate 8e50aa4a... identical under V2 and
  legacy applies; EditManifestV1 emitted; V2 manifest retained as
  v2-edit-manifest.json; conversion record in stack-overflow-01);
- null-deref/double-free/use-after-free/format-string: run_live_repair at main
  db8c259 (+ apply_plan/apply_bypass_call where applicable);
- over-read-01: scripts/run_auto.py --planner live at main db8c259; response
  hash not stored by run_auto (limitation).

Normalization is explicit: provider/guard_authoring inject contract_sha256,
fixture_id, defect_class, cwe, model, plan_id, prompt/response hashes after
parsing; model raw response only supplies plan fields. Placeholders in a raw
response are not trusted; the verifier never reads the live plan and validates
from frozen documents, manifest and bytes.

## Files

- evidence-matrix.json, provenance-binding.json: summary and authoring binding.
- <fixture>/live-ai.json: normalized provenance (provider, model, hashes, usage,
  action/plan/candidate, authoring revision, normalization, limitations).
- <fixture>/candidate.elf + edit-manifest.json: artifacts passed to independent
  verifier (EditManifestV2; stack uses EditManifestV1 + v2-edit-manifest.json).
- live-plan.json, live-report.json, provider-record.json, response.txt,
  finding-v3.json where applicable; over-read failure-history.json retained.
- stack-overflow-01/stack-verifier-note.json + adapter conversion records.

## Limits

- over-read-01 response_sha256 and provider request IDs are not exposed by
  existing tools; explicitly recorded as limitations.
- stack-overflow-01 uses the explicit legacy ContractV1/EditManifestV1 path and
  an audited conversion adapter; no silent version acceptance or verifier
  weakening.
- Verification is scoped to each fixture frozen Contract/CaseSet/Oracle/proof
  scope; not whole-program or production SUPPORTED.
