# P0 live-AI candidate evidence (2026-12-18, #356/#357)

Real provider calls (no mock transport) produced candidates for all seven
runnable fixtures; artifacts are committed here and verified by
tests/cloud/test_p0_live_ai_acceptance.py on the GitHub Actions Ubuntu x86_64
runner (cloud-acceptance workflow).

## Provenance

- null-deref-01, double-free-01, use-after-free-01, format-string-01:
  benchmark/b-line/tools/run_live_repair.py (real FixPlanV3 authoring;
  format-string applied through pipeline.repair.apply_plan to EditManifestV2;
  bypass fixtures applied via apply_bypass_call with live plan id).
- over-read-01: scripts/run_auto.py --planner live; selected candidate from
  run_auto; earlier run_live_repair apply failures retained in
  over-read-01/failure-history.json; response_sha256 not stored by run_auto
  (limitation recorded).
- heap-overflow-01: pipeline.ai.guard_authoring (PR #361) bounded-scan asm
  guard; applied via pipeline.repair.apply_plan; verified on cloud run
  50243642363.
- stack-overflow-01: pipeline.ai.guard_authoring bounded-scan asm guard (live
  provider), applied via pipeline.repair.apply_plan to EditManifestV2, then a
  deterministic auditable adapter converts the live guard plan/apply output to
  the legacy EditManifestV1 required by the frozen ContractV1 fixture and
  re-applies via pipeline.legacy_v1.repair_apply_fixplan. The original V2
  manifest is retained as v2-edit-manifest.json; candidate SHA-256 is identical
  under both applies. stack-verifier-note.json records the compatibility
  boundary. The frozen fixture is unmodified.
- No API key is stored or printed; provider request IDs are not exposed by
  existing tools (limitation recorded); prompt/response hashes, usage, plan and
  candidate hashes are recorded per fixture.

## Cloud verification

tests/cloud/test_p0_live_ai_acceptance.py verifies original/candidate/manifest
SHA-256 bindings, executes original and candidate via guest/run_cases.py on the
GitHub runner, invokes pipeline.verify.verdict independently (multiclass path for
ContractV2; legacy ContractV1 path for stack-overflow-01), requires
verified_against_stated_criteria with required criteria pass, and writes
per-fixture evidence plus summary.json with GITHUB_RUN_ID/workflow/run URL,
runner identity and verdict criteria to var/cloud-acceptance/p0-live-ai/.

Prior green cloud run 50243642363 verified 6/7 (all except stack-overflow-01).
This head replaces stack-overflow-01 with the live asm guard + legacy manifest
adapter and expects 7/7; the new cloud run is authoritative. Any failure is
recorded honestly, not hidden.

## Limits

- Verification is scoped to each fixture's frozen Contract/CaseSet/Oracle/proof
  scope; not whole-program correctness or production SUPPORTED.
- over-read response hash and provider request IDs are explicit limitations.
- stack-overflow-01 uses the explicit legacy ContractV1/EditManifestV1 path and
  an audited conversion adapter; no silent version acceptance or verifier
  weakening; original V2 artifacts retained.
