# Independent verifier audit

## Verified path on GitHub cloud (run 50243642363)
- For each verified fixture, tests/cloud/test_p0_live_ai_acceptance.py checks original/candidate/manifest SHA-256 against live-ai.json, runs original and candidate through guest/run_cases.py on the Ubuntu x86_64 runner, then invokes pipeline.verify.verdict as a separate process.
- The verifier is passed the frozen fixture directory, contract, cases, candidate observations, EditManifestV2, original ELF and candidate ELF; it independently derives edit boundaries from the contract/original and writes VerdictV1.
- Required result for verified fixtures: verdict=verified_against_stated_criteria and V0-identity, V1-structure, V2-valid-behaviour, V3-invalid-response, V4-static-certificate all pass.
- 6 fixtures verified: null-deref-01, over-read-01, format-string-01, double-free-01, use-after-free-01, heap-overflow-01.
- stack-overflow-01 is pending (legacy ContractV1 verifier requires EditManifestV1; live candidate currently carries EditManifestV2). No pass is claimed.

## Red lines checked in design
- AI produces only FixPlan/guard source; deterministic apply writes candidate/manifest; verifier writes verdict; GUI does not compute verified.
- Verifier does not import pipeline.ai/audit/repair; it validates from frozen documents and bytes.
- Candidate is never executed on the Mac host; execution is on the GitHub x86_64 runner.
- manifest is not the sole compliance basis; verifier independently checks V0-V4.
- Remaining final audit: run the full checklist over the final merged heads and record evidence.
