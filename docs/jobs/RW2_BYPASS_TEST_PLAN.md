# R-W2 bypass test plan (2026-12-23c; plan only, no production Apply)

Status: **PLAN ONLY / WAIT_M1_DECISION.** No production behavior changed. All future tests must observe side-effect free rejection (executor calls = 0, candidate/outcome unchanged) and record reason codes/audit evidence; use mock/test-only executor for pre-decision checks and real engine only after M1/Owner authorization.

| Scenario | Entrypoints to exercise | Expected result | Observable assertion |
|---|---|---|---|
| Direct call without Approval | `execute_s1_job` direct; API/CLI; runner import | reject before claim/Apply | executor calls 0; no outcome/candidate mutation |
| Approval expired | CLI/service direct; stale approval record | reject | executor 0; reason approval_expired |
| Approval for another Job | CLI/service with mismatched job binding | reject | approval_job_mismatch; executor 0 |
| Approval for another Intent | service/intent mismatch | reject | approval_intent_mismatch; executor 0 |
| Claim absent | service call without active claim | reject | claim_missing; executor 0 |
| Stale fencing token | paused/stale worker after reclaim | reject stale write | stale_fencing_rejected; no outcome overwrite; executor 0 |
| Active Claim exists | concurrent request same Job | return held/conflict, no second Apply | executor total <=1; one claim owner |
| Ambiguous outcome | crash/timeout/unknown executor result | quarantine, no auto replay | OUTCOME_UNKNOWN/QUARANTINED; duplicate request executor 0 |
| Store corrupt/unavailable | bad record / CAS failure / read error | fail closed | no claim/Apply; explicit error; no partial write |
| Retry/replay entry | duplicate CLI, replay path, test/research direct call | reject or replay-only with zero production Apply | replay/provider calls/fixtures do not create OutcomeV2/Release |
| Test-only bypass | test/research/benchmark callers | explicit test-only API only | production import forbidden; test flag cannot authorize production service |

Mapping to D1–D7: D1/D5 approval authority and revalidation; D2/D3 claim/intent/fencing; D4 idempotency; D6 crash/quarantine; D7 manual reconciliation. Executable tests wait for M1 D1–D7 and protected service design; this plan does not claim R-W2-01/R-W2-02 fixed.
