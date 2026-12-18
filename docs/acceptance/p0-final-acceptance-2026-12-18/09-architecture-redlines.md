# Core architecture redline audit (working checklist)

| Redline | Current evidence / status |
|---|---|
| AI only proposes Strategy/FixPlan, never patches or writes verdict | #361 guard_authoring returns plan only; live evidence separates provider -> apply -> verifier; PASS (code review); final audit pending |
| Replay does not call model | legacy replay path does not call provider; PASS |
| RepairJobV1 is the only admission model | four-workspace GUI uses RepairJobV1; /api/pipeline/live returns 410; PASS for product path after #359 |
| GUI does not import pipeline internals | tests/app import checks pass; module boundaries pass; PASS |
| GUI does not compute/generate verdict | workspaces render persisted verdict; PASS |
| Candidate not executed on host | cloud test runs ELF only on GitHub runner; PASS |
| Verifier does not depend on repair internals | verifier imports canonical/checks/multiclass; PASS (existing tests) |
| Verifier distrusts engine self-report | V0-V4 independent checks; PASS for verified fixtures |
| Allowed edit scope derived from frozen contract+original | verifier V0/V1 independent; PASS |
| Manifest not sole compliance basis | independent verifier; PASS |
| Final P0-09 audit across all merged heads | PENDING |
