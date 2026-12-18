# Guest / Sandbox Evidence Audit (P0 #268 / #360 / production guest)

**Status: read-only evidence audit; no production code changed. Three acceptance statuses are kept separate. Only statuses supported by existing evidence are marked CONFIRMED; production sandbox acceptance remains OPEN/EVIDENCE_PENDING.**

- Date: 2026-12-18 23:02 Asia/Singapore; main 0d0ce564867d; live snapshot 19/20/21; D3 analysis 25.
- Sources: #360 PR body/head 44bd6c7f; cloud-acceptance workflow; tests/cloud/test_p0_live_ai_acceptance.py on #360 branch; issue #268 (closed); docs/guest/evidence/2026-12-16-production-guest-backend.md (+ json); docs/guest/evidence/2026-12-16-cgroup-aggregate-quota.md (+ json); docs/guest/production-guest-backend.md; guest/s1_guest.py; guest/lima_backend.py; guest/run_cases.py; tests/guest/{test_s1_production_real,test_s1_cgroup_real,test_lima_backend_real,test_s1_guest,test_attestation,test_lima_backend}.py; docs/e2e/2026-12-16-ws2d-acceptance.{md,json}; docs/plan/39-ws2d-acceptance.md; #383/#387/#389/#382/#362.

## 1. Evidence map

| Evidence area | What exists | What it proves | Limits / what it does not prove |
|---|---|---|---|
| GUEST_CLOUD_ACCEPTANCE (GitHub Ubuntu x86_64 native) | #360 branch: cloud-acceptance.yml; tests/cloud/test_p0_live_ai_acceptance.py (guest marker; GitHub x86_64 only); PR body records cloud run 50264568670 on head 44bd6c7f: 7/7 fixtures, original+candidate via guest/run_cases.py, independent pipeline.verify.verdict, V0-V4 pass, provenance/run ID/artifact hashes; CI check "cloud native acceptance" success at 44bd6c7f | Real native Linux x86_64 execution of original/candidate for the 7 runnable fixtures with independent verifier acceptance, provider-generated candidates (no mock transport), evidence uploaded (var/cloud-acceptance/p0-live-ai) | #360 is OPEN/unmerged; over-read-01 provider request id/response_sha256 limitation (run_auto); stack-overflow-01 ContractV1 legacy path; verifier scope = each fixture Contract/CaseSet/Oracle, not whole-program; generation calls were not in CI; GitHub-hosted runner is not a production disposable-attestation sandbox |
| GENERIC_GUEST_ACCEPTANCE (#268 generic S1 runner + real root-guest isolation/cgroup + disposable Lima/VZ backend) | Issue #268 closed; real root-guest tests tests/guest/test_s1_production_real.py and test_s1_cgroup_real.py; real evidence docs (production GuestBackend/attestation 2026-12-16, cgroup aggregate quota 2026-12-16); real Lima/VZ test tests/guest/test_lima_backend_real.py; tests/guest/test_s1_guest.py/test_attestation.py/test_lima_backend.py; WS2d acceptance evidence scenario_a verified_production_guest_path with production verify/GUI claim verified, attack matrix 23 rows fail-closed, real guest execution observed (#284); #282 attestation verification in Verify | Real Linux guest/root-guest execution isolation: per-side disposable VM clones, per-case cgroup v2 memory/pids/cpu limits, private tmp/namespaces, empty network namespace, uid nobody, root-only frozen inputs, cleanup fail-closed, real guest-probe/profile, attestation HMAC verification; generic S1 runner + production GuestBackend wiring | Guest is aarch64 Linux with qemu-user x86_64 binfmt; WS2d production verification is harness-orchestrated with ephemeral acceptance Ed25519 keys generated/deleted in temp dir (no persisted key/production trust root); hardware_remote_attestation=false/full_security_proof=false; Jobs/GUI do not yet persist OutcomeV2/bundle/release themselves (WS2d notes); #268 evidence covers the generic guest implementation on the available macOS+Lima host, not a deployed production environment |
| PRODUCTION_SANDBOX_ACCEPTANCE (deployed production trust root/sandbox) | Not established by the above | — | No production key custody/trust-root/rotation/revocation ownership (M1 D1); no production deployment/config equivalence evidence; no hardware remote attestation; no production release/deployment; #360 cloud runner is GitHub-hosted, not a disposable production guest; acceptance keys ephemeral; no M1 D1/D3 approval |

## 2. Three explicit statuses

| Status | Result | Basis / conditions |
|---|---|---|
| GUEST_CLOUD_ACCEPTANCE_CONFIRMED | **CONFIRMED (for #360 as open PR evidence; not merged/approved)** | Cloud run 50264568670 on #360 head 44bd6c7f: 7/7 fixtures, real native Ubuntu x86_64 original/candidate execution, independent verifier V0-V4, GitHub run/artifact provenance; CI cloud native acceptance success at 44bd6c7f. Must be re-run/confirmed after #360 is rebased/merged on final main; #360 remains OPEN with provider/ContractV1 limitations. |
| GENERIC_GUEST_ACCEPTANCE_CONFIRMED | **CONFIRMED (implementation/generic guest on available macOS+Lima host; #268 real evidence)** | Closed #268; real discretionary guest backend and root-guest cgroup evidence; real Lima/VZ test; generic S1 guest runner + attestation tests; WS2d real guest scenario A evidence; cleanup/isolation/limits/attestation covered. Caveats: aarch64+qemu-user; harness-orchestrated acceptance keys; no production trust root. |
| PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED | **NOT CONFIRMED (OPEN / EVIDENCE_PENDING)** | Requires M1 D1/D3 decisions (signing/key/trust root/attestation policy), production deployment/config equivalence evidence, key lifecycle, hardware/remote attestation policy, and current-head/unified-main acceptance. Do not close from #268/#360/WS2d evidence alone. |

## 3. Conclusions for P0

- M2 may treat GUEST_CLOUD_ACCEPTANCE and GENERIC_GUEST_ACCEPTANCE as supported evidence for their scoped claims, with the limitations above; they are not production Verified/Release authorization and do not close P0.
- PRODUCTION_SANDBOX_ACCEPTANCE remains OPEN; M1 decision request D1/D3/D4 in 22 covers trust root, attestation semantics, guest/production boundaries. #387 remains PENDING_M1_DECISION.
- No production code, Guest/Sandbox implementation, keys, schema or contracts are changed by this audit. #360 remains OPEN; #268 closed issue does not by itself close P0; #275 publication acceptance remains DEFERRED pending M1 D4.


## 4. Baseline sync
- 2026-12-18 23:02 Asia/Singapore: main 0d0ce564867d; open 57; live snapshot 19/20/21; D3 Oracle analysis 25; GUEST_CLOUD_ACCEPTANCE_CONFIRMED (#360 open); GENERIC_GUEST_ACCEPTANCE_CONFIRMED (#268); PRODUCTION_SANDBOX_ACCEPTANCE_CONFIRMED NOT CONFIRMED; #275 PUBLICATION_DELIVERY MERGED / PUBLICATION_EVIDENCE_AUDIT PENDING / P0_SCOPE_ACCEPTANCE PENDING_M1_D4.


## 5. Merge updates
- #389 replay isolation merged 2026-12-18T17:21:24Z (merge 1137ddc1e1; head 02e24943; approved by M1). #394 checker limitations cleanup merged 2026-12-18T17:17:35Z (merge 8b02c8cf4b). Current main 1137ddc1e1e...; cloud/Generic/Production statuses unchanged (PRODUCTION_SANDBOX NOT CONFIRMED).


## 6. Re-verification 2026-12-19 (cloud run IDs and guest files)

- #360 head 44bd6c7f evidence: README and provenance-binding.json record cloud run 50246974972 on head 6e3abcba (artifact id 17204596606; cloud-verification-artifact-summary-50246974972.json) as the provenance-bound 7/7 run with identical candidate SHAs; PR #360 body also records the later cloud-acceptance run 50264568670 on 44bd6c7f succeeding 7/7 on the same candidates (CI green at 44bd6c7f). These are two real runs, not a conflict: 50246974972 is the artifact-bound run, 50264568670 is the current-head rerun; after #360 is rebased/merged a fresh run on the final tree is still required.
- Guest test/evidence files present on main: tests/guest/{fake_limactl.py,lima_test_support.py,test_attestation.py,test_lima_backend.py,test_lima_backend_real.py,test_live_guest.py,test_s1_cgroup_real.py,test_s1_guest.py,test_s1_production_real.py}; docs/guest/evidence/2026-12-16-production-guest-backend.{md,json}; docs/guest/evidence/2026-12-16-cgroup-aggregate-quota.{md,json}; docs/e2e/2026-12-16-ws2d-acceptance.{md,json}. Real guest tests are marker-excluded from host suite and require real guest/cloud runs; they are not counted as host PASS.
- Cloud/Generic confirmations remain scoped: GUEST_CLOUD_ACCEPTANCE_CONFIRMED (open #360 evidence), GENERIC_GUEST_ACCEPTANCE_CONFIRMED (#268); PRODUCTION_SANDBOX_ACCEPTANCE NOT CONFIRMED; no hardware remote attestation/production trust root; D4 pending.
