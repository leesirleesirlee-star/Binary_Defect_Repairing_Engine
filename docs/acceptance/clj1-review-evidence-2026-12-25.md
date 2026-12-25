# CLJ1 Review Evidence Package — PR stack #445–#453 (2026-12-25)

**Evidence class:** M2 review evidence package only. **Not** a review verdict, approval, merge-readiness or merge authorization. **0 formal reviews** are recorded on each of #445–#453 (GitHub API GET /pulls/{n}/reviews returned an empty list for all nine at the exact heads below). All nine PRs are OPEN; stack order is #445 -> #446 -> #447 -> #448 -> #449 -> #450 -> #451 -> #452 -> #453.
**Claim boundary:** no production trust root (P0-10), no M1 Phase-4 independent Verify/Guest, no M4 domain policy content (#324), no P0-5 completion, no full CLJ1 B1–B12 security closure. auto_frozen is not execution approval and is not VERIFIED. Frozen V1/V2 canonical inputs/vectors are historical/test-only and remain unchanged.

**Collection time / method:** 2026-12-25 (Asia/Singapore). Exact heads, base refs/SHAs, files, reviews and comments were read from the live GitHub API; parent/merge-base/diff/schema hashes were recomputed from exact head objects in local git (git show <head>:<path> | shasum -a 256; SHA-256 over raw file bytes). CI run/job IDs and conclusions were verified live per exact head. Host CI counts were counted from exact-head test job progress markers (pytest -q -m "not guest"; dot=passed, s=skipped); guest-marked tests are deselected by the marker and not included in these selected-outcome counts. This document changes no #445–#453 branch/head/code.

## 1. Stack summary (exact heads, bases, parents, CI)

Base main for #445: dd6bc071ea53e41655a2b101689dbd044362df0a (verified origin/main at collection time). Each PR base is the previous PR current exact head in the stack.

| PR | Role / title (short) | Branch | Exact head | Base (ref @ SHA) | Commit parent(s) | Commits vs base | Diff vs base | Labels | Formal reviews |
|---|---|---|---|---|---|---|---|---|---|
| #445 | ADR-0020 + policy contract interface (docs) | docs/contract-policy-adr | 64e31e0f018231385f5adeaf293c14dbd8128698 | main @ dd6bc071ea53e41655a2b101689dbd044362df0a | 397a4498b065d5b367301139bc3742046c6bff5c | 2 | 2 files, +271 | module:contract, type:feat, priority:P0 | 0 |
| #446 | Policy pack / approval / intent v1 (CL1) | feat/contract-policy-pack-v1 | b883f15ffe05b937d9bbbb5295cc702dfa6025d3 | docs/contract-policy-adr @ 64e31e0f018231385f5adeaf293c14dbd8128698 | a79547e58c2a92a8d375be677e7e04fb3d27142d | 2 | 6 files, +1295 | module:contract, type:feat, priority:P0 | 0 |
| #447 | Instantiation record / freeze V2 (CL2) | feat/contract-instantiation-freeze-v2 | 1c420434463a70a96fe6f760c85eb732ddf10d24 | feat/contract-policy-pack-v1 @ b883f15ffe05b937d9bbbb5295cc702dfa6025d3 | c360ef462a090ecef282cbfcfe1379a97a505361 | 2 | 4 files, +1232 | module:contract, type:feat, priority:P0 | 0 |
| #448 | CaseSetV3 + deterministic compiler + M1 D-05 snapshot path (CL3) | feat/contract-caseset-v3-compiler | 1da5dd05c698e243bcb3c7c0c28337e94db01309 | feat/contract-instantiation-freeze-v2 @ 1c420434463a70a96fe6f760c85eb732ddf10d24 | 3e178a893030c197258ea2fe344ad1bd1ece998e | 2 | 13 files, +7777 / -19 | module:contract, type:feat, priority:P0 | 0 |
| #449 | Optional RepairJobV1 lifecycle fields (CL4) | feat/contract-job-lifecycle-fields | 8b69e66973009cbe0ed7bf53739446c0cb827419 | feat/contract-caseset-v3-compiler @ 1da5dd05c698e243bcb3c7c0c28337e94db01309 | 1da5dd05c698e243bcb3c7c0c28337e94db01309 | 1 | 3 files, +655 | module:contract, type:feat, priority:P0 | 0 |
| #450 | Jobs policy lifecycle resolution + S1 gate (J1) | feat/jobs-policy-contract-lifecycle | e30a635b2d53ef3d5a8664097d44c527bdb4c120 | feat/contract-job-lifecycle-fields @ 8b69e66973009cbe0ed7bf53739446c0cb827419 | d35d74b818a2f845c07fa45c4a3b3674e80f42e5 | 3 | 5 files, +1403 | module:jobs, type:feat, priority:P0 | 0 |
| #451 | RESCOPED: single manifest + compatible security schemas (S1 partial) | fix/contract-policy-security | e9197e7b626914df986f15a7504026630d4581b5 | feat/jobs-policy-contract-lifecycle @ e30a635b2d53ef3d5a8664097d44c527bdb4c120 | e30a635b2d53ef3d5a8664097d44c527bdb4c120 | 1 | 9 files, +981 / -2 | module:contract, type:fix, priority:P0 | 0 |
| #452 | S2 rescope adaptation: CAS/gate security gaps | fix/jobs-policy-lifecycle-security | 76589dfd3ae205073ef42817e69dc1505afe0a99 | fix/contract-policy-security @ e9197e7b626914df986f15a7504026630d4581b5 | e9197e7b626914df986f15a7504026630d4581b5 | 1 | 8 files, +1194 / -262 | module:jobs, type:fix, priority:P0 | 0 |
| #453 | S3 rescope adaptation: strict oracle bundle/template validation | fix/contract-policy-enforcement | a7a622d21457b7e3cc8d8743ea3a6773745b35a8 | fix/jobs-policy-lifecycle-security @ 76589dfd3ae205073ef42817e69dc1505afe0a99 | 76589dfd3ae205073ef42817e69dc1505afe0a99 | 1 | 7 files, +336 / -1 | module:contract, type:fix, priority:P0 | 0 |

For #445–#448, merge-base(head, base) equals the base SHA and the commit parent is the last PR-branch commit before the head refresh commit(s) (2 commits vs base preserve the old head in history); for #449–#453 the parent equals the base SHA and there is 1 commit vs base. All API file lists match git diff --name-status <base>...<head> exactly.

### Exact-head CI (live-verified; workflow ci, event pull_request, conclusion success)

| PR | Run (status) | test job (conclusion) | modules job (conclusion) | Host-selected tests: passed + skipped = selected outcomes |
|---|---|---|---|---|
| #445 | 51730184066 success | 159917152633 success | 159917152365 success | 2765 + 6 = 2771 |
| #446 | 51731471352 success | 159921273873 success | 159921274151 success | 2791 + 6 = 2797 |
| #447 | 51731487739 success | 159921326354 success | 159921326123 success | 2801 + 6 = 2807 |
| #448 | 51732954197 success | 159925979929 success | 159925979540 success | 2905 + 6 = 2911 |
| #449 | 51733097999 success | 159926438828 success | 159926438290 success | 2911 + 6 = 2917 |
| #450 | 51735449708 success | 159933915991 success | 159933916601 success | 2922 + 6 = 2928 |
| #451 | 51736906006 success | 159938567415 success | 159938567012 success | 2932 + 6 = 2938 |
| #452 | 51739712842 success | 159947642198 success | 159947642696 success | 2942 + 6 = 2948 |
| #453 | 51740714601 success | 159950728607 success | 159950729022 success | 2948 + 6 = 2954 |

Run URL: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/<run> ; job URL: .../actions/runs/<run>/job/<job>. Each run head_sha equals the PR exact head in §1; every job conclusion is success.

## 2. Per-layer evidence

### #445 — ADR-0020 + policy contract instantiation interface (docs only)
- Exact head/base/parent: 64e31e0f018231385f5adeaf293c14dbd8128698; base main dd6bc071ea53e41655a2b101689dbd044362df0a; parent 397a4498b065d5b367301139bc3742046c6bff5c; merge-base = base; 2 commits; diff 2 files +271.
- Files: docs/adr/ADR-0020-policy-authorized-contract-instantiation-and-auto-freeze.md; docs/interfaces/policy-contract-instantiation-v1.md.
- Tests/CI: docs-only; no test files changed. Exact-head run 51730184066, test 159917152633, modules 159917152365 success; host CI 2765 passed/6 skipped.
- Negative/governance evidence: owner blocking comment on ADR-0018 collision with #412 (7952384636), renumbered to ADR-0020 in comment 7954801328; ADR is proposed, not production rule.
- M1/review link: comment 8057091802 (https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/445#issuecomment-8057091802). 0 formal reviews.
- Residual: no production authorization; #446–#453 implementation/security closure required.

### #446 — policy pack, approval record, repair intent v1 (CL1)
- Exact head/base/parent: b883f15ffe05b937d9bbbb5295cc702dfa6025d3; base #445 head 64e31e0f018231385f5adeaf293c14dbd8128698; parent a79547e58c2a92a8d375be677e7e04fb3d27142d; merge-base = base; 2 commits; diff 6 files +1295.
- Files: schemas/PolicyApprovalRecordV1.schema.json; schemas/RepairIntentV1.schema.json; schemas/RepairPolicyPackV1.schema.json; schemas/policy_lifecycle_semantics.py; tests/contract/policy_fixtures.py; tests/contract/test_policy_pack_v1.py.
- Tests/CI: exact-head run 51731471352, test 159921273873, modules 159921274151 success; host CI 2791 passed/6 skipped; reported targeted tests/contract 330 passed; 6 new negative test functions / 13 functions / 26 cases in test_policy_pack_v1.py.
- Negative matrix: additionalProperties/required/const version rejection; policy self-declared approval/status rejection; approval binds exact policy SHA/ID/version; approval/expiry/revocation/stale-sequence/raising revocation/trust-root mismatch/unverified fail-closed; RepairIntent extra approval/policy fields rejected; canonical content hashes key-order stable; scope mutation invalidates approval.
- M1/review link: comment 8057130544 (https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/446#issuecomment-8057130544). 0 formal reviews.
- Residual/deferred: malformed revocation_state payloads and half-open validity boundary were to be #451 B11; #451 rescope deferred B11, so these remain deferred/unresolved on the frozen V1/V2 path (see §6).

### #447 — ContractInstantiationRecordV1 + RepairContractFreezeV2 (CL2)
- Exact head/base/parent: 1c420434463a70a96fe6f760c85eb732ddf10d24; base #446 head b883f15ffe05b937d9bbbb5295cc702dfa6025d3; parent c360ef462a090ecef282cbfcfe1379a97a505361; merge-base = base; 2 commits; diff 4 files +1232.
- Files: schemas/ContractInstantiationRecordV1.schema.json; schemas/RepairContractFreezeV2.schema.json; schemas/instantiation_semantics.py; tests/contract/test_instantiation_freeze_v2.py.
- Tests/CI: exact-head run 51731487739, test 159921326354, modules 159921326123 success; host CI 2801 passed/6 skipped; reported tests/contract 340 passed; 3 new negative tests / 10 cases in test_instantiation_freeze_v2.py.
- Negative matrix: policy_id/version mismatch; policy/approval binding mismatches; freeze compiler version mismatch; auto vs manual branch field separation; old V1 freeze hash domain unchanged; audit/id/frozen_at normalization preserved; tamper/binding rejects.
- M1/review link: comment 8057138345 (https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/447#issuecomment-8057138345). 0 formal reviews.
- Residual/deferred: #451 B9 (FreezeV2 auto-only) was deferred in the #451 rescope; frozen V1/V2 two-branch boundary remains — B9 deferred.

### #448 — CaseSetV3, deterministic compiler, M1 D-05 CompilerRuntimeSnapshotV1 path (CL3)
- Exact head/base/parent: 1da5dd05c698e243bcb3c7c0c28337e94db01309; base #447 head 1c420434463a70a96fe6f760c85eb732ddf10d24; parent 3e178a893030c197258ea2fe344ad1bd1ece998e (its parent = base); merge-base = base; 2 commits; diff 13 files +7777/-19.
- Files: docs/adr/ADR-0020-...; docs/interfaces/policy-contract-instantiation-v1.md; schemas/CaseSetV3.schema.json; schemas/CompilerManifestV1.schema.json; schemas/CompilerRuntimeSnapshotV1.schema.json; schemas/ContractInstantiationRecordV2.schema.json; schemas/RepairContractFreezeV3.schema.json; schemas/README.md; schemas/compiler_runtime.py; schemas/contract_compiler.py; tests/contract/snapshot_fixtures.py; tests/contract/test_compiler_runtime_snapshot.py; tests/contract/test_contract_compiler.py.
- Tests/CI: exact-head run 51732954197, test 159925979929, modules 159925979540 success; host CI 2905 passed/6 skipped; reported tests/contract 444 passed; test_compiler_runtime_snapshot.py has 35 test functions / 99 collected cases; old-vector test re-run at this head: 1 passed / 98 deselected.
- Negative matrix: missing/partial/unknown snapshot fields; unknown versions; hash/id mismatch; manifest/record/freeze reference or binding mismatch; environment/target/dependency/schema/compiler drift; target vs facts contradiction; path traversal/secret-like content; test-only injection rejection; legacy V1/V2 record/freeze rejection; missing artifacts; replay environment mismatch (reject, never PASS); no env fabrication/self-certification.
- M1 decision links: M1 decision comment 7999704790 (require versioned CompilerRuntimeSnapshotV1; do not change historical vectors — https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/448#issuecomment-7999704790); M1 technical check 8024336176 (not formal approval — https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/448#issuecomment-8024336176); exact-head refresh/audit 8057409239 (https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/448#issuecomment-8057409239). 0 formal reviews.
- Residual: #450–#453 old heads did not call snapshot APIs; #450 snapshot/replay not wired (see §6); snapshot is provenance/reproducibility only, not Guest proof/trust root/signature/attestation/P0-5.

### #449 — optional RepairJobV1 lifecycle fields (CL4)
- Exact head/base/parent: 8b69e66973009cbe0ed7bf53739446c0cb827419; base #448 head 1da5dd05c698e243bcb3c7c0c28337e94db01309; parent = base; 1 commit; diff 3 files +655.
- Files: schemas/RepairJobV1.schema.json; schemas/examples/RepairJobV1-lifecycle-fields-example.json; tests/contract/test_repair_job_lifecycle_fields.py.
- Tests/CI: exact-head run 51733097999, test 159926438828, modules 159926438290 success; host CI 2911 passed/6 skipped; reported tests/contract 450 passed; 6 test functions in new lifecycle test file; old RepairJobV1 consumers/vectors preserved.
- Negative matrix: unknown/extra fields rejected; optional lifecycle fields validated; old jobs without lifecycle fields remain valid; old consumers unchanged; no hidden semantic reinterpretation.
- M1/review link: parent-mismatch fix + audit comment 8057420227 (https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/449#issuecomment-8057420227). 0 formal reviews.
- Residual: #450–#453 old heads do not reference snapshot APIs; snapshot-bound wiring downstream. #452 reported contract_origin is blocked because RepairJobV1 root has additionalProperties:false and no such field (deferred; see §6).

### #450 — Jobs policy contract lifecycle resolution + S1 gate (J1)
- Exact head/base/parent: e30a635b2d53ef3d5a8664097d44c527bdb4c120; base #449 head 8b69e66973009cbe0ed7bf53739446c0cb827419; parent d35d74b818a2f845c07fa45c4a3b3674e80f42e5; merge-base = base; 3 commits vs base (old head ec7669fa preserved in history); diff 5 files +1403.
- Files: docs/jobs/policy-contract-lifecycle.md; pipeline/jobs/admission.py; pipeline/jobs/contract_lifecycle.py; pipeline/jobs/s1_service.py; tests/jobs/test_policy_contract_lifecycle.py.
- Tests/CI: exact-head run 51735449708, test 159933915991, modules 159933916601 success; host CI 2922 passed/6 skipped; reported tests/jobs 279 passed; targeted test_policy_contract_lifecycle.py 11 passed (11 test functions).
- Negative matrix: caller trust_context/approval record/approved boolean/provider/purpose/claim fields do not authorize and are forbidden on execution entries; CLI execute-s1 rejects caller approval/approved/trust_context/claim with caller_authority_rejected; prepare_context accepts no caller trust/now; policy-managed jobs fail closed policy_trust_context_required; policy_hint non-authoritative; repair_intent authoritative with mismatch/missing/tamper fail-closed; approval/policy/CAS/expiry/revocation/stale-seq/version-drift/missing-precheck/raising-provider rejects; policy-derived contract cannot bypass gate without lifecycle fields; old human path regression.
- M1/review link: comment 8057835748 (https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/450#issuecomment-8057835748). 0 formal reviews.
- **Snapshot/replay NOT wired (explicit residual; M1 decision pending):** #450 uses V1/V2 ContractInstantiationRecordV1 / RepairContractFreezeV2 and does not call #448 instantiate_contract_v2, build_contract_freeze_v3, validate_contract_freeze_v3, validate_replay_environment, CompilerRuntimeSnapshotV1 or CompilerManifestV1; no V2/V3 artifact is created/stored/validated; no snapshot-bound/Replay claim. Minimal additive wiring cannot bind V1/V2 producers to V2/V3 validators; migrating Jobs lifecycle to snapshot-bound V2/V3 needs an M1 decision.

### #451 — RESCOPED (S1 partial): single manifest + compatible security schemas
- Exact head/base/parent: e9197e7b626914df986f15a7504026630d4581b5; base #450 head e30a635b2d53ef3d5a8664097d44c527bdb4c120; parent = base; 1 commit; diff 9 files +981/-2; old head 90a7431c is not applicable as-is to the refreshed snapshot stack.
- Files: docs/adr/ADR-0020-...; docs/interfaces/policy-contract-instantiation-v1.md; schemas/OraclePrecheckBundleV1.schema.json; schemas/PolicyCaseTemplatesV1.schema.json; schemas/README.md; schemas/ResourceBudgetV1.schema.json; schemas/policy_registries.py; tests/contract/test_policy_pack_v1.py; tests/contract/test_security_rescope_audit.py.
- Decision: Lead/task-8 rescope decision B (compatible schema/control-plane pieces only; full B1–B12 V2/V3 migration deferred); recorded in PR comment 8058052372; M1 decision requested for deferred B1–B12/V2–V3. Not an M1 approval and not full security closure.
- Implemented: one authoritative #448 snapshot-bound CompilerManifestV1 (old duplicate build-identity schema/functions not added; test pins contract_compiler.build_compiler_manifest is compiler_runtime.build_compiler_manifest and unique schema ids/titles/string versions); frozen ContractInstantiationRecordV1/RepairContractFreezeV2 schemas + legacy compiler/validator semantics + old vector pins unchanged; staged OraclePrecheckBundleV1 (fields compatible with #453; strict attestation_ref/required_checks enforcement deferred to #453), ResourceBudgetV1, PolicyCaseTemplatesV1, policy_registries.py; test_policy_pack_v1 approved_by [] accepts jsonschema minItems wording 'schema:[] is too short' (newer) and 'schema:[] should be non-empty' (current local/CI); new test_security_rescope_audit.py (10 test functions).
- Explicitly deferred (M1 decision requested; not implemented/claimed): B1 auto-freeze-disabled; B2 risk-scope/max_risk_tier; B3 execution policy/budget/projection; B4 policy_checks/targets in compiler/CaseSet; B5 authoritative intent/fingerprint; B8 non-vacuous/Oracle-exit scope; B9 FreezeV2 auto-only; B10 input_artifacts/manifest/freeze bindings; B11 half-open/revocation/version-state; B12 OraclePrecheckBundle freeze binding/Guest provenance; plus PolicyPack/Record/Freeze V2/V3 field migration, manifest input-bindings extension, registry wiring into compiler/snapshot bundle. Reason: old #451 changes would mutate frozen V1/V2/legacy compiler/fixtures and break #448 old-vector pins; V2/V3 migration requires M1 decision.
- Tests/CI: exact-head run 51736906006, test 159938567415, modules 159938567012 success; host CI 2932 passed/6 skipped; reported tests/contract 460 passed, tests/jobs 279 passed, targeted audit+policy 36 passed.
- M1/review link: comment 8058052372 (https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/451#issuecomment-8058052372). 0 formal reviews.

### #452 — S2 rescope adaptation: Jobs CAS/gate security (module:jobs)
- Exact head/base/parent: 76589dfd3ae205073ef42817e69dc1505afe0a99; base #451 head e9197e7b626914df986f15a7504026630d4581b5; parent = base; 1 commit; diff 8 files +1194/-262.
- Files: docs/jobs/policy-contract-lifecycle.md; pipeline/jobs/__main__.py; pipeline/jobs/cas.py; pipeline/jobs/contract_lifecycle.py; pipeline/jobs/s1_service.py; tests/jobs/test_policy_contract_lifecycle.py; tests/jobs/test_policy_lifecycle_security_closure.py; tests/jobs/test_service_guard_entry_graph.py.
- Implemented: shared dirfd/O_NOFOLLOW/O_NONBLOCK CAS access (reused by policy lifecycle); atomic publish with private temp -> write/fsync/chmod 0444 -> link final; failure unlinks temp leaving no final/temp; concurrent same-content writers both succeed; exact expected schema_version in cas.read_json (incl. OracleObservationV1/OracleValidationRecordV1); unused read_binding removed; orphan CAS after failed resolve tested/documented accepted residual (complete 0444 objects only; no job/approval authority/compiled_output/partial/corrupt artifact). Gate on frozen V1/V2 re-reads CAS artifacts and checks trusted repair_intent, input_request_fingerprint, legacy ADR-0012 request fingerprint, evidence/case bundle hashes, contract/record/freeze bindings, contract policy reference, CaseSetV3 projection, raw Oracle observation/record precheck; policy-derived contract without lifecycle markers -> policy_lifecycle_missing; read-only policy-lifecycle-validate/policy-lifecycle-replay CLI (structural/binding replay only; no trust provider/authorization claim/full compiler replay).
- Negative matrix: symlink parent/final, FIFO/special files, directory replacement race, partial write/ENOSPC leaves no final/temp, concurrent same-content, tamper/hash mismatch, unknown/wrong schema_version, missing/raising precheck provider, trusted-intent/fingerprint/legacy fingerprint mismatch, CAS artifact tamper, policy lifecycle missing, direct bypass/old path regression, replay CLI invalid/read-only fail-closed. New test_policy_lifecycle_security_closure.py has 10 test functions (B5/B6/B7/B10/B12/B3-context/CLI labels).
- Tests/CI: exact-head run 51739712842, test 159947642198, modules 159947642696 success; host CI 2942 passed/6 skipped; reported tests/jobs 289 passed, tests/contract 460 passed, targeted policy/security 21 passed.
- Explicitly deferred/not added (M1 decision/residual): top-level/admission contract_origin (frozen RepairJobV1 has additionalProperties:false and no such field; requires module:contract schema/canonical-vector change); B3 S1InputContextV1 execution projection; record input_artifacts/full input pinning (B10); full compiler replay; OraclePrecheckBundle freeze binding/wiring (B12; #453 adds strict staged validation/template targets); snapshot-bound V2/V3 migration. Frozen V1/V2 schemas/old vectors untouched.
- M1/review link: comment 8058600436 (https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/452#issuecomment-8058600436). 0 formal reviews.

### #453 — S3 rescope adaptation: strict OraclePrecheckBundle + template targets (module:contract)
- Exact head/base/parent: a7a622d21457b7e3cc8d8743ea3a6773745b35a8; base #452 head 76589dfd3ae205073ef42817e69dc1505afe0a99; parent = base; 1 commit; diff 7 files +336/-1.
- Files: docs/adr/ADR-0020-...; docs/interfaces/policy-contract-instantiation-v1.md; schemas/OraclePrecheckBundleV1.schema.json; schemas/PolicyCaseTemplatesV1.schema.json; schemas/contract_compiler.py; tests/contract/test_oracle_precheck_bundle_strict.py; tests/contract/test_security_rescope_audit.py.
- Implemented: guest_provenance.attestation_ref must match ^var/artifacts/sha256/[a-f0-9]{64}$ (arbitrary strings/path traversal rejected); validate_oracle_precheck_bundle validates bundle schema, observation/record schemas, self-consistent bindings, guest verifier identity, optional CaseSetV3 case-id/expectation/result coverage, and exact OracleExitV1 normative required_checks/not_checked for bundle and record (narrowed/omitted/altered checks rejected); versioned bundle bypass with wrong/missing schema_version/bundle_version/guest_provenance/adapter_id -> oracle_precheck_bundle_required; legacy raw observation+record pair remains only the frozen V1/V2 compatibility path; PolicyCaseTemplatesV1 requires per-template target_invariant_ids and target_criterion_ids; rescope audit tests updated with missing/empty target negatives; target/non-vacuity logic remains in policy_registries.build_policy_checks.
- **Precheck nonclaim (explicit):** validation is syntax/binding only. M2 never resolves attestation_ref, verifies a Guest attestation, proves a Guest run happened, or claims full verification/candidate-behaviour proof. A valid bundle is precheck provenance, not full verification. Strict bundle validation is staged; OraclePrecheckBundle freeze binding/required Jobs precheck remains deferred to M1 decision.
- Explicitly deferred (M1 decision, not claimed): B1–B12 V2/V3 migration, OraclePrecheckBundle freeze binding/input_artifacts/execution projection/S1 context wiring, CaseSetV3 target schema changes in legacy compiler; frozen V1/V2 schemas/legacy compiler semantics/old canonical vectors untouched.
- Negative matrix: unsafe attestation_ref/path traversal; narrowed/omitted/altered required_checks/not_checked; guest verifier identity mismatch; bundle/record not_run/unsupported non-PASS; versioned bundle bypass; legacy raw pair stays frozen compatibility; template missing/empty target ids; CaseSet case-id/expectation/result coverage mismatch; nonclaim tests. New test_oracle_precheck_bundle_strict.py has 6 test functions.
- Tests/CI: exact-head run 51740714601, test 159950728607, modules 159950729022 success; host CI 2948 passed/6 skipped; reported tests/contract 466 passed, tests/jobs 289 passed.
- M1/review link: comment 8058685301 (https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/453#issuecomment-8058685301). 0 formal reviews.

## 3. Schema canonical hashes recomputed at exact heads

Computed from exact head commit objects (git show <head>:schemas/<file> -> SHA-256 of raw bytes). Cells list PR layers where the recomputed value is identical. #445 is docs-only and adds no schema. #451 callout hashes: ContractInstantiationRecordV1 = fb213a8e..., RepairContractFreezeV2 = 3f0d535e..., CompilerManifestV1 = b2087f00... (equal to parent #448/#447 values; unchanged by #451/#452/#453).

| Schema file | SHA-256 (raw bytes) | Layers with this exact hash |
|---|---|---|
| RepairPolicyPackV1.schema.json | c819602c692e350cad171902925ccd75f789c98abc63058acf110824efa96acf | #446–#453 |
| PolicyApprovalRecordV1.schema.json | afb92a76c2af821d320caca1ce0685f6a0c2918959b823485ef6be15702f2f3c | #446–#453 |
| RepairIntentV1.schema.json | 6874f850b77e804656e5721f9ff5ccc64070d43d92a1c08cbd27f5b0523ffacb | #446–#453 |
| ContractInstantiationRecordV1.schema.json | fb213a8e0caaa28c9f40d75ab8702b3826ef0c5afadfd17a5536c8b09fa2d585 | #447–#453 (frozen) |
| RepairContractFreezeV2.schema.json | 3f0d535e613347a595ecf57560c4295f9737a11187cf2ffcd5f221f6890256ad | #447–#453 (frozen) |
| CaseSetV3.schema.json | 080aa8908a51069626119d771fde33e5dc33870465e9f4e0b6cb89895e3b3ce5 | #448–#453 |
| CompilerRuntimeSnapshotV1.schema.json | f8c0ce2e70587850dbce12784c02324b8313395dfdd4a83b898a204077726d70 | #448–#453 |
| CompilerManifestV1.schema.json | b2087f00fa993538a99b93cffc1a8f148d5bc4d092073c3042b8de96a71f7c0a | #448–#453 (single authoritative #448 manifest; #451 added no duplicate) |
| ContractInstantiationRecordV2.schema.json | 8657057401632029cf395c4ffd4f974bb47d36cd42ba927b990240e868952fc7 | #448–#453 |
| RepairContractFreezeV3.schema.json | 3501a5f968de08a9282eeca35970487b07c16034fdd131ee0a32367d3d2b052f | #448–#453 |
| RepairJobV1.schema.json | 63aa024b30a40cc71c1420e6582513992c2085e4cbbb8d48b8a0038efd9bb916 | #445–#448 (main/inherited) |
| RepairJobV1.schema.json | 5ab80e07c22ead3e9b8eff490972bfd5a0f635dce15cd12dee69f5cc3531ca27 | #449–#453 (lifecycle fields added) |
| OraclePrecheckBundleV1.schema.json | bd939939da517f3cd2823bbc2937c4df083853f43e50f645a69fc1428464c242 | #451–#452 (staged; minLength attestation_ref) |
| OraclePrecheckBundleV1.schema.json | c7727ea9d833909aa6cb720146936c7d1164e8e50b447a86ff3cc516cbd7bae0 | #453 (strict CAS pattern + description) |
| ResourceBudgetV1.schema.json | 3e783eab42a096379d095e23393928057a43def8a67d88e4835983231e252116 | #451–#453 |
| PolicyCaseTemplatesV1.schema.json | 2a7ae650835a3ee08807765c4b515be419aec42793115a482c1b4f470a2775ec | #451–#452 |
| PolicyCaseTemplatesV1.schema.json | dac8ea5bf3316f25e5242e813dd1099a537ad483f33811d1c7b11a8827393104 | #453 (requires per-template target ids) |

Verified: RepairJobV1 hash change happens only at #449; V1/V2/CompilerManifest/snapshot/RecordV2/FreezeV3 hashes are identical at every layer from introduction through #453. #451 frozen-file hashes match the parent stack exactly (V1 fb213a8e..., FreezeV2 3f0d535e..., CompilerManifest b2087f00...).

## 4. Frozen V1/V2 canonical vectors — before/after

Historical V1/V2 vector pins are in tests/contract/test_compiler_runtime_snapshot.py; the file SHA-256 is 887296cf60cebdb408504627f45889b1aca8e1e1e9eef555db32073216b5ea87 identically at #448, #449, #450, #451, #452 and #453. The old-vector test was re-run at #448 (1da5dd05) and at #453 (a7a622d2): 1 passed / 98 deselected in both worktrees. Pinned values are exactly identical across all six heads.

| Vector | Value | Before (#448 intro) | After (#453 latest) |
|---|---|---|---|
| OLD_CONTRACT_SHA256 | 475bf99b57adae5ddcbe89b73388e25780ac53662b337201d8be7699635e6909 | same | same |
| OLD_CASESET_V3_SHA256 | 911e70cfdc3675fff422c668c8ab2349b3dba9f39ceaabdb0b7f8cfeec1a8983 | same | same |
| OLD_EXECUTION_SHA256 | c2a978b1cee90dbfeb0d76336b4ae9e65798cd4bcaed0dbcb28077fe4a4b767e | same | same |
| OLD_RECORD_ID | cir_a83f056c595abbc7 | same | same |
| OLD_RECORD_SHA256 | a83f056c595abbc775375085e9c6dd6c9ca8c9ba670f9dd1d2620979d50f8123 | same | same |
| OLD_FREEZE_SHA256 | 48037d68f0a0a2ef81dbb29fa7056def0638f99c2de66691bbb16b61683b391a | same | same |

Schema frozen hashes before/after: V1 fb213a8e... and FreezeV2 3f0d535e... introduced at #447 and unchanged at #448–#453; CompilerManifestV1 b2087f00... introduced at #448 and unchanged at #449–#453. No old-vector re-baselining occurred in #448–#453.

## 5. Negative/security test matrix (consolidated)

| Layer | Negative/security test coverage (verified from exact-head test files/PR reports) |
|---|---|
| #445 | Docs-only; no test changes. Governance negative: ADR-0018 collision with #412 blocked; renumbered ADR-0020; no code/schema claim. |
| #446 | Schema required/additionalProperties/version rejects; policy self-approval/status rejects; approval binds exact policy SHA/ID/version; unverified/trust-root mismatch/expiry/revoked/stale-seq/raising revocation; intent shape/extra fields; canonical hash key-order stability; 26 cases in test_policy_pack_v1.py; targeted tests/contract 330 passed. |
| #447 | Policy ID/version/approval binding mismatch; Freeze compiler version mismatch; manual/auto branch separation; old V1 freeze domain unchanged; audit/id normalization; tamper/binding negatives; 10 cases in test_instantiation_freeze_v2.py; targeted tests/contract 340 passed. |
| #448 | Snapshot missing/partial/unknown fields, unknown versions, hash/ID/reference/binding mismatch, env/target/dependency/schema/compiler drift, target-vs-facts contradiction, path traversal/secret-like content, test-only injection rejection, legacy V1/V2 rejection, missing artifacts, replay mismatch; 99 snapshot tests (35 functions), old vector 1 pass; tests/contract 444 passed. |
| #449 | Unknown/extra fields despite additionalProperties:false; invalid lifecycle field shapes; old RepairJobV1 consumers/vectors unchanged; additive optional fields only; 6 lifecycle tests; tests/contract 450 passed. |
| #450 | Caller trust/approval/boolean/claim authority rejected; CLI caller_authority_rejected; policy-managed fail-closed policy_trust_context_required; policy_hint non-binding; repair_intent mismatch/missing/tamper; approval/policy/CAS/expiry/revocation/stale-seq/drift/raising provider/missing precheck; direct bypass/old path; tests/jobs 279 passed, targeted 11. |
| #451 | Rescope audit: unique schema IDs/titles/string versions; single #448 manifest identity; frozen schema hashes; old vector pins; staged schema valid/invalid negatives; registry IDs/unknown/vacuous/missing targets; no legacy V1/V2 wiring; 10 new rescope tests; deferred B1–B12 explicitly not claimed. tests/contract 460, tests/jobs 279. |
| #452 | CAS symlinks/FIFO/dir replacement/partial/ENOSPC/concurrent same-content/exact schema_version/orphan residual; gate trusted-intent/fingerprint/legacy fingerprint/CAS tamper/binding/CaseSet/oracle precheck/policy-lifecycle-missing; missing/raising precheck provider; read-only replay CLI fail-closed; 10 S2 security tests; tests/jobs 289, tests/contract 460, targeted 21. |
| #453 | Unsafe attestation_ref/path traversal; required_checks/not_checked normative coverage/exactness; guest verifier mismatch; bundle/record not_run/unsupported non-PASS; versioned bundle bypass; legacy raw pair frozen compatibility; template missing/empty target ids; CaseSet case-id/expectation/result binding; precheck nonclaim; 6 strict oracle tests; tests/contract 466, tests/jobs 289. |

## 6. CLJ1 B1–B12 residual status after #453

Legend: implemented = present with tests on rescoped path; partial = some compatible enforcement/negatives exist but full closure not implemented; deferred = explicitly not implemented on frozen V1/V2, needs M1 decision/V2–V3 migration; unresolved = cross-cutting persistence/snapshot wiring still open pending M1. No item is full closure.

| Item | Requirement (ADR-0020 / S1–S3) | Status after #453 | Evidence / residual |
|---|---|---|---|
| B1 | auto-freeze-disabled policy blocks auto path | deferred | #451 rescope explicitly deferred; frozen legacy compiler/policy semantics unchanged. |
| B2 | risk scope/max_risk_tier monotonic + facts risk validation | deferred | #451 rescope deferred (breaking PolicyPack schema/old fixture compatibility). |
| B3 | execution policy split/resource budget/PolicyExecutionProjection + S1 context fields | partial | #451 staged ResourceBudgetV1; #452 adds fail-closed gate without projection on rescoped V1/V2 (test_b3_s1_gate_fails_closed_without_projection_on_rescoped_v1_v2); projection/S1 context wiring explicitly deferred. |
| B4 | invariant/criterion registry, target coverage, policy_checks, CaseSet target enforcement | partial | #451 adds policy_registries.py + registry tests; #453 requires per-template target ids in PolicyCaseTemplatesV1; legacy compiler/CaseSetV3 target enforcement and policy_checks migration deferred. |
| B5 | authoritative repair_intent/fingerprint; policy_hint non-binding | partial | #450 gate trusted-intent/fingerprint checks; #452 gate recomputes trusted intent/input_request_fingerprint/legacy ADR-0012 fingerprint (test_b5_gate_recomputes_request_intent_and_legacy_fingerprints); compiler-side authoritative-intent/fingerprint migration deferred. |
| B6 | CAS path/symlink/TOCTOU/atomic-publish security | implemented (module:jobs scope) | #452 safe CAS (pipeline/jobs/cas.py), atomic publish, schema_version read, race/partial/ENOSPC/concurrent tests (test_b6_*); orphan CAS residue documented accepted residual; no snapshot/V2/V3 CAS claim. |
| B7 | policy gate fail-closed/replay CLI (S2 label) | partial | #452 gate fail-closed + read-only policy-lifecycle-validate/policy-lifecycle-replay structural/binding checks (test_b7_policy_gate_fail_closed_and_replay_cli); no trust provider/authorization claim/full compiler replay. |
| B8 | non-vacuous CaseSet/Oracle-exit scope/target coverage | partial | #453 template target-id strictness + policy_registries.build_policy_checks non-vacuity/coverage negatives + Oracle bundle strict validation; CaseSetV3 target schema/legacy compiler target/non-vacuity enforcement deferred (would mutate frozen canonical inputs). |
| B9 | FreezeV2 auto-only; human path uses FreezeV1 | deferred | #447 residual pointed to #451 B9; #451 rescope deferred; frozen FreezeV2 two-branch boundary remains. |
| B10 | input_artifacts/manifest/freeze bindings; full input pinning/CAS artifacts | partial | #452 persists/validates CAS artifacts and tamper fails (test_b10_cas_artifacts_all_persisted_and_tamper_fails); record input_artifacts/full input pinning/manifest/freeze binding migration deferred; #451 staged single manifest only. |
| B11 | half-open validity, revocation_state/policy_version_state fail-closed, epoch/version rollback/conflict | deferred | #446 residual listed #451 B11; #451 rescope deferred; frozen policy/record validation semantics unchanged; malformed revocation/half-open boundary remains open residual. |
| B12 | OraclePrecheckBundleV1 + guest provenance + freeze binding/Jobs provider | partial | #451 staged OraclePrecheckBundleV1 (fields compatible with #453); #453 strict syntax/binding validation + guest verifier/normative checks; #452 injected provider fail-closed tests; freeze binding/required Jobs bundle/input_artifacts wiring deferred; syntax/binding-only — M2 never proves Guest execution or full verification. |

Cross-cutting unresolved items (M1 decisions):
- #450 snapshot/replay not wired: see §2 #450; V2/V3 snapshot path is not called by Jobs lifecycle; requires M1 decision.
- #451 B1–B12 V2/V3 migration deferred: PolicyPack/RecordV2/FreezeV3 new fields, manifest input-bindings extension, registry/target wiring into compiler/snapshot bundle; see #451 rescope list.
- #452 contract_origin + complete replay deferred: frozen RepairJobV1 root has additionalProperties:false and no contract_origin; adding requires module:contract schema/canonical-vector change. Read-only replay is structural/binding only; no trust provider/authorization; no full compiler replay.
- #453 precheck nonclaim: strict bundle validation is syntax/binding-only; no attestation resolution/Guest proof/verification/candidate-behaviour proof; freeze binding and V2/V3 migration remain M1 decisions.
- Production boundary: P0-10 trust root, M1 Phase-4 independent Verify/Guest, M4 #324 domain policy content and P0-5 completion remain external/pending; auto_frozen is not execution approval and not VERIFIED.

## 7. M1 decision / review links (and 0 formal reviews)

- #445 exact-head review request: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/445#issuecomment-8057091802 (earlier governance/ADR links 7952384636, 7954801328).
- #446 exact-head review request: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/446#issuecomment-8057130544
- #447 exact-head review request: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/447#issuecomment-8057138345
- #448 M1 decision (D-05 versioned snapshot; do not change historical vectors): https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/448#issuecomment-7999704790 ; M1 technical check (not formal approval): https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/448#issuecomment-8024336176 ; exact-head refresh/audit: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/448#issuecomment-8057409239
- #449 parent-fix/audit review request: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/449#issuecomment-8057420227
- #450 exact-head review request: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/450#issuecomment-8057835748
- #451 rescope decision B / M1 decision request: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/451#issuecomment-8058052372 (Lead/task-8 decision B; no M1 formal approval; B1–B12/V2–V3 M1 decision requested)
- #452 exact-head review request: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/452#issuecomment-8058600436
- #453 exact-head review request: https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/453#issuecomment-8058685301
- All nine PRs: 0 formal reviews (live GET /pulls/{n}/reviews empty for every PR at the exact heads above). These comments are review requests/audits, not approvals; M2 does not self-approve or merge.

## 8. Reproducibility notes

- Heads/bases/parents/files/reviews/comments/CI run+job IDs were collected from the GitHub API on 2026-12-25 and matched to local git objects (git rev-parse, git rev-list --parents, git merge-base, git diff --name-status).
- Schema SHA-256 values were recomputed with git show <exact-head>:schemas/<file> | shasum -a 256; old vector test was run in detached worktrees at #448 and #453 with pytest -q -o addopts='' tests/contract/test_compiler_runtime_snapshot.py -k old_v1_v2.
- Host CI counts are from exact-head test job logs (pytest -q -m "not guest"), counting dot/s progress markers; selected denominator is passed+skipped. Guest-marked tests are deselected and excluded.
- This evidence file is docs-only (module:infra); it does not modify any #445–#453 branch/head/code or old comments. Pointer comments are added to each PR after this PR is opened.
