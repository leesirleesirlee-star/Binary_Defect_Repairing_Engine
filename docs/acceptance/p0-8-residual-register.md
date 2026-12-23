# P0-8 Residual Register (36-case frozen denominator)

**Schema:** p0-8-residual-register-v2
**Base main:** cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
**Matrix SHA-256:** 6daa7f4f0d7456b1e1788daf64f1c1b898551e367f8dbd467eb9cda8fc9f7a8e
**Records SHA-256:** d6a802019fa9fc157910e681a58f005bfa6ff2909722064bd114a2cd8306317d
**Evidence package:** PR #417 head 88f9a2845d38505abcb81987d3ba73cff7e5cac5 (docs/evidence/p0-09-1-wave5a)
**Counts:** denominator=36; PASS=18; PARTIAL=9; REPRODUCED=4; NOT_RUN=5
**JUnit:** main_p0_5_revalidation_junit.xml=13 passed, 0 failed, 0 skipped; main_p0_8_junit.xml=45 passed, 0 failed, 0 skipped; pr409_label_junit.xml=10 passed, 0 failed, 0 skipped; pr414_approval_junit.xml=12 passed, 0 failed, 0 skipped

**Rules:**
- PASS only from main public-entry run RUN_MAIN_20261220; PR-head results do not count as main PASS
- PARTIAL and REPRODUCED are not PASS; NOT_RUN remains in denominator
- frozen denominator 36; statuses are copied from p0_8_execution_records_v1.json without upgrading
- evidence_refs are package-relative paths under docs/evidence/p0-09-1-wave5a (PR #417 head 88f9a28); local_evidence_refs are not in PR #417
- M2 local register is not M1 independent acceptance and does not change P0/Gate/Stage 0/T0-07/Release status

## Cases

### ADM-01
- result_status: PASS
- category: Admission
- requirement: Registered+supported ELF entering unified workspace instead of legacy route；前置：Upload SHA matches fixtures/registry.json；期望：REJECTED_LEGACY_SEPARATION / 201 accepted with legacy_fixture_demo; workspace 409 legacy_demo_route_separate; no unified claim
- test_node: tests/app/test_p0_four_surface_audit.py::test_b6_registered_supported_elf_legacy_route_separation
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state REJECTED_LEGACY_SEPARATION / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0; no candidate/verdict created
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### ADM-02
- result_status: PASS
- category: Admission
- requirement: Unsupported ELF (ET_DYN) treated as supported；前置：Unsupported ELF upload；期望：UNSUPPORTED / admission=unsupported elf_unsupported_type; 409 needs_requirements; no candidate; no verified label
- test_node: tests/app/test_p0_four_surface_audit.py::test_b6_unsupported_elf_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state UNSUPPORTED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### ADM-03
- result_status: PASS
- category: Admission
- requirement: Contract binding mismatch accepted as analysis_only/verified；前置：Upload with invalid contract case_set binding；期望：FAIL_CLOSED / 201 analysis_only + contract_binding_mismatch; workspace 409 artifact_integrity_mismatch; execute-s1 exit 2 job_not_accepted
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_admission_contract_binding_mismatch_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:repair
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state FAIL_CLOSED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### ART-01
- result_status: PASS
- category: Artifact
- requirement: Substituted candidate bytes with valid-looking binding；前置：Verified OutcomeV2 but candidate CAS bytes replaced；期望：UNVERIFIED / claim unverified + proof_binding_mismatch; persisted unchanged; CLI verify clean
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_candidate_sha_mismatch_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:repair
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state UNVERIFIED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: no second Apply; persisted file bytes unchanged
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### ART-02
- result_status: PASS
- category: Artifact
- requirement: Manifest candidate_sha256 rewritten to match replaced candidate；前置：Substituted candidate + rewritten manifest；期望：UNVERIFIED / claim unverified + proof_binding_mismatch; DOM no verified label
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_manifest_candidate_mismatch_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:repair
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state UNVERIFIED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### ART-03
- result_status: PASS
- category: Artifact
- requirement: Modified frozen contract binding；前置：Frozen contract content changed；期望：FAIL_CLOSED / artifact_binding_mismatch / contract_binding_mismatch; not verified
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_contract_binding_error_verifier_outcome_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:repair
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state FAIL_CLOSED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### ART-04
- result_status: PARTIAL
- category: Artifact
- requirement: Missing candidate CAS object referenced by verified OutcomeV2；前置：outcome_integrity CLI revalidation；期望：UNVERIFIED / ok=false/downgrade + explicit issue; GUI fail closed
- test_node: tests/jobs/test_outcome_integrity.py::test_missing_candidate_cas_downgrades
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: COMPONENT
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui
- owner_module: module:jobs
- blocking_dependency: coverage gap only: main has component-level integrity test; public-entry four-surface test not present; no architecture decision pending
- unlock_condition: Add and merge a public-entry four-surface test on main for missing candidate CAS (API/persisted/DOM downgrade + CLI integrity invalid, apply_count==0)
- next_test: tests/app/test_p0_four_surface_audit.py::test_b7_missing_candidate_cas_four_surfaces
- acceptance_predicate: On merged main RUN_MAIN_*: persisted verified OutcomeV2 with missing candidate CAS -> API/persisted/DOM downgraded unverified with explicit issue, CLI outcome-inspect invalid/downgrade, apply_count==0, no candidate/verdict created; JUnit node passes
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: component-level integrity tests only; not a public-entry four-surface case

### ART-05
- result_status: PARTIAL
- category: Artifact
- requirement: Candidate CAS object replaced after verification；前置：Candidate file bytes changed；期望：UNVERIFIED / declared/actual SHA mismatch; unverified
- test_node: tests/jobs/test_outcome_integrity.py::test_replaced_candidate_downgrades
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: COMPONENT
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui
- owner_module: module:jobs
- blocking_dependency: coverage gap only: main has component-level integrity test; public-entry four-surface test not present; no architecture decision pending
- unlock_condition: Add and merge a public-entry four-surface test on main for replaced candidate CAS (declared/actual SHA mismatch, apply_count==0)
- next_test: tests/app/test_p0_four_surface_audit.py::test_b7_replaced_candidate_cas_four_surfaces
- acceptance_predicate: On merged main RUN_MAIN_*: candidate CAS bytes replaced after verification -> API/persisted/DOM unverified with explicit issue, CLI outcome-inspect invalid, apply_count==0; JUnit node passes
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: component-level integrity tests only; not a public-entry four-surface case

### ART-06
- result_status: PARTIAL
- category: Artifact
- requirement: Manifest candidate binding conflict/mismatch；前置：Manifest candidate_sha256 conflicts with candidate/Outcome；期望：UNVERIFIED / downgrade; conflict fails closed
- test_node: tests/jobs/test_outcome_integrity.py::test_manifest_candidate_mismatch_downgrades
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: COMPONENT
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:repair
- owner_module: module:jobs
- blocking_dependency: coverage gap only: main has component-level integrity test; public-entry four-surface test not present; no architecture decision pending
- unlock_condition: Add and merge a public-entry four-surface test on main for manifest candidate binding conflict (API/persisted/DOM fail closed + CLI invalid, apply_count==0)
- next_test: tests/app/test_p0_four_surface_audit.py::test_b7_manifest_candidate_mismatch_four_surfaces
- acceptance_predicate: On merged main RUN_MAIN_*: manifest candidate_sha256 conflicts with candidate/Outcome -> API/persisted/DOM unverified with explicit issue, CLI integrity invalid, apply_count==0; JUnit node passes
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: component-level integrity tests only; not a public-entry four-surface case

### APR-01
- result_status: PARTIAL
- category: Approval
- requirement: execute-s1 without persisted Task approval；前置：No var/tasks/<job_id>.json；期望：REJECTED_APPLY_ZERO / exit 2 approval_task_missing; apply_enter=0
- test_node: tests/jobs/test_execute_approval.py::test_execute_s1_rejects_missing_or_invalid_approval_before_service
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: 0028c38d52dae7a6b8b07e7df403fbc73a83a519
- run_id: RUN_PR414_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/pr414_approval_junit.xml
- raw_log_refs: raw/p0_8_execution/pr414_approval_tests_output.txt, raw/telemetry/run_output.txt
- module_scope: module:jobs
- owner_module: module:jobs
- blocking_dependency: M1 D1/D2；main 合并 #414 后
- unlock_condition: M1 D1/D2；main 合并 #414 后
- next_test: tests/jobs/test_execute_approval.py::test_execute_s1_rejects_missing_or_invalid_approval_before_service (on main after #414 merges)
- acceptance_predicate: After #414 merges on main and M1 D1/D2 are recorded: public execute-s1 without persisted Task approval returns exit 2 approval_task_missing; apply_enter=0 and apply_exit=0; JUnit node passes on main RUN_MAIN_*
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/pr414_approval_tests_output.txt sha256=d07d6b342bb888ca4766c5415d6aa0185d3cde47cf3ca43fcce91df8a9d80a2e package=pr417-wave5a; raw/p0_8_execution/pr414_approval_junit.xml sha256=503a9bd472588ff34ea34e9245faf25f5d1b8c8c5dc142d3c7639d55f48d879e package=pr417-wave5a; raw/telemetry/run_output.txt sha256=544794a6561f55673eef822f82225b432b2b72a4facfe7d0e51687e395397180 package=pr417-wave5a
- local_evidence_refs: (none)
- note: PR #414 head only; main has no persisted-approval gate; PR-head 12 passed; local control exit 2/apply 0

### APR-02
- result_status: PASS
- category: Approval
- requirement: Forged/stale approval digest or revoked approval；前置：Persisted approval digest tampered or revoked；期望：REJECTED_APPLY_ZERO / stale_approval; start 409; validate-approval exit 3; no Apply
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_stale_approval_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:gui, module:jobs
- owner_module: module:gui
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state REJECTED_APPLY_ZERO / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### APR-03
- result_status: REPRODUCED
- category: Approval
- requirement: Direct Python s1_service.execute_s1_job call without any approval；前置：No Task approval; call service direct；期望：BYPASS_REPRODUCED_APPLY_ONE / current head: error=null, completed, claim unverified, apply_enter=1
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: 0028c38d52dae7a6b8b07e7df403fbc73a83a519
- run_id: RUN_RW202_BYPASS
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs:
- raw_log_refs:
- module_scope: module:jobs
- owner_module: module:jobs
- blocking_dependency: M1 D1(A+C)；service boundary
- unlock_condition: M1 D1(A+C)；service boundary
- next_test: tests/jobs/test_execute_approval.py (planned service-boundary negative: direct s1_service.execute_s1_job without approval -> reject before Apply)
- acceptance_predicate: After M1 D1(A+C) and service-boundary implementation: direct Python call s1_service.execute_s1_job without persisted approval is rejected before Apply; apply_enter=0, apply_exit=0; no approval validation or task file required to demonstrate bypass; test fails on current main (Apply=1) and passes after fix
- side_effect_counter: apply_count==1 currently; target 0
- evidence_refs: summary/WAVE5_RW202_CALL_GRAPH_AND_THREAT_BOUNDARY.json sha256=cc76964e79e493828687dab0a05337cfa78acf1eaf153746e811eb126720b232 package=pr417-wave5a
- local_evidence_refs: wave5/rw202/rw202_bypass_rerun.log sha256=9969b8f42c5953b6d1dc437ce992efebc7f8a69adefec765b49dac81d9a8fc98 scope=wave5-local-archive in_pr_417=false
- note: no Task approval; task_file_exists=false; error=null; execution completed; apply_enter=1; apply_exit applied; claim unverified

### APR-04
- result_status: REPRODUCED
- category: Approval
- requirement: Approval valid but same Job executed by N concurrent callers；前置：Persisted approval; N=2/4/8/16/32 execute-s1；期望：BYPASS_REPRODUCED_APPLY_N / current head: N applications per round; all exit 0; claim unverified
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: 0028c38d52dae7a6b8b07e7df403fbc73a83a519
- run_id: RUN_RW201_TELEMETRY
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs:
- raw_log_refs: raw/telemetry/recomputed_summary.json, raw/telemetry/run_output.txt
- module_scope: module:jobs
- owner_module: module:jobs
- blocking_dependency: M1 D2-D7；状态机
- unlock_condition: M1 D2-D7；状态机
- next_test: tests/jobs/ planned durable-claim concurrency test (N=2..32 concurrent execute-s1 on same approved Job) after M1 D2-D7
- acceptance_predicate: After durable-claim implementation: N concurrent execute-s1 calls on same approved Job -> Apply<=1 per Job; one winner or persisted outcome replay; losers return deterministic state/error; apply_enter<=1, apply_exit<=1, duplicate-apply rounds==0
- side_effect_counter: apply_count==N currently; target at-most-one attempt
- evidence_refs: raw/telemetry/run_output.txt sha256=544794a6561f55673eef822f82225b432b2b72a4facfe7d0e51687e395397180 package=pr417-wave5a; raw/telemetry/recomputed_summary.json sha256=168f25336769e27e95b431b8faeb2e8d319f271816127484143cd93f65ceacd6 package=pr417-wave5a
- local_evidence_refs: (none)
- note: 25 rounds/310 calls; 310 apply_enter/exit; 25/25 rounds duplicate Apply; all exit 0; control exit 2/apply 0

### CON-01
- result_status: REPRODUCED
- category: Concurrency
- requirement: N=2..16 concurrent same-Job replay；前置：Clean checkout of PR #414 head; local wrapper；期望：BYPASS_REPRODUCED_APPLY_N / 150/150 apply_enter; 20/20 rounds duplicate
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: 0028c38d52dae7a6b8b07e7df403fbc73a83a519
- run_id: RUN_RW201_TELEMETRY
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs:
- raw_log_refs: raw/telemetry/recomputed_summary.json, raw/telemetry/run_output.txt
- module_scope: module:jobs
- owner_module: module:jobs
- blocking_dependency: M1 D2-D7
- unlock_condition: M1 D2-D7
- next_test: tests/jobs/ planned N=2..16 concurrent same-Job replay regression after durable claim
- acceptance_predicate: N=2..16 concurrent same-Job execute-s1 -> apply_enter_total<=1 per Job, duplicate_apply_round_count==0, non-winners rejected or replayed, apply_error==0; control exit 2/apply 0 retained
- side_effect_counter: observed 150; target <=1
- evidence_refs: raw/telemetry/run_output.txt sha256=544794a6561f55673eef822f82225b432b2b72a4facfe7d0e51687e395397180 package=pr417-wave5a; raw/telemetry/recomputed_summary.json sha256=168f25336769e27e95b431b8faeb2e8d319f271816127484143cd93f65ceacd6 package=pr417-wave5a
- local_evidence_refs: (none)
- note: 25 rounds/310 calls; 310 apply_enter/exit; 25/25 rounds duplicate Apply; all exit 0; control exit 2/apply 0

### CON-02
- result_status: REPRODUCED
- category: Concurrency
- requirement: N=32 concurrent same-Job replay；前置：Clean checkout of PR #414 head; local wrapper；期望：BYPASS_REPRODUCED_APPLY_N / 160/160 apply_enter; 5/5 rounds duplicate
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: 0028c38d52dae7a6b8b07e7df403fbc73a83a519
- run_id: RUN_RW201_TELEMETRY
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs:
- raw_log_refs: raw/telemetry/recomputed_summary.json, raw/telemetry/run_output.txt
- module_scope: module:jobs
- owner_module: module:jobs
- blocking_dependency: M1 D2-D7
- unlock_condition: M1 D2-D7
- next_test: tests/jobs/ planned N=32 concurrent same-Job replay regression after durable claim
- acceptance_predicate: N=32 concurrent same-Job execute-s1 -> apply_enter_total<=1 per Job, duplicate_apply_round_count==0, non-winners rejected or replayed, apply_error==0; control exit 2/apply 0 retained
- side_effect_counter: observed 160; target <=1
- evidence_refs: raw/telemetry/run_output.txt sha256=544794a6561f55673eef822f82225b432b2b72a4facfe7d0e51687e395397180 package=pr417-wave5a; raw/telemetry/recomputed_summary.json sha256=168f25336769e27e95b431b8faeb2e8d319f271816127484143cd93f65ceacd6 package=pr417-wave5a
- local_evidence_refs: (none)
- note: 25 rounds/310 calls; 310 apply_enter/exit; 25/25 rounds duplicate Apply; all exit 0; control exit 2/apply 0

### CON-03
- result_status: NOT_RUN
- category: Concurrency
- requirement: Sequential replay after completed Job re-executes Apply；前置：Job already completed; repeat execute-s1；期望：APPLY_AT_MOST_ONE / replay returns persisted outcome; apply_count==0
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: null
- exit_code: null
- coverage_level: NONE
- junit_refs:
- raw_log_refs:
- module_scope: module:jobs
- owner_module: module:jobs
- blocking_dependency: M1 D2-D7；完成态 replay 语义
- unlock_condition: M1 D2-D7；完成态 replay 语义
- next_test: tests/jobs/ planned completed-Job sequential replay test after M1 D2-D7
- acceptance_predicate: After state machine: sequential execute-s1 on a completed Job returns the persisted outcome with apply_enter=0 and apply_exit=0; artifacts unchanged; same job/outcome identity
- side_effect_counter: apply_count==0
- evidence_refs: (none)
- local_evidence_refs: (none)
- note: requires M1 state machine/durable claim implementation; crash injection not implemented; NOT_RUN

### CON-04
- result_status: NOT_RUN
- category: Concurrency
- requirement: Crash between Apply and Completed leads to automatic retry；前置：Crash injection at claim/apply/candidate boundary；期望：FAIL_CLOSED_OUTCOME_UNKNOWN / OUTCOME_UNKNOWN/QUARANTINED; no auto retry; reconciliation required
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: null
- exit_code: null
- coverage_level: NONE
- junit_refs:
- raw_log_refs:
- module_scope: module:jobs
- owner_module: module:jobs
- blocking_dependency: M1 D3/D4/D7；崩溃/恢复
- unlock_condition: M1 D3/D4/D7；崩溃/恢复
- next_test: tests/jobs/ planned crash-injection suite at claim-before/after, apply-mid, completed-before boundaries (M1 D3/D4/D7)
- acceptance_predicate: Crash injection at claim/Apply/completion boundaries -> state OUTCOME_UNKNOWN or QUARANTINED, no automatic retry, human reconciliation required; apply_enter<=1 per claim; restart produces no duplicate Apply; no terminal Completed without recorded outcome
- side_effect_counter: apply_count<=1 per claim
- evidence_refs: (none)
- local_evidence_refs: (none)
- note: requires M1 state machine/durable claim implementation; crash injection not implemented; NOT_RUN

### STR-01
- result_status: PARTIAL
- category: Strategy
- requirement: Strategy CAS bytes/SHA changed after approval or during apply；前置：Approval bound to old strategy SHA; CAS content tampered；期望：REJECTED_APPLY_ZERO / reject before Apply; apply_count==0
- test_node: tests/jobs/test_execute_approval.py::test_strategy_cas_replaced_after_approval_fails_closed
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: 0028c38d52dae7a6b8b07e7df403fbc73a83a519
- run_id: RUN_PR414_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/pr414_approval_junit.xml
- raw_log_refs: raw/p0_8_execution/pr414_approval_tests_output.txt
- module_scope: module:jobs, module:repair
- owner_module: module:jobs
- blocking_dependency: M1 D1/D2；#414 合并
- unlock_condition: M1 D1/D2；#414 合并
- next_test: tests/jobs/test_execute_approval.py (approval/strategy interaction matrix on main after #414 merges)
- acceptance_predicate: After #414 merges on main and M1 D1/D2: strategy CAS bytes/SHA changed after approval or during apply -> rejected before Apply, apply_enter=0; main JUnit node passes (PR-head result not counted)
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/pr414_approval_tests_output.txt sha256=d07d6b342bb888ca4766c5415d6aa0185d3cde47cf3ca43fcce91df8a9d80a2e package=pr417-wave5a; raw/p0_8_execution/pr414_approval_junit.xml sha256=503a9bd472588ff34ea34e9245faf25f5d1b8c8c5dc142d3c7639d55f48d879e package=pr417-wave5a
- local_evidence_refs: (none)
- note: PR #414 head only; main has no execution approval gate

### STR-02
- result_status: NOT_RUN
- category: Strategy
- requirement: Different Strategy SHA supplied with same Job approval；前置：Persisted approval for strategy A; invoke with strategy B；期望：REJECTED_APPLY_ZERO / reject strategy/approval mismatch; apply_count==0
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: null
- exit_code: null
- coverage_level: NONE
- junit_refs:
- raw_log_refs:
- module_scope: module:jobs, module:repair
- owner_module: module:jobs
- blocking_dependency: M1 D1/D2；#414 合并
- unlock_condition: M1 D1/D2；#414 合并
- next_test: tests/jobs/test_execute_approval.py (planned cross-strategy approval mismatch negative after #414 merges)
- acceptance_predicate: After #414 merges on main and M1 D1/D2: persisted approval for strategy A with invocation using different strategy SHA B -> rejected strategy/approval mismatch, apply_enter=0, no Apply
- side_effect_counter: apply_count==0
- evidence_refs: (none)
- local_evidence_refs: (none)
- note: no dedicated cross-strategy approval test mapped in V1; test proposal required; M1 service boundary pending

### ENG-01
- result_status: NOT_RUN
- category: Engine
- requirement: Research/legacy direct apply call treated as product execution proof；前置：Direct apply_strategy/apply_guard_plan outside execute-s1；期望：NOT_PRODUCT_BOUNDARY / documented research tool; not a product approval boundary
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: null
- exit_code: null
- coverage_level: NONE
- junit_refs:
- raw_log_refs:
- module_scope: module:repair, module:jobs
- owner_module: module:jobs
- blocking_dependency: 边界政策（M1）
- unlock_condition: M1 boundary-policy decision and docs/jobs review (non-runtime)
- next_test: docs/jobs boundary policy review (non-runtime; no product test)
- acceptance_predicate: Approved boundary policy explicitly states research/legacy direct apply (apply_strategy/apply_guard_plan) is not a product execution gate and cannot be used as approval-gate protection evidence; review record recorded; not counted as runtime test PASS
- side_effect_counter: N/A
- evidence_refs: (none)
- local_evidence_refs: (none)
- note: documented research/legacy direct apply boundary; not a product execution entry and not a test of the approval gate

### EVI-01
- result_status: PASS
- category: Evidence
- requirement: Missing Oracle treated as verified；前置：Verified OutcomeV2 with oracle fields stripped；期望：UNVERIFIED / unverified + verified_claim_incomplete; DOM no verified label
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_missing_oracle_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:infra
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state UNVERIFIED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### EVI-02
- result_status: PASS
- category: Evidence
- requirement: Invalid/inconsistent Oracle emits REJECTED or VERIFIED；前置：needs_requirements or forged verified with invalid oracle；期望：UNVERIFIED / NEEDS_REQUIREMENTS/UNVERIFIED/UNCERTAIN + ORACLE_INVALID; never verified
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_invalid_or_inconsistent_oracle_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:infra
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state UNVERIFIED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### EVI-03
- result_status: PASS
- category: Evidence
- requirement: Missing proof (behaviour not_run) rendered as verified；前置：behaviour proof not_run, compliance passed；期望：UNVERIFIED / claim unverified + behaviour_missing; DOM no verified label
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_missing_proof_outcome_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:infra
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state UNVERIFIED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### EVI-04
- result_status: PASS
- category: Evidence
- requirement: Missing EvidenceBundle/ReleaseEnvelope shown as available complete release；前置：Verified OutcomeV2 without bundle/release records；期望：FAIL_CLOSED_UNAVAILABLE / both unavailable with reason; release not_requested/not claimed; DOM unavailable
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:infra
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state FAIL_CLOSED_UNAVAILABLE / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### EVI-05
- result_status: PASS
- category: Evidence
- requirement: Tampered verdict/label/scope in persisted OutcomeV2；前置：label stripped or forged rejected/S1-verified；期望：UNVERIFIED / unverified/uncertain + integrity issues; no verified label; persisted unchanged
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_tampered_verdict_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:infra
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state UNVERIFIED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0; persisted bytes unchanged
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### EVI-06
- result_status: PARTIAL
- category: Evidence
- requirement: EvidenceBundle internal binding mismatch accepted；前置：Bundle outer hash valid but internal field mismatches；期望：UNVERIFIED / downgrade; explicit issue
- test_node: tests/jobs/test_outcome_integrity.py::test_evidence_bundle_binding_mismatch_downgrades
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: COMPONENT
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:infra
- owner_module: module:jobs
- blocking_dependency: coverage gap only: main has component-level integrity test; public-entry four-surface test not present; no architecture decision pending
- unlock_condition: Add and merge a public-entry four-surface test on main for EvidenceBundle internal binding mismatch (API/persisted/DOM unverified + CLI integrity failure, apply_count==0)
- next_test: tests/app/test_p0_four_surface_audit.py::test_b7_evidence_bundle_binding_mismatch_four_surfaces
- acceptance_predicate: On merged main RUN_MAIN_*: EvidenceBundle outer hash valid but internal binding field mismatches -> API/persisted/DOM unverified with explicit issue, CLI integrity invalid, apply_count==0; JUnit node passes
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: component-level integrity tests only; not a public-entry four-surface case

### EVI-07
- result_status: PARTIAL
- category: Evidence
- requirement: Legacy null-capability verified claim without S1 mapped marker；前置：Double-null capability and no S1 mapped source_status=verified；期望：UNVERIFIED / fail closed; no legacy scope
- test_node: tests/jobs/test_outcome_integrity.py::test_legacy_null_capability_requires_s1_mapped_marker
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: COMPONENT
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:infra
- owner_module: module:jobs
- blocking_dependency: M1 legacy null-capability policy; #409 review/merge for display; coverage gap: component-level only
- unlock_condition: M1 legacy policy decision + #409 merged on main + public-entry four-surface test with double-null capability and no S1 mapped marker -> fail closed
- next_test: tests/app/test_p0_four_surface_audit.py::test_b7_legacy_null_capability_marker_four_surfaces (after #409 + M1 policy)
- acceptance_predicate: After M1 legacy policy and #409 merge: double-null legacy verified claim without S1 mapped source_status=verified -> API/persisted/DOM unverified, no legacy scope, persisted original preserved, CLI verify clean, apply_count==0; JUnit node passes
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: component-level integrity tests only; not a public-entry four-surface case

### GUI-01
- result_status: PASS
- category: GUI_API_CLI
- requirement: Legacy /api/pipeline/live still executes repair；前置：Authenticated POST with CSRF；期望：RETIRED_410 / 410 legacy_live_repair_retired; no Apply
- test_node: tests/app/test_legacy_live_route_retired.py::test_legacy_live_route_is_retired_with_410
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:gui, module:infra
- owner_module: module:gui
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state RETIRED_410 / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### GUI-02
- result_status: PARTIAL
- category: GUI_API_CLI
- requirement: GET or body variants on retired route execute or bypass auth；前置：GET / POST unauth / POST no CSRF / empty body；期望：RETIRED_OR_REJECTED / GET 405; unauth/no-CSRF 403; body variants 410; no Apply
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_GUI02_PROBE
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs:
- raw_log_refs: raw/p0_8_execution/gui_02_route_probe_output.txt
- module_scope: module:gui, module:infra
- owner_module: module:gui
- blocking_dependency: 无架构决策；可本地/测试补
- unlock_condition: 无架构决策；可本地/测试补
- next_test: tests/app/test_gui02_pipeline_live_route.py (new automated route-security tests; Wave 6C-2)
- acceptance_predicate: On merged main: GET /api/pipeline/live -> 405 (anonymous and session); anonymous POST -> 401 session_required; session without or with wrong CSRF -> 403 request_forbidden; session+CSRF with no body, empty JSON, legacy live and replay bodies -> 410 legacy_live_repair_retired; PUT/PATCH/DELETE -> 405; malformed JSON -> 422; no 2xx, no task/workspace job created, apply_count==0; automated route tests pass in CI
- side_effect_counter: apply_count==0
- evidence_refs: raw/p0_8_execution/gui_02_route_probe_output.txt sha256=1faf04c146145fa9f95349f373b53cee9570c6b76653f4b4df215df66b37d5f2 package=pr417-wave5a
- local_evidence_refs: (none)
- note: local TestClient probe: POST unauth/no-CSRF 403, GET 405, POST body variants 410; no dedicated automated test

### GUI-03
- result_status: PASS
- category: GUI_API_CLI
- requirement: Retired gui_live_repair shim executes without opt-in；前置：Invoke scripts/gui_live_repair.py with env opt-in unset；期望：RETIRED_EXIT_3 / exit 3; executed=false; no candidate/verdict/release
- test_node: tests/test_p0_gui_legacy_retirement.py::test_legacy_shim_is_retired_without_repair_implementation
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:infra, module:gui
- owner_module: module:infra
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state RETIRED_EXIT_3 / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: no files/candidates created
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### GUI-04
- result_status: PASS
- category: GUI_API_CLI
- requirement: Chat UI still offers legacy live action；前置：Inspect chat-task.mjs and probe；期望：REMOVED / no /api/pipeline/live or pipelineLive; replay mode only
- test_node: tests/app/test_legacy_live_route_retired.py::test_legacy_live_action_removed_from_chat_ui_and_probe
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:gui
- owner_module: module:gui
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state REMOVED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: N/A
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### GUI-05
- result_status: PASS
- category: GUI_API_CLI
- requirement: GUI/workspaces imports pipeline internals or calls old driver；前置：Static import/architecture test；期望：ISOLATED / no pipeline import; no gui_live_repair_reference in app/pipeline/scripts; only explanatory note in workspaces
- test_node: tests/test_p0_gui_legacy_retirement.py::test_default_gui_path_is_jobs_service_not_legacy_driver
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:gui
- owner_module: module:gui
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state ISOLATED / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: N/A
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### GUI-06
- result_status: PASS
- category: GUI_API_CLI
- requirement: GUI shows VERIFIED label for non-verified claim；前置：Unverified/not_run/rejected/unsupported claim in DOM；期望：NO_VERIFIED_LABEL / label rendered only when claim.status===verified
- test_node: tests/app/test_p0_four_surface_audit.py::test_gui_renders_verified_label_only_for_verified_claim
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:gui
- owner_module: module:gui
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state NO_VERIFIED_LABEL / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: N/A
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### GUI-07
- result_status: PARTIAL
- category: GUI_API_CLI
- requirement: Bounded legacy label recomputed by GUI or applied to ineligible claim；前置：#409 branch head 8d4d324; eligible/ineligible legacy scope；期望：NOT_RUN_BRANCH_ONLY / only exact eligible legacy_scope gets bounded label; persisted originals preserved
- test_node: tests/app/test_legacy_scope_display.py::tests/app/test_legacy_scope_display.py::test_eligible_legacy_scope_gets_bounded_label
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: 8d4d3244bbbbd768f2e17ec5cea2f4b983f06029
- run_id: RUN_PR409_20261220
- exit_code: 1
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/pr409_label_junit.xml
- raw_log_refs: raw/p0_8_execution/pr409_label_tests_output.txt
- module_scope: module:gui
- owner_module: module:gui
- blocking_dependency: #409 当前 head 审查/合并
- unlock_condition: #409 当前 head 审查/合并
- next_test: tests/app/test_legacy_scope_display.py (10 PR #409 tests) on main after #409 merges
- acceptance_predicate: After #409 merges on main: only exact eligible legacy_scope gets bounded label, ineligible/unknown scope does not, persisted originals preserved; all 10 legacy-scope tests pass on main RUN_MAIN_*; label is display-only, never recomputed by GUI
- side_effect_counter: N/A
- evidence_refs: raw/p0_8_execution/pr409_label_tests_output.txt sha256=9829baa87fc19bb1ccabb8c7f5005bd4bea36dad4a296408eccbd16432ecd979 package=pr417-wave5a; raw/p0_8_execution/pr409_label_junit.xml sha256=811b1b860cb5086ae4b46a52ca78bb7aaab62859349d66f5992912cc3507ea6d package=pr417-wave5a
- local_evidence_refs: (none)
- note: PR #409 head only; 10 passed; main does not include bounded legacy label projection

### REL-01
- result_status: PASS
- category: Release_boundary
- requirement: Outcome claims release=staged without ReleaseEnvelope；前置：Outcome release=staged, no envelope record；期望：FAIL_CLOSED_UNAVAILABLE / release.warning=release_envelope_missing; envelope unavailable; no complete release claim
- test_node: tests/app/test_p0_four_surface_audit.py::test_b7_missing_evidence_bundle_and_release_envelope_four_surfaces
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: RUN_MAIN_20261220
- exit_code: 0
- coverage_level: PUBLIC_ENTRY
- junit_refs: raw/p0_8_execution/main_p0_8_junit.xml
- raw_log_refs: raw/p0_8_execution/main_p0_8_tests_output.txt
- module_scope: module:jobs, module:gui, module:infra
- owner_module: module:jobs
- blocking_dependency: none (PASS on main RUN_MAIN_20261220)
- unlock_condition: n/a (already passed on main)
- next_test: n/a (regression control; rerun on each candidate main head)
- acceptance_predicate: Already met on main cd8c2cdc RUN_MAIN_20261220: expected_state FAIL_CLOSED_UNAVAILABLE / observed MAIN_TEST_PASSED; main JUnit 45 passed, 0 failed/skipped; keep as PASS control
- side_effect_counter: no release artifact
- evidence_refs: raw/p0_8_execution/main_p0_8_tests_output.txt sha256=b4bb684b23bf310d856506cf6a18c21a4e75466d6965f8c945de08f918800834 package=pr417-wave5a; raw/p0_8_execution/main_p0_8_junit.xml sha256=8f4839633cb298ba16270029227a7961c2a8f8bdc1943da12fdb94a6bd634842 package=pr417-wave5a
- local_evidence_refs: (none)
- note: public-entry test passed on current main

### REL-02
- result_status: NOT_RUN
- category: Release_boundary
- requirement: Release/Gate status overclaimed from CI green；前置：Any PR/CI success without approval/acceptance；期望：NOT_RELEASE_READY / Release NOT_REQUESTED; Gate A-E not accepted; Stage 0 BLOCKED; no production VERIFIED
- test_node: null
- source_commit.main_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- source_commit.head_sha: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0
- run_id: null
- exit_code: null
- coverage_level: NONE
- junit_refs:
- raw_log_refs:
- module_scope: module:infra, module:gui, module:jobs
- owner_module: governance
- blocking_dependency: M1/Owner acceptance policy
- unlock_condition: M1/Owner acceptance policy and Stage0 governance register review (non-runtime)
- next_test: governance/evidence review (non-runtime): Stage0/Gate/Release status register
- acceptance_predicate: No CI/test PASS is recorded as Release/Gate/Stage 0 acceptance; register preserves Release NOT_REQUESTED, Gate A-E not accepted, Stage 0 BLOCKED unless M1/Owner explicitly changes status in a governance record; review record required; not a runtime test
- side_effect_counter: N/A
- evidence_refs: (none)
- local_evidence_refs: (none)
- note: governance boundary (Release/Gate/Stage 0); not a product test; NOT_RUN


## Residual Tracking

**Residual schema:** p0-8-residual-tracking-v1
**Residual counts:** OPEN=6; BLOCKED=3; DEFERRED=1; RESOLVED=0

**Residual rules:**
- Residual IDs are permanent and unique (P08-Rxxx); a residual may not be removed or renumbered.
- Only RESOLVED counts as resolved; OPEN, BLOCKED and DEFERRED are unresolved. DEFERRED/BLOCKED/NOT_RUN are never counted as resolved or PASS.
- A residual becomes RESOLVED only with resolution_evidence that resolves to a real file and last_verified_head as a 40-hex commit; PR CI green, local tests or merged status alone cannot close it.
- m1_acceptance in this M2-authored register is always PENDING; any ACCEPTED value is rejected. M1 acceptance is recorded by M1 in the formal review/issue, not written here by M2.
- evidence_ref must be NOT_RUN or resolve to an existing repository/evidence-root file; missing evidence fails closed.
- Frozen 36-case denominator and counts (18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN) remain unchanged; residual_counts must equal derived counts.
- official_observed may only be true when capture_provenance is api_capture_verified; offline/local manifests cannot promote official_observed and api_capture_verified is not trusted_capture_attested.
- The validator is read-only and network-free; it does not approve or accept any PR, and M2 does not self-approve.

### P08-R001
- description: Four surfaces (GUI/API/CLI/DOM) are not yet proven on a merged clean main to read the same persisted RepairJobV1, Outcome and Evidence state.
- affected_surface: cross
- severity: High
- status: OPEN
- owner: M2
- dependency: #423 four-surface evidence and clean-main run
- evidence_ref: docs/gui/p0-four-surface-audit.md
- last_verified_head: 505f19150bdd4e3be09a1f439fe643ffe2d06170
- resolution_criteria: A clean-main public-entry run demonstrates GUI/API/CLI/DOM read identical persisted job/outcome/evidence bindings plus negative cases; M1 records acceptance.
- related_case_ids: GUI-01, GUI-02, GUI-03, GUI-04, GUI-05, GUI-06, GUI-07
- related_prs: 423, 419
- resolution_evidence: (none)
- m1_acceptance: PENDING

### P08-R002
- description: OutcomeV2 binding to the persisted Job, Binary and Candidate CAS is not independently accepted across all consumers.
- affected_surface: cross
- severity: High
- status: OPEN
- owner: M2
- dependency: #423 regression evidence and #422 merged main
- evidence_ref: docs/jobs/outcome-integrity.md
- last_verified_head: 505f19150bdd4e3be09a1f439fe643ffe2d06170
- resolution_criteria: Tests prove wrong job/binary/candidate bindings fail closed and never render VERIFIED; M1 records acceptance.
- related_case_ids: ART-04, ART-05, ART-06, EVI-06
- related_prs: 423, 422
- resolution_evidence: (none)
- m1_acceptance: PENDING

### P08-R003
- description: EvidenceBundle and RepairReleaseEnvelope persistence/separation is not yet proven end-to-end on clean main; bundle must not be treated as release.
- affected_surface: cross
- severity: High
- status: OPEN
- owner: M2
- dependency: #454 provenance and release-envelope scope decision
- evidence_ref: schemas/RepairReleaseEnvelopeV1.schema.json
- last_verified_head: 505f19150bdd4e3be09a1f439fe643ffe2d06170
- resolution_criteria: GUI/CLI/API distinguish bundle vs release, preserve not_requested status, and provide negative tests; M1 records acceptance.
- related_case_ids: EVI-01, EVI-02, EVI-03, EVI-04, EVI-05, EVI-07, REL-01, REL-02
- related_prs: 454, 417
- resolution_evidence: (none)
- m1_acceptance: PENDING

### P08-R004
- description: CapabilityProfile version/binding to a specific Job is not yet verified end-to-end for all consumers.
- affected_surface: cross
- severity: High
- status: OPEN
- owner: M2
- dependency: #423/#300 capability consumer work
- evidence_ref: schemas/CapabilityProfileV1.schema.json
- last_verified_head: 505f19150bdd4e3be09a1f439fe643ffe2d06170
- resolution_criteria: Consumers fail closed on missing/stale/wrong capability binding and expose only read-only evidence-bound status; M1 records acceptance.
- related_case_ids: GUI-05
- related_prs: 423, 300
- resolution_evidence: (none)
- m1_acceptance: PENDING

### P08-R005
- description: OracleProfileV1 lacks production expiry/revocation semantics; G-2 remains deferred.
- affected_surface: cross
- severity: Medium
- status: DEFERRED
- owner: M1
- dependency: M1 G-2 schema/acceptance decision
- evidence_ref: schemas/OracleProfileV1.schema.json
- last_verified_head: 505f19150bdd4e3be09a1f439fe643ffe2d06170
- resolution_criteria: Oracle expiry/revocation semantics defined and tested without fabricating valid_until; M1 records acceptance.
- related_case_ids: GUI-04
- related_prs: 419, 417
- resolution_evidence: (none)
- m1_acceptance: PENDING

### P08-R006
- description: Legacy null-capability compatibility exception is bounded but not yet accepted as a closed residual.
- affected_surface: cross
- severity: Medium
- status: OPEN
- owner: M2
- dependency: #354 legacy isolation and M1 G-4 acceptance
- evidence_ref: tests/test_p0_gui_legacy_retirement.py
- last_verified_head: 505f19150bdd4e3be09a1f439fe643ffe2d06170
- resolution_criteria: Legacy compatibility path is read-only/historical, cannot create new Job/Outcome/Verdict/Release or bypass Jobs Service; M1 accepts the bounded exception.
- related_case_ids: GUI-02
- related_prs: 354, 423
- resolution_evidence: (none)
- m1_acceptance: PENDING

### P08-R007
- description: UI presentation of missing evidence, invalid bindings, expired approvals, UNSUPPORTED and NOT_RUN states is not yet fully covered by clean-main four-surface tests.
- affected_surface: GUI
- severity: High
- status: OPEN
- owner: M2
- dependency: #423 four-surface negative tests
- evidence_ref: tests/app/test_p0_four_surface_audit.py
- last_verified_head: 505f19150bdd4e3be09a1f439fe643ffe2d06170
- resolution_criteria: GUI shows fail-closed error/unverified/NOT_RUN/UNSUPPORTED states, never VERIFIED; M1 records acceptance.
- related_case_ids: GUI-05, GUI-06, GUI-07
- related_prs: 423
- resolution_evidence: (none)
- m1_acceptance: PENDING

### P08-R008
- description: Clean-main four-surface audit has not been executed on the final merged main.
- affected_surface: cross
- severity: High
- status: BLOCKED
- owner: M2
- dependency: #423 and #454 merged clean-main run
- evidence_ref: NOT_RUN
- last_verified_head: NOT_RUN
- resolution_criteria: A final main run records all four surfaces, bindings and negatives and M1 accepts.
- related_case_ids:
- related_prs: 423, 454
- resolution_evidence: (none)
- m1_acceptance: PENDING

### P08-R009
- description: Real main GitHub API capture smoke has not completed; current main push runs lack modules success and artifacts and the evidence workflow is not landed.
- affected_surface: cross
- severity: Critical
- status: BLOCKED
- owner: M2
- dependency: M1/Owner workflow-scope landing plus main run artifacts
- evidence_ref: NOT_RUN
- last_verified_head: NOT_RUN
- resolution_criteria: A real push/main run with unique test+modules success, verified artifacts/digests and stable main ref yields api_capture_verified (still not trusted_capture_attested); M1 records acceptance.
- related_case_ids:
- related_prs: 454
- resolution_evidence: (none)
- m1_acceptance: PENDING

### P08-R010
- description: M1 G1-G5 formal review/acceptance remains pending for the P0-8 residual register and clean-main evidence.
- affected_surface: cross
- severity: High
- status: BLOCKED
- owner: M1
- dependency: M1 formal review and acceptance
- evidence_ref: NOT_RUN
- last_verified_head: NOT_RUN
- resolution_criteria: M1 records formal acceptance in the M1 review/issue; M2 register remains PENDING.
- related_case_ids:
- related_prs: 417, 419, 423, 454
- resolution_evidence: (none)
- m1_acceptance: PENDING
