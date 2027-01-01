# ROUND50_484_CROSS_MODULE_SCOPE_EVIDENCE — #484 bounded evolve+infra cross-module scope evidence package

- **Version/Date SGT+UTC:** v1.0 · 2027-01-01 21:08 SGT / 2027-01-01 13:08 UTC
- **Source main/PR heads:** main a902564e6c3d5536437787cb512ba89debed6eac; #484 head da6f5d736717c4cf237ef89b9fcb03b1ef89c97d (base a902564e6c3d5536437787cb512ba89debed6eac); #503 da2838de47d32f56376e071a4fadae702f5faea0; #478 45ffe9952d1c2d02308cae5ee601671cafa55ff6; #510 a58f4fc7221048f55be1e8f4072201603a8f310f; #485 7ad8649424738589da7e20da1aacd159edefec9c; #493 14eb35f86f19ee125fd31f20a5e624b385a6e85c; #513 7325b08dca756a674ba3df4a24859e4f968d4835 (test success/modules failure); #512 a0301b91583d00c25e233bc18d59b6d77706ba6e (docs-only). Old heads preserved: #484 bef0658a2fd223b93d1aa3c98e73472c37a299ec (old review 6574610177 CHANGES_REQUESTED), #503 e0906f53..., #485 25b98936..., #493 1eb2d459..., #478 8f949d39..., #510 566a05ea... No M1/Owner replies since 12:12Z; no merges/approvals; D-03 EXPIRED/not relied on.
- **Evidence SHA-256:** evidence-core 0183f15b93cbea6011d77d42087b6f5e5c217c80e76712fa487347400f478890; 17-file head-blob manifest 5e94cd4c16390aec32e615a0d1bdc1da65331783cd47f072f25810b6e99d79f6; PR diff (a902564e to da6f5d73) 6a8c75b463d5bd788fee15adaf87912e29e4cb1061391b130c070d130de6cd24; M1 decision 8275790194 e06d2d1f4e4f6783047a7832f68935bec18413319683054fc75547085afafb71; ROUND49_EXECUTION_REPORT 21ebb435ca7ce8aed6c843fcefb2e77d8ac26978724373c2785c9f6adf4c394d; proof log hashes in JSON evidence_sha256_sources.
- **Responsible M2:** M2 — archive-417 (read-only evidence package; M2 implementation owner @huajinyao; no self-approval/merge; only assigned root files and copies written)
- **Status:** EVIDENCE COMPLETE — #484 Option A/(b)/strict-demo logic and tests independently verified PASS at exact head da6f5d73; cross-module scope BLOCKED ON M1/Owner bounded-scope decision; CI test failure is the known 25 pre-existing G-4 failures (separate; #513 needed); CI modules failure is the evolve+infra cross-module rule conflict; no merge, no approval, no M1/Owner reply since 12:12Z; D-03 EXPIRED/not relied on.
- **Blocker:** M1/Owner written decision required among APPROVE_BOUNDED_CROSS_MODULE_SCOPE / REQUIRE_RESTRUCTURE / BLOCKED_POLICY_DECISION for PR #484 exact head da6f5d73 over base a902564e and the exact 17 files; no current legal module-label combination passes both check_modules and check_import_boundaries; #513 (test-only G-4 clock determinism) remains separate and needed for a green test job; old #484 review 6574610177 applies only to old head bef0658a; no M1/Owner reply since 12:12Z; no merge/approval.
- **Next:** M1/Owner records one written option on #484; APPROVE_BOUNDED_CROSS_MODULE_SCOPE must explicitly include (i) a written one-head modules-check waiver for exact head/file list or (ii) direction to a separate authorized module/CI-owner allowlist/label change; then M1 exact-head code review, fresh exact-head CI test green after #513/G-4 disposition, and modules disposition; M2 makes no code/CI/PR/GitHub writes and no merge/approval; if REQUIRE_RESTRUCTURE or BLOCKED_POLICY_DECISION, #484 remains open/unapproved and #501 remains BLOCKED_ON_484/NOT PASS.

## 0. Evidence basis, scope and method

Read-only evidence package for PR #484 bounded cross-module scope (exact head da6f5d73 over base a902564e; 17 files). Evidence is from M1 decisions 8275790194/8275968705, ROUND49_EXECUTION_REPORT.md independent-verification/CI record, ROUND49_485_493_RECON.md, the clean worktree /tmp/plan18/r49-484 at da6f5d73, repo module/CI tooling, read-only GitHub API metadata, and fresh proof commands in /tmp/plan18/r50-484-proof. No repository, PR, GitHub, CI, modules.json, CODEOWNERS or governance writes were made. Only the assigned root evidence MD, round-g JSON and copies of both are written.

**Verification sources and limitation:** no standalone guard/Audit verification artifact file was found under /tmp/plan18 or the workspace root at write time. Independent verification below therefore cites ROUND49_EXECUTION_REPORT.md line 22 (independent verification logic PASS) and reconfirms it with fresh commands at da6f5d73. If a separate guard/Audit artifact exists outside those paths, it was not used.

**M4-owned paths excluded:** modules analysis, ai and audit are owned by @hxw64 and own pipeline/analyze/, tests/analysis/, docs/analysis/, pipeline/ai/, prompts/, tests/ai/, pipeline/audit/, docs/audit/, tests/audit/. None of the 17 files map to those modules; all 17 are owned by @huajinyao and map only to evolve (14) and infra (3). No D1-D12 signing; no Owner/M4 approval; no #488/#494 edits; no canonical #504 change.

## 1. Exact 17-file table vs base a902564e

Base a902564e6c3d5536437787cb512ba89debed6eac; head da6f5d736717c4cf237ef89b9fcb03b1ef89c97d; merge-base = base; diff = 17 files changed, 6628 insertions(+), 397 deletions(-); diff SHA-256 6a8c75b463d5bd788fee15adaf87912e29e4cb1061391b130c070d130de6cd24; 17-file head-blob manifest SHA-256 5e94cd4c16390aec32e615a0d1bdc1da65331783cd47f072f25810b6e99d79f6. Actual module/owner taken from modules.json/check_modules.py output (not directory names): 14 evolve + 3 infra, all @huajinyao. Option A required is a semantic assessment for scope decision only; all 17 files are in the exact head and requested as one bounded scope; No files cannot be dropped without changing head/review.

| # | Path | Actual module / owner | Purpose | Option A required | Source commit | Lines (+add/-del; total) |
|---|---|---|---|---|---|---|
| 1 | docs/evolve/R484_POLICY_A_AND_RESIDUALS.md | infra / @huajinyao | Policy record: Option A real production CriticRecord requirement, pending_provenance removal, P1 Option (b) residual, narrow self-improve-demo carve-out, legacy-direct read-only marker, test matrix, unresolved M1/Owner items, follow-up verification notes (non-runtime). | Yes — M1 decision requires explicit non-production/read-only isolation in code and documentation; this file documents Option A/(b)/demo/legacy limits, tests and residual items (documentation-only, not runtime). | da6f5d73 (chore(evolve): format #484 policy A files and add demo participation regression) | +64/-0; total 64 |
| 2 | pipeline/evolve/critic.py | evolve / @huajinyao | Strict deterministic production critic judge/SPEC and CriticRecord; canonical #504 record fields, raw output hash, scope and source binding; separates offline demo judge; supplies the real approved production CriticRecord required by Option A. | Yes — Production critic identity/record/raw-output/canonical alignment is needed for a real approved production CriticRecord that Option A accepts; gate rejects demo/gate-only/malformed records. | ec985c09 (fix(evolve): align #484 critic, scope and gate with canonical #504 contract) | +627/-0; total 801 |
| 3 | pipeline/evolve/evolution_loop.py | evolve / @huajinyao | New SE-03 deterministic propose -> critic -> merge -> gate -> ledger loop with judge resolution/demo path, accepted/rejected provenance, retire/rollback; original loop feature; exercises Option A gate/critic paths in tests. | No — SE-03 loop feature; live Option A enforcement is in gate.py + scripts/evolve_gate_orchestrator.py; not semantically required for Option A policy (still part of exact head and scope request). | c87c6097 (fix(evolve): isolate demo and legacy boundaries and enforce canonical validation) | +767/-0; total 767 |
| 4 | pipeline/evolve/gate.py | evolve / @huajinyao | Core Option A enforcement: accepted production gate requires real approved CriticRecordV1; removes pending_provenance bypass; canonical boundary validation; explicit legacy-direct read-only marker; narrow historical-demo carve-out; P1 rejection/no strip; demo isolation/partial-scope fail-closed. | Yes — Central Option A/pending-bypass/P1/demo/legacy/canonical enforcement file. | da6f5d73 (chore(evolve): format #484 policy A files and add demo participation regression) | +1452/-84; total 2634 |
| 5 | pipeline/evolve/merge.py | evolve / @huajinyao | SE-03 scope-required merge and behavior-change variants/compression; original loop feature/scope propagation. | No — SE-03 merge/scope feature; not required for Option A gate/critic policy (still in exact head). | ec985c09 (fix(evolve): align #484 critic, scope and gate with canonical #504 contract) | +75/-1; total 300 |
| 6 | pipeline/evolve/proposer.py | evolve / @huajinyao | SE-03 proposal evidence/scope preservation and validation; original loop feature. | No — SE-03 proposer/scope feature; not required for Option A gate/critic policy (still in exact head). | ec985c09 (fix(evolve): align #484 critic, scope and gate with canonical #504 contract) | +78/-2; total 385 |
| 7 | scripts/evolve_gate_orchestrator.py | infra / @huajinyao | Live orchestrator/CLI Option A: default accepted gate-only fails closed accepted_gate_requires_production_critic_record (no mutation/outputs); --critic-record required for accepted; canonical decision + CriticSourceBindingV1 built before append; infra module. | Yes — Live production admission path named by M1 Option A; default/CLI fail-closed and real critic binding are enforced here. | 0692ad58 (fix(evolve): enforce #484 policy Option A critic provenance and demo/legacy isolation) | +151/-182; total 1716 |
| 8 | tests/evolve/test_484_policy_a.py | evolve / @huajinyao | Option A/(b)/demo/legacy regressions: default/CLI fail-closed, production critic/canonical binding, pending bypass removed, P1 canonical rejection, strict demo shape/invalid participation, legacy read-only marker, raw canonical rejects. | Yes — Option A regression test file required by M1 decision. | da6f5d73 (chore(evolve): format #484 policy A files and add demo participation regression) | +466/-0; total 466 |
| 9 | tests/evolve/test_critic.py | evolve / @huajinyao | Canonical critic record/raw-output/source-binding/scope tests supporting the required production critic path; updated for canonical #504 alignment. | Yes — Regression coverage for required production critic record/canonical source-binding behavior. | c87c6097 (fix(evolve): isolate demo and legacy boundaries and enforce canonical validation) | +91/-2; total 394 |
| 10 | tests/evolve/test_evolution_loop.py | evolve / @huajinyao | Tests for new SE-03 loop: demo/offline separation, critic/gate/merge ordering, rejected/retired/rollback provenance; original feature. | No — SE-03 loop feature tests; not Option A policy requirement (still in exact head). | c87c6097 (fix(evolve): isolate demo and legacy boundaries and enforce canonical validation) | +934/-0; total 934 |
| 11 | tests/evolve/test_gate.py | evolve / @huajinyao | Gate behavior/legacy/demo/scope/canonical validation expectations updated for Option A; default gate-only legacy marker and production rejection covered. | Yes — Gate regression tests aligned to Option A and original blockers. | c87c6097 (fix(evolve): isolate demo and legacy boundaries and enforce canonical validation) | +93/-16; total 290 |
| 12 | tests/evolve/test_ledger_memory_bridge.py | evolve / @huajinyao | 4-line fixture alignment: removes legacy_direct_test_only from manually attached canonical decision/critic fixture so #495 bridge tests stay canonical-valid after the explicit legacy marker is introduced. | Yes — Required fixture alignment to keep existing #495 bridge tests passing under the new gate legacy marker. | 0692ad58 (fix(evolve): enforce #484 policy Option A critic provenance and demo/legacy isolation) | +4/-0; total 3278 |
| 13 | tests/evolve/test_merge.py | evolve / @huajinyao | SE-03 merge/scope tests updated for scope-required merge; original feature. | No — SE-03 merge/scope tests; not Option A policy requirement (still in exact head). | c87c6097 (fix(evolve): isolate demo and legacy boundaries and enforce canonical validation) | +33/-9; total 396 |
| 14 | tests/evolve/test_p1.py | evolve / @huajinyao | P1 Option (b) canonical rejection/no-strip expectations plus legacy-marker P1 non-production boundary and byte-identical default expectations. | Yes — Part of M1 P1 Option (b) decision and legacy-marker regression alignment. | 0692ad58 (fix(evolve): enforce #484 policy Option A critic provenance and demo/legacy isolation) | +122/-9; total 690 |
| 15 | tests/evolve/test_proposer.py | evolve / @huajinyao | SE-03 proposer/scope tests; original feature. | No — SE-03 proposer/scope tests; not Option A policy requirement (still in exact head). | c87c6097 (fix(evolve): isolate demo and legacy boundaries and enforce canonical validation) | +28/-8; total 433 |
| 16 | tests/evolve/test_scope_fields.py | evolve / @huajinyao | Original blockers + Option A canonical boundary tests: demo isolation/no production poisoning, partial/legacy-unscoped scope fail-closed, explicit legacy-direct marker with exact raw-canonical rejection, #495-style scope/critic tests. | Yes — Covers original M1 blockers and exact raw-canonical rejection required by decision. | da6f5d73 (chore(evolve): format #484 policy A files and add demo participation regression) | +1448/-0; total 1448 |
| 17 | tests/infra/test_evolve_gate_orchestrator.py | infra / @huajinyao | Orchestrator/CLI Option A tests: canonical accepted provenance, supplied critic binding, full canonical output, malformed/demo/gate-only rejection, default/CLI fail-closed no mutation/outputs, pending bypass removed, source-binding tamper, live CLI stack; #501 conditional history_demo test executes/passes; infra module. | Yes — Live orchestrator/CLI Option A regression tests required by decision; infra module. | da6f5d73 (chore(evolve): format #484 policy A files and add demo participation regression) | +195/-84; total 1918 |

Option A required counts: 11 Yes, 6 No. The 6 No files are the original SE-03 loop/merge/proposer feature set (evolution_loop.py, merge.py, proposer.py, test_evolution_loop.py, test_merge.py, test_proposer.py); they remain inside the exact 17-file bounded scope. All 17 files are part of exact head da6f5d73 (no partial-head scope is requested).

### 1.1 Source commit legend (full SHAs)

- da6f5d736717c4cf237ef89b9fcb03b1ef89c97d chore(evolve): format #484 policy A files and add demo participation regression
- 0692ad588cb209987117033962042c9378302769 fix(evolve): enforce #484 policy Option A critic provenance and demo/legacy isolation
- c87c60978c43d933aaebb7c9d65207906dd181d9 fix(evolve): isolate demo and legacy boundaries and enforce canonical validation
- 7b5a960c831861cec18925390f4e20f1f940e043 fix(evolve): canonical-validate production cost-extended rejected gates
- ec985c09b7077ca6dd60893b715c14746964fe6a fix(evolve): align #484 critic, scope and gate with canonical #504 contract
- 6eebf08d0700e9b2db8131a4280f6906cf92a4c8 fix(evolve): carry recorded skill scope and raw critic output (SE-03 F3/F5)
- 516f2bcf190c15c124b51c8630e40c7dbba56924 feat(evolve): wire independent critic and deterministic merge loop (SE-03)

### 1.2 Per-file head blob SHA-256 (byte binding)

- docs/evolve/R484_POLICY_A_AND_RESIDUALS.md c19d0860151e6d6023b7aafe671918300f8001546964201ff948606b1caadc65
- pipeline/evolve/critic.py 1fb2e508949148d63e2e9a58955413408af55126fdac31651de6d7829027f917
- pipeline/evolve/evolution_loop.py e67dda6d58ad71136d918adf8c08f69ea7cc1fb66483c8688a961bcfce75b82e
- pipeline/evolve/gate.py b320fb81dc2964293a43c8a56423df1dcdd008a8a39f9909717a2e3a127de256
- pipeline/evolve/merge.py a3911749378e5defca5f2b79464bf9916257ac8930f62d092eb0e388d961dd3e
- pipeline/evolve/proposer.py 87edfb33d2f8fe855fc9c3b9d18d403ca5e1219dd93a02ffd177ac30977786e3
- scripts/evolve_gate_orchestrator.py 1ac0f0c0cae49801ec016cc0bd475822095e0ff1a7303c271e9ba3f84795b6a6
- tests/evolve/test_484_policy_a.py 9c7056745aa225852f4cfd8466f281c8ca72d77b24546318b53512f9c45f2074
- tests/evolve/test_critic.py 83d6a5d2e1e8793f656f43b96a2ed49828f85148994423ab05bde33e02ca5c16
- tests/evolve/test_evolution_loop.py 7661df3cf3144ec9ec25b4361bb692e09525dd3504512504275a0740f284f77e
- tests/evolve/test_gate.py 9088a5adf49a903481f369b941923b08cb2f50c8209d36323cad50dd25b09cd0
- tests/evolve/test_ledger_memory_bridge.py 6c12572eb29f89a03c23f5f40e9c5817f7c89a553d1615e4aaef9ddcfac01500
- tests/evolve/test_merge.py d08cf4ff843c2b0c014a046f3285079ccc550e0edc0850116d78f2831cf5b02f
- tests/evolve/test_p1.py 93c24969656e6a7700324d2062ceb1eca273e26d17f5442b16dcf518d0c570fb
- tests/evolve/test_proposer.py 9bc2071700d9d230661865815fa4fa1f0371b3fe32ecaeae09db0e12df5d3293
- tests/evolve/test_scope_fields.py 96cf3d331018e9b27c3da8de780cfe70539000817a6eb7932aded924d9082419
- tests/infra/test_evolve_gate_orchestrator.py c0b88a32dc95dd5cc479799c88d5eee495f214501f92fb68cc1a178678bb466c

## 2. Proof that cross-module changes are unavoidable

Proof copies were created only under /tmp/plan18/r50-484-proof from git archive of base a902564e and head da6f5d73. No repository/root files were changed by the experiments. All tests below ran with PYTHONDONTWRITEBYTECODE=1, TMPDIR under /tmp/plan18/r50-484-proof/tmp, -o addopts='', -p no:cacheprovider.

### 2.1 Old infra tests fail if only evolve files are changed (E0/E1)

- E0 baseline old infra tests on base a902564e: pytest tests/infra/test_evolve_gate_orchestrator.py -> 63 passed, 1 skipped in 1.37s (rc 0). The skipped test is the #501 conditional history_demo recorded-scope test (base gate does not enforce recorded scope).
- E1 evolve-only (14 evolve files changed: pipeline/evolve/{critic,evolution_loop,gate,merge,proposer}.py + tests/evolve/9 files; old scripts/evolve_gate_orchestrator.py, old tests/infra/test_evolve_gate_orchestrator.py and old docs/evolve at base): modules checks PASS with module:evolve (check_modules RC0; check_import_boundaries RC0), tests/evolve PASS 323 passed, but old infra tests FAIL 2 failed / 62 passed in 1.86s (the previously skipped #501 conditional now executes and passes).
- Exact old infra failures and behaviors:
  - tests/infra/test_evolve_gate_orchestrator.py::test_orchestrator_stacks_prior_ledger_and_only_gate_writes_it: second stacked _run raises EvolveError ('mixed_nonproduction_ledger', 'gate target mixes production/demo/legacy entries') because the old orchestrator calls apply_gate without decision/critic; new gate marks fresh gate-only accepted output as explicit legacy non-production and refuses mixing/stacking; old test expects accepted stacking.
  - tests/infra/test_evolve_gate_orchestrator.py::test_live_cli_end_to_end_with_verifier_evidence_and_ledger_stack: old CLI second call returns exit 2 with reason ('mixed_nonproduction_ledger', ...); old test expects returncode 0 and revision 2.
- Old script lacks Option A live CLI semantics: base/evolve_only scripts/evolve_gate_orchestrator.py contains 0 occurrences of --critic-record or accepted_gate_requires_production_critic_record (final script contains 4). Thus an evolve-only core PR also leaves the default live CLI without closed critic-enforced admission.
- Logs/hashes: base_old_infra.log 90c4a5b6a9de5575007d30f14999d94f1035eae80142cd1b53fb4925b3752d08; evolve_only_old_infra.log b9fcf757654d7a253b9011386201e720bc7bf2c331023d1b4b0275da00985a90; evolve_only_evolve.log 4b07d7b7dd43f1d83a396cb06890c17a9d442faeed39bda1841614101ebea92b.

### 2.2 Only infra tests changes leave production semantics unimplemented (E2)

- E2 base a902564e + only tests/infra/test_evolve_gate_orchestrator.py from head: 12 failed, 55 passed, 1 skipped in 0.92s (rc 1).
- Exact failing tests: test_accepted_gate_emits_canonical_history_provenance, test_accepted_gate_provenance_requires_full_canonical_critic_output, test_accepted_gate_provenance_rejects_malformed_critic_envelope, test_manifest_binds_raw_input_bytes_and_changes_with_input, test_default_accepted_without_critic_fails_closed_without_mutation_or_outputs, test_production_ledger_pending_provenance_bypass_is_removed, test_cli_accepted_without_critic_fails_closed_without_outputs, test_canonical_source_binding_tamper_is_rejected, test_live_cli_requires_verifier_evidence_and_rejects_legacy_mandatory_flags, test_live_cli_end_to_end_with_verifier_evidence_and_ledger_stack, test_live_cli_cost_overflow_and_bad_per_class_option_exit_2, test_live_cli_prereg_binding_and_mismatch.
- Behaviors: canonical production critic provenance/source binding absent; default accepted gate-only does not fail closed (accepted_gate_requires_production_critic_record absent); CLI has no --critic-record/fail-closed outputs path; pending_provenance bypass remains; source-binding tamper and manifest raw-input binding absent; live CLI stack/cost/prereg tests fail; #501 conditional history_demo test remains skipped (1 skipped) because base gate does not enforce recorded scope.
- check_modules/import_boundaries on this single tests/infra file with module:infra both RC0; module ownership is not the blocker — production semantics are absent. Log: infra_tests_only_new_infra.log 957e15be9f60f6726658a9f799cb3d79c137f009930e0711c62da7703663dffc.

### 2.3 Infra-only split without evolve (E3)

- E3 base a902564e + docs/evolve/R484_POLICY_A_AND_RESIDUALS.md + scripts/evolve_gate_orchestrator.py + tests/infra/test_evolve_gate_orchestrator.py (no evolve files): 27 failed, 40 passed, 1 skipped in 1.39s (rc 1). Modules checks PASS with module:infra on the 3 files (check_modules RC0; import boundaries RC0, script allowed cross-module imports -> evolve), but new orchestrator/CLI/gate semantics are missing from base evolve, so default fail-closed, pending bypass, canonical tamper, mandatory/gate/CLI tests fail. Log: infra_without_evolve_tests.log 9fb192595eaf3145c21a9672393a6688706e1c0341303e2a7e141009bde9b3cd.

### 2.4 Split possibilities under current rules

| Split | Modules checks | Tests | Shippable? | Why |
|---|---|---|---|---|
| evolve-only core (14 evolve files) | pass with module:evolve | tests/evolve 323 passed; old tests/infra 2 failed, 62 passed | no | old infra tests fail; old live CLI lacks --critic-record and Option A fail-closed |
| infra tests-only (1 tests/infra file) | pass with module:infra | 12 failed, 55 passed, 1 skipped; #501 conditional skipped | no | production Option A semantics unimplemented |
| infra script+tests+docs only (3 infra files, no evolve) | pass with module:infra | 27 failed, 40 passed, 1 skipped | no | base evolve lacks gate/critic semantics required by new orchestrator/tests |
| evolve core + new orchestrator script (infra) | fails: touched modules evolve+infra, no single module label passes both checks | would still need new tests/infra test file; old tests/infra fails 2 on evolve-only, and new script semantics require new gate/critic; not independently tested as a separate copy | no | cross-module label failure remains; infra test update still needed |
| restructure with CI/modules/allowlist change | would require a separate authorized governance/module-owner/CI change; not made or requested here | new head would require fresh CI/M1 review | no | not achievable under current rules without an explicit M1/Owner restructure direction |

### 2.5 Legal label combinations under current rules (no combination passes both checks)

CI modules job (.github/workflows/ci.yml lines 46-55) runs check_modules.py and check_import_boundaries.py with PR base SHA and PR labels joined by comma. check_modules requires exactly one module:<id> label; for non-integration labels every changed file must belong to that module. import boundaries applies the same ownership plus may_depend_on (infra may depend on evolve; evolve may not depend on infra) and for module:integration requires type:test and only allowlisted WS2d acceptance paths (scripts/ws2d_acceptance.py, tests/ws2d/, docs/e2e/, docs/plan/39-ws2d-acceptance.md).

| Labels | check_modules | check_import_boundaries | Both pass? |
|---|---|---|---|
| module:evolve | RC1 | RC1 | no |
| module:infra | RC1 | RC1 | no |
| module:integration | RC0 | RC1 | no |
| module:integration,type:test (+ optional priority) | RC0 | RC1 | no |
| module:evolve,type:feat,priority:P1 (live PR #484 labels) | RC1 | RC1 | no |
| module:infra,type:feat,priority:P1 | RC1 | RC1 | no |
| type:feat,priority:P1 or empty labels (no module label) | RC1 | RC1 | no |

Details:
- module:evolve: check_modules RC1 (outside module evolve: docs/evolve/R484_POLICY_A_AND_RESIDUALS.md -> infra; outside module evolve: scripts/evolve_gate_orchestrator.py -> infra; outside module evolve: tests/infra/test_evolve_gate_orchestrator.py -> infra); import_boundaries RC1 (outside module evolve: scripts/evolve_gate_orchestrator.py -> infra).
- module:infra: check_modules RC1 (outside module infra: 14 evolve files (pipeline/evolve/{critic,evolution_loop,gate,merge,proposer}.py + tests/evolve/9 files)); import_boundaries RC1 (outside module infra: pipeline/evolve/critic.py -> evolve; outside module infra: pipeline/evolve/evolution_loop.py -> evolve; outside module infra: pipeline/evolve/gate.py -> evolve).
- module:integration: check_modules RC0; import_boundaries RC1 (ERROR: module:integration requires the type:test label; plus every changed path not allowlisted (all 17 files)).
- module:integration,type:test (+ optional priority): check_modules RC0; import_boundaries RC1 (all 17 changed paths are not allowlisted; allowlist is only scripts/ws2d_acceptance.py, tests/ws2d/, docs/e2e/, docs/plan/39-ws2d-acceptance.md (WS2d acceptance harness)).
- module:evolve,type:feat,priority:P1 (live PR #484 labels): check_modules RC1 (same 3 infra files outside module evolve); import_boundaries RC1 (outside module evolve: scripts/evolve_gate_orchestrator.py -> infra).
- module:infra,type:feat,priority:P1: check_modules RC1 (14 evolve files outside module infra); import_boundaries RC1 (5 evolve production files outside module infra).
- type:feat,priority:P1 or empty labels (no module label): check_modules RC1 (exactly one module:<id> label is required; found none); import_boundaries RC1 (exactly one module:<id> label is required; found none) CI passes PR labels; labels are type:feat, priority:P1, module:evolve on #484. check_modules without --labels happens to pass ownership but is not the CI call and no-module-label is not a legal PR state.

Conclusion: For the exact 17 files, NO legal PR label combination passes both check_modules.py and check_import_boundaries.py under current rules: module:evolve/module:infra fail both; module:integration(+type:test) passes check_modules but fails import-boundary allowlist for all 17 paths (allowlist is WS2d acceptance only); labels without a module label fail 'exactly one module:<id> label required'. CI workflow .github/workflows/ci.yml passes PR labels to both scripts; no CI/modules/allowlist changes are made or requested by this package.

### 2.6 CI state and #513 (separate from cross-module scope)

- PR #484 head da6f5d73 check-runs (read-only API): modules completed/failure; test completed/failure. PR #484 reviews (read-only API): only old 6574610177 CHANGES_REQUESTED on old head bef0658a; no review at da6f5d73; no M1/Owner reply since 12:12Z; no merge/approval.
- Test failure is the known pre-existing G-4 date-boundary set of 25 tests (2027-01-01 clock vs 2026-12-31 fixtures) across jobs/app/infra/contract; same set on base/parent; none from #484. No production G-4 change in #484.
- #513 head 7325b08dca756a674ba3df4a24859e4f968d4835: test-only G-4 clock-determinism maintenance (9 files, labels type:test); read-only API checks: test completed/success, modules completed/failure. It touches modules contract, gui, infra, jobs with no module label; check_modules/import_boundaries require exactly one module:<id> label, so #513 needs its own module-label/CI disposition. #513 is needed to make the known 25 G-4 tests clock-deterministic and allow #484 test job to be green after #513 lands/rebase; separate from #484 cross-module scope.
- Old CI/review not inherited; fresh exact-head CI test+modules and M1 review required after push.

### 2.7 Option A/(b)/strict demo semantics unchanged; independent verification PASS

- Delta 0692ad58..da6f5d73: 5 files (+68/-26): docs/evolve/R484_POLICY_A_AND_RESIDUALS.md, pipeline/evolve/gate.py, tests/evolve/test_484_policy_a.py, tests/evolve/test_scope_fields.py, tests/infra/test_evolve_gate_orchestrator.py. Production gate delta is formatting-only (string/boolean line wrap); no script/critic/merge/proposer changes; no canonical #504/main changes. Test delta tightens raw-canonical assertions to exact codes (invalid_gate_ledger with marker detail; missing_decision_or_payload for stripped production) and adds test_fresh_historical_demo_with_participation_is_forbidden. Docs delta adds follow-up verification notes.
- Fresh tests at da6f5d73: targeted 6 files 137 passed in 2.17s; tests/evolve 323 passed in 4.51s; orchestrator file 68 passed in 1.71s (0 skipped); history_demo subset 4 passed/64 deselected/0 skipped in 0.35s; explicit #501 conditional node test_history_demo_fails_closed_when_gate_enforces_recorded_scope 1 passed in 0.17s (executes, not skipped).
- Verified Option A: default orchestrate_gate(critic_record=None)/accepted gate-only fails accepted_gate_requires_production_critic_record before mutation/output; CLI accepted without --critic-record exits 2 with no ledger/gate outputs; accepted production requires real approved CriticRecordV1 with canonical CriticSourceBindingV1; malformed/gate-only/demo/missing-output critic and binding tamper rejected; no canonical #504 change. pending_provenance bypass removed (production accepted without decision/critic fails legacy_direct_production_mixing_forbidden; every production revision canonical-validated; markers cannot downgrade). P1 (b) canonical rejection/no strip/legacy non-production boundary. Strict self-improve-demo carve-out exact shape/raw canonical rejects/production launder/mixed/fresh participation/cost/P4 refused/no active production skill; #501 fail-closed preserved. Original demo isolation/partial-scope/legacy-direct blockers retained.
- Independent verification: ROUND49_EXECUTION_REPORT.md line 22 records independent verification logic PASS (review request comment 8280737986); fresh commands above reconfirm logic/tests PASS. No standalone guard/Audit file found (see section 0).
- Formatting residual: ruff check . and ruff check on all 17 .py files PASS (rc 0); ruff format --check on all 17 .py files FAILS 5 files would be reformatted / 11 already formatted (critic.py, merge.py, proposer.py, test_merge.py, test_proposer.py). These 5 are not changed by the Option A commits 0692ad58/da6f5d73 and are pre-existing formatting debt; CI test job runs ruff check only, not ruff format. Not claimed format-clean; M1 may require a formatting-only follow-up. This is not an Option A semantic failure and does not change the cross-module scope request.

## 3. Exact bounded-scope decision request to M1/Owner

**Request:** Decide the module-scope policy question for PR #484 at exact head da6f5d736717c4cf237ef89b9fcb03b1ef89c97d over base a902564e6c3d5536437787cb512ba89debed6eac with the exact 17 files below, touched modules evolve (14 files) + infra (3 files), all owners @huajinyao. This is a request for a written M1/Owner decision; no approval/merge is implied.

**Exact file list (17):**

- docs/evolve/R484_POLICY_A_AND_RESIDUALS.md [infra]
- pipeline/evolve/critic.py [evolve]
- pipeline/evolve/evolution_loop.py [evolve]
- pipeline/evolve/gate.py [evolve]
- pipeline/evolve/merge.py [evolve]
- pipeline/evolve/proposer.py [evolve]
- scripts/evolve_gate_orchestrator.py [infra]
- tests/evolve/test_484_policy_a.py [evolve]
- tests/evolve/test_critic.py [evolve]
- tests/evolve/test_evolution_loop.py [evolve]
- tests/evolve/test_gate.py [evolve]
- tests/evolve/test_ledger_memory_bridge.py [evolve]
- tests/evolve/test_merge.py [evolve]
- tests/evolve/test_p1.py [evolve]
- tests/evolve/test_proposer.py [evolve]
- tests/evolve/test_scope_fields.py [evolve]
- tests/infra/test_evolve_gate_orchestrator.py [infra]

**Test requirements / evidence:** targeted 6 files 137 passed; tests/evolve 323 passed; orchestrator 68 passed; history_demo 4 passed/0 skipped; #501 conditional node executes/passes; ruff check . passes; fresh exact-head CI test job must be green after #513/G-4 disposition; M1 exact-head code review at da6f5d73 (or new head); modules disposition explicitly recorded as part of the option. Known 25 G-4 failures are separate and #513 is needed (test-only; test success/modules failure; needs own modules-label disposition); no production G-4 change in #484.

**M4-owned paths excluded:** analysis, ai, audit modules @hxw64 (pipeline/analyze/, tests/analysis/, docs/analysis/, pipeline/ai/, prompts/, tests/ai/, pipeline/audit/, docs/audit/, tests/audit/); no D1-D12 signing; no M4/Owner approval; no #488/#494 edits; no canonical #504/ledger_contract.py change; no code/CI/modules/CODEOWNERS/governance changes made or requested by this package.

**Conditions and limits for any approval:** scope approval only (not code approval, not merge approval, not V2/Trust Root/Operational/Release/A9/Goal-complete claim); exact head da6f5d73/base a902564e/17 paths/modules evolve+infra only; any new commit/rebase/push changes head and voids this decision; no automatic precedent for any other PR/head/file; M4-owned modules excluded; old review 6574610177/old CI not inherited; #501 remains BLOCKED_ON_484/NOT PASS until #484 merges and clean-main rerun; #494 locked; #488 unrelated; D-03 EXPIRED/no reliance; no merge/approval by M2.

### Decision options (select exactly one in writing on #484)

**APPROVE_BOUNDED_CROSS_MODULE_SCOPE** — M1/Owner approves only the bounded cross-module scope of PR #484 at exact head da6f5d73 over base a902564e for the exact 17-file list and touched modules evolve+infra, so the PR may proceed to M1 exact-head code review and merge process subject to conditions below. It is not code approval, not merge approval, and creates no precedent.

- Modules CI disposition: Because no legal label combination passes both modules checks under current rules, this approval must explicitly include one of: (i) a written one-head waiver of the modules CI job failure for PR #484 at da6f5d73 with exact 17-file list and existing labels [type:feat, priority:P1, module:evolve], with no CI/modules/CODEOWNERS change; OR (ii) direction to a separate authorized module-owner/CI change (e.g., bounded allowlist/label handling) that must be approved and applied before modules job can be green; this package makes no such change. Absent explicit (i) or (ii), APPROVE_BOUNDED_CROSS_MODULE_SCOPE is incomplete and the modules failure remains a merge blocker.
- Exact head da6f5d73, base a902564e, 17 paths, modules evolve+infra only; no additional paths/heads.
- M1 exact-head code review approval at da6f5d73; fresh exact-head CI test job green after #513/G-4 disposition; required tests in test_requirements.
- Written modules disposition (i) or (ii) explicitly recorded; test failure #513/G-4 separate and still required; no old review/CI inheritance.
- No code/CI/modules/CODEOWNERS/governance changes by M2; no D1-D12 signing; M4-owned paths excluded; no canonical #504 change; #501/#493/#494/#488/#513 separate; no merge/approval by M2.

**REQUIRE_RESTRUCTURE** — M1/Owner declines bounded scope for the exact 17-file head and requires a split/new head. Under current single-module label and WS2d-only import-allowlist rules, the tested splits fail or are incomplete: evolve-only 14 files (old infra 2 failed, CLI lacks Option A --critic-record/fail-closed), infra-tests-only 1 file (12 failed), infra-only script+tests+docs 3 files (27 failed), evolve+script touches both modules and still needs infra test updates. Restructure therefore requires M1/Owner to specify the allowed split/label/allowlist/CI disposition and stacked order; M2 makes no restructure/head change without direction; no approval/merge now.

- Explicit M1/Owner restructure direction naming allowed file subsets, module-label/import-allowlist/CI disposition, and review/CI order; new head must be built/reviewed separately; no #484 approval/merge from this option; #501/#493/#494/#488 remain blocked/locked accordingly.

**BLOCKED_POLICY_DECISION** — No bounded-scope approval and no restructure direction recorded. PR #484 remains open, unapproved and blocked on the modules single-label/import-allowlist rule conflict; test job remains red on known 25 G-4 until #513/G-4 disposition; no merge/approval, no fresh CI/M1 approval claim; #501 remains BLOCKED_ON_484/NOT PASS; #494 remains locked; D-03 EXPIRED/no reliance.

- Keep #484 unmerged/unapproved; do not treat old review 6574610177 or old CI as approval/current-head evidence; M1/Owner must later record one of the other options for this exact head or a new head.

**Current state:** No M1/Owner reply since 12:12Z; only old #484 review 6574610177 CHANGES_REQUESTED at old head bef0658a; no review at da6f5d73; no merge/approval; D-03 EXPIRED; test failure known 25 G-4 separate; modules failure cross-module rule; exact-head CI fresh test+modules still required after any push.

## 4. Confirmations, state and deliverables

- Option A/(b)/strict demo semantics remain unchanged at da6f5d73 (production gate delta formatting-only; tests tightened/new participation regression; docs only); independent logic/test verification PASS; formatting-check residual 5 pre-existing files disclosed; no canonical #504/main/#501/#513 changes in #484.
- No M1/Owner reply since 12:12Z; only old #484 review 6574610177 CHANGES_REQUESTED at old head bef0658a; no review at da6f5d73; no merges/approvals; D-03 EXPIRED and not relied on; no Owner/M4 approval; no Operational/V2/Trust Root/Release claim.
- CI state at exact head da6f5d73: test failure (known 25 pre-existing G-4, separate; #513 needed) and modules failure (evolve+infra cross-module scope rule; decision requested). Old CI/review not inherited; fresh exact-head CI and M1 exact-head review required after any push.
- #501 remains BLOCKED_ON_484/NOT PASS (conditional test executes/passes on #484 head; clean-main rerun only after #484 merge); #494 locked; #488 unrelated; #513 separate test-only G-4 maintenance with modules failure; #512 docs-only; #503/#478/#510/#485/#493 heads listed in header, old heads preserved.
- Deliverables/copies: root ROUND50_484_CROSS_MODULE_SCOPE_EVIDENCE.md; round-2027-01-01-g/ROUND50_484_cross_module_scope.json; byte-identical copies of both under the other location. Final file SHA-256 values are reported in the lead message/response (not embedded here to avoid self-reference); evidence-core SHA-256 0183f15b93cbea6011d77d42087b6f5e5c217c80e76712fa487347400f478890 binds the structured evidence in the JSON.

