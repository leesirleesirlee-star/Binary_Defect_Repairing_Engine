# S4 offline strategy evolution (P2-1, issue #331)

Owner: M2 `module:evolve`; approval pool M1/M3/M4/M5. Offline-only first slice.

`pipeline/evolve/offline_evolution.py` records immutable S4 candidate descriptors,
offline evaluations and human promotion decisions without touching branches, main,
the verifier, oracle, contract, CI gate or approval policy, and without executing
model-generated code.

## Candidate surfaces

Allowed kinds: `prompt`, `skill`, `capability_config`, `strategy_template`, plus the
frozen `baseline` reference. Code-like/forbidden surfaces (`code`, `source`, `python`,
`script`, `verifier`, `oracle`, `contract`, `ci_gate`, `approval_policy`) are refused
with `code_candidates_forbidden`.

- `seal_candidate(descriptor, lineage=[...])`: validates descriptor schema, kind,
  content SHA-256/length, proposal source, unique candidate id, parent lineage
  (baseline root or same-kind parent chain reaching baseline), and computes
  `candidate_sha256` over `EvolutionCandidateV1\n` + canonical JSON. No payload
  content is stored, only hash/length/description.
- `record_offline_evaluation(candidate, evaluation)`: validates offline_only=true,
  model_generated_code_executed=false, candidate id/hash binding, regression
  (suite hash, case count, passed+failed=case count), sealed holdout (suite hash,
  case count, bounded verified/false-accept/regression counts, non-negative finite
  token/wall costs), and computes `evaluation_sha256`.
- `promote_candidate(candidate, evaluation, baseline_evaluation, decision)`: validates
  candidate/evaluation/baseline hashes, requires baseline evaluation for candidate id
  `baseline`, refuses promoting the baseline itself, requires identical regression
  and sealed-holdout suites/case counts, requires a human decision (`approver_type`
  `human`, non-system/model/agent approver, `approve|reject`, non-empty rationale),
  and on approval enforces: zero regression-suite failures, sealed-holdout verified
  count not below baseline, false accepts not increased, regressions not increased.
  Returns `EvolutionPromotionRecordV1` with non-regression comparison, human
  approval block, rollback target (baseline candidate/evaluation hashes) when
  approved, and explicit claims: `applied_to_main=false`, `self_deployed=false`,
  `model_generated_code_executed=false`, `human_approval_declared=true`,
  `human_approval_independently_attested=false`. Rejections are recorded without
  authorizing promotion and with `rollback=null`.

## Fail-closed codes

`invalid_candidate`, `code_candidates_forbidden`, `invalid_lineage`,
`candidate_already_exists`, `kind_mismatch`, `invalid_evaluation`,
`candidate_mismatch`, `model_generated_code_executed`, `evaluation_hash_mismatch`,
`invalid_baseline`, `baseline_cannot_be_promoted`, `invalid_decision`,
`human_approval_required`, `suite_mismatch`, `regression_suite_failed`,
`holdout_verified_regressed`, `false_accept_regressed`,
`holdout_regressions_increased`, `candidate_hash_mismatch`.

## Honest scope

- Offline authorization record only: no branch/main/verifier/oracle/contract/CI/
  approval-policy mutation is performed or self-approved; actual application and
  rollback remain a human/CI action using the recorded rollback target.
- Human approval/identity is a declared field, not independently attested; no
  model is called and model-generated code is never a candidate surface or executed.
- Non-regression compares declared evaluation metrics on identical suites; it does
  not prove general capability, causality or future sealed-holdout performance.
- No fixture/source paths are embedded. Tests cover approval/rejection, non-regression
  refusals, suite mismatch, forbidden surfaces, lineage errors, hash tampering, human
  approval enforcement and evaluation validation.

## Preservation-replay follow-up (P2-1, 2026-12-19)

pipeline/evolve/preservation_replay.py adds a deterministic
PreservationReplayV1 validator for Plan 44 P2-1 preservation replay. It binds
baseline/candidate ids and hashes, frozen baseline and replay-set hashes,
declares same-budget comparison, requires all three categories (historical
passed, new mechanisms, boundary negative) with globally unique cases and
closed statuses, records lost/gained/preserved capabilities with explicit
denominators, and sets preservation_ok only when no baseline-pass case became
non-pass. It always returns promotion_authorized=false and
human_review_required=true; human approval and rollback verification remain
separate. Record validation/calculation only; no benchmark execution or
evidence-byte verification. Tests: tests/evolve/test_preservation_replay.py.
