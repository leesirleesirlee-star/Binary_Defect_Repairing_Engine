# S5 population evolution bounded archive (P2-2, issue #332)

Owner: M2 `module:evolve`; approval pool M1/M3/M4/M5. First bounded S5 slice.

`pipeline/evolve/population_archive.py` defines a hash-bound archive with one
frozen baseline and at most two active candidates, lineage, evidence binding,
sealed-holdout non-regression and rollback to the baseline. No candidate is
executed, scored, merged or rolled back and no branch/main is modified.

## Archive contract (`PopulationArchiveV1`)

- `policy`: `max_active_candidates` in {1,2}; `self_scoring_allowed=false`;
  `train_eval_contamination_allowed=false`;
- `baseline`: `candidate_id=baseline`, candidate/config/evaluation SHA-256,
  `evaluation_split=sealed_holdout`, metrics (`case_count`, `verified_count`,
  `false_accept_count`, `regression_count`), non-empty evidence refs (ref +
  SHA-256 + byte length, unique) and human approval (`approver_type=human`,
  non-system/model/agent approver);
- `active_candidates`: zero to capacity entries, each with unique id (not
  `baseline`), `parent_id` in {baseline, active ids}, the same hash/split/metrics/
  evidence/approval fields; lineage must reach `baseline` without cycles; each
  candidate's sealed-holdout metrics must not regress against its parent
  (verified not lower, false accepts/regressions not higher);
- `rollback`: target `baseline` with matching candidate/evaluation hashes and
  human approval.

`seal_population_archive` validates and adds `archive_sha256` over
`PopulationArchiveV1\n` + canonical JSON; `validate_population_archive` checks
that hash and returns `PopulationArchiveRecordV1` with policy, baseline summary,
candidate/lineage/rollback summaries, capacity, checks and explicit claims:
`archive_applied=false`, `autonomous_evolution=false`, `self_scoring=false`,
`model_generated_code_executed=false`, `human_approval_declared=true`,
`human_approval_independently_attested=false`, `general_capability_claimed=false`;
plus limitations and no fixture/source paths.

## Fail-closed codes

`invalid_archive`, `invalid_baseline`, `invalid_candidate`, `population_too_large`,
`candidate_is_baseline`, `duplicate_candidate_id`, `missing_parent`,
`lineage_cycle`, `invalid_lineage`, `invalid_metrics`, `invalid_evaluation_split`,
`invalid_evidence_ref`, `duplicate_evidence_ref`, `missing_evidence_refs`,
`invalid_approval`, `human_approval_required`, `invalid_rollback`,
`rollback_target_mismatch`, `holdout_verified_regressed`, `false_accept_regressed`,
`holdout_regressions_increased`, `archive_hash_mismatch`, `policy_violation`.

## Honest scope

- Bounded archive validation only: no candidate execution, scoring, merging,
  deployment, rollback or branch/main mutation.
- Approvals, metrics, evidence refs and split labels are declared fields;
  evidence bytes/corpus identities are not independently checked here.
- Non-regression compares declared sealed-holdout metrics against the parent
  only; it does not prove general capability/causality/future performance.
- Self-scoring and train/eval contamination are prohibited by policy but not
  provable absent by this schema; human/CI review and sealed evaluation remain
  mandatory. Tests cover valid archive/hash/lineage, capacity/non-regression/
  lineage refusals, approval/rollback/tamper refusals.
