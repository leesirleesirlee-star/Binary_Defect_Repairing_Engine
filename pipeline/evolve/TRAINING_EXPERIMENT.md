# S6 model-training pre-registration and data-isolation validator (P2-3, issue #333)

Owner: M2 `module:evolve`; approval pool M1/M3/M4/M5. Conditional research slice.

`pipeline/evolve/training_experiment.py` validates a `TrainingExperimentPlanV1`
before any training run. It never trains, downloads or modifies weights, executes
code, reads hidden labels or claims a training benefit.

## Validated plan

- `data_rights`: license, provenance SHA-256, `deduplicated=true`;
- `base_model`: name, revision, license, weights SHA-256;
- `toolchain`: name, version, compute description, non-negative integer seed;
- `splits`: `train`, `validation` (may be empty), `sealed_holdout` episode ids
  (slug, unique) and binary families (slug, unique); non-empty train/holdout;
  every episode id appears in exactly one split; holdout families disjoint from
  train+validation families;
- `holdout_policy`: `sealed=true`, `training_uses_holdout=false`,
  `enters_prompts_or_tuning=false`;
- `budget`: positive finite compute hours, positive integer max tokens,
  non-negative finite cost budget;
- `comparison`: baseline `base_model`, allowed primary metric (`verified_rate`,
  `repair_rate`, `localisation_top1`, `false_accept_rate`, `regression_rate`),
  `min_improvement` in (0,1], `max_false_accept_rate` in [0,1], `evaluate_on`
  `sealed_holdout`, `trials >= 2`;
- `decision_policy`: `human_go_no_go_required=true`, `no_go_allowed=true`.

## Record (`TrainingExperimentPlanRecordV1`)

- `plan_sha256` over `TrainingExperimentPlanV1\n` + canonical JSON;
- parsed data-rights/base-model/toolchain summary, per-split counts/families,
  holdout isolation facts, budget/comparison/decision policy;
- checks all true; claims `training_executed=false`,
  `model_weights_modified=false`, `holdout_training_used=false`,
  `general_capability_claimed=false`, `go_no_go_required=true`; limitations;
  no fixture/source paths.

## Fail-closed codes

`invalid_plan`, `invalid_data_rights`, `invalid_base_model`, `invalid_toolchain`,
`invalid_splits`, `episode_in_multiple_splits`, `holdout_family_leakage`,
`holdout_training_forbidden`, `invalid_sealed_policy`, `invalid_budget`,
`invalid_comparison`, `missing_baseline`, `invalid_decision_policy`.

## Honest scope

- Pre-registration validation only: no training, weight download/modification,
  data processing, evaluation, model call or hidden-label access.
- Data rights/provenance, base-model licence and split identities are declared,
  not independently verified against external corpora/licence registries.
- Success criteria compare a future trained model against the preserved base
  model; no improvement or general capability is claimed here. Any result needs
  the pre-registered sealed evaluation and documented human go/no-go.

## Tests

`tests/evolve/test_training_experiment.py` covers a valid plan/record/hash/
determinism, split/holdout isolation refusals (including holdout training and
family leakage), and all plan/refusal paths.
