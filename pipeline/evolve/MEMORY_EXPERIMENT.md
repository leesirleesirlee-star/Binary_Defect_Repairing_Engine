# S3 memory-strategy experiment pre-registration (P1-7 follow-up, issue #325)

Owner: M2 evolve (implemented under project-owner lead direction); review M3/M4.

`pipeline/evolve/memory_experiment.py` validates a declared
`MemoryStrategyExperimentV1` before any cross-family multi-run/similarity
experiment:

- baseline strategy must remain `binary_only`; candidate must be a non-default
  memory strategy with its own snapshot hash;
- tuning and holdout families are slug lists; holdout needs at least two
  families, no duplicates and no overlap with tuning (`family_leakage`);
- baseline/candidate snapshot hashes must be distinct 64-hex;
- evaluation must be on `frozen_benchmark`, trials >= 2, allowed primary
  metric, min_improvement in (0,1], max_false_accept_rate in [0,1],
  `no_holdout_tuning=true`;
- decision policy keeps `default_strategy=binary_only` and requires human
  approval with no-go allowed;
- returns `MemoryStrategyExperimentRecordV1` with experiment hash, checks and
  explicit claims (`experiment_executed=false`, `memory_retrieved=false`,
  `memory_modified=false`, `s3_default_changed=false`,
  `binary_only_default_retained=true`, `general_capability_claimed=false`,
  `human_approval_required=true`) and limitations.

Fail-closed codes: `invalid_experiment`, `invalid_hypothesis`,
`invalid_strategies`, `invalid_families`, `family_leakage`,
`invalid_memory`, `invalid_evaluation`, `invalid_decision_policy`.

Honest scope: pre-registration only; no memory retrieval, experiment run,
benchmark evaluation, snapshot loading or model call; hashes/families/trials/
thresholds are declared inputs; binary-only remains the default and a
non-default memory strategy is only promotable after pre-registered
cross-family results and human go/no-go; no generalisation or capability claim;
no fixture/source paths.

Tests: `tests/evolve/test_memory_experiment.py` (valid record, strategy/
family/memory refusals, evaluation/decision-policy refusals and snapshot
comparison).

## Negative-transfer evaluation follow-up (P1-7, 2026-12-19)

pipeline/evolve/negative_transfer.py adds a deterministic, fail-closed
NegativeTransferEvalV1 validator. It binds experience/baseline hashes and ids,
requires distinct source/target domains, same budget, a frozen evaluation set,
an exact-match applicability policy with baseline fallback on mismatch, and
source+target cases. Unchecked applicability is forced to the baseline outcome.
Target-domain baseline-pass -> non-pass is classified NEGATIVE_TRANSFER
(checked before gains); target inconclusive -> INCONCLUSIVE; target gains ->
POSITIVE_TRANSFER; otherwise NO_EFFECT. Outputs explicit source/target
denominators and always promotion_authorized=false/human_review_required=true.

Boundaries: record validation/calculation only; no execution or evidence-byte
verification; promotion/rollback approval remains separate. P1-7 remains
research/open. Tests: tests/evolve/test_negative_transfer.py.
