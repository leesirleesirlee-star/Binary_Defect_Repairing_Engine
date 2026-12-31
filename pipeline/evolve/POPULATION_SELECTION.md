# S5 parent selection and offspring proposal (P2-2 follow-up, issue #332)

Owner: M2 evolve; review M3/M4.

`pipeline/evolve/population_selection.py` validates a declared
`PopulationSelectionV1` against a sealed `PopulationArchiveV1`:

- binds `archive_sha256` and validates the archive through
  `validate_population_archive`;
- parents must come from active archive candidates (baseline not selectable),
  be unique, and carry contiguous ranks 1..n (sorted deterministically);
- method must be `deterministic_rank` or `stochastic_seeded`; seed is a
  non-negative integer; `max_offspring` in 1..8;
- offspring are non-empty, bounded by `max_offspring`, unique new slug ids
  (cannot collide with active candidates or baseline), each with 1..2 unique
  parents drawn from the selected parents, a 64-hex mutation hash and status
  `proposed` only;
- returns `PopulationSelectionRecordV1` with selection/archive hashes, selected
  parents, offspring proposals, checks and explicit claims
  (`selection_proposed=true`, `offspring_proposed=true`,
  `offspring_evaluated=false`, `offspring_admitted_to_archive=false`,
  `candidate_executed=false`, `evolution_executed=false`,
  `general_capability_claimed=false`) plus limitations.

Fail-closed codes: `invalid_archive`, `invalid_selection`,
`archive_binding_mismatch`, `invalid_method`, `invalid_parents`,
`parent_not_active`, `invalid_ranks`, `invalid_offspring`,
`offspring_limit_exceeded`, `duplicate_offspring`,
`offspring_id_collision`, `unknown_parent`.

Honest scope: proposal validation only; no candidate is executed, scored,
evaluated, admitted, deployed or merged; archive state and branch/main are not
modified; parents, ranks, archive/mutation hashes and links are declared inputs;
proposed offspring carry no fitness, non-regression, safety or capability claim
and future admission still requires full archive/evaluation gates; no
fixture/source paths.

Tests: `tests/evolve/test_population_selection.py` (valid proposal, archive/
parent/rank refusals, offspring/limit/status refusals).
