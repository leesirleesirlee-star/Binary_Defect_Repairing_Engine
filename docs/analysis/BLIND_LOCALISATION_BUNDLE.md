# Frozen blind-localisation bundle and post-freeze scoring (P1-6 follow-up, issue #324)

Owner: M4 analysis (implemented under project-owner lead direction by M2); review M3 verifier.
First follow-up slice after the candidate universe; analysis module only.

`pipeline/analyze/blind_bundle.py` freezes a truth-free candidate table from an already
enumerated `SiteCandidateUniverseV1`, rejects hidden-truth fields before any prompt is
built, and scores a caller-supplied ranked site list against hidden truth only after
the bundle hash is frozen.

## API

- `build_blind_bundle(case_id, universe, *, max_candidates=512)`:
  - validates `SiteCandidateUniverseV1`, source SHA-256/length, policy
    `hidden_truth_used=false`, `no_all_executable_fallback=true`,
    `truncation_allowed=false`, claims `hidden_truth_used=false`;
  - recursively rejects hidden-truth keys (`truth`, `hidden_truth`, `is_defect`,
    `defect_site`, `label`, `expected`, `answer`, `ground_truth`) anywhere in the universe;
  - normalizes candidates to `{site_vaddr, site_kind, instruction_bytes}`, rejects invalid/
    duplicate entries and candidate-limit overflow, sorts deterministically;
  - returns `BlindLocalisationBundleV1` with `universe_source` and `bundle_sha256` over
    `BlindLocalisationBundleV1\n` + canonical JSON.
- `validate_blind_bundle(bundle)`: verifies keys/schema, hash, candidate table uniqueness/
  validity and returns `BlindLocalisationBundleRecordV1` with checks and claims
  (`model_called=false`, `hidden_truth_used=false`, `localisation_claimed=false`,
  `repair_verified=false`) and limitations.
- `score_blind_localisation(bundle, output, hidden_truth)`:
  - validates frozen bundle; `output={"ranked_sites": [...]}` must contain unique known
    candidate addresses; `hidden_truth={"site_vaddr": ...}` is used only for scoring;
  - computes `truth_in_candidates`, 1-based `truth_rank` (or null), `top1`, `top3`,
    `localised`, output hash, checks and claims (`model_called=false`,
    `truth_used_in_prompt=false`, `truth_used_for_scoring=true`,
    `localisation_result_computed=true`, `repair_verified=false`,
    `general_capability_claimed=false`) plus limitations.

## Fail-closed codes

`invalid_bundle`, `invalid_universe`, `hidden_truth_in_candidates`, `hidden_truth_used`,
`invalid_candidate`, `duplicate_candidate`, `candidate_limit_exceeded`,
`bundle_hash_mismatch`, `invalid_output`, `unknown_output_site`, `duplicate_output_site`,
`invalid_hidden_truth`.

## Honest scope

- No model call, prompt execution, ELF execution, repair candidate or verified repair.
- Candidate table and universe hash are declared inputs, not re-derived from ELF bytes here.
- Freezing blocks truth injection into the prompt table but does not prove how an external
  ranked list was produced or that hidden truth stayed out of external prompts/memory/tuning.
- Scores are limited to the supplied candidate table; truth outside the table can never be
  localised and must be interpreted with that context. No generalisation claim.

## Tests

`tests/analysis/test_blind_bundle.py` covers frozen bundle/hash/truth-free checks, truth
injection and universe refusals, post-freeze top-1/top-2/miss/outside-table scoring and
all bundle/output/truth refusals.
