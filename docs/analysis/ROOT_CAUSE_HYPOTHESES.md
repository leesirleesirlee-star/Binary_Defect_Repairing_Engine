# Unknown-vulnerability root-cause hypothesis review (P1-5, issue #323)

Owner: M4/M2 analysis research; review M1/M3/M4/M5. First P1-5 slice, main-based.

## Purpose

`pipeline/analyze/root_cause.py` is the first P1-5 research slice: an evidence-bound
root-cause hypothesis contract and reviewer for unknown-defect discovery. It keeps
hypothesis generation explicit and unverified: hypotheses are caller-supplied records
with evidence references and falsification conditions; the reviewer checks
provenance/references, tracks competing hypotheses/ambiguity and ranks candidates
heuristically. It never executes anything, reads hidden truth, confirms a root cause,
proposes an edit or emits a verified verdict.

## Contract

- `RootCauseSiteFactsV1`: binary SHA-256/byte length, site vaddr, site kind
  (call/branch/format/memory_access), mnemonic, op_str, lowercase instruction bytes,
  function start/end bounds containing the site/instruction, and
  `hidden_truth_used=false` (required).
- Evidence items: unique id, kind (site_instruction_fact, instruction_semantics,
  contract_criterion, control_flow_fact, crash_observation, sanitizer_observation,
  oracle_result, differential_observation, negative_test), source kind (static_fact,
  contract_binding, behaviour_observation, oracle_result), non-empty summary and
  artifact SHA-256 (64 lowercase hex).
- Hypotheses: unique id, mechanism (out_of_bounds_access, unbounded_copy,
  null_or_invalid_pointer, uncontrolled_format, integer_overflow, use_after_free,
  logic_error, unknown), matching site vaddr, non-empty supporting evidence ids,
  counter evidence ids (may be empty; disjoint from supporting), and non-empty unique
  falsification conditions.

## Review output (`RootCauseHypothesisReviewV1`)

- Per hypothesis: support/counter counts, static vs behavioural/oracle support counts,
  evidence tier (`static_only` | `behavioural_or_oracle`), assessment status
  (`static_hypothesis_only` | `behaviourally_supported_hypothesis` |
  `weakened_by_counter_evidence`), falsification conditions, mechanism open questions,
  and `verified=false`, `root_cause_confirmed=false`,
  `requires_independent_verification=true`.
- Deterministic ranking: no counter evidence first, then behavioural/oracle tier,
  higher support count, fewer counter items, then hypothesis id; explicitly documented
  as heuristic ordering, not proof.
- Ambiguity block: active ids (no counter), weakened ids, multiple-active flag and
  whether discriminating evidence is required.
- Explicit claims: `root_cause_confirmed=false`, `hypothesis_verified=false`,
  `candidate_executed=false`, `hidden_truth_used=false`, `edit_proposed=false`;
  limitations; no fixture/source paths.

## Fail-closed codes

`invalid_site_facts`, `hidden_truth_forbidden`, `invalid_evidence`,
`duplicate_evidence_id`, `no_hypotheses`, `invalid_hypothesis`, `unknown_mechanism`,
`site_mismatch`, `duplicate_hypothesis_id`, `unknown_evidence_reference`,
`contradictory_evidence_reference`, `missing_falsification_conditions`.

## Honest scope

- Research contract/reviewer only: no automatic hypothesis discovery from raw binary
  bytes and no behavioural/oracle experiment execution in this slice; those adapters
  build on P1-2 facts and P0 behaviour/oracle evidence later.
- Heuristic ranking over declared evidence tiers is not probabilistic confidence,
  causality or root-cause confirmation. Falsification conditions are declared but not
  executed or proven here.
- No hidden truth, no source/fixture paths, no host execution of untrusted binaries and
  no model-written verdicts; any eventual repair still requires capability/contract and
  independent two-proof verification.

## Tests

`tests/analysis/test_root_cause.py` covers ranking/assessment/ambiguity on the frozen
stack-overflow call site with static/contract/behavioural/counter evidence, single
active/static/unknown cases, determinism/no path leakage, and all validation refusals.

## Evidence-pack follow-up (same PR)

`pipeline/analyze/root_cause_pack.py` adds provenance-checked evidence
packing before hypothesis review:

- accepts `RootCauseEvidencePackV1` with case id, declared artifacts
  (`artifact_id`, `sha256`, `kind` in allowed source kinds), evidence entries
  in the existing `RootCauseEvidence` shape, and `policy.hidden_truth_used=false`;
- artifact ids must be unique with valid 64-hex hashes; evidence ids unique;
  evidence kind/source-kind pairs must match the allowed tier mapping (static/
  contract evidence cannot claim behavioural/oracle sources and vice versa);
- every evidence artifact hash must be declared in the pack, and at least one
  matching artifact must have `kind == source_kind` (`unknown_artifact`,
  `artifact_kind_mismatch`);
- returns `RootCauseEvidencePackRecordV1` with `pack_sha256`, normalized
  artifacts/evidence, tier counts, checks and explicit claims
  (`hidden_truth_used=false`, `artifact_bytes_read=false`,
  `candidate_executed=false`, `evidence_independently_verified=false`,
  `root_cause_confirmed=false`) plus limitations;
- `review_pack_with_hypotheses(pack, site_facts, hypotheses)` validates the
  pack and passes its normalized evidence to `review_root_cause_hypotheses`,
  propagating review refusal codes through `RootCausePackError`.

Fail-closed codes: `invalid_pack`, `invalid_policy`, `hidden_truth_forbidden`,
`invalid_artifacts`, `duplicate_artifact_id`, `invalid_evidence`,
`duplicate_evidence_id`, `source_kind_mismatch`, `unknown_artifact`,
`artifact_kind_mismatch`, plus propagated review codes.

Honest scope: provenance/pairing validation only; artifact bytes are not read;
hashes, summaries and source kinds are declared; evidence tiers are not proof
strength or root-cause confirmation; no execution, hidden truth, edit proposal
or verdict; reviewed hypotheses remain unverified candidates.

Tests: `tests/analysis/test_root_cause_pack.py`.

## Independent confirmation/falsification follow-up (P1-5, 2026-12-19)

pipeline/analyze/root_cause_confirmation.py adds a deterministic,
fail-closed RootCauseConfirmationV1 validator. It binds case/finding/hypothesis,
binary/root-cause-artifact/evidence-pack hashes, a minimal reproduction,
declared falsification checks (static/dynamic/symbolic/differential outcomes)
and an independent reproduction record (distinct reproducer, same minimal input
and observed exit/signal). Status is derived only: any falsified check or
not_reproduced => REFUTED; any not_run/inconclusive => UNCERTAIN; all
not_falsified + reproduced => CONFIRMED (bounded to declared scope).

Boundaries: validator only; it does not run fuzz/symbolic/dynamic tools, read
evidence bytes or hidden truth, execute a candidate, or produce a repair
verdict. root_cause_confirmed is not repair_verified; repair verification
remains separate. P1-5 remains research/open. Tests:
tests/analysis/test_root_cause_confirmation.py.
