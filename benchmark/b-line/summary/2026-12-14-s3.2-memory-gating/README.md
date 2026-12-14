# S3.2 memory gating: structural similarity + hint gate + budget (2026-12-14)

S3.1 showed that only the same-binary cross-contract transfer (cwe476 argv
<- stderr) changed localisation/repair; the three cross-program hints had high
structural similarity but did not change outcomes and only increased tokens.
S3.2 adds:

- **Structural instruction/operand-pattern fingerprint** per case (token-set
  Jaccard over candidate mem_access / operand-map names / index-base registers,
  criteria parameter names and target function). This is a shallow structural
  fingerprint of public bundle fields, **not** deep instruction-sequence or
  operand-semantics similarity. Stored on training episodes; retrieval score =
  base feature score (same binary +3, class +2, cwe +1, function +1) + 3 x
  similarity. Training episodes are labelled memory (historical truth/verified
  strategies); held-out cases never enter memory.
- **Hint gating before top-k**: policy filter (binary_only = same
  binary_sha256; or similarity >= threshold) is applied to ALL eligible
  candidates inside retrieve_for_case before sorting/truncating to k. A
  lower-ranked but policy-qualified episode is no longer hidden by an
  unqualified top-1.
- **Per-prompt hint budget**: localiser and repair prompts are each limited to
  hint_budget_chars (3,000) independently; this is NOT a shared per-case total.
  Payload trimming keeps valid JSON; if it cannot fit, hints are skipped.
- **Run manifest + reuse guard**: the gated arm writes run-manifest.json with
  eval cases, model, hint policy, min similarity, hint budget, memory k,
  attempt limits, memory SHA-256 and episode count. --skip-run refuses to reuse
  arms/gated unless every manifest field matches the current config, and
  refuses if the manifest is missing.
- **Arm consistency guard**: before any comparison, baseline/always/gated
  summaries must each cover exactly the eval case set (localisation + repair),
  and their recorded model/attempt limits must match; the S3 evidence controls
  (case set, model, limits) are checked too.
- The gated arm was re-run fresh on the same 4 held-out cases with the same
  runner/model/attempt limits (2/2); baseline and always-hints arms are the
  S3.1 evidence runs (same model/runner/limits; different run time).

## Similarity and gate decisions (public bundle features only)

| held-out case | top-1 retrieved episode | base score | similarity | score | binary_only / >=0.90 | hints injected? | hint chars (loc / repair) |
|---|---|---|---|---|---|---|---|
| cwe476-null-deref-argv-01 | cwe476 stderr (accepted) | 7 | 1.000 | 10.000 | inject (same_binary) | yes | 1,762 / 2,635 |
| juliet-cwe121 fscanf | juliet-121 fgets (accepted) | 3 | 0.857 | 5.571 | gated out | no | 0 / 0 |
| juliet-cwe122 fscanf | juliet-122 fgets (repair rejected) | 3 | 0.857 | 5.571 | gated out | no | 0 / 0 |
| juliet-cwe125 fscanf | juliet-125 fgets (localisation miss) | 3 | 0.833 | 5.500 | gated out | no | 0 / 0 |

The similarity distribution separates the same-binary pair (1.0) from the
cross-program pairs (0.833-0.857): both binary_only and similarity >= 0.90
select exactly the argv episode on this sample. A similarity threshold of 0.85
would also inject the two 0.857 cross-program hints that S3.1 showed did not
change outcomes, so the evidence-driven gate uses binary_only (or >= 0.90).
With always-hints the four cases carry 15,051 hint chars (6,644 loc + 8,407
repair); gating injects only 4,397 chars (argv) and deterministically removes
10,654 hint chars from the three gated-out cases.

## Three-arm table (same held-out cases: cwe476 argv, juliet-121/122/125 fscanf)

| arm | top-1 | top-3 | repair accepted | repair attempts | guest verifications | tokens loc + repair = total |
|---|---|---|---|---|---|---|
| Baseline (no memory, S3.1 evidence) | 2/4 | 4/4 | 1/4 | 7 | 6 | 36,374 + 66,317 = 102,691 |
| Always-hints (S3.1 evidence) | 3/4 | 4/4 | 2/4 | 6 | 6 | 42,102 + 74,195 = 116,297 |
| **Gated-hints (hardened fresh run)** | **3/4** | **4/4** | **2/4** | **6** | **6** | 64,829 + 55,656 = **120,485** |

Comparisons (this fresh gated run):

| comparison | delta top-1 | delta repair accepted | delta attempts | delta guest | delta tokens | negative transfer |
|---|---|---|---|---|---|---|
| Baseline -> Gated | +1 | +1 (+25 pts) | -1 | 0 | +17,794 (+17.3 %) | 0 |
| Baseline -> Always | +1 | +1 (+25 pts) | -1 | 0 | +13,606 (+13.2 %) | 0 |
| Always -> Gated | 0 | 0 | 0 | 0 | +4,188 (+3.6 %) | 0 |

Transfer (Baseline -> Gated): changed top-1 only for cwe476
null-deref-argv-01 (store 0x401206 -> truth load 0x4011f6); that case went from
repair rejected (2 attempts / 2 guest) to verified on attempt 1 (1 attempt /
1 guest). Per-case gated tokens (fresh run): argv 30,582 + 7,502 = 38,084;
juliet-121 fscanf 8,001 + 10,075 = 18,076; juliet-122 fscanf 18,415 + 15,733 =
34,148; juliet-125 fscanf 7,831 + 22,346 = 30,177.

## Run-to-run variance: the token-saving claim does NOT replicate

The previous gated run (same config, pre-hardening code, kept in
reference/prior-gated-run-summary.json) had identical behavioural outcomes
(top-1 3/4, repair 2/4, 6 attempts, 6 guest) but 96,070 tokens: -6,621 vs
baseline and -20,227 vs always-hints. The hardened fresh run with the same
config produced 120,485 tokens: +17,794 vs baseline and +4,188 vs always-hints.
The two gated runs differ by 24,415 tokens with identical outcomes.

Honest reading:

- **Behavioural gain replicated:** both gated runs keep the S3.1 gain (+1 top-1,
  +1 accepted repair, 6 guest verifications, negative transfer 0), concentrated
  in the same-binary argv case.
- **Token cost effect is NOT established:** the sign of the token delta flipped
  between two runs of the same config; output-side model variance dominates the
  deterministic hint-input reduction (10,654 chars removed by gating). We make
  no token-saving claim at n=4 with one run per arm; multiple runs/seeds or more
  cases would be needed to estimate token cost reliably.
- Only the same-binary case receives hints; three cross-program cases are gated
  out and remain unchanged (two top-1 misses and one rejected repair stay).
  No cross-program generalisation claim.
- n=4 held-out, one model, no sealed holdout; binary_only and >=0.90 similarity
  are not separately identifiable on this sample.

## Review fixes (S3.2.1)

1. **Gate before top-k truncation (P1).** retrieve_for_case now accepts
   gate_policy/min_similarity and applies the policy filter to all eligible
   candidates before sorting/truncating to k; the runner passes
   gate_policy=args.hint_policy and no longer gates after fetching. Retrieval
   records pre_gate_topk, eligible_total and gate details. Regression test
   constructs episode A (higher score, not same-binary) and episode B (lower
   score, same-binary) with k=1: the old order would drop A and inject nothing;
   the new order keeps and selects B; similarity policy selects A; no qualified
   candidate -> gated_out:no_same_binary.
2. **Run manifest + --skip-run validation (P2).** Fresh runs write
   arms/gated/run-manifest.json before executing; --skip-run refuses a missing
   manifest or any mismatch in eval_cases, model, hint_policy, min_similarity,
   hint_budget, memory_k, attempt limits, memory_sha256 or episode count.
   Verified: matching --skip-run reused the arm and recomputed the same summary
   (reuse_mode=skip-run); --hint-policy similarity was refused with the exact
   mismatch; an old arm without a manifest was refused. Tests cover every
   manifest field.
3. **Three-arm consistency validation (P3).** Before comparison, all three
   summaries must have identical localisation and repair case sets equal to the
   eval cases; recorded model and attempt limits must match; S3 evidence
   controls (case set/model/limits) are checked as well. Tests cover missing,
   extra and duplicate cases, repair-set mismatch, model mismatch and limit
   mismatch.
4. **Budget scope clarified.** --hint-budget is per-prompt (localiser and
   repair each); CLI help, runner, summary policy and this README say so
   explicitly. One injected case used 1,762 + 2,635 = 4,397 chars total.
5. **Wording.** Fingerprint/similarity is described as structural
   instruction/operand-pattern similarity (shallow token-set Jaccard), not deep
   semantic similarity; training episodes are described as labelled memory
   (historical truth/verified strategies), strictly separated from held-out
   cases.

## Controls

- Memory rebuilt from the S2 training evidence only; train cases = 4, held-out
  cases never in memory; validate_memory_snapshot enforced (fail closed).
- Similarity and gate decisions use only public bundle features (no hidden
  truth); the held-out ground truth is still read only by the evaluator.
- Hint budget: recorded chars 1,762 (localiser) / 2,635 (repair) for the one
  injected case, each <= 3,000; gated-out cases 0; budget trimming keeps valid
  JSON and skips the hint entirely when it cannot fit (tests).
- Baseline/always arms from the S3.1 evidence run; gated arm fresh run bound by
  run-manifest (memory SHA-256 4330e0df...58...37bc, episodes 4).
- Same model, same runner, same attempt limits (2/2), same held-out case set;
  case sets cross-checked before comparison.

## Files

- s3.2-summary.json: manifest, policy (per-prompt budget, gate-before-topk),
  similarity/gating table with pre/post gate, three-arm metrics, comparisons,
  arm consistency, controls.
- memory.json: rebuilt training snapshot (4 episodes with public fingerprints).
- arms/gated/: gated-arm summary, run-manifest.json, log, per-case
  localisation/repair evidence, prompts/responses, accepted artifacts.
- reference/: baseline and always-hints arm summaries (S3.1 evidence), plus
  prior-gated-run-summary.json (previous gated run used for the variance note).
- Code: experience_memory.py (fingerprint, similarity, pre-gate retrieval, hint
  budget), run_blind_track.py (--hint-policy, --min-similarity, --hint-budget,
  policy in retrieval, model/attempt metadata), run_s3_2_experiment.py
  (manifest, skip-run guard, arm consistency, summary); tests
  tests/test_s3_2_gating.py (8 host tests) + S3/S2 regressions.
