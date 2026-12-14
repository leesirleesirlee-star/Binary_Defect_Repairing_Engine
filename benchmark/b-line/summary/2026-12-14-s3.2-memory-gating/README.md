# S3.2 memory gating: instruction/operand similarity + token budget (2026-12-14)

S3.1 showed that only the same-binary cross-contract transfer (cwe476 argv
<- stderr) changed localisation/repair; the three cross-program hints had high
instruction/operand similarity but did not change outcomes and only increased
tokens (always-hints arm +13.2 % vs baseline). S3.2 adds:

- **Instruction/operand-pattern similarity**: a public fingerprint per case
  (Jaccard over candidate mem_access/operand-map names/index-base registers,
  criteria parameter names and target function) stored per training episode;
  retrieval score = base feature score (same binary +3, class +2, cwe +1,
  function +1) + 3 x similarity.
- **Hint gating (confidence/profit policy)** at load/retrieval time:
  binary_only (inject only episodes sharing binary_sha256) or similarity
  (inject only episodes with similarity >= threshold); default S3.2 policy
  binary_only with min_similarity 0.90, k=1, hint budget 3000 chars.
- **Hint budget**: hint payloads are trimmed to budget_chars while staying
  valid JSON; if they cannot fit, hints are skipped (None). Measured hint chars
  are recorded per case.
- The gated arm was re-run on the same 4 held-out cases with the same runner,
  model and attempt limits (2/2); baseline and always-hints arms are the S3.1
  evidence runs (same model/runner/limits; different run time).

## Similarity and gate decisions (public bundle features only)

| held-out case | top-1 retrieved episode | base score | similarity | score | binary_only gate | similarity>=0.90 gate | hints injected? | hint chars (loc / repair) |
|---|---|---|---|---|---|---|---|---|
| cwe476-null-deref-argv-01 | cwe476 stderr (accepted) | 7 | 1.000 | 10.000 | inject (same_binary) | inject | yes | 1,762 / 2,635 |
| juliet-cwe121 fscanf | juliet-121 fgets (accepted) | 3 | 0.857 | 5.571 | gated out (no same binary) | gated out | no | 0 / 0 |
| juliet-cwe122 fscanf | juliet-122 fgets (repair rejected) | 3 | 0.857 | 5.571 | gated out | gated out | no | 0 / 0 |
| juliet-cwe125 fscanf | juliet-125 fgets (localisation miss) | 3 | 0.833 | 5.500 | gated out | gated out | no | 0 / 0 |

The similarity distribution separates the same-binary pair (1.0) from the
cross-program pairs (0.833-0.857): both binary_only and similarity >= 0.90
select exactly the same episode on this sample. A similarity threshold of 0.85
would also inject the two 0.857 cross-program hints that S3.1 showed did not
change outcomes, so the evidence-driven gate uses binary_only (or >= 0.90).

## Three-arm table (same held-out cases: cwe476 argv, juliet-121/122/125 fscanf)

| arm | top-1 | top-3 | repair accepted | repair attempts | guest verifications | tokens loc + repair = total |
|---|---|---|---|---|---|---|
| Baseline (no memory, S3.1) | 2/4 | 4/4 | 1/4 | 7 | 6 | 36,374 + 66,317 = 102,691 |
| Always-hints (S3.1) | 3/4 | 4/4 | 2/4 | 6 | 6 | 42,102 + 74,195 = 116,297 |
| **Gated-hints (S3.2, new run)** | **3/4** | **4/4** | **2/4** | **6** | **6** | 38,522 + 57,548 = **96,070** |

Comparisons:

| comparison | delta top-1 | delta repair accepted | delta attempts | delta guest | delta tokens | negative transfer |
|---|---|---|---|---|---|---|
| Baseline -> Gated | +1 | +1 (+25 pts) | -1 | 0 | **-6,621 (-6.4 %)** | 0 |
| Baseline -> Always | +1 | +1 (+25 pts) | -1 | 0 | +13,606 (+13.2 %) | 0 |
| Always -> Gated | 0 | 0 | 0 | 0 | **-20,227 (-17.4 %)** | 0 |

Transfer (Baseline -> Gated): changed top-1 only for cwe476
null-deref-argv-01 (store 0x401206 -> truth load 0x4011f6); that case went from
repair rejected (2 attempts / 2 guest) to verified on attempt 1 (1 attempt /
1 guest). Per-case gated tokens: argv 11,556 + 7,417 = 18,973 (baseline 28,710);
juliet-121 fscanf 8,373 + 8,961 = 17,334 (baseline 14,801); juliet-122 fscanf
12,487 + 25,238 = 37,725 (baseline 40,707); juliet-125 fscanf 6,106 + 15,932
= 22,038 (baseline 18,473).

Honest reading:

- Gated memory keeps the S3.1 behavioural gain (+1 top-1, +1 accepted repair,
  same guest cost 6, negative transfer 0) while reducing tokens vs both
  baseline (-6,621 in this sample) and always-hints (-20,227). The always ->
  gated token reduction is the gating effect plus run-to-run model variance
  (the two arms are separate model runs; the non-argv cases receive no hints so
  their prompts are identical in content to the baseline prompt, yet their
  token counts differ slightly across runs). The deterministic parts are the
  gate decisions, hint chars (0 for gated-out cases) and outcomes.
- Only the same-binary case receives hints; three cross-program cases are
  gated out and remain unchanged (2/4 top-1 misses on those stay misses; CWE-122
  repair still rejected). This is not a cross-program generalisation result.
- n=4 held-out cases, one model, one sample per arm, no sealed holdout; the
  similarity threshold cannot be separately identified from the binary gate on
  this sample (both select only argv). More cross-program pairs with similarity
  in 0.90-1.0 would be needed to test similarity gating alone.

## Controls

- Memory rebuilt from the S2 training evidence only; train cases = 4, held-out
  cases never in memory; validate_memory_snapshot enforced (fail closed).
- Similarity and gate decisions use only public bundle features (no hidden
  truth); the held-out ground truth is still read only by the evaluator.
- Hint budget: recorded chars 1,762 (localiser) / 2,635 (repair) for the one
  injected case, both <= 3,000; budget trimming keeps valid JSON and skips the
  hint entirely when it cannot fit (tests).
- Baseline/always arms from the S3.1 evidence run; gated arm run fresh in this
  experiment. Same model, same runner, same attempt limits (2/2).

## Files

- s3.2-summary.json: policy, similarity/gating table, three-arm metrics,
  comparisons, controls.
- memory.json: rebuilt training snapshot (4 episodes with public fingerprints).
- arms/gated/: gated-arm summary, log, per-case localisation/repair evidence,
  prompts/responses, accepted artifacts.
- reference/: baseline and always-hints arm summaries (from S3.1 evidence).
- Code: experience_memory.py (fingerprint, pattern_similarity, hint budget,
  select_hint_episodes), run_blind_track.py (--hint-policy, --min-similarity,
  --hint-budget, gate metadata), run_s3_2_experiment.py; tests
  tests/test_s3_2_gating.py (5 host tests) + S3/S2 regressions.
