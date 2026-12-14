# S3.3 similarity-gate experiment: high-similarity, different-binary pairs (2026-12-14)

Question from the S3.2 review: does similarity gating have independent value
beyond the conservative binary_only gate? S3.3 runs the hardened S3.2 runner
with --hint-policy similarity --min-similarity 0.85 (fresh arm, bound by
run-manifest, all guards active) on the same 4 held-out cases and compares four
arms:

- Baseline (no memory, S3.1 evidence)
- Always-hints (all retrieved episodes, S3.1 evidence)
- Binary-only gate (only same binary_sha256, S3.2 evidence)
- Similarity >= 0.85 gate (new run; admits argv 1.0, juliet-121 fscanf 0.857,
  juliet-122 fscanf 0.857; excludes juliet-125 fscanf 0.833)

The two 0.857 pairs are genuinely different binaries (fgets vs fscanf builds)
with the same defect class: they are the high-similarity, different-binary
pairs the review asked for. Note the corpus also has CWE-134/CWE-416 supported
cases (different binaries/classes), but their defect sites are call
instructions, not memory-access candidates, so they need a candidate-universe
extension before they can serve as blind-track held-out cases; this experiment
therefore uses only the existing 4 held-out cases and does not claim
different-defect-class coverage. One run per arm, n=4, single model; no sealed
holdout.

## Gate decisions (similarity policy, min_similarity 0.85, k=1, per-prompt budget 3,000)

| held-out case | retrieved episode | similarity | binary_only | similarity>=0.85 | hints chars loc / repair |
|---|---|---|---|---|---|
| cwe476 argv | cwe476 stderr (same binary) | 1.000 | inject | inject | 1,762 / 2,635 |
| juliet-121 fscanf | juliet-121 fgets (different binary) | 0.857 | gated out | inject | 1,710 / 2,480 |
| juliet-122 fscanf | juliet-122 fgets (different binary) | 0.857 | gated out | inject | 1,702 / 1,762 |
| juliet-125 fscanf | juliet-125 fgets (different binary) | 0.833 | gated out | gated out | 0 / 0 |

Total injected hint chars: baseline 0; binary_only 4,397 (1 case); similarity
>= 0.85 12,051 (3 cases); always 15,051 (4 cases).

## Four-arm results (same held-out cases)

| arm | top-1 | top-3 | repair accepted | attempts | guest | tokens loc + repair = total |
|---|---|---|---|---|---|---|
| Baseline (S3.1) | 2/4 | 4/4 | 1/4 | 7 | 6 | 36,374 + 66,317 = 102,691 |
| Always-hints (S3.1) | 3/4 | 4/4 | 2/4 | 6 | 6 | 42,102 + 74,195 = 116,297 |
| Binary-only gate (S3.2) | 3/4 | 4/4 | 2/4 | 6 | 6 | 64,829 + 55,656 = 120,485 |
| **Similarity >= 0.85 (S3.3, new run)** | **3/4** | **4/4** | **2/4** | **6** | **5** | 48,415 + 59,347 = **107,762** |

Comparisons:

| comparison | delta top-1 | delta repair accepted | delta attempts | delta guest | delta tokens | negative transfer |
|---|---|---|---|---|---|---|
| Baseline -> Similarity 0.85 | +1 | +1 (+25 pts) | -1 | -1 | +5,071 (+4.9 %) | 0 |
| Binary-only -> Similarity 0.85 | 0 | 0 | 0 | -1 | -12,723 (-10.6 %) | 0 |
| Always -> Similarity 0.85 | 0 | 0 | 0 | -1 | -8,535 (-7.3 %) | 0 |

Transfer (Baseline -> Similarity 0.85): changed top-1 only for cwe476 argv
(store 0x401206 -> truth load 0x4011f6; repair rejected 2 attempts -> verified
on attempt 1). Per-case similarity arm tokens: argv 21,918 + 12,308 = 34,226;
juliet-121 fscanf 8,789 + 9,080 = 17,869; juliet-122 fscanf 10,949 + 25,889 =
36,838; juliet-125 fscanf 6,759 + 12,070 = 18,829 (no hints, gated out).

Guest count -1 explained: in juliet-125 fscanf attempt 1 the authored artifact
was rejected at schema/engine validation (validation_plan.0.expect) and never
reached the guest; attempt 2 reached guest. So this arm has 6 attempts / 5
guest verifications, while attempts and guest are counted separately (the
schema rejection is not a memory effect and not a lost oracle check; the
125 repair was already a localisation_miss in every arm).

## Honest reading

- **Similarity gating at 0.85 did not show independent behavioural benefit** in
  this sample: the two cross-binary 0.857 hints (juliet-121/122) were injected,
  but their outcomes were unchanged versus binary_only/always (121 verified in
  all arms; 122 repair_rejected in all arms with the same oracle problem). The
  only behavioural gain remains the same-binary argv transfer (+1 top-1, +1
  repair accepted, negative transfer 0, guest unaffected by memory).
- **Guest -1 is a schema-rejection artefact, not a memory gain**; it is
  reported explicitly and validates the attempts/guest separation on a real
  arm.
- **Token cost remains variance-dominated:** four arms on the same cases span
  102,691-120,485 tokens (and two earlier binary-only runs differed by 24,415
  tokens with identical outcomes). No token-saving claim is made; the
  deterministic difference between similarity 0.85 and binary_only is which
  hints are injected (12,051 vs 4,397 chars; 121/122 hints add 7,654 chars
  without an observed outcome change).
- **Limits:** n=4 held-out, one model, one run per arm, no sealed holdout; only
  two cross-binary high-similarity pairs (0.857) and no different-defect-class
  training episodes; different-defect-class high-similarity pairs require new
  blind-track-compatible cases (CWE-134/CWE-416 need a call-site candidate
  universe extension) and/or training episodes for those classes. Not claimed.
- **Recommendation:** keep binary_only as the conservative default; similarity
  gating needs more high-similarity, different-binary pairs across defect
  classes and multi-run variance estimates before it can be credited as
  independent value.

## Controls

- Same held-out case set (4), same model (deepseek-flash), same runner and
  attempt limits (2/2); run-manifest binds eval cases, policy, min similarity
  0.85, budget 3,000, memory k=1, memory SHA-256 4330e0df...58...37bc, 4
  episodes; arm-consistency and S3 evidence controls validated before
  comparison.
- Training memory rebuilt from S2 evidence only (4 training cases); held-out
  cases never in memory; validate_memory_snapshot enforced.
- Same per-prompt hint budget (3,000 each) as S3.2; hints gated before top-k.
- Reference summaries copied from S3/S3.2 evidence (baseline, always,
  binary-only, prior binary-only run); similarity arm is a fresh run.

## Files

- s3.3-summary.json: generated by the hardened S3.2 runner (track field
  S3.2-memory-gating, manifest policy similarity 0.85), with similarity/gating
  table, four-arm metrics, comparisons, arm consistency, controls.
- memory.json: training snapshot (4 episodes with fingerprints).
- arms/similarity-gated/: summary, run-manifest.json, log, per-case
  localisation/repair evidence, prompts/responses, accepted artifacts.
- reference/: baseline/always/binary-only/prior-binary-only arm summaries.
- Code: no new tool code beyond S3.2 (same runner); test addition in
  tests/test_s3_2_gating.py verifies the 0.85 gate selection and hint budgets;
  RFC section 14.
