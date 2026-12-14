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

Guest count -1 is comparison-specific (corrected after the PR #256 review; the
earlier blanket "schema rejection" explanation only applied to the Always /
Binary-only comparisons):

| comparison | argv guest | cwe125 guest | total guest delta | source of the -1 |
|---|---|---|---|---|
| Baseline -> Similarity 0.85 | 2 -> 1 | 1 -> 1 | -1 | cwe476 argv: read succeeded on repair attempt 1 (attempts 2 -> 1; second guest not needed); cwe125 unchanged |
| Always -> Similarity 0.85 | 1 -> 1 | 2 -> 1 | -1 | cwe125: attempt 1 schema/engine-rejected (validation_plan.0.expect), never reached guest; attempt 2 reached guest; argv unchanged |
| Binary-only -> Similarity 0.85 | 1 -> 1 | 2 -> 1 | -1 | same cwe125 schema rejection; argv unchanged |

So for Baseline -> Similarity, guest -1 is the resource consequence of the
argv first-attempt repair success (paired with attempts -1 and repair accepted
+1), not a schema rejection and not a memory-cost saving (tokens +5,071). For
Always/Binary-only -> Similarity, guest -1 is the cwe125 schema rejection
(attempts unchanged at 6, cwe125 attempts 2 with 1 guest), not a memory effect:
cwe125 remains localisation_miss in every arm. Attempts and guest verifications
are counted separately in all arms and comparisons; per-case
guest_verifications_delta / repair_attempts_delta are recorded in
s3.3-summary.json.

## Honest reading

- **Similarity gating at 0.85 did not show independent behavioural benefit** in
  this sample: the two cross-binary 0.857 hints (juliet-121/122) were injected,
  but their outcomes were unchanged versus binary_only/always (121 verified in
  all arms; 122 repair_rejected in all arms with the same oracle problem). The
  only behavioural gain remains the same-binary argv transfer (+1 top-1, +1
  repair accepted, negative transfer 0, guest unaffected by memory).
- **Guest -1 depends on the reference arm:** Baseline -> Similarity reflects
  the argv first-attempt repair success (attempts -1, guest 2 -> 1); Always /
  Binary-only -> Similarity reflect the cwe125 schema rejection before guest
  (attempts unchanged, cwe125 guest 2 -> 1). Neither is a memory-cost saving;
  guest/attempt counts are reported per comparison and per case.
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

## Post-merge audit fixes (S3.3.1, PR #256 review)

1. **Guest delta attribution per comparison** (see table above): the earlier
   statement attributed every guest -1 to the cwe125 schema rejection. That is
   true only for Always/Binary-only -> Similarity; Baseline -> Similarity loses
   one guest because argv repair succeeds on attempt 1 (2 attempts/2 guest ->
   1 attempt/1 guest). s3.3-summary.json now records per-case
   guest_verifications_delta / repair_attempts_delta in every comparison, and
   tests lock these deltas.
2. **Binary-only reference arm is now inside arm-consistency validation and
   comparisons.** s3.3-summary.json (regenerated with --skip-run; the gated arm
   and its manifest are unchanged, reuse_mode=skip-run) now has
   arm_consistency.arms = [baseline, always_hints, gated_hints, binary_only],
   arms.binary_only metrics, and comparison
   binary_only_vs_gated_hints (same as README: +0 top-1, +0 repair accepted,
   guest -1, tokens -12,723). Tests assert binary_only joins the consistency
   check and comparison.
3. **Reference provenance is hash-bound over BOTH summaries and per-case
   evidence, and auto-validated.**
   reference/provenance.json records for each historical reference summary:
   SHA-256, source path, source commit, source_verification (recorded_metadata),
   model, attempt limits, eval cases, used_in_comparisons, arm_dir and an
   evidence_files map. For every arm used in comparisons (baseline,
   always_hints, binary_only) evidence_files binds **summary.json plus all four
   cases/<case>/repair-result.json files** (5 files each) — the exact files
   _arm_metrics() reads for repair_attempts/guest_verifications. prior_binary_only
   is marked used_in_comparisons=false with empty evidence_files (variance
   reference only, not used in comparisons).
   The runner validates the manifest fail-closed before any comparison:
   kind/schema; every entry's metadata; summary-copy SHA-256; 40-hex source
   commit; source_verification declared recorded_metadata; model, limits, eval
   case set; summary localisation/repair case sets; for used arms the runtime
   arm dir must exist and every evidence_files entry must exist with matching
   SHA-256 (summary + per-case repair-result); baseline/always/binary_only must
   be marked used_in_comparisons and their S3 evidence / extra arm dir hashes
   must match. Tests tamper the summary, provenance metadata, a runtime
   repair-result file, delete a repair-result and tamper an arm-dir summary —
   all fail closed.
   In addition _arm_metrics() now fails closed: a summary that declares a
   repair case with a missing repair-result.json (or one without an attempts
   list, a mismatched case_id, or a declared guest_verifications that differs
   from the computed count) raises instead of silently counting 0 attempts.
   Current bindings (SHA-256 prefixes shown; full hashes in provenance.json):

   | reference | sha256 (prefix) | source commit | used in comparisons | evidence files |
   |---|---|---|---|---|
   | baseline | 33a01f58e1fb5400 | 436298a7bc (PR #254) | yes | summary + 4 repair-result |
   | always_hints | 7478c6a5f071bceb | 436298a7bc (PR #254) | yes | summary + 4 repair-result |
   | binary_only | 76c9f69278a76c41 | ddf568286a (PR #255) | yes | summary + 4 repair-result |
   | prior_binary_only | 86c3646929cd8b51 | ddf568286a (PR #255) | no (variance reference only) | none |

   **Source provenance boundary:** source_commit/source_path are recorded
   metadata in the manifest, not silently claimed as verified. The runner
   default reports source_verification.mode = "recorded_metadata_only". With
   --verify-source-commit (requires full git history), verify_source_provenance
   resolves each '<commit>:<source_path>' with git show and requires its
   SHA-256 to equal the recorded hash; the regenerated s3.3-summary.json was
   produced with --verify-source-commit, records mode="git_verified" and
   per-arm verified source records (baseline/always @ 436298a7bc, binary_only/
   prior @ ddf568286a), and controls.source_commit_verified=true. Without that
   flag the claim stays recorded metadata only. The test CI job checks out with
   shallow history (fetch-depth 1, and the workflow file is not modified in
   this PR): CI therefore exercises the recorded_metadata_only default and the
   fail-closed refusal when history is unavailable; the positive git_verified
   path was run locally with full history and is asserted whenever the recorded
   commits are resolvable.
   Scope caveat: baseline/always/binary_only are historical reference runs (not
   re-executed in S3.3); their summaries and per-case evidence are hash-bound
   and consistency-checked, but cross-run comparisons still carry run-to-run
   variance (which is exactly why no token-saving claim is made).
4. **--extra-reference-dir is no longer a silent no-op.** CLI validation now
   rejects --extra-reference-dir without --reference-provenance, rejects it
   without a matching --extra-reference NAME=FILE, and rejects
   --extra-reference without --reference-provenance; the reference block runs
   when any of the three arguments is present. Subprocess CLI regression tests
   cover all three refusals (non-zero exit with explicit messages).
5. **Coverage / limits unchanged:** the corpus' supported CWE-134/CWE-416 cases
   have call-site defects and are not blind-track-compatible; that needs the
   separate S3.4 call-site candidate-universe design (candidate types
   mem_access vs call_site, truth/contract/repair/compliance and per-class
   splits), not a filter tweak. Not claimed here.

## Files

- s3.3-summary.json: generated by the hardened S3.2 runner (track field
  S3.2-memory-gating, manifest policy similarity 0.85), with similarity/gating
  table, four-arm metrics, comparisons, arm consistency, controls.
- memory.json: training snapshot (4 episodes with fingerprints).
- arms/similarity-gated/: summary, run-manifest.json, log, per-case
  localisation/repair evidence, prompts/responses, accepted artifacts.
- reference/: baseline/always/binary-only/prior-binary-only arm summaries plus
  provenance.json (SHA-256/source commit/model/limits/eval-case bindings).
- Code: run_s3_2_experiment.py extended with reference-provenance validation and
  --extra-reference / --extra-reference-dir (hash-bound summary + per-case
  repair-result evidence, consistency-checked, per-case comparison),
  --verify-source-commit (optional local-Git source verification), CLI guards,
  and fail-closed _arm_metrics in experience_memory.py; tests in
  tests/test_s3_2_gating.py verify the 0.85 gate selection/budgets, guest-delta
  attribution, provenance/tamper rejection (summary + runtime repair-result +
  deleted evidence + git source), missing-evidence fail-closed, CLI arg guards
  and binary-only consistency; RFC section 14.
