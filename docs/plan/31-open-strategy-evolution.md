# 31 — Open Strategy Evolution (S0 RFC + S1 v0 result)

Status: accepted direction (2026-12-14); S1 v0 implemented as an experiment.
Owner: infra track (reviewed by M1–M5 seats; no core verify/repair change).

> **Retirement note (2026-12-18, #354 / #283-A):** scripts/gui_live_repair.py is now a retired shim that always returns legacy_gui_live_repair_retired (exit 3); the former independent live driver is retained only at tests/legacy/gui_live_repair_reference.py with explicit BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR=1 opt-in. Production repair must use RepairJobV1 through the unified Jobs Service. Historical descriptions below describe the pre-retirement state; removal of /api/pipeline/live and GUI capability/evidence integration are tracked in #355.

## 1. Where the project is, and what this RFC changes

The delivered system is **L2** in the agreed ladder:

| Level | Capability | State before this RFC |
|---|---|---|
| L0 | deterministic automation (locate, patch, run, judge) | yes |
| L1 | AI authors a repair plan per live run | yes (7 live cases) |
| L2 | cross-run experience: mechanism ledger + gate | yes (4 classes) |
| L3 | AI composes **new** strategies, not just picks from a closed set | **this RFC, v0** |
| L4 | agent modifies its own tools/prompts/code with promotion gate | later (S4) |
| L5 | model weight training (SFT/DPO/LoRA) | later (S6, data-gated) |

The legacy dispatcher in scripts/gui_live_repair.py enumerates exactly three
reject mechanisms (error_branch, continue_stdout, continue). AI authors only
the predicate; the strategy choice is a menu. This RFC introduces a
**declarative Strategy Artifact** the model authors end to end from generic
atoms, executed by a deterministic engine; the closed-set mention stays as a
baseline for comparison.

## 2. Non-negotiable red lines

1. The 8 frozen cases and the 30 historical live runs stay intact; new tracks
   are additive and separately reported.
2. AI may create strategies, **never** bypass deterministic execution or the
   independent oracle; the verdict is written only by the verifier/case oracle.
3. AI may produce candidate versions of its own capabilities (S4) but may not
   modify the official evaluation system (verifier, oracle, hidden tests,
   ruleset, module registry) or self-promote: promotion stays a reviewed PR.
4. No hardcoded special-casing of known test inputs may manufacture a verified
   result; anti-overfit checks are part of the acceptance protocol.

## 3. Separation of powers

- **AI (model)** authors the Strategy Artifact: predicate-IR, composed reject
  plan, validation plan, expected invariants, provenance.
- **Deterministic engine** (benchmark/b-line/tools/strategy_engine.py)
  validates schema+semantics, lowers predicate-IR with the audited lowerer,
  assembles the stub with the audited asm64 assembler, injects it into a zero
  cave (or appends executable space when none), patches the site, writes the
  candidate and a re-derivable manifest.
- **Guest** (Lima aarch64 + qemu-x86_64) executes original and candidate.
- **Frozen case oracle** compares observations with the contract and writes the
  verdict. The model has no way to write it; forbidden keys are rejected by
  schema validation.
- **Humans** review promotion to main (PR + CI + code owners).

## 4. Strategy Artifact v0

JSON document validated by strategy_engine.validate_artifact:

    schema_version, strategy_id, strategy_version,
    preconditions {defect_class, ...},
    guard {site: "defect_site", predicate_ir: <predicate-IR object>},
    reject_plan [ atoms... ],
    patch_intent {kind: "instruction_guard"},
    validation_plan [ ... ], expected_invariants [ ... ],
    provenance {author: "model", model, prompt_sha256, response_sha256}

Atoms (generic primitives; strategies are compositions; the engine interprets
them and the core dispatcher is unchanged):

| atom | meaning |
|---|---|
| write_stream {fd: 1 or 2, message_ref: "contract.reject_message"} | write the frozen contract diagnostic bytes to stdout/stderr |
| skip_site | branch to the instruction after the guarded one |
| branch_error_block | branch to the program's frozen error block (reject.skip_target) |
| exit {code 0..255} | exit_group with a status code |

Rules: 1..8 atoms; the last atom must be terminal (skip_site,
branch_error_block, exit); write_stream only before a terminal; unknown
actions/fields fail closed; provenance.author must be "model"; forbidden keys
(verdict, oracle, expected_candidate, overrides) are rejected; predicate must
be valid predicate-IR; preconditions.defect_class must match the fixture.
Legacy modes are exactly four special compositions:

    continue        = [skip_site]
    continue_stdout = [write_stream(fd=1), skip_site]
    error_branch    = [branch_error_block]
    terminate       = [write_stream(fd=2), exit(1)]

New in v0 (not expressible by the legacy enum): any other composition, e.g.
[write_stream(fd=2), branch_error_block].

## 5. S1 experiment (executed 2026-12-14)

Case: benchmark/b-line/cases/cwe476-null-deref-stderr-01 — same frozen CWE-476
binary/site, contract demands on argv[1]=="null": stdout "NULL-GUARDED\n",
stderr "NULL-CHECK: skipped\n", exit 0. No legacy mode produces stderr + error
block, so the old closed set cannot pass.

Command:

    python benchmark/b-line/tools/run_open_strategy.py --case-id cwe476-null-deref-stderr-01

Result (run var/open-strategy/cwe476-null-deref-stderr-01-6c050bb1; evidence in
benchmark/b-line/summary/2026-12-14-open-strategy/):

- model: deepseek-flash; 1 live authoring call (2,087 tokens), 14.0 s wall;
- authored strategy: "null-deref-load-guard-stderr-errorblock", predicate
  destination != 0, atoms [write_stream(fd=2), branch_error_block],
  3-experiment validation plan, invariants, provenance bound to prompt/response
  sha256 by the runner;
- engine: candidate 1a2a9b74..., zero-cave stub 90 bytes at 0x405000;
- guest + frozen oracle: **verified** (verdict sha256 6a75984a...);
- legacy closed set on the same case (same predicate, four modes):
  error_branch rejected (stderr empty), continue_stdout rejected (candidate
  SIGSEGV, exit -11), continue rejected (-11), terminate rejected (exit 1).

This is the first L3-type evidence: a strategy that was not registered anywhere
was authored by AI, compiled by the unchanged deterministic engine, executed on
the guest and independently verified. The atom vocabulary is finite; this is
**composed strategy creation**, not invention of new low-level primitives.

## 6. Evaluation protocol (for all later stages)

- Two tracks: **Frozen** (fixed defect site; measures repair capability) and
  **Blind** (no defect site given; measures localization+repair, S2).
- Splits by program/family, never by random compile variants of the same
  program; a **sealed holdout** never enters prompts or feedback loops.
- Promotions require delta-P > 0 on unseen data with no regression; verified
  rate, localization accuracy, novel-strategy success/transfer, verification and
  token cost, reproducibility; failure classes recorded (localization /
  hypothesis / strategy / patch / lowering / ABI / regression / oracle / hidden /
  env / evidence-insufficient).
- Anti-overfit: hidden inputs, mutation, input-special-case scanning, behavior
  invariants; AI-generated tests must be frozen as new oracle versions with
  hashes, never overwrite the old ones; differential checks compare observable
  behavior, not necessarily machine bytes.

## 7. Roadmap (agreed)

| Stage | Target | Acceptance |
|---|---|---|
| S0 | this RFC | reviewed; red lines recorded |
| S1 | open Strategy Artifact v0 (this document) | AI-authored composed strategy verified on a frozen case where legacy modes fail (done) |
| S2 | blind localization track | hidden-site cases; AI multi-hypothesis + evidence; separate table |
| S3 | experience memory v1 | episodic + failure attribution + feature retrieval + exploration budget; delta-P > 0 or lower verification cost without lower verified rate |
| S4 | agent self-modification v0 | prompt/skill/strategy-config candidates auto-evaluated, human promotion; code-level candidates sandboxed later |
| S5 | population evolution | small archive (1 baseline + 1–2 candidates), lineage, rollback |
| S6 | model training | only with enough diverse trajectories, open-weight model + compute, sealed holdout, base-vs-trained comparison |

Reuse: pipeline/evolve/ (mechanism_proposer, gate, critic, merge, repair_path)
is extended, not duplicated. scripts/gui_live_repair.py keeps the legacy closed
set as the baseline; wiring the open strategy into the GUI is a later step after
this S1 evidence is accepted.

## 8. Explicit non-goals (do not claim)

- No model weights are trained (L5); the 39-row dataset is data-only.
- No new low-level primitive is invented by the model in v0; atoms are fixed.
- Localization/routing remain frozen in the S1 track.
- AI does not write verdicts, edit the oracle, or promote itself.

## 9. S1.1 — contract & evidence integrity (2026-12-14)

PR #248 review found that the S1 candidate used an executable-space
injection (new_pt_load, 4096 bytes) while its frozen contract claimed
zero-cave / forbade new segments. The same mismatch existed for the 7
earlier guard-live cases (audited ADR-0011 new_pt_load injection vs
contract text). Decision A: keep the documented injection mechanism,
formally revise the 8 contracts with audited per-case bounds, enforce
them mechanically, and revalidate everything; historical evidence is
preserved and marked superseded for contract compliance.

Mechanisms added:

- ContractV2 schema: allowed_edits.injection policy (allowed, kinds,
  max_new_segment_bytes, max_injected_segment_count, max_stub_bytes,
  max_data_bytes, flags=RX, alignment, conditions).
- strategy_engine v0.1: contract-aware cave/injection choice, fail-closed
  when unauthorized, full displaced-instruction + binary SHA256 checks,
  real diff checks (no constants), edits+injection manifest that is
  byte-rebuildable; forbidden keys and strict recursive Artifact schema.
- contract_compliance.py: independent re-derivation of original SHA,
  contract SHA, fixture SHA, instruction bytes, edits, ELF segment delta,
  injected policy checks, reconstructed candidate SHA and manifest rebuild.
- run_open_strategy: runner-bound provenance (requested_model,
  provider_response_model, model_declared_by_model) and separation of
  declared_validation_plan vs executed_checks (frozen CaseSet).

Results: 7 guard-live cases compliant + verified under the revised
contracts; S1 stderr case re-authored under the new contract (1 valid
attempt after 2 strict-schema rejections; 5,477 tokens on the valid
attempt), candidate 1a2a9b74..., verdict 6a75984a... verified,
compliance + manifest rebuild identical. Legacy closed set still rejects
the same case (all four modes).

Corrected claims (do not overstate):

- AI generated a new atom composition under explicit guidance; it did not
  autonomously discover that the legacy strategy space was insufficient.
- The Artifact validation_plan is declared, not executed; only the frozen
  CaseSet is executed by the independent oracle in S1.1.
- Provenance model identity comes from the provider response bound by the
  runner; model self-declared names are recorded only as
  model_declared_by_model (observed: "claude"/"gpt-5" vs requested
  deepseek-flash) and are never trusted.


### Review round 2 (S1.1.1)

Independent reviewer found four follow-up defects in 299ad2c; all fixed:
- compliance checker now derives allowed edit regions itself (patch_site at the
  frozen site, stub_code inside the authorized injected segment or zero cave; no
  extra/duplicate/overlapping/out-of-bounds edits; single PHDR delta; unchanged
  headers when no injection; p_align);
- contract.binary_sha256 checked independently and required in strategy manifests
  (contract/fixture hashes);
- per-case stub/data caps enforced on both zero-cave and injection paths; cave
  search uses per-case caps;
- the empty special-casing test is replaced by real malicious-Artifact rejection
  tests; new tests cover edit-region whitelist, bindings, binary SHA, p_align.

Permanent red line adopted: the independent verifier must derive what edits are
allowed from the frozen contract and binary itself; proving that a candidate
matches a manifest the engine or model wrote is never sufficient.


### Review round 3 (S1.1.2)

Independent reviewer found the zero-cave path was still not fully covered by the
independent verifier: per-case stub/data caps remained inside the injection branch,
and the zero cave was only checked for zero bytes, not for lying in an original
executable non-writable PT_LOAD. Fixed: shared caps on both paths (strategy
manifests missing stub_data_len fail closed); zero-cave location check in the
compliance checker and engine; 4 new zero-cave tests (positive, stub over cap,
data over cap, writable/non-exec cave). 39 unit tests; evidence regenerated; CI
green. The permanent rule is now docs/plan/32-independent-verification-redline.md
and AGENTS.md rule 11.


## 10. S1.2 - GUI live integration (2026-12-14)

The open-strategy path is now wired into the GUI live repair flow; the legacy
three-mechanism baseline is kept first.

Live run order for a matched case:

1. **history first**: a saved Strategy Artifact for the case whose
   contract_sha256 matches the current frozen contract is re-applied by the
   contract-aware engine, checked by the independent compliance checker, run in
   the guest and judged by the frozen oracle. Verified -> pathway
   strategy_reuse with zero AI calls.
2. **legacy baseline**: existing AI-authored guard + closed mechanism set
   (error_branch / continue_stdout / continue), with the mechanism ledger.
3. **STRATEGY_DISCOVERY_REQUIRED**: only if both fail, the model authors a
   Strategy Artifact (strict schema, runner-bound provenance), the engine
   applies it, compliance must be compliant, guest + oracle must verify;
   accepted artifacts are saved to var/evolve/strategy_history and the ledger.

Acceptance requires oracle verdict verified AND independent compliance
compliant. The live payload exposes pathway, legacy attempts, strategy
attempts, provenance, compliance summary/rebuild, declared validation plan vs
executed frozen CaseSet checks; API returns strategy-artifact.json and
strategy-manifest.json downloads; the UI live card renders all of it.

Live evidence (benchmark/b-line/summary/2026-12-14-s12-live/):
- stderr discovery: legacy 3 mechanisms rejected -> strategy discovery verified
  on attempt 1; 35,001 tokens total; candidate 1a2a9b74..., verdict 6a75984a...,
  provenance model deepseek-flash (self-declared claude-sonnet-4-5 recorded
  only), compliance 32 checks + manifest rebuild identical.
- stderr reuse: 0 tokens, 0 AI calls, 1.77 s, strategy_reuse verified.
- legacy regression (476 argv): error_branch verified via legacy pathway,
  28,531 tokens, 86.3 s.
- cwe476-null-deref-stderr-01 is in LIVE_CASES and the verified replay
  registry with demo-kit artifacts.

Boundary: discovery remains explicitly prompted (legacy baseline rejected ->
compose a Strategy Artifact), not autonomous detection of insufficiency;
declared validation_plan is not executed; reuse is per-case and contract-hash
bound; cross-class experience memory / delta-P measurement are S3.



### Review fix (S1.2.1) - PR #250 review

Independent review of 0c63be7 found three boundary defects in the live driver;
all fixed with targeted tests and regenerated live evidence:

1. history reuse required the provider key *before* checking history. The key
   is now loaded lazily and only required when the legacy AI baseline or
   strategy discovery actually needs a model call. Evidence: nokey run with
   --key-file /tmp/no-such-key-xyz and no env key -> strategy_reuse verified,
   0 tokens, 0 AI calls, provider_key_available=false (1.34 s).
2. strategy facts hard-coded four mechanisms (including terminate) and always
   claimed the whole legacy set was tried. Facts now derive mechanisms from
   the real MECHANISMS tuple (three) and expose the actual state:
   all_mechanisms_rejected / partial / guard_lowering_failed / authoring_failed
   / failed / not_run, with an accurate note and the per-round records.
3. per-authoring-attempt legacy attempts were overwritten. legacy_rounds now
   preserves every round (authoring, lowering, gate status, gate attempts,
   error); gate.attempts is the flattened view with authoring_attempt, and the
   strategy prompt facts carry the rounds. A lowering failure in round 1 is
   kept next to round 2's gate results.

Regenerated live evidence (same directory): discovery verified on attempt 2
after a schema rejection (42,499 tokens total, 9,670 strategy; legacy rounds:
attempt 1 lowering failed, attempt 2 all three mechanisms rejected); reuse
1.35 s / 0 tokens; no-key reuse 1.34 s / 0 tokens; legacy regression 476 argv
27,005 tokens with both rounds preserved (attempt 2 error_branch verified).
13 S1.2 host tests now cover the three fixes (including a real no-key reuse
subprocess test and two-round evidence preservation).


## 11. S2 - blind localisation track (2026-12-14)

S2 adds an independent blind track on the same 8 frozen guard cases: the defect
site is hidden from the model. The model receives the binary, the contract with
all free-text hex addresses redacted, the frozen cases, the target-function
disassembly and a deterministic candidate list of all memory-access
instructions in the target function (derived from the ELF symbol + capstone,
never from fixture defect_site/roles). It returns up to 3 ranked hypotheses
with evidence; the evaluator reads the hidden truth only after the answer and
never gives oracle or ground-truth feedback to the localiser. Optional blind
repair patches the top-1 hypothesis via engine (site_override verified against
binary bytes) + independent compliance (site_binding=blind_localisation_
prediction) + guest + frozen oracle; acceptance = oracle verified AND
compliance compliant.

Separate S2 table (evidence benchmark/b-line/summary/2026-12-14-s2-blind/):
- localisation: top-1 5/8 (62.5 %), top-3 8/8 (100 %), 80,067 tokens;
  CWE-476 argv picked the store 0x401206 (truth load 0x4011f6 rank 3) and
  CWE-125 picked the over-read access 0x40130d/0x4012c3 (truth index load
  0x401308/0x4012be rank 3/2).
- blind repair (top-1 site): attempted 8, accepted 3 (cwe476 stderr,
  juliet-cwe121 fgets and fscanf), 178,820 tokens; failures: 3 localisation_miss
  (476 argv, CWE-125 x2; faulting-access replay before the predicate), 2
  repair_rejected (CWE-122 x2: top-1 site correct and compliance compliant, but
  the guard read [rbp-4] which is not the index in the heap variant, so the
  oracle rejected invalid-100). Total S2 tokens 258,887.
- boundary: same 8 frozen programs (not unseen; no generalisation claim), single
  sample/model, candidate universe = memory-access instructions in the target
  function, repair attempts top-1 only, no sealed holdout; candidate extraction
  falls back to all executable code when the symbol is absent (untested here).
- engine/compliance additions: site_override (blind site binding; verified
  against binary bytes; manifest site_source), per-case parameters in the
  rebuild, recovery of the program's own error block from the contract
  diagnostic string when the fixture reject is null; strategy_id schema pattern
  widened to allow uppercase identifiers (S1 artifacts unchanged/valid).



### Review fix (S2.1) - PR #253 review

Independent review of 9e2dc05b found three protocol/implementation issues; all
fixed with tests and regenerated evidence:

1. --localisation-out import path was not re-validated. verify_imported_
   localisation() now checks case_id, re-validates hypotheses against the
   current candidate table, verifies prompt system + prompt facts against the
   current bundle + prompt sha256, verifies raw response sha256 and re-parses
   the response to match the stored hypotheses, ignores imported evaluation
   (imported_evaluation_used=false), rejects mismatching imported truth
   addresses, and the evaluator recomputes top-1/top-3/truth_rank from the
   current frozen truth. On failure the import is rejected and a fresh
   localisation is attempted. Tests tamper stored top-1, evaluation, prompt
   facts, raw response, case_id and candidate addresses.
2. Hidden truth was read before the model answer. localise_case no longer
   accepts/reads truth; verify_imported_localisation never reads it; only
   evaluate_localisation reads the hidden fixture, after the answer exists.
   A test monkeypatches _truth to raise and proves localisation and import
   verification run without it, plus a source-order assertion in main.
3. rx_fallback returned after the first executable PT_LOAD. It now scans ALL
   executable file-backed PT_LOADs and merges disassembly/candidates; a
   synthetic two-RX-PT_LOAD ELF test proves both segments are extracted.

Regenerated S2 evidence under the fixed code (benchmark/b-line/summary/
2026-12-14-s2-blind/): all 8 imported localisation records verified
(imported_cases=8, imports_verified=true), scores recomputed and unchanged
(top-1 5/8, top-3 8/8, 80,067 tokens); blind repair re-run: attempted 8,
accepted 3 (stderr, juliet-cwe121 fgets/fscanf; 178,731 tokens), failures:
3 localisation_miss + 2 repair_rejected; total 258,798 tokens. 19 S2 host tests.

Statistical wording (review): 8 cases / 7 distinct binaries (CWE-476 argv and
stderr share the same binary bytes), one model, one effective answer per case,
no sealed holdout -> case-level preliminary result, not cross-program
generalisation. "Evidence" means model-submitted structured evidence fields;
semantic support is reviewed qualitatively and not independently verified.

## 12. S3 - experience memory v1 (2026-12-14)

S3 adds an episodic experience-memory layer on the S1.2 live flow and S2 blind
track and evaluates it in three arms on the same model, case set and runner
limits: Baseline (no memory), Case Memory (deterministic replay of the same
case's accepted Strategy Artifact under the same contract hash; zero AI calls),
Defect-class Memory (episodes from OTHER training cases retrieved by feature
match and injected as bounded hints into the localiser and repair prompts).

Memory snapshot: 4 training episodes built from S2 evidence (stderr accepted,
juliet-cwe121 fgets accepted, juliet-cwe122 fgets repair_rejected attribution,
juliet-cwe125 fgets localisation_miss attribution). Held-out evaluation cases
(cwe476 argv, juliet-cwe121/122/125 fscanf) never enter memory
(train_eval_disjoint=true, held_out_cases_in_memory=false).

Experiment A (4 held-out cases, Baseline vs Defect-class Memory, same runner
limits 2/2):
- Baseline: top-1 2/4, top-3 4/4, repair accepted 1/4, 7 repair attempts /
  6 guest verifications (one engine rejection never reached the guest),
  102,691 tokens.
- Memory: top-1 3/4, top-3 4/4, repair accepted 2/4, 6 repair attempts /
  6 guest verifications, 116,297 tokens (+13,606, +13.2 %).
- Guest verifications are unchanged (6 -> 6): the argv saving (2 -> 1) is offset
  by cwe125 fscanf where both memory attempts reached the guest.
- Transfer: the only changed case is cwe476 argv (same binary + class as the
  training stderr episode, retrieval score 7): top-1 moved from store 0x401206
  to truth load 0x4011f6 (rank 3 -> 1), repair changed from rejected (2 attempts)
  to verified on attempt 1 with branch_error_block only (contract-specific
  adaptation: stdout NULL-GUARDED / empty stderr), tokens 28,710 -> 19,815,
  guest 2 -> 1. CWE-121/122/125 cross-program hints did not change top-1 or
  repair outcome in this sample; no top-1 hit or accepted repair was lost
  (negative transfer = 0).
- Honest reading: n=4 held-out, single model/sample; the +1 top-1 / +1 repair
  gain is a single-case same-binary cross-contract transfer, not a statistical
  or cross-program generalisation claim; memory hints increased token cost on
  the unchanged cases; guest cost did not decrease.
- Design/scope: Experiment A (held-out Baseline vs Defect-class Memory) and
  Experiment B (training-case Case Memory replay against historical S2
  baseline) are two experiments covering three memory modes, not one unified
  same-condition three-arm RCT. Memory hooks are in the S2 blind track
  (run_blind_track/blind_localise); the S1.2 GUI/API live flow is not modified.

Experiment B (Case Memory replay on 2 training accepted cases): deterministic
replay of the saved Strategy Artifact under the current contract hash (engine
site_override -> independent compliance 32 checks + rebuild -> guest -> oracle)
verified 2/2 with 0 tokens and 0 AI calls vs baseline 38,641 tokens / 2
authoring calls (verified rate 1.0 -> 1.0, no negative transfer).

Boundary: episodic store + feature retrieval + bounded hints + deterministic
case replay; no weights, no prompt/skill mutation (S4), no population archive
(S5), no sealed holdout. Next candidates: richer feature retrieval (instruction/
operand patterns), hint budgeting/thresholds, failure-driven exploration budget,
more held-out cases and a sealed split.

Evidence: benchmark/b-line/summary/2026-12-14-s3-memory/; code:
benchmark/b-line/tools/experience_memory.py, run_s3_experiment.py; 7 host tests
in tests/test_s3_memory.py.


### Review fix (S3.1) - PR #254 review

Independent review of 0a51ddb8 found two required fixes; both done with tests
and regenerated reports:

1. Guest verification counting: attempt count was used as guest count. Attempt
   records now carry guest_executed (true only after U.guest_verify); legacy
   records fall back to a non-null verdict. compare_arms reports repair attempts
   and guest verifications separately (per case and total): baseline 7 attempts
   / 6 guest, memory 6 attempts / 6 guest, delta guest 0 (not 7 -> 6).
   Experiment B baseline guest 2 -> memory 2, baseline AI calls 4 -> 0.
2. Memory-file isolation (fail closed): validate_memory_snapshot checks
   kind/schema, unique train_cases, non-empty episodes, episode_count,
   episode case_id in train_cases, no duplicate episode ids, every train case
   has an episode, and disjointness of train_cases and episodes from the
   current evaluation cases. run_blind_track validates --memory-file against
   --cases; run_s3_experiment validates the built snapshot against held-out
   cases. Tests cover contaminated/malformed snapshots.
3. Documentation: "two experiments covering three memory modes (not a unified
   three-arm RCT)" and scope ("memory hooks in S2 blind track; S1.2 GUI/API
   live flow not modified") are now explicit in README/RFC. 9 S3 host tests;
   evidence regenerated (memory.json, case-memory-replay.json, s3-summary.json);
   baseline/memory arm AI outputs unchanged (fix is in reporting/validation).



## 13. S3.2 - memory gating: structural similarity + hint gate + budget (2026-12-14; review fixes S3.2.1)

S3.1 showed only the same-binary cross-contract transfer (cwe476 argv <-
stderr) changed outcomes; the three cross-program hints had high structural
similarity but did not change outcomes and only increased tokens. S3.2 adds:

- public **structural** instruction/operand-pattern fingerprints per case
  (token-set Jaccard over candidate mem_access/operand-map names/index-base
  registers, criteria parameter names and target function; shallow structural
  similarity, not deep instruction-sequence semantics), stored on training
  episodes (labelled memory: historical truth/verified strategies, strictly
  separate from held-out cases). Retrieval score = base feature score + 3 x
  similarity;
- hint gating applied BEFORE top-k truncation: binary_only (same binary_sha256)
  or similarity >= threshold; S3.2 runs binary_only with min_similarity 0.90,
  k=1 and a per-prompt hint budget of 3,000 chars (localiser and repair prompts
  each; the one injected case used 1,762 + 2,635 = 4,397 chars total). Payloads
  are trimmed to budget while staying valid JSON and skipped if they cannot fit;
- run manifest + reuse guard: fresh gated runs write run-manifest.json (eval
  cases, model, policy, min similarity, budget, k, attempt limits, memory
  SHA-256, episode count); --skip-run refuses a missing manifest or any
  mismatch;
- three-arm consistency guard: baseline/always/gated summaries must each cover
  exactly the eval case set (localisation and repair), with matching model and
  attempt limits, and the S3 evidence controls are cross-checked before any
  comparison.

Similarity and gates: argv <- stderr similarity 1.000 (base 7, total 10.0,
injected; hint chars 1,762 loc / 2,635 repair); juliet-121 fscanf 0.857,
juliet-122 fscanf 0.857, juliet-125 fscanf 0.833 (all gated out, 0 hint
chars). Both binary_only and similarity >= 0.90 select only the argv episode;
a 0.85 threshold would inject the two 0.857 cross-program hints that S3.1
showed did not help. Always-hints carries 15,051 hint chars for the 4 cases vs
4,397 for gated (10,654 chars deterministically removed).

Results (held-out 4 cases; Baseline/Always from S3.1 evidence, Gated fresh run
with manifest/validation):

| arm | top-1 | top-3 | repair accepted | attempts | guest | tokens |
|---|---|---|---|---|---|---|
| Baseline (S3.1) | 2/4 | 4/4 | 1/4 | 7 | 6 | 102,691 |
| Always-hints (S3.1) | 3/4 | 4/4 | 2/4 | 6 | 6 | 116,297 |
| Gated-hints (fresh run) | 3/4 | 4/4 | 2/4 | 6 | 6 | 120,485 |

- Baseline -> Gated: +1 top-1, +1 repair accepted (+25 pts), -1 attempt,
  guest unchanged (0), tokens +17,794 (+17.3 %), negative transfer 0; changed
  top-1 only for argv (store 0x401206 -> truth load 0x4011f6; repair verified
  on attempt 1).
- Baseline -> Always: same behavioural gains, tokens +13,606 (+13.2 %).
- Always -> Gated: outcomes identical (0/0/0), tokens +4,188 (+3.6 %).
- **Run-to-run variance:** the previous gated run (same config, pre-hardening
  code) had identical behavioural outcomes but 96,070 tokens (-6,621 vs
  baseline, -20,227 vs always). Two runs of the same config differ by 24,415
  tokens with identical outcomes. Honest reading: the behavioural gain
  replicated, but the **token-saving claim does NOT replicate** (delta sign
  flipped); output-side model variance dominates the deterministic hint-input
  reduction (10,654 chars). No token-saving claim is made at n=4 with one run
  per arm; multiple runs or more cases are needed to estimate token cost.
- n=4 held-out, one model, no sealed holdout; binary_only and >= 0.90
  similarity are not separately identifiable on this sample; no cross-program
  generalisation claim. Next experiment (per review): expand to more
  binary/defect-class combinations, deliberately including high-similarity
  different-binary pairs to identify whether similarity gating has independent
  value.

Review fix (S3.2.1, PR #255 review): (1) gate-before-top-k in retrieve_for_case
with pre_gate_topk/eligible_total/gate metadata and regression test (A
higher-ranked non-binary vs B lower-ranked same-binary, k=1 selects B); (2)
run-manifest + --skip-run validation (matching reuse verified; missing
manifest/policy mismatch refused; tests for every field); (3) arm-consistency
validation (case sets, model, attempt limits; tests for missing/extra/duplicate
cases, repair mismatch, model/limit mismatch); (4) per-prompt budget scope
clarified in CLI help/summary/README; (5) structural-similarity wording and
labelled-memory boundary made explicit. 8 S3.2 host tests + S3/S2 regressions
pass; evidence regenerated with the hardened fresh gated run (manifest, summary,
prior-run summary in reference/).

Evidence: benchmark/b-line/summary/2026-12-14-s3.2-memory-gating/; code:
experience_memory.py, run_blind_track.py, run_s3_2_experiment.py; tests:
tests/test_s3_2_gating.py.


## 14. S3.3 - similarity-gate experiment on high-similarity different-binary pairs (2026-12-14)

Question from the S3.2 review: does similarity gating have independent value
beyond binary_only? S3.3 ran the hardened S3.2 runner with --hint-policy
similarity --min-similarity 0.85 (fresh arm, manifest-bound, guards active) on
the same 4 held-out cases and compared four arms: Baseline (S3.1), Always-hints
(S3.1), Binary-only (S3.2), Similarity >= 0.85 (S3.3).

The 0.857 pairs (juliet-121/122 fgets vs fscanf) are different binaries with
the same defect class (high-similarity, different-binary pairs). The corpus
also has CWE-134/CWE-416 supported cases with different binaries/classes, but
their defect sites are call instructions, not memory-access candidates; they
need a call-site candidate-universe extension before they can be held-out blind
cases, so this experiment uses only the existing 4 held-out cases and claims no
different-defect-class coverage.

Gate decisions (similarity 0.85, k=1, per-prompt 3,000): argv 1.000 injected
(1,762 loc / 2,635 repair chars); juliet-121 0.857 injected (1,710 / 2,480);
juliet-122 0.857 injected (1,702 / 1,762); juliet-125 0.833 gated out (0 / 0).
Total hint chars: baseline 0; binary_only 4,397; similarity@0.85 12,051; always
15,051.

Four-arm results:

| arm | top-1 | top-3 | repair accepted | attempts | guest | tokens |
|---|---|---|---|---|---|---|
| Baseline (S3.1) | 2/4 | 4/4 | 1/4 | 7 | 6 | 102,691 |
| Always-hints (S3.1) | 3/4 | 4/4 | 2/4 | 6 | 6 | 116,297 |
| Binary-only (S3.2) | 3/4 | 4/4 | 2/4 | 6 | 6 | 120,485 |
| Similarity >= 0.85 (S3.3) | 3/4 | 4/4 | 2/4 | 6 | 5 | 107,762 |

- Baseline -> Similarity 0.85: +1 top-1, +1 repair (+25 pts), -1 attempt,
  guest -1, tokens +5,071 (+4.9 %), negative transfer 0; changed top-1 only
  argv (store 0x401206 -> truth load 0x4011f6; repair verified on attempt 1).
- Binary-only -> Similarity 0.85: outcomes identical (0/0/0), guest -1,
  tokens -12,723 (-10.6 %); cross-binary 0.857 hints for 121/122 changed
  nothing.
- Always -> Similarity 0.85: outcomes identical, guest -1, tokens -8,535
  (-7.3 %).
- Guest -1 is comparison-specific (post-merge audit correction): Baseline ->
  Gated loses one guest on cwe476 argv because attempt 1 repair succeeds
  (attempts 2 -> 1, guest 2 -> 1; cwe125 1 -> 1); Always / Binary-only -> Gated
  lose one guest on juliet-125 fscanf because attempt 1 was schema/engine
  rejected (validation_plan.0.expect) before guest and attempt 2 reached guest
  (cwe125 attempts 2 / guest 2 -> 1; argv 1 -> 1). Per-case guest and attempt
  deltas are recorded in every comparison; attempts and guest remain separate.
- Post-merge audit fix (S3.3.1, PR #256 review): (1) per-comparison guest
  attribution above replaces the earlier blanket schema-rejection explanation;
  (2) binary_only reference arm is now validated in arm_consistency and
  included as binary_only_vs_gated_hints in s3.3-summary.json (regenerated via
  --skip-run; gated arm/manifest unchanged); (3) reference/provenance.json
  binds baseline/always/binary_only/prior_binary_only summaries by SHA-256,
  source commit, model, attempt limits and eval cases; the runner validates the
  manifest and every extra reference arm before comparison and refuses
  tampering/mismatch; tests cover guest-delta attribution, binary-only
  consistency and provenance tamper cases.
- Follow-up audit fix (S3.3.2, PR #258 review): (a) provenance now binds the
  full per-case evidence actually read by _arm_metrics: evidence_files covers
  summary.json + all four cases/<case>/repair-result.json for each arm used in
  comparisons (5 files each; prior_binary_only marked used_in_comparisons=false
  with empty evidence_files); the runner rejects missing or tampered runtime
  repair-result files and arm-dir summaries; _arm_metrics itself fails closed
  on missing repair-result.json, non-list attempts, case_id mismatch or
  declared/computed guest_verifications mismatch (no silent 0 attempts).
  (b) source_commit/source_path are explicitly recorded metadata by default
  (source_verification.mode="recorded_metadata_only"); optional
  --verify-source-commit resolves each '<commit>:<source_path>' via git show
  and compares SHA-256, and the regenerated s3.3-summary.json records
  mode="git_verified" with per-arm verified records (baseline/always @
  436298a7bc, binary_only/prior @ ddf568286a); positive git verification ran
  locally with full history (the test CI checkout is shallow, so CI exercises
  the recorded_metadata_only default and the fail-closed refusal; the test
  asserts the positive path whenever recorded commits are resolvable).
  (c) --extra-reference-dir /
  --extra-reference without --reference-provenance, or a dir without matching
  NAME=FILE, now fail at CLI validation (no silent no-op); subprocess tests
  cover all three refusals. 13 S3.2-family host tests + regressions pass.

Honest reading: similarity gating at 0.85 admitted the two high-similarity,
different-binary pairs but showed no independent behavioural benefit in this
sample (121 verified in all arms; 122 repair_rejected with the same oracle
problem in all arms; only the same-binary argv transfer gained). The guest -1
has different sources per comparison (argv first-attempt success vs cwe125
schema rejection), neither of which is a memory-cost saving. Token cost remains
variance-dominated across arms (102,691-120,485); no token-saving claim. The
deterministic gating difference is the injected hint volume (binary_only 4,397
chars vs similarity 12,051 chars, +7,654 chars for 121/122 with no observed
outcome change). Recommendation: keep binary_only as the conservative default;
similarity gating needs more high-similarity, different-binary pairs across
defect classes (requires a separately designed call-site candidate universe,
S3.4, and/or training episodes for new classes) and multi-run variance
estimates. Limits: n=4 held-out, one model, one run per arm, no sealed holdout.

Evidence: benchmark/b-line/summary/2026-12-14-s3.3-similarity-gate/ (README,
s3.3-summary.json, memory.json, similarity-gated arm with run-manifest,
reference summaries); test: tests/test_s3_2_gating.py (S3.3 gate selection +
evidence numbers).
