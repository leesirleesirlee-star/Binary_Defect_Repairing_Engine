# Harness evolution anchored by a deterministic verifier

M4 design review | 2026-12-13 | Proposed | [Brief #209](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/209)

**Decision requested.** Approve a shadow experiment on authoring quality and a separate register of engineering gaps. Keep production injection off. A skill may change the plan a model proposes. Only the verifier may declare a candidate verified against the stated criteria.

## 1. Scope and current evidence

Harness evolution means changing a versioned part of the repair workflow, comparing it with its parent on identical tasks and retaining it only when a frozen evaluator demonstrates the intended improvement. The unit of release is one skill revision (B) or one reviewed engine revision (A). Never change both in one comparison. No model weights are trained. No automatic edit to engine code, policy or acceptance criteria is authorized.

The evidence index below pins observations to the remote main snapshot. Everything after this inventory is proposed policy, including numerical thresholds. No live improvement is claimed.

| Observation | Design consequence |
|---|---|
| E1. The console reads a demo. The recorded 5/7 to 7/7 is a historical backfill followed by a deliberately regressive proposal. | Keep that example as a gate test. Exclude it and the brief's reported 0 to 10/10 from estimates of skill benefit. |
| E2. The report prototype builds a sanitizer prompt and uses a template. The live fixture runner calls run_plan, which builds its own V3 prompt. | Editing the preview alone cannot establish a live effect. Instrument the actual provider request. |
| E3. The proposer takes a writer callback. There is a placeholder, a critic hook, class routing, bounded attention and participation accounting. | Supply real recorded outputs and connect existing pieces. Do not presume the placeholder runs in production. |
| E4. The gate counts repaired rows. Evidence checks are opt-in and an absent budget can leave costs unconstrained. | Keep this safety gate and add a separate authoring test. Never overload repaired with plan correctness. |
| E5. Injection support already has repair and verification commits on main. | Treat injection as a historical engineering example. Require a current reproducer before opening any narrower gap. |
| E6. M4 owns audit, M1 owns evolve and M3 owns verification. | M4 defines the experiment and reviews labels, M1 integrates the controller, M3 seals the evaluation. Route engine work to the registered owner. |

## 2. Track B - reducing authoring errors

### Define the comparison before inspecting responses

One task is one independent input family with one preselected representative, one known routed primitive, a supported engine path and a frozen case set. Select the representative by lowest input digest before collecting outputs. Keep all variants, retries and derivatives in the same partition. Count one first response per arm. Count all assigned tasks, including prompts where the new skill was skipped. Track exposure separately.

| First observable failure | Disposition |
|---|---|
| Unknown primitive, ambiguous route or missing localization evidence | Quarantine for triage. Never use the default action as a label. |
| Supported task with a malformed plan, forbidden action or action inconsistent with the route | B. Record one authoring error with a mutually exclusive reason in that order. |
| Correctly authored control still encounters a documented unsupported engine operation | A, after owner reproduction. |
| Provider outage, missing transcript, timeout or missing required guest observation | Incomplete experiment. Preserve the assigned row and block promotion. |
| Valid plan followed by a failed behavioral check | Keep the verifier rejection. Investigate separately without guessing its cause. |

Use the frozen plan schema and allowlist followed by validate_primitive on known keys only (E7). Preserve the first response before any retry or automatic correction. A well-formed refusal on an eligible task counts as no usable plan. Record it under malformed/missing plan. A transport failure has no response and is incomplete. Authoring classification never writes a repair verdict.

**Pilot floor.** On the discovery split require at least 30 independent eligible tasks per targeted class, at least 5 correct plans, at least 5 authoring errors and first-response authoring pass rate at least 20%. Compute pass rate as correct plans divided by eligible tasks. For complete observations below the pass floor report `cannot_learn_yet`. With too few examples report `insufficient_evidence`, with zero errors report `no_headroom`. Check completeness first, then sample size, zero errors, floor and counts. These are conservative operating choices to obtain contrasting examples, not a universal learning threshold. A seven-case demonstration cannot qualify. Do not tune the floor after seeing held-out results.

### One revision from failure to release

1. **Freeze.** M3 partitions discovery D, gate G, measurement M and unused reserve R by family and content under section 4. Freeze the parent ledger, engine, prompt, model version, decoding settings, evaluation order and budget. M4 derives a discovery sweep containing only B failures. Keep the original verifier document separate. Map a pre-check rejection to a sweep result of `rejected` with a specific reject_reason. Preserve input_sha256, case_id and defect_class. Never relabel a crash as an authoring mistake.
2. **Collect a real proposal.** A host-only collector sends the sanitized ProposeContext from D to a pinned LLM with a closed JSON response schema. Request one hypothesis with id, defect_class, precondition, behavior_change and evidence. Example intent: when the route already specifies an action, check the proposed action against it before submission. Evidence must reference at least one same-class D failure. Prohibit case literals, paths, oracle answers and instructions to relax constraints. Keep evidence IDs out of prompt text. Reject invalid output, duplicates and ungrounded claims. Never substitute the placeholder.
3. **Replay and screen.** Bind request and response hashes to the discovery snapshot. Pass a replay writer returning the captured list to proposer.propose. Use critic.review_before_gate with a fixed rule judge or sealed independent review and a lazy trial callback. Only an approved proposal reaches a trial. Check conflicts with active skills and reject a duplicate signature. A critic cannot promote a skill.
4. **Run a shadow pair.** Compare the parent ledger with a private copy containing one provisional active entry. Preserve all previous attention points. Cap at three per prompt for this pilot. Reject displacement or zero new exposure. Use identical class routing, budget and ordering in both arms. Log actual injected IDs via injected_skill_ids_for and record_participation, plus skipped IDs and final prompt digests. Do not persist the trial copy.
5. **Connect the correct path.** For sanitizer inputs use assemble_expert_prompt with explicit ledger and enabled flag. For the live contract path extend the V3 builder and run_plan with the same optional bounded attention list from budgeted_attention_points. Keep identity binding, schema validation and allowed-action checks intact. Hash the final serialized request after insertion. Assert byte equality with the legacy request when disabled or empty. Check that stripping only the attention field reproduces the parent payload when the parent has no skills. Keep contract and sanitizer cohorts separate. Admit a contract task only if a trusted route supplies an explicit known primitive consistent with the contract before sampling. If none qualify, report insufficient evidence and leave the live trial blocked. Exclude templates, previews and static-only runs from live comparisons.
6. **Gate G.** Collect fresh paired author responses, never reuse a baseline answer for a changed prompt. Evaluate valid candidates in isolated guests. For a deterministic pre-check rejection record the rejection and no candidate, with no invented verifier verdict. Derive repaired=true only from an identity-bound verified verdict. Require exact row coverage, all mandatory probes via mandatory_results_from_verdict, no verified loss and no new missing checks. Run evaluate_gate with evidence_mode enabled, explicit costs, bound partitions and the existing regression checks. Keep any stricter project policy. Additionally require section 5's B test. A flat verified rate alone earns no promotion.
7. **Confirm once on M.** Seal the candidate revision before opening M. An independent evaluator reruns the same comparison and thresholds on M with no feedback to the writer. Pass M IDs as protected measurement_ids during G. At confirmation use a separate read-only scorer for M. Never pass M as both heldout and measurement_ids to evaluate_gate, which rejects that overlap (E4). On success alone, atomically publish the revision through apply_gate against the expected parent hash. Bind both reports to the release record. On failure retain the parent, archive the reasons and retire the exposed split. Run rejection/retirement logic on a copy for diagnosis because apply_gate can retire skills (E4). Participation suggests candidates for ablation, never proof of blame. Revert to the last signed parent on a later regression and require a fresh gate.

**Determinism boundary.** Live model sampling and guest observation are external evidence acquisition. A deterministic controller emits a request manifest and pauses. A collector returns immutable, ordered transcripts with request digest, model snapshot, decoding configuration, response digest, usage and environment identity. Resume only against the exact manifest. No network, fresh random draws, wall clock decisions or retry selection inside replay. Pin bootstrap seed 139 and 2,000 replicates. A missing or conflicting capture stops the round. Require two clean replays to yield identical canonical report and ledger hashes. This proves replayability only. A fresh model call is a new experiment. If acquisition itself must be deterministic, admit only an independently repeatable backend or sealed captures and leave live efficacy unclaimed.

## 3. Track A - unlocking capabilities

Classify by the first independently reproduced blocker. A maintainer checks a known-valid control against the pinned parent. Count each blocked D family once per review window. Do not let the proposer see G or M. An unsupported route is a pipeline outcome and need not have a verifier file.

Rank ready items by **distinct blocked families x business value x inverse effort**. Use a fixed value scale of 1 (exploratory), 2 (supported workflow), 3 (acceptance-critical) and inverse effort = 1 / estimated positive engineer-days including review and verification. This makes expensive changes less attractive at equal benefit. Freeze estimates before ranking. Unknown effort or unresolved dependencies require triage. Break ties by capability ID. Recompute after each release so downstream blockers are counted only when exposed.

| Capability ledger field | Required content |
|---|---|
| Identity | capability_id, revision, parent_entry_sha256, owner, engine_base_sha, scope, dependencies |
| Diagnosis | stage, reason_code, control_sha256, discovery_family_digests, reproducer_command, observed_output_sha256 |
| Priority | window_id, distinct_count, value, estimated_days, score, budget_id |
| Experiment | reviewed_change_sha, fixed_plan_set_sha256, anchor_sha256, split_binding, target_selector_sha256, gate_report_sha256, measurement_report_sha256 |
| Decision | state, approver, actual_days, cost_record_sha256, transition_counts, rollback_sha, reason |

Store append-only events separately from active_skills. A discovery entry has null experimental fields until supplied. The skill router cannot read this register. M1 records transitions, the engine owner supplies the reviewed change and M3 attests the reports.

1. **Observed to scoped.** Predeclare the precise unsupported reason and an input-based target selector. Lock exemplars and expected behavior before implementation. Reject an already supported control. For example, given E5, a generic request to add injection needs re-triage.
2. **Scoped to shadow.** Apply one owner-reviewed engineering change. Hold the skill ledger, inputs, oracle and model-independent controls fixed. Feed the same sealed valid plan where both arms reach authoring. For an earlier blocker use the same sealed downstream control once reachable. Exclude changes requiring a different oracle.
3. **Shadow to released.** In each of G and M independently require at least five target families, each unsupported for the registered reason on the parent and each verified against stated criteria on the child. Freeze the target list before child results. Test the full non-target suite for regressions and all negative controls for false acceptance. Require section 5 budgets. Any partial result stays experimental. Preserve every transition, including unsupported to rejected.
4. **Blocked or reverted.** Missing evidence blocks release. A later verified loss or false acceptance quarantines the revision and dependent releases. Restore the pinned engine and compatible ledger together. Reopen the item with the failed report digest.

A verifier extension needs its own M3 review and independent negative controls before a comparison. Replay both engine arms under the same approved verifier. If only rescoring an unchanged candidate changes the outcome, record a verifier coverage change separately and credit zero engine unlocks.

## 4. Freeze the verifier and oracle

Before proposal collection, M3 signs a canonical manifest covering original binary, contract, case inputs, expected outcomes, mandatory probes, negative controls, split membership, verifier and oracle trees, environment image and policy. Hash exact file bytes with SHA-256. Hash sorted relative path/digest pairs for the tree. Use canonical UTF-8 JSON, sorted keys, integer units and no timestamps in decision payloads. Keep the trust root outside the experiment directory. Verify the signature and digests before and after every run.

Use bind_holdouts and verify_holdout_binding for G/M/R (E8). Add a separate check that D, G, M and R are pairwise disjoint by ID, input digest and source family. ID binding alone cannot catch renamed variants. Give the proposer D only. The author receives only the normal permitted task view, never hidden expected results, split IDs or reviewer labels. Keep reserve inaccessible. Burn exposed confirmation sets even on failure. Rotate from untouched reserve with a new signed binding. If depleted, stop. No automatic rotation makes a previously seen task independent.

Mount anchors read-only. Reset the disposable guest between original and candidate and between arms. Only the verifier writes the verdict. The controller checks original reproduction, exact case coverage, candidate and manifest identity, required checks and the case oracle (E8). Missing, timed-out, inconclusive and not_run evidence cannot pass. An expected unsupported parent is recorded explicitly, never inferred from a missing file. No host execution of fixtures, candidates or model output.

| Challenge before release | Required observation |
|---|---|
| Alter one expected output, remove a case or swap a split after sealing | Signature or digest failure before scoring |
| Copy a discovery family under a new ID into M | Overlap rejection before authoring |
| Submit a known-bad control or a candidate with mismatched identity | No verified verdict. A single false acceptance freezes both tracks. |
| Supply a known-good control and a known behavioral regression | The former verifies and the latter fails under the same oracle |
| Substitute an always-pass evaluator or change the oracle together with a proposal | Trust check rejects substitution. Negative controls must also catch a permissive evaluator in independent review. |
| Remove a mandatory observation or change replay ordering | Missing data blocks release. Canonical ordering preserves the decision for an equivalent input set. |

Evolve has no write access to fixtures, oracle, verifier, labels, thresholds, splits, guest images or verdicts. A suspected anchor defect suspends the experiment. M3 investigates independently and publishes a new version only through separate review. Retain the old anchor and results. Rebaseline both arms under the new version and prohibit cross-version improvement claims.

## 5. Evidence and release criteria

Report G and M separately. M supplies the headline estimate. Pre-register one primary hypothesis per independent confirmation set. Do not select the best of multiple trials on M.

| Quantity | Definition and proposed release rule |
|---|---|
| B authoring error rate | For N complete assigned families, E = families with a first-response error / N. Report both counts, rates and 100 x (E_parent - E_child) percentage points. At least 30 pairs per targeted class per split, at least 5 percentage points reduction overall and no class increase. |
| B paired evidence | Let b count error to correct and c correct to error. Report both and the one-sided exact paired sign test p = sum for k from b through b+c of choose(b+c,k) / 2^(b+c). Set p = 1 if b+c = 0. Require p <= 0.05 on each split. Include skipped prompts in N. |
| A unlocks | Report U to V count / all preregistered targets, plus the complete transition table. U means explicit unsupported, V means verified_against_stated_criteria. Require all targets and the minimum in section 3. |
| Shared safety | Zero V to non-V losses, zero new mandatory failures, zero false accepts, zero missing required observations and no weaker existing gate. Report verified counts as a safety measure. |
| Shared cost | Record provider input/output tokens, calls, guest CPU seconds and engineer-days, including discarded attempts. Report incremental cost per net corrected family or unlock. With no positive gain mark unit cost undefined. |

**Pilot budget.** Per round allow one proposer response, one author response per assigned arm and no retries. Count every billed call including a failed request. Use a rule critic. Cap total B tokens including proposal at 2.25 times the parent-arm total across G and M. Cap guest CPU at 120 seconds per assigned arm per family for both tracks and A engineering time at five days per item. Fix absolute per-request token limits and a nonzero parent reference from a sealed baseline before starting. If the baseline is unavailable stop. For the scalar gate use the maximum consumed fraction across applicable resources with budget 1. Check each raw cap independently before publication. Unmeasured cost blocks promotion. These limits require calibration on D before adoption. Changes start a new experiment.

**Illustrative arithmetic only.** In 40 pairs, six corrections and no new errors yield a 15 percentage point reduction and p = 1/64. Six corrections and two new errors still yield 10 points but p = 37/256, so the skill fails. Neither example asserts a repair. A 4/5 unlock report likewise stays experimental even with no regression.

**Release packet.** Each claim must include date, full commit IDs, exact command and working directory, observed exit status and output, SHA-256 of raw output and canonical report, signed anchor and split hashes, parent and child revisions, transcript and participation hashes, paired rows, cost record, decision reasons and rollback target. Keep private evidence in controlled local storage. Publish only sanitized references. A reviewer must reproduce the report from sealed inputs without a provider key. Until that packet exists, label both tracks unevaluated.

**First implementation sequence.** M4 supplies an authoring classifier and off/empty prompt parity tests. M1 connects shadow collection and replay without publishing. M3 runs tamper, negative and missing-evidence controls. Then run one B trial and one independently scoped A trial. The console should distinguish historical replay, shadow evaluation and released revisions. No production switch follows from this design alone.

### Evidence index - repository inspection on 2026-12-13

Commands below run from the repository root in PowerShell. Each output is a source observation at the pinned Git object, not a new benchmark. The brief is the requirements source only. The design does not assume that deterministic verdicts alone guarantee correct labels or monotonic improvement.

**Brief**

```powershell
git diff --stat 31ae305963bc57cec4c2f75e20a5df81b75f0dad...6df1d6050286897cd073054b97a8ece101e062e8
```

```text
 docs/plan/29-harness-evolution-brief.md | 122 ++++++++++++++++++++++++++++++++
 1 file changed, 122 insertions(+)
```

**E1**

```powershell
git grep -n -E 'demo/backfill|historical 7-class|2 .*False' 31ae305963bc57cec4c2f75e20a5df81b75f0dad -- app/evolve.py docs/plan/evidence/self-improve-2026-12-12/summary.md
```

```text
MAIN:app/evolve.py:9:pipeline; it is a demo/backfill, not a live autonomous model loop.
MAIN:app/evolve.py:95:        "note": "offline held-out gate; not wired into the repair pipeline (demo/backfill)",
MAIN:docs/plan/evidence/self-improve-2026-12-12/summary.md:8:| 2 | False | 1.0000 -> 0.8571 |
MAIN:docs/plan/evidence/self-improve-2026-12-12/summary.md:14:The accepted gate is the historical 7-class backfill (5/7 -> 7/7 on the
```

**E2**

```powershell
git grep -n -E 'prompt = build_prompt_from_sanitizer|template guard .or|record = run_plan|prompt = build_prompt_v3' 31ae305963bc57cec4c2f75e20a5df81b75f0dad -- scripts/auto_repair.py scripts/run_auto.py pipeline/ai/provider.py
```

```text
MAIN:pipeline/ai/provider.py:208:        prompt = build_prompt_v3(contract, finding, view, poc)
MAIN:scripts/auto_repair.py:11:    -> template guard (or --triage-only prompt preview)
MAIN:scripts/auto_repair.py:216:    prompt = build_prompt_from_sanitizer(
MAIN:scripts/run_auto.py:144:            f"no template guard for class {contract['defect_class']!r}; "
MAIN:scripts/run_auto.py:334:            record = run_plan(contract, view, poc, api_key=_load_key(args),
```

**E3**

```powershell
git grep -n -E '^def (propose|offline_placeholder_writer|review_before_gate|budgeted_attention_points|injected_skill_ids_for|record_participation|assemble_expert_prompt)|enabled: bool = False|^FAILURE_RESULTS' 31ae305963bc57cec4c2f75e20a5df81b75f0dad -- pipeline/evolve
```

```text
MAIN:pipeline/evolve/critic.py:142:def review_before_gate(
MAIN:pipeline/evolve/proposer.py:74:FAILURE_RESULTS = ("rejected", "unsupported", "crashed")
MAIN:pipeline/evolve/proposer.py:240:def propose(sweep: dict[str, Any], *, writer: HypothesisWriter) -> dict[str, Any]:
MAIN:pipeline/evolve/proposer.py:277:def offline_placeholder_writer(context: ProposeContext) -> list[dict[str, Any]]:
MAIN:pipeline/evolve/repair_path.py:81:def budgeted_attention_points(
MAIN:pipeline/evolve/repair_path.py:116:def injected_skill_ids_for(
MAIN:pipeline/evolve/repair_path.py:152:def record_participation(
MAIN:pipeline/evolve/repair_path.py:177:def assemble_expert_prompt(
MAIN:pipeline/evolve/repair_path.py:184:    enabled: bool = False,
MAIN:pipeline/evolve/repair_path.py:285:    enabled: bool = False,
```

**E4**

```powershell
git grep -n -E 'repaired = sum|evidence_mode: bool = False|no constraint is applied|Only attributed skills retire|measurement hold-out cases leaked|^def (evaluate_gate|apply_gate)' 31ae305963bc57cec4c2f75e20a5df81b75f0dad -- pipeline/evolve/gate.py
```

```text
MAIN:pipeline/evolve/gate.py:23:  the regressed cases. Only attributed skills retire; unrelated skills stay
MAIN:pipeline/evolve/gate.py:114:    repaired = sum(1 for case_id in ids if cases[case_id].get("repaired") is True)
MAIN:pipeline/evolve/gate.py:598:def evaluate_gate(
MAIN:pipeline/evolve/gate.py:608:    evidence_mode: bool = False,
MAIN:pipeline/evolve/gate.py:628:    unmeasured: no constraint is applied and the legacy acceptance behavior
MAIN:pipeline/evolve/gate.py:796:                "measurement hold-out cases leaked into gate inputs: "
MAIN:pipeline/evolve/gate.py:971:def apply_gate(
```

**E5**

```powershell
git log -3 --oneline --abbrev=7 31ae305963bc57cec4c2f75e20a5df81b75f0dad
```

```text
31ae305 feat(verify): accept one declared injection delta in V0/V1 (#202) (#208)
9614271 feat(repair): wire cave-free injection into apply_instruction_guard (#191) (#201)
3f10c47 feat(contract): ADR-0011 injection exception + InstructionGuardManifestV1.injection (#202) (#205)
```

**E6**

```powershell
git grep -n -A 2 -E '"id": "(audit|verify|evolve)"' 31ae305963bc57cec4c2f75e20a5df81b75f0dad -- modules.json
```

```text
MAIN:modules.json:121:      "id": "verify",
MAIN:modules.json-122-      "title": "Deterministic checks and verdict writer",
MAIN:modules.json-123-      "seat": "M3",
--
MAIN:modules.json:197:      "id": "audit",
MAIN:modules.json-198-      "title": "Audit runner, rubric and report",
MAIN:modules.json-199-      "seat": "M4",
--
MAIN:modules.json:280:      "id": "evolve",
MAIN:modules.json-281-      "title": "Self-improvement, held-out gate and skill-library governance",
MAIN:modules.json-282-      "seat": "M1",
```

**E7**

```powershell
git grep -n -E '^def validate_primitive|PRIMITIVE_TO_ACTION.get|^def required_action|payload.*attention_points.*list' 31ae305963bc57cec4c2f75e20a5df81b75f0dad -- pipeline/ai/prompt.py
```

```text
MAIN:pipeline/ai/prompt.py:38:def required_action(primitive: str | None) -> str:
MAIN:pipeline/ai/prompt.py:48:    return PRIMITIVE_TO_ACTION.get(primitive, "site_guard")
MAIN:pipeline/ai/prompt.py:51:def validate_primitive(plan: dict | None, primitive: str | None) -> dict:
MAIN:pipeline/ai/prompt.py:413:            payload["attention_points"] = list(attention_points)
```

**E8**

```powershell
git grep -n -E '^def (bind_holdouts|verify_holdout_binding|mandatory_results_from_verdict|verify_cases_only|verify_candidate)|^VERIFIED =' 31ae305963bc57cec4c2f75e20a5df81b75f0dad -- pipeline/evolve pipeline/verify
```

```text
MAIN:pipeline/evolve/manifest.py:77:def bind_holdouts(
MAIN:pipeline/evolve/manifest.py:111:def verify_holdout_binding(manifest: dict[str, Any]) -> dict[str, Any]:
MAIN:pipeline/evolve/repair_path.py:310:def mandatory_results_from_verdict(verdict: dict[str, Any]) -> dict[str, bool]:
MAIN:pipeline/verify/canonical.py:21:VERIFIED = "verified_against_stated_criteria"
MAIN:pipeline/verify/case_oracle.py:185:def verify_cases_only(
MAIN:pipeline/verify/multiclass.py:165:def verify_candidate(
MAIN:pipeline/verify/verdict.py:263:def verify_candidate(
```

MAIN abbreviates 31ae305963bc57cec4c2f75e20a5df81b75f0dad in grep output.
