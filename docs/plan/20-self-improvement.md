# Grounded self-improvement for the repair engine (research note)

**Status:** recorded future direction — **not scheduled**. Revisit after the B-line
sweep (#125/#126) has produced a feedback backlog and the learning loop is proven.
**Owner:** M1. **Companion:** `docs/plan/13-verification-hardening.md` (verdict
hardening), `docs/plan/19-benchmark-metrics.md` (frozen metrics).

## 1. The idea

"Use every repair and sweep as training signal": the engine should grow stronger
with use. Concretely: an agent extracts **lessons** ("attention points") from
failures and successes, and the engine applies them to its own knowledge — a
Voyager-style **skill library with self-evolution** [1][2]. The selling point is
not "self-improving" but **"improves with use, and every improvement carries
external evidence"**.

## 2. Why this is safe for us (and where RSI is not safe in general)

The Voyager trinity is *curriculum – skill – verification*, with one anchor:
**the environment is the ground truth that closes the loop** [1]. Our environment
is already external and immutable: the frozen corpus plus the deterministic
verifier, which is the only writer of the verdict. The judge never changes, so the
classic RSI failure of a self-graded loop is structurally avoided.

The literature names the risks we must still engineer against:

- **model collapse** — training recursively on one's own outputs loses the
  distribution tails and degrades (Shumailov et al., Nature) [3];
- **reward hacking** — degradation can coincide with *rising* self-test scores,
  because the model is also writing its own questions [4];
- **self-preference** — models favour their own generations [4].

## 3. The mitigations we would adopt (from the literature)

1. **Falsification-gated lessons** [5]: each lesson is a structured hypothesis
   `{precondition -> behaviour change}`, kept only if a **held-out suite** does not
   regress after adding it; rejected otherwise.
2. **Skill-library governance** [6]: accumulation alone drifts ("library drift");
   governance = router (when a lesson applies) + critic + **retirement** (a lesson
   that stops helping is retired). With governance, pass@1 rose from 0.258 to 0.584
   in the reported study.
3. **Verifier/critic is the body, not an option**: removing the critic cut
   discovered skills by 73 % in follow-up work [7].
4. **Held-out anchor**: a permanently unseen slice of the frozen corpus, used only
   to gate lessons — the loop can never study for this exam.

## 4. Three autonomy tiers (proposed)

| Tier | Content | Gate | Autonomy |
|---|---|---|---|
| L1 probe checklist | failing inputs become must-probe cases per class | verifier's own fail-to-pass filter | fully automatic |
| L2 lesson notes | AI-distilled "attention points" as structured hypotheses | held-out suite falsification gate + retirement | automatic + gated |
| L3 router/playbook edits | class→move table row changes | same gate + periodic M1 audit (per class, not per bug) | gated + audit |

## 5. Why deferred (triggers to revisit)

1. Self-improvement needs **data**: the learning loop (#126) and the B-line sweep
   (#125) must first produce failure clusters and a feedback backlog.
2. The held-out suite, lesson schema and retirement policy need to be designed and
   frozen before any lesson is written — otherwise drift is guaranteed.
3. Priority today is the acceptance PR (#113) and the first benchmark numbers
   (#123–#126).

## 6. Related work — the field already does this (2026-12-12 note)

Self-learning repair agents are **not** a differentiator: dedicated papers exist,
all source-level, with the mechanisms we would need already described.

- **SWE-Exp: Experience-Driven Software Issue Resolution** — cross-issue
  experience accumulation and reuse for repair agents ("current agents act as
  memoryless explorers").
- **ExpeRepair: Dual-Memory Enhanced LLM-Based Repository-Level Program Repair**
  (ACM on Software Engineering) — continuously accumulates and reuses historical
  repair experiences via a dual-memory system; reports significant gains.
- **SkillRevise** — execution-grounded iterative refinement of agent skills with a
  general memory of repair principles; skills transfer across executors.
- **Positive-only induction critique** — Voyager-class induction learns only from
  successful rollouts and is blind to failure modes; later frameworks add quality
  gating and failure-aware learning.
- **WikiSkill** — a live self-improvement loop with regression-gated acceptance
  (~$0.09/iteration), including rejection on regression.
- **Industry engineering practice** — offline evolution loops with root-cause
  diagnosis, candidate generation, validation gates and **automatic rollback to a
  known-good version when key metrics regress** (the falsification gate we would
  use is already described in engineering literature).

The only possibly-open niche: none of the above targets **binary, no-source
repair with a deterministic verifier and a frozen evidence chain as the
improvement anchor**. That narrow claim still needs a full related-work sweep
before it can be asserted, and the window is short.

**Conclusion:** self-improvement stays a *future research direction*, not a
selling point or a claimed differentiator. The durable moat remains: direct
machine-code authoring without source, the deterministic certificate/evidence
chain, zero training data, honest refusal — plus the real-corpus numbers still
to be earned.

## 7. References

[1] Curriculum-Skill-Verification Trinity (Voyager architecture note):
<https://raw.githubusercontent.com/curiositech/port-daddy/refs/heads/main/docs/research/agent-skills-expansion-20260924/drafts-pending-review/wang-2023-voyager/references/curriculum-skill-verification-trinity.md>
[2] Wang et al., *Voyager: An Open-Ended Embodied Agent with LLMs*, arXiv:2305.16291.
[3] *Recursive Self-Improvement in AI: From Bounded Self-Refinement to Autonomous
Research Loops*, arXiv:2607.07663 (model collapse, Shumailov et al., Nature).
[4] 《大模型如何自我进化？从闭环机制到反直觉挑战》（模型崩溃、奖励作弊、自我偏好）.
[5] *When Should Agents Remember? Falsification-Gated Self-Evolution for LLM
Agents*, NeurIPS 2026.
[6] *Library Drift: Diagnosing and Fixing a Silent Failure Mode in Self-Evolving
LLM Skill Libraries*, arXiv:2605.19576.
[7] *When the World Is the Test Suite*, arXiv:2611.22291 (removing the critic cuts
skill discovery by 73 %).
[8] *SWE-Exp: Experience-Driven Software Issue Resolution* (cross-issue repair
experience accumulation).
[9] *ExpeRepair: Dual-Memory Enhanced LLM-Based Repository-Level Program Repair*,
ACM on Software Engineering, 10.1145/3808181.
[10] *SkillRevise* (execution-grounded iterative skill refinement).
[11] *WikiSkill* (regression-gated live self-improvement loop).
[12] *AI Agents in Depth* (offline evolution loops: validation gates and automatic
rollback to known-good versions).
