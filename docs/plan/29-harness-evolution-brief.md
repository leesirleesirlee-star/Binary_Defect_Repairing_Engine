# Brief for an external model: harness-centric evolution for a binary-repair engine

**Audience:** an external LLM (GPT) that does NOT know this repository. Everything
needed to do the task is stated below; the deliverable is a design, not repo edits.

## 0. What this project is

A local tool that repairs known memory-safety defects in Linux x86-64 ELF binaries
**without source code**, and — critically — **verifies each repair deterministically**
before claiming anything. The whole product is built around one non-negotiable idea:
**the verifier is the only thing that decides "fixed"**; the AI only authors, it never
decides.

The pipeline (deterministic scaffold, the AI is only one authoring step):

```text
upload binary + cases
  -> crash capture (guest runs the binary)
  -> deterministic router: sanitizer error kind -> one of THREE closed mechanisms
        (guard / skip / replace)
  -> AI authors a guard as a DECLARATIVE PREDICATE IR (not assembly)
  -> deterministic encoder compiles the IR to bytes (+ a trampoline, + cave-free
        segment injection when the binary has no reserved cave)
  -> deterministic verifier (V0 identity .. V5 reapply) + case oracle -> verdict
        (verified_against_stated_criteria / rejected / unsupported / not_run)
  -> honest refusal when a step cannot be done (never "green = success")
```

Three hard rules the design must preserve:
1. the verifier is the only writer of the verdict;
2. missing evidence is `not_run`/`unverified`, never success;
3. the frozen fixture corpus (the "anchor") is never edited to make a patch pass.

## 1. What "evolve" is today, and the honest problem

There is an `evolve` module (`pipeline/evolve/`): a **gated skill library**.

- `proposer.py` turns recorded failures into structured hypotheses
  `{precondition -> behavior_change}`.
- `gate.py` accepts/rejects a hypothesis on a held-out suite (no-regression,
  contamination, cost).
- `repair_path.py` injects accepted "skills" as TEXT ATTENTION POINTS into the
  specialist prompt.
- `critic.py` does a structural review before the gate.

The mechanics are correct and tested. **But a recent end-to-end test showed no
improvement from the evolve framework.** The honest reasons (already diagnosed):

1. The loop is not wired: the proposer uses a STUB writer, and "failure -> propose
   -> gate -> inject -> re-run -> measure" never runs in the real repair driver.
2. The "skills" are in-context text hints, so they can only fix AUTHORING errors
   (the AI wrote the wrong action), NOT engine-capability gaps (a missing encoder
   form, no cave-free injection, a missing verifier matcher). The recent real
   improvement (0 -> 10/10 on one corpus) came from MANUAL ENGINEERING, not evolve.
3. When the task pass rate is very low, in-context learning from one rollout cannot
   improve — that is expected, not a bug.

So the previous label "self-evolution" was an overclaim. The module is a correct
"gated authoring-skill library"; it is NOT "the system teaches itself to fix binaries".

## 2. The optimization direction (frontier-grounded, this is what to design)

Three 2026 insights anchor the direction:

- **"Self-evolution is in the harness, not the model"** (OpenAI's Lilian Weng): the
  deterministic scaffold (verifier + routing table + gate + case oracle) is the
  evolving substrate; the model is only a proposer.
- **Determinism threshold** (Grounded Scaling 2026): environment-side evolution
  accumulates capability monotonically *only if* the verification signal exceeds a
  determinism threshold and a verifier-quality threshold. This engine's verifier is
  deterministic — it clears that threshold — which is the real differentiator.
- **"Capability investment belongs in the task-solving engine, not the evolver"**
  (The Last AI Built by Humans, 2026): engine capabilities (encoder forms, cave-free
  injection, verifier matcher, non-crash localisation) are a SEPARATE track from
  in-context authoring skills.

Resulting **two-track model** (this is the design target):

| Track | What it changes | How it improves | Can evolve learn it? |
|---|---|---|---|
| A. capability | encoder / verifier / localiser / patch mechanism | adds NEW ability | **No** — engineering, gated by fixtures |
| B. authoring skill | the AI's action/primitive choice | reduces authoring errors | **Yes** — in-context, gated, measurable |

Both tracks share ONE deterministic verifier as the anchor. The verifier itself is
anchored by the frozen fixture corpus (never co-evolved, per "Who Verifies the
Verifier": a co-evolved verifier can collapse to always-pass and still look good).

## 3. THE TASK (what to design, concretely)

Produce a **design document** (not code) for a "harness-centric evolution" that makes
the evolve module genuinely and honestly useful, with these five sections:

1. **Re-positioning.** A precise, honest definition of the module (recommend:
   "deterministic-verifier-anchored harness evolution", not "self-evolution"), and
   the boundary it must not cross.

2. **Track-B wiring (authoring skills) — make it actually work.**
   - A concrete end-to-end loop: recorded failure -> REAL proposer (an LLM writes a
     structured hypothesis; no stub) -> gate -> inject into the prompt -> re-run ->
     measure.
   - The exact MEASURE of success: authoring-error rate (e.g. action/primitive
     mismatch), NOT verified-rate — and a minimum pass-rate below which the loop
     must honestly report "cannot learn yet" instead of pretending.

3. **Track-A wiring (capabilities) — the capability-unlock loop.**
   - Evolve does NOT learn capabilities, but it CAN orchestrate them: rank missing
     capabilities by (failure frequency x business value x unlock cost), propose an
     unlock, and GATE the unlock with the deterministic verifier (the newly-enabled
     cases must flip from unsupported -> verified, with no regression on held-out).
   - A data structure (a "capability ledger" separate from the skill ledger) for this.

4. **Verifier anchoring.** How the frozen fixture corpus + case oracle stay the
   immutable anchor; what evolve is forbidden to touch; how to detect/prevent the
   "fit the oracle to the candidate" failure mode.

5. **Honest metrics.** A small set of numbers that would convince a sceptical
   reviewer the loop genuinely helps (for Track B: authoring-error reduction; for
   Track A: unsupported->verified flips on held-out; both with a cost budget).

Constraints to respect: determinism (no non-deterministic steps in the loop), the
verifier is the only verdict writer, the frozen corpus is never edited, and every
claim carries a hash + a command + an observed output.
