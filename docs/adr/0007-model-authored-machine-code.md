# ADR 0007: model-authored machine code via a guard DSL (supersedes primitive selection)

- **Status:** proposed (draft for the C0 decision; not yet signed)
- **Date:** 2026-12-05
- **Deciders:** M1 (lead/contract); M5 (compiler), M3 (generic certificate), M4
  (prompt), M2 (console) to review
- **Supersedes:** ADR 0005 section 3 ("The model composes audited primitives")
  only. Everything else in ADR 0005, and the G1-G5 evidence, are unchanged.
- **Related:** `docs/plan/10-dsl-vision.md`, `docs/interfaces/dsl-v1.md`

## Context

ADR 0005 §3 made the model **select** one of four audited primitives and
explicitly said it "does not author raw machine code." That was the correct
first move to get breadth with deterministic evidence, but it does not satisfy
the project brief. The brief's route 1 is to **generate machine-instruction
patches directly at the binary layer**, and the review will ask whether the
model authors the repair, not whether it picks a menu item. Route 2
(decompile -> C -> recompile -> backfill) is explicitly out of scope for this
increment.

Two facts already prove the capability exists and the risk is real:

- The signed G2/G3 chain is a genuine instance of model-authored machine code:
  the model's raw response in `docs/audit/raw/run-2.json` contains the
  `new_bytes` for a 90-byte guard stub, applied byte-for-byte by
  `pipeline/repair/apply_fixplan.py`, verified 9/9 on the guest (`G3-RECORD.md`).
- That instance was unconstrained hex: the model hand-encoded x86-64, the bytes
  could drift from the assembly source, and the verifier could only pattern-match
  one known layout (V4). One good sample is not a repeatable, certifiable
  capability.

So the question is not "can the model write machine code" but **how we let the
model author machine code whose bytes are correct and whose effects we can
certify**. That is exactly what the brief lists as the hard part: encoding
length, ABI, register use, relocation, control flow and memory layout, plus
automatic correctness verification. The constraints below are the answer to that
hard part, not a dodge around it.

## Options

1. **Keep primitive selection (ADR 0005 §3).** Safe and already built, but the
   model does not author the repair; it fails the brief's "AI 驱动" requirement.
2. **Free-form raw hex (the G2 pattern).** The model authors bytes directly. It
   fails certifiability and repeatability: hand-encoded bytes, no structure, a
   verifier that can only match one layout, and no defence against a wrong
   register or a forbidden side effect.
3. **Guard DSL.** The model authors a guard program of machine instructions over
   symbolic roles; the deterministic encoder compiles it to bytes; a generic
   certificate proves shape and effects; the human reviews the logic; the guest
   decides behaviour.

## Decision

Adopt option 3.

1. **The model is the author of the machine code.** It writes a guard program —
   a sequence of x86-64 instructions in a restricted dialect — that becomes the
   patched bytes. `FixPlanV3` carries that program. Assembly is the readable form
   of machine code; the encoder is a deterministic back-end (like `as` or `gcc`),
   not a repair decision-maker. The model never writes a role-bound register name
   or a raw byte string.
2. **Role binding removes a whole class of wrong-register errors.** The finding
   (`FindingV3`) freezes which register holds each role at the site
   (`destination` / `source` / `size`). The plan references the role-bound
   registers only through role placeholders; the compiler maps roles to registers
   from the finding. A plan that names a role-bound register directly is
   rejected. Other registers are usable as scratch. This is a correctness
   mechanism, not a permission restriction.
3. **The encoder is the only writer of bytes; the reject and accept paths are
   engine-owned.** The model authors the *checks* (compare / branch / scan);
   the engine owns the *consequences*: exactly one accept tail-jump to the
   original callee, and a fixed reject sequence (write the contract message to
   fd 2, `exit_group(1)`). This is how the generated machine code satisfies the
   brief's encoding/ABI/relocation/control-flow/memory-layout constraints.
4. **V4 becomes a generic guard certificate**, replacing four per-primitive
   certificates: decode whitelist, role-map match, exactly one accept tail-jump,
   the engine reject sequence present, size and effect limits, no new
   import/PLT/GOT, no text relocation. Any unrecognised layout is `not_run`,
   never `pass`. The four current primitives become the first compiled templates;
   re-expressing them byte-identically is the C0 gate.
5. **Phasing and stop condition.** C0 (dialect + compiler + generic certificate +
   five negatives, parity on the current guards), C1 (three model runs per class,
   human rubric with an "adequacy" axis), C2 (one composition class, for example
   CWE-190 size clamp + copy bound), C3 (guest evidence). **C0 is the decision
   point:** if the four classes cannot be re-expressed byte-identically or the
   five negatives cannot be rejected deterministically, keep the primitive
   library and record the DSL as future work.

## Consequences

**Positive.** Model authorship is real and becomes the centre of the deliverable;
bytes stay deterministic and reviewable; role binding removes wrong-register
mistakes; one generic certificate replaces four ad-hoc ones; the signed G2/G3
single-class evidence is repositioned as the first proof the model can author
machine code, not thrown away.

**Negative.** The static certificate proves structure, not semantics: semantic
correctness stays with the frozen contract and the guest, exactly as today. A
model can still write a guard that "looks right" but checks the wrong condition;
that is caught by the human adequacy review, the guest and the negative tests,
never by the static certificate alone.

**Neutral.** The test-oracle problem is unchanged. A third schema generation for
the plan and the finding is introduced and must coexist with v1 and v2.

## Follow-up work

- `pipeline/repair/dsl.py` (validator + compiler), generic V4 in
  `pipeline/verify`, `FindingV3` role extraction in `pipeline/analyze`, prompt v3.
- C0 parity tests and the five negative cases.
- Re-express `length_guard` and `null_guard` as `site_guard` guards;
  keep `bypass_call` and `literalize_format` as fixed site actions until they
  are re-expressed.

## Affected artifacts and owners

- Schemas: `FixPlanV3`, `FindingV3` (adds `roles`); `ContractV2` unchanged.
- Interfaces: `docs/interfaces/dsl-v1.md` (new).
- Module paths: `pipeline/repair` (dsl.py), `pipeline/verify` (generic V4),
  `pipeline/ai` (prompt v3), `pipeline/analyze` (role extraction).
- `schemas/README.md` gains two rows when this ADR is accepted.
- `docs/plan/10-dsl-vision.md` is superseded by `dsl-v1.md`.

## Links

- Gate record: to be added at C0.
- PR: to be opened after M1 accepts this ADR.
