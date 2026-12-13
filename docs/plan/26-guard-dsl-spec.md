# Guard DSL specification: authoring surface vs compiler internals

**Status:** direction (binding baseline for the DSL work). **Owner:** M1. **Implementer:** M5.
**Companion:** `docs/plan/23-generality-path.md` (3 mechanisms + component generalisations),
`docs/adr/0007-model-authored-machine-code.md`, `docs/interfaces/dsl-v1.md`.
**Absorbs:** the DSL internal-method experiments under
`docs/repair/experiments/dsl-internal-methods/` (compiler-internal layer only).

## 0. The one-line direction

**The AI writes a *guard intent* (a composable relational predicate); the
deterministic encoder owns all machine encoding.** The DSL's job is only to
express *what to check*; it never expresses *how to encode it into x86-64*.

## 1. Two layers, and which one this spec is about

| Layer | Question it answers | Owner | Status |
|---|---|---|---|
| **authoring surface** | what does the AI write? | this spec | **redesign now** |
| **compiler internals** | how does the encoder encode it? | `asm64.py` | keep; apply the experiment findings |

The prior DSL experiments (jump encoding, relocation, role validation) are all
**compiler internals** — correct and retained, but they are *not* the DSL design
and must never leak into the authoring surface.

## 2. Authoring surface: a minimal composable relational-predicate IR

The AI emits a small, closed, homoiconic predicate IR (S-expression style), not
assembly and not a per-class named check.

```text
intent  := (guard operands predicate)
operand := semantic name of a value at the defect site (e.g. size, index,
           divisor, buffer, source, destination) — derived by the localiser,
           never a raw register or an address
predicate := (and p p) | (or p p) | (not p)
           | (rel op operand operand-or-literal)
rel     := == != < <= > >=            (6 operators, closed)
action  := reject | accept            (accept may mean "skip" per the mechanism)
```

**The three closed mechanisms** remain the only top-level intents:

- `guard` — a relational predicate; reject if it does not hold.
- `skip` — bypass the defect instruction (no predicate).
- `replace` — substitute a constant operand (no predicate).

Any precondition is a boolean combination of the 6 relations over the site's
semantic operands. `length_check` is `(<= size capacity)`; `null_check` is
`(!= ptr 0)`; `overflow_check` is `(< (+ a b) a)`. There is **no** named
per-class check and **no** assembly.

## 3. Compiler internals (retained, encoder-only)

The deterministic encoder `asm64.py` owns, and the DSL must never expose:

- opcode and mod/rm encoding (including `div`/`idiv` `F6`/`F7` forms);
- branch displacement size (fixed rel32 now; adaptive rel8/rel32 for new guards
  per the experiment: saves 59 bytes across 20 fragments, 7/7 long-jump parity);
- label resolution (two-pass for forward labels, 20/20 per the experiment);
- register allocation and role-to-register binding.

Deep role/operand-map input validation (10/10 accepted, 4/4 malformed rejected)
is a repair-side input guard, **not** a substitute for the analysis side's
semantic operand derivation (#152).

## 4. Certificate-friendliness (the commercial moat)

The predicate IR must be structured so that `intent -> bytes -> certificate` is a
deterministic chain: the encoder emits the V4 certificate proving "a
compare-and-branch precedes the guarded operation; no forbidden effect" from the
IR alone. A free-form or machine-level DSL would break this chain.

## 5. Acceptance criteria

- [ ] the DSL token vocabulary contains **zero** machine-encoding concepts
      (no opcode, no `F6`/`F7`/mod-rm, no register allocation, no branch displacement)
- [ ] the AI's authoring surface is the predicate IR of section 2 (closed: 6 rels +
      3 combinators + 2 actions + semantic operands)
- [ ] `guard` / `skip` / `replace` are the only top-level mechanisms; no per-class,
      per-callee or per-instruction-shape additions
- [ ] operands come from semantic derivation (analysis), never from a class/function table
- [ ] the encoder compiles any valid IR deterministically to bytes + a certificate
- [ ] the compiler-internal findings (adaptive rel8/rel32, two-pass relocation, deep
      role validation) stay inside `asm64.py` and never appear in the DSL
