# Generality path: three closed mechanisms, three component generalizations

**Status:** design record. **Owner:** M1. **Supersedes:** the "one primitive per
class" phrasing anywhere in earlier plans — that framing is banned here.

## 1. The product is general binary vulnerability repair

The scope is general binary vulnerability repair, **not** memory-safety
micro-patching. Memory safety is only the *current* implemented slice; the
ceiling is "any defect expressible as a precondition check", which spans
memory safety, arithmetic (overflow / division / uninitialised), format
strings and more.

## 2. The mechanisms are a closed set of three

`FixPlanV3.action` already enumerates the whole set; there is no fourth:

| action | meaning |
|---|---|
| `site_guard` | check a precondition, branch on it (guard) |
| `bypass_call` | skip a defect instruction (UAF / double-free) |
| `literalize_format` | replace an operand with a constant (format string) |

`arithmetic_guard`, `divisor_guard`, `init_guard` and the like are **not new
mechanisms**: they are `site_guard` with a *different precondition*. Generality
never comes from adding mechanisms; it comes from the guard DSL being able to
express the precondition.

## 3. The banned anti-pattern

- One primitive per class (e.g. "add `arithmetic_guard`, then `divisor_guard`").
- One role signature per callee (e.g. "add `printf`, then `fprintf`, ...").
- One error kind per report phrasing.

These all grow a lookup table per instance instead of generalising one
component once. Rejected.

## 4. Three component generalizations (each done exactly once, closed)

| # | Component | From (narrow) | To (general) | Kills |
|---|---|---|---|---|
| 1 | **Guard DSL** | memory-safety roles `destination/source/size` | arbitrary preconditions over operands + predicates (one closed DSL) | per-class primitives |
| 2 | **Encoder** | call-site redirect to an RX cave, ET_EXEC only | trampoline rewriting: any instruction + full register/flag save-restore + PIE relocation | store-kind sites + PIE |
| 3 | **Localizer** | crash-driven (needs a failing input + crash) | non-crash signal (static / taint / pattern) | no-signal defects (format string, non-triggered) |

The router stays a **closed error-kind vocabulary → 3-mechanism routing** table;
it is completed once over the finite sanitizer vocabulary, never extended per
case.

## 5. No recompile (decision)

The route is pure binary rewriting: the AI authors a guard, the deterministic
encoder emits bytes and a trampoline redirect. There is **no** whole-program
recompile and **no** function-level recompile route — that was dropped. A
"patch-level compiler" (the encoder) is not a "program-level recompile".

## 6. The honest boundary

The guard paradigm covers every defect expressible as a precondition check. The
one family it cannot express is a **logic bug** (the algorithm itself is wrong,
or the fix needs a data-layout change). Recompilation would not fix those either
— it can only reproduce the original logic, not correct it — so dropping
recompile loses nothing there.

## 7. Issue mapping

- #149 — primitive enforcement over the 3-mechanism action enum (done).
- #150 — implement `literalize_format`, 1 of the 3 closed mechanisms.
- #116 — encoder generalization (trampoline rewriting, L2+L3 collapse).
- #152 — guard DSL generalization (roles/operands from instruction semantics).
- #162 — collapse the router to the 3 mechanisms.
- **non-crash localizer** — generalization #3, future.

## 8. Legacy smells being purged (self-audit)

The narrow implementation leaked the first fixture and per-class/per-callee tables
into the pipeline. These are all removed by the same generalisation:

| Smell | Where | Task |
|---|---|---|
| hardcoded `strcpy@plt` guard, 32-byte buffer, "31/32-byte boundary" | `repair/guard.py`, `analyze/finding.py`, `verify/checks.py`, `ai/prompt.py` | de-hardcode fixture task |
| per-defect-class `role_map` (class -> rdi/rsi) | `ai/prompt.py` `build_prompt_from_sanitizer` | #152 (roles from call-site semantics) |
| call-site + cave + `0xE8` redirect crutch | `analyze/localise.py`, `analyze/detect.py`, `repair/apply_*.py`, `repair/cave_finder.py`, `verify/checks.py` | #116 |
| per-callee `_SIGNATURES` table | `analyze/roles.py` | #152 (#151 closed) |

The target state: no fixture-specific constant, no per-class table, no per-callee
table, no call-site assumption — only the three closed mechanisms plus the three
component generalisations.
