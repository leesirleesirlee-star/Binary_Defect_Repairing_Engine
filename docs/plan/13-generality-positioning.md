# Generality positioning: what the method transfers to, and what it does not

**Status:** scope and roadmap note (the companion promised by
[`12-multiagent-localization.md`](12-multiagent-localization.md)).
**Owner:** M1 (companion planned in the experiment report); completed by Lead on
2026-12-12 with repository evidence links.
**Companion evidence:** [`14-coverage-matrix.md`](14-coverage-matrix.md) (class
coverage), [`11-forward-roadmap.md`](11-forward-roadmap.md) (L0–L4 plan),
[`evidence/G5-RECORD.md`](evidence/G5-RECORD.md) (dynamic evidence).

## 0. The one-paragraph position

The method — *contract + frozen corpus, deterministic localisation, class-level
repair move, guard-DSL instantiation, deterministic verifier* — is **class-agnostic
in its evidence discipline** but **class-specific in its repair vocabulary**. It
transfers to any defect whose fix can be expressed as a call-site guard the engine
can compile and whose correctness can be decided by a frozen case set. It does not
transfer to defects whose repair requires changing semantics outside that vocabulary
(whole-arithmetic rewrites, ownership redesign, application-layer policy). The claim
we defend is therefore: *a growing, honest, closed set of call-site-repairable
classes*, not "general binary repair".

## 1. What is class-agnostic vs class-specific

| Layer | Class-agnostic? | Evidence / notes |
|---|---|---|
| Contract + frozen cases between model and verdict | yes | every fixture; `verification-argument.md` |
| Deterministic disassembly + call-site localisation | yes | `pipeline/analyze`, #100 exact on 4 fixtures + UAF use-site note |
| Guard DSL + deterministic encoder | yes (as a language) | ADR 0007; guard shapes compile |
| CRC/differential oracle, V0–V5 verifier | yes | guest runs for 121/122/125/416/476/134 |
| Class → repair-move mapping | **no — the closed set** | heap/stack → length guard; UAF → remove/defer free; NULL → null guard; div0 → divisor guard; int overflow → arithmetic guard; format → literalize |
| Free-vs-use policy, root-cause choice | **no — per class** | UAF crash site ≠ patch site: the shipped demo refuses to guess instead of forcing the use site |
| Sanitizer report → error-kind router | mostly agnostic, but unimplemented | experiment R7–R10 used simulated reports; shipped pipeline takes the class from the contract |

## 2. Class-by-class status (as of 2026-12-12)

| Class | Repair move | Dynamic evidence | Generality confidence |
|---|---|---|---|
| CWE-121 stack write | length/NUL guard | signed G1–G4 | high (signed reference case) |
| CWE-122 heap write | length/NUL guard | CI guest | high |
| CWE-125 over-read | read-side NUL scan | Lima guest; live variant V0–V5 | high (read-side companion to 122) |
| CWE-416 use-after-free | remove/defer free | CI guest | medium (leak-free policy; one fixture) |
| CWE-476 null deref | null guard | CI guest + live model-authored guest | high (two authoring routes) |
| CWE-134 format string | literalize format | CI guest | high |
| CWE-415 double free | remove one free | **primitive ready, no dynamic fixture** | conditional |
| CWE-190 integer overflow | arithmetic guard | experiment-only (R10 synthetic) | research direction; not in engine vocabulary today |
| CWE-369 division by zero | divisor guard | experiment-only (R9 synthetic) | research direction; not shipped |
| CWE-908 uninitialized | none clean | unsupported | none |
| application-layer Top-25 | policy/semantics | out of scope for a binary micro-patch | none claimed |

**Key honesty point:** the experiment claims R9/R10 as "generalization" because the
method *localised and proposed* compilable guards on synthetic non-memory-safety
classes. That is evidence for the *design's* generality, not evidence that the
shipped engine supports those classes. The shipped engine's dynamic evidence set is
the six rows above; 190/369 remain experiment-only.

## 3. The generality ladder (how we would earn stronger claims)

| Level | Generality claim | What must be true | Current status |
|---|---|---|---|
| **L0** (now) | the six registered fixtures/patchable classes | frozen manifest + reserved cave + guest oracle | done |
| **L1** | same fixture family, contract derived from cases | case-driven contract + holdout/mutation suites | not implemented (#102 open) |
| **L2** | binaries without a reserved tail | cave discovery or segment extension with verifier proof | not implemented |
| **L3** | stripped binaries | localisation without symbols (behaviour + structure) | not implemented; #100 uses symtab/PLT |
| **L4** | non-crashing defects | not designed | no claim |

Entering a level requires an acceptance record that closes the previous one; the
ladder is a commitment device, not a marketing slide.

## 4. What would falsify the generality claim

1. A class inside the mapping fails on a *different binary of the same class* for
   reasons other than cave/toolchain — that shrinks the high-confidence rows.
2. The "call-site-repairable" boundary turns out to exclude most real memory-safety
   CVEs (e.g. repairs routinely need allocation/ownership changes) — then the honest
   set is a niche, not a general method.
3. A case-derived contract (L1) cannot be made sound enough for a held-out case set —
   then every claim stays tied to human-frozen contracts.
4. Sanitizer integration (step 1 of the architecture) cannot classify real reports
   deterministically enough — then the router premise weakens.

## 5. How to expand honestly

1. **Add one class at a time**, with a fixture, a contract, a primitive, and guest
   evidence (the process in `07-multi-class.md`).
2. **Prefer read-side and length-side variants** where the same primitive family
   applies (787/125/121/122) — marginal cost is low and the mapping stays closed.
3. **Do not add a class to the coverage table before its dynamic verdict exists**;
   mark it *primitive ready* or *analysis only* instead.
4. **Record refusals**: classes where the crash site differs from the repair site
   (UAF use/free) must return `unsupported` from the auto chain, as it does today.
5. **Re-baseline the experiment** (R6/R10 style) on any new class until its policy is
   settled; raw logs and model metadata must be committed (report section 1.7).

## 6. Relationship to the other documents

- [`12-multiagent-localization.md`](12-multiagent-localization.md) — the experiment
  series and architecture; this note is its scope companion.
- [`14-coverage-matrix.md`](14-coverage-matrix.md) — the honest CWE matrix for the
  acceptance images.
- [`11-forward-roadmap.md`](11-forward-roadmap.md) — L0–L4 engineering plan.
- [`07-multi-class.md`](07-multi-class.md) — the class-addition process and gates.
- [`15-differentiators-evidence.md`](15-differentiators-evidence.md) — what the
  four "beyond SOTA" claims can and cannot say.

## 7. The binary-repair landscape (2026-12-12; replaces looser wording)

The related work made explicit, and the precise wording we defend:

| Work | Route | Status |
|---|---|---|
| Scribe (EuroS&P 2026) | decompile → source patch → binary-aware recompilation | public; 13/14 real CVEs without source |
| BRAVADO (SBIR) | LLM-guided binary patching | defence research, closed |
| "Do Language Models Still Need the Compiler?" (arXiv 2611.35246, 2026-11) | LLM directly edits executable bits, no source, no compiler | capability study on AArch64; reports a **decoding bottleneck** — the strongest model reaches 98 %, the rest at most 38 %, 10/11 failures one bit off |

The precise claim (replaces "公开领域几乎没有"):

> As far as our search shows, there is no public *system* combining (a) a model
> authoring machine-code patches directly (no decompile, no recompile) with (b) a
> deterministic verifier and a frozen evidence chain. Scribe takes the
> decompile-recompile route; BRAVADO is closed defence research. A late-2026
> capability study shows LLMs struggle to edit raw executable bits (the "decoding
> bottleneck"); our guard DSL sidesteps it — the model writes symbolic role-level
> guards and a deterministic encoder produces the bytes.

Honesty notes: "as far as our search shows" is a search claim, not code evidence;
a full related-work sweep is required before any published "first" claim. The
window is narrowing — the direct-edit study appeared in 2026-11.
