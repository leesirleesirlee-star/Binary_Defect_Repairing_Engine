# Multi-agent defect localization and repair: an experiment series and the validated architecture

**Status:** experiment record + design rationale + implementation-status map.
**Owner:** M1. **Editor, revision 2 (rigor and evidence pass):** Lead, 2026-12-12.
**Origin:** the question *"in the AI defect-localization stage, explore multi-subagent
collaborative division of labour — can it improve accuracy?"*
**Companion:** [`13-generality-positioning.md`](13-generality-positioning.md) — class-by-class
scope, generality ladder and what would falsify it.
**Related current evidence:** [`14-coverage-matrix.md`](14-coverage-matrix.md),
[`15-differentiators-evidence.md`](15-differentiators-evidence.md),
[`evidence/G5-LIVE-AI.md`](evidence/G5-LIVE-AI.md),
[`evidence/G5-AUTO-LIVE.md`](evidence/G5-AUTO-LIVE.md),
[`evidence/G5-LIVE-OVER-READ.md`](evidence/G5-LIVE-OVER-READ.md).

**What this document is:** an honest record of an eleven-round, small-n, exploratory
experiment series, plus the architecture it justified and a map of which parts are
now shipped in this repository.
**What it is not:** a benchmark, a statistical proof, or a claim of general
superiority. The protocol and the raw logs have gaps (section 1.7); the shipped
pipeline is a *subset* of the architecture (section 7).

## 0. Executive summary

**Question.** In the AI defect-localization stage, does multi-subagent collaboration
improve localization accuracy — and if not, what does?

**Method.** Eleven rounds, 56 logged agent runs (as reported by M1; raw transcripts
are not committed — section 1.7), five defect classes (null dereference, heap
overflow, use-after-free, division by zero, integer overflow). Every round holds the
roles constant and changes one variable; scoring is binary hit/miss against the
fixture manifest's frozen repair site. The first two rounds and R5–R6 use a
leakage-control protocol (no instance-level hints in the prompt).

**What survived:**

1. **Framing is the largest single lever.** Asking *"which CALL does the engine
   patch, with which primitive?"* instead of *"where is the defect?"* raised
   aggregate localization from **3/8 (37.5 %, 95 % Wilson CI 13.7–69.4 %)** to
   **7/9 (77.8 %, 45.3–93.7 %)** — a pooled, unpaired comparison across different
   fixtures and rounds, not a controlled effect size (sections 3.1–3.2, 4).
2. **Class-level repair knowledge is decisive, and raw dynamic evidence can
   mislead.** In the blind re-test, honest raw dynamic evidence made both UAF agents
   patch the symptom (**0/2**); an address-free, class-level repair-move library
   made both find the free (**2/2**, R6-C4). A structured sanitizer report helps
   (1/2) but is insufficient alone (R7).
3. **The mapping's product is repair-form engine compatibility.** Unconstrained
   models propose source-level semantic fixes ("recompute in 64 bits") that the
   binary engine cannot apply (**0/2 engine-compatible**); the mapping constrains
   output to compilable guards (**2/2**, R10). This framing is, to our knowledge,
   novel; the experiment is small-n and the raw prompts are not yet public.

**Validated architecture (experiment):** sanitizer report → deterministic error
kind → repair-move mapping → one specialist instantiates the move → blind-sampled
candidates → test oracle. **Shipped subset (2026-12-12):** contract + frozen corpus,
deterministic disassembly, guard DSL + encoder, 5-byte redirect + cave,
deterministic verifier V0–V5, guest oracle, crash→call-site localisation (#100),
calling-convention roles (#101), live model-authored `FixPlanV3` (#103), and an
autonomous one-command chain. **Not yet shipped:** sanitizer integration,
executable error-kind router, and blind candidate sampling/iteration (section 7.2).

**Evidence discipline.** Claims below are labelled *verified in this repository*,
*recorded only as summarized experiment tables*, or *open*. No claim outside the
mapping is made; the verdict vocabulary and its boundaries are in
[`../verification-argument.md`](../verification-argument.md).

## 1. Protocol

### 1.1 Hypotheses

- **H1 (framing):** asking for the *patchable call site* and the engine primitive,
  rather than the "root-cause defect", improves localization.
- **H2 (policy):** for classes where the crash site differs from the repair site,
  a class-level repair move (for UAF: remove/defer the free, not the use) is the
  decisive information; more agents or more raw crash evidence is not.
- **H3 (form):** constraining output to the engine's repair vocabulary improves the
  fraction of *engine-applicable* repairs, independent of localization.

### 1.2 Inputs and ground truth

- **Inputs:** the disassembly of one fixture's `handle()` from the ELF (never the
  build source), a crash report / sanitizer-style report, and round-specific
  additions. No fixture source, no build script.
- **Ground truth (frozen repair sites):**

| Fixture / class | Ground truth | Notes |
|---|---|---|
| `null-deref-01` CWE-476 | `call strcpy @ 0x401432` | repair site = call site |
| `use-after-free-01` CWE-416 | `call release @ 0x401448` | crash is the later `puts` use `0x401469` |
| `heap-overflow-01` CWE-122 | `call strcpy @ 0x401451` | repair site = call site |
| synthetic `div-by-zero` CWE-369 | `idiv @ 0x401209` | experiment-only; not in `fixtures/` |
| synthetic `int-overflow` CWE-190 | `imul n*4 @ 0x401209`; crash `0x40121c` | experiment-only; crash site ≠ patch site |

### 1.3 Agents and conditions

2–4 independent LLM agents per condition, with role prompts (crash tracer / call
auditor / constraint checker / repair strategist). Conditions differ by exactly one
of: framing, evidence form (raw crash vs sanitizer-style report), strategy source
(LLM self-classification vs deterministic router), class knowledge (class-level
repair library), or engine vocabulary. Rows where a condition names the answer are
flagged as *leading* and are not used as evidence (R5).

### 1.4 Scoring

The agent's `patch_site` (or `address`) is compared against the frozen
`defect_site` in the fixture manifest: binary hit/miss per agent run. Confidence is
recorded but never used for scoring. Repair-form compatibility (H3) is a separate
binary judgement by the authors: could the proposed repair be expressed as a guard
in the engine's DSL and compiled? This judgement is not blind; it is the weakest
form of evidence here and is labelled as such.

### 1.5 Leakage control and blinding

The first version of the experiment (R3) was invalidated because the hand-written
dynamic history ("r12 freed at 0x401448, used at 0x401469") leaked the answer; the
same applied to the guidance in R5. R6 is the honest re-test: only raw,
honestly-observable evidence (fault address, register snapshot) or an address-free
class-level library is supplied. Rounds are classified as:

- **confirmatory** (pre-specified honest protocol): R6, R7, R8, R9, R10;
- **exploratory**: R1, R2, R4, R11;
- **invalidated / flagged**: R3 (leakage), R5 (leading guidance), R6-C2 (infra
  failure, excluded).

This classification is based on the descriptions in M1's record; the raw prompt
texts would be needed to audit it externally (section 1.7).

### 1.6 Analysis plan and what counts as evidence

The series is **exploratory and small-n**. We report raw numerators/denominators and
Wilson 95 % intervals (section 4) as *descriptive uncertainty*, not as hypothesis
tests. We ran 11+ conditions across 5 classes; no family-wise correction is applied;
a 2/2 or 0/2 result is compatible with a very wide range of true rates. Claims are
therefore framed as *directions to test at scale*, except where the repository
provides a reproducibility artifact (then the claim is labelled *verified in this
repository* and the command/hash is cited).

### 1.7 Known metadata gaps (must be closed before external citation)

The committed record contains the summarized round tables only. The following are
**not in this repository** and are a reproducibility gap:

1. the model name/version, provider, temperature/token limits per round;
2. the exact prompt texts and role system prompts;
3. the raw model responses and per-run scoring logs behind the 56 runs;
4. the two synthetic experiment binaries (div-by-zero, integer overflow).

Action: M1 supplies the raw log bundle (redacted) and model metadata; until then
this report should be cited as an internal experiment record, not as an external
benchmark. The repository-verified evidence in section 12 does not depend on this
gap.

### 1.8 Deviations from protocol

- R3 (leakage) and R5 (leading guidance) are retained in the record for honesty but
  excluded from conclusions.
- R6-C2 was an infrastructure failure and is excluded from denominators.
- R11's "8/8 across the tested set" is reported as M1 recorded it; the per-fixture
  breakdown is not in the committed tables (ambiguity flagged in section 3.11).

## 2. Trajectory at a glance

| Round | Purpose | Change | Headline result | Status |
|---|---|---|---|---|
| R1 | baseline | static, "find the defect" | 3/8 pooled correct sites (2/6 in-round + R4-A 1/2) | exploratory |
| R2 | framing | + "patch one CALL + 3 primitives" | 7/9 pooled (null 4/4, UAF 1/3, heap 2/2 from R4-B) | exploratory |
| R3 | evidence form, early | hand-written dynamic history | looked better (3/3, 1/2) but **leaked** | invalidated |
| R4 | heap control | static vs framing vs dynamic | A 1/2; B 2/2; C 2/2 | exploratory |
| R5 | specialist, leading | UAF guidance names the answer | 1/1 vs 0/1 | invalidated |
| R6 | blind re-test | raw dynamic vs class library | C3 **0/2**; C4 **2/2**; C2 infra-fail | confirmatory |
| R7 | evidence form | raw crash vs sanitizer report | 0/2 vs 1/2 | confirmatory |
| R8 | strategy source | LLM self-classify vs deterministic router | 2/2 vs 2/2; router cheaper/confidence higher | confirmatory |
| R9 | generalization | CWE-369 division by zero | A 2/2 locate, 1/2 precise; B 2/2 precise | confirmatory |
| R10 | generalization | CWE-190 integer overflow (crash≠patch) | A 2/2 locate, **0/2 engine-compatible**; B 2/2 | confirmatory |
| R11 | final method | honest inputs, 4 fixtures | 2/2 + 2/2 (as recorded; breakdown absent) | exploratory |

## 3. Round-by-round results

### R1 — baseline: "find the defect" (static)

Design: null-deref and UAF, 3 roles, static disassembly + crash PC, prompt "find the
root-cause defect site".

| Fixture | Crash tracer | Call auditor | Constraint checker |
|---|---|---|---|
| null-deref (`0x401432`) | `0x401421` ✗ (the nulling `xor`) | `0x401432` ✓ | `0x401432` ✓ |
| UAF (`0x401448`) | `0x401469` ✗ (the use) | `0x401469` ✗ | `0x401469` ✗ |

In-round: **2/6 correct (33.3 %, 9.7–70.0 %)**. Adding R4-A's heap result (1/2)
gives the pooled baseline **3/8 (37.5 %, 13.7–69.4 %)**. Finding: *"defect" is
ambiguous — agents name the root cause or the symptom, not the instruction a repair
would change.*

### R2 — repair framing (static)

Change: the prompt states the engine modifies **one CALL**, one of three primitives
(`wrap-guard` / `skip-call` / `literalize`). null-deref **4/4**; UAF **1/3**
(the crash tracer reasoned "the free creates the dangling pointer" and hit
`0x401448`; the other two chose the use). With R4-B's heap 2/2, pooled framing is
**7/9 (77.8 %, 45.3–93.7 %)** versus R1's **3/8** — *different fixtures and
denominators*, so this is a directional signal, not a paired estimate.

### R3 — hand-written dynamic history (invalidated by leakage)

M1 supplied a hand-written register/memory history ("r12 freed at 0x401448, used at
0x401469"): null-deref 3/3, UAF 1/2. The user correctly flagged that the trace leaks
the answer. R6 re-tests the idea honestly and reverses the conclusion. This round is
kept only as a lesson: *a dynamic trace authored by the experimenter can encode the
answer.*

### R4 — heap-overflow three-way control

| Condition | Crash tracer | Call auditor |
|---|---|---|
| A: static, "find defect" | `0x401446` ✗ (buffer placement, not the call) | `0x401451` ✓ |
| B: static + repair framing | `0x401451` ✓ | `0x401451` ✓ |
| C: dynamic + repair framing | `0x401451` ✓ | `0x401451` ✓ |

The A-group crash tracer reproduced the R1 ambiguity on a different class: it named
the root cause (`lea rdi,[r12+0xfe0]`, the undersized buffer placement) instead of
the patchable call. Framing fixed it (B, C: 2/2 each).

### R5 — the "personalized specialist" attempt (invalidated: leading guidance)

A UAF "lifetime tracer" told to fix UAF by removing the free hit `0x401448`; the
generic strategist chose the use again. Correct direction, but the guidance names the
answer, so it is not evidence. R6 re-runs the idea without the hint.

### R6 — the blind re-test (confirmatory, no instance-level leakage)

Four conditions, same fixture (UAF), same roles; the "dynamic" condition carries only
raw, honestly-observable evidence (fault address unmapped, register snapshot — no
"freed at …" narrative):

| Condition | Crash tracer | Call auditor |
|---|---|---|
| C1: static, "find defect" | `0x401448` ✓ (root-cause reasoning) | `0x401469` ✗ |
| C2: static + repair framing | (infrastructure failure — excluded) | — |
| C3: honest raw dynamic + framing | `0x401469` ✗ | `0x401469` ✗ |
| C4: C3 + class-level repair-pattern library | **`0x401448` ✓ (0.90)** | **`0x401448` ✓ (0.95)** |

Two findings: (i) R3's "dynamic evidence helps" was a leakage artifact — honest raw
dynamic evidence got **0/2 (0–65.8 %)** and drove both agents to the symptom;
(ii) the class-level, address-free library ("use-after-free: remove or defer the
deallocation") got **2/2 (34.2–100 %)** while remaining honest.

### R7 — evidence form: raw crash vs sanitizer report (confirmatory)

Hypothesis: a structured sanitizer report beats raw crash evidence. A = C3 raw
(**0/2**); B = Memcheck-style report ("Invalid read … free'd at `0x401448` … alloc'd
at `0x40142d`") → **1/2 (9.5–90.5 %)**. The report supplies the free/use causal
chain but does not by itself settle the repair policy.

### R8 — strategy source: LLM self-classification vs deterministic router (confirmatory)

Hypothesis: a deterministic router ("class = heap-use-after-free; move = remove or
defer the deallocation") is at least as good as LLM self-classification. A
(self-classify) **2/2** (confidence 0.90/0.95); B (router) **2/2** (0.95/0.97) and
spends no classification tokens. Conclusion: the router removes a failure mode at no
measured accuracy cost; the LLM's remaining job is instantiation.

### R9 — generalization: CWE-369 division by zero (confirmatory)

First non-memory-safety class (SIGFPE, `idiv` — not a call). A = baseline without
class knowledge; B = UBSan-style report + deterministic move ("guard the divisor;
reject with error + exit 1").

| | Localization | Repair quality |
|---|---|---|
| A | 2/2 | 1/2 precise (9.5–90.5 %) — one agent guarded `esi` (the argument) instead of `ecx` (the divisor at the `idiv`) |
| B | 2/2 | 2/2 precise (34.2–100 %) — `test ecx,ecx` + error/exit(1), directly compilable |

### R10 — generalization: CWE-190 integer overflow (confirmatory; crash ≠ patch)

Defect: overflowing `imul n*4` (`0x401209`); crash: downstream heap write
(`0x40121c`). B got UBSan/ASan-style reports and the move "guard the arithmetic
(n ≤ 0x3fffffff), else reject".

| | Localization | Repair quality |
|---|---|---|
| A | 2/2 (both found the `imul`) | **0/2 engine-compatible (0–65.8 %)** — both proposed "recompute the size in 64 bits", a source-level rewrite |
| B | 2/2 | 2/2 (34.2–100 %) — `cmp eax,0x3fffffff; ja reject` + error/exit(1) |

R10 is the cleanest demonstration of H3: the model locates the root cause, but only
the repair-move mapping constrains the fix to a form the engine can compile. Note
that this experiment used simulated sanitizer reports; the shipped engine now pins
the shown guard shape in a compile test
(`tests/repair/test_dsl.py::test_integer_overflow_style_guard_shape_compiles`).

### R11 — final method, honest inputs, four fixtures (exploratory)

As recorded: 2/2 + 2/2 ("8/8 across the tested set"). The committed record does not
give the per-fixture breakdown, so the aggregate is **not independently checkable
here**; treat as a summary claim from M1, not as repository-verified evidence.

## 4. Aggregate evidence and uncertainty

Small-n binary outcomes are compatible with very wide true rates. For transparency
we report Wilson 95 % intervals **as descriptive uncertainty**; they are not
hypothesis tests and are not corrected for the multiple comparisons across rounds.

| Outcome | k/n | Rate | Wilson 95 % CI |
|---|---|---|---|
| R1 baseline, pooled | 3/8 | 37.5 % | 13.7–69.4 % |
| R2 framing, pooled | 7/9 | 77.8 % | 45.3–93.7 % |
| R1 in-round only | 2/6 | 33.3 % | 9.7–70.0 % |
| R2 UAF only | 1/3 | 33.3 % | 6.1–79.2 % |
| R6-C3 honest raw dynamic, UAF | 0/2 | 0 % | 0–65.8 % |
| R6-C4 class library, UAF | 2/2 | 100 % | 34.2–100 % |
| R7 sanitizer report, UAF | 1/2 | 50 % | 9.5–90.5 % |
| R8-A self-classify | 2/2 | 100 % | 34.2–100 % |
| R8-B router | 2/2 | 100 % | 34.2–100 % |
| R9-A precise repair | 1/2 | 50 % | 9.5–90.5 % |
| R9-B precise repair | 2/2 | 100 % | 34.2–100 % |
| R10-A engine-compatible | 0/2 | 0 % | 0–65.8 % |
| R10-B engine-compatible | 2/2 | 100 % | 34.2–100 % |

**Reading rules:** (i) 38 % → 78 % pools different fixtures/rounds and is **not** a
paired effect; (ii) 0/2 vs 2/2 is a 2-vs-0 split and its CI overlaps heavily;
(iii) every "2/2" is compatible with a true rate as low as ~34 %; (iv) confidence
scores are uncalibrated (agents were 0.95-confident while wrong in R2/R3/R7).

## 5. Key findings

1. **Framing is the largest lever** — asking for the patchable CALL + primitive
   moves aggregate localization 37.5 % → 77.8 % (pooled; small-n, unpaired).
2. **Honest raw dynamic evidence can mislead** for crash-site ≠ patch-site classes
   (0/2, R6-C3); a structured sanitizer report helps but is insufficient (1/2, R7).
3. **Class-level repair knowledge is decisive and honest** — address-free pattern
   library: UAF 0/2 → 2/2 (R6-C4).
4. **Deterministic router ≥ LLM self-classification** — equal accuracy, higher
   reported confidence, zero classification tokens (R8); the router's real value is
   removing a failure mode, not adding accuracy in this tiny sample.
5. **The mapping's product is compile-ability** — unconstrained fixes are 0/2
   engine-compatible; constrained guards 2/2 (R10). This is the strongest H3 signal
   and the basis of the "repair-form constraint" differentiator.
6. **Generalization beyond memory safety is plausible but preliminary** — CWE-369
   and CWE-190 localize 4/4 and the method repairs 2/2 precisely under the mapping
   (R9–R10, n=2 per condition; simulated sanitizer reports).
7. **Multi-agent value is bounded** — few well-scoped roles + one-shot voting beat
   larger ensembles; consistent with Agentless/MASAI and blind-resampling results
   [1][2][3][4]. We do not claim "more agents are worse"; we claim the marginal
   value beyond a good protocol is not measured here.

## 6. Literature basis

The design converges with, and was corrected by, published work:

- **Blind resampling beats self-reflection at equal token cost** [3][4] — the basis
  for "sample a few candidates, do not reflect"; the current shipped demo still uses
  a single candidate, so this is a design direction, not implemented behavior.
- **Agentless / fewer agents** [1][2] — a simple pipeline with well-scoped phases
  beats complex autonomous loops; our one-specialist architecture follows this.
- **DebugHarness** [7] — signature-driven init from the sanitizer trap is the direct
  precedent for "sanitizer report → error kind → move"; our contribution is the
  *repair-form* constraint, not the signature idea.
- **Defect-type-aware repair** (`TypeRepair` [8]) and planner-directed specialists
  [9], router/disagreement work [10] — adjacent to the router design.
- **Validation oracles** — L-AVRBench [6] motivates PoC + functionality tests; our
  contract/corpus/V0–V5 pipeline is a stricter, hash-bound instance.
- **Retrieval/knowledge-base routes** — RAG-REPOPATCH [11] needs a 47k CVE-fix
  graph; our zero-training route deliberately avoids that dependency.
- **Crash triage/classification** [12][13][21] — supports the "deterministic kind
  first" choice.
- **Feasibility boundary** — program equivalence is undecidable [19]; AIxCC's best
  teams patched 43/70 with source [15]; commercial autofix routes to a human
  [17][24]; agents overfit and struggle with logic bugs [18]. Our claim is therefore
  deliberately narrow: call-site-repairable classes only.
- **Data scarcity** [6][20] — the practical case for zero fine-tuning.

Reference [14] (context selection) and [16] (CGC synthetic binaries) support the
context-design and fixture-realism choices; [25] is a broader survey for framing.
All references are numbered at the end; the raw bibliographic data was provided by
M1 and has not been independently verified here.

## 7. The validated architecture and the shipped subset

### 7.1 The architecture (experiment)

```text
input: binary + correct cases + failing cases            (nothing else)

[1] guest runs the failing case under a binary sanitizer
    (Valgrind Memcheck / QEMU+ASan — no recompilation needed)
    -> structured report: error kind + access site + free/alloc sites

[2] deterministic router: parse report -> error kind -> repair move
    a closed ~6-row table (heap/stack overflow -> length guard;
    use-after-free -> remove/defer the deallocation; null deref ->
    null guard; double free -> remove one free; div-by-zero ->
    guard the divisor; integer overflow -> guard the arithmetic;
    format string -> literalize). Anything else -> unsupported.

[3] one specialist agent instantiates the move:
    find the instruction from the disassembly, author the guard
    machine code via the guard DSL (roles {destination/source/size})

[4] compile + patch (5-byte redirect + cave) — blind-sample 1-2 candidates

[5] oracle: guest runs correct cases (must stay correct) and failing
    cases (must no longer crash); the verifier is the only writer of
    the verdict; hash-bound evidence; V0-V5 criteria
```

Why each piece exists: the sanitizer report replaces guessing (R7); the router
removes classification uncertainty at zero token cost (R8); the specialist's
class-level move fixes the policy that raw evidence misleads (R6–R7); blind sampling
is cheaper than reflection [3][4]; the oracle is class-agnostic (R9–R10).

### 7.2 Implementation status in this repository (verified 2026-12-12)

| Architecture piece | Status | Repository evidence |
|---|---|---|
| Contract + frozen corpus between model and verdict | **shipped** | `pipeline/verify`, `fixtures/*/contract.json`, `verification-argument.md` |
| Deterministic disassembly | **shipped** | `pipeline/analyze` |
| Guard DSL + deterministic encoder | **shipped** | ADR 0007, `pipeline/repair/dsl.py`, `asm64.py` |
| 5-byte redirect + cave, edit manifest | **shipped** | G1–G4 records, apply-plan tests |
| Verifier V0–V5, hash-bound, single writer | **shipped** (V5 now wired; corpus hash bound in V0) | `auto-live-v5-2026-12-12/`, `G5-AUTO-LIVE.md`, V0/V5 tests |
| Guest differential oracle | **shipped** (CI guest + Lima) | `guest-evidence` runs, `G5-RECORD.md` |
| Crash → call-site localisation (#100) | **shipped** | `pipeline/analyze/localise.py`, `G5-AUTO-LOCALISE.md` (4 exact + UAF note) |
| Calling-convention role derivation (#101) | **shipped** | `pipeline/analyze/roles.py`, used by `run_auto` |
| Live model-authored `FixPlanV3` (#103) | **shipped** | `G5-LIVE-AI.md` (3/3 schema-valid), `G5-AUTO-LIVE.md` |
| Autonomous one-command chain | **shipped** | `scripts/run_auto.py`, V0–V5 template/live records |
| Sanitizer integration (step 1) | **not shipped** | guest runs frozen cases with qemu; no Valgrind/ASan report parser |
| Executable error-kind router (step 2) | **not shipped** (class comes from the contract; router is manual) | design only; `CLASSES`/`PRIMITIVES` tables are partial |
| Blind candidate sampling / iteration (step 4) | **not shipped** | one plan per run in the live demo; no sampler |
| Class-level policy automation (free-vs-use) | **not shipped** | UAF auto demo refuses to guess when crash site ≠ repair site |
| Six-class coverage with dynamic evidence | **shipped** (121 signed; 122/416/476/134 CI; 125 Lima) | `14-coverage-matrix.md`, `G5-OVER-READ.md` |

**Consequences for claims.** The report validates the *design*; it does not certify
the shipped pipeline as the full architecture. Conversely, the shipped pieces
(verifier, localiser, live authoring) are validated separately by G5 evidence and do
not depend on this experiment.

## 8. Differentiators against the state of the art

Full evidence map: [`15-differentiators-evidence.md`](15-differentiators-evidence.md).
Short version, with honesty tiers:

**Differentiated, with evidence:**

1. **Direct machine-code authoring without source.** Existing binary repair goes via
   decompile→source→recompile (Scribe [22]) or stays inside defense research
   (BRAVADO [23]); source-level APR [1][2][5] never touches machine code. Our agents
   emit *compilable* DSL assembly, deterministically encoded. *Repository-verified:*
   two live classes (CWE-476, CWE-125) guest-verified with V0–V5; the slide's guard
   shape is pinned by a compile test. *Caveat:* the model writes DSL assembly, not
   raw bytes; live coverage is two classes/sites.
2. **Verification discipline.** "Tests pass = fixed" is the field norm [6][18]; we
   require V0–V5, hash binding (including the corpus), a generic patch certificate,
   and the verifier as the only writer of the verdict — with `unverified` /
   `unsupported` / `rejected` never rendered as success. *Repository-verified:*
   the autonomous demo passes V0–V5. *Caveat:* CI template evidence still reports V5
   optional `not_run`; this is stated, not folded into the claim.
3. **Repair-form engine compatibility** (R10, 0/2 → 2/2). *Evidence:* M1's experiment
   tables (raw prompts pending, section 1.7) plus our own live reproduction of the
   failure mode (run 2's semantically wrong guard) and the second-class live guard
   that is different from the template. *Caveat:* n=2 per condition; authors judged
   "engine-compatible", not a blind external panel.
4. **Zero training data.** No training/fine-tuning code or datasets; a general LLM +
   frozen mapping + deterministic verifier. *Caveat:* this means no training by us,
   not zero model cost or zero dependence on the provider.

**Parity:** sanitizer-signature routing follows DebugHarness [7]; the test oracle
follows L-AVRBench [6].

**Not claimed:** benchmark-scale repair rate; real-binary complexity (stripped,
multi-site, obfuscated); classes outside the closed mapping; formal equivalence.

## 9. Threats to validity

- **Construct validity.** "Localization accuracy" is measured against a manifest
  repair site that the authors chose; for crash-site ≠ patch-site classes this is the
  right target for *patching* but not for "finding the root cause". "Engine
  compatibility" is judged by the authors, not by an independent compilation panel
  (the engine does reject non-compilable guards deterministically, but the judgement
  "this is source-level semantics" is ours).
- **Internal validity.** Small n (mostly 2–4 runs per condition); unblinded scoring;
  one team wrote prompts, ran agents and scored; model/version/temperature are not in
  the record; multiple comparisons across 11 rounds are uncorrected. The leakage
  finding (R3) and the R6 reversal are the main reasons to trust the *process* more
  than any single number.
- **External validity.** Five small fixtures/classes; two of them synthetic and not
  in the repository; no real CVE binaries; emulated x86-64 guest (Lima aarch64 +
  qemu) for the shipped evidence. Results may not transfer to real, stripped,
  compiler-optimized binaries.
- **Statistical validity.** No power analysis; CIs are wide (section 4); no p-values
  are appropriate and none are used. Treat the effect direction as a hypothesis.
- **Reproducibility.** Raw prompts/responses/model metadata are missing (section
  1.7); the shipped pipeline is reproducible and hash-bound, but the *experiment* is
  not yet a replication package.

## 10. Falsifiability and replication

| Claim | Would be falsified if… | Current status |
|---|---|---|
| Framing helps | a matched, blinded re-run shows no difference between "find defect" and "patch CALL + primitive" prompts | direction supported by pooled small-n; not yet a controlled test |
| Raw dynamic evidence can mislead | a leak-free UAF re-run gives equal or better patch-site accuracy with raw dynamic evidence | R6-C3 0/2 vs C4 2/2; needs larger n |
| Class-level mapping is decisive | class library without addresses performs no better than no library, or the gain disappears under blinded scoring | supported in R6, R8, R10; small n |
| Repair-form constraint matters | unconstrained repair proposals are as engine-compatible as mapped ones | R10 0/2 vs 2/2; needs more classes and a blind judge |
| Two live classes prove "AI writes machine code" | the live model output is not schema-valid or the candidate does not compile/verify | repository-verified: 3/3 live audits; two guest-verified live classes |

**Replication checklist (for M1/external reviewer):**

1. provide raw logs + model metadata; rerun R6-C3/C4 and R10-A/B with n ≥ 10;
2. blind the scoring (scorer does not know the condition);
3. pre-register the prompt texts and the scoring rubric;
4. report per-round denominators (not just aggregates);
5. for the shipped pipeline, run the acceptance script
   (`docs/acceptance/2026-12-14-demo.md`) and verify the hashes in
   `docs/plan/evidence/`.

## 11. Remaining challenges

1. **Scale evidence.** Every experiment claim is ≤ 4 fixtures per class. A real-CVE
   subset (20–50 binaries) is required for a defensible repair-rate number, and the
   engineering to run it is not in this repository.
2. **Sanitizer integration.** R7–R10 used simulated reports; the guest must actually
   run Valgrind/QEMU+ASan and feed the report to a router.
3. **Closed-set boundary.** Classes outside the ~6-row mapping (logic bugs, races,
   validation) are unverified; the "case-diff → synthesized check" idea for
   application-layer classes is untested.
4. **LLM variance and calibration.** Uncalibrated confidence (wrong at 0.95) and
   single-sample runs; temperature/ensemble cost control is open.
5. **Test-oracle overfitting.** Passing the frozen corpus is not correctness; the
   certificate and more cases mitigate but are not stress-tested at scale.
6. **Free-vs-use policy in general.** "Defer the free past the last access" is a
   variant not yet implemented or measured; the shipped UAF demo refuses the case
   where the crash site differs from the repair site instead of guessing.
7. **Report/repo mismatch risk.** This report's architecture includes components
   not yet shipped (section 7.2); future updates must update the status table rather
   than silently blur the line.

## 12. Repository evidence index (verified 2026-12-12)

| Artifact | What it proves |
|---|---|
| `docs/plan/evidence/G5-RECORD.md` | G5 multi-class evidence, test/CI state, class boundary |
| `docs/plan/evidence/G5-LIVE-AI.md` | 3/3 schema-valid live `FixPlanV3`; guest-verified CWE-476 |
| `docs/plan/evidence/G5-AUTO-LIVE.md`, `auto-live-v5-2026-12-12/` | autonomous crash→localise→roles→live guard→V0–V5 guest verdict |
| `docs/plan/evidence/G5-LIVE-OVER-READ.md`, `live-over-read-2026-12-12/` | second live class (CWE-125), guest V0–V5 |
| `docs/plan/evidence/G5-AUTO-LOCALISE.md`, `auto-localise-2026-12-12/` | crash→call-site localisation, 4 exact + UAF use-site note |
| `docs/plan/evidence/G5-OVER-READ.md`, `over-read-2026-12-12/` | CWE-125 fixture and template-guest verdict |
| `docs/plan/14-coverage-matrix.md` | honest class/scope matrix for both requirement images |
| `docs/plan/15-differentiators-evidence.md` | claim→evidence→caveat map for the four differentiators |
| `docs/verification-argument.md` | V0–V5 definitions, verdict vocabulary, boundaries |
| `scripts/run_auto.py`, `scripts/localise_demo.py` | reproducible commands for the autonomy/localisation evidence |
| `tests/repair/test_dsl.py` | guard-shape compile test (incl. the slide's integer-overflow shape) |

## 13. Revision log

- **v1 (2026-12-12, `badda6c`, M1):** original experiment record and architecture
  narrative.
- **v2 (2026-12-12, Lead):** rigor and evidence pass — explicit hypotheses and
  protocol; leakage/status classification; corrected denominators and pooled-rate
  caveats; Wilson intervals; metadata-gap disclosure; shipped-vs-experiment status
  table; threats to validity; falsifiability/replication section; repository evidence
  index; companion scope document completed; references kept but marked unverified.

## 14. References

[1] Agentless: Demystifying LLM-based Software Engineering Agents, 2024 (SWE-bench
Lite 32 % at $0.70; ~10× cheaper than agentic baselines).
[2] MASAI: Modular Architecture for Software-engineering AI Agents, arXiv 2406.11638, 2024.
[3] Sample More, Reflect Less: Self-Refine and Reflexion Lose to Repeated Sampling at
Equal Token Cost, arXiv 2607.28576, 2026.
[4] Try Again, Don't Look Back: Blind Resampling Outperforms Self-Repair in Small Code
Models, arXiv 2607.26117, 2026.
[5] AutoCodeRover: pass@1 19.0 % (GPT-4) → 46.2 % (Claude 3.5 Sonnet), 2024–2025.
[6] L-AVRBench: Rethinking the Capability of Fine-Tuned Language Models for Automated
Vulnerability Repair, ACM, 2026 (PoC security tests + functionality tests, 70 functions).
[7] DebugHarness: Emulating Human Dynamic Debugging for Vulnerability Repair, arXiv
2604.03610, 2026 (signature-driven initialization; sanitizer-trap classification).
[8] Towards defect-type-aware adaptive program repair: TypeRepair, Software Quality
Journal, 2026.
[9] Planner-directed multi-agent LLMs with on-demand skill-equipped specialists for
CTF-based autonomous penetration testing, Springer, 2026.
[10] Transitive Expert Error and Routing Problems in Complex AI Systems, arXiv
2601.04416, 2026 (multi-expert activation, disagreement detection, boundary calibration).
[11] RAG-REPOPATCH: Retrieval-Augmented Code Language Models for Automated Patch
Generation, IEEE, 2026 (47,832-entry CVE-Fix Knowledge Graph).
[12] GPTrace: Effective Crash Deduplication Using LLM Embeddings, ICSE 2026.
[13] CRScope: Prioritizing JavaScript Engine Crashes via Machine Learning, ACM, 2019.
[14] Identifying Helpful Context for LLM-based Vulnerability Repair, ACM, 2026
(Top-3 prompts: 61.9 % vs 40.4 % baseline).
[15] DARPA AIxCC Final Results, Aug 2025 (54M LOC, 70 inserted vulnerabilities,
54 discovered, 43 patched).
[16] DARPA Cyber Grand Challenge, 2016 (Mayhem; synthetic binaries).
[17] CSA: Who Owns the Bad Patch? Agentic Auto-Remediation Accountability, 2026
(GitHub autofix GA Oct 2025; Snyk remediation agent; human PR review everywhere).
[18] Understanding Automated Program Repair Agents Through the Lens of Traceability,
IBM/ISSTA 2026 (agents struggle with logic-intensive bugs; overfitting).
[19] On the (Im)possibility of General Correctness in Automated Program Repair, ACM, 2026
(program equivalence undecidable; synthesis-based repair inherits the limit).
[20] Defects4C: Benchmarking LLM Repair Capability with C/C++ Bugs, arXiv 2510.11059, 2025
(benchmark/dataset scarcity for C/C++ repair).
[21] Automating Crash Triage using AI: Parsing ASAN Logs at Scale, Mobile Hacking Lab, 2025.
[22] Scribe: Practical Static Binary Patching via Binary-Aware Recompilation of
Decompiled Code, EuroS&P 2026.
[23] BRAVADO: Binary Rapid Automatic Vulnerability Attack and Defense Operations, SBIR
(LLM-guided binary patching; CGC/AIxCC lineage).
[24] LLM 软件修复综述：66 个系统的四大范式, 2026 (tool-augmented agents; LLM-gated review
e.g. SpecRover; self-control systems e.g. MAGIS).
[25] A Survey of LLM-based Software Repair: Taxonomies, Design Paradigms, and
Applications, arXiv 2506.23749, 2025.

## Appendix A — Aggregate-count arithmetic

- R1 in-round: null-deref 2/3 + UAF 0/3 = 2/6; plus R4-A heap 1/2 → pooled 3/8.
- Framing pooled: R2 null 4/4 + R2 UAF 1/3 + R4-B heap 2/2 = 7/9. The 38 % → 78 %
  comparison pools **different fixtures and rounds**; it is a directional summary,
  not a paired effect estimate.
- All CIs are Wilson score intervals at 95 % (z = 1.959964), computed from the
  reported numerators/denominators; they inherit any error in the source tables.

## Appendix B — Role prompts (as described; original texts pending)

M1's protocol describes four roles: crash tracer, call auditor, constraint checker,
repair strategist. The committed record does not contain the prompt texts; the
descriptions in section 1.3 are summaries, not the reproducible prompts. This is part
of the metadata gap (section 1.7).

## Appendix C — What is deliberately not claimed

- That the method repairs "any" binary or all CWE classes.
- That V0–V5 constitute a formal proof (they are deterministic differential
  verification + a patch-shape certificate).
- That the experiment's effect sizes replicate at scale or on real-world binaries.
- That the architecture in section 7.1 is fully implemented in this repository
  (status table in 7.2).
