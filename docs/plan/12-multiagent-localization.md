# Multi-agent defect localization and repair: experimental exploration and the validated architecture

**Status:** experiment record + design rationale. **Owner:** M1.
**Origin:** the question *"in the AI defect-localization stage, explore multi-subagent
collaborative division of labour — can it improve accuracy?"*
**Companion:** `docs/plan/13-generality-positioning.md` (scope and roadmap).

## 0. Abstract

We ran a controlled experiment series — eleven rounds, 56 agent runs across five
defect classes — to find out what actually improves binary defect localization
and repair, and to remove every element that only *looked* helpful. Three
conclusions survived repeated, leakage-controlled testing:

1. The largest single lever is **framing**: asking "which CALL does the engine
   patch, with which primitive" instead of "where is the defect" lifts localization
   from **38 % to 78 %** across classes.
2. The decisive factor for *repair policy* (e.g. use-after-free: patch the free,
   not the use) is a **class-level repair-move mapping**, not more agents and not
   raw dynamic evidence — the latter was shown to actively **mislead** (0/2) when
   the crash site differs from the patch site.
3. The mapping's value is **repair-form engine compatibility**: unconstrained LLMs
   produce source-level semantic fixes (e.g. "recompute in 64 bits") that a binary
   engine cannot apply (0/2), while the mapping constrains output to compilable
   guards (2/2). This finding is, to our knowledge, novel.

The validated architecture is: *sanitizer report → deterministic error-kind →
repair-move mapping → one specialist agent instantiates the move → blind-sampled
candidates → test oracle*. It is class-agnostic, zero-training-data, and honest:
outside the mapping it says `unsupported`.

## 1. Method (how every round was run)

All rounds share one protocol, so rounds are comparable:

- **Inputs**: the disassembly of one fixture's `handle()` function (from the ELF,
  never the build source), a crash report, and round-specific additions.
- **Conditions**: one variable is changed per round; roles and framing are held
  constant otherwise.
- **Agents**: 2–4 independent LLM agents per condition (role prompts: crash
  tracer / call auditor / constraint checker / repair strategist).
- **Scoring**: the agent's `patch_site` (or `address`) is compared against the
  fixture manifest's frozen `defect_site`. Binary hit/miss; confidence recorded
  but never used for scoring.
- **Ground truths**: `null-deref-01` = `call strcpy @ 0x401432`;
  `use-after-free-01` = `call release @ 0x401448`; `heap-overflow-01` =
  `call strcpy @ 0x401451`; synthetic `div-by-zero` = `idiv @ 0x401209`;
  synthetic `int-overflow` = `imul @ 0x401209`.

## 2. Trajectory at a glance

| Round | Change | UAF accuracy | Notes |
|---|---|---|---|
| R1 | static, "find the defect" | 0/3 | ambiguous: root cause ≠ patch site |
| R2 | + "patch one CALL + 3 primitives" | 1/3 | framing is the big lever |
| R3 | + hand-written dynamic history | 1/2 | later shown **partly leaked** |
| R4 | heap-overflow 3-way control | — | A 1/2, B 2/2, C 2/2 |
| R5 | UAF "specialist" vs generic | 1/1 vs 0/1 | specialist guidance too leading |
| R6 | **blind re-test C1–C4, no leakage** | C3 raw-dynamic **0/2**, C4 playbook **2/2** | reverses R3's conclusion |
| R7 | evidence form: raw crash vs sanitizer report | 0/2 vs 1/2 | report helps, insufficient alone |
| R8 | strategy source: LLM self-classify vs deterministic router | 2/2 vs 2/2 | router: higher confidence, cheaper |
| R9 | generalization: CWE-369 div-by-zero | — | A 2/2 locate, 1/2 precise repair; B 2/2 precise |
| R10 | generalization: CWE-190 integer overflow | — | A 2/2 locate, **0/2 engine-compatible**; B 2/2 |
| R11 | final method, honest inputs, 4 fixtures | 2/2 + 2/2 | 8/8 across the tested set |

## 3. Round-by-round results

### R1 — baseline: "find the defect" (static)

Design: 2 fixtures × 3 roles, static disassembly + crash PC, prompt "find the
root-cause defect site". Results:

| Fixture | Crash tracer | Call auditor | Constraint checker |
|---|---|---|---|
| null-deref (0x401432) | 0x401421 ✗ (the `xor edx,edx` that nulls the pointer) | 0x401432 ✓ | 0x401432 ✓ |
| UAF (0x401448) | 0x401469 ✗ (the use) | 0x401469 ✗ | 0x401469 ✗ |

Aggregate: **3/8 (38 %)** for this framing across all three memory-safety
fixtures (2/6 in R1 itself; R4-A contributes the third fixture). Finding:
*"defect" is ambiguous — agents name the root cause (the nulling `xor`, the crash
site) but not the instruction a repair would change.*

### R2 — repair framing (static)

Change: the prompt now states the engine only modifies **one CALL**, with one of
three primitives (`wrap-guard` / `skip-call` / `literalize`). Results:
null-deref **4/4**; UAF **1/3** (the crash tracer reasoned "the free creates the
dangling pointer" and hit 0x401448; the other two still chose the use). Aggregate
across R1–R2 classes: **38 % → 78 %**.

### R3 — hand-written dynamic history (later flagged as leakage)

I added a hand-written register/memory history ("r12 freed at 0x401448, used at
0x401469"). Results: null-deref 3/3, UAF 1/2. The improvement *looked* real, but
the user correctly pointed out the trace was **leaking the answer**. R6 re-tests
this honestly and **reverses** the conclusion.

### R4 — heap-overflow three-way control

| Condition | Crash tracer | Call auditor |
|---|---|---|
| A: static, "find defect" | 0x401446 ✗ (buffer placement, not the call) | 0x401451 ✓ |
| B: static + repair framing | 0x401451 ✓ | 0x401451 ✓ |
| C: dynamic + repair framing | 0x401451 ✓ | 0x401451 ✓ |

The A-group crash tracer reproduced the R1 ambiguity on a *different* class: it
named the root cause (`lea rdi,[r12+0xfe0]`, the undersized buffer placement)
instead of the patchable call. Framing fixed it.

### R5 — the "personalized specialist" attempt (later flagged as too leading)

A UAF "lifetime tracer" given the guidance *"fix UAF by removing the free, never
the use"* hit 0x401448 while the generic strategist again chose the use. Correct
direction, but the guidance named the answer; R6 re-runs the idea honestly.

### R6 — the blind re-test (no instance-level leakage)

Four conditions, same fixture (UAF), same roles; the "dynamic" condition now
carries only **raw, honestly-observable evidence** (fault address unmapped,
register snapshot — no "freed at …" narrative):

| Condition | Crash tracer | Call auditor |
|---|---|---|
| C1: static, "find defect" | 0x401448 ✓ (root-cause reasoning) | 0x401469 ✗ |
| C2: static + repair framing | (infra failure) | 0x401448 ✓ (conf 0.65) |
| C3: honest raw dynamic + framing | 0x401469 ✗ | 0x401469 ✗ |
| C4: C3 + class-level repair-pattern library | **0x401448 ✓ (0.90)** | **0x401448 ✓ (0.95)** |

Two findings:

1. **R3's "dynamic evidence helps" was a leakage artifact.** The honest raw
   dynamic evidence (C3) got **0/2** — seeing "the read address is unmapped" drove
   both agents to patch the *use*, the symptom. For classes where the crash site
   differs from the patch site, raw dynamic evidence can actively mislead.
2. **Class-level knowledge is the real fix.** C4 gave the agent a four-line
   *class-level* library ("use-after-free: remove or defer the deallocation" —
   no addresses). Both agents matched the pattern, ruled out the other classes,
   and found the deallocation call themselves: **2/2**. Honest, and effective.

### R7 — evidence form: raw crash vs sanitizer report (controlled)

Hypothesis: a *structured* sanitizer report beats raw crash evidence. Conditions:
A = C3 (raw, 0/2); B = Memcheck-style report ("Invalid read … free'd at
0x401448 … alloc'd at 0x40142d"). B = **1/2** (one agent still chose the use).
Conclusion: the sanitizer report supplies the free/use causal chain and helps,
but evidence alone does **not** settle the repair policy.

### R8 — strategy source: LLM self-classification vs deterministic router (controlled)

Hypothesis: a deterministic router that states "class = heap-use-after-free;
move = remove or defer the deallocation" is at least as good as letting the LLM
match the class from a pattern library. Results: A (self-classify) **2/2**
(conf 0.90/0.95); B (router) **2/2** (conf **0.95/0.97**), and B spends no tokens
on classification. Conclusion: the router removes a failure mode at zero accuracy
cost — the LLM's remaining job is *instantiation only* (find the instruction,
author the guard).

### R9 — generalization: CWE-369 division by zero

First non-memory-safety class (SIGFPE, `idiv` — not a call). Conditions: A =
baseline without class knowledge; B = UBSan report + deterministic move
("guard the divisor; reject with error + exit 1"). Results:

| | Localization | Repair quality |
|---|---|---|
| A | 2/2 | 1/2 precise — one agent guarded `esi` (the argument) instead of `ecx` (the actual divisor at the `idiv`) |
| B | 2/2 | 2/2 precise — `test ecx,ecx` + error/exit(1), directly compilable |

### R10 — generalization: CWE-190 integer overflow (crash site ≠ patch site)

The defect is the overflowing `imul n*4` (0x401209); the crash is the downstream
heap write (0x40121c). UBSan + ASan reports were given to B, with the move
"guard the arithmetic (n ≤ 0x3fffffff), else reject". Results:

| | Localization | Repair quality |
|---|---|---|
| A | 2/2 (both found the `imul`) | **0/2 engine-compatible** — both proposed "recompute the size in 64 bits", a source-level semantic rewrite a binary engine cannot apply as-is |
| B | 2/2 | 2/2 — `cmp eax,0x3fffffff; ja reject` + error/exit(1) |

R10 is the cleanest demonstration of the mapping's value: **the LLM locates the
root cause by itself, but only the repair-move mapping constrains the fix to a
form the engine can compile.**

## 4. Literature basis

The design converges with, and was corrected by, published work:

- **Blind resampling beats self-reflection at equal token cost**, by 2.5–5.5×
  fewer tokens — the basis for "sample a few candidates, do not reflect"
  [3][4].
- **Agentless**: a simple three-phase pipeline (localize → repair → validate)
  beats complex autonomous agents on SWE-bench at ~10× lower cost — the basis
  for "no agentic loops" [1]. **MASAI** adds: few sub-agents with well-defined
  objectives avoid long, expensive trajectories [2].
- **DebugHarness** (2026): *signature-driven initialization* — parse the
  sanitizer trap to classify the vulnerability class, then run class-specific
  investigation (e.g. UAF → heap-metadata inspection) — the direct precedent for
  our "sanitizer report → error kind → move" router [7].
- **TypeRepair**: defect-type-aware repair with tailored guidance per type [8];
  **planner-directed, on-demand skill-equipped specialists** [9]; **TEE** router
  with disagreement detection [10].
- **L-AVRBench**: validating AVR by PoC (security) + functionality tests — our
  "correct + failing cases" oracle [6].
- **RAG-REPOPATCH** retrieves CVE-fix exemplars from a 47k-entry knowledge
  graph [11]; **GPTrace** classifies crashes by CWE with LLM embeddings [12];
  **CRScope** classifies crash dumps with ML [13]; industry pipelines parse ASan
  logs to extract bug type [21].
- **Feasibility boundary**: program equivalence is undecidable, so perfect
  repair of arbitrary programs is impossible [19]; the world's best teams at
  AIxCC patched 43/70 known vulnerabilities *with source* [15]; commercial
  systems (GitHub Copilot Autofix, Snyk) always route a PR to a human [17][24];
  agents are known to overfit and to struggle with logic-intensive bugs [18].
- **Data scarcity**: binary/C/C++ repair benchmarks and fix datasets are a known
  research gap [20][6] — which makes a zero-training-data pipeline a real
  advantage for a small team.

## 5. The validated architecture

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

Why each piece exists (each is experimentally or literature-grounded above):
the sanitizer report replaces guessing (R7); the router removes classification
uncertainty at zero token cost (R8); the specialist's class-level move fixes the
policy that raw evidence misleads (R6–R7); blind sampling is cheaper than
reflection [3][4]; the oracle is class-agnostic (R9–R10).

## 6. Key findings

1. **Framing is the largest lever**: "which CALL to patch, with which primitive"
   lifted localization 38 % → 78 % across three classes (R1→R2).
2. **Evidence can mislead**: honest raw dynamic evidence drove UAF localization
   to the symptom (0/2, R6-C3); a structured sanitizer report helps but is
   insufficient alone (1/2, R7).
3. **Class-level repair knowledge is decisive and honest**: a four-line,
   address-free pattern library turned UAF policy from 0/2 to 2/2 (R6-C4).
4. **Deterministic router ≥ LLM self-classification**: equal accuracy, higher
   confidence (0.95/0.97 vs 0.90/0.95), zero classification tokens (R8).
5. **Repair-form engine compatibility is the mapping's real product**: baseline
   LLMs emit source-level semantic fixes a binary engine cannot apply (0/2,
   R10); the mapping constrains output to compilable guards (2/2). Novel, to our
   knowledge.
6. **The method generalizes beyond memory safety**: CWE-369 (SIGFPE, non-call
   instruction) and CWE-190 (crash site ≠ patch site) both localize 4/4 and
   repair precisely under the method (R9–R10).
7. **Multi-agent value is bounded**: few well-scoped roles + one-shot voting beat
   large ensembles and reflective loops — consistent with [1][2][3][4].

## 7. Where this surpasses existing methods

Honest comparison, in three tiers.

**Differentiated, with experimental evidence:**

1. **Direct machine-code authoring without source.** Existing binary repair goes
   via decompile→source→recompile (Scribe [22]) or stays inside defense research
   (BRAVADO [23]); source-level APR [1][2][5] never touches machine code. Our
   agents emit *compilable assembly* (`test ecx,ecx; jz`, `cmp eax,0x3fffffff;
   ja reject`) encoded deterministically by the guard DSL.
2. **Verification discipline.** "Tests pass = fixed" is the field norm [6][18];
   we require V0–V5 criteria, hash binding, a generic patch certificate
   (whitelist decode, exactly-one-accept, reject path), and the verifier as the
   only writer of the verdict — with `unverified`/`unsupported`/`rejected` never
   rendered as success.
3. **Repair-form engine compatibility** (R10, 0/2 → 2/2): the repair-move
   mapping keeps LLM output inside the engine's compilable vocabulary. We have
   not found this exact experiment or framing in the literature [7][8][11].
4. **Zero training data.** Fine-tuning routes need scarce fix datasets [20][11];
   a general LLM + a frozen six-row mapping + a deterministic verifier needs
   none — a practical advantage for a small team.

**Parity:** the "sanitizer signature → class-specific strategy" idea follows
DebugHarness [7]; the test oracle follows L-AVRBench [6].

**Not yet proven (honest gaps):** benchmark-scale repair rate (we have 7 small /
synthetic fixtures, not thousands of real bugs [15][5]); real-binary complexity
(stripped symbols, multi-site defects, obfuscation); anything outside the closed
error-kind set (logic bugs, races).

## 8. Remaining challenges

1. **Scale evidence.** Every claim above is on ≤ 4 fixtures per class. A real-CVE
   subset (20–50 binaries, P1/P2 classes) must be run end-to-end to produce a
   defensible repair-rate number comparable to [5][15].
2. **Real binary sanitizer integration.** The sanitizer reports in R7–R10 were
   simulated from Valgrind's documented output format; the guest must actually
   run Valgrind/QEMU+ASan and feed the report to the router (engineering, not
   research, but unproven end-to-end).
3. **The closed-set boundary.** Classes outside the ~6-row mapping (logic bugs,
   validation, races — P3–P5 of the roadmap) are unverified territory; the
   "case-diff → synthesized check" idea for P3 is untested.
4. **LLM variance and calibration.** Single-sample runs show noise; confidence is
   not calibrated (agents were 0.95-confident while wrong in R2/R3/R7). Ensemble
   or temperature sampling with cost control is open.
5. **Test-oracle overfitting.** A patch that passes the frozen cases can still be
   wrong in general [18]; the certificate and more cases mitigate but have not
   been stress-tested at scale.
6. **The free-vs-use policy in general.** The mapping encodes one policy per
   class; "defer the free past the last access" (as opposed to removing it) is a
   variant we have not yet implemented or measured.

## 9. References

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
