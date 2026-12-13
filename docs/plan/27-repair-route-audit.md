# Repair-route audit dossier (generality / commercial / efficiency vs frontier)

**Status:** audit input for an independent reviewer LLM. **Owner:** M1.
**How to use:** each finding names the exact file and symbol to inspect; "fix"
is the direction, not a patch. Locations are repo-root-relative.

## 0. Pipeline map (component -> files)

| Component | Files |
|---|---|
| localise / router / roles | `pipeline/analyze/localise.py`, `router.py`, `roles.py`, `detect.py`, `finding.py` |
| AI authoring | `pipeline/ai/prompt.py`, `provider.py`, `risk_note.py` |
| repair encoder | `pipeline/repair/asm64.py`, `dsl.py`, `stubs.py`, `guard.py`, `apply_plan.py`, `apply_fixplan.py`, `fixplan_reader.py`, `cave_finder.py`, `elf64.py`, `guard_intent.py`, `guard_intent_compare.py`, `plan_v2.py`, `patch_writer.py`, `manifest_schema.py` |
| verifier | `pipeline/verify/multiclass.py`, `case_oracle.py`, `sanitizer.py`, `checks.py`, `canonical.py`, `formal_guard.py`, `dsl_cert.py` |
| evolve (self-improvement) | `pipeline/evolve/gate.py`, `critic.py`, `proposer.py`, `repair_path.py` |
| guest execution | `guest/sanitizer_runner.py`, `guest/run_cases.py`, `guest/capture_crash.py` |
| benchmark / evidence | `benchmark/a-line/`, `benchmark/b-line/`, `benchmark/protocol/metrics.md`, `docs/FINAL-2026-12-14.md` |
| design records | `docs/plan/13-generality-positioning.md`, `23-generality-path.md`, `26-guard-dsl-spec.md` |

## 1. Frontier baseline (what "best" looks like)

- Binary repair (decompile route): Scribe — decompile->repair->recompile, 13/14 CVE.
  PCODE_TRANS — function-level recompile, up to 100% function compile, in-situ validation.
- Binary rewriting (no-recompile route, ours): E9Patch/EPPatch — trampoline + instruction
  punning + successor eviction; Ramblr/Dyninst.
- Direct LLM bit-editing: "Do LLMs Still Need the Compiler" (arXiv 2611.35246) — decoding
  bottleneck, strongest 98% / others <=38% -> do NOT let the LLM edit bytes.
- Guard DSL design: Anka (constrained syntax, 99.9% parse); Neuro-Symbolic S-expression IR
  (LLM writes minimal IR, deterministic harness compiles); Decode-Time Grammars.
- Self-improvement: Voyager (skill library), Falsification-Gated Self-Evolution, Library Drift.

## 2. Findings (P0 = must-fix, P1 = should-fix, P2 = hardening)

### G1 [P1, generality] per-callee role table
- **Location:** `pipeline/analyze/roles.py` -> `_SIGNATURES` (dict of strcpy/strcat/memcpy/...).
- **Issue:** roles are derived from a hand-maintained callee-name table; unknown callees raise
  `RoleError`. One-function-at-a-time growth.
- **Fix:** derive operands from the call site's argument semantics, not a name table (#152).

### G2 [P1, generality] per-class role map
- **Location:** `pipeline/ai/prompt.py` -> `build_prompt_from_sanitizer` -> the `role_map`
  dict (`.get(defect_class, {"destination": "rdi"})`).
- **Issue:** class -> register binding hardcoded in the prompt builder; roles should come from
  the localiser/roles step, not a class table.
- **Fix:** pass the derived roles in; delete the table (#152).

### G3 [P1, generality] first-fixture hardcoding
- **Location:** `pipeline/repair/guard.py` ("call strcpy@plt"); `pipeline/analyze/finding.py`
  ("to strcpy@plt", "5-byte call"); `pipeline/verify/checks.py` ("31/32-byte boundary" magic
  number); `pipeline/ai/prompt.py` -> `DEFECT_DESCRIPTION` (CWE-121 strcpy 32-byte, frozen v1).
- **Issue:** the original stack-overflow-01 / strcpy / 32-byte fixture leaked into the pipeline.
- **Fix:** generalise or isolate as legacy-not-on-the-autonomous-path (#163).

### G4 [P0, generality] router still has 7 repair-moves, not 3 mechanisms
- **Location:** `pipeline/analyze/router.py` -> `_MOVE` (7 repair-moves);
  `pipeline/verify/sanitizer.py` -> `ERROR_KINDS` (7 primitive values).
- **Issue:** the class->move mapping over-differentiates; `length_guard`/`null_guard`/
  `arithmetic_guard`/`divisor_guard` are all one "guard" mechanism with different predicates.
- **Fix:** collapse to guard/skip/replace (#162). Note `pipeline/ai/prompt.py` ->
  `PRIMITIVE_TO_ACTION` already maps to 3 actions (#149).

### G5 [P0, generality] guard DSL is still raw assembly, not the predicate IR
- **Location:** `pipeline/repair/dsl.py` -> `compile_guard` (dsl-v1: AI writes x86-64 mnemonics);
  the predicate-IR compiler `pipeline/repair/guard_intent.py` -> `compile_guard_intent` exists
  but is not wired into the autonomous path.
- **Issue:** the AI authors assembly (high error surface); the spec (26-guard-dsl-spec) requires
  a declarative relational-predicate IR.
- **Fix:** switch `build_prompt_from_sanitizer` + `apply_*` to `compile_guard_intent` (#169).

### G6 [P1, generality] call-site crutch
- **Location:** `pipeline/analyze/localise.py` -> `_CALL_OPCODE = 0xE8`, `primary_call_site`;
  `pipeline/repair/apply_plan.py` -> `_CALL_OPCODE`, "exactly one redirect_call".
- **Issue:** the localiser reports the nearest call, not the true defect instruction, because the
  encoder only redirects calls.
- **Fix:** trampoline at any instruction (#116).

### G7 [P2, correctness] jump-into-middle not detected (>5-byte orphan tail)
- **Location:** `pipeline/repair/dsl.py` -> `compile_instruction_guard` (>5-byte branch).
- **Issue:** overwriting 5 bytes of a longer instruction leaves an orphaned tail; if another
  branch jumps into it, replay is wrong. Rare for stores, but undetected.
- **Fix:** a CFG / branch-target check over the orphaned bytes, or refuse on suspicion.

### G8 [P1, generality] no non-crash localisation
- **Location:** (missing capability) `pipeline/analyze/localise.py` is crash-driven; the B-line
  "0 errors" cases (`benchmark/b-line/summary/`) show format-string / non-triggered defects
  produce no sanitizer signal.
- **Fix:** a static/taint/pattern signal for non-crashing defects (L4).

### C1 [P0, commercial] cost is unvalidated at 65k tokens/case
- **Location:** `benchmark/b-line/summary/LIVE.md` -> 653,738 tokens / 10 calls.
- **Issue:** the live prompt carries disassembly + cases + schema; average 65,374 tokens/case,
  far above the A-line estimate. Unbounded per-repair cost undermines the commercial story.
- **Fix:** measure and budget tokens (prompt trimming, retrieval, the #141 merge), gate on cost.

### C2 [P1, commercial] verdict vocabulary must stay the only truth
- **Location:** `pipeline/verify/multiclass.py` + `docs/verification-argument.md`.
- **Issue:** verified/rejected/unverified/unsupported/not_run; the UI must never render not_run
  as success. Audit the GUI for any "green = success" leakage.

### C3 [P1, commercial] self-improvement privacy boundary
- **Location:** `pipeline/evolve/gate.py` (ledger), `docs/plan/25-integration-design.md`.
- **Issue:** customer binaries must never feed the shared ledger; only frozen-corpus failures.
  A per-task opt-in switch is specified but must be enforced in code.

### E1 [P0, efficiency] the honest 0/46 boundary vs Scribe's 13/14
- **Location:** `benchmark/b-line/summary/summary.md`, `docs/FINAL-2026-12-14.md`.
- **Issue:** template path 0/46 (scope 29 + sanitizer 9 + repair-shape 8), live 0/12
  (10 rejected_primitive_mismatch, now fixed by #149). The gap vs Scribe is the decompile route
  we deliberately dropped; confirm the "no recompile" identity is still the right trade.
- **Fix:** re-run B-line after #149/#150/#116/#152 land (#161) and record the delta.

### E2 [P0, efficiency] encoder is not total over the x86-64 form set
- **Location:** `pipeline/repair/asm64.py` -> `instruction()`, `_cmp`, `_add_sub`, `_binop`.
- **Issue:** missing forms (e.g. `cmp r64,r/m64` was added in PR #168; audit the full compare/
  arithmetic/branch form coverage and make the encoder total once, not per-opcode.
- **Fix:** enumerate the closed form set; complete it.

### E3 [P1, efficiency] literalize_format primitive still unimplemented
- **Location:** `pipeline/repair/stubs.py` -> `build_stub` (no literalize); FixPlanV3 action
  enum already has `literalize_format`.
- **Issue:** CWE-134 stays blocked (#150).
- **Fix:** implement the replace mechanism + V4 certificate.

## 3. Residual risks (documented, not yet fixed)

- PIE support is limited to no-absolute/no-RIP store shapes; full relocation-aware rewriting is
  future work (L3).
- `evolve` is a prototype: the gate/ledger exist, the runtime wiring (#129) and proposer (#130)
  are on `feat/repair/dsl-internal-experiments`, not fully merged into the customer path.
- The "no recompile" identity means logic bugs (non-precondition defects) are out of scope; this
  is a product boundary, not a defect.

## 4. Suggested review order

G4 -> G5 -> E1 -> E2 -> G1/G2/G3 -> C1 -> C3 -> G6/G7/G8 -> C2 -> E3.
