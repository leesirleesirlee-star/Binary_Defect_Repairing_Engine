# Forward roadmap: model-authored machine code to real-binary evaluation

**Status:** proposed (draft), 2026-12-05. Owner: M1.
**Supersedes:** `docs/plan/09-team-assignments.md` (the C-phase tasks) and
`docs/plan/10-dsl-vision.md` (the DSL vision). It does not reopen G1-G5.
**Decisions locked so far:** no decompile-recompile route 2; no formal proof;
the AI authors machine code directly (ADR 0007); evaluation starts from
binaries, not source.

## 1. Where we are

- Five defect classes are wired through one chain; one (CWE-121) has dynamic
  guest evidence, four are `unverified` (static only).
- The C0 core of the guard DSL is implemented and offline-tested, not yet wired
  into the apply/verdict path:
  - `pipeline/repair/dsl.py` — dialect validator + compiler; byte parity with
    `stubs.py` (`length_guard`, `null_guard`) and five compiler negatives.
  - `pipeline/verify/dsl_cert.py` — generic guard certificate + cert negatives.
  - `prompts/fix-plan.v3.md`, `pipeline/ai/prompt.py::build_prompt_v3`.
  - `schemas/FixPlanV3.schema.json`, `schemas/FindingV3.schema.json` + examples
    and contract tests.
- `docs/adr/0007-model-authored-machine-code.md` and
  `docs/interfaces/dsl-v1.md` are drafted (proposed).
- Nothing is pushed; the branch is
  `feat/integration/multiclass-2026-12-03`.

## 2. The phases

### P0 — evidence and report hygiene (before anything else ships)

| Task | Owner | Acceptance |
|---|---|---|
| Run the four static fixtures on a Linux guest (W1-3) | M3 | each class gets a real verdict; `not_run` disappears or is explained |
| Rewrite `FINAL-REPORT.md` to five classes + metrics + traceability | M1 | a reviewer can map R1-R9 to sections |
| Fix `AGENTS.md` (still says G0) and README wording | M1 | onboarding matches the current state |

### C0-finish — wire the DSL into the apply/verdict path

The compiler and certificate are built and tested; what remains is the seam:

1. **Freeze roles in the fixture manifest** (decision A, locked). M1/M3 add a
   `roles` object to each fixture manifest (for example
   `{"destination": "rdi", "source": "rsi"}`); `pipeline/analyze/detect.py`
   reads it and emits `FindingV3`.
2. **`apply_plan` accepts a guard plan** (M5): resolve `FindingV3.roles` +
   contract parameters, call `dsl.compile_guard`, write the candidate and an
   edit manifest that records the guard (needs a small manifest decision: how a
   DSL guard is recorded).
3. **Verdict dispatch** (M3): `_check_static_certificate` routes a DSL guard to
   `dsl_cert.certify_guard`; V2/V3 stay contract/corpus-driven.
4. **End-to-end test** (M5+M3): model-authored guard -> candidate -> generic
   certificate -> verdict, on one fixture, byte-level and verdict-level.

Gate: one fixture runs the full DSL path end to end with a real verdict; the
four existing primitives stay byte-identical.

### C1 — model generation and audit

- Wire `run_plan`/audit to `FixPlanV3` and prompt v3 (M4).
- Three model runs per class, temperature 0, every run kept; human rubric gains
  an "adequacy" axis (does the guard actually implement the contract?).
- Gate: at least one usable `FixPlanV3` per class; failures recorded, not hidden.

### C2 — one composition class

- CWE-190 size clamp + copy bound (or CWE-415 if lifetime tracking is feasible)
  to prove the DSL is more general than the four primitives.
- Gate: new fixture + frozen contract/corpus + DSL plan + static certificate.

### C3 — dynamic evidence for the DSL

- Run DSL-authored candidates on a Linux guest; produce verdicts.

**Stop condition:** if C0-finish parity or the generic certificate cannot stay
deterministic on the five negatives, keep the primitive library and record the
DSL as future work.

### P1 — binary-first: one real CVE end to end

The engine currently only accepts the five frozen fixtures. The point of this
phase is to repair a real binary:

1. Take one real CVE whose CWE is in {121, 122, 476, 416} from a binary dataset
   (candidates: the 561-CVE vulnerable/patched binary pairs, or the Robin
   function pairs; see §4).
2. Localise the defect site by diffing the vulnerable vs patched binary (the
   dataset gives both), not by reading a frozen manifest.
3. Freeze a contract (from the CVE description + PoC behaviour) and a corpus
   (PoC + a few valid inputs).
4. Reuse `cave_finder.find_caves_in_segments`, the guard DSL, apply and verify.
5. Compare the candidate's behaviour against the patched binary.

Gate: one real CVE binary is patched and dynamically verified; record the first
data point (success/fail, CWE, patch size, time).

### P2 — evaluation hosted in CI (small subset, not the full dataset)

The datasets are large (~28k binaries), so we evaluate a small subset on a
Linux runner instead of downloading everything locally:

- A GitHub Actions `ubuntu-latest` workflow that: checks out the repo,
  downloads only the selected CVEs, runs analysis -> guard -> apply ->
  `guest/run_cases.py` -> verifier, and uploads the report as an artifact.
- Metrics: repair success rate (patched / total), CWE coverage, PoC neutralised,
  no regression on the valid corpus, end-to-end time.

This is also the Linux guest we have been missing: CI is where the ELF executes.

#### Testing method (the oracle)

For each selected CVE we hold three artifacts: the vulnerable binary, the
patched binary, and a PoC input. The candidate is judged against both reference
binaries on the same inputs, reusing the verifier's own vocabulary:

- **V2 valid behaviour (pass-to-pass):** on the regression inputs the candidate
  must behave like the reference binary — no new crash, and the stdout/exit the
  contract declares stays unchanged.
- **V3 invalid response (fail-to-pass):** on the PoC the candidate must no
  longer crash (and, where the contract specifies, reject with the expected
  message/exit), matching the patched binary's behaviour.
- **Success** = both V2 and V3 hold against the frozen contract/corpus for that
  CVE. A candidate that removes the crash but breaks valid behaviour is a
  failure, not a success.

Each CVE row reports: verdict, CWE, localisation method (binary diff), patch
size (code+data bytes), and wall-clock time. This is the "success rate +
coverage" evaluation, run on a small subset rather than the full dataset.

## 3. Task ownership

| Seat | Modules | Responsibilities here |
|---|---|---|
| M1 | contract, infra | ADR 0007 acceptance, roles freeze, schemas, report, GitHub/CI |
| M2 | gui | render guard/action/compiled stub; approval wording |
| M3 | fixture, guest, verify | guest runs, generic certificate, corpus review, eval runner |
| M4 | analysis, ai, audit | FindingV3 roles, prompt v3 wiring, three-run audit |
| M5 | repair | dsl.py, apply_plan wiring, cave finder, parity tests |

## 4. Evaluation dataset decision (open)

- Primary candidate: the 561-CVE dataset (security patch + target functions +
  vulnerable/patched ELF pairs, GCC/Clang x O0-O3).
- Complementary: the Robin dataset (vulnerable/patched function pairs; CWE types
  match the current primitives: NPD, overflow, int overflow, double free, UAF).
- To confirm: download access, format, licence, and how the reference binaries
  are organised. Decision: start from binaries (locked), pick the dataset next.

## 5. Order of work

```text
P0 (guest + report)  ──>  C0-finish (wire DSL)  ──>  C3 (guest for DSL)
                                  │
                                  v
                          P1 (one real CVE)  ──>  P2 (CI evaluation)
```

P0 and C0-finish are independent and can run in parallel; C1/C2/C3 need a
provider key and a Linux guest; P1/P2 need the dataset subset.

## 6. Risks

| Risk | Mitigation |
|---|---|
| DSL certificate cannot stay deterministic | C0-finish stop condition; keep primitives |
| Real binary has no usable code cave | `no_candidate` is an honest result, not a guess |
| Localising the defect site is wrong | vulnerable/patched binary diff + human review |
| Dataset too large to host locally | evaluate a small subset in CI (P2) |
| Scope creep before dynamic evidence exists | P0 and C0-finish are the only P0 items |
