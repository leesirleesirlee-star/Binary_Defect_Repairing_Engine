# Upgrade batch — case oracle, sanitizer router, blind sampling, onboarding (2026-12-12)

**Status (updated 2026-12-12):** merged into main as **#110** (`2a8ff6e`).
For the 2026-12-14 local-only acceptance, the real-CVE, native-CI/Valgrind and
Huawei items in section 3 are **removed from scope** (no external data or
workflow permissions); they stay documented here as historical next steps, not
as acceptance claims. Counts quoted in the tables below are the historical
six-fixture state at merge time; the current registry has seven fixtures. The
local evidence bundle is `docs/plan/evidence/local-2026-12-12/` and the scope
ledger is
`docs/plan/19-local-acceptance-2026-12-12.md`. No frozen evidence or V0–V5
semantics changed.

This batch executes the P1/P2 items that can be built and tested without the
Huawei files, a real-CVE corpus, or a native x86-64 runner in hand. Each item is
honest about what is still missing.

## 1. What is implemented

| # | Upgrade | Code | Tests | Status / limit |
|---|---|---|---|---|
| 1 | **Case-only oracle** (#102): decide a candidate from the frozen CaseSetV1, no prose contract | `pipeline/verify/case_oracle.py`, `scripts/case_verdict.py` | `tests/verify/test_case_oracle.py` (9) | **prototype done**: validates original against expected_original, candidate against expected_candidate; committed CWE-476 observations => `verified`, original-as-candidate => `rejected`; held-out cases not covered; V0–V5 remains authority |
| 2 | **Sanitizer router**: ASan / Valgrind / UBSan report -> error kind -> repair move | `pipeline/verify/sanitizer.py`, `guest/sanitizer_runner.py` | `tests/verify/test_sanitizer.py` (17) | **parser+runner done**: heap/stack overflow, over-read, UAF, double-free, null, format, int overflow, div-by-zero, uninitialized; double-free is `conditional`, 190/369 `analysis_only`, 908 `unsupported`; actual Valgrind execution needs the x86-64 guest |
| 3 | **Blind candidate sampling** (M1 architecture step 4) | `scripts/blind_sample.py` | `tests/scripts/test_blind_sample.py` (5) | **prototype done**: N independent samples, schema-valid filter, content dedupe, deterministic selection, no reflection loop; compile/verifier stay the authority; mock mode offline, live mode uses the provider |
| 4 | **Onboarding adapter** for arbitrary x86-64 ELF (the 1900+ story) | `scripts/onboard_binary.py` | `tests/scripts/test_onboard_binary.py` (5) | **analysis-only done**: ELF64 ET_EXEC check, RX cave candidates, direct CALL targets, optional crash localisation, draft site/cave; PIE/ET_DYN refused (needs L2); contract/corpus still human-reviewed |
| 5 | Formal guard sidecar (PR #109) | `pipeline/verify/formal_guard.py` | `tests/verify/test_formal_guard.py` (10) | **done**: 6/6 fixtures proved (4 z3 + 2 construction); guard-level scope |
| 6 | Evaluation snapshot (PR #109) | `scripts/evaluate_suite.py`, `docs/evaluation/` | generated | **done**: 6 fixtures / 6 dynamic / formal 6/6 / localisation 4/5 exact + 1 documented |

Host suite after the batch: **840 passed, 2 skipped, 123 subtests**; ruff clean.

## 2. How to run the new pieces

```bash
# Case-only oracle (no prose contract)
python scripts/case_verdict.py \
  --cases fixtures/null-deref-01/cases/cases.json \
  --original docs/plan/evidence/auto-live-v5-2026-12-12/guest/original.json \
  --candidate docs/plan/evidence/auto-live-v5-2026-12-12/guest/candidate.json
# => verdict "verified"; pass the original as candidate => "rejected"

# Sanitizer parser/router (offline; the guest runner is guest/sanitizer_runner.py)
python -m pytest -q tests/verify/test_sanitizer.py

# Blind sampling (mock offline; use --planner live with a provider key)
python scripts/blind_sample.py \
  --fixture fixtures/null-deref-01 \
  --crash-context docs/plan/evidence/auto-localise-2026-12-12/null-deref-01.json \
  --samples 3 --planner mock

# Onboarding adapter (analysis only)
python scripts/onboard_binary.py \
  --elf fixtures/null-deref-01/vuln.elf \
  --crash docs/plan/evidence/auto-localise-2026-12-12/null-deref-01.json
# => status "ready", cave candidates, calls, draft defect_site 0x401432
```

## 3. What is still not done (honest)

| Upgrade | Why not today | Next step |
|---|---|---|
| Real-CVE benchmark (20–50 binaries) | corpus + PoCs not in the repo; needs licensing/download decisions | onboarding adapter + contract/corpus protocol; run after corpus is provided |
| Native x86-64 CI guest + CWE-125 matrix | requires a workflow-scope token to edit .github/workflows | owner one-line change; runner already prepared |
| Real Valgrind execution inside CI | valgrind is not on the current guest image path; x86-64 runner needed | add valgrind to the x86 CI job; run guest/sanitizer_runner.py |
| Combinatorial candidate search | needs a candidate-space model and cost function; M1 design only | search/selection module in repair/verify with oracle-guided ranking |
| #107 derived prompt (`build_prompt_v3_derived`) | lives in a dirty stale PR; pipeline/ai is M4-owned | extract the delta into a separate small PR for M4/M5 review |
| CWE-190 / CWE-415 fixtures | new fixtures + guest evidence; no free@plt base / arithmetic rewrite primitive | builder work + guest run |
| Whole-program formal equivalence | undecidable; current formal layer is guard-level | bounded symbolic refinement research |
| Huawei files/business scenarios | external dependency | request files/scenarios; run onboarding + contract/corpus |

## 4. Relationship to the requirement

- **Case oracle** directly addresses the requirement's "correctness verification"
  difficulty: the oracle can be reconstructed from frozen cases without asking
  the model to write the contract.
- **Sanitizer router** is the concrete first step of M1's validated architecture
  (sanitizer report -> deterministic error kind -> repair move); the report
  previously marked this as simulated (R7–R10). Now the parser/router exists and
  is tested; only the x86-64 Valgrind execution remains environment work.
- **Blind sampling** implements the M1/literature direction "sample, do not
  reflect"; it is deliberately a prototype so the cost/quality trade-off can be
  measured on a real corpus later.
- **Onboarding adapter** is the bridge from six teaching fixtures to the 1900+
  third-party binary claim: it can inspect an arbitrary ET_EXEC, propose the
  cave and the crash site, and refuses PIE/unknown cases explicitly.

## 5. Files

New: `pipeline/verify/case_oracle.py`, `pipeline/verify/sanitizer.py`,
`guest/sanitizer_runner.py`, `scripts/case_verdict.py`,
`scripts/blind_sample.py`, `scripts/onboard_binary.py`,
`tests/verify/test_case_oracle.py`, `tests/verify/test_sanitizer.py`,
`tests/scripts/test_blind_sample.py`, `tests/scripts/test_onboard_binary.py`,
this document.
