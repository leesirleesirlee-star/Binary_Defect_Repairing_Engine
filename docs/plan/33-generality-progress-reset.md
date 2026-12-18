# 33 — Generality progress reset and repository cleanup register

- **Status:** current-state reset, 2026-12-14 evening.
- **Audited main:** `bc03639` (`fix(infra,contract): S1.1 contract-aware injection, evidence integrity and revalidation (#249)`).
- **Post-audit update:** while this cleanup was in progress, PR #250 (`feat/s12-gui-live`, S1.2) merged as `607945f`; this branch was rebased on it. The audit line references and denominators describe `bc03639`. S1.2 adds GUI live discovery/reuse evidence for the same CWE-476 stderr case; it does not change the 44/19/25 manifest, the 17-case gate or the 8 compliance-covered cases. References below to #250 being open describe the audit moment; the status table records the merge.
- **Post-merge update:** PR #251 (this reset + plan/34) was approved by `@chenfanaichifan` and squash-merged as `c3a4c08` on 2026-12-14 22:06. Its head branch was auto-deleted; the remote branch count is now 21.
> **Retirement note (2026-12-18, #354 / #283-A):** scripts/gui_live_repair.py is now a retired shim that always returns legacy_gui_live_repair_retired (exit 3); the former independent live driver is retained only at tests/legacy/gui_live_repair_reference.py with explicit BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR=1 opt-in. Production repair must use RepairJobV1 through the unified Jobs Service. Historical descriptions below describe the pre-retirement state; removal of /api/pipeline/live and GUI capability/evidence integration are tracked in #355.

- **Numbers superseded:** current evidence denominators, canonical evidence paths and claim wording are in [plan/35](35-evidence-ledger.md) + `benchmark/b-line/summary/evidence-index.json`. This file remains the audit/blocker/cleanup record.
- **Companion documents:** [31 — Open Strategy Evolution](31-open-strategy-evolution.md) is the active direction; [32 — Independent verification red line](32-independent-verification-redline.md) is binding. This document records where the repository actually is and what still blocks generality.

Line references are 1-based against the audited base `bc03639`. The small fixture-selection fix in this cleanup shifts a few helper lines in `accept_local.py`, `demo_multiclass.py` and `formal_verify.py`; the descriptions above remain about the audited base.

This is a documentation and truth-reset change plus a small fix to the legacy fixture selection (and regression tests). It does not change a checker, contract, fixture, candidate, verdict or evidence file.

## 0. Read the repository in this order

The repository currently contains three generations of material in the same tree:

1. **the signed G0–G4 single-fixture chain and the frozen seven-class local acceptance (historical baseline);**
2. **the closed three-mechanism B-line generality baseline and its best 17/17 evidence;**
3. **the S1 open-Strategy-Artifact direction and the S1.1 contract-aware / independent-compliance work (current direction).**

They are all valid records of their time, but they are not interchangeable. Use this order:

| Order | Document | What it is authoritative for |
|---|---|---|
| 1 | **this file** | current state, denominators, blockers, cleanup sequence |
| 2 | [plan/31](31-open-strategy-evolution.md) | the active S1 direction and its honest boundaries |
| 3 | [plan/32](32-independent-verification-redline.md) | binding rule for independent verification of every edit channel |
| 4 | [AGENTS.md](../../AGENTS.md) | rules for changing the repository |
| 5 | [plan/23](23-generality-path.md), [plan/07](07-multi-class.md), [plan/00](00-mvp2-roadmap.md) | the closed-set / per-class baseline; **historical design, not the current scope** |
| 6 | [FINAL-2026-12-14.md](../FINAL-2026-12-14.md) | the **morning** local acceptance record; a historical delivery snapshot, not the current generality report |

**Wording rule used below:** `verified` is a scoped result against a frozen contract/case oracle, never whole-program correctness. `compliant` is a separate structural result from an independent replay. Neither word means “general”.

## 1. What is actually true on main (`bc03639`)

| Track | State | Primary evidence | What it proves | What it does not prove |
|---|---|---|---|---|
| Signed G0–G4 + frozen seven-class baseline | Finished and preserved | [FINAL-2026-12-14](../FINAL-2026-12-14.md), `docs/plan/evidence/local-2026-12-12/`, `docs/plan/evidence/formal-2026-12-12/` | The engineering chain works on seven controlled fixtures; six ran in the local Lima guest, `stack-overflow-01` is a signed G3 replay; the formal 7/7 result is guard-level | Generality, arbitrary ELF support, or a current overall acceptance result. V5 is `not_run` for the six local guest runs |
| Closed-mechanism B-line generality | Gate accepted at **17/17**; manifest has since grown to **19 supported** | `benchmark/b-line/summary/2026-12-13-universality/2026-12-13-universality/summary.md` (the nested, updated copy), `.../gate-result.json` | On the 17 runnable cases of that gate, the closed `guard`/`skip`/`replace` baseline gets 17 verified; the gate records baseline 0.0 → candidate 1.0 | Generality beyond six CWE families, all 19 current supported cases, blind localisation, or the 25 unsupported records. The top-level copy of the same summary is still the older 16-runnable / 10-verified snapshot |
| S1 open Strategy Artifact v0 | One case, one composed strategy: verified and compliant | `benchmark/b-line/summary/2026-12-14-s11/`, [plan/31](31-open-strategy-evolution.md) | AI can author a composition of fixed atoms that the closed four-mode enum cannot express; deterministic engine compiles it; guest + frozen case oracle verify it | Autonomous discovery that the strategy space is insufficient, transfer, or any class beyond the one CWE-476 stderr contract variant. Discovery is explicitly prompted; atoms are fixed |
| S1.1 contract-aware injection and evidence integrity | 8 contracts revised; 7 guard-live candidates + the S1 case revalidated compliant + verified | `benchmark/b-line/summary/2026-12-14-s11-contract-revision/`, `benchmark/b-line/summary/2026-12-14-s11/`, [plan/32](32-independent-verification-redline.md) | The injection delta is now contract-authorized, mechanically enforced, and independently re-derivable; 8/19 supported cases have an independent compliance record | The other 11 supported cases still use the pre-S1.1 contract / verifier record; none is automatically non-compliant, but independent compliance has not been run for them |
| S1.2 live strategy discovery and reuse | **Merged during cleanup** as `607945f` (#250); was open at audit time | `benchmark/b-line/summary/2026-12-14-s12-live/`, [plan/31 §10](31-open-strategy-evolution.md) | Wires the open path into the GUI live flow: history-first reuse (including a no-key run), legacy baseline first, then prompted Strategy Artifact discovery + compliance + guest; evidence remains the same CWE-476 stderr case plus one legacy-regression run | Still one case/class; no cross-class transfer; does not change the 17-case gate or add a new compliance-covered case. Earlier audit statements about #250 being open describe the audit moment |

### 1.1 The evidence is layered; do not collapse it into one score

As of this audit (`bc03639`; the post-audit #250 merge adds evidence for the same stderr case and leaves these denominators unchanged):

- **Frozen baseline:** 7 classes / 7 fixtures with local or replay evidence; 9 registry entries including two `static_only` analysis fixtures.
- **B-line manifest:** 44 records, **19 supported / 25 unsupported**.
- **B-line gate artifact:** **17 verified**; it predates the two new CWE-476 probes and has not been rebuilt for the current 19-case supported set.
- **Behavior evidence:** exists for the 17 gate cases plus the two CWE-476 probes (`cwe476-null-deref-argv-01`, `cwe476-null-deref-stderr-01`). It is not summarized by a current gate artifact covering all 19.
- **Independent contract compliance:** **8** cases — the six Juliet guard cases, `cwe476-null-deref-argv-01`, and `cwe476-null-deref-stderr-01`.
- **Legacy behavior evidence only:** the 10 CWE-134 literalize cases and the CWE-416 `bypass_call` case (11), under their earlier contracts and verifier path.

Current supported cases by class (from `benchmark/b-line/cases/manifest.json`):

| CWE / class | Supported / total | Gate-covered (17) | S1.1 compliant (8) |
|---|---:|---:|---:|
| CWE-121 stack-buffer-overflow | 2 / 7 | 2 | 2 |
| CWE-122 heap-buffer-overflow | 2 / 7 | 2 | 2 |
| CWE-125 buffer-over-read | 2 / 7 | 2 | 2 |
| CWE-134 uncontrolled-format-string | 10 / 10 | 10 | 0 |
| CWE-416 use-after-free | 1 / 6 | 1 | 0 |
| CWE-476 null-pointer-dereference | 2 / 7 | 0 | 2 |
| **total** | **19 / 44** | **17** | **8** |

Consequences for claims:

- Do **not** write “19/19 verified by the gate”: the gate currently covers 17.
- Do **not** write “17/17 is the current manifest result”: the manifest has 19 supported cases.
- Do **not** write “all supported cases are compliance-checked”: only 8 are.
- Do **not** cite the top-level `benchmark/b-line/summary/2026-12-13-universality/summary.md` as the 17/17 result; it is the old 16-case snapshot. The updated result is one directory deeper.
- 17/17 is pooled over a selected runnable set and is dominated by CWE-134 (10 of 17). It is not a macro-average and not an external-corpus generalization claim.

### 1.2 Short chronology

| Date | Milestone |
|---|---|
| 2026-11-20 → 11-24 | MVP2 reset; G0–G4 signed on the frozen single fixture |
| 2026-12-03 | G5 multi-class plan; seven-class controlled scope |
| 2026-12-12 | Seven-class local acceptance evidence and guard-level formal certificates |
| 2026-12-13 | B-line generality work; initial 16-runnable gate (10 verified) and guard/replace iterations; route audit |
| 2026-12-14 morning | B-line gate updated to 17/17 after the CWE-416 case; local delivery report finalized; #244 GUI live path merged at 18:34 |
| 2026-12-14 20:05 | #248 S1 open Strategy Artifact v0 merged (`0902dd2`) |
| 2026-12-14 20:51 | #249 S1.1 contract-aware injection + compliance merged (`bc03639`, audit baseline) |
| 2026-12-14 21:05 | PR #250 S1.2 live discovery/reuse opened; not merged at audit time |
| 2026-12-14 21:25 | PR #250 S1.2 merged during this cleanup as `607945f`; this branch rebased on it. Denominators unchanged (44/19/25; gate 17; compliance cases 8) |

## 2. Generality and effectiveness blockers

Priority means: **P0 = must be fixed before another “general acceptance” claim; P1 = needed for the generality direction to be real; P2 = repository/process debt that keeps misleading readers and slows review.** The list is ordered by dependency, not by blame.

### P0 — the current truth and the main path are still the old baseline

#### G-01 — The seven-fixture baseline is still presented as the project's acceptance scope

- **Evidence (before this reset):** `README.md` opened with “seven defect classes”, said no class outside the seven was supported, and named `docs/FINAL-2026-12-14.md` as the single final file; `START-HERE.md` repeated the G0–G5 and local-only acceptance framing; `docs/README.md` called FINAL the “single final delivery & acceptance report”; `scripts/accept_local.py` is described as the one-command acceptance and builds a seven-class matrix.
- **It was also broken by registry drift at `bc03639` (verified on 2026-12-14):** `fixtures/registry.json` has **9** entries: the seven repairable fixtures plus two `static_only` Juliet fixtures (`juliet-cwe369-divide-01`, `juliet-cwe190-overflow-01`). `scripts/accept_local.py:275-284` selected every `contract_schema == 2` entry plus the stack fixture (nine in total); `scripts/demo_multiclass.py:384` then assumed `manifest["repair"]["default_primitive"]` exists. Running `python scripts/demo_multiclass.py --fixtures juliet-cwe369-divide-01 --out var/audit-demo` exited 2 with `unsupported defect class: 'divide-by-zero'`; `python scripts/formal_verify.py` printed three certificates and then exited 1 with `TypeError: unsupported format string passed to NoneType.__format__` at `scripts/formal_verify.py:63` (the two static-only entries have no defect class in the certificate). The old “one command, PASS” statement was therefore **not replayable at the audited commit**.
- **Why it blocks generality:** readers, reviewers and agents are told to optimize and grade against the old controlled scope. The stronger 12/14 results (S1, S1.1, B-line 17/17) are invisible from the front door.
- **Minimal repair made in this cleanup:** `scripts/accept_local.py` and `scripts/demo_multiclass.py` now select only entries with a repair primitive (plus the stack replay); `scripts/formal_verify.py` certifies only repairable entries and names the analysis-only ones separately. `formal_verify.py` returns 0 again with **7/7 proved**; new regression tests cover the selection and formal report (`tests/scripts/test_legacy_acceptance_selection.py`, 4 passed). The deeper issues remain: `--skip-guest` can still exit 0 as PASS, the default output dir still points at committed evidence, and the acceptance is still old scope. Next (P0): fix those semantics or freeze it as a non-gating demo script.
- **Action taken here:** README, START-HERE, AGENTS and the documentation map now lead with this reset and the S1/S1.1 direction; FINAL is explicitly historical.

#### G-02 — The product path is a fixture / class lookup, not a general repair path

- **Evidence:**
  - `app/g4.py:544-560` matches uploads by SHA-256 against `fixtures/registry.json`; `app/g4.py:889-938` marks `supported` only for a registry match (or a hardcoded replay case) and refuses an arbitrary ELF at `app/g4.py:929-934` (“arbitrary ELF patching is intentionally refused”).
  - `app/classes.py:55-119` is a hardcoded primitive budget table; `app/classes.py:121-310` maps each defect class to one default primitive and fixed plan copy; `app/classes.py:434-442` exposes `supported_classes`.
  - `app/pipeline_replay.py:29-55` hardcodes `LIVE_CASES` and `_VERIFIED_ROWS`; `app/g4.py:1119-1158` falls back to a synthetic `upload-<sha>` unsupported record with no repair path.
  - Analysis is largely frozen-metadata replay, not general localisation: `pipeline/analyze/detect.py:20-28,53-77,138-142,158-160,187-201` has a seven-class table, requires schema 2 and a declared `call` site of five bytes, and takes the target function from the manifest; the `--elf` path still runs `pipeline/legacy_v1/analyze_finding.py:19-33,53-56`, which looks for `handle`/`main` + `strcpy@plt` and hardcodes CWE-121 / 32 bytes. `view.symbols` only includes `handle`, `main` and PLT stubs (`pipeline/analyze/view.py:22,163-170`). The crash/store/format/index localisers exist in `pipeline/analyze/localise.py`, but only `localise_crash` is called by offline scripts; the store/format/index variants have no runtime caller in `app/`, `pipeline/` or `benchmark/b-line/tools/`.
  - Capability facts are duplicated in several hand-maintained tables: `pipeline/analyze/router.py:19-30` maps `divide-by-zero`, while `pipeline/verify/sanitizer.py:33-49` emits `division-by-zero`; the primitive sets differ in content across `app/classes.py:55-119`, `pipeline/repair/stubs.py:56`, `pipeline/repair/mechanisms.py:157-165` and `pipeline/verify/multiclass.py:86-104` (5 / 4 / 5 / 6 entries). This has already produced naming drift and makes every new capability a multi-table edit.
- **Why it blocks generality:** a new ELF, a new contract variant, or a new CWE cannot use the product without editing Python tables and the registry. The generic engine can only be reached through a side script.
- **Why it blocks generality (continued):** localization is not wired to the product path, so the S1 experiment is necessarily a fixed-site track and cannot become S2 blind localisation by configuration. A new class requires editing all copies of the capability tables, and a new binary is either rejected or sent to a legacy `strcpy` path.
- **Upgrade:** make the registry a demo/compatibility adapter, not the product's intake gate. A new binary should enter evidence-driven analysis/localisation → contract/review → strategy engine when a contract is available; “unsupported” must be a diagnosis, not a SHA-256 lookup result. Use one capability source (class/CWE/aliases, atoms, primitives, certificates) read by all consumers. Keep the frozen fixture path as an explicit labelled demo/regression route.

#### G-03 — The open strategy engine and independent compliance live outside the product path

- **Evidence:** `benchmark/b-line/tools/strategy_engine.py` and `benchmark/b-line/tools/contract_compliance.py` remain under benchmark tooling; no `app/` or `pipeline/` module imports them. PR #250 merged during cleanup as `607945f`: `scripts/gui_live_repair.py` now dynamically loads the engine/compliance/strategy prompt for the `/pipeline/live` flow (history reuse → legacy baseline → prompted strategy discovery), so the GUI live route is no longer closed-set-only. However the general upload/task path (`app/g4.py` → `run_task.py`) still uses the registry hash/class lookup and legacy verifier, the open path still runs from `scripts/` through benchmark modules, and `MECHANISMS = (...)` at `scripts/gui_live_repair.py:42` remains the first baseline.
- **Why it blocks generality:** the direction is now visible in one live route, but the product's default upload/repair and acceptance paths still do not use the general engine; generality is a per-case live path, not the architecture.
- **Upgrade:** promote the strategy engine + independent compliance into the supported package boundary (or a clearly shared service used by both CLI and GUI), make the unified job/task path use it, and keep the old driver as the labelled baseline. Do not treat #250's one-case wiring as completion.

#### G-04 — Two engines and two verdict paths produce two meanings of “verified”

- **Evidence:** the frozen path calls `pipeline/verify/verdict.py` (V0–V5 / shape certificates); the B-line/open-strategy path calls the case oracle and `benchmark/b-line/tools/contract_compliance.py`. The independent compliance red line (plan/32) is enforced for the new engine; only 8 supported cases have that record. `scripts/accept_local.py` never calls the strategy engine or compliance checker.
- **More precisely:** `benchmark/b-line/tools/run_open_strategy.py` never imports or calls `contract_compliance`; it runs `apply_strategy` + guest oracle, then copies evidence into a fixed committed directory and `shutil.rmtree`s an existing one (around `:389-407`). The `compliance.json` files were produced by a separate manual/extra command, so the runner itself can emit a “verified” experiment with no compliance record. The compliance checker is also narrow: it expects exactly two edits named `patch_site` and `stub_code` (`contract_compliance.py:223-249`), a five-byte E9 site redirect (`:258-261`), and rebuilds with hardcoded `bound=10, array_bytes=40, element_bytes=4` (`:463`). It does not yet cover the 10 CWE-134 in-place or the CWE-416 bypass cases.
- **Why it blocks generality:** a candidate can be “verified” by the legacy path without the independent edit derivation that S1.1 was introduced to guarantee. The “verifier is the only writer of the verdict” principle is true in each path, but there is no single authority explaining which check is required for which claim.
- **Upgrade:** define one acceptance contract with two separately named outcomes (runtime behaviour + structural compliance), require both for a general repair claim, and do not call the legacy V0–V5 pass “compliant”. Migrate or explicitly grandfather the 11 legacy-supported cases.

#### G-05 — The evidence denominator is drifted across three sources

- **Evidence:**
  - `benchmark/b-line/cases/manifest.json` → `counts.total=44`, `supported=19`, `unsupported=25`.
  - `benchmark/b-line/summary/2026-12-13-universality/2026-12-13-universality/gate-result.json` → 17 candidate cases, 17 verified, gate accepted; the *top-level* `.../2026-12-13-universality/summary.md` still shows 16 runnable / 10 verified and candidate rate 0.5, and its `gate-result.json` is from commit `6f1231b`.
  - `docs/FINAL-2026-12-14.md` §11.5 says 17/17 and, in the same table, “CWE-476 0 runnable”; the manifest now has 2 supported CWE-476 probes. The document does not mention S1/S1.1.
  - `docs/plan/31` documents S1 and S1.1 but still calls 17/17 the B-line result without reporting the 19-case manifest drift.
- **Additional integrity facts:** `benchmark/b-line/summary/summary.json` (the old 46-case sweep) still records `supported=16 / total=41`, `cases_requested=46` and the old manifest hash `c49db703…`; the current manifest SHA-256 is `6537a6d3…` (44 / 19 / 25). “17” has at least three different meanings in the repository: 16 Juliet support + CWE-416 in the gate; 16 Juliet support + CVE-2021-3156 in the old live 12/17; and the 17/17 runnable calibration in the old 46-case template sweep. The old 46-case `summary/`, `LIVE.md` and `SMOKE.md` remain unmarked. `benchmark/b-line/summary/2026-12-13-generality/SHA256SUMS` fails 2 of 6 entries (`BEFORE-AFTER.md`, `live/inplace-2026-12-13/INPLACE.md`), and the 2026-12-14 S1/S1.1 evidence directories have no top-level `SHA256SUMS`. A per-directory checksum file can self-verify while pointing at a stale manifest.
- **Why it blocks generality:** no one can state the current result without choosing a commit, a directory or a document. That is the opposite of an auditable evidence chain.
- **Upgrade (first code/data task):** designate one evidence index per run; mark the top-level old universality summary historical and link to the nested updated one; rebuild or explicitly publish a reconciliation table for 17 gate cases + 2 new CWE-476 cases = 19 supported; update FINAL §11.5 with a superseded banner; add a check that reads the manifest, gate, compliance summary and docs table and fails on denominator mismatch.

### P1 — the closed-set design still constrains what can be authored and measured

#### G-06 — The three-mechanism / four-reject-mode enum is still encoded as the authoring menu

- **Evidence:** `pipeline/analyze/router.py:4,13-19` defines the closed `{guard, skip, replace}` set and a fixed error-kind table; `docs/plan/23-generality-path.md:7-17` says “FixPlanV3.action is closed at exactly three mechanisms”; the prompt (`pipeline/ai/prompt.py:258-268`) explicitly asks for `bypass_call` or `literalize_format`; `scripts/gui_live_repair.py:29` enumerates the reject modes; `docs/plan/31` is the only place where compositions are allowed.
- **Why it blocks generality:** a valid repair whose strategy is not one of three menus cannot be authored by the main driver. S1 exists precisely because the closed set cannot express a stderr diagnostic plus error block.
- **Upgrade:** treat the closed set as the **baseline policy**, not the product's only action space. Either route all live authoring through the Strategy Artifact engine, or add an explicit capability fallback that escalates to it. Keep the closed baseline for comparison, but label it as baseline in code, prompts and UI.

#### G-07 — Static verification is an enumerator of shapes, not a semantic proof

- **Evidence:** the legacy V4 check uses bounded shape matchers (`pipeline/verify/checks.py`; issue #243 is open). A live inline-copy guard was dynamically valid but `V4=not_run` → `unverified`; the immediate inline-copy matcher exists only on `demo/cloud-all-2026-12-14`, not in main.
- **Why it blocks generality:** every novel AI-authored machine-code shape becomes `unverified` until a human adds a matcher, so “open” authoring and closed verification are in tension. The fallback `not_run` is honest but blocks scale.
- **Upgrade:** review #243 and choose a policy: canonicalise emitted strategies to a finite certified set, add semantic V4, or make the certified-shape registry part of the S1 engine. Do not let an unknown shape pass, and do not promise open machine-code space while requiring a new matcher per shape.

#### G-08 — Contracts and their edit budgets are authored per case by hand

- **Evidence:** the S1.1 revision modified eight individual `benchmark/b-line/cases/*/contract.json` files with per-case stub/data caps (38/38/36/36/33/33/27/90 and 0/0/0/0/0/0/0/20 bytes) and `max_new_segment_bytes: 4096`; the other 11 supported cases remain on earlier contracts. There is no reviewed contract generator or policy template for new cases.
- **Why it blocks generality:** adding a new case requires bespoke contract surgery and manual audit; the cap values are informed by the archived manifests and may bake in the current candidate shapes. That risks both slow growth and accidental overfitting.
- **Upgrade:** introduce a versioned contract template and a derivation record per case (binary facts → allowed edits → caps → rationale); require an explicit reviewer decision when caps are derived from an existing candidate. Record transition status for the 11 legacy contracts.

#### G-09 — Effectiveness is measured on a small, selected, class-skewed set

- **Evidence:** 19 supported of 44 prepared records (25 unsupported); 10 of the 17 gate cases are CWE-134; the gate holdout is 7 of 17; the gate is on a fixed defect site and uses a frozen case oracle; there is no blind-localisation track yet (S2 is a roadmap item). The reported “17/17” is a pooled selected runnable result. S1 is one case. Cost in tokens is measured but not part of a broad capability curve.
- **Not independent samples everywhere:** the two supported CWE-476 records (`cwe476-null-deref-argv-01`, `cwe476-null-deref-stderr-01`) share one `vuln.elf` (same SHA-256); so the 44 records are 43 distinct binaries and the 19 supported records are 18 distinct binaries. The `benchmark/report/honest-report.md` 60/60 (6 classes × 10 synthetic variants) is an A-line control-protocol result only; it is not a B-line or open-strategy generality result.
- **Why it blocks effectiveness:** pooled 100% on 17 hand-selected runnable cases with one dominant class does not support a general success-rate or “effective on arbitrary binaries” claim. The 25 unsupported cases are a real capability boundary, not noise to exclude from the narrative.
- **Upgrade:** report per-class and macro rates with denominators, distinct-binary counts, `unsupported` alongside, and two tracks (Frozen: fixed site; Blind: no site given). Build a sealed holdout by program/family, pre-register the split, repeat runs, report cost, and never tune prompts on the holdout. Treat S1 transfer as unproven until tested on more than one case/class.

#### G-10 — S1 coverage is one composition on one case; S1.2 is merged but still same-case

- **Evidence:** the only S1 strategy evidence is `cwe476-null-deref-stderr-01`; the atom vocabulary is four actions (`write_stream`, `skip_site`, `branch_error_block`, `exit`); `docs/plan/31` explicitly says discovery is prompted, reuse is per-case/contract-hash-bound, and cross-class memory is S3. The runner hardcodes this case's `PARAMETERS` (`scripts/run_open_strategy.py:38`) and the authoring prompt names its register/expected output (`:145-170`), so the experiment is guided composition, not open-ended discovery. PR #250 merged as `607945f` and adds `benchmark/b-line/summary/2026-12-14-s12-live/`: GUI live discovery/reuse + a no-key reuse run, all on the same stderr case and one legacy-regression run.
- **Why it blocks generality:** one successful composed strategy proves the mechanism can express a new composition, not that the system can choose or transfer strategies across cases/classes. Counting it as L3 general capability would overstate.
- **Upgrade:** after the #250 merge, run an evaluation across classes with a pre-registered metric and a pre-stated denominator; keep “composed strategy creation on a prompted/reused single case” as the exact claim until then.

#### G-14 — Prompt, schema and contract tell the model different constraints

- **Evidence:** `prompts/fix-plan.v3.md:8-10` still asks for the old `dsl-v1` asm program while `pipeline/ai/prompt.py:226-230` asks for `guard.language="intent"` predicate IR; `prompts/fix-plan.v3.md:16-20,68-71` fixes reject to “fd 2 + exit 1” and “no new segment”, and `prompts/fix-plan.v2.md:54-61` also says no new segment — while `schemas/FixPlanV3.schema.json:154-162` allows four reject modes and `schemas/ContractV2.schema.json:111-172` + the S1.1 contracts authorize `new_pt_load` injection. Separately, `docs/plan/31` states `validation_plan` is declared but not executed.
- **Why it blocks effectiveness:** an authoring prompt that contradicts the contract it is bound to can reject valid plans or invite plans the checker forbids. That is a direct threat to effectiveness and audit credibility, independent of model quality.
- **Upgrade:** render the contract-dependent constraints (reject options, allowed edits, injection policy, parameter names) from the current contract into the prompt; bind prompt/contract hashes; add a test that the prompt's declared allowance is a subset of `allowed_edits`. Retire old prompt versions as historical only.

#### G-15 — Execution backends and verdict vocabularies are not unified

- **Evidence:** `app/backend.py` says GitHub Actions Linux is the only real execution backend, but `scripts/run_task.py` takes no backend parameter and `app/api.py:691-709` only records the selected label; the actual start still runs local code. `app/live_audit.py:26,29` fixes the stack fixture and gates the live guest on `os.name == "nt"` (WSL2); `app/pipeline_replay.py:93-100` calls local `limactl` and only over eight hardcoded candidates. `pipeline/verify/case_oracle.py:26-29` uses `verified/rejected/unverified`, and `app/pipeline_replay.py:214-218` writes its own `verified/rejected`, while core `VerdictV1` uses a different six-value vocabulary.
- **Why it blocks generality:** the same candidate can be labelled by different vocabularies, and the “cloud/GitHub” choice does not actually schedule the run. A general acceptance result cannot depend on which OS or entry point happened to execute it. S1 behaviour evidence currently bypasses the core verifier entirely.
- **Upgrade:** one `ExecutionBackend` contract (submit/status/result) with explicit capability selection; make `backend` actually dispatch or remove the placeholder labels. Give every verdict an explicit `kind` (`core-v0-v5`, `case-oracle`, `replay`) and never expose a case-only or replayed result as `verified_against_stated_criteria`. Wire S1 through the same result schema.

### P2 — repository and process debt that keeps the old story alive

#### G-11 — Documents have no clean authority hierarchy

- **Evidence:** `docs/plan/23` still declares the three-mechanism set with no superseded banner; `docs/plan/00`, `07`, `11`, `20`, `23` and `FINAL-2026-12-14` all describe different former scopes; `docs/README.md` does not list docs 31 or 32; there are two `13-*` docs and a `docs/plan/README.md` that still points newcomers to the MVP2 plan. The S1.1/S1.2 evidence is buried under date-stamped summary directories.
- **Why it blocks review:** reviewers recreate the wrong mental model; new agents implement against retired scope. This was the immediate cause of the present cleanup.
- **Action taken here:** authority-first README, START-HERE, AGENTS and docs map; banners on the principal historical docs; FINAL marked historical; this register added. Next: a small link-check / stale-claim check in CI.

#### G-12 — Branches, issues and evidence trees are cluttered

- **Evidence:** 44 remote branches at audit time, including `main` (43 non-main). 18 are auto-generated `demo/e2e-gui-*`; 27 are `demo/*` in total. Of the 43 non-main branches, 31 have no linked PR and 12 have a PR (4 merged, 7 closed-unmerged, 1 open #250 at audit time). Seven issues are open (excluding PRs): #133 is a relay log, #243 is active, and several look superseded by merged work (#210 / #211 in particular).
- **Evidence (artifacts):** ≈43.5 MB working tree, 4,389 tracked files; 310 binary-extension files, 65 duplicate SHA-256 groups costing ≈2.3 MB; across all files 500 duplicate-hash groups / 1,020 redundant files / ≈9.5 MB. `benchmark/b-line/summary/2026-12-13-universality` contains a same-name nested directory: top level is old (16 cases / 0.5), nested is the 17/17 update. Historical evidence is valuable and should not be deleted; the problem is duplicated / unmarked copies and generated per-run branches in the remote.
- **Portability/secret hygiene:** several scripts still contain a developer's macOS fallback key path (`/Users/huageorge/...`), e.g. `scripts/run_open_strategy.py:109-120`, `scripts/gui_live_repair.py:52-62`; remove these and use only explicit config, env or `var/assistant.key`.
- **Upgrade:** first fix aliases/pointers (G-05); keep frozen evidence immutable. Delete only verified-generated branches after approval (`demo/e2e-gui-*` glob and merged-PR heads), consolidate demo branches, and move future run outputs to Actions artifacts/releases with only summaries + manifests committed. Do not delete the unmerged demo branches or the open PR #251 branch without an explicit archive decision. PR #250 merged during the cleanup; its head branch was deleted on merge.

#### G-13 — Acceptance surfaces and CI still only exercise the old baseline

- **Evidence:**
  - `ci.yml` runs ruff + all host tests on PR/push (this includes the S1/S1.1 unit tests; good).
  - `cloud-acceptance.yml` runs `pytest -m guest tests/cloud`; its path filter covers `tests/cloud/**`, `fixtures/**`, `scripts/demo_multiclass.py`, `guest/run_cases.py` and itself — not `benchmark/**`, `pipeline/**`, `schemas/**`, the S1 tests or engine, and it does not run on push to main.
  - `guest-evidence.yml` runs only on `feat/integration/**` push or dispatch, with a four-fixture matrix (heap, null, UAF, format); its verifier invocation ends in `|| true`, so a green job is not a verified verdict. `build-fixture.yml` still targets the old `m3/stack-overflow-01` branch and auto-commits fixture artefacts.
  - `tests/cloud/test_native_acceptance.py` hardcodes six legacy fixtures and `scripts/demo_multiclass.py`; it is the old cloud acceptance, not a generality gate.
  - `tests/analysis/test_router.py` pins the seven frozen fixtures; `tests/app/test_fixture_snapshot.py` pins `corpus.total == 9`; the S1/B-line gate is a committed artifact, not a regenerated gate.
  - Legacy `accept_local.py` semantics are unsafe even once selection is fixed: a `--skip-guest` run records a skip, not a failure, so it can still exit 0 as “PASS” with zero fresh guest verdicts; the default `--out-dir` is the committed `docs/plan/evidence/local-2026-12-12` tree, and it overwrites/merges files there rather than isolating a new run. Its reproduction text always says `--all` even when fixtures were filtered.
  - Host tests at the audit base were 1468 collected / 1463 passed / 5 skipped / 8 deselected (123 subtests); after rebasing onto `607945f` and adding this cleanup's four tests they are 1492 collected / 1477 passed / 7 skipped / 8 deselected. Before this cleanup no test executed the acceptance CLIs; the four new tests cover the selection and `formal_verify` report, but there is still no end-to-end CLI test for `accept_local.py`, `run_open_strategy.py` or the B-line gate. `docs/FINAL-2026-12-14.md` still quotes older counts.
- **Why it blocks generality:** green CI cannot tell whether the current general path or the current evidence denominators are consistent. Old guest workflows give a false sense of “acceptance” while the main direction is untested end-to-end in automation.
- **Upgrade:** separate three CI tiers explicitly — host unit/contract tests (fast), frozen guest regression (legacy), and generality gate (S1 + compliance + B-line reconciliation). Add path triggers and a machine-readable gate for the new direction. Do not delete the old frozen checks; relabel them.

#### G-16 — Process rules and inventory counts have drifted from actual practice

- **Evidence:** `modules.json` has **11** modules (five seats), while `START-HERE.md` still says ten modules; `AGENTS.md` says `module:integration` is reserved for M1 gate PRs, but 16 of the 24 integration-labelled PRs were opened by M2 and recent #248/#249/#250 use `module:integration`; the recent three PRs changed +2,205 / +5,828 / +3,580 lines while `docs/plan/02-github-workflow.md` states a 400-line guideline and one-working-day SLA; the workflow still describes the November five-seat ceremony.
- **Why it matters:** this is not an engine blocker, but it creates ambiguity about who may integrate what and makes compliance with the documented process impossible to assess honestly. It also slows the cleanup/review loop.
- **Upgrade:** restate `module:integration` as “cross-module integration PR, any seat may open, M1 review required”; make the size guideline explicitly waivable for docs/evidence/generated artifacts; align module counts and drop obsolete ceremony (board/SLA) from the binding docs.

## 3. Acceptance surfaces: what each command actually proves

| Surface | Command / workflow | What it exercises | Honest status today |
|---|---|---|---|
| Host tests | `pytest -q -m "not guest"` (ci.yml) | All host unit/contract tests, including S1/S1.1 tests | Passes on main; does not run ELF or the B-line gate |
| Frozen local replay | `python scripts/accept_local.py --all` | 7 fixture classes via legacy V0–V5 + G3 replay; writes into a dated evidence directory | Legacy baseline only; selection bug at base fixed here (static-only entries excluded), but `--skip-guest` PASS semantics/output dir and old scope still need redesign; full run needs POSIX/Lima |
| Cloud legacy acceptance | `cloud-acceptance.yml` → `tests/cloud` | Six schema-2 legacy fixtures and older cloud tests on GitHub runner | Frozen baseline; path filter predates S1 |
| Legacy guest workflow | `guest-evidence.yml` | Four old fixture classes on a runner | Trigger is an old integration pattern; not a general gate |
| S1/S1.1 host tests | `tests/test_strategy_engine.py`, `tests/test_s11_contract_revision.py` | Artifact validation, deterministic apply, independent compliance, negative attacks | Runs in `ci.yml`; not an end-to-end dynamic gate |
| B-line 17-case gate | Committed artifact under `.../2026-12-13-universality/2026-12-13-universality/` | Closed-set generality, selected 17 runnable cases | Gate accepted; old top-level copy is stale; now 2 more supported cases |
| S1/S1.1 dynamic evidence | `benchmark/b-line/summary/2026-12-14-s11*/` | One S1 stderr case + 7 revalidated guard-live cases; compliance + guest oracle | 8 compliant/verified; one live authoring experiment |
| S1.2 GUI live path | PR #250 → merged in `607945f`; `2026-12-14-s12-live/` | Strategy history/reuse + prompted discovery via GUI live driver; same CWE-476 stderr case | On main after the audit; evidence is same-case and does not add to the 17/19/8 denominators |

**Bottom line:** there is no single command today that tells the truth about generality. That is the first thing to build after this reset.

## 4. Disposition of legacy assets — keep, relabel, retire

| Asset | Disposition | Why |
|---|---|---|
| `fixtures/` seven frozen fixtures + `registry.json` | **Keep** as frozen regression; never delete to “clean up” | Signed evidence, tests and demo depend on it; it is still useful as a known-good baseline |
| `fixtures/juliet-cwe190-*`, `juliet-cwe369-*` static-only | **Keep** as analysis-only refusal/negative fixtures | Shows honest unsupported boundaries; do not count as repaired classes |
| `docs/FINAL-2026-12-14.md` + `docs/plan/evidence/local-2026-12-12/` | **Keep, mark historical** | The morning local delivery record must remain auditable; do not rewrite its verdicts |
| `scripts/accept_local.py` | **Demote to demo; relabel legacy/frozen**; move default output out of tracked evidence in follow-up | Selection fixed here, but it is still implied to be “the” acceptance; `--skip-guest` PASS/output-dir semantics are unsafe (G-01/G-13) |
| `scripts/demo_multiclass.py` / frozen template path | **Keep as baseline/demo**; do not route new work through it | Needed for signed fixtures and comparison |
| `docs/plan/23-generality-path.md` (closed three mechanisms) | **Keep, superseded banner** | Historical close-set baseline; 31 now allows composed strategies |
| `docs/plan/00, 07, 11, 20` | **Keep, historical markers** | Lineage of scope decisions; not current acceptance |
| Legacy `pipeline/verify/verdict.py` V0–V5 path | **Keep for legacy candidates; clearly label** | Still the verdict writer for frozen baseline; general path needs the independent compliance + oracle pair |
| `benchmark/b-line/tools/strategy_engine.py`, `contract_compliance.py` | **Promote / integrate** (do not leave only under benchmark) | They are the active generality mechanism and independent verifier |
| `app/classes.py`, `app/g4.py` registry match, `app/pipeline_replay.py` maps | **Refactor to adapter**; do not extend the hardcoded tables as the generic solution | They are the main generality blockers in the product |
| `benchmark/b-line/summary/2026-12-13-universality/` top-level old summary | **Mark/relocate old overview**; point to nested updated copy | Prevents 16/10 vs 17/17 confusion; delete only after the canonical path is verified |
| `demo/*` branches (28) | **Review, archive or delete with approval**; keep base evidence until review | Generated e2e branches are not source; several demo branches are unmerged work |
| `docs/archive/**` | **Keep untouched** | Only a read-only stub here; the v1.2.2 archive is the separate `Binary_Repair` repository |

## 5. Recommended upgrade sequence

### Step 0 — truth reset and legacy selection fix (this cleanup)

- Authority-first README / START-HERE / AGENTS / docs map.
- Historical banners on docs that still state the old scope.
- This register: blockers, denominators, disposition, hygiene inventory.
- Legacy fixture selection fix (`accept_local.py`, `demo_multiclass.py`, `formal_verify.py`) so the default baseline again means seven repairable fixtures, plus four regression tests.
- No contract, fixture, verdict or evidence change; full acceptance semantics remain a follow-up.

### Step 1 — one canonical evidence ledger and gate (next, P0)

1. Make `benchmark/b-line/summary/2026-12-13-universality/2026-12-13-universality/` the canonical 17-case evidence path, or flatten it deliberately; mark the top-level old summary as historical with a pointer.
2. Rebuild or reconcile the current manifest (19 supported) against the 17 gate + 2 CWE-476 added after #234: publish one table showing per-case verified/compliant status and contract version. Do not change old verdict files.
3. Correct FINAL §11.5 and plan/31 references; add a denominator consistency test (manifest ↔ gate ↔ docs).
4. **Exit:** one command/index yields one set of numbers; no doc says “CWE-476 0 runnable” or “17/17 current manifest”; every supported case names its evidence layer.

### Step 2 — one acceptance surface for the general direction (P0)

1. Define the gate in code: frozen regression (legacy) ≠ closed-set generality ≠ open-strategy generality ≠ blind localisation.
2. Make a single report entry point that runs/inspects these layers and fails on missing bindings, denominator drift, or a general claim backed only by legacy evidence.
3. Wire `cloud-acceptance.yml` / a new workflow to general-path triggers (`benchmark/**`, `pipeline/**`), without turning dynamic ELF execution on in `ci.yml` host tests; use guest runners for dynamic legs.
4. **Exit:** green CI distinguishes host tests from dynamic acceptance; a reviewer can answer “what exactly was accepted?” from one artifact.

### Step 3 — promote the general engine and break the lookup gate (P0/P1)

1. Move/alias the Strategy Artifact engine + compliance checker into the supported package boundary; #250 merged as `607945f` and already calls them from the GUI live driver for one case — now wire the unified job/task path to them (keep the closed baseline labelled).
2. Keep `fixtures/` as demo; allow an arbitrary ELF to enter analysis honestly; make the contract/review path (rather than a SHA allow-list) decide whether repair is supported.
3. Remove per-class primitive/template coupling from the default authoring path; keep only as a legacy adapter. Make the three-mechanism enum a baseline mode, not the only mode.
4. Review issue #243 and choose the certified-shape / semantic-verification policy before claiming open authoring at scale.
5. **Exit:** the product live path uses the same engine/compliance as the S1 evidence, and a new (non-frozen) case can be handled without Python edits.

### Step 4 — measure effectiveness honestly (P1)

1. Re-run the current 19 supported cases (and report 25 unsupported) with per-class and macro rates, both tracks, cost, repeat runs.
2. Add a sealed holdout split by program/family and a blind-localisation track (S2); pre-register acceptance; no tuning on holdout.
3. Test S1 strategy discovery/reuse on more than one case/class; do not call single-case composition “transfer”.
4. **Exit:** a table a sceptical reviewer can reproduce: denominator, class mix, failed/unsupported counts, CI, cost, and limits.

### Step 5 — hygiene and governance (P2)

1. **Branches:** after explicit approval, delete generated `demo/e2e-gui-*` branches and merged-PR heads that are confirmed in `pulls.json`; keep unmerged demo branches until their content is archived or intentionally discarded. PR #250 merged during the cleanup and its head branch was deleted; keep the open PR #251 branch. Do not use `git branch` ancestry alone to decide because squash merges make branch commits non-ancestors.
2. **Issues:** verify and close superseded ones (candidates: #210, #211; check #196/#197; #198 still needs its text correction); keep #243 and #133 active. Do not close without a verification note.
3. **Artifacts:** keep frozen evidence immutable; future run outputs go to Actions artifacts / release; commit only summary + manifest + hashes; add a size/name policy.
4. **Docs:** avoid another numbered duplicate; keep historical banners permanent; link-check in CI. Remove or relocate old duplicate snapshots only after canonical path is confirmed.

## 6. Hygiene inventory (audit snapshot)

### Branches (audit snapshot: 44 remote branches including `main`; 43 non-main)

| Group | Count | Proposed handling |
|---|---:|---|
| `demo/e2e-gui-*` generated by cloud runs | 18 | Safe-delete candidates after confirming artifacts; no code value beyond run evidence |
| other `demo/*` | 9 | Hold; several have unmerged demo changes; archive decision needed |
| PR-linked, merged | 4 | Safe-delete candidates after confirming merged PR metadata (squash means not ancestors) |
| PR-linked, closed unmerged | 7 | Review; superseded candidates, do not delete blindly |
| Open at audit: PR #250 (`feat/s12-gui-live`) | 1 | Merged as `607945f` during cleanup; head deleted. This cleanup's `docs/generality-reset-2026-12-14` (PR #251) is now the open branch; total stays 44 |
| Remaining no-PR branches (`acceptance/…`, `feat/ai/96-*`, `feat/repair/*`, `live/ai-*`) | 4 | Review/archive; likely old snapshots |

The table totals 43 non-main branches at the audit snapshot. At that time 31 had no linked PR and 12 had a PR; all except `origin/main` and `origin/docs/harness-evolution-design` were ahead of main because of squash-merged or unmerged work. The nine named demo branches form a linear chain; the hygiene audit suggests keeping the two base branches and reviewing the intermediate seven, but that needs owner approval, not automatic deletion. After #250 merged (branch deleted) and this cleanup branch was pushed, the count is still 44 including main.

**Executed 2026-12-14 after owner approval:** the 18 generated `demo/e2e-gui-*` branches and the four merged-PR heads (`docs/harness-evolution-design`, `feat/closeout-000-schemas`, `feat/closeout-121-differential`, `feat/final-audit-polish-2026-12-13`) were deleted — 22 branches in total. After PR #251 merged as `c3a4c08`, its head branch was auto-deleted; the remote now has **21 branches**: `main`, 9 named demo branches, 7 closed-unmerged old PR branches, and 4 no-PR legacy branches (`acceptance/2026-12-14`, `feat/ai/96-fixplanv3`, `feat/repair/dsl-internal-experiments`, `live/ai-2026-12-12`). The exact deleted names are recorded in the local audit workdir (`deleted-branches-2026-12-14.txt`). No evidence or unmerged demo work was deleted.

### Issues / PRs

- 7 open issues (excluding PRs): #133 relay log; #243 active verify policy; #210 design (delivered by #214 likely closable); #211 contract union (schema is already call|store; likely closable); #196/#197 likely delivered in part by #199/#200/#234; #198 text correction still open.
- 163 PRs in the audit snapshot; #250 was open then and merged as `607945f` during cleanup. PR #251 (this cleanup) merged as `c3a4c08`. S1.2's added live evidence is same-case and does not change the 17/19/8 denominators.

### Artifact weight

- Working tree ≈43.5 MB, 4,389 tracked files; `benchmark/` ≈26.1 MB of it, `docs/` ≈9.8 MB.
- 310 binary-extension files (`.elf`/`.exe`/`.so`/`.bin`); 65 duplicate SHA-256 groups among them cost ≈2.3 MB. Across all files there are 500 duplicate-hash groups, 1,020 redundant files, ≈9.52 MB (≈21.9% of the tree). 63 PNGs are ≈7.98 MB, almost all screenshots.
- Largest single file: `benchmark/b-line/cases-cve/CVE-2021-3156/vuln.elf` (~1.59 MB); many screenshot PNGs and copied candidates.
- The duplicate/nested universality summary is both a storage and a truth problem; fix by canonical pointer first, not mass deletion.

## 7. Decisions approved on 2026-12-14

The project owner approved the following on 2026-12-14. The delivery sequence and exit criteria are in [plan/34](34-generality-delivery-plan.md).

1. **Scope — approved:** the seven frozen fixtures are frozen regression/demo only, not the project acceptance scope.
2. **Core — approved:** the S1 Strategy Artifact engine + independent `contract_compliance` become the default core for the direct-patch route; the general upload/task path must use a single unified job path and S1 core (legacy registry-hash admission and fixture-bound runner are demo/legacy).
3. **Verification — approved:** every new general-repair claim requires both the behaviour oracle **and** independent compliance on the same frozen inputs and hashes; missing either is not a pass. Legacy records keep their original labels.
4. **History — approved:** preserve old evidence, docs and fixtures with banners/historical labels rather than rewrite or delete them.
5. **Remote cleanup — approved and done:** delete the 18 generated `demo/e2e-gui-*` branches and the 4 merged-PR head branches; PR #251 merged as `c3a4c08`; keep existing evidence and unmerged work untouched.
6. **Effectiveness protocol — approved:** sealed holdout, blind-localisation track, per-class + macro reporting and explicit cost/false-accept accounting before another numeric “general/effective” claim.
7. **Second backend — approved for evaluation:** Scribe-style binary-aware recompilation is a second backend to PoC and compare head-to-head; it is not production-promised before its independent validity argument is reviewed.

## 8. Verification notes

- `git status` at audit: clean main worktree at `bc03639`; branch `docs/generality-reset-2026-12-14` contains the documentation reset plus the small legacy selection fix and its tests.
- Host suite at the audited base: **1468 collected, 1463 passed, 5 skipped, 8 deselected, 123 subtests passed** (`pytest -q -m "not guest"`). These replace every older count quoted in FINAL.
- Host suite after rebasing onto `607945f` (merged S1.2) with this cleanup's four new regression tests: **1492 collected, 1477 passed, 7 skipped, 8 deselected, 123 subtests passed**; `ruff check .` passes.
- Reproduced legacy-acceptance failures at base: `python scripts/demo_multiclass.py --fixtures juliet-cwe369-divide-01 --out var/audit-demo` → exit 2, `unsupported defect class: 'divide-by-zero'`; `python scripts/formal_verify.py` → prints three certificates, then `TypeError` at `scripts/formal_verify.py:63`, exit 1. After the selection fix, `formal_verify.py` exits 0 with **7/7 proved** and lists the two analysis-only fixtures as not applicable; the new selection tests pass (4 passed).
- Reproduced evidence integrity checks: current manifest SHA-256 `6537a6d3…`; old `benchmark/b-line/summary/summary.json` still references `c49db703…`; `benchmark/b-line/summary/2026-12-13-generality/SHA256SUMS` fails 2 of 6 entries (`BEFORE-AFTER.md`, `live/inplace-2026-12-13/INPLACE.md`).
- Audit re-ran the independent compliance check over the committed S1/S1.1 candidates: 7 guard-live + the S1 stderr case are `compliant=true`, failed empty; the stderr `--rebuild` reproduces candidate and manifest byte-for-byte. This confirms the existing 8 compliance records; it does not extend them to the other 11 supported cases.
- Relative Markdown link check over all 267 Markdown files in this worktree: 197 links checked, 0 broken after this cleanup.
- No ELF was executed, no provider call was made, no contract/verdict/evidence file was changed by this cleanup.
- The full `accept_local.py --all --skip-guest` flow was **not** completed on the Windows audit host: it aborted in environment probing at `os.uname` (absent on Windows). The selection/formal steps were tested separately; the full baseline remains a POSIX/Lima run.
