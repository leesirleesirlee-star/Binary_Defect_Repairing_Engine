# 34 — Generality delivery plan: one job path, S1 core, two-proof gate, Scribe second backend

**Status:** approved direction, 2026-12-14 evening  
**Owner:** Lead; review by M1–M5 as the changes land.  
**Builds on:** [33 — progress reset and blocker register](33-generality-progress-reset.md), [31 — Open Strategy Evolution](31-open-strategy-evolution.md), [32 — independent verification red line](32-independent-verification-redline.md).  
**Research basis:** the 2026-12-14 literature and product review (Scribe, E9Patch/RetroWrite and the 2022 broad binary-rewriter evaluation, LLM-Modulo, PCC/translation validation, APR overfitting/industrial evidence, and adjacent commercial products). A Chinese working copy is held outside the repository; §11 lists the public sources used here.

This plan records the decisions approved by the project owner on 2026-12-14 and turns them into a sequenced, reviewable work programme. It is not a claim that the target architecture already exists.

## 1. Decisions taken (2026-12-14)

| # | Decision | Consequence |
|---|---|---|
| D1 | **The seven frozen fixtures are frozen regression/demo only.** | `fixtures/`, `scripts/accept_local.py`, legacy V0–V5, old cloud fixtures and template plans are retained, not deleted, and are not the generality acceptance scope. |
| D2 | **S1 Strategy Artifact engine + independent `contract_compliance` is the default core for the direct-patch route.** | New general work goes through S1; legacy FixPlanV3/three-mechanism paths become explicit baseline/adapters. |
| D3 | **Every new general-repair claim needs both proofs:** behaviour oracle **and** independent compliance, on the same frozen inputs and hashes. | One proof is never enough. Missing proof is `not_run`/`unverified`, not a pass. Historical legacy records keep their original labels and are not counted as satisfying the new standard. |
| D4 | **Scribe-style binary-aware recompilation is a second backend to evaluate**, not a deleted route. | A time-boxed PoC and head-to-head evaluation on real CVEs; no production claim or automatic integration before that. |
| D5 | **One front door:** general upload/task path must use the unified job path and S1 core. | SHA allow-list intake and `fixtures/<id>` runner bindings become demo/legacy; `/pipeline/live` is not a parallel product. |
| D6 | **Evidence truth first:** one canonical ledger, correct denominators, no stale duplicate current summaries. | 17 gate / 19 supported / 8 compliant must be reconciled before another headline number. |
| D7 | **Effectiveness protocol:** sealed holdout, blind-localisation track, per-class + macro reporting, distinct binaries, false-accept and cost metrics, multiple runs, baselines including Scribe. | No general/effective claim from the selected 17 or the single S1 case. |
| D8 | **Commercial path:** narrow wedge + design-partner pilots; AI proposal + independent verification + human sign-off + signed, rollbackable delivery. | No unrestricted autonomous deployment, no pricing/SLA claim without a pilot. |
| D9 | **Approved housekeeping:** delete the 18 generated `demo/e2e-gui-*` branches and 4 merged-PR head branches; merge PR #251. | Evidence and the approved historical baseline stay; cleanup is recorded and reversible at the git/API level. |

## 2. Target architecture

```text
one front door: Web upload / CLI / API
                │
                ▼
RepairJob { binary, valid cases, invalid cases, optional crash/sanitizer evidence,
            optional contract/hints, requested backend }
                │
                ▼
evidence-driven analysis / localisation
                │
                ▼
contract + case set frozen from inputs, with hashes
                │
                ├── Backend A (default, core): S1 Strategy Artifact
                │      AI authors predicate-IR + reject plan → deterministic compile
                │      → candidate + edit manifest → independent compliance → guest/oracle
                │
                ├── Backend B (second, gated): Scribe-style recompilation
                │      source-level patch (upstream/AI/human) → decompile target function
                │      → binary-aware recompile + retrofit → independent validation → oracle/tests
                │
                └── Legacy (demo/regression only): frozen fixture templates + V0–V5
                │
                ▼
one result schema: behaviour verdict | compliance verdict | backend | scope | evidence hashes
                │
                ▼
render only → human sign-off / policy → signed release or rollback
```

### 2.1 Definitions that must not drift

- **Backend:** the part that turns a frozen plan/patch into a candidate binary (S1 engine; Scribe-style recompiler; legacy template adapter). Backends do not write verdicts.
- **Behaviour oracle:** the isolated run of original and candidate on the frozen case set (guest + case oracle), comparing observed outputs/exit/signals with the frozen expectations. It answers “does it behave as the contract says?”.
- **Independent compliance:** a checker that derives allowed changes from the frozen contract + original binary and verifies the candidate without trusting the AI, engine or manifest. For S1 this is the `contract_compliance` family. It answers “was the binary changed only in the allowed way?”.
- **For the Scribe backend**, the second proof is **not** the same guard-edit checker: a compiled function legitimately changes more bytes. Its independent validation must be defined before a Scribe claim is admitted (see §5): differential/property tests, binary invariants, and/or a validated translation proof with a declared rewrite footprint. Saying “two proofs” does not mean forcing a recompiled function through the guard-edit whitelist.
- **`verified`:** both required proofs passed on the same hashes and in the same declared scope. **`rejected`:** a required proof ran and failed. **`unverified`/`not_run`/`unsupported`:** missing proof/out-of-scope; never a pass.
- **Production core:** the default path used by the general upload/task workflow and therefore the path counted in product claims. It does not mean “only backend” or “commercial production-ready”.

## 3. Non-negotiable claim gate (D3)

From this point forward, a new **general-repair claim** is admissible only when all of the following are recorded:

1. **Scope and denominator** (support matrix, case/binary count, selected vs sealed holdout, exact commit/manifest hash).
2. **Behaviour proof** for every claimed case: original and candidate executed in the declared guest; frozen case oracle result; V0/V1-style identity/structure checks remain binding.
3. **Independent compliance proof** for the same candidate hashes: a separately derived whitelist/caps/structure check (S1) or the approved backend-specific independent validation (Scribe, when defined).
4. **Negative tests** for both proof paths (tampered candidate/manifest, unlisted edit, over-cap, W+X, missing hash binding, wrong oracle expectation, etc.).
5. **Failure and cost accounting:** rejected/unsupported/unverified counts, token/wall time, human time, reproducibility command.

If any required proof is absent: the result is `not_run`/`unverified`, **not** `verified`. If either runs and fails: `rejected`. A lack of a general gate cannot be compensated by a high score on a selected subset.

**Current status before this plan is executed:** 8 supported cases have S1.1 independent compliance; the 17-case gate is behaviour-only; the 19-supported manifest is not yet reconciled. No new general claim may quote 17/17, 19/19 or “compliant” until §4–§6 items below close the gap. Legacy seven-fixture records are frozen baseline and are explicitly outside this claim gate.

## 4. Workstreams and exit criteria

Sequenced so each PR leaves main in a coherent state. Sizes are estimates for planning, not promises.

### WS0 — decide and record (this cleanup)

- Approve D1–D9; add this plan; update authority map and reading order.
- Fix legacy acceptance selection bug (static-only entries excluded; `formal_verify` 7/7); add regression tests.
- **Exit:** PR #251 approved/merged; plan/34 is the current roadmap; no evidence/contract/verdict rewritten.

### WS1 — single evidence ledger and denominator reconciliation (P0, first after plan) — DELIVERED 2026-12-15

**Delivered:** [plan/35](35-evidence-ledger.md), `benchmark/b-line/summary/evidence-index.json`, `scripts/check_evidence_index.py` and `tests/scripts/test_evidence_index.py`. The 44/19/25 manifest, 17/17 canonical gate, 8 compliance-covered / 11 behaviour-only split, checksum reconciliation and active-run ledger are now machine-checked.

- Canonicalise the updated `2026-12-13-universality/2026-12-13-universality/` 17-case gate; mark the top-level 16-case overview historical without moving hash-bound files.
- Publish one current matrix: manifest 44/19/25; 17 gate cases; 2 post-gate CWE-476 records; 8 compliance-covered cases; 11 legacy behaviour-only.
- Correct FINAL §11.5's link/row via banner or pointer; mark old 46-case summary/stale manifest hash; fix the known 2/6 SHA256SUMS mismatch with a documented re-generation; add missing SHA256SUMS for 2026-12-14 evidence.
- Add a machine-checked evidence index and a test that fails on manifest ↔ gate ↔ compliance ↔ docs mismatch.
- **Exit:** one command and one document give one set of numbers; no “17/17 current manifest” or “19/19” wording; evidence indices validate.

### WS2 — one general upload/task path to S1 core (P0, must-fix; largest work)

Split into reviewable slices and record delivery per the current main/PR stack:

- **WS2a — job model and upload admission — DELIVERED IN MAIN.** PR #261 added the general `RepairJobV1` admission path and PR #262 finalized WS2b-0 context/result contracts. General uploads can be admitted without registry-SHA matching and produce an honest static admission result. This does not yet imply execution.
- **WS2b-0..2 — contracts, engine and independent compliance — DELIVERED IN MAIN.** PRs #263–#267 promoted the S1 zero-cave engine and independent compliance checker and hardened the relevant contract/verification rules. The old B-line S1.1/ContractV2 tools still have a separate fixture-oriented API; they are not currently source-compatible aliases of the promoted RepairContractV1/S1InputContextV1 packages.
- **WS2b-3 — guest observations, behaviour proof and Jobs orchestration — DELIVERED IN MAIN (#268–#270; merges `6c6e2d0`, `7594460`, `5ed2336`).** #268 adds the attested guest observation runner, #269 the independent exit-code-scope behaviour proof, and #270 the Jobs S1 orchestration service (with Windows host CAS fallback). Production GuestBackend is still not configured on main (its implementation is open PR #296, with verify-side validation in #298); a real service invocation therefore keeps behaviour `not_run` / `behaviour_missing` unless an attested adapter is supplied. Exit-code-only proof scope is not general equivalence or full stated-criteria coverage.
- **WS2b-3 CLI boundary — DELIVERED IN MAIN (#271; merge `1bd37b6`).** Adds the public `python -m pipeline.jobs execute-s1` subprocess boundary required by infra callers. It accepts only `root`, an admitted Job, and a frozen StrategyArtifactV1 descriptor; it has no caller-injected backend/provider.
- **WS2b-4 — infra runner dispatch — DELIVERED IN MAIN (#272; merge `2c5141b`).** `scripts/run_task.py` keeps the existing legacy fixture path intact and adds a separate general-upload route. That route requires a frozen `strategy_artifact` descriptor plus an approval digest bound to the admitted Job fingerprint and strategy SHA, then calls the public Jobs CLI as a subprocess. Missing strategy or stale approval refuses execution. S1ExecutionResultV1 is stored verbatim; `claim_status` is surfaced separately from runner execution state and is never inferred by infra.
- **Engine/compliance legacy compatibility — OPEN P0 WORK (#288, #289, #292); boundary recorded in main (#273, `63264f1`).** Do not replace `benchmark/b-line/tools/strategy_engine.py` or `contract_compliance.py` with direct aliases yet: their ContractV2/fixture-manifest/injection APIs are materially different from the new RepairContractV1/zero-cave APIs. M5 (repair) and M3 (verify) must first publish package-owned compatibility adapters; infra then can make the benchmark files thin aliases without breaking S1.1 replay. The detailed callable/API contract, adapter ownership, acceptance tests, and GUI StrategyArtifact/approval handoff are specified in [plan/36](36-legacy-api-compatibility-boundary.md). M5's engine adapter (#288), M3's independent compliance adapter (#289) and the M2 facade/wrappers (#292) are open as of the 2026-12-16 snapshot; M3 does not import M5 and `rebuild=True` remains a diagnostic via the M2 facade subprocess.
- **WS2c — legacy adapter and UI cleanup — DESIGN IN MAIN (plan/36, #273); IMPLEMENTATION OPEN (#288, #289, #292, #297).** Keep frozen fixtures + signed G3 under an explicit legacy/demo route. The shared strategy descriptor/approval handoff, GUI authoring/approval flow (#297), Strategy Authoring interface (#293), Contract/OutcomeV2 lifecycle (#291), and thin-Jobs migration of GUI live are open P0 PRs; none is merged on main yet. Until they land, GUI live keeps its legacy/demo flow and direct aliases remain prohibited.
- **WS2d — integration/attack tests — IN PROGRESS (#284); NOT COMPLETE.** An unregistered ELF with valid/invalid cases must enter via `/tasks/upload`, pass through the same Jobs service, and retain the old fixture demo replay; attacks must prove a divergent engine path, missing proof, forged result, stale strategy approval and modified content cannot claim `verified`.
- **Exit:** the product front door and GUI live entry use the same job/service/result; fixture lookup exists only in the explicit legacy/demo adapter; product evidence is S1 evidence.

### WS3 — two-proof gate in code and compliance coverage (P0)

- Define one result schema separating `behaviour` and `compliance` (and backend/scope/provenance). Add `kind`/`backend` to prevent case-only/replay results being presented as `verified_against_stated_criteria`.
- Make the gate require both for new general claims; make missing proof fail closed (`not_run`/`unverified`); keep legacy records separately labelled.
- Generalise `contract_compliance` beyond its current narrow assumptions (exactly two edits named `patch_site`/`stub_code`, 5-byte E9, PT_NOTE→PT_LOAD, hardcoded `bound=10/array=40/element=4`). Derive parameters/caps from contract/case; coverage must reach all claimed supported cases (target 19/19 or explicitly narrowed scope).
- Audit `run_open_strategy.py` vs GUI live: the evidence-producing path must call compliance, not rely on a separate manual step; forbid overwriting committed evidence.
- Add attack tests: unlisted edit, moved site, over-cap, W+X, missing hash, modified contract, forged compliance record, mismatched behaviour.
- **Exit:** no new general claim can reach `verified` with only one proof; test suite attacks both; coverage table says exactly which cases have both.
- **Status (2026-12-16 snapshot):** the two-proof gate/coverage work is open PR #295 and the contract/OutcomeV2 lifecycle is open PR #291; neither is merged on main yet. The approved Charter V2.0.1 source/crosswalk is open PR #290.

### WS4 — capability/support matrix, analysis and rewriting backend (P0/P1)

- One capability source for classes/CWE aliases, sites, atoms/strategies, backends, certificates and budgets. Stop hand-syncing 5+ tables.
- Wire evidence-driven localisation (crash, sanitizer, static/taint/pattern) to the runtime path; roles from instruction/ABI semantics; not `handle`/`main`/`strcpy@plt`.
- Define first supported envelope: Linux x86-64 ELF, ET_EXEC first, then PIE/ET_DYN; stripped binaries; call/store/load/branch/format sites; declare out-of-scope honestly.
- Evaluate a mature rewriting backend rather than growing the 5-byte/cave writer indefinitely: E9Patch for additive trampoline guards; RetroWrite/reassembly where applicable. Time-box a spike; publish success/failure on our matrix; keep existing encoder as fallback.
- **Exit:** support matrix published and tested; at least PIE and stripped variants in the corpus; no general path silently assumes 5-byte E8 or `.elf` extension.

### WS5 — Scribe-style second backend, gated (P1; time-boxed)

- Build a PoC around the published Scribe approach (public code/datasets): target function decompilation → source-level patch → binary-aware recompile/retrofit.
- Evaluate on a pre-declared real-CVE subset with available upstream patches and reproduce cases; compare head-to-head with S1 direct-patch on the same jobs (verified rate, time, cost, human effort, failure buckets).
- Define its independent validity argument before any claim: differential/property tests, binary invariants, optional symbolic/equivalence checks, declared rewrite footprint. It cannot simply reuse the guard compliance whitelist.
- **Go/no-go questions:** does it solve real CVEs S1 cannot? Is its verification defensible? Is toolchain/licence/ops burden acceptable? Can it share the same job/evidence/UI?
- **Exit:** a written evaluation and a go/no-go; no production claim until accepted.

### WS6 — effectiveness protocol and real benchmark (P0 for claims / P1 implementation)

- Pre-register protocol: splits by program/family; sealed holdout never enters prompts/feedback; blind-localisation track (no site given) separate from frozen-site track.
- Primary metrics: per-class and macro verified rate; distinct binaries; unsupported/not_run separate; false-accept/regression; multiple runs; cost (tokens, wall time, human review); reproducibility.
- Baselines: legacy closed/template; S1 direct patch; Scribe-style when ready; raw-LLM/random baseline; manual where feasible.
- Build a real-CVE subset; do not use only Juliet-style fixed-site selected cases. Maintain A-line as protocol regression only.
- **Exit:** a sceptical reviewer can reproduce a table with denominator, class mix, failure buckets, cost and limits; overfitting controls recorded.

### WS7 — product, commercial pilot, evidence package (P1/P2)

- Choose the narrow wedge: source-unavailable Linux x86-64 ELF / bundled libraries with a known CVE, where upgrade/reboot is not immediately possible.
- Deliverable package for a pilot: candidate + both proofs + human-review summary + hashes + rollback/uninstall + supported-matrix check + signed artefact.
- Human sign-off remains required for production changes in the pilot; design partners define acceptance and audit needs. No autonomous release claim.
- Measure: time-to-mitigation, verification rate, human review minutes, cost per verified fix, false positives/regressions; only then price/SLA.
- **Exit:** 1–3 design-partner scenarios evaluated with honest go/no-go; or explicitly record that no commercial path is validated.

### WS8 — hygiene (P2, ongoing)

- Execute approved branch cleanup; update issue list only after per-issue verification; evidence policy for future runs (artifacts/releases, no new full copies in git); keep link check and module check.
- **Exit:** branch list intentional; docs index has no orphan; no evidence deleted to satisfy cleanup.

## 5. Scribe backend validity (must be specified before adoption)

Scribe-style recompilation changes more than a guard. “Independent compliance” for it cannot mean the current guard-edit whitelist. Before claiming it, define and review:

1. the frozen job contract and exact patch scope (which function(s)/data regions may be replaced; original-binary invariants);
2. a reproducible build/retrofit manifest (tool versions, source patch hash, decompiler output, rewritten function boundaries, new segments/sections);
3. independent validation: differential tests across valid/invalid cases plus additional property/mutation inputs; binary-level invariants (ABI/stack layout, relocations/imports, section/segment permissions, symbol bindings); where feasible a validated translation/equivalence argument;
4. clear limits: no proof of whole-program equivalence from tests alone; failed/unmeasured remain `unverified`.

Until §5.1–5.4 are reviewed, Scribe is research/PoC only.

## 6. First PR sequence (practical order)

1. **#251** — this plan + truth reset + legacy selection fix. Approved by `@chenfanaichifan`, merged as `c3a4c08` on 2026-12-14.
2. **WS1** — evidence ledger and denominator reconciliation. Small, low-risk, enables everything else.
3. **WS2a** — delivered in #261/#262: generic RepairJobV1 admission and S1 context/result contracts.
4. **WS2b-0..2** — delivered in main (#263–#267): S1 engine and independent compliance promotion.
5. **WS2b-3 and CLI** — delivered in main (#268–#271): guest observations, exit-code-scope behaviour proof, Jobs S1 service and execute-s1 CLI.
6. **WS2b-4** — M2 infra runner dispatch with explicit GeneralS1ApprovalV1 binding; preserve the G4 fixture runner (PR #272).
7. **Package legacy compatibility / WS2c** — M5/M3 publish the compatibility boundary first; then M2 aliases old benchmark entry points and migrates GUI live to the shared Jobs CLI.
8. **WS2d / WS3** — end-to-end integration and attack tests, then generalise the two-proof gate/coverage.
9. **WS4/WS5/WS6** — support matrix, Scribe PoC and real benchmark protocol in parallel where files are disjoint.
10. **WS7/WS8** — pilot package and approved hygiene follow-ups.

Every step keeps the old baseline green; no step silently weakens a gate, oracle, contract or test (AGENTS rules 7/11–13).

## 7. Ownership (suggested, per `modules.json`)

| Workstream | Lead | Main reviewers |
|---|---|---|
| WS0/WS1 evidence truth | Lead / M1 (infra) | M3, M5 |
| WS2 unified job + engine promotion | M5 (repair), M2 (GUI) | M1 contract, M3 verify |
| WS3 two-proof gate | M3 (verify) + M1 (contract) | M5, M4 |
| WS4 analysis / rewriting backend | M4 (analysis) + M5 | M1, M3 |
| WS5 Scribe PoC | M5 + M4 | M1, M3 |
| WS6 benchmark/effectiveness | Lead / M1 | M3, M4, M5 |
| WS7 commercial pilot | Lead + M2 | all seats |
| WS8 hygiene | Lead | M1 |

Seat names are placeholders from `modules.json`; assign in the PR/issue, one `module:` label per PR, `module:integration` for cross-module work under M1 review.

## 8. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Unified path breaks the working legacy demo | Keep explicit legacy adapter; dual-read verification; migration tests; rollback by revert, not deleting old evidence |
| “Production core” becomes a rename, not a path change | Closure test: unregistered ELF goes through upload → S1 → both proofs; old fixtures no longer on general path |
| Compliance checker gives false confidence | Independent derivation from contract+binary; attack tests; scope/explicit limits; no semantic equivalence overclaim |
| Scribe PoC time sink / licence/tooling | Time-box; use public artefact; evaluate on ≤ declared CVE subset; go/no-go; no production integration before |
| Benchmark overfitting / cherry-picking | Pre-registration, sealed holdout, blind track, multiple runs, random/Scribe baselines, report all failures |
| Commercial overclaim | No pricing/SLA/autonomy claims pre-pilot; human sign-off; evidence pack; rollback; legal/liability review |
| Messy old branches regrow | TTL/cleanup policy, auto-delete merged heads, PR template; check branch list periodically |

## 9. Definition of done for “general repair v1” (first honest claim)

All of:

1. General `/tasks/upload` and task execution use the same S1 + compliance path; no general-path registry-SHA admission or `fixtures/<id>` dependency.
2. Every claimed case has both behaviour oracle and independent compliance on the same frozen hashes; missing proof is never a pass.
3. Support matrix is explicit and tested: Linux x86-64 ELF (ET_EXEC + declared PIE/stripped coverage), declared site kinds and classes.
4. A pre-registered real-CVE / multi-variant evaluation with sealed holdout and blind-localisation track reports per-class, macro, distinct-binary, unsupported, false-accept and cost; no reliance on the selected 17.
5. Scribe second backend has a reviewed go/no-go; if adopted, its independent validity argument exists.
6. Evidence ledger and docs agree; no stale “17/17 current general” claims; all tests, ruff and module checks green.
7. Commercial claims stay conditional on a design-partner pilot; no “autonomous” or “arbitrary binary” wording.

## 10. Explicit non-goals / do not do

- Do not delete the seven fixtures, historical evidence, or legacy baseline to make the repo look clean.
- Do not call 17/17, 19 supported, S1.2 same-case reuse, or the legacy formal 7/7 “general”.
- Do not let an LLM write the verdict or self-approve; do not bypass the independent compliance red line.
- Do not build a general binary rewriter from scratch if an existing backend can be evaluated; do not claim rewriter success without our own support-matrix validation.
- Do not start with open-ended “any binary/any bug”; start with the declared wedge and expand only with evidence.
- Do not auto-apply production patches in the pilot; human sign-off + rollback first.

## 11. Research sources

See the Chinese working review (local, 2026-12-14) for the full annotated list. Primary public sources:

- E9Patch, PLDI 2020: <https://dl.acm.org/doi/10.1145/3385412.3385972>
- RetroWrite, IEEE S&P 2020: <https://www.computer.org/csdl/proceedings-article/sp/2020/349700a128/1j2LfuBXdbG>
- Schulte et al., *A Broad Comparative Evaluation of x86-64 Binary Rewriters*, 2022: <https://arxiv.org/abs/2203.13231>
- SCRIBE, EuroS&P 2026: <https://arxiv.org/abs/2605.02121>
- Direct-bit editing / decoding bottleneck, 2026: <https://arxiv.org/abs/2611.35246>
- LLM-Modulo, 2024: <https://arxiv.org/abs/2402.01817>
- LLM-based APR survey, 2024/2026: <https://arxiv.org/abs/2405.01466>
- Petke et al., overfitting in APR, FSE 2024: <https://discovery.ucl.ac.uk/id/eprint/10192372/>
- Eladawy et al., industrial APR, ICSE 2024: <https://www.computer.org/csdl/proceedings-article/icse/2024/021700b021/1XLKoYFozO8>
- Necula, Proof-Carrying Code, 1997: <https://dl.acm.org/doi/10.1145/263699.263712>
- Pnueli et al., Translation Validation, 1998: <https://doi.org/10.1007/BFb0054170>
- NIST SP 800-218 SSDF: <https://csrc.nist.gov/pubs/sp/800/218/final>
- 0patch: <https://support.0patch.com/hc/en-us/articles/202706632-Understanding-0patch>
- TuxCare live patching: <https://docs.tuxcare.com/live-patching-services/>
- Binarly: <https://docs.binarly.io/user-guides/about/why>
- Aikido/Root: <https://www.aikido.dev/blog/aikido-acquires-root>
