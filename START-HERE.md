# START HERE — Binary Defect Repairing Engine

> **CURRENT STATE UPDATE — 2026-12-19 (authoritative over the dated 2026-12-16 snapshot below).**
> Main is dff3cf90c59b183649ccfae55c1ff0dbe14b0a93 (merged #372/#394/#389/#362/#387/#381/#383). P0 remains OPEN; D1-D4 are formally decided/countersigned by M1 for the current non-production P0 scope (D4: #387 comment 7848007416; #275 CLOSED completed), R1 remains OPEN as a production residual accepted only for current non-production P0 (no strong real-time revocation claim), #355 remains P0-blocking, production sandbox is NOT_CONFIRMED, production Verified/Release are blocked, Release is NOT_REQUESTED. Plan 44 (docs/plan/44-p0-p1-p2-final-execution-plan-2026-12-19.md) is the DRAFT 2026-12-19 execution supplement with official P0-0..P0-10/P1-1..P1-8/P2-1..P2-5 numbering and M2 repo status map; it is pending M1/M3 review and does not amend the Charter. Current P0 acceptance status/evidence are in docs/acceptance/p0-final-acceptance-2026-12-18/23-p0-full-clearance-reconciliation.md and 30-m1-decision-records-2026-12-18.md; evidence denominators remain plan/35. The 2026-12-16 snapshot below is retained as history and must not be used as current PR/approval status.
>
> **CURRENT STATE — 2026-12-16 18:39 SGT (read this first).** This page is the
> onboarding/handoff guide. Main is `63264f1e50c6a5a05835848edde3289eaa5063d4`
> (`docs(infra): WS2c prep - legacy S1.1 API compatibility boundary and GUI handoff (#273)`).
> The former #268–#273 WS2b-3/4 and WS2c-preparation stack is merged on main:
> #268 guest observations (`6c6e2d0`), #269 verify behaviour proof (`7594460`),
> #270 Jobs S1 service (`5ed2336`), #271 Jobs CLI (`1bd37b6`), #272 infra
> general-upload runner dispatch (`2c5141b`) and #273 plan 36 boundary/GUI
> handoff docs (`63264f1`). The P0 implementation PRs #288–#298 are open and
> WS2d E2E (#284) is in progress; this is a dated snapshot, not acceptance
> evidence — re-check GitHub for live PR heads, CI and approvals.
> The full dated state snapshot, ordered backlog and release gates are in
> [`docs/plan/37-project-closeout-execution-backlog.md`](docs/plan/37-project-closeout-execution-backlog.md);
> the approved architecture/workstreams are in
> [`docs/plan/34-generality-delivery-plan.md`](docs/plan/34-generality-delivery-plan.md);
> the legacy ContractV2 adapter and WS2c boundary are in
> [`docs/plan/36-legacy-api-compatibility-boundary.md`](docs/plan/36-legacy-api-compatibility-boundary.md).
> Current evidence denominators and canonical paths are in
> [`docs/plan/35-evidence-ledger.md`](docs/plan/35-evidence-ledger.md), backed by
> `benchmark/b-line/summary/evidence-index.json` and checked by
> `python scripts/check_evidence_index.py`. The manifest remains 44 records /
> 19 supported / 25 unsupported; the closed-mechanism gate remains 17 cases;
> S1.1 independent compliance covers 8 supported cases. S2/S3 remain separate
> small-n research tracks, not sealed holdouts; no merged or open PR changes
> these evidence denominators. The active S1 direction is
> [`docs/plan/31-open-strategy-evolution.md`](docs/plan/31-open-strategy-evolution.md);
> the independent-verification red line is
> [`docs/plan/32-independent-verification-redline.md`](docs/plan/32-independent-verification-redline.md).
>
> Production `GuestBackend` is not configured on main (open PRs #296/#298).
> Real behaviour therefore remains `not_run` and `claim_status=unverified`;
> candidate generation, merged code or green CI is not a verified repair. The
> generic behaviour proof is exit-code/signal/timeout only. General-upload GUI
> strategy authoring, CAS freezing and digest-bound human approval are not yet
> wired on main (open PR #297).
>
> The signed G0–G4/G5 material and the 2026-12-14 morning local acceptance
> below are **historical baseline evidence**, not the current generality
> scope or overall acceptance. In particular: seven controlled fixtures are a
> frozen regression baseline; the current B-line manifest has 19 supported /
> 25 unsupported records; the B-line gate still covers 17; only 8 supported
> cases have the S1.1 independent compliance record. Do not cite the old
> “single final” local report as the current state.

**Historical status (through 2026-12-14 morning, frozen baseline only):** **G0-G4 signed**; tag `v0.1.0` on the G4 record
([`docs/plan/evidence/G4-RECORD.md`](docs/plan/evidence/G4-RECORD.md)). The
console runs the frozen fixture end to end and renders the persisted verdict.
The additive **G4.1 live AI chain** (live three-run audit + live WSL2 guest) is
merged in implementation; the per-piece evidence is recorded and the continuous
live console run is still `not_run` (needs a host with a provider key **and**
WSL2): [`docs/plan/evidence/G4.1-DEMO.md`](docs/plan/evidence/G4.1-DEMO.md),
[#68](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/68).

**Multi-class increment (G5) — signed; dynamic evidence complete 2026-12-12:**
four more defect classes (CWE-122, CWE-476, CWE-416, CWE-134) are wired through
the guard DSL (ADR 0007). The `guest-evidence` CI workflow runs the frozen corpus
on a disposable Linux runner. The first run (2026-12-11) produced real verdicts
and found a real defect in two fixture originals (issue #104: an unconditional
`[arg+31]` read, plus a missing stack-buffer allocation in null-deref); fixture
revision 2 fixes the originals and all four classes now return
`verified_against_stated_criteria` (run `48956827901`). The signed single-class
chain above is untouched. A first **live** model-authored guard (`FixPlanV3`,
3/3 schema-valid, real provider) is guest-verified for `null-deref-01` — see
[`docs/plan/evidence/G5-LIVE-AI.md`](docs/plan/evidence/G5-LIVE-AI.md). A first
**autonomous** end-to-end run (crash → localised call site → roles → live
model-authored guard → guest verdict) is recorded in
[`docs/plan/evidence/G5-AUTO-LIVE.md`](docs/plan/evidence/G5-AUTO-LIVE.md), and
the sixth class (CWE-125 over-read) is guest-verified in
[`docs/plan/evidence/G5-OVER-READ.md`](docs/plan/evidence/G5-OVER-READ.md);
coverage boundaries, the requirement→evidence chain, the acceptance
evaluation and the bounded SMT guard scheme are consolidated in the historical
morning report [`docs/FINAL-2026-12-14.md`](docs/FINAL-2026-12-14.md). Evidence:
[`docs/plan/evidence/G5-RECORD.md`](docs/plan/evidence/G5-RECORD.md). Read
[`docs/plan/07-multi-class.md`](docs/plan/07-multi-class.md) and
[`docs/interfaces/multiclass-v2.md`](docs/interfaces/multiclass-v2.md) before
touching the multi-class pieces.

**Historical 2026-12-14 morning local acceptance (2026-12-12):** the six schema-2 fixtures
(including the local CWE-415 double-free fixture) were re-run locally in the Lima
guest and verified by the deterministic verifier (V0–V4 pass; V5 `not_run`);
`stack-overflow-01` replays the signed G3 record.
The 12/14 scope is local-only: Huawei assets/business scenarios, real-CVE
benchmark, 1900+, CI/Valgrind and whole-program equivalence are removed and not
claimed. The historical record starts with [`docs/FINAL-2026-12-14.md`](docs/FINAL-2026-12-14.md)
and [`docs/plan/evidence/local-2026-12-12/summary.md`](docs/plan/evidence/local-2026-12-12/summary.md).

**Target repository:** <https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine>
**Archive repository:** <https://github.com/leesirleesirlee-star/Binary_Repair> (v1.2.2, accepted work, read-only reference)
**Reference report:** 2026-11-19, "AI-Assisted Binary Vulnerability Repair: Project Workflow and Technical Assessment".

This file is the handoff for a person or an AI agent who opens this folder with
no history. Read it before changing anything.

---

## 0. If you are an AI coding agent

1. Read [`AGENTS.md`](AGENTS.md). It is binding.
2. Find your module in [`modules.json`](modules.json) and
   [`docs/plan/04-module-matching.md`](docs/plan/04-module-matching.md). Only
   write files inside your module.
3. Do not execute the fixture, a candidate ELF, or model-generated code on this
   host. Execution belongs to the disposable guest under `guest/`.
4. Do not read `fixtures/**/build/` from analysis, AI or audit code. The C source
   is build-only; a test enforces the boundary.
5. Run the checks before you claim anything:
   `python scripts/check_modules.py --base origin/main`,
   `ruff check .`, `python -m pytest -q -m "not guest"`.
6. Report `not_run` and `unverified` honestly. A missing check is never a pass.

---

## 1. What this project is

A local analyst tool that repairs **known defects in Linux x86-64 ELFs without
original source**, through an audited repair primitive and one deterministic
evidence chain, and reports evidence of correctness against a **human-reviewed
contract** and a **frozen regression corpus**.

The signed reference case is one CWE-121 stack overflow. The multi-class
increment adds CWE-122, CWE-476, CWE-416 and CWE-134 behind the same chain; the
class is frozen metadata, not a code path. See section 13.

The flow is deliberately short:

```text
original ELF ──┐
PoC + output ──┼─> [1] contract + corpus (humans, frozen before AI)
defect text  ──┘             │
                             v
                    [2] disassembly (deterministic)
                             │
                    [3] AI repair plan (model)
                             │
                    [4] human plan review  <── G2 hard gate
                             │ approved
                    [5] binary patch (one route)
                             │
                    [6] guest runs original vs candidate on the corpus
                             │
                    [7] deterministic verdict
                             │
                    [8] minimal chat-first conversation console: evidence + export
```

The **verdict vocabulary** is fixed:

| State | Meaning |
|---|---|
| `verified_against_stated_criteria` | every required criterion passed on matching hashes; scope is the written contract only |
| `rejected` | a required criterion failed |
| `unverified` | a required check did not run, was inconclusive, or evidence does not bind |
| `unsupported` | outside the declared scope |
| `error` | a tool or provider failed before a verdict |
| `not_run` | one check did not execute; never a pass |

**What this is not:** not a general exploit detector, not a formal proof, not a
production security product, not a claim that the program is secure. The report's
test-oracle problem is the reason: removing one observed crash does not establish
that normal behavior survived.

---

## 2. The one decision that shapes everything

The previous project let the AI draft the contract, propose the repair and be
evaluated against that same contract. That is circular. MVP2 separates the three:

- **M1 + M3** write and freeze the contract and the corpus, independently of any
  model output.
- **M4** asks the model for a repair plan and runs the audit.
- **M5** implements the approved plan; **M3** verifies it.
- **M2** renders the evidence; it never computes a verdict.

If the audit shows the model can produce usable plans but correctness cannot be
established, the project invests in verification, not in a bigger model. If no
usable plan appears, the product becomes "AI-assisted analysis + a human-authored
patch" and the report says so. Do not hide either outcome.

---

## 3. Read in this order

| # | Document | Why read it |
|---|---|---|
| 1 | [`README.md`](README.md) | one-page current overview |
| 2 | [`docs/plan/34-generality-delivery-plan.md`](docs/plan/34-generality-delivery-plan.md) | approved architecture and workstreams |
| 3 | [`docs/plan/37-project-closeout-execution-backlog.md`](docs/plan/37-project-closeout-execution-backlog.md) | dated state snapshot, ordered backlog, dependencies and release gates |
| 4 | [`docs/plan/36-legacy-api-compatibility-boundary.md`](docs/plan/36-legacy-api-compatibility-boundary.md) | legacy ContractV2 adapters and WS2c migration boundary |
| 5 | [`docs/plan/35-evidence-ledger.md`](docs/plan/35-evidence-ledger.md) | canonical denominators, evidence paths and claim wording |
| 6 | [`docs/plan/33-generality-progress-reset.md`](docs/plan/33-generality-progress-reset.md) | historical blockers and cleanup sequence |
| 7 | [`docs/plan/31-open-strategy-evolution.md`](docs/plan/31-open-strategy-evolution.md) | active S1/S1.1 and S2/S3 research direction |
| 8 | [`docs/plan/32-independent-verification-redline.md`](docs/plan/32-independent-verification-redline.md) | binding independent-verification rule |
| 9 | [`AGENTS.md`](AGENTS.md) | binding rules for people and agents |
| 10 | [`docs/README.md`](docs/README.md) | documentation authority map (current vs historical vs archive) |
| 11 | [`docs/plan/00-mvp2-roadmap.md`](docs/plan/00-mvp2-roadmap.md), [`docs/plan/07-multi-class.md`](docs/plan/07-multi-class.md), [`docs/plan/23-generality-path.md`](docs/plan/23-generality-path.md) | historical baseline design lineage |
| 12 | [`docs/FINAL-2026-12-14.md`](docs/FINAL-2026-12-14.md) | historical morning local delivery record |
| 13 | [`docs/plan/01-team-ownership.md`](docs/plan/01-team-ownership.md), [`docs/plan/04-module-matching.md`](docs/plan/04-module-matching.md) | ownership and registry mechanics |
| 14 | [`modules.json`](modules.json) | the machine-readable module registry |

Do not start with the old repository. It is an archive of a larger, different
scope; copying it wholesale recreates the problem this folder exists to avoid.

---

## 4. Historical baseline snapshot (through 2026-12-14 morning)

The inventory below describes the signed G0–G5 baseline and is retained as
history. It is not the current generality state; see
[plan/33](docs/plan/33-generality-progress-reset.md) and
[plan/31](docs/plan/31-open-strategy-evolution.md).

| Area | State |
|---|---|
| `pipeline/` (analyze, ai, audit, repair, verify) | implemented; the guard DSL (ADR 0007) is the repair route |
| `fixtures/` | seven defect fixtures + `registry.json` + `_builder/` |
| `guest/` | isolated runner; the only place a binary executes |
| `app/` | FastAPI conversation console |
| `schemas/`, `prompts/` | versioned contracts and prompts (v1–v3) |
| `.github/` | PR/issue templates, `ci.yml` and the `guest-evidence` workflow |
| `tests/` | 857 non-guest tests pass (859 collected); `guest` tests run only in the disposable guest |

Current status and evidence: `AGENTS.md`, `docs/plan/evidence/G5-RECORD.md`,
`docs/FINAL-2026-12-14.md`.

---

## 5. What is not here, and where to find it

| Missing item | Where it lives | Action |
|---|---|---|
| Full v1.2.2 product code | `leesirleesirlee-star/Binary_Repair` (archive) | do not copy; import only the pieces in `docs/MIGRATION.md` |
| Old Route A/B, workers, artifacts, plugins, knowledge, data | archive repository | reference only; not in MVP2 |
| Old handoffs and acceptance claims | archive `docs/development/`, `docs/status/`, `docs/acceptance/` | read as history, not as current evidence for MVP2 |
| GUI visual assets | archive `app/templates/`, `app/static/` | M2 imports and adapts; see `docs/MIGRATION.md` |
| AI transport client | archive `binaryrepair_ai/` | M4 adapts `client.py`, `errors.py`, `settings.py`; not the old schemas |
| Old CWE-121 fixture | archive `fixtures/public/` | reference; MVP2 builds a new 32-byte fixture |

The archive is **read-only**. Do not push to it, do not move its tags, do not
cite its accepted verdict as MVP2's verdict.

---

## 6. The five seats and the twelve modules

> **Current module ownership (D-01A, 2026-12-19; ADR-0017):** use this table
> and `modules.json`. The original 2026-11-20 bootstrap roles and first
> deliverables are history; see `docs/plan/01-team-ownership.md`.

| Seat | Current modules |
|---|---|
| **M1** Lead / integration / verification | `fixture`, `guest`, `verify` |
| **M2** Contracts / infra / jobs / GUI / repair | `contract`, `infra`, `gui`, `jobs`, `evolve`, `repair` |
| **M3** Approval-pool seat | none; retains seat and approval-pool eligibility |
| **M4** Analysis / AI / audit | `analysis`, `ai`, `audit` |
| **M5** Approval-pool seat | none; retains seat and approval-pool eligibility |

The full owner, path, dependency and gate table is in
[`modules.json`](modules.json) and
[`docs/plan/01-team-ownership.md`](docs/plan/01-team-ownership.md).

**One owner per path.** If you need a change outside your module, open an issue;
do not edit it. `scripts/check_modules.py` fails a PR whose files do not match its
one `module:<id>` label.

**Approval is separate from ownership.** The formal approval pool remains
M1/M3/M4/M5, any ONE APPROVED review. M2 is an implementation owner and
ordinary reviewer, not a code owner. Repair (M2) remains separate from
verification/fixture/guest (M1) and analysis/AI/audit (M4).

---

## 7. The next ten days (G0 -> G1)

> **Historical.** All gates G0–G5 are now signed: G0–G4 through `v0.1.0`, G5 with
> dynamic evidence (2026-12-11). The checklists below record the original plan;
> the signed records are in `docs/plan/evidence/`.

### G0 — bootstrap, target 2026-11-24

- [ ] M1 pushes the skeleton as the first commit (`module:infra`).
- [ ] M1 creates the `module:*` labels, milestones G0-G4 and the `MVP2` project.
- [ ] M1 enables the `main` ruleset: PR, 1 approval, code owner, `ci / test` and
      `ci / modules`, up to date, no force push, admins included.
- [ ] M1 confirms the five GitHub handles and the seat mapping.
- [ ] M1 writes `schemas/ContractV1.json` and `schemas/FixPlanV1.json` v0.
- [ ] M2, M3, M4, M5 each open one issue with one module label and a first task.
- [ ] All five read this file and `AGENTS.md`; the lead records acceptance.

### G1 — fixture, target 2026-12-01

- [ ] M3 writes `fixtures/stack-overflow-01/build/vuln.c` and `build.sh`.
- [ ] M3 builds `vuln.elf`, records flags/toolchain/hash in `manifest.json`.
- [ ] M1 freezes `contract.json` after M3 review.
- [ ] M3 writes `cases/{valid,invalid,poc}.json` and `guest/run_cases.py`.
- [ ] M3 runs the original: valid cases pass, PoC exits on `SIGSEGV`; stores
      `observations-original.json`.
- [ ] M1 tags `fixture-v1` and writes the gate record.
- [ ] M4 confirms the disassembly view can be built from the frozen ELF without
      reading the source.

Do not start the AI audit before G1. Do not start the repair before G2.

### G2 — AI audit, target 2026-12-08

- [ ] M4 builds `pipeline/analyze/` and `disassembly.json`.
- [ ] M4 drafts the prompt and `FixPlanV1`; M1 and M5 review the rubric.
- [ ] M4 runs 3 audits on the frozen fixture; writes `docs/audit/`.
- [ ] M1 + M5 score; M3 confirms the contract/corpus did not change.
- [ ] Decision: `proceed` / `iterate` / `change_scope`; M1 signs.
- [ ] Only after `proceed` does M5 apply a patch to the fixture.

### G3 — repair and verify

- [ ] M5 writes the candidate from the approved plan; every edit is in `EditManifestV1`.
- [ ] M3 runs original vs candidate on the frozen corpus in the guest; `observations-candidate.json`.
- [ ] M3's deterministic verifier writes `verdict.json` with the six-word vocabulary.
- [ ] V0-V4 pass on matching hashes; an independent re-run reproduces the candidate.

### G4 — minimal chat-first conversation console (delivery) — **signed 2026-11-24**

Evidence: [`docs/plan/evidence/G4-RECORD.md`](docs/plan/evidence/G4-RECORD.md),
[`docs/gui/g4-walkthrough.md`](docs/gui/g4-walkthrough.md).

- [x] `/welcome` → `/ui/chat/` → `/ui/` open without the Jinja legacy.
- [x] the conversation is AI-hosted (LLM assistant with a deterministic fallback and an honest mode badge) — free-form turns are model-hosted; the guided flow narration stays deterministic and the badge says which mode is active.
- [x] the chat collects the binary, normal inputs and the crash input, then freezes the contract — uploads are recorded and bound to the G1-frozen contract (frozen before AI by design).
- [x] approval binds contract + corpus + binary digests; Start stays blocked until approved, and Start runs `scripts/run_task.py`.
- [x] the three-run audit, the decision and the patch/verdict are narrated in the chat; corpus/contract/score cards stay hidden, while the right-side 修复运行监视 + 事件日志 panels show the phases and the chronological journal in real time.
- [x] the verdict renders only the six-word vocabulary; `not_run` verbatim; downloads resolve.
- [x] no `pipeline.*` import in `app/`; honesty tests green; headless walkthrough captured; `v0.1.0` tagged.

### G4.1 — live AI chain (additive, demo recorded)

Merged: the live-run contract (#69/#74), the audit summary/canonical hash (#77/#78),
the WSL2 guest driver (#72), the runner live mode (#75), verifier coverage (#79),
the live-audit console (#76) and the UX/audit fixes (#81/#83). Evidence and the
demo script are in
[`docs/plan/evidence/G4.1-DEMO.md`](docs/plan/evidence/G4.1-DEMO.md).

**Demo evidence:** M2's macOS full-flow run — live audit 3/3, plan selection,
deterministic repair, verify/export with the live guest **off**. The **live-guest
leg is `not_run`** because macOS cannot host the driver; a Windows + WSL2 capture
would upgrade the demo but is optional, not a gate item. M5's live-plan unit test
(#66) remains optional coverage.

---

## 8. GitHub in one page

1. **First commit** is the skeleton; it includes `CODEOWNERS`, `modules.json` and
   CI. Without it, protection cannot require a code owner.
2. **Protect `main`**: one approval, code owner review, `ci / test` and
   `ci / modules`, branch up to date, conversation resolved, no force push, no
   deletion, admins included.
3. **One issue = one module = one branch = one owner = one PR.** Add exactly one
   `module:<id>` label to the issue and the PR.
4. **PR stays under 400 changed lines.** Squash merge. Delete the branch.
5. **Project board:** columns Backlog / Ready / In progress / In review /
   Blocked / Done; fields Seat, Module, Gate, Priority; WIP limit one per person.
6. **CI never executes an ELF** and has no provider key. It runs lint, host tests
   and the module check.
7. **Tags:** `g0-bootstrap`, `fixture-v1`, `audit-v1`, `candidate-v1`, `v0.1.0`.
   Only M1 tags.

Full details and paste-ready configs: [`docs/plan/02-github-workflow.md`](docs/plan/02-github-workflow.md)
and [`docs/plan/04-module-matching.md`](docs/plan/04-module-matching.md).
The one-time setup steps are in
[`docs/plan/05-github-setup-runbook.md`](docs/plan/05-github-setup-runbook.md).

---

## 9. Non-negotiable rules

1. **Never execute the fixture, a candidate, or model-generated code on this
   host.** The guest runner does execution; the host does parsing and rendering.
2. **The contract and corpus are frozen before the AI is called.** The model does
   not write them, and no one edits them to make a plan or patch look better.
3. **The verifier is the only writer of the verdict.** The GUI renders it; the
   AI explains it; neither decides it.
4. **Missing is not passing.** `not_run`, `unverified`, `timed_out` and `skip`
   are never rendered as success.
5. **Source never enters the model prompt.** The analysis and AI modules may read
   the ELF and the contract, never `fixtures/**/build/`.
6. **The provider key stays in one host process.** It never reaches the browser,
   the guest, CI logs, the audit report or the repository.
7. **No weakening a test, oracle, gate or rubric to get green.** Diagnose the
   failure and report it; a change to the criteria needs an ADR and a new gate.
8. **One owner per module.** Do not edit another seat's files; open an issue.
9. **No secrets, client binaries or private logs.** The fixture is public and
   team-built.
10. **Claims are dated and hashed.** A result without a commit, a command and an
    observed output is not evidence.

---

## 10. Glossary

| Term | Meaning |
|---|---|
| MVP2 | This redesigned one-defect, one-route, one-evidence-chain project |
| G0-G4 | The five gates in `docs/plan/00-mvp2-roadmap.md` |
| Contract | The human-reviewed stated criteria (capacity, valid behavior, invalid response, allowed edits) |
| Corpus | The frozen valid/invalid/PoC cases the verifier runs |
| PoC | The 64-byte input that crashes the original |
| `FixPlanV1` | The model's JSON proposal: diagnosis, strategy, edits, coverage, assumptions, uncertainties |
| Audit | The 3-run model evaluation scored against a fixed rubric; G2 |
| `verified_against_stated_criteria` | The only success state; every required check passed on matching hashes |
| Module | A directory with one owner, one interface and one gate; see `modules.json` |
| Guest | The disposable Linux environment that runs the binary; never this host |
| `not_run` | A check that did not execute; not a pass |

---

## 11. What the lead must confirm before G0 closes

> **Historical.** G0 is closed (tag `g0-bootstrap`). This checklist was completed
> before the first gate; it is kept for reference only.

- [ ] The five GitHub handles and the M1-M5 mapping in `modules.json`.
- [ ] The gate dates, or the course deadline that replaces them.
- [ ] The fixture: 32-byte buffer, 64-byte PoC, symbols kept (or 64-byte buffer).
- [ ] The repair route: direct binary patch with a trampoline guard (or Route B).
- [ ] The DeepSeek model id and key availability for G2.
- [ ] The repository is the new empty one; the old one is archive.

If any of these changes, update `docs/plan/` and `modules.json` in the same PR;
do not let the documents and the registry drift.

---

## 12. Handing this folder to another person or agent

1. Clone the new repository and open this file.
2. Read the documents in section 3, in order.
3. Run `python scripts/check_modules.py --base origin/main` and
   `python -m pytest -q -m "not guest"` to confirm the skeleton is healthy.
4. Pick an issue with one `module:<id>` label from the project board.
5. Create a branch `feat/<module>/<issue>-<slug>`, change only your module, open a
   PR with the same module label.
6. Ask for review from the module owner; M1 merges gate PRs.

If you are an AI agent dropped into this folder, your first response should be a
short summary of the module you own, the artifact you will produce, and the
checks you will run. Do not start by editing shared files.

---

## 13. The multi-class increment (G5)

Class identity is frozen metadata (`fixture-manifest.json` v2,
`contract.json` v2, `fixtures/registry.json`), not a code path. The engine has
three class seams:

| Seam | Module | Question |
|---|---|---|
| Detection | `pipeline/analyze/detect.py` | where is the defect site for this declared class? |
| Realization | `pipeline/repair/stubs.py` | which audited primitive and parameters realize the fix? |
| Certification | `pipeline/verify/multiclass.py` | does the candidate satisfy the class's static certificate? |

| Class | CWE | Fixture | Primitive | Evidence |
|---|---|---|---|---|
| `stack-buffer-overflow` | CWE-121 | `stack-overflow-01` | `length_guard` | signed G1-G4; verified |
| `heap-buffer-overflow` | CWE-122 | `heap-overflow-01` | `length_guard` | verified (CI guest) |
| `null-pointer-dereference` | CWE-476 | `null-deref-01` (rev 2) | `null_guard` | verified (CI guest, rev 2) |
| `use-after-free` | CWE-416 | `use-after-free-01` (rev 2) | `bypass_call` | verified (CI guest, rev 2) |
| `uncontrolled-format-string` | CWE-134 | `format-string-01` | `format_literalize` | verified (CI guest) |
| `buffer-over-read` | CWE-125 | `over-read-01` | `dsl_site_guard` | verified (Lima guest; CI matrix pending owner workflow) |

Run the offline chain for every multi-class fixture:

```bash
python scripts/demo_multiclass.py
```

Expected result offline: one row per class, `V0`/`V1`/`V4` pass, `V2`/`V3`
`not_run`, and verdict `unverified`. A guest observation, when available, is
passed with `--observations <fixture>=<path>`; only then can `V2`/`V3` pass. The
dynamic leg now runs on CI (`guest-evidence` workflow); see
`docs/plan/evidence/G5-RECORD.md`.

The four builder fixtures are produced by `fixtures/_builder/build.py` from
`build/handle.s`. Rebuild deterministically with `--check`; never run a fixture
on the analysis host. To add a class:

1. add a fixture directory with a frozen contract/corpus and a v2 manifest;
2. add the class to `fixtures/registry.json`;
3. reuse an audited primitive or add one **with** a static certificate in
   `pipeline/verify/multiclass.py`;
4. extend `pipeline/analyze/detect.py` only if the site shape is new;
5. add tests at the fixture, repair and verify seams.

A class without an audited primitive and a certificate stays `unsupported`; the
list of currently unsupported classes is in
[`docs/plan/07-multi-class.md`](docs/plan/07-multi-class.md) section 4.
