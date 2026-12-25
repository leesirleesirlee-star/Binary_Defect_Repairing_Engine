# MVP2 planning package

> **HISTORICAL planning package, not the current index.** The authoritative
> index is [docs/README.md](../README.md). **Current state (2026-12-25):**
> [45 — current project state](45-current-project-state-2026-12-25.md) is the
> live-verified entry snapshot (main `dd6bc071`; open PR/issue counts, Batch2A,
> P0-A…H, M1 decision queue, governance/D-03, non-claims); plan 40–44 are
> occupied by open PRs (#327/#339/#341/#344/#342/#396), so 45 is used and noted.
> Start with
> [34 — approved generality delivery plan](34-generality-delivery-plan.md),
> [35 — current evidence ledger](35-evidence-ledger.md),
> [33 — generality progress reset](33-generality-progress-reset.md),
> [31 — open strategy](31-open-strategy-evolution.md) and
> [32 — independent verification red line](32-independent-verification-redline.md).
> The list below predates the 2026-12-14 evening reset.

**Status:** living planning package. The MVP2 scope (2026-11-20) was implemented
and signed; the multi-class/G5 and 2026-12-12 autonomy evidence updated the current
state. For the 2026-12-14 acceptance the scope is local-only: external-dependency
items (Huawei assets, real CVE corpus, 1900+, CI workflow/Valgrind, whole-program
equivalence) are removed and not claimed — see
[`../FINAL-2026-12-14.md`](../FINAL-2026-12-14.md). Start
from `../../START-HERE.md`.
**Target repository:** <https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine> (empty, default branch `main`).
**Reference repository:** <https://github.com/leesirleesirlee-star/Binary_Repair> (v1.2.2, kept as the accepted archive).
**Reference report:** `f1780f3c300e4d75adcdefbfc5fd1dec.pdf` (19 November 2026), "AI-Assisted Binary Vulnerability Repair: Project Workflow and Technical Assessment".

## What this package decides

1. **What the new MVP is.** One simple stack overflow, one proof-of-concept input, one AI repair plan reviewed by humans, one binary repair route, one deterministic evidence chain.
2. **Where every file lives.** A small repository tree with one owner per module.
3. **Who owns what.** Five seats, one owner per module, no shared edit surfaces.
4. **How GitHub is run.** Branch protection, PR size and review rules, issue and project conventions, CI that never executes a binary.

## Documents

| File | Purpose |
|---|---|
| [`00-mvp2-roadmap.md`](00-mvp2-roadmap.md) | Why the reset, scope, phases, gates, target tree, risks |
| [`01-team-ownership.md`](01-team-ownership.md) | Five-seat division, file ownership matrix, interface handoffs, conflict rules |
| [`02-github-workflow.md`](02-github-workflow.md) | Repository setup, branch/PR/issue/project/CI/release rules, paste-ready configs |
| [`03-fixture-and-ai-audit-spec.md`](03-fixture-and-ai-audit-spec.md) | Fixture, PoC, corpus, disassembly view, AI audit protocol and rubric |
| [`04-module-matching.md`](04-module-matching.md) | Module registry, `CODEOWNERS`, CI scope check, project labels and the exact module matching rules |
| [`05-github-setup-runbook.md`](05-github-setup-runbook.md) | The one-time GitHub setup: push, labels, ruleset, project, first issues, negative test of the module check |
| [`06-agent-roadmap.md`](06-agent-roadmap.md) | Agent-facing roadmap for the console/runner phases |
| [`07-multi-class.md`](07-multi-class.md) | Multi-class scope, class matrix, primitives, G5 gates |
| [`08-guest-evidence-runbook.md`](08-guest-evidence-runbook.md) | How static-only classes become guest evidence |
| [`09-team-assignments.md`](09-team-assignments.md) | Closure and C-phase task ownership |
| [`10-dsl-vision.md`](10-dsl-vision.md) | The audited-DSL proposal for model-authored guards |
| [`11-forward-roadmap.md`](11-forward-roadmap.md) | L0–L4 autonomous-repair roadmap |
| [`12-multiagent-localization.md`](12-multiagent-localization.md) | Multi-agent localisation experiment series, validated architecture, shipped-vs-experiment status (rev. 2) |
| [`13-generality-positioning.md`](13-generality-positioning.md) | Public landscape (Scribe/BRAVADO/direct-bits), decoding-bottleneck positioning and related-work checklist |
| [`20-self-improvement.md`](20-self-improvement.md) | Held-out falsification gate, L1–L3 autonomy, skill-library governance and offline replay |
| [`23-generality-path.md`](23-generality-path.md) | Historical closed three-mechanism generality baseline (superseded as strategy space by 31) |
| [`31-open-strategy-evolution.md`](31-open-strategy-evolution.md) | **Current direction:** open Strategy Artifact, S1.1 contract-aware engine |
| [`32-independent-verification-redline.md`](32-independent-verification-redline.md) | **Binding** independent-verification red line |
| [`33-generality-progress-reset.md`](33-generality-progress-reset.md) | **Current state reset:** denominators, blockers, upgrade sequence |
| [`34-generality-delivery-plan.md`](34-generality-delivery-plan.md) | **Approved delivery plan:** one upload/task path, S1 core, two-proof gate, Scribe second backend, workstreams |
| [`35-evidence-ledger.md`](35-evidence-ledger.md) | **Current evidence ledger:** canonical paths, 17/19/8 denominators, checksum status, claim wording |
| [`45-current-project-state-2026-12-25.md`](45-current-project-state-2026-12-25.md) | **Current state (2026-12-25 live-verified snapshot):** main `dd6bc071`, open PRs/issues, Batch2A, P0-A…H, M1 decision queue, governance/D-03, non-claims; entry pointer (plan 40–44 occupied by open PRs; 45 used) |
| [`../FINAL-2026-12-14.md`](../FINAL-2026-12-14.md) | Historical morning local delivery record (frozen baseline only; not current generality state) |

## The one-paragraph version

The previous project proved that the team can build a large, honest acceptance
machine, but it also showed the real bottleneck: when the AI writes the contract,
the repair and the evaluation, agreement between candidates is not independent
evidence. The new MVP therefore keeps the **evidence discipline**, drops the
scope to **one 32-byte stack overflow**, and puts a **human-reviewed contract and
regression corpus** between the AI and the verdict. The first gate is not a
patch: it is an **audit of whether the model can produce a usable repair plan
from disassembly alone** under fixed criteria. If the plans are usable but
correctness cannot be established, the project invests in verification, not in a
bigger model. That is exactly the decision rule in the reference report.

## Approval needed before any implementation

- [ ] Repository choice: use the empty `Binary_Defect_Repairing_Engine`, not the archived `Binary_Repair`.
- [ ] Five-seat mapping (who is M1-M5) and GitHub handles.
- [ ] One repair route for MVP2: direct binary patch (trampoline guard).
- [ ] Fixture size (32-byte buffer) and contract wording.
- [ ] Provider and key availability for the AI audit.
- [ ] Dates for the five gates in `00-mvp2-roadmap.md`.

After approval, the first implementation PR is **M1's repository skeleton only**;
feature directories start as separate PRs so no two people edit the same files.
