# Documentation map

The repository contains a historical delivery baseline, an active generality
track and the approved Technical Charter V2.0.1. This map separates them. When
documents disagree, follow the order below.

## Current authority

| Order | Document | Purpose |
|---|---|---|
| 0 | [charter/README.md](charter/README.md), [charter/BDRE_Charter_V2.0.1_source.md](charter/BDRE_Charter_V2.0.1_source.md) | **Approved Technical Charter V2.0.1 (reviewed 2026-12-18 publication in docs/charter/; revised 61 pages, provenance/QA recorded, final content-consistency QA clean with 0 anomalies; M1 publication acceptance pending):** overarching target architecture, unified object/state/proof/release semantics and governance direction. Its source, change log and [English crosswalk](charter/crosswalk.md) reconcile it with Plan 34–37 and the V1 schemas; it does **not** change Plan 35 evidence denominators or replace the delivery/evidence authority below. |
| 1 | [plan/45-current-project-state-2026-12-25.md](plan/45-current-project-state-2026-12-25.md) | **Current state snapshot (2026-12-25 live-verified):** entry pointer for main `dd6bc071`, open PR/issues, Batch2A exact heads/CI/0 formal reviews, P0-A…H, M1 decision queue, governance/D-03 and non-claims; a dated snapshot, not acceptance evidence |
| 2 | [plan/34-generality-delivery-plan.md](plan/34-generality-delivery-plan.md) | **Approved delivery plan:** one upload/task path, S1 core, two-proof gate, Scribe second backend, workstreams and exit criteria |
| 3 | [plan/37-project-closeout-execution-backlog.md](plan/37-project-closeout-execution-backlog.md) | **Closeout execution backlog:** dated state snapshot, ordered P0/P1/P2 tasks, dependencies and release gates; a plan, not acceptance evidence |
| 4 | [plan/36-legacy-api-compatibility-boundary.md](plan/36-legacy-api-compatibility-boundary.md) | Legacy S1.1 ContractV2 API, package-owned adapters and WS2c GUI/job handoff |
| 5 | [plan/35-evidence-ledger.md](plan/35-evidence-ledger.md) | **Current evidence ledger:** canonical paths, denominators, checksum status and claim wording; machine index + validator |
| 6 | [plan/33-generality-progress-reset.md](plan/33-generality-progress-reset.md) | Historical state reset and blocker register; its numbers are superseded by plan/35 |
| 7 | [plan/31-open-strategy-evolution.md](plan/31-open-strategy-evolution.md) | Active S1 direction: open Strategy Artifact, S1.1 contract-aware engine, S1.2 GUI live integration (merged `607945f`) |
| 8 | [plan/32-independent-verification-redline.md](plan/32-independent-verification-redline.md) | Binding permanent rule for independent verification of edits |
| 9 | [../AGENTS.md](../AGENTS.md) | Binding rules for coding agents and reviewers |
| 10 | [../START-HERE.md](../START-HERE.md) and [../README.md](../README.md) | Onboarding and the one-page front door |
| 11 | [acceptance/p0-final-acceptance-2026-12-18/00-executive-summary.md](acceptance/p0-final-acceptance-2026-12-18/00-executive-summary.md) | **P0 final acceptance package (in progress):** issue closure matrix, PR heads/CI, charter publication, GUI/evidence, 7-fixture matrix, provider/cloud provenance, verifier/failure/redline audits and claim boundary; pending items are marked explicitly. |

## Batch-review guides

| Document | Purpose |
|---|---|
| [plan/43-p1-p2-acceptance-matrix.md](plan/43-p1-p2-acceptance-matrix.md) | Dated P1/P2 acceptance matrix and batch-review guide (status snapshot, not approval/evidence) |

## Frozen baseline (historical, still executable)

These documents record the signed G0–G4 chain and the controlled seven-class
acceptance. They remain valid evidence for that scope; they are not the current
generality scope and must not be cited as such.

| Document | Purpose |
|---|---|
| [FINAL-2026-12-14.md](FINAL-2026-12-14.md) | **Morning local delivery record only** (seven controlled fixtures). Historical; see the banner at the top |
| [plan/00-mvp2-roadmap.md](plan/00-mvp2-roadmap.md) | Original MVP2 scope, gates, target tree |
| [plan/07-multi-class.md](plan/07-multi-class.md) | Seven-class/G5 increment, class matrix, primitives |
| [plan/10-dsl-vision.md](plan/10-dsl-vision.md) | Audited-DSL design rationale |
| [plan/11-forward-roadmap.md](plan/11-forward-roadmap.md) | Earlier autonomy roadmap |
| [plan/12-multiagent-localization.md](plan/12-multiagent-localization.md) | Multi-agent localisation experiments (rev. 2) |
| [plan/13-generality-positioning.md](plan/13-generality-positioning.md) | Public landscape and positioning |
| [plan/13-verification-hardening.md](plan/13-verification-hardening.md) | Earlier verification-hardening experiments (same number, distinct subject) |
| [plan/20-self-improvement.md](plan/20-self-improvement.md) | Earlier held-out gate / skill-library prototype |
| [plan/23-generality-path.md](plan/23-generality-path.md) | Closed three-mechanism generality baseline; **superseded as the strategy space by plan/31** |
| [plan/28-repair-route-audit-review.md](plan/28-repair-route-audit-review.md), [plan/27-repair-route-audit.md](plan/27-repair-route-audit.md) | Generality/commercial/efficiency review record |
| [plan/29-harness-evolution-brief.md](plan/29-harness-evolution-brief.md), [plan/30-harness-evolution-design.md](plan/30-harness-evolution-design.md) | Harness-evolution design series |
| [plan/25-integration-design.md](plan/25-integration-design.md), [plan/26-guard-dsl-spec.md](plan/26-guard-dsl-spec.md) | Integration and guard-DSL specifications |
| [plan/19-benchmark-metrics.md](plan/19-benchmark-metrics.md) | Benchmark metric definitions |

## Evidence by generation

| Evidence | Location | What it establishes |
|---|---|---|
| Frozen local baseline | [plan/evidence/local-2026-12-12/](plan/evidence/local-2026-12-12/), [FINAL-2026-12-14.md](FINAL-2026-12-14.md) | Seven controlled fixtures; six local guest runs + signed G3 replay; formal guard certificates 7/7 |
| Closed-mechanism B-line gate | `benchmark/b-line/summary/2026-12-13-universality/2026-12-13-universality/` | **Updated** 17/17 gate result; the top-level directory summary is the older 16-case snapshot |
| S1 open-strategy experiment | `benchmark/b-line/summary/2026-12-14-s11/` | One AI-composed strategy; behaviour verified and independently compliant |
| S1.1 contract revision / revalidation | `benchmark/b-line/summary/2026-12-14-s11-contract-revision/` | 8 revised contracts; 7 earlier guard-live candidates + the S1 candidate revalidated |
| S1.2 live strategy discovery/reuse | `benchmark/b-line/summary/2026-12-14-s12-live/` | Merged during cleanup as `607945f` (PR #250); GUI live history reuse + prompted discovery on the same CWE-476 stderr case; adds evidence, not a new gate denominator |
| G1–G5 signed chain | `docs/plan/evidence/` | Historical gate records and bound artifacts |

The current denominators and the exact limits of each layer are in
[plan/35](plan/35-evidence-ledger.md); plan/33 is a historical blocker register.

## Module documentation and specifications

| Folder | Owner | Contents |
|---|---|---|
| `charter/` | M2 / infra | Approved Charter V2.0.1 source, change log and English crosswalk/consistency checklist; imported Chinese body plus English reconciliation docs |
| `fixture/` | M1 | Build recipe, provenance, corpus rationale |
| `analysis/` | M4 | Disassembly design and source-separation notes |
| `audit/` | M4 | Audit reports, raw responses, rubric decisions |
| `repair/` | M2 | Patch design, rejected alternatives, edit manifests |
| `gui/` | M2 | Flow, copy deck, screenshots, reference assets |
| `adr/` | M1 | Architecture decision records |
| `interfaces/` | M1 | Frozen handoff artifacts |

See [interfaces/README.md](interfaces/README.md) for the interface index and
[plan/32](plan/32-independent-verification-redline.md) for the red line that
every new edit channel must satisfy.

## Archive

`docs/archive/` is currently only a read-only stub; the v1.2.2 documents and
evidence live in the separate `Binary_Repair` archive repository. They are not
current evidence and their verdicts do not apply here. See
[archive/README.md](archive/README.md).

## Maintenance rules

1. **One current state.** Current denominators and canonical evidence paths belong in [plan/35](plan/35-evidence-ledger.md) and its machine index; architecture/workstreams are [plan/34](plan/34-generality-delivery-plan.md); execution order, the historical dated PR snapshot and release gates are [plan/37](plan/37-project-closeout-execution-backlog.md); the current P1/P2 batch-review snapshot and PR dependency map are [plan/43](plan/43-p1-p2-acceptance-matrix.md); the legacy API boundary is [plan/36](plan/36-legacy-api-compatibility-boundary.md); blocker history is [plan/33](plan/33-generality-progress-reset.md). Live GitHub heads/CI/reviews/approvals remain authoritative over dated snapshots. Do not create another dated “final” file.
2. **Old is not deleted, it is labelled.** Historical evidence and gate records stay immutable; add a banner and a pointer when a document is superseded.
3. **No silent denominator changes.** Adding/removing a supported case, revising a contract, or generating a new gate requires updating the evidence index and the current-state numbers in the same change.
4. **Link check.** Relative links in root docs and `docs/**` must resolve. Keep names stable when linking from evidence.
5. **No duplicate snapshots.** One canonical path per evidence run; older copies are marked historical, not both presented as current.
6. **Two-proof gate.** From 2026-12-14, every new general-repair claim requires both the behaviour oracle and independent compliance on the same hashes (plan/34 §3).
7. **Charter changes are versioned.** [charter/BDRE_Charter_V2.0.1_source.md](charter/BDRE_Charter_V2.0.1_source.md) is an imported Chinese authoritative source; do not silently edit its body, tables or diagrams. Any semantic change requires a new charter version, a [changelog](charter/CHANGELOG.md) entry, a [crosswalk](charter/crosswalk.md) update and a PDF re-export from the reviewed source. New Charter objects/states that are not yet schema-frozen are follow-ups in `docs/charter/crosswalk.md` §6, not permission to change existing V1 schemas in place.
