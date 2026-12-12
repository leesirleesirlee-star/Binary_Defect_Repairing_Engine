# Documentation map

## Current authority

| Document | Purpose |
|---|---|
| [`../START-HERE.md`](../START-HERE.md) | onboarding for a person or agent opening this folder |
| [`../AGENTS.md`](../AGENTS.md) | binding rules for coding agents |
| [`plan/00-mvp2-roadmap.md`](plan/00-mvp2-roadmap.md) | scope, phases, gates, target tree |
| [`plan/01-team-ownership.md`](plan/01-team-ownership.md) | five seats, interfaces, conflict rules |
| [`plan/02-github-workflow.md`](plan/02-github-workflow.md) | branch/PR/issue/project/CI/release |
| [`plan/03-fixture-and-ai-audit-spec.md`](plan/03-fixture-and-ai-audit-spec.md) | fixture, PoC, audit protocol, G2 |
| [`plan/04-module-matching.md`](plan/04-module-matching.md) | module registry and CI scope check |
| [`plan/07-multi-class.md`](plan/07-multi-class.md) | multi-class scope, class matrix, primitives, G5 |
| [`plan/08-guest-evidence-runbook.md`](plan/08-guest-evidence-runbook.md) | how to turn static-only classes into guest evidence |
| [`plan/09-team-assignments.md`](plan/09-team-assignments.md) | closure and C-phase task ownership |
| [`plan/10-dsl-vision.md`](plan/10-dsl-vision.md) | the audited-DSL proposal for the C phase |
| [`plan/11-forward-roadmap.md`](plan/11-forward-roadmap.md) | L0–L4 autonomous-repair roadmap |
| [`plan/12-multiagent-localization.md`](plan/12-multiagent-localization.md) | multi-agent localisation experiment series and validated architecture (rev. 2) |
| [`plan/13-generality-positioning.md`](plan/13-generality-positioning.md) | class-by-class generality scope and ladder |
| [`plan/14-coverage-matrix.md`](plan/14-coverage-matrix.md) | honest coverage matrix for the acceptance images |
| [`plan/15-differentiators-evidence.md`](plan/15-differentiators-evidence.md) | differentiator → evidence → caveat map |
| [`plan/16-requirement-evidence-chain.md`](plan/16-requirement-evidence-chain.md) | requirement → experiment → implementation → evidence chain |
| [`plan/17-upgrade-batch-2026-12-12.md`](plan/17-upgrade-batch-2026-12-12.md) | case oracle, sanitizer router, blind sampling, onboarding adapter |
| [`verification/formal-guard.md`](verification/formal-guard.md) | bounded SMT formal guard argument (scope and limits) |
| [`evaluation/2026-12-14-evaluation.md`](evaluation/2026-12-14-evaluation.md) | acceptance evaluation report |
| [`evaluation/suite-2026-12-12.md`](evaluation/suite-2026-12-12.md) | machine-generated suite snapshot |
| [`interfaces/multiclass-v2.md`](interfaces/multiclass-v2.md) | class ids, V2 documents and CLI contracts |
| [`adr/0005-multi-class-repair.md`](adr/0005-multi-class-repair.md) | why class identity is data and how fixtures are built |
| [`MIGRATION.md`](MIGRATION.md) | what to import from the v1.2.2 archive and what not |
| [`interfaces/README.md`](interfaces/README.md) | frozen handoff artifacts H1-H10 |
| [`adr/0000-template.md`](adr/0000-template.md) | decision record template |

If a current document conflicts with the archive, the current document wins.

## Per-module documentation

| Folder | Owner | Contents |
|---|---|---|
| `fixture/` | M3 | build recipe, provenance, corpus rationale |
| `analysis/` | M4 | disassembly design and source-separation notes |
| `audit/` | M4 | audit reports, raw responses, rubric decisions |
| `repair/` | M5 | patch design, rejected alternatives, edit manifests |
| `gui/` | M2 | flow, copy deck, screenshots, reference assets |

## Archive

`docs/archive/` holds curated v1.2.2 documents. They explain the previous,
larger project and are read-only reference. They are not current evidence and
their verdicts do not apply here. See [`archive/README.md`](archive/README.md).

## Gate records

Gate records live in `docs/plan/records/` (created at G0) and follow the template
in `plan/02-github-workflow.md` section 12. A gate record without a commit, a
command and an observed output is not a record.
