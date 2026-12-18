# BDRE Technical Charter V2.0.1

This directory versions the approved **BDRE Technical Charter V2.0.1**
(planning baseline 2026-12-16) and the English reconciliation documents needed
to implement it without guessing. It was created for issue #275
(`module:infra`, docs only).

The Charter is the overarching technical charter for target architecture,
unified task/contract/capability/evidence/result semantics, proof and
attestation separation, release/signing boundaries and governance direction.
Plan 34/35 (evidence and delivery), Plan 36/37 (legacy compatibility and
closeout) and the existing V1 schemas keep their own scope and history; the
[crosswalk](crosswalk.md) records every mapping, conflict resolution and
pending ADR/migration.

## Files

| File | Language | Purpose |
|---|---|---|
| [BDRE_Charter_V2.0.1_source.md](BDRE_Charter_V2.0.1_source.md) | Chinese (imported authoritative source) | Approved V2.0.1 body, byte-faithful to the PDF's embedded Markdown attachment except for documented placeholder completion and cover metadata. Do not silently edit. |
| [CHANGELOG.md](CHANGELOG.md) | English | V2.0 -> V2.0.1 change log (Appendix A), issue #275 traceability, and the import normalization record. |
| [BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf](BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf) | Chinese | Reviewed publication re-exported from the cleaned reviewed source (F10, #275); revised 61 pages, TOC/diagrams/formulas/page numbers included; final content-consistency QA clean (0 anomalies); M1 publication acceptance pending. |
| [publication-2026-12-18.json](publication-2026-12-18.json) | JSON | Machine provenance for the reviewed publication: source/PDF SHA-256, tool versions, page/TOC/QA metrics, generation commands. |
| [publication-qa-2026-12-18.md](publication-qa-2026-12-18.md) | English | Publication QA record: fix history for the initial-export defects, structural and content-consistency checks (final pass, 0 anomalies), rendered-page review, known limitations and acceptance status. |
| [crosswalk.md](crosswalk.md) | English | Issue #275 audit (R1-R9), V1 object/schema crosswalk, Plan 34/36/37 and `modules.json` reconciliation, flow-diagram/result-state reconciliation, V1->V2 state mapping, and required follow-ups F1-F10 with ADR/migration impact. |
| [README.md](README.md) | English | This index, provenance, authority boundary and static validation checklist. |

## Provenance

| Item | Value |
|---|---|
| Approved PDF | `BDRE项目总体建设说明书_V2.0.1_2026-12-16.pdf` (73 pages, 2026-12-16) |
| PDF SHA-256 | `3621c5ee02ba641c9b392437479e7066336e65b9beda4aadc1ab16ccec6ff9cb` |
| Embedded attachment | `/UF(BDRE_Charter_V2.0.1_source.md)`, PDF object 7127, `/DL 127306` |
| Attachment SHA-256 | `c319d274fb8a9c8b17eef0d52d2e3fe9e1f04be0089bec9591c6e21774854aaf` |
| Historical V2.0 raw attachment (not imported) | `/UF(BDRE_Charter_V2.0_source_raw.txt)`, `/DL 118988`, stream SHA-256 `9de4861e1d99b0d959698170a4fc6df6bf81a32cfafa5d862e0a650895676b6d` |
| Repository source file | [BDRE_Charter_V2.0.1_source.md](BDRE_Charter_V2.0.1_source.md) |

The approved PDF embeds both the V2.0 raw paste and the V2.0.1 Markdown source
as attachments. The repository source is derived from the V2.0.1 attachment
(not from layout text extraction) so body prose, tables and references are
preserved faithfully. V2.0 remains the historical version in the approved PDF
attachment and is not rewritten.

### What was changed during import (editorial only)

The full table is in [CHANGELOG.md](CHANGELOG.md) §4. Summary:

1. Added an English provenance HTML comment and restored the PDF cover
   metadata as an H1 title block.
2. Replaced three renderer placeholders with Mermaid flowcharts reproducing PDF
   pages 8, 9 and 23, plus the explicit `ORACLE_INVALID`,
   verification-infrastructure, verification-budget, backend-unsupported,
   root-cause-uncertain and release-after-verified transitions required by the
   normative tables (§3.4, §3.5, §4.5, §5.5, §7.9). See
   [crosswalk.md](crosswalk.md) §4.3.
3. Restored two LaTeX formulas from PDF page 39.
4. Restored the §16.1 static print checklist (0/17, 17 items, reset wording,
   tracking disclaimer) from PDF page 65 and kept it explicitly labelled as a
   static, non-interactive form with no AcroForm fields.
5. The initial import preserved two residual citation artifacts verbatim
   instead of silently rewriting them: ten bare BDRE-Product-Roadmap(1).pdf
   source-tag lines (internal roadmap attribution, canonical reference INT-06)
   and one utm_source=chatgpt.com parameter on the PR #268 link (§1.5). They
   were flagged for cleanup in the next reviewed revision (crosswalk R9/F10)
   and have now been cleaned, without semantic change, in the reviewed
   2026-12-18 publication: the ten lines read [INT-06] and the tracking
   parameter is removed (see Publication history below).

No other body edits were made; the attachment's SHA-256 is recorded above so
the difference can be audited against the approved PDF.

## Authority and boundary

- **Overarching charter, not evidence replacement.** V2.0.1 is the approved
  technical charter; it does not replace Plan 35's evidence ledger or rewrite
  any historical evidence, denominator, contract or verdict. Its §1.1/§1.2
  repository snapshot and numbers are dated to the approval baseline and agree
  with Plan 35 at that baseline. Update current-state docs via their own
  owners; do not silently refresh the Charter snapshot in place.
- **Existing V1 schemas remain valid.** No file under `schemas/` is modified
  here. Where the Charter introduces `RepairJobOutcomeV2`,
  `RepairEvidenceBundleV1`/`ReleaseEnvelopeV1`, `OracleProfileV1`,
  `CapabilityProfileV1`, `GuestAttestationV1` or `artifact_kind`, the
  crosswalk documents the gap, the naming collision (existing
  `RepairEvidenceBundleV1` input-evidence canonicalization in ADR-0012 and
  the legacy `EvidenceBundleV1` console index) and the required ADR/migration
  in follow-ups F1-F7. Do not implement those schemas by editing V1 or this
  directory.
- **Plan reconciliation.** Plan 34/35 are in main; Plan 36 and Plan 37 were
  consulted from `origin/pr-273` and `origin/pr-274`. Plan 36 §3.2's
  import-based `rebuild=True` wording conflicts with `modules.json`
  (`verify` may not depend on `pipeline/repair/`), Charter §7.4 and Plan 37
  §3B; Plan 37 §3B supersedes it and PR #273 must correct Plan 36 (F8).
- **Governance.** Current `modules.json`/`AGENTS.md` approval rules
  (any ONE APPROVED from M1/M3/M4/M5; M2 never self-approves) remain in force
  until an ADR and CI/ruleset change migrate to the Charter §11.3 target.
  The `gate` G0-G4 values in `modules.json` are module gates, not the §11.3
  approval tiers.
- **Language.** Repository docs are normally English (AGENTS.md). The Charter
  body is the approved Chinese authoritative source imported intact; all new
  explanatory documents in this directory are English. The English files
  summarize and reconcile; where wording matters, the Chinese source governs.

## PDF export status

### Approved V2.0.1 baseline

The approved V2.0.1 PDF (73 pages, SHA-256 3621c5ee...) remains the historical
approved export produced from the approved source; its embedded Markdown
attachment is the import baseline for this directory. It is not overwritten.

### Reviewed publication (2026-12-18, F10, #275)

A reviewed publication was generated from the cleaned reviewed source:
[BDRE_Charter_V2.0.1_source.md](BDRE_Charter_V2.0.1_source.md) (source SHA-256
bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67; unchanged) -> [BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf](BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf)
(revised PDF SHA-256 b358d38a3e320548b1bd5aa7980243afba7d245be304a985970e4b93a9ff0f73, 2,048,168 bytes, 61 pages, 3 TOC pages). The initial
64-page export (SHA-256 b0f7cfb8...) failed content consistency QA with five
defects and is superseded: two corrupted final headings on page 60, TOC-only
underscore loss in "artifact_kind", architecture-diagram subgraph label overlap
on page 7, and lifecycle-diagram page-break split/clipping across pages 9-10.
All five are fixed in the revised PDF by build-script changes only (STHeiti
Type 0 font stack, TOC underscore preservation, Mermaid ELK layout and one-page
SVG fitting); source content is byte-identical. Non-semantic citation cleanup:
ten bare roadmap source-tag lines now read [INT-06]; the utm_source=chatgpt.com
tracking parameter is removed. No prose, table, heading or reference entry was
otherwise changed.

Toolchain (recorded in [publication-2026-12-18.json](publication-2026-12-18.json)):
Google Chrome headless 159.0.8154.108 print-to-PDF; macOS STHeiti Type 0 CJK
font; mermaid-cli 11.17.1 with bundled layout-elk for the three Mermaid diagrams;
matplotlib 3.11.2 mathtext for the two LaTeX formulas; Python markdown 3.11.4;
PyMuPDF 2.2 (MuPDF 1.28.6) for TOC page-number resolution, page numbers and PDF
metadata. Build entry point:
python scripts/build_charter_pdf.py --source ... --output ... --provenance ....

QA: generated TOC (137 entries, three pages, page numbers resolved and
converged; all 137 entries match body headings exactly); all 61 pages checked by
scripts/check_charter_pdf.py with a final pass (0 anomalies: 0 blank pages, 0
text/vector overflow, Type 3 fonts 0, full-text coverage 0 unexplained
characters, 23/23 references, 28/28 semantic tokens, static checklist 17/17 with
no AcroForm fields); targeted rendered-page review of the fixed pages (archive
page 7, lifecycle page 9, CEGIS page 20, formulas page 34, fixed headings page
57, TOC pages 1-3). Full QA, fix history and limitations:
[publication-qa-2026-12-18.md](publication-qa-2026-12-18.md).
The reviewed publication is delivered for M1 publication acceptance; #275
remains open until M1/owner formally accepts it. Any future semantic source
change requires a new version, changelog entry, crosswalk update and a new
reviewed PDF export (F10).

## Static validation checklist (non-interactive; no form fields)

This checklist is a record of static checks, not an interactive form or tracker.
The validation commands are run from the repository root on the branch head.

| Check | Method / command | Expected |
|---|---|---|
| Scope | `git diff --name-only origin/main` | Only `docs/charter/*`, `docs/README.md` and the publication build/QA scripts `scripts/build_charter_pdf.py` / `scripts/check_charter_pdf.py`; one module label `module:infra`; no runtime module code. |
| Module ownership | `python scripts/check_modules.py --base origin/main --labels module:infra` | Touched module `infra`; no errors. |
| Source integrity | SHA-256 of approved PDF and embedded attachment match the table above; normalized source has no remaining `@@...@@` placeholders and no escaped fences. | Match / none remaining. |
| Diagram/table consistency | Crosswalk §4 outcome rows map every terminal state to a diagram branch and a Charter table row; no diagram maps an infra/Oracle failure to `REJECTED` or a missing proof to `VERIFIED`. | Consistent. |
| State vocabulary | Required tokens present in source: four CEGIS outcomes, four proof families + `GuestAttestation`, `BINARY_REPAIR_VERIFIED`/`MITIGATION_VERIFIED`, `REJECTED`/`NEEDS_REQUIREMENTS`/`ORACLE_INVALID`/`UNVERIFIED`/`NOT_RUN`/`UNCERTAIN`/`BUDGET_EXHAUSTED`, `VERIFIED within declared scope`, `ORACLE_INVALID`, `valid_until`/`revoked_at`/`recertification_triggers`, author-conflict fallback. | Present. |
| Reference hygiene | [REF-07]/[REF-08] state in-toto Attestation v1.2 / SLSA Provenance v1.2; no obsolete v1.0 link except the explicit note; literature marked as background; residual citation artifacts cleaned in reviewed 2026-12-18 publication (ten tags -> [INT-06], utm removed) and recorded under R9/F10. | Consistent. |
| Plan/evidence consistency | Charter §1.2 numbers equal [Plan 35](../plan/35-evidence-ledger.md)'s canonical line (44/19/25; 17/17; 8/19; 11; S2 5/8, 8/8, 3/8; S3.3 4 cases; S1 1 case); Plan 34/36/37 mappings in crosswalk §3. | No denominator drift; conflict F8 recorded. |
| Links | All relative Markdown links in `docs/charter/` and `docs/README.md` resolve to existing files. | No broken relative link. |
| Host checks | `ruff check .`, `python -m pytest -q -m "not guest"`; no candidate/ELF executed. | Pass on the committed head. |
| Static checklist label | Charter §16.1 states "打印版静态清单 · 非交互表单（本 PDF 不含可填写 AcroForm 字段）"; this README's checklist is labelled non-interactive. | Labelled. |

## Key follow-ups (details in [crosswalk.md](crosswalk.md) §6)

- **F1** `RepairJobOutcomeV2` + V2 result schema/migration (contract, #279).
- **F2** `RepairEvidenceBundleV1` naming-collision resolution before #286.
- **F3** `ReleaseEnvelopeV1` + signing/key separation.
- **F4** `OracleProfileV1` / `BehaviourProofV1` / `GuestAttestationV1`.
- **F5** `ComplianceProofV1` vs `ContractComplianceRecordV1`.
- **F6** `CapabilityProfileV1` certification lifecycle.
- **F7** generic candidate/mitigation/manifest schemas.
- **F8** Plan 36 §3.2 correction in PR #273.
- **F9** Charter §11.3 governance target migration.
- **F10** PDF re-export procedure and residual citation cleanup - reviewed 2026-12-18 publication delivered (source/PDF SHA and QA in this directory); M1 publication acceptance pending.
