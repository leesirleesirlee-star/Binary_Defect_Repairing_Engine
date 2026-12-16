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
5. Preserved two residual citation artifacts verbatim instead of silently
   rewriting them: ten bare `BDRE-Product-Roadmap(1).pdf` source-tag lines
   (internal roadmap attribution, canonical reference `[INT-06]`) and one
   `?utm_source=chatgpt.com` parameter on the PR #268 link (§1.5). They are
   flagged for cleanup in the next reviewed revision (crosswalk R9/F10).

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

The approved V2.0.1 PDF (73 pages, SHA-256 `3621c5ee…`) is the reviewed export
produced from the approved source; its embedded Markdown attachment is the
import baseline for this directory. The PDF generator is not part of this
repository, so this docs-only PR does **not** regenerate the PDF. The repository
source differs from the raw attachment only by the documented placeholder
completion and cover metadata; §16.1 remains a static print checklist
explicitly labelled "non-interactive form" and the PDF has no AcroForm fields.
Any future semantic change to the source requires a new version, changelog
entry, crosswalk update and PDF re-export from the reviewed source before the
new version is treated as approved (F10).

## Static validation checklist (non-interactive; no form fields)

This checklist is a record of static checks, not an interactive form or tracker.
The validation commands are run from the repository root on the branch head.

| Check | Method / command | Expected |
|---|---|---|
| Scope | `git diff --name-only origin/main` | Only `docs/charter/*` and `docs/README.md`; one module label `module:infra`. |
| Module ownership | `python scripts/check_modules.py --base origin/main --labels module:infra` | Touched module `infra`; no errors. |
| Source integrity | SHA-256 of approved PDF and embedded attachment match the table above; normalized source has no remaining `@@...@@` placeholders and no escaped fences. | Match / none remaining. |
| Diagram/table consistency | Crosswalk §4 outcome rows map every terminal state to a diagram branch and a Charter table row; no diagram maps an infra/Oracle failure to `REJECTED` or a missing proof to `VERIFIED`. | Consistent. |
| State vocabulary | Required tokens present in source: four CEGIS outcomes, four proof families + `GuestAttestation`, `BINARY_REPAIR_VERIFIED`/`MITIGATION_VERIFIED`, `REJECTED`/`NEEDS_REQUIREMENTS`/`ORACLE_INVALID`/`UNVERIFIED`/`NOT_RUN`/`UNCERTAIN`/`BUDGET_EXHAUSTED`, `VERIFIED within declared scope`, `ORACLE_INVALID`, `valid_until`/`revoked_at`/`recertification_triggers`, author-conflict fallback. | Present. |
| Reference hygiene | `[REF-07]`/`[REF-08]` state in-toto Attestation v1.2 / SLSA Provenance v1.2; no obsolete v1.0 link except the explicit note; literature marked as background; residual citation artifacts listed under R9. | Consistent. |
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
- **F10** PDF re-export procedure and residual citation cleanup.
