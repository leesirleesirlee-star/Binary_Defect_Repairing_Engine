# Charter V2.0.1 - change log and import record

This file records two distinct things:

1. the approved **V2.0 -> V2.0.1 semantic revisions** stated in Appendix A of
   the Charter and traced to GitHub issue #275; and
2. the **editorial normalization** applied when importing the approved PDF's
   embedded Markdown source into `docs/charter/`.

The imported Chinese Charter body is the authoritative source. This change log
and the other files in this directory are English project documentation.
Nothing here changes a historical evidence number, denominator or verdict.

## 1. Version identity and provenance

| Field | Value |
|---|---|
| Charter version | V2.0.1 |
| Planning baseline | 2026-12-16 |
| Approved PDF | `BDRE项目总体建设说明书_V2.0.1_2026-12-16.pdf` (73 pages, dated 2026-12-16) |
| Approved PDF SHA-256 | `3621c5ee02ba641c9b392437479e7066336e65b9beda4aadc1ab16ccec6ff9cb` |
| Embedded V2.0.1 Markdown attachment | `/UF(BDRE_Charter_V2.0.1_source.md)`, PDF object 7127, `/DL 127306` |
| Attachment SHA-256 | `c319d274fb8a9c8b17eef0d52d2e3fe9e1f04be0089bec9591c6e21774854aaf` |
| Repository source | [BDRE_Charter_V2.0.1_source.md](BDRE_Charter_V2.0.1_source.md) |
| Historical V2.0 raw attachment (not imported here) | `/UF(BDRE_Charter_V2.0_source_raw.txt)`, `/DL 118988`, stream SHA-256 `9de4861e1d99b0d959698170a4fc6df6bf81a32cfafa5d862e0a650895676b6d` |
| Approval status of this PR | Not self-approved. Formal approval by any one of M1/M3/M4/M5 is required on the exact final head; M2 does not approve its own change. |

The V2.0.1 PDF contains an embedded V2.0 raw paste (including Mermaid CSS and
favicon residue) and the V2.0.1 Markdown source. Only the V2.0.1 source is
versioned here; V2.0 remains historical in the approved PDF attachment and is
not rewritten. The approved PDF is the reviewed export from which the
attachment was taken; the PDF generator is not part of this repository, so this
docs-only PR does not re-export the PDF. Any future source change requires a
new version, a new change-log entry and a PDF re-export from the reviewed
source (see [README.md](README.md) and follow-up F10 in
[crosswalk.md](crosswalk.md)).

## 2. Issue #275 required corrections -> V2.0.1

| # | Required correction (issue #275) | V2.0.1 sections | Appendix A items |
|---|---|---|---|
| 1 | CEGIS four outcomes: counterexample with budget remaining; search completed without counterexample; budget exhausted; incomplete/infrastructure search. No counterexample is not a proof of absence. | §2.2, §5.5 | P0-1 |
| 2 | Separate the four repair-correctness proof families from Guest Attestation execution-environment assurance. | §7.1, §3.1, §7.6, §7.7, P0-9 | P0-2 |
| 3 | Separate Binary Repair Candidate artifacts from Runtime Mitigation artifacts and their result/metric namespaces. | §2.1, §3.1, §3.5, §6.5, §6.6, §10.1, §10.6, §13.1 | P0-3 |
| 4 | Distinguish candidate defect (`REJECTED`), invalid/contradictory oracle (`NEEDS_REQUIREMENTS` / `ORACLE_INVALID`), missing proof (`UNVERIFIED`) and infrastructure failure (`NOT_RUN` / `UNCERTAIN`). | §3.4, §3.5, §5.5, §7.9, P0-8, P0-9, §14.3 | P0-4 |
| 5 | Define `VERIFIED` as verified within declared scope, bound to capability, contract, oracle, case set, candidate and proof scope. | §3.5, §9.5, §12.2, §14.3, §16.2, §2.2, §5.5 | P0-6 |
| 6 | Clarify General-repair v1 is known/reproducible-defect repair; unknown-vulnerability discovery is a separate research capability. | §12.2, P1-5 | P0-5 |
| 7 | Clarify EvidenceBundle vs ReleaseEnvelope immutability and signing. | §3.6, §3.5, §7.10, §9.5, P0-10, §16.2 | P1-11, P1-14, P2-17 |
| 8 | Add capability expiry/revocation/recertification fields, G2 author-conflict fallback and program-family rules. | §3.3, P1-1, §11.3, P0-10, §10.2, §10.3, §10.4, P1-8 | P1-7, P1-8, P1-12 |
| 9 | Replace automated citation placeholders and update external reference versions; keep literature results as background, never BDRE evidence. | §6.4, §10.6, §7.1, internal/external reference lists | P2-16, P2-17, P2-18, P2-19, P2-22 |

The full English audit of these nine items, including residual citation
artifacts, is in [crosswalk.md](crosswalk.md) §1.

## 3. V2.0 -> V2.0.1 revision log (Appendix A)

V2.0.1 retains the V2.0 body, chapter structure, evidence baseline and visual
style. It makes targeted technical revisions only; it does not change any
§1.2 number or denominator, or the dated repository snapshot in §1.1
(`main f68b93e`, #268–#273 Open, #274 Draft).

| ID | Review issue | V2.0.1 change | Sections |
|---|---|---|---|
| P0-1 | Ambiguous CEGIS / lifecycle diagram branches | Split the search outcome into Counterexample found / Completed, no counterexample found / Search incomplete or infrastructure error; state explicitly that no counterexample found is not proof of absence and not a pass, and must go to independent verification; incomplete search or infrastructure error is `UNCERTAIN` / `NOT_RUN` and is not attributed to the Candidate. | §2.2, §5.5 |
| P0-2 | Guest Attestation misplaced among five proofs | Recast as four correctness proof families plus execution-environment assurance; add the S1 v1 actual proof-requirement table and the three attestation trust levels (`config_record`, `signed_runner_claim`, `rooted_measurement`); synchronize object, Guest and threat-model references. | §7.1, §3.1, §7.6, §7.7 |
| P0-3 | Runtime Mitigation mixed into the Binary Repair data model | Split the architecture into Binary Repair and Runtime Mitigation routes; add `MitigationArtifactV1` and `artifact_kind`; add `BINARY_REPAIR_VERIFIED` and `MITIGATION_VERIFIED`; separate denominators and metrics. | §2.1, §3.1, §3.5, §6.5, §6.6, §10.1, §10.6, §13.1 |
| P0-4 | Candidate failure confused with infrastructure failure | Add the failure-attribution table and `ORACLE_INVALID`; require Oracle validity and original-observation precheck before judging the Candidate; propagate to P0-8, P0-9 and the permanent rules. | §3.5, §3.4, §5.5, §7.9, P0-8, P0-9, §14.3 |
| P0-5 | Boundary between General-repair v1 and unknown vulnerability discovery | Add the stage-boundary statement to General-repair v1 and the independent research-stage statement to unknown vulnerability discovery. | §12.2, P1-5 |
| P0-6 | `VERIFIED` not bound to declared scope | Add `verified_scope` and "Verified within declared scope"; require the Verification Scope to be shown with the verdict and bind it to contract, oracle, case set, capability profile and proof profiles; synchronize diagram labels. | §3.5, §9.5, §12.2, §16.2, §14.3, §2.2, §5.5 |
| P1-7 | Capability Profile lacked expiry and revocation | Add lifecycle fields (`certification_version`, `certified_at`, `valid_until`, `revoked_at`, `revocation_reason`, `recertification_triggers`, `dependency_versions`) and the `STALE` state; define automatic invalidation on dependency change and recertification before `SUPPORTED` may be claimed again. | §3.3, P1-1 |
| P1-8 | G2 approval author conflict undefined | Add the pre-designated non-author alternative/external reviewer rule for an author who is also a designated trust-root owner (M1 or M3), with conflict records retained; add technical controls and conflict handling to delivery. | §11.3, P0-10 |
| P1-9 | P0 dependencies and parallelism unclear | Add the P0 task dependency graph and the parallel/serial dependency notes. | §12.1 |
| P1-10 | GUI calling the Jobs CLI directly could create a second path | Require GUI and CLI/API to share the same Jobs Service implementation or public service boundary; a CLI invoked as transport is only an adapter and must pass the same schema, evidence, approval and Verifier checks. | §9.7, P0-6, §16.2 |
| P1-11 | Evidence bundle mixed repair evidence with post-verification records | Split the immutable post-verification `RepairEvidenceBundleV1` from the later `ReleaseEnvelopeV1` (approval, release signature, deployment, rollback), with separate keys; synchronize object, GUI and trust-root sections. | §3.6, §3.1, §9.5, P0-10, §16.2 |
| P1-12 | Program-family partition rules not standardized | Add the program-family definition and classification rules (builds/variants/fork relationship, pre-registration, shared-code evidence, no post-result reclassification, audit records); propagate to pilot, benchmark and protocol requirements. | §10.2, §10.3, §10.4, P1-8 |
| P1-13 | Overall coverage and conditional verified rate not distinguished | Add end-to-end coverage (all submitted tasks in the denominator), conditional verified rate (explicit denominator and excluded-task reasons), and separate Runtime Mitigation reporting; propagate. | §10.1, §10.4, §10.6, P1-8 |
| P1-14 | Verifier and Release signing key management undefined | Add separate Verifier and Release signing keys/services, key protection, key ID/audit, rotation/revocation and binding rules; propagate to threat model, evidence/release split, trust-root delivery and permanent rules. | §7.10, §7.7, §3.6, P0-10, §14.3 |
| P1-15 | Oracle Profile behaviour and composition rules thin | Add check inheritance/composition, required-check unions and fail-closed conflicts; randomness/time/environment/tolerance declarations; original-observation/Oracle validity precheck; infrastructure-failure handling; synchronize. | §3.4, §3.5, §7.9, P0-7, P0-9 |
| P2-16 | Automated citation residue and incomplete references | Remove web-generated citation residue (platform counts and site abbreviations); rebuild internal and external reference lists with titles, authors/organizations, versions, URLs and access dates. | References; Appendix A |
| P2-17 | SLSA / in-toto versions outdated | Update to in-toto Attestation Framework v1.2 and SLSA Provenance v1.2 in the body and references, with Statement/Predicate/Envelope/Bundle reference semantics. | §3.6, REF-07, REF-08 |
| P2-18 | libFuzzer / E9Patch / QEMU wording | Position libFuzzer as one candidate tool alongside AFL++ and Centipede; mark E9Patch Windows PE as unverified; add the QEMU host-syscall limitation note. | §5.5, §6.3, §4.3, §7.6 |
| P2-19 | PatchBench and related research references missing | Add [REF-12]–[REF-16] citations in the body and complete author/title/year/venue/link entries for PatchBench, PROBE, MemDev-Bench, SCRIBE and VeriBin. | §10.6, §6.4, References |
| P2-20 | 0/17 checklist is not a fillable form | Label section 16.1 explicitly as a static print checklist, non-interactive form; keep the 0/17 display and the original "reset local checkboxes" wording. | §16.1 |
| P2-21 | Section heading/body transitions on some pages | Keep the existing layout and keep-with-next rules, recheck pagination and regenerate table-of-contents page numbers and bookmarks for the new pagination. | PDF layout/TOC |
| P2-22 | English formal definition overly absolute | Change to "accept arbitrary binary artifacts and attempt automated characterization, analysis and capability detection, while explicitly reporting unknown and unsupported cases". | Formal project definition |

Version note reproduced from the approved source: V2.0.1 does not change any
V2.0 project-state number (for example 19/44 supported, 3/8 S2 accepted, 2/2 S3
replay), repository state (`main f68b93e`, #268–#273 Open, #274 Draft) or
historical evidence wording; it revises technical definitions, state
semantics, failure attribution, proof classification, artifact boundaries,
governance and references only. Those numbers also agree with
[Plan 35](../plan/35-evidence-ledger.md) at the import baseline.

## 4. Import normalization (editorial only; no semantic change)

Applied when turning the approved PDF's embedded V2.0.1 Markdown attachment
(`c319d274…`) into [BDRE_Charter_V2.0.1_source.md](BDRE_Charter_V2.0.1_source.md):

| # | Normalization | Detail |
|---|---|---|
| E1 | Provenance header and cover metadata | Prepended an HTML-comment provenance record and an H1/title block matching PDF page 1. No body text changed. |
| E2 | `@@DIAGRAM_ARCH@@` -> Mermaid architecture flowchart | Restores the PDF page 8 component set: product/Jobs/intake/analysis/AI/contract/route planner; Binary Repair and Runtime Mitigation routes; four correctness proof families; Guest Attestation as assurance; Evidence-Bound Outcome; GUI, release approval, signed package; experience/learning. See [crosswalk.md](crosswalk.md) §4.3 for the graph edges made explicit. |
| E3 | `@@DIAGRAM_LIFECYCLE@@` -> Mermaid Job lifecycle flowchart | Restores the PDF page 9 labels including the three counterexample-search outcomes, plus the explicit Oracle precheck, verification-infrastructure, verification-budget, backend-unsupported and root-cause-uncertain branches required by §3.4/§3.5/§4.5/§5.5/§7.9; release approval follows only a verified outcome. |
| E4 | `@@DIAGRAM_CEGIS@@` -> Mermaid CEGIS flowchart | Restores the PDF page 23 labels and the same normative outcome branches as E3, with the CEGIS loop from Generate Improved Candidate back to Independent Counterexample Search. |
| E5 | `@@FORMULA_MACRO@@`, `@@FORMULA_MICRO@@` -> LaTeX formulas | Restores the PDF page 39 formulas: family macro average over `F` families and micro average over submitted tasks. |
| E6 | `@@CHECKLIST@@` -> static print checklist | Restores PDF page 65 §16.1: "P0 执行追踪 0/17", the 17 items, "重置本地勾选", the tracking disclaimer and the non-interactive static-form label. No AcroForm fields are added; Markdown task boxes are static text for the print checklist. |
| E7 | Residual citation artifacts | The initial import preserved verbatim ten bare BDRE-Product-Roadmap(1).pdf source-tag lines (internal roadmap attribution; canonical reference [INT-06]) and a utm_source=chatgpt.com query parameter on the PR #268 link in §1.5, flagged for cleanup (crosswalk §1 R9, F10). In the reviewed 2026-12-18 publication they are cleaned to [INT-06] and the parameter removed; no semantic change. |

No prose sentence, table, heading or reference entry was otherwise edited. The
only body changes relative to the embedded attachment are the six placeholder
substitutions above. The attachment itself remains extractable from the
approved PDF and its SHA-256 is recorded in §1.

## 5. Related files and follow-ups

- [README.md](README.md) - purpose, authority boundary, import status and static validation commands.
- [crosswalk.md](crosswalk.md) - issue #275 audit, V1 schema/Plan mapping, flow/state reconciliation and required ADR/migration follow-ups (F1–F10).
- [Plan 34](../plan/34-generality-delivery-plan.md) and [Plan 35](../plan/35-evidence-ledger.md) are in main; Plan 36 and Plan 37 were consulted from `origin/pr-273` and `origin/pr-274` and are not modified by this docs-only change.


## 6. Reviewed publication revision (2026-12-18; F10 / #275)

- Non-semantic citation cleanup only: ten bare roadmap source-tag lines -> [INT-06]; utm_source=chatgpt.com removed from the PR #268 link. No prose/table/heading/diagram/formula/reference entry changed.
- Reviewed source SHA-256: bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67.
- Reviewed PDF (revised): BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf, 61 pages, 2,048,168 bytes, SHA-256 b358d38a3e320548b1bd5aa7980243afba7d245be304a985970e4b93a9ff0f73. Supersedes the initial 64-page export (SHA-256 b0f7cfb8...), which failed content consistency QA with five defects.
- Content-consistency fixes (source unchanged): STHeiti Type 0 CJK font stack removes Chrome Type 3 fallback and restores both final headings on page 57 ("最终总结：BDRE 应该怎样持续推进", "BDRE 最终建设目标"); TOC preserves intra-word underscores (artifact_kind); Mermaid ELK layout with compact flowchart config removes the architecture subgraph overlap (page 7); explicit one-page SVG fitting keeps every diagram complete on one page (architecture page 7, lifecycle page 9, CEGIS page 20; formulas page 34).
- Automated content consistency QA: scripts/check_charter_pdf.py final run PASS, 0 anomalies (137/137 TOC entries exact in body; 0 blank pages; 0 text/vector overflow; 0 Type 3 fonts; 23/23 references; full-text coverage 0 unexplained characters).
- Toolchain: Chrome headless 159.0.8154.108; macOS STHeiti Type 0; mermaid-cli 11.17.1 with layout-elk; matplotlib 3.11.2; Python markdown 3.11.4; PyMuPDF 2.2/MuPDF 1.28.6.
- Machine provenance: publication-2026-12-18.json; QA record: publication-qa-2026-12-18.md. The approved 73-page PDF remains the historical baseline and is not overwritten.
- Status: delivered for M1 publication acceptance; #275 remains open until accepted. Build: scripts/build_charter_pdf.py.
