# Charter publication QA (reviewed 2026-12-18)

**Status:** reviewed PDF generated and structurally/visually checked; **detailed content consistency QA on 2026-12-18 found 5 anomalies** (2 corrupted heading glyphs on page 60, 1 TOC text mismatch on page 14, 1 diagram label overlap on page 7, 1 diagram page-break clipping across pages 9–10). **PDF and source bytes are unchanged; M1/owner publication acceptance pending** (#275 remains open; do not accept for M1 until these anomalies are resolved or explicitly waived by the owner).

- Reviewed source: docs/charter/BDRE_Charter_V2.0.1_source.md (SHA-256 bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67)
- Reviewed PDF: docs/charter/BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf (SHA-256 b0f7cfb881d9ccd16586d2e2b87286aa299572a7a790a05b21b6350e134037c9, 3,490,067 bytes, 64 pages)
- Baseline approved PDF (unchanged): 73 pages, SHA-256 3621c5ee...

> **Update (2026-12-18, independent content consistency QA):** the build-time and sampled visual QA below is retained as the historical record, but its "all passed" / "no cut-off pages" / "3 Mermaid diagrams legible" claims are superseded where they conflict with the detailed automated content consistency QA at the end of this file. In particular, the architecture diagram is on PDF page 7 (not page 8), the page-7 Runtime Mitigation subgraph label is partially covered, and the lifecycle diagram is split/clipped across pages 9–10. PDF/source hashes are unchanged.

## Changes from the import baseline (non-semantic, F10)

1. Ten bare lines BDRE-Product-Roadmap(1).pdf -> [INT-06] (canonical roadmap reference); no other reference text changed.
2. Removed the utm_source=chatgpt.com query parameter from the PR #268 link (§1.5).
3. No prose, table, heading, diagram, formula or reference entry changed.

## Automated structural checks (all passed)

- TOC converged: 137 entries, 3 TOC pages; every heading page resolved (0 missing); 0 blank pages.
- Mermaid diagrams rendered: 3 (architecture, lifecycle, CEGIS); embedded as vector SVG in the PDF.
- LaTeX formulas rendered: 2 (VR_macro, VR_micro) via matplotlib mathtext, embedded as images.
- Page numbers added on all 64 pages ("Page N of 64"); browser header/footer disabled; PDF metadata set.
- Text extraction confirms Chinese content and heading pages; §16.1 remains static/non-interactive (no AcroForm fields).

## Visual QA

- All 64 pages rendered and inspected at contact-sheet level (4 sheets, 16 pages each); no blank/cut-off pages observed.
- Full-size samples reviewed: TOC (pages 1-3), cover/§0 (page 4), architecture diagram (page 8), lifecycle/CEGIS diagrams (pages 9-10, 21), formulas and macro/micro section (page 36), appendix/end (pages 63-64).
- Tables stay within page width; long URLs wrap; diagrams are legible; formulas render with correct subscripts/fractions; Chinese text uses system CJK fonts (rendered by Chrome; font list in provenance).

## Toolchain

Chrome headless 159.0.8154.108; mermaid-cli 11.17.1; matplotlib 3.11.2; Python markdown 3.11.4; PyMuPDF 2.2 / MuPDF 1.28.6; Python 3.11.8. Build script: scripts/build_charter_pdf.py. Machine provenance: publication-2026-12-18.json.

## Limitations / pending acceptance

- This is a re-typeset publication (64 pages vs 73-page approved baseline) produced by a pinned host toolchain; layout/page breaks differ from the approved PDF, though content and formulas/diagrams are preserved.
- Manual full-size visual review covered representative pages; contact-sheet review covered all pages. M1 final publication acceptance is still required before #275 closes.
- Do not treat this QA as approval or as a semantic revision; any future semantic change requires a new reviewed version.

## Detailed automated content consistency QA

**Verdict: 5 anomalies found (checker exit code 1); read-only QA, no PDF or source regeneration performed.** PDF SHA-256, source SHA-256, PDF size and 64-page count still match the publication record and pinned values above. The existing visual_qa claims in publication-2026-12-18.json are left intact as history; corrections are recorded in the new qa.content_consistency object and in the findings below.

### Command and environment

```text
cd /tmp/bdre-p0-charter
/tmp/charter-venv/bin/python scripts/check_charter_pdf.py --json > /tmp/charter-qa.json
```

- Exit code 1; status anomalies_found; anomaly_count 5; report generated_at 2026-12-18T07:59:58Z.
- Human-readable run: /tmp/charter-venv/bin/python scripts/check_charter_pdf.py (same 5 anomalies, exit code 1).
- Checker: scripts/check_charter_pdf.py. Dependencies: Python 3.11.8 stdlib + PyMuPDF 2.2; markdown 3.11.4 optional for the full-text coverage check. Run with /tmp/charter-venv/bin/python.
- Lint: /tmp/bdre-venv/bin/ruff check scripts/check_charter_pdf.py -> All checks passed.
- The checker is pinned to this publication's PDF/source SHA-256, 64 pages and 137 headings; update those constants only for a new reviewed publication.

### Automated results (all 64 pages)

**PDF integrity, page numbers, blank pages**

- PDF opens; 64 pages = provenance pages (64); SHA-256 b0f7cfb881d9ccd16586d2e2b87286aa299572a7a790a05b21b6350e134037c9 matches provenance and pinned hash; 3,490,067 bytes matches provenance; metadata title "BDRE Technical Charter V2.0.1 (reviewed publication)", creator scripts/build_charter_pdf.py, producer "Google Chrome headless + PyMuPDF".
- "Page N of 64" present and correct on 64/64 pages (0 bad pages).
- Blank pages: 0. Extractable text per page ranges from 335 characters (page 3, TOC) to 2,927 characters (page 63); all pages have text.

**TOC**

- TOC pages: 3 (PDF pages 1–3); "目录 / Contents" present on page 1. Parsed entries: 137; provenance entries: 137; titles and page numbers match provenance 137/137 (0 mismatches).
- Source headings extracted from reviewed source: 137 (H1=22, H2=80, H3=35), matching provenance headings/toc_entries=137.
- TOC page numbers: accurate; 137/137 headings located on the listed page (135 exact matches + 2 prefix-only matches on page 60 because of the glyph defects; 0 TOC page-number mismatches).
- TOC entries without a matching body heading on the listed page: **3**:
  - index 19, listed page 14: TOC "3.5 RepairJobOutcomeV2：状态域分离、artifactkind 与失败归因" vs source/body "…artifact_kind 与失败归因" (body heading is on page 14; the TOC title itself appears on no body page).
  - index 128, listed page 60: TOC "最终总结：BDRE 应该怎样持续推进" (body page 60 has the corrupted heading; TOC title appears on no body page).
  - index 129, listed page 60: TOC "BDRE 最终建设目标" (body page 60 has the corrupted heading; TOC title appears on no body page).
- Body headings missing from TOC (textual comparison): **1** — source heading index 19 (source line 488) contains artifact_kind, which is not verbatim in any TOC title. Structurally all 137 TOC entries align in order with the 137 source headings (0 sections omitted from TOC).
- Source headings missing from PDF body text: **2** (index 128, source line 2855: expected 该, longest prefix on page 60 "最终总结：BDRE应", extracted next text "根怎样持续推"; index 129, source line 2859: expected 设, longest prefix on page 60 "BDRE最终建", extracted next text "º目标Uni"). Both are on page 60; the full correct headings remain in the TOC (page 3), so 137/137 source headings are found somewhere in the PDF text.
- Headings found on listed pages: pages_with_headings_located=137/137; exact in body=135/137.

**Source-to-PDF content**

- References: 23/23 tags ([INT-01]–[INT-06], [REF-01]–[REF-17]) present in source and PDF; all 23 entries found as line-leading reference entries (reference section starts page 62; [INT-01..06]/[REF-01..11] on page 62, [REF-12..17] on page 63). Normalized occurrence counts match source for all 23 tags (0 mismatches). Note: raw extraction splits "[REF-\n01]" on page 16; whitespace-normalized matching is required.
- Semantic tokens: 28/28 charter terms present in both source and PDF, including Legacy V0–V5, BINARY_REPAIR_VERIFIED, MITIGATION_VERIFIED, NEEDS_REQUIREMENTS, ORACLE_INVALID, BUDGET_EXHAUSTED, UNVERIFIED, REJECTED, "VERIFIED within declared scope", VR_macro, VR_micro, CapabilityProfileV1, RepairContractV1, RepairJobOutcomeV2, RepairEvidenceBundleV1, ReleaseEnvelopeV1, GuestBackend, Guest Attestation, artifact_kind, runtime_mitigation, binary_repair, CEGIS, in-toto Attestation Framework v1.2, SLSA Provenance v1.2, P0-0, P0-10, P1-8, P2-5.
- Citation cleanup: [INT-06] appears 11 times in source and 11 times in normalized PDF text — 10 body roadmap citations (bare [INT-06] lines on PDF pages 6, 10, 13, 25, 31, 33, 37, 39, 47, 54; 10 in source) plus 1 reference entry on page 62. "BDRE-Product-Roadmap(1).pdf" occurs once in source and once in PDF, only in the [INT-06] reference entry on page 62; bare roadmap filename lines: 0 in source, 0 in PDF. "utm_source" and "chatgpt" are absent from source and PDF.
- §16.1 static checklist: heading "16.1 现在必须完成" in TOC (page 3) and on body page 58; "P0 执行追踪：0/17" present; 17/17 checklist items in source and PDF; static marker "打印版静态清单 · 非交互表单（本 PDF 不含可填写 AcroForm 字段）" and "重置本地勾选" present. No AcroForm: is_form_pdf=false, catalog AcroForm entry null, widgets=0.

**Diagrams and formulas**

- Mermaid: 3 source blocks, 3 provenance diagrams. Label text matched: architecture 32/32 labels on page 7 (130 vector drawing paths, 0 raster images); lifecycle 51/51 labels on pages 9–10 (143 + 76 vector paths, 0 images); CEGIS 32/32 labels on page 21 (120 vector paths, 0 images). Total vector drawing objects: 4,152. Total raster images: 2 (the two formula PNGs only).
- Formulas: 2 source $$ blocks (VR_{macro} source line 1618, VR_{micro} line 1624); 2 PNG images both on page 36: xref 506, 323×85 px, 6,481 bytes, bbox [183.0, 141.4, 412.9, 201.9]; xref 508, 271×94 px, 6,179 bytes, bbox [201.5, 234.7, 394.4, 301.6]; both inside the page. Page 36 prose tokens present: VR_macro, VR_micro, "Macro 每个程序家族权重相同", "Micro 按任务数量加权", "10.1 主指标". Raw TeX tokens checked in normalized PDF text: VR_{macro}, VR_{micro}, VR_{, \frac, \sum, \text{, \mathrm{, $$, _{ — 0 found.

**Fonts, CJK extraction, page sizes**

- Distinct base font names: 5 — "", Helvetica, LAAAAA+Menlo-Regular, MAAAAA+TrebuchetMS, NAAAAA+Menlo-Bold; matches provenance "fonts" exactly. Inventory (font references across 64 pages): Type0 LAAAAA+Menlo-Regular 46, MAAAAA+TrebuchetMS 4, NAAAAA+Menlo-Bold 2; Type1 Helvetica 64; Type3 with empty basefont 4,059. Total 4,175 font references.
- CJK extraction: 22,188 CJK ideographs extracted; 63/64 pages contain CJK (40–734 per page; sample page 4 line 1 "BDRE 项目总体建设说明书 V2.0.1"). Page 9 has 0 CJK characters: it is the English-only lifecycle-diagram continuation page (948 text characters including footer), not blank.
- Page sizes: all 64 pages are 594.96 × 841.92 pt (single A4-portrait size).

**73-page baseline / re-typeset accounting**

- 64 pages vs 73-page approved baseline: -9 pages (-12.3%). The difference is documented as re-typeset in this QA record and in provenance visual_qa.limitations ("re-typeset 64-page publication differs in pagination from 73-page approved baseline"), with baseline SHA prefix 3621c5ee recorded here.
- No omitted sections: all 17 parts present in TOC (17/17) and body (17/17); appendix A present in TOC and body; references heading present in TOC and body; source heading count 137 = TOC entries 137; 135/137 headings exact in body with 2 body heading glyph defects (not section omissions).
- Full-text coverage (optional markdown check): rendered source text 56,671 normalized characters; 8-gram comparison against PDF body pages 4–64 found 23 uncovered runs = 5 special-block placeholders (3 Mermaid + 2 formulas) + 16 benign ordered-list numbering boundary runs + 2 genuine single-character losses: 该 (context "最终总结：BDRE应[该]怎样持续推进"; next extracted text "根怎样持", page 60) and 设 (context "BDRE最终建[设]目标"; next extracted text "º目标U", page 60). These are exactly the two corrupted body headings; no other source prose/text was found missing.

**Overflow and layout**

- Text blocks outside the page rectangle: 0 across all 64 pages.
- Vector drawings outside the page rectangle: 3 paths on 2 pages — page 9 bbox [42.8, 51.0, 553.2, 958.7] (white fill; exceeds page bottom 841.9 by 116.7 pt); page 10 bbox [42.8, -683.7, 553.2, 224.0] (white fill) and [249.1, -215.7, 327.4, 75.5] (stroke; extends 215.7 pt above page top).
- Same-colour filled-box overlap with text spans inside: 1 on page 7 — yellow fill rects [109.9, 462.9, 379.8, 558.8] and [356.1, 462.9, 511.5, 558.8]; overlap [356.1, 462.9, 379.8, 558.8] = 23.7 × 95.9 pt; text spans in overlap: "Runtime Mitigation - artifact_kind = runtime_mitigation, not a Candidate Binary" and "/ ".

### Findings (5 anomalies, exact pages)

1. **Page 60 — body heading glyph substitution (high, content corruption).** Source/TOC heading "最终总结：BDRE 应该怎样持续推进" (source line 2855) renders and extracts as "最终总结：BDRE 应根怎样持续推进": 该 is replaced by 根. A 300-dpi crop of page 60 visually confirms the glyph 根. TOC page 3 still shows the correct heading.
2. **Page 60 — body heading missing glyph (high, content corruption).** Source/TOC heading "BDRE 最终建设目标" (source line 2859) renders as "BDRE 最终建  目标" with a blank gap where 设 should be; text extraction yields "BDRE 最终建º 目标". A 300-dpi crop visually confirms the gap. TOC page 3 still shows the correct heading.
3. **Page 14 — TOC vs body heading text mismatch (low, TOC only).** TOC entry reads "3.5 RepairJobOutcomeV2：状态域分离、artifactkind 与失败归因"; source (line 488) and body heading (page 14) read "…artifact_kind 与失败归因". The underscore is present in source and body and dropped only in the TOC entry (consistent with _strip_inline stripping underscores in scripts/build_charter_pdf.py); the body heading itself renders correctly, and TOC page number 14 is accurate.
4. **Page 7 — architecture diagram subgraph label overlap (medium, diagram layout).** The Binary Repair and Runtime Mitigation yellow subgraph backgrounds overlap by 23.7 × 95.9 pt. The Runtime Mitigation subgraph label span starts at x=357.2, inside that overlap. Rendered crops (220 dpi and 500 dpi) show only "igation - artifact_kind = runtime_mitigation, not a Candidate Binary"; the leading "Runtime Mit" is obscured by the Binary Repair subgraph fill. The full label text remains in the PDF text layer (so text search finds it), but the visible diagram label is truncated.
5. **Pages 9–10 — lifecycle diagram split and clipped at page break (medium, diagram layout).** The lifecycle diagram (all 51 labels found across pages 9–10) is split by the page break: page 9 ends mid-diagram and page 10 starts mid-diagram with cut connector fragments (rendered-page inspection confirms). Vector paths extend beyond page bounds (page 9 white fill to y=958.7; page 10 white fill from y=-683.7 and a stroke path from y=-215.7). All labels remain in the text layer, so this is a layout/clipping defect, not omitted labels; page 9 contains no CJK text (English-only diagram continuation, not blank).

### Record corrections, scope and limitations

- Prior record corrected: the architecture diagram is on PDF page 7, not page 8 (the existing visual_qa.full_size_samples entry says page 8); it also listed lifecycle/CEGIS as "pages 9-10, 21" without noting the page-break clipping. The prior "no blank/cut-off pages" and "3 Mermaid diagrams legible" statements are superseded by findings 4 and 5.
- Read-only QA: no PDF or source bytes were changed and no PDF was regenerated. Resolving findings 1, 2, 4 and 5 requires a new PDF build/review plus owner/M1 decision; finding 3 is a minor TOC build-pipeline formatting issue (underscore stripping).
- Visual inspection in this round was targeted, not a full re-review of every page: rendered crops/renders were inspected for pages 3 (TOC), 7 (architecture diagram), 9 and 10 (lifecycle diagram), 14 (3.5 heading), 21 (CEGIS diagram), 36 (formulas) and 60 (corrupted headings); automated checks covered all 64 pages. Text extraction cannot catch every purely visual overlap, and the overlap check only flags same-colour filled boxes containing text.
- The PDF has no bookmark outline; the TOC was parsed from rendered pages 1–3. CJK glyphs are embedded as Type 3 fonts with empty basefont; the actual system CJK typeface cannot be confirmed from PDF metadata (provenance "chinese_fonts_used" repeats the basefont list).
- M1/owner publication acceptance was not performed; no PR was opened, approved or merged. Machine-readable results: publication-2026-12-18.json -> qa.content_consistency.
