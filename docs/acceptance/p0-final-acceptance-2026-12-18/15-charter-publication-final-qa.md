# Charter publication final QA (#275 / #365)

**Status: content consistency QA FOUND 5 REAL DEFECTS in the first 64-page export; all were fixed and the PDF was rebuilt (source unchanged). Final checker: exit 0, status pass, anomaly_count 0. M1 publication acceptance remains pending (not approval).**

## Artifacts

- Reviewed source: docs/charter/BDRE_Charter_V2.0.1_source.md, SHA-256 bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67.
- Reviewed PDF: docs/charter/BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf, 61 pages, 2,048,168 bytes, SHA-256 b358d38a3e320548b1bd5aa7980243afba7d245be304a985970e4b93a9ff0f73. Previous 64-page export (b0f7cfb881d9ccd16586d2e2b87286aa299572a7a790a05b21b6350e134037c9) superseded and retained in revision history.
- Approved 73-page PDF remains historical baseline, not overwritten.
- Provenance: docs/charter/publication-2026-12-18.json; QA: docs/charter/publication-qa-2026-12-18.md; build: scripts/build_charter_pdf.py.
- PR: #365 (head recorded in governance baseline; any later QA commit changes head and requires re-check).

## Completed checks (from publication-2026-12-18.json)

- 61 pages; 3 TOC pages; 137 TOC entries; 0 missing heading pages; 0 blank pages.
- 3 Mermaid diagrams rendered (architecture, lifecycle, CEGIS) as vector SVG; 2 LaTeX formulas rendered via matplotlib mathtext.
- Page numbers on all pages; browser header/footer disabled; PDF metadata set; Chinese text extracts; no AcroForm fields; §16.1 static checklist retained.
- Non-semantic citation cleanup: 10 bare roadmap tags -> [INT-06]; utm_source=chatgpt.com removed; no prose/table/heading/diagram/formula/reference entry changed.
- Visual QA: fixed build targeted full-size checks of affected pages (headings p57 at 300dpi; architecture p7 label crop at 500dpi; lifecycle p9 at 120/300dpi; CEGIS p20; TOC/formulas) plus automated checks covering all 61 pages (checker).

## Detailed content consistency QA (executed; defects fixed; final pass)

First checker run on the initial 64-page export (scripts/check_charter_pdf.py at head 53a4f9ff) returned exit 1, anomalies_found, 5 real anomalies:
1. HIGH page 60: heading 最终总结：BDRE 应该怎样持续推进 garbled (该 -> 根) due Chrome CJK Type3 empty-basefont fonts.
2. HIGH page 60: heading BDRE 最终建设目标 missing 设 (same Type3 cause).
3. LOW: TOC read artifactkind while source/body heading read artifact_kind (underscore dropped in TOC normalization).
4. MEDIUM: architecture diagram subgraph overlap obscured Runtime Mitigation label.
5. MEDIUM: lifecycle diagram split/clipped across page break; vector paths outside page rect.

Fix (build script/layout/font/TOC only; source unchanged SHA bd1168a9...):
- Font stack switched to STHeiti/Heiti SC/Songti SC (CJK in code/pre also STHeiti) -> Type3 font refs 4,059 -> 0; headings render/extract exactly on page 57.
- TOC normalization preserves intra-word underscores; artifact_kind matches body; 137/137 TOC/body headings match.
- Mermaid ELK layout + compact config -> architecture label fully visible; each diagram fitted to one page (architecture p7, lifecycle p9 51/51 labels, CEGIS p20 32/32 labels); 0 vector paths outside page rect; 0 overlaps.
- Rebuilt PDF: 61 pages, 2,048,168 bytes, SHA b358d38a...; previous 64-page export b0f7cfb8... superseded and retained in provenance/QA revision history.

Final checker result (scripts/check_charter_pdf.py --json): exit 0, status pass, anomaly_count 0.
- 61/61 page numbers; 0 blank pages; page size 594.96x841.92 pt all pages.
- TOC 137/137 parsed/provenance/body matches and page numbers accurate; 0 missing.
- References 23/23; semantic tokens 28/28; [INT-06] 11 = 10 body citations + 1 reference entry; 0 bare roadmap filename; no utm/chatgpt.
- §16.1 17/17 items pp55-56; static marker; no AcroForm (is_form_pdf false, 0 widgets).
- Diagrams: 3 single-page; labels 32/32, 51/51, 32/32; 4,170 vector paths; 2 raster images (formula PNGs p34); raw TeX 0.
- Fonts: 12 base fonts (STHeiti x8, Helvetica, Menlo-Regular, TrebuchetMS, Menlo-Bold), Type3 refs 0; CJK 22,210 chars on all 61 pages.
- 0 text blocks outside page rect; 0 vector paths outside page rect; 0 overlaps.
- Baseline: 61 vs 73 pages (-12) documented as re-typeset; 17/17 parts + appendix A + references present; full-text coverage 56,671 chars, 21 uncovered runs = 5 special placeholders + 16 ordered-list numbering artifacts + 0 unexplained.
- Prose correction: architecture diagram is on page 7; current positions: headings p57, TOC body p13, formulas p34, §16.1 pp55-56, references p59, appendix p60.

## Limitations / acceptance risk

- 61-page re-typeset differs in pagination from 73-page approved baseline; layout/page breaks differ though content is preserved.
- Visual inspection targeted affected/fixed pages plus TOC/formulas; automated checker covers all 61 pages; lifecycle diagram is scaled to one page (~4pt effective label size; verified at 120/300 dpi); build pinned to macOS host toolchain (Chrome 159, STHeiti, mermaid-cli 11.17.1 + layout-elk, matplotlib, markdown, PyMuPDF).
- M1/owner publication acceptance is still required before #275 closes. This is not approval.
