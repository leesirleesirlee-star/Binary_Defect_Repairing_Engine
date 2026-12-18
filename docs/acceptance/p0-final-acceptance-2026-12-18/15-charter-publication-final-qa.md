# Charter publication final QA (#275 / #365)

**Status: reviewed publication delivered; detailed content consistency QA FOUND REAL DEFECTS (2026-12-18) and is NOT PASSING; PDF fix/regeneration in progress; M1 publication acceptance remains pending/blocked.**

## Artifacts

- Reviewed source: docs/charter/BDRE_Charter_V2.0.1_source.md, SHA-256 bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67.
- Reviewed PDF: docs/charter/BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf, 64 pages, 3,490,067 bytes, SHA-256 b0f7cfb881d9ccd16586d2e2b87286aa299572a7a790a05b21b6350e134037c9.
- Approved 73-page PDF remains historical baseline, not overwritten.
- Provenance: docs/charter/publication-2026-12-18.json; QA: docs/charter/publication-qa-2026-12-18.md; build: scripts/build_charter_pdf.py.
- PR: #365 (head recorded in governance baseline; any later QA commit changes head and requires re-check).

## Completed checks (from publication-2026-12-18.json)

- 64 pages; 3 TOC pages; 137 TOC entries; 0 missing heading pages; 0 blank pages.
- 3 Mermaid diagrams rendered (architecture, lifecycle, CEGIS) as vector SVG; 2 LaTeX formulas rendered via matplotlib mathtext.
- Page numbers on all pages; browser header/footer disabled; PDF metadata set; Chinese text extracts; no AcroForm fields; §16.1 static checklist retained.
- Non-semantic citation cleanup: 10 bare roadmap tags -> [INT-06]; utm_source=chatgpt.com removed; no prose/table/heading/diagram/formula/reference entry changed.
- Visual QA: 4 contact sheets covering all 64 pages; full-size samples of TOC/cover/diagrams/formulas/appendix/end.

## Detailed content consistency QA (executed; findings real)

Checker scripts/check_charter_pdf.py (head 53a4f9ff) executed against the e7d59a34 PDF: exit 1, status anomalies_found, 5 anomalies:
1. HIGH page 60: heading 最终总结：BDRE 应该怎样持续推进 renders/extracts as ...应根怎样... (该 -> 根; visually confirmed at 300dpi); TOC page 3 correct.
2. HIGH page 60: heading BDRE 最终建设目标 renders with 设 missing; visually confirmed; TOC correct.
3. LOW page 14: TOC entry says artifactkind while source/body heading says artifact_kind (underscore dropped in TOC).
4. MEDIUM page 7: architecture diagram subgraph backgrounds overlap (Runtime Mitigation label partly obscured).
5. MEDIUM pages 9-10: lifecycle diagram split/clipped across page break; vector paths outside page bounds.
Passing structural checks: PDF opens, 64 pages, page numbers 64/64, 0 blank pages; TOC 137/137 entries/page numbers match; references 23/23; semantic tokens 28/28; [INT-06] cleanup verified; 17/17 §16.1 items, no AcroForm; 3 Mermaid diagrams (labels 32/32, 51/51, 32/32), 4152 vector paths, 2 formula images on p36, raw TeX 0; 0 text overflow; page size 594.96x841.92 pt; 22,188 CJK chars on 63/64 pages.
Correction: architecture diagram is on page 7, not page 8; prior "no cut-off pages / 3 diagrams legible" claim is superseded by the findings above. The earlier visual_qa fields are retained as history only.
Fix/regeneration in progress (build script/font/TOC/diagram layout); new PDF SHA and final checker outcome to be recorded after rebuild. This publication is NOT YET accepted; M1 must review the fixed build.

## Limitations / acceptance risk

- 64-page re-typeset differs in pagination from 73-page approved baseline; layout/page breaks differ though content is preserved.
- Full-size manual visual review is representative; all-page review is contact-sheet level plus automated checks.
- M1/owner publication acceptance is still required before #275 closes. This is not approval.
