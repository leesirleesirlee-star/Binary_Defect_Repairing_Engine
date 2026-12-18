# Charter publication final QA (#275 / #365)

**Status: reviewed publication delivered; detailed content consistency QA being completed; M1 publication acceptance pending.**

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

## Detailed content consistency QA (in progress)

- A standalone checker scripts/check_charter_pdf.py is being added to verify source/PDF heading parity, TOC page numbers, reference IDs, semantic tokens, diagram/formula presence, formula non-raw-TeX check, CJK extraction, page geometry/overflow, and 64 vs 73 page difference as re-typeset (not omissions). Exact counts/findings will be appended when executed; do not claim PASS before results are present.

## Limitations / acceptance risk

- 64-page re-typeset differs in pagination from 73-page approved baseline; layout/page breaks differ though content is preserved.
- Full-size manual visual review is representative; all-page review is contact-sheet level plus automated checks.
- M1/owner publication acceptance is still required before #275 closes. This is not approval.
