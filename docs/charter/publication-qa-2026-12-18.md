# Charter publication QA (reviewed 2026-12-18)

**Status:** reviewed PDF generated and structurally/visually checked; **M1/owner publication acceptance pending** (#275 remains open).

- Reviewed source: docs/charter/BDRE_Charter_V2.0.1_source.md (SHA-256 bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67)
- Reviewed PDF: docs/charter/BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf (SHA-256 b0f7cfb881d9ccd16586d2e2b87286aa299572a7a790a05b21b6350e134037c9, 3,490,067 bytes, 64 pages)
- Baseline approved PDF (unchanged): 73 pages, SHA-256 3621c5ee...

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
