# Charter V2.0.1 publication status (#275)

- Approved baseline: BDRE Technical Charter V2.0.1 (PDF 73 pages, SHA-256 3621c5ee...).
- PR #290 merged 11c12ae: source, CHANGELOG and crosswalk are in docs/charter/.
- M1 acceptance recheck (2026-12-17) kept #275 open: F10 requires regenerating the PDF from the reviewed source and cleaning residual citations/provenance.
- Source: docs/charter/BDRE_Charter_V2.0.1_source.md; README and crosswalk record residual artifacts (ten bare BDRE-Product-Roadmap(1).pdf tags, one utm_source=chatgpt.com link).
- Host tooling verified: LibreOffice 26.8.3.1 (soffice) present; no repository PDF pipeline, no Mermaid CLI, no LaTeX renderer; Mac has PingFang/STHeiti fonts.
- No PDF or silent source change was committed because a partial/unverified export would violate provenance. PDF generation requires a pinned external toolchain (Mermaid + LaTeX capable), full visual QA (TOC, page numbers, tables, formulas, Mermaid, Chinese fonts, page breaks) and updated source/PDF SHA-256, tool versions, date and generation record.
- Status: PENDING (#287 P0-02/P0-03); do not mark Charter publication complete.


## Fixed publication delivered (PR #365 head e7ab2939, 2026-12-18)

**Content QA found 5 real defects in the first 64-page export; they were fixed and the PDF rebuilt (source unchanged). Final checker: exit 0, status pass, anomaly_count 0.**

- F10 non-semantic cleanup: ten bare roadmap tags -> [INT-06]; utm_source=chatgpt.com removed. No prose/table/heading/diagram/formula/reference entry changed.
- Reviewed source SHA-256: bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67.
- Reviewed PDF: docs/charter/BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf, 61 pages, 2,048,168 bytes, SHA-256 b358d38a3e320548b1bd5aa7980243afba7d245be304a985970e4b93a9ff0f73. Previous 64-page export (b0f7cfb881d9ccd16586d2e2b87286aa299572a7a790a05b21b6350e134037c9) is superseded and retained in revision history. Approved 73-page PDF remains historical baseline.
- Toolchain: Chrome headless 159.0.8154.108; mermaid-cli 11.17.1; matplotlib 3.11.2 mathtext; Python markdown 3.11.4; PyMuPDF 2.2/MuPDF 1.28.6; Python 3.11.8. Build script scripts/build_charter_pdf.py.
- Provenance: docs/charter/publication-2026-12-18.json; QA: docs/charter/publication-qa-2026-12-18.md (61 pages, 3 TOC pages, 137/137 TOC/body headings, 0 blank pages, 23/23 references, 28/28 semantic tokens, 17/17 §16.1 items, no AcroForm, 3 single-page Mermaid diagrams labels 32/32, 51/51, 32/32, 2 formula images p34, 0 raw TeX, 0 text/vector overflow, 0 overlaps, Type3 font refs 0, CJK 22,210 chars on 61/61 pages; checker scripts/check_charter_pdf.py exit 0 pass).
- Status: fixed reviewed build delivered for M1 publication acceptance; #275 remains open until M1 accepts. QA limitations: 61-page re-typeset vs 73-page baseline; lifecycle diagram scaled to one page (~4pt effective label size; verified at 120/300 dpi); visual inspection targeted to affected pages plus TOC/formulas while automated checks cover all 61 pages; build pinned to macOS host toolchain.
