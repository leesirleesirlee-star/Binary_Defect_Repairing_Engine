# Charter V2.0.1 publication status (#275)

- Approved baseline: BDRE Technical Charter V2.0.1 (PDF 73 pages, SHA-256 3621c5ee...).
- PR #290 merged 11c12ae: source, CHANGELOG and crosswalk are in docs/charter/.
- M1 acceptance recheck (2026-12-17) kept #275 open: F10 requires regenerating the PDF from the reviewed source and cleaning residual citations/provenance.
- Source: docs/charter/BDRE_Charter_V2.0.1_source.md; README and crosswalk record residual artifacts (ten bare BDRE-Product-Roadmap(1).pdf tags, one utm_source=chatgpt.com link).
- Host tooling verified: LibreOffice 26.8.3.1 (soffice) present; no repository PDF pipeline, no Mermaid CLI, no LaTeX renderer; Mac has PingFang/STHeiti fonts.
- No PDF or silent source change was committed because a partial/unverified export would violate provenance. PDF generation requires a pinned external toolchain (Mermaid + LaTeX capable), full visual QA (TOC, page numbers, tables, formulas, Mermaid, Chinese fonts, page breaks) and updated source/PDF SHA-256, tool versions, date and generation record.
- Status: PENDING (#287 P0-02/P0-03); do not mark Charter publication complete.
