# #275 Publication Evidence Audit (Charter V2.0.1)

**Status: PUBLICATION_DELIVERY: MERGED; PUBLICATION_EVIDENCE_AUDIT: COMPLETED_WITH_NOTES (PASS for delivery/provenance/QA/link integrity; minor documentation-consistency notes recorded); P0_SCOPE_ACCEPTANCE: PENDING_M1_D4. This is not M1 publication acceptance and does not close #275 in the P0 definition.**

- Date: 2026-12-18 23:15 Asia/Singapore; main 0d0ce564867de524786e58a65a846864cbe2137b.
- Sources: merged PR #365 (merge 81592b3a598eab8dd48543e2d6e076d0e6f9b688, head e7ab2939); docs/charter/*; scripts/build_charter_pdf.py; scripts/check_charter_pdf.py; docs/README.md; issue #275 (closed historically).

## 1. Delivery / identity checks (independent local verification)

| Item | Verified value | Result |
|---|---|---|
| Reviewed PDF | docs/charter/BDRE_Charter_V2.0.1_reviewed_2026-12-18.pdf; 2,048,168 bytes; SHA-256 b358d38a3e320548b1bd5aa7980243afba7d245be304a985970e4b93a9ff0f73 | PASS (hash/size match PR #365 body and publication JSON) |
| Reviewed source | docs/charter/BDRE_Charter_V2.0.1_source.md; SHA-256 bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67 | PASS (matches publication JSON) |
| Publication provenance | docs/charter/publication-2026-12-18.json: source/pdf hashes+size; pages 61; headings 137; toc_entries 137; missing_heading_pages []; blank_pages []; mermaid 3; formulas 2; tools; commands; qa | PASS (fields consistent with PDF/source and QA record) |
| QA record | docs/charter/publication-qa-2026-12-18.md: initial 64-page export defects (b0f7cfb8..., superseded), fixes, final content-consistency QA pass 0 anomalies, 137/137 headings, 23/23 references, 17/17 §16.1 items, Type3 0, 61 pages, targeted visual checks | PASS (recorded and consistent with checker result) |
| Independent checker | /tmp/charter-venv/bin/python scripts/check_charter_pdf.py --json -> exit 0, status pass, anomaly_count 0, anomalies [] | PASS; limitations field has notes (below) |
| Links/index | docs/charter/README.md, CHANGELOG.md, crosswalk.md, docs/README.md link reviewed publication/provenance/QA; docs link checker on current branch passes | PASS |
| Version/authority | Approved 73-page PDF baseline (SHA-256 3621c5ee...) remains historical not overwritten; reviewed 61-page re-typeset publication documented; V2.0.1 source/body unchanged except documented non-semantic F10 cleanup (ten roadmap tags -> [INT-06], utm_source removal); crosswalk R1-R9/F1-F10 and ADR-0012/F2 follow-ups retained | PASS with re-typeset limitation |
| References/standards | in-toto Attestation Framework v1.2 and SLSA Provenance v1.2 references present; 23/23 references per QA; local reference links resolved by docs link checker | PASS locally; external URLs not fetched in this audit |

## 2. Notes / minor residual

1. Checker limitations text still contains generic/stale wording ("PDF embeds CJK glyphs as Type 3 fonts...", "page-60 headings required prefix matching..."), while the final QA record and checker's own pass/anomaly_count=0 report Type3=0 and fixed page-57 headings. This is a documentation consistency defect in the checker's limitations output, not a publication/P0 correctness failure. Follow-up: update checker limitations to match the final reviewed publication (small module:infra change; not required for M1 to receipt the reviewed publication).
2. Re-typeset 61-page PDF vs 73-page approved baseline changes pagination/fonts; all sections/137 headings/3 diagrams/2 formulas/§16.1 preserved; visual QA was targeted, not a fresh full contact-sheet review.
3. External reference URLs were not fetched; QA counts from the publication record. M1/owner publication acceptance remains required.

## 3. Status split

| Status | Value |
|---|---|
| PUBLICATION_DELIVERY | MERGED (#365, merge 81592b3a59) |
| PUBLICATION_EVIDENCE_AUDIT | COMPLETED_WITH_NOTES (PASS for delivery/identity/provenance/QA/link integrity; checker-limitation note to clean up) |
| P0_SCOPE_ACCEPTANCE | PENDING_M1_D4 (does #275 publication acceptance belong to P0 completion; M1 decision) |

No code/PDF/source changes in this audit; #275 is not declared P0-closed by merge or by this audit. P0 remains OPEN.


## 4. Checker limitations cleanup follow-up (#394)
- Follow-up PR #394 (module:infra; head 9e810da8) updates scripts/check_charter_pdf.py limitations to match the final reviewed publication: 0 Type3/Type0 STHeiti, page-57 historical defects fixed/137 exact matches, and removes the stale 'no PR was opened, approved or merged' claim (replaced by M1/owner publication acceptance has not been recorded; checker does not establish governance approval, publication acceptance, or release authorization). It adds tests/scripts/test_check_charter_pdf_limitations.py guarding those facts and the frozen PDF/source SHA-256. PDF/source/publication JSON are unchanged; no PDF regeneration. #394 was approved by M1 (@leesirleesirlee-star) and merged 2026-12-18T17:17:35Z (merge 8b02c8cf4b); checker limitations cleanup is RESOLVED on main. PUBLICATION_EVIDENCE_AUDIT remains COMPLETED (notes resolved); P0_SCOPE_ACCEPTANCE remains PENDING_FORMAL_M1_D4.


## 5. Post-merge re-verification 2026-12-19
- On current main 7fce8673 (after #394 merge): PDF SHA-256 still b358d38a3e320548b1bd5aa7980243afba7d245be304a985970e4b93a9ff0f73; source SHA-256 still bd1168a980d2030c504a56e909a3b83cb0ef72c7ef65df8b8cd70346bbe53f67; no PDF/source change from checker cleanup (#394 merged 8b02c8cf4b; only scripts/check_charter_pdf.py + test). Publication delivery/audit remain MERGED/COMPLETED; P0 scope acceptance PENDING_FORMAL_M1_D4; not P0-closed.
