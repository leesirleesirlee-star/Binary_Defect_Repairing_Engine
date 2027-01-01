# Round-48 W1–W3 Decision Packages — published for M1 exact-byte review (P0-03)

**Version / Date (SGT+UTC):** v1.1 (lint-safe publication layout; artifacts unchanged) · 2027-01-01 21:54 SGT / 2027-01-01 13:54 UTC
**Baseline main:** `a902564e6c3d5536437787cb512ba89debed6eac` (#495 merged; main CI test success / modules skipped NOT PASS)
**Publication branch:** `docs/round48-decision-packages` (docs-only; no merge; no acceptance; no code)
**Revision:** v1.1 only renames two published script copies from `.py` to `.py.txt` so repo-wide `ruff check .` does not lint docs, and updates README/PACKAGE_INDEX/SHA256SUMS/REVISION_NOTES; artifact bytes/hashes are unchanged. Old head a0301b91583d00c25e233bc18d59b6d77706ba6e / old SHA256SUMS e05f29e4... remain in git history and REVISION_NOTES.md.
**Status:** **PUBLICATION ONLY — DECISION PACKAGES SUBMITTED / WAITING_FOR_AUTHORIZATION; PROPOSED / PENDING M1 FORMAL DECISION; NOT ACCEPTED, NOT IMPLEMENTED, NOT MERGED.**
**Related:** references #287; Round-48 sources under root and round-2027-01-01-c/d; no acceptance/merge/no code.

## 1. Purpose and boundaries

This directory publishes the Round-48 W1/W2/W3 decision packages **byte-for-byte** for M1 exact-byte review and formal decision. Every copied artifact is byte-identical to its original source (`cmp` verified) and hashed in `SHA256SUMS`; no source was reconstructed, rewritten, reformatted, or modified. **This is a docs-only publication PR: no repository code, tests, schemas, interfaces, governance, CI or configuration changed; no merge; no self-approval; no acceptance/implementation/completion claim; D-03 remains EXPIRED and is not relied on.**

- **W1 (Contract v1.2 freeze decision package):** `PROPOSED / PENDING M1 exact-version formal decision`; v1.2 candidate (not accepted/implemented/production validated); 67/67 scored **model-only** selftest + registry auxiliary gate + consistency PASS auxiliary; adversarial review; seven formal M1 questions Q1–Q7; R1–R6 open; v1.1 historical.
- **W2 (Evidence-interface dependency/resource decision package):** `DECISION PACKAGE ONLY — NO DEVELOPMENT; OVERALL BLOCKED_EXTERNAL_DEPENDENCY + BLOCKED_AUTHORIZATION`; all five gates lack required external resources and/or written authority; M1/Owner/M4/security decisions Q1–Q17; no implementation until resources exist; no gate acceptance; Probe v3 normal remains exit 2 BLOCKED/NOT_COMPLETED; 37/37 selftest synthetic only.
- **W3 (R1–R6 individual admission decision package):** `AWAITING_M1_DECISION — all R1–R6; none AUTHORIZED; no implementation`; M1 alone selects exactly one of five outcomes per residual (AUTHORIZED_TO_IMPLEMENT / RETURN_FOR_REVISION / BLOCKED_EXTERNAL_DEPENDENCY / POLICY_DECISION_PENDING / BLOCKED_AUTHORIZATION); M2 recommendations non-binding; R1–R6 OPEN.

## 1.1 Lint-safe publication layout (revision v1.1; bytes unchanged)

- Two published script artifacts are stored as **`contract_model_selftest_v1_2.py.txt`** and **`contract_consistency_check_v1_2.py.txt`** (byte-identical to the original `.py` scripts). This is a publication-file-extension change only: the repo-wide `ruff check .` in CI lints `.py` files under docs/ and otherwise fails before pytest; the `.txt` copies are not linted.
- **Original script bytes are preserved exactly:** contract_model_selftest_v1_2.py = fafb269476abd6e91c1d750c6212675f9b0d60c86aa5ff17ba180e017d89082e; contract_consistency_check_v1_2.py = 469bbf720a9898fb3c31a4e1af43a77cce6fa7e43ab928475e25c7f15b8ef186. These hashes are unchanged from the original artifacts.
- **They are text-evidence copies, not the current execution entrypoint.** If M1 wants to run them, run the original executable paths from the repository root / original round directories, not from these renamed docs copies (the scripts refer to sibling `contract_model_selftest_v1_2.py` internally). No execution success is inferred from the docs copies.
- No contract content, decision bytes, original MD/JSON artifacts, governance, CI, Ruff config, or lint exclusion was changed. Original W1/W2/W3 artifact files and their hashes are untouched; only publication metadata/README/PACKAGE_INDEX/SHA256SUMS (and these two file extensions) changed.

## 2. How M1 requests / records formal decisions (separate from ordinary discussion comments)

Ordinary issue/PR comments, reactions, CI green, merged code, selftest/consistency results, docs, silence or M2 statements are **not** formal acceptance. M1 records formal written decisions in a traceable M1 decision record (e.g., on #287 or a linked decision record/file) referencing **exact artifact hashes** and exact main base:

1. **W1:** one exact-version formal freeze decision using the decision-record template in `ROUND48_CONTRACT_V12_FREEZE_DECISION_PACKAGE.md` (§6), answering Q1–Q7 (accept v1.2 as implementation spec; clauses needing change; R4 18 cells/six questions; R5 mechanism; R6 EXTEND_REUSE_EXISTING_7KEY vs REPLACE_WITH_MIGRATION + compatibility/drift signoff; R1–R3 authoritative sources ownership; 12 reserved codes retain/remove) binding the v1.2 MD/JSON/selftest/consistency/adversarial-review SHA-256 values. Any changed file requires a new version+SHA+re-review.
2. **W2:** written answers to Q1–Q17 in the W2 package, naming accountable owners/resources for the five external gates (external trust root/keys/custody; approval-purpose key registry + signed M1/Owner decisions + independent collector; independent verifier/collector trust domains; real transport instrumentation + D10 provider execution authorization; 8-domain snapshot/digest/diff producer + independent snapshot authority + E2E/14 negatives); no implementation until resources exist and a separate future authorization is recorded.
3. **W3:** one written M1 admission decision **per residual R1–R6**, using exactly one of the five outcomes; for AUTHORIZED_TO_IMPLEMENT, bind exact contract version+SHA, main base, files/modules/tests/docs scope, independent reviewer, exact-head CI, conditions/exclusions/expiry; implementation only after that written record and in order R1 → R3 → R2 → R6 → R5 → R4; no implied approval for other residuals.
4. **General:** decisions must be exact-version, dated UTC+SGT, signed/attributed to M1 (Owner/M4 where their authority is required), linked to these hashes and baseline; discussion comments are evidence only; M2 will not self-approve/merge/implement before formal decisions; formal decisions do not revive D-03 and do not substitute for Owner/M4 authorization.

## 3. File index (W1/W2/W3, original paths, full SHA-256)

### W1 — Contract v1.2 formal freeze decision package (PROPOSED / PENDING M1)
| # | File | SHA-256 | Original source path | Role / status |
|---|---|---|---|---|
| 1 | `ROUND48_CONTRACT_V12_FREEZE_DECISION_PACKAGE.md` | d498e654d89d34372ccb0f8a28176d2cfd0f0494957ddf118a225d55c9013ec4 | root: ROUND48_CONTRACT_V12_FREEZE_DECISION_PACKAGE.md (identical copy at round-2027-01-01-d/) | W1 formal freeze decision package (v1.2 PROPOSED; Q1-Q7; decision template) |
| 2 | `contract_v12_freeze_decision_package.json` | a5d53228d6e8940c30fea2d87d8e6c582843648c1ae6d1126d6da64758c1a471 | round-2027-01-01-d/contract_v12_freeze_decision_package.json | W1 machine manifest/index |
| 3 | `ROUND47_MEMORY_LIFECYCLE_CONTRACT.md` | a16cb275ee0fd3eb7af4efafa2f24b654c94f8ae6217e9cb73d5f11fad61ce55 | root: ROUND47_MEMORY_LIFECYCLE_CONTRACT.md (identical copy at round-2027-01-01-c/) | Contract v1.2 candidate MD (PROPOSED; not accepted/implemented) |
| 4 | `memory_lifecycle_contract_v1_2.json` | 3c9a8bcf68bea20f9c8ad4807ddc6e612f5f1ce67c030272fe12d67b4635aa90 | root: memory_lifecycle_contract_v1_2.json (identical copy at round-2027-01-01-c/) | Contract v1.2 candidate JSON (PROPOSED) |
| 5 | `contract_model_selftest_v1_2.py.txt` | fafb269476abd6e91c1d750c6212675f9b0d60c86aa5ff17ba180e017d89082e | root: contract_model_selftest_v1_2.py (identical copy at round-2027-01-01-c/; published copy renamed .py.txt, bytes identical) | model-only selftest (67/67 scored; registry auxiliary; NOT production validation) |
| 6 | `contract_consistency_check_v1_2.py.txt` | 469bbf720a9898fb3c31a4e1af43a77cce6fa7e43ab928475e25c7f15b8ef186 | root: contract_consistency_check_v1_2.py (identical copy at round-2027-01-01-c/; published copy renamed .py.txt, bytes identical) | MD-vs-JSON consistency checker (PASS auxiliary; unscored; NOT production validation) |
| 7 | `ROUND47_CONTRACT_ADVERSARIAL_REVIEW.md` | 7d0ba33700b27c2db6d9e3756baee1a410503d1e260c49edb52ba56fd6a83f57 | root: ROUND47_CONTRACT_ADVERSARIAL_REVIEW.md (identical copy at round-2027-01-01-c/) | adversarial review of v1.1/v1.2 candidate (not M1 acceptance) |
| 8 | `ROUND48_CLOSEOUT.md` | 7e6f35dd24a8440568f437c21fbfebe4253e67cc38590353ee90ca6933872f74 | root: ROUND48_CLOSEOUT.md (identical copy at round-2027-01-01-d/) | Round-48 closeout (W1/W2/W3 status: DECISION_PACKAGE_SUBMITTED / WAITING_FOR_AUTHORIZATION) |

### W2 — Evidence-interface dependency/resource decision package (NO DEVELOPMENT; BLOCKED_EXTERNAL_DEPENDENCY + BLOCKED_AUTHORIZATION)
| # | File | SHA-256 | Original source path | Role / status |
|---|---|---|---|---|
| 1 | `ROUND48_EVIDENCE_INTERFACE_DEPENDENCY_DECISION_PACKAGE.md` | 457c6069772cee96f4716b228df3835fbe57fc0c47956f2290ed3e4ebc3f5447 | root: ROUND48_EVIDENCE_INTERFACE_DEPENDENCY_DECISION_PACKAGE.md (identical copy at round-2027-01-01-d/) | W2 evidence-interface dependency/resource decision package (Q1-Q17; no development; BLOCKED_EXTERNAL_DEPENDENCY + BLOCKED_AUTHORIZATION) |
| 2 | `evidence_interface_dependency_decision_package.json` | 3921b29fb67dc365a97a4a192676e04861114fa3de90dddb64006f12f6c3f82d | round-2027-01-01-d/evidence_interface_dependency_decision_package.json | W2 machine decision package JSON |
| 3 | `ROUND47_PROBE_V3_EVIDENCE_INTERFACE_SPECS.md` | 015b8e80b7bcdd40afe786dcae6a19a1d199382e946ca98fb900092f7fcb5953 | root: ROUND47_PROBE_V3_EVIDENCE_INTERFACE_SPECS.md (identical copy at round-2027-01-01-c/) | W2 input: Probe v3 evidence-interface specs (five gates; no field expansion) |
| 4 | `probe_v3_evidence_interface_specs.json` | b6402fc003f91f611f70b0fdcbdef83ed33e3c53e7691b773f202b5cac8dee6a | round-2027-01-01-c/probe_v3_evidence_interface_specs.json | W2 input: machine Probe v3 interface specs |

### W3 — R1–R6 individual admission decision package (AWAITING_M1_DECISION; none authorized)
| # | File | SHA-256 | Original source path | Role / status |
|---|---|---|---|---|
| 1 | `ROUND48_R1_R6_ADMISSION_DECISION_PACKAGE.md` | 36fdba4d1cd87051c75c45bdfb309a1484e446c04b6019dbf44548aa73f9f8b9 | root: ROUND48_R1_R6_ADMISSION_DECISION_PACKAGE.md (identical copy at round-2027-01-01-d/) | W3 R1-R6 individual admission decision package (AWAITING_M1_DECISION; five outcomes; none authorized) |
| 2 | `r1_r6_admission_decision_package.json` | 4a6ef09a718228f7d5582468e8ca41c1386ac43b07e6cccd5a50cd6a107dbf18 | round-2027-01-01-d/r1_r6_admission_decision_package.json | W3 machine admission decision package JSON |
| 3 | `ROUND47_R1_R6_ADMISSION_CHECKLISTS.md` | ca7fd052d3e3d6c11ccc33d7e1d7ced8fe4dfde70d67a46e1168755b90b5774d | root: ROUND47_R1_R6_ADMISSION_CHECKLISTS.md (identical copy at round-2027-01-01-c/) | W3 input: R1-R6 admission checklists (PREPARED/BLOCKED; none READY) |
| 4 | `r1_r6_admission_checklists.json` | 2dbd5092cb76e742ce23d3e50ab8f087763c337ec28782d0205c842de47ed877 | round-2027-01-01-c/r1_r6_admission_checklists.json | W3 input: machine R1-R6 admission checklists (any_ready=false) |

**Additional docs in this directory:** `README.md` (this index), `PACKAGE_INDEX.json` (machine-readable index), `SHA256SUMS` (exact SHA-256 of every file in this directory except `SHA256SUMS` itself, generated from the copies), `REVISION_NOTES.md` (v1.0→v1.1 publication layout history). `SHA256SUMS` covers `README.md`, `PACKAGE_INDEX.json`, `REVISION_NOTES.md`, and all 16 W1/W2/W3 artifacts; the SHA-256 of `SHA256SUMS` itself is reported in the PR body/final report (a checksum file cannot include its own hash).

## 4. Verification

- Every W1/W2/W3 artifact was copied byte-for-byte from its original source and checked with `cmp`; all 16 matched; no source or byte was changed. v1.1 verified both script copies have the same SHA-256 as their original `.py` and that `ruff check .` no longer sees them as Python.
- From this directory run: `shasum -a 256 -c SHA256SUMS` (macOS) or `sha256sum -c SHA256SUMS` (Linux); all files must report OK.
- `SHA256SUMS` was generated from the copied files in this directory; source/copy hashes agree for every artifact. The two `.py.txt` paths carry the original `.py` hashes.
- No code/tests/schemas/interfaces/governance/CI/Ruff-config changes; commit contains only files under `docs/round48-decision-packages/`; no merge; no acceptance claim.

## 5. Nonclaims

Publication only; docs-only PR; **no merge/acceptance/approval/completion claim; no code/interface/schema/test/governance change; no D-03 reliance**; W1 contract v1.2 PROPOSED/PENDING M1 formal decision (not accepted/implemented/production validated); W2 no development/blocked external dependencies + authorization; W3 all R1–R6 AWAITING_M1_DECISION/none authorized; no M1 replies; no Owner/M4 written approval; D-03 EXPIRED archived; #503 waiting M1 review; #484 waiting M1 decision/local not pushed; #495 merged R1–R6 open; #501 BLOCKED_ON_484; #510/#485/#493 old REQUEST_CHANGES; #511/#488/#494 locked; no Phase-2/3/4/5 completion, Operational Runner, V2 READY, four-arm, clean Guest PASS, production Trust Root/Release/Verified/Operational/Goal-complete claim.
