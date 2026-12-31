# P1-2 Binary Fact Stack - Independent Regression Audit

**Status: DRAFT audit (docs-only). No implementation or contract changes are included in this PR. Findings are recorded for a separate minimal fix PR.**

- Audit date: 2026-12-18 (Asia/Singapore).
- Scope: P1-2 binary fact stack PRs #311-#318 (open, stacked) plus the test-only PR #351 stacked on the same tip. Audited code tip: p1/unified-facts-all c7dd9ffaaffd20301d8072cb55cb064feeaaae5f (PR #318 head). origin/main baseline: db8c259dc290b633748c03aa71d0be6d4df63836.
- No code/capability data was mutated; no repair/verification claim is made; this audit does not wire facts into repair or verifier paths.

## 1. Baseline: PR stack state (NOT merged)

The P1-2 PRs are open and NOT merged; none of the heads/merge commits is an ancestor of origin/main db8c259 (checked with git merge-base --is-ancestor; all false). The stack is out-of-order by PR number; actual dependency chain is:

| PR | Head | Base branch@head | Title |
|---|---|---|---|
| #311 | 987f1a0244ae1304d446d2510e664a3d303eb460 | main@db8c259 | deterministic ELF64 header/program/section facts |
| #312 | c7f21730d4fda8b35a53d11b11558250d3d8130f | p1/binary-facts@987f1a02 | ELF64 symbol facts |
| #314 | 41614a3dc016c1766d42ad39b5b10cf0057f1f05 | p1/elf-symbols@c7f21730 | unified ELF64 BinaryFactSetV1 |
| #315 | 22908d4b038fa3c9ebb6580a9c20b7d17dd01b81 | p1/unified-binary-facts@41614a3d | x86-64 ABI facts |
| #316 | 88eb019fa1114e1c3bf78de3af7208a5a1a2caa1 | p1/abi-facts@22908d4b | symbol-derived function boundaries |
| #317 | 7e3a43ce810805380daeae8ddd2dee59abc7f641 | p1/function-boundaries@88eb019f | instruction site facts |
| #313 | ad6bc0803ca0466f0e3c67851c14aa8b506f317f | p1/site-facts@7e3a43ce | ELF64 relocation facts |
| #318 | c7dd9ffaaffd20301d8072cb55cb064feeaaae5f | p1/elf-relocations@ad6bc080 | unified BinaryFactSetV1 aggregation (incl. disasm candidates/CFG) |
| #351 | 2405a40a70d6e3ecfdc64b30bd44f437ad024c0f | p1/unified-facts-all@c7dd9ffa | test-only PR stacked on the tip |

At capture all listed heads had latest CI modules/test success (GitHub check-runs; refresh at final approval). Because the stack is unmerged, this audit is a pre-merge review of the open stack, not a merged-main acceptance; final merge/current-head CI/review remain required. Historical CI is not used as current evidence; tests below were re-run on the audited tip.

## 2. Independent verification run on audited tip c7dd9ff

Command:
    /tmp/bdre-venv/bin/python -m pytest -q -o addopts='' \
      tests/analysis/test_elf_facts.py tests/analysis/test_elf_symbols.py \
      tests/analysis/test_elf_relocations.py tests/analysis/test_abi_facts.py \
      tests/analysis/test_function_boundaries.py tests/analysis/test_site_facts.py \
      tests/analysis/test_disasm_boundaries.py tests/analysis/test_cfg_facts.py \
      tests/analysis/test_binary_facts.py tests/jobs/test_elf_facts.py
Result: 37 passed, 1 warning (FastAPI deprecation) in 0.66s.

Command:
    /tmp/bdre-venv/bin/ruff check pipeline/analyze/{elf_facts,elf_symbols,elf_relocations,abi_facts,function_boundaries,site_facts,disasm_boundaries,cfg_facts,binary_facts}.py
Result: All checks passed!

Probe: extract_binary_facts(fixtures/stack-overflow-01/vuln.elf) -> nested keys: elf, symbols, abi, relocations, function_boundaries, sites, function_candidates, function_cfgs; sites.tool_versions = {"capstone": "5.0.7", "decoder_profile": "x86-64-linear-sweep-v1"}; function_candidates.tool_versions -> absent; function_cfgs.tool_versions -> absent.

## 3. Audit area results

### B1. Fact provenance - PASS

- Every standalone extractor returns a hash-bound source object (kind=elf_bytes, sha256 of input bytes, byte_length; no path/filename):
  - pipeline/analyze/elf_facts.py:260-267; elf_symbols.py:153-160; elf_relocations.py:167-176; function_boundaries.py:136-139; site_facts.py:210-216; disasm_boundaries.py:207-211; cfg_facts.py:253-257; binary_facts.py:92-97.
- binary_facts.py:74 rejects nested fact-source differences with binary_facts_source_mismatch; nested facts are the identical extractor outputs (tests/analysis/test_binary_facts.py::test_unified_facts_aggregate_nested_results compares each nested value to the standalone extractor output).
- No fixture path is embedded: tests assert "fixtures/"/"vuln.elf"/"stack-overflow-01" absent from dumps (test_elf_facts.py::test_real_fixture_facts_are_hash_bound_and_deterministic, test_disasm_boundaries.py::test_fixture_candidates_are_deterministic_and_heuristic, etc.).
Result: PASS.

### B2. Reproducibility - PASS for deterministic extraction; version gap recorded in B4

- Determinism tests re-call extractors and compare full results: test_elf_facts::test_real_fixture_facts_are_hash_bound_and_deterministic, test_elf_symbols::test_real_fixture_symbols_are_hash_bound_and_deterministic, test_elf_relocations::test_real_fixture_relocations_are_hash_bound, test_function_boundaries::test_real_fixture_boundaries_are_hash_bound_and_deterministic, test_site_facts::test_real_fixture_site_facts_are_hash_bound, test_disasm_boundaries::test_fixture_candidates_are_deterministic_and_heuristic, test_cfg_facts::test_fixture_cfg_facts_are_bounded_and_deterministic, test_binary_facts::test_unified_facts_aggregate_nested_results.
- Sorting is deterministic for candidates/functions/relocations/tables; decoder inputs are bounded by explicit limits (max_bytes/instructions/relocations/symbols) and fail-closed errors.
- capstone is declared as capstone>=5.0,<6 in requirements.txt (not exact patch pin); site_facts records actual capstone version 5.0.7; candidates/CFG lacked that binding -> see B4/P1-2-1.
Result: PASS for extraction determinism; version recording gap tracked as P1-2-1.

### B3. Unknown semantics (UNKNOWN / NOT_PRESENT / UNSUPPORTED) - PASS with observation O1

- UNKNOWN is represented explicitly where parsing cannot establish a fact: elf_facts stripped=None and confidence stripped/section_headers=unknown when no section table; elf_symbols/elf_relocations/function_boundaries confidence unknown and empty tables/lists when symbol/relocation tables are absent; disasm/cfg candidate_completeness/cfg_completeness=unknown and heuristic confidence; site_facts decode complete=false/uncovered_bytes and partial/unknown confidence; ABI unsupported platform raises abi_unsupported_* (not guessed).
- NOT_PRESENT is represented by empty tables/lists plus confidence unknown and boolean flags (e.g. elf_symbols symbol_table_present=false; elf_relocations empty tables/counts; elf_facts has_symtab/has_dynsym/etc.) and explicit limitations ("absence of symbols is not proof that no functions exist").
- UNSUPPORTED is a fail-closed error/limit outcome: ElfFactsError/AbiInferenceError/site_facts_too_many_instructions etc. for unsupported/malformed inputs; unsupported classes are not coerced into facts.
- Tests: test_elf_facts::test_malformed_and_unsupported_inputs_fail_closed, ::test_et_exec_and_pie_stripped_facts, ::test_wx_segment_detection; test_elf_symbols::test_stripped_binary_without_symbol_tables, ::test_symbol_extraction_errors_fail_closed; test_elf_relocations::test_relocation_errors_fail_closed; test_abi_facts::test_abi_inference_fails_closed; test_function_boundaries::test_boundary_extraction_fail_closed; test_site_facts::test_partial_decode_is_reported_not_guessed, ::test_site_facts_errors_and_limit; test_disasm_boundaries::test_candidate_extraction_refusals_fail_closed; test_cfg_facts::test_cfg_facts_refusals_and_limits; test_binary_facts::test_unified_facts_fail_closed_and_bound.
- O1 (observation, not a demonstrated wrong conclusion): there is no single explicit tri-state enum field (UNKNOWN/NOT_PRESENT/UNSUPPORTED) across the fact documents; states are conveyed by null/empty values + confidence + limitations + fail-closed errors. Standalone symbol/relocation facts with no tables do not by themselves distinguish "no section table/unknown" from "section table present but table absent"; the context is in nested elf facts (section_table_present) in BinaryFactSetV1. This is documented and no current production consumer infers repair/verification from it, but a future schema version could add an explicit state field to remove ambiguity.
Result: PASS; O1 documented.

### B4. Version binding - DEFECT P1-2-1 (separate minimal fix PR)

Evidence:
- site_facts.py:210-214 binds tool_versions {"capstone": actual capstone.__version__, "decoder_profile": "x86-64-linear-sweep-v1"}.
- disasm_boundaries.py:207-211 and cfg_facts.py:253-257 use capstone (CS_ARCH_X86/CS_MODE_64/Cs) but their output contains only schema_version/extractor, no tool_versions or capstone version.
- Probe on audited tip: facts.sites.tool_versions = {"capstone":"5.0.7","decoder_profile":"x86-64-linear-sweep-v1"}; facts.function_candidates.tool_versions absent; facts.function_cfgs.tool_versions absent.
- Impact: function candidate/CFG facts cannot be tied to the decoder version that produced them; reproducibility/version binding is incomplete for these capstone-derived facts, and the unified BinaryFactSetV1 inherits the gap in those nested facts. Pure-Python extractors bind rule versions via extractor constants (e.g. ElfFactsExtractorV1/SymbolFactsExtractorV1/BinaryFactAggregatorV1) and schema_version; no external tool version field is applicable to them.
- Proposed minimal fix (separate module:analysis PR, not in this audit PR): record tool_versions (actual capstone version + decoder_profile) in extract_function_candidates and extract_function_cfgs outputs, matching site_facts; assert in tests and in test_binary_facts nested comparisons; re-run fact suite.
Result: DEFECT P1-2-1.

### B5. Repair authority - PASS

- New P1-2 fact modules are not imported by repair, verify, Jobs, app or other production consumers (grep for imports of elf_facts/elf_symbols/elf_relocations/binary_facts/abi_facts/function_boundaries/site_facts/disasm_boundaries/cfg_facts outside pipeline/analyze and tests returned none).
- Facts are descriptive static documents only; no field grants repair permission, scoring/verdict, or apply authorization. Existing repair capability gate/approval paths are unchanged; BinaryFactSetV1 is not consumed as an authority. Tests are analysis-only.
Result: PASS.

### B6. Verifier independence - PASS

- No verifier module imports the new P1-2 fact extractors; pipeline/verify/two_proof_gate and OutcomeV2/EvidenceBundle paths are unchanged by this stack. Facts are not used as proofs, verdicts or verifier inputs; independent verifier remains the sole source of verification claims.
- Docs/analysis/binary-facts.md states facts complement the P1-1 capability registry and never claim support/verification.
Result: PASS.

## 4. Summary

| Area | Result |
|---|---|
| B1 fact provenance (source hash/length, no paths, nested source consistency) | PASS |
| B2 reproducibility (deterministic extraction; capstone range) | PASS; version gap -> P1-2-1 |
| B3 UNKNOWN / NOT_PRESENT / UNSUPPORTED semantics | PASS; O1 observation on no explicit tri-state enum |
| B4 version binding (tool/rule versions recorded) | DEFECT P1-2-1: capstone-based candidates/CFG lack tool_versions |
| B5 repair authority | PASS (facts not wired to repair/apply authority) |
| B6 verifier independence | PASS (facts not wired to verifier) |

## 5. Follow-up / limitations

- Separate minimal fix PR for P1-2-1 (module:analysis) records capstone tool_versions in disasm_boundaries/cfg_facts and tests; no fix is included in this audit PR.
- P1-2 stack #311-#318 (+ test PR #351) is unmerged; this audit is against captured open heads and must be refreshed after merge/rebase; final current-head CI/review/approval remain required.
- O1 is an observation for a future schema version, not a blocking defect; no frozen contract was changed.
- M2 does not self-approve/merge.


## Update 2026-12-19 (main 7fce8673; PRE-MERGE stack)

- This audit doc branch merged main 7fce8673 (local merge 6c6efaae); original audited tip and findings above remain historical/pre-merge.
- Stack update status: #311 (p1/binary-facts) merged main 7fce8673 and is now head 644a820cd34e093e2074fb9f2f0200c44137feb1 (base main; module:analysis checks OK; tests/analysis 158 passed; CI rerun; 0 approvals). #312/#314/#315/#316/#317/#313/#318 and #351/#377 remain on old stack bases/tips and must be rebased/merged in dependency order (#311->#312->#314->#315->#316->#317->#313->#318->#351/#377) with fresh CI/current-head approvals.
- Audit remains PRE-MERGE independent review, not merged-main acceptance; refresh after the stack is updated/merged. D1-D3 M1 decisions do not turn facts into proof or verdict; facts remain read-only context, not Repair Authority. P1-2 remains OPEN/RESEARCH.


## P1-2 stack refresh 2026-12-19 (all layers propagated from main 7fce8673)

- Refresh chain (each layer merged its refreshed upstream; base branches updated; CI rerun; old approvals are stale and must be re-requested): #311 644a820c -> #312 eb980f55 -> #314 9c566e10 -> #315 387dbe5a -> #316 47e80bb2 -> #317 337f1358 -> #313 2ad51304 -> #318 45a2055f -> #351 f38d3383; #377 2f39308e also refreshed on #318.
- Local tests/analysis results during refresh: #311 158 passed; #312 162 passed; #314 164 passed; #315 167 passed; #316 170 passed; #317 175 passed; #313 178 passed; #318 183 passed; #377 183 passed; #351 201 passed / 1 skipped (skip not counted as PASS). All check_modules/import boundaries module:analysis OK. Remote current-head CI and approvals required; previews are not acceptance.
- Audit remains PRE-MERGE; must be refreshed/rerun after the stack is approved/merged to main. Facts remain read-only context, not proof/verdict; P1-2 OPEN/RESEARCH.
