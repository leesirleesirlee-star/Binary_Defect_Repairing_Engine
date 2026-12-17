# Analysis tests

Owner: M4. Decode known bytes, check the view's facts and assert the serialized
view and prompt contain no source path, source line or key.

P1-1 (#300): `test_capability_support.py` covers fail-closed capability-profile
matching, strict complete-request and dependency-snapshot validation,
selection/ambiguity, registry loading, stale/blocked/experimental/analysis-only/
unsupported handling and support-matrix rows. `test_capability_view.py` covers
the persisted CapabilityListViewV1 producer: reference-time normalization,
required complete dependency snapshots, support-matrix parity, no SUPPORTED
rows, expiry/dependency-drift handling, atomic deterministic writes and CLI
success/failure paths.
matching, request validation, selection/ambiguity, registry loading, stale/
blocked/experimental/analysis-only/unsupported handling and support-matrix rows.
P1-2 (#310): `test_elf_facts.py` covers synthetic ET_EXEC/PIE/stripped/WX ELF
facts, the real frozen fixture, hash binding, resource limits and fail-closed
error codes.
`test_elf_symbols.py` covers symtab/dynsym parsing, defined/undefined/local/
global/weak symbols, function listing, stripped/no-table behavior, real fixture
hash binding and fail-closed symbol error codes.
`test_binary_facts.py` covers unified fact aggregation across ELF/symbol/ABI/
relocation/boundary/site extractors, nested parity, summary/confidence fields,
deterministic hash binding and fail-closed errors.
`test_abi_facts.py` covers x86-64 System V ABI inference from ELF identity,
platform mapping, unsupported format/machine/OS and missing-identity fail-closed
errors.
`test_function_boundaries.py` covers symbol-derived boundaries, containment,
duplicate/overlap/zero-size/unresolved audits and fail-closed extraction.
`test_site_facts.py` covers call/branch/load/store/return classification,
indirect call targets, partial decode reporting, limits/fail-closed errors and
real fixture hash binding.
`test_elf_relocations.py` covers RELA/REL parsing, type names/addends/symbol
indexes, dynamic relocation counts, real fixture hash binding and fail-closed
relocation error codes.
`test_disasm_boundaries.py` covers heuristic disassembly function-start candidates
(entry/direct-call targets, estimated ends, determinism, no path leakage and
fail-closed refusal paths).
`test_cfg_facts.py` covers bounded heuristic per-candidate CFGs (blocks, edges,
call/external/unresolved successors, determinism, limits and fail-closed paths).
`test_binary_fact_acceptance.py` covers P1-2 acceptance invariants: per-group
provenance/source binding, canonical reproducibility, UNKNOWN/NOT_PRESENT/
UNSUPPORTED distinctions, partial-decode openness, source-mismatch fail-closed
handling and non-authorization of descriptive facts.
