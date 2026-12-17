# P1-2 BinaryFactSet acceptance matrix and invariants

Issue #310. This is the acceptance companion to [binary-facts.md](binary-facts.md).
It defines what the P1-2 analysis stack must prove before it is treated as
accepted facts infrastructure. It does not claim a repair, verification,
capability or generalisation result.

## Acceptance matrix

| Capability | Required focus | Important failure boundaries |
|---|---|---|
| ELF facts (#311) | ELF64, x86-64, ET_EXEC/PIE/stripped, program/section facts | truncated/corrupt input, unknown type/machine/class/endian |
| Symbols (#312) | static/dynamic symbol tables, names, addresses, binding/visibility | no symbol table, duplicate symbols, invalid string table |
| Unified BinaryFactSet (#314) | unified object, hash binding, source/provenance, summary consistency | missing or contradictory nested facts |
| ABI facts (#315) | x86-64 SysV ABI facts and their identity-only basis | must not infer ABI from insufficient evidence |
| Function boundaries (#316) | defined function symbols and executable ranges | stripped binaries, overlapping/zero-sized/uncertain boundaries |
| Instruction site facts (#317) | call/branch/load/store instruction positions | indirect control flow, undecodable bytes, cross-boundary instructions |
| Relocations (#313) | relocation type/offset/symbol/addend and counts | unknown relocation type, invalid offset/link/symbol table |
| Final aggregation (#318) | relocations, boundaries, sites, candidates and bounded CFG in one source-bound set | source mismatch, duplicate/missing references, provenance-free facts |

## Global invariants

### 1. Provenance for every fact group

- The top-level source binds kind, SHA-256 and byte length of the exact input
  bytes. Every nested fact group must carry the same source, except ABI facts,
  which carry source_identity derived from the bound ELF identity.
- Each nested group carries its own schema_version and extractor name; direct
  extractors and derived/aggregated facts are distinguishable by extractor
  and schema_version (for example ElfFactsExtractorV1 vs AbiInferenceV1 vs
  BinaryFactAggregatorV1).
- Instruction site facts carry pinned tool_versions (capstone/decoder) and
  per-instruction address, bytes, mnemonic and categorized sites; relocation
  entries carry offsets, types, symbol indices and addends; function boundary
  records carry source/value/section/segment metadata.
- Facts never include local source paths or fixture paths in serialized output.

### 2. UNKNOWN vs NOT_PRESENT vs UNSUPPORTED

These states are distinct and must not be collapsed:

- UNKNOWN: current evidence is insufficient to decide. Expressed by
  confidence "unknown", nullable fields such as stripped = null when no section
  table exists, complete = false for partial decoding, or heuristic/unknown
  completeness. Absence of evidence must not be reported as a negative fact;
  in particular a stripped binary's empty symbol list must not be read as
  "no functions exist".
- NOT_PRESENT: parsing succeeded and explicitly reports absence through
  presence flags/counts, for example symbol_table_present = false with a
  parsed section table, stripped = true derived from absence of .symtab, or an
  empty relocation table list when the parsed section table has no relocation
  sections. NOT_PRESENT is still never a claim that no functions or call sites
  exist beyond what was checked.
- UNSUPPORTED: the parser explicitly refuses the input or feature with a
  fail-closed error code (for example elf_unsupported_class,
  elf_unsupported_endian, elf_unsupported_machine, elf_unsupported_type,
  abi_unsupported_format, abi_unsupported_machine, abi_unsupported_os). It is
  never silently converted into an empty fact list.

### 3. Reproducibility

For the same input bytes, parser versions and configuration, extraction must
produce the same fact content and canonical JSON bytes/hash. Tests run
extraction repeatedly (and via bytes vs file) and compare exact results; no
set iteration order, path leak or environment-dependent value may change the
facts.

### 4. Descriptive facts are not repair authorization

Analysis facts are descriptive only. A site fact marks a parsed call/branch/
load/store instruction, not a safe patch location. No fact set contains
allowed-edit grants, patch permission, verdicts or SUPPORTED flags. The
frozen Contract, original binary, allowed-edit rules and independent
verification remain the only authority for what may be modified; heuristic
candidates/CFG facts make no completeness or precision claim.

## Current implementation status

- Provenance: implemented per fact group (source binding, schema_version,
  extractor; tool_versions for site facts; identity for ABI).
- Tri-state vocabulary: implemented through confidence/nullable fields,
  presence flags/counts and fail-closed error codes; see the mapping above.
- Reproducibility: implemented and tested by repeated extraction and canonical
  JSON equality.
- Non-authorization: implemented (descriptive schemas; no authorization or
  verdict fields) and stated in this document and binary-facts.md.
- Remaining boundaries: no external toolchain adapters, no recursive-descent/
  indirect-call CFG completeness, no semantic/dataflow/defect inference and no
  independent verification of candidate binaries; these remain future work.
