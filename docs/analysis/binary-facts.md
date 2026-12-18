# Deterministic ELF64 binary facts (P1-2, issue #310)

Owner: M4 analysis (implemented under project-owner lead direction by M2).

## Purpose

`pipeline/analyze/elf_facts.py` is the first P1-2 expansion slice: it extracts
deterministic header, program-header and section-header facts for Linux x86-64
ELF64 `ET_EXEC` and PIE `ET_DYN` binaries, including structural symbol-table
presence facts (without claiming stripping history), so analysis and capability
selection no longer depend on ad-hoc header parsing.

## API

- `extract_elf_facts(data, max_bytes=None) -> BinaryFactsV1 dict`:
  - `source`: SHA-256 and byte length of the ELF bytes (no file path);
  - `identity`: format, class, endianness, machine, ELF type, PIE flag,
    `stripped_status` (always `"unknown"`: stripping history is not proved by
    symbol-table absence), `full_symbol_table_absent` (deterministic structural
    proxy: True when a parsed section table has no `SHT_SYMTAB` section, False
    when it does, None when no section table exists), OS/ABI;
  - `header`: entry, phoff/shoff, flags, header/entry sizes and counts
    (`shnum` is the actual parsed count; `shnum_encoded` preserves the raw
    header e_shnum value, e.g. 0 when extended numbering is used);
  - `program_headers` / `load_segments` with type, R/W/X flags, offset, vaddr,
    filesz/memsz, align;
  - `section_headers` with name, type, flags, addr, offset, size, link/info,
    alignment and entry size;
  - `features`: has_interp, has_dynamic, `symtab_present`, `dynsym_present`
    (determined from section types `SHT_SYMTAB`/`SHT_DYNSYM`, not section
    names), has_debug_info, has_wx_segment, section_table_present,
    `extended_section_numbering`, static_linking;
  - `confidence`: per-fact source confidence (high/unknown);
  - `limitations`: explicit scope limits;
  - `resource_limits`: max bytes/program headers/section headers.
- `extract_elf_facts_from_file(path)`: size-checked file reader;
  missing/unreadable files raise `elf_unreadable`.

## Supported scope and fail-closed errors

Supported: ELF64, little-endian, machine x86-64, type `ET_EXEC` or `ET_DYN`
(PIE). Resource limits: 64 MiB input, 1024 program headers, 65536 sections
(SHN_LORESERVE=0xff00, 65280, is the ELF extended-numbering threshold; up to
65536 is accepted, costing about 4 MiB of the input budget).

Malformed/unsupported inputs raise `ElfFactsError` with stable codes:
`elf_too_large`, `elf_truncated`, `elf_invalid_magic`,
`elf_unsupported_class`, `elf_unsupported_endian`, `elf_unsupported_machine`,
`elf_unsupported_type`, `elf_too_many_program_headers`, `elf_too_many_sections`,
`elf_invalid_section_count`, `elf_invalid_program_header_size`, `elf_invalid_section_header_size`,
`elf_program_header_table_truncated`, `elf_section_header_table_truncated`,
`elf_segment_out_of_bounds`, `elf_invalid_shstrndx`,
`elf_invalid_section_header_zero`, `elf_invalid_extended_section_count`,
`elf_unsupported_pn_xnum`, `elf_unsupported_shn_xindex`,
`elf_section_data_truncated`, `elf_unreadable`.

## Symbol-table facts (second P1-2 slice, #312)

`pipeline/analyze/elf_symbols.py` builds on the facts extractor to parse
`SHT_SYMTAB` and `SHT_DYNSYM` tables and their linked string tables:

- `extract_elf_symbols(data, max_bytes=None, max_symbols=100000)`: returns
  `BinarySymbolsV1` with source SHA-256, `tables` (section name, kind, entry
  size, symbol count, symbols with name/value/size/binding/type/visibility/
  section/is_defined/is_function), `functions` (defined `STT_FUNC` symbols),
  `function_count`, `symbol_table_present`, confidence, limitations and
  resource limits.
- `extract_elf_symbols_from_file(path)`: unreadable files raise
  `elf_unreadable`.
- Fail-closed symbol error codes on top of the ELF facts errors:
  `elf_invalid_symbol_entry_size`, `elf_invalid_symbol_strtab`,
  `elf_invalid_symbol_name`, `elf_symbol_table_truncated`,
  `elf_too_many_symbols`.
- Stripped binaries without symbol tables return empty tables/functions and
  unknown confidence; dynamic-only symbols are reported as `dynsym` without
  being treated as complete function inventory.

## Unified binary fact set (fourth P1-2 slice #314; extended in #315/#318)

`pipeline/analyze/binary_facts.py` aggregates all P1-2 fact extractors into one
source-bound `BinaryFactSetV1` document:

- `extract_binary_facts(data, max_bytes=None, max_symbols=100000,
  max_relocations=200000, max_instructions=200000)` returns
  `schema_version=BinaryFactSetV1`, `extractor=BinaryFactAggregatorV1`,
  hash-bound `source`, `identity`, `features`, nested `facts.elf`,
  `facts.symbols`, `facts.abi`, `facts.relocations`, `facts.function_boundaries`,
  `facts.sites`, `facts.function_candidates` and `facts.function_cfgs` (identical
  to the standalone extractors), a `summary` (program/load/section/symbol-table/
  function/relocation/boundary/instruction/site/decode/function-candidate/
  disassembly-instruction/cfg-function/cfg-block/cfg-edge/cfg-instruction
  counts), per-fact `confidence` including heuristic candidate and CFG
  confidence, explicit limitations and resource limits.
- `extract_binary_facts_from_file(path, ...)`; unreadable files raise
  `elf_unreadable`; malformed/unsupported inputs fail closed with the underlying
  extractor error codes (`binary_facts_source_mismatch` guards nested source
  consistency).
- Unified facts remain static analysis facts only: no cross-function
  recursive-descent CFG, symbol recovery, reachability, defect/format-string
  semantics or dataflow; heuristic disassembly candidates are entry/direct-call
  starts with estimated ends, not exact boundaries; CFG facts are bounded
  per-candidate heuristic blocks/edges with estimated ranges and no
  completeness/precision claim; each nested fact set keeps its own
  confidence/limitations.

## ABI / calling-convention facts (fifth P1-2 slice, #315)

`pipeline/analyze/abi_facts.py` infers System V AMD64 ABI facts from ELF
identity only:

- `infer_abi(identity)` / `infer_abi_from_facts(facts)` return
  `schema_version=AbiFactsV1`, `extractor=AbiInferenceV1`, `source_identity`,
  and `abi` (name/platform, pointer size, argument/return registers, stack
  alignment/argument offsets, red zone, variadic save area, syscall registers),
  plus confidence and limitations.
- Supported platforms: x86-64 `sysv` and `gnu-linux` only. Unsupported
  format/machine/OS or missing identity raise `AbiInferenceError` codes:
  `abi_invalid_identity`, `abi_unsupported_format`, `abi_unsupported_machine`,
  `abi_unsupported_os`.
- ABI facts are inferred from identity only; they do not prove that any call
  site or function follows the convention. Unified facts include them under
  `facts.abi` and `confidence.abi`.

## Symbol-derived function boundaries (sixth P1-2 slice, #316)

`pipeline/analyze/function_boundaries.py` uses defined `STT_FUNC` symbols and
executable section/load-segment ranges to produce `FunctionBoundariesV1`:

- `extract_function_boundaries(data, max_bytes=None, max_symbols=100000)` returns
  hash-bound `source`, boundary records (name/value/size/end/binding/visibility/
  source/section/segment_index/zero_sized/resolved), counts and audits:
  `duplicate_addresses`, `overlap_candidates`, `zero_sized_count`,
  `unresolved_count`, confidence, limitations and resource limits.
- `build_function_boundaries(functions, sections, load_segments)` exposes the
  pure audit logic for testing/use on already-extracted facts.
- `extract_function_boundaries_from_file(path)`; malformed/unsupported inputs
  fail closed with underlying ELF facts/symbol error codes.
- Boundaries are symbol-derived only; stripped binaries/functions without
  symbols are not recovered, zero-sized symbols have unknown end, and overlap
  audit is vaddr-range based (not CFG/call-target analysis).

## Instruction site facts (seventh P1-2 slice, #317)

`pipeline/analyze/site_facts.py` linear-sweep disassembles executable,
file-backed `PT_LOAD` segments with the pinned capstone decoder and classifies
syntactic instruction sites:

- `extract_site_facts(data, max_bytes=None, max_instructions=200000)` returns
  `InstructionSiteFactsV1` with hash-bound source, capstone/decoder tool
  versions, per-segment decode coverage (`decoded_bytes`, `uncovered_bytes`,
  `complete`), instruction/site counts and sites with address, bytes, mnemonic,
  op_str, categories (`call`/`branch`/`return`/`load`/`store`), call/branch
  target (direct imm or indirect register/memory), memory operand access
  details, plus counts (calls, branches, returns, loads, stores, indirect calls/
  branches), confidence, limitations and resource limits.
- `extract_site_facts_from_file(path)`; ELF errors propagate; exceeding
  `max_instructions` raises `site_facts_too_many_instructions`.
- Undecodable bytes are reported via `uncovered_bytes`/`complete=false` and
  partial confidence rather than guessed. When the ELF has no executable
  file-backed `PT_LOAD` segment, `segments` is empty, `complete` is null and
  completeness confidence is `unknown` (never reported complete/high).
- Linear sweep only: no CFG, reachability, function attribution, ABI/argument
  recovery, dataflow or defect/format-string semantics; inline data may decode
  as instructions.

## Relocation-table facts (third P1-2 slice, #313)

`pipeline/analyze/elf_relocations.py` builds on the facts extractor to parse
`SHT_RELA` / `SHT_REL` sections for Linux x86-64 ELF64 ET_EXEC / PIE ET_DYN:

- `extract_elf_relocations(data, max_bytes=None, max_relocations=200000)` returns
  `BinaryRelocationsV1` with hash-bound source, per-table section/kind/target
  section/symbol table/entry size/relocation count/entries (offset, symbol index,
  x86-64 relocation type name and numeric value, addend, is_dynamic) and
  counts_by_type, aggregate relocation_count/counts_by_type/
  dynamic_relocation_count, confidence, limitations and resource limits.
- `extract_elf_relocations_from_file(path)`; unreadable files raise
  `elf_unreadable`.
- Fail-closed relocation codes on top of ELF facts errors:
  `elf_invalid_relocation_entry_size`, `elf_relocation_table_truncated`,
  `elf_too_many_relocations`, `elf_invalid_relocation_link`,
  `elf_invalid_relocation_target`, `elf_invalid_relocation_symbol`.
- No relocation tables (for example static binaries) return empty tables/counts
  with unknown confidence rather than guessing.
- Unknown relocation type numbers are preserved with their raw numeric value
  and a type such as `R_X86_64_0x...`; they are not mapped to guessed known
  semantics and must not be treated as understood or safe for rewriting. A
  repair backend that does not support such a type must refuse the
  corresponding strategy. An explicitly recorded unknown fact is not a silent
  guess and does not by itself fail the whole ELF parse.

## Boundaries and follow-up P1-2 slices

- Header/program/section/symbol, identity-derived ABI, symbol-derived function
  boundary facts, linear-sweep syntactic call/branch/load/store/return site
  facts, heuristic disassembly-based function-start candidates and bounded
  heuristic per-candidate CFG facts only; no cross-function recursive-descent
  CFG, symbol recovery, defect/format-string semantics or dataflow facts yet. No external toolchain (Ghidra, GTIRB/DDisasm, angr) is
  invoked in these slices; capstone is the pinned decoder.
- `full_symbol_table_absent` is derived only from section types (absence of
  `SHT_SYMTAB` after a parsed section table); it is not proof of stripping
  history and `stripped_status` remains `"unknown"`. Presence of `SHT_DYNSYM`
  is reported separately, and a section merely named `.symtab` with another
  type is not a symbol table in either ELF facts or symbol facts. When no
  section table is present the proxy is `None` with unknown confidence.
- ELF extended section numbering is supported within spec semantics: when the
  actual section count is at least `SHN_LORESERVE` (`0xff00`, 65280),
  `e_shnum == 0` and `e_shoff != 0`, section header 0 must be `SHT_NULL`
  (type 0), and its `sh_size` provides the actual section count, bounded by
  `MAX_SECTION_HEADERS` (65536). A non-null section header 0 fails with
  `elf_invalid_section_header_zero`; extended encoding with a count below
  `SHN_LORESERVE` fails with `elf_invalid_extended_section_count`; normal
  `e_shnum >= SHN_LORESERVE` fails with `elf_invalid_section_count` (extended
  encoding required); truncated, zero or over-limit tables fail closed. Per
  the current scope, `PN_XNUM` (`e_phnum == 0xffff`) and `SHN_XINDEX`
  (`e_shstrndx == 0xffff`) are explicitly unsupported and raise
  `elf_unsupported_pn_xnum` / `elf_unsupported_shn_xindex` instead of being
  reported as absent.
- `e_shstrndx == SHN_UNDEF (0)` is allowed even when a section table exists:
  there is no section-name string table, so all parsed section names remain
  empty; a non-zero `e_shstrndx` must still point to an `SHT_STRTAB` section.
  Extended section indices are not resolved through section header 0 here
  (`SHN_XINDEX` is explicitly unsupported).
- Tests use a synthetic ELF64 builder for positive/negative/attack cases and
  the read-only frozen fixture `fixtures/stack-overflow-01/vuln.elf` for a real
  binary; no fixture bytes or paths are embedded in returned facts.
- Further P1-2 slices: richer semantic site extraction (format/memory
  semantics), recursive-descent/indirect-call boundary recovery, external
  toolchain adapters (Ghidra/GTIRB/angr) and multi-compiler validation.
- Complements the P1-1 capability registry: analysis facts feed capability
  requests/scopes (`elf-x86-64-et-exec-s1` EXPERIMENTAL; PIE/stripped
  UNSUPPORTED) without claiming support.

## Disassembly-based function candidates (P1-2 follow-up, same PR)

`pipeline/analyze/disasm_boundaries.py` adds heuristic stripped-aware
function-start candidate extraction:

- `extract_function_candidates(data, *, max_instructions=200000)` validates
  ELF64 x86-64 ET_EXEC/ET_DYN via `extract_elf_facts`, then linearly decodes
  executable sections (or executable PT_LOAD segments when no section table is
  present) with capstone;
- candidates come from the ELF entry point and direct `call` immediate targets
  that fall inside an executable region; each candidate records start, an
  estimated end (next candidate or region end, `end_is_estimate=true`),
  sources (`elf_entry`/`direct_call_target`), evidence vaddrs and region;
- regions record decoded instruction counts, bytes covered, `decode_complete`
  and direct call targets found; output includes source hash, identity,
  candidate/source counts, `confidence.function_candidates=heuristic`,
  `candidate_completeness=unknown`, resource limits and limitations;
- **heuristic only**: no recursive descent, CFG, indirect-call/tail-call/
  jump-table or symbol recovery; candidate ends are estimates; candidates may
  be incomplete/imprecise or include non-entry/data targets; linear decoding
  stops at undecodable bytes; no execution, semantics, ABI/defect facts or
  verification; no fixture/source paths embedded.

Fail-closed codes: `invalid_bytes`, `invalid_limit`, `invalid_elf`,
`unsupported_elf_type`, `elf_invalid_section_range`, `too_many_instructions`.

Tests: `tests/analysis/test_disasm_boundaries.py` (fixture candidates/entry/
call-target/determinism/no-path, refusal paths, region decode metadata).

## Bounded heuristic CFG facts (P1-2 follow-up, same PR)

`pipeline/analyze/cfg_facts.py` builds per-candidate bounded CFGs:

- `extract_function_cfgs(data, *, max_functions=256, max_blocks=256,
  max_instructions=4096)` reuses `extract_function_candidates` and decodes
  basic blocks within each candidate range (start to next candidate or region
  end) with capstone;
- each function records start, estimated end, sources, region, blocks (start,
  estimated end, instruction count, last/terminator mnemonic, decode_stopped,
  successors) and edges (jump/branch/fallthrough/call/external targets);
- direct calls are recorded as `call` edges without descending; direct jumps
  outside the range are `external_jump`/`external_branch`; indirect
  calls/jumps are `unresolved_*`; returns/traps terminate blocks;
- output includes source hash, identity, per-function and total block/edge/
  instruction counts, `confidence.function_cfgs=heuristic`,
  `cfg_completeness=unknown`, resource limits and limitations;
- **heuristic only**: bounded per-candidate CFGs, no cross-function recursive
  descent, no completeness/precision claim, no symbol/ABI/value semantics, no
  dataflow, no execution and no defect/verification facts; ranges are
  estimates; inline data may decode as instructions; `decode_stopped` marks
  undecodable bytes; no fixture/source paths embedded.

Fail-closed codes: `invalid_bytes`, `invalid_limit`, plus candidate errors
(`invalid_elf`, `unsupported_elf_type`, `too_many_instructions`) and
`too_many_functions`, `too_many_blocks`, `too_many_instructions`.

Tests: `tests/analysis/test_cfg_facts.py` (fixture CFG determinism/limits/
edges/no paths and refusal paths).
