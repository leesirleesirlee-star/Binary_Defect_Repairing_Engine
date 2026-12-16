# Deterministic ELF64 binary facts (P1-2, issue #310)

Owner: M4 analysis (implemented under project-owner lead direction by M2).

## Purpose

`pipeline/analyze/elf_facts.py` is the first P1-2 expansion slice: it extracts
deterministic header, program-header and section-header facts for Linux x86-64
ELF64 `ET_EXEC` and PIE `ET_DYN` binaries, including stripped detection, so
analysis and capability selection no longer depend on ad-hoc header parsing.

## API

- `extract_elf_facts(data, max_bytes=None) -> BinaryFactsV1 dict`:
  - `source`: SHA-256 and byte length of the ELF bytes (no file path);
  - `identity`: format, class, endianness, machine, ELF type, PIE flag,
    `stripped` (None when no section table exists), OS/ABI;
  - `header`: entry, phoff/shoff, flags, header/entry sizes and counts;
  - `program_headers` / `load_segments` with type, R/W/X flags, offset, vaddr,
    filesz/memsz, align;
  - `section_headers` with name, type, flags, addr, offset, size, link/info,
    alignment and entry size;
  - `features`: has_interp, has_dynamic, has_symtab, has_dynsym,
    has_debug_info, has_wx_segment, section_table_present, static_linking;
  - `confidence`: per-fact source confidence (high/unknown);
  - `limitations`: explicit scope limits;
  - `resource_limits`: max bytes/program headers/section headers.
- `extract_elf_facts_from_file(path)`: size-checked file reader;
  missing/unreadable files raise `elf_unreadable`.

## Supported scope and fail-closed errors

Supported: ELF64, little-endian, machine x86-64, type `ET_EXEC` or `ET_DYN`
(PIE). Resource limits: 64 MiB input, 1024 program headers, 4096 sections.

Malformed/unsupported inputs raise `ElfFactsError` with stable codes:
`elf_too_large`, `elf_truncated`, `elf_invalid_magic`,
`elf_unsupported_class`, `elf_unsupported_endian`, `elf_unsupported_machine`,
`elf_unsupported_type`, `elf_too_many_program_headers`, `elf_too_many_sections`,
`elf_invalid_program_header_size`, `elf_invalid_section_header_size`,
`elf_program_header_table_truncated`, `elf_section_header_table_truncated`,
`elf_segment_out_of_bounds`, `elf_invalid_shstrndx`,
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

## Unified binary fact set (fourth P1-2 slice, #314; ABI attached in #315)

`pipeline/analyze/binary_facts.py` aggregates positional ELF facts, symbol
facts and identity-derived ABI facts into one source-bound `BinaryFactSetV1`
document:

- `extract_binary_facts(data, max_bytes=None, max_symbols=100000)` returns
  `schema_version=BinaryFactSetV1`, `extractor=BinaryFactAggregatorV1`,
  hash-bound `source`, `identity`, `features`, nested `facts.elf`,
  `facts.symbols` and `facts.abi` (identical to the standalone extractors), a
  `summary` (program/load/section/symbol-table/function counts), per-fact
  `confidence`, explicit limitations and resource limits.
- `extract_binary_facts_from_file(path)`; unreadable files raise
  `elf_unreadable`; malformed/unsupported inputs fail closed with the underlying
  ELF facts/symbol error codes (`binary_facts_source_mismatch` guards nested
  source consistency).
- Relocation-table facts remain in `elf_relocations.py` and are not yet attached
  to this fact set; the next P1-2 slice can add them without changing the
  identity/source binding.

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

## Boundaries and follow-up P1-2 slices

- Header/program/section/symbol, identity-derived ABI and symbol-derived function
  boundary facts only; no instruction decoding, CFG, call/branch/load/store/format
  site facts, disassembly-based function boundary recovery or dataflow facts yet.
  No external toolchain (Ghidra, GTIRB/DDisasm, angr) is invoked in these slices.
- `stripped` is derived only from absence of `.symtab`; when no section table
  is present it is `None` with unknown confidence rather than guessed.
- Tests use a synthetic ELF64 builder for positive/negative/attack cases and
  the read-only frozen fixture `fixtures/stack-overflow-01/vuln.elf` for a real
  binary; no fixture bytes or paths are embedded in returned facts.
- Next P1-2 slices: richer site extraction (call/branch/load/store/format),
  symbol/function boundary recovery, ABI/calling-convention inference, toolchain
  adapters and unified fact provenance/confidence for strategy generation.
- Complements the P1-1 capability registry: analysis facts feed capability
  requests/scopes (`elf-x86-64-et-exec-s1` EXPERIMENTAL; PIE/stripped
  UNSUPPORTED) without claiming support.
