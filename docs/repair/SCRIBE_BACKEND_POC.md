# Scribe-style Backend PoC (P1-4, issue #321)

Owner: M5 repair + M4 analysis (implemented under project-owner lead direction by M2). Research-only.

## Purpose

`pipeline/repair/scribe_backend_poc.py` is the first time-boxed P1-4 slice.
SCRIBE-style binary-aware recompilation can legitimately change more bytes than
the S1 guard-edit whitelist, so its independent validity design must be declared
before any candidate claim is admitted. This slice defines a rewrite footprint
plan and a deterministic same-size in-place validator:

- `validate_scribe_rewrite(original, candidate, plan)` verifies ELF64 x86-64
  ET_EXEC identity, unchanged size, byte-identical ELF header and program header
  table, no W+X PT_LOAD, plan schema/hashes/toolchain, non-overlapping declared
  executable function vaddr ranges, and that every changed byte lies inside a
  declared function range; it returns a `ScribeRewriteRecordV1` with hashes,
  per-function changed byte counts, coalesced changed ranges, checks and
  explicit `validity.independent_validity_argument = "not_defined"`,
  `candidate_executed=false`, `verified=false`.
- Fail-closed `ScribeBackendError` codes: `invalid_elf`, `unsupported_elf_type`,
  `size_changed`, `structural_header_changed`, `wx_segment_present`,
  `invalid_plan`, `duplicate_function_name`, `overlapping_function_ranges`,
  `function_outside_executable_segment`, `no_changes`, `undeclared_change`.

## Honest scope

- No decompilation, source patch generation, binary-aware recompilation or
  retrofit is performed by this slice; the plan's source-patch and
  decompiler-output hashes are declared inputs, not independently produced.
- Same-size in-place rewrites only: no new segments/sections, no header/PHDR
  edits, no size changes and no W+X segments. Larger function rewrites and
  their approved independent validity argument remain later P1-4 work.
- Footprint containment is not semantic equivalence or repair correctness;
  no candidate is executed and no verified claim is emitted.
- Tests use the frozen `stack-overflow-01` ELF with in-memory byte edits;
  records contain hashes/offsets only and no fixture/source path.

## Tests

`tests/repair/test_scribe_backend_poc.py` covers declared in-function changes
across two functions, undeclared-change refusal, structural/header/size/WX
refusals, plan validation and unsupported ELF handling. No ELF is executed.
