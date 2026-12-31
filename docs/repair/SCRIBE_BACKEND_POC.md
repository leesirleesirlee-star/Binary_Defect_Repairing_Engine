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

## Validity-argument follow-up (same PR)

`pipeline/repair/scribe_validity_argument.py` adds
`validate_scribe_validity_argument(rewrite_record, argument)` for a declared
`ScribeValidityArgumentV1` bound to a `ScribeRewriteRecordV1`:

- checks the rewrite record schema/backend and that it still declares
  `candidate_executed=false`, `verified=false`; binds argument
  `rewrite_record_sha256` (hash over `ScribeRewriteRecordV1\n` + canonical
  JSON) plus source/candidate/plan hashes;
- requires a slug author, distinct behaviour and compliance proofs (distinct
  verifier slugs, neither equal to the author or system/model/agent/
  automation/self, distinct proof hashes, outcome `pass`), declared
  same-size/no-new-segment/footprint scope all true, and non-empty
  assumptions/limitations lists;
- returns `ScribeValidityArgumentRecordV1` with hashes, proofs, scope,
  declared assumptions/limitations, checks, claims
  (`argument_complete=true`, `proofs_independently_verified=false`,
  `candidate_bytes_revalidated=false`, `candidate_executed=false`,
  `verified=false`, `general_capability_claimed=false`) and limitations.

Fail-closed codes: `invalid_rewrite_record`, `invalid_argument`,
`invalid_binding`, `invalid_proof`, `self_verification`,
`verifier_not_independent`, `proofs_not_independent`, `invalid_scope`.

Honest scope: structural completeness/independence check only; proof contents,
verifier identities, outcomes and candidate bytes are declared inputs and not
verified here; argument completeness is not semantic equivalence, repair
correctness or a verified verdict; the candidate still needs the two-proof gate
and human review; larger/size-changing rewrites remain outside PoC scope.

Tests: `tests/repair/test_scribe_validity_argument.py`.

## Function-retrofit plan validation (P1-4 follow-up, 2026-12-19)

pipeline/repair/scribe_retrofit.py adds a deterministic, fail-closed
ScribeRetrofitPlanV1 validator for the Plan 44 P1-4 workflow direction:
original binary + unmodified recompiled/retrofit artifact + patched
recompiled artifact + candidate binding, toolchain declarations
(decompiler/compiler/linker/patch name/version/digest), in-place same-size
function replacement binding, relocation/import policy, ABI policy
(calling convention, stack alignment, preserved registers, zero stack delta)
and a declared trace-level differential plan with explicit case IDs and
unmodified-vs-original equivalence requirement.

Boundaries: this is plan validation only. It does not decompile,
recompile, retrofit, execute or compare traces; it does not inspect object
files for ABI/relocation claims; it returns plan_valid, candidate_executed=false,
verified=false, go_no_go=NOT_EVALUATED. Independent M3 validation and
runtime trace evidence remain required; this does not complete SCRIBE or
P1-4. Tests: tests/repair/test_scribe_retrofit.py (valid/invalid bindings,
same-size/no-change, relocation/import conflicts, ABI/stack, trace plan,
toolchain, unknown/missing fields).
