# S2 site candidate universe extension (P1-6, issue #324)

Owner: M4 analysis (implemented under project-owner lead direction by M2); review M3 verifier.
First P1-6 slice, main-based, analysis module only.

## Purpose

`pipeline/analyze/site_candidates.py` extends the deterministic S2 candidate
universe from memory-access instructions to **call**, **branch**, **format** and
**memory_access** site kinds using static x86-64 disassembly and independent
instruction/ABI facts. It never reads hidden truth, never reads a fixture
manifest, never executes an ELF and never emits a verdict.

## API

`enumerate_site_candidates(elf_bytes, *, site_kinds=None, limit=1024)` returns
`SiteCandidateUniverseV1`:

- validates ELF64 little-endian x86-64 ET_EXEC/ET_DYN with an executable PT_LOAD;
- enumerates candidate sites only inside merged `STT_FUNC` symbol ranges in
  executable file-backed PT_LOAD segments; refs without function bounds fail
  closed with `no_function_bounds` (no all-executable fallback);
- reports call targets (`direct` with hex target / `indirect` with null target),
  branch targets, memory operand counts and controlled printf-family format sites
  (from the existing `localise_format_string` symbol/ABI heuristic);
- records source SHA-256/length, ELF class/machine/type/entry/segment count,
  policy (site kinds, max candidates, no fallback, no hidden truth, no truncation),
  counts (total, per-kind, instruction count, decoded/skipdata/unparsed bytes),
  facts (linear sweep, STT_FUNC bounds, no CFG, symbol resolution for format only),
  limitations and explicit `claims`: `executed=false`, `verified=false`,
  `hidden_truth_used=false`, `candidate_is_proof=false`.
- candidates include vaddr hex, file offset, instruction bytes/mnemonic/op_str/size,
  and function start/end bounds; sorted deterministically by vaddr/kind.
- exceeding `limit` fails closed with `candidate_limit_exceeded` rather than
  silently truncating.

## Fail-closed codes

`invalid_elf`, `unsupported_elf`, `invalid_limit`, `invalid_site_kinds`,
`no_function_bounds`, `candidate_limit_exceeded`, `disassembly_failed`,
`format_scan_failed`.

## Honest scope

- Candidate universe only: it does not rank candidates, pick a truth, run the
  blind track, call a model, execute a candidate or claim localisation/repair
  success. Existing blind-track/evidence wiring is later P1-6 work.
- STT_FUNC symbol ranges are required; stripped binaries without symbol bounds
  fail closed here rather than falling back to all executable bytes. Stripped
  function-boundary recovery is P1-2 work and will feed this module later.
- Linear sweep within function ranges can still misdecode embedded data; no CFG
  or full ABI/dataflow analysis is claimed. Format candidates inherit the
  existing format localiser's heuristic and are not a proof.
- No fixture/source paths are embedded in the universe record; tests only read
  frozen fixture/case bytes and explicitly check format/call presence.

## Tests

`tests/analysis/test_site_candidates.py` covers the stack fixture (call/branch/
format/memory candidates, rel32 target, symbol-bounded sweep, determinism/no path
leakage), the CWE-134 format fixture (format filter, call/format site overlap),
and fail-closed refusals (limit, kinds, invalid/unsupported ELF, stripped symbols).
