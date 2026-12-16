# Binary Rewriter Backend PoC (P1-3, issue #319)

Owner: M5 repair (implemented under project-owner lead direction by M2). Gate: G3.

## Purpose

`pipeline/repair/rewriter_backend_poc.py` is the first P1-3 slice: a time-boxed,
research-only binary rewriter backend PoC. It demonstrates a deterministic
E9-trampoline rewrite for one 5-byte `E8` call site using cave-free executable
space injection (dead `PT_NOTE` -> `PT_LOAD`, or extension of an EOF-adjacent
executable `PT_LOAD`), without executing the candidate and without claiming a
verdict or behavioural equivalence.

## API

`rewrite_call_site_with_trampoline(image, *, site_vaddr, expected_site_bytes=None)`
returns `{"candidate_bytes": bytes, "record": TrampolineRewriteV1}`:

- validates ELF64 x86-64 ET_EXEC via `pipeline.repair.elf64.ELF64`;
- requires the site to be a file-backed 5-byte `E8` call (optionally matching
  `expected_site_bytes`);
- injects a 10-byte trampoline segment (RX) using
  `pipeline.repair.segment_inject.inject_executable_space`;
- builds `trampoline = displaced 5-byte call + E9 jump back to site_vaddr + 5`,
  and rewrites the site to `E9 rel32 -> trampoline_vaddr`, checking rel32 range;
- verifies candidate parse, unchanged entry, site/trampoline bytes, RX/no-W+X, and
  records source/candidate SHA-256, site/trampoline/segment fields, two edits
  (`patch_site`, `trampoline_code`) and explicit invariants;
- record `invariants.candidate_executed=false`, `invariants.verified=false`;
- fail-closed codes via `RewriterBackendError`: `invalid_elf`,
  `unsupported_elf_type`, `invalid_site_address`, `site_not_mapped`,
  `site_out_of_bounds`, `site_bytes_mismatch`, `site_not_call_rel32`,
  `no_injectable_executable_space`, `rel32_out_of_range`, `entry_changed`,
  `site_redirect_failed`, `trampoline_verify_failed`, `injected_segment_not_rx`.

## Honest scope

- Research PoC only: one 5-byte call site, fixed 10-byte trampoline, no CFG or
  function rewriting, no call-target relocation beyond the trampoline, and no
  handling of other instruction shapes.
- No execution, no differential/oracle test, no independent compliance proof,
  no capability/job/outcome integration, and no `verified` claim. Those are
  later P1-3 work and require the same two-proof gate as other backends.
- Returns candidate bytes; callers decide whether to persist them. The record
  contains hashes and offsets only, no source or fixture paths.

## Tests

`tests/repair/test_rewriter_backend_poc.py` uses the frozen
`fixtures/stack-overflow-01/vuln.elf` and its `strcpy_call` site read-only: it
checks trampoline and redirect encoding, rel32 back-jump target, byte-level
changes confined to the site and PHDR table, injected RX segment, edit
records, invariants, hash binding, determinism/no-path leakage, and all
fail-closed refusals. No ELF is executed.

## Batch rewrite follow-up (same PR)

`pipeline/repair/rewriter_batch_poc.py` adds
`rewrite_call_sites_with_trampolines(image, sites)` for up to 8 disjoint 5-byte
E8 sites. It chains the single-site rewriter, gives each site its own appended
RX trampoline/segment, records per-site redirects/trampolines, injected
segments, per-step source/candidate hashes, all edits, and final
source/candidate hashes in `TrampolineRewriteBatchV1`. It fails closed on
`invalid_sites`, `duplicate_site`, `too_many_sites`, single-site refusal codes
and `batch_verify_failed`/`injected_segment_not_rx`; invariants still mark
`candidate_executed=false` and `verified=false`. Each site consumes one
injectable executable-space unit; no execution, behavioural proof or verdict is
claimed. Tests: `tests/repair/test_rewriter_batch_poc.py`.
