# ADR 0011: a bounded exception for documented executable-space injection

- **Status:** accepted (M1 signature)
- **Date:** 2026-12-13
- **Deciders:** M1 (lead); M3, M5 informed; M4 consulted on the prompt surface
- **Supersedes:** relaxes ADR 0001 option C for one documented case; ADR 0001 option B stays the default

## Context

ADR 0001 (2026-11-20) chose to **reserve an R-X tail at build time** and explicitly rejected
option C — "add a second executable `PT_LOAD` at patch time" — as forbidden by the contract.
That decision was correct for the fixtures it was written for: they ship a zero tail inside the
existing R-X segment, so a candidate can stay byte-only and the verifier can keep the strong
"no structural change" invariant.

The 2026-12-13 generality re-measurement (#179, reviewed in #194) shows that invariant no longer
covers the corpus we actually run: on the frozen B-line corpus the template path is 0/46 and the
live path is 0/12, and 9 of the 10 provider-called cases stop at "no applicable patch site" —
487,226 of 547,332 measured tokens. The failing condition is structural: those ELFs have no RX
zero cave at all, so a redirect-to-cave stub cannot be injected by any amount of better planning.

Two paths were available: keep the invariant and accept that the B-line corpus cannot be repaired,
or admit one bounded, documented structural edit. #195 (merged) implements the injection core;
#201 wires it into `apply_instruction_guard`; #202 asks the verifier to accept exactly that edit.

## Decision

**Accept exactly one documented executable-space injection per candidate, and only as a fallback.**

1. **Scope.** Permitted only when the binary has no usable RX zero cave for the stub. The
   reserve-cave path stays the default and must remain byte-identical (C0) wherever a cave exists.
2. **One edit, one kind.** Either one *new* RX `PT_LOAD`, or one extension of an *existing*
   executable `PT_LOAD`. A second new segment, a changed entry point, a new import/dynamic entry,
   or any other header/segment mutation remains a failure.
3. **Read-only and executable.** `p_flags` is `R|X`; no writable mapping is ever added. `p_offset`
   and `p_vaddr` are page-aligned, `p_filesz == p_memsz` (no uninitialised tail), and the injected
   range must not overlap any existing mapping at page granularity (stack/heap ranges included).
4. **Declared in the manifest.** The edit manifest records the delta in an `injection` object:
   `kind`, `phdr_index`, the original and injected program-header fields, the appended file range
   with its SHA-256, and the stub range inside it.
5. **Re-derived by the verifier, never trusted.** V0/V1 independently re-read the ELF and confirm:
   exactly one program header differs from the original; the delta equals the manifest's declared
   values; `appended_range` hashes to the declared digest; every byte of `appended_range` outside
   `stub_range` is zero. V4 still proves the stub shape from the candidate bytes. The manifest's
   booleans are never the evidence.
6. **Everything else fails.** The existing identity/structure checks keep their current strictness
   for every candidate that does not declare an injection; the relaxation is a whitelist of one
   delta, not a looser identity rule.
7. **Generality is part of the exception.** The injection is derived from the candidate's own
   program headers — page-aligned placement above every existing `PT_LOAD`, overlap-checked, and
   refused when neither strategy applies. No fixture identifier, fixture address, class name or
   kernel-version branch may appear in the injection or acceptance path; the same code must handle
   any ELF64 x86-64 candidate that satisfies the shape, and refuse the rest as `unsupported`. A
   test that greps the injection path for fixture constants is part of this ADR's acceptance,
   because "it works on the fixture" is exactly the regression this codebase has already paid for
   (audit finding G3, #186).

## Consequences

- The no-structural-change invariant becomes **"no undocumented structural change"**. This must be
  stated wherever the old wording appears (contract text, `docs/verification-argument.md`, R9 in
  the final report), because a verifier that silently tolerates an undeclared segment is exactly
  the hole this exception must not open.
- The injection delta becomes part of the verdict evidence: a verdict on an injected candidate
  names the appended range and its hash, so a reviewer can re-check the bytes without rerunning.
- The reserve-cave fixtures stay byte-identical; regression tests for that path are mandatory
  (they also protect the frozen G1–G5 evidence from drift).
- This ADR does **not** allow general section/segment rewriting, ELF packing, or loader tricks.
  The bounded list above is the whole exception.

## Alternatives

- **Keep ADR 0001 unchanged.** Rejected: it leaves the B-line corpus structurally unrepairable
  and makes the 89% token spend on "no patch site" permanent.
- **Make injection the default path.** Rejected: it removes the cheap verification invariant for
  every candidate in order to help a minority that has no cave.
- **Rewrite the binary loader-side (packer/loader shim).** Out of scope: it changes the runtime
  contract rather than the artifact, and cannot be verified by the same evidence chain.

## Signature

- M1 (leesirleesirlee-star): 2026-12-13, decision recorded on #202; schema field
  `InstructionGuardManifestV1.injection` lands with this ADR.
